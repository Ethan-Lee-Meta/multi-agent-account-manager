// 结构化输出校验 + 错误回喂（2026-12-29 工程研究条目3）。
//
// 现状：节点产物多为自由文本，带货/研究报告关键节点产物结构不合法
// （缺段落、JSON 块不可解析、镜头数/时长数字提不出、待确认清单缺失）
// 要到下游才暴露。这里按现有模板产物格式做轻量校验：必填段落/字段
// 用同义词匹配、JSON 块（若有）必须可解析、镜头/时长数字可提取、
// 参数类节点待确认清单存在；不强迫模型改格式大改（分镜表与
// storyboard.json 任一形态都认）。
//
// 未确认参数 optional 防编造：价格/规格/佣金等产品参数一律不要求
// 给出数值，标注「待确认」即合法，缺失不判失败——校验只查结构，
// 不逼模型编数。校验失败由派发路径把具体错误回喂同一账号重试
// （上限 STRUCTURED_MAX_RETRIES 次，计步数/预算），仍失败以
// structured_invalid 明确命名判失败，不冒充完成。

export const STRUCTURED_MAX_RETRIES = 2;

export type StructuredResult = {
  ok: boolean;
  node: string; // 命中的关键节点名（模板阶段标题）
  errors: string[]; // 具体校验错误（回喂模型与失败命名共用）
};

type Rule = {
  // 必填段落/字段：任一同义词命中即算有该段
  sections: { name: string; any: RegExp }[];
  // 额外结构检查（计数/数字提取/条件项），返回错误文案或 null
  extra?: (text: string) => (string | null)[];
};

const count = (text: string, re: RegExp): number =>
  [...text.matchAll(re)].length;

// 逐项判定三态出现次数（通过/不通过/未验证）：不通过先扣掉，
// 避免「不通过」里的「通过」重复计数。
function verdictCount(text: string): number {
  const fail = count(text, /不通过/g);
  const unverified = count(text, /未验证/g);
  const pass = count(text.replace(/不通过/g, ""), /通过/g);
  return fail + unverified + pass;
}

// fenced JSON 块必须可解析（模型主动给了 JSON 就不能是坏的）；
// 没给 JSON 块不判失败（自由文本/表格形态合法）。
function jsonBlockErrors(text: string): string[] {
  const errors: string[] = [];
  const blocks = [...text.matchAll(/```json\s*\n([\s\S]*?)```/gi)];
  blocks.forEach((b, i) => {
    try {
      JSON.parse(b[1]);
    } catch (e) {
      errors.push(`第 ${i + 1} 个 JSON 代码块不可解析（${String(e).slice(0, 80)}），`
        + "请修正为合法 JSON（引号/逗号/括号配平）或改用表格文本输出");
    }
  });
  return errors;
}

const PENDING = { name: "待确认清单", any: /待确认/ };

const COMMERCE_RULES: Record<string, Rule> = {
  "选品分析": {
    sections: [
      { name: "目标人群/使用场景", any: /目标人群|人群|使用场景/ },
      { name: "核心痛点", any: /痛点/ },
      { name: "卖点排序", any: /卖点/ },
      { name: "竞品对比", any: /竞品|竞对/ },
      { name: "风险与合规红线", any: /合规|红线|风险/ },
      { name: "推荐/不推荐结论", any: /推荐|不推荐/ },
      PENDING,
    ],
    // 价格/佣金/利润为 optional：有则查段落存在，无则待确认清单兜底，
    // 不因缺数值判失败（防编造）。
  },
  "选题策划": {
    sections: [
      { name: "选题角度", any: /痛点型|对比型|场景型|角度/ },
      { name: "前3秒钩子", any: /钩子/ },
      { name: "目标人群", any: /目标人群|人群/ },
      { name: "推荐选题与理由", any: /推荐/ },
    ],
    extra: (t) => [
      ["痛点型", "对比型", "场景型"].filter((k) => t.includes(k)).length >= 2
        || count(t, /选题\s*[一二三123]/g) >= 3
        ? null
        : "选题角度不足：应给出 3 个角度（痛点型/对比型/场景型），至少写明其中两个",
    ],
  },
  "带货剧本": {
    sections: [
      { name: "钩子", any: /钩子/ },
      { name: "行动号召", any: /行动号召|购物车|评论区/ },
      PENDING,
    ],
    extra: (t) => [
      count(t, /\d+(?:\.\d+)?\s*[-~—至]\s*\d+(?:\.\d+)?\s*秒/g) >= 3
        ? null
        : "逐句起止秒不足：每句应标注起止秒（如 0-3秒），至少 3 句可提取",
      count(t, /字数|\d+\s*字/g) >= 2
        ? null
        : "逐句字数缺失：每句应标注字数（口播约4字/秒预算），至少 2 处可提取",
    ],
  },
  "分镜设计": {
    sections: [
      { name: "@Product 设定", any: /@Product/ },
      { name: "continuity_ledger 连续性台账", any: /continuity_ledger|连续性/ },
      { name: "商品部件颜色清单", any: /部件颜色|颜色清单/ },
      { name: "逐句字幕", any: /字幕/ },
      PENDING,
    ],
    extra: (t) => {
      const shots = new Set(
        [...t.matchAll(/镜头\s*(\d+)|shot_id["']?\s*[:：]?\s*["']?(\d+)/gi)]
          .map((m) => m[1] ?? m[2]));
      return [
        shots.size >= 2
          ? null
          : `镜头数不可提取：只识别到 ${shots.size} 个镜头号，应逐镜头标注镜头号/shot_id（至少 2 个）`,
        count(t, /\d+(?:\.\d+)?\s*秒/g) >= 2
          ? null
          : "每镜时长数字不足：每镜头应标注时长秒数，至少 2 处可提取",
      ];
    },
  },
  "接触表定版": {
    sections: [
      { name: "接触表排格", any: /接触表/ },
      { name: "continuity_ledger 衔接核对", any: /continuity_ledger|连续性|衔接/ },
      { name: "cost_estimate 成本预估", any: /cost_estimate|成本预估|预估/ },
      { name: "成本上限", any: /上限/ },
      PENDING,
    ],
    extra: (t) => [
      /镜头\s*\d+/.test(t) ? null : "接触表未标注镜头号：每格应标镜头号/景别/动作节拍",
      // 成本数值 optional（单价未确认可待确认），但要有数字或待确认标记
      /\d/.test(t) || /待确认/.test(t)
        ? null : "cost_estimate 无数字也无待确认标记",
    ],
  },
  "生成前Lint": {
    sections: [
      { name: "lint_report", any: /lint_report|Lint|检查报告/i },
      { name: "通过/不通过结论", any: /通过|不通过/ },
      { name: "严重度分级", any: /严重|警告|提示|无严重项|全部通过/ },
      { name: "改法/回改阶段", any: /改法|建议|回.{0,6}(改|阶段)|无.{0,4}问题|全部通过/ },
    ],
    extra: (t) => [
      /不通过/.test(t) && !/镜头\s*\d+|回.{0,6}(改|阶段)|改法/.test(t)
        ? "Lint 结论为不通过但未指明镜头号/回改阶段/改法"
        : null,
    ],
  },
  "成片检查": {
    sections: [
      { name: "实际口播转写对照", any: /转写/ },
      { name: "字幕对齐检查", any: /字幕/ },
      { name: "尾音/截断检查", any: /尾音|截断/ },
      { name: "部件颜色一致检查", any: /颜色/ },
      { name: "连续性审计", any: /连续性|continuity_ledger/ },
    ],
    extra: (t) => [
      verdictCount(t) >= 3
        ? null
        : "逐项判定不足：每项应给通过/不通过/未验证，至少 3 项",
      /不通过/.test(t) && !/镜头\s*\d+|重跑/.test(t)
        ? "成片检查有不通过项但未指明要重跑的镜头号"
        : null,
    ],
  },
  "发布文案": {
    sections: [
      { name: "标题", any: /标题/ },
      { name: "话题标签", any: /标签|话题|#/ },
      { name: "评论区置顶话术", any: /置顶|评论区/ },
      { name: "购物车/行动号召", any: /购物车|行动号召/ },
    ],
  },
};

const RESEARCH_RULES: Record<string, Rule> = {
  "拆子题": {
    sections: [{ name: "检索要点", any: /检索/ }],
    extra: (t) => [
      count(t, /^\s*(?:[-*·]|\d+[.、）)])\s*\S/gm) >= 2
        ? null
        : "子题清单不足：应列出至少 2 个可并行检索的子题（编号或项目符号）",
    ],
  },
  "并行检索": {
    sections: [
      { name: "来源链接", any: /https?:\/\/|来源链接|出处/ },
      { name: "事实与推测区分", any: /事实/ },
      { name: "推测/不确定标注", any: /推测|不确定|未验证/ },
    ],
  },
  "冷启动交叉评审": {
    sections: [
      { name: "引用缺口", any: /引用/ },
      { name: "逻辑/证据缺口", any: /逻辑|缺口|问题/ },
      { name: "待修项/建议/结论", any: /待修|建议|结论|通过|不通过/ },
    ],
  },
  "撰写报告": {
    sections: [
      { name: "结论", any: /结论/ },
      { name: "关键结论引用标注", any: /\[\d+\]|来源|引用|https?:\/\// },
    ],
  },
  "验收核对": {
    sections: [
      { name: "逐项对照", any: /逐项|对照表|验收清单/ },
      { name: "引用核对", any: /引用/ },
    ],
    extra: (t) => [
      verdictCount(t) >= 2
        ? null
        : "验收逐项判定不足：每项应给通过/不通过/未验证，至少 2 项",
    ],
  },
};

// 关键节点识别：模板 key + 阶段标题双认；模板 key 未知/为空时按
// 标题认（旧目标），其它模板的同名节点不误伤。
export function validateStructuredOutput(
  item: { title: string; templateKey?: string },
  reply: string,
): StructuredResult | null {
  const title = (item.title ?? "").trim();
  const tpl = (item.templateKey ?? "").trim();
  const rule = tpl === "commerce_video" ? COMMERCE_RULES[title]
    : tpl === "research" ? RESEARCH_RULES[title]
    : tpl === "" ? (COMMERCE_RULES[title] ?? RESEARCH_RULES[title])
    : undefined;
  if (!rule) return null;
  const text = String(reply ?? "");
  const errors: string[] = [];
  if (!text.trim()) errors.push("产物为空");
  for (const s of rule.sections) {
    if (!s.any.test(text)) errors.push(`缺少必填段落/字段：${s.name}`);
  }
  for (const e of rule.extra?.(text) ?? []) {
    if (e) errors.push(e);
  }
  errors.push(...jsonBlockErrors(text));
  return { ok: errors.length === 0, node: title, errors };
}

// 回喂提示：点名具体校验错误、保留已正确内容、完整重出；未确认
// 参数明确 optional——标待确认即可，禁止为过校验编造数值。
export function structuredFeedbackPrompt(
  title: string, errors: string[], prevReply: string,
): string {
  return `你的上一条回复未通过节点「${title}」的结构化校验，具体错误：\n`
    + errors.map((e, i) => `${i + 1}. ${e}`).join("\n")
    + "\n请只补齐上述结构缺口、保留已正确的内容，重新输出完整结果"
    + "（不要只输出补丁或说明）。价格/规格/佣金等未确认参数不要编造，"
    + "标注「待确认」并列入待确认清单即可，缺失数值不判失败。"
    + `\n上一条回复（供修订）：\n${prevReply.slice(0, 4000)}`;
}
