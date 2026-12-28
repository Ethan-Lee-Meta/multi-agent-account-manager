#!/usr/bin/env node
// 模板 eval 回归集（离线、无网络、node 直接跑：npm run eval:templates）
//
// 依据：research-engineering-2026-12-29 条目4（prompt/模板当代码：golden
// eval 回归门禁，测属性而非精确字符串）+ research-agent-workflow
// 评估金字塔（底部确定性结构校验 → 中间逐项 rubric → 顶部黄金回放）。
//
// 本脚本是金字塔底部+中层：直接解析模板源码（patterns.rs 的
// builtin_patterns、extra.rs 的媒体数量门、research.rs/canvas.rs 的
// 安全默认），对带货模板 v6 与研究报告模板做关键属性断言；再用已知
// 失败案例（关键帧 4/16、镜头 7/8 无拼接等）做数量门黄金回放。
// 数量门公式的 JS 镜像由源码公式断言锚定，公式改了镜像断言先变红。
// 真账号整片实测仍是金字塔顶部，不在本脚本范围。
//
// 断言失败：打印哪条失败并以非零退出。改模板升版时若有意变更
// 阶段/门参数，同步更新这里的期望——这正是回归门禁的意义。

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p) => readFileSync(join(root, p), "utf8");

const patternsRs = read("src-tauri/src/agentos/patterns.rs");
const extraRs = read("src-tauri/src/agentos/extra.rs");
const researchRs = read("src-tauri/src/agentos/research.rs");
const canvasRs = read("src-tauri/src/agentos/canvas.rs");
const structuredTs = read("src/structured.ts");
const agentosTs = read("src/agentos.ts");
const failureTs = read("src/failure.ts");
const homeTs = read("src/home.ts");
const canvasTs = read("src/canvas.ts");

// ---------- 断言框架：逐项 pass/fail + 证据，不给总分掩盖回归 ----------
let passed = 0;
const failures = [];
function check(group, name, ok, evidence = "") {
  if (ok) {
    passed++;
    console.log(`  ✓ [${group}] ${name}`);
  } else {
    failures.push(`[${group}] ${name}${evidence ? ` — ${evidence}` : ""}`);
    console.log(`  ✗ [${group}] ${name}${evidence ? ` — ${evidence}` : ""}`);
  }
}
const has = (text, ...subs) => subs.every((s) => text.includes(s));

// ---------- 解析 patterns.rs 模板定义 ----------
// 取 key: "<key>" 之后的切片（到下一个 PatternTemplate 或 vec 收尾），
// 再在切片内逐个解析 stage(...) 调用（括号配平、尊重字符串字面量）。
function templateSlice(key) {
  const start = patternsRs.indexOf(`key: "${key}"`);
  if (start < 0) return "";
  const rest = patternsRs.slice(start + 1);
  const next = rest.indexOf("PatternTemplate {");
  const vecEnd = rest.indexOf("\n  ];");
  let end = rest.length;
  if (next >= 0) end = Math.min(end, next);
  if (vecEnd >= 0) end = Math.min(end, vecEnd);
  return rest.slice(0, end);
}

function parseStages(slice) {
  const stages = [];
  let i = 0;
  while (true) {
    const at = slice.indexOf("stage(", i);
    if (at < 0) break;
    // 括号配平找调用结束
    let depth = 0, inStr = false, esc = false, j = at + "stage".length;
    for (; j < slice.length; j++) {
      const c = slice[j];
      if (inStr) {
        if (esc) esc = false;
        else if (c === "\\") esc = true;
        else if (c === '"') inStr = false;
      } else if (c === '"') inStr = true;
      else if (c === "(") depth++;
      else if (c === ")" && --depth === 0) break;
    }
    const body = slice.slice(at, j + 1);
    const strings = [...body.matchAll(/"((?:[^"\\]|\\.)*)"/g)]
      .map((m) => m[1].replace(/\\"/g, '"').replace(/\\\\/g, "\\"));
    // stage(key,title,kind,role,input,output,gate,prompt,&[deps...])
    const [key, title, kind, role, input, output, gate, prompt, ...deps] = strings;
    stages.push({ key, title, kind, role, input, output, gate, prompt, deps });
    i = j + 1;
  }
  return stages;
}

function parseTemplate(key) {
  const slice = templateSlice(key);
  const version = Number(slice.match(/version:\s*(\d+)/)?.[1] ?? NaN);
  const description = slice.match(/description:\s*"([^"]*)"/)?.[1] ?? "";
  return { key, version, description, stages: parseStages(slice) };
}

const commerce = parseTemplate("commerce_video");
const research = parseTemplate("research");
const byKey = (t, k) => t.stages.find((s) => s.key === k);
const keysOf = (t) => t.stages.map((s) => s.key);
const eq = (a, b) => JSON.stringify(a) === JSON.stringify(b);

// ================= 带货模板 v6：结构层 =================
console.log("带货视频模板（commerce_video）");
check("结构", "版本为 v6", commerce.version === 6, `实际 version=${commerce.version}`);
const COMMERCE_KEYS = [
  "product_analysis", "confirm_product", "topic", "script", "confirm_script",
  "storyboard", "contact_sheet", "preflight_lint", "keyframe", "confirm_image",
  "video", "final_check", "publish_copy",
];
check("结构", "13 阶段且顺序固定", eq(keysOf(commerce), COMMERCE_KEYS),
  `实际 ${keysOf(commerce).join("→")}`);
check("结构", "依赖链逐级衔接（每阶段依赖上一阶段）",
  commerce.stages.every((s, i) =>
    i === 0 ? s.deps.length === 0 : eq(s.deps, [COMMERCE_KEYS[i - 1]])));
check("结构", "确认门齐全（选品/剧本/选图为 approval+confirm）",
  ["confirm_product", "confirm_script", "confirm_image"].every((k) => {
    const s = byKey(commerce, k);
    return s?.kind === "approval" && s?.gate === "confirm";
  }));
check("结构", "关键帧/视频为真实媒体节点（media_image/media_video）",
  byKey(commerce, "keyframe")?.kind === "media_image" &&
  byKey(commerce, "video")?.kind === "media_video");
check("结构", "Lint/成片检查为 verify+review 且 Lint 在出图之前",
  byKey(commerce, "preflight_lint")?.kind === "verify" &&
  byKey(commerce, "final_check")?.kind === "verify" &&
  keysOf(commerce).indexOf("preflight_lint") < keysOf(commerce).indexOf("keyframe") &&
  keysOf(commerce).indexOf("final_check") > keysOf(commerce).indexOf("video"));

// ================= 带货：@Product 一致性 rubric =================
for (const k of ["storyboard", "contact_sheet", "preflight_lint", "keyframe", "video"]) {
  check("一致性", `${k} 含 @Product 句柄`, has(byKey(commerce, k)?.prompt ?? "", "@Product"));
}
check("一致性", "分镜定义 @Product 固定设定（包装/部件颜色/logo/手持）",
  has(byKey(commerce, "storyboard")?.prompt ?? "",
    "先定义产品句柄 @Product", "包装形态", "部件颜色", "logo 位置", "手持方式"));
check("一致性", "每镜自包含逐字重述（分镜/关键帧/视频）",
  has(byKey(commerce, "storyboard")?.prompt ?? "", "自包含逐字重述") &&
  has(byKey(commerce, "keyframe")?.prompt ?? "", "自包含重述 @Product") &&
  has(byKey(commerce, "video")?.prompt ?? "", "自包含重述 @Product"));
check("一致性", "部件颜色清单逐项锁定且变色废图（关键帧/选图/成片检查）",
  has(byKey(commerce, "keyframe")?.prompt ?? "", "部件颜色清单", "变色即废图") &&
  has(byKey(commerce, "confirm_image")?.prompt ?? "", "逐图核对部件颜色清单") &&
  has(byKey(commerce, "final_check")?.prompt ?? "", "部件颜色是否逐镜一致"));
check("一致性", "连续性台账 continuity_ledger 贯穿分镜→Lint→视频→成片检查",
  ["storyboard", "preflight_lint", "video", "final_check"].every(
    (k) => has(byKey(commerce, k)?.prompt ?? "", "continuity_ledger")));

// ================= 带货：未确认参数待确认、不编造 =================
const noFab = patternsRs.match(/COMMERCE_NO_FABRICATION[^=]*=\s*"([^"]*)"/)?.[1] ?? "";
check("不编造", "全阶段硬约束存在（禁止编造+待确认+待确认清单）",
  has(noFab, "禁止编造未给出的产品参数", "待确认", "待确认清单"));
check("不编造", "硬约束覆盖价格/规格类参数（容量/功率/价格/功效/认证）",
  has(noFab, "容量", "功率", "价格", "功效", "认证"));
check("不编造", "pattern_to_nodes 对带货每节点注入硬约束",
  /t\.key == "commerce_video"[\s\S]{0,120}COMMERCE_NO_FABRICATION/.test(patternsRs));
check("不编造", "分镜颜色未给标待确认、Lint 未知价格不得写死",
  has(byKey(commerce, "storyboard")?.prompt ?? "", "未给标待确认") &&
  has(byKey(commerce, "preflight_lint")?.prompt ?? "", "未知价格不得写死"));

// ================= 带货：媒体数量门参数 =================
// 源码公式（extra.rs expected_media_count）——JS 镜像的锚点
const formula = extraRs.match(
  /pub fn expected_media_count[\s\S]*?\n\}/)?.[0] ?? "";
check("数量门", "extra.rs 数量门公式：image=shot_count×2",
  /"image" if shot_count > 0 => shot_count \* 2/.test(formula));
check("数量门", "extra.rs 数量门公式：video=range/shot +1 拼接成片",
  /"video" if range_count > 0 => range_count \+ 1/.test(formula) &&
  /"video" if shot_count > 0 => shot_count \+ 1/.test(formula));
check("数量门", "无法推断时期望为 0（只查至少 1 个，不假装达标）",
  /_ => 0/.test(formula) && has(extraRs, "不足判失败可重试，不假装完成"));
check("数量门", "派发项携带 expected_media_count 与 shot_count 字段",
  has(extraRs, "pub expected_media_count: usize", "pub shot_count: usize"));
check("数量门", "关键帧文案：每镜头至少 2 张、总数=镜头数×2、不足判失败",
  has(byKey(commerce, "keyframe")?.prompt ?? "",
    "每镜头至少 2 张候选", "总数=镜头数×2", "不足节点判失败"));
check("数量门", "视频文案：shot_range 默认全覆盖、段数+1、拼接必需、不足判失败",
  has(byKey(commerce, "video")?.prompt ?? "",
    "shot_range", "默认覆盖分镜全部镜头", "段数+1",
    "拼接的完整成片（必需产物", "不足判失败"));
check("数量门", "v6 逐批补发文案在关键帧/视频阶段（同账号补缺失镜头）",
  has(byKey(commerce, "keyframe")?.prompt ?? "", "逐批补发缺失镜头") &&
  has(byKey(commerce, "video")?.prompt ?? "", "逐批补发缺失镜头段与拼接成片"));

// 黄金回放：已知失败案例（每个修过的 bug 一个回放用例）。
// 镜像公式由上面源码断言锚定；判定：got < expected → 节点失败。
const expectedMedia = (kind, shot, range) =>
  kind === "image" && shot > 0 ? shot * 2
  : kind === "video" && range > 0 ? range + 1
  : kind === "video" && shot > 0 ? shot + 1 : 0;
const gatePass = (kind, shot, range, got) => got >= Math.max(expectedMedia(kind, shot, range), 1);
const GOLDEN = [
  // [说明, kind, shotCount, rangeCount, 实际媒体数, 期望通过?]
  ["v5 重跑关键帧 4/16 必须判失败", "image", 8, 0, 4, false],
  ["关键帧 16/16 通过", "image", 8, 0, 16, true],
  ["Build#24 镜头 7/8 无拼接成片必须判失败", "video", 8, 0, 7, false],
  ["视频 8 段+1 拼接=9 通过", "video", 8, 0, 9, true],
  ["shot_range=1-6 时视频期望 7，6 段判失败", "video", 8, 6, 6, false],
  ["shot_range=1-6 时 7 条通过", "video", 8, 6, 7, true],
  ["镜头数无法推断时 0 媒体仍判失败（至少 1 个）", "image", 0, 0, 0, false],
];
for (const [name, kind, shot, range, got, want] of GOLDEN) {
  check("黄金回放", name, gatePass(kind, shot, range, got) === want,
    `expected=${expectedMedia(kind, shot, range)} got=${got}`);
}

// ================= 带货：字幕/口播核对 =================
check("字幕口播", "剧本口播字数预算（约 4 字/秒+气口，防尾音截断）",
  has(byKey(commerce, "script")?.prompt ?? "", "4 字/秒", "0.3 秒气口"));
check("字幕口播", "分镜字幕逐句原文带起止秒",
  has(byKey(commerce, "storyboard")?.prompt ?? "", "字幕逐句写原文并标起止秒"));
check("字幕口播", "Lint 查字幕与口播逐句一致",
  has(byKey(commerce, "preflight_lint")?.prompt ?? "", "字幕与口播逐句一致"));
check("字幕口播", "视频无字幕视为未完成、字幕与口播对齐",
  has(byKey(commerce, "video")?.prompt ?? "", "无字幕视为未完成", "时间与口播对齐"));
check("字幕口播", "成片检查先转写实际口播逐句对照、转写不了标未验证",
  has(byKey(commerce, "final_check")?.prompt ?? "",
    "转写实际口播", "逐句与剧本原文对照", "转写不了标未验证",
    "字幕是否存在且逐句与口播对齐", "尾音是否完整"));

// ================= 研究报告模板 =================
console.log("研究报告模板（research）");
const RESEARCH_KEYS = ["split", "confirm", "research", "review", "write", "acceptance"];
check("结构", "6 阶段且顺序固定（拆题→确认→检索→冷审→撰写→验收）",
  eq(keysOf(research), RESEARCH_KEYS), `实际 ${keysOf(research).join("→")}`);
check("结构", "依赖链逐级衔接",
  research.stages.every((s, i) =>
    i === 0 ? s.deps.length === 0 : eq(s.deps, [RESEARCH_KEYS[i - 1]])));
check("结构", "确认子题为 approval+confirm 且在检索之前",
  byKey(research, "confirm")?.kind === "approval" &&
  byKey(research, "confirm")?.gate === "confirm" &&
  keysOf(research).indexOf("confirm") < keysOf(research).indexOf("research"));
check("引用验收", "检索证据带来源链接、区分事实与推测",
  has(byKey(research, "research")?.prompt ?? "", "来源链接", "区分事实与推测") &&
  has(byKey(research, "research")?.output ?? "", "引用"));
check("引用验收", "冷启动交叉评审只读产物、不共享研究上下文",
  byKey(research, "review")?.kind === "verify" &&
  has(byKey(research, "review")?.prompt ?? "", "只读产物", "引用", "不共享研究过程上下文"));
check("引用验收", "撰写关键结论标注引用",
  has(byKey(research, "write")?.prompt ?? "", "关键结论标注引用"));
check("引用验收", "验收核对为末阶段 verify，逐项核对引用与结论三态判定",
  byKey(research, "acceptance")?.kind === "verify" &&
  keysOf(research).at(-1) === "acceptance" &&
  has(byKey(research, "acceptance")?.prompt ?? "",
    "逐项核对引用与结论", "通过/不通过/未验证"));

// ================= 结构化输出校验 + 错误回喂（研究条目3） =================
console.log("结构化输出校验");
check("结构校验", "带货关键节点全覆盖（选品/选题/剧本/分镜/接触表/Lint/成片检查/发布文案）",
  ["选品分析", "选题策划", "带货剧本", "分镜设计", "接触表定版",
   "生成前Lint", "成片检查", "发布文案"]
    .every((t) => structuredTs.includes(`"${t}"`)));
check("结构校验", "研究报告关键节点全覆盖（拆子题/并行检索/冷审/撰写/验收）",
  ["拆子题", "并行检索", "冷启动交叉评审", "撰写报告", "验收核对"]
    .every((t) => structuredTs.includes(`"${t}"`)));
check("结构校验", "JSON 块可解析校验（坏 JSON 点名，不强迫 JSON 格式）",
  has(structuredTs, "jsonBlockErrors", "JSON.parse", "不可解析",
    "没给 JSON 块不判失败"));
check("结构校验", "镜头数/时长数字可提取（分镜镜头号+秒数、剧本起止秒+字数）",
  has(structuredTs, "镜头数不可提取", "每镜时长数字不足",
    "逐句起止秒不足", "逐句字数缺失"));
check("结构校验", "待确认清单为参数类节点必填段（选品/剧本/分镜/接触表）",
  has(structuredTs, 'const PENDING = { name: "待确认清单"')
    && (structuredTs.match(/\bPENDING,/g) ?? []).length >= 4);
check("结构校验", "未确认参数 optional 防编造（价格/规格缺失不判失败、回喂明示不编造）",
  has(structuredTs, "未确认参数 optional 防编造", "缺失不判失败",
    "未确认参数不要编造", "缺失数值不判失败"));
check("结构校验", "回喂重试上限 2 次且错误具体点名",
  has(structuredTs, "STRUCTURED_MAX_RETRIES = 2", "具体错误")
    && has(agentosTs, "structuredFeedbackPrompt", "同账号带错误回喂重试"));
check("结构校验", "回喂计步数+预算账本（stepTick + token_budget_record）",
  /structuredRetries\+\+;[\s\S]{0,900}agentos_token_budget_record/.test(agentosTs)
    && /while \(structured && !structured\.ok[\s\S]{0,200}stepTick/.test(agentosTs));
check("结构校验", "仍失败命名 structured_invalid 判失败不冒充完成",
  has(agentosTs, "structured_invalid:节点", "不得以结构不合法的产物冒充完成"));
check("结构校验", "structured_invalid 归语义故障分类（带变化重试）",
  has(failureTs, "structured_invalid", "结构化校验"));
check("结构校验", "校验在完成落账之前（validate 先于 agentos_complete_node）",
  agentosTs.indexOf("validateStructuredOutput(item, reply)")
    < agentosTs.lastIndexOf("agentos_complete_node"));

// ================= 安全默认（auto-approve / auto-switch off） =================
console.log("安全默认");
const safetyDefault = researchRs.match(
  /impl Default for SafetyDefaults[\s\S]*?\n\}/)?.[0] ?? "";
check("安全默认", "Rust SafetyDefaults 默认 auto_approve=false 且 auto_switch=false",
  has(safetyDefault, "auto_approve: false", "auto_switch: false") &&
  !/auto_(approve|switch): true/.test(safetyDefault));
check("安全默认", "SafetyDefaults 字段 serde default（缺字段即关）",
  (researchRs.match(/#\[serde\(default\)\]\s*\n\s*pub auto_(approve|switch)/g) ?? []).length === 2);
check("安全默认", "画布节点 config 未显式设置时 autoApprove/autoSwitchAccount 默认 false",
  has(canvasRs,
    'obj.entry("autoApprove").or_insert(serde_json::json!(false))',
    'obj.entry("autoSwitchAccount").or_insert(serde_json::json!(false))'));
check("安全默认", "前端首页初始 safety 两开关均为 false",
  has(homeTs, "let safety: Safety = { autoApprove: false, autoSwitch: false }"));
check("安全默认", "画布自动审批文案标注默认关",
  has(canvasTs, "自动审批安全工具调用（跳过人工确认，默认关）"));

// ---------- 汇总：逐类计数，任一失败非零退出 ----------
const total = passed + failures.length;
console.log(`\n模板 eval：${passed}/${total} 通过（${total ? Math.round(passed / total * 100) : 0}%）`);
if (failures.length) {
  console.error(`失败 ${failures.length} 条：`);
  for (const f of failures) console.error(`  ✗ ${f}`);
  process.exit(1);
}
console.log("全部通过。");
