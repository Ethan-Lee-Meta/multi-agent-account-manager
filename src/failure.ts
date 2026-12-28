// 失败分类标签（2026-12-29 全网学习第一批：MAST 失败分类 + 错误三分类）。
// 节点/派发失败统一打分类，决定是否可自动重试：确定性拒绝不自动重试同
// 通道（同账号同派发方式），瞬时故障可重试，语义故障带变化重试，预算
// 耗尽与确认卡不重试、等人处理。只借形态，分类规则按本项目真实错误写。
export type FailureKind =
  | "transient" // 瞬时故障：超时/网络/限流，重试可能成功
  | "deterministic" // 确定性拒绝：Ineligible/登录失效/无账号，同通道重试必再失败
  | "semantic" // 语义故障：数量不足/JSON 不合法/无媒体/校验未过，带变化重试
  | "budget" // 预算耗尽：调整预算后才可继续
  | "confirm" // 确认卡：等人工处理，不自动重试
  | "unknown";

export type FailureClass = {
  kind: FailureKind;
  label: string; // 中文短标签，卡面/日志可见
  retrySameChannel: boolean; // 是否可自动重试同一账号同一通道
  advice: string; // 下一步建议（文字，不用假百分比）
};

const TABLE: Record<FailureKind, Omit<FailureClass, "kind">> = {
  transient: { label: "瞬时故障", retrySameChannel: true,
    advice: "可重试；连续失败再换账号" },
  deterministic: { label: "确定性拒绝", retrySameChannel: false,
    advice: "同账号重试必再被拒，请换账号或先处理账号状态" },
  semantic: { label: "语义故障", retrySameChannel: true,
    advice: "产出不合格，带缺失点名重试/补发" },
  budget: { label: "预算耗尽", retrySameChannel: false,
    advice: "调整预算上限后重新派发" },
  confirm: { label: "确认卡", retrySameChannel: false,
    advice: "需人工确认处理后重试，不自动重试" },
  unknown: { label: "未分类失败", retrySameChannel: true,
    advice: "可重试；反复失败请看原始错误" },
};

export function classifyFailure(raw: string): FailureClass {
  const msg = String(raw ?? "");
  const kind: FailureKind =
    /预算.*(熔断|耗尽|不足|上限)|硬预算|budget/i.test(msg) ? "budget"
    : /等待授权确认|交互确认卡|审批门|派发闸口|高风险被.*拦截|低置信升级/.test(msg)
      ? "confirm"
    : /ineligible|不符合资格|无资格|needs_auth|登录已失效|未指派账号|账号池为空/i
        .test(msg) ? "deterministic"
    : /media_incomplete|media_missing|structured_invalid|结构化校验|数量不足|未生成真实|JSON|不合法|未通过校验|未通过决策|Rubric|Verifier|Grounding|classify|注入防护|information-flow|PII/i
        .test(msg) ? "semantic"
    : /run_timeout|idle_timeout|超时|timeout|network|网络|连接|429|rate.?limit|限流|503|502|temporarily/i
        .test(msg) ? "transient"
    : "unknown";
  return { kind, ...TABLE[kind] };
}

// 日志/trace 字段前缀：[failure:<kind>] 便于按分类检索统计。
export function failureTag(raw: string): string {
  return `[failure:${classifyFailure(raw).kind}]`;
}

// 已用时文案（秒级）：45秒 / 3分12秒 / 1小时5分。
export function formatElapsed(ms: number): string {
  const s = Math.max(0, Math.floor(ms / 1000));
  if (s < 60) return `${s}秒`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}分${String(s % 60).padStart(2, "0")}秒`;
  return `${Math.floor(m / 60)}小时${m % 60}分`;
}

// 不可逆动作判定（审批卡标注用）：发布/发送/删除等批准后无法撤回。
export function isIrreversibleAction(text: string): boolean {
  return /发布|发送|群发|删除|下架|付款|支付|转账|publish|send|delete/i
    .test(String(text ?? ""));
}
