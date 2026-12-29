// AgentOS「总控」首页（阶段 0：首页 A + 研究报告闭环）。
// 左侧导航 + 总控/Hub/审批/运行记录/设置子视图；项目/目标/技能模式/知识库
// 项目/目标/技能/知识库/自动化为 agentos 独立视图，账号→chats（经 agentos-nav 事件通知 main.ts）。
import { invoke } from "@tauri-apps/api/core";
import { budgetNoteFor, dispatchGoal, isProtocolIneligible } from "./agentos";
import { openFlowCanvasGoal, renderFlowCanvas } from "./flowcanvas";
import { classifyFailure, formatElapsed, isIrreversibleAction } from "./failure";

type HomeGoal = {
  id: string; title: string; status: string; template?: string;
  budgetLimit: number; budgetSpent: number; createdAtMs: number;
};
type PendingApproval = { goalId: string; goalTitle: string; nodeId: string;
  title: string; template?: string; content?: string; mediaUrls?: string[] };
type RunningNode = { goalId: string; goalTitle: string; nodeId: string; title: string; status: string };
type Safety = { autoApprove: boolean; autoSwitch: boolean };
type GovPolicy = { nodeTimeoutSecs: number; maxRetriesCap: number;
  quotaThresholdPercent: number; cooldownMinutes: number;
  fallbackOrder: string[]; streamBlockEnabled: boolean;
  streamKeywords: string[]; advisorEnabled: boolean };
type WatchdogHit = { goalTitle: string; title: string; note: string };
type HomeOverview = {
  goals: HomeGoal[]; runningGoals: number;
  pendingApprovals: PendingApproval[]; runningNodes: RunningNode[];
  safety: Safety;
};
type Account = { providerId: string; uuid: string; alias: string; authState: string };
type GoalNode = { id: string; title: string; kind: string; status: string; output?: string };
type Acceptance = { goalId: string; template?: string;
  rows: { criterion: string; evidence: string; status: string }[] };
type SnapMsg = { role: string; content: string; status: string; createdAtMs: number;
  error?: string | null;
  media?: { kind: string; url: string; localPath?: string | null }[] };
type Snap = {
  accounts?: Account[];
  cueDirectChats?: { providerId?: string; accountUuid: string; messages: SnapMsg[] }[];
};

type View = "home" | "hub" | "approvals" | "runs" | "settings";

let view: View = "home";
let homeMode: "control" | "canvas" | "list" = "control"; // v5 C：首页一句话总控优先，画布为项目内视图，旧总控降列表二级
let overview: HomeOverview | null = null;
let accounts: Account[] = [];
let poolNotes = new Map<string, string>(); // provider|uuid -> pool note（Ineligible 标记）
let safety: Safety = { autoApprove: false, autoSwitch: false };
let gov: GovPolicy | null = null;
let watchdogHits: WatchdogHit[] = [];
let loadError = ""; // 读操作降级标注（不静默吞）
let actionError = "";
let notice = "";
let refreshing = false;

// 总控表单状态（模块级保存，局部 paint 不丢）
let topic = "";
let mode = "parallel"; // parallel=并行调研 / peer / review
let budget = "20";
let accountKey = ""; // `${providerId}|${uuid}`
let subtopicsText = "";
let subtopicsSource: "" | "commander" | "default" = "";
let planning = false;
let planningSecs = 0;
let creating = false;
let dispatchingGoalId = "";
// v5 C 一句话总控 + 命令面板状态
let oneLine = "";
let oneLineTpl: "auto" | "commerce_video" | "research" = "auto";
let oneLineBusy = false;
let cmdOpen = false;
let cmdQuery = "";
let cmdIndex = 0;
let imeComposing = false;
let pendingPlan: { goal: HomeGoal; nodes: GoalNode[]; approvalNodeId: string; dispatched: boolean; dispatchAccount?: string } | null = null;

// Goal 详情展开
let expandedGoalId = "";
let detailNodes: GoalNode[] = [];
let detailAcceptance: Acceptance | null = null;
let detailError = "";
let detailReport = "";
let detailLoading = false;

function esc(s: string): string {
  return String(s ?? "").replace(/[&<>"]/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]!));
}

const STATUS_LABEL: Record<string, string> = {
  running: "运行中", active: "进行中", pending: "待处理", draft: "草稿",
  done: "已完成", completed: "已完成", failed: "失败", paused: "已暂停",
  awaiting_approval: "待审批", pending_approval: "待审批",
  approved: "已批准", rejected: "已否决", cancelled: "已取消", canceled: "已取消",
  blocked: "已阻塞", ready: "就绪", skipped: "已跳过", planned: "已计划",
  pass: "通过", fail: "未通过", unverified: "未验证", compensated: "已补偿",
};
function statusLabel(s: string): string { return STATUS_LABEL[s] ?? s; }
function authLabel(s: string): string {
  return s === "authenticated" ? "在线" : s === "logged_out" ? "未登录" : "状态未知";
}
function templateLabel(t?: string): string {
  return t === "commerce_video" ? "带货视频"
    : t === "research" ? "研究报告" : t ? t : "目标";
}
function isTerminal(status: string): boolean {
  return ["done", "completed", "failed", "cancelled", "canceled", "rejected"].includes(status);
}

function selectedAccount(): Account | null {
  return accounts.find((a) => `${a.providerId}|${a.uuid}` === accountKey) ?? null;
}
function subtopicLines(): string[] {
  return subtopicsText.split("\n").map((l) => l.trim()).filter(Boolean);
}
function estimateCalls(): { sub: number; total: number; assumed: boolean } {
  const n = subtopicLines().length;
  const sub = n > 0 ? n : 5;
  // 子题 + 评审 + 报告 + 验收
  return { sub, total: sub + 3, assumed: n === 0 };
}

function paint(): void {
  const el = document.getElementById("home-panel");
  if (!el) return;
  const ae = document.activeElement as HTMLInputElement | HTMLTextAreaElement | null;
  const focus = ae && el.contains(ae) && ae.id
    ? { id: ae.id, start: ae.selectionStart, end: ae.selectionEnd }
    : null;
  el.innerHTML = panelHtml();
  if (focus) {
    const next = document.getElementById(focus.id) as HTMLInputElement | HTMLTextAreaElement | null;
    if (next) {
      next.focus();
      try { next.setSelectionRange(focus.start, focus.end); } catch { /* select 等无选区 */ }
    }
  }
}

async function refresh(): Promise<void> {
  if (refreshing) return;
  refreshing = true;
  const errors: string[] = [];
  try {
    const [ov, snap, pool] = await Promise.allSettled([
      invoke<HomeOverview>("agentos_home_overview"),
      invoke<Snap>("get_manager_state"),
      invoke<{ providerId: string; accountUuid: string; note: string }[]>(
        "agentos_pool_list"),
    ]);
    if (pool.status === "fulfilled") {
      poolNotes = new Map(pool.value.map((a) =>
        [`${a.providerId}|${a.accountUuid}`, a.note ?? ""]));
    }
    if (ov.status === "fulfilled") {
      overview = ov.value;
      const nowMs = Date.now();
      const live = new Set(ov.value.runningNodes.map((n) => n.nodeId));
      for (const id of live) if (!hubRunningSince.has(id)) hubRunningSince.set(id, nowMs);
      for (const id of [...hubRunningSince.keys()]) if (!live.has(id)) hubRunningSince.delete(id);
      if (ov.value.safety) safety = ov.value.safety;
    } else {
      errors.push(`总览加载失败（agentos_home_overview）：${String(ov.reason)}`);
    }
    if (snap.status === "fulfilled") {
      accounts = snap.value.accounts ?? [];
      const cur = selectedAccount();
      if ((!cur || isProtocolIneligible(cur.providerId,
          poolNotes.get(accountKey) ?? "")) && accounts.length) {
        // 默认选可用账号：排除已知协议派发 Ineligible（如小豆），
        // 不再默认第一个在线账号撞资格失败（v11 实测）。
        const first = accounts.find((a) => a.authState === "authenticated"
          && !isProtocolIneligible(a.providerId,
            poolNotes.get(`${a.providerId}|${a.uuid}`) ?? ""))
          ?? accounts.find((a) => a.authState === "authenticated")
          ?? accounts[0];
        accountKey = `${first.providerId}|${first.uuid}`;
      }
    } else {
      errors.push(`账号列表加载失败（get_manager_state）：${String(snap.reason)}`);
    }
    // 阶段4 Watchdog：超时节点标记待处理并通知（不自动重试）
    const wd = await invoke<WatchdogHit[]>("agentos_gov_watchdog_scan").catch(() => []);
    if (wd.length) {
      watchdogHits = wd;
      void invoke("agentos_notify_failure", {
        title: "AgentOS Watchdog：节点超时待处理",
        detail: wd.map((h) => `${h.goalTitle}「${h.title}」${h.note}`).join("；"),
      }).catch(() => {});
    }
    // 计划卡节点实时同步：派发中/已派发时拉最新节点与目标状态，
    // 避免卡片停在创建快照（节点已 running 仍显示待处理、标题仍待确认）
    if (pendingPlan) {
      const plan = pendingPlan;
      const [nodes, goals] = await Promise.allSettled([
        invoke<GoalNode[]>("agentos_list_nodes", { goalId: plan.goal.id }),
        invoke<HomeGoal[]>("agentos_list_goals"),
      ]);
      if (nodes.status === "fulfilled" && pendingPlan === plan) plan.nodes = nodes.value;
      if (goals.status === "fulfilled" && pendingPlan === plan) {
        const g = goals.value.find((x) => x.id === plan.goal.id);
        if (g) plan.goal = g;
      }
    }
    loadError = errors.join("；");
  } finally {
    refreshing = false;
    paint();
  }
}

const hubRunningSince = new Map<string, number>();
setInterval(() => {
  for (const el of document.querySelectorAll<HTMLElement>("[data-home-elapsed]")) {
    const since = hubRunningSince.get(el.dataset.homeElapsed ?? "");
    if (since) el.textContent = `已用时 ${formatElapsed(Date.now() - since)}`;
  }
}, 1000);

// 运行中有节点/派发时定时刷新（仅首页可见时），paint 保留输入焦点
setInterval(() => {
  if (!document.getElementById("home-panel")) return;
  if (dispatchingGoalId || (overview?.runningNodes.length ?? 0) > 0
    || (overview?.pendingApprovals.length ?? 0) > 0
    || (pendingPlan && !pendingPlan.dispatched) || expandedGoalId) {
    void refresh();
  }
}, 3000);

export function renderHomeTab(): string {
  void refresh();
  return `<div id="home-panel">${panelHtml()}</div>`;
}

// ---- 常驻左侧导航（Mary 实测反馈：点击跳转后导航不能消失） ----
// main.ts 在 home/agentos/canvas/chats 各视图都渲染 renderAgentosNav(activeKey)，
// 点击经 agentos-nav 事件通知 main.ts 切 tab/独立视图（不滚动定位）。
export type AgentosNavKey =
  | "home" | "projects" | "goals" | "hub" | "accounts" | "skills"
  | "kb" | "approvals" | "runs" | "settings" | "canvas" | "automation";

const NAV_HIDDEN_KEY = "agentos-nav-hidden";
let navMore = false;
let navHidden = (() => {
  try { return localStorage.getItem(NAV_HIDDEN_KEY) === "1"; } catch { return false; }
})();
function setNavHidden(hidden: boolean): void {
  navHidden = hidden;
  try { localStorage.setItem(NAV_HIDDEN_KEY, hidden ? "1" : "0"); } catch { /* 忽略 */ }
  // 通知 main.ts 整页重渲染（导航列在 main 布局里）；home 页内再 paint 一次保焦点逻辑
  window.dispatchEvent(new CustomEvent("agentos-nav-rerender"));
}

export function renderAgentosNav(active: AgentosNavKey): string {
  if (navHidden) {
    return `<div class="agentos-nav-col is-hidden">
      <button class="agentos-nav-expand" data-agentos-nav-toggle="show" type="button"
        title="展开 AgentOS 导航" aria-label="展开 AgentOS 导航">»</button>
    </div>`;
  }
  const pending = overview?.pendingApprovals.length ?? 0;
  const running = overview?.runningNodes.length ?? 0;
  const ICONS: Record<string, string> = {
    home: "⌂", canvas: "▦", accounts: "◎", projects: "▤", goals: "☰",
    hub: "⬡", skills: "✦", kb: "▥", approvals: "✓", runs: "↺",
    automation: "◷", settings: "⚙",
  };
  const item = (label: string, key: AgentosNavKey, badge = 0) =>
    `<button class="home-nav-item ${active === key ? "active" : ""}" data-agentos-nav="${key}" type="button" title="${label}">
       <span class="nav-ico">${ICONS[key] ?? "·"}</span><span>${label}</span>${badge > 0 ? `<span class="home-badge">${badge}</span>` : ""}
     </button>`;
  // 一级只留 6 项（工作台/画布/Agent/任务/模板/设置），旧功能降二级「更多」不删
  const primary: [string, AgentosNavKey, number][] = [
    ["工作台", "home", pending], ["画布", "canvas", 0], ["Agent", "accounts", 0],
    ["任务", "goals", running], ["模板", "skills", 0], ["设置", "settings", 0],
  ];
  const secondary: [string, AgentosNavKey, number][] = [
    ["项目", "projects", 0], ["Hub", "hub", running], ["知识库", "kb", 0],
    ["审批", "approvals", pending], ["记录", "runs", 0], ["自动化", "automation", 0],
  ];
  const showSecondary = navMore || secondary.some(([, k]) => k === active);
  return `<div class="agentos-nav-col">
    <nav class="home-nav" aria-label="AgentOS 导航">
      ${primary.map(([l, k, b]) => item(l, k, b)).join("")}
      <button class="home-nav-item" data-agentos-nav-more="1" type="button" title="更多功能">
        <span class="nav-ico">···</span><span>更多</span></button>
      ${showSecondary ? secondary.map(([l, k, b]) => item(l, k, b)).join("") : ""}
      <button class="home-nav-item agentos-nav-hide" data-agentos-nav-toggle="hide" type="button"
        title="隐藏导航列（左侧留展开按钮）"><span class="nav-ico">«</span><span>收起</span></button>
    </nav>
  </div>`;
}

function bannersHtml(): string {
  return `
    ${loadError ? `<div class="home-error">数据降级：${esc(loadError)}（页面其余部分仍可用）</div>` : ""}
    ${actionError ? `<div class="home-error">${esc(actionError)}</div>` : ""}
    ${notice ? `<div class="aos-msg">${esc(notice)}</div>` : ""}`;
}

function accountBarHtml(): string {
  const online = accounts.filter((a) => a.authState === "authenticated").length;
  const pending = overview?.pendingApprovals.length ?? 0;
  return `<div class="home-head">
    <div>
      <h2 class="home-title">总控</h2>
      <div class="aos-meta">账号 ${online}/${accounts.length} 在线 · 运行中目标 ${overview?.runningGoals ?? 0} 个</div>
    </div>
    <div class="aos-row">
      ${pending > 0
        ? `<button class="aos-btn" data-home-nav="view:approvals" type="button">待审批 <span class="home-badge">${pending}</span></button>`
        : `<span class="aos-badge">无待审批</span>`}
      <button class="aos-btn" id="home-cmd-open" type="button" title="命令面板（Ctrl+K）">命令面板 Ctrl+K</button>
      <button class="aos-btn" id="home-refresh" type="button">刷新</button>
    </div>
  </div>`;
}

function composerHtml(): string {
  const est = estimateCalls();
  const budgetNum = Number(budget) || 0;
  const accOptions = accounts.length
    ? accounts.map((a) => {
        const key = `${a.providerId}|${a.uuid}`;
        return `<option value="${esc(key)}" ${key === accountKey ? "selected" : ""}>${esc(a.providerId)} · ${esc(a.alias || "账号")} · ${esc(a.uuid.slice(0, 8))}… · ${authLabel(a.authState)}</option>`;
      }).join("")
    : `<option value="">（无可用账号，请先到「账号」登录）</option>`;
  const research = mode === "parallel";
  return `<section class="aos-card">
    <h3>新建研究报告</h3>
    <input class="aos-input" id="home-topic" placeholder="研究主题，如：2026 年多 Agent 协作框架对比" value="${esc(topic)}" />
    <div class="home-form-grid">
      <label class="home-field"><span>模式</span>
        <select class="aos-select" id="home-mode">
          <option value="parallel" ${mode === "parallel" ? "selected" : ""}>并行调研（子题并行 + 评审 + 报告）</option>
          <option value="peer" ${mode === "peer" ? "selected" : ""}>PEER</option>
          <option value="review" ${mode === "review" ? "selected" : ""}>评审流</option>
        </select>
      </label>
      <label class="home-field"><span>派发账号</span>
        <select class="aos-select" id="home-account">${accOptions}</select>
      </label>
      <label class="home-field"><span>预算上限</span>
        <input class="aos-input" id="home-budget" type="number" min="0" step="1" value="${esc(budget)}" />
      </label>
    </div>
    ${research ? `
    <div class="aos-meta">预算预估：<span class="home-estimate">≈ ${est.total} 次</span>账号调用（子题 ${est.sub}${est.assumed ? "（暂按 5 个估算，拆子题后更新）" : ""} + 评审 1 + 报告 1 + 验收 1；指挥官拆子题另计 1 次）
      ${budgetNum > 0 && budgetNum < est.total ? `<span class="home-warn">预算上限 ${budgetNum} 低于预估 ${est.total}，可能中途熔断</span>` : ""}
    </div>
    <div class="aos-row">
      <button class="aos-btn" id="home-plan" type="button" ${planning ? "disabled" : ""}>${planning ? `指挥官拆解中…已等待 ${planningSecs} 秒（最长 180 秒）` : "指挥官拆子题"}</button>
      <span class="aos-meta">${accounts.length ? "用所选账号拆解主题，子题可再编辑" : "无账号时将填入默认角度清单（未用指挥官）"}</span>
    </div>
    <label class="home-field"><span>子题清单（每行一个，最多 12 个，可编辑）${subtopicsSource === "commander" ? " · 来自指挥官" : subtopicsSource === "default" ? " · 默认角度（未用指挥官）" : ""}</span>
      <textarea class="aos-input home-textarea" id="home-subtopics" rows="6" placeholder="先点「指挥官拆子题」，或直接手写子题，每行一个">${esc(subtopicsText)}</textarea>
    </label>
    <div class="aos-row">
      <button class="aos-btn primary" id="home-create" type="button" ${creating ? "disabled" : ""}>${creating ? "创建中…" : "确认子题并创建"}</button>
      <span class="aos-meta">创建后先出待确认计划卡，批准后才派发</span>
    </div>` : `
    <div class="aos-msg">「${mode === "peer" ? "PEER" : "评审流"}」模式暂不在总控页直接创建，请到目标页用对应模板创建。
      <button class="aos-btn" data-home-nav="tab:agentos" type="button">去目标页</button>
    </div>`}
  </section>`;
}

function pendingPlanHtml(): string {
  if (!pendingPlan) return "";
  const { goal, nodes, approvalNodeId, dispatched } = pendingPlan;
  const acc = selectedAccount();
  const dispatching = dispatchingGoalId === goal.id;
  const running = nodes.filter((n) => n.status === "running").length;
  const done = nodes.filter((n) => ["done", "completed", "skipped", "compensated"].includes(n.status)).length;
  const failed = nodes.filter((n) => n.status === "failed").length;
  const phase = dispatching ? "已批准 · 派发中" : dispatched ? "已批准 · 已派发" : "待确认计划";
  return `<section class="aos-card home-plan-card">
    <h3>${phase}：${esc(goal.title)}</h3>
    <div class="aos-meta">状态 ${esc(statusLabel(goal.status))} · 预算≈${goal.budgetSpent}/${goal.budgetLimit}（按已派发/完成节点估算） · 共 ${nodes.length} 个节点
      ${approvalNodeId ? "" : " · 未找到 approval 节点，批准时将直接派发"}</div>
    ${dispatching || dispatched ? `<div class="aos-msg">${dispatching
      ? `正在派发${pendingPlan.dispatchAccount ? `（账号 ${esc(pendingPlan.dispatchAccount)}）` : ""}：运行中节点 ${running} 个、已完成 ${done} 个${failed ? `、失败 ${failed} 个` : ""}，等待账号回复回填（每 3 秒自动刷新）。`
      : `派发流程已结束：已完成 ${done}/${nodes.length} 个节点${failed ? `，失败 ${failed} 个（见下方目标卡）` : ""}。`}</div>` : ""}
    <div class="aos-grid">
      ${nodes.map((n) => `<div class="aos-item"><span class="aos-title">${esc(n.title)}</span>
        <span class="aos-meta">${esc(n.kind)} · ${esc(statusLabel(n.status))}</span></div>`).join("")
        || `<div class="aos-empty">节点列表为空（agentos_list_nodes 无返回）</div>`}
    </div>
    ${dispatched
      ? `<div class="aos-msg">已批准并派发，节点进度见下方目标卡 / Agent Hub。</div>`
      : `<div class="aos-row">
          <button class="aos-btn primary" id="home-approve-dispatch" type="button"
            ${dispatchingGoalId ? "disabled" : ""}>${dispatchingGoalId === goal.id ? "派发中…" : "批准并开始派发"}</button>
          <span class="aos-meta">派发账号：${acc ? `${esc(acc.providerId)} · ${esc(acc.alias || acc.uuid.slice(0, 8))}` : "未选择（请先在上方选择账号）"}</span>
        </div>`}
  </section>`;
}

function goalDetailHtml(goalId: string): string {
  if (expandedGoalId !== goalId) return "";
  if (detailLoading) return `<div class="aos-meta">加载节点与验收对照中…</div>`;
  return `<div class="home-detail">
    ${detailError ? `<div class="home-error">${esc(detailError)}</div>` : ""}
    <div class="aos-grid">
      ${detailNodes.map((n) => `<div class="aos-item"><span class="aos-title">${esc(n.title)}</span>
        <span class="aos-meta">${esc(n.kind)} · ${esc(statusLabel(n.status))}${n.status === "failed"
          ? ` · 失败分类：${esc(classifyFailure(n.output ?? "").label)}（${esc(classifyFailure(n.output ?? "").advice)}）` : ""}</span>
        ${n.output ? `<details><summary class="aos-meta">产出全文</summary>
          <pre class="home-pre">${esc(n.output)}</pre></details>` : ""}</div>`).join("")
        || `<div class="aos-empty">暂无节点</div>`}
    </div>
    ${detailAcceptance ? `
    <div class="aos-meta"><strong>验收对照（${esc(templateLabel(detailAcceptance.template))}标准）</strong></div>
    <table class="home-table">
      <thead><tr><th>验收标准</th><th>证据</th><th>状态</th></tr></thead>
      <tbody>${detailAcceptance.rows.map((r) => `<tr>
        <td>${esc(r.criterion)}</td><td>${esc(r.evidence)}</td>
        <td><span class="aos-badge">${esc(statusLabel(r.status))}</span></td></tr>`).join("")
        || `<tr><td colspan="3">暂无验收行</td></tr>`}</tbody>
    </table>` : ""}
    <div class="aos-row">
      <button class="aos-btn" data-home-report="${esc(goalId)}" type="button">查看产物</button>
      <button class="aos-btn" data-home-dispatch="${esc(goalId)}" type="button"
        ${dispatchingGoalId ? "disabled" : ""}>${dispatchingGoalId === goalId ? "派发中…" : "用所选账号派发"}</button>
    </div>
    ${detailReport ? `<pre class="home-pre">${esc(detailReport)}</pre>` : ""}
  </div>`;
}

function goalsHtml(): string {
  const goals = (overview?.goals ?? []).filter((g) => !isTerminal(g.status));
  return `<section class="aos-card">
    <h3>进行中的目标</h3>
    ${goals.length ? `<div class="aos-grid">${goals.map((g) => `
      <div class="aos-item ${expandedGoalId === g.id ? "active" : ""}">
        <button class="aos-title" data-home-goal="${esc(g.id)}" type="button">${esc(g.title)}</button>
        <span class="aos-meta">${esc(templateLabel(g.template))} · ${esc(statusLabel(g.status))} · 预算≈${g.budgetSpent}/${g.budgetLimit}（估算）
          · ${new Date(g.createdAtMs).toLocaleString()}</span>
        ${goalDetailHtml(g.id)}
      </div>`).join("")}</div>`
    : `<div class="aos-empty">暂无进行中的目标。
        <ol class="home-steps"><li>在上方输入研究主题</li>
        <li>点「指挥官拆子题」生成可编辑清单</li>
        <li>确认子题并创建，批准计划后派发</li></ol>
        <button class="aos-btn primary" id="home-empty-start" type="button">开始：填写研究主题</button></div>`}
  </section>`;
}

function hubHtml(): string {
  const rows = overview?.runningNodes ?? [];
  return `<section class="aos-card"><h3>Agent Hub · 运行中的账号会话</h3>
    ${rows.length ? `<div class="aos-grid">${rows.map((n) => `
      <div class="aos-item"><span class="aos-title">${esc(n.title)}</span>
      <span class="aos-meta">目标：${esc(n.goalTitle)} · 正在执行「${esc(n.title)}」，等待账号回复 · <span class="home-elapsed" data-home-elapsed="${esc(n.nodeId)}">已用时 ${formatElapsed(Date.now() - (hubRunningSince.get(n.nodeId) ?? Date.now()))}</span></span></div>`).join("")}</div>`
    : `<div class="aos-empty">当前没有运行中的节点。派发目标后，正在执行的账号会话会出现在这里。</div>`}
  </section>`;
}

function approvalsHtml(): string {
  const rows = overview?.pendingApprovals ?? [];
  const card = (p: PendingApproval) => {
    const urls = p.mediaUrls ?? [];
    const imgs = urls.filter((u) => /\.(png|jpe?g|webp|gif|bmp)(\?|$)/i.test(u));
    const vids = urls.filter((u) => /\.(mp4|mov|webm)(\?|$)/i.test(u));
    const goalRow = (overview?.goals ?? []).find((g) => g.id === p.goalId);
    const irreversible = isIrreversibleAction(p.title);
    return `<div class="aos-item"><span class="aos-title">${esc(p.title)}</span>
      <span class="aos-meta">目标：${esc(p.goalTitle)}（${esc(templateLabel(p.template))}）</span>
      <div class="aos-meta">待确认动作：批准「${esc(p.title)}」后继续派发下游
        · ${urls.length ? `${urls.length} 件产物（图 ${imgs.length} / 视频 ${vids.length}）` : "1 件文本内容"}
        ${goalRow ? `· 目标预算已用 ≈${goalRow.budgetSpent}/${goalRow.budgetLimit} 次（估算）` : ""}</div>
      ${irreversible ? `<div class="home-error">不可逆动作：批准后将对外发布/发送，无法撤回，请确认内容无误再批准。</div>` : ""}
      <div class="aos-meta"><strong>待确认内容：</strong></div>
      <pre class="home-pre">${esc(p.content || "（上游尚无产出，确认前请先检查上游节点）")}</pre>
      ${imgs.length ? `<div class="home-approval-thumbs">${imgs.map((u) =>
        u.startsWith("cache:")
          ? `<img class="home-approval-thumb" data-cache-file="${esc(u.slice(6))}" alt="候选图" />`
          : `<img class="home-approval-thumb" src="${esc(u)}" alt="候选图" />`).join("")}</div>` : ""}
      ${vids.map((u) => u.startsWith("cache:")
        ? `<video class="home-approval-video" data-cache-file="${esc(u.slice(6))}" controls></video>`
        : `<video class="home-approval-video" src="${esc(u)}" controls></video>`).join("")}
      ${p.title.includes("选图") && !imgs.length
        ? `<div class="home-error">无候选图：上游关键帧节点尚未产出图片链接/附件，不要盲目批准；先重跑出图节点。</div>` : ""}
      <span class="aos-row">
        <button class="aos-btn primary" data-home-approve="${esc(p.nodeId)}" type="button">批准</button>
        <button class="aos-btn" data-home-reject="${esc(p.nodeId)}" type="button">否决</button>
      </span></div>`;
  };
  return `<section class="aos-card"><h3>审批 · 待确认</h3>
    ${watchdogHits.length ? `<div class="home-error">Watchdog 待处理：${watchdogHits.map((h) => esc(`${h.goalTitle}「${h.title}」${h.note}`)).join("；")}</div>` : ""}
    ${rows.length > 1 ? `<span class="aos-row">
      <button class="aos-btn primary" id="home-approve-all" type="button">全部批准（${rows.length}）</button>
      <button class="aos-btn" id="home-reject-all" type="button">全部否决</button></span>` : ""}
    ${rows.length ? `<div class="aos-grid">${rows.map(card).join("")}</div>`
    : `<div class="aos-empty">没有待审批项。目标运行到确认门（选品/剧本/选图/子题清单）时会出现在这里，并展示待确认内容。</div>`}
  </section>`;
}

function runsHtml(): string {
  const goals = overview?.goals ?? [];
  return `<section class="aos-card"><h3>运行记录</h3>
    ${goals.length ? `<table class="home-table">
      <thead><tr><th>目标</th><th>状态</th><th>预算消耗</th><th>创建时间</th></tr></thead>
      <tbody>${goals.map((g) => `<tr><td>${esc(g.title)}</td>
        <td><span class="aos-badge">${esc(statusLabel(g.status))}</span></td>
        <td>≈${g.budgetSpent}/${g.budgetLimit}（估算）</td>
        <td>${new Date(g.createdAtMs).toLocaleString()}</td></tr>`).join("")}</tbody></table>`
    : `<div class="aos-empty">暂无运行记录。</div>`}
  </section>`;
}

function settingsHtml(): string {
  return `<section class="aos-card"><h3>设置 · 安全开关</h3>
    <div class="aos-meta">默认全部关闭。开启后请确认你清楚风险，随时可关回。</div>
    <label class="home-switch-row">
      <input type="checkbox" id="home-safety-approve" ${safety.autoApprove ? "checked" : ""} />
      <span><strong>自动审批</strong>
        <span class="aos-meta">开启后计划确认节点将自动批准、不再等你确认，派发可能在你没看过计划时就开始消耗账号额度。</span></span>
    </label>
    <label class="home-switch-row">
      <input type="checkbox" id="home-safety-switch" ${safety.autoSwitch ? "checked" : ""} />
      <span><strong>自动切号</strong>
        <span class="aos-meta">开启后账号限额/失败时自动换其他账号继续，任务内容会发到你没指定的账号上。</span></span>
    </label>
    ${safety.autoApprove || safety.autoSwitch
      ? `<div class="home-error">风险提示：${[safety.autoApprove ? "自动审批" : "", safety.autoSwitch ? "自动切号" : ""].filter(Boolean).join("、")}已开启，相关确认与账号选择将不再逐次征求你的同意。</div>`
      : ""}
  </section>
  <section class="aos-card"><h3>设置 · 调度治理（阶段4）</h3>
    <div class="aos-meta">预算硬门禁与切号裁决由 Rust 执行；流式拦截、Advisor 默认关。</div>
    ${gov ? `
    <label class="home-switch-row"><span><strong>节点超时（秒）</strong>
      <span class="aos-meta">Watchdog 超时标记待处理并通知，不自动重试烧额度。</span></span>
      <input type="number" id="gov-timeout" value="${gov.nodeTimeoutSecs}" min="60" /></label>
    <label class="home-switch-row"><span><strong>重试上限封顶</strong></span>
      <input type="number" id="gov-retries" value="${gov.maxRetriesCap}" min="0" max="10" /></label>
    <label class="home-switch-row"><span><strong>配额阈值（%）</strong>
      <span class="aos-meta">账号配额占用达到此值视为不可用，路由跳过。</span></span>
      <input type="number" id="gov-quota" value="${gov.quotaThresholdPercent}" min="50" max="100" /></label>
    <label class="home-switch-row"><span><strong>失败冷却（分钟）</strong></span>
      <input type="number" id="gov-cooldown" value="${gov.cooldownMinutes}" min="0" /></label>
    <label class="home-switch-row"><span><strong>Fallback 顺序</strong>
      <span class="aos-meta">每行一个 providerId:accountUuid，靠前优先；空=按负载。</span></span>
      <textarea id="gov-fallback" rows="3">${esc(gov.fallbackOrder.join("\n"))}</textarea></label>
    <label class="home-switch-row"><span><strong>流式敏感词</strong>
      <span class="aos-meta">每行一个；默认只提示不拦截。</span></span>
      <textarea id="gov-keywords" rows="3">${esc(gov.streamKeywords.join("\n"))}</textarea></label>
    <label class="home-switch-row">
      <input type="checkbox" id="gov-stream-block" ${gov.streamBlockEnabled ? "checked" : ""} />
      <span><strong>流式规则拦截</strong>
      <span class="aos-meta">开启后命中敏感词/空输出的回复将被拦截不回填；默认关（只提示）。</span></span></label>
    <label class="home-switch-row">
      <input type="checkbox" id="gov-advisor" ${gov.advisorEnabled ? "checked" : ""} />
      <span><strong>Advisor 冷启动审查</strong>
      <span class="aos-meta">开启后研究报告在验收前加金鱼审查节点（只读报告挑引用/逻辑缺口）；默认关。</span></span></label>
    <button class="aos-btn primary" id="gov-save" type="button">保存调度治理设置</button>`
    : `<div class="aos-empty">调度治理设置加载中…</div>`}
  </section>
  <section class="aos-card"><h3>设置 · 治理与高级</h3>
    <div class="aos-meta">护栏、审计、评测、政策等高级卡片单独成页，不混在项目/目标页里。</div>
    <button class="aos-btn" data-home-nav="tab:agentos:governance" type="button">打开治理与高级</button>
  </section>`;
}


// ---- v5 C：一句话总控 + 项目卡墙 + 命令面板 ----
function inferTemplate(text: string): "commerce_video" | "research" {
  return /带货|商品|卖货|短视频|视频|出图|关键帧|种草|橱窗/.test(text)
    ? "commerce_video" : "research";
}
function oneLineHtml(): string {
  const acc = selectedAccount();
  const inferred = oneLineTpl === "auto" && oneLine.trim()
    ? inferTemplate(oneLine) : null;
  return `<section class="aos-card home-oneline">
    <h3>一句话总控</h3>
    <div class="aos-meta">一句话说目标，选模板（或自动判断）后创建并走既有派发路径；确认门仍会停下等你批准，未知参数标待确认、不编造。</div>
    <div class="home-oneline-row">
      <input class="aos-input home-oneline-input" id="home-oneline"
        placeholder="如：给新款保温杯做一条带货视频 / 研究 2026 年多 Agent 协作框架"
        value="${esc(oneLine)}" />
      <select class="aos-select home-oneline-tpl" id="home-oneline-tpl" title="模板">
        <option value="auto" ${oneLineTpl === "auto" ? "selected" : ""}>自动判断${inferred ? `（${templateLabel(inferred)}）` : ""}</option>
        <option value="commerce_video" ${oneLineTpl === "commerce_video" ? "selected" : ""}>带货视频 · 5 步</option>
        <option value="research" ${oneLineTpl === "research" ? "selected" : ""}>研究报告 · 4 步</option>
      </select>
      <button class="aos-btn primary" id="home-oneline-go" type="button"
        ${oneLineBusy || dispatchingGoalId ? "disabled" : ""}>${oneLineBusy ? "创建派发中…" : "创建并派发"}</button>
    </div>
    <div class="aos-row">
      <label class="aos-meta">派发账号
        <select class="aos-select" id="home-account">${accounts.map((a) => {
          const key = `${a.providerId}|${a.uuid}`;
          const bad = isProtocolIneligible(a.providerId, poolNotes.get(key) ?? "");
          return `<option value="${esc(key)}" ${key === accountKey ? "selected" : ""} ${bad ? "disabled" : ""}>${esc(a.providerId)} · ${esc(a.alias || "账号")} · ${authLabel(a.authState)}${bad ? " · 已知不符合资格（协议派发排除）" : ""}</option>`;
        }).join("")}</select></label>
      <label class="aos-meta">预算上限（次，估算）
        <input class="aos-input" id="home-budget" type="number" min="1" step="1"
          value="${esc(budget)}" style="width:72px" /></label>
      ${acc && isProtocolIneligible(acc.providerId, poolNotes.get(accountKey) ?? "")
        ? `<span class="home-warn">所选账号已知不符合资格，已排除协议派发，请换账号</span>` : ""}
      <button class="aos-btn" data-home-mode="canvas" type="button">模板画廊 / 画布</button>
      <button class="aos-btn" data-home-nav="view:approvals" type="button">查看待确认${(overview?.pendingApprovals.length ?? 0) ? `（${overview!.pendingApprovals.length}）` : ""}</button>
      <button class="aos-btn" data-home-nav="tab:chats" type="button">账号</button>
      <button class="aos-btn" data-home-mode="list" type="button">旧总控列表</button>
    </div>
  </section>`;
}

function projectWallHtml(): string {
  const goals = [...(overview?.goals ?? [])].sort((a, b) =>
    Number(isTerminal(a.status)) - Number(isTerminal(b.status))
    || b.createdAtMs - a.createdAtMs);
  if (!goals.length) {
    return `<section class="aos-card"><h3>项目卡墙</h3>
      <div class="aos-empty">暂无项目。在上方一句话创建，或到画布选模板一键铺开。</div></section>`;
  }
  const card = (g: HomeGoal) => {
    const pending = (overview?.pendingApprovals ?? []).filter((x) => x.goalId === g.id);
    const running = (overview?.runningNodes ?? []).filter((x) => x.goalId === g.id);
    const budgetPct = g.budgetLimit > 0
      ? Math.min(100, Math.round((g.budgetSpent / g.budgetLimit) * 100)) : 0;
    const recent = running.length ? `正在执行「${running[0].title}」`
      : pending.length ? `待确认「${pending[0].title}」`
      : `创建于 ${new Date(g.createdAtMs).toLocaleString()}`;
    return `<button class="home-project-card" data-home-project="${esc(g.id)}" type="button"
      title="点击进画布查看此项目">
      <span class="home-project-head"><strong>${esc(g.title)}</strong>
        <span class="aos-badge">${esc(statusLabel(g.status))}</span></span>
      <span class="aos-meta">${esc(templateLabel(g.template))} · 待确认 ${pending.length} · 运行中节点 ${running.length}</span>
      <span class="aos-meta">最近活动：${esc(recent)}</span>
      <span class="aos-meta">预算用量 ≈${g.budgetSpent}/${g.budgetLimit} 次（估算，非完成进度）${g.budgetLimit > 0 && g.budgetSpent >= g.budgetLimit && !isTerminal(g.status)
        ? ` · <span class="home-warn">预算已耗尽，目标未完成（不标 100%），调高预算后进画布续跑</span>`
        : g.budgetLimit > 0 && g.budgetSpent / g.budgetLimit >= 0.8 && !isTerminal(g.status)
          ? ` · <span class="home-warn">预算预警：已用 ≥80%</span>` : ""}</span>
      ${budgetNoteFor(g.id) ? `<span class="aos-meta">${esc(budgetNoteFor(g.id))}</span>` : ""}
      <span class="home-budget-bar"><i style="width:${budgetPct}%"></i></span>
    </button>`;
  };
  return `<section class="aos-card"><h3>项目卡墙</h3>
    <div class="aos-meta">点击卡片进画布（项目内视图）；状态/待确认/运行节点为实时总览数据。</div>
    <div class="home-project-grid">${goals.slice(0, 24).map(card).join("")}</div>
  </section>`;
}

type CmdAction = { id: string; label: string; hint: string; keywords: string; run: () => void };
function goNav(tab: string, panelView?: string): void {
  window.dispatchEvent(new CustomEvent("agentos-nav",
    { detail: { tab, panelView, key: panelView } }));
}
function focusOneLine(tpl?: typeof oneLineTpl): void {
  view = "home"; homeMode = "control";
  if (tpl) oneLineTpl = tpl;
  goNav("home"); paint();
  requestAnimationFrame(() =>
    document.getElementById("home-oneline")?.focus());
}
function cmdActions(): CmdAction[] {
  const pending = overview?.pendingApprovals.length ?? 0;
  return [
    { id: "new-commerce", label: "新建带货视频", hint: "一句话总控 · 带货模板",
      keywords: "带货 视频 商品 commerce", run: () => focusOneLine("commerce_video") },
    { id: "new-research", label: "新建研究报告", hint: "一句话总控 · 研究模板",
      keywords: "研究 报告 research", run: () => focusOneLine("research") },
    { id: "approvals", label: `查看待确认${pending ? `（${pending}）` : ""}`,
      hint: "审批队列", keywords: "待确认 审批 approval",
      run: () => { view = "approvals"; goNav("home"); paint(); void refresh(); } },
    { id: "canvas", label: "进入画布", hint: "项目内视图 · 模板画廊",
      keywords: "画布 模板 canvas", run: () => { view = "home"; homeMode = "canvas"; goNav("home"); paint(); void refresh(); } },
    { id: "control", label: "回一句话总控", hint: "首页", keywords: "总控 首页 control",
      run: () => focusOneLine() },
    { id: "list", label: "旧总控列表", hint: "二级视图 · 不删功能", keywords: "列表 旧总控 list",
      run: () => { view = "home"; homeMode = "list"; goNav("home"); paint(); void refresh(); } },
    { id: "accounts", label: "账号", hint: "登录与账号会话", keywords: "账号 登录 accounts",
      run: () => goNav("chats") },
    { id: "projects", label: "项目", hint: "项目页", keywords: "项目 projects",
      run: () => goNav("agentos", "projects") },
    { id: "goals", label: "任务 / 目标", hint: "目标页", keywords: "任务 目标 goals",
      run: () => goNav("agentos", "goals") },
    { id: "templates", label: "模板 / 技能", hint: "技能页", keywords: "模板 技能 skills",
      run: () => goNav("agentos", "skills") },
    { id: "runs", label: "运行记录", hint: "记录页", keywords: "记录 运行 runs",
      run: () => { view = "runs"; goNav("home"); paint(); void refresh(); } },
    { id: "settings", label: "设置（安全开关）", hint: "自动批准/自动换账号默认关",
      keywords: "设置 安全 settings",
      run: () => { view = "settings"; goNav("home"); paint(); void loadSafety(); } },
    { id: "refresh", label: "刷新总览", hint: "重新拉取项目/待确认/运行节点",
      keywords: "刷新 refresh", run: () => { void refresh(); } },
  ];
}
function filteredCmdActions(): CmdAction[] {
  const q = cmdQuery.trim().toLowerCase();
  const all = cmdActions();
  return q ? all.filter((a) =>
    `${a.label} ${a.hint} ${a.keywords}`.toLowerCase().includes(q)) : all;
}
function cmdPaletteHtml(): string {
  if (!cmdOpen) return "";
  const acts = filteredCmdActions();
  if (cmdIndex >= acts.length) cmdIndex = Math.max(0, acts.length - 1);
  return `<div class="home-cmd-backdrop" data-home-cmd-backdrop="1">
    <div class="home-cmd" role="dialog" aria-label="命令面板">
      <input class="aos-input home-cmd-input" id="home-cmd-input"
        placeholder="输入动作，如：带货 / 待确认 / 画布" value="${esc(cmdQuery)}" />
      <div class="home-cmd-list">
        ${acts.length ? acts.map((a, i) => `
          <button class="home-cmd-item ${i === cmdIndex ? "active" : ""}"
            data-home-cmd="${esc(a.id)}" type="button">
            <strong>${esc(a.label)}</strong><span class="aos-meta">${esc(a.hint)}</span>
          </button>`).join("")
        : `<div class="aos-empty">没有匹配的动作</div>`}
      </div>
      <div class="aos-meta">↑↓ 选择 · Enter 执行 · Esc 关闭 · Ctrl+K 打开/关闭（中文输入法组合中不触发）</div>
    </div>
  </div>`;
}
function openCmd(): void {
  cmdOpen = true; cmdQuery = ""; cmdIndex = 0; paint();
  requestAnimationFrame(() =>
    document.getElementById("home-cmd-input")?.focus());
}
function closeCmd(): void { cmdOpen = false; paint(); }
function runCmd(id: string): void {
  const act = cmdActions().find((a) => a.id === id);
  cmdOpen = false;
  if (act) act.run(); else paint();
}

async function createOneLine(): Promise<void> {
  actionError = ""; notice = "";
  const text = oneLine.trim();
  if (!text) { actionError = "先用一句话写清目标"; paint(); return; }
  const acc = selectedAccount();
  if (!acc) { actionError = "无可用派发账号，请先到「账号」登录"; paint(); return; }
  if (isProtocolIneligible(acc.providerId, poolNotes.get(accountKey) ?? "")) {
    actionError = "所选账号已知协议派发不符合资格，已排除；请在上方换一个可用账号";
    paint(); return;
  }
  const tpl = oneLineTpl === "auto" ? inferTemplate(text) : oneLineTpl;
  oneLineBusy = true; paint();
  try {
    const input = tpl === "commerce_video"
      ? [`商品/目标：${text}`, "价格：待确认", "主卖点：待确认",
         "规格/目标人群/合规红线：待确认（未填参数下游不得编造）"].join("\n")
      : text;
    const created = await invoke<HomeGoal>("agentos_pattern_create_goal", {
      key: tpl,
      title: tpl === "commerce_video" ? `带货视频-${text.slice(0, 40)}` : text.slice(0, 80),
      input, budgetLimit: Number(budget) || 20,
    });
    notice = `已按「${templateLabel(tpl)}」创建目标，正在走既有派发路径（确认门会停下等批准）。`;
    dispatchingGoalId = created.id;
    oneLineBusy = false; paint();
    void refresh();
    await dispatchGoal(created.id, acc.providerId, acc.uuid);
    notice = "派发流程已结束（或已停在确认门），见项目卡墙待确认/状态，或点卡片进画布。";
  } catch (e) {
    fail(e);
  } finally {
    oneLineBusy = false;
    dispatchingGoalId = "";
    await refresh();
    paint();
  }
}

function panelHtml(): string {
  const toggle = `<div class="fc-viewtoggle">
      <button class="${homeMode === "control" ? "active" : ""}" data-home-mode="control" type="button">总控</button>
      <button class="${homeMode === "canvas" ? "active" : ""}" data-home-mode="canvas" type="button">画布</button>
      <button class="${homeMode === "list" ? "active" : ""}" data-home-mode="list" type="button">列表</button>
    </div>`;
  const body = view === "hub" ? hubHtml()
    : view === "approvals" ? approvalsHtml()
    : view === "runs" ? runsHtml()
    : view === "settings" ? settingsHtml()
    : homeMode === "canvas" ? `${toggle}${renderFlowCanvas()}`
    : homeMode === "list"
      ? `${toggle}${composerHtml()}${pendingPlanHtml()}${goalsHtml()}`
      : `${toggle}${oneLineHtml()}${pendingPlanHtml()}${projectWallHtml()}`;
  return `<div class="home-wrap">
    <main class="home-main">
      ${accountBarHtml()}
      ${bannersHtml()}
      ${body}
      ${cmdPaletteHtml()}
    </main>
  </div>`;
}

// ---- 动作 ----

function fail(e: unknown): void {
  actionError = String(e);
  paint();
}

function defaultAngles(t: string): string[] {
  return [
    `${t}：背景与现状`,
    `${t}：核心问题与关键概念`,
    `${t}：主要观点与证据`,
    `${t}：数据与案例`,
    `${t}：风险、争议与局限`,
    `${t}：趋势与展望`,
  ];
}

async function waitReply(providerId: string, uuid: string, sinceMs: number): Promise<string> {
  const started = Date.now();
  for (;;) {
    await new Promise((r) => setTimeout(r, 3000));
    const snap = await invoke<Snap>("get_manager_state").catch(() => null);
    const chat = snap?.cueDirectChats?.find((c) =>
      c.accountUuid === uuid
      && ((c.providerId ?? "") === providerId || !c.providerId));
    const since = chat?.messages.filter(
      (m) => m.role === "assistant" && m.createdAtMs >= sinceMs) ?? [];
    const failed = since.filter((m) => ["error", "needs_auth"].includes(m.status)).pop();
    if (failed) {
      throw new Error(`指挥官账号派发失败：${failed.error || failed.content || failed.status}。可重试，或直接手写子题`);
    }
    if (since.some((m) => m.status === "waiting_approval")) {
      throw new Error("指挥官账号等待授权确认（waiting_approval），请到该账号会话处理后重试");
    }
    const msg = since.filter((m) =>
      m.content.trim() || (m.media?.length ?? 0) > 0).pop();
    if (msg && !["streaming", "pending", "sending", "queued"].includes(msg.status)) {
      const mediaUrls: string[] = [];
      for (const m of since) {
        for (const a of m.media ?? []) {
          const ref = a.url?.trim()
            ? a.url.trim()
            : a.localPath?.trim() ? `cache:${a.localPath.trim()}` : "";
          if (ref && !mediaUrls.includes(ref)) mediaUrls.push(ref);
        }
      }
      return mediaUrls.length
        ? `${msg.content}\n【媒体附件】\n${mediaUrls.join("\n")}` : msg.content;
    }
    planningSecs = Math.floor((Date.now() - started) / 1000);
    paint();
    if (planningSecs >= 180) {
      throw new Error("等待指挥官账号回复超时（180 秒），账号可能未真正派发或协议无响应。可重试，或直接手写子题");
    }
  }
}

async function planWithCommander(): Promise<void> {
  actionError = ""; notice = "";
  const t = topic.trim();
  if (!t) { actionError = "先输入研究主题"; paint(); return; }
  const acc = selectedAccount();
  if (!acc) {
    subtopicsText = defaultAngles(t).join("\n");
    subtopicsSource = "default";
    notice = "无可用账号，已填入默认角度清单（未用指挥官拆解），可直接编辑后创建。";
    paint();
    return;
  }
  planning = true; planningSecs = 0; paint();
  try {
    const prompt = await invoke<string>("agentos_plan_prompt", { title: t, input: t });
    const since = Date.now();
    await invoke("send_direct_message",
      { providerId: acc.providerId, uuid: acc.uuid, content: prompt, attachments: undefined });
    const reply = await waitReply(acc.providerId, acc.uuid, since);
    const subs = await invoke<string[]>("agentos_plan_parse", { text: reply });
    if (subs.length) {
      subtopicsText = subs.join("\n");
      subtopicsSource = "commander";
      notice = `指挥官已拆出 ${subs.length} 个子题，可编辑后确认创建。`;
    } else {
      subtopicsText = defaultAngles(t).join("\n");
      subtopicsSource = "default";
      notice = "指挥官回复未能解析出子题，已填入默认角度清单（未用指挥官结果），可编辑后创建。";
    }
  } catch (e) {
    fail(e);
  } finally {
    planning = false;
    paint();
  }
}

async function createResearch(): Promise<void> {
  actionError = ""; notice = "";
  const t = topic.trim();
  const subs = subtopicLines();
  if (!t) { actionError = "先输入研究主题"; paint(); return; }
  if (!subs.length) { actionError = "子题清单为空：先拆子题或手写，每行一个"; paint(); return; }
  creating = true; paint();
  try {
    const goal = await invoke<HomeGoal>("agentos_research_create", {
      title: t, topic: t, subtopics: subs, budgetLimit: Number(budget) || 0,
    });
    let nodes: GoalNode[] = [];
    try {
      nodes = await invoke<GoalNode[]>("agentos_list_nodes", { goalId: goal.id });
    } catch (e) {
      actionError = `目标已创建，但节点列表加载失败：${String(e)}`;
    }
    const approval = nodes.find((n) =>
      n.kind.includes("approval") || n.status.includes("approval") ||
      n.title.includes("确认") || n.title.includes("批准"));
    pendingPlan = { goal, nodes, approvalNodeId: approval?.id ?? "", dispatched: false };
    notice = "已创建研究报告目标，请确认下方计划后批准派发。";
    await refresh();
  } catch (e) {
    fail(e);
  } finally {
    creating = false;
    paint();
  }
}

async function approveAndDispatch(): Promise<void> {
  if (!pendingPlan) return;
  actionError = ""; notice = "";
  const acc = selectedAccount();
  if (!acc) { actionError = "请先选择派发账号再批准派发"; paint(); return; }
  const { goal, approvalNodeId } = pendingPlan;
  pendingPlan.dispatchAccount = `${acc.providerId} · ${acc.alias || acc.uuid.slice(0, 8)}`;
  dispatchingGoalId = goal.id;
  // 乐观更新：批准后计划卡立即显示已批准/节点完成，不等下一轮刷新
  if (approvalNodeId) {
    const node = pendingPlan.nodes.find((n) => n.id === approvalNodeId);
    if (node) node.status = "done";
    if (overview) {
      overview.pendingApprovals = overview.pendingApprovals
        .filter((x) => x.nodeId !== approvalNodeId);
    }
  }
  paint();
  void refresh(); // 立即拉一次节点状态，计划卡马上显示运行中节点
  try {
    if (approvalNodeId) {
      await invoke("agentos_approve_node", { nodeId: approvalNodeId, approved: true });
    } else {
      notice = "未找到 approval 节点，已跳过批准直接派发。";
    }
    await dispatchGoal(goal.id, acc.providerId, acc.uuid);
    if (pendingPlan?.goal.id === goal.id) pendingPlan.dispatched = true;
    await saveArtifactToProject(goal.id);
    notice = `${notice ? notice + " " : ""}派发流程已结束，请在目标卡查看节点状态与验收对照。`;
  } catch (e) {
    fail(e);
  } finally {
    dispatchingGoalId = "";
    await refresh();
    if (expandedGoalId === goal.id) await loadDetail(goal.id);
    paint();
  }
}

// 阶段 2：研究报告产物自动进项目（按目标标题找/建项目，幂等更新留版本）
async function saveArtifactToProject(goalId: string): Promise<void> {
  try {
    const r = await invoke<{ note: string }>("agentos_project_artifact_save",
      { boardId: "", goalId });
    notice = `${notice ? notice + " " : ""}${r.note}，可在「项目」查看。`;
  } catch (e) {
    actionError = `产物进项目失败（报告本身不受影响，可到项目页手动保存）：${String(e)}`;
  }
}

async function dispatchExisting(goalId: string): Promise<void> {
  actionError = ""; notice = "";
  const acc = selectedAccount();
  if (!acc) { actionError = "请先在上方选择派发账号"; paint(); return; }
  dispatchingGoalId = goalId; paint();
  try {
    await dispatchGoal(goalId, acc.providerId, acc.uuid);
    notice = "派发流程已结束，请查看节点状态与验收对照。";
    await saveArtifactToProject(goalId);
  } catch (e) {
    fail(e);
  } finally {
    dispatchingGoalId = "";
    await refresh();
    if (expandedGoalId === goalId) await loadDetail(goalId);
    paint();
  }
}

async function loadDetail(goalId: string): Promise<void> {
  detailLoading = true; detailError = ""; paint();
  const errors: string[] = [];
  const [nodes, acc] = await Promise.allSettled([
    invoke<GoalNode[]>("agentos_list_nodes", { goalId }),
    invoke<Acceptance>("agentos_research_acceptance", { goalId }),
  ]);
  detailNodes = nodes.status === "fulfilled" ? nodes.value : [];
  if (nodes.status === "rejected") errors.push(`节点加载失败：${String(nodes.reason)}`);
  detailAcceptance = acc.status === "fulfilled" ? acc.value : null;
  if (acc.status === "rejected") errors.push(`验收对照加载失败：${String(acc.reason)}`);
  detailError = errors.join("；");
  detailLoading = false;
  paint();
}

async function decideApproval(nodeId: string, approved: boolean): Promise<void> {
  actionError = ""; notice = "";
  // 乐观更新：点击后立即从待审批移除，不等刷新轮次
  if (overview) {
    overview.pendingApprovals = overview.pendingApprovals
      .filter((x) => x.nodeId !== nodeId);
  }
  if (pendingPlan) {
    const node = pendingPlan.nodes.find((n) => n.id === nodeId);
    if (node) node.status = approved ? "done" : "failed";
  }
  paint();
  try {
    await invoke("agentos_approve_node", { nodeId, approved });
    notice = approved ? "已批准，可到总控目标卡派发。" : "已否决。";
    await refresh();
  } catch (e) {
    fail(e);
  }
  paint();
}

async function saveSafety(next: Safety): Promise<void> {
  actionError = ""; notice = "";
  const prev = safety;
  safety = next; paint();
  try {
    await invoke("agentos_safety_set", { autoApprove: next.autoApprove, autoSwitch: next.autoSwitch });
    notice = "安全开关已保存。";
  } catch (e) {
    safety = prev;
    fail(new Error(`安全开关保存失败，已恢复原值：${String(e)}`));
    return;
  }
  paint();
}

async function loadSafety(): Promise<void> {
  try {
    safety = await invoke<Safety>("agentos_safety_get");
    gov = await invoke<GovPolicy>("agentos_gov_policy_get");
  } catch (e) {
    loadError = `安全开关读取失败（agentos_safety_get），下方显示总览中的值，可能不准：${String(e)}`;
  }
  paint();
}

// ---- 事件委托（document 级，只响应首页内元素） ----

document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  // 常驻导航（在 home-panel 之外也存在，须先于 home-panel 守卫处理）
  if (t.closest("[data-agentos-nav-more]")) {
    navMore = !navMore;
    window.dispatchEvent(new CustomEvent("agentos-nav-rerender"));
    return;
  }
  const toggle = t.closest<HTMLElement>("[data-agentos-nav-toggle]")?.dataset.agentosNavToggle;
  if (toggle) { setNavHidden(toggle === "hide"); return; }
  const navKey = t.closest<HTMLElement>("[data-agentos-nav]")?.dataset.agentosNav as AgentosNavKey | undefined;
  if (navKey) {
    const go = (tab: string, panelView?: string) =>
      window.dispatchEvent(new CustomEvent("agentos-nav", { detail: { tab, panelView, key: navKey } }));
    if (navKey === "accounts") go("chats");
    else if (navKey === "canvas") { view = "home"; homeMode = "canvas"; go("home"); paint(); void refresh(); }
    // 独立视图：右侧只显示对应内容页，不滚动定位长页锚点
    else if (navKey === "projects" || navKey === "goals" || navKey === "skills"
      || navKey === "kb" || navKey === "automation") go("agentos", navKey);
    else {
      view = navKey === "home" ? "home" : navKey;
      if (navKey === "home") homeMode = "control";
      actionError = "";
      go("home");
      paint();
      void refresh();
      if (view === "settings") void loadSafety();
    }
    return;
  }
  if (!t.closest("#home-panel")) return;
  const modeBtn = t.closest<HTMLElement>("[data-home-mode]");
  if (modeBtn) { homeMode = modeBtn.dataset.homeMode as typeof homeMode; paint(); return; }
  if (t.closest("#home-cmd-open")) { openCmd(); return; }
  const cmdBtn = t.closest<HTMLElement>("[data-home-cmd]");
  if (cmdBtn?.dataset.homeCmd) { runCmd(cmdBtn.dataset.homeCmd); return; }
  if (t.closest("[data-home-cmd-backdrop]") && !t.closest(".home-cmd")) { closeCmd(); return; }
  if (t.closest("#home-oneline-go")) { void createOneLine(); return; }
  const projBtn = t.closest<HTMLElement>("[data-home-project]");
  if (projBtn?.dataset.homeProject) {
    openFlowCanvasGoal(projBtn.dataset.homeProject);
    homeMode = "canvas"; paint(); return;
  }
  const nav = t.closest<HTMLElement>("[data-home-nav]")?.dataset.homeNav;
  if (nav) {
    if (nav.startsWith("tab:")) {
      const rest = nav.slice(4);
      const [tab, panelView] = rest.split(":");
      window.dispatchEvent(new CustomEvent("agentos-nav",
        { detail: { tab, panelView: panelView ?? (tab === "agentos" ? "goals" : undefined),
          key: panelView === "governance" ? "settings" : undefined } }));
    } else if (nav.startsWith("view:")) {
      view = nav.slice(5) as View;
      actionError = "";
      paint();
      void refresh();
      if (view === "settings") void loadSafety();
    }
    return;
  }
  if (t.closest("#home-refresh")) { void refresh(); return; }
  if (t.closest("#home-empty-start")) {
    const input = document.getElementById("home-topic") as HTMLInputElement | null;
    input?.scrollIntoView({ behavior: "smooth", block: "center" });
    input?.focus();
    return;
  }
  if (t.closest("#home-plan")) { void planWithCommander(); return; }
  if (t.closest("#home-create")) { void createResearch(); return; }
  if (t.closest("#home-approve-dispatch")) { void approveAndDispatch(); return; }
  const goalBtn = t.closest<HTMLElement>("[data-home-goal]");
  if (goalBtn?.dataset.homeGoal) {
    const id = goalBtn.dataset.homeGoal;
    if (expandedGoalId === id) {
      expandedGoalId = ""; detailReport = ""; paint();
    } else {
      expandedGoalId = id; detailReport = ""; detailNodes = []; detailAcceptance = null;
      void loadDetail(id);
    }
    return;
  }
  const reportBtn = t.closest<HTMLElement>("[data-home-report]");
  if (reportBtn?.dataset.homeReport) {
    const goalId = reportBtn.dataset.homeReport;
    void invoke<string>("agentos_goal_report", { goalId })
      .then((r) => { detailReport = r || "（产物为空，目标可能尚未完成）"; paint(); })
      .catch(fail);
    return;
  }
  const dispatchBtn = t.closest<HTMLElement>("[data-home-dispatch]");
  if (dispatchBtn?.dataset.homeDispatch) { void dispatchExisting(dispatchBtn.dataset.homeDispatch); return; }
  const approveBtn = t.closest<HTMLElement>("[data-home-approve]");
  if (approveBtn?.dataset.homeApprove) { void decideApproval(approveBtn.dataset.homeApprove, true); return; }
  if (t.closest("#home-approve-all") || t.closest("#home-reject-all")) {
    const approved = !!t.closest("#home-approve-all");
    const ids = (overview?.pendingApprovals ?? []).map((x) => x.nodeId);
    void invoke<number>("agentos_gov_approve_batch", { nodeIds: ids, approved })
      .then((n) => { notice = `已批量${approved ? "批准" : "否决"} ${n} 项（逐项留痕）。`; return refresh(); })
      .catch(fail);
    return;
  }
  if (t.closest("#gov-save") && gov) {
    const num = (id: string, d: number) =>
      Number((document.getElementById(id) as HTMLInputElement)?.value ?? d);
    const lines = (id: string) =>
      ((document.getElementById(id) as HTMLTextAreaElement)?.value ?? "")
        .split("\n").map((x) => x.trim()).filter(Boolean);
    const next: GovPolicy = {
      nodeTimeoutSecs: num("gov-timeout", gov.nodeTimeoutSecs),
      maxRetriesCap: num("gov-retries", gov.maxRetriesCap),
      quotaThresholdPercent: num("gov-quota", gov.quotaThresholdPercent),
      cooldownMinutes: num("gov-cooldown", gov.cooldownMinutes),
      fallbackOrder: lines("gov-fallback"),
      streamKeywords: lines("gov-keywords"),
      streamBlockEnabled: (document.getElementById("gov-stream-block") as HTMLInputElement)?.checked ?? false,
      advisorEnabled: (document.getElementById("gov-advisor") as HTMLInputElement)?.checked ?? false,
    };
    void invoke<GovPolicy>("agentos_gov_policy_set", { policy: next })
      .then((saved) => { gov = saved; notice = "调度治理设置已保存。"; paint(); })
      .catch(fail);
    return;
  }
  const rejectBtn = t.closest<HTMLElement>("[data-home-reject]");
  if (rejectBtn?.dataset.homeReject) { void decideApproval(rejectBtn.dataset.homeReject, false); }
});

document.addEventListener("input", (ev) => {
  const t = ev.target as HTMLInputElement | HTMLTextAreaElement;
  if (!t.closest?.("#home-panel")) return;
  if (t.id === "home-oneline") { oneLine = t.value; return; }
  else if (t.id === "home-cmd-input") { cmdQuery = t.value; cmdIndex = 0; paint(); return; }
  else if (t.id === "home-topic") topic = t.value;
  else if (t.id === "home-budget") { budget = t.value; }
  else if (t.id === "home-subtopics") {
    subtopicsText = t.value;
    // 仅更新预估行，避免整页 paint 打断输入：直接改 DOM 文案
    const est = estimateCalls();
    const meta = document.querySelector<HTMLElement>(".home-estimate");
    if (meta) meta.textContent = `≈ ${est.total} 次`;
  }
});

document.addEventListener("change", (ev) => {
  const t = ev.target as HTMLInputElement | HTMLSelectElement;
  if (!t.closest?.("#home-panel")) return;
  if (t.id === "home-oneline-tpl") { oneLineTpl = t.value as typeof oneLineTpl; paint(); }
  else if (t.id === "home-mode") { mode = t.value; paint(); }
  else if (t.id === "home-account") { accountKey = t.value; paint(); }
  else if (t.id === "home-budget") { budget = t.value; paint(); }
  else if (t.id === "home-safety-approve") {
    void saveSafety({ ...safety, autoApprove: (t as HTMLInputElement).checked });
  } else if (t.id === "home-safety-switch") {
    void saveSafety({ ...safety, autoSwitch: (t as HTMLInputElement).checked });
  }
});


// 命令面板键盘：Ctrl/Cmd+K 开关，↑↓+Enter，Esc 关闭。
// 中文输入法组合中（isComposing / keyCode 229 / composition 事件）不触发，
// 避免选词回车误执行动作。
document.addEventListener("compositionstart", () => { imeComposing = true; });
document.addEventListener("compositionend", () => { imeComposing = false; });
document.addEventListener("keydown", (ev) => {
  if (imeComposing || ev.isComposing || ev.keyCode === 229) return;
  if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "k") {
    if (!document.getElementById("home-panel")) return;
    ev.preventDefault();
    if (cmdOpen) closeCmd(); else openCmd();
    return;
  }
  if (!cmdOpen) {
    if (ev.key === "Enter" && (ev.target as HTMLElement)?.id === "home-oneline") {
      ev.preventDefault();
      void createOneLine();
    }
    return;
  }
  const acts = filteredCmdActions();
  if (ev.key === "Escape") { ev.preventDefault(); closeCmd(); }
  else if (ev.key === "ArrowDown") {
    ev.preventDefault();
    cmdIndex = acts.length ? (cmdIndex + 1) % acts.length : 0;
    paint();
    requestAnimationFrame(() =>
      document.getElementById("home-cmd-input")?.focus());
  } else if (ev.key === "ArrowUp") {
    ev.preventDefault();
    cmdIndex = acts.length ? (cmdIndex - 1 + acts.length) % acts.length : 0;
    paint();
    requestAnimationFrame(() =>
      document.getElementById("home-cmd-input")?.focus());
  } else if (ev.key === "Enter") {
    ev.preventDefault();
    const act = acts[cmdIndex];
    if (act) runCmd(act.id);
  }
});
