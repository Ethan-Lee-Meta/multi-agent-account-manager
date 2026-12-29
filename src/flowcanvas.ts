// AgentOS 浅色极简画布首页（方案 C，Mary 2026-12-26 选定）。
// 呈现层改造：模板一键铺开（带货 5 步/研究报告 4 步横向连线）、节点大卡
// 产物预览占 60%、出图卡内点选、视频卡内播放、审批原地确认、顶部流程带
// +待确认徽章、账号头像条、默认锁定布局（高级模式才自由拖拽）。
// 引擎不动：目标/节点/审批/派发全部复用既有 invoke 与 dispatchGoal，
// 安全默认值（自动审批/自动切号默认关）不在此层触碰。
import { invoke } from "@tauri-apps/api/core";
import { budgetNoteFor, dispatchGoal, dispatchGuardNote, isProtocolIneligible, routeReasonFor } from "./agentos";
import { classifyFailure, formatElapsed, isIrreversibleAction } from "./failure";

type Goal = { id: string; title: string; input?: string; status: string; template?: string;
  budgetLimit: number; budgetSpent: number; createdAtMs: number };
type Approval = { goalId: string; goalTitle: string; nodeId: string;
  title: string; template?: string; content?: string; mediaUrls?: string[] };
type Overview = { goals: Goal[]; runningGoals: number;
  pendingApprovals: Approval[];
  runningNodes: { goalId: string; nodeId: string; status: string }[] };
type Account = { providerId: string; uuid: string; alias: string; authState: string };
type Node = { id: string; title: string; kind: string; status: string; output?: string;
  cost?: number; providerId?: string; accountUuid?: string };

// ---- 阶段合并映射（11 节点 → 5/4 步，只做呈现分组，不改任务图） ----
type StageDef = { key: string; label: string; icon: string; match: string[] };
const COMMERCE_STAGES: StageDef[] = [
  { key: "pick", label: "选品", icon: "🛍", match: ["选品", "选题"] },
  { key: "script", label: "剧本", icon: "✎", match: ["剧本", "分镜", "接触表", "Lint"] },
  { key: "image", label: "出图", icon: "▦", match: ["出图", "关键帧", "选图"] },
  { key: "video", label: "出视频", icon: "▶", match: ["图生视频", "成片"] },
  { key: "publish", label: "发布", icon: "↗", match: ["发布"] },
];
const RESEARCH_STAGES: StageDef[] = [
  { key: "split", label: "拆子题", icon: "☰", match: ["拆", "子题", "确认"] },
  { key: "research", label: "并行调研", icon: "◎", match: ["调研", "研究", "检索"] },
  { key: "review", label: "交叉评审", icon: "✓", match: ["评审", "审查"] },
  { key: "report", label: "报告", icon: "▤", match: ["报告", "验收", "汇总"] },
];
function stagesFor(template?: string): StageDef[] {
  return template === "commerce_video" ? COMMERCE_STAGES : RESEARCH_STAGES;
}

type StageState = "done" | "running" | "waiting" | "failed" | "todo";
const STATE_LABEL: Record<StageState, string> = {
  done: "已完成", running: "生成中", waiting: "待确认", failed: "失败", todo: "未开始",
};
function nodeState(n: Node, approvals: Approval[]): StageState {
  if (approvals.some((a) => a.nodeId === n.id)) return "waiting";
  const s = n.status;
  if (["done", "completed", "approved", "skipped", "compensated"].includes(s)) return "done";
  if (["running", "active"].includes(s)) return "running";
  if (s.includes("approval") || s === "awaiting_attention") return "waiting";
  if (["failed", "rejected"].includes(s)) return "failed";
  return "todo";
}
function stageState(nodes: Node[], approvals: Approval[]): StageState {
  if (!nodes.length) return "todo";
  const states = nodes.map((n) => nodeState(n, approvals));
  if (states.includes("failed")) return "failed";
  if (states.includes("waiting")) return "waiting";
  if (states.includes("running")) return "running";
  if (states.every((s) => s === "done")) return "done";
  if (states.includes("done")) return "running";
  return "todo";
}

// ---- 状态 ----
let overview: Overview | null = null;
let accounts: Account[] = [];
let goalId = "";
let nodes: Node[] = [];
let accountKey = "";
let error = "";
let notice = "";
let busy = "";
let advanced = false; // 高级模式：自由拖拽；默认锁定布局防乱
let pickedImage = ""; // 出图卡内点选的候选（原地选图）
let showGallery = true; // v4 模板画廊首页（可收起直达画布）
let takeIdx: Record<string, number> = {}; // v4 多 take A/B 当前预览序号
let offsets: Record<string, { x: number; y: number }> = {};
// 模板表单（只填 3 个字段，其余待确认不编造）
let tpl: "commerce_video" | "research" = "commerce_video";
const runningSince = new Map<string, number>(); // nodeId -> 首次见 running 时刻
let fName = ""; let fPrice = ""; let fPoint = ""; let fTopic = "";

function esc(s: string): string {
  return String(s ?? "").replace(/[&<>"]/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]!));
}
function goal(): Goal | null {
  return overview?.goals.find((g) => g.id === goalId)
    ?? overview?.goals.find((g) => !["done", "completed", "failed"].includes(g.status))
    ?? overview?.goals[0] ?? null;
}
function account(): Account | null {
  const picked = accounts.find((a) => `${a.providerId}|${a.uuid}` === accountKey);
  if (picked && !isProtocolIneligible(picked.providerId)) return picked;
  // 默认派发排除已知协议派发 Ineligible（如小豆），与换账号重试同一
  // 逻辑；旧版默认第一个在线账号，每轮先撞资格失败（v11 实测）。
  return accounts.find((a) => a.authState === "authenticated"
      && !isProtocolIneligible(a.providerId))
    ?? picked ?? accounts[0] ?? null;
}

function paint(): void {
  const el = document.getElementById("flow-canvas");
  if (!el) return;
  const ae = document.activeElement as HTMLInputElement | null;
  const focusId = ae && el.contains(ae) && ae.id ? ae.id : "";
  // 自动刷新保持滚动：画布横滚 + 页面纵滚，刷新后还原（Build21 实测跳动）
  const board = el.querySelector<HTMLElement>(".fc-board");
  const bx = board?.scrollLeft ?? 0;
  const scrollers: [HTMLElement, number][] = [];
  for (let p = el.parentElement; p; p = p.parentElement) {
    if (p.scrollTop > 0) scrollers.push([p, p.scrollTop]);
  }
  const winY = window.scrollY;
  el.innerHTML = html();
  const nb = el.querySelector<HTMLElement>(".fc-board");
  if (nb && bx) nb.scrollLeft = bx;
  for (const [p, y] of scrollers) p.scrollTop = y;
  if (winY) window.scrollTo(0, winY);
  if (focusId) document.getElementById(focusId)?.focus();
}

async function refresh(): Promise<void> {
  const [ov, snap] = await Promise.allSettled([
    invoke<Overview>("agentos_home_overview"),
    invoke<{ accounts?: Account[] }>("get_manager_state"),
  ]);
  if (ov.status === "fulfilled") overview = ov.value;
  else error = `总览加载失败：${String(ov.reason)}`;
  if (snap.status === "fulfilled") accounts = snap.value.accounts ?? [];
  const g = goal();
  if (g) {
    goalId = g.id;
    nodes = await invoke<Node[]>("agentos_list_nodes", { goalId: g.id })
      .catch(() => nodes);
  } else nodes = [];
  const now = Date.now();
  for (const n of nodes) {
    if (["running", "active"].includes(n.status)) {
      if (!runningSince.has(n.id)) runningSince.set(n.id, now);
    } else runningSince.delete(n.id);
  }
  paint();
}
setInterval(() => {
  for (const el of document.querySelectorAll<HTMLElement>("[data-fc-elapsed]")) {
    const since = runningSince.get(el.dataset.fcElapsed ?? "");
    if (since) el.textContent = `已用时 ${formatElapsed(Date.now() - since)}`;
  }
}, 1000);
setInterval(() => {
  if (!document.getElementById("flow-canvas")) return;
  if (busy || (overview?.runningNodes.length ?? 0) > 0
    || (overview?.pendingApprovals.length ?? 0) > 0) void refresh();
}, 3000);

export function renderFlowCanvas(): string {
  void refresh();
  return `<div id="flow-canvas">${html()}</div>`;
}

// 总控项目卡墙点进画布：指定目标（不新建、不改派发状态）
export function openFlowCanvasGoal(id: string): void {
  goalId = id;
  pickedImage = "";
  void refresh();
}

// ---- 媒体预览（产物占卡面 60%） ----
function mediaOf(stageNodes: Node[], approvals: Approval[]): string[] {
  const urls: string[] = [];
  const push = (u: string) => { if (u && !urls.includes(u)) urls.push(u); };
  for (const a of approvals) for (const u of a.mediaUrls ?? []) push(u);
  for (const n of stageNodes) {
    for (const m of (n.output ?? "").matchAll(
      /(cache:[^\s"'<>]+|https?:\/\/[^\s"'<>]+\.(?:png|jpe?g|webp|gif|mp4|mov|webm)(?:\?[^\s"'<>]*)?)/gi)) {
      push(m[1]);
    }
  }
  return urls;
}
const isVideo = (u: string) => /\.(mp4|mov|webm)(\?|$)/i.test(u);
function mediaTag(u: string, cls: string): string {
  if (u.startsWith("cache:")) {
    const f = esc(u.slice(6));
    return isVideo(u)
      ? `<video class="${cls}" data-cache-file="${f}" controls preload="metadata"></video>`
      : `<img class="${cls}" data-cache-file="${f}" alt="候选图" />`;
  }
  return isVideo(u)
    ? `<video class="${cls}" src="${esc(u)}" controls preload="metadata"></video>`
    : `<img class="${cls}" src="${esc(u)}" alt="候选图" loading="lazy" />`;
}

function previewHtml(def: StageDef, stageNodes: Node[], approvals: Approval[],
  state: StageState): string {
  const media = mediaOf(stageNodes, approvals);
  const imgs = media.filter((u) => !isVideo(u));
  const vids = media.filter(isVideo);
  if (def.key === "image" && imgs.length) {
    // v4 多 take A/B：候选并排点选，选定回写引擎（agentos_select_take）
    return `<div class="fc-pick-grid">${imgs.slice(0, 8).map((u, i) => `
      <button class="fc-pick ${pickedImage === u ? "picked" : ""}"
        data-fc-pick="${esc(u)}" type="button" title="选定这张（回写引擎）">
        ${mediaTag(u, "fc-pick-img")}
        <span class="fc-pick-tag">Take ${"ABCDEFGH"[i] ?? i + 1}${pickedImage === u ? " · 已选定" : ""}</span>
      </button>`).join("")}</div>
      <div class="fc-meta">${imgs.length} 个 take 并排对比 · 点选即选定并回写，下游用选定图</div>`;
  }
  // 文本阶段（选品/剧本/调研等）优先文档预览，output 里顺带提到的图片链接
  // 不抢占卡面成大破图占位（Mary 2026-12-29 截图）
  const textFirst = !["image", "video", "publish"].includes(def.key);
  const docText = stageNodes.map((n) => (n.output ?? "").trim()).filter(Boolean).pop()
    ?? approvals[0]?.content?.trim() ?? "";
  if (textFirst && docText) {
    const body = esc(docText.slice(0, 600)).replace(
      /(https?:\/\/[^\s<>"']+)/g, `<a href="$1" target="_blank" rel="noreferrer">$1</a>`);
    return `<div class="fc-doc">${body}${docText.length > 600 ? "…" : ""}</div>`;
  }
  if (vids.length) {
    const vi = Math.min(takeIdx[def.key] ?? 0, vids.length - 1);
    return `<div class="fc-media">${mediaTag(vids[vi], "fc-media-el")}</div>
      ${vids.length > 1 ? `<div class="fc-takes">${vids.map((u, i) => `
        <button class="fc-take ${i === vi ? "active" : ""}" data-fc-take="${def.key}:${i}"
          data-fc-take-url="${esc(u)}" type="button">Take ${"ABCDEFGH"[i] ?? i + 1}</button>`).join("")}
        <span class="fc-meta">切换预览，点选定回写</span></div>` : ""}`;
  }
  if (imgs.length) return `<div class="fc-media">${mediaTag(imgs[0], "fc-media-el")}</div>`;
  const text = stageNodes.map((n) => (n.output ?? "").trim()).filter(Boolean).pop()
    ?? approvals[0]?.content?.trim() ?? "";
  if (text) {
    // 文本流程：文档预览首段，引用链接可点开原文
    const body = esc(text.slice(0, 600)).replace(
      /(https?:\/\/[^\s<>"']+)/g, `<a href="$1" target="_blank" rel="noreferrer">$1</a>`);
    return `<div class="fc-doc">${body}${text.length > 600 ? "…" : ""}</div>`;
  }
  return `<div class="fc-empty">${state === "running" ? "生成中…"
    : state === "waiting" ? "等待确认内容生成"
    : def.key === "image" ? "暂无候选图，派发后在这里点选"
    : "产物将显示在这里"}</div>`;
}

// v4 节点预估成本（账号调用次数估算，标注预估；实际以预算计数为准）
function estCost(stageNodes: Node[]): number {
  return stageNodes.filter((n) => n.kind !== "approval").length;
}
function stageCard(def: StageDef, idx: number, stageNodes: Node[],
  approvals: Approval[]): string {
  const state = stageState(stageNodes, approvals);
  const spent = stageNodes.reduce((s, n) => s + (n.cost ?? 0), 0);
  const accNode = stageNodes.find((n) => n.accountUuid) ?? stageNodes[0];
  const accObj = accounts.find((a) => a.uuid === accNode?.accountUuid) ?? account();
  const off = offsets[def.key] ?? { x: 0, y: 0 };
  const approval = approvals[0];
  const runningNode = stageNodes.find((n) => ["running", "active"].includes(n.status));
  const failedNode = stageNodes.find((n) => ["failed", "rejected"].includes(n.status));
  const failCls = failedNode ? classifyFailure(failedNode.output ?? "") : null;
  const apprIrreversible = approval
    ? isIrreversibleAction(`${def.label} ${approval.title}`) : false;
  return `<article class="fc-card is-${state}" data-fc-card="${def.key}"
    style="transform:translate(${off.x}px,${off.y}px)">
    <header class="fc-card-head">
      <span class="fc-card-icon">${def.icon}</span>
      <strong>${String(idx + 1).padStart(2, "0")} ${def.label}</strong>
      <span class="fc-state is-${state}">${STATE_LABEL[state]}</span>
    </header>
    <div class="fc-card-tags">
      <span class="fc-cost" title="预估账号调用次数">预估 ≈${estCost(stageNodes)} 次${spent ? ` · 已用 ${spent}` : ""}</span>
      ${accObj ? `<span class="fc-avatar sm ${accObj.authState === "authenticated" ? "online" : ""}"
        title="${esc(accObj.providerId)} · ${esc(accObj.alias || "")}">${esc((accObj.alias || accObj.providerId || "?").slice(0, 1).toUpperCase())}</span>
        <span class="fc-meta">${esc(accObj.providerId)}</span>` : ""}
    </div>
    ${stageNodes.map((n) => routeReasonFor(n.id)).filter(Boolean).slice(-1)
      .map((r) => `<div class="fc-route-reason">${esc(r)}</div>`).join("")}
    ${stageNodes.map((n) => dispatchGuardNote(goal()?.id ?? "", n.id))
      .filter(Boolean).slice(-1)
      .map((r) => `<div class="fc-failure"><span class="fc-fail-tag">熔断</span><span>${esc(r)}</span></div>`).join("")}
    <div class="fc-preview">${previewHtml(def, stageNodes, approvals, state)}</div>
    ${state === "running" && runningNode ? `<div class="fc-waiting" role="status">
      <span>正在执行「${esc(runningNode.title)}」，等待账号回复…</span>
      <span class="fc-elapsed" data-fc-elapsed="${esc(runningNode.id)}">已用时 ${formatElapsed(Date.now() - (runningSince.get(runningNode.id) ?? Date.now()))}</span>
    </div>` : ""}
    ${state === "failed" && failCls ? `<div class="fc-failure" role="alert">
      <span class="fc-fail-tag">失败分类：${esc(failCls.label)}</span>
      <span>${esc(failCls.advice)}</span>
    </div>` : ""}
    ${approval ? `<div class="fc-approval-summary">
      <span>待确认：${def.key === "image" ? "选定图片" : `批准「${esc(approval.title)}」`}
        · ${(approval.mediaUrls?.length ?? 0) > 0 ? `${approval.mediaUrls!.length} 件产物` : "1 件内容"}
        · 预估 ≈${estCost(stageNodes)} 次调用
        ${accObj ? `· 账号 ${esc(accObj.providerId)}${accObj.alias ? `（${esc(accObj.alias)}）` : ""}` : ""}</span>
      ${apprIrreversible ? `<span class="fc-irreversible">不可逆动作：批准后将对外发布/发送，无法撤回，请确认内容无误</span>` : ""}
    </div>` : ""}
    <div class="fc-card-foot">
      ${approval ? `
        <button class="fc-btn" data-fc-reject="${esc(approval.nodeId)}" type="button">否决</button>
        <button class="fc-btn primary" data-fc-approve="${esc(approval.nodeId)}" type="button">
          ${def.key === "image" ? "确认此图" : "确认通过"} ✓</button>`
      : state === "failed" ? `
        <button class="fc-btn ${failCls?.retrySameChannel ? "primary" : ""}" data-fc-retry="${def.key}" type="button"
          ${busy || !failCls?.retrySameChannel ? "disabled" : ""}
          title="${failCls?.retrySameChannel ? "同账号重试此步" : `同账号重试已禁用：${esc(failCls?.advice ?? "")}`}">↻ 重试此步</button>
        <button class="fc-btn ${failCls?.retrySameChannel ? "" : "primary"}" data-fc-retry-other="${def.key}" type="button" ${busy ? "disabled" : ""}
          title="换一个在线账号重试">换账号重试</button>`
      : `<span class="fc-meta">${stageNodes.length
          ? stageNodes.map((n) => esc(n.title)).join(" · ")
          : "模板铺开后自动执行"}</span>`}
    </div>
  </article>`;
}


// ---- v4 模板画廊首页 + 商品资产卡 + Skill 一键导入 ----
const GALLERY = [
  { key: "commerce_video" as const, name: "带货视频", cover: "🛍", grad: "linear-gradient(135deg,#ffe9d6,#ffd3e0)",
    steps: 5, est: 8, tags: ["选品", "出图", "图生视频"], desc: "商品→选品→剧本→关键帧→视频→发布" },
  { key: "research" as const, name: "研究报告", cover: "▤", grad: "linear-gradient(135deg,#dbeafe,#e0e7ff)",
    steps: 4, est: 8, tags: ["并行调研", "交叉评审", "带引用"], desc: "拆子题→多账号调研→评审→报告" },
];
const PRESET_SKILLS = [
  { name: "导演Skill", desc: "拆参考片→锚点锁帧→图生视频减法",
    md: "---\nname: 导演Skill\ndescription: 参考片拆解→锚点锁帧→图生视频减法\n---\n拆参考片五维参数表；锚点前缀逐字复用锁一致性；图生视频只写1机位运动+1微动+声音层，删虚词；吐稿前自检。" },
  { name: "带货剧情Skill", desc: "卖点痛点→冲突反转→钩子→转化收口",
    md: "---\nname: 带货剧情Skill\ndescription: 卖点痛点→冲突反转→钩子→产品出场→转化收口\n---\n先定卖点与痛点；前3秒冲突钩子；产品在痛点峰值出场演示；证据收信任；价格锚点+行动号召。禁止编造参数，未知标待确认。" },
];
function galleryHtml(): string {
  if (!showGallery) return `<div class="fc-gallery-bar">
    <button class="fc-btn" id="fc-gallery-open" type="button">▦ 模板画廊</button></div>`;
  const goals = overview?.goals ?? [];
  return `<section class="fc-gallery">
    <div class="fc-gallery-head"><strong>模板画廊</strong>
      <span class="fc-meta">选模板一键铺开到画布 · 预估为账号调用次数</span>
      <button class="fc-btn" id="fc-gallery-close" type="button">收起</button></div>
    <div class="fc-gallery-grid">
      ${GALLERY.map((g) => `<button class="fc-tpl-card ${tpl === g.key ? "active" : ""}"
        data-fc-tpl="${g.key}" type="button">
        <span class="fc-tpl-cover" style="background:${g.grad}">${g.cover}</span>
        <strong>${g.name}</strong><span class="fc-meta">${g.desc}</span>
        <span class="fc-tpl-meta">${g.steps} 步 · 预估 ≈${g.est} 次</span>
        <span class="fc-tags">${g.tags.map((x) => `<i>${x}</i>`).join("")}</span>
      </button>`).join("")}
      ${PRESET_SKILLS.map((s, i) => `<div class="fc-tpl-card skill">
        <span class="fc-tpl-cover" style="background:linear-gradient(135deg,#dcfce7,#fef9c3)">✦</span>
        <strong>${s.name}</strong><span class="fc-meta">${s.desc}</span>
        <button class="fc-btn" data-fc-skill="${i}" type="button">一键导入 Skill</button>
      </div>`).join("")}
    </div>
    ${goals.length ? `<div class="fc-gallery-head"><strong>进行中项目</strong></div>
    <div class="fc-project-grid">${goals.slice(0, 6).map((x) => {
      const pct = x.budgetLimit ? Math.min(100, Math.round((x.budgetSpent / x.budgetLimit) * 100)) : 0;
      return `<button class="fc-project-card ${goal()?.id === x.id ? "active" : ""}"
        data-fc-goal="${esc(x.id)}" type="button">
        <strong>${esc(x.title)}</strong>
        <span class="fc-meta">${x.template === "commerce_video" ? "带货视频" : "研究报告"} · ${esc(x.status)} · 预算 ${x.budgetSpent}/${x.budgetLimit}</span>
        <span class="fc-progress-bar"><i style="width:${pct}%"></i></span>
      </button>`;
    }).join("")}</div>` : ""}
  </section>`;
}
function assetCardHtml(): string {
  const g = goal();
  if (!g || g.template !== "commerce_video" || !g.input?.trim()) return "";
  return `<aside class="fc-asset" title="商品资产锁：自动注入每个下游节点提示词">
    <strong>🔒 商品资产锁</strong>
    <pre>${esc(g.input.trim())}</pre>
    <span class="fc-meta">已自动挂到选品/剧本/出图/视频每一步，保一致性</span>
  </aside>`;
}

function templateFormHtml(): string {
  const acc = account();
  return `<section class="fc-template">
    <div class="fc-template-tabs">
      <button class="fc-tab ${tpl === "commerce_video" ? "active" : ""}"
        data-fc-tpl="commerce_video" type="button">带货视频 · 5 步</button>
      <button class="fc-tab ${tpl === "research" ? "active" : ""}"
        data-fc-tpl="research" type="button">研究报告 · 4 步</button>
    </div>
    ${tpl === "commerce_video" ? `
    <div class="fc-form">
      <input class="fc-input" id="fc-name" placeholder="商品名称（必填）" value="${esc(fName)}" />
      <input class="fc-input" id="fc-price" placeholder="价格（未知留空，标待确认）" value="${esc(fPrice)}" />
      <input class="fc-input" id="fc-point" placeholder="主卖点（未知留空）" value="${esc(fPoint)}" />
    </div>` : `
    <div class="fc-form">
      <input class="fc-input wide" id="fc-topic" placeholder="研究主题，如：2026 年多 Agent 协作框架对比" value="${esc(fTopic)}" />
    </div>`}
    <div class="fc-form-row">
      <select class="fc-input" id="fc-account">
        ${accounts.length ? accounts.map((a) => {
          const k = `${a.providerId}|${a.uuid}`;
          return `<option value="${esc(k)}" ${acc && k === `${acc.providerId}|${acc.uuid}` ? "selected" : ""}>
            ${esc(a.providerId)} · ${esc(a.alias || "账号")} · ${a.authState === "authenticated" ? "在线" : "未登录"}</option>`;
        }).join("") : `<option value="">（无账号，先到账号页登录）</option>`}
      </select>
      <button class="fc-btn primary" id="fc-create" type="button" ${busy ? "disabled" : ""}>
        ${busy === "create" ? "铺开中…" : "一键铺开流程"}</button>
      <span class="fc-meta">铺开后先出待确认计划，批准才派发；未知参数标待确认，不编造</span>
    </div>
  </section>`;
}

function html(): string {
  const g = goal();
  const approvals = overview?.pendingApprovals ?? [];
  const defs = stagesFor(g?.template ?? tpl);
  const grouped = defs.map((def) => {
    const sn = nodes.filter((n) => def.match.some((m) => n.title.includes(m)));
    const sa = approvals.filter((a) => a.goalId === g?.id
      && sn.some((n) => n.id === a.nodeId));
    return { def, sn, sa, state: stageState(sn, sa) };
  });
  const doneCount = grouped.filter((x) => x.state === "done").length;
  const pct = Math.round((doneCount / defs.length) * 100);
  const online = accounts.filter((a) => a.authState === "authenticated");
  return `<div class="fc-wrap">
    <div class="fc-topbar">
      <div class="fc-title">
        <strong>${g ? esc(g.title) : "我的工作台"}</strong>
        <span class="fc-meta">${defs.length} 个节点 · ${online.length} 个账号在线</span>
      </div>
      <div class="fc-flowstrip" role="list" aria-label="流程进度">
        ${grouped.map((x, i) => `
          ${i ? `<span class="fc-strip-line ${x.state === "done" || grouped[i - 1].state === "done" ? "lit" : ""}"></span>` : ""}
          <button class="fc-strip-step is-${x.state}" data-fc-jump="${x.def.key}" type="button">
            <span class="fc-strip-dot">${x.state === "done" ? "✓" : x.state === "waiting" ? "!" : i + 1}</span>
            <span>${x.def.label}</span><small>${STATE_LABEL[x.state]}</small>
          </button>`).join("")}
      </div>
      <div class="fc-top-actions">
        ${approvals.length
          ? `<button class="fc-badge-btn" id="fc-pending" type="button">待确认 ${approvals.length}</button>`
          : `<span class="fc-meta">无待确认</span>`}
        <div class="fc-progress"><span>整体进度 ${pct}%</span>
          <span class="fc-progress-bar"><i style="width:${pct}%"></i></span></div>
        <button class="fc-btn" id="fc-advanced" type="button"
          title="高级模式可自由拖拽节点；默认锁定布局防乱">
          ${advanced ? "锁定布局" : "高级模式"}</button>
        ${g ? `<button class="fc-btn primary" id="fc-dispatch" type="button" ${busy ? "disabled" : ""}>
          ${busy === "dispatch" ? "派发中…" : "派发执行"}</button>` : ""}
      </div>
    </div>
    ${error ? `<div class="fc-error">${esc(error)}</div>` : ""}
    ${notice ? `<div class="fc-notice">${esc(notice)}</div>` : ""}
    ${g && budgetNoteFor(g.id) ? `<div class="fc-budget-note">${esc(budgetNoteFor(g.id))}</div>` : ""}
    ${g && g.budgetLimit > 0 && g.budgetSpent >= g.budgetLimit && pct < 100
      ? `<div class="fc-failure"><span class="fc-fail-tag">预算耗尽</span>
         <span>已完成阶段：${grouped.filter((x) => x.state === "done").map((x) => x.def.label).join("、") || "无"}；
         未完成阶段：${grouped.filter((x) => x.state !== "done").map((x) => `${x.def.label}（${STATE_LABEL[x.state]}）`).join("、")}。
         保留部分产物，不标 100%，调高预算后重新派发续跑。</span></div>` : ""}
    ${galleryHtml()}
    ${templateFormHtml()}
    ${assetCardHtml()}
    ${(overview?.goals.length ?? 0) > 1 ? `<div class="fc-goals">
      ${overview!.goals.slice(0, 8).map((x) => `
        <button class="fc-goal-chip ${g?.id === x.id ? "active" : ""}"
          data-fc-goal="${esc(x.id)}" type="button">${esc(x.title)}</button>`).join("")}
    </div>` : ""}
    ${g ? `<div class="fc-board ${advanced ? "is-advanced" : "is-locked"}">
      ${grouped.map((x, i) => `
        ${i ? `<div class="fc-connector" aria-hidden="true"><span>+</span></div>` : ""}
        ${stageCard(x.def, i, x.sn, x.sa)}`).join("")}
    </div>` : `<section class="fc-empty-state">
      <strong>还没有流程，从一个模板开始</strong>
      <ol class="fc-steps">
        <li>在上方选模板（带货视频 / 研究报告），填商品名或研究主题</li>
        <li>点「一键铺开流程」，先看待确认计划再批准</li>
        <li>批准后点「派发执行」，在画布上看每步产物与状态</li>
      </ol>
      <button class="fc-btn primary" id="fc-empty-start" type="button">开始：填写上方模板</button>
      <span class="fc-meta">模板画廊与 Skill 导入为可选次要入口，不填也能先铺开</span>
    </section>`}
    <div class="fc-accountbar" title="账号（在线绿点）">
      ${accounts.length ? accounts.map((a) => `
        <span class="fc-avatar ${a.authState === "authenticated" ? "online" : ""}"
          title="${esc(a.providerId)} · ${esc(a.alias || "")} · ${a.authState === "authenticated" ? "在线" : "未登录"}">
          ${esc((a.alias || a.providerId || "?").slice(0, 1).toUpperCase())}</span>`).join("")
        : `<span class="fc-meta">暂无账号</span>`}
      <span class="fc-meta">画布自动保存 · ${advanced ? "高级模式：可拖拽节点" : "布局已锁定"}</span>
    </div>
  </div>`;
}

// ---- 动作 ----
async function createFromTemplate(): Promise<void> {
  error = ""; notice = "";
  busy = "create"; paint();
  try {
    if (tpl === "commerce_video") {
      if (!fName.trim()) throw new Error("先填商品名称（价格/卖点未知可留空，标待确认）");
      const detail = [
        `商品名称：${fName.trim()}`,
        `价格：${fPrice.trim() || "待确认"}`,
        `主卖点：${fPoint.trim() || "待确认"}`,
        "规格/目标人群/合规红线：待确认（未填参数下游不得编造）",
      ].join("\n");
      const created = await invoke<Goal>("agentos_pattern_create_goal", {
        key: "commerce_video", title: `带货视频-${fName.trim()}`,
        input: detail, budgetLimit: 20,
      });
      goalId = created.id;
      notice = "带货流程已铺开（5 步），确认计划后点「派发执行」。";
    } else {
      if (!fTopic.trim()) throw new Error("先填研究主题");
      const created = await invoke<Goal>("agentos_pattern_create_goal", {
        key: "research", title: fTopic.trim(), input: fTopic.trim(), budgetLimit: 20,
      });
      goalId = created.id;
      notice = "研究报告流程已铺开（4 步），确认计划后点「派发执行」。";
    }
    pickedImage = ""; offsets = {};
    await refresh();
  } catch (e) {
    error = String(e);
  } finally {
    busy = ""; paint();
  }
}

async function dispatch(): Promise<void> {
  const g = goal(); let acc = account();
  error = ""; notice = "";
  if (!g) { error = "先一键铺开一个流程"; paint(); return; }
  if (!acc) { error = "无可用账号，先到账号页登录"; paint(); return; }
  // 默认账号已知协议派发 Ineligible（如小豆）时自动换其他在线账号，
  // 不再每轮默认派发都先撞一次资格失败（v6 实测选品默认小豆失败）。
  const pool = await invoke<{ providerId: string; accountUuid: string;
    note: string }[]>("agentos_pool_list").catch(() => []);
  const bad = new Set(pool
    .filter((a) => isProtocolIneligible(a.providerId, a.note ?? ""))
    .map((a) => `${a.providerId}|${a.accountUuid}`));
  if (isProtocolIneligible(acc.providerId) || bad.has(`${acc.providerId}|${acc.uuid}`)) {
    const next = accounts.find((a) => a.authState === "authenticated"
      && !isProtocolIneligible(a.providerId)
      && !bad.has(`${a.providerId}|${a.uuid}`));
    if (!next) {
      error = "默认账号已知不符合资格且无其他可用在线账号，先登录另一个账号再试";
      paint(); return;
    }
    accountKey = `${next.providerId}|${next.uuid}`;
    acc = next;
    notice = `默认账号已知不符合资格，已自动换 ${next.providerId} 账号派发。`;
  }
  busy = "dispatch"; paint();
  try {
    await dispatchGoal(g.id, acc.providerId, acc.uuid);
    notice = "派发流程已结束，看卡片状态与产物。";
    await refresh();
  } catch (e) {
    error = String(e);
  } finally {
    busy = ""; paint();
  }
}

async function retryStage(stageKey: string, switchAccount: boolean): Promise<void> {
  const g = goal();
  error = ""; notice = "";
  if (!g) { error = "无当前目标"; paint(); return; }
  const def = stagesFor(g.template).find((d) => d.key === stageKey);
  const failed = nodes.filter((n) => ["failed", "rejected"].includes(n.status)
    && def?.match.some((m) => n.title.includes(m)));
  if (!failed.length) { error = "该步没有失败节点"; paint(); return; }
  if (switchAccount) {
    const cur = account();
    // 已知协议派发 Ineligible 的账号不进换账号候选（模板 v5 重跑切回
    // 小豆失败根因）；标记来自账号池 note，手动开关可清除。
    const pool = await invoke<{ providerId: string; accountUuid: string;
      note: string }[]>("agentos_pool_list").catch(() => []);
    const bad = new Set(pool
      .filter((a) => /ineligible/i.test(a.note ?? "")
        || (a.note ?? "").includes("不符合资格"))
      .map((a) => `${a.providerId}|${a.accountUuid}`));
    const online = accounts.filter((a) => a.authState === "authenticated"
      && !isProtocolIneligible(a.providerId)
      && !bad.has(`${a.providerId}|${a.uuid}`));
    const next = online.find((a) => a.uuid !== cur?.uuid);
    if (!next) {
      error = bad.size
        ? "没有其他可用在线账号可换（已知不符合资格的账号已排除），先登录另一个账号再试"
        : "没有其他在线账号可换，先登录另一个账号再试";
      paint(); return;
    }
    accountKey = `${next.providerId}|${next.uuid}`;
    notice = `已换到 ${next.providerId} 账号重试。`;
  }
  busy = "dispatch"; paint();
  try {
    for (const n of failed) await invoke("agentos_retry_node", { nodeId: n.id });
    busy = "";
    await dispatch();
  } catch (e) {
    error = String(e);
  } finally {
    busy = ""; paint();
  }
}

async function decide(nodeId: string, approved: boolean): Promise<void> {
  error = ""; notice = "";
  try {
    await invoke("agentos_approve_node", { nodeId, approved });
    notice = approved
      ? (pickedImage ? "已确认此图，继续派发执行下一步。" : "已确认通过，继续派发执行下一步。")
      : "已否决。";
    await refresh();
  } catch (e) {
    error = String(e); paint();
  }
}

// 高级模式拖拽（默认锁定，pointer 事件只在 advanced 时生效）
let drag: { key: string; sx: number; sy: number; ox: number; oy: number } | null = null;
document.addEventListener("pointerdown", (ev) => {
  if (!advanced) return;
  const card = (ev.target as HTMLElement).closest<HTMLElement>("[data-fc-card]");
  if (!card || (ev.target as HTMLElement).closest("button,video,a,input,select")) return;
  const key = card.dataset.fcCard!;
  const off = offsets[key] ?? { x: 0, y: 0 };
  drag = { key, sx: ev.clientX, sy: ev.clientY, ox: off.x, oy: off.y };
});
document.addEventListener("pointermove", (ev) => {
  if (!drag) return;
  offsets[drag.key] = { x: drag.ox + ev.clientX - drag.sx, y: drag.oy + ev.clientY - drag.sy };
  const card = document.querySelector<HTMLElement>(`[data-fc-card="${drag.key}"]`);
  if (card) card.style.transform =
    `translate(${offsets[drag.key].x}px,${offsets[drag.key].y}px)`;
});
document.addEventListener("pointerup", () => { drag = null; });

document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  if (!t.closest("#flow-canvas")) return;
  const tplBtn = t.closest<HTMLElement>("[data-fc-tpl]");
  if (tplBtn) { tpl = tplBtn.dataset.fcTpl as typeof tpl; paint(); return; }
  if (t.closest("#fc-create")) { void createFromTemplate(); return; }
  if (t.closest("#fc-empty-start")) {
    document.querySelector<HTMLInputElement>("#fc-name, #fc-topic")
      ?.scrollIntoView({ behavior: "smooth", block: "center" });
    document.querySelector<HTMLInputElement>("#fc-name, #fc-topic")?.focus();
    return;
  }
  if (t.closest("#fc-dispatch")) { void dispatch(); return; }
  if (t.closest("#fc-advanced")) { advanced = !advanced; paint(); return; }
  if (t.closest("#fc-pending")) {
    document.querySelector(".fc-card.is-waiting")
      ?.scrollIntoView({ behavior: "smooth", inline: "center", block: "nearest" });
    return;
  }
  const jump = t.closest<HTMLElement>("[data-fc-jump]");
  if (jump) {
    document.querySelector(`[data-fc-card="${jump.dataset.fcJump}"]`)
      ?.scrollIntoView({ behavior: "smooth", inline: "center", block: "nearest" });
    return;
  }
  const goalBtn = t.closest<HTMLElement>("[data-fc-goal]");
  if (goalBtn) { goalId = goalBtn.dataset.fcGoal!; pickedImage = ""; void refresh(); return; }
  if (t.closest("#fc-gallery-open")) { showGallery = true; paint(); return; }
  if (t.closest("#fc-gallery-close")) { showGallery = false; paint(); return; }
  const skillBtn = t.closest<HTMLElement>("[data-fc-skill]");
  if (skillBtn) {
    const s = PRESET_SKILLS[Number(skillBtn.dataset.fcSkill)];
    void invoke("agentos_skill_import", { markdown: s.md })
      .then(() => { notice = `Skill「${s.name}」已导入技能库，可在技能模式匹配使用。`; paint(); })
      .catch((e) => { error = String(e); paint(); });
    return;
  }
  const takeBtn = t.closest<HTMLElement>("[data-fc-take]");
  if (takeBtn) {
    const [k, i] = takeBtn.dataset.fcTake!.split(":");
    takeIdx[k] = Number(i); paint(); return;
  }
  const pick = t.closest<HTMLElement>("[data-fc-pick]");
  if (pick) {
    pickedImage = pick.dataset.fcPick!;
    // 选定回写引擎：写入选图确认节点 output，下游图生视频经上游注入
    const appr = (overview?.pendingApprovals ?? []).find((a) => a.goalId === goal()?.id);
    if (appr) {
      void invoke("agentos_select_take", { nodeId: appr.nodeId, mediaUrl: pickedImage })
        .then(() => { notice = "已选定并回写引擎，确认后图生视频用这张。"; paint(); })
        .catch((e) => { error = String(e); paint(); });
    }
    paint(); return;
  }
  const retryOther = t.closest<HTMLElement>("[data-fc-retry-other]");
  if (retryOther) { void retryStage(retryOther.dataset.fcRetryOther!, true); return; }
  const retry = t.closest<HTMLElement>("[data-fc-retry]");
  if (retry) { void retryStage(retry.dataset.fcRetry!, false); return; }
  const approve = t.closest<HTMLElement>("[data-fc-approve]");
  if (approve) { void decide(approve.dataset.fcApprove!, true); return; }
  const reject = t.closest<HTMLElement>("[data-fc-reject]");
  if (reject) { void decide(reject.dataset.fcReject!, false); }
});

document.addEventListener("input", (ev) => {
  const t = ev.target as HTMLInputElement;
  if (!t.closest?.("#flow-canvas")) return;
  if (t.id === "fc-name") fName = t.value;
  else if (t.id === "fc-price") fPrice = t.value;
  else if (t.id === "fc-point") fPoint = t.value;
  else if (t.id === "fc-topic") fTopic = t.value;
});
document.addEventListener("change", (ev) => {
  const t = ev.target as HTMLSelectElement;
  if (t.id === "fc-account") accountKey = t.value;
});
