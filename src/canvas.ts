// 创作工作台（重建）：无限画布节点 DAG，与「目标」编排共用账号派发/预算。
import { invoke } from "@tauri-apps/api/core";

export type CNode = {
  id: string; projectId: string; kind: string; title: string; prompt: string;
  x: number; y: number; status: string; output: string; candidates: string[];
  selected: number; providerId: string; accountUuid: string;
  retries: number; maxRetries: number; cost: number; config: string;
};
type CEdge = { id: string; projectId: string; fromId: string; toId: string };
type CProject = { id: string; title: string; template: string;
  budgetLimit: number; budgetSpent: number; viewport: string; updatedAtMs: number; version?: number };
type CGraph = { project: CProject; nodes: CNode[]; edges: CEdge[] };
type CRun = { id: string; projectId: string; status: string;
  startedAtMs: number; finishedAtMs: number; note: string };
type CMaterial = { id: string; projectId: string; nodeId: string; kind: string;
  name: string; content: string; createdAtMs: number; hash?: string };
type CPool = { id: string; name: string; capability: string; strategy: string;
  members: { providerId: string; accountUuid: string; label: string; priority: number }[] };
type CTask = { projectId: string; projectTitle: string; nodeId: string;
  nodeTitle: string; kind: string; status: string; detail: string; updatedAtMs: number };

const KIND_LABEL: Record<string, string> = {
  text: "文本输入", material_input: "素材输入", ai_write: "AI 写作", group: "分组框", ai_image: "AI 出图", ai_video: "AI 视频", export: "导出", confirm: "选图确认", subcanvas: "子画布", condition: "条件分支", loop: "循环", fanout: "动态扇出", transform: "模板转换", http: "HTTP请求", aggregate: "聚合", classify: "问题分类", extract: "参数提取", mcp_tool: "MCP工具",
};
const KIND_COLOR: Record<string, string> = {
  text: "#60a5fa", material_input: "#94a3b8", ai_write: "#38bdf8", group: "#64748b", ai_image: "#a78bfa", ai_video: "#f472b6", export: "#34d399", confirm: "#fbbf24", subcanvas: "#2dd4bf", condition: "#facc15", loop: "#38bdf8", fanout: "#fb923c", transform: "#a78bfa", http: "#34d399", aggregate: "#f472b6", classify: "#f97316", extract: "#22d3ee", mcp_tool: "#f472b6",
};

let projects: CProject[] = [];
let graph: CGraph | null = null;
let runs: CRun[] = [];
let materials: CMaterial[] = [];
let message = "";
let selectedNode = "";
let connectFrom = "";
let view = { x: 40, y: 40, scale: 0.8 };
let running = false;
let canvasTab: "apps" | "recent" | "pools" | "materials" | "tasks" | "editor" = "apps";
let pools: CPool[] = [];
let taskItems: CTask[] = [];
let taskFilter = "all";
let materialFilter = "all";
type CSnap = { id: string; label: string; createdAtMs: number };
let snapshots: CSnap[] = [];
let canvasVars: Record<string, string> = {};
type CTrace = { id: string; nodeTitle: string; kind: string; status: string;
  startedAtMs: number; durationMs: number; inputSummary: string;
  outputSummary: string; retries: number; error: string; source: string };
type CAppParam = { name: string; label: string; paramType: string;
  required: boolean; defaultValue: string; options: string[]; source: string };
let canvasTraces: CTrace[] = [];
let canvasAppParams: CAppParam[] = [];
let appMode = false;
type CProvenance = { title: string; template: string; generatedAtMs: number;
  totalCost: number; note: string;
  nodeChain: { title: string; kind: string; status: string;
    providerType: string; model: string; retries: number;
    dependsOnTitles: string[] }[] };
let canvasProvenance: CProvenance | null = null;
let mcpServersCanvas: { id: string; name: string; tools: { name: string }[] }[] = [];
function cfgOf(n: CNode): Record<string, unknown> {
  try { return JSON.parse(n.config || "{}"); } catch { return {}; }
}
function subRef(n: CNode): string {
  try { return JSON.parse(n.config || "{}").subProjectId ?? ""; } catch { return ""; }
}
function nodeGroup(n: CNode): string {
  try { return JSON.parse(n.config || "{}").group ?? ""; } catch { return ""; }
}
const GROUP_COLORS = ["#f59e0b", "#10b981", "#3b82f6", "#ec4899", "#8b5cf6", "#06b6d4"];
function groupColor(g: string): string {
  let h = 0; for (const c of g) h = (h * 31 + c.charCodeAt(0)) >>> 0;
  return GROUP_COLORS[h % GROUP_COLORS.length];
}

function esc(s: string): string {
  return s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]!));
}

// ---- 输入草稿保留（Build #17：providerId/uuid 被实时刷新冲掉） ----
// paint/主界面重渲染前捕获画布内全部输入值与焦点，重绘后恢复；
// 节点编辑字段按节点 id 分开存，切换节点不串值。
const drafts = new Map<string, string>();
const draftChecks = new Map<string, boolean>();
let draftFocus: { id: string; start: number | null; end: number | null } | null = null;
function draftKey(id: string): string {
  return id.startsWith("canvas-node-") ? `${selectedNode}:${id}` : id;
}
function captureDrafts(): void {
  const panel = document.getElementById("canvas-panel");
  if (!panel) return;
  panel.querySelectorAll<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement>(
    "input[id], textarea[id], select[id]").forEach((el) => {
    if (el instanceof HTMLInputElement && el.type === "checkbox") {
      draftChecks.set(draftKey(el.id), el.checked);
    } else {
      drafts.set(draftKey(el.id), el.value);
    }
  });
  const ae = document.activeElement as HTMLInputElement | HTMLTextAreaElement | null;
  draftFocus = ae && panel.contains(ae) && ae.id
    ? { id: ae.id, start: ae.selectionStart, end: ae.selectionEnd } : null;
}
function restoreDrafts(): void {
  const panel = document.getElementById("canvas-panel");
  if (!panel) return;
  panel.querySelectorAll<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement>(
    "input[id], textarea[id], select[id]").forEach((el) => {
    const key = draftKey(el.id);
    if (el instanceof HTMLInputElement && el.type === "checkbox") {
      if (draftChecks.has(key)) el.checked = draftChecks.get(key)!;
    } else if (drafts.has(key)) {
      el.value = drafts.get(key)!;
    }
  });
  if (draftFocus) {
    const next = document.getElementById(draftFocus.id) as
      HTMLInputElement | HTMLTextAreaElement | null;
    if (next) {
      next.focus();
      try { next.setSelectionRange(draftFocus.start, draftFocus.end); }
      catch { /* select 等无选区 */ }
    }
  }
}
function dv(id: string, def = ""): string { return esc(drafts.get(id) ?? def); }
function dvNode(id: string, def = ""): string {
  return esc(drafts.get(`${selectedNode}:${id}`) ?? def);
}
document.addEventListener("input", (ev) => {
  const t = ev.target as HTMLInputElement | HTMLTextAreaElement;
  if (!t.id || !t.closest?.("#canvas-panel")) return;
  if (t instanceof HTMLInputElement && t.type === "checkbox") {
    draftChecks.set(draftKey(t.id), t.checked);
  } else drafts.set(draftKey(t.id), t.value);
});
document.addEventListener("change", (ev) => {
  const t = ev.target as HTMLInputElement | HTMLSelectElement;
  if (!t.id || !t.closest?.("#canvas-panel")) return;
  if (t instanceof HTMLInputElement && t.type === "checkbox") {
    draftChecks.set(draftKey(t.id), t.checked);
  } else drafts.set(draftKey(t.id), t.value);
});

async function refresh(): Promise<void> {
  try {
    projects = await invoke<CProject[]>("agentos_canvas_list");
    pools = await invoke<CPool[]>("agentos_canvas_pool_list").catch(() => []);
    taskItems = await invoke<CTask[]>("agentos_canvas_task_center", { filter: taskFilter }).catch(() => []);
    materials = await invoke<CMaterial[]>("agentos_canvas_materials", { projectId: "" }).catch(() => []);
    mcpServersCanvas = await invoke<typeof mcpServersCanvas>(
      "agentos_mcp_server_list").catch(() => []);
    if (graph) {
      graph = await invoke<CGraph>("agentos_canvas_get", { projectId: graph.project.id });
      runs = await invoke<CRun[]>("agentos_canvas_runs", { projectId: graph.project.id }).catch(() => []);
      materials = await invoke<CMaterial[]>("agentos_canvas_materials", { projectId: "" }).catch(() => []);
      snapshots = await invoke<CSnap[]>("agentos_canvas_snapshot_list",
        { projectId: graph.project.id }).catch(() => []);
      canvasVars = await invoke<Record<string, string>>("agentos_canvas_vars_get",
        { projectId: graph.project.id }).catch(() => ({}));
      canvasTraces = await invoke<CTrace[]>("agentos_traces_list",
        { scope: "canvas", ownerId: graph.project.id, limit: 100 }).catch(() => []);
      canvasAppParams = await invoke<CAppParam[]>("agentos_app_params",
        { scope: "canvas", ownerId: graph.project.id }).catch(() => []);
    }
  } catch (e) { message = `创作工作台后端不可用：${String(e)}`; }
  paint();
}

function nodeHtml(n: CNode): string {
  const mediaThumb = (c: string) =>
    /\.(mp4|mov|webm)(\?|$)/i.test(c)
      ? `<video src="${esc(c)}" controls style="width:96px;height:64px;object-fit:cover"></video>`
      : c.startsWith("cache:")
        ? `<img data-cache-file="${esc(c.slice(6))}" style="width:56px;height:56px;object-fit:cover" />`
        : /^https?:/.test(c)
          ? `<img src="${esc(c)}" style="width:56px;height:56px;object-fit:cover" />`
          : esc(c.slice(0, 30));
  const cands = n.candidates.length
    ? `<div style="display:flex;gap:4px;flex-wrap:wrap">${n.candidates.map((c, i) =>
        `<button data-canvas-pick="${n.id}:${i}" style="border:${i === n.selected ? "2px solid #2dd4bf" : "1px solid #555"};padding:1px;background:none;cursor:pointer">
         ${mediaThumb(c)}</button>`).join("")}</div>`
    : "";
  // 选图确认：展示上游候选图；无候选图明说，不假装（Build #17）
  let confirmHtml = "";
  if (n.kind === "confirm" && graph) {
    const upstream = graph.edges.filter((e) => e.toId === n.id)
      .map((e) => graph!.nodes.find((u) => u.id === e.fromId))
      .filter(Boolean) as CNode[];
    const imgs = upstream.flatMap((u) => [
      ...u.candidates,
      ...(u.output.match(/https?:\/\/[^\s"'<>）)]+/g) ?? []),
      ...(u.output.match(/cache:[A-Za-z0-9._-]+/g) ?? []),
    ]).filter((c, i, arr) => arr.indexOf(c) === i
      && /\.(png|jpe?g|webp|gif|bmp)(\?|$)/i.test(c));
    confirmHtml = imgs.length
      ? `<div style="font-size:11px;color:#fbbf24">候选图 ${imgs.length} 张（在上游出图节点点选采用版本）：</div>
         <div style="display:flex;gap:4px;flex-wrap:wrap">${imgs.map((c) =>
           c.startsWith("cache:")
             ? `<img data-cache-file="${esc(c.slice(6))}" style="width:56px;height:56px;object-fit:cover;border-radius:4px" />`
             : `<img src="${esc(c)}" style="width:56px;height:56px;object-fit:cover;border-radius:4px" />`).join("")}</div>`
      : `<div style="font-size:11px;color:#f87171">无候选图：上游尚未产出图片链接/附件，先运行上游出图节点，不要盲目确认。</div>`;
  }
  return `<div class="canvas-node" data-canvas-node="${n.id}"
    style="position:absolute;left:${n.x}px;top:${n.y}px;width:220px;background:#1b2432;color:#e5e7eb;
    border:2px solid ${selectedNode === n.id ? "#2dd4bf" : nodeGroup(n) ? groupColor(nodeGroup(n)) : KIND_COLOR[n.kind] ?? "#555"};
    border-radius:10px;padding:8px;cursor:grab;user-select:none">
    <div style="display:flex;justify-content:space-between">
      <strong style="font-size:13px">${esc(n.title)}</strong>
      <span style="font-size:11px;color:${KIND_COLOR[n.kind]}">${KIND_LABEL[n.kind] ?? n.kind}</span></div>
    <div style="font-size:11px;opacity:.75">${esc(n.status)}${n.retries ? ` · 重试 ${n.retries}/${n.maxRetries}` : ""}</div>
    <div style="font-size:12px;opacity:.9;max-height:54px;overflow:hidden">${esc(n.prompt)}</div>
    ${n.kind === "subcanvas" ? `<div style="font-size:11px;color:#2dd4bf">子项目：${esc(projects.find((p) => p.id === subRef(n))?.title ?? subRef(n) ?? "未选择")}（双击打开）</div>` : ""}
    ${n.output ? `<div style="font-size:11px;color:#93c5fd;max-height:60px;overflow:auto">${esc(n.output.slice(0, 300))}</div>` : ""}
    ${cands}${confirmHtml}
    <div style="display:flex;gap:4px;margin-top:4px">
      <button data-canvas-connect="${n.id}">${connectFrom === n.id ? "点目标节点…" : "连线→"}</button>
      <button data-canvas-delnode="${n.id}">删</button>
      ${n.status === "failed" || (n.status === "pending" && n.output.startsWith("失败："))
        ? `<button data-canvas-retry="${n.id}">重试</button>` : ""}
      ${n.status === "awaiting_confirm" && n.kind !== "subcanvas" ? `<button data-canvas-confirm="${n.id}">确认继续</button>` : ""}
      ${n.status === "awaiting_confirm" && n.kind === "subcanvas" ? `<span style="font-size:11px">子画布待确认，双击进入处理后重跑</span>` : ""}
    </div></div>`;
}

function edgesSvg(): string {
  if (!graph) return "";
  const byId = new Map(graph.nodes.map((n) => [n.id, n]));
  const paths = graph.edges.map((e) => {
    const a = byId.get(e.fromId); const b = byId.get(e.toId);
    if (!a || !b) return "";
    const x1 = a.x + 220, y1 = a.y + 40, x2 = b.x, y2 = b.y + 40;
    return `<path d="M${x1},${y1} C${x1 + 60},${y1} ${x2 - 60},${y2} ${x2},${y2}"
      stroke="#2dd4bf" fill="none" stroke-width="2" data-canvas-edge="${e.id}" style="cursor:pointer"/>`;
  }).join("");
  return `<svg style="position:absolute;left:-5000px;top:-5000px;width:10000px;height:10000px;overflow:visible;pointer-events:none">
    <g transform="translate(5000,5000)" style="pointer-events:auto">${paths}</g></svg>`;
}

function tracesHtml(traces: CTrace[]): string {
  if (!traces.length) return `<div class="aos-empty">暂无节点运行记录（运行后自动记录）</div>`;
  const t0 = Math.min(...traces.map((t) => t.startedAtMs));
  const span = Math.max(...traces.map((t) => t.startedAtMs + t.durationMs)) - t0 || 1;
  const color = (st: string) => st === "done" ? "#34d399" : st === "failed" ? "#f87171" : "#fbbf24";
  return traces.map((t) => {
    const left = Math.round((t.startedAtMs - t0) / span * 55);
    const width = Math.max(2, Math.round(t.durationMs / span * 55));
    return `<div style="font-size:12px;margin:3px 0">
      <span style="display:inline-block;width:150px;overflow:hidden;vertical-align:top">
        ${esc(t.nodeTitle || t.kind || "节点")} · ${esc(t.status)}${t.retries ? ` · 重试${t.retries}` : ""}</span>
      <span style="display:inline-block;width:55%;vertical-align:top">
        <span style="display:inline-block;margin-left:${left}%;width:${width}%;height:10px;
          background:${color(t.status)};border-radius:3px"></span></span>
      <span class="aos-meta">${t.durationMs}ms · ${new Date(t.startedAtMs).toLocaleTimeString()}
        ${t.source === "event" ? "· 事件账本" : ""}</span>
      ${t.inputSummary ? `<div class="aos-meta" style="margin-left:150px">入：${esc(t.inputSummary.slice(0, 160))}</div>` : ""}
      ${t.outputSummary ? `<div class="aos-meta" style="margin-left:150px">出：${esc(t.outputSummary.slice(0, 160))}</div>` : ""}
      ${t.error ? `<div class="aos-meta" style="margin-left:150px;color:#f87171">${esc(t.error.slice(0, 200))}</div>` : ""}
    </div>`;
  }).join("");
}

function appParamField(pm: CAppParam): string {
  const val = esc(canvasVars[pm.name] ?? pm.defaultValue);
  const label = `${esc(pm.label)}${pm.required ? " *" : ""}（{{${esc(pm.name)}}}）`;
  if (pm.paramType === "select" && pm.options.length) {
    return `<label style="font-size:12px">${label}
      <select class="aos-select" data-app-param="${esc(pm.name)}">
        ${pm.options.map((o) => `<option value="${esc(o)}" ${o === (canvasVars[pm.name] ?? pm.defaultValue) ? "selected" : ""}>${esc(o)}</option>`).join("")}
      </select></label>`;
  }
  if (pm.paramType === "bool") {
    return `<label class="aos-check"><input type="checkbox" data-app-param="${esc(pm.name)}"
      ${(canvasVars[pm.name] ?? pm.defaultValue) === "true" ? "checked" : ""} /> ${label}</label>`;
  }
  return `<label style="font-size:12px">${label}
    <input class="aos-input" data-app-param="${esc(pm.name)}"
      type="${pm.paramType === "number" ? "number" : "text"}" value="${val}" /></label>`;
}

function visibleNodes(): CNode[] {
  if (!graph) return [];
  // 虚拟化：只渲染视口内节点（anarlog 教训，避免 WebView 全量 DOM）
  const w = 1800 / view.scale, h = 900 / view.scale;
  const x0 = -view.x / view.scale - 300, y0 = -view.y / view.scale - 300;
  return graph.nodes.filter((n) => n.x >= x0 && n.x <= x0 + w && n.y >= y0 && n.y <= y0 + h);
}
const CAP_LABEL: Record<string, string> = { copy: "文案", image: "生图", video: "视频", review: "视觉审阅" };
const TASK_LABEL: Record<string, string> = { all: "全部", running: "执行中",
  awaiting_approval: "待审批", awaiting_pick: "待选图", awaiting_verify: "待核实",
  download_failed: "下载失败", failed: "失败", done: "已完成" };
function tabsHtml(): string {
  const tabs: [typeof canvasTab, string][] = [["apps", "我的应用"], ["recent", "最近项目"],
    ["pools", "能力池"], ["materials", "素材库"], ["tasks", "任务中心"]];
  return `<div class="aos-row" style="margin-bottom:8px">
    ${tabs.map(([k, label]) => `<button class="aos-btn ${canvasTab === k ? "primary" : ""}"
      data-canvas-tab="${k}">${label}</button>`).join("")}
    ${graph ? `<button class="aos-btn ${canvasTab === "editor" ? "primary" : ""}"
      data-canvas-tab="editor">画布：${esc(graph.project.title)}</button>` : ""}
    <button class="aos-btn" id="canvas-new-short">＋ 新建短片画布</button></div>`;
}
function appsHtml(): string {
  return `<section class="aos-card"><h3>创作工作台</h3>
    <div class="aos-sub">统一编排文本创作、多图筛选、图生视频与多 Agent 协作（能力池 ${pools.length} 个${pools.length ? "" : "，未配置：运行画布时将自动选在线账号，也可到「能力池」页签按文案/生图/视频配置指定账号"}）</div>
    ${message ? `<div class="aos-msg">${esc(message)}</div>` : ""}
    <div class="aos-grid">
      <div class="aos-item"><strong>无限画布工作流</strong>
        <div class="aos-meta">节点 DAG 编排脚本扩写、并发候选出图、并排选图确认与图生视频合成，SQLite 持久化与断点恢复。</div>
        <div class="aos-row"><button class="aos-btn primary" data-canvas-new="blank">＋ 新建空白画布</button>
        <button class="aos-btn" data-canvas-new="short_film">＋ 短片模板</button>
        <button class="aos-btn" data-canvas-new="vertical_30s">＋ 30s 竖屏多镜头模板</button>
        <button class="aos-btn primary" data-canvas-new="commerce_video">＋ 带货视频模板</button></div>
        <div class="aos-meta">带货视频：商品信息→卖点提炼→选题剧本→关键帧出图→选图确认→图生视频→导出成品（能力池路由文案/生图/视频）</div></div>
      <div class="aos-item"><strong>多屏协同工作台</strong>
        <div class="aos-meta">同屏并行操作多个 AI Agent、群聊与账号，适合实时对话与对比测试（见左侧「多屏工作台」）。</div></div>
    </div>
    <strong>最近画布项目 (${projects.length})</strong>
    <div class="aos-grid">${projects.slice(0, 6).map((pr) =>
      `<div class="aos-item"><button class="aos-title" data-canvas-open="${pr.id}">${esc(pr.title)}</button>
       <div class="aos-meta">v${pr.version ?? 1} · ${esc(pr.template)} · 更新于 ${new Date(pr.updatedAtMs).toLocaleString()}</div></div>`).join("")
      || `<div class="aos-empty">暂无项目</div>`}</div></section>`;
}
function recentHtml(): string {
  return `<section class="aos-card"><h3>最近项目</h3>
    <div class="aos-sub">所有无限画布项目本地持久化保存，应用重启不会丢失节点进度与原件。</div>
    <div class="aos-row"><button class="aos-btn" data-canvas-new="blank">＋ 新建空白画布</button>
    <button class="aos-btn" data-canvas-new="short_film">＋ 短片工作流模板</button></div>
    <div class="aos-grid">${projects.map((pr) =>
      `<div class="aos-item"><div class="aos-row"><button class="aos-title" data-canvas-open="${pr.id}">${esc(pr.title)}</button>
       <span class="aos-meta">v${pr.version ?? 1} · 预算≈${pr.budgetSpent}/${pr.budgetLimit}（估算） · 更新于 ${new Date(pr.updatedAtMs).toLocaleString()}</span>
       <button class="aos-btn" data-canvas-open="${pr.id}">进入画布</button>
       <button class="aos-btn" data-canvas-delproj="${pr.id}">删除</button></div></div>`).join("")
      || `<div class="aos-empty">暂无项目</div>`}</div></section>`;
}
function poolsHtml(): string {
  return `<section class="aos-card"><h3>能力池调度</h3>
    <div class="aos-sub">按「文案 / 生图 / 视频 / 视觉审阅」分组组织已登录账号，画布节点按优先级或并发负载路由执行。未绑定池时自动选择在线账号。</div>
    ${message ? `<div class="aos-msg">${esc(message)}</div>` : ""}
    <div class="aos-row">
      <input class="aos-input" id="pool-name" placeholder="池名，如：生图池" style="width:140px" value="${dv("pool-name")}" />
      <select class="aos-select" id="pool-cap" style="width:auto">
        ${Object.entries(CAP_LABEL).map(([k, v]) => `<option value="${k}">${v}</option>`).join("")}</select>
      <select class="aos-select" id="pool-strategy" style="width:auto">
        <option value="priority">按优先级</option><option value="load">按并发负载</option></select>
      <button class="aos-btn primary" id="pool-create">＋ 新建能力池</button></div>
    <div class="aos-grid">${pools.map((pool) =>
      `<div class="aos-item"><strong>${esc(pool.name)}</strong>
       <span class="aos-meta">${CAP_LABEL[pool.capability] ?? pool.capability} · ${pool.strategy === "load" ? "负载路由" : "优先级路由"} · ${pool.members.length} 个账号</span>
       ${pool.members.map((m) => `<div class="aos-meta">优先级 ${m.priority} · ${esc(m.label || m.accountUuid)}（${esc(m.providerId)}）</div>`).join("")}
       <div class="aos-row">
         <input class="aos-input" id="pool-m-provider-${pool.id}" placeholder="providerId" style="width:110px" value="${dv(`pool-m-provider-${pool.id}`)}" />
         <input class="aos-input" id="pool-m-uuid-${pool.id}" placeholder="账号 uuid" style="width:180px" value="${dv(`pool-m-uuid-${pool.id}`)}" />
         <input class="aos-input" id="pool-m-label-${pool.id}" placeholder="备注名" style="width:110px" value="${dv(`pool-m-label-${pool.id}`)}" />
         <input class="aos-input" id="pool-m-pri-${pool.id}" type="number" value="1" style="width:60px" />
         <button class="aos-btn" data-pool-add="${pool.id}">加入账号</button>
         <button class="aos-btn" data-pool-del="${pool.id}">删除池</button></div></div>`).join("")
      || `<div class="aos-empty">尚未配置能力池（0 个）。不配置也能运行：画布会按文案/生图/视频自动选在线账号（已登录且配额未满）。
        如需指定账号：先填池名建池（如「生图池」选生图），再把「账号」页的 providerId 与账号 uuid 加入池。</div>`}</div></section>`;
}
function materialsHtml(): string {
  const list = materials.filter((m) => materialFilter === "all"
    || (materialFilter === "image" && /image|ai_image/.test(m.kind))
    || (materialFilter === "video" && /video/.test(m.kind)));
  return `<section class="aos-card"><h3>素材库 (${materials.length})</h3>
    <div class="aos-sub">按 SHA-256 去重保存导入与生成的无损原件（图片 / 视频），支持原图预览与批量导出。</div>
    <div class="aos-row">
      ${[["all", "全部"], ["image", "图片"], ["video", "视频"]].map(([k, v]) =>
        `<button class="aos-btn ${materialFilter === k ? "primary" : ""}" data-material-filter="${k}">${v}</button>`).join("")}
      <input class="aos-input" id="material-import-name" placeholder="素材名" style="width:130px" value="${dv("material-import-name")}" />
      <input class="aos-input" id="material-import-content" placeholder="素材 URL 或文本内容" style="flex:1;width:auto" value="${dv("material-import-content")}" />
      <button class="aos-btn" id="material-import">导入素材</button>
      <button class="aos-btn" id="material-export">导出全部原件</button></div>
    <div class="aos-grid">${list.map((m) =>
      `<div class="aos-item">[${esc(m.kind)}] ${esc(m.name)}
       <div class="aos-meta">SHA-256 ${esc((m.hash ?? "").slice(0, 12))}… · ${new Date(m.createdAtMs).toLocaleString()}</div>
       ${/^https?:/.test(m.content) && /image|ai_image/.test(m.kind)
         ? `<img src="${esc(m.content)}" style="max-width:180px;border-radius:6px" />`
         : `<div class="aos-meta">${esc(m.content.slice(0, 160))}</div>`}</div>`).join("")
      || `<div class="aos-empty">当前筛选下暂无素材，可导入或运行工作流生成作品。</div>`}</div></section>`;
}
function tasksHtml(): string {
  return `<section class="aos-card"><h3>任务中心 (${taskItems.length})</h3>
    <div class="aos-sub">统一追踪远端创作队列、工具审批卡点、断网重连核实与失败原件重下。</div>
    <div class="aos-row">${Object.entries(TASK_LABEL).map(([k, v]) =>
      `<button class="aos-btn ${taskFilter === k ? "primary" : ""}" data-task-filter="${k}">${v}</button>`).join("")}</div>
    <div class="aos-grid">${taskItems.map((t) =>
      `<div class="aos-item"><button class="aos-title" data-canvas-open="${t.projectId}">${esc(t.projectTitle)}</button>
       <span class="aos-meta">${esc(t.nodeTitle)}（${esc(KIND_LABEL[t.kind] ?? t.kind)}）· ${TASK_LABEL[t.status] ?? t.status}</span>
       <div class="aos-meta">${esc(t.detail)}</div></div>`).join("")
      || `<div class="aos-empty">当前筛选下暂无任务记录。</div>`}</div></section>`;
}
function panelHtml(): string {
  if (canvasTab !== "editor") {
    const body = canvasTab === "apps" ? appsHtml() : canvasTab === "recent" ? recentHtml()
      : canvasTab === "pools" ? poolsHtml() : canvasTab === "materials" ? materialsHtml() : tasksHtml();
    return `<div class="aos-wrap">${tabsHtml()}${body}</div>`;
  }
  const projRows = projects.map((p) =>
    `<div class="aos-item"><div class="aos-row"><button class="aos-title" data-canvas-open="${p.id}">${esc(p.title)}</button>
     <span class="aos-meta">${esc(p.template)} · 预算≈${p.budgetSpent}/${p.budgetLimit}（估算）</span>
     <button class="aos-btn" data-canvas-delproj="${p.id}">删</button></div></div>`).join("");
  const sel = graph?.nodes.find((n) => n.id === selectedNode);
  return `<div class="aos-wrap">${tabsHtml()}
    <section class="aos-card"><h3>创作工作台</h3>
    ${message ? `<div class="aos-msg">${esc(message)}</div>` : ""}
    <div class="aos-row">
      <input class="aos-input" style="flex:1;width:auto" id="canvas-title" placeholder="项目名，如：产品短片" value="${dv("canvas-title")}" />
      <select class="aos-select" style="width:auto" id="canvas-template">
        <option value="short_film">短片模板</option>
        <option value="vertical_30s">30s 竖屏多镜头模板</option>
        <option value="commerce_video">带货视频模板</option>
        <option value="blank">空白画布</option>
      </select>
      <input class="aos-input" id="canvas-budget" type="number" value="10" min="0" style="width:80px" title="预算上限" />
      <button class="aos-btn primary" id="canvas-create">新建项目</button>
      <button class="aos-btn" id="canvas-refresh">刷新</button>
    </div>
    <div class="aos-grid">${projRows || `<div class="aos-empty">暂无项目（最近项目会出现在这里）</div>`}</div>
    <div class="aos-row"><textarea class="aos-input" id="canvas-import-text" rows="2" style="flex:1"
      placeholder="粘贴画布模板 JSON 导入（本地分享）"></textarea>
      <button class="aos-btn" id="canvas-import">导入模板</button></div></section>
    ${graph ? `
    <section class="aos-card"><div class="aos-row">
      <strong>${esc(graph.project.title)}</strong>
      <span class="aos-meta">已保存 v${graph.project.version ?? 1} · ${Math.round(view.scale * 100)}%</span>
      <button class="aos-btn" id="canvas-save-version">保存</button>
      <button class="aos-btn" id="canvas-fit">适应画布</button>
      ${["text", "material_input", "ai_write", "ai_image", "confirm", "ai_video", "export", "group"]
        .map((k) => `<button class="aos-btn" data-canvas-add="${k}">+${KIND_LABEL[k]}</button>`).join("")}
      <details style="display:inline"><summary style="cursor:pointer;font-size:12px">更多节点</summary>
      ${Object.keys(KIND_LABEL).filter((k) => !["text", "material_input", "ai_write", "ai_image", "confirm", "ai_video", "export", "group"].includes(k))
        .map((k) => `<button class="aos-btn" data-canvas-add="${k}">+${KIND_LABEL[k]}</button>`).join("")}</details>
      <input class="aos-input" id="canvas-provider" placeholder="providerId（留空自动选）" style="width:150px" value="${dv("canvas-provider")}" />
      <input class="aos-input" id="canvas-account" placeholder="已登录账号 uuid（留空自动选）" style="width:210px" value="${dv("canvas-account")}" />
      <span class="aos-meta">${pools.length ? `能力池 ${pools.length} 个，按文案/生图/视频路由` : "能力池未配置（0 个）：留空将自动选在线账号，或到「能力池」页签配置"}</span>
      <button class="aos-btn primary" id="canvas-run" ${running ? "disabled" : ""}>▶ 运行画布</button>
      <button class="aos-btn" id="canvas-appmode">${appMode ? "退出 App Mode" : "App Mode 参数面板"}</button>
      <button class="aos-btn" id="canvas-togoal">转为目标任务图</button>
      <select class="aos-select" style="width:auto" id="canvas-goal-pick"><option value="">目标图→画布…</option></select>
      <button class="aos-btn" id="canvas-fromgoal">载入</button>
      <button class="aos-btn" id="canvas-snap-save">存版本快照</button>
      <button class="aos-btn" id="canvas-reset">重置全部节点</button>
      <button class="aos-btn" id="canvas-export">导出模板JSON（脱敏+溯源）</button>
      <button class="aos-btn" id="canvas-prov-view">产物溯源</button>
      <button class="aos-btn" id="canvas-prov-export">复制产物Markdown（带溯源）</button>
    </div>
    ${canvasProvenance ? `<div style="border:1px solid #334155;padding:8px;border-radius:8px;margin:8px 0">
      <strong>产物溯源（脱敏）：${esc(canvasProvenance.title)}</strong>
      <div class="aos-meta">模板 ${esc(canvasProvenance.template)} · 生成 ${new Date(canvasProvenance.generatedAtMs).toLocaleString()}
      · 总成本 ${canvasProvenance.totalCost.toFixed(2)} · ${esc(canvasProvenance.note)}</div>
      ${canvasProvenance.nodeChain.map((n, i) => `<div style="font-size:12px">${i + 1}. ${esc(n.title)}（${esc(n.kind)}）${esc(n.status)}
        · 账号类型 ${esc(n.providerType || "-")}${n.model ? ` · 模型 ${esc(n.model)}` : ""}
        ${n.dependsOnTitles.length ? ` · 依赖 ${n.dependsOnTitles.map(esc).join("、")}` : ""}</div>`).join("")}
    </div>` : ""}
    ${snapshots.length ? `<div class="aos-grid">${snapshots.map((sn) =>
      `<div class="aos-item"><div class="aos-meta">${esc(sn.label)} · ${new Date(sn.createdAtMs).toLocaleString()}
       <button class="aos-btn" data-canvas-snap-restore="${sn.id}">恢复</button>
       <button class="aos-btn" data-canvas-snap-del="${sn.id}">删</button></div></div>`).join("")}</div>` : ""}
    <div class="aos-row">
    </div>
    <div class="aos-row"><span class="aos-meta">变量（prompt 中 {{名}} 引用）：</span>
      <input class="aos-input" id="canvas-var-name" style="width:120px" placeholder="变量名" value="${dv("canvas-var-name")}" />
      <input class="aos-input" id="canvas-var-value" style="flex:1;width:auto" placeholder="变量值" value="${dv("canvas-var-value")}" />
      <button class="aos-btn" id="canvas-var-set">设置变量</button>
      <input class="aos-input" id="canvas-group-name" style="width:110px" placeholder="分组名" value="${dv("canvas-group-name")}" />
      <button class="aos-btn" id="canvas-group-collapse">分组折叠为子画布</button>
      <span class="aos-meta">${Object.entries(canvasVars).map(([k, v]) => `{{${esc(k)}}}=${esc(v)}`).join(" · ")}</span>
    </div>
    ${appMode ? `<div style="display:grid;gap:8px;border:1px solid #2dd4bf;padding:10px;border-radius:8px;margin:8px 0">
      <strong>App Mode：${esc(graph.project.title)}</strong>
      <div class="aos-sub">只填暴露参数即可运行，内部节点细节已隐藏。参数来自变量总线、prompt 的 {{变量}} 与节点 config.expose 声明。</div>
      ${canvasAppParams.length ? canvasAppParams.map(appParamField).join("")
        : `<div class="aos-empty">暂无暴露参数（在 prompt 中写 {{变量}} 或设置变量后出现）</div>`}
      <div class="aos-row">
        <input class="aos-input" id="canvas-app-provider" placeholder="providerId（确定性节点可空）" style="width:180px" value="${dv("canvas-app-provider")}" />
        <input class="aos-input" id="canvas-app-account" placeholder="已登录账号 uuid（确定性节点可空）" style="width:220px" value="${dv("canvas-app-account")}" />
        <button class="aos-btn primary" id="canvas-app-run" ${running ? "disabled" : ""}>填参运行</button>
      </div>
      <div><strong>运行结果</strong>${graph.nodes.filter((n) => n.status === "done" && n.output.trim())
        .map((n) => `<div style="font-size:12px">[${esc(KIND_LABEL[n.kind] ?? n.kind)}] ${esc(n.title)}：${esc(n.output.slice(0, 400))}</div>`).join("")
        || `<div class="aos-empty">暂无结果</div>`}</div>
    </div>` : ""}
    ${appMode ? "" : `
    <div id="canvas-stage" style="position:relative;height:520px;overflow:hidden;background:#0d1522;
      background-image:radial-gradient(#24344d 1px,transparent 1px);background-size:24px 24px;border-radius:10px;cursor:move">
      <div id="canvas-world" style="position:absolute;left:0;top:0;transform-origin:0 0;
        transform:translate(${view.x}px,${view.y}px) scale(${view.scale})">
        ${edgesSvg()}${visibleNodes().map(nodeHtml).join("")}
      </div>
    </div>
    <div style="font-size:11px;opacity:.7">拖空白处平移 · 滚轮缩放 · 拖节点移动 · 「连线→」后点目标节点 · 点连线删除</div>
    ${sel ? `<div style="display:grid;gap:6px;border:1px solid #334155;padding:8px;border-radius:8px">
      <strong>编辑节点：${esc(sel.title)}</strong>
      <input id="canvas-node-title" value="${dvNode("canvas-node-title", sel.title)}" />
      <textarea id="canvas-node-prompt" rows="3">${dvNode("canvas-node-prompt", sel.prompt)}</textarea>
      <label style="font-size:12px">候选数（出图/视频并发候选）
        <input id="canvas-node-cands" type="number" min="1" max="8" style="width:60px"
          value="${(() => { try { return JSON.parse(sel.config || "{}").candidateCount ?? 1; } catch { return 1; } })()}" /></label>
      ${(sel.kind === "ai_image" || sel.kind === "ai_video") ? `<label style="font-size:12px">画幅比例
        <select id="canvas-node-aspect">
          ${["16:9", "9:16", "1:1", "4:3", "3:4"].map((r) =>
            `<option value="${r}" ${r === cfgOf(sel).aspectRatio ? "selected" : ""}>${r}</option>`).join("")}
        </select></label>` : ""}
      <label style="font-size:12px">验收标准（任务契约）
        <input id="canvas-node-acceptance" value="${esc(String((cfgOf(sel).contract as Record<string, unknown> | undefined)?.acceptance ?? ""))}" placeholder="如：候选图≥2 且与脚本一致" /></label>
      <label style="font-size:12px">Token 预算（0=不限）
        <input id="canvas-node-tokenbudget" type="number" min="0" style="width:90px"
          value="${Number((cfgOf(sel).contract as Record<string, unknown> | undefined)?.tokenBudget ?? 0)}" /></label>
      <label class="aos-check"><input type="checkbox" id="canvas-node-autoapprove"
        ${cfgOf(sel).autoApprove ? "checked" : ""} /> 自动审批安全工具调用（跳过人工确认，默认关）</label>
      <div class="aos-row">
        <button class="aos-btn" id="canvas-node-run-one">运行当前节点</button>
        <button class="aos-btn" id="canvas-node-run-from">从此向后运行</button>
        <button class="aos-btn" id="canvas-node-redo">重做一版</button>
      </div>
      ${sel.kind === "subcanvas" ? `<label style="font-size:12px">子画布项目
        <select id="canvas-node-sub">
          <option value="">选择子项目…</option>
          ${projects.filter((p) => p.id !== graph!.project.id).map((p) =>
            `<option value="${p.id}" ${p.id === subRef(sel) ? "selected" : ""}>${esc(p.title)}</option>`).join("")}
        </select></label>` : ""}
      ${sel.kind === "condition" ? `<label style="font-size:12px">条件类型
        <select id="canvas-node-condtype">
          ${["contains", "not_contains", "regex", "len_gt", "always"].map((t) =>
            `<option value="${t}" ${t === cfgOf(sel).condType ? "selected" : ""}>${t}</option>`).join("")}
        </select></label>
      <label style="font-size:12px">条件表达式（上游产物包含…）
        <input id="canvas-node-condexpr" value="${esc(String(cfgOf(sel).condExpr ?? ""))}" /></label>` : ""}
      ${sel.kind === "loop" ? `<label style="font-size:12px">最大迭代
        <input id="canvas-node-loopmax" type="number" min="1" max="10" style="width:60px"
          value="${Number(cfgOf(sel).maxIterations ?? 3)}" /></label>
      <label style="font-size:12px">终止包含关键词
        <input id="canvas-node-loopuntil" value="${esc(String(cfgOf(sel).untilContains ?? ""))}" placeholder="如：完成" /></label>` : ""}
      <label style="font-size:12px">分支条件 when（上游条件节点结果）
        <select id="canvas-node-when">
          <option value="" ${!cfgOf(sel).when ? "selected" : ""}>无条件</option>
          <option value="true" ${cfgOf(sel).when === "true" ? "selected" : ""}>条件为真时运行</option>
          <option value="false" ${cfgOf(sel).when === "false" ? "selected" : ""}>条件为假时运行</option>
        </select></label>
      <div style="font-size:12px">
        <label><input type="checkbox" id="canvas-node-pinned" ${cfgOf(sel).pinned ? "checked" : ""} /> Pin固定输出</label>
        <label><input type="checkbox" id="canvas-node-bypass" ${cfgOf(sel).bypass ? "checked" : ""} /> Bypass直通</label>
        <label><input type="checkbox" id="canvas-node-muted" ${cfgOf(sel).muted ? "checked" : ""} /> Mute静音</label>
      </div>
      ${sel.kind === "aggregate" ? `<label style="font-size:12px">聚合方式
        <select id="canvas-node-aggmode">
          ${["join", "concat", "first_nonempty", "list", "json_merge", "numbered", "json_array"].map((m) =>
            `<option value="${m}" ${m === cfgOf(sel).aggregateMode ? "selected" : ""}>${m}</option>`).join("")}
        </select></label>
      <label style="font-size:12px">json_merge 冲突策略
        <select id="canvas-node-aggconflict">
          ${["last", "first", "error", "concat"].map((m) =>
            `<option value="${m}" ${m === cfgOf(sel).conflict ? "selected" : ""}>${m}</option>`).join("")}
        </select></label>
      <label style="font-size:12px">变量总线来源 sources（逗号分隔变量名）
        <input id="canvas-node-aggsources" value="${esc(Array.isArray(cfgOf(sel).sources) ? (cfgOf(sel).sources as string[]).join(",") : "")}" placeholder="如：category,params" /></label>
      <label style="font-size:12px">输出变量 outputVar（写回变量总线）
        <input id="canvas-node-outputvar" value="${esc(String(cfgOf(sel).outputVar ?? "merged"))}" /></label>` : ""}
      ${sel.kind === "classify" || sel.kind === "extract" ? `
      <label style="font-size:12px">${sel.kind === "classify"
        ? "分类 config JSON：categories[{name,keywords,weight}]、defaultCategory、mode(rule/account)、outputVar；下游节点 when 填类别名分支"
        : "提取 config JSON：fields[{name,type,required,pattern,aliases,default}]、outputVar；字段写回变量总线"}
        <textarea id="canvas-node-configjson" rows="5">${esc(sel.config)}</textarea></label>` : ""}
      ${sel.kind === "mcp_tool" ? `
      <label style="font-size:12px">外部 MCP server（在「目标」页 MCP 卡片登记）
        <select id="canvas-node-mcp-server">
          <option value="">选择 server…</option>
          ${mcpServersCanvas.map((sv) => `<option value="${sv.id}"
            ${sv.id === cfgOf(sel).serverId ? "selected" : ""}>${esc(sv.name)}（${sv.tools.map((x) => esc(x.name)).join("、") || "未发现工具"}）</option>`).join("")}
        </select></label>
      <label style="font-size:12px">工具名
        <input id="canvas-node-mcp-tool" value="${esc(String(cfgOf(sel).tool ?? ""))}" /></label>
      <label style="font-size:12px">arguments JSON（值 "{{input}}" = 上游产物）
        <textarea id="canvas-node-mcp-args" rows="3">${esc(JSON.stringify(cfgOf(sel).arguments ?? {}, null, 1))}</textarea></label>
      <label style="font-size:12px">超时秒
        <input id="canvas-node-mcp-timeout" type="number" min="1" max="120" style="width:70px"
          value="${Number(cfgOf(sel).timeoutSecs ?? 30)}" /></label>` : ""}
      <button id="canvas-node-reset-down">从此节点局部重跑（下游重置）</button>
      <label style="font-size:12px">人工编辑中间结果（保存为完成，下游据此继续）
        <textarea id="canvas-node-output" rows="2">${dvNode("canvas-node-output", sel.output)}</textarea></label>
      <button id="canvas-node-save-output">保存中间结果</button>
      <label style="font-size:12px">分组名（同组同色边框）
        <input id="canvas-node-group" value="${esc(nodeGroup(sel))}" placeholder="如：镜头组" /></label>
      <button id="canvas-node-save">保存节点</button></div>` : ""}
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px">
      <div><strong>任务中心</strong>${runs.map((r) =>
        `<div style="font-size:12px">${new Date(r.startedAtMs).toLocaleString()} · ${esc(r.status)} ${esc(r.note)}</div>`).join("") || "<div>暂无运行记录</div>"}</div>
      <div><strong>素材库</strong>${materials.slice(0, 30).map((m) =>
        `<div style="font-size:12px">[${esc(m.kind)}] ${esc(m.name)}：${esc(m.content.slice(0, 80))}</div>`).join("") || "<div>暂无素材</div>"}</div>
    </div>`}
    <div style="margin-top:10px"><div class="aos-row"><strong>节点 Traces</strong>
      <span class="aos-meta">时间线 + 耗时条（开始/耗时/状态/重试/入出摘要）</span>
      <button class="aos-btn" id="canvas-traces-clear">清空记录</button></div>
      ${tracesHtml(canvasTraces)}</div>` : ""}
  </div>`;
}

function paint(): void {
  const el = document.getElementById("canvas-panel");
  if (el) {
    captureDrafts();
    el.innerHTML = panelHtml();
    restoreDrafts();
    bindStage(); void fillGoalPick();
  }
}

async function fillGoalPick(): Promise<void> {
  const sel = document.getElementById("canvas-goal-pick") as HTMLSelectElement | null;
  if (!sel || sel.options.length > 1) return;
  const goals = await invoke<{ id: string; title: string }[]>("agentos_list_goals").catch(() => []);
  for (const g of goals) {
    const o = document.createElement("option"); o.value = g.id; o.textContent = g.title; sel.appendChild(o);
  }
}

export function renderCanvasTab(): string {
  captureDrafts(); // 主界面重渲染前先存草稿，panelHtml 用 dv() 回填
  void refresh();
  return `<div id="canvas-panel">${panelHtml()}</div>`;
}

// ---- 平移/缩放/拖拽 ----
function bindStage(): void {
  const stage = document.getElementById("canvas-stage");
  const world = document.getElementById("canvas-world");
  if (!stage || !world || !graph) return;
  const apply = () => { world.style.transform = `translate(${view.x}px,${view.y}px) scale(${view.scale})`; };
  stage.onwheel = (ev) => {
    ev.preventDefault();
    view.scale = Math.min(2.5, Math.max(0.2, view.scale * (ev.deltaY < 0 ? 1.1 : 0.9)));
    apply(); saveViewport();
  };
  stage.onpointerdown = (ev) => {
    const nodeEl = (ev.target as HTMLElement).closest<HTMLElement>("[data-canvas-node]");
    const startX = ev.clientX, startY = ev.clientY;
    if (nodeEl && !(ev.target as HTMLElement).closest("button")) {
      const node = graph!.nodes.find((n) => n.id === nodeEl.dataset.canvasNode);
      if (!node) return;
      selectedNode = node.id;
      const ox = node.x, oy = node.y;
      const move = (e: PointerEvent) => {
        node.x = ox + (e.clientX - startX) / view.scale;
        node.y = oy + (e.clientY - startY) / view.scale;
        nodeEl.style.left = `${node.x}px`; nodeEl.style.top = `${node.y}px`;
      };
      const up = () => {
        window.removeEventListener("pointermove", move);
        window.removeEventListener("pointerup", up);
        void invoke("agentos_canvas_upsert_node", { node }).then(paint);
      };
      window.addEventListener("pointermove", move);
      window.addEventListener("pointerup", up);
      paint();
    } else if (!nodeEl) {
      const ox = view.x, oy = view.y;
      const move = (e: PointerEvent) => { view.x = ox + e.clientX - startX; view.y = oy + e.clientY - startY; apply(); };
      const up = () => {
        window.removeEventListener("pointermove", move);
        window.removeEventListener("pointerup", up);
        saveViewport();
      };
      window.addEventListener("pointermove", move);
      window.addEventListener("pointerup", up);
    }
  };
}

let viewportTimer: ReturnType<typeof setTimeout> | undefined;
function saveViewport(): void {
  if (!graph) return;
  clearTimeout(viewportTimer);
  viewportTimer = setTimeout(() => {
    void invoke("agentos_canvas_save_viewport", {
      projectId: graph!.project.id, viewport: JSON.stringify(view),
      title: graph!.project.title, budgetLimit: graph!.project.budgetLimit,
    }).catch(() => {});
  }, 600);
}

// ---- 执行引擎（阶段B）：拓扑推进，text 复用账号派发，媒体节点可插拔执行器 ----
type SnapMsg = { role: string; content: string; status: string; createdAtMs: number;
  error?: string | null;
  media?: { kind: string; url: string; localPath?: string | null }[] };
type Snap = { cueDirectChats?: { providerId?: string; accountUuid: string; messages: SnapMsg[] }[];
  accounts?: { providerId: string; uuid: string; alias?: string;
    authState?: string; quotaPercent?: number | null }[] };

type ReplyFull = { content: string; mediaUrls: string[] };
async function waitReplyFull(
  providerId: string, uuid: string, sinceMs: number, label = "",
): Promise<ReplyFull> {
  // 轮询快照等账号回复：error/needs_auth/waiting_approval 立即明确失败，
  // 不再空等 6 分钟（Build #17 超时根因之一：旧版只认 streaming/pending/sending）。
  for (let i = 0; i < 120; i++) {
    await new Promise((r) => setTimeout(r, 3000));
    const snap = await invoke<Snap>("get_manager_state").catch(() => null);
    const chat = snap?.cueDirectChats?.find((c) =>
      c.accountUuid === uuid
      && ((c.providerId ?? "") === providerId || !c.providerId));
    const since = chat?.messages.filter(
      (m) => m.role === "assistant" && m.createdAtMs >= sinceMs) ?? [];
    const failed = since.filter(
      (m) => ["error", "needs_auth"].includes(m.status)).pop();
    if (failed) {
      throw new Error(failed.status === "needs_auth"
        ? `账号 ${providerId} 登录已失效（needs_auth）：请到「账号」重新登录后，点节点「重试」或再运行画布（已填内容保留）`
        : `账号 ${providerId} 派发失败：${failed.error || failed.content || failed.status}。可换账号或点「重试」`);
    }
    if (since.some((m) => m.status === "waiting_approval")) {
      throw new Error(`账号 ${providerId} 等待授权确认（waiting_approval）：请到该账号会话处理授权后，点节点「重试」（未继续空等）`);
    }
    const msg = since.filter((m) =>
      m.content.trim() || (m.media?.length ?? 0) > 0).pop();
    // 同 agentos.ts：聚合本轮全部消息媒体，localPath 转 cache: 引用
    // （Muse 落盘后 url 清空，旧版只取最后一条 url 会丢真图）。
    const mediaRefs: string[] = [];
    for (const m of since) {
      for (const a of m.media ?? []) {
        const ref = a.url?.trim()
          ? a.url.trim()
          : a.localPath?.trim() ? `cache:${a.localPath.trim()}` : "";
        if (ref && !mediaRefs.includes(ref)) mediaRefs.push(ref);
      }
    }
    if (msg && !["streaming", "pending", "sending", "queued"]
      .includes(msg.status)) {
      return { content: msg.content, mediaUrls: mediaRefs };
    }
    if (label && i > 0 && i % 5 === 0) {
      message = `${label}：等待账号 ${providerId} 回复已 ${(i + 1) * 3} 秒（最长 360 秒）…`;
      paint();
    }
  }
  throw new Error(
    `等待账号 ${providerId} 回复超时（360 秒）：账号可能未真正派发、协议无响应或生成过慢。` +
    `已完成节点与已填内容保留，可换账号后点节点「重试」或再运行画布续跑`);
}
async function waitReply(providerId: string, uuid: string, sinceMs: number): Promise<string> {
  const r = await waitReplyFull(providerId, uuid, sinceMs);
  return r.mediaUrls.length
    ? `${r.content}\n【媒体附件】\n${r.mediaUrls.join("\n")}` : r.content;
}

function extractUrls(text: string): string[] {
  return text.match(/https?:\/\/[^\s"'<>）)]+/g) ?? [];
}

/// 可插拔媒体执行器：默认走已登录账号派发（让账号出图/出视频并回链接）；
/// 无账号时明确报错，绝不假装成功。后续可在此接入专用生图/生视频 API。
async function runMediaNode(
  node: CNode, prompt: string, providerId: string, uuid: string,
): Promise<{ urls: string[]; calls: number }> {
  if (!providerId || !uuid) {
    throw new Error(
      `节点「${node.title}」无可用账号：能力池未配置且无在线账号。` +
      `请先登录账号，或在画布上方填 providerId + 账号 uuid，或到「能力池」页签配置生图/视频池`);
  }
  let count = 1;
  let aspect = "";
  try {
    const cfg = JSON.parse(node.config || "{}");
    count = Math.max(1, Math.min(8, cfg.candidateCount ?? 1));
    aspect = String(cfg.aspectRatio ?? "");
  } catch { /* keep defaults */ }
  const kindWord = node.kind === "ai_image" ? "图片" : "视频";
  const urls: string[] = [];
  // 候选串行派发同一账号：并发发送会互相顶掉/回填同一条回复（旧版问题）
  for (let i = 0; i < count; i++) {
    const since = Date.now();
    await invoke("send_direct_message", {
      providerId, uuid,
      content: `请直接生成${kindWord}（候选 ${i + 1}/${count}${aspect ? `，画幅 ${aspect}` : ""}），不要只给提示词或文字描述：${prompt}\n生成后请直接给出${kindWord}链接（URL）或以${kindWord}附件返回。`,
      attachments: undefined,
    });
    const reply = await waitReplyFull(providerId, uuid, since,
      `节点「${node.title}」候选 ${i + 1}/${count}`);
    const found = [...reply.mediaUrls, ...extractUrls(reply.content)]
      .filter((u, idx, arr) => arr.indexOf(u) === idx);
    const matched = found.filter((u) => node.kind === "ai_image"
      ? /\.(png|jpe?g|webp|gif|bmp)(\?|$)/i.test(u) || reply.mediaUrls.includes(u)
      : /\.(mp4|mov|webm|m3u8)(\?|$)/i.test(u) || reply.mediaUrls.includes(u));
    urls.push(...matched.filter((u) => !urls.includes(u)));
  }
  if (urls.length === 0) {
    throw new Error(
      `节点「${node.title}」账号回复未包含${kindWord}链接/附件，未假装成功。` +
      `该账号可能不支持生成${kindWord}，请换生图/视频能力池账号后重试`);
  }
  return { urls, calls: count };
}

// 递归执行项目（含子画布展开）：chain 防递归环，depth 上限 5。
// 返回 "done" | "paused"（选图确认暂停，含子画布内暂停）。
type RoutedAcc = { providerId: string; accountUuid: string; label: string };
type AccountsByCap = Partial<Record<"copy" | "image" | "video", RoutedAcc>>;
function accFor(node: CNode, providerId: string, uuid: string,
                byCap: AccountsByCap): { pid: string; uid: string } {
  const cap = node.kind === "ai_image" ? "image"
    : node.kind === "ai_video" ? "video" : "copy";
  const routed = byCap[cap];
  return {
    pid: node.providerId || routed?.providerId || providerId,
    uid: node.accountUuid || routed?.accountUuid || uuid,
  };
}
async function runProject(
  projectId: string, providerId: string, uuid: string,
  depth: number, chain: Set<string>, byCap: AccountsByCap = {},
): Promise<string> {
  if (depth > 5) throw new Error("子画布嵌套超过 5 层");
  if (chain.has(projectId)) throw new Error("子画布引用成环");
  chain.add(projectId);
  try {
    await invoke("agentos_canvas_validate_subcanvas", { projectId });
    await invoke("agentos_canvas_run_start", { projectId });
    for (let round = 0; round < 30; round++) {
      const plan = await invoke<{ node: CNode; prompt: string }[]>(
        "agentos_canvas_run_plan", { projectId });
      if (plan.length === 0) break;
      let paused = false;
      await Promise.all(plan.map(async (item) => {
        const node = item.node;
        const traceStart = Date.now();
        let nodePaused = false;
        const recordTrace = (status: string, output: string, error: string) =>
          void invoke("agentos_trace_record", { scope: "canvas",
            ownerId: projectId, nodeId: node.id, nodeTitle: node.title,
            kind: node.kind, status, startedAtMs: traceStart,
            inputSummary: item.prompt.slice(0, 300),
            outputSummary: output.slice(0, 300),
            retries: node.retries, error }).catch(() => {});
        try {
          if (node.kind === "confirm") {
            await invoke("agentos_canvas_node_status",
              { nodeId: node.id, status: "awaiting_confirm", output: node.output });
            paused = true; nodePaused = true;
            return;
          }
          if (node.kind === "subcanvas") {
            const subId = subRef(node);
            if (!subId) throw new Error(`子画布节点「${node.title}」未选择子项目`);
            const subStatus = await runProject(subId, providerId, uuid, depth + 1, new Set(chain), byCap);
            if (subStatus === "paused") {
              await invoke("agentos_canvas_node_status",
                { nodeId: node.id, status: "awaiting_confirm", output: "子画布暂停在选图确认" });
              paused = true; nodePaused = true;
              return;
            }
            const sub = await invoke<CGraph>("agentos_canvas_get", { projectId: subId });
            const failed = sub.nodes.filter((n) => n.status === "failed");
            if (failed.length) {
              throw new Error(`子画布「${sub.project.title}」有 ${failed.length} 个节点失败`);
            }
            const exports = sub.nodes.filter((n) => n.kind === "export" && n.status === "done" && n.output.trim());
            const picked = exports.length ? exports
              : sub.nodes.filter((n) => n.status === "done" && n.output.trim());
            const summary = picked.map((n) => `【${n.title}】${n.output}`).join("\n")
              || "（子画布无产物）";
            await invoke("agentos_canvas_complete_node",
              { nodeId: node.id, output: summary, candidates: [], cost: 0 });
            return;
          }
          if (node.kind === "condition") {
            await invoke("agentos_canvas_eval_condition", { nodeId: node.id });
            return;
          }
          if (node.kind === "loop") {
            const { pid, uid } = accFor(node, providerId, uuid, byCap);
            if (!pid || !uid) throw new Error(`循环节点「${node.title}」未指派已登录账号`);
            const maxIter = Math.max(1, Math.min(10, Number(cfgOf(node).maxIterations ?? 3)));
            const until = String(cfgOf(node).untilContains ?? "");
            let acc = "";
            let iters = 0;
            for (let i = 1; i <= maxIter; i++) {
              iters = i;
              const since = Date.now();
              await invoke("send_direct_message", { providerId: pid, uuid: uid,
                content: `${item.prompt}\n（第 ${i}/${maxIter} 轮${acc ? `，上一轮结果：${acc.slice(0, 1000)}，请改进` : ""}）`,
                attachments: undefined });
              acc = await waitReply(pid, uid, since);
              if (until && acc.includes(until)) break;
            }
            await invoke("agentos_canvas_complete_node",
              { nodeId: node.id, output: acc, candidates: [], cost: iters });
            return;
          }
          if (node.kind === "fanout") {
            const { pid, uid } = accFor(node, providerId, uuid, byCap);
            if (!pid || !uid) throw new Error(`扇出节点「${node.title}」未指派已登录账号`);
            const items = await invoke<string[]>("agentos_canvas_fanout_items",
              { config: node.config, upstream: item.prompt });
            if (!items.length) throw new Error(`扇出节点「${node.title}」无可拆分条目（config.items 或上游逐行）`);
            const replies = await Promise.all(items.map(async (it, i) => {
              const since = Date.now();
              await invoke("send_direct_message", { providerId: pid, uuid: uid,
                content: `${node.prompt}\n\n条目 ${i + 1}/${items.length}：${it}`,
                attachments: undefined });
              return waitReply(pid, uid, since);
            }));
            const merged = replies.map((r, i) => `【条目${i + 1}：${items[i]}】${r}`).join("\n\n");
            await invoke("agentos_canvas_complete_node",
              { nodeId: node.id, output: merged, candidates: replies,
                cost: items.length });
            return;
          }
          if (node.kind === "classify" && cfgOf(node).mode === "account") {
            const { pid, uid } = accFor(node, providerId, uuid, byCap);
            if (!pid || !uid) throw new Error(`分类节点「${node.title}」为 account 模式但未指派已登录账号`);
            const cats = ((cfgOf(node).categories as { name: string }[]) ?? [])
              .map((c) => c.name).join("/");
            const since = Date.now();
            await invoke("send_direct_message", { providerId: pid, uuid: uid,
              content: `请把下面的问题分到以下类别之一，只输出 JSON {"category":"类别名"}。类别：${cats}\n\n${item.prompt}`,
              attachments: undefined });
            const reply = await waitReply(pid, uid, since);
            const out = await invoke<string>("agentos_classify_reply",
              { config: node.config, reply });
            await invoke("agentos_canvas_complete_node",
              { nodeId: node.id, output: out, candidates: [], cost: 1 });
            return;
          }
          if (["transform", "aggregate", "classify", "extract"].includes(node.kind)) {
            await invoke("agentos_canvas_eval_deterministic", { nodeId: node.id });
            return;
          }
          if (node.kind === "mcp_tool") {
            const cfg = cfgOf(node);
            const serverId = String(cfg.serverId ?? "");
            const tool = String(cfg.tool ?? "");
            if (!serverId || !tool) {
              throw new Error(`MCP工具节点「${node.title}」需在编辑面板选 server 并填工具名`);
            }
            const argsObj = (cfg.arguments && typeof cfg.arguments === "object")
              ? { ...(cfg.arguments as Record<string, unknown>) } : {};
            for (const k of Object.keys(argsObj)) {
              if (argsObj[k] === "{{input}}") argsObj[k] = item.prompt;
            }
            const out = await invoke<string>("agentos_mcp_tool_call", {
              serverId, tool, argumentsJson: JSON.stringify(argsObj),
              timeoutSecs: Number(cfg.timeoutSecs ?? 30) || 30,
            });
            await invoke("agentos_canvas_complete_node",
              { nodeId: node.id, output: out, candidates: [], cost: 0 });
            return;
          }
          if (node.kind === "http") {
            const url = node.prompt.trim();
            if (!/^https?:\/\//.test(url)) throw new Error(`HTTP节点「${node.title}」prompt 需填 URL`);
            const body = await invoke<string>("agentos_tool_http_get", { url });
            await invoke("agentos_canvas_complete_node",
              { nodeId: node.id, output: body, candidates: [], cost: 0 });
            return;
          }
          if (node.kind === "export") {
            await invoke("agentos_canvas_complete_node",
              { nodeId: node.id, output: item.prompt, candidates: [], cost: 0 });
            return;
          }
          if (node.kind === "group") {
            await invoke("agentos_canvas_complete_node",
              { nodeId: node.id, output: "", candidates: [], cost: 0 });
            return;
          }
          if (node.kind === "material_input") {
            await invoke("agentos_canvas_complete_node",
              { nodeId: node.id, output: node.prompt, candidates: [], cost: 0 });
            return;
          }
          if (node.kind === "text") {
            // 文本输入节点：内容即产物，不派发账号（商品信息/创意设定等；
            // 需要 AI 加工用 ai_write 节点）。避免自动选号后把输入
            // 发给账号改写、甚至编造参数。
            await invoke("agentos_canvas_complete_node",
              { nodeId: node.id, output: node.prompt, candidates: [], cost: 0 });
            return;
          }
          if (node.kind === "ai_write") {
            const { pid, uid } = accFor(node, providerId, uuid, byCap);
            if (!pid || !uid) throw new Error(`节点「${node.title}」未指派已登录账号`);
            const since = Date.now();
            await invoke("send_direct_message",
              { providerId: pid, uuid: uid, content: item.prompt, attachments: undefined });
            const reply = await waitReply(pid, uid, since);
            await invoke("agentos_canvas_complete_node",
              { nodeId: node.id, output: reply, candidates: [], cost: 1 });
            return;
          }
          const { pid, uid } = accFor(node, providerId, uuid, byCap);
          const media = await runMediaNode(node, item.prompt, pid, uid);
          await invoke("agentos_canvas_complete_node",
            { nodeId: node.id, output: media.urls[0],
              candidates: media.urls, cost: media.calls });
          const doneGraph = await invoke<CGraph>("agentos_canvas_get",
            { projectId }).catch(() => null);
          recordTrace(nodePaused ? "paused" : "done",
            doneGraph?.nodes.find((n) => n.id === node.id)?.output ?? "", "");
        } catch (e) {
          recordTrace("failed", "", String(e));
          await invoke("agentos_canvas_fail_node", { nodeId: node.id, error: String(e) }).catch(() => {});
          throw e;
        }
      }));
      if (projectId === graph?.project.id) await refresh();
      if (paused) return "paused";
    }
    await invoke("agentos_canvas_run_finish", { projectId, note: "" }).catch(() => {});
    const g = await invoke<CGraph>("agentos_canvas_get", { projectId });
    return g.nodes.some((n) => n.status === "awaiting_confirm") ? "paused" : "done";
  } catch (e) {
    await invoke("agentos_canvas_run_finish",
      { projectId, note: String(e).slice(0, 200) }).catch(() => {});
    throw e;
  }
}

async function runCanvas(): Promise<void> {
  if (!graph || running) return;
  captureDrafts();
  // 带货画布商品信息未填：先拦截，不让下游编造参数空跑
  const productNode = graph.nodes.find((n) =>
    n.kind === "text" && n.title.includes("商品信息"));
  if (graph.project.template === "commerce_video" && productNode
    && productNode.status !== "done"
    && productNode.prompt.trim().startsWith("填写商品")) {
    selectedNode = productNode.id;
    message = "先填商品信息：点「商品信息输入」节点，把内容改成真实商品（名称/价格/规格/人群/卖点/合规红线）并保存节点，再运行。未填参数下游会编造，已拦截空跑。";
    paint();
    return;
  }
  running = true;
  const manualPid = drafts.get("canvas-provider")?.trim()
    || (document.getElementById("canvas-provider") as HTMLInputElement)?.value.trim() || "";
  const manualUuid = drafts.get("canvas-account")?.trim()
    || (document.getElementById("canvas-account") as HTMLInputElement)?.value.trim() || "";
  let providerId = manualPid;
  let uuid = manualUuid;
  const byCap: AccountsByCap = {};
  try {
    if (manualPid && manualUuid) {
      for (const cap of ["copy", "image", "video"] as const) {
        byCap[cap] = { providerId: manualPid, accountUuid: manualUuid,
          label: "手动指定" };
      }
      message = `使用手动指定账号 ${manualPid} 运行（文案/生图/视频同账号）…`;
    } else {
      // 未手动指定：按能力池路由（文案/生图/视频分别选），
      // 无池时自动选在线账号（只认已登录账号，不认历史会话幻影在线）
      const snap = await invoke<Snap>("get_manager_state").catch(() => null);
      const candidates = (snap?.accounts ?? [])
        .filter((a) => a.providerId && a.uuid)
        .map((a) => ({
          providerId: a.providerId, accountUuid: a.uuid,
          label: a.alias || a.uuid,
          online: a.authState === "authenticated",
          quotaUsedPercent: typeof a.quotaPercent === "number"
            ? a.quotaPercent : -1,
          running: 0,
        }));
      const needed = new Set<string>();
      for (const n of graph.nodes) {
        if (n.status === "done") continue;
        if (n.kind === "ai_image") needed.add("image");
        else if (n.kind === "ai_video") needed.add("video");
        else if (["ai_write", "loop", "fanout"].includes(n.kind)
          || (n.kind === "classify" && cfgOf(n).mode === "account")) {
          needed.add("copy");
        }
      }
      const routeNotes: string[] = [];
      for (const cap of ["copy", "image", "video"] as const) {
        if (!needed.has(cap)) continue;
        const routed = await invoke<RoutedAcc>(
          "agentos_canvas_pool_route",
          { capability: cap, poolId: "", candidates }).catch(() => null);
        if (routed) {
          byCap[cap] = routed;
          routeNotes.push(
            `${CAP_LABEL[cap]}→${routed.providerId}·${routed.label || routed.accountUuid.slice(0, 8)}`);
        }
      }
      const missing = [...needed].filter(
        (cap) => !byCap[cap as keyof AccountsByCap]);
      if (missing.length) {
        throw new Error(
          `${missing.map((c) => CAP_LABEL[c]).join("/")}无可用账号：` +
          (pools.length
            ? "能力池内账号不在线或配额已满，请检查池成员登录状态"
            : "能力池未配置（0 个）且无在线账号") +
          "。请先到「账号」登录，或在画布上方填 providerId + 账号 uuid，或到「能力池」页签配置");
      }
      if (byCap.copy) {
        providerId = byCap.copy.providerId;
        uuid = byCap.copy.accountUuid;
      }
      message = (pools.length
        ? `能力池 ${pools.length} 个，按能力路由：`
        : "能力池未配置（0 个），已自动选在线账号：")
        + routeNotes.join("；") + "。运行中…";
    }
    paint();
    const status = await runProject(
      graph.project.id, providerId, uuid, 0, new Set(), byCap);
    message = status === "paused"
      ? "已暂停在选图确认节点（含子画布内）：在上游出图节点选好候选图，点确认节点「确认继续」，再运行画布（断点恢复）"
      : "画布运行推进完成（状态已持久化，可断点续跑）";
  } catch (e) {
    message = `画布运行中断：${String(e)}（已完成节点状态与已填内容保留；失败节点点「重试」，或直接再点「运行画布」续跑）`;
    const budget = String(e).includes("预算");
    void invoke("agentos_notify_failure", {
      title: budget ? "AgentOS 画布预算熔断" : "AgentOS 画布运行失败",
      detail: String(e),
    }).catch(() => {});
  } finally {
    running = false;
    await refresh();
  }
}

document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const fail = (e: unknown) => { message = String(e); paint(); };
  if (t.id === "canvas-refresh") void refresh();
  if (t.id === "canvas-create") {
    const title = (document.getElementById("canvas-title") as HTMLInputElement)?.value ?? "";
    const template = (document.getElementById("canvas-template") as HTMLSelectElement)?.value ?? "blank";
    const budget = Number((document.getElementById("canvas-budget") as HTMLInputElement)?.value ?? 0);
    void invoke<CGraph>("agentos_canvas_create", { title, template, budgetLimit: budget })
      .then((g) => { graph = g; selectedNode = ""; canvasTab = "editor"; return refresh(); }).catch(fail);
  }
  const openId = t.closest<HTMLElement>("[data-canvas-open]")?.dataset.canvasOpen;
  if (openId) {
    void invoke<CGraph>("agentos_canvas_get", { projectId: openId }).then((g) => {
      graph = g; canvasTab = "editor";
      try { view = { ...view, ...JSON.parse(g.project.viewport || "{}") }; } catch { /* keep */ }
      return refresh();
    }).catch(fail);
  }
  const delProj = t.closest<HTMLElement>("[data-canvas-delproj]")?.dataset.canvasDelproj;
  if (delProj) void invoke("agentos_canvas_delete", { projectId: delProj })
    .then(() => { if (graph?.project.id === delProj) graph = null; return refresh(); }).catch(fail);
  const addKind = t.closest<HTMLElement>("[data-canvas-add]")?.dataset.canvasAdd;
  if (addKind && graph) {
    const node: CNode = {
      id: "", projectId: graph.project.id, kind: addKind,
      title: `${KIND_LABEL[addKind]}节点`, prompt: "",
      x: 80 + Math.random() * 200, y: 80 + Math.random() * 160,
      status: "pending", output: "", candidates: [], selected: -1,
      providerId: "", accountUuid: "", retries: 0, maxRetries: 2, cost: 0,
      config: addKind === "ai_image" ? "{\"candidateCount\":4}"
        : addKind === "classify" ? JSON.stringify({ categories: [
            { name: "咨询", keywords: ["怎么", "如何"] },
            { name: "投诉", keywords: ["投诉", "退款", "故障"] }],
            defaultCategory: "其他", mode: "rule", outputVar: "category" })
        : addKind === "extract" ? JSON.stringify({ fields: [
            { name: "主题", required: true }, { name: "期限", required: false }],
            outputVar: "params" })
        : addKind === "aggregate" ? JSON.stringify({ aggregateMode: "concat",
            conflict: "last", sources: [], outputVar: "merged" })
        : addKind === "mcp_tool" ? JSON.stringify({ serverId: "", tool: "",
            arguments: { text: "{{input}}" }, timeoutSecs: 30 })
        : "{}",
    };
    void invoke("agentos_canvas_upsert_node", { node }).then(refresh).catch(fail);
  }
  const nodeEl = t.closest<HTMLElement>("[data-canvas-node]");
  if (nodeEl && connectFrom && nodeEl.dataset.canvasNode !== connectFrom && graph) {
    const toId = nodeEl.dataset.canvasNode!;
    const fromId = connectFrom; connectFrom = "";
    void invoke("agentos_canvas_add_edge", { projectId: graph.project.id, fromId, toId })
      .then(refresh).catch(fail);
    return;
  }
  const connectId = t.closest<HTMLElement>("[data-canvas-connect]")?.dataset.canvasConnect;
  if (connectId) { connectFrom = connectFrom === connectId ? "" : connectId; paint(); }
  const delNode = t.closest<HTMLElement>("[data-canvas-delnode]")?.dataset.canvasDelnode;
  if (delNode) void invoke("agentos_canvas_delete_node", { nodeId: delNode }).then(refresh).catch(fail);
  const edgeEl = t.closest<HTMLElement>("[data-canvas-edge]");
  if (edgeEl?.dataset.canvasEdge) {
    void invoke("agentos_canvas_delete_edge", { edgeId: edgeEl.dataset.canvasEdge })
      .then(refresh).catch(fail);
  }
  const pick = t.closest<HTMLElement>("[data-canvas-pick]")?.dataset.canvasPick;
  if (pick && graph) {
    const [nodeId, idx] = pick.split(":");
    const node = graph.nodes.find((n) => n.id === nodeId);
    if (node) {
      node.selected = Number(idx);
      node.output = node.candidates[node.selected] ?? node.output;
      void invoke("agentos_canvas_upsert_node", { node }).then(refresh).catch(fail);
    }
  }
  const retryId = t.closest<HTMLElement>("[data-canvas-retry]")?.dataset.canvasRetry;
  if (retryId) void invoke("agentos_canvas_retry_node", { nodeId: retryId }).then(refresh).catch(fail);
  const confirmId = t.closest<HTMLElement>("[data-canvas-confirm]")?.dataset.canvasConfirm;
  if (confirmId) void invoke("agentos_canvas_confirm_node", { nodeId: confirmId })
    .then(() => { message = "已确认，点「运行画布」继续（断点恢复）"; return refresh(); }).catch(fail);
  if (t.id === "canvas-node-save" && graph) {
    const node = graph.nodes.find((n) => n.id === selectedNode);
    if (node) {
      node.title = (document.getElementById("canvas-node-title") as HTMLInputElement)?.value ?? node.title;
      node.prompt = (document.getElementById("canvas-node-prompt") as HTMLTextAreaElement)?.value ?? node.prompt;
      const cands = Number((document.getElementById("canvas-node-cands") as HTMLInputElement)?.value ?? 1);
      const group = (document.getElementById("canvas-node-group") as HTMLInputElement)?.value.trim() ?? "";
      let cfg: Record<string, unknown> = {};
      try { cfg = JSON.parse(node.config || "{}"); } catch { cfg = {}; }
      cfg.candidateCount = cands; cfg.group = group;
      cfg.aspectRatio = (document.getElementById("canvas-node-aspect") as HTMLSelectElement)?.value
        ?? cfg.aspectRatio ?? "16:9";
      cfg.autoApprove = (document.getElementById("canvas-node-autoapprove") as HTMLInputElement)?.checked ?? false;
      const contract = (cfg.contract && typeof cfg.contract === "object")
        ? cfg.contract as Record<string, unknown> : {};
      contract.acceptance = (document.getElementById("canvas-node-acceptance") as HTMLInputElement)?.value ?? "";
      contract.tokenBudget = Number((document.getElementById("canvas-node-tokenbudget") as HTMLInputElement)?.value ?? 0);
      cfg.contract = contract;
      if (node.kind === "subcanvas") {
        cfg.subProjectId = (document.getElementById("canvas-node-sub") as HTMLSelectElement)?.value ?? "";
      }
      if (node.kind === "condition") {
        cfg.condType = (document.getElementById("canvas-node-condtype") as HTMLSelectElement)?.value ?? "contains";
        cfg.condExpr = (document.getElementById("canvas-node-condexpr") as HTMLInputElement)?.value ?? "";
      }
      if (node.kind === "loop") {
        cfg.maxIterations = Number((document.getElementById("canvas-node-loopmax") as HTMLInputElement)?.value ?? 3);
        cfg.untilContains = (document.getElementById("canvas-node-loopuntil") as HTMLInputElement)?.value ?? "";
      }
      cfg.when = (document.getElementById("canvas-node-when") as HTMLSelectElement)?.value ?? "";
      cfg.pinned = (document.getElementById("canvas-node-pinned") as HTMLInputElement)?.checked ?? false;
      cfg.bypass = (document.getElementById("canvas-node-bypass") as HTMLInputElement)?.checked ?? false;
      cfg.muted = (document.getElementById("canvas-node-muted") as HTMLInputElement)?.checked ?? false;
      if (node.kind === "aggregate") {
        cfg.aggregateMode = (document.getElementById("canvas-node-aggmode") as HTMLSelectElement)?.value ?? "join";
        cfg.conflict = (document.getElementById("canvas-node-aggconflict") as HTMLSelectElement)?.value ?? "last";
        cfg.sources = ((document.getElementById("canvas-node-aggsources") as HTMLInputElement)?.value ?? "")
          .split(/[,，]/).map((x) => x.trim()).filter(Boolean);
        cfg.outputVar = (document.getElementById("canvas-node-outputvar") as HTMLInputElement)?.value.trim() || "merged";
      }
      if (node.kind === "mcp_tool") {
        cfg.serverId = (document.getElementById("canvas-node-mcp-server") as HTMLSelectElement)?.value ?? "";
        cfg.tool = (document.getElementById("canvas-node-mcp-tool") as HTMLInputElement)?.value.trim() ?? "";
        cfg.timeoutSecs = Number((document.getElementById("canvas-node-mcp-timeout") as HTMLInputElement)?.value ?? 30) || 30;
        const rawArgs = (document.getElementById("canvas-node-mcp-args") as HTMLTextAreaElement)?.value ?? "{}";
        try { cfg.arguments = JSON.parse(rawArgs); }
        catch { message = "arguments 不是合法 JSON，未保存"; paint(); return; }
      }
      if (node.kind === "classify" || node.kind === "extract") {
        const raw = (document.getElementById("canvas-node-configjson") as HTMLTextAreaElement)?.value ?? "{}";
        try { cfg = { ...cfg, ...JSON.parse(raw) }; }
        catch { message = "config 不是合法 JSON，未保存"; paint(); return; }
      }
      node.config = JSON.stringify(cfg);
      void invoke("agentos_canvas_upsert_node", { node }).then(refresh).catch(fail);
    }
  }
  if (t.id === "canvas-run") void runCanvas();
  if (t.id === "canvas-togoal" && graph) {
    void invoke<{ id: string; title: string }>("agentos_canvas_to_goal", { projectId: graph.project.id })
      .then((g) => { message = `已转为目标「${g.title}」，到「目标」页签派发执行`; paint(); }).catch(fail);
  }
  if (t.id === "canvas-fromgoal") {
    const goalId = (document.getElementById("canvas-goal-pick") as HTMLSelectElement)?.value;
    if (goalId) void invoke<CGraph>("agentos_canvas_from_goal", { goalId })
      .then((g) => { graph = g; return refresh(); }).catch(fail);
  }
});

// ---- 版本快照事件 ----
document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  if (t.id === "canvas-snap-save" && graph) {
    void invoke("agentos_canvas_snapshot_save",
      { projectId: graph.project.id, label: `快照 ${new Date().toLocaleString()}` })
      .then(() => { message = "版本快照已保存"; return refresh(); })
      .catch((e) => { message = String(e); paint(); });
  }
  if (t.dataset.canvasSnapRestore) {
    void invoke("agentos_canvas_snapshot_restore",
      { snapshotId: t.dataset.canvasSnapRestore })
      .then(() => { message = "已恢复快照（恢复前已自动备份）"; return refresh(); })
      .catch((e) => { message = String(e); paint(); });
  }
  if (t.dataset.canvasSnapDel) {
    void invoke("agentos_canvas_snapshot_delete",
      { snapshotId: t.dataset.canvasSnapDel }).then(refresh)
      .catch((e) => { message = String(e); paint(); });
  }
});

document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  if (t.id === "canvas-reset" && graph) {
    void invoke("agentos_canvas_reset_project", { projectId: graph.project.id })
      .then(() => { message = "全部节点已重置为待运行"; return refresh(); })
      .catch((e) => { message = String(e); paint(); });
  }
});
document.addEventListener("dblclick", (ev) => {
  const nodeEl = (ev.target as HTMLElement).closest<HTMLElement>("[data-canvas-node]");
  if (!nodeEl || !graph) return;
  const node = graph.nodes.find((n) => n.id === nodeEl.dataset.canvasNode);
  if (node?.kind === "subcanvas" && subRef(node)) {
    void invoke<CGraph>("agentos_canvas_get", { projectId: subRef(node) })
      .then((g) => { graph = g; selectedNode = ""; message = `已打开子画布「${g.project.title}」`; return refresh(); })
      .catch((e) => { message = String(e); paint(); });
  }
});

document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  if (t.id === "canvas-var-set" && graph) {
    const name = (document.getElementById("canvas-var-name") as HTMLInputElement)?.value.trim();
    const value = (document.getElementById("canvas-var-value") as HTMLInputElement)?.value ?? "";
    if (name) {
      canvasVars[name] = value;
      void invoke("agentos_canvas_vars_set", { projectId: graph.project.id, vars: canvasVars })
        .then(() => { message = `变量 {{${name}}} 已设置`; return refresh(); })
        .catch((e) => { message = String(e); paint(); });
    }
  }
  if (t.id === "canvas-node-save-output" && graph) {
    const node = graph.nodes.find((n) => n.id === selectedNode);
    if (node) {
      node.output = (document.getElementById("canvas-node-output") as HTMLTextAreaElement)?.value ?? node.output;
      node.status = "done";
      void invoke("agentos_canvas_upsert_node", { node })
        .then(() => { message = "中间结果已人工保存为完成"; return refresh(); })
        .catch((e) => { message = String(e); paint(); });
    }
  }
});

document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  if (t.id === "canvas-export" && graph) {
    void invoke<string>("agentos_canvas_export", { projectId: graph.project.id })
      .then(async (json) => {
        await navigator.clipboard.writeText(json).catch(() => {});
        message = "模板 JSON 已复制（已脱敏并内嵌溯源块），可分享给他人导入";
        paint();
      }).catch((e) => { message = String(e); paint(); });
  }
  if (t.id === "canvas-import") {
    const jsonText = (document.getElementById("canvas-import-text") as HTMLTextAreaElement)?.value ?? "";
    if (jsonText.trim()) {
      void invoke<CGraph>("agentos_canvas_import", { jsonText })
        .then((g) => { graph = g; message = `已导入「${g.project.title}」`; return refresh(); })
        .catch((e) => { message = String(e); paint(); });
    }
  }
});

document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  if (t.id === "canvas-group-collapse" && graph) {
    const group = (document.getElementById("canvas-group-name") as HTMLInputElement)?.value.trim();
    if (group) {
      void invoke<CGraph>("agentos_canvas_group_to_subcanvas",
        { projectId: graph.project.id, group })
        .then((g) => { graph = g; message = `分组「${group}」已折叠为子画布`; return refresh(); })
        .catch((e) => { message = String(e); paint(); });
    }
  }
});

document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  if (t.id === "canvas-node-reset-down" && graph && selectedNode) {
    void invoke<number>("agentos_canvas_reset_downstream",
      { projectId: graph.project.id, nodeId: selectedNode })
      .then((n) => { message = `已重置 ${n} 个节点（Pin 节点保留），点运行局部重跑`; return refresh(); })
      .catch((e) => { message = String(e); paint(); });
  }
});

document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  if (t.id === "canvas-appmode") { appMode = !appMode; paint(); }
  if (t.id === "canvas-traces-clear" && graph) {
    void invoke("agentos_traces_clear",
      { scope: "canvas", ownerId: graph.project.id })
      .then(refresh).catch((e) => { message = String(e); paint(); });
  }
  if (t.id === "canvas-app-run" && graph && !running) {
    const values: Record<string, string> = {};
    document.querySelectorAll<HTMLInputElement | HTMLSelectElement>("[data-app-param]")
      .forEach((el) => {
        const name = el.dataset.appParam!;
        values[name] = el instanceof HTMLInputElement && el.type === "checkbox"
          ? String(el.checked) : el.value;
      });
    const pid = (document.getElementById("canvas-app-provider") as HTMLInputElement)?.value.trim() ?? "";
    const uid = (document.getElementById("canvas-app-account") as HTMLInputElement)?.value.trim() ?? "";
    const pidEl = document.getElementById("canvas-provider") as HTMLInputElement | null;
    const uidEl = document.getElementById("canvas-account") as HTMLInputElement | null;
    if (pidEl && pid) pidEl.value = pid;
    if (uidEl && uid) uidEl.value = uid;
    void invoke("agentos_app_apply",
      { scope: "canvas", ownerId: graph.project.id, values })
      .then(() => runCanvas())
      .catch((e) => { message = `App Mode 参数校验失败：${String(e)}`; paint(); });
  }
});

document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  if (t.id === "canvas-prov-view" && graph) {
    void invoke<CProvenance>("agentos_provenance_get",
      { scope: "canvas", ownerId: graph.project.id })
      .then((p) => { canvasProvenance = p; paint(); })
      .catch((e) => { message = String(e); paint(); });
  }
  if (t.id === "canvas-prov-export" && graph) {
    void invoke<string>("agentos_export_artifact",
      { scope: "canvas", ownerId: graph.project.id, format: "markdown" })
      .then(async (text) => {
        await navigator.clipboard.writeText(text).catch(() => {});
        message = "产物 Markdown 已复制（带脱敏溯源块）"; paint();
      }).catch((e) => { message = String(e); paint(); });
  }
});

// ---- 阶段1：5 页签 / 能力池 / 素材库 / 任务中心事件 ----
document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const fail = (e: unknown) => { message = String(e); paint(); };
  const tab = t.closest<HTMLElement>("[data-canvas-tab]")?.dataset.canvasTab;
  if (tab) { canvasTab = tab as typeof canvasTab; void refresh(); }
  const newTpl = t.closest<HTMLElement>("[data-canvas-new]")?.dataset.canvasNew;
  if (newTpl || t.id === "canvas-new-short") {
    void invoke<CGraph>("agentos_canvas_create",
      { title: "", template: newTpl ?? "short_film", budgetLimit: 10 })
      .then((g) => { graph = g; selectedNode = ""; canvasTab = "editor"; return refresh(); })
      .catch(fail);
  }
  if (t.id === "pool-create") {
    const name = (document.getElementById("pool-name") as HTMLInputElement)?.value.trim();
    const capability = (document.getElementById("pool-cap") as HTMLSelectElement)?.value ?? "copy";
    const strategy = (document.getElementById("pool-strategy") as HTMLSelectElement)?.value ?? "priority";
    if (!name) { message = "先填池名"; paint(); return; }
    void invoke("agentos_canvas_pool_save",
      { pool: { id: "", name, capability, strategy, members: [] } })
      .then(() => { message = `能力池「${name}」已创建`; return refresh(); }).catch(fail);
  }
  const poolAdd = t.closest<HTMLElement>("[data-pool-add]")?.dataset.poolAdd;
  if (poolAdd) {
    const pool = pools.find((x) => x.id === poolAdd);
    const providerId = (document.getElementById(`pool-m-provider-${poolAdd}`) as HTMLInputElement)?.value.trim() ?? "";
    const accountUuid = (document.getElementById(`pool-m-uuid-${poolAdd}`) as HTMLInputElement)?.value.trim() ?? "";
    const label = (document.getElementById(`pool-m-label-${poolAdd}`) as HTMLInputElement)?.value.trim() ?? "";
    const priority = Number((document.getElementById(`pool-m-pri-${poolAdd}`) as HTMLInputElement)?.value ?? 1);
    if (pool && providerId && accountUuid) {
      void invoke("agentos_canvas_pool_save", { pool: { ...pool,
        members: [...pool.members, { providerId, accountUuid, label, priority }] } })
        .then(refresh).catch(fail);
    } else { message = "加入账号需填 providerId 与账号 uuid"; paint(); }
  }
  const poolDel = t.closest<HTMLElement>("[data-pool-del]")?.dataset.poolDel;
  if (poolDel) void invoke("agentos_canvas_pool_delete", { poolId: poolDel }).then(refresh).catch(fail);
  const mf = t.closest<HTMLElement>("[data-material-filter]")?.dataset.materialFilter;
  if (mf) { materialFilter = mf; paint(); }
  if (t.id === "material-import") {
    const name = (document.getElementById("material-import-name") as HTMLInputElement)?.value.trim() || "导入素材";
    const content = (document.getElementById("material-import-content") as HTMLInputElement)?.value.trim() ?? "";
    const kind = /\.(mp4|mov|webm)(\?|$)/i.test(content) ? "video"
      : /^https?:/.test(content) ? "image" : "text";
    void invoke<boolean>("agentos_canvas_material_import",
      { projectId: graph?.project.id ?? "library", kind, name, content })
      .then((added) => { message = added ? "素材已导入" : "素材已存在（SHA-256 去重，未重复保存）"; return refresh(); })
      .catch(fail);
  }
  if (t.id === "material-export") {
    const blob = new Blob([JSON.stringify(materials, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "canvas-materials.json";
    a.click();
    URL.revokeObjectURL(a.href);
    message = `已导出 ${materials.length} 个素材原件清单（含 SHA-256）`;
    paint();
  }
  const tf = t.closest<HTMLElement>("[data-task-filter]")?.dataset.taskFilter;
  if (tf) { taskFilter = tf; void refresh(); }
  if (t.id === "canvas-save-version" && graph) {
    void invoke<number>("agentos_canvas_save_version", { projectId: graph.project.id })
      .then((v) => { message = `已保存 v${v}`; return refresh(); }).catch(fail);
  }
  if (t.id === "canvas-fit" && graph) {
    if (graph.nodes.length) {
      const xs = graph.nodes.map((n) => n.x), ys = graph.nodes.map((n) => n.y);
      const w = Math.max(...xs) - Math.min(...xs) + 280;
      const h = Math.max(...ys) - Math.min(...ys) + 220;
      view.scale = Math.min(1.2, Math.max(0.2, Math.min(1200 / w, 520 / h)));
      view.x = -Math.min(...xs) * view.scale + 30;
      view.y = -Math.min(...ys) * view.scale + 30;
    }
    paint();
  }
  const runMode = t.id === "canvas-node-run-one" ? "one"
    : t.id === "canvas-node-run-from" ? "from"
    : t.id === "canvas-node-redo" ? "one" : "";
  if (runMode && graph && selectedNode && !running) {
    void invoke<number>("agentos_canvas_reset_node",
      { nodeId: selectedNode, includeDownstream: runMode === "from" })
      .then(() => refresh()).then(() => runCanvas()).catch(fail);
  }
});
