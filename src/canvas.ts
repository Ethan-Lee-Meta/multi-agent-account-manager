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
  budgetLimit: number; budgetSpent: number; viewport: string; updatedAtMs: number };
type CGraph = { project: CProject; nodes: CNode[]; edges: CEdge[] };
type CRun = { id: string; projectId: string; status: string;
  startedAtMs: number; finishedAtMs: number; note: string };
type CMaterial = { id: string; projectId: string; nodeId: string; kind: string;
  name: string; content: string; createdAtMs: number };

const KIND_LABEL: Record<string, string> = {
  text: "文本", ai_image: "AI 出图", ai_video: "AI 视频", export: "导出", confirm: "选图确认",
};
const KIND_COLOR: Record<string, string> = {
  text: "#60a5fa", ai_image: "#a78bfa", ai_video: "#f472b6", export: "#34d399", confirm: "#fbbf24",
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
type CSnap = { id: string; label: string; createdAtMs: number };
let snapshots: CSnap[] = [];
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

async function refresh(): Promise<void> {
  try {
    projects = await invoke<CProject[]>("agentos_canvas_list");
    if (graph) {
      graph = await invoke<CGraph>("agentos_canvas_get", { projectId: graph.project.id });
      runs = await invoke<CRun[]>("agentos_canvas_runs", { projectId: graph.project.id }).catch(() => []);
      materials = await invoke<CMaterial[]>("agentos_canvas_materials", { projectId: "" }).catch(() => []);
      snapshots = await invoke<CSnap[]>("agentos_canvas_snapshot_list",
        { projectId: graph.project.id }).catch(() => []);
    }
  } catch (e) { message = `创作工作台后端不可用：${String(e)}`; }
  paint();
}

function nodeHtml(n: CNode): string {
  const cands = n.candidates.length
    ? `<div style="display:flex;gap:4px;flex-wrap:wrap">${n.candidates.map((c, i) =>
        `<button data-canvas-pick="${n.id}:${i}" style="border:${i === n.selected ? "2px solid #2dd4bf" : "1px solid #555"};padding:1px;background:none;cursor:pointer">
         ${/^https?:/.test(c) ? `<img src="${esc(c)}" style="width:56px;height:56px;object-fit:cover" />` : esc(c.slice(0, 30))}</button>`).join("")}</div>`
    : "";
  return `<div class="canvas-node" data-canvas-node="${n.id}"
    style="position:absolute;left:${n.x}px;top:${n.y}px;width:220px;background:#1b2432;color:#e5e7eb;
    border:2px solid ${selectedNode === n.id ? "#2dd4bf" : nodeGroup(n) ? groupColor(nodeGroup(n)) : KIND_COLOR[n.kind] ?? "#555"};
    border-radius:10px;padding:8px;cursor:grab;user-select:none">
    <div style="display:flex;justify-content:space-between">
      <strong style="font-size:13px">${esc(n.title)}</strong>
      <span style="font-size:11px;color:${KIND_COLOR[n.kind]}">${KIND_LABEL[n.kind] ?? n.kind}</span></div>
    <div style="font-size:11px;opacity:.75">${esc(n.status)}${n.retries ? ` · 重试 ${n.retries}/${n.maxRetries}` : ""}</div>
    <div style="font-size:12px;opacity:.9;max-height:54px;overflow:hidden">${esc(n.prompt)}</div>
    ${n.output ? `<div style="font-size:11px;color:#93c5fd;max-height:60px;overflow:auto">${esc(n.output.slice(0, 300))}</div>` : ""}
    ${cands}
    <div style="display:flex;gap:4px;margin-top:4px">
      <button data-canvas-connect="${n.id}">${connectFrom === n.id ? "点目标节点…" : "连线→"}</button>
      <button data-canvas-delnode="${n.id}">删</button>
      ${n.status === "failed" ? `<button data-canvas-retry="${n.id}">重试</button>` : ""}
      ${n.status === "awaiting_confirm" ? `<button data-canvas-confirm="${n.id}">确认继续</button>` : ""}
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

function panelHtml(): string {
  const projRows = projects.map((p) =>
    `<div class="aos-item"><div class="aos-row"><button class="aos-title" data-canvas-open="${p.id}">${esc(p.title)}</button>
     <span class="aos-meta">${esc(p.template)} · 预算 ${p.budgetSpent}/${p.budgetLimit}</span>
     <button class="aos-btn" data-canvas-delproj="${p.id}">删</button></div></div>`).join("");
  const sel = graph?.nodes.find((n) => n.id === selectedNode);
  return `<div class="aos-wrap">
    <section class="aos-card"><h3>创作工作台</h3>
    ${message ? `<div class="aos-msg">${esc(message)}</div>` : ""}
    <div class="aos-row">
      <input class="aos-input" style="flex:1;width:auto" id="canvas-title" placeholder="项目名，如：产品短片" />
      <select class="aos-select" style="width:auto" id="canvas-template">
        <option value="short_film">短片模板</option>
        <option value="vertical_30s">30s 竖屏多镜头模板</option>
        <option value="blank">空白画布</option>
      </select>
      <input class="aos-input" id="canvas-budget" type="number" value="10" min="0" style="width:80px" title="预算上限" />
      <button class="aos-btn primary" id="canvas-create">新建项目</button>
      <button class="aos-btn" id="canvas-refresh">刷新</button>
    </div>
    <div class="aos-grid">${projRows || `<div class="aos-empty">暂无项目（最近项目会出现在这里）</div>`}</div></section>
    ${graph ? `
    <section class="aos-card"><div class="aos-row">
      <strong>${esc(graph.project.title)}</strong>
      ${Object.keys(KIND_LABEL).map((k) => `<button class="aos-btn" data-canvas-add="${k}">+${KIND_LABEL[k]}</button>`).join("")}
      <input class="aos-input" id="canvas-provider" placeholder="providerId" style="width:130px" />
      <input class="aos-input" id="canvas-account" placeholder="已登录账号 uuid" style="width:190px" />
      <button class="aos-btn primary" id="canvas-run" ${running ? "disabled" : ""}>▶ 运行画布</button>
      <button class="aos-btn" id="canvas-togoal">转为目标任务图</button>
      <select class="aos-select" style="width:auto" id="canvas-goal-pick"><option value="">目标图→画布…</option></select>
      <button class="aos-btn" id="canvas-fromgoal">载入</button>
      <button class="aos-btn" id="canvas-snap-save">存版本快照</button>
    </div>
    ${snapshots.length ? `<div class="aos-grid">${snapshots.map((sn) =>
      `<div class="aos-item"><div class="aos-meta">${esc(sn.label)} · ${new Date(sn.createdAtMs).toLocaleString()}
       <button class="aos-btn" data-canvas-snap-restore="${sn.id}">恢复</button>
       <button class="aos-btn" data-canvas-snap-del="${sn.id}">删</button></div></div>`).join("")}</div>` : ""}
    <div class="aos-row">
    </div>
    <div id="canvas-stage" style="position:relative;height:520px;overflow:hidden;background:#0d1522;
      background-image:radial-gradient(#24344d 1px,transparent 1px);background-size:24px 24px;border-radius:10px;cursor:move">
      <div id="canvas-world" style="position:absolute;left:0;top:0;transform-origin:0 0;
        transform:translate(${view.x}px,${view.y}px) scale(${view.scale})">
        ${edgesSvg()}${graph.nodes.map(nodeHtml).join("")}
      </div>
    </div>
    <div style="font-size:11px;opacity:.7">拖空白处平移 · 滚轮缩放 · 拖节点移动 · 「连线→」后点目标节点 · 点连线删除</div>
    ${sel ? `<div style="display:grid;gap:6px;border:1px solid #334155;padding:8px;border-radius:8px">
      <strong>编辑节点：${esc(sel.title)}</strong>
      <input id="canvas-node-title" value="${esc(sel.title)}" />
      <textarea id="canvas-node-prompt" rows="3">${esc(sel.prompt)}</textarea>
      <label style="font-size:12px">候选数（出图/视频并发候选）
        <input id="canvas-node-cands" type="number" min="1" max="8" style="width:60px"
          value="${(() => { try { return JSON.parse(sel.config || "{}").candidateCount ?? 1; } catch { return 1; } })()}" /></label>
      <label style="font-size:12px">分组名（同组同色边框）
        <input id="canvas-node-group" value="${esc(nodeGroup(sel))}" placeholder="如：镜头组" /></label>
      <button id="canvas-node-save">保存节点</button></div>` : ""}
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px">
      <div><strong>任务中心</strong>${runs.map((r) =>
        `<div style="font-size:12px">${new Date(r.startedAtMs).toLocaleString()} · ${esc(r.status)} ${esc(r.note)}</div>`).join("") || "<div>暂无运行记录</div>"}</div>
      <div><strong>素材库</strong>${materials.slice(0, 30).map((m) =>
        `<div style="font-size:12px">[${esc(m.kind)}] ${esc(m.name)}：${esc(m.content.slice(0, 80))}</div>`).join("") || "<div>暂无素材</div>"}</div>
    </div>` : ""}
  </div>`;
}

function paint(): void {
  const el = document.getElementById("canvas-panel");
  if (el) { el.innerHTML = panelHtml(); bindStage(); void fillGoalPick(); }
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
type SnapMsg = { role: string; content: string; status: string; createdAtMs: number };
type Snap = { cueDirectChats?: { providerId?: string; accountUuid: string; messages: SnapMsg[] }[] };

async function waitReply(providerId: string, uuid: string, sinceMs: number): Promise<string> {
  for (let i = 0; i < 120; i++) {
    await new Promise((r) => setTimeout(r, 3000));
    const snap = await invoke<Snap>("get_manager_state").catch(() => null);
    const chat = snap?.cueDirectChats?.find(
      (c) => (c.providerId ?? "") === providerId && c.accountUuid === uuid);
    const msg = chat?.messages.filter(
      (m) => m.role === "assistant" && m.createdAtMs >= sinceMs && m.content.trim()).pop();
    if (msg && !["streaming", "pending", "sending"].includes(msg.status)) return msg.content;
  }
  throw new Error("等待账号回复超时（6 分钟）");
}

function extractUrls(text: string): string[] {
  return text.match(/https?:\/\/[^\s"'<>）)]+/g) ?? [];
}

/// 可插拔媒体执行器：默认走已登录账号派发（让账号出图/出视频并回链接）；
/// 无账号时明确报错，绝不假装成功。后续可在此接入专用生图/生视频 API。
async function runMediaNode(node: CNode, prompt: string, providerId: string, uuid: string): Promise<string[]> {
  if (!providerId || !uuid) {
    throw new Error(`节点「${node.title}」无可用执行器：请填写已登录账号（providerId + uuid），或后续接入生图/生视频 API`);
  }
  let count = 1;
  try { count = Math.max(1, Math.min(8, JSON.parse(node.config || "{}").candidateCount ?? 1)); } catch { /* keep 1 */ }
  const kindWord = node.kind === "ai_image" ? "图片" : "视频";
  // 并发候选：同一节点多路并发派发，候选并排选
  const replies = await Promise.all(Array.from({ length: count }, async (_, i) => {
    const since = Date.now();
    await invoke("send_direct_message", {
      providerId, uuid,
      content: `请生成${kindWord}（候选 ${i + 1}/${count}）：${prompt}\n生成后请直接给出${kindWord}链接（URL）。`,
      attachments: undefined,
    });
    return waitReply(providerId, uuid, since);
  }));
  const urls = replies.flatMap(extractUrls);
  if (urls.length === 0) {
    throw new Error(`节点「${node.title}」账号回复未包含${kindWord}链接，未假装成功。回复摘要：${replies[0]?.slice(0, 120) ?? ""}`);
  }
  return urls;
}

async function runCanvas(): Promise<void> {
  if (!graph || running) return;
  running = true;
  const providerId = (document.getElementById("canvas-provider") as HTMLInputElement)?.value.trim() ?? "";
  const uuid = (document.getElementById("canvas-account") as HTMLInputElement)?.value.trim() ?? "";
  try {
    await invoke("agentos_canvas_run_start", { projectId: graph.project.id });
    for (let round = 0; round < 30; round++) {
      const plan = await invoke<{ node: CNode; prompt: string }[]>(
        "agentos_canvas_run_plan", { projectId: graph.project.id });
      if (plan.length === 0) break;
      let paused = false;
      await Promise.all(plan.map(async (item) => {
        const node = item.node;
        try {
          if (node.kind === "confirm") {
            await invoke("agentos_canvas_node_status",
              { nodeId: node.id, status: "awaiting_confirm", output: node.output });
            paused = true;
            return;
          }
          if (node.kind === "export") {
            await invoke("agentos_canvas_complete_node",
              { nodeId: node.id, output: item.prompt, candidates: [], cost: 0 });
            return;
          }
          if (node.kind === "text") {
            const pid = node.providerId || providerId;
            const uid = node.accountUuid || uuid;
            if (!pid || !uid) throw new Error(`节点「${node.title}」未指派已登录账号`);
            const since = Date.now();
            await invoke("send_direct_message",
              { providerId: pid, uuid: uid, content: item.prompt, attachments: undefined });
            const reply = await waitReply(pid, uid, since);
            await invoke("agentos_canvas_complete_node",
              { nodeId: node.id, output: reply, candidates: [], cost: 0 });
            return;
          }
          const urls = await runMediaNode(node, item.prompt,
            node.providerId || providerId, node.accountUuid || uuid);
          await invoke("agentos_canvas_complete_node",
            { nodeId: node.id, output: urls[0], candidates: urls, cost: 0 });
        } catch (e) {
          await invoke("agentos_canvas_fail_node", { nodeId: node.id, error: String(e) }).catch(() => {});
          throw e;
        }
      }));
      await refresh();
      if (paused) { message = "已暂停在选图确认节点：选好候选图后点「确认继续」，再运行画布（断点恢复）"; break; }
    }
    await invoke("agentos_canvas_run_finish", { projectId: graph.project.id, note: "" }).catch(() => {});
    message = message || "画布运行推进完成（状态已持久化，可断点续跑）";
  } catch (e) {
    message = `画布运行中断：${String(e)}（已完成节点状态保留，可重试续跑）`;
    await invoke("agentos_canvas_run_finish",
      { projectId: graph.project.id, note: String(e).slice(0, 200) }).catch(() => {});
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
      .then((g) => { graph = g; selectedNode = ""; return refresh(); }).catch(fail);
  }
  const openId = t.closest<HTMLElement>("[data-canvas-open]")?.dataset.canvasOpen;
  if (openId) {
    void invoke<CGraph>("agentos_canvas_get", { projectId: openId }).then((g) => {
      graph = g;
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
      config: addKind === "ai_image" ? "{\"candidateCount\":4}" : "{}",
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
      node.config = JSON.stringify({ candidateCount: cands, group });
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
