// AgentOS「目标」视图：任务图/事件账本/知识库/定时的最小可用界面。
import { invoke } from "@tauri-apps/api/core";

type Goal = { id: string; title: string; template: string; status: string;
  budgetLimit: number; budgetSpent: number };
type Node = { id: string; title: string; kind: string; status: string };

let goals: Goal[] = [];
let selected = "";
let nodes: Node[] = [];
let message = "";

async function refresh(): Promise<void> {
  try {
    goals = await invoke<Goal[]>("agentos_list_goals");
    if (selected) nodes = await invoke<Node[]>("agentos_list_nodes", { goalId: selected });
  } catch (e) {
    message = `AgentOS 后端不可用：${String(e)}`;
  }
  const el = document.getElementById("agentos-panel");
  if (el) el.innerHTML = panelHtml();
}

function esc(s: string): string {
  return s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]!));
}

function panelHtml(): string {
  const goalRows = goals.map((g) =>
    `<div><button data-agentos-goal="${g.id}">${esc(g.title)}</button>
     <span>${esc(g.template)} · ${esc(g.status)} · 预算 ${g.budgetSpent}/${g.budgetLimit}</span></div>`).join("");
  const nodeRows = nodes.map((n) =>
    `<div>${esc(n.title)}（${esc(n.kind)}）— ${esc(n.status)}
     ${n.status === "awaiting_approval"
       ? `<button data-agentos-approve="${n.id}">批准</button>` : ""}</div>`).join("");
  return `
    <div style="padding:12px;display:grid;gap:10px">
      <strong>AgentOS 目标</strong>
      ${message ? `<div>${esc(message)}</div>` : ""}
      <div style="display:grid;gap:6px">
        <input id="agentos-title" placeholder="目标，如：分析新能源行业机会" />
        <select id="agentos-template">
          <option value="peer">PEER 分析</option><option value="doe">DOE</option>
          <option value="sop">角色 SOP</option><option value="ppt">PPT 流水线</option>
        </select>
        <input id="agentos-budget" type="number" value="10" min="0" />
        <button id="agentos-create">创建目标（展开任务图）</button>
        <button id="agentos-advance">推进调度</button>
        <button id="agentos-refresh">刷新</button>
      </div>
      <div>${goalRows || "暂无目标"}</div>
      <div>${nodeRows}</div>
    </div>`;
}

export function renderAgentosTab(): string {
  void refresh();
  return `<div id="agentos-panel">${panelHtml()}</div>`;
}

document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  if (t.id === "agentos-refresh") void refresh();
  if (t.id === "agentos-create") {
    const title = (document.getElementById("agentos-title") as HTMLInputElement)?.value ?? "";
    const template = (document.getElementById("agentos-template") as HTMLSelectElement)?.value ?? "peer";
    const budget = Number((document.getElementById("agentos-budget") as HTMLInputElement)?.value ?? 0);
    void invoke<Goal>("agentos_create_goal",
      { title, input: title, template, budgetLimit: budget })
      .then((g) => { selected = g.id; return refresh(); })
      .catch((e) => { message = String(e); void refresh(); });
  }
  if (t.id === "agentos-advance" && selected) {
    void invoke("agentos_advance", { goalId: selected }).then(refresh);
  }
  const goalId = t.dataset.agentosGoal;
  if (goalId) { selected = goalId; void refresh(); }
  const approveId = t.dataset.agentosApprove;
  if (approveId) {
    void invoke("agentos_approve_node", { nodeId: approveId, approved: true }).then(refresh);
  }
});
