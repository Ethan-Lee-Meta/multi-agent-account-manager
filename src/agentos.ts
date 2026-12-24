// AgentOS「目标」视图：任务图/事件账本/知识库/定时的最小可用界面。
import { invoke } from "@tauri-apps/api/core";

type Goal = { id: string; title: string; template: string; status: string;
  budgetLimit: number; budgetSpent: number };
type Node = { id: string; title: string; kind: string; status: string;
  providerId: string; accountUuid: string; output: string };
type DispatchItem = { nodeId: string; title: string; kind: string;
  providerId: string; accountUuid: string; prompt: string };
type KbDoc = { id: string; collection: string; name: string; chunks: number };
type KbHit = { docName: string; text: string; score: number };

let goals: Goal[] = [];
let selected = "";
let nodes: Node[] = [];
let message = "";
let kbDocs: KbDoc[] = [];
let kbHits: KbHit[] = [];
let dispatching = false;

async function refresh(): Promise<void> {
  try {
    goals = await invoke<Goal[]>("agentos_list_goals");
    if (selected) nodes = await invoke<Node[]>("agentos_list_nodes", { goalId: selected });
    kbDocs = await invoke<KbDoc[]>("agentos_kb_list").catch(() => []);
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
    `<div class="aos-item ${g.id === selected ? "active" : ""}">
       <button class="aos-title" data-agentos-goal="${g.id}">${esc(g.title)}</button>
       <div class="aos-meta"><span class="aos-badge">${esc(g.template)}</span>
       ${esc(g.status)} · 预算 ${g.budgetSpent}/${g.budgetLimit}</div></div>`).join("");
  const nodeRows = nodes.map((n) =>
    `<div class="aos-item"><div class="aos-meta"><strong>${esc(n.title)}</strong>
     （${esc(n.kind)}）— ${esc(n.status)}
     ${n.status === "awaiting_approval"
       ? `<button class="aos-btn primary" data-agentos-approve="${n.id}">批准</button>` : ""}
     </div>${n.output ? `<div class="aos-meta">${esc(n.output.slice(0, 300))}</div>` : ""}</div>`).join("");
  return `
  <div class="aos-wrap">
    ${message ? `<div class="aos-msg">${esc(message)}</div>` : ""}
    <section class="aos-card"><h3>新建目标</h3>
      <div class="aos-sub">选模板展开任务图，再派发到已登录账号自动回填。</div>
      <input class="aos-input" id="agentos-title" placeholder="目标，如：分析新能源行业机会" />
      <div class="aos-row">
        <select class="aos-select" id="agentos-template" style="flex:1;width:auto">
          <option value="peer">PEER 分析</option><option value="doe">DOE</option>
          <option value="sop">角色 SOP</option><option value="ppt">PPT 流水线</option>
        </select>
        <input class="aos-input" id="agentos-budget" type="number" value="10" min="0" style="width:90px" title="预算上限" />
      </div>
      <div class="aos-row">
        <button class="aos-btn primary" id="agentos-create">创建目标（展开任务图）</button>
        <button class="aos-btn" id="agentos-advance">推进调度</button>
        <button class="aos-btn" id="agentos-refresh">刷新</button>
      </div>
    </section>
    <section class="aos-card"><h3>目标列表</h3>
      <div class="aos-grid">${goalRows || `<div class="aos-empty">暂无目标</div>`}</div>
      ${nodeRows ? `<h3>任务节点</h3><div class="aos-grid">${nodeRows}</div>` : ""}
    </section>
    <section class="aos-card"><h3>派发到已登录账号</h3>
      <input class="aos-input" id="agentos-provider" placeholder="派发 providerId（如 doubao/chatgpt）" />
      <input class="aos-input" id="agentos-account" placeholder="派发账号 uuid（已登录账号）" />
      <label class="aos-check"><input id="agentos-usekb" type="checkbox" checked /> 派发时注入知识库引用</label>
      <div class="aos-row">
        <button class="aos-btn primary" id="agentos-dispatch" ${dispatching ? "disabled" : ""}>派发并自动回填</button>
        <button class="aos-btn" id="agentos-resume">额度重置后续跑（追加预算 10）</button>
      </div>
    </section>
    <section class="aos-card"><h3>知识库</h3>
      <div class="aos-row"><input class="aos-input" id="agentos-kb-file" style="flex:1;width:auto" placeholder="导入文件路径（pdf/docx/xlsx/md/txt）" />
      <button class="aos-btn" id="agentos-kb-import-file">导入文件</button></div>
      <div class="aos-row"><input class="aos-input" id="agentos-kb-url" style="flex:1;width:auto" placeholder="导入网页 URL" />
      <button class="aos-btn" id="agentos-kb-import-url">导入网页</button></div>
      <div class="aos-row"><input class="aos-input" id="agentos-kb-query" style="flex:1;width:auto" placeholder="检索问题" />
      <button class="aos-btn" id="agentos-kb-search">检索</button></div>
      <div class="aos-grid">${kbDocs.map((d) => `<div class="aos-item"><div class="aos-meta">《${esc(d.name)}》${d.chunks} 块</div></div>`).join("") || `<div class="aos-empty">暂无文档</div>`}</div>
      ${kbHits.length ? `<div class="aos-grid">${kbHits.map((h, i) => `<div class="aos-item"><div class="aos-meta">[${i + 1}] 《${esc(h.docName)}》${esc(h.text.slice(0, 200))}…（${h.score.toFixed(3)}）</div></div>`).join("")}</div>` : ""}
      <h3>Embedding</h3>
      <input class="aos-input" id="agentos-emb-base" placeholder="Embedding Base URL（API 或本地 Ollama）" />
      <input class="aos-input" id="agentos-emb-model" placeholder="Embedding 模型名" />
      <input class="aos-input" id="agentos-emb-key" type="password" placeholder="Embedding API Key（本地可空）" />
      <div class="aos-row"><button class="aos-btn" id="agentos-emb-save">保存配置并重建索引</button></div>
    </section>
    <section class="aos-card"><h3>Webhook / 触发 / 加密备份</h3>
      <div class="aos-row"><input class="aos-input" id="agentos-wh-token" type="password" style="flex:1;width:auto" placeholder="Webhook token（127.0.0.1:18787）" />
      <button class="aos-btn" id="agentos-wh-start">保存并启动</button></div>
      <div class="aos-row"><input class="aos-input" id="agentos-trigger-kw" style="flex:1;width:auto" placeholder="微信触发关键词（如 #目标）" />
      <button class="aos-btn" id="agentos-trigger-save">保存关键词</button></div>
      <input class="aos-input" id="agentos-enc-path" placeholder="要加密备份的文件路径（可选，默认关）" />
      <div class="aos-row"><input class="aos-input" id="agentos-enc-pass" type="password" style="flex:1;width:auto" placeholder="加密口令（至少 8 位）" />
      <button class="aos-btn" id="agentos-enc-run">生成加密备份</button></div>
    </section>
  </div>`;
}

export function renderAgentosTab(): string {
  void refresh();
  return `<div id="agentos-panel">${panelHtml()}</div>`;
}


type SnapMsg = { role: string; content: string; status: string; createdAtMs: number };
type Snap = { cueDirectChats?: { providerId?: string; accountUuid: string; messages: SnapMsg[] }[] };

async function waitReply(providerId: string, uuid: string, sinceMs: number): Promise<string> {
  // 轮询快照，等该账号出现新的 assistant 完成消息（流式自动回填）。
  for (let i = 0; i < 120; i++) {
    await new Promise((r) => setTimeout(r, 3000));
    const snap = await invoke<Snap>("get_manager_state").catch(() => null);
    const chat = snap?.cueDirectChats?.find(
      (c) => (c.providerId ?? "") === providerId && c.accountUuid === uuid);
    const msg = chat?.messages.filter(
      (m) => m.role === "assistant" && m.createdAtMs >= sinceMs && m.content.trim())
      .pop();
    if (msg && !["streaming", "pending", "sending"].includes(msg.status)) return msg.content;
  }
  throw new Error("等待账号回复超时（6 分钟），节点保持 running 可手动回填");
}

async function dispatchAll(): Promise<void> {
  if (!selected || dispatching) return;
  dispatching = true;
  try {
    const providerId = (document.getElementById("agentos-provider") as HTMLInputElement)?.value.trim();
    const accountUuid = (document.getElementById("agentos-account") as HTMLInputElement)?.value.trim();
    const useKb = (document.getElementById("agentos-usekb") as HTMLInputElement)?.checked ?? true;
    // 未指派的节点统一指派到界面填写的已登录账号
    for (const n of nodes) {
      if (providerId && accountUuid && !n.accountUuid) {
        await invoke("agentos_assign_node", { nodeId: n.id, providerId, accountUuid });
      }
    }
    for (let round = 0; round < 20; round++) {
      const items = await invoke<DispatchItem[]>("agentos_dispatch_plan",
        { goalId: selected, useKb });
      if (items.length === 0) break;
      await Promise.all(items.map(async (item) => {
        const pid = item.providerId || providerId;
        const uuid = item.accountUuid || accountUuid;
        if (!pid || !uuid) throw new Error(`节点「${item.title}」未指派账号`);
        const since = Date.now();
        await invoke("send_direct_message",
          { providerId: pid, uuid, content: item.prompt, attachments: undefined });
        const reply = await waitReply(pid, uuid, since);
        const passed = item.kind !== "verify" || /通过|pass/i.test(reply);
        await invoke("agentos_complete_node",
          { nodeId: item.nodeId, output: reply, cost: 0, passed });
      }));
      await refresh();
    }
    message = "派发完成（真实账号回填已执行；如回复未回填请看节点状态）";
  } catch (e) {
    message = `派发中断：${String(e)}`;
  } finally {
    dispatching = false;
    await refresh();
  }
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

  if (t.id === "agentos-dispatch") void dispatchAll();
  if (t.id === "agentos-resume") {
    void invoke("agentos_resume_paused", { budgetTopup: 10 })
      .then((n) => { message = `已恢复 ${n} 个暂停目标`; return refresh(); });
  }
  if (t.id === "agentos-kb-import-file") {
    const path = (document.getElementById("agentos-kb-file") as HTMLInputElement)?.value.trim();
    if (path) void invoke("agentos_kb_import_file", { collection: "", path })
      .then((n) => { message = `已导入 ${n} 块`; return refresh(); })
      .catch((e) => { message = String(e); void refresh(); });
  }
  if (t.id === "agentos-kb-import-url") {
    const url = (document.getElementById("agentos-kb-url") as HTMLInputElement)?.value.trim();
    if (url) void invoke("agentos_kb_import_url", { collection: "", url })
      .then((n) => { message = `已导入 ${n} 块`; return refresh(); })
      .catch((e) => { message = String(e); void refresh(); });
  }
  if (t.id === "agentos-kb-search") {
    const query = (document.getElementById("agentos-kb-query") as HTMLInputElement)?.value.trim();
    if (query) void invoke<KbHit[]>("agentos_kb_search_smart",
      { collection: "", query, topK: 5 })
      .then((hits) => { kbHits = hits; return refresh(); });
  }
  if (t.id === "agentos-emb-save") {
    const baseUrl = (document.getElementById("agentos-emb-base") as HTMLInputElement)?.value.trim();
    const model = (document.getElementById("agentos-emb-model") as HTMLInputElement)?.value.trim();
    const apiKey = (document.getElementById("agentos-emb-key") as HTMLInputElement)?.value;
    const provider = baseUrl?.includes("localhost") || baseUrl?.includes("127.0.0.1") ? "local" : "api";
    void invoke("agentos_embedding_set",
      { config: { provider, baseUrl, apiKey, model } })
      .then(() => invoke("agentos_kb_reindex"))
      .then((n) => { message = `向量索引重建完成：${n} 块`; return refresh(); })
      .catch((e) => { message = String(e); void refresh(); });
  }
  if (t.id === "agentos-wh-start") {
    const token = (document.getElementById("agentos-wh-token") as HTMLInputElement)?.value;
    if (token) void invoke("agentos_webhook_config", { port: 18787, token })
      .then(() => invoke("agentos_webhook_start"))
      .then((r) => { message = `Webhook: ${r}`; return refresh(); })
      .catch((e) => { message = String(e); void refresh(); });
  }
  if (t.id === "agentos-trigger-save") {
    const keyword = (document.getElementById("agentos-trigger-kw") as HTMLInputElement)?.value.trim();
    if (keyword) void invoke("agentos_trigger_config", { keyword, template: "peer" })
      .then(() => { message = "触发关键词已保存"; return refresh(); });
  }
  if (t.id === "agentos-enc-run") {
    const path = (document.getElementById("agentos-enc-path") as HTMLInputElement)?.value.trim();
    const passphrase = (document.getElementById("agentos-enc-pass") as HTMLInputElement)?.value;
    if (path && passphrase) void invoke("agentos_encrypt_backup", { path, passphrase })
      .then((out) => { message = `加密备份已生成：${out}`; return refresh(); })
      .catch((e) => { message = String(e); void refresh(); });
  }
});
