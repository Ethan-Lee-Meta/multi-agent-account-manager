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
type PoolAcc = { id: string; providerId: string; accountUuid: string; label: string;
  enabled: boolean; failCount: number; cooldownUntilMs: number; note: string };
type Memory = { id: string; title: string; content: string; createdAtMs: number };
type Schedule = { id: string; name: string; cron: string; template: string;
  input: string; enabled: boolean; nextRunMs: number };
type TriggerLog = { source: string; detail: string; ok: boolean; createdAtMs: number };
let pool: PoolAcc[] = [];
let memories: Memory[] = [];
let schedules: Schedule[] = [];
let triggerLogs: TriggerLog[] = [];
let overview: Record<string, number> | null = null;
let report = "";
let toolOut = "";

async function refresh(): Promise<void> {
  try {
    goals = await invoke<Goal[]>("agentos_list_goals");
    if (selected) nodes = await invoke<Node[]>("agentos_list_nodes", { goalId: selected });
    kbDocs = await invoke<KbDoc[]>("agentos_kb_list").catch(() => []);
    pool = await invoke<PoolAcc[]>("agentos_pool_list").catch(() => []);
    memories = await invoke<Memory[]>("agentos_memory_list").catch(() => []);
    schedules = await invoke<Schedule[]>("agentos_schedule_list").catch(() => []);
    triggerLogs = await invoke<TriggerLog[]>("agentos_trigger_log_list", { limit: 20 }).catch(() => []);
    overview = await invoke<Record<string, number>>("agentos_overview").catch(() => null);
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
          <option value="sop">角色 SOP</option><option value="ppt">PPT 流水线</option><option value="debate">辩论（正反+裁判）</option>
          <option value="vote">投票选方案</option><option value="score">评审打分选优</option>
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
      <label class="aos-check"><input id="agentos-usemem" type="checkbox" checked /> 派发时注入长期记忆（账号池故障转移自动启用）</label>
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

    <section class="aos-card"><h3>账号池（故障转移）</h3>
      <div class="aos-sub">派发失败自动换池中下一个账号，失败账号指数冷却。单账号填写仍可兜底。</div>
      <div class="aos-row"><input class="aos-input" id="agentos-pool-provider" style="flex:1;width:auto" placeholder="providerId" />
      <input class="aos-input" id="agentos-pool-account" style="flex:1;width:auto" placeholder="账号 uuid" />
      <input class="aos-input" id="agentos-pool-label" style="width:110px" placeholder="备注名" />
      <button class="aos-btn" id="agentos-pool-add">加入池</button></div>
      <div class="aos-grid">${pool.map((a) => `<div class="aos-item"><div class="aos-meta">
        <strong>${esc(a.label || a.accountUuid.slice(0, 8))}</strong> ${esc(a.providerId)}
        ${a.enabled ? "" : "（已禁用）"}${a.cooldownUntilMs > Date.now() ? "（冷却中）" : ""}
        失败 ${a.failCount}${a.note ? ` · ${esc(a.note.slice(0, 60))}` : ""}
        <button class="aos-btn" data-agentos-pool-toggle="${a.id}:${a.enabled ? 0 : 1}">${a.enabled ? "禁用" : "启用"}</button>
        <button class="aos-btn" data-agentos-pool-del="${a.id}">删</button></div></div>`).join("")
        || `<div class="aos-empty">池为空，派发将用上方单账号</div>`}</div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-policy-timeout" type="number" value="360" style="width:110px" title="超时秒" />
        <input class="aos-input" id="agentos-policy-conc" type="number" value="3" style="width:90px" title="并发上限" />
        <button class="aos-btn" id="agentos-policy-save">保存派发策略（超时秒/并发）</button></div>
    </section>
    <section class="aos-card"><h3>指挥官拆解</h3>
      <div class="aos-sub">用已登录账号把目标拆成任务图，生成后先人工确认计划再执行。</div>
      <input class="aos-input" id="agentos-cmd-title" placeholder="目标标题" />
      <input class="aos-input" id="agentos-cmd-input" placeholder="目标详情（可选）" />
      <div class="aos-row"><button class="aos-btn primary" id="agentos-cmd-run">派发指挥官生成计划</button></div>
    </section>
    <section class="aos-card"><h3>长期记忆</h3>
      <div class="aos-row"><input class="aos-input" id="agentos-mem-title" style="flex:1;width:auto" placeholder="记忆标题" />
      <input class="aos-input" id="agentos-mem-content" style="flex:2;width:auto" placeholder="记忆内容" />
      <button class="aos-btn" id="agentos-mem-add">添加</button>
      <button class="aos-btn" id="agentos-mem-distill">从当前目标沉淀</button></div>
      <div class="aos-grid">${memories.map((m) => `<div class="aos-item"><div class="aos-meta">
        <strong>${esc(m.title)}</strong> ${esc(m.content.slice(0, 160))}
        <button class="aos-btn" data-agentos-mem-del="${m.id}">删</button></div></div>`).join("")
        || `<div class="aos-empty">暂无记忆</div>`}</div>
    </section>
    <section class="aos-card"><h3>运行报告 / 全局概览</h3>
      ${overview ? `<div class="aos-meta">目标 ${overview.goals}（完成 ${overview.goalsDone}）·
        节点成功率 ${Math.round((overview.nodeSuccessRate ?? 0) * 100)}% · 总成本 ${overview.totalCost}
        · 记忆 ${overview.memories} · 知识库 ${overview.kbDocs} · 画布 ${overview.canvasProjects}
        · 账号池 ${overview.poolAccounts}（冷却 ${overview.poolCooling}）· 触发失败 ${overview.triggerFailures}</div>` : ""}
      <div class="aos-row"><button class="aos-btn" id="agentos-report">生成当前目标报告</button></div>
      ${report ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:320px;overflow:auto">${esc(report)}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>沙箱工具</h3>
      <div class="aos-sub">文件只允许在沙箱目录内，写文件需确认；调用全部记审计。</div>
      <div class="aos-row"><input class="aos-input" id="agentos-tool-path" style="flex:1;width:auto" placeholder="沙箱内相对路径，如 notes/a.md" />
      <button class="aos-btn" id="agentos-tool-list">列目录</button>
      <button class="aos-btn" id="agentos-tool-read">读文件</button></div>
      <div class="aos-row"><input class="aos-input" id="agentos-tool-content" style="flex:1;width:auto" placeholder="写入内容" />
      <label class="aos-check"><input id="agentos-tool-approved" type="checkbox" /> 已确认写入</label>
      <button class="aos-btn" id="agentos-tool-write">写文件</button></div>
      <div class="aos-row"><input class="aos-input" id="agentos-tool-url" style="flex:1;width:auto" placeholder="HTTP GET URL" />
      <button class="aos-btn" id="agentos-tool-http">抓取</button></div>
      ${toolOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:240px;overflow:auto">${esc(toolOut.slice(0, 4000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>定时任务 / 触发日志</h3>
      <div class="aos-row">
        <select class="aos-select" id="agentos-sch-preset" style="width:auto">
          <option value="0 9 * * *">每天 9:00</option><option value="0 * * * *">每小时</option>
          <option value="0 9 * * 1">每周一 9:00</option><option value="custom">自定义 cron</option>
        </select>
        <input class="aos-input" id="agentos-sch-cron" style="width:130px" placeholder="自定义 cron" />
        <input class="aos-input" id="agentos-sch-input" style="flex:1;width:auto" placeholder="到期目标内容" />
        <button class="aos-btn" id="agentos-sch-add">添加定时</button></div>
      <div class="aos-grid">${schedules.map((sc) => `<div class="aos-item"><div class="aos-meta">
        <strong>${esc(sc.name)}</strong> ${esc(sc.cron)} ${sc.enabled ? "" : "（停用）"}
        下次 ${new Date(sc.nextRunMs).toLocaleString()}
        <button class="aos-btn" data-agentos-sch-toggle="${sc.id}:${sc.enabled ? 0 : 1}">${sc.enabled ? "停用" : "启用"}</button>
        <button class="aos-btn" data-agentos-sch-del="${sc.id}">删</button></div></div>`).join("")
        || `<div class="aos-empty">暂无定时</div>`}</div>
      ${triggerLogs.length ? `<h3>触发日志</h3><div class="aos-grid">${triggerLogs.map((l) =>
        `<div class="aos-item"><div class="aos-meta">${l.ok ? "✓" : "✗ 失败"} ${esc(l.source)} ${esc(l.detail.slice(0, 120))} ${new Date(l.createdAtMs).toLocaleString()}</div></div>`).join("")}</div>` : ""}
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

async function waitReply(providerId: string, uuid: string, sinceMs: number, timeoutSecs = 360): Promise<string> {
  // 轮询快照，等该账号出现新的 assistant 完成消息（流式自动回填）。
  for (let i = 0; i < Math.ceil(timeoutSecs / 3); i++) {
    await new Promise((r) => setTimeout(r, 3000));
    const snap = await invoke<Snap>("get_manager_state").catch(() => null);
    const chat = snap?.cueDirectChats?.find(
      (c) => (c.providerId ?? "") === providerId && c.accountUuid === uuid);
    const msg = chat?.messages.filter(
      (m) => m.role === "assistant" && m.createdAtMs >= sinceMs && m.content.trim())
      .pop();
    if (msg && !["streaming", "pending", "sending"].includes(msg.status)) return msg.content;
  }
  throw new Error(`等待账号回复超时（${timeoutSecs} 秒）`);
}

async function dispatchAll(): Promise<void> {
  if (!selected || dispatching) return;
  dispatching = true;
  try {
    const providerId = (document.getElementById("agentos-provider") as HTMLInputElement)?.value.trim();
    const accountUuid = (document.getElementById("agentos-account") as HTMLInputElement)?.value.trim();
    const useKb = (document.getElementById("agentos-usekb") as HTMLInputElement)?.checked ?? true;
    const useMem = (document.getElementById("agentos-usemem") as HTMLInputElement)?.checked ?? true;
    const policy = await invoke<{ timeoutSecs: number; maxConcurrency: number; maxAttempts: number }>(
      "agentos_dispatch_policy_get").catch(() => ({ timeoutSecs: 360, maxConcurrency: 3, maxAttempts: 0 }));
    const goalTitle = goals.find((g) => g.id === selected)?.title ?? "";
    const memCtx = useMem
      ? await invoke<string>("agentos_memory_context", { query: goalTitle, topK: 5 }).catch(() => "")
      : "";
    for (let round = 0; round < 20; round++) {
      const items = await invoke<DispatchItem[]>("agentos_dispatch_plan",
        { goalId: selected, useKb });
      if (items.length === 0) break;
      // 并发上限信号量
      let active = 0;
      const queue = [...items];
      const errors: string[] = [];
      const worker = async (): Promise<void> => {
        while (queue.length) {
          const item = queue.shift()!;
          active++;
          try {
            await dispatchWithFailover(item, providerId, accountUuid, memCtx, policy);
          } catch (e) {
            errors.push(`「${item.title}」${String(e)}`);
          } finally { active--; }
        }
      };
      const n = Math.max(1, Math.min(policy.maxConcurrency, items.length));
      await Promise.all(Array.from({ length: n }, () => worker()));
      void active;
      await refresh();
      if (errors.length) throw new Error(errors.join("；"));
    }
    message = "派发完成（账号池故障转移已启用）";
  } catch (e) {
    message = `派发中断：${String(e)}`;
  } finally {
    dispatching = false;
    await refresh();
  }
}

// 单节点派发：优先账号池（跳过冷却/已试），失败上报并换号；池空用界面单账号。
async function dispatchWithFailover(
  item: DispatchItem, fallbackProvider: string, fallbackUuid: string,
  memCtx: string, policy: { timeoutSecs: number; maxAttempts: number },
): Promise<void> {
  const prompt = memCtx ? `${memCtx}\n${item.prompt}` : item.prompt;
  const tried = new Set<string>();
  const failures: string[] = [];
  const maxAttempts = policy.maxAttempts > 0 ? policy.maxAttempts : 99;
  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    const fresh = await invoke<PoolAcc[]>("agentos_pool_list").catch(() => pool);
    const candidates = fresh
      .filter((a) => a.enabled && a.cooldownUntilMs <= Date.now() && !tried.has(a.id))
      .sort((a, b) => (a as unknown as { lastOkMs: number }).lastOkMs
        - (b as unknown as { lastOkMs: number }).lastOkMs);
    const acc = candidates[0];
    const pid = acc?.providerId || item.providerId || fallbackProvider;
    const uuid = acc?.accountUuid || item.accountUuid || fallbackUuid;
    if (!pid || !uuid) throw new Error("未指派账号且账号池为空");
    if (acc) tried.add(acc.id);
    try {
      const since = Date.now();
      await invoke("send_direct_message",
        { providerId: pid, uuid, content: prompt, attachments: undefined });
      const reply = await waitReply(pid, uuid, since, policy.timeoutSecs);
      if (acc) await invoke("agentos_pool_report", { id: acc.id, ok: true, note: "" }).catch(() => {});
      const passed = item.kind !== "verify" || /通过|pass/i.test(reply);
      await invoke("agentos_complete_node",
        { nodeId: item.nodeId, output: reply, cost: 0, passed });
      return;
    } catch (e) {
      failures.push(`${acc ? acc.label || acc.id.slice(0, 6) : pid}: ${String(e)}`);
      if (acc) {
        await invoke("agentos_pool_report",
          { id: acc.id, ok: false, note: String(e) }).catch(() => {});
        continue; // 换下一个账号
      }
      break;
    }
  }
  throw new Error(`全部账号派发失败：${failures.join(" | ")}`);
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

// ---------- 能力增强卡片事件 ----------
document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const val = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.value.trim() ?? "";
  const fail = (e: unknown) => { message = String(e); void refresh(); };

  if (t.id === "agentos-pool-add") {
    void invoke("agentos_pool_add", {
      providerId: val("agentos-pool-provider"),
      accountUuid: val("agentos-pool-account"),
      label: val("agentos-pool-label"),
    }).then(() => { message = "已加入账号池"; return refresh(); }).catch(fail);
  }
  if (t.dataset.agentosPoolDel) {
    void invoke("agentos_pool_remove", { id: t.dataset.agentosPoolDel }).then(refresh).catch(fail);
  }
  if (t.dataset.agentosPoolToggle) {
    const [id, en] = t.dataset.agentosPoolToggle.split(":");
    void invoke("agentos_pool_toggle", { id, enabled: en === "1" }).then(refresh).catch(fail);
  }
  if (t.id === "agentos-policy-save") {
    void invoke("agentos_dispatch_policy_set", { policy: {
      timeoutSecs: Number(val("agentos-policy-timeout")) || 360,
      maxConcurrency: Number(val("agentos-policy-conc")) || 3,
      maxAttempts: 0,
    } }).then(() => { message = "派发策略已保存"; return refresh(); }).catch(fail);
  }
  if (t.id === "agentos-cmd-run") {
    const title = val("agentos-cmd-title");
    const input = val("agentos-cmd-input") || title;
    const providerId = val("agentos-provider");
    const accountUuid = val("agentos-account");
    if (!title) { message = "先填目标标题"; void refresh(); return; }
    void (async () => {
      const prompt = await invoke<string>("agentos_plan_prompt", { title, input });
      const acc = pool.find((a) => a.enabled && a.cooldownUntilMs <= Date.now());
      const pid = acc?.providerId || providerId;
      const uuid = acc?.accountUuid || accountUuid;
      if (!pid || !uuid) throw new Error("指挥官需要账号：先加账号池或填上方单账号");
      const since = Date.now();
      await invoke("send_direct_message",
        { providerId: pid, uuid, content: prompt, attachments: undefined });
      const reply = await waitReply(pid, uuid, since);
      const g = await invoke<Goal>("agentos_create_goal_from_plan",
        { title, input, planText: reply, budgetLimit: 10 });
      selected = g.id;
      message = "指挥官计划已生成，先在任务节点里批准「确认指挥官计划」再派发";
      await refresh();
    })().catch(fail);
  }
  if (t.id === "agentos-mem-add") {
    void invoke("agentos_memory_add", {
      scope: "global", title: val("agentos-mem-title"), content: val("agentos-mem-content"),
    }).then(() => { message = "记忆已添加"; return refresh(); }).catch(fail);
  }
  if (t.id === "agentos-mem-distill" && selected) {
    void invoke("agentos_memory_distill", { goalId: selected })
      .then(() => { message = "已沉淀为长期记忆"; return refresh(); }).catch(fail);
  }
  if (t.dataset.agentosMemDel) {
    void invoke("agentos_memory_delete", { id: t.dataset.agentosMemDel }).then(refresh).catch(fail);
  }
  if (t.id === "agentos-report" && selected) {
    void invoke<string>("agentos_goal_report", { goalId: selected })
      .then((r) => { report = r; return refresh(); }).catch(fail);
  }
  if (t.id === "agentos-tool-list") {
    void invoke<string[]>("agentos_tool_file_list", { rel: val("agentos-tool-path") })
      .then((names) => { toolOut = names.join("\n") || "（空目录）"; return refresh(); }).catch(fail);
  }
  if (t.id === "agentos-tool-read") {
    void invoke<string>("agentos_tool_file_read", { rel: val("agentos-tool-path") })
      .then((text) => { toolOut = text; return refresh(); }).catch(fail);
  }
  if (t.id === "agentos-tool-write") {
    const approved = (document.getElementById("agentos-tool-approved") as HTMLInputElement)?.checked ?? false;
    void invoke<string>("agentos_tool_file_write", {
      rel: val("agentos-tool-path"), content: val("agentos-tool-content"), approved,
    }).then((p) => { toolOut = `已写入 ${p}`; return refresh(); }).catch(fail);
  }
  if (t.id === "agentos-tool-http") {
    void invoke<string>("agentos_tool_http_get", { url: val("agentos-tool-url") })
      .then((text) => { toolOut = text; return refresh(); }).catch(fail);
  }
  if (t.id === "agentos-sch-add") {
    const preset = (document.getElementById("agentos-sch-preset") as HTMLSelectElement)?.value;
    const cron = preset === "custom" ? val("agentos-sch-cron") : preset;
    const input = val("agentos-sch-input");
    void invoke("agentos_schedule_add", {
      name: input.slice(0, 30) || "定时目标", cron, template: "peer",
      input, missedPolicy: "skip",
    }).then(() => { message = "定时已添加"; return refresh(); }).catch(fail);
  }
  if (t.dataset.agentosSchDel) {
    void invoke("agentos_schedule_delete", { id: t.dataset.agentosSchDel }).then(refresh).catch(fail);
  }
  if (t.dataset.agentosSchToggle) {
    const [id, en] = t.dataset.agentosSchToggle.split(":");
    void invoke("agentos_schedule_toggle", { id, enabled: en === "1" }).then(refresh).catch(fail);
  }
});
