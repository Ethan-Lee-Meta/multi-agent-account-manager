//! 第六轮（2026-12-24）：A2A 双向、AG-UI 事件流导出、评测集回归、
//! Skills 库。设计见 docs/能力增强设计.md §12。只借协议/功能形态，
//! 不复制外部代码；新命令同步 lib.rs/build.rs/capabilities 三处。
use super::enhance::NodeTrace;
use super::round5::{redact_text, sanitize_value, sha256_hex};
use super::store::{now_ms, Store};
use super::with_store;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use tauri::AppHandle;

// ---------- 1. A2A 双向（借鉴 A2A 协议形态，Apache-2.0） ----------
// 出站：Agent Card（模板/画布为 skills，脱敏）经本地监听
// GET /.well-known/agent-card.json 发布，POST /a2a JSON-RPC
// message/send 建目标、tasks/get 查状态+artifacts、tasks/cancel 取消，
// 开关 + token（只存 SHA-256 哈希）。入站：登记远端 agent、发现卡片、
// 发任务、轮询，鉴权只走 credential: 引用，调用记 tool_audit。

fn a2a_publish_enabled(s: &Store) -> bool {
  super::extra::setting_get(s, "a2a_publish_enabled").as_deref() == Some("1")
}

fn a2a_base_url(s: &Store) -> String {
  let port = super::extra::setting_get(s, "webhook_port")
    .unwrap_or_else(|| "18787".into());
  format!("http://127.0.0.1:{port}")
}

/// Agent Card：skills = 内置模板 + 画布项目；不含账号标识/路径/凭据。
pub fn build_agent_card(s: &Store, base_url: &str) -> Result<serde_json::Value, String> {
  let mut skills: Vec<serde_json::Value> = super::builtin_templates()
    .iter()
    .map(|(key, nodes)| serde_json::json!({
      "id": format!("template-{key}"),
      "name": format!("目标模板 {key}"),
      "description": format!("按 {key} 任务图执行：{}",
        nodes.iter().map(|n| n.title.as_str()).collect::<Vec<_>>().join(" → ")),
      "tags": ["goal", "template", key],
      "examples": [format!("用 {key} 模板分析一个主题")],
      "inputModes": ["text/plain"], "outputModes": ["text/plain"],
    }))
    .collect();
  let mut stmt = s.conn.prepare(
    "SELECT id,title,template FROM canvas_projects ORDER BY updated_at_ms DESC LIMIT 50",
  ).map_err(|e| e.to_string())?;
  let projects = stmt.query_map([], |r| Ok((
    r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?,
  ))).map_err(|e| e.to_string())?
    .collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?;
  for (id, title, template) in projects {
    skills.push(serde_json::json!({
      "id": format!("canvas-{}", &id[..8.min(id.len())]),
      "name": format!("画布「{}」", redact_text(&title)),
      "description": format!("画布工作流（模板 {template}），状态与产物经 tasks/get 查询"),
      "tags": ["canvas", template],
      "inputModes": ["text/plain"], "outputModes": ["text/plain"],
    }));
  }
  Ok(serde_json::json!({
    "name": "AgentOS",
    "description": "本地多账号多智能体编排：目标任务图与画布工作流，产物带脱敏溯源",
    "url": format!("{base_url}/a2a"),
    "version": "1",
    "protocolVersion": "1.0",
    "capabilities": {"streaming": false, "pushNotifications": false,
                     "stateTransitionHistory": true},
    "defaultInputModes": ["text/plain"],
    "defaultOutputModes": ["text/plain"],
    "securitySchemes": {"agentosToken": {"type": "http", "scheme": "bearer"}},
    "security": [{"agentosToken": []}],
    "skills": skills,
  }))
}

/// 目标状态 → A2A TaskState（v1.0 大写枚举）。
pub fn goal_status_to_a2a(status: &str) -> &'static str {
  match status {
    "planned" => "TASK_STATE_SUBMITTED",
    "running" => "TASK_STATE_WORKING",
    "paused" => "TASK_STATE_INPUT_REQUIRED",
    "done" => "TASK_STATE_COMPLETED",
    "failed" => "TASK_STATE_FAILED",
    "cancelled" | "canceled" => "TASK_STATE_CANCELED",
    _ => "TASK_STATE_SUBMITTED",
  }
}

/// 归一远端 TaskState：容忍旧版小写（submitted/working/…）与 v1 大写。
pub fn normalize_a2a_state(raw: &str) -> String {
  let up = raw.trim().to_uppercase().replace('-', "_");
  if up.starts_with("TASK_STATE_") {
    return up;
  }
  match up.as_str() {
    "SUBMITTED" | "WORKING" | "INPUT_REQUIRED" | "AUTH_REQUIRED" | "COMPLETED"
    | "FAILED" | "CANCELED" | "CANCELLED" | "REJECTED" => {
      format!("TASK_STATE_{}", if up == "CANCELLED" { "CANCELED" } else { &up })
    }
    _ => "TASK_STATE_SUBMITTED".into(),
  }
}

pub fn a2a_state_terminal(state: &str) -> bool {
  matches!(normalize_a2a_state(state).as_str(),
    "TASK_STATE_COMPLETED" | "TASK_STATE_FAILED" | "TASK_STATE_CANCELED"
    | "TASK_STATE_REJECTED")
}

/// 从 A2A Message 提取文本：parts[].text 拼接（容忍 kind/type 两种写法）。
pub fn a2a_message_text(message: &serde_json::Value) -> String {
  if let Some(t) = message.as_str() {
    return t.to_string();
  }
  let mut out: Vec<String> = vec![];
  if let Some(parts) = message["parts"].as_array() {
    for p in parts {
      if let Some(t) = p["text"].as_str() {
        out.push(t.to_string());
      }
    }
  }
  if out.is_empty() {
    if let Some(t) = message["text"].as_str() {
      out.push(t.to_string());
    }
  }
  out.join("\n")
}

/// 目标 → A2A Task（artifacts 为已完成节点产物，脱敏截断）。
pub fn goal_to_a2a_task(s: &Store, goal_id: &str) -> Result<serde_json::Value, String> {
  let (title, template, status): (String, String, String) = s.conn.query_row(
    "SELECT title,template,status FROM goals WHERE id=?1", params![goal_id],
    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
  ).map_err(|_| format!("A2A task 不存在: {goal_id}"))?;
  let nodes = super::load_nodes(s, goal_id)?;
  let artifacts: Vec<serde_json::Value> = nodes.iter()
    .filter(|n| n.status == "done" && !n.output.trim().is_empty())
    .enumerate()
    .map(|(i, n)| serde_json::json!({
      "artifactId": format!("artifact-{i}"),
      "name": redact_text(&n.title),
      "parts": [{"kind": "text",
                 "text": redact_text(&n.output.chars().take(4000).collect::<String>())}],
    }))
    .collect();
  Ok(serde_json::json!({
    "id": goal_id, "contextId": goal_id, "kind": "task",
    "status": {"state": goal_status_to_a2a(&status)},
    "artifacts": artifacts,
    "metadata": {"title": redact_text(&title), "template": template,
                 "nodesDone": nodes.iter().filter(|n| n.status == "done").count(),
                 "nodesTotal": nodes.len()},
  }))
}

fn a2a_rpc_error(id: &serde_json::Value, code: i64, message: &str) -> String {
  serde_json::json!({"jsonrpc": "2.0", "id": id,
    "error": {"code": code, "message": message}}).to_string()
}

/// GET /.well-known/agent-card.json 处理：发布未开返回 403。
pub fn handle_a2a_card(s: &Store) -> (u16, String) {
  if !a2a_publish_enabled(s) {
    return (403, "{\"error\":\"AgentOS A2A 发布未开启（在 A2A 卡片打开开关）\"}".into());
  }
  match build_agent_card(s, &a2a_base_url(s)) {
    Ok(card) => (200, card.to_string()),
    Err(e) => (500, format!("{{\"error\":\"{}\"}}", e.replace('"', "'"))),
  }
}

/// POST /a2a JSON-RPC 处理（纯逻辑 + store）：开关+token 校验后分发。
pub fn handle_a2a_rpc(s: &Store, body: &str, presented_token: &str) -> (u16, String) {
  let v: serde_json::Value = match serde_json::from_str(body) {
    Ok(v) => v,
    Err(_) => return (400, a2a_rpc_error(&serde_json::Value::Null, -32700, "JSON 解析失败")),
  };
  let id = v.get("id").cloned().unwrap_or(serde_json::Value::Null);
  if !a2a_publish_enabled(s) {
    return (403, a2a_rpc_error(&id, -32001, "AgentOS A2A 发布未开启（在 A2A 卡片打开开关）"));
  }
  let hash = super::extra::setting_get(s, "a2a_publish_token_hash").unwrap_or_default();
  if hash.is_empty() || sha256_hex(presented_token) != hash {
    return (401, a2a_rpc_error(&id, -32002, "A2A token 无效或未设置"));
  }
  let params = &v["params"];
  let result: Result<serde_json::Value, String> = (|| {
    match v["method"].as_str().unwrap_or("") {
      "message/send" | "SendMessage" => {
        let text = a2a_message_text(&params["message"]);
        if text.trim().is_empty() {
          return Err("message.parts 缺 text 内容".into());
        }
        let meta = &params["message"]["metadata"];
        let template = meta["template"].as_str().unwrap_or("peer");
        if !super::builtin_templates().iter().any(|(k, _)| k == template) {
          return Err(format!("未知模板: {template}（见 Agent Card skills）"));
        }
        let title = meta["title"].as_str()
          .map(|t| t.to_string())
          .unwrap_or_else(|| text.lines().next().unwrap_or("A2A 任务")
            .chars().take(60).collect());
        let budget = meta["budgetLimit"].as_f64().unwrap_or(0.0);
        let goal_id = super::extra::create_goal_in_store(s, &title, &text, template, budget)?;
        goal_to_a2a_task(s, &goal_id)
      }
      "tasks/get" | "GetTask" => {
        let task_id = params["id"].as_str()
          .or_else(|| params["taskId"].as_str()).unwrap_or("");
        if task_id.is_empty() {
          return Err("缺 params.id".into());
        }
        goal_to_a2a_task(s, task_id)
      }
      "tasks/cancel" | "CancelTask" => {
        let task_id = params["id"].as_str()
          .or_else(|| params["taskId"].as_str()).unwrap_or("");
        let status: String = s.conn.query_row(
          "SELECT status FROM goals WHERE id=?1", params![task_id], |r| r.get(0),
        ).map_err(|_| format!("A2A task 不存在: {task_id}"))?;
        if a2a_state_terminal(goal_status_to_a2a(&status)) {
          return Err(format!("任务已终态（{}），不可取消", goal_status_to_a2a(&status)));
        }
        s.conn.execute("UPDATE goals SET status='cancelled' WHERE id=?1",
          params![task_id]).map_err(|e| e.to_string())?;
        let _ = s.append_event(task_id, "goal.cancelled", "A2A tasks/cancel");
        goal_to_a2a_task(s, task_id)
      }
      other => Err(format!("不支持的方法: {other}（支持 message/send、tasks/get、tasks/cancel）")),
    }
  })();
  match result {
    Ok(task) => (200, serde_json::json!({"jsonrpc": "2.0", "id": id,
      "result": task}).to_string()),
    Err(e) => (200, a2a_rpc_error(&id, -32000, &e)),
  }
}

#[tauri::command]
pub fn agentos_a2a_card_get(app: AppHandle) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let base = a2a_base_url(s);
    Ok(serde_json::json!({
      "enabled": a2a_publish_enabled(s),
      "hasToken": super::extra::setting_get(s, "a2a_publish_token_hash")
        .map(|h| !h.is_empty()).unwrap_or(false),
      "cardUrl": format!("{base}/.well-known/agent-card.json"),
      "endpoint": format!("{base}/a2a"),
      "card": build_agent_card(s, &base)?,
    }))
  })
}

/// 开关与 token：同 MCP 发布约定（"" 不改、"__generate__" 生成仅回传一次）。
#[tauri::command]
pub fn agentos_a2a_publish_set(
  app: AppHandle, enabled: bool, token: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    super::extra::setting_set(s, "a2a_publish_enabled", if enabled { "1" } else { "0" })?;
    let mut plain: Option<String> = None;
    if token == "__generate__" {
      let t = format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple());
      super::extra::setting_set(s, "a2a_publish_token_hash", &sha256_hex(&t))?;
      plain = Some(t);
    } else if !token.is_empty() {
      if token.len() < 8 {
        return Err("A2A token 至少 8 位".into());
      }
      super::extra::setting_set(s, "a2a_publish_token_hash", &sha256_hex(&token))?;
    }
    Ok(serde_json::json!({
      "enabled": enabled,
      "hasToken": super::extra::setting_get(s, "a2a_publish_token_hash")
        .map(|h| !h.is_empty()).unwrap_or(false),
      "token": plain,
    }))
  })
}

// ----- 入站：远端 A2A agent 登记与调用 -----

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct A2aAgent {
  pub id: String,
  pub name: String,
  pub url: String,
  pub card: serde_json::Value,
  pub credential_ref: String,
  pub enabled: bool,
  pub created_at_ms: i64,
}

/// 解析远端 Agent Card：需 name，skills 缺省空数组，脱敏后保存。
pub fn parse_agent_card(text: &str) -> Result<serde_json::Value, String> {
  let v: serde_json::Value =
    serde_json::from_str(text).map_err(|_| "Agent Card 不是 JSON".to_string())?;
  if v["name"].as_str().map(|n| n.trim().is_empty()).unwrap_or(true) {
    return Err("Agent Card 缺 name".into());
  }
  let mut card = sanitize_value(&v);
  if !card["skills"].is_array() {
    card["skills"] = serde_json::json!([]);
  }
  Ok(card)
}

/// 远端 Task 结果归一：taskId/state/terminal/artifact 文本。
pub fn summarize_a2a_task(result: &serde_json::Value) -> serde_json::Value {
  let state = normalize_a2a_state(
    result["status"]["state"].as_str()
      .or_else(|| result["status"].as_str()).unwrap_or(""));
  let mut texts: Vec<String> = vec![];
  if let Some(arts) = result["artifacts"].as_array() {
    for a in arts {
      if let Some(parts) = a["parts"].as_array() {
        for p in parts {
          if let Some(t) = p["text"].as_str() {
            texts.push(t.to_string());
          }
        }
      }
    }
  }
  serde_json::json!({
    "taskId": result["id"].as_str().unwrap_or(""),
    "contextId": result["contextId"].as_str().unwrap_or(""),
    "state": state, "terminal": a2a_state_terminal(&state),
    "artifactText": texts.join("\n\n"),
    "raw": sanitize_value(result),
  })
}

fn load_a2a_agents(s: &Store) -> Result<Vec<A2aAgent>, String> {
  let mut stmt = s.conn.prepare(
    "SELECT id,name,url,card_json,credential_ref,enabled,created_at_ms
     FROM a2a_agents ORDER BY created_at_ms",
  ).map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| {
    let card_json: String = r.get(3)?;
    Ok(A2aAgent {
      id: r.get(0)?, name: r.get(1)?, url: r.get(2)?,
      card: serde_json::from_str(&card_json).unwrap_or(serde_json::json!({})),
      credential_ref: r.get(4)?, enabled: r.get::<_, i64>(5)? != 0,
      created_at_ms: r.get(6)?,
    })
  }).map_err(|e| e.to_string())?;
  rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn agentos_a2a_agent_add(
  app: AppHandle, name: String, url: String, credential_ref: String,
) -> Result<A2aAgent, String> {
  if name.trim().is_empty() {
    return Err("远端 agent 名称不能为空".into());
  }
  if !url.starts_with("http://") && !url.starts_with("https://") {
    return Err("远端 agent 地址需 http:// 或 https://".into());
  }
  if !credential_ref.is_empty() && !credential_ref.starts_with("credential:") {
    return Err("鉴权只接受 credential:<凭据名> 引用，不存明文 token".into());
  }
  with_store(&app, |s| {
    let agent = A2aAgent {
      id: uuid::Uuid::new_v4().to_string(), name,
      url: url.trim_end_matches('/').to_string(),
      card: serde_json::json!({}), credential_ref,
      enabled: true, created_at_ms: now_ms(),
    };
    s.conn.execute(
      "INSERT INTO a2a_agents VALUES(?1,?2,?3,'{}',?4,1,?5)",
      params![agent.id, agent.name, agent.url, agent.credential_ref,
              agent.created_at_ms],
    ).map_err(|e| e.to_string())?;
    Ok(agent)
  })
}

#[tauri::command]
pub fn agentos_a2a_agent_list(app: AppHandle) -> Result<Vec<A2aAgent>, String> {
  with_store(&app, load_a2a_agents)
}

#[tauri::command]
pub fn agentos_a2a_agent_delete(app: AppHandle, id: String) -> Result<(), String> {
  with_store(&app, |s| {
    s.conn.execute("DELETE FROM a2a_agents WHERE id=?1", params![id])
      .map_err(|e| e.to_string())?;
    Ok(())
  })
}

fn audit_a2a(app: &AppHandle, tool: &str, detail: &str, ok: bool) {
  let _ = with_store(app, |s| {
    s.conn.execute(
      "INSERT INTO tool_audit VALUES(?1,?2,?3,?4,?5)",
      params![uuid::Uuid::new_v4().to_string(), tool,
              detail.chars().take(500).collect::<String>(), ok as i64, now_ms()],
    ).map_err(|e| e.to_string())?;
    Ok(())
  });
}

fn find_a2a_agent(app: &AppHandle, id: &str) -> Result<A2aAgent, String> {
  with_store(app, |s| {
    load_a2a_agents(s)?.into_iter().find(|x| x.id == id)
      .ok_or_else(|| "远端 agent 不存在（先在 A2A 卡片登记）".to_string())
  })
}

/// 发现远端 Agent Card：{url}/.well-known/agent-card.json，
/// 失败回退旧路径 agent.json；url 本身是 .json 时直接取。
#[tauri::command]
pub async fn agentos_a2a_agent_discover(
  app: AppHandle, id: String,
) -> Result<A2aAgent, String> {
  let agent = find_a2a_agent(&app, &id)?;
  // 第十三轮 A2A allowedHosts：登记地址先过闸
  super::round13::a2a_host_enforce(&app, &agent.name, &agent.url)?;
  let bearer = super::round5::resolve_credential_ref(&app, &agent.credential_ref)?;
  let candidates: Vec<String> = if agent.url.ends_with(".json") {
    vec![agent.url.clone()]
  } else {
    vec![format!("{}/.well-known/agent-card.json", agent.url),
         format!("{}/.well-known/agent.json", agent.url)]
  };
  let client = a2a_http_client(&app, 30)?;
  let mut last_err = String::new();
  let mut card: Option<serde_json::Value> = None;
  for url in &candidates {
    let mut req = client.get(url).header("Accept", "application/json");
    if let Some(token) = &bearer {
      req = req.bearer_auth(token);
    }
    match req.send().await {
      Ok(resp) if resp.status().is_success() => {
        match resp.text().await.map_err(|e| e.to_string())
          .and_then(|t| parse_agent_card(&t))
        {
          Ok(c) => { card = Some(c); break; }
          Err(e) => last_err = e,
        }
      }
      Ok(resp) => last_err = format!("{url} HTTP {}", resp.status().as_u16()),
      Err(e) => last_err = format!("{url} 连接失败：{e}"),
    }
  }
  let card = match card {
    Some(c) => c,
    None => {
      audit_a2a(&app, &format!("a2a:{}/discover", agent.name), &last_err, false);
      return Err(format!("Agent Card 发现失败：{last_err}"));
    }
  };
  audit_a2a(&app, &format!("a2a:{}/discover", agent.name), "", true);
  with_store(&app, |s| {
    s.conn.execute("UPDATE a2a_agents SET card_json=?1 WHERE id=?2",
      params![card.to_string(), agent.id]).map_err(|e| e.to_string())?;
    load_a2a_agents(s)?.into_iter().find(|x| x.id == agent.id)
      .ok_or_else(|| "远端 agent 不存在".to_string())
  })
}

/// 第十三轮：allowedHosts 启用时重定向目标逐跳校验，超跳数/越界即停。
fn a2a_http_client(
  app: &AppHandle, timeout_secs: u64,
) -> Result<reqwest::Client, String> {
  let policy = with_store(app, |s| {
    Ok(super::round13::a2a_hosts_policy(s))
  })?;
  let mut builder = reqwest::Client::builder()
    .timeout(std::time::Duration::from_secs(timeout_secs.clamp(1, 120)));
  if policy.enabled {
    let max = policy.max_redirects.max(0) as usize;
    builder = builder.redirect(reqwest::redirect::Policy::custom(
      move |attempt| {
        let url = attempt.url().to_string();
        if attempt.previous().len() >= max
          || super::round13::a2a_url_verdict(&policy, &url).is_err() {
          attempt.stop()
        } else {
          attempt.follow()
        }
      }));
  }
  builder.build().map_err(|e| e.to_string())
}

async fn a2a_http_rpc(
  app: &AppHandle, agent: &A2aAgent, method: &str,
  params: serde_json::Value,
  timeout_secs: u64, bearer: Option<String>,
) -> Result<serde_json::Value, String> {
  // 端点优先取卡片 url，否则登记地址 + /a2a；卡片端点同样过
  // allowedHosts 闸（防卡片把端点指向冒名/内网主机）
  let endpoint = agent.card["url"].as_str()
    .map(|u| u.to_string())
    .unwrap_or_else(|| format!("{}/a2a", agent.url));
  super::round13::a2a_host_enforce(app, &agent.name, &endpoint)?;
  let client = a2a_http_client(app, timeout_secs)?;
  let mut req = client.post(&endpoint)
    .header("Content-Type", "application/json")
    .header("Accept", "application/json")
    .body(super::round5::build_rpc_request(method, params));
  if let Some(token) = bearer {
    req = req.bearer_auth(token);
  }
  let resp = req.send().await
    .map_err(|e| format!("远端 agent「{}」连接失败（{}s 超时）：{e}", agent.name, timeout_secs))?;
  let status = resp.status();
  let body = resp.text().await.map_err(|e| format!("A2A 响应读取失败：{e}"))?;
  if !status.is_success() {
    return Err(format!("远端 agent「{}」HTTP {}：{}",
      agent.name, status.as_u16(), body.chars().take(200).collect::<String>()));
  }
  super::round5::parse_mcp_response(&body)
    .map_err(|e| e.replace("MCP", "A2A"))
}

/// 向远端 agent 发任务（message/send），返回归一 Task 摘要。
#[tauri::command]
pub async fn agentos_a2a_agent_send(
  app: AppHandle, id: String, text: String, template: String,
) -> Result<serde_json::Value, String> {
  let agent = find_a2a_agent(&app, &id)?;
  if !agent.enabled {
    return Err(format!("远端 agent「{}」已禁用", agent.name));
  }
  if text.trim().is_empty() {
    return Err("任务文本不能为空".into());
  }
  let bearer = super::round5::resolve_credential_ref(&app, &agent.credential_ref)?;
  let mut metadata = serde_json::json!({});
  if !template.trim().is_empty() {
    metadata["template"] = serde_json::json!(template.trim());
  }
  let result = a2a_http_rpc(&app, &agent, "message/send", serde_json::json!({
    "message": {"role": "user", "messageId": uuid::Uuid::new_v4().to_string(),
                "parts": [{"kind": "text", "text": text}], "metadata": metadata},
  }), 60, bearer).await;
  match result {
    Ok(task) => {
      audit_a2a(&app, &format!("a2a:{}/message/send", agent.name), &text, true);
      Ok(summarize_a2a_task(&task))
    }
    Err(e) => {
      audit_a2a(&app, &format!("a2a:{}/message/send", agent.name), &e, false);
      Err(e)
    }
  }
}

/// 轮询远端任务状态（tasks/get）。
#[tauri::command]
pub async fn agentos_a2a_task_poll(
  app: AppHandle, id: String, task_id: String,
) -> Result<serde_json::Value, String> {
  let agent = find_a2a_agent(&app, &id)?;
  if task_id.trim().is_empty() {
    return Err("缺 taskId（先发任务拿到）".into());
  }
  let bearer = super::round5::resolve_credential_ref(&app, &agent.credential_ref)?;
  let result = a2a_http_rpc(&app, &agent, "tasks/get",
    serde_json::json!({"id": task_id}), 30, bearer).await;
  match result {
    Ok(task) => {
      audit_a2a(&app, &format!("a2a:{}/tasks/get", agent.name), &task_id, true);
      Ok(summarize_a2a_task(&task))
    }
    Err(e) => {
      audit_a2a(&app, &format!("a2a:{}/tasks/get", agent.name), &e, false);
      Err(e)
    }
  }
}

// ---------- 2. AG-UI 事件流导出（借鉴 AG-UI 协议形态，MIT） ----------
// 目标/画布 traces 映射为类型化事件：RUN_STARTED → STATE_SNAPSHOT →
// 每节点 STEP_STARTED（+ TEXT_MESSAGE_* 或 TOOL_CALL_*）→ STEP_FINISHED
// → STATE_DELTA → RUN_FINISHED / RUN_ERROR。JSONL 供外部前端消费，脱敏。

fn is_tool_kind(kind: &str) -> bool {
  matches!(kind, "mcp_tool" | "tool" | "http" | "sandbox")
}

/// traces → AG-UI 事件序列（纯逻辑）。status 为目标/画布整体状态。
pub fn agui_events(
  scope: &str, owner_id: &str, title: &str, status: &str,
  traces: &[NodeTrace],
) -> Vec<serde_json::Value> {
  let thread_id = owner_id;
  let run_id = format!("run-{owner_id}");
  let mut sorted: Vec<&NodeTrace> = traces.iter().collect();
  sorted.sort_by_key(|t| t.started_at_ms);
  let mut out: Vec<serde_json::Value> = vec![
    serde_json::json!({"type": "RUN_STARTED", "threadId": thread_id,
                       "runId": run_id}),
    serde_json::json!({"type": "STATE_SNAPSHOT", "snapshot": {
      "scope": scope, "title": redact_text(title), "status": status,
      "nodes": sorted.iter().map(|t| serde_json::json!({
        "title": redact_text(&t.node_title), "kind": t.kind,
        "status": t.status})).collect::<Vec<_>>(),
    }}),
  ];
  for t in &sorted {
    let step = if t.node_title.is_empty() { t.kind.as_str() } else { &t.node_title };
    out.push(serde_json::json!({"type": "STEP_STARTED",
      "stepName": redact_text(step), "timestamp": t.started_at_ms}));
    if is_tool_kind(&t.kind) {
      let call_id = format!("call-{}", t.id);
      out.push(serde_json::json!({"type": "TOOL_CALL_START",
        "toolCallId": call_id, "toolCallName": t.kind}));
      out.push(serde_json::json!({"type": "TOOL_CALL_ARGS",
        "toolCallId": call_id,
        "delta": redact_text(&t.input_summary.chars().take(500).collect::<String>())}));
      out.push(serde_json::json!({"type": "TOOL_CALL_END", "toolCallId": call_id}));
      if !t.output_summary.is_empty() || !t.error.is_empty() {
        out.push(serde_json::json!({"type": "TOOL_CALL_RESULT",
          "toolCallId": call_id,
          "content": redact_text(if t.error.is_empty() {
            &t.output_summary } else { &t.error })}));
      }
    } else if !t.output_summary.is_empty() {
      let msg_id = format!("msg-{}", t.id);
      out.push(serde_json::json!({"type": "TEXT_MESSAGE_START",
        "messageId": msg_id, "role": "assistant"}));
      // 摘要按 200 字分片模拟流式 delta
      let text = redact_text(&t.output_summary);
      let chars: Vec<char> = text.chars().collect();
      for chunk in chars.chunks(200) {
        out.push(serde_json::json!({"type": "TEXT_MESSAGE_CONTENT",
          "messageId": msg_id, "delta": chunk.iter().collect::<String>()}));
      }
      out.push(serde_json::json!({"type": "TEXT_MESSAGE_END",
        "messageId": msg_id}));
    }
    if t.status == "failed" && !t.error.is_empty() && !is_tool_kind(&t.kind) {
      out.push(serde_json::json!({"type": "CUSTOM", "name": "node.error",
        "value": {"stepName": redact_text(step),
                  "error": redact_text(&t.error)}}));
    }
    out.push(serde_json::json!({"type": "STEP_FINISHED",
      "stepName": redact_text(step), "timestamp": t.finished_at_ms,
      "durationMs": t.duration_ms, "status": t.status,
      "retries": t.retries}));
  }
  out.push(serde_json::json!({"type": "STATE_DELTA", "delta": [
    {"op": "replace", "path": "/status", "value": status}]}));
  if status == "failed" {
    out.push(serde_json::json!({"type": "RUN_ERROR",
      "message": "目标/画布运行失败（见 STEP 与 CUSTOM node.error 事件）"}));
  } else {
    out.push(serde_json::json!({"type": "RUN_FINISHED",
      "threadId": thread_id, "runId": run_id,
      "result": {"status": status, "steps": sorted.len(),
                 "stepsDone": sorted.iter().filter(|t| t.status == "done").count()}}));
  }
  out
}

fn load_agui_events(
  s: &Store, scope: &str, owner_id: &str,
) -> Result<Vec<serde_json::Value>, String> {
  let (title, status): (String, String) = match scope {
    "goal" => s.conn.query_row(
      "SELECT title,status FROM goals WHERE id=?1", params![owner_id],
      |r| Ok((r.get(0)?, r.get(1)?)),
    ).map_err(|_| "目标不存在（先选择目标）".to_string())?,
    "canvas" => {
      let title: String = s.conn.query_row(
        "SELECT title FROM canvas_projects WHERE id=?1", params![owner_id],
        |r| r.get(0),
      ).map_err(|_| "画布不存在".to_string())?;
      let status: String = s.conn.query_row(
        "SELECT status FROM canvas_runs WHERE project_id=?1
         ORDER BY started_at_ms DESC LIMIT 1", params![owner_id], |r| r.get(0),
      ).unwrap_or_else(|_| "planned".into());
      (title, status)
    }
    other => return Err(format!("scope 只能是 goal/canvas，收到 {other}")),
  };
  let mut stmt = s.conn.prepare(
    "SELECT id,scope,owner_id,node_id,node_title,kind,status,started_at_ms,
     finished_at_ms,duration_ms,input_summary,output_summary,retries,error
     FROM node_traces WHERE scope=?1 AND owner_id=?2
     ORDER BY started_at_ms LIMIT 500",
  ).map_err(|e| e.to_string())?;
  let traces = stmt.query_map(params![scope, owner_id], |r| {
    Ok(NodeTrace {
      id: r.get(0)?, scope: r.get(1)?, owner_id: r.get(2)?,
      node_id: r.get(3)?, node_title: r.get(4)?, kind: r.get(5)?,
      status: r.get(6)?, started_at_ms: r.get(7)?,
      finished_at_ms: r.get(8)?, duration_ms: r.get(9)?,
      input_summary: r.get(10)?, output_summary: r.get(11)?,
      retries: r.get(12)?, error: r.get(13)?, source: "recorded".into(),
    })
  }).map_err(|e| e.to_string())?
    .collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?;
  let mut traces = traces;
  if scope == "goal" && traces.is_empty() {
    let events = s.list_events(owner_id, 0)?;
    traces = super::enhance::traces_from_events(owner_id, &events);
  }
  Ok(agui_events(scope, owner_id, &title, &status, &traces))
}

/// AG-UI 事件流 JSONL 导出（每行一个类型化事件）。
#[tauri::command]
pub fn agentos_agui_export(
  app: AppHandle, scope: String, owner_id: String,
) -> Result<String, String> {
  with_store(&app, |s| {
    Ok(load_agui_events(s, &scope, &owner_id)?.iter()
      .map(|e| e.to_string()).collect::<Vec<_>>().join("\n"))
  })
}

/// AG-UI 预览：事件类型计数 + 前 50 条。
#[tauri::command]
pub fn agentos_agui_preview(
  app: AppHandle, scope: String, owner_id: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let events = load_agui_events(s, &scope, &owner_id)?;
    let mut counts = serde_json::Map::new();
    for e in &events {
      let k = e["type"].as_str().unwrap_or("?").to_string();
      let n = counts.get(&k).and_then(|v| v.as_i64()).unwrap_or(0);
      counts.insert(k, serde_json::json!(n + 1));
    }
    Ok(serde_json::json!({
      "total": events.len(), "counts": counts,
      "events": events.iter().take(50).cloned().collect::<Vec<_>>(),
    }))
  })
}

#[cfg(test)]
mod a2a_agui_tests {
  use super::*;

  #[test]
  fn a2a_card_and_rpc_lifecycle() {
    let s = Store::open_memory().unwrap();
    s.conn.execute(
      "INSERT INTO canvas_projects(id,title,template,budget_limit,budget_spent,viewport,created_at_ms,updated_at_ms,version) VALUES('c123456789','我的画布','peer',0,0,'',0,0,1)",
      []).unwrap();
    let card = build_agent_card(&s, "http://127.0.0.1:18787").unwrap();
    assert_eq!(card["name"], "AgentOS");
    assert!(card["skills"].as_array().unwrap().iter()
      .any(|k| k["id"] == "template-peer"));
    assert!(card["skills"].as_array().unwrap().iter()
      .any(|k| k["id"] == "canvas-c1234567"));
    // 未开启 → 卡片 403、RPC 403；开启 token 错 → 401
    assert_eq!(handle_a2a_card(&s).0, 403);
    let send = r#"{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"role":"user","parts":[{"kind":"text","text":"分析储能市场"}],"metadata":{"template":"peer"}}}}"#;
    assert_eq!(handle_a2a_rpc(&s, send, "tok12345").0, 403);
    super::super::extra::setting_set(&s, "a2a_publish_enabled", "1").unwrap();
    super::super::extra::setting_set(&s, "a2a_publish_token_hash",
      &sha256_hex("tok12345")).unwrap();
    assert_eq!(handle_a2a_card(&s).0, 200);
    assert_eq!(handle_a2a_rpc(&s, send, "wrong").0, 401);
    let (code, body) = handle_a2a_rpc(&s, send, "tok12345");
    assert_eq!(code, 200);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    let task_id = v["result"]["id"].as_str().unwrap().to_string();
    assert_eq!(v["result"]["status"]["state"], "TASK_STATE_SUBMITTED");
    // tasks/get → cancel → 终态再取消报错
    let get = format!(r#"{{"jsonrpc":"2.0","id":2,"method":"tasks/get","params":{{"id":"{task_id}"}}}}"#);
    let (_, body) = handle_a2a_rpc(&s, &get, "tok12345");
    assert!(body.contains("TASK_STATE_SUBMITTED"));
    let cancel = format!(r#"{{"jsonrpc":"2.0","id":3,"method":"tasks/cancel","params":{{"id":"{task_id}"}}}}"#);
    let (_, body) = handle_a2a_rpc(&s, &cancel, "tok12345");
    assert!(body.contains("TASK_STATE_CANCELED"));
    let (_, body) = handle_a2a_rpc(&s, &cancel, "tok12345");
    assert!(body.contains("不可取消"));
    // 未知模板明确报错
    let bad = r#"{"jsonrpc":"2.0","id":4,"method":"message/send","params":{"message":{"parts":[{"kind":"text","text":"x"}],"metadata":{"template":"nope"}}}}"#;
    let (_, body) = handle_a2a_rpc(&s, bad, "tok12345");
    assert!(body.contains("未知模板"));
  }

  #[test]
  fn a2a_remote_parse_and_state_normalize() {
    assert_eq!(normalize_a2a_state("working"), "TASK_STATE_WORKING");
    assert_eq!(normalize_a2a_state("input-required"), "TASK_STATE_INPUT_REQUIRED");
    assert_eq!(normalize_a2a_state("TASK_STATE_COMPLETED"), "TASK_STATE_COMPLETED");
    assert!(a2a_state_terminal("completed"));
    assert!(!a2a_state_terminal("TASK_STATE_WORKING"));
    let card = parse_agent_card(
      r#"{"name":"远端","url":"http://x/a2a","skills":[{"id":"s1"}],"token":"secret"}"#)
      .unwrap();
    assert_eq!(card["skills"].as_array().unwrap().len(), 1);
    assert!(card.get("token").is_none()); // 脱敏剔除
    assert!(parse_agent_card(r#"{"url":"http://x"}"#).is_err());
    let sum = summarize_a2a_task(&serde_json::json!({
      "id": "t1", "contextId": "c1", "status": {"state": "completed"},
      "artifacts": [{"parts": [{"kind": "text", "text": "结论"}]}]}));
    assert_eq!(sum["state"], "TASK_STATE_COMPLETED");
    assert_eq!(sum["terminal"], true);
    assert_eq!(sum["artifactText"], "结论");
    assert_eq!(a2a_message_text(&serde_json::json!(
      {"parts": [{"kind": "text", "text": "a"}, {"kind": "text", "text": "b"}]})),
      "a\nb");
  }

  #[test]
  fn agui_event_mapping() {
    let mk = |id: &str, title: &str, kind: &str, status: &str,
              out: &str, err: &str, start: i64| NodeTrace {
      id: id.into(), scope: "goal".into(), owner_id: "g1".into(),
      node_id: id.into(), node_title: title.into(), kind: kind.into(),
      status: status.into(), started_at_ms: start,
      finished_at_ms: start + 100, duration_ms: 100,
      input_summary: "in".into(), output_summary: out.into(),
      retries: 0, error: err.into(), source: "recorded".into(),
    };
    let traces = vec![
      mk("n1", "计划", "task", "done", "计划内容", "", 1000),
      mk("n2", "查工具", "mcp_tool", "done", "工具结果", "", 2000),
      mk("n3", "评审", "verify", "failed", "", "证据不足", 3000),
    ];
    let events = agui_events("goal", "g1", "报告", "failed", &traces);
    let types: Vec<&str> = events.iter()
      .map(|e| e["type"].as_str().unwrap()).collect();
    assert_eq!(types.first(), Some(&"RUN_STARTED"));
    assert_eq!(types.get(1), Some(&"STATE_SNAPSHOT"));
    assert!(types.contains(&"TEXT_MESSAGE_CONTENT"));
    assert!(types.contains(&"TOOL_CALL_START"));
    assert!(types.contains(&"TOOL_CALL_RESULT"));
    assert!(types.contains(&"CUSTOM")); // node.error
    assert_eq!(types.last(), Some(&"RUN_ERROR"));
    let ok = agui_events("goal", "g1", "报告", "done", &traces[..1]);
    assert_eq!(ok.last().unwrap()["type"], "RUN_FINISHED");
    assert_eq!(ok.last().unwrap()["result"]["stepsDone"], 1);
  }
}

// ---------- 3. 评测集与回归对比（借鉴 Langfuse/Phoenix/Opik 形态） ----------
// dataset/items（input/expected/断言）版本化保存，确定性断言评分
// （不依赖账号），多次运行保存 pass rate，逐项对比标记回归/改善。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvalDataset {
  pub id: String,
  pub name: String,
  pub description: String,
  pub created_at_ms: i64,
  pub items: Vec<EvalItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvalItem {
  pub id: String,
  pub dataset_id: String,
  pub input: String,
  pub expected: String,
  pub assertions: Vec<serde_json::Value>,
  pub created_at_ms: i64,
}

const ASSERTION_TYPES: [&str; 11] = [
  "contains", "not_contains", "equals", "starts_with", "ends_with",
  "min_length", "max_length", "json_valid", "json_path_equals",
  "keywords_all", "keywords_any",
];

/// 校验断言 JSON 数组：每项 {type, value?, path?}，type 须在白名单。
pub fn parse_assertions(text: &str) -> Result<Vec<serde_json::Value>, String> {
  if text.trim().is_empty() {
    return Ok(vec![]);
  }
  let v: serde_json::Value =
    serde_json::from_str(text).map_err(|_| "断言需 JSON 数组".to_string())?;
  let arr = v.as_array().ok_or("断言需 JSON 数组")?;
  for a in arr {
    let ty = a["type"].as_str().unwrap_or("");
    if !ASSERTION_TYPES.contains(&ty) {
      return Err(format!("未知断言类型: {ty}（支持 {}）",
        ASSERTION_TYPES.join("/")));
    }
    if ty == "json_path_equals" && a["path"].as_str().unwrap_or("").is_empty() {
      return Err("json_path_equals 断言需 path（如 result.score）".into());
    }
  }
  Ok(arr.clone())
}

fn json_path_get<'a>(v: &'a serde_json::Value, path: &str)
  -> Option<&'a serde_json::Value>
{
  let mut cur = v;
  for seg in path.split('.') {
    cur = match cur {
      serde_json::Value::Object(_) => cur.get(seg)?,
      serde_json::Value::Array(a) => a.get(seg.parse::<usize>().ok()?)?,
      _ => return None,
    };
  }
  Some(cur)
}

fn check_assertion(output: &str, a: &serde_json::Value) -> (bool, String) {
  let ty = a["type"].as_str().unwrap_or("");
  let value = a["value"].as_str().map(|s| s.to_string())
    .or_else(|| a["value"].as_f64().map(|n| {
      if n.fract() == 0.0 { format!("{}", n as i64) } else { n.to_string() }
    }))
    .unwrap_or_default();
  let len = output.chars().count();
  match ty {
    "contains" => (output.contains(&value), format!("包含「{value}」")),
    "not_contains" => (!output.contains(&value), format!("不包含「{value}」")),
    "equals" => (output.trim() == value.trim(), "与期望完全一致".into()),
    "starts_with" => (output.trim_start().starts_with(&value),
                      format!("以「{value}」开头")),
    "ends_with" => (output.trim_end().ends_with(&value),
                    format!("以「{value}」结尾")),
    "min_length" => {
      let min: usize = value.parse().unwrap_or(0);
      (len >= min, format!("长度 {len} ≥ {min}"))
    }
    "max_length" => {
      let max: usize = value.parse().unwrap_or(usize::MAX);
      (len <= max, format!("长度 {len} ≤ {max}"))
    }
    "json_valid" => (serde_json::from_str::<serde_json::Value>(
      output.trim().trim_start_matches("```json").trim_end_matches("```").trim())
      .is_ok(), "输出为合法 JSON".into()),
    "json_path_equals" => {
      let path = a["path"].as_str().unwrap_or("");
      let parsed = serde_json::from_str::<serde_json::Value>(output.trim());
      match parsed.ok().and_then(|v| json_path_get(&v, path).cloned()) {
        Some(got) => {
          let got_s = got.as_str().map(|s| s.to_string())
            .unwrap_or_else(|| got.to_string());
          (got_s == value, format!("{path} = {got_s}（期望 {value}）"))
        }
        None => (false, format!("{path} 不存在或输出非 JSON")),
      }
    }
    "keywords_all" | "keywords_any" => {
      let kws: Vec<&str> = value.split([',', '，', ';', '；'])
        .map(|k| k.trim()).filter(|k| !k.is_empty()).collect();
      if kws.is_empty() {
        return (false, "关键词为空".into());
      }
      let hit = kws.iter().filter(|k| output.contains(**k)).count();
      let ok = if ty == "keywords_all" { hit == kws.len() } else { hit > 0 };
      (ok, format!("关键词命中 {hit}/{}", kws.len()))
    }
    _ => (false, format!("未知断言 {ty}")),
  }
}

/// 单条输出评分（纯逻辑）：无断言时以 expected 包含为隐含断言，
/// expected 也空时要求非空。score 0-100。
pub fn score_eval_output(
  output: &str, expected: &str, assertions: &[serde_json::Value],
) -> serde_json::Value {
  let effective: Vec<serde_json::Value> = if !assertions.is_empty() {
    assertions.to_vec()
  } else if !expected.trim().is_empty() {
    vec![serde_json::json!({"type": "contains", "value": expected.trim()})]
  } else {
    vec![serde_json::json!({"type": "min_length", "value": "1"})]
  };
  let details: Vec<serde_json::Value> = effective.iter().map(|a| {
    let (ok, detail) = check_assertion(output, a);
    serde_json::json!({"type": a["type"], "ok": ok, "detail": detail})
  }).collect();
  let passed = details.iter().filter(|d| d["ok"] == true).count();
  let total = details.len();
  serde_json::json!({
    "score": if total == 0 { 0.0 } else { passed as f64 * 100.0 / total as f64 },
    "passed": passed, "total": total, "allPassed": passed == total,
    "details": details,
  })
}

/// 两次运行逐项对比（纯逻辑）：按 itemId 对齐，标记回归/改善/持平。
pub fn compare_eval_runs(
  baseline: &[serde_json::Value], candidate: &[serde_json::Value],
) -> serde_json::Value {
  let score_of = |rows: &[serde_json::Value], item_id: &str| -> Option<f64> {
    rows.iter().find(|r| r["itemId"].as_str() == Some(item_id))
      .and_then(|r| r["score"].as_f64())
  };
  let mut rows: Vec<serde_json::Value> = vec![];
  let (mut regressions, mut improvements) = (0, 0);
  for c in candidate {
    let item_id = c["itemId"].as_str().unwrap_or("");
    let cand = c["score"].as_f64().unwrap_or(0.0);
    let base = score_of(baseline, item_id);
    let delta = base.map(|b| cand - b);
    let verdict = match delta {
      Some(d) if d < -0.001 => { regressions += 1; "regression" }
      Some(d) if d > 0.001 => { improvements += 1; "improvement" }
      Some(_) => "same",
      None => "new",
    };
    rows.push(serde_json::json!({
      "itemId": item_id, "input": c["input"],
      "baselineScore": base, "candidateScore": cand,
      "delta": delta, "verdict": verdict,
    }));
  }
  serde_json::json!({"rows": rows, "regressions": regressions,
                     "improvements": improvements})
}

fn load_eval_datasets(s: &Store) -> Result<Vec<EvalDataset>, String> {
  let mut stmt = s.conn.prepare(
    "SELECT id,name,description,created_at_ms FROM eval_datasets
     ORDER BY created_at_ms",
  ).map_err(|e| e.to_string())?;
  let datasets = stmt.query_map([], |r| Ok((
    r.get::<_, String>(0)?, r.get::<_, String>(1)?,
    r.get::<_, String>(2)?, r.get::<_, i64>(3)?,
  ))).map_err(|e| e.to_string())?
    .collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?;
  let mut out = vec![];
  for (id, name, description, created_at_ms) in datasets {
    let mut stmt = s.conn.prepare(
      "SELECT id,dataset_id,input,expected,assertions_json,created_at_ms
       FROM eval_items WHERE dataset_id=?1 ORDER BY created_at_ms",
    ).map_err(|e| e.to_string())?;
    let items = stmt.query_map(params![id], |r| {
      let assertions_json: String = r.get(4)?;
      Ok(EvalItem {
        id: r.get(0)?, dataset_id: r.get(1)?, input: r.get(2)?,
        expected: r.get(3)?,
        assertions: serde_json::from_str(&assertions_json).unwrap_or_default(),
        created_at_ms: r.get(5)?,
      })
    }).map_err(|e| e.to_string())?
      .collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?;
    out.push(EvalDataset { id, name, description, created_at_ms, items });
  }
  Ok(out)
}

#[tauri::command]
pub fn agentos_eval_dataset_create(
  app: AppHandle, name: String, description: String,
) -> Result<EvalDataset, String> {
  if name.trim().is_empty() {
    return Err("评测集名称不能为空".into());
  }
  with_store(&app, |s| {
    let ds = EvalDataset {
      id: uuid::Uuid::new_v4().to_string(), name, description,
      created_at_ms: now_ms(), items: vec![],
    };
    s.conn.execute("INSERT INTO eval_datasets VALUES(?1,?2,?3,?4)",
      params![ds.id, ds.name, ds.description, ds.created_at_ms])
      .map_err(|e| e.to_string())?;
    Ok(ds)
  })
}

#[tauri::command]
pub fn agentos_eval_dataset_list(app: AppHandle) -> Result<Vec<EvalDataset>, String> {
  with_store(&app, load_eval_datasets)
}

#[tauri::command]
pub fn agentos_eval_dataset_delete(app: AppHandle, id: String) -> Result<(), String> {
  with_store(&app, |s| {
    s.conn.execute("DELETE FROM eval_items WHERE dataset_id=?1", params![id])
      .map_err(|e| e.to_string())?;
    s.conn.execute("DELETE FROM eval_dataset_runs WHERE dataset_id=?1", params![id])
      .map_err(|e| e.to_string())?;
    s.conn.execute("DELETE FROM eval_datasets WHERE id=?1", params![id])
      .map_err(|e| e.to_string())?;
    Ok(())
  })
}

#[tauri::command]
pub fn agentos_eval_item_add(
  app: AppHandle, dataset_id: String, input: String,
  expected: String, assertions_json: String,
) -> Result<EvalItem, String> {
  if input.trim().is_empty() {
    return Err("评测条目 input 不能为空".into());
  }
  let assertions = parse_assertions(&assertions_json)?;
  with_store(&app, |s| {
    let exists: i64 = s.conn.query_row(
      "SELECT COUNT(*) FROM eval_datasets WHERE id=?1", params![dataset_id],
      |r| r.get(0)).unwrap_or(0);
    if exists == 0 {
      return Err("评测集不存在（先创建）".into());
    }
    let item = EvalItem {
      id: uuid::Uuid::new_v4().to_string(), dataset_id, input, expected,
      assertions, created_at_ms: now_ms(),
    };
    s.conn.execute("INSERT INTO eval_items VALUES(?1,?2,?3,?4,?5,?6)",
      params![item.id, item.dataset_id, item.input, item.expected,
              serde_json::to_string(&item.assertions).unwrap(),
              item.created_at_ms])
      .map_err(|e| e.to_string())?;
    Ok(item)
  })
}

#[tauri::command]
pub fn agentos_eval_item_delete(app: AppHandle, id: String) -> Result<(), String> {
  with_store(&app, |s| {
    // 第十三轮：冻结分区条目不可删（跨版本对比稳定）
    super::round13::eval_item_frozen_guard(s, &id)?;
    s.conn.execute("DELETE FROM eval_items WHERE id=?1", params![id])
      .map_err(|e| e.to_string())?;
    Ok(())
  })
}

/// 对评测集评分并保存运行：outputs_json 为 {"itemId":"输出"} 对象
/// 或与条目顺序对齐的字符串数组。缺输出的条目记 0 分并注明。
#[tauri::command]
pub fn agentos_eval_dataset_score(
  app: AppHandle, dataset_id: String, label: String, outputs_json: String,
) -> Result<serde_json::Value, String> {
  let outputs: serde_json::Value = serde_json::from_str(&outputs_json)
    .map_err(|_| "outputs 需 JSON 对象 {itemId:输出} 或字符串数组".to_string())?;
  with_store(&app, |s| {
    let ds = load_eval_datasets(s)?.into_iter().find(|d| d.id == dataset_id)
      .ok_or("评测集不存在")?;
    if ds.items.is_empty() {
      return Err("评测集暂无条目（先添加 input/expected/断言）".into());
    }
    let mut results: Vec<serde_json::Value> = vec![];
    for (i, item) in ds.items.iter().enumerate() {
      let output = match &outputs {
        serde_json::Value::Object(map) => map.get(&item.id)
          .and_then(|v| v.as_str()).map(|t| t.to_string()),
        serde_json::Value::Array(arr) => arr.get(i)
          .and_then(|v| v.as_str()).map(|t| t.to_string()),
        _ => None,
      };
      let scored = match &output {
        Some(text) => score_eval_output(text, &item.expected, &item.assertions),
        None => serde_json::json!({"score": 0.0, "passed": 0, "total": 1,
          "allPassed": false,
          "details": [{"type": "missing_output", "ok": false,
                       "detail": "未提供该条目输出"}]}),
      };
      results.push(serde_json::json!({
        "itemId": item.id, "input": item.input,
        "output": output.unwrap_or_default()
          .chars().take(1000).collect::<String>(),
        "score": scored["score"], "allPassed": scored["allPassed"],
        "details": scored["details"],
      }));
    }
    let n = results.len() as f64;
    let pass_rate = results.iter()
      .filter(|r| r["allPassed"] == true).count() as f64 / n;
    let avg_score = results.iter()
      .map(|r| r["score"].as_f64().unwrap_or(0.0)).sum::<f64>() / n;
    let run_id = uuid::Uuid::new_v4().to_string();
    let label = if label.trim().is_empty() {
      format!("运行 {}", now_ms()) } else { label };
    s.conn.execute(
      "INSERT INTO eval_dataset_runs VALUES(?1,?2,?3,?4,?5,?6,?7)",
      params![run_id, dataset_id, label,
              serde_json::to_string(&results).unwrap(),
              pass_rate, avg_score, now_ms()],
    ).map_err(|e| e.to_string())?;
    Ok(serde_json::json!({
      "runId": run_id, "datasetId": dataset_id, "label": label,
      "passRate": pass_rate, "avgScore": avg_score, "results": results,
    }))
  })
}

#[tauri::command]
pub fn agentos_eval_dataset_runs(
  app: AppHandle, dataset_id: String,
) -> Result<Vec<serde_json::Value>, String> {
  with_store(&app, |s| {
    let mut stmt = s.conn.prepare(
      "SELECT id,label,results_json,pass_rate,avg_score,created_at_ms
       FROM eval_dataset_runs WHERE dataset_id=?1
       ORDER BY created_at_ms DESC LIMIT 50",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map(params![dataset_id], |r| {
      let results_json: String = r.get(2)?;
      Ok(serde_json::json!({
        "runId": r.get::<_, String>(0)?, "label": r.get::<_, String>(1)?,
        "results": serde_json::from_str::<serde_json::Value>(&results_json)
          .unwrap_or(serde_json::json!([])),
        "passRate": r.get::<_, f64>(3)?, "avgScore": r.get::<_, f64>(4)?,
        "createdAtMs": r.get::<_, i64>(5)?,
      }))
    }).map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
  })
}

/// 两次运行回归对比（baseline → candidate）。
#[tauri::command]
pub fn agentos_eval_dataset_compare(
  app: AppHandle, baseline_run_id: String, candidate_run_id: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let load = |run_id: &str| -> Result<Vec<serde_json::Value>, String> {
      let results_json: String = s.conn.query_row(
        "SELECT results_json FROM eval_dataset_runs WHERE id=?1",
        params![run_id], |r| r.get(0),
      ).map_err(|_| format!("评测运行不存在: {run_id}"))?;
      Ok(serde_json::from_str(&results_json).unwrap_or_default())
    };
    Ok(compare_eval_runs(&load(&baseline_run_id)?, &load(&candidate_run_id)?))
  })
}

// ---------- 4. Skills 库（借鉴 Agent Skills SKILL.md 形态） ----------
// 导入/导出标准 SKILL.md（YAML frontmatter name/description + 正文），
// 渐进披露：列表只回元数据，匹配后才取全文；更新留版本快照可回滚。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SkillMeta {
  pub id: String,
  pub name: String,
  pub description: String,
  pub version: i64,
  pub enabled: bool,
  pub body_chars: i64,
  pub updated_at_ms: i64,
}

pub fn valid_skill_name(name: &str) -> bool {
  !name.is_empty() && name.len() <= 64
    && name.split('-').all(|seg| !seg.is_empty()
      && seg.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()))
}

/// 解析 SKILL.md：frontmatter 需 name（kebab-case）与 description。
/// 返回 (name, description, body)。
pub fn parse_skill_md(text: &str) -> Result<(String, String, String), String> {
  let trimmed = text.trim_start_matches('\u{feff}').trim_start();
  let rest = trimmed.strip_prefix("---")
    .ok_or("SKILL.md 需以 YAML frontmatter（---）开头")?;
  let end = rest.find("\n---")
    .ok_or("SKILL.md frontmatter 未闭合（缺第二个 ---）")?;
  let (front, body) = (&rest[..end], rest[end + 4..].trim_start_matches(['\r', '\n']));
  let mut name = String::new();
  let mut description = String::new();
  for line in front.lines() {
    if let Some((k, v)) = line.split_once(':') {
      let v = v.trim().trim_matches(['"', '\'']).to_string();
      match k.trim() {
        "name" => name = v,
        "description" => description = v,
        _ => {} // license/compatibility/metadata 等可选字段忽略保留兼容
      }
    }
  }
  if !valid_skill_name(&name) {
    return Err(format!("skill name 需 kebab-case 小写（≤64），收到「{name}」"));
  }
  if description.is_empty() || description.chars().count() > 1024 {
    return Err("skill description 需 1-1024 字（它是触发匹配依据）".into());
  }
  if body.trim().is_empty() {
    return Err("SKILL.md 正文不能为空".into());
  }
  Ok((name, description, body.trim().to_string()))
}

pub fn export_skill_md(name: &str, description: &str, body: &str) -> String {
  format!("---\nname: {name}\ndescription: {description}\n---\n\n{}\n",
          body.trim())
}

/// 按 description 关键词匹配推荐（纯逻辑，渐进披露第一级）：
/// 词频重叠打分，只回元数据与分数，不回正文。
pub fn match_skills(
  query: &str, skills: &[SkillMeta],
) -> Vec<serde_json::Value> {
  let q = super::term_freq(query);
  let mut scored: Vec<(f64, &SkillMeta)> = skills.iter()
    .filter(|s| s.enabled)
    .map(|s| {
      let d = super::term_freq(&format!("{} {}", s.name.replace('-', " "),
                                         s.description));
      let overlap: f64 = q.iter()
        .map(|(term, n)| n.min(*d.get(term).unwrap_or(&0.0))).sum();
      let norm = (q.values().sum::<f64>()).max(1.0);
      (overlap / norm, s)
    })
    .filter(|(score, _)| *score > 0.0)
    .collect();
  scored.sort_by(|a, b| b.0.partial_cmp(&a.0)
    .unwrap_or(std::cmp::Ordering::Equal));
  scored.iter().take(10).map(|(score, s)| serde_json::json!({
    "id": s.id, "name": s.name, "description": s.description,
    "version": s.version, "score": (score * 1000.0).round() / 1000.0,
  })).collect()
}

fn load_skill_metas(s: &Store) -> Result<Vec<SkillMeta>, String> {
  let mut stmt = s.conn.prepare(
    "SELECT id,name,description,version,enabled,LENGTH(body),updated_at_ms
     FROM skills ORDER BY name",
  ).map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| Ok(SkillMeta {
    id: r.get(0)?, name: r.get(1)?, description: r.get(2)?,
    version: r.get(3)?, enabled: r.get::<_, i64>(4)? != 0,
    body_chars: r.get(5)?, updated_at_ms: r.get(6)?,
  })).map_err(|e| e.to_string())?;
  rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
}

/// 阶段 3 技能中央库复用：按任务描述匹配（元数据+分数，不含正文）。
pub(crate) fn match_skills_by_query(
  s: &super::store::Store, query: &str,
) -> Result<Vec<serde_json::Value>, String> {
  Ok(match_skills(query, &load_skill_metas(s)?))
}

/// 导入 SKILL.md：同名视为更新（旧正文留版本快照，version+1）。
#[tauri::command]
pub fn agentos_skill_import(
  app: AppHandle, markdown: String,
) -> Result<SkillMeta, String> {
  let (name, description, body) = parse_skill_md(&markdown)?;
  with_store(&app, |s| {
    let now = now_ms();
    let existing: Option<(String, i64, String)> = s.conn.query_row(
      "SELECT id,version,body FROM skills WHERE name=?1", params![name],
      |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    ).ok();
    match existing {
      Some((id, version, old_body)) => {
        s.conn.execute("INSERT INTO skill_versions VALUES(?1,?2,?3,?4,?5)",
          params![uuid::Uuid::new_v4().to_string(), id, version, old_body, now])
          .map_err(|e| e.to_string())?;
        s.conn.execute(
          "UPDATE skills SET description=?1,body=?2,version=?3,updated_at_ms=?4
           WHERE id=?5",
          params![description, body, version + 1, now, id],
        ).map_err(|e| e.to_string())?;
      }
      None => {
        s.conn.execute("INSERT INTO skills VALUES(?1,?2,?3,?4,1,1,?5,?5)",
          params![uuid::Uuid::new_v4().to_string(), name, description, body, now])
          .map_err(|e| e.to_string())?;
      }
    }
    load_skill_metas(s)?.into_iter().find(|m| m.name == name)
      .ok_or_else(|| "skill 保存失败".to_string())
  })
}

/// 技能列表（渐进披露第一级：只元数据，不含正文）。
#[tauri::command]
pub fn agentos_skill_list(app: AppHandle) -> Result<Vec<SkillMeta>, String> {
  with_store(&app, load_skill_metas)
}

/// 取技能全文（渐进披露第二级：匹配/选用后才加载正文）。
#[tauri::command]
pub fn agentos_skill_get(
  app: AppHandle, name: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let (id, description, body, version): (String, String, String, i64) =
      s.conn.query_row(
        "SELECT id,description,body,version FROM skills WHERE name=?1",
        params![name], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
      ).map_err(|_| format!("skill 不存在: {name}"))?;
    Ok(serde_json::json!({"id": id, "name": name, "description": description,
                          "body": body, "version": version}))
  })
}

#[tauri::command]
pub fn agentos_skill_export(
  app: AppHandle, name: String,
) -> Result<String, String> {
  with_store(&app, |s| {
    let (description, body): (String, String) = s.conn.query_row(
      "SELECT description,body FROM skills WHERE name=?1", params![name],
      |r| Ok((r.get(0)?, r.get(1)?)),
    ).map_err(|_| format!("skill 不存在: {name}"))?;
    Ok(export_skill_md(&name, &description, &body))
  })
}

/// 按任务描述匹配技能（只回元数据+分数，选用后再取全文）。
#[tauri::command]
pub fn agentos_skill_match(
  app: AppHandle, query: String,
) -> Result<Vec<serde_json::Value>, String> {
  if query.trim().is_empty() {
    return Err("匹配查询不能为空".into());
  }
  with_store(&app, |s| {
    let matched = match_skills(&query, &load_skill_metas(s)?);
    // 第十九轮技能注册表访问控制：无授权技能剔除+审计（启用时）
    Ok(super::round19::skill_access_filter(s, "", matched))
  })
}

#[tauri::command]
pub fn agentos_skill_delete(app: AppHandle, name: String) -> Result<(), String> {
  with_store(&app, |s| {
    let id: Option<String> = s.conn.query_row(
      "SELECT id FROM skills WHERE name=?1", params![name], |r| r.get(0),
    ).ok();
    if let Some(id) = id {
      s.conn.execute("DELETE FROM skill_versions WHERE skill_id=?1",
        params![id]).map_err(|e| e.to_string())?;
    }
    s.conn.execute("DELETE FROM skills WHERE name=?1", params![name])
      .map_err(|e| e.to_string())?;
    Ok(())
  })
}

#[tauri::command]
pub fn agentos_skill_toggle(
  app: AppHandle, name: String, enabled: bool,
) -> Result<(), String> {
  with_store(&app, |s| {
    let n = s.conn.execute("UPDATE skills SET enabled=?1 WHERE name=?2",
      params![enabled as i64, name]).map_err(|e| e.to_string())?;
    if n == 0 {
      return Err(format!("skill 不存在: {name}"));
    }
    Ok(())
  })
}

#[tauri::command]
pub fn agentos_skill_versions(
  app: AppHandle, name: String,
) -> Result<Vec<serde_json::Value>, String> {
  with_store(&app, |s| {
    let id: String = s.conn.query_row(
      "SELECT id FROM skills WHERE name=?1", params![name], |r| r.get(0),
    ).map_err(|_| format!("skill 不存在: {name}"))?;
    let mut stmt = s.conn.prepare(
      "SELECT version,LENGTH(body),created_at_ms FROM skill_versions
       WHERE skill_id=?1 ORDER BY version DESC",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map(params![id], |r| Ok(serde_json::json!({
      "version": r.get::<_, i64>(0)?, "bodyChars": r.get::<_, i64>(1)?,
      "createdAtMs": r.get::<_, i64>(2)?,
    }))).map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
  })
}

/// 回滚到历史版本：当前正文先留快照，再恢复目标版本（version 继续递增）。
#[tauri::command]
pub fn agentos_skill_rollback(
  app: AppHandle, name: String, version: i64,
) -> Result<SkillMeta, String> {
  with_store(&app, |s| {
    let (id, cur_version, cur_body): (String, i64, String) = s.conn.query_row(
      "SELECT id,version,body FROM skills WHERE name=?1", params![name],
      |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    ).map_err(|_| format!("skill 不存在: {name}"))?;
    let target_body: String = s.conn.query_row(
      "SELECT body FROM skill_versions WHERE skill_id=?1 AND version=?2",
      params![id, version], |r| r.get(0),
    ).map_err(|_| format!("skill「{name}」无版本 v{version}"))?;
    let now = now_ms();
    s.conn.execute("INSERT INTO skill_versions VALUES(?1,?2,?3,?4,?5)",
      params![uuid::Uuid::new_v4().to_string(), id, cur_version, cur_body, now])
      .map_err(|e| e.to_string())?;
    s.conn.execute(
      "UPDATE skills SET body=?1,version=?2,updated_at_ms=?3 WHERE id=?4",
      params![target_body, cur_version + 1, now, id],
    ).map_err(|e| e.to_string())?;
    load_skill_metas(s)?.into_iter().find(|m| m.name == name)
      .ok_or_else(|| "skill 回滚失败".to_string())
  })
}

#[cfg(test)]
mod eval_skill_tests {
  use super::*;

  #[test]
  fn eval_assertions_and_scoring() {
    let assertions = parse_assertions(
      r#"[{"type":"contains","value":"结论"},{"type":"min_length","value":"5"},
          {"type":"keywords_all","value":"证据,来源"}]"#).unwrap();
    let ok = score_eval_output("结论：有证据与来源支撑", "", &assertions);
    assert_eq!(ok["score"], 100.0);
    assert_eq!(ok["allPassed"], true);
    let bad = score_eval_output("结论", "", &assertions);
    assert!(bad["score"].as_f64().unwrap() < 100.0);
    // JSON 路径断言
    let ja = parse_assertions(
      r#"[{"type":"json_valid"},{"type":"json_path_equals","path":"result.score","value":"9"}]"#)
      .unwrap();
    assert_eq!(score_eval_output(r#"{"result":{"score":9}}"#, "", &ja)["score"],
               100.0);
    assert_eq!(score_eval_output("不是JSON", "", &ja)["score"], 0.0);
    // 无断言时 expected 包含为隐含断言；未知断言类型报错
    assert_eq!(score_eval_output("abc期望xyz", "期望", &[])["score"], 100.0);
    assert!(parse_assertions(r#"[{"type":"regex","value":"x"}]"#).is_err());
    assert!(parse_assertions(
      r#"[{"type":"json_path_equals","value":"1"}]"#).is_err());
  }

  #[test]
  fn eval_run_compare_regression() {
    let baseline = vec![
      serde_json::json!({"itemId": "i1", "input": "a", "score": 100.0}),
      serde_json::json!({"itemId": "i2", "input": "b", "score": 50.0}),
    ];
    let candidate = vec![
      serde_json::json!({"itemId": "i1", "input": "a", "score": 50.0}),
      serde_json::json!({"itemId": "i2", "input": "b", "score": 100.0}),
      serde_json::json!({"itemId": "i3", "input": "c", "score": 80.0}),
    ];
    let cmp = compare_eval_runs(&baseline, &candidate);
    assert_eq!(cmp["regressions"], 1);
    assert_eq!(cmp["improvements"], 1);
    assert_eq!(cmp["rows"][0]["verdict"], "regression");
    assert_eq!(cmp["rows"][2]["verdict"], "new");
  }

  #[test]
  fn skill_parse_export_match() {
    let md = "---\nname: market-research\ndescription: 市场调研与竞品分析时使用\nlicense: MIT\n---\n\n# 步骤\n先定范围，再收集证据。\n";
    let (name, desc, body) = parse_skill_md(md).unwrap();
    assert_eq!(name, "market-research");
    assert!(desc.contains("市场调研"));
    assert!(body.contains("先定范围"));
    let exported = export_skill_md(&name, &desc, &body);
    assert_eq!(parse_skill_md(&exported).unwrap().0, "market-research");
    assert!(parse_skill_md("没有 frontmatter").is_err());
    assert!(parse_skill_md("---\nname: Bad_Name\ndescription: x\n---\n正文").is_err());
    assert!(parse_skill_md("---\nname: ok-name\n---\n正文").is_err());
    let metas = vec![
      SkillMeta { id: "1".into(), name: "market-research".into(),
        description: "市场调研与竞品分析时使用".into(), version: 2,
        enabled: true, body_chars: 100, updated_at_ms: 0 },
      SkillMeta { id: "2".into(), name: "code-review".into(),
        description: "代码评审与缺陷检查时使用".into(), version: 1,
        enabled: true, body_chars: 50, updated_at_ms: 0 },
      SkillMeta { id: "3".into(), name: "disabled-one".into(),
        description: "市场调研".into(), version: 1,
        enabled: false, body_chars: 10, updated_at_ms: 0 },
    ];
    let hits = match_skills("帮我做市场调研", &metas);
    assert_eq!(hits[0]["name"], "market-research");
    assert!(hits.iter().all(|h| h["name"] != "disabled-one"));
    assert!(hits[0].get("body").is_none()); // 渐进披露：只元数据
  }
}
