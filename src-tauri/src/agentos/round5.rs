//! 第五轮后四项（2026-12-24）：产物溯源（脱敏）、MCP 双向、
//! 凭据库分离、Schedule 重叠策略。设计见 docs/能力增强设计.md §11。
//! 约定同前：新命令同步 lib.rs/build.rs/capabilities 三处；纯逻辑可单测。
use super::store::{now_ms, Store};
use super::with_store;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use tauri::AppHandle;

// ---------- 1. 产物溯源（脱敏） ----------

/// 敏感键名（小写包含匹配）：溯源/导出时整键剔除。
/// credentialRef 是引用名不是明文，保留。
const SENSITIVE_KEYS: [&str; 12] = [
  "accountuuid", "account_uuid", "cookie", "apikey", "api_key", "token",
  "secret", "password", "passwd", "authorization", "sessionid", "privatekey",
];

fn is_sensitive_key(key: &str) -> bool {
  let k = key.to_lowercase();
  if k == "credentialref" || k == "credential_ref" {
    return false;
  }
  SENSITIVE_KEYS.iter().any(|s| k.contains(s))
}

/// 文本脱敏：本地路径 / Bearer / sk- 形态密钥替换为占位符。
pub fn redact_text(text: &str) -> String {
  let mut out = String::with_capacity(text.len());
  for word in text.split_inclusive(|c: char| c.is_whitespace()) {
    let trimmed = word.trim();
    let lower = trimmed.to_lowercase();
    let is_path = (trimmed.len() > 3
      && trimmed.as_bytes()[1] == b':'
      && (trimmed.as_bytes()[2] == b'\\' || trimmed.as_bytes()[2] == b'/'))
      || lower.starts_with("/home/")
      || lower.starts_with("/users/")
      || lower.starts_with("file://")
      || trimmed.starts_with("~/");
    let is_secret = lower.starts_with("bearer")
      || (trimmed.starts_with("sk-") && trimmed.len() > 12);
    if is_path {
      out.push_str("[本地路径已脱敏]");
      out.push_str(&word[trimmed.len()..]);
    } else if is_secret {
      out.push_str("[凭据已脱敏]");
      out.push_str(&word[trimmed.len()..]);
    } else {
      out.push_str(word);
    }
  }
  out
}

/// JSON 递归脱敏：剔除敏感键、字符串值过 redact_text。
pub fn sanitize_value(v: &serde_json::Value) -> serde_json::Value {
  match v {
    serde_json::Value::Object(map) => serde_json::Value::Object(
      map
        .iter()
        .filter(|(k, _)| !is_sensitive_key(k))
        .map(|(k, val)| (k.clone(), sanitize_value(val)))
        .collect(),
    ),
    serde_json::Value::Array(items) => {
      serde_json::Value::Array(items.iter().map(sanitize_value).collect())
    }
    serde_json::Value::String(s) => serde_json::Value::String(redact_text(s)),
    other => other.clone(),
  }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProvenanceNode {
  pub title: String,
  pub kind: String,
  pub status: String,
  /// 账号类型（provider 平台 id），不含账号标识。
  pub provider_type: String,
  pub model: String,
  pub retries: i64,
  pub cost: f64,
  pub depends_on_titles: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Provenance {
  pub version: i64,
  pub scope: String, // goal|canvas
  pub title: String,
  pub template: String,
  pub generated_at_ms: i64,
  pub node_chain: Vec<ProvenanceNode>,
  pub total_cost: f64,
  pub redacted: bool,
  pub note: String,
}

fn model_of_config(config: &str) -> String {
  serde_json::from_str::<serde_json::Value>(config)
    .ok()
    .and_then(|v| {
      v["model"].as_str().map(|s| s.to_string())
        .or_else(|| v["modelName"].as_str().map(|s| s.to_string()))
    })
    .unwrap_or_default()
}

/// 目标溯源：节点链按依赖拓扑序（depends 在前），只带类型不带账号标识。
pub fn goal_provenance(s: &Store, goal_id: &str) -> Result<Provenance, String> {
  let (title, template): (String, String) = s.conn.query_row(
    "SELECT title,template FROM goals WHERE id=?1", params![goal_id],
    |r| Ok((r.get(0)?, r.get(1)?)),
  ).map_err(|_| "goal 不存在".to_string())?;
  let nodes = super::load_nodes(s, goal_id)?;
  let title_of: std::collections::HashMap<&str, &str> =
    nodes.iter().map(|n| (n.id.as_str(), n.title.as_str())).collect();
  // 拓扑排序（Kahn，保原序）
  let mut ordered: Vec<&super::store::TaskNode> = vec![];
  let mut placed: std::collections::HashSet<&str> = Default::default();
  for _ in 0..nodes.len() {
    for n in &nodes {
      if !placed.contains(n.id.as_str())
        && n.depends_on.iter().all(|d| placed.contains(d.as_str())
          || !title_of.contains_key(d.as_str()))
      {
        placed.insert(n.id.as_str());
        ordered.push(n);
      }
    }
  }
  for n in &nodes {
    if !placed.contains(n.id.as_str()) {
      ordered.push(n);
    }
  }
  Ok(Provenance {
    version: 1,
    scope: "goal".into(),
    title: redact_text(&title),
    template,
    generated_at_ms: now_ms(),
    total_cost: nodes.iter().map(|n| n.cost).sum(),
    node_chain: ordered.iter().map(|n| ProvenanceNode {
      title: redact_text(&n.title),
      kind: n.kind.clone(),
      status: n.status.clone(),
      provider_type: n.provider_id.clone(),
      model: String::new(),
      retries: n.retries,
      cost: n.cost,
      depends_on_titles: n.depends_on.iter()
        .filter_map(|d| title_of.get(d.as_str()).map(|t| redact_text(t)))
        .collect(),
    }).collect(),
    redacted: true,
    note: "溯源已脱敏：不含账号标识/cookie/key/本地路径，仅含账号类型与模型名".into(),
  })
}

/// 画布溯源：节点链按连线拓扑序。
pub fn canvas_provenance(s: &Store, project_id: &str) -> Result<Provenance, String> {
  let (title, template): (String, String) = s.conn.query_row(
    "SELECT title,template FROM canvas_projects WHERE id=?1", params![project_id],
    |r| Ok((r.get(0)?, r.get(1)?)),
  ).map_err(|_| "画布项目不存在".to_string())?;
  let nodes = super::canvas::load_nodes(s, project_id)?;
  let edges = super::canvas::load_edges(s, project_id)?;
  let title_of: std::collections::HashMap<&str, &str> =
    nodes.iter().map(|n| (n.id.as_str(), n.title.as_str())).collect();
  let deps_of = |id: &str| -> Vec<String> {
    edges.iter().filter(|e| e.to_id == id).map(|e| e.from_id.clone()).collect()
  };
  let mut ordered: Vec<&super::canvas::CanvasNode> = vec![];
  let mut placed: std::collections::HashSet<&str> = Default::default();
  for _ in 0..nodes.len() {
    for n in &nodes {
      if !placed.contains(n.id.as_str())
        && deps_of(&n.id).iter().all(|d| placed.contains(d.as_str())
          || !title_of.contains_key(d.as_str()))
      {
        placed.insert(n.id.as_str());
        ordered.push(n);
      }
    }
  }
  for n in &nodes {
    if !placed.contains(n.id.as_str()) {
      ordered.push(n);
    }
  }
  Ok(Provenance {
    version: 1,
    scope: "canvas".into(),
    title: redact_text(&title),
    template,
    generated_at_ms: now_ms(),
    total_cost: nodes.iter().map(|n| n.cost).sum(),
    node_chain: ordered.iter().map(|n| ProvenanceNode {
      title: redact_text(&n.title),
      kind: n.kind.clone(),
      status: n.status.clone(),
      provider_type: n.provider_id.clone(),
      model: model_of_config(&n.config),
      retries: n.retries,
      cost: n.cost,
      depends_on_titles: deps_of(&n.id).iter()
        .filter_map(|d| title_of.get(d.as_str()).map(|t| redact_text(t)))
        .collect(),
    }).collect(),
    redacted: true,
    note: "溯源已脱敏：不含账号标识/cookie/key/本地路径，仅含账号类型与模型名".into(),
  })
}

pub fn provenance_for(s: &Store, scope: &str, owner_id: &str) -> Result<Provenance, String> {
  match scope {
    "goal" => goal_provenance(s, owner_id),
    "canvas" => canvas_provenance(s, owner_id),
    _ => Err("scope 需 goal 或 canvas".into()),
  }
}

/// 溯源 Markdown 块（报告/导出尾部内嵌）。
pub fn provenance_markdown(p: &Provenance) -> String {
  let mut out = format!(
    "\n\n---\n\n## 产物溯源（脱敏）\n\n- 生成时间（epoch ms）：{}\n- 来源：{}「{}」· 模板 {}\n- 总成本：{:.2}\n- {}\n\n| 节点 | 类型 | 状态 | 账号类型 | 模型 | 重试 | 依赖 |\n|---|---|---|---|---|---|---|\n",
    p.generated_at_ms, p.scope, p.title, p.template, p.total_cost, p.note);
  for n in &p.node_chain {
    out.push_str(&format!("| {} | {} | {} | {} | {} | {} | {} |\n",
      n.title.replace('|', "｜"), n.kind, n.status,
      if n.provider_type.is_empty() { "-" } else { &n.provider_type },
      if n.model.is_empty() { "-" } else { &n.model },
      n.retries, n.depends_on_titles.join("、")));
  }
  out
}

#[tauri::command]
pub fn agentos_provenance_get(
  app: AppHandle, scope: String, owner_id: String,
) -> Result<Provenance, String> {
  with_store(&app, |s| provenance_for(s, &scope, &owner_id))
}

/// 导出产物（目标报告/画布产物汇总）带溯源块：format=json|markdown。
/// 内容本身也过脱敏（账号标识等不出现）。
#[tauri::command]
pub fn agentos_export_artifact(
  app: AppHandle, scope: String, owner_id: String, format: String,
) -> Result<String, String> {
  with_store(&app, |s| {
    let prov = provenance_for(s, &scope, &owner_id)?;
    let (title, body) = if scope == "goal" {
      let nodes = super::load_nodes(s, &owner_id)?;
      let body = nodes.iter().filter(|n| !n.output.trim().is_empty())
        .map(|n| format!("## {}（{}）\n\n{}", n.title, n.kind, n.output))
        .collect::<Vec<_>>().join("\n\n");
      (prov.title.clone(), body)
    } else {
      let nodes = super::canvas::load_nodes(s, &owner_id)?;
      let exports: Vec<_> = nodes.iter()
        .filter(|n| n.kind == "export" && !n.output.trim().is_empty()).collect();
      let picked: Vec<_> = if exports.is_empty() {
        nodes.iter().filter(|n| !n.output.trim().is_empty()).collect()
      } else { exports };
      let body = picked.iter()
        .map(|n| format!("## {}（{}）\n\n{}", n.title, n.kind, n.output))
        .collect::<Vec<_>>().join("\n\n");
      (prov.title.clone(), body)
    };
    let body = redact_text(&body);
    match format.as_str() {
      "json" => Ok(serde_json::json!({
        "agentosArtifact": 1, "title": title, "scope": scope,
        "content": body, "provenance": prov,
      }).to_string()),
      "markdown" | "md" => Ok(format!(
        "# {title}\n\n{}{}", body, provenance_markdown(&prov))),
      _ => Err("format 需 json 或 markdown".into()),
    }
  })
}

#[cfg(test)]
mod provenance_tests {
  use super::*;

  #[test]
  fn sanitize_drops_secrets_keeps_credential_ref() {
    let v = serde_json::json!({
      "title": "x", "accountUuid": "uuid-123", "apiKey": "sk-abcdefghijklmnop",
      "credentialRef": "credential:embedding", "nested": {"cookie": "a=b", "model": "m1"},
      "path": "C:\\Users\\mary\\a.txt /home/mary/b.txt",
    });
    let out = sanitize_value(&v).to_string();
    assert!(!out.contains("uuid-123") && !out.contains("sk-abc") && !out.contains("a=b"));
    assert!(!out.contains("C:\\\\Users") && !out.contains("/home/mary"));
    assert!(out.contains("credential:embedding") && out.contains("m1"));
  }

  #[test]
  fn goal_provenance_chain_without_account_id() {
    let s = Store::open_memory().unwrap();
    s.conn.execute("INSERT INTO goals VALUES('g1','报告','in','peer','done',10,1,0)", []).unwrap();
    s.conn.execute(
      "INSERT INTO task_nodes VALUES('n2','g1','表达','task','p','chatgpt','secret-uuid','[\"n1\"]','done',1,2,'out',0.5)",
      []).unwrap();
    s.conn.execute(
      "INSERT INTO task_nodes VALUES('n1','g1','计划','task','p','doubao','secret-uuid','[]','done',0,2,'out',0.5)",
      []).unwrap();
    let p = goal_provenance(&s, "g1").unwrap();
    assert_eq!(p.node_chain[0].title, "计划");
    assert_eq!(p.node_chain[1].depends_on_titles, vec!["计划".to_string()]);
    let json = serde_json::to_string(&p).unwrap();
    assert!(!json.contains("secret-uuid"));
    assert!(json.contains("chatgpt"));
    assert!(provenance_markdown(&p).contains("产物溯源（脱敏）"));
  }
}

// ---------- 2. MCP 双向 ----------
// 出站：把目标/画布发布为 MCP 工具（tools/list 形态），经既有本地监听
// POST /mcp 提供 JSON-RPC（开关 + token，token 只存 SHA-256 哈希）。
// 入站：登记外部 MCP server，节点/手动经 HTTP JSON-RPC tools/call 调用，
// 超时与审计齐全，失败明确报错。只借鉴协议形态，不改 mcp_bridge.rs。

pub fn sha256_hex(text: &str) -> String {
  use sha2::Digest;
  sha2::Sha256::digest(text.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

fn publish_enabled(s: &Store) -> bool {
  super::extra::setting_get(s, "mcp_publish_enabled").as_deref() == Some("1")
}

fn tool_def(name: &str, description: String, props: serde_json::Value, required: Vec<&str>)
  -> serde_json::Value
{
  serde_json::json!({
    "name": name, "description": description,
    "inputSchema": {"type": "object", "properties": props, "required": required},
  })
}

/// 出站工具清单（tools/list 形态）：总览/建目标 + 每目标/每画布一个状态工具。
pub fn build_mcp_tools(s: &Store) -> Result<Vec<serde_json::Value>, String> {
  let mut tools = vec![
    tool_def("agentos_overview", "AgentOS 全局概览（目标/节点/成本计数）".into(),
      serde_json::json!({}), vec![]),
    tool_def("agentos_create_goal", "创建 AgentOS 目标任务图".into(),
      serde_json::json!({
        "title": {"type": "string"}, "input": {"type": "string"},
        "template": {"type": "string"}, "budgetLimit": {"type": "number"}}),
      vec!["title"]),
    tool_def("agentos_list_goals", "列出最近目标".into(), serde_json::json!({}), vec![]),
  ];
  let mut stmt = s.conn.prepare(
    "SELECT id,title,template,status FROM goals ORDER BY created_at_ms DESC LIMIT 50",
  ).map_err(|e| e.to_string())?;
  let goals = stmt.query_map([], |r| Ok((
    r.get::<_, String>(0)?, r.get::<_, String>(1)?,
    r.get::<_, String>(2)?, r.get::<_, String>(3)?,
  ))).map_err(|e| e.to_string())?
    .collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?;
  for (id, title, template, status) in goals {
    tools.push(tool_def(
      &format!("agentos_goal_{}", &id[..8.min(id.len())]),
      format!("目标「{}」状态与节点产物（模板 {}，状态 {}）",
        redact_text(&title), template, status),
      serde_json::json!({}), vec![]));
  }
  let mut stmt = s.conn.prepare(
    "SELECT id,title,template FROM canvas_projects ORDER BY updated_at_ms DESC LIMIT 50",
  ).map_err(|e| e.to_string())?;
  let projects = stmt.query_map([], |r| Ok((
    r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?,
  ))).map_err(|e| e.to_string())?
    .collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?;
  for (id, title, template) in projects {
    tools.push(tool_def(
      &format!("agentos_canvas_{}", &id[..8.min(id.len())]),
      format!("画布「{}」节点状态与产物（模板 {}）", redact_text(&title), template),
      serde_json::json!({}), vec![]));
  }
  Ok(tools)
}

fn mcp_text_result(id: &serde_json::Value, text: String) -> String {
  serde_json::json!({"jsonrpc": "2.0", "id": id,
    "result": {"content": [{"type": "text", "text": text}], "isError": false}}).to_string()
}

fn mcp_error(id: &serde_json::Value, code: i64, message: &str) -> String {
  serde_json::json!({"jsonrpc": "2.0", "id": id,
    "error": {"code": code, "message": message}}).to_string()
}

/// 出站 JSON-RPC 处理（纯逻辑 + store）：校验开关与 token 后分发。
/// 返回 (HTTP 状态, 响应体)。
pub fn handle_mcp_rpc(s: &Store, body: &str, presented_token: &str) -> (u16, String) {
  let v: serde_json::Value = match serde_json::from_str(body) {
    Ok(v) => v,
    Err(_) => return (400, mcp_error(&serde_json::Value::Null, -32700, "JSON 解析失败")),
  };
  let id = v.get("id").cloned().unwrap_or(serde_json::Value::Null);
  if !publish_enabled(s) {
    return (403, mcp_error(&id, -32001, "AgentOS MCP 发布未开启（在 MCP 卡片打开开关）"));
  }
  let hash = super::extra::setting_get(s, "mcp_publish_token_hash").unwrap_or_default();
  if hash.is_empty() || sha256_hex(presented_token) != hash {
    return (401, mcp_error(&id, -32002, "MCP token 无效或未设置"));
  }
  match v["method"].as_str().unwrap_or("") {
    "initialize" => (200, serde_json::json!({"jsonrpc": "2.0", "id": id, "result": {
      "protocolVersion": "2024-11-05",
      "capabilities": {"tools": {}},
      "serverInfo": {"name": "agentos", "version": "1"},
    }}).to_string()),
    "ping" => (200, serde_json::json!({"jsonrpc": "2.0", "id": id, "result": {}}).to_string()),
    "tools/list" => match build_mcp_tools(s) {
      Ok(tools) => (200, serde_json::json!({"jsonrpc": "2.0", "id": id,
        "result": {"tools": tools}}).to_string()),
      Err(e) => (500, mcp_error(&id, -32603, &e)),
    },
    "tools/call" => {
      let name = v["params"]["name"].as_str().unwrap_or("");
      let args = &v["params"]["arguments"];
      match call_published_tool(s, name, args) {
        Ok(text) => (200, mcp_text_result(&id, text)),
        Err(e) => (200, mcp_error(&id, -32000, &e)),
      }
    }
    other => (200, mcp_error(&id, -32601, &format!("不支持的方法: {other}"))),
  }
}

fn call_published_tool(s: &Store, name: &str, args: &serde_json::Value) -> Result<String, String> {
  match name {
    "agentos_overview" => {
      let count = |sql: &str| s.conn.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap_or(0);
      Ok(serde_json::json!({
        "goals": count("SELECT COUNT(*) FROM goals"),
        "goalsDone": count("SELECT COUNT(*) FROM goals WHERE status='done'"),
        "canvasProjects": count("SELECT COUNT(*) FROM canvas_projects"),
        "memories": count("SELECT COUNT(*) FROM memories"),
      }).to_string())
    }
    "agentos_list_goals" => {
      let mut stmt = s.conn.prepare(
        "SELECT id,title,template,status FROM goals ORDER BY created_at_ms DESC LIMIT 50",
      ).map_err(|e| e.to_string())?;
      let rows = stmt.query_map([], |r| Ok(serde_json::json!({
        "id": r.get::<_, String>(0)?, "title": redact_text(&r.get::<_, String>(1)?),
        "template": r.get::<_, String>(2)?, "status": r.get::<_, String>(3)?,
      }))).map_err(|e| e.to_string())?;
      Ok(serde_json::Value::Array(
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?).to_string())
    }
    "agentos_create_goal" => {
      let title = args["title"].as_str().filter(|t| !t.trim().is_empty())
        .ok_or("缺 title")?;
      let input = args["input"].as_str().unwrap_or(title);
      let template = args["template"].as_str().unwrap_or("peer");
      let budget = args["budgetLimit"].as_f64().unwrap_or(0.0);
      let id = super::extra::create_goal_in_store(s, title, input, template, budget)?;
      Ok(serde_json::json!({"goalId": id}).to_string())
    }
    _ if name.starts_with("agentos_goal_") => {
      let prefix = &name["agentos_goal_".len()..];
      let goal_id: String = s.conn.query_row(
        "SELECT id FROM goals WHERE id LIKE ?1 LIMIT 1",
        params![format!("{prefix}%")], |r| r.get(0),
      ).map_err(|_| format!("目标工具不存在: {name}"))?;
      let nodes = super::load_nodes(s, &goal_id)?;
      let prov = goal_provenance(s, &goal_id)?;
      Ok(serde_json::json!({
        "title": prov.title, "template": prov.template,
        "nodes": nodes.iter().map(|n| serde_json::json!({
          "title": redact_text(&n.title), "kind": n.kind, "status": n.status,
          "output": redact_text(&n.output.chars().take(2000).collect::<String>()),
        })).collect::<Vec<_>>(),
        "provenance": prov,
      }).to_string())
    }
    _ if name.starts_with("agentos_canvas_") => {
      let prefix = &name["agentos_canvas_".len()..];
      let project_id: String = s.conn.query_row(
        "SELECT id FROM canvas_projects WHERE id LIKE ?1 LIMIT 1",
        params![format!("{prefix}%")], |r| r.get(0),
      ).map_err(|_| format!("画布工具不存在: {name}"))?;
      let nodes = super::canvas::load_nodes(s, &project_id)?;
      let prov = canvas_provenance(s, &project_id)?;
      Ok(serde_json::json!({
        "title": prov.title, "template": prov.template,
        "nodes": nodes.iter().map(|n| serde_json::json!({
          "title": redact_text(&n.title), "kind": n.kind, "status": n.status,
          "output": redact_text(&n.output.chars().take(2000).collect::<String>()),
        })).collect::<Vec<_>>(),
        "provenance": prov,
      }).to_string())
    }
    _ => Err(format!("未知工具: {name}")),
  }
}

#[tauri::command]
pub fn agentos_mcp_publish_get(app: AppHandle) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let port = super::extra::setting_get(s, "webhook_port")
      .unwrap_or_else(|| "18787".into());
    Ok(serde_json::json!({
      "enabled": publish_enabled(s),
      "hasToken": super::extra::setting_get(s, "mcp_publish_token_hash")
        .map(|h| !h.is_empty()).unwrap_or(false),
      "endpoint": format!("http://127.0.0.1:{port}/mcp"),
      "tools": build_mcp_tools(s)?,
    }))
  })
}

/// 开关与 token：token="" 不改；"__generate__" 生成并仅本次回传明文；
/// 其它为用户自设 token。库中只存哈希。
#[tauri::command]
pub fn agentos_mcp_publish_set(
  app: AppHandle, enabled: bool, token: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    super::extra::setting_set(s, "mcp_publish_enabled", if enabled { "1" } else { "0" })?;
    let mut plain: Option<String> = None;
    if token == "__generate__" {
      let t = format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple());
      super::extra::setting_set(s, "mcp_publish_token_hash", &sha256_hex(&t))?;
      plain = Some(t);
    } else if !token.is_empty() {
      if token.len() < 8 {
        return Err("MCP token 至少 8 位".into());
      }
      super::extra::setting_set(s, "mcp_publish_token_hash", &sha256_hex(&token))?;
    }
    Ok(serde_json::json!({
      "enabled": enabled,
      "hasToken": super::extra::setting_get(s, "mcp_publish_token_hash")
        .map(|h| !h.is_empty()).unwrap_or(false),
      "token": plain,
    }))
  })
}

/// 导出 MCP 客户端配置（token 用占位符，明文不导出）。
#[tauri::command]
pub fn agentos_mcp_publish_export(app: AppHandle) -> Result<String, String> {
  with_store(&app, |s| {
    let port = super::extra::setting_get(s, "webhook_port")
      .unwrap_or_else(|| "18787".into());
    Ok(serde_json::json!({
      "mcpServers": {"agentos": {
        "url": format!("http://127.0.0.1:{port}/mcp"),
        "headers": {"X-AgentOS-Token": "<填入发布 token>"},
      }},
      "tools": build_mcp_tools(s)?,
      "note": "先在 AgentOS 打开 MCP 发布开关并启动本地监听（Webhook 卡片），token 生成时仅显示一次",
    }).to_string())
  })
}

// ----- 入站：外部 MCP server 登记与调用 -----

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpServer {
  pub id: String,
  pub name: String,
  pub url: String,
  pub tools: Vec<serde_json::Value>,
  pub credential_ref: String,
  pub enabled: bool,
  pub created_at_ms: i64,
}

pub fn validate_mcp_url(url: &str) -> Result<(), String> {
  if url.starts_with("http://") || url.starts_with("https://") {
    Ok(())
  } else {
    Err("MCP server 地址需 http:// 或 https://".into())
  }
}

/// tools_json 归一：接受 [{name,description,inputSchema}] 或 ["name",...]。
pub fn normalize_tools_json(text: &str) -> Result<Vec<serde_json::Value>, String> {
  if text.trim().is_empty() {
    return Ok(vec![]);
  }
  let v: serde_json::Value =
    serde_json::from_str(text).map_err(|_| "工具清单需 JSON 数组".to_string())?;
  let arr = v.as_array().ok_or("工具清单需 JSON 数组")?;
  let mut out = vec![];
  for item in arr {
    if let Some(name) = item.as_str() {
      out.push(tool_def(name, String::new(), serde_json::json!({}), vec![]));
    } else if item["name"].as_str().map(|n| !n.trim().is_empty()).unwrap_or(false) {
      out.push(sanitize_value(item));
    } else {
      return Err("工具清单每项需 name".into());
    }
  }
  Ok(out)
}

pub(crate) fn load_mcp_servers(s: &Store) -> Result<Vec<McpServer>, String> {
  let mut stmt = s.conn.prepare(
    "SELECT id,name,url,tools_json,credential_ref,enabled,created_at_ms
     FROM mcp_servers ORDER BY created_at_ms",
  ).map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| {
    let tools_json: String = r.get(3)?;
    Ok(McpServer {
      id: r.get(0)?, name: r.get(1)?, url: r.get(2)?,
      tools: serde_json::from_str(&tools_json).unwrap_or_default(),
      credential_ref: r.get(4)?, enabled: r.get::<_, i64>(5)? != 0,
      created_at_ms: r.get(6)?,
    })
  }).map_err(|e| e.to_string())?;
  rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn agentos_mcp_server_add(
  app: AppHandle, name: String, url: String,
  tools_json: String, credential_ref: String,
) -> Result<McpServer, String> {
  if name.trim().is_empty() {
    return Err("MCP server 名称不能为空".into());
  }
  validate_mcp_url(&url)?;
  if !credential_ref.is_empty() && !credential_ref.starts_with("credential:") {
    return Err("鉴权只接受 credential:<凭据名> 引用，不存明文 token".into());
  }
  let tools = normalize_tools_json(&tools_json)?;
  with_store(&app, |s| {
    let srv = McpServer {
      id: uuid::Uuid::new_v4().to_string(), name, url, tools,
      credential_ref, enabled: true, created_at_ms: now_ms(),
    };
    s.conn.execute(
      "INSERT INTO mcp_servers VALUES(?1,?2,?3,?4,?5,1,?6)",
      params![srv.id, srv.name, srv.url,
              serde_json::to_string(&srv.tools).unwrap(),
              srv.credential_ref, srv.created_at_ms],
    ).map_err(|e| e.to_string())?;
    Ok(srv)
  })
}

#[tauri::command]
pub fn agentos_mcp_server_list(app: AppHandle) -> Result<Vec<McpServer>, String> {
  with_store(&app, load_mcp_servers)
}

#[tauri::command]
pub fn agentos_mcp_server_delete(app: AppHandle, id: String) -> Result<(), String> {
  with_store(&app, |s| {
    s.conn.execute("DELETE FROM mcp_servers WHERE id=?1", params![id])
      .map_err(|e| e.to_string())?;
    Ok(())
  })
}

#[tauri::command]
pub fn agentos_mcp_server_toggle(
  app: AppHandle, id: String, enabled: bool,
) -> Result<(), String> {
  with_store(&app, |s| {
    s.conn.execute(
      "UPDATE mcp_servers SET enabled=?1 WHERE id=?2", params![enabled as i64, id],
    ).map_err(|e| e.to_string())?;
    Ok(())
  })
}

pub fn build_rpc_request(method: &str, params: serde_json::Value) -> String {
  serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
    .to_string()
}

/// 解析 JSON-RPC 响应（容忍 SSE data: 行）：返回 result，error 明确报错。
pub fn parse_mcp_response(body: &str) -> Result<serde_json::Value, String> {
  let mut candidate: Option<serde_json::Value> = None;
  if let Ok(v) = serde_json::from_str::<serde_json::Value>(body.trim()) {
    candidate = Some(v);
  } else {
    for line in body.lines() {
      if let Some(data) = line.trim().strip_prefix("data:") {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(data.trim()) {
          candidate = Some(v);
        }
      }
    }
  }
  let v = candidate.ok_or_else(|| {
    format!("MCP 响应不是 JSON-RPC：{}", body.chars().take(200).collect::<String>())
  })?;
  if let Some(err) = v.get("error") {
    let msg = err["message"].as_str().unwrap_or("未知错误");
    return Err(format!("MCP 工具报错：{msg}"));
  }
  v.get("result").cloned().ok_or_else(|| "MCP 响应缺 result".to_string())
}

/// tools/call result → 文本（content[].text 拼接，否则 JSON 原文）。
pub fn mcp_result_text(result: &serde_json::Value) -> String {
  if result["isError"].as_bool() == Some(true) {
    let texts: Vec<String> = result["content"].as_array().map(|a| {
      a.iter().filter_map(|c| c["text"].as_str().map(|s| s.to_string())).collect()
    }).unwrap_or_default();
    return format!("MCP 工具返回错误：{}", texts.join("\n"));
  }
  if let Some(content) = result["content"].as_array() {
    let texts: Vec<String> = content.iter()
      .filter_map(|c| c["text"].as_str().map(|s| s.to_string())).collect();
    if !texts.is_empty() {
      return texts.join("\n");
    }
  }
  result.to_string()
}

pub(crate) fn audit_mcp(app: &AppHandle, tool: &str, args: &str, ok: bool) {
  let _ = with_store(app, |s| {
    s.conn.execute(
      "INSERT INTO tool_audit VALUES(?1,?2,?3,?4,?5)",
      params![uuid::Uuid::new_v4().to_string(), tool,
              args.chars().take(500).collect::<String>(), ok as i64, now_ms()],
    ).map_err(|e| e.to_string())?;
    Ok(())
  });
}

pub(crate) async fn mcp_http_call(
  srv: &McpServer, method: &str, params: serde_json::Value,
  timeout_secs: u64, bearer: Option<String>,
) -> Result<serde_json::Value, String> {
  let client = reqwest::Client::builder()
    .timeout(std::time::Duration::from_secs(timeout_secs.clamp(1, 120)))
    .build().map_err(|e| e.to_string())?;
  let mut req = client.post(&srv.url)
    .header("Content-Type", "application/json")
    .header("Accept", "application/json, text/event-stream")
    .body(build_rpc_request(method, params));
  if let Some(token) = bearer {
    req = req.bearer_auth(token);
  }
  let resp = req.send().await
    .map_err(|e| format!("MCP server「{}」连接失败（{}s 超时）：{e}", srv.name, timeout_secs))?;
  let status = resp.status();
  let body = resp.text().await.map_err(|e| format!("MCP 响应读取失败：{e}"))?;
  if !status.is_success() {
    return Err(format!("MCP server「{}」HTTP {}：{}",
      srv.name, status.as_u16(), body.chars().take(200).collect::<String>()));
  }
  parse_mcp_response(&body)
}

/// 发现外部 server 工具（tools/list）并更新登记清单。
#[tauri::command]
pub async fn agentos_mcp_server_discover(
  app: AppHandle, id: String,
) -> Result<McpServer, String> {
  let srv = with_store(&app, |s| {
    load_mcp_servers(s)?.into_iter().find(|x| x.id == id)
      .ok_or_else(|| "MCP server 不存在".to_string())
  })?;
  let bearer = resolve_credential_ref(&app, &srv.credential_ref)?;
  let result = mcp_http_call(&srv, "tools/list", serde_json::json!({}), 30, bearer).await;
  match result {
    Ok(result) => {
      let tools = result["tools"].as_array().cloned()
        .ok_or("MCP tools/list 响应缺 tools 数组")?;
      let tools: Vec<serde_json::Value> = tools.iter().map(sanitize_value).collect();
      audit_mcp(&app, &format!("mcp:{}/tools/list", srv.name), "", true);
      with_store(&app, |s| {
        s.conn.execute(
          "UPDATE mcp_servers SET tools_json=?1 WHERE id=?2",
          params![serde_json::to_string(&tools).unwrap(), srv.id],
        ).map_err(|e| e.to_string())?;
        load_mcp_servers(s)?.into_iter().find(|x| x.id == srv.id)
          .ok_or_else(|| "MCP server 不存在".to_string())
      })
    }
    Err(e) => {
      audit_mcp(&app, &format!("mcp:{}/tools/list", srv.name), &e, false);
      Err(e)
    }
  }
}

/// 调用已登记外部 MCP 工具（画布 mcp_tool 节点与手动调用共用）。
#[tauri::command]
pub async fn agentos_mcp_tool_call(
  app: AppHandle, server_id: String, tool: String,
  arguments_json: String, timeout_secs: u64,
) -> Result<String, String> {
  let srv = with_store(&app, |s| {
    load_mcp_servers(s)?.into_iter().find(|x| x.id == server_id)
      .ok_or_else(|| "MCP server 不存在（先在 MCP 卡片登记）".to_string())
  })?;
  if !srv.enabled {
    return Err(format!("MCP server「{}」已禁用", srv.name));
  }
  if !srv.tools.is_empty()
    && !srv.tools.iter().any(|t| t["name"].as_str() == Some(tool.as_str()))
  {
    return Err(format!("工具「{tool}」不在 server「{}」登记清单中（先发现或补登）", srv.name));
  }
  // §17 MCP 定义钉住：未批准/定义漂移/投毒命中拦截
  with_store(&app, |s| {
    super::round13::mcp_pin_enforce(s, &srv.id, &srv.name, &tool,
      &srv.tools)
  })?;
  // 第十五轮：MCP 工具影子冲突/隔离拦截（启用时）
  with_store(&app, |s| {
    super::round15::mcp_shadow_enforce(s, &srv.id, &srv.name, &tool)
  })?;
  // 第十二轮：工具参数护栏（MCP 参数级 PII/风险检查，调用前）
  with_store(&app, |s| {
    super::round12::enforce_tool_call(s,
      &format!("mcp:{}/{}", srv.name, tool), &arguments_json, None, None)
  })?;
  let arguments: serde_json::Value = if arguments_json.trim().is_empty() {
    serde_json::json!({})
  } else {
    serde_json::from_str(&arguments_json).map_err(|_| "arguments 需 JSON 对象".to_string())?
  };
  let bearer = resolve_credential_ref(&app, &srv.credential_ref)?;
  let audit_name = format!("mcp:{}/{}", srv.name, tool);
  let result = mcp_http_call(&srv, "tools/call",
    serde_json::json!({"name": tool, "arguments": arguments}),
    timeout_secs, bearer).await;
  match result {
    Ok(result) => {
      let text = mcp_result_text(&result);
      let ok = !text.starts_with("MCP 工具返回错误");
      audit_mcp(&app, &audit_name, &arguments_json, ok);
      if ok { Ok(text) } else { Err(text) }
    }
    Err(e) => {
      audit_mcp(&app, &audit_name, &format!("{arguments_json} -> {e}"), false);
      Err(e)
    }
  }
}

/// credential:<name> 引用解析：凭据库解锁后解密，未解锁明确报错。
pub fn resolve_credential_ref(
  app: &AppHandle, credential_ref: &str,
) -> Result<Option<String>, String> {
  if credential_ref.is_empty() {
    return Ok(None);
  }
  with_store(app, |s| resolve_secret_value(s, credential_ref).map(Some))
}

#[cfg(test)]
mod mcp_tests {
  use super::*;

  #[test]
  fn publish_tools_and_rpc_auth() {
    let s = Store::open_memory().unwrap();
    s.conn.execute("INSERT INTO goals VALUES('abcdef123456','目标一','in','peer','done',0,0,0)", []).unwrap();
    let tools = build_mcp_tools(&s).unwrap();
    assert!(tools.iter().any(|t| t["name"] == "agentos_goal_abcdef12"));
    assert!(tools.iter().all(|t| t["inputSchema"]["type"] == "object"));
    // 未开启 → 403；开启但 token 错 → 401；正确 → tools/list
    let (code, _) = handle_mcp_rpc(&s, r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#, "tok12345");
    assert_eq!(code, 403);
    super::super::extra::setting_set(&s, "mcp_publish_enabled", "1").unwrap();
    super::super::extra::setting_set(&s, "mcp_publish_token_hash", &sha256_hex("tok12345")).unwrap();
    let (code, _) = handle_mcp_rpc(&s, r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#, "wrong");
    assert_eq!(code, 401);
    let (code, body) = handle_mcp_rpc(&s, r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#, "tok12345");
    assert_eq!(code, 200);
    assert!(body.contains("agentos_goal_abcdef12"));
    let (code, body) = handle_mcp_rpc(&s,
      r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"agentos_create_goal","arguments":{"title":"新目标"}}}"#,
      "tok12345");
    assert_eq!(code, 200);
    assert!(body.contains("goalId"));
    let (_, body) = handle_mcp_rpc(&s,
      r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"nope","arguments":{}}}"#,
      "tok12345");
    assert!(body.contains("未知工具"));
  }

  #[test]
  fn inbound_registry_and_response_parse() {
    assert!(validate_mcp_url("ftp://x").is_err());
    let tools = normalize_tools_json(r#"["echo",{"name":"search","description":"s"}]"#).unwrap();
    assert_eq!(tools.len(), 2);
    assert!(normalize_tools_json(r#"[{"description":"x"}]"#).is_err());
    let ok = parse_mcp_response(
      "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"hi\"}]}}\n").unwrap();
    assert_eq!(mcp_result_text(&ok), "hi");
    assert!(parse_mcp_response(r#"{"jsonrpc":"2.0","id":1,"error":{"message":"boom"}}"#)
      .unwrap_err().contains("boom"));
    assert!(parse_mcp_response("not json").is_err());
  }
}

// ---------- 3. 凭据库分离 ----------
// embedding key / webhook token / MCP 鉴权等敏感配置从普通配置分离到
// credentials 独立表，AES-256-GCM + PBKDF2 口令加密（复用 extra 的
// encrypt_bytes 原语；系统钥匙串在此环境不可用，走本地加密+口令）。
// 口令只驻内存（解锁后），前端只见掩码与 credential:<name> 引用；
// 导出/溯源经 sanitize 剔除敏感键、保留引用名，明文永不外泄。

static VAULT_PASS: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
const VAULT_VERIFIER_PLAIN: &[u8] = b"agentos-credential-vault-v1";

pub fn vault_initialized(s: &Store) -> bool {
  super::extra::setting_get(s, "credential_verifier")
    .map(|v| !v.is_empty()).unwrap_or(false)
}

pub fn vault_unlocked() -> bool {
  VAULT_PASS.lock().map(|g| g.is_some()).unwrap_or(false)
}

fn vault_pass() -> Result<String, String> {
  VAULT_PASS.lock().map_err(|_| "凭据库锁损坏".to_string())?
    .clone().ok_or_else(|| "凭据库未解锁（先在凭据库卡片输入口令解锁）".to_string())
}

pub fn valid_credential_name(name: &str) -> bool {
  !name.is_empty() && name.len() <= 64
    && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// 存入凭据（需已解锁）：加密后 upsert，返回引用 credential:<name>。
pub fn credential_store_in(
  s: &Store, name: &str, kind: &str, value: &str,
) -> Result<String, String> {
  if !valid_credential_name(name) {
    return Err("凭据名需 1-64 位字母/数字/下划线/连字符".into());
  }
  if value.is_empty() {
    return Err("凭据值不能为空".into());
  }
  let pass = vault_pass()?;
  let ciphertext = super::extra::encrypt_bytes(value.as_bytes(), &pass)?;
  let now = now_ms();
  s.conn.execute(
    "INSERT INTO credentials VALUES(?1,?2,?3,?4,?5,?5)
     ON CONFLICT(name) DO UPDATE SET kind=?3, ciphertext=?4, updated_at_ms=?5",
    params![uuid::Uuid::new_v4().to_string(), name, kind, ciphertext, now],
  ).map_err(|e| e.to_string())?;
  Ok(format!("credential:{name}"))
}

/// 解密取凭据明文（仅后端内部使用，永不回传前端）。
pub fn credential_decrypt(s: &Store, name: &str) -> Result<String, String> {
  let pass = vault_pass()?;
  let ciphertext: String = s.conn.query_row(
    "SELECT ciphertext FROM credentials WHERE name=?1", params![name], |r| r.get(0),
  ).map_err(|_| format!("凭据不存在: credential:{name}"))?;
  let plain = super::extra::decrypt_bytes(&ciphertext, &pass)?;
  String::from_utf8(plain).map_err(|_| "凭据内容损坏".to_string())
}

/// 值若为 credential:<name> 引用则解密，否则原样返回（兼容旧明文配置）。
pub fn resolve_secret_value(s: &Store, value: &str) -> Result<String, String> {
  match value.strip_prefix("credential:") {
    Some(name) => {
      // 第十四轮 JIT 凭据轮换：使用打点（长期未用判定）
      super::round14::credential_touch(s, name);
      // 第十六轮：凭据使用异常打点
      super::round16::credential_use_record(s, name);
      credential_decrypt(s, name)
    }
    None => Ok(value.to_string()),
  }
}

#[tauri::command]
pub fn agentos_credential_status(app: AppHandle) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let count: i64 = s.conn.query_row("SELECT COUNT(*) FROM credentials", [], |r| r.get(0))
      .unwrap_or(0);
    Ok(serde_json::json!({
      "initialized": vault_initialized(s),
      "unlocked": vault_unlocked(),
      "count": count,
    }))
  })
}

/// 解锁（首次解锁即设定口令并写入校验密文）；口令只驻内存。
#[tauri::command]
pub fn agentos_credential_unlock(app: AppHandle, passphrase: String) -> Result<(), String> {
  if passphrase.len() < 8 {
    return Err("凭据库口令至少 8 位".into());
  }
  with_store(&app, |s| {
    match super::extra::setting_get(s, "credential_verifier") {
      Some(env) if !env.is_empty() => {
        let plain = super::extra::decrypt_bytes(&env, &passphrase)
          .map_err(|_| "凭据库口令错误".to_string())?;
        if plain != VAULT_VERIFIER_PLAIN {
          return Err("凭据库口令错误".into());
        }
      }
      _ => {
        let env = super::extra::encrypt_bytes(VAULT_VERIFIER_PLAIN, &passphrase)?;
        super::extra::setting_set(s, "credential_verifier", &env)?;
      }
    }
    Ok(())
  })?;
  *VAULT_PASS.lock().map_err(|_| "凭据库锁损坏".to_string())? = Some(passphrase);
  Ok(())
}

#[tauri::command]
pub fn agentos_credential_lock() -> Result<(), String> {
  *VAULT_PASS.lock().map_err(|_| "凭据库锁损坏".to_string())? = None;
  Ok(())
}

#[tauri::command]
pub fn agentos_credential_set(
  app: AppHandle, name: String, kind: String, value: String,
) -> Result<String, String> {
  with_store(&app, |s| credential_store_in(s, &name, &kind, &value))
}

/// 列表只回掩码与引用，永不回明文（也不解密）。
#[tauri::command]
pub fn agentos_credential_list(app: AppHandle) -> Result<Vec<serde_json::Value>, String> {
  with_store(&app, |s| {
    let mut stmt = s.conn.prepare(
      "SELECT id,name,kind,created_at_ms,updated_at_ms FROM credentials ORDER BY name",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      let name: String = r.get(1)?;
      Ok(serde_json::json!({
        "id": r.get::<_, String>(0)?, "name": name,
        "kind": r.get::<_, String>(2)?,
        "masked": "********",
        "credentialRef": format!("credential:{name}"),
        "createdAtMs": r.get::<_, i64>(3)?, "updatedAtMs": r.get::<_, i64>(4)?,
      }))
    }).map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
  })
}

#[tauri::command]
pub fn agentos_credential_delete(app: AppHandle, name: String) -> Result<(), String> {
  vault_pass()?; // 删除也需解锁，防未授权清理
  with_store(&app, |s| {
    let n = s.conn.execute("DELETE FROM credentials WHERE name=?1", params![name])
      .map_err(|e| e.to_string())?;
    if n == 0 {
      return Err(format!("凭据不存在: credential:{name}"));
    }
    Ok(())
  })
}

/// 把普通配置里的明文敏感值迁入凭据库：embedding key、webhook token。
/// 迁移后普通配置只剩 credential:<name> 引用。返回迁移项清单。
#[tauri::command]
pub fn agentos_credential_migrate(app: AppHandle) -> Result<Vec<String>, String> {
  vault_pass()?;
  with_store(&app, |s| {
    let mut migrated = vec![];
    if let Some(raw) = super::extra::setting_get(s, "embedding") {
      if let Ok(mut cfg) = serde_json::from_str::<super::extra::EmbeddingConfig>(&raw) {
        if !cfg.api_key.is_empty() && !cfg.api_key.starts_with("credential:") {
          cfg.api_key = credential_store_in(s, "embedding_api_key", "embedding", &cfg.api_key)?;
          super::extra::setting_set(s, "embedding",
            &serde_json::to_string(&cfg).unwrap())?;
          migrated.push("embedding_api_key".into());
        }
      }
    }
    if let Some(token) = super::extra::setting_get(s, "webhook_token") {
      if !token.is_empty() && !token.starts_with("credential:") {
        let r = credential_store_in(s, "webhook_token", "webhook", &token)?;
        super::extra::setting_set(s, "webhook_token", &r)?;
        migrated.push("webhook_token".into());
      }
    }
    Ok(migrated)
  })
}

#[cfg(test)]
mod credential_tests {
  use super::*;

  #[test]
  fn vault_store_resolve_and_mask() {
    let s = Store::open_memory().unwrap();
    // 未解锁拒绝存取
    *VAULT_PASS.lock().unwrap() = None;
    assert!(credential_store_in(&s, "k1", "api", "secret-value").is_err());
    *VAULT_PASS.lock().unwrap() = Some("test-passphrase".into());
    let r = credential_store_in(&s, "embedding_api_key", "embedding", "sk-live-123").unwrap();
    assert_eq!(r, "credential:embedding_api_key");
    assert_eq!(resolve_secret_value(&s, &r).unwrap(), "sk-live-123");
    assert_eq!(resolve_secret_value(&s, "plain").unwrap(), "plain");
    // 库里只有密文
    let ct: String = s.conn.query_row(
      "SELECT ciphertext FROM credentials WHERE name='embedding_api_key'", [],
      |row| row.get(0)).unwrap();
    assert!(!ct.contains("sk-live-123"));
    // 导出脱敏：引用保留、明文键剔除
    let exported = sanitize_value(&serde_json::json!({
      "apiKey": "sk-live-123", "credentialRef": r})).to_string();
    assert!(!exported.contains("sk-live-123") && exported.contains("credential:"));
    assert!(!valid_credential_name("bad name!"));
    assert!(credential_store_in(&s, "bad name!", "api", "x").is_err());
    *VAULT_PASS.lock().unwrap() = None;
    assert!(resolve_secret_value(&s, &r).is_err());
  }
}

// ---------- 4. Schedule 重叠策略 + 错过补跑 ----------
// overlap: skip（运行中跳过本次）/ queue（排队，上一轮结束自动启动）/
// parallel（并行，上限 parallel_limit，超限排队）。backfill: 错过多个
// 周期时逐个补跑（上限 10），关则只跑最近一次。每次决策记 trigger_logs，
// 运行记录落 schedule_runs（与 goal 状态同步判定是否仍在运行）。

pub const BACKFILL_CAP: usize = 10;

pub fn normalize_overlap(policy: &str) -> Result<String, String> {
  match policy {
    "skip" | "queue" | "parallel" => Ok(policy.to_string()),
    _ => Err("重叠策略需 skip/queue/parallel".into()),
  }
}

/// 纯逻辑决策：返回 run|queue|skip。
pub fn decide_overlap(policy: &str, running: i64, parallel_limit: i64) -> &'static str {
  match policy {
    "queue" => if running >= 1 { "queue" } else { "run" },
    "parallel" => if running >= parallel_limit.max(1) { "queue" } else { "run" },
    _ => if running >= 1 { "skip" } else { "run" }, // skip 及未知值保守跳过
  }
}

/// next_run..=now 之间的全部到期时刻（cap 截断，含 next_run 本身）。
pub fn missed_occurrences(
  cron: &str, next_run_ms: i64, now: i64, cap: usize,
) -> Result<Vec<i64>, String> {
  let mut out = vec![];
  let mut t = next_run_ms;
  while t <= now && out.len() < cap {
    out.push(t);
    t = super::next_cron_ms(cron, t)?;
  }
  Ok(out)
}

fn schedule_log(s: &Store, detail: String, ok: bool) {
  let _ = s.conn.execute(
    "INSERT INTO trigger_logs VALUES(?1,'schedule',?2,?3,?4)",
    params![uuid::Uuid::new_v4().to_string(),
            detail.chars().take(500).collect::<String>(), ok as i64, now_ms()]);
}

fn running_count(s: &Store, schedule_id: &str) -> i64 {
  s.conn.query_row(
    "SELECT COUNT(*) FROM schedule_runs WHERE schedule_id=?1 AND status='running'",
    params![schedule_id], |r| r.get(0)).unwrap_or(0)
}

fn start_schedule_run(
  s: &Store, sch: &super::Schedule, scheduled_for_ms: i64, run_id: Option<&str>,
) -> Result<(), String> {
  let goal_id = super::extra::create_goal_in_store(
    s, &sch.name, &sch.input, &sch.template, 0.0)?;
  match run_id {
    Some(id) => {
      s.conn.execute(
        "UPDATE schedule_runs SET goal_id=?1, status='running', detail='started'
         WHERE id=?2", params![goal_id, id]).map_err(|e| e.to_string())?;
    }
    None => {
      s.conn.execute(
        "INSERT INTO schedule_runs VALUES(?1,?2,?3,?4,'running','started',?5,0)",
        params![uuid::Uuid::new_v4().to_string(), sch.id, goal_id,
                scheduled_for_ms, now_ms()],
      ).map_err(|e| e.to_string())?;
    }
  }
  schedule_log(s, format!(
    "定时「{}」触发运行（计划时刻 {}，策略 {}）", sch.name, scheduled_for_ms, sch.overlap_policy), true);
  Ok(())
}

pub fn load_schedule(s: &Store, id: &str) -> Result<super::Schedule, String> {
  s.conn.query_row(
    "SELECT id,name,cron,template,input,enabled,next_run_ms,missed_policy,
            overlap_policy,parallel_limit,backfill FROM schedules WHERE id=?1",
    params![id],
    |r| Ok(super::Schedule {
      id: r.get(0)?, name: r.get(1)?, cron: r.get(2)?, template: r.get(3)?,
      input: r.get(4)?, enabled: r.get::<_, i64>(5)? != 0,
      next_run_ms: r.get(6)?, missed_policy: r.get(7)?,
      overlap_policy: r.get::<_, Option<String>>(8)?.unwrap_or_else(|| "skip".into()),
      parallel_limit: r.get::<_, Option<i64>>(9)?.unwrap_or(1),
      backfill: r.get::<_, Option<i64>>(10)?.unwrap_or(0) != 0,
    }),
  ).map_err(|_| "定时不存在".to_string())
}

/// due 轮询：先同步已结束运行、排空队列，再处理到期（含补跑）。
/// 返回本次实际启动的定时（补跑多次则重复出现）。
pub fn schedule_due_in_store(s: &Store, now: i64) -> Result<Vec<super::Schedule>, String> {
  // 同步：goal 已终态的 running 记录标记 done
  s.conn.execute(
    "UPDATE schedule_runs SET status='done', finished_at_ms=?1
     WHERE status='running' AND goal_id IN
       (SELECT id FROM goals WHERE status IN ('done','failed','cancelled'))",
    params![now]).map_err(|e| e.to_string())?;
  let mut fired = vec![];
  // 排空队列（容量内逐个启动）
  let queued: Vec<(String, String, i64)> = {
    let mut stmt = s.conn.prepare(
      "SELECT id,schedule_id,scheduled_for_ms FROM schedule_runs
       WHERE status='queued' ORDER BY scheduled_for_ms",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| Ok((
      r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?,
    ))).map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?
  };
  for (run_id, schedule_id, scheduled_for) in queued {
    let Ok(sch) = load_schedule(s, &schedule_id) else { continue };
    if !sch.enabled {
      continue;
    }
    let capacity = if sch.overlap_policy == "parallel" {
      sch.parallel_limit.max(1)
    } else { 1 };
    if running_count(s, &schedule_id) < capacity {
      start_schedule_run(s, &sch, scheduled_for, Some(&run_id))?;
      schedule_log(s, format!("定时「{}」排队运行已启动", sch.name), true);
      fired.push(sch);
    }
  }
  // 到期处理
  let due_ids: Vec<String> = {
    let mut stmt = s.conn.prepare(
      "SELECT id FROM schedules WHERE enabled=1 AND next_run_ms<=?1 ORDER BY next_run_ms",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map(params![now], |r| r.get::<_, String>(0))
      .map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?
  };
  for id in due_ids {
    let sch = load_schedule(s, &id)?;
    let occurrences = missed_occurrences(&sch.cron, sch.next_run_ms, now, BACKFILL_CAP + 1)?;
    if occurrences.is_empty() {
      continue;
    }
    let total_missed = occurrences.len();
    let to_run: Vec<i64> = if sch.backfill {
      occurrences.iter().take(BACKFILL_CAP).cloned().collect()
    } else {
      vec![*occurrences.last().unwrap()]
    };
    if total_missed > 1 {
      schedule_log(s, format!(
        "定时「{}」错过 {} 个周期，{}",
        sch.name, total_missed,
        if sch.backfill {
          format!("backfill 补跑 {} 次{}", to_run.len(),
            if total_missed > BACKFILL_CAP { "（已达上限截断）" } else { "" })
        } else {
          "未开 backfill，只跑最近一次".to_string()
        }), true);
    }
    for scheduled_for in to_run {
      match decide_overlap(&sch.overlap_policy, running_count(s, &sch.id), sch.parallel_limit) {
        "run" => {
          start_schedule_run(s, &sch, scheduled_for, None)?;
          fired.push(sch.clone());
        }
        "queue" => {
          s.conn.execute(
            "INSERT INTO schedule_runs VALUES(?1,?2,'',?3,'queued','overlap-queue',?4,0)",
            params![uuid::Uuid::new_v4().to_string(), sch.id, scheduled_for, now],
          ).map_err(|e| e.to_string())?;
          schedule_log(s, format!(
            "定时「{}」与运行中任务重叠，按 {} 策略排队", sch.name, sch.overlap_policy), true);
        }
        _ => {
          s.conn.execute(
            "INSERT INTO schedule_runs VALUES(?1,?2,'',?3,'skipped','overlap-skip',?4,?4)",
            params![uuid::Uuid::new_v4().to_string(), sch.id, scheduled_for, now],
          ).map_err(|e| e.to_string())?;
          schedule_log(s, format!(
            "定时「{}」与运行中任务重叠，按 skip 策略跳过本次", sch.name), true);
        }
      }
    }
    let next = super::next_cron_ms(&sch.cron, now)?;
    s.conn.execute(
      "UPDATE schedules SET last_run_ms=?1, next_run_ms=?2 WHERE id=?3",
      params![now, next, sch.id]).map_err(|e| e.to_string())?;
  }
  Ok(fired)
}

/// 编辑已有定时的重叠策略/并行上限/backfill。
#[tauri::command]
pub fn agentos_schedule_update_policy(
  app: AppHandle, id: String, overlap_policy: String,
  parallel_limit: i64, backfill: bool,
) -> Result<(), String> {
  let policy = normalize_overlap(&overlap_policy)?;
  with_store(&app, |s| {
    let n = s.conn.execute(
      "UPDATE schedules SET overlap_policy=?1, parallel_limit=?2, backfill=?3,
              missed_policy=?4 WHERE id=?5",
      params![policy, parallel_limit.clamp(1, 20), backfill as i64,
              if backfill { "backfill" } else { "skip" }, id],
    ).map_err(|e| e.to_string())?;
    if n == 0 {
      return Err("定时不存在".into());
    }
    Ok(())
  })
}

#[tauri::command]
pub fn agentos_schedule_runs_list(
  app: AppHandle, limit: i64,
) -> Result<Vec<serde_json::Value>, String> {
  with_store(&app, |s| {
    let mut stmt = s.conn.prepare(
      "SELECT r.id,r.schedule_id,COALESCE(sc.name,''),r.goal_id,
              r.scheduled_for_ms,r.status,r.detail,r.created_at_ms
       FROM schedule_runs r LEFT JOIN schedules sc ON sc.id=r.schedule_id
       ORDER BY r.created_at_ms DESC LIMIT ?1",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map(params![limit.clamp(1, 200)], |r| {
      Ok(serde_json::json!({
        "id": r.get::<_, String>(0)?, "scheduleId": r.get::<_, String>(1)?,
        "scheduleName": r.get::<_, String>(2)?, "goalId": r.get::<_, String>(3)?,
        "scheduledForMs": r.get::<_, i64>(4)?, "status": r.get::<_, String>(5)?,
        "detail": r.get::<_, String>(6)?, "createdAtMs": r.get::<_, i64>(7)?,
      }))
    }).map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
  })
}

#[cfg(test)]
mod schedule_tests {
  use super::*;

  fn insert_schedule(s: &Store, id: &str, cron: &str, next: i64,
                     policy: &str, limit: i64, backfill: bool) {
    s.conn.execute(
      "INSERT INTO schedules(id,name,cron,template,input,enabled,last_run_ms,
         next_run_ms,missed_policy,overlap_policy,parallel_limit,backfill)
       VALUES(?1,?1,?2,'peer','做事',1,0,?3,'skip',?4,?5,?6)",
      params![id, cron, next, policy, limit, backfill as i64]).unwrap();
  }

  #[test]
  fn overlap_decisions() {
    assert_eq!(decide_overlap("skip", 0, 1), "run");
    assert_eq!(decide_overlap("skip", 1, 1), "skip");
    assert_eq!(decide_overlap("queue", 1, 1), "queue");
    assert_eq!(decide_overlap("parallel", 2, 3), "run");
    assert_eq!(decide_overlap("parallel", 3, 3), "queue");
    assert!(normalize_overlap("bogus").is_err());
  }

  #[test]
  fn missed_and_backfill_runs() {
    // 每小时整点；next=0 点，now=3 点半 → 错过 0/1/2/3 共 4 次
    let hour = 3_600_000i64;
    let occ = missed_occurrences("0 * * * *", 0, 3 * hour + 1, 11).unwrap();
    assert_eq!(occ.len(), 4);
    let s = Store::open_memory().unwrap();
    insert_schedule(&s, "bf", "0 * * * *", 0, "parallel", 10, true);
    let fired = schedule_due_in_store(&s, 3 * hour + 1).unwrap();
    assert_eq!(fired.len(), 4);
    let logs: i64 = s.conn.query_row(
      "SELECT COUNT(*) FROM trigger_logs WHERE source='schedule'", [], |r| r.get(0)).unwrap();
    assert!(logs >= 5); // 4 次运行 + 1 条 backfill 说明
    // 不开 backfill 只跑 1 次
    let s2 = Store::open_memory().unwrap();
    insert_schedule(&s2, "nb", "0 * * * *", 0, "parallel", 10, false);
    assert_eq!(schedule_due_in_store(&s2, 3 * hour + 1).unwrap().len(), 1);
  }

  #[test]
  fn skip_and_queue_when_running() {
    let hour = 3_600_000i64;
    // skip：已有 running → 跳过并记日志
    let s = Store::open_memory().unwrap();
    insert_schedule(&s, "sk", "0 * * * *", 0, "skip", 1, false);
    assert_eq!(schedule_due_in_store(&s, 1).unwrap().len(), 1);
    s.conn.execute("UPDATE schedules SET next_run_ms=?1 WHERE id='sk'",
      params![hour]).unwrap();
    assert_eq!(schedule_due_in_store(&s, hour + 1).unwrap().len(), 0);
    let skipped: i64 = s.conn.query_row(
      "SELECT COUNT(*) FROM schedule_runs WHERE status='skipped'", [], |r| r.get(0)).unwrap();
    assert_eq!(skipped, 1);
    // queue：排队后 goal 完成 → 下轮自动启动
    let s2 = Store::open_memory().unwrap();
    insert_schedule(&s2, "qu", "0 * * * *", 0, "queue", 1, false);
    assert_eq!(schedule_due_in_store(&s2, 1).unwrap().len(), 1);
    s2.conn.execute("UPDATE schedules SET next_run_ms=?1 WHERE id='qu'",
      params![hour]).unwrap();
    assert_eq!(schedule_due_in_store(&s2, hour + 1).unwrap().len(), 0);
    let queued: i64 = s2.conn.query_row(
      "SELECT COUNT(*) FROM schedule_runs WHERE status='queued'", [], |r| r.get(0)).unwrap();
    assert_eq!(queued, 1);
    s2.conn.execute("UPDATE goals SET status='done'", []).unwrap();
    assert_eq!(schedule_due_in_store(&s2, hour + 2).unwrap().len(), 1);
  }
}
