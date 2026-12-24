//! 第104轮（2026-12-24，§106 十项）：目标形工具、何时用说明、参数约束说明、调用示例嵌入、防错输入设计、工具命名空间、有义上下文返回、省令牌响应、工具搜索发现、读写工具分离。
//! 只借功能形态，不复制外部代码；新命令同步三处 ACL。
//! 登记/判定台账，边界在卡片与文档明示。
use super::round27::EnabledPolicy;
use super::store::{now_ms, Store};
use super::with_store;
use rusqlite::params;
use serde::Serialize;
use tauri::{AppHandle, Manager};

fn setting_json<T: serde::de::DeserializeOwned + Default>(
  s: &Store, key: &str,
) -> T {
  super::extra::setting_get(s, key)
    .and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default()
}

fn setting_json_set<T: Serialize>(
  s: &Store, key: &str, value: &T,
) -> Result<(), String> {
  super::extra::setting_set(s, key, &serde_json::to_string(value).unwrap())
}

fn pf(raw: &str, d: f64) -> f64 { raw.trim().parse().unwrap_or(d) }
fn pi(raw: &str, d: i64) -> i64 { raw.trim().parse().unwrap_or(d) }
fn pb(raw: &str) -> bool {
  matches!(raw.trim().to_lowercase().as_str(), "yes" | "true" | "1" | "是")
}

macro_rules! policy_cmds {
  ($get:ident, $set:ident, $key:expr, $value:ident) => {
    #[tauri::command]
    pub fn $get(app: AppHandle) -> Result<serde_json::Value, String> {
      with_store(&app, |s| $value(s, None))
    }
    #[tauri::command]
    pub fn $set(
      app: AppHandle, policy: EnabledPolicy,
    ) -> Result<serde_json::Value, String> {
      with_store(&app, |s| {
        setting_json_set(s, $key, &policy)?;
        $value(s, None)
      })
    }
  };
}

fn rows_json(s: &Store, sql: &str)
  -> Result<Vec<serde_json::Value>, String> {
  let mut stmt = s.conn.prepare(sql).map_err(|e| e.to_string())?;
  let cols: Vec<String> = stmt.column_names().iter()
    .map(|c| c.to_string()).collect();
  let rows = stmt.query_map([], |r| {
    let mut obj = serde_json::Map::new();
    for (i, col) in cols.iter().enumerate() {
      let v: rusqlite::types::Value = r.get(i)?;
      obj.insert(col.clone(), match v {
        rusqlite::types::Value::Null => serde_json::Value::Null,
        rusqlite::types::Value::Integer(n) => n.into(),
        rusqlite::types::Value::Real(f) => serde_json::json!(f),
        rusqlite::types::Value::Text(t) => t.into(),
        rusqlite::types::Value::Blob(b) =>
          format!("<{} bytes>", b.len()).into(),
      });
    }
    Ok(serde_json::Value::Object(obj))
  }).map_err(|e| e.to_string())?;
  rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
}

fn generic_value(s: &Store, last: Option<serde_json::Value>,
  policy_key: &str, sql: &str, label: &str, off: &str)
  -> Result<serde_json::Value, String> {
  let policy: EnabledPolicy = setting_json(s, policy_key);
  let items = rows_json(s, sql)?;
  let total = items.len();
  let note = match &last {
    Some(v) => v["note"].as_str().unwrap_or("").to_string(),
    None if policy.enabled =>
      format!("{label}已启用：{total} 条记录"),
    None => off.to_string(),
  };
  Ok(serde_json::json!({
    "policy": policy, "items": items, "last": last, "note": note,
  }))
}

macro_rules! value_fn {
  ($name:ident, $key:expr, $sql:expr, $label:expr, $off:expr) => {
    fn $name(s: &Store, last: Option<serde_json::Value>)
      -> Result<serde_json::Value, String> {
      generic_value(s, last, $key, $sql, $label, $off)
    }
  };
}


// ---------- §106-1 目标形工具 ----------
/// 目标形工具判定（纯逻辑）。
pub fn ac_goalshape_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ac_goalshape_value, "ac_goalshape_policy",
  "SELECT agent, tools, goalshaped,verdict \
   FROM ac_goal_shaped_tools ORDER BY created_at_ms DESC LIMIT 40",
  "目标形工具", "目标形工具未启用");
fn ac_goalshape_manage(s: &Store, action: &str, agent: &str, tools: &str, goalshaped: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tools, 0).max(0);
      let b = pi(goalshaped, 0).max(0);
      let verdict = ac_goalshape_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ac_goal_shaped_tools VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("目标形工具 {} → {}", agent,
          match verdict {
            "bad" => "端点包装步步出错",
            "mid" => "目标形覆盖不全",
            "good" => "目标形工具完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ac_goal_shaped_tools")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("目标形工具扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ac_goal_shaped_tool_get, agentos_ac_goal_shaped_tool_set, "ac_goalshape_policy", ac_goalshape_value);

#[tauri::command]
pub fn agentos_ac_goal_shaped_tool_manage(app: AppHandle, action: String,
  agent: String, tools: String, goalshaped: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ac_goalshape_manage(s, &action, &agent, &tools, &goalshaped)?;
    ac_goalshape_value(s, Some(last))
  })
}


// ---------- §106-2 何时用说明 ----------
/// 何时用说明判定（纯逻辑）。
pub fn ac_whentouse_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ac_whentouse_value, "ac_whentouse_policy",
  "SELECT agent, tools, bounded,verdict \
   FROM ac_when_to_use_descs ORDER BY created_at_ms DESC LIMIT 40",
  "何时用说明", "何时用说明未启用");
fn ac_whentouse_manage(s: &Store, action: &str, agent: &str, tools: &str, bounded: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tools, 0).max(0);
      let b = pi(bounded, 0).max(0);
      let verdict = ac_whentouse_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ac_when_to_use_descs VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("何时用说明 {} → {}", agent,
          match verdict {
            "bad" => "不知何时该用",
            "mid" => "边界覆盖不全",
            "good" => "何时用完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ac_when_to_use_descs")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("何时用说明扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ac_when_to_use_desc_get, agentos_ac_when_to_use_desc_set, "ac_whentouse_policy", ac_whentouse_value);

#[tauri::command]
pub fn agentos_ac_when_to_use_desc_manage(app: AppHandle, action: String,
  agent: String, tools: String, bounded: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ac_whentouse_manage(s, &action, &agent, &tools, &bounded)?;
    ac_whentouse_value(s, Some(last))
  })
}


// ---------- §106-3 参数约束说明 ----------
/// 参数约束说明判定（纯逻辑）。
pub fn ac_paramconstr_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ac_paramconstr_value, "ac_paramconstr_policy",
  "SELECT agent, params, constrained,verdict \
   FROM ac_param_constraint_descs ORDER BY created_at_ms DESC LIMIT 40",
  "参数约束说明", "参数约束说明未启用");
fn ac_paramconstr_manage(s: &Store, action: &str, agent: &str, params: &str, constrained: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(params, 0).max(0);
      let b = pi(constrained, 0).max(0);
      let verdict = ac_paramconstr_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ac_param_constraint_descs VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("参数约束说明 {} → {}", agent,
          match verdict {
            "bad" => "参数乱填出错",
            "mid" => "约束覆盖不全",
            "good" => "参数约束完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ac_param_constraint_descs")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("参数约束说明扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ac_param_constraint_desc_get, agentos_ac_param_constraint_desc_set, "ac_paramconstr_policy", ac_paramconstr_value);

#[tauri::command]
pub fn agentos_ac_param_constraint_desc_manage(app: AppHandle, action: String,
  agent: String, params: String, constrained: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ac_paramconstr_manage(s, &action, &agent, &params, &constrained)?;
    ac_paramconstr_value(s, Some(last))
  })
}


// ---------- §106-4 调用示例嵌入 ----------
/// 调用示例嵌入判定（纯逻辑）。
pub fn ac_callexample_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ac_callexample_value, "ac_callexample_policy",
  "SELECT agent, tools, exampled,verdict \
   FROM ac_call_example_embeds ORDER BY created_at_ms DESC LIMIT 40",
  "调用示例嵌入", "调用示例嵌入未启用");
fn ac_callexample_manage(s: &Store, action: &str, agent: &str, tools: &str, exampled: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tools, 0).max(0);
      let b = pi(exampled, 0).max(0);
      let verdict = ac_callexample_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ac_call_example_embeds VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("调用示例嵌入 {} → {}", agent,
          match verdict {
            "bad" => "无例照抄出错",
            "mid" => "示例覆盖不全",
            "good" => "调用示例完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ac_call_example_embeds")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("调用示例嵌入扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ac_call_example_embed_get, agentos_ac_call_example_embed_set, "ac_callexample_policy", ac_callexample_value);

#[tauri::command]
pub fn agentos_ac_call_example_embed_manage(app: AppHandle, action: String,
  agent: String, tools: String, exampled: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ac_callexample_manage(s, &action, &agent, &tools, &exampled)?;
    ac_callexample_value(s, Some(last))
  })
}


// ---------- §106-5 防错输入设计 ----------
/// 防错输入设计判定（纯逻辑）。
pub fn ac_pokayoke_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ac_pokayoke_value, "ac_pokayoke_policy",
  "SELECT agent, inputs, proofed,verdict \
   FROM ac_poka_yoke_inputs ORDER BY created_at_ms DESC LIMIT 40",
  "防错输入设计", "防错输入设计未启用");
fn ac_pokayoke_manage(s: &Store, action: &str, agent: &str, inputs: &str, proofed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(inputs, 0).max(0);
      let b = pi(proofed, 0).max(0);
      let verdict = ac_pokayoke_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ac_poka_yoke_inputs VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("防错输入设计 {} → {}", agent,
          match verdict {
            "bad" => "相对路径等易错",
            "mid" => "防错覆盖不全",
            "good" => "防错输入完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ac_poka_yoke_inputs")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("防错输入设计扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ac_poka_yoke_input_get, agentos_ac_poka_yoke_input_set, "ac_pokayoke_policy", ac_pokayoke_value);

#[tauri::command]
pub fn agentos_ac_poka_yoke_input_manage(app: AppHandle, action: String,
  agent: String, inputs: String, proofed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ac_pokayoke_manage(s, &action, &agent, &inputs, &proofed)?;
    ac_pokayoke_value(s, Some(last))
  })
}


// ---------- §106-6 工具命名空间 ----------
/// 工具命名空间判定（纯逻辑）。
pub fn ac_namespace_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ac_namespace_value, "ac_namespace_policy",
  "SELECT agent, tools, namespaced,verdict \
   FROM ac_tool_namespacings ORDER BY created_at_ms DESC LIMIT 40",
  "工具命名空间", "工具命名空间未启用");
fn ac_namespace_manage(s: &Store, action: &str, agent: &str, tools: &str, namespaced: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tools, 0).max(0);
      let b = pi(namespaced, 0).max(0);
      let verdict = ac_namespace_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ac_tool_namespacings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("工具命名空间 {} → {}", agent,
          match verdict {
            "bad" => "同名工具选错",
            "mid" => "命名覆盖不全",
            "good" => "命名空间完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ac_tool_namespacings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("工具命名空间扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ac_tool_namespacing_get, agentos_ac_tool_namespacing_set, "ac_namespace_policy", ac_namespace_value);

#[tauri::command]
pub fn agentos_ac_tool_namespacing_manage(app: AppHandle, action: String,
  agent: String, tools: String, namespaced: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ac_namespace_manage(s, &action, &agent, &tools, &namespaced)?;
    ac_namespace_value(s, Some(last))
  })
}


// ---------- §106-7 有义上下文返回 ----------
/// 有义上下文返回判定（纯逻辑）。
pub fn ac_meaningctx_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ac_meaningctx_value, "ac_meaningctx_policy",
  "SELECT agent, returns, readable,verdict \
   FROM ac_meaningful_context_returns ORDER BY created_at_ms DESC LIMIT 40",
  "有义上下文返回", "有义上下文返回未启用");
fn ac_meaningctx_manage(s: &Store, action: &str, agent: &str, returns: &str, readable: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(returns, 0).max(0);
      let b = pi(readable, 0).max(0);
      let verdict = ac_meaningctx_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ac_meaningful_context_returns VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("有义上下文返回 {} → {}", agent,
          match verdict {
            "bad" => "只回UUID难懂",
            "mid" => "可读覆盖不全",
            "good" => "有义返回完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ac_meaningful_context_returns")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("有义上下文返回扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ac_meaningful_context_return_get, agentos_ac_meaningful_context_return_set, "ac_meaningctx_policy", ac_meaningctx_value);

#[tauri::command]
pub fn agentos_ac_meaningful_context_return_manage(app: AppHandle, action: String,
  agent: String, returns: String, readable: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ac_meaningctx_manage(s, &action, &agent, &returns, &readable)?;
    ac_meaningctx_value(s, Some(last))
  })
}


// ---------- §106-8 省令牌响应 ----------
/// 省令牌响应判定（纯逻辑）。
pub fn ac_tokenresp_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ac_tokenresp_value, "ac_tokenresp_policy",
  "SELECT agent, responses, paged,verdict \
   FROM ac_token_efficient_responses ORDER BY created_at_ms DESC LIMIT 40",
  "省令牌响应", "省令牌响应未启用");
fn ac_tokenresp_manage(s: &Store, action: &str, agent: &str, responses: &str, paged: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(responses, 0).max(0);
      let b = pi(paged, 0).max(0);
      let verdict = ac_tokenresp_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ac_token_efficient_responses VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("省令牌响应 {} → {}", agent,
          match verdict {
            "bad" => "全量返回爆上下文",
            "mid" => "分页覆盖不全",
            "good" => "省令牌完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ac_token_efficient_responses")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("省令牌响应扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ac_token_efficient_response_get, agentos_ac_token_efficient_response_set, "ac_tokenresp_policy", ac_tokenresp_value);

#[tauri::command]
pub fn agentos_ac_token_efficient_response_manage(app: AppHandle, action: String,
  agent: String, responses: String, paged: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ac_tokenresp_manage(s, &action, &agent, &responses, &paged)?;
    ac_tokenresp_value(s, Some(last))
  })
}


// ---------- §106-9 工具搜索发现 ----------
/// 工具搜索发现判定（纯逻辑）。
pub fn ac_toolsearch_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ac_toolsearch_value, "ac_toolsearch_policy",
  "SELECT agent, requests, discovered,verdict \
   FROM ac_tool_search_discoveries ORDER BY created_at_ms DESC LIMIT 40",
  "工具搜索发现", "工具搜索发现未启用");
fn ac_toolsearch_manage(s: &Store, action: &str, agent: &str, requests: &str, discovered: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(requests, 0).max(0);
      let b = pi(discovered, 0).max(0);
      let verdict = ac_toolsearch_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ac_tool_search_discoveries VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("工具搜索发现 {} → {}", agent,
          match verdict {
            "bad" => "全量定义占上下文",
            "mid" => "发现覆盖不全",
            "good" => "工具搜索完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ac_tool_search_discoveries")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("工具搜索发现扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ac_tool_search_discovery_get, agentos_ac_tool_search_discovery_set, "ac_toolsearch_policy", ac_toolsearch_value);

#[tauri::command]
pub fn agentos_ac_tool_search_discovery_manage(app: AppHandle, action: String,
  agent: String, requests: String, discovered: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ac_toolsearch_manage(s, &action, &agent, &requests, &discovered)?;
    ac_toolsearch_value(s, Some(last))
  })
}


// ---------- §106-10 读写工具分离 ----------
/// 读写工具分离判定（纯逻辑）。
pub fn ac_readonlysplit_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ac_readonlysplit_value, "ac_readonlysplit_policy",
  "SELECT agent, tools, split,verdict \
   FROM ac_read_write_tool_splits ORDER BY created_at_ms DESC LIMIT 40",
  "读写工具分离", "读写工具分离未启用");
fn ac_readonlysplit_manage(s: &Store, action: &str, agent: &str, tools: &str, split: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tools, 0).max(0);
      let b = pi(split, 0).max(0);
      let verdict = ac_readonlysplit_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ac_read_write_tool_splits VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("读写工具分离 {} → {}", agent,
          match verdict {
            "bad" => "读写混杂误改",
            "mid" => "分离覆盖不全",
            "good" => "读写分离完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ac_read_write_tool_splits")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("读写工具分离扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ac_read_write_tool_split_get, agentos_ac_read_write_tool_split_set, "ac_readonlysplit_policy", ac_readonlysplit_value);

#[tauri::command]
pub fn agentos_ac_read_write_tool_split_manage(app: AppHandle, action: String,
  agent: String, tools: String, split: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ac_readonlysplit_manage(s, &action, &agent, &tools, &split)?;
    ac_readonlysplit_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn ac_goalshape_round104() {
    assert_eq!(ac_goalshape_verdict(20, 14), "bad");
    assert_eq!(ac_goalshape_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ac_goalshape_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ac_goalshape_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ac_whentouse_round104() {
    assert_eq!(ac_whentouse_verdict(20, 14), "bad");
    assert_eq!(ac_whentouse_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ac_whentouse_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ac_whentouse_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ac_paramconstr_round104() {
    assert_eq!(ac_paramconstr_verdict(20, 14), "bad");
    assert_eq!(ac_paramconstr_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ac_paramconstr_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ac_paramconstr_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ac_callexample_round104() {
    assert_eq!(ac_callexample_verdict(20, 14), "bad");
    assert_eq!(ac_callexample_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ac_callexample_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ac_callexample_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ac_pokayoke_round104() {
    assert_eq!(ac_pokayoke_verdict(20, 14), "bad");
    assert_eq!(ac_pokayoke_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ac_pokayoke_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ac_pokayoke_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ac_namespace_round104() {
    assert_eq!(ac_namespace_verdict(20, 14), "bad");
    assert_eq!(ac_namespace_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ac_namespace_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ac_namespace_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ac_meaningctx_round104() {
    assert_eq!(ac_meaningctx_verdict(20, 14), "bad");
    assert_eq!(ac_meaningctx_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ac_meaningctx_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ac_meaningctx_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ac_tokenresp_round104() {
    assert_eq!(ac_tokenresp_verdict(20, 14), "bad");
    assert_eq!(ac_tokenresp_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ac_tokenresp_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ac_tokenresp_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ac_toolsearch_round104() {
    assert_eq!(ac_toolsearch_verdict(20, 14), "bad");
    assert_eq!(ac_toolsearch_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ac_toolsearch_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ac_toolsearch_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ac_readonlysplit_round104() {
    assert_eq!(ac_readonlysplit_verdict(20, 14), "bad");
    assert_eq!(ac_readonlysplit_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ac_readonlysplit_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ac_readonlysplit_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
