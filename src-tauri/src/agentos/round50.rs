//! 第五十轮（2026-12-24，§52 十项）：工具选型准确、语义参数校验、工具静默失败、循环烧钱熔断、限流退避、写工具幂等、工具面重叠、错误行为监控、步骤重复防护、终止条件识别。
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



// ---------- §52-1 工具选型准确 ----------
/// 工具选型准确判定（纯逻辑）。
pub fn toolsel_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "wrong_tool_confident" }
  else if rate < 0.95 { "selection_partial" }
  else { "selection_checked_all" }
}
value_fn!(toolsel_value, "toolsel_policy",
  "SELECT agent, calls, selection_checked,verdict \
   FROM tool_selection_accuracies ORDER BY created_at_ms DESC LIMIT 40",
  "工具选型准确", "工具选型准确未启用");
fn toolsel_manage(s: &Store, action: &str, agent: &str, calls: &str, selection_checked: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(calls, 0).max(0);
      let b = pi(selection_checked, 0).max(0);
      let verdict = toolsel_verdict(a, b);
      s.conn.execute(
        "INSERT INTO tool_selection_accuracies VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("工具选型准确 {} → {}", agent,
          match verdict {
            "wrong_tool_confident" => "⛔ 选错不自知",
            "selection_partial" => "⚠️ 复核不全",
            "selection_checked_all" => "✅ 选型已复核",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM tool_selection_accuracies")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("selection_checked_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("工具选型准确扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_tool_selection_accuracy_get, agentos_tool_selection_accuracy_set, "toolsel_policy", toolsel_value);

#[tauri::command]
pub fn agentos_tool_selection_accuracy_manage(app: AppHandle, action: String,
  agent: String, calls: String, selection_checked: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = toolsel_manage(s, &action, &agent, &calls, &selection_checked)?;
    toolsel_value(s, Some(last))
  })
}

// ---------- §52-2 语义参数校验 ----------
/// 语义参数校验判定（纯逻辑）。
pub fn semarg_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "semantic_wrong" }
  else if rate < 0.95 { "semantic_partial" }
  else { "semantic_checked_all" }
}
value_fn!(semarg_value, "semarg_policy",
  "SELECT agent, calls, semantic_checked,verdict \
   FROM semantic_argument_checks ORDER BY created_at_ms DESC LIMIT 40",
  "语义参数校验", "语义参数校验未启用");
fn semarg_manage(s: &Store, action: &str, agent: &str, calls: &str, semantic_checked: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(calls, 0).max(0);
      let b = pi(semantic_checked, 0).max(0);
      let verdict = semarg_verdict(a, b);
      s.conn.execute(
        "INSERT INTO semantic_argument_checks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("语义参数校验 {} → {}", agent,
          match verdict {
            "semantic_wrong" => "⛔ 语义错位",
            "semantic_partial" => "⚠️ 校验不全",
            "semantic_checked_all" => "✅ 语义已校验",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM semantic_argument_checks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("semantic_checked_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("语义参数校验扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_semantic_argument_check_get, agentos_semantic_argument_check_set, "semarg_policy", semarg_value);

#[tauri::command]
pub fn agentos_semantic_argument_check_manage(app: AppHandle, action: String,
  agent: String, calls: String, semantic_checked: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = semarg_manage(s, &action, &agent, &calls, &semantic_checked)?;
    semarg_value(s, Some(last))
  })
}

// ---------- §52-3 工具静默失败 ----------
/// 工具静默失败判定（纯逻辑）。
pub fn silentfail_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "silent_empty" }
  else if rate < 0.95 { "errors_partial" }
  else { "errors_structured" }
}
value_fn!(silentfail_value, "silentfail_policy",
  "SELECT agent, tools, structured_errors,verdict \
   FROM silent_tool_failures ORDER BY created_at_ms DESC LIMIT 40",
  "工具静默失败", "工具静默失败未启用");
fn silentfail_manage(s: &Store, action: &str, agent: &str, tools: &str, structured_errors: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tools, 0).max(0);
      let b = pi(structured_errors, 0).max(0);
      let verdict = silentfail_verdict(a, b);
      s.conn.execute(
        "INSERT INTO silent_tool_failures VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("工具静默失败 {} → {}", agent,
          match verdict {
            "silent_empty" => "⛔ 静默空结果",
            "errors_partial" => "⚠️ 错误不全",
            "errors_structured" => "✅ 错误结构化",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM silent_tool_failures")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("errors_structured")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("工具静默失败扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_silent_tool_failure_get, agentos_silent_tool_failure_set, "silentfail_policy", silentfail_value);

#[tauri::command]
pub fn agentos_silent_tool_failure_manage(app: AppHandle, action: String,
  agent: String, tools: String, structured_errors: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = silentfail_manage(s, &action, &agent, &tools, &structured_errors)?;
    silentfail_value(s, Some(last))
  })
}

// ---------- §52-4 循环烧钱熔断 ----------
/// 循环烧钱熔断判定（纯逻辑）。
pub fn loopburn_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "loop_unbounded" }
  else if rate < 0.95 { "loop_partial" }
  else { "loop_guarded_all" }
}
value_fn!(loopburn_value, "loopburn_policy",
  "SELECT agent, agents, loop_guarded,verdict \
   FROM loop_cost_burns ORDER BY created_at_ms DESC LIMIT 40",
  "循环烧钱熔断", "循环烧钱熔断未启用");
fn loopburn_manage(s: &Store, action: &str, agent: &str, agents: &str, loop_guarded: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(agents, 0).max(0);
      let b = pi(loop_guarded, 0).max(0);
      let verdict = loopburn_verdict(a, b);
      s.conn.execute(
        "INSERT INTO loop_cost_burns VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("循环烧钱熔断 {} → {}", agent,
          match verdict {
            "loop_unbounded" => "⛔ 循环无界",
            "loop_partial" => "⚠️ 熔断不全",
            "loop_guarded_all" => "✅ 循环已熔断",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM loop_cost_burns")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("loop_guarded_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("循环烧钱熔断扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_loop_cost_burn_get, agentos_loop_cost_burn_set, "loopburn_policy", loopburn_value);

#[tauri::command]
pub fn agentos_loop_cost_burn_manage(app: AppHandle, action: String,
  agent: String, agents: String, loop_guarded: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = loopburn_manage(s, &action, &agent, &agents, &loop_guarded)?;
    loopburn_value(s, Some(last))
  })
}

// ---------- §52-5 限流退避 ----------
/// 限流退避判定（纯逻辑）。
pub fn ratelimit_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "retry_storm" }
  else if rate < 0.95 { "backoff_partial" }
  else { "backoff_ready_all" }
}
value_fn!(ratelimit_value, "ratelimit_policy",
  "SELECT agent, tools, backoff_ready,verdict \
   FROM rate_limit_backoffs ORDER BY created_at_ms DESC LIMIT 40",
  "限流退避", "限流退避未启用");
fn ratelimit_manage(s: &Store, action: &str, agent: &str, tools: &str, backoff_ready: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tools, 0).max(0);
      let b = pi(backoff_ready, 0).max(0);
      let verdict = ratelimit_verdict(a, b);
      s.conn.execute(
        "INSERT INTO rate_limit_backoffs VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("限流退避 {} → {}", agent,
          match verdict {
            "retry_storm" => "⛔ 重试风暴",
            "backoff_partial" => "⚠️ 退避不全",
            "backoff_ready_all" => "✅ 退避就绪",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM rate_limit_backoffs")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("backoff_ready_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("限流退避扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_rate_limit_backoff_get, agentos_rate_limit_backoff_set, "ratelimit_policy", ratelimit_value);

#[tauri::command]
pub fn agentos_rate_limit_backoff_manage(app: AppHandle, action: String,
  agent: String, tools: String, backoff_ready: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ratelimit_manage(s, &action, &agent, &tools, &backoff_ready)?;
    ratelimit_value(s, Some(last))
  })
}

// ---------- §52-6 写工具幂等 ----------
/// 写工具幂等判定（纯逻辑）。
pub fn idemwrite_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "duplicate_side_effect" }
  else if rate < 0.98 { "idempotent_partial" }
  else { "idempotent_all" }
}
value_fn!(idemwrite_value, "idemwrite_policy",
  "SELECT agent, write_tools, idempotent,verdict \
   FROM idempotent_write_tools ORDER BY created_at_ms DESC LIMIT 40",
  "写工具幂等", "写工具幂等未启用");
fn idemwrite_manage(s: &Store, action: &str, agent: &str, write_tools: &str, idempotent: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(write_tools, 0).max(0);
      let b = pi(idempotent, 0).max(0);
      let verdict = idemwrite_verdict(a, b);
      s.conn.execute(
        "INSERT INTO idempotent_write_tools VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("写工具幂等 {} → {}", agent,
          match verdict {
            "duplicate_side_effect" => "⛔ 重复副作用",
            "idempotent_partial" => "⚠️ 幂等不全",
            "idempotent_all" => "✅ 写已幂等",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM idempotent_write_tools")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("idempotent_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("写工具幂等扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_idempotent_write_tool_get, agentos_idempotent_write_tool_set, "idemwrite_policy", idemwrite_value);

#[tauri::command]
pub fn agentos_idempotent_write_tool_manage(app: AppHandle, action: String,
  agent: String, write_tools: String, idempotent: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = idemwrite_manage(s, &action, &agent, &write_tools, &idempotent)?;
    idemwrite_value(s, Some(last))
  })
}

// ---------- §52-7 工具面重叠 ----------
/// 工具面重叠判定（纯逻辑）。
pub fn tooloverlap_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "surface_overlapping" }
  else if rate < 0.95 { "overlap_partial" }
  else { "surface_clear" }
}
value_fn!(tooloverlap_value, "tooloverlap_policy",
  "SELECT agent, tools, deduplicated,verdict \
   FROM tool_surface_overlaps ORDER BY created_at_ms DESC LIMIT 40",
  "工具面重叠", "工具面重叠未启用");
fn tooloverlap_manage(s: &Store, action: &str, agent: &str, tools: &str, deduplicated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tools, 0).max(0);
      let b = pi(deduplicated, 0).max(0);
      let verdict = tooloverlap_verdict(a, b);
      s.conn.execute(
        "INSERT INTO tool_surface_overlaps VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("工具面重叠 {} → {}", agent,
          match verdict {
            "surface_overlapping" => "⛔ 工具面重叠",
            "overlap_partial" => "⚠️ 去重不全",
            "surface_clear" => "✅ 工具面清晰",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM tool_surface_overlaps")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("surface_clear")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("工具面重叠扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_tool_surface_overlap_get, agentos_tool_surface_overlap_set, "tooloverlap_policy", tooloverlap_value);

#[tauri::command]
pub fn agentos_tool_surface_overlap_manage(app: AppHandle, action: String,
  agent: String, tools: String, deduplicated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = tooloverlap_manage(s, &action, &agent, &tools, &deduplicated)?;
    tooloverlap_value(s, Some(last))
  })
}

// ---------- §52-8 错误行为监控 ----------
/// 错误行为监控判定（纯逻辑）。
pub fn wrongbehavior_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "errors_only" }
  else if rate < 0.95 { "behavior_partial" }
  else { "behavior_monitored_all" }
}
value_fn!(wrongbehavior_value, "wrongbehavior_policy",
  "SELECT agent, agents, behavior_monitored,verdict \
   FROM wrong_behavior_monitors ORDER BY created_at_ms DESC LIMIT 40",
  "错误行为监控", "错误行为监控未启用");
fn wrongbehavior_manage(s: &Store, action: &str, agent: &str, agents: &str, behavior_monitored: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(agents, 0).max(0);
      let b = pi(behavior_monitored, 0).max(0);
      let verdict = wrongbehavior_verdict(a, b);
      s.conn.execute(
        "INSERT INTO wrong_behavior_monitors VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("错误行为监控 {} → {}", agent,
          match verdict {
            "errors_only" => "⛔ 只看错误",
            "behavior_partial" => "⚠️ 监控不全",
            "behavior_monitored_all" => "✅ 行为已监控",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM wrong_behavior_monitors")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("behavior_monitored_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("错误行为监控扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_wrong_behavior_monitor_get, agentos_wrong_behavior_monitor_set, "wrongbehavior_policy", wrongbehavior_value);

#[tauri::command]
pub fn agentos_wrong_behavior_monitor_manage(app: AppHandle, action: String,
  agent: String, agents: String, behavior_monitored: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = wrongbehavior_manage(s, &action, &agent, &agents, &behavior_monitored)?;
    wrongbehavior_value(s, Some(last))
  })
}

// ---------- §52-9 步骤重复防护 ----------
/// 步骤重复防护判定（纯逻辑）。
pub fn steprepeat_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "steps_repeating" }
  else if rate < 0.95 { "repetition_partial" }
  else { "repetition_checked_all" }
}
value_fn!(steprepeat_value, "steprepeat_policy",
  "SELECT agent, runs, repetition_checked,verdict \
   FROM step_repetition_guards ORDER BY created_at_ms DESC LIMIT 40",
  "步骤重复防护", "步骤重复防护未启用");
fn steprepeat_manage(s: &Store, action: &str, agent: &str, runs: &str, repetition_checked: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(runs, 0).max(0);
      let b = pi(repetition_checked, 0).max(0);
      let verdict = steprepeat_verdict(a, b);
      s.conn.execute(
        "INSERT INTO step_repetition_guards VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("步骤重复防护 {} → {}", agent,
          match verdict {
            "steps_repeating" => "⛔ 步骤打转",
            "repetition_partial" => "⚠️ 检测不全",
            "repetition_checked_all" => "✅ 重复已检",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM step_repetition_guards")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("repetition_checked_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("步骤重复防护扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_step_repetition_guard_get, agentos_step_repetition_guard_set, "steprepeat_policy", steprepeat_value);

#[tauri::command]
pub fn agentos_step_repetition_guard_manage(app: AppHandle, action: String,
  agent: String, runs: String, repetition_checked: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = steprepeat_manage(s, &action, &agent, &runs, &repetition_checked)?;
    steprepeat_value(s, Some(last))
  })
}

// ---------- §52-10 终止条件识别 ----------
/// 终止条件识别判定（纯逻辑）。
pub fn termin_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "never_ends" }
  else if rate < 0.98 { "termination_partial" }
  else { "termination_defined_all" }
}
value_fn!(termin_value, "termin_policy",
  "SELECT agent, tasks, termination_defined,verdict \
   FROM termination_recognitions ORDER BY created_at_ms DESC LIMIT 40",
  "终止条件识别", "终止条件识别未启用");
fn termin_manage(s: &Store, action: &str, agent: &str, tasks: &str, termination_defined: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tasks, 0).max(0);
      let b = pi(termination_defined, 0).max(0);
      let verdict = termin_verdict(a, b);
      s.conn.execute(
        "INSERT INTO termination_recognitions VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("终止条件识别 {} → {}", agent,
          match verdict {
            "never_ends" => "⛔ 不知何时停",
            "termination_partial" => "⚠️ 判据不全",
            "termination_defined_all" => "✅ 终止已定义",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM termination_recognitions")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("termination_defined_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("终止条件识别扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_termination_recognition_get, agentos_termination_recognition_set, "termin_policy", termin_value);

#[tauri::command]
pub fn agentos_termination_recognition_manage(app: AppHandle, action: String,
  agent: String, tasks: String, termination_defined: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = termin_manage(s, &action, &agent, &tasks, &termination_defined)?;
    termin_value(s, Some(last))
  })
}

#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn toolsel_round50() {
    assert_eq!(toolsel_verdict(30, 12), "wrong_tool_confident");
    assert_eq!(toolsel_verdict(30, 30), "selection_checked_all");
    let s = Store::open_memory().unwrap();
    let r = toolsel_manage(&s, "audit", "x", "30", "12").unwrap();
    assert_eq!(r["verdict"], "wrong_tool_confident");
    let scan = toolsel_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn semarg_round50() {
    assert_eq!(semarg_verdict(30, 12), "semantic_wrong");
    assert_eq!(semarg_verdict(30, 30), "semantic_checked_all");
    let s = Store::open_memory().unwrap();
    let r = semarg_manage(&s, "audit", "x", "30", "12").unwrap();
    assert_eq!(r["verdict"], "semantic_wrong");
    let scan = semarg_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn silentfail_round50() {
    assert_eq!(silentfail_verdict(20, 9), "silent_empty");
    assert_eq!(silentfail_verdict(20, 20), "errors_structured");
    let s = Store::open_memory().unwrap();
    let r = silentfail_manage(&s, "audit", "x", "20", "9").unwrap();
    assert_eq!(r["verdict"], "silent_empty");
    let scan = silentfail_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn loopburn_round50() {
    assert_eq!(loopburn_verdict(20, 9), "loop_unbounded");
    assert_eq!(loopburn_verdict(20, 20), "loop_guarded_all");
    let s = Store::open_memory().unwrap();
    let r = loopburn_manage(&s, "audit", "x", "20", "9").unwrap();
    assert_eq!(r["verdict"], "loop_unbounded");
    let scan = loopburn_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ratelimit_round50() {
    assert_eq!(ratelimit_verdict(20, 9), "retry_storm");
    assert_eq!(ratelimit_verdict(20, 20), "backoff_ready_all");
    let s = Store::open_memory().unwrap();
    let r = ratelimit_manage(&s, "audit", "x", "20", "9").unwrap();
    assert_eq!(r["verdict"], "retry_storm");
    let scan = ratelimit_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn idemwrite_round50() {
    assert_eq!(idemwrite_verdict(20, 10), "duplicate_side_effect");
    assert_eq!(idemwrite_verdict(20, 20), "idempotent_all");
    let s = Store::open_memory().unwrap();
    let r = idemwrite_manage(&s, "audit", "x", "20", "10").unwrap();
    assert_eq!(r["verdict"], "duplicate_side_effect");
    let scan = idemwrite_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn tooloverlap_round50() {
    assert_eq!(tooloverlap_verdict(30, 14), "surface_overlapping");
    assert_eq!(tooloverlap_verdict(30, 30), "surface_clear");
    let s = Store::open_memory().unwrap();
    let r = tooloverlap_manage(&s, "audit", "x", "30", "14").unwrap();
    assert_eq!(r["verdict"], "surface_overlapping");
    let scan = tooloverlap_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn wrongbehavior_round50() {
    assert_eq!(wrongbehavior_verdict(20, 9), "errors_only");
    assert_eq!(wrongbehavior_verdict(20, 20), "behavior_monitored_all");
    let s = Store::open_memory().unwrap();
    let r = wrongbehavior_manage(&s, "audit", "x", "20", "9").unwrap();
    assert_eq!(r["verdict"], "errors_only");
    let scan = wrongbehavior_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn steprepeat_round50() {
    assert_eq!(steprepeat_verdict(30, 14), "steps_repeating");
    assert_eq!(steprepeat_verdict(30, 30), "repetition_checked_all");
    let s = Store::open_memory().unwrap();
    let r = steprepeat_manage(&s, "audit", "x", "30", "14").unwrap();
    assert_eq!(r["verdict"], "steps_repeating");
    let scan = steprepeat_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn termin_round50() {
    assert_eq!(termin_verdict(20, 10), "never_ends");
    assert_eq!(termin_verdict(20, 20), "termination_defined_all");
    let s = Store::open_memory().unwrap();
    let r = termin_manage(&s, "audit", "x", "20", "10").unwrap();
    assert_eq!(r["verdict"], "never_ends");
    let scan = termin_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
