//! 第71轮（2026-12-24，§73 十项）：调度心跳、从未调度检测、注册表过期、派发超时、失败预算双账、重试成本熔断、门控自治、审查吸收、运维就绪、控制面可观测。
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


// ---------- §73-1 调度心跳 ----------
/// 调度心跳判定（纯逻辑）。
pub fn cp_sched_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "scheduler_unmonitored" }
  else if rate < 0.98 { "heartbeat_partial" }
  else { "heartbeat_monitored_all" }
}
value_fn!(cp_sched_value, "cp_sched_policy",
  "SELECT agent, schedulers, monitored,verdict \
   FROM cp_scheduler_heartbeats ORDER BY created_at_ms DESC LIMIT 40",
  "调度心跳", "调度心跳未启用");
fn cp_sched_manage(s: &Store, action: &str, agent: &str, schedulers: &str, monitored: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(schedulers, 0).max(0);
      let b = pi(monitored, 0).max(0);
      let verdict = cp_sched_verdict(a, b);
      s.conn.execute(
        "INSERT INTO cp_scheduler_heartbeats VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("调度心跳 {} → {}", agent,
          match verdict {
            "scheduler_unmonitored" => "⛔ 调度无心跳",
            "heartbeat_partial" => "⚠️ 心跳不全",
            "heartbeat_monitored_all" => "✅ 全监控",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cp_scheduler_heartbeats")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("heartbeat_monitored_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("调度心跳扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_cp_scheduler_heartbeat_get, agentos_cp_scheduler_heartbeat_set, "cp_sched_policy", cp_sched_value);

#[tauri::command]
pub fn agentos_cp_scheduler_heartbeat_manage(app: AppHandle, action: String,
  agent: String, schedulers: String, monitored: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cp_sched_manage(s, &action, &agent, &schedulers, &monitored)?;
    cp_sched_value(s, Some(last))
  })
}


// ---------- §73-2 从未调度检测 ----------
/// 从未调度检测判定（纯逻辑）。
pub fn cp_never_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "never_scheduled_blind" }
  else if rate < 0.98 { "detection_partial" }
  else { "never_scheduled_detected_all" }
}
value_fn!(cp_never_value, "cp_never_policy",
  "SELECT agent, jobs, detected,verdict \
   FROM cp_never_scheduleds ORDER BY created_at_ms DESC LIMIT 40",
  "从未调度检测", "从未调度检测未启用");
fn cp_never_manage(s: &Store, action: &str, agent: &str, jobs: &str, detected: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(jobs, 0).max(0);
      let b = pi(detected, 0).max(0);
      let verdict = cp_never_verdict(a, b);
      s.conn.execute(
        "INSERT INTO cp_never_scheduleds VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("从未调度检测 {} → {}", agent,
          match verdict {
            "never_scheduled_blind" => "⛔ 从未调度无感",
            "detection_partial" => "⚠️ 检测不全",
            "never_scheduled_detected_all" => "✅ 全检测",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cp_never_scheduleds")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("never_scheduled_detected_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("从未调度检测扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_cp_never_scheduled_get, agentos_cp_never_scheduled_set, "cp_never_policy", cp_never_value);

#[tauri::command]
pub fn agentos_cp_never_scheduled_manage(app: AppHandle, action: String,
  agent: String, jobs: String, detected: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cp_never_manage(s, &action, &agent, &jobs, &detected)?;
    cp_never_value(s, Some(last))
  })
}


// ---------- §73-3 注册表过期 ----------
/// 注册表过期判定（纯逻辑）。
pub fn cp_registry_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "registry_expired" }
  else if rate < 0.98 { "renewal_partial" }
  else { "registry_current_all" }
}
value_fn!(cp_registry_value, "cp_registry_policy",
  "SELECT agent, entries, renewed,verdict \
   FROM cp_registry_expiries ORDER BY created_at_ms DESC LIMIT 40",
  "注册表过期", "注册表过期未启用");
fn cp_registry_manage(s: &Store, action: &str, agent: &str, entries: &str, renewed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(entries, 0).max(0);
      let b = pi(renewed, 0).max(0);
      let verdict = cp_registry_verdict(a, b);
      s.conn.execute(
        "INSERT INTO cp_registry_expiries VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("注册表过期 {} → {}", agent,
          match verdict {
            "registry_expired" => "⛔ 注册过期",
            "renewal_partial" => "⚠️ 续期不全",
            "registry_current_all" => "✅ 全现行",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cp_registry_expiries")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("registry_current_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("注册表过期扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_cp_registry_expiry_get, agentos_cp_registry_expiry_set, "cp_registry_policy", cp_registry_value);

#[tauri::command]
pub fn agentos_cp_registry_expiry_manage(app: AppHandle, action: String,
  agent: String, entries: String, renewed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cp_registry_manage(s, &action, &agent, &entries, &renewed)?;
    cp_registry_value(s, Some(last))
  })
}


// ---------- §73-4 派发超时 ----------
/// 派发超时判定（纯逻辑）。
pub fn cp_dispatch_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "dispatch_hung" }
  else if rate < 0.98 { "timeout_partial" }
  else { "dispatch_guarded_all" }
}
value_fn!(cp_dispatch_value, "cp_dispatch_policy",
  "SELECT agent, dispatches, guarded,verdict \
   FROM cp_dispatch_timeouts ORDER BY created_at_ms DESC LIMIT 40",
  "派发超时", "派发超时未启用");
fn cp_dispatch_manage(s: &Store, action: &str, agent: &str, dispatches: &str, guarded: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(dispatches, 0).max(0);
      let b = pi(guarded, 0).max(0);
      let verdict = cp_dispatch_verdict(a, b);
      s.conn.execute(
        "INSERT INTO cp_dispatch_timeouts VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("派发超时 {} → {}", agent,
          match verdict {
            "dispatch_hung" => "⛔ 派发挂起",
            "timeout_partial" => "⚠️ 超时守护不全",
            "dispatch_guarded_all" => "✅ 全守护",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cp_dispatch_timeouts")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("dispatch_guarded_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("派发超时扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_cp_dispatch_timeout_get, agentos_cp_dispatch_timeout_set, "cp_dispatch_policy", cp_dispatch_value);

#[tauri::command]
pub fn agentos_cp_dispatch_timeout_manage(app: AppHandle, action: String,
  agent: String, dispatches: String, guarded: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cp_dispatch_manage(s, &action, &agent, &dispatches, &guarded)?;
    cp_dispatch_value(s, Some(last))
  })
}


// ---------- §73-5 失败预算双账 ----------
/// 失败预算双账判定（纯逻辑）。
pub fn cp_failbudget_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "failure_unbudgeted" }
  else if rate < 0.98 { "budget_partial" }
  else { "failure_budgeted_all" }
}
value_fn!(cp_failbudget_value, "cp_failbudget_policy",
  "SELECT agent, runs, budgeted,verdict \
   FROM cp_failure_budgets ORDER BY created_at_ms DESC LIMIT 40",
  "失败预算双账", "失败预算双账未启用");
fn cp_failbudget_manage(s: &Store, action: &str, agent: &str, runs: &str, budgeted: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(runs, 0).max(0);
      let b = pi(budgeted, 0).max(0);
      let verdict = cp_failbudget_verdict(a, b);
      s.conn.execute(
        "INSERT INTO cp_failure_budgets VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("失败预算双账 {} → {}", agent,
          match verdict {
            "failure_unbudgeted" => "⛔ 失败无预算",
            "budget_partial" => "⚠️ 预算不全",
            "failure_budgeted_all" => "✅ 双账齐",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cp_failure_budgets")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("failure_budgeted_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("失败预算双账扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_cp_failure_budget_get, agentos_cp_failure_budget_set, "cp_failbudget_policy", cp_failbudget_value);

#[tauri::command]
pub fn agentos_cp_failure_budget_manage(app: AppHandle, action: String,
  agent: String, runs: String, budgeted: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cp_failbudget_manage(s, &action, &agent, &runs, &budgeted)?;
    cp_failbudget_value(s, Some(last))
  })
}


// ---------- §73-6 重试成本熔断 ----------
/// 重试成本熔断判定（纯逻辑）。
pub fn cp_retrycost_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "retry_cost_runaway" }
  else if rate < 0.98 { "cap_partial" }
  else { "retry_capped_all" }
}
value_fn!(cp_retrycost_value, "cp_retrycost_policy",
  "SELECT agent, retries, capped,verdict \
   FROM cp_retry_cost_breakers ORDER BY created_at_ms DESC LIMIT 40",
  "重试成本熔断", "重试成本熔断未启用");
fn cp_retrycost_manage(s: &Store, action: &str, agent: &str, retries: &str, capped: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(retries, 0).max(0);
      let b = pi(capped, 0).max(0);
      let verdict = cp_retrycost_verdict(a, b);
      s.conn.execute(
        "INSERT INTO cp_retry_cost_breakers VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("重试成本熔断 {} → {}", agent,
          match verdict {
            "retry_cost_runaway" => "⛔ 重试成本失控",
            "cap_partial" => "⚠️ 封顶不全",
            "retry_capped_all" => "✅ 全封顶",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cp_retry_cost_breakers")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("retry_capped_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("重试成本熔断扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_cp_retry_cost_breaker_get, agentos_cp_retry_cost_breaker_set, "cp_retrycost_policy", cp_retrycost_value);

#[tauri::command]
pub fn agentos_cp_retry_cost_breaker_manage(app: AppHandle, action: String,
  agent: String, retries: String, capped: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cp_retrycost_manage(s, &action, &agent, &retries, &capped)?;
    cp_retrycost_value(s, Some(last))
  })
}


// ---------- §73-7 门控自治 ----------
/// 门控自治判定（纯逻辑）。
pub fn cp_gated_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "autonomy_ungated" }
  else if rate < 0.98 { "gating_partial" }
  else { "autonomy_gated_all" }
}
value_fn!(cp_gated_value, "cp_gated_policy",
  "SELECT agent, actions, gated,verdict \
   FROM cp_gated_autonomies ORDER BY created_at_ms DESC LIMIT 40",
  "门控自治", "门控自治未启用");
fn cp_gated_manage(s: &Store, action: &str, agent: &str, actions: &str, gated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(actions, 0).max(0);
      let b = pi(gated, 0).max(0);
      let verdict = cp_gated_verdict(a, b);
      s.conn.execute(
        "INSERT INTO cp_gated_autonomies VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("门控自治 {} → {}", agent,
          match verdict {
            "autonomy_ungated" => "⛔ 自治无门",
            "gating_partial" => "⚠️ 门控不全",
            "autonomy_gated_all" => "✅ 全门控",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cp_gated_autonomies")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("autonomy_gated_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("门控自治扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_cp_gated_autonomy_get, agentos_cp_gated_autonomy_set, "cp_gated_policy", cp_gated_value);

#[tauri::command]
pub fn agentos_cp_gated_autonomy_manage(app: AppHandle, action: String,
  agent: String, actions: String, gated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cp_gated_manage(s, &action, &agent, &actions, &gated)?;
    cp_gated_value(s, Some(last))
  })
}


// ---------- §73-8 审查吸收 ----------
/// 审查吸收判定（纯逻辑）。
pub fn cp_reviewabsorb_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "review_bottleneck" }
  else if rate < 0.98 { "absorption_partial" }
  else { "review_absorbed_all" }
}
value_fn!(cp_reviewabsorb_value, "cp_reviewabsorb_policy",
  "SELECT agent, outputs, reviewed,verdict \
   FROM cp_review_absorptions ORDER BY created_at_ms DESC LIMIT 40",
  "审查吸收", "审查吸收未启用");
fn cp_reviewabsorb_manage(s: &Store, action: &str, agent: &str, outputs: &str, reviewed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(outputs, 0).max(0);
      let b = pi(reviewed, 0).max(0);
      let verdict = cp_reviewabsorb_verdict(a, b);
      s.conn.execute(
        "INSERT INTO cp_review_absorptions VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("审查吸收 {} → {}", agent,
          match verdict {
            "review_bottleneck" => "⛔ 审查瓶颈",
            "absorption_partial" => "⚠️ 审查不全",
            "review_absorbed_all" => "✅ 全审查",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cp_review_absorptions")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("review_absorbed_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("审查吸收扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_cp_review_absorption_get, agentos_cp_review_absorption_set, "cp_reviewabsorb_policy", cp_reviewabsorb_value);

#[tauri::command]
pub fn agentos_cp_review_absorption_manage(app: AppHandle, action: String,
  agent: String, outputs: String, reviewed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cp_reviewabsorb_manage(s, &action, &agent, &outputs, &reviewed)?;
    cp_reviewabsorb_value(s, Some(last))
  })
}


// ---------- §73-9 运维就绪 ----------
/// 运维就绪判定（纯逻辑）。
pub fn cp_opsready_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "ops_unready" }
  else if rate < 0.98 { "readiness_partial" }
  else { "ops_ready_all" }
}
value_fn!(cp_opsready_value, "cp_opsready_policy",
  "SELECT agent, agents, ready,verdict \
   FROM cp_ops_readinesses ORDER BY created_at_ms DESC LIMIT 40",
  "运维就绪", "运维就绪未启用");
fn cp_opsready_manage(s: &Store, action: &str, agent: &str, agents: &str, ready: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(agents, 0).max(0);
      let b = pi(ready, 0).max(0);
      let verdict = cp_opsready_verdict(a, b);
      s.conn.execute(
        "INSERT INTO cp_ops_readinesses VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("运维就绪 {} → {}", agent,
          match verdict {
            "ops_unready" => "⛔ 运维未就绪",
            "readiness_partial" => "⚠️ 就绪不全",
            "ops_ready_all" => "✅ 全就绪",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cp_ops_readinesses")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("ops_ready_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("运维就绪扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_cp_ops_readiness_get, agentos_cp_ops_readiness_set, "cp_opsready_policy", cp_opsready_value);

#[tauri::command]
pub fn agentos_cp_ops_readiness_manage(app: AppHandle, action: String,
  agent: String, agents: String, ready: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cp_opsready_manage(s, &action, &agent, &agents, &ready)?;
    cp_opsready_value(s, Some(last))
  })
}


// ---------- §73-10 控制面可观测 ----------
/// 控制面可观测判定（纯逻辑）。
pub fn cp_cpobs_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "control_plane_blind" }
  else if rate < 0.98 { "observability_partial" }
  else { "control_observed_all" }
}
value_fn!(cp_cpobs_value, "cp_cpobs_policy",
  "SELECT agent, components, observed,verdict \
   FROM cp_control_observabilities ORDER BY created_at_ms DESC LIMIT 40",
  "控制面可观测", "控制面可观测未启用");
fn cp_cpobs_manage(s: &Store, action: &str, agent: &str, components: &str, observed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(components, 0).max(0);
      let b = pi(observed, 0).max(0);
      let verdict = cp_cpobs_verdict(a, b);
      s.conn.execute(
        "INSERT INTO cp_control_observabilities VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("控制面可观测 {} → {}", agent,
          match verdict {
            "control_plane_blind" => "⛔ 控制面盲区",
            "observability_partial" => "⚠️ 观测不全",
            "control_observed_all" => "✅ 全观测",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cp_control_observabilities")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("control_observed_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("控制面可观测扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_cp_control_observability_get, agentos_cp_control_observability_set, "cp_cpobs_policy", cp_cpobs_value);

#[tauri::command]
pub fn agentos_cp_control_observability_manage(app: AppHandle, action: String,
  agent: String, components: String, observed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cp_cpobs_manage(s, &action, &agent, &components, &observed)?;
    cp_cpobs_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn cp_sched_round71() {
    assert_eq!(cp_sched_verdict(20, 14), "scheduler_unmonitored");
    assert_eq!(cp_sched_verdict(20, 20), "heartbeat_monitored_all");
    let s = Store::open_memory().unwrap();
    let r = cp_sched_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "scheduler_unmonitored");
    let scan = cp_sched_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn cp_never_round71() {
    assert_eq!(cp_never_verdict(20, 14), "never_scheduled_blind");
    assert_eq!(cp_never_verdict(20, 20), "never_scheduled_detected_all");
    let s = Store::open_memory().unwrap();
    let r = cp_never_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "never_scheduled_blind");
    let scan = cp_never_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn cp_registry_round71() {
    assert_eq!(cp_registry_verdict(20, 14), "registry_expired");
    assert_eq!(cp_registry_verdict(20, 20), "registry_current_all");
    let s = Store::open_memory().unwrap();
    let r = cp_registry_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "registry_expired");
    let scan = cp_registry_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn cp_dispatch_round71() {
    assert_eq!(cp_dispatch_verdict(20, 14), "dispatch_hung");
    assert_eq!(cp_dispatch_verdict(20, 20), "dispatch_guarded_all");
    let s = Store::open_memory().unwrap();
    let r = cp_dispatch_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "dispatch_hung");
    let scan = cp_dispatch_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn cp_failbudget_round71() {
    assert_eq!(cp_failbudget_verdict(20, 14), "failure_unbudgeted");
    assert_eq!(cp_failbudget_verdict(20, 20), "failure_budgeted_all");
    let s = Store::open_memory().unwrap();
    let r = cp_failbudget_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "failure_unbudgeted");
    let scan = cp_failbudget_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn cp_retrycost_round71() {
    assert_eq!(cp_retrycost_verdict(20, 14), "retry_cost_runaway");
    assert_eq!(cp_retrycost_verdict(20, 20), "retry_capped_all");
    let s = Store::open_memory().unwrap();
    let r = cp_retrycost_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "retry_cost_runaway");
    let scan = cp_retrycost_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn cp_gated_round71() {
    assert_eq!(cp_gated_verdict(20, 14), "autonomy_ungated");
    assert_eq!(cp_gated_verdict(20, 20), "autonomy_gated_all");
    let s = Store::open_memory().unwrap();
    let r = cp_gated_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "autonomy_ungated");
    let scan = cp_gated_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn cp_reviewabsorb_round71() {
    assert_eq!(cp_reviewabsorb_verdict(20, 14), "review_bottleneck");
    assert_eq!(cp_reviewabsorb_verdict(20, 20), "review_absorbed_all");
    let s = Store::open_memory().unwrap();
    let r = cp_reviewabsorb_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "review_bottleneck");
    let scan = cp_reviewabsorb_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn cp_opsready_round71() {
    assert_eq!(cp_opsready_verdict(20, 14), "ops_unready");
    assert_eq!(cp_opsready_verdict(20, 20), "ops_ready_all");
    let s = Store::open_memory().unwrap();
    let r = cp_opsready_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "ops_unready");
    let scan = cp_opsready_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn cp_cpobs_round71() {
    assert_eq!(cp_cpobs_verdict(20, 14), "control_plane_blind");
    assert_eq!(cp_cpobs_verdict(20, 20), "control_observed_all");
    let s = Store::open_memory().unwrap();
    let r = cp_cpobs_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "control_plane_blind");
    let scan = cp_cpobs_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
