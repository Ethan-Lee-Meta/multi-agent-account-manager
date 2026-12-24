//! 第81轮（2026-12-24，§83 十项）：注意力预算、可逆分级、异步批准、状态序列化、例外监督、批准质量、累积暴露、监督四模式、计划级审查、基础设施边界。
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


// ---------- §83-1 注意力预算 ----------
/// 注意力预算判定（纯逻辑）。
pub fn att_budget_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "attention_budget_blown" }
  else if rate < 0.98 { "attbudget_partial" }
  else { "attention_within_all" }
}
value_fn!(att_budget_value, "att_budget_policy",
  "SELECT agent, reviews, within,verdict \
   FROM att_attention_budgets ORDER BY created_at_ms DESC LIMIT 40",
  "注意力预算", "注意力预算未启用");
fn att_budget_manage(s: &Store, action: &str, agent: &str, reviews: &str, within: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(reviews, 0).max(0);
      let b = pi(within, 0).max(0);
      let verdict = att_budget_verdict(a, b);
      s.conn.execute(
        "INSERT INTO att_attention_budgets VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("注意力预算 {} → {}", agent,
          match verdict {
            "attention_budget_blown" => "⛔ 注意力超预算",
            "attbudget_partial" => "⚠️ 预算内不全",
            "attention_within_all" => "✅ 全预算内",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM att_attention_budgets")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("attention_within_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("注意力预算扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_att_attention_budget_get, agentos_att_attention_budget_set, "att_budget_policy", att_budget_value);

#[tauri::command]
pub fn agentos_att_attention_budget_manage(app: AppHandle, action: String,
  agent: String, reviews: String, within: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = att_budget_manage(s, &action, &agent, &reviews, &within)?;
    att_budget_value(s, Some(last))
  })
}


// ---------- §83-2 可逆分级 ----------
/// 可逆分级判定（纯逻辑）。
pub fn att_reversible_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "irreversible_ungated" }
  else if rate < 0.98 { "reversible_partial" }
  else { "reversibility_tiered_all" }
}
value_fn!(att_reversible_value, "att_reversible_policy",
  "SELECT agent, actions, tiered,verdict \
   FROM att_reversibility_tiers ORDER BY created_at_ms DESC LIMIT 40",
  "可逆分级", "可逆分级未启用");
fn att_reversible_manage(s: &Store, action: &str, agent: &str, actions: &str, tiered: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(actions, 0).max(0);
      let b = pi(tiered, 0).max(0);
      let verdict = att_reversible_verdict(a, b);
      s.conn.execute(
        "INSERT INTO att_reversibility_tiers VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("可逆分级 {} → {}", agent,
          match verdict {
            "irreversible_ungated" => "⛔ 不可逆无门",
            "reversible_partial" => "⚠️ 分级不全",
            "reversibility_tiered_all" => "✅ 全分级",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM att_reversibility_tiers")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("reversibility_tiered_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("可逆分级扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_att_reversibility_tier_get, agentos_att_reversibility_tier_set, "att_reversible_policy", att_reversible_value);

#[tauri::command]
pub fn agentos_att_reversibility_tier_manage(app: AppHandle, action: String,
  agent: String, actions: String, tiered: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = att_reversible_manage(s, &action, &agent, &actions, &tiered)?;
    att_reversible_value(s, Some(last))
  })
}


// ---------- §83-3 异步批准 ----------
/// 异步批准判定（纯逻辑）。
pub fn att_async_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "approval_synchronous" }
  else if rate < 0.98 { "async_partial" }
  else { "approval_async_all" }
}
value_fn!(att_async_value, "att_async_policy",
  "SELECT agent, approvals, asyncdone,verdict \
   FROM att_async_approvals ORDER BY created_at_ms DESC LIMIT 40",
  "异步批准", "异步批准未启用");
fn att_async_manage(s: &Store, action: &str, agent: &str, approvals: &str, asyncdone: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(approvals, 0).max(0);
      let b = pi(asyncdone, 0).max(0);
      let verdict = att_async_verdict(a, b);
      s.conn.execute(
        "INSERT INTO att_async_approvals VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("异步批准 {} → {}", agent,
          match verdict {
            "approval_synchronous" => "⛔ 批准同步阻塞",
            "async_partial" => "⚠️ 异步不全",
            "approval_async_all" => "✅ 全异步",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM att_async_approvals")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("approval_async_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("异步批准扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_att_async_approval_get, agentos_att_async_approval_set, "att_async_policy", att_async_value);

#[tauri::command]
pub fn agentos_att_async_approval_manage(app: AppHandle, action: String,
  agent: String, approvals: String, asyncdone: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = att_async_manage(s, &action, &agent, &approvals, &asyncdone)?;
    att_async_value(s, Some(last))
  })
}


// ---------- §83-4 状态序列化 ----------
/// 状态序列化判定（纯逻辑）。
pub fn att_state_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "state_lost_on_pause" }
  else if rate < 0.98 { "state_partial" }
  else { "state_serialized_all" }
}
value_fn!(att_state_value, "att_state_policy",
  "SELECT agent, pauses, serialized,verdict \
   FROM att_state_serializations ORDER BY created_at_ms DESC LIMIT 40",
  "状态序列化", "状态序列化未启用");
fn att_state_manage(s: &Store, action: &str, agent: &str, pauses: &str, serialized: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(pauses, 0).max(0);
      let b = pi(serialized, 0).max(0);
      let verdict = att_state_verdict(a, b);
      s.conn.execute(
        "INSERT INTO att_state_serializations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("状态序列化 {} → {}", agent,
          match verdict {
            "state_lost_on_pause" => "⛔ 暂停丢状态",
            "state_partial" => "⚠️ 序列化不全",
            "state_serialized_all" => "✅ 全序列化",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM att_state_serializations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("state_serialized_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("状态序列化扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_att_state_serialization_get, agentos_att_state_serialization_set, "att_state_policy", att_state_value);

#[tauri::command]
pub fn agentos_att_state_serialization_manage(app: AppHandle, action: String,
  agent: String, pauses: String, serialized: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = att_state_manage(s, &action, &agent, &pauses, &serialized)?;
    att_state_value(s, Some(last))
  })
}


// ---------- §83-5 例外监督 ----------
/// 例外监督判定（纯逻辑）。
pub fn att_exception_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "routine_overreviewed" }
  else if rate < 0.98 { "exception_partial" }
  else { "exception_based_all" }
}
value_fn!(att_exception_value, "att_exception_policy",
  "SELECT agent, actions, exception,verdict \
   FROM att_exception_oversights ORDER BY created_at_ms DESC LIMIT 40",
  "例外监督", "例外监督未启用");
fn att_exception_manage(s: &Store, action: &str, agent: &str, actions: &str, exception: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(actions, 0).max(0);
      let b = pi(exception, 0).max(0);
      let verdict = att_exception_verdict(a, b);
      s.conn.execute(
        "INSERT INTO att_exception_oversights VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("例外监督 {} → {}", agent,
          match verdict {
            "routine_overreviewed" => "⛔ 常规过审",
            "exception_partial" => "⚠️ 例外不全",
            "exception_based_all" => "✅ 例外监督",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM att_exception_oversights")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("exception_based_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("例外监督扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_att_exception_oversight_get, agentos_att_exception_oversight_set, "att_exception_policy", att_exception_value);

#[tauri::command]
pub fn agentos_att_exception_oversight_manage(app: AppHandle, action: String,
  agent: String, actions: String, exception: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = att_exception_manage(s, &action, &agent, &actions, &exception)?;
    att_exception_value(s, Some(last))
  })
}


// ---------- §83-6 批准质量 ----------
/// 批准质量判定（纯逻辑）。
pub fn att_quality_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "approval_count_only" }
  else if rate < 0.98 { "attquality_partial" }
  else { "approval_quality_first_all" }
}
value_fn!(att_quality_value, "att_quality_policy",
  "SELECT agent, approvals, quality,verdict \
   FROM att_approval_qualities ORDER BY created_at_ms DESC LIMIT 40",
  "批准质量", "批准质量未启用");
fn att_quality_manage(s: &Store, action: &str, agent: &str, approvals: &str, quality: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(approvals, 0).max(0);
      let b = pi(quality, 0).max(0);
      let verdict = att_quality_verdict(a, b);
      s.conn.execute(
        "INSERT INTO att_approval_qualities VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("批准质量 {} → {}", agent,
          match verdict {
            "approval_count_only" => "⛔ 只数批准量",
            "attquality_partial" => "⚠️ 质量不全",
            "approval_quality_first_all" => "✅ 质量优先",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM att_approval_qualities")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("approval_quality_first_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("批准质量扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_att_approval_quality_get, agentos_att_approval_quality_set, "att_quality_policy", att_quality_value);

#[tauri::command]
pub fn agentos_att_approval_quality_manage(app: AppHandle, action: String,
  agent: String, approvals: String, quality: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = att_quality_manage(s, &action, &agent, &approvals, &quality)?;
    att_quality_value(s, Some(last))
  })
}


// ---------- §83-7 累积暴露 ----------
/// 累积暴露判定（纯逻辑）。
pub fn att_cumulative_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "cumulative_blind" }
  else if rate < 0.98 { "cumulative_partial" }
  else { "cumulative_tracked_all" }
}
value_fn!(att_cumulative_value, "att_cumulative_policy",
  "SELECT agent, sequences, tracked,verdict \
   FROM att_cumulative_exposures ORDER BY created_at_ms DESC LIMIT 40",
  "累积暴露", "累积暴露未启用");
fn att_cumulative_manage(s: &Store, action: &str, agent: &str, sequences: &str, tracked: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(sequences, 0).max(0);
      let b = pi(tracked, 0).max(0);
      let verdict = att_cumulative_verdict(a, b);
      s.conn.execute(
        "INSERT INTO att_cumulative_exposures VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("累积暴露 {} → {}", agent,
          match verdict {
            "cumulative_blind" => "⛔ 累积盲区",
            "cumulative_partial" => "⚠️ 追踪不全",
            "cumulative_tracked_all" => "✅ 全追踪",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM att_cumulative_exposures")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("cumulative_tracked_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("累积暴露扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_att_cumulative_exposure_get, agentos_att_cumulative_exposure_set, "att_cumulative_policy", att_cumulative_value);

#[tauri::command]
pub fn agentos_att_cumulative_exposure_manage(app: AppHandle, action: String,
  agent: String, sequences: String, tracked: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = att_cumulative_manage(s, &action, &agent, &sequences, &tracked)?;
    att_cumulative_value(s, Some(last))
  })
}


// ---------- §83-8 监督四模式 ----------
/// 监督四模式判定（纯逻辑）。
pub fn att_modes_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "oversight_single_mode" }
  else if rate < 0.98 { "modes_partial" }
  else { "oversight_modes_all" }
}
value_fn!(att_modes_value, "att_modes_policy",
  "SELECT agent, modes, active,verdict \
   FROM att_oversight_modeses ORDER BY created_at_ms DESC LIMIT 40",
  "监督四模式", "监督四模式未启用");
fn att_modes_manage(s: &Store, action: &str, agent: &str, modes: &str, active: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(modes, 0).max(0);
      let b = pi(active, 0).max(0);
      let verdict = att_modes_verdict(a, b);
      s.conn.execute(
        "INSERT INTO att_oversight_modeses VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("监督四模式 {} → {}", agent,
          match verdict {
            "oversight_single_mode" => "⛔ 监督单模式",
            "modes_partial" => "⚠️ 启用不全",
            "oversight_modes_all" => "✅ 四模式齐",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM att_oversight_modeses")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("oversight_modes_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("监督四模式扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_att_oversight_modes_get, agentos_att_oversight_modes_set, "att_modes_policy", att_modes_value);

#[tauri::command]
pub fn agentos_att_oversight_modes_manage(app: AppHandle, action: String,
  agent: String, modes: String, active: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = att_modes_manage(s, &action, &agent, &modes, &active)?;
    att_modes_value(s, Some(last))
  })
}


// ---------- §83-9 计划级审查 ----------
/// 计划级审查判定（纯逻辑）。
pub fn att_planlevel_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "command_level_only" }
  else if rate < 0.98 { "planlevel_partial" }
  else { "plan_reviewed_all" }
}
value_fn!(att_planlevel_value, "att_planlevel_policy",
  "SELECT agent, plans, reviewed,verdict \
   FROM att_plan_level_reviews ORDER BY created_at_ms DESC LIMIT 40",
  "计划级审查", "计划级审查未启用");
fn att_planlevel_manage(s: &Store, action: &str, agent: &str, plans: &str, reviewed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(plans, 0).max(0);
      let b = pi(reviewed, 0).max(0);
      let verdict = att_planlevel_verdict(a, b);
      s.conn.execute(
        "INSERT INTO att_plan_level_reviews VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("计划级审查 {} → {}", agent,
          match verdict {
            "command_level_only" => "⛔ 只审命令",
            "planlevel_partial" => "⚠️ 计划审查不全",
            "plan_reviewed_all" => "✅ 全计划审",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM att_plan_level_reviews")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("plan_reviewed_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("计划级审查扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_att_plan_level_review_get, agentos_att_plan_level_review_set, "att_planlevel_policy", att_planlevel_value);

#[tauri::command]
pub fn agentos_att_plan_level_review_manage(app: AppHandle, action: String,
  agent: String, plans: String, reviewed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = att_planlevel_manage(s, &action, &agent, &plans, &reviewed)?;
    att_planlevel_value(s, Some(last))
  })
}


// ---------- §83-10 基础设施边界 ----------
/// 基础设施边界判定（纯逻辑）。
pub fn att_infra_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "boundary_prompt_only" }
  else if rate < 0.98 { "infra_partial" }
  else { "boundary_enforced_all" }
}
value_fn!(att_infra_value, "att_infra_policy",
  "SELECT agent, boundaries, enforced,verdict \
   FROM att_infra_boundaries ORDER BY created_at_ms DESC LIMIT 40",
  "基础设施边界", "基础设施边界未启用");
fn att_infra_manage(s: &Store, action: &str, agent: &str, boundaries: &str, enforced: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(boundaries, 0).max(0);
      let b = pi(enforced, 0).max(0);
      let verdict = att_infra_verdict(a, b);
      s.conn.execute(
        "INSERT INTO att_infra_boundaries VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("基础设施边界 {} → {}", agent,
          match verdict {
            "boundary_prompt_only" => "⛔ 边界靠提示",
            "infra_partial" => "⚠️ 强制不全",
            "boundary_enforced_all" => "✅ 全强制",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM att_infra_boundaries")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("boundary_enforced_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("基础设施边界扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_att_infra_boundary_get, agentos_att_infra_boundary_set, "att_infra_policy", att_infra_value);

#[tauri::command]
pub fn agentos_att_infra_boundary_manage(app: AppHandle, action: String,
  agent: String, boundaries: String, enforced: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = att_infra_manage(s, &action, &agent, &boundaries, &enforced)?;
    att_infra_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn att_budget_round81() {
    assert_eq!(att_budget_verdict(20, 14), "attention_budget_blown");
    assert_eq!(att_budget_verdict(20, 20), "attention_within_all");
    let s = Store::open_memory().unwrap();
    let r = att_budget_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "attention_budget_blown");
    let scan = att_budget_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn att_reversible_round81() {
    assert_eq!(att_reversible_verdict(20, 14), "irreversible_ungated");
    assert_eq!(att_reversible_verdict(20, 20), "reversibility_tiered_all");
    let s = Store::open_memory().unwrap();
    let r = att_reversible_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "irreversible_ungated");
    let scan = att_reversible_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn att_async_round81() {
    assert_eq!(att_async_verdict(20, 14), "approval_synchronous");
    assert_eq!(att_async_verdict(20, 20), "approval_async_all");
    let s = Store::open_memory().unwrap();
    let r = att_async_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "approval_synchronous");
    let scan = att_async_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn att_state_round81() {
    assert_eq!(att_state_verdict(20, 14), "state_lost_on_pause");
    assert_eq!(att_state_verdict(20, 20), "state_serialized_all");
    let s = Store::open_memory().unwrap();
    let r = att_state_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "state_lost_on_pause");
    let scan = att_state_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn att_exception_round81() {
    assert_eq!(att_exception_verdict(20, 14), "routine_overreviewed");
    assert_eq!(att_exception_verdict(20, 20), "exception_based_all");
    let s = Store::open_memory().unwrap();
    let r = att_exception_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "routine_overreviewed");
    let scan = att_exception_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn att_quality_round81() {
    assert_eq!(att_quality_verdict(20, 14), "approval_count_only");
    assert_eq!(att_quality_verdict(20, 20), "approval_quality_first_all");
    let s = Store::open_memory().unwrap();
    let r = att_quality_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "approval_count_only");
    let scan = att_quality_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn att_cumulative_round81() {
    assert_eq!(att_cumulative_verdict(20, 14), "cumulative_blind");
    assert_eq!(att_cumulative_verdict(20, 20), "cumulative_tracked_all");
    let s = Store::open_memory().unwrap();
    let r = att_cumulative_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "cumulative_blind");
    let scan = att_cumulative_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn att_modes_round81() {
    assert_eq!(att_modes_verdict(20, 14), "oversight_single_mode");
    assert_eq!(att_modes_verdict(20, 20), "oversight_modes_all");
    let s = Store::open_memory().unwrap();
    let r = att_modes_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "oversight_single_mode");
    let scan = att_modes_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn att_planlevel_round81() {
    assert_eq!(att_planlevel_verdict(20, 14), "command_level_only");
    assert_eq!(att_planlevel_verdict(20, 20), "plan_reviewed_all");
    let s = Store::open_memory().unwrap();
    let r = att_planlevel_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "command_level_only");
    let scan = att_planlevel_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn att_infra_round81() {
    assert_eq!(att_infra_verdict(20, 14), "boundary_prompt_only");
    assert_eq!(att_infra_verdict(20, 20), "boundary_enforced_all");
    let s = Store::open_memory().unwrap();
    let r = att_infra_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "boundary_prompt_only");
    let scan = att_infra_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
