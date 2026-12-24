//! 第101轮（2026-12-24，§103 十项）：任务规格明确、角色边界清晰、完成定义核验、推理动作一致、澄清请求触发、少数信号保留、错误恢复闭环、共享状态同步、关键消息确认、独立验证执行。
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


// ---------- §103-1 任务规格明确 ----------
/// 任务规格明确判定（纯逻辑）。
pub fn sv_specclarity_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sv_specclarity_value, "sv_specclarity_policy",
  "SELECT agent, specs, defined,verdict \
   FROM sv_specification_clarities ORDER BY created_at_ms DESC LIMIT 40",
  "任务规格明确", "任务规格明确未启用");
fn sv_specclarity_manage(s: &Store, action: &str, agent: &str, specs: &str, defined: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(specs, 0).max(0);
      let b = pi(defined, 0).max(0);
      let verdict = sv_specclarity_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sv_specification_clarities VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("任务规格明确 {} → {}", agent,
          match verdict {
            "bad" => "规格含糊致失败",
            "mid" => "定义覆盖不全",
            "good" => "规格明确完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sv_specification_clarities")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("任务规格明确扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sv_specification_clarity_get, agentos_sv_specification_clarity_set, "sv_specclarity_policy", sv_specclarity_value);

#[tauri::command]
pub fn agentos_sv_specification_clarity_manage(app: AppHandle, action: String,
  agent: String, specs: String, defined: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sv_specclarity_manage(s, &action, &agent, &specs, &defined)?;
    sv_specclarity_value(s, Some(last))
  })
}


// ---------- §103-2 角色边界清晰 ----------
/// 角色边界清晰判定（纯逻辑）。
pub fn sv_roleboundary_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sv_roleboundary_value, "sv_roleboundary_policy",
  "SELECT agent, roles, bounded,verdict \
   FROM sv_role_boundaries ORDER BY created_at_ms DESC LIMIT 40",
  "角色边界清晰", "角色边界清晰未启用");
fn sv_roleboundary_manage(s: &Store, action: &str, agent: &str, roles: &str, bounded: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(roles, 0).max(0);
      let b = pi(bounded, 0).max(0);
      let verdict = sv_roleboundary_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sv_role_boundaries VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("角色边界清晰 {} → {}", agent,
          match verdict {
            "bad" => "角色重叠抢活",
            "mid" => "界定覆盖不全",
            "good" => "角色边界完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sv_role_boundaries")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("角色边界清晰扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sv_role_boundary_get, agentos_sv_role_boundary_set, "sv_roleboundary_policy", sv_roleboundary_value);

#[tauri::command]
pub fn agentos_sv_role_boundary_manage(app: AppHandle, action: String,
  agent: String, roles: String, bounded: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sv_roleboundary_manage(s, &action, &agent, &roles, &bounded)?;
    sv_roleboundary_value(s, Some(last))
  })
}


// ---------- §103-3 完成定义核验 ----------
/// 完成定义核验判定（纯逻辑）。
pub fn sv_donedef_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sv_donedef_value, "sv_donedef_policy",
  "SELECT agent, tasks, checked,verdict \
   FROM sv_done_definition_checks ORDER BY created_at_ms DESC LIMIT 40",
  "完成定义核验", "完成定义核验未启用");
fn sv_donedef_manage(s: &Store, action: &str, agent: &str, tasks: &str, checked: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tasks, 0).max(0);
      let b = pi(checked, 0).max(0);
      let verdict = sv_donedef_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sv_done_definition_checks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("完成定义核验 {} → {}", agent,
          match verdict {
            "bad" => "不知何时停止",
            "mid" => "核验覆盖不全",
            "good" => "完成核验完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sv_done_definition_checks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("完成定义核验扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sv_done_definition_check_get, agentos_sv_done_definition_check_set, "sv_donedef_policy", sv_donedef_value);

#[tauri::command]
pub fn agentos_sv_done_definition_check_manage(app: AppHandle, action: String,
  agent: String, tasks: String, checked: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sv_donedef_manage(s, &action, &agent, &tasks, &checked)?;
    sv_donedef_value(s, Some(last))
  })
}


// ---------- §103-4 推理动作一致 ----------
/// 推理动作一致判定（纯逻辑）。
pub fn sv_reasonact_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sv_reasonact_value, "sv_reasonact_policy",
  "SELECT agent, steps, matched,verdict \
   FROM sv_reasoning_action_matches ORDER BY created_at_ms DESC LIMIT 40",
  "推理动作一致", "推理动作一致未启用");
fn sv_reasonact_manage(s: &Store, action: &str, agent: &str, steps: &str, matched: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(steps, 0).max(0);
      let b = pi(matched, 0).max(0);
      let verdict = sv_reasonact_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sv_reasoning_action_matches VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("推理动作一致 {} → {}", agent,
          match verdict {
            "bad" => "说一套做一套",
            "mid" => "一致覆盖不全",
            "good" => "言行一致完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sv_reasoning_action_matches")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("推理动作一致扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sv_reasoning_action_match_get, agentos_sv_reasoning_action_match_set, "sv_reasonact_policy", sv_reasonact_value);

#[tauri::command]
pub fn agentos_sv_reasoning_action_match_manage(app: AppHandle, action: String,
  agent: String, steps: String, matched: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sv_reasonact_manage(s, &action, &agent, &steps, &matched)?;
    sv_reasonact_value(s, Some(last))
  })
}


// ---------- §103-5 澄清请求触发 ----------
/// 澄清请求触发判定（纯逻辑）。
pub fn sv_clarify_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sv_clarify_value, "sv_clarify_policy",
  "SELECT agent, cases, asked,verdict \
   FROM sv_clarification_requests ORDER BY created_at_ms DESC LIMIT 40",
  "澄清请求触发", "澄清请求触发未启用");
fn sv_clarify_manage(s: &Store, action: &str, agent: &str, cases: &str, asked: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(cases, 0).max(0);
      let b = pi(asked, 0).max(0);
      let verdict = sv_clarify_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sv_clarification_requests VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("澄清请求触发 {} → {}", agent,
          match verdict {
            "bad" => "不问就猜",
            "mid" => "发问覆盖不全",
            "good" => "澄清触发完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sv_clarification_requests")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("澄清请求触发扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sv_clarification_request_get, agentos_sv_clarification_request_set, "sv_clarify_policy", sv_clarify_value);

#[tauri::command]
pub fn agentos_sv_clarification_request_manage(app: AppHandle, action: String,
  agent: String, cases: String, asked: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sv_clarify_manage(s, &action, &agent, &cases, &asked)?;
    sv_clarify_value(s, Some(last))
  })
}


// ---------- §103-6 少数信号保留 ----------
/// 少数信号保留判定（纯逻辑）。
pub fn sv_minority_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sv_minority_value, "sv_minority_policy",
  "SELECT agent, signals, reviewed,verdict \
   FROM sv_minority_signal_retentions ORDER BY created_at_ms DESC LIMIT 40",
  "少数信号保留", "少数信号保留未启用");
fn sv_minority_manage(s: &Store, action: &str, agent: &str, signals: &str, reviewed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(signals, 0).max(0);
      let b = pi(reviewed, 0).max(0);
      let verdict = sv_minority_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sv_minority_signal_retentions VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("少数信号保留 {} → {}", agent,
          match verdict {
            "bad" => "正确少数被压制",
            "mid" => "复核覆盖不全",
            "good" => "少数保留完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sv_minority_signal_retentions")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("少数信号保留扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sv_minority_signal_retention_get, agentos_sv_minority_signal_retention_set, "sv_minority_policy", sv_minority_value);

#[tauri::command]
pub fn agentos_sv_minority_signal_retention_manage(app: AppHandle, action: String,
  agent: String, signals: String, reviewed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sv_minority_manage(s, &action, &agent, &signals, &reviewed)?;
    sv_minority_value(s, Some(last))
  })
}


// ---------- §103-7 错误恢复闭环 ----------
/// 错误恢复闭环判定（纯逻辑）。
pub fn sv_errrecover_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sv_errrecover_value, "sv_errrecover_policy",
  "SELECT agent, errors, corrected,verdict \
   FROM sv_error_recovery_closures ORDER BY created_at_ms DESC LIMIT 40",
  "错误恢复闭环", "错误恢复闭环未启用");
fn sv_errrecover_manage(s: &Store, action: &str, agent: &str, errors: &str, corrected: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(errors, 0).max(0);
      let b = pi(corrected, 0).max(0);
      let verdict = sv_errrecover_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sv_error_recovery_closures VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("错误恢复闭环 {} → {}", agent,
          match verdict {
            "bad" => "错误无人纠正",
            "mid" => "纠正覆盖不全",
            "good" => "恢复闭环完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sv_error_recovery_closures")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("错误恢复闭环扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sv_error_recovery_closure_get, agentos_sv_error_recovery_closure_set, "sv_errrecover_policy", sv_errrecover_value);

#[tauri::command]
pub fn agentos_sv_error_recovery_closure_manage(app: AppHandle, action: String,
  agent: String, errors: String, corrected: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sv_errrecover_manage(s, &action, &agent, &errors, &corrected)?;
    sv_errrecover_value(s, Some(last))
  })
}


// ---------- §103-8 共享状态同步 ----------
/// 共享状态同步判定（纯逻辑）。
pub fn sv_statesync_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sv_statesync_value, "sv_statesync_policy",
  "SELECT agent, states, synced,verdict \
   FROM sv_shared_state_syncs ORDER BY created_at_ms DESC LIMIT 40",
  "共享状态同步", "共享状态同步未启用");
fn sv_statesync_manage(s: &Store, action: &str, agent: &str, states: &str, synced: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(states, 0).max(0);
      let b = pi(synced, 0).max(0);
      let verdict = sv_statesync_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sv_shared_state_syncs VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("共享状态同步 {} → {}", agent,
          match verdict {
            "bad" => "状态漂移不一致",
            "mid" => "同步覆盖不全",
            "good" => "状态同步完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sv_shared_state_syncs")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("共享状态同步扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sv_shared_state_sync_get, agentos_sv_shared_state_sync_set, "sv_statesync_policy", sv_statesync_value);

#[tauri::command]
pub fn agentos_sv_shared_state_sync_manage(app: AppHandle, action: String,
  agent: String, states: String, synced: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sv_statesync_manage(s, &action, &agent, &states, &synced)?;
    sv_statesync_value(s, Some(last))
  })
}


// ---------- §103-9 关键消息确认 ----------
/// 关键消息确认判定（纯逻辑）。
pub fn sv_msgack_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sv_msgack_value, "sv_msgack_policy",
  "SELECT agent, messages, acked,verdict \
   FROM sv_critical_message_acks ORDER BY created_at_ms DESC LIMIT 40",
  "关键消息确认", "关键消息确认未启用");
fn sv_msgack_manage(s: &Store, action: &str, agent: &str, messages: &str, acked: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(messages, 0).max(0);
      let b = pi(acked, 0).max(0);
      let verdict = sv_msgack_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sv_critical_message_acks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("关键消息确认 {} → {}", agent,
          match verdict {
            "bad" => "关键消息丢失",
            "mid" => "确认覆盖不全",
            "good" => "消息确认完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sv_critical_message_acks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("关键消息确认扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sv_critical_message_ack_get, agentos_sv_critical_message_ack_set, "sv_msgack_policy", sv_msgack_value);

#[tauri::command]
pub fn agentos_sv_critical_message_ack_manage(app: AppHandle, action: String,
  agent: String, messages: String, acked: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sv_msgack_manage(s, &action, &agent, &messages, &acked)?;
    sv_msgack_value(s, Some(last))
  })
}


// ---------- §103-10 独立验证执行 ----------
/// 独立验证执行判定（纯逻辑）。
pub fn sv_indepverify_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sv_indepverify_value, "sv_indepverify_policy",
  "SELECT agent, outputs, verified,verdict \
   FROM sv_independent_verifications ORDER BY created_at_ms DESC LIMIT 40",
  "独立验证执行", "独立验证执行未启用");
fn sv_indepverify_manage(s: &Store, action: &str, agent: &str, outputs: &str, verified: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(outputs, 0).max(0);
      let b = pi(verified, 0).max(0);
      let verdict = sv_indepverify_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sv_independent_verifications VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("独立验证执行 {} → {}", agent,
          match verdict {
            "bad" => "自证成功无人查",
            "mid" => "核验覆盖不全",
            "good" => "独立验证完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sv_independent_verifications")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("独立验证执行扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sv_independent_verification_get, agentos_sv_independent_verification_set, "sv_indepverify_policy", sv_indepverify_value);

#[tauri::command]
pub fn agentos_sv_independent_verification_manage(app: AppHandle, action: String,
  agent: String, outputs: String, verified: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sv_indepverify_manage(s, &action, &agent, &outputs, &verified)?;
    sv_indepverify_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn sv_specclarity_round101() {
    assert_eq!(sv_specclarity_verdict(20, 14), "bad");
    assert_eq!(sv_specclarity_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sv_specclarity_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sv_specclarity_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sv_roleboundary_round101() {
    assert_eq!(sv_roleboundary_verdict(20, 14), "bad");
    assert_eq!(sv_roleboundary_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sv_roleboundary_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sv_roleboundary_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sv_donedef_round101() {
    assert_eq!(sv_donedef_verdict(20, 14), "bad");
    assert_eq!(sv_donedef_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sv_donedef_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sv_donedef_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sv_reasonact_round101() {
    assert_eq!(sv_reasonact_verdict(20, 14), "bad");
    assert_eq!(sv_reasonact_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sv_reasonact_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sv_reasonact_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sv_clarify_round101() {
    assert_eq!(sv_clarify_verdict(20, 14), "bad");
    assert_eq!(sv_clarify_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sv_clarify_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sv_clarify_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sv_minority_round101() {
    assert_eq!(sv_minority_verdict(20, 14), "bad");
    assert_eq!(sv_minority_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sv_minority_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sv_minority_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sv_errrecover_round101() {
    assert_eq!(sv_errrecover_verdict(20, 14), "bad");
    assert_eq!(sv_errrecover_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sv_errrecover_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sv_errrecover_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sv_statesync_round101() {
    assert_eq!(sv_statesync_verdict(20, 14), "bad");
    assert_eq!(sv_statesync_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sv_statesync_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sv_statesync_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sv_msgack_round101() {
    assert_eq!(sv_msgack_verdict(20, 14), "bad");
    assert_eq!(sv_msgack_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sv_msgack_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sv_msgack_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sv_indepverify_round101() {
    assert_eq!(sv_indepverify_verdict(20, 14), "bad");
    assert_eq!(sv_indepverify_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sv_indepverify_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sv_indepverify_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
