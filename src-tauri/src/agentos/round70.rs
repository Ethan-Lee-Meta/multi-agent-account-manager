//! 第70轮（2026-12-24，§72 十项）：行为包版本、变更分级、提示不可变、评测门禁、预演环境、金丝雀发布、整包回滚、变更记录、运行版本日志、紧急变更复审。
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

// ---------- §72-1 行为包版本 ----------
/// 行为包版本判定（纯逻辑）。
pub fn change_bundle_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bundle_unversioned" }
  else if rate < 0.98 { "bundle_version_partial" }
  else { "bundle_versioned_all" }
}
value_fn!(change_bundle_value, "change_bundle_policy",
  "SELECT agent, bundles, versioned,verdict \
   FROM change_release_bundles ORDER BY created_at_ms DESC LIMIT 40",
  "行为包版本", "行为包版本未启用");
fn change_bundle_manage(s: &Store, action: &str, agent: &str, bundles: &str, versioned: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(bundles, 0).max(0);
      let b = pi(versioned, 0).max(0);
      let verdict = change_bundle_verdict(a, b);
      s.conn.execute(
        "INSERT INTO change_release_bundles VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("行为包版本 {} → {}", agent,
          match verdict {
            "bundle_unversioned" => "⛔ 未版本化",
            "bundle_version_partial" => "⚠️ 版本不全",
            "bundle_versioned_all" => "✅ 全版本化",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM change_release_bundles")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("bundle_versioned_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("行为包版本扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_change_release_bundle_get, agentos_change_release_bundle_set, "change_bundle_policy", change_bundle_value);

#[tauri::command]
pub fn agentos_change_release_bundle_manage(app: AppHandle, action: String,
  agent: String, bundles: String, versioned: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = change_bundle_manage(s, &action, &agent, &bundles, &versioned)?;
    change_bundle_value(s, Some(last))
  })
}

// ---------- §72-2 变更分级 ----------
/// 变更分级判定（纯逻辑）。
pub fn change_tier_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "change_untiered" }
  else if rate < 0.98 { "tiering_partial" }
  else { "tiered_all" }
}
value_fn!(change_tier_value, "change_tier_policy",
  "SELECT agent, changes, tiered,verdict \
   FROM change_risk_tierings ORDER BY created_at_ms DESC LIMIT 40",
  "变更分级", "变更分级未启用");
fn change_tier_manage(s: &Store, action: &str, agent: &str, changes: &str, tiered: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(changes, 0).max(0);
      let b = pi(tiered, 0).max(0);
      let verdict = change_tier_verdict(a, b);
      s.conn.execute(
        "INSERT INTO change_risk_tierings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("变更分级 {} → {}", agent,
          match verdict {
            "change_untiered" => "⛔ 未分级",
            "tiering_partial" => "⚠️ 分级不全",
            "tiered_all" => "✅ 全分级",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM change_risk_tierings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("tiered_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("变更分级扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_change_risk_tiering_get, agentos_change_risk_tiering_set, "change_tier_policy", change_tier_value);

#[tauri::command]
pub fn agentos_change_risk_tiering_manage(app: AppHandle, action: String,
  agent: String, changes: String, tiered: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = change_tier_manage(s, &action, &agent, &changes, &tiered)?;
    change_tier_value(s, Some(last))
  })
}

// ---------- §72-3 提示不可变 ----------
/// 提示不可变判定（纯逻辑）。
pub fn change_prompt_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "prompt_edited_live" }
  else if rate < 0.98 { "prompt_log_partial" }
  else { "prompt_logged_all" }
}
value_fn!(change_prompt_value, "change_prompt_policy",
  "SELECT agent, versions, logged,verdict \
   FROM change_prompt_immutabilities ORDER BY created_at_ms DESC LIMIT 40",
  "提示不可变", "提示不可变未启用");
fn change_prompt_manage(s: &Store, action: &str, agent: &str, versions: &str, logged: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(versions, 0).max(0);
      let b = pi(logged, 0).max(0);
      let verdict = change_prompt_verdict(a, b);
      s.conn.execute(
        "INSERT INTO change_prompt_immutabilities VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("提示不可变 {} → {}", agent,
          match verdict {
            "prompt_edited_live" => "⛔ 线上直改",
            "prompt_log_partial" => "⚠️ 记录不全",
            "prompt_logged_all" => "✅ 全记录",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM change_prompt_immutabilities")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("prompt_logged_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("提示不可变扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_change_prompt_immutability_get, agentos_change_prompt_immutability_set, "change_prompt_policy", change_prompt_value);

#[tauri::command]
pub fn agentos_change_prompt_immutability_manage(app: AppHandle, action: String,
  agent: String, versions: String, logged: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = change_prompt_manage(s, &action, &agent, &versions, &logged)?;
    change_prompt_value(s, Some(last))
  })
}

// ---------- §72-4 评测门禁 ----------
/// 评测门禁判定（纯逻辑）。
pub fn change_eval_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "eval_gate_skipped" }
  else if rate < 0.98 { "eval_gate_partial" }
  else { "eval_gated_all" }
}
value_fn!(change_eval_value, "change_eval_policy",
  "SELECT agent, changes, gated,verdict \
   FROM change_eval_gates ORDER BY created_at_ms DESC LIMIT 40",
  "评测门禁", "评测门禁未启用");
fn change_eval_manage(s: &Store, action: &str, agent: &str, changes: &str, gated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(changes, 0).max(0);
      let b = pi(gated, 0).max(0);
      let verdict = change_eval_verdict(a, b);
      s.conn.execute(
        "INSERT INTO change_eval_gates VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("评测门禁 {} → {}", agent,
          match verdict {
            "eval_gate_skipped" => "⛔ 跳过门禁",
            "eval_gate_partial" => "⚠️ 门禁不全",
            "eval_gated_all" => "✅ 全过门禁",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM change_eval_gates")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("eval_gated_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("评测门禁扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_change_eval_gate_get, agentos_change_eval_gate_set, "change_eval_policy", change_eval_value);

#[tauri::command]
pub fn agentos_change_eval_gate_manage(app: AppHandle, action: String,
  agent: String, changes: String, gated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = change_eval_manage(s, &action, &agent, &changes, &gated)?;
    change_eval_value(s, Some(last))
  })
}

// ---------- §72-5 预演环境 ----------
/// 预演环境判定（纯逻辑）。
pub fn change_stage_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "staging_skipped" }
  else if rate < 0.98 { "staging_partial" }
  else { "staged_all" }
}
value_fn!(change_stage_value, "change_stage_policy",
  "SELECT agent, changes, staged,verdict \
   FROM change_staging_validations ORDER BY created_at_ms DESC LIMIT 40",
  "预演环境", "预演环境未启用");
fn change_stage_manage(s: &Store, action: &str, agent: &str, changes: &str, staged: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(changes, 0).max(0);
      let b = pi(staged, 0).max(0);
      let verdict = change_stage_verdict(a, b);
      s.conn.execute(
        "INSERT INTO change_staging_validations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("预演环境 {} → {}", agent,
          match verdict {
            "staging_skipped" => "⛔ 跳过预演",
            "staging_partial" => "⚠️ 预演不全",
            "staged_all" => "✅ 全预演",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM change_staging_validations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("staged_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("预演环境扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_change_staging_validation_get, agentos_change_staging_validation_set, "change_stage_policy", change_stage_value);

#[tauri::command]
pub fn agentos_change_staging_validation_manage(app: AppHandle, action: String,
  agent: String, changes: String, staged: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = change_stage_manage(s, &action, &agent, &changes, &staged)?;
    change_stage_value(s, Some(last))
  })
}

// ---------- §72-6 金丝雀发布 ----------
/// 金丝雀发布判定（纯逻辑）。
pub fn change_canary_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "canary_skipped" }
  else if rate < 0.98 { "canary_partial" }
  else { "canaried_all" }
}
value_fn!(change_canary_value, "change_canary_policy",
  "SELECT agent, releases, canaried,verdict \
   FROM change_canary_rollouts ORDER BY created_at_ms DESC LIMIT 40",
  "金丝雀发布", "金丝雀发布未启用");
fn change_canary_manage(s: &Store, action: &str, agent: &str, releases: &str, canaried: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(releases, 0).max(0);
      let b = pi(canaried, 0).max(0);
      let verdict = change_canary_verdict(a, b);
      s.conn.execute(
        "INSERT INTO change_canary_rollouts VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("金丝雀发布 {} → {}", agent,
          match verdict {
            "canary_skipped" => "⛔ 跳过金丝雀",
            "canary_partial" => "⚠️ 金丝雀不全",
            "canaried_all" => "✅ 全金丝雀",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM change_canary_rollouts")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("canaried_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("金丝雀发布扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_change_canary_rollout_get, agentos_change_canary_rollout_set, "change_canary_policy", change_canary_value);

#[tauri::command]
pub fn agentos_change_canary_rollout_manage(app: AppHandle, action: String,
  agent: String, releases: String, canaried: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = change_canary_manage(s, &action, &agent, &releases, &canaried)?;
    change_canary_value(s, Some(last))
  })
}

// ---------- §72-7 整包回滚 ----------
/// 整包回滚判定（纯逻辑）。
pub fn change_roll_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "rollback_untested" }
  else if rate < 0.98 { "rollback_test_partial" }
  else { "rollback_tested_all" }
}
value_fn!(change_roll_value, "change_roll_policy",
  "SELECT agent, releases, tested,verdict \
   FROM change_bundle_rollbacks ORDER BY created_at_ms DESC LIMIT 40",
  "整包回滚", "整包回滚未启用");
fn change_roll_manage(s: &Store, action: &str, agent: &str, releases: &str, tested: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(releases, 0).max(0);
      let b = pi(tested, 0).max(0);
      let verdict = change_roll_verdict(a, b);
      s.conn.execute(
        "INSERT INTO change_bundle_rollbacks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("整包回滚 {} → {}", agent,
          match verdict {
            "rollback_untested" => "⛔ 回滚未测",
            "rollback_test_partial" => "⚠️ 实测不全",
            "rollback_tested_all" => "✅ 全实测",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM change_bundle_rollbacks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("rollback_tested_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("整包回滚扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_change_bundle_rollback_get, agentos_change_bundle_rollback_set, "change_roll_policy", change_roll_value);

#[tauri::command]
pub fn agentos_change_bundle_rollback_manage(app: AppHandle, action: String,
  agent: String, releases: String, tested: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = change_roll_manage(s, &action, &agent, &releases, &tested)?;
    change_roll_value(s, Some(last))
  })
}

// ---------- §72-8 变更记录 ----------
/// 变更记录判定（纯逻辑）。
pub fn change_rec_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "change_unrecorded" }
  else if rate < 0.98 { "record_partial" }
  else { "recorded_all" }
}
value_fn!(change_rec_value, "change_rec_policy",
  "SELECT agent, changes, recorded,verdict \
   FROM change_record_completenesses ORDER BY created_at_ms DESC LIMIT 40",
  "变更记录", "变更记录未启用");
fn change_rec_manage(s: &Store, action: &str, agent: &str, changes: &str, recorded: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(changes, 0).max(0);
      let b = pi(recorded, 0).max(0);
      let verdict = change_rec_verdict(a, b);
      s.conn.execute(
        "INSERT INTO change_record_completenesses VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("变更记录 {} → {}", agent,
          match verdict {
            "change_unrecorded" => "⛔ 无记录",
            "record_partial" => "⚠️ 记录不全",
            "recorded_all" => "✅ 全记录",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM change_record_completenesses")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("recorded_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("变更记录扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_change_record_completeness_get, agentos_change_record_completeness_set, "change_rec_policy", change_rec_value);

#[tauri::command]
pub fn agentos_change_record_completeness_manage(app: AppHandle, action: String,
  agent: String, changes: String, recorded: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = change_rec_manage(s, &action, &agent, &changes, &recorded)?;
    change_rec_value(s, Some(last))
  })
}

// ---------- §72-9 运行版本日志 ----------
/// 运行版本日志判定（纯逻辑）。
pub fn change_runlog_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "run_version_unknown" }
  else if rate < 0.98 { "run_log_partial" }
  else { "run_logged_all" }
}
value_fn!(change_runlog_value, "change_runlog_policy",
  "SELECT agent, runs, logged,verdict \
   FROM change_run_version_logs ORDER BY created_at_ms DESC LIMIT 40",
  "运行版本日志", "运行版本日志未启用");
fn change_runlog_manage(s: &Store, action: &str, agent: &str, runs: &str, logged: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(runs, 0).max(0);
      let b = pi(logged, 0).max(0);
      let verdict = change_runlog_verdict(a, b);
      s.conn.execute(
        "INSERT INTO change_run_version_logs VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("运行版本日志 {} → {}", agent,
          match verdict {
            "run_version_unknown" => "⛔ 版本不明",
            "run_log_partial" => "⚠️ 记录不全",
            "run_logged_all" => "✅ 全记录",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM change_run_version_logs")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("run_logged_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("运行版本日志扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_change_run_version_log_get, agentos_change_run_version_log_set, "change_runlog_policy", change_runlog_value);

#[tauri::command]
pub fn agentos_change_run_version_log_manage(app: AppHandle, action: String,
  agent: String, runs: String, logged: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = change_runlog_manage(s, &action, &agent, &runs, &logged)?;
    change_runlog_value(s, Some(last))
  })
}

// ---------- §72-10 紧急变更复审 ----------
/// 紧急变更复审判定（纯逻辑）。
pub fn change_emerg_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "emergency_unreviewed" }
  else if rate < 0.98 { "emergency_review_partial" }
  else { "emergency_reviewed_all" }
}
value_fn!(change_emerg_value, "change_emerg_policy",
  "SELECT agent, changes, reviewed,verdict \
   FROM change_emergency_reviews ORDER BY created_at_ms DESC LIMIT 40",
  "紧急变更复审", "紧急变更复审未启用");
fn change_emerg_manage(s: &Store, action: &str, agent: &str, changes: &str, reviewed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(changes, 0).max(0);
      let b = pi(reviewed, 0).max(0);
      let verdict = change_emerg_verdict(a, b);
      s.conn.execute(
        "INSERT INTO change_emergency_reviews VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("紧急变更复审 {} → {}", agent,
          match verdict {
            "emergency_unreviewed" => "⛔ 未复审",
            "emergency_review_partial" => "⚠️ 复审不全",
            "emergency_reviewed_all" => "✅ 全复审",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM change_emergency_reviews")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("emergency_reviewed_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("紧急变更复审扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_change_emergency_review_get, agentos_change_emergency_review_set, "change_emerg_policy", change_emerg_value);

#[tauri::command]
pub fn agentos_change_emergency_review_manage(app: AppHandle, action: String,
  agent: String, changes: String, reviewed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = change_emerg_manage(s, &action, &agent, &changes, &reviewed)?;
    change_emerg_value(s, Some(last))
  })
}

#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn change_bundle_round70() {
    assert_eq!(change_bundle_verdict(20, 14), "bundle_unversioned");
    assert_eq!(change_bundle_verdict(20, 20), "bundle_versioned_all");
    let s = Store::open_memory().unwrap();
    let r = change_bundle_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bundle_unversioned");
    let scan = change_bundle_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn change_tier_round70() {
    assert_eq!(change_tier_verdict(20, 14), "change_untiered");
    assert_eq!(change_tier_verdict(20, 20), "tiered_all");
    let s = Store::open_memory().unwrap();
    let r = change_tier_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "change_untiered");
    let scan = change_tier_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn change_prompt_round70() {
    assert_eq!(change_prompt_verdict(20, 14), "prompt_edited_live");
    assert_eq!(change_prompt_verdict(20, 20), "prompt_logged_all");
    let s = Store::open_memory().unwrap();
    let r = change_prompt_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "prompt_edited_live");
    let scan = change_prompt_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn change_eval_round70() {
    assert_eq!(change_eval_verdict(20, 14), "eval_gate_skipped");
    assert_eq!(change_eval_verdict(20, 20), "eval_gated_all");
    let s = Store::open_memory().unwrap();
    let r = change_eval_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "eval_gate_skipped");
    let scan = change_eval_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn change_stage_round70() {
    assert_eq!(change_stage_verdict(20, 14), "staging_skipped");
    assert_eq!(change_stage_verdict(20, 20), "staged_all");
    let s = Store::open_memory().unwrap();
    let r = change_stage_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "staging_skipped");
    let scan = change_stage_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn change_canary_round70() {
    assert_eq!(change_canary_verdict(20, 14), "canary_skipped");
    assert_eq!(change_canary_verdict(20, 20), "canaried_all");
    let s = Store::open_memory().unwrap();
    let r = change_canary_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "canary_skipped");
    let scan = change_canary_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn change_roll_round70() {
    assert_eq!(change_roll_verdict(20, 14), "rollback_untested");
    assert_eq!(change_roll_verdict(20, 20), "rollback_tested_all");
    let s = Store::open_memory().unwrap();
    let r = change_roll_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "rollback_untested");
    let scan = change_roll_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn change_rec_round70() {
    assert_eq!(change_rec_verdict(20, 14), "change_unrecorded");
    assert_eq!(change_rec_verdict(20, 20), "recorded_all");
    let s = Store::open_memory().unwrap();
    let r = change_rec_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "change_unrecorded");
    let scan = change_rec_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn change_runlog_round70() {
    assert_eq!(change_runlog_verdict(20, 14), "run_version_unknown");
    assert_eq!(change_runlog_verdict(20, 20), "run_logged_all");
    let s = Store::open_memory().unwrap();
    let r = change_runlog_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "run_version_unknown");
    let scan = change_runlog_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn change_emerg_round70() {
    assert_eq!(change_emerg_verdict(20, 14), "emergency_unreviewed");
    assert_eq!(change_emerg_verdict(20, 20), "emergency_reviewed_all");
    let s = Store::open_memory().unwrap();
    let r = change_emerg_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "emergency_unreviewed");
    let scan = change_emerg_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
