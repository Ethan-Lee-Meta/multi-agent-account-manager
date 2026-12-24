//! 第67轮（2026-12-24，§69 十项）：权利告知、按需解释、证据可达、人工复议、临时保护、纠正传播、救济权限、申诉独立、结果学习、申诉演练。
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


// ---------- §69-1 权利告知 ----------
/// 权利告知判定（纯逻辑）。
pub fn redress_notice_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "rights_unnoticed" }
  else if rate < 0.98 { "notice_partial" }
  else { "noticed_all" }
}
value_fn!(redress_notice_value, "redress_notice_policy",
  "SELECT agent, decisions, noticed,verdict \
   FROM redress_notice_rights ORDER BY created_at_ms DESC LIMIT 40",
  "权利告知", "权利告知未启用");
fn redress_notice_manage(s: &Store, action: &str, agent: &str, decisions: &str, noticed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(decisions, 0).max(0);
      let b = pi(noticed, 0).max(0);
      let verdict = redress_notice_verdict(a, b);
      s.conn.execute(
        "INSERT INTO redress_notice_rights VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("权利告知 {} → {}", agent,
          match verdict {
            "rights_unnoticed" => "⛔ 未告知",
            "notice_partial" => "⚠️ 告知不全",
            "noticed_all" => "✅ 全告知",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM redress_notice_rights")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("noticed_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("权利告知扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_redress_notice_rights_get, agentos_redress_notice_rights_set, "redress_notice_policy", redress_notice_value);

#[tauri::command]
pub fn agentos_redress_notice_rights_manage(app: AppHandle, action: String,
  agent: String, decisions: String, noticed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = redress_notice_manage(s, &action, &agent, &decisions, &noticed)?;
    redress_notice_value(s, Some(last))
  })
}

// ---------- §69-2 按需解释 ----------
/// 按需解释判定（纯逻辑）。
pub fn redress_explain_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "explanation_unavailable" }
  else if rate < 0.98 { "explanation_partial" }
  else { "explained_all" }
}
value_fn!(redress_explain_value, "redress_explain_policy",
  "SELECT agent, requests, explained,verdict \
   FROM redress_explanation_demands ORDER BY created_at_ms DESC LIMIT 40",
  "按需解释", "按需解释未启用");
fn redress_explain_manage(s: &Store, action: &str, agent: &str, requests: &str, explained: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(requests, 0).max(0);
      let b = pi(explained, 0).max(0);
      let verdict = redress_explain_verdict(a, b);
      s.conn.execute(
        "INSERT INTO redress_explanation_demands VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("按需解释 {} → {}", agent,
          match verdict {
            "explanation_unavailable" => "⛔ 无法解释",
            "explanation_partial" => "⚠️ 解释不全",
            "explained_all" => "✅ 全解释",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM redress_explanation_demands")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("explained_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("按需解释扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_redress_explanation_demand_get, agentos_redress_explanation_demand_set, "redress_explain_policy", redress_explain_value);

#[tauri::command]
pub fn agentos_redress_explanation_demand_manage(app: AppHandle, action: String,
  agent: String, requests: String, explained: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = redress_explain_manage(s, &action, &agent, &requests, &explained)?;
    redress_explain_value(s, Some(last))
  })
}

// ---------- §69-3 证据可达 ----------
/// 证据可达判定（纯逻辑）。
pub fn redress_evidence_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "evidence_blocked" }
  else if rate < 0.98 { "evidence_partial" }
  else { "evidence_accessible_all" }
}
value_fn!(redress_evidence_value, "redress_evidence_policy",
  "SELECT agent, cases, accessible,verdict \
   FROM redress_evidence_accesses ORDER BY created_at_ms DESC LIMIT 40",
  "证据可达", "证据可达未启用");
fn redress_evidence_manage(s: &Store, action: &str, agent: &str, cases: &str, accessible: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(cases, 0).max(0);
      let b = pi(accessible, 0).max(0);
      let verdict = redress_evidence_verdict(a, b);
      s.conn.execute(
        "INSERT INTO redress_evidence_accesses VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("证据可达 {} → {}", agent,
          match verdict {
            "evidence_blocked" => "⛔ 证据阻断",
            "evidence_partial" => "⚠️ 可达不全",
            "evidence_accessible_all" => "✅ 全可达",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM redress_evidence_accesses")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("evidence_accessible_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("证据可达扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_redress_evidence_access_get, agentos_redress_evidence_access_set, "redress_evidence_policy", redress_evidence_value);

#[tauri::command]
pub fn agentos_redress_evidence_access_manage(app: AppHandle, action: String,
  agent: String, cases: String, accessible: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = redress_evidence_manage(s, &action, &agent, &cases, &accessible)?;
    redress_evidence_value(s, Some(last))
  })
}

// ---------- §69-4 人工复议 ----------
/// 人工复议判定（纯逻辑）。
pub fn redress_human_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "no_human_review" }
  else if rate < 0.98 { "review_partial" }
  else { "reconsidered_all" }
}
value_fn!(redress_human_value, "redress_human_policy",
  "SELECT agent, appeals, reconsidered,verdict \
   FROM redress_human_reconsiders ORDER BY created_at_ms DESC LIMIT 40",
  "人工复议", "人工复议未启用");
fn redress_human_manage(s: &Store, action: &str, agent: &str, appeals: &str, reconsidered: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(appeals, 0).max(0);
      let b = pi(reconsidered, 0).max(0);
      let verdict = redress_human_verdict(a, b);
      s.conn.execute(
        "INSERT INTO redress_human_reconsiders VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("人工复议 {} → {}", agent,
          match verdict {
            "no_human_review" => "⛔ 无人工复议",
            "review_partial" => "⚠️ 复议不全",
            "reconsidered_all" => "✅ 全复议",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM redress_human_reconsiders")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("reconsidered_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("人工复议扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_redress_human_reconsider_get, agentos_redress_human_reconsider_set, "redress_human_policy", redress_human_value);

#[tauri::command]
pub fn agentos_redress_human_reconsider_manage(app: AppHandle, action: String,
  agent: String, appeals: String, reconsidered: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = redress_human_manage(s, &action, &agent, &appeals, &reconsidered)?;
    redress_human_value(s, Some(last))
  })
}

// ---------- §69-5 临时保护 ----------
/// 临时保护判定（纯逻辑）。
pub fn redress_interim_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "no_interim_protection" }
  else if rate < 0.98 { "protection_partial" }
  else { "protected_all" }
}
value_fn!(redress_interim_value, "redress_interim_policy",
  "SELECT agent, cases, protected,verdict \
   FROM redress_interim_protections ORDER BY created_at_ms DESC LIMIT 40",
  "临时保护", "临时保护未启用");
fn redress_interim_manage(s: &Store, action: &str, agent: &str, cases: &str, protected: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(cases, 0).max(0);
      let b = pi(protected, 0).max(0);
      let verdict = redress_interim_verdict(a, b);
      s.conn.execute(
        "INSERT INTO redress_interim_protections VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("临时保护 {} → {}", agent,
          match verdict {
            "no_interim_protection" => "⛔ 无临时保护",
            "protection_partial" => "⚠️ 保护不全",
            "protected_all" => "✅ 全保护",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM redress_interim_protections")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("protected_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("临时保护扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_redress_interim_protection_get, agentos_redress_interim_protection_set, "redress_interim_policy", redress_interim_value);

#[tauri::command]
pub fn agentos_redress_interim_protection_manage(app: AppHandle, action: String,
  agent: String, cases: String, protected: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = redress_interim_manage(s, &action, &agent, &cases, &protected)?;
    redress_interim_value(s, Some(last))
  })
}

// ---------- §69-6 纠正传播 ----------
/// 纠正传播判定（纯逻辑）。
pub fn redress_correct_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "correction_local_only" }
  else if rate < 0.98 { "propagation_partial" }
  else { "propagated_all" }
}
value_fn!(redress_correct_value, "redress_correct_policy",
  "SELECT agent, corrections, propagated,verdict \
   FROM redress_correction_propagations ORDER BY created_at_ms DESC LIMIT 40",
  "纠正传播", "纠正传播未启用");
fn redress_correct_manage(s: &Store, action: &str, agent: &str, corrections: &str, propagated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(corrections, 0).max(0);
      let b = pi(propagated, 0).max(0);
      let verdict = redress_correct_verdict(a, b);
      s.conn.execute(
        "INSERT INTO redress_correction_propagations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("纠正传播 {} → {}", agent,
          match verdict {
            "correction_local_only" => "⛔ 纠正未传播",
            "propagation_partial" => "⚠️ 传播不全",
            "propagated_all" => "✅ 全传播",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM redress_correction_propagations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("propagated_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("纠正传播扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_redress_correction_propagation_get, agentos_redress_correction_propagation_set, "redress_correct_policy", redress_correct_value);

#[tauri::command]
pub fn agentos_redress_correction_propagation_manage(app: AppHandle, action: String,
  agent: String, corrections: String, propagated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = redress_correct_manage(s, &action, &agent, &corrections, &propagated)?;
    redress_correct_value(s, Some(last))
  })
}

// ---------- §69-7 救济权限 ----------
/// 救济权限判定（纯逻辑）。
pub fn redress_authority_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "no_remedy_authority" }
  else if rate < 0.98 { "authority_partial" }
  else { "empowered_all" }
}
value_fn!(redress_authority_value, "redress_authority_policy",
  "SELECT agent, channels, empowered,verdict \
   FROM redress_remedy_authorities ORDER BY created_at_ms DESC LIMIT 40",
  "救济权限", "救济权限未启用");
fn redress_authority_manage(s: &Store, action: &str, agent: &str, channels: &str, empowered: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(channels, 0).max(0);
      let b = pi(empowered, 0).max(0);
      let verdict = redress_authority_verdict(a, b);
      s.conn.execute(
        "INSERT INTO redress_remedy_authorities VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("救济权限 {} → {}", agent,
          match verdict {
            "no_remedy_authority" => "⛔ 无救济权",
            "authority_partial" => "⚠️ 权限不全",
            "empowered_all" => "✅ 全有权",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM redress_remedy_authorities")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("empowered_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("救济权限扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_redress_remedy_authority_get, agentos_redress_remedy_authority_set, "redress_authority_policy", redress_authority_value);

#[tauri::command]
pub fn agentos_redress_remedy_authority_manage(app: AppHandle, action: String,
  agent: String, channels: String, empowered: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = redress_authority_manage(s, &action, &agent, &channels, &empowered)?;
    redress_authority_value(s, Some(last))
  })
}

// ---------- §69-8 申诉独立 ----------
/// 申诉独立判定（纯逻辑）。
pub fn redress_indep_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "appeal_not_independent" }
  else if rate < 0.98 { "independence_partial" }
  else { "independent_all" }
}
value_fn!(redress_indep_value, "redress_indep_policy",
  "SELECT agent, appeals, independent,verdict \
   FROM redress_appeal_independences ORDER BY created_at_ms DESC LIMIT 40",
  "申诉独立", "申诉独立未启用");
fn redress_indep_manage(s: &Store, action: &str, agent: &str, appeals: &str, independent: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(appeals, 0).max(0);
      let b = pi(independent, 0).max(0);
      let verdict = redress_indep_verdict(a, b);
      s.conn.execute(
        "INSERT INTO redress_appeal_independences VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("申诉独立 {} → {}", agent,
          match verdict {
            "appeal_not_independent" => "⛔ 申诉不独立",
            "independence_partial" => "⚠️ 独立不全",
            "independent_all" => "✅ 全独立",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM redress_appeal_independences")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("independent_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("申诉独立扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_redress_appeal_independence_get, agentos_redress_appeal_independence_set, "redress_indep_policy", redress_indep_value);

#[tauri::command]
pub fn agentos_redress_appeal_independence_manage(app: AppHandle, action: String,
  agent: String, appeals: String, independent: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = redress_indep_manage(s, &action, &agent, &appeals, &independent)?;
    redress_indep_value(s, Some(last))
  })
}

// ---------- §69-9 结果学习 ----------
/// 结果学习判定（纯逻辑）。
pub fn redress_learn_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "overturn_not_learned" }
  else if rate < 0.98 { "learning_partial" }
  else { "learned_all" }
}
value_fn!(redress_learn_value, "redress_learn_policy",
  "SELECT agent, overturns, learned,verdict \
   FROM redress_outcome_learnings ORDER BY created_at_ms DESC LIMIT 40",
  "结果学习", "结果学习未启用");
fn redress_learn_manage(s: &Store, action: &str, agent: &str, overturns: &str, learned: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(overturns, 0).max(0);
      let b = pi(learned, 0).max(0);
      let verdict = redress_learn_verdict(a, b);
      s.conn.execute(
        "INSERT INTO redress_outcome_learnings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("结果学习 {} → {}", agent,
          match verdict {
            "overturn_not_learned" => "⛔ 改判未学习",
            "learning_partial" => "⚠️ 转化不全",
            "learned_all" => "✅ 全转化",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM redress_outcome_learnings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("learned_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("结果学习扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_redress_outcome_learning_get, agentos_redress_outcome_learning_set, "redress_learn_policy", redress_learn_value);

#[tauri::command]
pub fn agentos_redress_outcome_learning_manage(app: AppHandle, action: String,
  agent: String, overturns: String, learned: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = redress_learn_manage(s, &action, &agent, &overturns, &learned)?;
    redress_learn_value(s, Some(last))
  })
}

// ---------- §69-10 申诉演练 ----------
/// 申诉演练判定（纯逻辑）。
pub fn redress_drill_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "drill_failed" }
  else if rate < 0.98 { "drill_partial" }
  else { "drill_passed_all" }
}
value_fn!(redress_drill_value, "redress_drill_policy",
  "SELECT agent, drills, passed,verdict \
   FROM redress_contest_drills ORDER BY created_at_ms DESC LIMIT 40",
  "申诉演练", "申诉演练未启用");
fn redress_drill_manage(s: &Store, action: &str, agent: &str, drills: &str, passed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(drills, 0).max(0);
      let b = pi(passed, 0).max(0);
      let verdict = redress_drill_verdict(a, b);
      s.conn.execute(
        "INSERT INTO redress_contest_drills VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("申诉演练 {} → {}", agent,
          match verdict {
            "drill_failed" => "⛔ 演练失败",
            "drill_partial" => "⚠️ 通过不全",
            "drill_passed_all" => "✅ 全通过",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM redress_contest_drills")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("drill_passed_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("申诉演练扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_redress_contest_drill_get, agentos_redress_contest_drill_set, "redress_drill_policy", redress_drill_value);

#[tauri::command]
pub fn agentos_redress_contest_drill_manage(app: AppHandle, action: String,
  agent: String, drills: String, passed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = redress_drill_manage(s, &action, &agent, &drills, &passed)?;
    redress_drill_value(s, Some(last))
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn redress_notice_round67() {
    assert_eq!(redress_notice_verdict(20, 14), "rights_unnoticed");
    assert_eq!(redress_notice_verdict(20, 20), "noticed_all");
    let s = Store::open_memory().unwrap();
    let r = redress_notice_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "rights_unnoticed");
    let scan = redress_notice_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn redress_explain_round67() {
    assert_eq!(redress_explain_verdict(20, 14), "explanation_unavailable");
    assert_eq!(redress_explain_verdict(20, 20), "explained_all");
    let s = Store::open_memory().unwrap();
    let r = redress_explain_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "explanation_unavailable");
    let scan = redress_explain_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn redress_evidence_round67() {
    assert_eq!(redress_evidence_verdict(20, 14), "evidence_blocked");
    assert_eq!(redress_evidence_verdict(20, 20), "evidence_accessible_all");
    let s = Store::open_memory().unwrap();
    let r = redress_evidence_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "evidence_blocked");
    let scan = redress_evidence_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn redress_human_round67() {
    assert_eq!(redress_human_verdict(20, 14), "no_human_review");
    assert_eq!(redress_human_verdict(20, 20), "reconsidered_all");
    let s = Store::open_memory().unwrap();
    let r = redress_human_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "no_human_review");
    let scan = redress_human_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn redress_interim_round67() {
    assert_eq!(redress_interim_verdict(20, 14), "no_interim_protection");
    assert_eq!(redress_interim_verdict(20, 20), "protected_all");
    let s = Store::open_memory().unwrap();
    let r = redress_interim_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "no_interim_protection");
    let scan = redress_interim_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn redress_correct_round67() {
    assert_eq!(redress_correct_verdict(20, 14), "correction_local_only");
    assert_eq!(redress_correct_verdict(20, 20), "propagated_all");
    let s = Store::open_memory().unwrap();
    let r = redress_correct_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "correction_local_only");
    let scan = redress_correct_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn redress_authority_round67() {
    assert_eq!(redress_authority_verdict(20, 14), "no_remedy_authority");
    assert_eq!(redress_authority_verdict(20, 20), "empowered_all");
    let s = Store::open_memory().unwrap();
    let r = redress_authority_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "no_remedy_authority");
    let scan = redress_authority_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn redress_indep_round67() {
    assert_eq!(redress_indep_verdict(20, 14), "appeal_not_independent");
    assert_eq!(redress_indep_verdict(20, 20), "independent_all");
    let s = Store::open_memory().unwrap();
    let r = redress_indep_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "appeal_not_independent");
    let scan = redress_indep_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn redress_learn_round67() {
    assert_eq!(redress_learn_verdict(20, 14), "overturn_not_learned");
    assert_eq!(redress_learn_verdict(20, 20), "learned_all");
    let s = Store::open_memory().unwrap();
    let r = redress_learn_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "overturn_not_learned");
    let scan = redress_learn_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn redress_drill_round67() {
    assert_eq!(redress_drill_verdict(20, 14), "drill_failed");
    assert_eq!(redress_drill_verdict(20, 20), "drill_passed_all");
    let s = Store::open_memory().unwrap();
    let r = redress_drill_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "drill_failed");
    let scan = redress_drill_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
