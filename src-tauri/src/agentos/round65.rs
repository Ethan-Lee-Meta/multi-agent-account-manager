//! 第65轮（2026-12-24，§67 十项）：范围书面化、急停证据、审计可导出、禁训条款、子处理者清单、结果型SLA、凭据秒失效、退出可移植、认证现行、试点基线。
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


// ---------- §67-1 范围书面化 ----------
/// 范围书面化判定（纯逻辑）。
pub fn procure_scope_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "scope_unwritten" }
  else if rate < 0.98 { "scope_partial" }
  else { "scope_written_all" }
}
value_fn!(procure_scope_value, "procure_scope_policy",
  "SELECT agent, agents, declared,verdict \
   FROM vendor_scope_writings ORDER BY created_at_ms DESC LIMIT 40",
  "范围书面化", "范围书面化未启用");
fn procure_scope_manage(s: &Store, action: &str, agent: &str, agents: &str, declared: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(agents, 0).max(0);
      let b = pi(declared, 0).max(0);
      let verdict = procure_scope_verdict(a, b);
      s.conn.execute(
        "INSERT INTO vendor_scope_writings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("范围书面化 {} → {}", agent,
          match verdict {
            "scope_unwritten" => "⛔ 范围未书面",
            "scope_partial" => "⚠️ 声明不全",
            "scope_written_all" => "✅ 全书面",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM vendor_scope_writings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("scope_written_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("范围书面化扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_vendor_scope_written_get, agentos_vendor_scope_written_set, "procure_scope_policy", procure_scope_value);

#[tauri::command]
pub fn agentos_vendor_scope_written_manage(app: AppHandle, action: String,
  agent: String, agents: String, declared: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = procure_scope_manage(s, &action, &agent, &agents, &declared)?;
    procure_scope_value(s, Some(last))
  })
}

// ---------- §67-2 急停证据 ----------
/// 急停证据判定（纯逻辑）。
pub fn procure_kill_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "no_kill_switch" }
  else if rate < 0.98 { "kill_partial" }
  else { "kill_proven_all" }
}
value_fn!(procure_kill_value, "procure_kill_policy",
  "SELECT agent, agents, proven,verdict \
   FROM vendor_kill_switches ORDER BY created_at_ms DESC LIMIT 40",
  "急停证据", "急停证据未启用");
fn procure_kill_manage(s: &Store, action: &str, agent: &str, agents: &str, proven: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(agents, 0).max(0);
      let b = pi(proven, 0).max(0);
      let verdict = procure_kill_verdict(a, b);
      s.conn.execute(
        "INSERT INTO vendor_kill_switches VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("急停证据 {} → {}", agent,
          match verdict {
            "no_kill_switch" => "⛔ 无急停",
            "kill_partial" => "⚠️ 演示不全",
            "kill_proven_all" => "✅ 全可停",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM vendor_kill_switches")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("kill_proven_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("急停证据扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_vendor_kill_switch_get, agentos_vendor_kill_switch_set, "procure_kill_policy", procure_kill_value);

#[tauri::command]
pub fn agentos_vendor_kill_switch_manage(app: AppHandle, action: String,
  agent: String, agents: String, proven: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = procure_kill_manage(s, &action, &agent, &agents, &proven)?;
    procure_kill_value(s, Some(last))
  })
}

// ---------- §67-3 审计可导出 ----------
/// 审计可导出判定（纯逻辑）。
pub fn procure_audit_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "audit_locked" }
  else if rate < 0.98 { "audit_partial" }
  else { "audit_exportable_all" }
}
value_fn!(procure_audit_value, "procure_audit_policy",
  "SELECT agent, systems, exportable,verdict \
   FROM vendor_audit_exports ORDER BY created_at_ms DESC LIMIT 40",
  "审计可导出", "审计可导出未启用");
fn procure_audit_manage(s: &Store, action: &str, agent: &str, systems: &str, exportable: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(systems, 0).max(0);
      let b = pi(exportable, 0).max(0);
      let verdict = procure_audit_verdict(a, b);
      s.conn.execute(
        "INSERT INTO vendor_audit_exports VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("审计可导出 {} → {}", agent,
          match verdict {
            "audit_locked" => "⛔ 审计锁定",
            "audit_partial" => "⚠️ 导出不全",
            "audit_exportable_all" => "✅ 全可导出",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM vendor_audit_exports")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("audit_exportable_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("审计可导出扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_vendor_audit_export_get, agentos_vendor_audit_export_set, "procure_audit_policy", procure_audit_value);

#[tauri::command]
pub fn agentos_vendor_audit_export_manage(app: AppHandle, action: String,
  agent: String, systems: String, exportable: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = procure_audit_manage(s, &action, &agent, &systems, &exportable)?;
    procure_audit_value(s, Some(last))
  })
}

// ---------- §67-4 禁训条款 ----------
/// 禁训条款判定（纯逻辑）。
pub fn procure_train_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "training_allowed" }
  else if rate < 0.98 { "clause_partial" }
  else { "no_training_all" }
}
value_fn!(procure_train_value, "procure_train_policy",
  "SELECT agent, contracts, claused,verdict \
   FROM vendor_no_trainings ORDER BY created_at_ms DESC LIMIT 40",
  "禁训条款", "禁训条款未启用");
fn procure_train_manage(s: &Store, action: &str, agent: &str, contracts: &str, claused: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(contracts, 0).max(0);
      let b = pi(claused, 0).max(0);
      let verdict = procure_train_verdict(a, b);
      s.conn.execute(
        "INSERT INTO vendor_no_trainings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("禁训条款 {} → {}", agent,
          match verdict {
            "training_allowed" => "⛔ 可被训练",
            "clause_partial" => "⚠️ 条款不全",
            "no_training_all" => "✅ 全禁训",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM vendor_no_trainings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("no_training_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("禁训条款扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_vendor_no_training_get, agentos_vendor_no_training_set, "procure_train_policy", procure_train_value);

#[tauri::command]
pub fn agentos_vendor_no_training_manage(app: AppHandle, action: String,
  agent: String, contracts: String, claused: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = procure_train_manage(s, &action, &agent, &contracts, &claused)?;
    procure_train_value(s, Some(last))
  })
}

// ---------- §67-5 子处理者清单 ----------
/// 子处理者清单判定（纯逻辑）。
pub fn procure_sub_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "subprocessor_hidden" }
  else if rate < 0.98 { "disclosure_partial" }
  else { "disclosed_all" }
}
value_fn!(procure_sub_value, "procure_sub_policy",
  "SELECT agent, vendors, disclosed,verdict \
   FROM vendor_subprocessors ORDER BY created_at_ms DESC LIMIT 40",
  "子处理者清单", "子处理者清单未启用");
fn procure_sub_manage(s: &Store, action: &str, agent: &str, vendors: &str, disclosed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(vendors, 0).max(0);
      let b = pi(disclosed, 0).max(0);
      let verdict = procure_sub_verdict(a, b);
      s.conn.execute(
        "INSERT INTO vendor_subprocessors VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("子处理者清单 {} → {}", agent,
          match verdict {
            "subprocessor_hidden" => "⛔ 子处理隐藏",
            "disclosure_partial" => "⚠️ 披露不全",
            "disclosed_all" => "✅ 全披露",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM vendor_subprocessors")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("disclosed_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("子处理者清单扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_vendor_subprocessor_get, agentos_vendor_subprocessor_set, "procure_sub_policy", procure_sub_value);

#[tauri::command]
pub fn agentos_vendor_subprocessor_manage(app: AppHandle, action: String,
  agent: String, vendors: String, disclosed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = procure_sub_manage(s, &action, &agent, &vendors, &disclosed)?;
    procure_sub_value(s, Some(last))
  })
}

// ---------- §67-6 结果型SLA ----------
/// 结果型SLA判定（纯逻辑）。
pub fn procure_sla_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "uptime_only_sla" }
  else if rate < 0.98 { "sla_partial" }
  else { "outcome_sla_all" }
}
value_fn!(procure_sla_value, "procure_sla_policy",
  "SELECT agent, services, outcome_based,verdict \
   FROM vendor_outcome_slas ORDER BY created_at_ms DESC LIMIT 40",
  "结果型SLA", "结果型SLA未启用");
fn procure_sla_manage(s: &Store, action: &str, agent: &str, services: &str, outcome_based: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(services, 0).max(0);
      let b = pi(outcome_based, 0).max(0);
      let verdict = procure_sla_verdict(a, b);
      s.conn.execute(
        "INSERT INTO vendor_outcome_slas VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("结果型SLA {} → {}", agent,
          match verdict {
            "uptime_only_sla" => "⛔ 仅可用性",
            "sla_partial" => "⚠️ SLA不全",
            "outcome_sla_all" => "✅ 全结果型",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM vendor_outcome_slas")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("outcome_sla_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("结果型SLA扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_vendor_outcome_sla_get, agentos_vendor_outcome_sla_set, "procure_sla_policy", procure_sla_value);

#[tauri::command]
pub fn agentos_vendor_outcome_sla_manage(app: AppHandle, action: String,
  agent: String, services: String, outcome_based: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = procure_sla_manage(s, &action, &agent, &services, &outcome_based)?;
    procure_sla_value(s, Some(last))
  })
}

// ---------- §67-7 凭据秒失效 ----------
/// 凭据秒失效判定（纯逻辑）。
pub fn procure_revoke_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "credential_lingers" }
  else if rate < 0.98 { "revoke_partial" }
  else { "revoke_fast_all" }
}
value_fn!(procure_revoke_value, "procure_revoke_policy",
  "SELECT agent, agents, fast_revoke,verdict \
   FROM vendor_credential_revokes ORDER BY created_at_ms DESC LIMIT 40",
  "凭据秒失效", "凭据秒失效未启用");
fn procure_revoke_manage(s: &Store, action: &str, agent: &str, agents: &str, fast_revoke: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(agents, 0).max(0);
      let b = pi(fast_revoke, 0).max(0);
      let verdict = procure_revoke_verdict(a, b);
      s.conn.execute(
        "INSERT INTO vendor_credential_revokes VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("凭据秒失效 {} → {}", agent,
          match verdict {
            "credential_lingers" => "⛔ 凭据残留",
            "revoke_partial" => "⚠️ 失效不全",
            "revoke_fast_all" => "✅ 全快速",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM vendor_credential_revokes")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("revoke_fast_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("凭据秒失效扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_vendor_credential_revoke_get, agentos_vendor_credential_revoke_set, "procure_revoke_policy", procure_revoke_value);

#[tauri::command]
pub fn agentos_vendor_credential_revoke_manage(app: AppHandle, action: String,
  agent: String, agents: String, fast_revoke: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = procure_revoke_manage(s, &action, &agent, &agents, &fast_revoke)?;
    procure_revoke_value(s, Some(last))
  })
}

// ---------- §67-8 退出可移植 ----------
/// 退出可移植判定（纯逻辑）。
pub fn procure_exit_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "exit_locked" }
  else if rate < 0.98 { "portability_partial" }
  else { "portable_all" }
}
value_fn!(procure_exit_value, "procure_exit_policy",
  "SELECT agent, vendors, portable,verdict \
   FROM vendor_exit_portabilities ORDER BY created_at_ms DESC LIMIT 40",
  "退出可移植", "退出可移植未启用");
fn procure_exit_manage(s: &Store, action: &str, agent: &str, vendors: &str, portable: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(vendors, 0).max(0);
      let b = pi(portable, 0).max(0);
      let verdict = procure_exit_verdict(a, b);
      s.conn.execute(
        "INSERT INTO vendor_exit_portabilities VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("退出可移植 {} → {}", agent,
          match verdict {
            "exit_locked" => "⛔ 退出锁定",
            "portability_partial" => "⚠️ 可移植不全",
            "portable_all" => "✅ 全可移植",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM vendor_exit_portabilities")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("portable_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("退出可移植扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_vendor_exit_portability_get, agentos_vendor_exit_portability_set, "procure_exit_policy", procure_exit_value);

#[tauri::command]
pub fn agentos_vendor_exit_portability_manage(app: AppHandle, action: String,
  agent: String, vendors: String, portable: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = procure_exit_manage(s, &action, &agent, &vendors, &portable)?;
    procure_exit_value(s, Some(last))
  })
}

// ---------- §67-9 认证现行 ----------
/// 认证现行判定（纯逻辑）。
pub fn procure_cert_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "cert_expired" }
  else if rate < 0.98 { "cert_partial" }
  else { "cert_current_all" }
}
value_fn!(procure_cert_value, "procure_cert_policy",
  "SELECT agent, vendors, current,verdict \
   FROM vendor_certifications ORDER BY created_at_ms DESC LIMIT 40",
  "认证现行", "认证现行未启用");
fn procure_cert_manage(s: &Store, action: &str, agent: &str, vendors: &str, current: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(vendors, 0).max(0);
      let b = pi(current, 0).max(0);
      let verdict = procure_cert_verdict(a, b);
      s.conn.execute(
        "INSERT INTO vendor_certifications VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("认证现行 {} → {}", agent,
          match verdict {
            "cert_expired" => "⛔ 认证过期",
            "cert_partial" => "⚠️ 认证不全",
            "cert_current_all" => "✅ 全现行",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM vendor_certifications")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("cert_current_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("认证现行扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_vendor_certification_get, agentos_vendor_certification_set, "procure_cert_policy", procure_cert_value);

#[tauri::command]
pub fn agentos_vendor_certification_manage(app: AppHandle, action: String,
  agent: String, vendors: String, current: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = procure_cert_manage(s, &action, &agent, &vendors, &current)?;
    procure_cert_value(s, Some(last))
  })
}

// ---------- §67-10 试点基线 ----------
/// 试点基线判定（纯逻辑）。
pub fn procure_pilot_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "pilot_no_baseline" }
  else if rate < 0.98 { "baseline_partial" }
  else { "baselined_all" }
}
value_fn!(procure_pilot_value, "procure_pilot_policy",
  "SELECT agent, pilots, baselined,verdict \
   FROM vendor_pilot_baselines ORDER BY created_at_ms DESC LIMIT 40",
  "试点基线", "试点基线未启用");
fn procure_pilot_manage(s: &Store, action: &str, agent: &str, pilots: &str, baselined: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(pilots, 0).max(0);
      let b = pi(baselined, 0).max(0);
      let verdict = procure_pilot_verdict(a, b);
      s.conn.execute(
        "INSERT INTO vendor_pilot_baselines VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("试点基线 {} → {}", agent,
          match verdict {
            "pilot_no_baseline" => "⛔ 无基线",
            "baseline_partial" => "⚠️ 基线不全",
            "baselined_all" => "✅ 全有基线",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM vendor_pilot_baselines")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("baselined_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("试点基线扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_vendor_pilot_baseline_get, agentos_vendor_pilot_baseline_set, "procure_pilot_policy", procure_pilot_value);

#[tauri::command]
pub fn agentos_vendor_pilot_baseline_manage(app: AppHandle, action: String,
  agent: String, pilots: String, baselined: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = procure_pilot_manage(s, &action, &agent, &pilots, &baselined)?;
    procure_pilot_value(s, Some(last))
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn procure_scope_round65() {
    assert_eq!(procure_scope_verdict(20, 14), "scope_unwritten");
    assert_eq!(procure_scope_verdict(20, 20), "scope_written_all");
    let s = Store::open_memory().unwrap();
    let r = procure_scope_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "scope_unwritten");
    let scan = procure_scope_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn procure_kill_round65() {
    assert_eq!(procure_kill_verdict(20, 14), "no_kill_switch");
    assert_eq!(procure_kill_verdict(20, 20), "kill_proven_all");
    let s = Store::open_memory().unwrap();
    let r = procure_kill_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "no_kill_switch");
    let scan = procure_kill_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn procure_audit_round65() {
    assert_eq!(procure_audit_verdict(20, 14), "audit_locked");
    assert_eq!(procure_audit_verdict(20, 20), "audit_exportable_all");
    let s = Store::open_memory().unwrap();
    let r = procure_audit_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "audit_locked");
    let scan = procure_audit_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn procure_train_round65() {
    assert_eq!(procure_train_verdict(20, 14), "training_allowed");
    assert_eq!(procure_train_verdict(20, 20), "no_training_all");
    let s = Store::open_memory().unwrap();
    let r = procure_train_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "training_allowed");
    let scan = procure_train_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn procure_sub_round65() {
    assert_eq!(procure_sub_verdict(20, 14), "subprocessor_hidden");
    assert_eq!(procure_sub_verdict(20, 20), "disclosed_all");
    let s = Store::open_memory().unwrap();
    let r = procure_sub_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "subprocessor_hidden");
    let scan = procure_sub_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn procure_sla_round65() {
    assert_eq!(procure_sla_verdict(20, 14), "uptime_only_sla");
    assert_eq!(procure_sla_verdict(20, 20), "outcome_sla_all");
    let s = Store::open_memory().unwrap();
    let r = procure_sla_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "uptime_only_sla");
    let scan = procure_sla_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn procure_revoke_round65() {
    assert_eq!(procure_revoke_verdict(20, 14), "credential_lingers");
    assert_eq!(procure_revoke_verdict(20, 20), "revoke_fast_all");
    let s = Store::open_memory().unwrap();
    let r = procure_revoke_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "credential_lingers");
    let scan = procure_revoke_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn procure_exit_round65() {
    assert_eq!(procure_exit_verdict(20, 14), "exit_locked");
    assert_eq!(procure_exit_verdict(20, 20), "portable_all");
    let s = Store::open_memory().unwrap();
    let r = procure_exit_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "exit_locked");
    let scan = procure_exit_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn procure_cert_round65() {
    assert_eq!(procure_cert_verdict(20, 14), "cert_expired");
    assert_eq!(procure_cert_verdict(20, 20), "cert_current_all");
    let s = Store::open_memory().unwrap();
    let r = procure_cert_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "cert_expired");
    let scan = procure_cert_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn procure_pilot_round65() {
    assert_eq!(procure_pilot_verdict(20, 14), "pilot_no_baseline");
    assert_eq!(procure_pilot_verdict(20, 20), "baselined_all");
    let s = Store::open_memory().unwrap();
    let r = procure_pilot_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "pilot_no_baseline");
    let scan = procure_pilot_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
