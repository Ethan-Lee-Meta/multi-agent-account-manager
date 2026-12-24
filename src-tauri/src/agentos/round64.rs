//! 第64轮（2026-12-24，§66 十项）：责任链命名、部署方归责、决策记录完整、监督可证明、承诺登记、保证金托管、违规验证、保险覆盖、除外条款审查、事故报告时限。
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


// ---------- §66-1 责任链命名 ----------
/// 责任链命名判定（纯逻辑）。
pub fn liabchain_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "unnamed_party" }
  else if rate < 0.98 { "chain_partial" }
  else { "chain_named_all" }
}
value_fn!(liabchain_value, "liabchain_policy",
  "SELECT agent, parties, named,verdict \
   FROM liability_chains ORDER BY created_at_ms DESC LIMIT 40",
  "责任链命名", "责任链命名未启用");
fn liabchain_manage(s: &Store, action: &str, agent: &str, parties: &str, named: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(parties, 0).max(0);
      let b = pi(named, 0).max(0);
      let verdict = liabchain_verdict(a, b);
      s.conn.execute(
        "INSERT INTO liability_chains VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("责任链命名 {} → {}", agent,
          match verdict {
            "unnamed_party" => "⛔ 责任环无名",
            "chain_partial" => "⚠️ 具名不全",
            "chain_named_all" => "✅ 全具名",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM liability_chains")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("chain_named_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("责任链命名扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_liability_chain_get, agentos_liability_chain_set, "liabchain_policy", liabchain_value);

#[tauri::command]
pub fn agentos_liability_chain_manage(app: AppHandle, action: String,
  agent: String, parties: String, named: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = liabchain_manage(s, &action, &agent, &parties, &named)?;
    liabchain_value(s, Some(last))
  })
}


// ---------- §66-2 部署方归责 ----------
/// 部署方归责判定（纯逻辑）。
pub fn liabdeployer_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "ownerless_deployment" }
  else if rate < 0.98 { "owner_partial" }
  else { "owned_all" }
}
value_fn!(liabdeployer_value, "liabdeployer_policy",
  "SELECT agent, deployments, owned,verdict \
   FROM liability_deployers ORDER BY created_at_ms DESC LIMIT 40",
  "部署方归责", "部署方归责未启用");
fn liabdeployer_manage(s: &Store, action: &str, agent: &str, deployments: &str, owned: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(deployments, 0).max(0);
      let b = pi(owned, 0).max(0);
      let verdict = liabdeployer_verdict(a, b);
      s.conn.execute(
        "INSERT INTO liability_deployers VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("部署方归责 {} → {}", agent,
          match verdict {
            "ownerless_deployment" => "⛔ 部署无属主",
            "owner_partial" => "⚠️ 属主不全",
            "owned_all" => "✅ 全有属主",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM liability_deployers")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("owned_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("部署方归责扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_liability_deployer_get, agentos_liability_deployer_set, "liabdeployer_policy", liabdeployer_value);

#[tauri::command]
pub fn agentos_liability_deployer_manage(app: AppHandle, action: String,
  agent: String, deployments: String, owned: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = liabdeployer_manage(s, &action, &agent, &deployments, &owned)?;
    liabdeployer_value(s, Some(last))
  })
}


// ---------- §66-3 决策记录完整 ----------
/// 决策记录完整判定（纯逻辑）。
pub fn liabdecision_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "missing_decision_record" }
  else if rate < 0.98 { "record_partial" }
  else { "record_complete" }
}
value_fn!(liabdecision_value, "liabdecision_policy",
  "SELECT agent, actions, recorded,verdict \
   FROM liability_decision_records ORDER BY created_at_ms DESC LIMIT 40",
  "决策记录完整", "决策记录完整未启用");
fn liabdecision_manage(s: &Store, action: &str, agent: &str, actions: &str, recorded: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(actions, 0).max(0);
      let b = pi(recorded, 0).max(0);
      let verdict = liabdecision_verdict(a, b);
      s.conn.execute(
        "INSERT INTO liability_decision_records VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("决策记录完整 {} → {}", agent,
          match verdict {
            "missing_decision_record" => "⛔ 记录缺失",
            "record_partial" => "⚠️ 记录不全",
            "record_complete" => "✅ 记录完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM liability_decision_records")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("record_complete")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("决策记录完整扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_liability_decision_record_get, agentos_liability_decision_record_set, "liabdecision_policy", liabdecision_value);

#[tauri::command]
pub fn agentos_liability_decision_record_manage(app: AppHandle, action: String,
  agent: String, actions: String, recorded: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = liabdecision_manage(s, &action, &agent, &actions, &recorded)?;
    liabdecision_value(s, Some(last))
  })
}


// ---------- §66-4 监督可证明 ----------
/// 监督可证明判定（纯逻辑）。
pub fn liaboversight_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "oversight_unprovable" }
  else if rate < 0.98 { "oversight_partial" }
  else { "oversight_proven" }
}
value_fn!(liaboversight_value, "liaboversight_policy",
  "SELECT agent, controls, evidenced,verdict \
   FROM liability_oversight_proofs ORDER BY created_at_ms DESC LIMIT 40",
  "监督可证明", "监督可证明未启用");
fn liaboversight_manage(s: &Store, action: &str, agent: &str, controls: &str, evidenced: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(controls, 0).max(0);
      let b = pi(evidenced, 0).max(0);
      let verdict = liaboversight_verdict(a, b);
      s.conn.execute(
        "INSERT INTO liability_oversight_proofs VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("监督可证明 {} → {}", agent,
          match verdict {
            "oversight_unprovable" => "⛔ 监督不可证",
            "oversight_partial" => "⚠️ 部分可证",
            "oversight_proven" => "✅ 全可证",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM liability_oversight_proofs")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("oversight_proven")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("监督可证明扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_liability_oversight_proof_get, agentos_liability_oversight_proof_set, "liaboversight_policy", liaboversight_value);

#[tauri::command]
pub fn agentos_liability_oversight_proof_manage(app: AppHandle, action: String,
  agent: String, controls: String, evidenced: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = liaboversight_manage(s, &action, &agent, &controls, &evidenced)?;
    liaboversight_value(s, Some(last))
  })
}


// ---------- §66-5 承诺登记 ----------
/// 承诺登记判定（纯逻辑）。
pub fn liabpromise_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "unregistered_promise" }
  else if rate < 0.98 { "promise_partial" }
  else { "promise_registered_all" }
}
value_fn!(liabpromise_value, "liabpromise_policy",
  "SELECT agent, promises, registered,verdict \
   FROM liability_promise_registries ORDER BY created_at_ms DESC LIMIT 40",
  "承诺登记", "承诺登记未启用");
fn liabpromise_manage(s: &Store, action: &str, agent: &str, promises: &str, registered: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(promises, 0).max(0);
      let b = pi(registered, 0).max(0);
      let verdict = liabpromise_verdict(a, b);
      s.conn.execute(
        "INSERT INTO liability_promise_registries VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("承诺登记 {} → {}", agent,
          match verdict {
            "unregistered_promise" => "⛔ 承诺未登记",
            "promise_partial" => "⚠️ 登记不全",
            "promise_registered_all" => "✅ 全登记",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM liability_promise_registries")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("promise_registered_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("承诺登记扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_liability_promise_registry_get, agentos_liability_promise_registry_set, "liabpromise_policy", liabpromise_value);

#[tauri::command]
pub fn agentos_liability_promise_registry_manage(app: AppHandle, action: String,
  agent: String, promises: String, registered: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = liabpromise_manage(s, &action, &agent, &promises, &registered)?;
    liabpromise_value(s, Some(last))
  })
}


// ---------- §66-6 保证金托管 ----------
/// 保证金托管判定（纯逻辑）。
pub fn liabescrow_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "unbacked_promise" }
  else if rate < 0.98 { "escrow_partial" }
  else { "escrow_backed_all" }
}
value_fn!(liabescrow_value, "liabescrow_policy",
  "SELECT agent, promises, backed,verdict \
   FROM liability_escrows ORDER BY created_at_ms DESC LIMIT 40",
  "保证金托管", "保证金托管未启用");
fn liabescrow_manage(s: &Store, action: &str, agent: &str, promises: &str, backed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(promises, 0).max(0);
      let b = pi(backed, 0).max(0);
      let verdict = liabescrow_verdict(a, b);
      s.conn.execute(
        "INSERT INTO liability_escrows VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("保证金托管 {} → {}", agent,
          match verdict {
            "unbacked_promise" => "⛔ 承诺无背书",
            "escrow_partial" => "⚠️ 背书不全",
            "escrow_backed_all" => "✅ 全背书",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM liability_escrows")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("escrow_backed_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("保证金托管扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_liability_escrow_get, agentos_liability_escrow_set, "liabescrow_policy", liabescrow_value);

#[tauri::command]
pub fn agentos_liability_escrow_manage(app: AppHandle, action: String,
  agent: String, promises: String, backed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = liabescrow_manage(s, &action, &agent, &promises, &backed)?;
    liabescrow_value(s, Some(last))
  })
}


// ---------- §66-7 违规验证 ----------
/// 违规验证判定（纯逻辑）。
pub fn liabverify_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "unverified_violation" }
  else if rate < 0.98 { "verify_partial" }
  else { "verified_all" }
}
value_fn!(liabverify_value, "liabverify_policy",
  "SELECT agent, violations, verified,verdict \
   FROM liability_violation_verifies ORDER BY created_at_ms DESC LIMIT 40",
  "违规验证", "违规验证未启用");
fn liabverify_manage(s: &Store, action: &str, agent: &str, violations: &str, verified: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(violations, 0).max(0);
      let b = pi(verified, 0).max(0);
      let verdict = liabverify_verdict(a, b);
      s.conn.execute(
        "INSERT INTO liability_violation_verifies VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("违规验证 {} → {}", agent,
          match verdict {
            "unverified_violation" => "⛔ 违规未验证",
            "verify_partial" => "⚠️ 验证不全",
            "verified_all" => "✅ 全验证",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM liability_violation_verifies")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("verified_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("违规验证扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_liability_violation_verify_get, agentos_liability_violation_verify_set, "liabverify_policy", liabverify_value);

#[tauri::command]
pub fn agentos_liability_violation_verify_manage(app: AppHandle, action: String,
  agent: String, violations: String, verified: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = liabverify_manage(s, &action, &agent, &violations, &verified)?;
    liabverify_value(s, Some(last))
  })
}


// ---------- §66-8 保险覆盖 ----------
/// 保险覆盖判定（纯逻辑）。
pub fn liabinsure_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "uninsured_risk" }
  else if rate < 0.98 { "insurance_partial" }
  else { "insured_all" }
}
value_fn!(liabinsure_value, "liabinsure_policy",
  "SELECT agent, risks, covered,verdict \
   FROM liability_insurance_coverages ORDER BY created_at_ms DESC LIMIT 40",
  "保险覆盖", "保险覆盖未启用");
fn liabinsure_manage(s: &Store, action: &str, agent: &str, risks: &str, covered: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(risks, 0).max(0);
      let b = pi(covered, 0).max(0);
      let verdict = liabinsure_verdict(a, b);
      s.conn.execute(
        "INSERT INTO liability_insurance_coverages VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("保险覆盖 {} → {}", agent,
          match verdict {
            "uninsured_risk" => "⛔ 风险无保险",
            "insurance_partial" => "⚠️ 覆盖不全",
            "insured_all" => "✅ 全覆盖",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM liability_insurance_coverages")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("insured_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("保险覆盖扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_liability_insurance_coverage_get, agentos_liability_insurance_coverage_set, "liabinsure_policy", liabinsure_value);

#[tauri::command]
pub fn agentos_liability_insurance_coverage_manage(app: AppHandle, action: String,
  agent: String, risks: String, covered: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = liabinsure_manage(s, &action, &agent, &risks, &covered)?;
    liabinsure_value(s, Some(last))
  })
}


// ---------- §66-9 除外条款审查 ----------
/// 除外条款审查判定（纯逻辑）。
pub fn liabexclude_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "exclusion_unreviewed" }
  else if rate < 0.98 { "exclusion_partial" }
  else { "exclusion_reviewed_all" }
}
value_fn!(liabexclude_value, "liabexclude_policy",
  "SELECT agent, policies, reviewed,verdict \
   FROM liability_exclusion_reviews ORDER BY created_at_ms DESC LIMIT 40",
  "除外条款审查", "除外条款审查未启用");
fn liabexclude_manage(s: &Store, action: &str, agent: &str, policies: &str, reviewed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(policies, 0).max(0);
      let b = pi(reviewed, 0).max(0);
      let verdict = liabexclude_verdict(a, b);
      s.conn.execute(
        "INSERT INTO liability_exclusion_reviews VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("除外条款审查 {} → {}", agent,
          match verdict {
            "exclusion_unreviewed" => "⛔ 除外未审查",
            "exclusion_partial" => "⚠️ 审查不全",
            "exclusion_reviewed_all" => "✅ 全审查",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM liability_exclusion_reviews")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("exclusion_reviewed_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("除外条款审查扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_liability_exclusion_review_get, agentos_liability_exclusion_review_set, "liabexclude_policy", liabexclude_value);

#[tauri::command]
pub fn agentos_liability_exclusion_review_manage(app: AppHandle, action: String,
  agent: String, policies: String, reviewed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = liabexclude_manage(s, &action, &agent, &policies, &reviewed)?;
    liabexclude_value(s, Some(last))
  })
}


// ---------- §66-10 事故报告时限 ----------
/// 事故报告时限判定（纯逻辑）。
pub fn liabincident_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "incident_late" }
  else if rate < 0.98 { "clock_partial" }
  else { "incident_on_time_all" }
}
value_fn!(liabincident_value, "liabincident_policy",
  "SELECT agent, incidents, on_time,verdict \
   FROM liability_incident_clocks ORDER BY created_at_ms DESC LIMIT 40",
  "事故报告时限", "事故报告时限未启用");
fn liabincident_manage(s: &Store, action: &str, agent: &str, incidents: &str, on_time: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(incidents, 0).max(0);
      let b = pi(on_time, 0).max(0);
      let verdict = liabincident_verdict(a, b);
      s.conn.execute(
        "INSERT INTO liability_incident_clocks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("事故报告时限 {} → {}", agent,
          match verdict {
            "incident_late" => "⛔ 上报超时",
            "clock_partial" => "⚠️ 部分按时",
            "incident_on_time_all" => "✅ 全按时",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM liability_incident_clocks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("incident_on_time_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("事故报告时限扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_liability_incident_clock_get, agentos_liability_incident_clock_set, "liabincident_policy", liabincident_value);

#[tauri::command]
pub fn agentos_liability_incident_clock_manage(app: AppHandle, action: String,
  agent: String, incidents: String, on_time: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = liabincident_manage(s, &action, &agent, &incidents, &on_time)?;
    liabincident_value(s, Some(last))
  })
}



#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn liabchain_round64() {
    assert_eq!(liabchain_verdict(20, 16), "unnamed_party");
    assert_eq!(liabchain_verdict(20, 20), "chain_named_all");
    let s = Store::open_memory().unwrap();
    let r = liabchain_manage(&s, "audit", "x", "20", "16").unwrap();
    assert_eq!(r["verdict"], "unnamed_party");
    let scan = liabchain_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn liabdeployer_round64() {
    assert_eq!(liabdeployer_verdict(20, 16), "ownerless_deployment");
    assert_eq!(liabdeployer_verdict(20, 20), "owned_all");
    let s = Store::open_memory().unwrap();
    let r = liabdeployer_manage(&s, "audit", "x", "20", "16").unwrap();
    assert_eq!(r["verdict"], "ownerless_deployment");
    let scan = liabdeployer_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn liabdecision_round64() {
    assert_eq!(liabdecision_verdict(20, 16), "missing_decision_record");
    assert_eq!(liabdecision_verdict(20, 20), "record_complete");
    let s = Store::open_memory().unwrap();
    let r = liabdecision_manage(&s, "audit", "x", "20", "16").unwrap();
    assert_eq!(r["verdict"], "missing_decision_record");
    let scan = liabdecision_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn liaboversight_round64() {
    assert_eq!(liaboversight_verdict(20, 14), "oversight_unprovable");
    assert_eq!(liaboversight_verdict(20, 20), "oversight_proven");
    let s = Store::open_memory().unwrap();
    let r = liaboversight_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "oversight_unprovable");
    let scan = liaboversight_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn liabpromise_round64() {
    assert_eq!(liabpromise_verdict(20, 14), "unregistered_promise");
    assert_eq!(liabpromise_verdict(20, 20), "promise_registered_all");
    let s = Store::open_memory().unwrap();
    let r = liabpromise_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "unregistered_promise");
    let scan = liabpromise_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn liabescrow_round64() {
    assert_eq!(liabescrow_verdict(20, 14), "unbacked_promise");
    assert_eq!(liabescrow_verdict(20, 20), "escrow_backed_all");
    let s = Store::open_memory().unwrap();
    let r = liabescrow_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "unbacked_promise");
    let scan = liabescrow_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn liabverify_round64() {
    assert_eq!(liabverify_verdict(20, 14), "unverified_violation");
    assert_eq!(liabverify_verdict(20, 20), "verified_all");
    let s = Store::open_memory().unwrap();
    let r = liabverify_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "unverified_violation");
    let scan = liabverify_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn liabinsure_round64() {
    assert_eq!(liabinsure_verdict(20, 14), "uninsured_risk");
    assert_eq!(liabinsure_verdict(20, 20), "insured_all");
    let s = Store::open_memory().unwrap();
    let r = liabinsure_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "uninsured_risk");
    let scan = liabinsure_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn liabexclude_round64() {
    assert_eq!(liabexclude_verdict(20, 14), "exclusion_unreviewed");
    assert_eq!(liabexclude_verdict(20, 20), "exclusion_reviewed_all");
    let s = Store::open_memory().unwrap();
    let r = liabexclude_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "exclusion_unreviewed");
    let scan = liabexclude_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn liabincident_round64() {
    assert_eq!(liabincident_verdict(20, 16), "incident_late");
    assert_eq!(liabincident_verdict(20, 20), "incident_on_time_all");
    let s = Store::open_memory().unwrap();
    let r = liabincident_manage(&s, "audit", "x", "20", "16").unwrap();
    assert_eq!(r["verdict"], "incident_late");
    let scan = liabincident_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
