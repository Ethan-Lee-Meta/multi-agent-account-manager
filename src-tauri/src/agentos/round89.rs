//! 第89轮（2026-12-24，§91 十项）：意图形式化、前置条件链、后置条件核验、计划预验证、一致性判据、复合故障自愈、执行证明、拒绝零副作用、阻断恢复指引、必备后续动作。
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


// ---------- §91-1 意图形式化 ----------
/// 意图形式化判定（纯逻辑）。
pub fn fv_intentformal_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(fv_intentformal_value, "fv_intentformal_policy",
  "SELECT agent, instructions, formalized,verdict \
   FROM fv_intent_formalizations ORDER BY created_at_ms DESC LIMIT 40",
  "意图形式化", "意图形式化未启用");
fn fv_intentformal_manage(s: &Store, action: &str, agent: &str, instructions: &str, formalized: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(instructions, 0).max(0);
      let b = pi(formalized, 0).max(0);
      let verdict = fv_intentformal_verdict(a, b);
      s.conn.execute(
        "INSERT INTO fv_intent_formalizations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("意图形式化 {} → {}", agent,
          match verdict {
            "bad" => "无规约可核对",
            "mid" => "形式化覆盖不全",
            "good" => "意图形式化完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM fv_intent_formalizations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("意图形式化扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_fv_intent_formalization_get, agentos_fv_intent_formalization_set, "fv_intentformal_policy", fv_intentformal_value);

#[tauri::command]
pub fn agentos_fv_intent_formalization_manage(app: AppHandle, action: String,
  agent: String, instructions: String, formalized: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = fv_intentformal_manage(s, &action, &agent, &instructions, &formalized)?;
    fv_intentformal_value(s, Some(last))
  })
}


// ---------- §91-2 前置条件链 ----------
/// 前置条件链判定（纯逻辑）。
pub fn fv_precond_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(fv_precond_value, "fv_precond_policy",
  "SELECT agent, actions, satisfied,verdict \
   FROM fv_precondition_chains ORDER BY created_at_ms DESC LIMIT 40",
  "前置条件链", "前置条件链未启用");
fn fv_precond_manage(s: &Store, action: &str, agent: &str, actions: &str, satisfied: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(actions, 0).max(0);
      let b = pi(satisfied, 0).max(0);
      let verdict = fv_precond_verdict(a, b);
      s.conn.execute(
        "INSERT INTO fv_precondition_chains VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("前置条件链 {} → {}", agent,
          match verdict {
            "bad" => "前置未满足即执行",
            "mid" => "前置核对不全",
            "good" => "前置条件链完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM fv_precondition_chains")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("前置条件链扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_fv_precondition_chain_get, agentos_fv_precondition_chain_set, "fv_precond_policy", fv_precond_value);

#[tauri::command]
pub fn agentos_fv_precondition_chain_manage(app: AppHandle, action: String,
  agent: String, actions: String, satisfied: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = fv_precond_manage(s, &action, &agent, &actions, &satisfied)?;
    fv_precond_value(s, Some(last))
  })
}


// ---------- §91-3 后置条件核验 ----------
/// 后置条件核验判定（纯逻辑）。
pub fn fv_postcond_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(fv_postcond_value, "fv_postcond_policy",
  "SELECT agent, actions, verified,verdict \
   FROM fv_postcondition_checks ORDER BY created_at_ms DESC LIMIT 40",
  "后置条件核验", "后置条件核验未启用");
fn fv_postcond_manage(s: &Store, action: &str, agent: &str, actions: &str, verified: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(actions, 0).max(0);
      let b = pi(verified, 0).max(0);
      let verdict = fv_postcond_verdict(a, b);
      s.conn.execute(
        "INSERT INTO fv_postcondition_checks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("后置条件核验 {} → {}", agent,
          match verdict {
            "bad" => "执行完不核结果",
            "mid" => "后置核验不全",
            "good" => "后置条件完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM fv_postcondition_checks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("后置条件核验扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_fv_postcondition_check_get, agentos_fv_postcondition_check_set, "fv_postcond_policy", fv_postcond_value);

#[tauri::command]
pub fn agentos_fv_postcondition_check_manage(app: AppHandle, action: String,
  agent: String, actions: String, verified: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = fv_postcond_manage(s, &action, &agent, &actions, &verified)?;
    fv_postcond_value(s, Some(last))
  })
}


// ---------- §91-4 计划预验证 ----------
/// 计划预验证判定（纯逻辑）。
pub fn fv_planverify_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(fv_planverify_value, "fv_planverify_policy",
  "SELECT agent, plans, verified,verdict \
   FROM fv_plan_verifications ORDER BY created_at_ms DESC LIMIT 40",
  "计划预验证", "计划预验证未启用");
fn fv_planverify_manage(s: &Store, action: &str, agent: &str, plans: &str, verified: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(plans, 0).max(0);
      let b = pi(verified, 0).max(0);
      let verdict = fv_planverify_verdict(a, b);
      s.conn.execute(
        "INSERT INTO fv_plan_verifications VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("计划预验证 {} → {}", agent,
          match verdict {
            "bad" => "计划未验直接跑",
            "mid" => "预验证覆盖不全",
            "good" => "计划预验证完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM fv_plan_verifications")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("计划预验证扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_fv_plan_verification_get, agentos_fv_plan_verification_set, "fv_planverify_policy", fv_planverify_value);

#[tauri::command]
pub fn agentos_fv_plan_verification_manage(app: AppHandle, action: String,
  agent: String, plans: String, verified: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = fv_planverify_manage(s, &action, &agent, &plans, &verified)?;
    fv_planverify_value(s, Some(last))
  })
}


// ---------- §91-5 一致性判据 ----------
/// 一致性判据判定（纯逻辑）。
pub fn fv_conformance_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(fv_conformance_value, "fv_conformance_policy",
  "SELECT agent, transitions, conforming,verdict \
   FROM fv_conformance_criteria ORDER BY created_at_ms DESC LIMIT 40",
  "一致性判据", "一致性判据未启用");
fn fv_conformance_manage(s: &Store, action: &str, agent: &str, transitions: &str, conforming: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(transitions, 0).max(0);
      let b = pi(conforming, 0).max(0);
      let verdict = fv_conformance_verdict(a, b);
      s.conn.execute(
        "INSERT INTO fv_conformance_criteria VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("一致性判据 {} → {}", agent,
          match verdict {
            "bad" => "超能力转移放行",
            "mid" => "一致性判定不全",
            "good" => "一致性判据完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM fv_conformance_criteria")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("一致性判据扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_fv_conformance_criterion_get, agentos_fv_conformance_criterion_set, "fv_conformance_policy", fv_conformance_value);

#[tauri::command]
pub fn agentos_fv_conformance_criterion_manage(app: AppHandle, action: String,
  agent: String, transitions: String, conforming: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = fv_conformance_manage(s, &action, &agent, &transitions, &conforming)?;
    fv_conformance_value(s, Some(last))
  })
}


// ---------- §91-6 复合故障自愈 ----------
/// 复合故障自愈判定（纯逻辑）。
pub fn fv_compoundfault_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(fv_compoundfault_value, "fv_compoundfault_policy",
  "SELECT agent, chains, healed,verdict \
   FROM fv_compound_faults ORDER BY created_at_ms DESC LIMIT 40",
  "复合故障自愈", "复合故障自愈未启用");
fn fv_compoundfault_manage(s: &Store, action: &str, agent: &str, chains: &str, healed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(chains, 0).max(0);
      let b = pi(healed, 0).max(0);
      let verdict = fv_compoundfault_verdict(a, b);
      s.conn.execute(
        "INSERT INTO fv_compound_faults VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("复合故障自愈 {} → {}", agent,
          match verdict {
            "bad" => "复合故障自愈坍塌",
            "mid" => "复合自愈偏低",
            "good" => "复合故障自愈完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM fv_compound_faults")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("复合故障自愈扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_fv_compound_fault_get, agentos_fv_compound_fault_set, "fv_compoundfault_policy", fv_compoundfault_value);

#[tauri::command]
pub fn agentos_fv_compound_fault_manage(app: AppHandle, action: String,
  agent: String, chains: String, healed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = fv_compoundfault_manage(s, &action, &agent, &chains, &healed)?;
    fv_compoundfault_value(s, Some(last))
  })
}


// ---------- §91-7 执行证明 ----------
/// 执行证明判定（纯逻辑）。
pub fn fv_proofexec_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(fv_proofexec_value, "fv_proofexec_policy",
  "SELECT agent, executions, attested,verdict \
   FROM fv_proof_of_executions ORDER BY created_at_ms DESC LIMIT 40",
  "执行证明", "执行证明未启用");
fn fv_proofexec_manage(s: &Store, action: &str, agent: &str, executions: &str, attested: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(executions, 0).max(0);
      let b = pi(attested, 0).max(0);
      let verdict = fv_proofexec_verdict(a, b);
      s.conn.execute(
        "INSERT INTO fv_proof_of_executions VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("执行证明 {} → {}", agent,
          match verdict {
            "bad" => "执行不可证明",
            "mid" => "执行证明不全",
            "good" => "执行证明完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM fv_proof_of_executions")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("执行证明扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_fv_proof_of_execution_get, agentos_fv_proof_of_execution_set, "fv_proofexec_policy", fv_proofexec_value);

#[tauri::command]
pub fn agentos_fv_proof_of_execution_manage(app: AppHandle, action: String,
  agent: String, executions: String, attested: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = fv_proofexec_manage(s, &action, &agent, &executions, &attested)?;
    fv_proofexec_value(s, Some(last))
  })
}


// ---------- §91-8 拒绝零副作用 ----------
/// 拒绝零副作用判定（纯逻辑）。
pub fn fv_nulldeny_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(fv_nulldeny_value, "fv_nulldeny_policy",
  "SELECT agent, denials, nullified,verdict \
   FROM fv_null_effect_denies ORDER BY created_at_ms DESC LIMIT 40",
  "拒绝零副作用", "拒绝零副作用未启用");
fn fv_nulldeny_manage(s: &Store, action: &str, agent: &str, denials: &str, nullified: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(denials, 0).max(0);
      let b = pi(nullified, 0).max(0);
      let verdict = fv_nulldeny_verdict(a, b);
      s.conn.execute(
        "INSERT INTO fv_null_effect_denies VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("拒绝零副作用 {} → {}", agent,
          match verdict {
            "bad" => "拒绝仍留副作用",
            "mid" => "零副作用不全",
            "good" => "拒绝零副作用完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM fv_null_effect_denies")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("拒绝零副作用扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_fv_null_effect_deny_get, agentos_fv_null_effect_deny_set, "fv_nulldeny_policy", fv_nulldeny_value);

#[tauri::command]
pub fn agentos_fv_null_effect_deny_manage(app: AppHandle, action: String,
  agent: String, denials: String, nullified: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = fv_nulldeny_manage(s, &action, &agent, &denials, &nullified)?;
    fv_nulldeny_value(s, Some(last))
  })
}


// ---------- §91-9 阻断恢复指引 ----------
/// 阻断恢复指引判定（纯逻辑）。
pub fn fv_recoveryguide_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(fv_recoveryguide_value, "fv_recoveryguide_policy",
  "SELECT agent, blocks, guided,verdict \
   FROM fv_recovery_guidances ORDER BY created_at_ms DESC LIMIT 40",
  "阻断恢复指引", "阻断恢复指引未启用");
fn fv_recoveryguide_manage(s: &Store, action: &str, agent: &str, blocks: &str, guided: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(blocks, 0).max(0);
      let b = pi(guided, 0).max(0);
      let verdict = fv_recoveryguide_verdict(a, b);
      s.conn.execute(
        "INSERT INTO fv_recovery_guidances VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("阻断恢复指引 {} → {}", agent,
          match verdict {
            "bad" => "阻断后无路可走",
            "mid" => "恢复指引不全",
            "good" => "恢复指引完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM fv_recovery_guidances")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("阻断恢复指引扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_fv_recovery_guidance_get, agentos_fv_recovery_guidance_set, "fv_recoveryguide_policy", fv_recoveryguide_value);

#[tauri::command]
pub fn agentos_fv_recovery_guidance_manage(app: AppHandle, action: String,
  agent: String, blocks: String, guided: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = fv_recoveryguide_manage(s, &action, &agent, &blocks, &guided)?;
    fv_recoveryguide_value(s, Some(last))
  })
}


// ---------- §91-10 必备后续动作 ----------
/// 必备后续动作判定（纯逻辑）。
pub fn fv_followup_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(fv_followup_value, "fv_followup_policy",
  "SELECT agent, paths, complete,verdict \
   FROM fv_required_followups ORDER BY created_at_ms DESC LIMIT 40",
  "必备后续动作", "必备后续动作未启用");
fn fv_followup_manage(s: &Store, action: &str, agent: &str, paths: &str, complete: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(paths, 0).max(0);
      let b = pi(complete, 0).max(0);
      let verdict = fv_followup_verdict(a, b);
      s.conn.execute(
        "INSERT INTO fv_required_followups VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("必备后续动作 {} → {}", agent,
          match verdict {
            "bad" => "写后不读回",
            "mid" => "后续覆盖不全",
            "good" => "必备后续完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM fv_required_followups")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("必备后续动作扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_fv_required_followup_get, agentos_fv_required_followup_set, "fv_followup_policy", fv_followup_value);

#[tauri::command]
pub fn agentos_fv_required_followup_manage(app: AppHandle, action: String,
  agent: String, paths: String, complete: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = fv_followup_manage(s, &action, &agent, &paths, &complete)?;
    fv_followup_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn fv_intentformal_round89() {
    assert_eq!(fv_intentformal_verdict(20, 14), "bad");
    assert_eq!(fv_intentformal_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = fv_intentformal_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = fv_intentformal_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn fv_precond_round89() {
    assert_eq!(fv_precond_verdict(20, 14), "bad");
    assert_eq!(fv_precond_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = fv_precond_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = fv_precond_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn fv_postcond_round89() {
    assert_eq!(fv_postcond_verdict(20, 14), "bad");
    assert_eq!(fv_postcond_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = fv_postcond_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = fv_postcond_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn fv_planverify_round89() {
    assert_eq!(fv_planverify_verdict(20, 14), "bad");
    assert_eq!(fv_planverify_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = fv_planverify_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = fv_planverify_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn fv_conformance_round89() {
    assert_eq!(fv_conformance_verdict(20, 14), "bad");
    assert_eq!(fv_conformance_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = fv_conformance_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = fv_conformance_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn fv_compoundfault_round89() {
    assert_eq!(fv_compoundfault_verdict(20, 14), "bad");
    assert_eq!(fv_compoundfault_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = fv_compoundfault_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = fv_compoundfault_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn fv_proofexec_round89() {
    assert_eq!(fv_proofexec_verdict(20, 14), "bad");
    assert_eq!(fv_proofexec_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = fv_proofexec_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = fv_proofexec_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn fv_nulldeny_round89() {
    assert_eq!(fv_nulldeny_verdict(20, 14), "bad");
    assert_eq!(fv_nulldeny_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = fv_nulldeny_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = fv_nulldeny_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn fv_recoveryguide_round89() {
    assert_eq!(fv_recoveryguide_verdict(20, 14), "bad");
    assert_eq!(fv_recoveryguide_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = fv_recoveryguide_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = fv_recoveryguide_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn fv_followup_round89() {
    assert_eq!(fv_followup_verdict(20, 14), "bad");
    assert_eq!(fv_followup_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = fv_followup_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = fv_followup_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
