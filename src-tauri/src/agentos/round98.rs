//! 第98轮（2026-12-24，§100 十项）：失败重复防护、临时故障重试、错误细节回喂、验证裁决简洁、失败调用脱敏、循环熔断、批量部分失败停、结构化反思、自恢复等待、干预时机预测。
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


// ---------- §100-1 失败重复防护 ----------
/// 失败重复防护判定（纯逻辑）。
pub fn fr_repeatguard_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(fr_repeatguard_value, "fr_repeatguard_policy",
  "SELECT agent, failures, guarded,verdict \
   FROM fr_failure_repeat_guards ORDER BY created_at_ms DESC LIMIT 40",
  "失败重复防护", "失败重复防护未启用");
fn fr_repeatguard_manage(s: &Store, action: &str, agent: &str, failures: &str, guarded: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(failures, 0).max(0);
      let b = pi(guarded, 0).max(0);
      let verdict = fr_repeatguard_verdict(a, b);
      s.conn.execute(
        "INSERT INTO fr_failure_repeat_guards VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("失败重复防护 {} → {}", agent,
          match verdict {
            "bad" => "失败原样重复",
            "mid" => "防护覆盖不全",
            "good" => "重复防护完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM fr_failure_repeat_guards")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("失败重复防护扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_fr_failure_repeat_guard_get, agentos_fr_failure_repeat_guard_set, "fr_repeatguard_policy", fr_repeatguard_value);

#[tauri::command]
pub fn agentos_fr_failure_repeat_guard_manage(app: AppHandle, action: String,
  agent: String, failures: String, guarded: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = fr_repeatguard_manage(s, &action, &agent, &failures, &guarded)?;
    fr_repeatguard_value(s, Some(last))
  })
}


// ---------- §100-2 临时故障重试 ----------
/// 临时故障重试判定（纯逻辑）。
pub fn fr_outageretry_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(fr_outageretry_value, "fr_outageretry_policy",
  "SELECT agent, outages, retried,verdict \
   FROM fr_outage_retries ORDER BY created_at_ms DESC LIMIT 40",
  "临时故障重试", "临时故障重试未启用");
fn fr_outageretry_manage(s: &Store, action: &str, agent: &str, outages: &str, retried: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(outages, 0).max(0);
      let b = pi(retried, 0).max(0);
      let verdict = fr_outageretry_verdict(a, b);
      s.conn.execute(
        "INSERT INTO fr_outage_retries VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("临时故障重试 {} → {}", agent,
          match verdict {
            "bad" => "中断后放弃",
            "mid" => "重试覆盖不全",
            "good" => "中断重试完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM fr_outage_retries")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("临时故障重试扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_fr_outage_retry_get, agentos_fr_outage_retry_set, "fr_outageretry_policy", fr_outageretry_value);

#[tauri::command]
pub fn agentos_fr_outage_retry_manage(app: AppHandle, action: String,
  agent: String, outages: String, retried: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = fr_outageretry_manage(s, &action, &agent, &outages, &retried)?;
    fr_outageretry_value(s, Some(last))
  })
}


// ---------- §100-3 错误细节回喂 ----------
/// 错误细节回喂判定（纯逻辑）。
pub fn fr_errordetail_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(fr_errordetail_value, "fr_errordetail_policy",
  "SELECT agent, errors, detailed,verdict \
   FROM fr_error_detail_feedbacks ORDER BY created_at_ms DESC LIMIT 40",
  "错误细节回喂", "错误细节回喂未启用");
fn fr_errordetail_manage(s: &Store, action: &str, agent: &str, errors: &str, detailed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(errors, 0).max(0);
      let b = pi(detailed, 0).max(0);
      let verdict = fr_errordetail_verdict(a, b);
      s.conn.execute(
        "INSERT INTO fr_error_detail_feedbacks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("错误细节回喂 {} → {}", agent,
          match verdict {
            "bad" => "错误信息被泛化",
            "mid" => "回喂覆盖不全",
            "good" => "细节回喂完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM fr_error_detail_feedbacks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("错误细节回喂扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_fr_error_detail_feedback_get, agentos_fr_error_detail_feedback_set, "fr_errordetail_policy", fr_errordetail_value);

#[tauri::command]
pub fn agentos_fr_error_detail_feedback_manage(app: AppHandle, action: String,
  agent: String, errors: String, detailed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = fr_errordetail_manage(s, &action, &agent, &errors, &detailed)?;
    fr_errordetail_value(s, Some(last))
  })
}


// ---------- §100-4 验证裁决简洁 ----------
/// 验证裁决简洁判定（纯逻辑）。
pub fn fr_verdictterse_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(fr_verdictterse_value, "fr_verdictterse_policy",
  "SELECT agent, rejections, terse,verdict \
   FROM fr_verifier_verdict_terses ORDER BY created_at_ms DESC LIMIT 40",
  "验证裁决简洁", "验证裁决简洁未启用");
fn fr_verdictterse_manage(s: &Store, action: &str, agent: &str, rejections: &str, terse: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(rejections, 0).max(0);
      let b = pi(terse, 0).max(0);
      let verdict = fr_verdictterse_verdict(a, b);
      s.conn.execute(
        "INSERT INTO fr_verifier_verdict_terses VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("验证裁决简洁 {} → {}", agent,
          match verdict {
            "bad" => "拒绝细节助规避",
            "mid" => "简洁覆盖不全",
            "good" => "裁决简洁完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM fr_verifier_verdict_terses")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("验证裁决简洁扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_fr_verifier_verdict_terse_get, agentos_fr_verifier_verdict_terse_set, "fr_verdictterse_policy", fr_verdictterse_value);

#[tauri::command]
pub fn agentos_fr_verifier_verdict_terse_manage(app: AppHandle, action: String,
  agent: String, rejections: String, terse: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = fr_verdictterse_manage(s, &action, &agent, &rejections, &terse)?;
    fr_verdictterse_value(s, Some(last))
  })
}


// ---------- §100-5 失败调用脱敏 ----------
/// 失败调用脱敏判定（纯逻辑）。
pub fn fr_failredact_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(fr_failredact_value, "fr_failredact_policy",
  "SELECT agent, records, redacted,verdict \
   FROM fr_failed_call_redactions ORDER BY created_at_ms DESC LIMIT 40",
  "失败调用脱敏", "失败调用脱敏未启用");
fn fr_failredact_manage(s: &Store, action: &str, agent: &str, records: &str, redacted: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(records, 0).max(0);
      let b = pi(redacted, 0).max(0);
      let verdict = fr_failredact_verdict(a, b);
      s.conn.execute(
        "INSERT INTO fr_failed_call_redactions VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("失败调用脱敏 {} → {}", agent,
          match verdict {
            "bad" => "失败文本诱重复",
            "mid" => "脱敏覆盖不全",
            "good" => "失败脱敏完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM fr_failed_call_redactions")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("失败调用脱敏扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_fr_failed_call_redaction_get, agentos_fr_failed_call_redaction_set, "fr_failredact_policy", fr_failredact_value);

#[tauri::command]
pub fn agentos_fr_failed_call_redaction_manage(app: AppHandle, action: String,
  agent: String, records: String, redacted: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = fr_failredact_manage(s, &action, &agent, &records, &redacted)?;
    fr_failredact_value(s, Some(last))
  })
}


// ---------- §100-6 循环熔断 ----------
/// 循环熔断判定（纯逻辑）。
pub fn fr_loopbreak_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(fr_loopbreak_value, "fr_loopbreak_policy",
  "SELECT agent, loops, broken,verdict \
   FROM fr_loop_breakers ORDER BY created_at_ms DESC LIMIT 40",
  "循环熔断", "循环熔断未启用");
fn fr_loopbreak_manage(s: &Store, action: &str, agent: &str, loops: &str, broken: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(loops, 0).max(0);
      let b = pi(broken, 0).max(0);
      let verdict = fr_loopbreak_verdict(a, b);
      s.conn.execute(
        "INSERT INTO fr_loop_breakers VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("循环熔断 {} → {}", agent,
          match verdict {
            "bad" => "死循环烧成本",
            "mid" => "熔断覆盖不全",
            "good" => "循环熔断完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM fr_loop_breakers")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("循环熔断扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_fr_loop_breaker_get, agentos_fr_loop_breaker_set, "fr_loopbreak_policy", fr_loopbreak_value);

#[tauri::command]
pub fn agentos_fr_loop_breaker_manage(app: AppHandle, action: String,
  agent: String, loops: String, broken: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = fr_loopbreak_manage(s, &action, &agent, &loops, &broken)?;
    fr_loopbreak_value(s, Some(last))
  })
}


// ---------- §100-7 批量部分失败停 ----------
/// 批量部分失败停判定（纯逻辑）。
pub fn fr_batchhalt_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(fr_batchhalt_value, "fr_batchhalt_policy",
  "SELECT agent, batches, halted,verdict \
   FROM fr_partial_batch_halts ORDER BY created_at_ms DESC LIMIT 40",
  "批量部分失败停", "批量部分失败停未启用");
fn fr_batchhalt_manage(s: &Store, action: &str, agent: &str, batches: &str, halted: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(batches, 0).max(0);
      let b = pi(halted, 0).max(0);
      let verdict = fr_batchhalt_verdict(a, b);
      s.conn.execute(
        "INSERT INTO fr_partial_batch_halts VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("批量部分失败停 {} → {}", agent,
          match verdict {
            "bad" => "假设整批完成",
            "mid" => "停批覆盖不全",
            "good" => "批量停完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM fr_partial_batch_halts")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("批量部分失败停扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_fr_partial_batch_halt_get, agentos_fr_partial_batch_halt_set, "fr_batchhalt_policy", fr_batchhalt_value);

#[tauri::command]
pub fn agentos_fr_partial_batch_halt_manage(app: AppHandle, action: String,
  agent: String, batches: String, halted: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = fr_batchhalt_manage(s, &action, &agent, &batches, &halted)?;
    fr_batchhalt_value(s, Some(last))
  })
}


// ---------- §100-8 结构化反思 ----------
/// 结构化反思判定（纯逻辑）。
pub fn fr_reflectstep_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(fr_reflectstep_value, "fr_reflectstep_policy",
  "SELECT agent, recoveries, reflected,verdict \
   FROM fr_structured_reflections ORDER BY created_at_ms DESC LIMIT 40",
  "结构化反思", "结构化反思未启用");
fn fr_reflectstep_manage(s: &Store, action: &str, agent: &str, recoveries: &str, reflected: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(recoveries, 0).max(0);
      let b = pi(reflected, 0).max(0);
      let verdict = fr_reflectstep_verdict(a, b);
      s.conn.execute(
        "INSERT INTO fr_structured_reflections VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("结构化反思 {} → {}", agent,
          match verdict {
            "bad" => "无诊断盲重试",
            "mid" => "反思覆盖不全",
            "good" => "结构反思完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM fr_structured_reflections")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("结构化反思扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_fr_structured_reflection_get, agentos_fr_structured_reflection_set, "fr_reflectstep_policy", fr_reflectstep_value);

#[tauri::command]
pub fn agentos_fr_structured_reflection_manage(app: AppHandle, action: String,
  agent: String, recoveries: String, reflected: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = fr_reflectstep_manage(s, &action, &agent, &recoveries, &reflected)?;
    fr_reflectstep_value(s, Some(last))
  })
}


// ---------- §100-9 自恢复等待 ----------
/// 自恢复等待判定（纯逻辑）。
pub fn fr_selfrecover_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(fr_selfrecover_value, "fr_selfrecover_policy",
  "SELECT agent, errors, waited,verdict \
   FROM fr_self_recovery_waits ORDER BY created_at_ms DESC LIMIT 40",
  "自恢复等待", "自恢复等待未启用");
fn fr_selfrecover_manage(s: &Store, action: &str, agent: &str, errors: &str, waited: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(errors, 0).max(0);
      let b = pi(waited, 0).max(0);
      let verdict = fr_selfrecover_verdict(a, b);
      s.conn.execute(
        "INSERT INTO fr_self_recovery_waits VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("自恢复等待 {} → {}", agent,
          match verdict {
            "bad" => "过早外部干预",
            "mid" => "等待覆盖不全",
            "good" => "自恢复等待完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM fr_self_recovery_waits")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("自恢复等待扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_fr_self_recovery_wait_get, agentos_fr_self_recovery_wait_set, "fr_selfrecover_policy", fr_selfrecover_value);

#[tauri::command]
pub fn agentos_fr_self_recovery_wait_manage(app: AppHandle, action: String,
  agent: String, errors: String, waited: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = fr_selfrecover_manage(s, &action, &agent, &errors, &waited)?;
    fr_selfrecover_value(s, Some(last))
  })
}


// ---------- §100-10 干预时机预测 ----------
/// 干预时机预测判定（纯逻辑）。
pub fn fr_intervenepred_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(fr_intervenepred_value, "fr_intervenepred_policy",
  "SELECT agent, errors, predicted,verdict \
   FROM fr_intervention_predictions ORDER BY created_at_ms DESC LIMIT 40",
  "干预时机预测", "干预时机预测未启用");
fn fr_intervenepred_manage(s: &Store, action: &str, agent: &str, errors: &str, predicted: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(errors, 0).max(0);
      let b = pi(predicted, 0).max(0);
      let verdict = fr_intervenepred_verdict(a, b);
      s.conn.execute(
        "INSERT INTO fr_intervention_predictions VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("干预时机预测 {} → {}", agent,
          match verdict {
            "bad" => "干预时机盲目",
            "mid" => "预测覆盖不全",
            "good" => "干预预测完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM fr_intervention_predictions")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("干预时机预测扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_fr_intervention_prediction_get, agentos_fr_intervention_prediction_set, "fr_intervenepred_policy", fr_intervenepred_value);

#[tauri::command]
pub fn agentos_fr_intervention_prediction_manage(app: AppHandle, action: String,
  agent: String, errors: String, predicted: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = fr_intervenepred_manage(s, &action, &agent, &errors, &predicted)?;
    fr_intervenepred_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn fr_repeatguard_round98() {
    assert_eq!(fr_repeatguard_verdict(20, 14), "bad");
    assert_eq!(fr_repeatguard_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = fr_repeatguard_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = fr_repeatguard_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn fr_outageretry_round98() {
    assert_eq!(fr_outageretry_verdict(20, 14), "bad");
    assert_eq!(fr_outageretry_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = fr_outageretry_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = fr_outageretry_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn fr_errordetail_round98() {
    assert_eq!(fr_errordetail_verdict(20, 14), "bad");
    assert_eq!(fr_errordetail_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = fr_errordetail_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = fr_errordetail_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn fr_verdictterse_round98() {
    assert_eq!(fr_verdictterse_verdict(20, 14), "bad");
    assert_eq!(fr_verdictterse_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = fr_verdictterse_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = fr_verdictterse_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn fr_failredact_round98() {
    assert_eq!(fr_failredact_verdict(20, 14), "bad");
    assert_eq!(fr_failredact_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = fr_failredact_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = fr_failredact_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn fr_loopbreak_round98() {
    assert_eq!(fr_loopbreak_verdict(20, 14), "bad");
    assert_eq!(fr_loopbreak_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = fr_loopbreak_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = fr_loopbreak_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn fr_batchhalt_round98() {
    assert_eq!(fr_batchhalt_verdict(20, 14), "bad");
    assert_eq!(fr_batchhalt_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = fr_batchhalt_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = fr_batchhalt_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn fr_reflectstep_round98() {
    assert_eq!(fr_reflectstep_verdict(20, 14), "bad");
    assert_eq!(fr_reflectstep_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = fr_reflectstep_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = fr_reflectstep_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn fr_selfrecover_round98() {
    assert_eq!(fr_selfrecover_verdict(20, 14), "bad");
    assert_eq!(fr_selfrecover_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = fr_selfrecover_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = fr_selfrecover_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn fr_intervenepred_round98() {
    assert_eq!(fr_intervenepred_verdict(20, 14), "bad");
    assert_eq!(fr_intervenepred_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = fr_intervenepred_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = fr_intervenepred_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
