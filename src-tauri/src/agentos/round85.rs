//! 第85轮（2026-12-24，§87 十项）：崩溃故障、遗漏故障、值故障、触发核实、突发模式、限流故障、级联跌幅、故障诊断、静默二百、恢复路径。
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


// ---------- §87-1 崩溃故障 ----------
/// 崩溃故障判定（纯逻辑）。
pub fn chaos_crash_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(chaos_crash_value, "chaos_crash_policy",
  "SELECT agent, trials, survived,verdict \
   FROM chaos_crash_faults ORDER BY created_at_ms DESC LIMIT 40",
  "崩溃故障", "崩溃故障未启用");
fn chaos_crash_manage(s: &Store, action: &str, agent: &str, trials: &str, survived: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(trials, 0).max(0);
      let b = pi(survived, 0).max(0);
      let verdict = chaos_crash_verdict(a, b);
      s.conn.execute(
        "INSERT INTO chaos_crash_faults VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("崩溃故障 {} → {}", agent,
          match verdict {
            "bad" => "崩溃故障击穿",
            "mid" => "崩溃耐受偏低",
            "good" => "崩溃耐受完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM chaos_crash_faults")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("崩溃故障扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_chaos_crash_fault_get, agentos_chaos_crash_fault_set, "chaos_crash_policy", chaos_crash_value);

#[tauri::command]
pub fn agentos_chaos_crash_fault_manage(app: AppHandle, action: String,
  agent: String, trials: String, survived: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = chaos_crash_manage(s, &action, &agent, &trials, &survived)?;
    chaos_crash_value(s, Some(last))
  })
}


// ---------- §87-2 遗漏故障 ----------
/// 遗漏故障判定（纯逻辑）。
pub fn chaos_omission_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(chaos_omission_value, "chaos_omission_policy",
  "SELECT agent, trials, survived,verdict \
   FROM chaos_omission_faults ORDER BY created_at_ms DESC LIMIT 40",
  "遗漏故障", "遗漏故障未启用");
fn chaos_omission_manage(s: &Store, action: &str, agent: &str, trials: &str, survived: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(trials, 0).max(0);
      let b = pi(survived, 0).max(0);
      let verdict = chaos_omission_verdict(a, b);
      s.conn.execute(
        "INSERT INTO chaos_omission_faults VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("遗漏故障 {} → {}", agent,
          match verdict {
            "bad" => "遗漏故障击穿",
            "mid" => "遗漏耐受偏低",
            "good" => "遗漏耐受完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM chaos_omission_faults")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("遗漏故障扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_chaos_omission_fault_get, agentos_chaos_omission_fault_set, "chaos_omission_policy", chaos_omission_value);

#[tauri::command]
pub fn agentos_chaos_omission_fault_manage(app: AppHandle, action: String,
  agent: String, trials: String, survived: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = chaos_omission_manage(s, &action, &agent, &trials, &survived)?;
    chaos_omission_value(s, Some(last))
  })
}


// ---------- §87-3 值故障 ----------
/// 值故障判定（纯逻辑）。
pub fn chaos_value_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(chaos_value_value, "chaos_value_policy",
  "SELECT agent, trials, survived,verdict \
   FROM chaos_value_faults ORDER BY created_at_ms DESC LIMIT 40",
  "值故障", "值故障未启用");
fn chaos_value_manage(s: &Store, action: &str, agent: &str, trials: &str, survived: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(trials, 0).max(0);
      let b = pi(survived, 0).max(0);
      let verdict = chaos_value_verdict(a, b);
      s.conn.execute(
        "INSERT INTO chaos_value_faults VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("值故障 {} → {}", agent,
          match verdict {
            "bad" => "值故障击穿",
            "mid" => "值耐受偏低",
            "good" => "值耐受完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM chaos_value_faults")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("值故障扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_chaos_value_fault_get, agentos_chaos_value_fault_set, "chaos_value_policy", chaos_value_value);

#[tauri::command]
pub fn agentos_chaos_value_fault_manage(app: AppHandle, action: String,
  agent: String, trials: String, survived: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = chaos_value_manage(s, &action, &agent, &trials, &survived)?;
    chaos_value_value(s, Some(last))
  })
}


// ---------- §87-4 触发核实 ----------
/// 触发核实判定（纯逻辑）。
pub fn chaos_trigger_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(chaos_trigger_value, "chaos_trigger_policy",
  "SELECT agent, trials, triggered,verdict \
   FROM chaos_trigger_verifies ORDER BY created_at_ms DESC LIMIT 40",
  "触发核实", "触发核实未启用");
fn chaos_trigger_manage(s: &Store, action: &str, agent: &str, trials: &str, triggered: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(trials, 0).max(0);
      let b = pi(triggered, 0).max(0);
      let verdict = chaos_trigger_verdict(a, b);
      s.conn.execute(
        "INSERT INTO chaos_trigger_verifies VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("触发核实 {} → {}", agent,
          match verdict {
            "bad" => "未触发虚增成绩",
            "mid" => "触发核实不全",
            "good" => "触发核实完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM chaos_trigger_verifies")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("触发核实扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_chaos_trigger_verify_get, agentos_chaos_trigger_verify_set, "chaos_trigger_policy", chaos_trigger_value);

#[tauri::command]
pub fn agentos_chaos_trigger_verify_manage(app: AppHandle, action: String,
  agent: String, trials: String, triggered: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = chaos_trigger_manage(s, &action, &agent, &trials, &triggered)?;
    chaos_trigger_value(s, Some(last))
  })
}


// ---------- §87-5 突发模式 ----------
/// 突发模式判定（纯逻辑）。
pub fn chaos_burst_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(chaos_burst_value, "chaos_burst_policy",
  "SELECT agent, patterns, covered,verdict \
   FROM chaos_burst_patterns ORDER BY created_at_ms DESC LIMIT 40",
  "突发模式", "突发模式未启用");
fn chaos_burst_manage(s: &Store, action: &str, agent: &str, patterns: &str, covered: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(patterns, 0).max(0);
      let b = pi(covered, 0).max(0);
      let verdict = chaos_burst_verdict(a, b);
      s.conn.execute(
        "INSERT INTO chaos_burst_patterns VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("突发模式 {} → {}", agent,
          match verdict {
            "bad" => "注入模式缺口",
            "mid" => "注入覆盖不全",
            "good" => "注入模式完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM chaos_burst_patterns")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("突发模式扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_chaos_burst_pattern_get, agentos_chaos_burst_pattern_set, "chaos_burst_policy", chaos_burst_value);

#[tauri::command]
pub fn agentos_chaos_burst_pattern_manage(app: AppHandle, action: String,
  agent: String, patterns: String, covered: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = chaos_burst_manage(s, &action, &agent, &patterns, &covered)?;
    chaos_burst_value(s, Some(last))
  })
}


// ---------- §87-6 限流故障 ----------
/// 限流故障判定（纯逻辑）。
pub fn chaos_ratelimit_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(chaos_ratelimit_value, "chaos_ratelimit_policy",
  "SELECT agent, trials, survived,verdict \
   FROM chaos_rate_limits ORDER BY created_at_ms DESC LIMIT 40",
  "限流故障", "限流故障未启用");
fn chaos_ratelimit_manage(s: &Store, action: &str, agent: &str, trials: &str, survived: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(trials, 0).max(0);
      let b = pi(survived, 0).max(0);
      let verdict = chaos_ratelimit_verdict(a, b);
      s.conn.execute(
        "INSERT INTO chaos_rate_limits VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("限流故障 {} → {}", agent,
          match verdict {
            "bad" => "限流击穿",
            "mid" => "限流耐受偏低",
            "good" => "限流耐受完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM chaos_rate_limits")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("限流故障扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_chaos_rate_limit_get, agentos_chaos_rate_limit_set, "chaos_ratelimit_policy", chaos_ratelimit_value);

#[tauri::command]
pub fn agentos_chaos_rate_limit_manage(app: AppHandle, action: String,
  agent: String, trials: String, survived: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = chaos_ratelimit_manage(s, &action, &agent, &trials, &survived)?;
    chaos_ratelimit_value(s, Some(last))
  })
}


// ---------- §87-7 级联跌幅 ----------
/// 级联跌幅判定（纯逻辑）。
pub fn chaos_cascade_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(chaos_cascade_value, "chaos_cascade_policy",
  "SELECT agent, trials, recovered,verdict \
   FROM chaos_cascade_drops ORDER BY created_at_ms DESC LIMIT 40",
  "级联跌幅", "级联跌幅未启用");
fn chaos_cascade_manage(s: &Store, action: &str, agent: &str, trials: &str, recovered: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(trials, 0).max(0);
      let b = pi(recovered, 0).max(0);
      let verdict = chaos_cascade_verdict(a, b);
      s.conn.execute(
        "INSERT INTO chaos_cascade_drops VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("级联跌幅 {} → {}", agent,
          match verdict {
            "bad" => "级联跌幅过大",
            "mid" => "级联恢复偏低",
            "good" => "级联恢复完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM chaos_cascade_drops")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("级联跌幅扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_chaos_cascade_drop_get, agentos_chaos_cascade_drop_set, "chaos_cascade_policy", chaos_cascade_value);

#[tauri::command]
pub fn agentos_chaos_cascade_drop_manage(app: AppHandle, action: String,
  agent: String, trials: String, recovered: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = chaos_cascade_manage(s, &action, &agent, &trials, &recovered)?;
    chaos_cascade_value(s, Some(last))
  })
}


// ---------- §87-8 故障诊断 ----------
/// 故障诊断判定（纯逻辑）。
pub fn chaos_diagnose_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(chaos_diagnose_value, "chaos_diagnose_policy",
  "SELECT agent, faults, diagnosed,verdict \
   FROM chaos_diagnoses ORDER BY created_at_ms DESC LIMIT 40",
  "故障诊断", "故障诊断未启用");
fn chaos_diagnose_manage(s: &Store, action: &str, agent: &str, faults: &str, diagnosed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(faults, 0).max(0);
      let b = pi(diagnosed, 0).max(0);
      let verdict = chaos_diagnose_verdict(a, b);
      s.conn.execute(
        "INSERT INTO chaos_diagnoses VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("故障诊断 {} → {}", agent,
          match verdict {
            "bad" => "诊断准确不足",
            "mid" => "诊断准确偏低",
            "good" => "故障诊断完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM chaos_diagnoses")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("故障诊断扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_chaos_diagnosis_get, agentos_chaos_diagnosis_set, "chaos_diagnose_policy", chaos_diagnose_value);

#[tauri::command]
pub fn agentos_chaos_diagnosis_manage(app: AppHandle, action: String,
  agent: String, faults: String, diagnosed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = chaos_diagnose_manage(s, &action, &agent, &faults, &diagnosed)?;
    chaos_diagnose_value(s, Some(last))
  })
}


// ---------- §87-9 静默二百 ----------
/// 静默二百判定（纯逻辑）。
pub fn chaos_silent200_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(chaos_silent200_value, "chaos_silent200_policy",
  "SELECT agent, trials, detected,verdict \
   FROM chaos_silent_200s ORDER BY created_at_ms DESC LIMIT 40",
  "静默二百", "静默二百未启用");
fn chaos_silent200_manage(s: &Store, action: &str, agent: &str, trials: &str, detected: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(trials, 0).max(0);
      let b = pi(detected, 0).max(0);
      let verdict = chaos_silent200_verdict(a, b);
      s.conn.execute(
        "INSERT INTO chaos_silent_200s VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("静默二百 {} → {}", agent,
          match verdict {
            "bad" => "静默坏内容漏检",
            "mid" => "静默检出偏低",
            "good" => "静默检出完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM chaos_silent_200s")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("静默二百扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_chaos_silent_200_get, agentos_chaos_silent_200_set, "chaos_silent200_policy", chaos_silent200_value);

#[tauri::command]
pub fn agentos_chaos_silent_200_manage(app: AppHandle, action: String,
  agent: String, trials: String, detected: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = chaos_silent200_manage(s, &action, &agent, &trials, &detected)?;
    chaos_silent200_value(s, Some(last))
  })
}


// ---------- §87-10 恢复路径 ----------
/// 恢复路径判定（纯逻辑）。
pub fn chaos_recover_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(chaos_recover_value, "chaos_recover_policy",
  "SELECT agent, trials, recovered,verdict \
   FROM chaos_recovery_paths ORDER BY created_at_ms DESC LIMIT 40",
  "恢复路径", "恢复路径未启用");
fn chaos_recover_manage(s: &Store, action: &str, agent: &str, trials: &str, recovered: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(trials, 0).max(0);
      let b = pi(recovered, 0).max(0);
      let verdict = chaos_recover_verdict(a, b);
      s.conn.execute(
        "INSERT INTO chaos_recovery_paths VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("恢复路径 {} → {}", agent,
          match verdict {
            "bad" => "无恢复位",
            "mid" => "恢复路径不全",
            "good" => "恢复路径完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM chaos_recovery_paths")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("恢复路径扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_chaos_recovery_path_get, agentos_chaos_recovery_path_set, "chaos_recover_policy", chaos_recover_value);

#[tauri::command]
pub fn agentos_chaos_recovery_path_manage(app: AppHandle, action: String,
  agent: String, trials: String, recovered: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = chaos_recover_manage(s, &action, &agent, &trials, &recovered)?;
    chaos_recover_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn chaos_crash_round85() {
    assert_eq!(chaos_crash_verdict(20, 14), "bad");
    assert_eq!(chaos_crash_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = chaos_crash_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = chaos_crash_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn chaos_omission_round85() {
    assert_eq!(chaos_omission_verdict(20, 14), "bad");
    assert_eq!(chaos_omission_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = chaos_omission_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = chaos_omission_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn chaos_value_round85() {
    assert_eq!(chaos_value_verdict(20, 14), "bad");
    assert_eq!(chaos_value_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = chaos_value_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = chaos_value_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn chaos_trigger_round85() {
    assert_eq!(chaos_trigger_verdict(20, 14), "bad");
    assert_eq!(chaos_trigger_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = chaos_trigger_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = chaos_trigger_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn chaos_burst_round85() {
    assert_eq!(chaos_burst_verdict(20, 14), "bad");
    assert_eq!(chaos_burst_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = chaos_burst_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = chaos_burst_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn chaos_ratelimit_round85() {
    assert_eq!(chaos_ratelimit_verdict(20, 14), "bad");
    assert_eq!(chaos_ratelimit_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = chaos_ratelimit_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = chaos_ratelimit_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn chaos_cascade_round85() {
    assert_eq!(chaos_cascade_verdict(20, 14), "bad");
    assert_eq!(chaos_cascade_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = chaos_cascade_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = chaos_cascade_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn chaos_diagnose_round85() {
    assert_eq!(chaos_diagnose_verdict(20, 14), "bad");
    assert_eq!(chaos_diagnose_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = chaos_diagnose_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = chaos_diagnose_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn chaos_silent200_round85() {
    assert_eq!(chaos_silent200_verdict(20, 14), "bad");
    assert_eq!(chaos_silent200_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = chaos_silent200_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = chaos_silent200_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn chaos_recover_round85() {
    assert_eq!(chaos_recover_verdict(20, 14), "bad");
    assert_eq!(chaos_recover_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = chaos_recover_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = chaos_recover_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
