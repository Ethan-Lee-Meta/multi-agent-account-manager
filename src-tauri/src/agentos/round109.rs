//! 第109轮（2026-12-24，§111 十项）：过度依赖检出、依赖不足检出、委托采纳分离、置信校准、确认偏误防护、证据型解释、算法厌恶监测、分歧信号、依赖反馈环、团队基线对比。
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


// ---------- §111-1 过度依赖检出 ----------
/// 过度依赖检出判定（纯逻辑）。
pub fn ht_overrely_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ht_overrely_value, "ht_overrely_policy",
  "SELECT agent, suggestions, detected,verdict \
   FROM ht_over_reliance_detects ORDER BY created_at_ms DESC LIMIT 40",
  "过度依赖检出", "过度依赖检出未启用");
fn ht_overrely_manage(s: &Store, action: &str, agent: &str, suggestions: &str, detected: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(suggestions, 0).max(0);
      let b = pi(detected, 0).max(0);
      let verdict = ht_overrely_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ht_over_reliance_detects VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("过度依赖检出 {} → {}", agent,
          match verdict {
            "bad" => "自信错误照单全收",
            "mid" => "检出覆盖不全",
            "good" => "过度依赖完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ht_over_reliance_detects")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("过度依赖检出扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ht_over_reliance_detect_get, agentos_ht_over_reliance_detect_set, "ht_overrely_policy", ht_overrely_value);

#[tauri::command]
pub fn agentos_ht_over_reliance_detect_manage(app: AppHandle, action: String,
  agent: String, suggestions: String, detected: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ht_overrely_manage(s, &action, &agent, &suggestions, &detected)?;
    ht_overrely_value(s, Some(last))
  })
}


// ---------- §111-2 依赖不足检出 ----------
/// 依赖不足检出判定（纯逻辑）。
pub fn ht_underrely_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ht_underrely_value, "ht_underrely_policy",
  "SELECT agent, suggestions, detected,verdict \
   FROM ht_under_reliance_detects ORDER BY created_at_ms DESC LIMIT 40",
  "依赖不足检出", "依赖不足检出未启用");
fn ht_underrely_manage(s: &Store, action: &str, agent: &str, suggestions: &str, detected: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(suggestions, 0).max(0);
      let b = pi(detected, 0).max(0);
      let verdict = ht_underrely_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ht_under_reliance_detects VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("依赖不足检出 {} → {}", agent,
          match verdict {
            "bad" => "正确建议被弃用",
            "mid" => "检出覆盖不全",
            "good" => "依赖不足完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ht_under_reliance_detects")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("依赖不足检出扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ht_under_reliance_detect_get, agentos_ht_under_reliance_detect_set, "ht_underrely_policy", ht_underrely_value);

#[tauri::command]
pub fn agentos_ht_under_reliance_detect_manage(app: AppHandle, action: String,
  agent: String, suggestions: String, detected: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ht_underrely_manage(s, &action, &agent, &suggestions, &detected)?;
    ht_underrely_value(s, Some(last))
  })
}


// ---------- §111-3 委托采纳分离 ----------
/// 委托采纳分离判定（纯逻辑）。
pub fn ht_delegadopt_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ht_delegadopt_value, "ht_delegadopt_policy",
  "SELECT agent, decisions, separated,verdict \
   FROM ht_delegation_adoption_splits ORDER BY created_at_ms DESC LIMIT 40",
  "委托采纳分离", "委托采纳分离未启用");
fn ht_delegadopt_manage(s: &Store, action: &str, agent: &str, decisions: &str, separated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(decisions, 0).max(0);
      let b = pi(separated, 0).max(0);
      let verdict = ht_delegadopt_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ht_delegation_adoption_splits VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("委托采纳分离 {} → {}", agent,
          match verdict {
            "bad" => "委托采纳混为一谈",
            "mid" => "分离覆盖不全",
            "good" => "委托采纳完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ht_delegation_adoption_splits")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("委托采纳分离扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ht_delegation_adoption_split_get, agentos_ht_delegation_adoption_split_set, "ht_delegadopt_policy", ht_delegadopt_value);

#[tauri::command]
pub fn agentos_ht_delegation_adoption_split_manage(app: AppHandle, action: String,
  agent: String, decisions: String, separated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ht_delegadopt_manage(s, &action, &agent, &decisions, &separated)?;
    ht_delegadopt_value(s, Some(last))
  })
}


// ---------- §111-4 置信校准 ----------
/// 置信校准判定（纯逻辑）。
pub fn ht_confcalib_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ht_confcalib_value, "ht_confcalib_policy",
  "SELECT agent, predictions, calibrated,verdict \
   FROM ht_confidence_calibrations ORDER BY created_at_ms DESC LIMIT 40",
  "置信校准", "置信校准未启用");
fn ht_confcalib_manage(s: &Store, action: &str, agent: &str, predictions: &str, calibrated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(predictions, 0).max(0);
      let b = pi(calibrated, 0).max(0);
      let verdict = ht_confcalib_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ht_confidence_calibrations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("置信校准 {} → {}", agent,
          match verdict {
            "bad" => "分歧时置信如抛币",
            "mid" => "校准覆盖不全",
            "good" => "置信校准完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ht_confidence_calibrations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("置信校准扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ht_confidence_calibration_get, agentos_ht_confidence_calibration_set, "ht_confcalib_policy", ht_confcalib_value);

#[tauri::command]
pub fn agentos_ht_confidence_calibration_manage(app: AppHandle, action: String,
  agent: String, predictions: String, calibrated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ht_confcalib_manage(s, &action, &agent, &predictions, &calibrated)?;
    ht_confcalib_value(s, Some(last))
  })
}


// ---------- §111-5 确认偏误防护 ----------
/// 确认偏误防护判定（纯逻辑）。
pub fn ht_confirmbias_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ht_confirmbias_value, "ht_confirmbias_policy",
  "SELECT agent, cases, guarded,verdict \
   FROM ht_confirmation_bias_guards ORDER BY created_at_ms DESC LIMIT 40",
  "确认偏误防护", "确认偏误防护未启用");
fn ht_confirmbias_manage(s: &Store, action: &str, agent: &str, cases: &str, guarded: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(cases, 0).max(0);
      let b = pi(guarded, 0).max(0);
      let verdict = ht_confirmbias_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ht_confirmation_bias_guards VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("确认偏误防护 {} → {}", agent,
          match verdict {
            "bad" => "AI附和初错锁死",
            "mid" => "防护覆盖不全",
            "good" => "确认防护完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ht_confirmation_bias_guards")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("确认偏误防护扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ht_confirmation_bias_guard_get, agentos_ht_confirmation_bias_guard_set, "ht_confirmbias_policy", ht_confirmbias_value);

#[tauri::command]
pub fn agentos_ht_confirmation_bias_guard_manage(app: AppHandle, action: String,
  agent: String, cases: String, guarded: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ht_confirmbias_manage(s, &action, &agent, &cases, &guarded)?;
    ht_confirmbias_value(s, Some(last))
  })
}


// ---------- §111-6 证据型解释 ----------
/// 证据型解释判定（纯逻辑）。
pub fn ht_evidenceexpl_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ht_evidenceexpl_value, "ht_evidenceexpl_policy",
  "SELECT agent, explanations, evidenced,verdict \
   FROM ht_evidence_grounded_explains ORDER BY created_at_ms DESC LIMIT 40",
  "证据型解释", "证据型解释未启用");
fn ht_evidenceexpl_manage(s: &Store, action: &str, agent: &str, explanations: &str, evidenced: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(explanations, 0).max(0);
      let b = pi(evidenced, 0).max(0);
      let verdict = ht_evidenceexpl_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ht_evidence_grounded_explains VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("证据型解释 {} → {}", agent,
          match verdict {
            "bad" => "解释反助盲从",
            "mid" => "带证覆盖不全",
            "good" => "证据解释完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ht_evidence_grounded_explains")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("证据型解释扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ht_evidence_grounded_explain_get, agentos_ht_evidence_grounded_explain_set, "ht_evidenceexpl_policy", ht_evidenceexpl_value);

#[tauri::command]
pub fn agentos_ht_evidence_grounded_explain_manage(app: AppHandle, action: String,
  agent: String, explanations: String, evidenced: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ht_evidenceexpl_manage(s, &action, &agent, &explanations, &evidenced)?;
    ht_evidenceexpl_value(s, Some(last))
  })
}


// ---------- §111-7 算法厌恶监测 ----------
/// 算法厌恶监测判定（纯逻辑）。
pub fn ht_algoaversion_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ht_algoaversion_value, "ht_algoaversion_policy",
  "SELECT agent, users, monitored,verdict \
   FROM ht_algorithm_aversion_watches ORDER BY created_at_ms DESC LIMIT 40",
  "算法厌恶监测", "算法厌恶监测未启用");
fn ht_algoaversion_manage(s: &Store, action: &str, agent: &str, users: &str, monitored: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(users, 0).max(0);
      let b = pi(monitored, 0).max(0);
      let verdict = ht_algoaversion_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ht_algorithm_aversion_watches VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("算法厌恶监测 {} → {}", agent,
          match verdict {
            "bad" => "一错永弃算法",
            "mid" => "监测覆盖不全",
            "good" => "厌恶监测完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ht_algorithm_aversion_watches")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("算法厌恶监测扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ht_algorithm_aversion_watch_get, agentos_ht_algorithm_aversion_watch_set, "ht_algoaversion_policy", ht_algoaversion_value);

#[tauri::command]
pub fn agentos_ht_algorithm_aversion_watch_manage(app: AppHandle, action: String,
  agent: String, users: String, monitored: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ht_algoaversion_manage(s, &action, &agent, &users, &monitored)?;
    ht_algoaversion_value(s, Some(last))
  })
}


// ---------- §111-8 分歧信号 ----------
/// 分歧信号判定（纯逻辑）。
pub fn ht_disagree_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ht_disagree_value, "ht_disagree_policy",
  "SELECT agent, decisions, surfaced,verdict \
   FROM ht_disagreement_signals ORDER BY created_at_ms DESC LIMIT 40",
  "分歧信号", "分歧信号未启用");
fn ht_disagree_manage(s: &Store, action: &str, agent: &str, decisions: &str, surfaced: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(decisions, 0).max(0);
      let b = pi(surfaced, 0).max(0);
      let verdict = ht_disagree_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ht_disagreement_signals VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("分歧信号 {} → {}", agent,
          match verdict {
            "bad" => "人机分歧被掩盖",
            "mid" => "显形覆盖不全",
            "good" => "分歧信号完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ht_disagreement_signals")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("分歧信号扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ht_disagreement_signal_get, agentos_ht_disagreement_signal_set, "ht_disagree_policy", ht_disagree_value);

#[tauri::command]
pub fn agentos_ht_disagreement_signal_manage(app: AppHandle, action: String,
  agent: String, decisions: String, surfaced: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ht_disagree_manage(s, &action, &agent, &decisions, &surfaced)?;
    ht_disagree_value(s, Some(last))
  })
}


// ---------- §111-9 依赖反馈环 ----------
/// 依赖反馈环判定（纯逻辑）。
pub fn ht_relyfeedback_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ht_relyfeedback_value, "ht_relyfeedback_policy",
  "SELECT agent, decisions, fed,verdict \
   FROM ht_reliance_feedback_loops ORDER BY created_at_ms DESC LIMIT 40",
  "依赖反馈环", "依赖反馈环未启用");
fn ht_relyfeedback_manage(s: &Store, action: &str, agent: &str, decisions: &str, fed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(decisions, 0).max(0);
      let b = pi(fed, 0).max(0);
      let verdict = ht_relyfeedback_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ht_reliance_feedback_loops VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("依赖反馈环 {} → {}", agent,
          match verdict {
            "bad" => "采纳对错无人复盘",
            "mid" => "回流覆盖不全",
            "good" => "反馈环完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ht_reliance_feedback_loops")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("依赖反馈环扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ht_reliance_feedback_loop_get, agentos_ht_reliance_feedback_loop_set, "ht_relyfeedback_policy", ht_relyfeedback_value);

#[tauri::command]
pub fn agentos_ht_reliance_feedback_loop_manage(app: AppHandle, action: String,
  agent: String, decisions: String, fed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ht_relyfeedback_manage(s, &action, &agent, &decisions, &fed)?;
    ht_relyfeedback_value(s, Some(last))
  })
}


// ---------- §111-10 团队基线对比 ----------
/// 团队基线对比判定（纯逻辑）。
pub fn ht_teambaseline_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ht_teambaseline_value, "ht_teambaseline_policy",
  "SELECT agent, tasks, compared,verdict \
   FROM ht_team_baseline_compares ORDER BY created_at_ms DESC LIMIT 40",
  "团队基线对比", "团队基线对比未启用");
fn ht_teambaseline_manage(s: &Store, action: &str, agent: &str, tasks: &str, compared: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tasks, 0).max(0);
      let b = pi(compared, 0).max(0);
      let verdict = ht_teambaseline_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ht_team_baseline_compares VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("团队基线对比 {} → {}", agent,
          match verdict {
            "bad" => "团队不如单方不知",
            "mid" => "对比覆盖不全",
            "good" => "基线对比完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ht_team_baseline_compares")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("团队基线对比扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ht_team_baseline_compare_get, agentos_ht_team_baseline_compare_set, "ht_teambaseline_policy", ht_teambaseline_value);

#[tauri::command]
pub fn agentos_ht_team_baseline_compare_manage(app: AppHandle, action: String,
  agent: String, tasks: String, compared: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ht_teambaseline_manage(s, &action, &agent, &tasks, &compared)?;
    ht_teambaseline_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn ht_overrely_round109() {
    assert_eq!(ht_overrely_verdict(20, 14), "bad");
    assert_eq!(ht_overrely_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ht_overrely_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ht_overrely_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ht_underrely_round109() {
    assert_eq!(ht_underrely_verdict(20, 14), "bad");
    assert_eq!(ht_underrely_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ht_underrely_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ht_underrely_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ht_delegadopt_round109() {
    assert_eq!(ht_delegadopt_verdict(20, 14), "bad");
    assert_eq!(ht_delegadopt_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ht_delegadopt_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ht_delegadopt_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ht_confcalib_round109() {
    assert_eq!(ht_confcalib_verdict(20, 14), "bad");
    assert_eq!(ht_confcalib_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ht_confcalib_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ht_confcalib_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ht_confirmbias_round109() {
    assert_eq!(ht_confirmbias_verdict(20, 14), "bad");
    assert_eq!(ht_confirmbias_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ht_confirmbias_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ht_confirmbias_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ht_evidenceexpl_round109() {
    assert_eq!(ht_evidenceexpl_verdict(20, 14), "bad");
    assert_eq!(ht_evidenceexpl_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ht_evidenceexpl_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ht_evidenceexpl_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ht_algoaversion_round109() {
    assert_eq!(ht_algoaversion_verdict(20, 14), "bad");
    assert_eq!(ht_algoaversion_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ht_algoaversion_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ht_algoaversion_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ht_disagree_round109() {
    assert_eq!(ht_disagree_verdict(20, 14), "bad");
    assert_eq!(ht_disagree_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ht_disagree_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ht_disagree_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ht_relyfeedback_round109() {
    assert_eq!(ht_relyfeedback_verdict(20, 14), "bad");
    assert_eq!(ht_relyfeedback_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ht_relyfeedback_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ht_relyfeedback_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ht_teambaseline_round109() {
    assert_eq!(ht_teambaseline_verdict(20, 14), "bad");
    assert_eq!(ht_teambaseline_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ht_teambaseline_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ht_teambaseline_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
