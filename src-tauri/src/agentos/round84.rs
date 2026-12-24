//! 第84轮（2026-12-24，§86 十项）：语法层失败、模式层失败、语义层失败、确定性打捞、错误回喂重试、跨步错误学习、截断识别、死信队列、拒绝分类、修复留痕。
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


// ---------- §86-1 语法层失败 ----------
/// 语法层失败判定（纯逻辑）。
pub fn sout_syntax_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sout_syntax_value, "sout_syntax_policy",
  "SELECT agent, outputs, parsed,verdict \
   FROM sout_syntax_layers ORDER BY created_at_ms DESC LIMIT 40",
  "语法层失败", "语法层失败未启用");
fn sout_syntax_manage(s: &Store, action: &str, agent: &str, outputs: &str, parsed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(outputs, 0).max(0);
      let b = pi(parsed, 0).max(0);
      let verdict = sout_syntax_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sout_syntax_layers VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("语法层失败 {} → {}", agent,
          match verdict {
            "bad" => "语法失败率高",
            "mid" => "语法失败偏高",
            "good" => "语法层稳定",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sout_syntax_layers")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("语法层失败扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sout_syntax_layer_get, agentos_sout_syntax_layer_set, "sout_syntax_policy", sout_syntax_value);

#[tauri::command]
pub fn agentos_sout_syntax_layer_manage(app: AppHandle, action: String,
  agent: String, outputs: String, parsed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sout_syntax_manage(s, &action, &agent, &outputs, &parsed)?;
    sout_syntax_value(s, Some(last))
  })
}


// ---------- §86-2 模式层失败 ----------
/// 模式层失败判定（纯逻辑）。
pub fn sout_schema_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sout_schema_value, "sout_schema_policy",
  "SELECT agent, outputs, valid,verdict \
   FROM sout_schema_layers ORDER BY created_at_ms DESC LIMIT 40",
  "模式层失败", "模式层失败未启用");
fn sout_schema_manage(s: &Store, action: &str, agent: &str, outputs: &str, valid: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(outputs, 0).max(0);
      let b = pi(valid, 0).max(0);
      let verdict = sout_schema_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sout_schema_layers VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("模式层失败 {} → {}", agent,
          match verdict {
            "bad" => "模式失败率高",
            "mid" => "模式失败偏高",
            "good" => "模式层稳定",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sout_schema_layers")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("模式层失败扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sout_schema_layer_get, agentos_sout_schema_layer_set, "sout_schema_policy", sout_schema_value);

#[tauri::command]
pub fn agentos_sout_schema_layer_manage(app: AppHandle, action: String,
  agent: String, outputs: String, valid: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sout_schema_manage(s, &action, &agent, &outputs, &valid)?;
    sout_schema_value(s, Some(last))
  })
}


// ---------- §86-3 语义层失败 ----------
/// 语义层失败判定（纯逻辑）。
pub fn sout_semantic_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sout_semantic_value, "sout_semantic_policy",
  "SELECT agent, outputs, correct,verdict \
   FROM sout_semantic_layers ORDER BY created_at_ms DESC LIMIT 40",
  "语义层失败", "语义层失败未启用");
fn sout_semantic_manage(s: &Store, action: &str, agent: &str, outputs: &str, correct: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(outputs, 0).max(0);
      let b = pi(correct, 0).max(0);
      let verdict = sout_semantic_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sout_semantic_layers VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("语义层失败 {} → {}", agent,
          match verdict {
            "bad" => "合法但错误多",
            "mid" => "语义失败偏高",
            "good" => "语义层稳定",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sout_semantic_layers")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("语义层失败扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sout_semantic_layer_get, agentos_sout_semantic_layer_set, "sout_semantic_policy", sout_semantic_value);

#[tauri::command]
pub fn agentos_sout_semantic_layer_manage(app: AppHandle, action: String,
  agent: String, outputs: String, correct: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sout_semantic_manage(s, &action, &agent, &outputs, &correct)?;
    sout_semantic_value(s, Some(last))
  })
}


// ---------- §86-4 确定性打捞 ----------
/// 确定性打捞判定（纯逻辑）。
pub fn sout_salvage_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sout_salvage_value, "sout_salvage_policy",
  "SELECT agent, failures, salvaged,verdict \
   FROM sout_salvage_steps ORDER BY created_at_ms DESC LIMIT 40",
  "确定性打捞", "确定性打捞未启用");
fn sout_salvage_manage(s: &Store, action: &str, agent: &str, failures: &str, salvaged: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(failures, 0).max(0);
      let b = pi(salvaged, 0).max(0);
      let verdict = sout_salvage_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sout_salvage_steps VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("确定性打捞 {} → {}", agent,
          match verdict {
            "bad" => "打捞覆盖不足",
            "mid" => "打捞覆盖偏低",
            "good" => "打捞完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sout_salvage_steps")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("确定性打捞扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sout_salvage_step_get, agentos_sout_salvage_step_set, "sout_salvage_policy", sout_salvage_value);

#[tauri::command]
pub fn agentos_sout_salvage_step_manage(app: AppHandle, action: String,
  agent: String, failures: String, salvaged: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sout_salvage_manage(s, &action, &agent, &failures, &salvaged)?;
    sout_salvage_value(s, Some(last))
  })
}


// ---------- §86-5 错误回喂重试 ----------
/// 错误回喂重试判定（纯逻辑）。
pub fn sout_retry_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sout_retry_value, "sout_retry_policy",
  "SELECT agent, failures, recovered,verdict \
   FROM sout_retry_feedbacks ORDER BY created_at_ms DESC LIMIT 40",
  "错误回喂重试", "错误回喂重试未启用");
fn sout_retry_manage(s: &Store, action: &str, agent: &str, failures: &str, recovered: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(failures, 0).max(0);
      let b = pi(recovered, 0).max(0);
      let verdict = sout_retry_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sout_retry_feedbacks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("错误回喂重试 {} → {}", agent,
          match verdict {
            "bad" => "重试恢复不足",
            "mid" => "重试恢复偏低",
            "good" => "重试恢复完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sout_retry_feedbacks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("错误回喂重试扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sout_retry_feedback_get, agentos_sout_retry_feedback_set, "sout_retry_policy", sout_retry_value);

#[tauri::command]
pub fn agentos_sout_retry_feedback_manage(app: AppHandle, action: String,
  agent: String, failures: String, recovered: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sout_retry_manage(s, &action, &agent, &failures, &recovered)?;
    sout_retry_value(s, Some(last))
  })
}


// ---------- §86-6 跨步错误学习 ----------
/// 跨步错误学习判定（纯逻辑）。
pub fn sout_crossstep_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sout_crossstep_value, "sout_crossstep_policy",
  "SELECT agent, steps, informed,verdict \
   FROM sout_cross_steps ORDER BY created_at_ms DESC LIMIT 40",
  "跨步错误学习", "跨步错误学习未启用");
fn sout_crossstep_manage(s: &Store, action: &str, agent: &str, steps: &str, informed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(steps, 0).max(0);
      let b = pi(informed, 0).max(0);
      let verdict = sout_crossstep_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sout_cross_steps VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("跨步错误学习 {} → {}", agent,
          match verdict {
            "bad" => "同错跨步重犯",
            "mid" => "跨步学习不全",
            "good" => "跨步学习完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sout_cross_steps")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("跨步错误学习扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sout_cross_step_get, agentos_sout_cross_step_set, "sout_crossstep_policy", sout_crossstep_value);

#[tauri::command]
pub fn agentos_sout_cross_step_manage(app: AppHandle, action: String,
  agent: String, steps: String, informed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sout_crossstep_manage(s, &action, &agent, &steps, &informed)?;
    sout_crossstep_value(s, Some(last))
  })
}


// ---------- §86-7 截断识别 ----------
/// 截断识别判定（纯逻辑）。
pub fn sout_truncate_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sout_truncate_value, "sout_truncate_policy",
  "SELECT agent, outputs, complete,verdict \
   FROM sout_truncations ORDER BY created_at_ms DESC LIMIT 40",
  "截断识别", "截断识别未启用");
fn sout_truncate_manage(s: &Store, action: &str, agent: &str, outputs: &str, complete: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(outputs, 0).max(0);
      let b = pi(complete, 0).max(0);
      let verdict = sout_truncate_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sout_truncations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("截断识别 {} → {}", agent,
          match verdict {
            "bad" => "截断误判重试",
            "mid" => "截断识别不全",
            "good" => "截断识别完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sout_truncations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("截断识别扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sout_truncation_get, agentos_sout_truncation_set, "sout_truncate_policy", sout_truncate_value);

#[tauri::command]
pub fn agentos_sout_truncation_manage(app: AppHandle, action: String,
  agent: String, outputs: String, complete: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sout_truncate_manage(s, &action, &agent, &outputs, &complete)?;
    sout_truncate_value(s, Some(last))
  })
}


// ---------- §86-8 死信队列 ----------
/// 死信队列判定（纯逻辑）。
pub fn sout_deadletter_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sout_deadletter_value, "sout_deadletter_policy",
  "SELECT agent, exhausted, queued,verdict \
   FROM sout_dead_letters ORDER BY created_at_ms DESC LIMIT 40",
  "死信队列", "死信队列未启用");
fn sout_deadletter_manage(s: &Store, action: &str, agent: &str, exhausted: &str, queued: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(exhausted, 0).max(0);
      let b = pi(queued, 0).max(0);
      let verdict = sout_deadletter_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sout_dead_letters VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("死信队列 {} → {}", agent,
          match verdict {
            "bad" => "失败静默丢失",
            "mid" => "死信入队不全",
            "good" => "死信完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sout_dead_letters")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("死信队列扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sout_dead_letter_get, agentos_sout_dead_letter_set, "sout_deadletter_policy", sout_deadletter_value);

#[tauri::command]
pub fn agentos_sout_dead_letter_manage(app: AppHandle, action: String,
  agent: String, exhausted: String, queued: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sout_deadletter_manage(s, &action, &agent, &exhausted, &queued)?;
    sout_deadletter_value(s, Some(last))
  })
}


// ---------- §86-9 拒绝分类 ----------
/// 拒绝分类判定（纯逻辑）。
pub fn sout_refusal_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sout_refusal_value, "sout_refusal_policy",
  "SELECT agent, outputs, handled,verdict \
   FROM sout_refusal_kinds ORDER BY created_at_ms DESC LIMIT 40",
  "拒绝分类", "拒绝分类未启用");
fn sout_refusal_manage(s: &Store, action: &str, agent: &str, outputs: &str, handled: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(outputs, 0).max(0);
      let b = pi(handled, 0).max(0);
      let verdict = sout_refusal_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sout_refusal_kinds VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("拒绝分类 {} → {}", agent,
          match verdict {
            "bad" => "拒绝无限重试",
            "mid" => "拒绝分类不全",
            "good" => "拒绝分类完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sout_refusal_kinds")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("拒绝分类扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sout_refusal_kind_get, agentos_sout_refusal_kind_set, "sout_refusal_policy", sout_refusal_value);

#[tauri::command]
pub fn agentos_sout_refusal_kind_manage(app: AppHandle, action: String,
  agent: String, outputs: String, handled: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sout_refusal_manage(s, &action, &agent, &outputs, &handled)?;
    sout_refusal_value(s, Some(last))
  })
}


// ---------- §86-10 修复留痕 ----------
/// 修复留痕判定（纯逻辑）。
pub fn sout_repairlog_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sout_repairlog_value, "sout_repairlog_policy",
  "SELECT agent, repairs, logged,verdict \
   FROM sout_repair_logs ORDER BY created_at_ms DESC LIMIT 40",
  "修复留痕", "修复留痕未启用");
fn sout_repairlog_manage(s: &Store, action: &str, agent: &str, repairs: &str, logged: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(repairs, 0).max(0);
      let b = pi(logged, 0).max(0);
      let verdict = sout_repairlog_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sout_repair_logs VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("修复留痕 {} → {}", agent,
          match verdict {
            "bad" => "修复静默发生",
            "mid" => "修复留痕不全",
            "good" => "修复留痕完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sout_repair_logs")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("修复留痕扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sout_repair_log_get, agentos_sout_repair_log_set, "sout_repairlog_policy", sout_repairlog_value);

#[tauri::command]
pub fn agentos_sout_repair_log_manage(app: AppHandle, action: String,
  agent: String, repairs: String, logged: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sout_repairlog_manage(s, &action, &agent, &repairs, &logged)?;
    sout_repairlog_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn sout_syntax_round84() {
    assert_eq!(sout_syntax_verdict(20, 14), "bad");
    assert_eq!(sout_syntax_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sout_syntax_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sout_syntax_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sout_schema_round84() {
    assert_eq!(sout_schema_verdict(20, 14), "bad");
    assert_eq!(sout_schema_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sout_schema_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sout_schema_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sout_semantic_round84() {
    assert_eq!(sout_semantic_verdict(20, 14), "bad");
    assert_eq!(sout_semantic_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sout_semantic_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sout_semantic_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sout_salvage_round84() {
    assert_eq!(sout_salvage_verdict(20, 14), "bad");
    assert_eq!(sout_salvage_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sout_salvage_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sout_salvage_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sout_retry_round84() {
    assert_eq!(sout_retry_verdict(20, 14), "bad");
    assert_eq!(sout_retry_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sout_retry_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sout_retry_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sout_crossstep_round84() {
    assert_eq!(sout_crossstep_verdict(20, 14), "bad");
    assert_eq!(sout_crossstep_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sout_crossstep_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sout_crossstep_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sout_truncate_round84() {
    assert_eq!(sout_truncate_verdict(20, 14), "bad");
    assert_eq!(sout_truncate_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sout_truncate_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sout_truncate_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sout_deadletter_round84() {
    assert_eq!(sout_deadletter_verdict(20, 14), "bad");
    assert_eq!(sout_deadletter_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sout_deadletter_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sout_deadletter_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sout_refusal_round84() {
    assert_eq!(sout_refusal_verdict(20, 14), "bad");
    assert_eq!(sout_refusal_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sout_refusal_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sout_refusal_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sout_repairlog_round84() {
    assert_eq!(sout_repairlog_verdict(20, 14), "bad");
    assert_eq!(sout_repairlog_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sout_repairlog_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sout_repairlog_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
