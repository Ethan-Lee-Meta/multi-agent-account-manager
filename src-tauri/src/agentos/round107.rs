//! 第107轮（2026-12-24，§109 十项）：边界校验、实体消解、哨兵值检出、时区规范化、新鲜度阈值、完整性检查、语义一致性、坏批隔离、业务不变式、身份碎片。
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


// ---------- §109-1 边界校验 ----------
/// 边界校验判定（纯逻辑）。
pub fn dq_boundaryval_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(dq_boundaryval_value, "dq_boundaryval_policy",
  "SELECT agent, records, validated,verdict \
   FROM dq_boundary_validations ORDER BY created_at_ms DESC LIMIT 40",
  "边界校验", "边界校验未启用");
fn dq_boundaryval_manage(s: &Store, action: &str, agent: &str, records: &str, validated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(records, 0).max(0);
      let b = pi(validated, 0).max(0);
      let verdict = dq_boundaryval_verdict(a, b);
      s.conn.execute(
        "INSERT INTO dq_boundary_validations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("边界校验 {} → {}", agent,
          match verdict {
            "bad" => "脏数据直入模型",
            "mid" => "校验覆盖不全",
            "good" => "边界校验完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM dq_boundary_validations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("边界校验扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_dq_boundary_validation_get, agentos_dq_boundary_validation_set, "dq_boundaryval_policy", dq_boundaryval_value);

#[tauri::command]
pub fn agentos_dq_boundary_validation_manage(app: AppHandle, action: String,
  agent: String, records: String, validated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = dq_boundaryval_manage(s, &action, &agent, &records, &validated)?;
    dq_boundaryval_value(s, Some(last))
  })
}


// ---------- §109-2 实体消解 ----------
/// 实体消解判定（纯逻辑）。
pub fn dq_entityres_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(dq_entityres_value, "dq_entityres_policy",
  "SELECT agent, entities, resolved,verdict \
   FROM dq_entity_resolutions ORDER BY created_at_ms DESC LIMIT 40",
  "实体消解", "实体消解未启用");
fn dq_entityres_manage(s: &Store, action: &str, agent: &str, entities: &str, resolved: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(entities, 0).max(0);
      let b = pi(resolved, 0).max(0);
      let verdict = dq_entityres_verdict(a, b);
      s.conn.execute(
        "INSERT INTO dq_entity_resolutions VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("实体消解 {} → {}", agent,
          match verdict {
            "bad" => "同客户多拼写漏检",
            "mid" => "消解覆盖不全",
            "good" => "实体消解完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM dq_entity_resolutions")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("实体消解扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_dq_entity_resolution_get, agentos_dq_entity_resolution_set, "dq_entityres_policy", dq_entityres_value);

#[tauri::command]
pub fn agentos_dq_entity_resolution_manage(app: AppHandle, action: String,
  agent: String, entities: String, resolved: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = dq_entityres_manage(s, &action, &agent, &entities, &resolved)?;
    dq_entityres_value(s, Some(last))
  })
}


// ---------- §109-3 哨兵值检出 ----------
/// 哨兵值检出判定（纯逻辑）。
pub fn dq_sentinel_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(dq_sentinel_value, "dq_sentinel_policy",
  "SELECT agent, fields, detected,verdict \
   FROM dq_sentinel_value_detects ORDER BY created_at_ms DESC LIMIT 40",
  "哨兵值检出", "哨兵值检出未启用");
fn dq_sentinel_manage(s: &Store, action: &str, agent: &str, fields: &str, detected: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(fields, 0).max(0);
      let b = pi(detected, 0).max(0);
      let verdict = dq_sentinel_verdict(a, b);
      s.conn.execute(
        "INSERT INTO dq_sentinel_value_detects VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("哨兵值检出 {} → {}", agent,
          match verdict {
            "bad" => "-1当真实值推理",
            "mid" => "检出覆盖不全",
            "good" => "哨兵检出完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM dq_sentinel_value_detects")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("哨兵值检出扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_dq_sentinel_value_detect_get, agentos_dq_sentinel_value_detect_set, "dq_sentinel_policy", dq_sentinel_value);

#[tauri::command]
pub fn agentos_dq_sentinel_value_detect_manage(app: AppHandle, action: String,
  agent: String, fields: String, detected: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = dq_sentinel_manage(s, &action, &agent, &fields, &detected)?;
    dq_sentinel_value(s, Some(last))
  })
}


// ---------- §109-4 时区规范化 ----------
/// 时区规范化判定（纯逻辑）。
pub fn dq_tznorm_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(dq_tznorm_value, "dq_tznorm_policy",
  "SELECT agent, timestamps, normalized,verdict \
   FROM dq_timezone_normalizations ORDER BY created_at_ms DESC LIMIT 40",
  "时区规范化", "时区规范化未启用");
fn dq_tznorm_manage(s: &Store, action: &str, agent: &str, timestamps: &str, normalized: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(timestamps, 0).max(0);
      let b = pi(normalized, 0).max(0);
      let verdict = dq_tznorm_verdict(a, b);
      s.conn.execute(
        "INSERT INTO dq_timezone_normalizations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("时区规范化 {} → {}", agent,
          match verdict {
            "bad" => "多时区混排误判",
            "mid" => "规范覆盖不全",
            "good" => "时区规范完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM dq_timezone_normalizations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("时区规范化扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_dq_timezone_normalization_get, agentos_dq_timezone_normalization_set, "dq_tznorm_policy", dq_tznorm_value);

#[tauri::command]
pub fn agentos_dq_timezone_normalization_manage(app: AppHandle, action: String,
  agent: String, timestamps: String, normalized: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = dq_tznorm_manage(s, &action, &agent, &timestamps, &normalized)?;
    dq_tznorm_value(s, Some(last))
  })
}


// ---------- §109-5 新鲜度阈值 ----------
/// 新鲜度阈值判定（纯逻辑）。
pub fn dq_freshthresh_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(dq_freshthresh_value, "dq_freshthresh_policy",
  "SELECT agent, datasets, thresholded,verdict \
   FROM dq_freshness_thresholds ORDER BY created_at_ms DESC LIMIT 40",
  "新鲜度阈值", "新鲜度阈值未启用");
fn dq_freshthresh_manage(s: &Store, action: &str, agent: &str, datasets: &str, thresholded: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(datasets, 0).max(0);
      let b = pi(thresholded, 0).max(0);
      let verdict = dq_freshthresh_verdict(a, b);
      s.conn.execute(
        "INSERT INTO dq_freshness_thresholds VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("新鲜度阈值 {} → {}", agent,
          match verdict {
            "bad" => "陈旧数据当现行",
            "mid" => "设阈覆盖不全",
            "good" => "新鲜度阈完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM dq_freshness_thresholds")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("新鲜度阈值扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_dq_freshness_threshold_get, agentos_dq_freshness_threshold_set, "dq_freshthresh_policy", dq_freshthresh_value);

#[tauri::command]
pub fn agentos_dq_freshness_threshold_manage(app: AppHandle, action: String,
  agent: String, datasets: String, thresholded: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = dq_freshthresh_manage(s, &action, &agent, &datasets, &thresholded)?;
    dq_freshthresh_value(s, Some(last))
  })
}


// ---------- §109-6 完整性检查 ----------
/// 完整性检查判定（纯逻辑）。
pub fn dq_completeness_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(dq_completeness_value, "dq_completeness_policy",
  "SELECT agent, records, complete,verdict \
   FROM dq_completeness_checks ORDER BY created_at_ms DESC LIMIT 40",
  "完整性检查", "完整性检查未启用");
fn dq_completeness_manage(s: &Store, action: &str, agent: &str, records: &str, complete: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(records, 0).max(0);
      let b = pi(complete, 0).max(0);
      let verdict = dq_completeness_verdict(a, b);
      s.conn.execute(
        "INSERT INTO dq_completeness_checks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("完整性检查 {} → {}", agent,
          match verdict {
            "bad" => "缺字段模型脑补",
            "mid" => "完整覆盖不全",
            "good" => "完整性完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM dq_completeness_checks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("完整性检查扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_dq_completeness_check_get, agentos_dq_completeness_check_set, "dq_completeness_policy", dq_completeness_value);

#[tauri::command]
pub fn agentos_dq_completeness_check_manage(app: AppHandle, action: String,
  agent: String, records: String, complete: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = dq_completeness_manage(s, &action, &agent, &records, &complete)?;
    dq_completeness_value(s, Some(last))
  })
}


// ---------- §109-7 语义一致性 ----------
/// 语义一致性判定（纯逻辑）。
pub fn dq_semanticcons_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(dq_semanticcons_value, "dq_semanticcons_policy",
  "SELECT agent, fields, consistent,verdict \
   FROM dq_semantic_consistencies ORDER BY created_at_ms DESC LIMIT 40",
  "语义一致性", "语义一致性未启用");
fn dq_semanticcons_manage(s: &Store, action: &str, agent: &str, fields: &str, consistent: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(fields, 0).max(0);
      let b = pi(consistent, 0).max(0);
      let verdict = dq_semanticcons_verdict(a, b);
      s.conn.execute(
        "INSERT INTO dq_semantic_consistencies VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("语义一致性 {} → {}", agent,
          match verdict {
            "bad" => "同名异义跨源混用",
            "mid" => "一致覆盖不全",
            "good" => "语义一致完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM dq_semantic_consistencies")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("语义一致性扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_dq_semantic_consistency_get, agentos_dq_semantic_consistency_set, "dq_semanticcons_policy", dq_semanticcons_value);

#[tauri::command]
pub fn agentos_dq_semantic_consistency_manage(app: AppHandle, action: String,
  agent: String, fields: String, consistent: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = dq_semanticcons_manage(s, &action, &agent, &fields, &consistent)?;
    dq_semanticcons_value(s, Some(last))
  })
}


// ---------- §109-8 坏批隔离 ----------
/// 坏批隔离判定（纯逻辑）。
pub fn dq_quarantine_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(dq_quarantine_value, "dq_quarantine_policy",
  "SELECT agent, batches, quarantined,verdict \
   FROM dq_quarantine_batches ORDER BY created_at_ms DESC LIMIT 40",
  "坏批隔离", "坏批隔离未启用");
fn dq_quarantine_manage(s: &Store, action: &str, agent: &str, batches: &str, quarantined: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(batches, 0).max(0);
      let b = pi(quarantined, 0).max(0);
      let verdict = dq_quarantine_verdict(a, b);
      s.conn.execute(
        "INSERT INTO dq_quarantine_batches VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("坏批隔离 {} → {}", agent,
          match verdict {
            "bad" => "半载表毒化一周",
            "mid" => "隔离覆盖不全",
            "good" => "坏批隔离完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM dq_quarantine_batches")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("坏批隔离扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_dq_quarantine_batch_get, agentos_dq_quarantine_batch_set, "dq_quarantine_policy", dq_quarantine_value);

#[tauri::command]
pub fn agentos_dq_quarantine_batch_manage(app: AppHandle, action: String,
  agent: String, batches: String, quarantined: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = dq_quarantine_manage(s, &action, &agent, &batches, &quarantined)?;
    dq_quarantine_value(s, Some(last))
  })
}


// ---------- §109-9 业务不变式 ----------
/// 业务不变式判定（纯逻辑）。
pub fn dq_invariant_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(dq_invariant_value, "dq_invariant_policy",
  "SELECT agent, records, checked,verdict \
   FROM dq_business_invariant_checks ORDER BY created_at_ms DESC LIMIT 40",
  "业务不变式", "业务不变式未启用");
fn dq_invariant_manage(s: &Store, action: &str, agent: &str, records: &str, checked: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(records, 0).max(0);
      let b = pi(checked, 0).max(0);
      let verdict = dq_invariant_verdict(a, b);
      s.conn.execute(
        "INSERT INTO dq_business_invariant_checks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("业务不变式 {} → {}", agent,
          match verdict {
            "bad" => "发货早于下单无人拦",
            "mid" => "校验覆盖不全",
            "good" => "不变式完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM dq_business_invariant_checks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("业务不变式扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_dq_business_invariant_check_get, agentos_dq_business_invariant_check_set, "dq_invariant_policy", dq_invariant_value);

#[tauri::command]
pub fn agentos_dq_business_invariant_check_manage(app: AppHandle, action: String,
  agent: String, records: String, checked: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = dq_invariant_manage(s, &action, &agent, &records, &checked)?;
    dq_invariant_value(s, Some(last))
  })
}


// ---------- §109-10 身份碎片 ----------
/// 身份碎片判定（纯逻辑）。
pub fn dq_identityfrag_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(dq_identityfrag_value, "dq_identityfrag_policy",
  "SELECT agent, identities, unified,verdict \
   FROM dq_identity_fragmentations ORDER BY created_at_ms DESC LIMIT 40",
  "身份碎片", "身份碎片未启用");
fn dq_identityfrag_manage(s: &Store, action: &str, agent: &str, identities: &str, unified: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(identities, 0).max(0);
      let b = pi(unified, 0).max(0);
      let verdict = dq_identityfrag_verdict(a, b);
      s.conn.execute(
        "INSERT INTO dq_identity_fragmentations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("身份碎片 {} → {}", agent,
          match verdict {
            "bad" => "一客户三实体",
            "mid" => "统一覆盖不全",
            "good" => "身份统一完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM dq_identity_fragmentations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("身份碎片扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_dq_identity_fragmentation_get, agentos_dq_identity_fragmentation_set, "dq_identityfrag_policy", dq_identityfrag_value);

#[tauri::command]
pub fn agentos_dq_identity_fragmentation_manage(app: AppHandle, action: String,
  agent: String, identities: String, unified: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = dq_identityfrag_manage(s, &action, &agent, &identities, &unified)?;
    dq_identityfrag_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn dq_boundaryval_round107() {
    assert_eq!(dq_boundaryval_verdict(20, 14), "bad");
    assert_eq!(dq_boundaryval_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = dq_boundaryval_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = dq_boundaryval_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn dq_entityres_round107() {
    assert_eq!(dq_entityres_verdict(20, 14), "bad");
    assert_eq!(dq_entityres_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = dq_entityres_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = dq_entityres_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn dq_sentinel_round107() {
    assert_eq!(dq_sentinel_verdict(20, 14), "bad");
    assert_eq!(dq_sentinel_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = dq_sentinel_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = dq_sentinel_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn dq_tznorm_round107() {
    assert_eq!(dq_tznorm_verdict(20, 14), "bad");
    assert_eq!(dq_tznorm_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = dq_tznorm_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = dq_tznorm_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn dq_freshthresh_round107() {
    assert_eq!(dq_freshthresh_verdict(20, 14), "bad");
    assert_eq!(dq_freshthresh_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = dq_freshthresh_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = dq_freshthresh_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn dq_completeness_round107() {
    assert_eq!(dq_completeness_verdict(20, 14), "bad");
    assert_eq!(dq_completeness_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = dq_completeness_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = dq_completeness_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn dq_semanticcons_round107() {
    assert_eq!(dq_semanticcons_verdict(20, 14), "bad");
    assert_eq!(dq_semanticcons_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = dq_semanticcons_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = dq_semanticcons_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn dq_quarantine_round107() {
    assert_eq!(dq_quarantine_verdict(20, 14), "bad");
    assert_eq!(dq_quarantine_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = dq_quarantine_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = dq_quarantine_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn dq_invariant_round107() {
    assert_eq!(dq_invariant_verdict(20, 14), "bad");
    assert_eq!(dq_invariant_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = dq_invariant_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = dq_invariant_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn dq_identityfrag_round107() {
    assert_eq!(dq_identityfrag_verdict(20, 14), "bad");
    assert_eq!(dq_identityfrag_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = dq_identityfrag_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = dq_identityfrag_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
