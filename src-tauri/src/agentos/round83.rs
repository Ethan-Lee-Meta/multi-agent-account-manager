//! 第83轮（2026-12-24，§85 十项）：快照钉版、内容寻址、模式版本、变换血缘、时点正确、回填新版、语义上下文、影响分析、标签版本、复现校验。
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


// ---------- §85-1 快照钉版 ----------
/// 快照钉版判定（纯逻辑）。
pub fn lin_snapshot_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(lin_snapshot_value, "lin_snapshot_policy",
  "SELECT agent, runs, pinned,verdict \
   FROM lin_snapshot_pins ORDER BY created_at_ms DESC LIMIT 40",
  "快照钉版", "快照钉版未启用");
fn lin_snapshot_manage(s: &Store, action: &str, agent: &str, runs: &str, pinned: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(runs, 0).max(0);
      let b = pi(pinned, 0).max(0);
      let verdict = lin_snapshot_verdict(a, b);
      s.conn.execute(
        "INSERT INTO lin_snapshot_pins VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("快照钉版 {} → {}", agent,
          match verdict {
            "bad" => "未钉版运行不可复现",
            "mid" => "钉版覆盖不足",
            "good" => "快照钉版完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM lin_snapshot_pins")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("快照钉版扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_lin_snapshot_pin_get, agentos_lin_snapshot_pin_set, "lin_snapshot_policy", lin_snapshot_value);

#[tauri::command]
pub fn agentos_lin_snapshot_pin_manage(app: AppHandle, action: String,
  agent: String, runs: String, pinned: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = lin_snapshot_manage(s, &action, &agent, &runs, &pinned)?;
    lin_snapshot_value(s, Some(last))
  })
}


// ---------- §85-2 内容寻址 ----------
/// 内容寻址判定（纯逻辑）。
pub fn lin_contentaddr_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(lin_contentaddr_value, "lin_contentaddr_policy",
  "SELECT agent, datasets, addressed,verdict \
   FROM lin_content_addresses ORDER BY created_at_ms DESC LIMIT 40",
  "内容寻址", "内容寻址未启用");
fn lin_contentaddr_manage(s: &Store, action: &str, agent: &str, datasets: &str, addressed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(datasets, 0).max(0);
      let b = pi(addressed, 0).max(0);
      let verdict = lin_contentaddr_verdict(a, b);
      s.conn.execute(
        "INSERT INTO lin_content_addresses VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("内容寻址 {} → {}", agent,
          match verdict {
            "bad" => "原地覆盖毁基线",
            "mid" => "内容寻址不全",
            "good" => "内容寻址完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM lin_content_addresses")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("内容寻址扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_lin_content_address_get, agentos_lin_content_address_set, "lin_contentaddr_policy", lin_contentaddr_value);

#[tauri::command]
pub fn agentos_lin_content_address_manage(app: AppHandle, action: String,
  agent: String, datasets: String, addressed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = lin_contentaddr_manage(s, &action, &agent, &datasets, &addressed)?;
    lin_contentaddr_value(s, Some(last))
  })
}


// ---------- §85-3 模式版本 ----------
/// 模式版本判定（纯逻辑）。
pub fn lin_schemaver_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(lin_schemaver_value, "lin_schemaver_policy",
  "SELECT agent, datasets, versioned,verdict \
   FROM lin_schema_versions ORDER BY created_at_ms DESC LIMIT 40",
  "模式版本", "模式版本未启用");
fn lin_schemaver_manage(s: &Store, action: &str, agent: &str, datasets: &str, versioned: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(datasets, 0).max(0);
      let b = pi(versioned, 0).max(0);
      let verdict = lin_schemaver_verdict(a, b);
      s.conn.execute(
        "INSERT INTO lin_schema_versions VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("模式版本 {} → {}", agent,
          match verdict {
            "bad" => "模式静默变更",
            "mid" => "模式版本不全",
            "good" => "模式版本完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM lin_schema_versions")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("模式版本扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_lin_schema_version_get, agentos_lin_schema_version_set, "lin_schemaver_policy", lin_schemaver_value);

#[tauri::command]
pub fn agentos_lin_schema_version_manage(app: AppHandle, action: String,
  agent: String, datasets: String, versioned: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = lin_schemaver_manage(s, &action, &agent, &datasets, &versioned)?;
    lin_schemaver_value(s, Some(last))
  })
}


// ---------- §85-4 变换血缘 ----------
/// 变换血缘判定（纯逻辑）。
pub fn lin_transform_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(lin_transform_value, "lin_transform_policy",
  "SELECT agent, pipelines, traced,verdict \
   FROM lin_transform_lineages ORDER BY created_at_ms DESC LIMIT 40",
  "变换血缘", "变换血缘未启用");
fn lin_transform_manage(s: &Store, action: &str, agent: &str, pipelines: &str, traced: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(pipelines, 0).max(0);
      let b = pi(traced, 0).max(0);
      let verdict = lin_transform_verdict(a, b);
      s.conn.execute(
        "INSERT INTO lin_transform_lineages VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("变换血缘 {} → {}", agent,
          match verdict {
            "bad" => "变换链断裂",
            "mid" => "血缘追溯不全",
            "good" => "变换血缘完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM lin_transform_lineages")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("变换血缘扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_lin_transform_lineage_get, agentos_lin_transform_lineage_set, "lin_transform_policy", lin_transform_value);

#[tauri::command]
pub fn agentos_lin_transform_lineage_manage(app: AppHandle, action: String,
  agent: String, pipelines: String, traced: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = lin_transform_manage(s, &action, &agent, &pipelines, &traced)?;
    lin_transform_value(s, Some(last))
  })
}


// ---------- §85-5 时点正确 ----------
/// 时点正确判定（纯逻辑）。
pub fn lin_pointtime_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(lin_pointtime_value, "lin_pointtime_policy",
  "SELECT agent, features, correct,verdict \
   FROM lin_point_in_times ORDER BY created_at_ms DESC LIMIT 40",
  "时点正确", "时点正确未启用");
fn lin_pointtime_manage(s: &Store, action: &str, agent: &str, features: &str, correct: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(features, 0).max(0);
      let b = pi(correct, 0).max(0);
      let verdict = lin_pointtime_verdict(a, b);
      s.conn.execute(
        "INSERT INTO lin_point_in_times VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("时点正确 {} → {}", agent,
          match verdict {
            "bad" => "未来信息泄漏",
            "mid" => "时点校验不全",
            "good" => "时点正确完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM lin_point_in_times")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("时点正确扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_lin_point_in_time_get, agentos_lin_point_in_time_set, "lin_pointtime_policy", lin_pointtime_value);

#[tauri::command]
pub fn agentos_lin_point_in_time_manage(app: AppHandle, action: String,
  agent: String, features: String, correct: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = lin_pointtime_manage(s, &action, &agent, &features, &correct)?;
    lin_pointtime_value(s, Some(last))
  })
}


// ---------- §85-6 回填新版 ----------
/// 回填新版判定（纯逻辑）。
pub fn lin_backfill_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(lin_backfill_value, "lin_backfill_policy",
  "SELECT agent, backfills, versioned,verdict \
   FROM lin_backfill_versions ORDER BY created_at_ms DESC LIMIT 40",
  "回填新版", "回填新版未启用");
fn lin_backfill_manage(s: &Store, action: &str, agent: &str, backfills: &str, versioned: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(backfills, 0).max(0);
      let b = pi(versioned, 0).max(0);
      let verdict = lin_backfill_verdict(a, b);
      s.conn.execute(
        "INSERT INTO lin_backfill_versions VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("回填新版 {} → {}", agent,
          match verdict {
            "bad" => "回填改写历史",
            "mid" => "回填版本不全",
            "good" => "回填新版完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM lin_backfill_versions")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("回填新版扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_lin_backfill_version_get, agentos_lin_backfill_version_set, "lin_backfill_policy", lin_backfill_value);

#[tauri::command]
pub fn agentos_lin_backfill_version_manage(app: AppHandle, action: String,
  agent: String, backfills: String, versioned: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = lin_backfill_manage(s, &action, &agent, &backfills, &versioned)?;
    lin_backfill_value(s, Some(last))
  })
}


// ---------- §85-7 语义上下文 ----------
/// 语义上下文判定（纯逻辑）。
pub fn lin_semantic_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(lin_semantic_value, "lin_semantic_policy",
  "SELECT agent, datasets, pinned,verdict \
   FROM lin_semantic_contexts ORDER BY created_at_ms DESC LIMIT 40",
  "语义上下文", "语义上下文未启用");
fn lin_semantic_manage(s: &Store, action: &str, agent: &str, datasets: &str, pinned: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(datasets, 0).max(0);
      let b = pi(pinned, 0).max(0);
      let verdict = lin_semantic_verdict(a, b);
      s.conn.execute(
        "INSERT INTO lin_semantic_contexts VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("语义上下文 {} → {}", agent,
          match verdict {
            "bad" => "口径静默漂移",
            "mid" => "语义钉版不全",
            "good" => "语义上下文完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM lin_semantic_contexts")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("语义上下文扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_lin_semantic_context_get, agentos_lin_semantic_context_set, "lin_semantic_policy", lin_semantic_value);

#[tauri::command]
pub fn agentos_lin_semantic_context_manage(app: AppHandle, action: String,
  agent: String, datasets: String, pinned: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = lin_semantic_manage(s, &action, &agent, &datasets, &pinned)?;
    lin_semantic_value(s, Some(last))
  })
}


// ---------- §85-8 影响分析 ----------
/// 影响分析判定（纯逻辑）。
pub fn lin_impact_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(lin_impact_value, "lin_impact_policy",
  "SELECT agent, sources, mapped,verdict \
   FROM lin_impact_analyses ORDER BY created_at_ms DESC LIMIT 40",
  "影响分析", "影响分析未启用");
fn lin_impact_manage(s: &Store, action: &str, agent: &str, sources: &str, mapped: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(sources, 0).max(0);
      let b = pi(mapped, 0).max(0);
      let verdict = lin_impact_verdict(a, b);
      s.conn.execute(
        "INSERT INTO lin_impact_analyses VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("影响分析 {} → {}", agent,
          match verdict {
            "bad" => "事故影响不明",
            "mid" => "影响映射不全",
            "good" => "影响分析完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM lin_impact_analyses")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("影响分析扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_lin_impact_analysis_get, agentos_lin_impact_analysis_set, "lin_impact_policy", lin_impact_value);

#[tauri::command]
pub fn agentos_lin_impact_analysis_manage(app: AppHandle, action: String,
  agent: String, sources: String, mapped: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = lin_impact_manage(s, &action, &agent, &sources, &mapped)?;
    lin_impact_value(s, Some(last))
  })
}


// ---------- §85-9 标签版本 ----------
/// 标签版本判定（纯逻辑）。
pub fn lin_labelver_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(lin_labelver_value, "lin_labelver_policy",
  "SELECT agent, datasets, versioned,verdict \
   FROM lin_label_versions ORDER BY created_at_ms DESC LIMIT 40",
  "标签版本", "标签版本未启用");
fn lin_labelver_manage(s: &Store, action: &str, agent: &str, datasets: &str, versioned: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(datasets, 0).max(0);
      let b = pi(versioned, 0).max(0);
      let verdict = lin_labelver_verdict(a, b);
      s.conn.execute(
        "INSERT INTO lin_label_versions VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("标签版本 {} → {}", agent,
          match verdict {
            "bad" => "标签口径漂移",
            "mid" => "标签版本不全",
            "good" => "标签版本完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM lin_label_versions")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("标签版本扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_lin_label_version_get, agentos_lin_label_version_set, "lin_labelver_policy", lin_labelver_value);

#[tauri::command]
pub fn agentos_lin_label_version_manage(app: AppHandle, action: String,
  agent: String, datasets: String, versioned: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = lin_labelver_manage(s, &action, &agent, &datasets, &versioned)?;
    lin_labelver_value(s, Some(last))
  })
}


// ---------- §85-10 复现校验 ----------
/// 复现校验判定（纯逻辑）。
pub fn lin_reproduce_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(lin_reproduce_value, "lin_reproduce_policy",
  "SELECT agent, runs, reproduced,verdict \
   FROM lin_reproduce_checks ORDER BY created_at_ms DESC LIMIT 40",
  "复现校验", "复现校验未启用");
fn lin_reproduce_manage(s: &Store, action: &str, agent: &str, runs: &str, reproduced: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(runs, 0).max(0);
      let b = pi(reproduced, 0).max(0);
      let verdict = lin_reproduce_verdict(a, b);
      s.conn.execute(
        "INSERT INTO lin_reproduce_checks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("复现校验 {} → {}", agent,
          match verdict {
            "bad" => "结果不可复现",
            "mid" => "复现校验不全",
            "good" => "复现校验完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM lin_reproduce_checks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("复现校验扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_lin_reproduce_check_get, agentos_lin_reproduce_check_set, "lin_reproduce_policy", lin_reproduce_value);

#[tauri::command]
pub fn agentos_lin_reproduce_check_manage(app: AppHandle, action: String,
  agent: String, runs: String, reproduced: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = lin_reproduce_manage(s, &action, &agent, &runs, &reproduced)?;
    lin_reproduce_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn lin_snapshot_round83() {
    assert_eq!(lin_snapshot_verdict(20, 14), "bad");
    assert_eq!(lin_snapshot_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = lin_snapshot_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = lin_snapshot_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn lin_contentaddr_round83() {
    assert_eq!(lin_contentaddr_verdict(20, 14), "bad");
    assert_eq!(lin_contentaddr_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = lin_contentaddr_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = lin_contentaddr_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn lin_schemaver_round83() {
    assert_eq!(lin_schemaver_verdict(20, 14), "bad");
    assert_eq!(lin_schemaver_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = lin_schemaver_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = lin_schemaver_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn lin_transform_round83() {
    assert_eq!(lin_transform_verdict(20, 14), "bad");
    assert_eq!(lin_transform_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = lin_transform_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = lin_transform_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn lin_pointtime_round83() {
    assert_eq!(lin_pointtime_verdict(20, 14), "bad");
    assert_eq!(lin_pointtime_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = lin_pointtime_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = lin_pointtime_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn lin_backfill_round83() {
    assert_eq!(lin_backfill_verdict(20, 14), "bad");
    assert_eq!(lin_backfill_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = lin_backfill_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = lin_backfill_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn lin_semantic_round83() {
    assert_eq!(lin_semantic_verdict(20, 14), "bad");
    assert_eq!(lin_semantic_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = lin_semantic_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = lin_semantic_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn lin_impact_round83() {
    assert_eq!(lin_impact_verdict(20, 14), "bad");
    assert_eq!(lin_impact_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = lin_impact_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = lin_impact_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn lin_labelver_round83() {
    assert_eq!(lin_labelver_verdict(20, 14), "bad");
    assert_eq!(lin_labelver_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = lin_labelver_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = lin_labelver_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn lin_reproduce_round83() {
    assert_eq!(lin_reproduce_verdict(20, 14), "bad");
    assert_eq!(lin_reproduce_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = lin_reproduce_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = lin_reproduce_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
