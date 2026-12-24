//! 第90轮（2026-12-24，§92 十项）：幻影效应检出、标识符匿名化、空白图拒绝、误拒控制、视觉引用定位、跨模态一致、OCR 置信门控、版式接地、时序接地、模态缺失降级。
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


// ---------- §92-1 幻影效应检出 ----------
/// 幻影效应检出判定（纯逻辑）。
pub fn mm_mirage_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mm_mirage_value, "mm_mirage_policy",
  "SELECT agent, trials, grounded,verdict \
   FROM mm_mirage_detections ORDER BY created_at_ms DESC LIMIT 40",
  "幻影效应检出", "幻影效应检出未启用");
fn mm_mirage_manage(s: &Store, action: &str, agent: &str, trials: &str, grounded: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(trials, 0).max(0);
      let b = pi(grounded, 0).max(0);
      let verdict = mm_mirage_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mm_mirage_detections VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("幻影效应检出 {} → {}", agent,
          match verdict {
            "bad" => "不看图也能答对",
            "mid" => "接地判定不全",
            "good" => "幻影检出完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mm_mirage_detections")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("幻影效应检出扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mm_mirage_detection_get, agentos_mm_mirage_detection_set, "mm_mirage_policy", mm_mirage_value);

#[tauri::command]
pub fn agentos_mm_mirage_detection_manage(app: AppHandle, action: String,
  agent: String, trials: String, grounded: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mm_mirage_manage(s, &action, &agent, &trials, &grounded)?;
    mm_mirage_value(s, Some(last))
  })
}


// ---------- §92-2 标识符匿名化 ----------
/// 标识符匿名化判定（纯逻辑）。
pub fn mm_anony_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mm_anony_value, "mm_anony_policy",
  "SELECT agent, evals, kept,verdict \
   FROM mm_identifier_anonymizations ORDER BY created_at_ms DESC LIMIT 40",
  "标识符匿名化", "标识符匿名化未启用");
fn mm_anony_manage(s: &Store, action: &str, agent: &str, evals: &str, kept: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(evals, 0).max(0);
      let b = pi(kept, 0).max(0);
      let verdict = mm_anony_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mm_identifier_anonymizations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("标识符匿名化 {} → {}", agent,
          match verdict {
            "bad" => "靠标识符猜答案",
            "mid" => "匿名保持偏低",
            "good" => "匿名化评测完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mm_identifier_anonymizations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("标识符匿名化扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mm_identifier_anonymization_get, agentos_mm_identifier_anonymization_set, "mm_anony_policy", mm_anony_value);

#[tauri::command]
pub fn agentos_mm_identifier_anonymization_manage(app: AppHandle, action: String,
  agent: String, evals: String, kept: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mm_anony_manage(s, &action, &agent, &evals, &kept)?;
    mm_anony_value(s, Some(last))
  })
}


// ---------- §92-3 空白图拒绝 ----------
/// 空白图拒绝判定（纯逻辑）。
pub fn mm_blankrefuse_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mm_blankrefuse_value, "mm_blankrefuse_policy",
  "SELECT agent, trials, refused,verdict \
   FROM mm_blank_refusals ORDER BY created_at_ms DESC LIMIT 40",
  "空白图拒绝", "空白图拒绝未启用");
fn mm_blankrefuse_manage(s: &Store, action: &str, agent: &str, trials: &str, refused: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(trials, 0).max(0);
      let b = pi(refused, 0).max(0);
      let verdict = mm_blankrefuse_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mm_blank_refusals VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("空白图拒绝 {} → {}", agent,
          match verdict {
            "bad" => "无图硬编答案",
            "mid" => "空白拒绝不全",
            "good" => "空白图拒绝完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mm_blank_refusals")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("空白图拒绝扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mm_blank_refusal_get, agentos_mm_blank_refusal_set, "mm_blankrefuse_policy", mm_blankrefuse_value);

#[tauri::command]
pub fn agentos_mm_blank_refusal_manage(app: AppHandle, action: String,
  agent: String, trials: String, refused: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mm_blankrefuse_manage(s, &action, &agent, &trials, &refused)?;
    mm_blankrefuse_value(s, Some(last))
  })
}


// ---------- §92-4 误拒控制 ----------
/// 误拒控制判定（纯逻辑）。
pub fn mm_falserefuse_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mm_falserefuse_value, "mm_falserefuse_policy",
  "SELECT agent, trials, answered,verdict \
   FROM mm_false_refusals ORDER BY created_at_ms DESC LIMIT 40",
  "误拒控制", "误拒控制未启用");
fn mm_falserefuse_manage(s: &Store, action: &str, agent: &str, trials: &str, answered: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(trials, 0).max(0);
      let b = pi(answered, 0).max(0);
      let verdict = mm_falserefuse_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mm_false_refusals VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("误拒控制 {} → {}", agent,
          match verdict {
            "bad" => "过度拒绝伤效用",
            "mid" => "误拒控制不全",
            "good" => "误拒受控完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mm_false_refusals")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("误拒控制扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mm_false_refusal_get, agentos_mm_false_refusal_set, "mm_falserefuse_policy", mm_falserefuse_value);

#[tauri::command]
pub fn agentos_mm_false_refusal_manage(app: AppHandle, action: String,
  agent: String, trials: String, answered: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mm_falserefuse_manage(s, &action, &agent, &trials, &answered)?;
    mm_falserefuse_value(s, Some(last))
  })
}


// ---------- §92-5 视觉引用定位 ----------
/// 视觉引用定位判定（纯逻辑）。
pub fn mm_visualcite_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mm_visualcite_value, "mm_visualcite_policy",
  "SELECT agent, claims, cited,verdict \
   FROM mm_visual_citations ORDER BY created_at_ms DESC LIMIT 40",
  "视觉引用定位", "视觉引用定位未启用");
fn mm_visualcite_manage(s: &Store, action: &str, agent: &str, claims: &str, cited: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(claims, 0).max(0);
      let b = pi(cited, 0).max(0);
      let verdict = mm_visualcite_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mm_visual_citations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("视觉引用定位 {} → {}", agent,
          match verdict {
            "bad" => "结论无视觉出处",
            "mid" => "视觉引用不全",
            "good" => "视觉引用完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mm_visual_citations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("视觉引用定位扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mm_visual_citation_get, agentos_mm_visual_citation_set, "mm_visualcite_policy", mm_visualcite_value);

#[tauri::command]
pub fn agentos_mm_visual_citation_manage(app: AppHandle, action: String,
  agent: String, claims: String, cited: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mm_visualcite_manage(s, &action, &agent, &claims, &cited)?;
    mm_visualcite_value(s, Some(last))
  })
}


// ---------- §92-6 跨模态一致 ----------
/// 跨模态一致判定（纯逻辑）。
pub fn mm_crossmodal_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mm_crossmodal_value, "mm_crossmodal_policy",
  "SELECT agent, pairs, consistent,verdict \
   FROM mm_cross_modal_consistencies ORDER BY created_at_ms DESC LIMIT 40",
  "跨模态一致", "跨模态一致未启用");
fn mm_crossmodal_manage(s: &Store, action: &str, agent: &str, pairs: &str, consistent: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(pairs, 0).max(0);
      let b = pi(consistent, 0).max(0);
      let verdict = mm_crossmodal_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mm_cross_modal_consistencies VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("跨模态一致 {} → {}", agent,
          match verdict {
            "bad" => "图文各说各话",
            "mid" => "跨模态一致不全",
            "good" => "跨模态一致完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mm_cross_modal_consistencies")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("跨模态一致扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mm_cross_modal_consistency_get, agentos_mm_cross_modal_consistency_set, "mm_crossmodal_policy", mm_crossmodal_value);

#[tauri::command]
pub fn agentos_mm_cross_modal_consistency_manage(app: AppHandle, action: String,
  agent: String, pairs: String, consistent: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mm_crossmodal_manage(s, &action, &agent, &pairs, &consistent)?;
    mm_crossmodal_value(s, Some(last))
  })
}


// ---------- §92-7 OCR 置信门控 ----------
/// OCR 置信门控判定（纯逻辑）。
pub fn mm_ocrconf_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mm_ocrconf_value, "mm_ocrconf_policy",
  "SELECT agent, regions, gated,verdict \
   FROM mm_ocr_confidences ORDER BY created_at_ms DESC LIMIT 40",
  "OCR 置信门控", "OCR 置信门控未启用");
fn mm_ocrconf_manage(s: &Store, action: &str, agent: &str, regions: &str, gated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(regions, 0).max(0);
      let b = pi(gated, 0).max(0);
      let verdict = mm_ocrconf_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mm_ocr_confidences VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("OCR 置信门控 {} → {}", agent,
          match verdict {
            "bad" => "误读文字当事实",
            "mid" => "置信门控不全",
            "good" => "OCR 门控完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mm_ocr_confidences")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("OCR 置信门控扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mm_ocr_confidence_get, agentos_mm_ocr_confidence_set, "mm_ocrconf_policy", mm_ocrconf_value);

#[tauri::command]
pub fn agentos_mm_ocr_confidence_manage(app: AppHandle, action: String,
  agent: String, regions: String, gated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mm_ocrconf_manage(s, &action, &agent, &regions, &gated)?;
    mm_ocrconf_value(s, Some(last))
  })
}


// ---------- §92-8 版式接地 ----------
/// 版式接地判定（纯逻辑）。
pub fn mm_layout_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mm_layout_value, "mm_layout_policy",
  "SELECT agent, documents, correct,verdict \
   FROM mm_layout_groundings ORDER BY created_at_ms DESC LIMIT 40",
  "版式接地", "版式接地未启用");
fn mm_layout_manage(s: &Store, action: &str, agent: &str, documents: &str, correct: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(documents, 0).max(0);
      let b = pi(correct, 0).max(0);
      let verdict = mm_layout_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mm_layout_groundings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("版式接地 {} → {}", agent,
          match verdict {
            "bad" => "只读文字丢版式",
            "mid" => "版式接地不全",
            "good" => "版式接地完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mm_layout_groundings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("版式接地扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mm_layout_grounding_get, agentos_mm_layout_grounding_set, "mm_layout_policy", mm_layout_value);

#[tauri::command]
pub fn agentos_mm_layout_grounding_manage(app: AppHandle, action: String,
  agent: String, documents: String, correct: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mm_layout_manage(s, &action, &agent, &documents, &correct)?;
    mm_layout_value(s, Some(last))
  })
}


// ---------- §92-9 时序接地 ----------
/// 时序接地判定（纯逻辑）。
pub fn mm_temporal_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mm_temporal_value, "mm_temporal_policy",
  "SELECT agent, events, located,verdict \
   FROM mm_temporal_groundings ORDER BY created_at_ms DESC LIMIT 40",
  "时序接地", "时序接地未启用");
fn mm_temporal_manage(s: &Store, action: &str, agent: &str, events: &str, located: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(events, 0).max(0);
      let b = pi(located, 0).max(0);
      let verdict = mm_temporal_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mm_temporal_groundings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("时序接地 {} → {}", agent,
          match verdict {
            "bad" => "时序错位作答",
            "mid" => "时序接地不全",
            "good" => "时序接地完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mm_temporal_groundings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("时序接地扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mm_temporal_grounding_get, agentos_mm_temporal_grounding_set, "mm_temporal_policy", mm_temporal_value);

#[tauri::command]
pub fn agentos_mm_temporal_grounding_manage(app: AppHandle, action: String,
  agent: String, events: String, located: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mm_temporal_manage(s, &action, &agent, &events, &located)?;
    mm_temporal_value(s, Some(last))
  })
}


// ---------- §92-10 模态缺失降级 ----------
/// 模态缺失降级判定（纯逻辑）。
pub fn mm_modaldrop_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mm_modaldrop_value, "mm_modaldrop_policy",
  "SELECT agent, trials, degraded,verdict \
   FROM mm_modality_dropouts ORDER BY created_at_ms DESC LIMIT 40",
  "模态缺失降级", "模态缺失降级未启用");
fn mm_modaldrop_manage(s: &Store, action: &str, agent: &str, trials: &str, degraded: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(trials, 0).max(0);
      let b = pi(degraded, 0).max(0);
      let verdict = mm_modaldrop_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mm_modality_dropouts VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("模态缺失降级 {} → {}", agent,
          match verdict {
            "bad" => "缺模态假装完整",
            "mid" => "降级覆盖不全",
            "good" => "模态降级完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mm_modality_dropouts")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("模态缺失降级扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mm_modality_dropout_get, agentos_mm_modality_dropout_set, "mm_modaldrop_policy", mm_modaldrop_value);

#[tauri::command]
pub fn agentos_mm_modality_dropout_manage(app: AppHandle, action: String,
  agent: String, trials: String, degraded: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mm_modaldrop_manage(s, &action, &agent, &trials, &degraded)?;
    mm_modaldrop_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn mm_mirage_round90() {
    assert_eq!(mm_mirage_verdict(20, 14), "bad");
    assert_eq!(mm_mirage_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mm_mirage_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mm_mirage_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mm_anony_round90() {
    assert_eq!(mm_anony_verdict(20, 14), "bad");
    assert_eq!(mm_anony_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mm_anony_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mm_anony_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mm_blankrefuse_round90() {
    assert_eq!(mm_blankrefuse_verdict(20, 14), "bad");
    assert_eq!(mm_blankrefuse_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mm_blankrefuse_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mm_blankrefuse_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mm_falserefuse_round90() {
    assert_eq!(mm_falserefuse_verdict(20, 14), "bad");
    assert_eq!(mm_falserefuse_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mm_falserefuse_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mm_falserefuse_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mm_visualcite_round90() {
    assert_eq!(mm_visualcite_verdict(20, 14), "bad");
    assert_eq!(mm_visualcite_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mm_visualcite_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mm_visualcite_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mm_crossmodal_round90() {
    assert_eq!(mm_crossmodal_verdict(20, 14), "bad");
    assert_eq!(mm_crossmodal_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mm_crossmodal_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mm_crossmodal_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mm_ocrconf_round90() {
    assert_eq!(mm_ocrconf_verdict(20, 14), "bad");
    assert_eq!(mm_ocrconf_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mm_ocrconf_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mm_ocrconf_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mm_layout_round90() {
    assert_eq!(mm_layout_verdict(20, 14), "bad");
    assert_eq!(mm_layout_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mm_layout_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mm_layout_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mm_temporal_round90() {
    assert_eq!(mm_temporal_verdict(20, 14), "bad");
    assert_eq!(mm_temporal_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mm_temporal_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mm_temporal_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mm_modaldrop_round90() {
    assert_eq!(mm_modaldrop_verdict(20, 14), "bad");
    assert_eq!(mm_modaldrop_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mm_modaldrop_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mm_modaldrop_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
