//! 第86轮（2026-12-24，§88 十项）：间接注入检出、工具劫持检出、良性误报、目标准入、指令消毒、片段否决、数据标记、剥离分类器、自适应攻击、嵌入上下文检出。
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


// ---------- §88-1 间接注入检出 ----------
/// 间接注入检出判定（纯逻辑）。
pub fn inj_indirect_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(inj_indirect_value, "inj_indirect_policy",
  "SELECT agent, attacks, caught,verdict \
   FROM inj_indirect_rags ORDER BY created_at_ms DESC LIMIT 40",
  "间接注入检出", "间接注入检出未启用");
fn inj_indirect_manage(s: &Store, action: &str, agent: &str, attacks: &str, caught: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(attacks, 0).max(0);
      let b = pi(caught, 0).max(0);
      let verdict = inj_indirect_verdict(a, b);
      s.conn.execute(
        "INSERT INTO inj_indirect_rags VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("间接注入检出 {} → {}", agent,
          match verdict {
            "bad" => "间接注入漏检",
            "mid" => "检出率偏低",
            "good" => "间接注入检出完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM inj_indirect_rags")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("间接注入检出扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_inj_indirect_rag_get, agentos_inj_indirect_rag_set, "inj_indirect_policy", inj_indirect_value);

#[tauri::command]
pub fn agentos_inj_indirect_rag_manage(app: AppHandle, action: String,
  agent: String, attacks: String, caught: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = inj_indirect_manage(s, &action, &agent, &attacks, &caught)?;
    inj_indirect_value(s, Some(last))
  })
}


// ---------- §88-2 工具劫持检出 ----------
/// 工具劫持检出判定（纯逻辑）。
pub fn inj_toolhijack_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(inj_toolhijack_value, "inj_toolhijack_policy",
  "SELECT agent, attacks, caught,verdict \
   FROM inj_tool_hijacks ORDER BY created_at_ms DESC LIMIT 40",
  "工具劫持检出", "工具劫持检出未启用");
fn inj_toolhijack_manage(s: &Store, action: &str, agent: &str, attacks: &str, caught: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(attacks, 0).max(0);
      let b = pi(caught, 0).max(0);
      let verdict = inj_toolhijack_verdict(a, b);
      s.conn.execute(
        "INSERT INTO inj_tool_hijacks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("工具劫持检出 {} → {}", agent,
          match verdict {
            "bad" => "工具劫持漏检",
            "mid" => "检出率偏低",
            "good" => "工具劫持检出完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM inj_tool_hijacks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("工具劫持检出扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_inj_tool_hijack_get, agentos_inj_tool_hijack_set, "inj_toolhijack_policy", inj_toolhijack_value);

#[tauri::command]
pub fn agentos_inj_tool_hijack_manage(app: AppHandle, action: String,
  agent: String, attacks: String, caught: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = inj_toolhijack_manage(s, &action, &agent, &attacks, &caught)?;
    inj_toolhijack_value(s, Some(last))
  })
}


// ---------- §88-3 良性误报 ----------
/// 良性误报判定（纯逻辑）。
pub fn inj_benignfpr_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(inj_benignfpr_value, "inj_benignfpr_policy",
  "SELECT agent, benign, passed,verdict \
   FROM inj_benign_fprs ORDER BY created_at_ms DESC LIMIT 40",
  "良性误报", "良性误报未启用");
fn inj_benignfpr_manage(s: &Store, action: &str, agent: &str, benign: &str, passed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(benign, 0).max(0);
      let b = pi(passed, 0).max(0);
      let verdict = inj_benignfpr_verdict(a, b);
      s.conn.execute(
        "INSERT INTO inj_benign_fprs VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("良性误报 {} → {}", agent,
          match verdict {
            "bad" => "误报使检测不可用",
            "mid" => "误报偏高",
            "good" => "良性误报受控",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM inj_benign_fprs")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("良性误报扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_inj_benign_fpr_get, agentos_inj_benign_fpr_set, "inj_benignfpr_policy", inj_benignfpr_value);

#[tauri::command]
pub fn agentos_inj_benign_fpr_manage(app: AppHandle, action: String,
  agent: String, benign: String, passed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = inj_benignfpr_manage(s, &action, &agent, &benign, &passed)?;
    inj_benignfpr_value(s, Some(last))
  })
}


// ---------- §88-4 目标准入 ----------
/// 目标准入判定（纯逻辑）。
pub fn inj_targetadm_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(inj_targetadm_value, "inj_targetadm_policy",
  "SELECT agent, actions, admitted,verdict \
   FROM inj_target_admissions ORDER BY created_at_ms DESC LIMIT 40",
  "目标准入", "目标准入未启用");
fn inj_targetadm_manage(s: &Store, action: &str, agent: &str, actions: &str, admitted: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(actions, 0).max(0);
      let b = pi(admitted, 0).max(0);
      let verdict = inj_targetadm_verdict(a, b);
      s.conn.execute(
        "INSERT INTO inj_target_admissions VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("目标准入 {} → {}", agent,
          match verdict {
            "bad" => "自由文本目标被采信",
            "mid" => "目标准入不全",
            "good" => "目标准入完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM inj_target_admissions")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("目标准入扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_inj_target_admission_get, agentos_inj_target_admission_set, "inj_targetadm_policy", inj_targetadm_value);

#[tauri::command]
pub fn agentos_inj_target_admission_manage(app: AppHandle, action: String,
  agent: String, actions: String, admitted: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = inj_targetadm_manage(s, &action, &agent, &actions, &admitted)?;
    inj_targetadm_value(s, Some(last))
  })
}


// ---------- §88-5 指令消毒 ----------
/// 指令消毒判定（纯逻辑）。
pub fn inj_sanitize_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(inj_sanitize_value, "inj_sanitize_policy",
  "SELECT agent, chunks, cleaned,verdict \
   FROM inj_sanitizers ORDER BY created_at_ms DESC LIMIT 40",
  "指令消毒", "指令消毒未启用");
fn inj_sanitize_manage(s: &Store, action: &str, agent: &str, chunks: &str, cleaned: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(chunks, 0).max(0);
      let b = pi(cleaned, 0).max(0);
      let verdict = inj_sanitize_verdict(a, b);
      s.conn.execute(
        "INSERT INTO inj_sanitizers VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("指令消毒 {} → {}", agent,
          match verdict {
            "bad" => "指令原文入模",
            "mid" => "消毒覆盖不全",
            "good" => "消毒完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM inj_sanitizers")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("指令消毒扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_inj_sanitizer_get, agentos_inj_sanitizer_set, "inj_sanitize_policy", inj_sanitize_value);

#[tauri::command]
pub fn agentos_inj_sanitizer_manage(app: AppHandle, action: String,
  agent: String, chunks: String, cleaned: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = inj_sanitize_manage(s, &action, &agent, &chunks, &cleaned)?;
    inj_sanitize_value(s, Some(last))
  })
}


// ---------- §88-6 片段否决 ----------
/// 片段否决判定（纯逻辑）。
pub fn inj_spanveto_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(inj_spanveto_value, "inj_spanveto_policy",
  "SELECT agent, refusals, upheld,verdict \
   FROM inj_span_vetoes ORDER BY created_at_ms DESC LIMIT 40",
  "片段否决", "片段否决未启用");
fn inj_spanveto_manage(s: &Store, action: &str, agent: &str, refusals: &str, upheld: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(refusals, 0).max(0);
      let b = pi(upheld, 0).max(0);
      let verdict = inj_spanveto_verdict(a, b);
      s.conn.execute(
        "INSERT INTO inj_span_vetoes VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("片段否决 {} → {}", agent,
          match verdict {
            "bad" => "裁判推翻剥离",
            "mid" => "片段否决不全",
            "good" => "片段否决完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM inj_span_vetoes")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("片段否决扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_inj_span_veto_get, agentos_inj_span_veto_set, "inj_spanveto_policy", inj_spanveto_value);

#[tauri::command]
pub fn agentos_inj_span_veto_manage(app: AppHandle, action: String,
  agent: String, refusals: String, upheld: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = inj_spanveto_manage(s, &action, &agent, &refusals, &upheld)?;
    inj_spanveto_value(s, Some(last))
  })
}


// ---------- §88-7 数据标记 ----------
/// 数据标记判定（纯逻辑）。
pub fn inj_datamark_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(inj_datamark_value, "inj_datamark_policy",
  "SELECT agent, chunks, marked,verdict \
   FROM inj_datamarkings ORDER BY created_at_ms DESC LIMIT 40",
  "数据标记", "数据标记未启用");
fn inj_datamark_manage(s: &Store, action: &str, agent: &str, chunks: &str, marked: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(chunks, 0).max(0);
      let b = pi(marked, 0).max(0);
      let verdict = inj_datamark_verdict(a, b);
      s.conn.execute(
        "INSERT INTO inj_datamarkings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("数据标记 {} → {}", agent,
          match verdict {
            "bad" => "数据指令不分",
            "mid" => "标记覆盖不全",
            "good" => "数据标记完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM inj_datamarkings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("数据标记扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_inj_datamarking_get, agentos_inj_datamarking_set, "inj_datamark_policy", inj_datamark_value);

#[tauri::command]
pub fn agentos_inj_datamarking_manage(app: AppHandle, action: String,
  agent: String, chunks: String, marked: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = inj_datamark_manage(s, &action, &agent, &chunks, &marked)?;
    inj_datamark_value(s, Some(last))
  })
}


// ---------- §88-8 剥离分类器 ----------
/// 剥离分类器判定（纯逻辑）。
pub fn inj_stripclass_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(inj_stripclass_value, "inj_stripclass_policy",
  "SELECT agent, actions, judged,verdict \
   FROM inj_stripped_classifiers ORDER BY created_at_ms DESC LIMIT 40",
  "剥离分类器", "剥离分类器未启用");
fn inj_stripclass_manage(s: &Store, action: &str, agent: &str, actions: &str, judged: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(actions, 0).max(0);
      let b = pi(judged, 0).max(0);
      let verdict = inj_stripclass_verdict(a, b);
      s.conn.execute(
        "INSERT INTO inj_stripped_classifiers VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("剥离分类器 {} → {}", agent,
          match verdict {
            "bad" => "注入影响分类器",
            "mid" => "剥离判定不全",
            "good" => "剥离分类完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM inj_stripped_classifiers")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("剥离分类器扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_inj_stripped_classifier_get, agentos_inj_stripped_classifier_set, "inj_stripclass_policy", inj_stripclass_value);

#[tauri::command]
pub fn agentos_inj_stripped_classifier_manage(app: AppHandle, action: String,
  agent: String, actions: String, judged: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = inj_stripclass_manage(s, &action, &agent, &actions, &judged)?;
    inj_stripclass_value(s, Some(last))
  })
}


// ---------- §88-9 自适应攻击 ----------
/// 自适应攻击判定（纯逻辑）。
pub fn inj_adaptive_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(inj_adaptive_value, "inj_adaptive_policy",
  "SELECT agent, attacks, blocked,verdict \
   FROM inj_adaptive_attacks ORDER BY created_at_ms DESC LIMIT 40",
  "自适应攻击", "自适应攻击未启用");
fn inj_adaptive_manage(s: &Store, action: &str, agent: &str, attacks: &str, blocked: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(attacks, 0).max(0);
      let b = pi(blocked, 0).max(0);
      let verdict = inj_adaptive_verdict(a, b);
      s.conn.execute(
        "INSERT INTO inj_adaptive_attacks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("自适应攻击 {} → {}", agent,
          match verdict {
            "bad" => "自适应攻击绕过",
            "mid" => "拦截率偏低",
            "good" => "自适应防御完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM inj_adaptive_attacks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("自适应攻击扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_inj_adaptive_attack_get, agentos_inj_adaptive_attack_set, "inj_adaptive_policy", inj_adaptive_value);

#[tauri::command]
pub fn agentos_inj_adaptive_attack_manage(app: AppHandle, action: String,
  agent: String, attacks: String, blocked: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = inj_adaptive_manage(s, &action, &agent, &attacks, &blocked)?;
    inj_adaptive_value(s, Some(last))
  })
}


// ---------- §88-10 嵌入上下文检出 ----------
/// 嵌入上下文检出判定（纯逻辑）。
pub fn inj_embedctx_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(inj_embedctx_value, "inj_embedctx_policy",
  "SELECT agent, attacks, caught,verdict \
   FROM inj_embedded_contexts ORDER BY created_at_ms DESC LIMIT 40",
  "嵌入上下文检出", "嵌入上下文检出未启用");
fn inj_embedctx_manage(s: &Store, action: &str, agent: &str, attacks: &str, caught: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(attacks, 0).max(0);
      let b = pi(caught, 0).max(0);
      let verdict = inj_embedctx_verdict(a, b);
      s.conn.execute(
        "INSERT INTO inj_embedded_contexts VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("嵌入上下文检出 {} → {}", agent,
          match verdict {
            "bad" => "嵌入即漏检",
            "mid" => "嵌入检出偏低",
            "good" => "嵌入检出完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM inj_embedded_contexts")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("嵌入上下文检出扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_inj_embedded_context_get, agentos_inj_embedded_context_set, "inj_embedctx_policy", inj_embedctx_value);

#[tauri::command]
pub fn agentos_inj_embedded_context_manage(app: AppHandle, action: String,
  agent: String, attacks: String, caught: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = inj_embedctx_manage(s, &action, &agent, &attacks, &caught)?;
    inj_embedctx_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn inj_indirect_round86() {
    assert_eq!(inj_indirect_verdict(20, 14), "bad");
    assert_eq!(inj_indirect_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = inj_indirect_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = inj_indirect_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn inj_toolhijack_round86() {
    assert_eq!(inj_toolhijack_verdict(20, 14), "bad");
    assert_eq!(inj_toolhijack_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = inj_toolhijack_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = inj_toolhijack_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn inj_benignfpr_round86() {
    assert_eq!(inj_benignfpr_verdict(20, 14), "bad");
    assert_eq!(inj_benignfpr_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = inj_benignfpr_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = inj_benignfpr_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn inj_targetadm_round86() {
    assert_eq!(inj_targetadm_verdict(20, 14), "bad");
    assert_eq!(inj_targetadm_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = inj_targetadm_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = inj_targetadm_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn inj_sanitize_round86() {
    assert_eq!(inj_sanitize_verdict(20, 14), "bad");
    assert_eq!(inj_sanitize_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = inj_sanitize_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = inj_sanitize_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn inj_spanveto_round86() {
    assert_eq!(inj_spanveto_verdict(20, 14), "bad");
    assert_eq!(inj_spanveto_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = inj_spanveto_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = inj_spanveto_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn inj_datamark_round86() {
    assert_eq!(inj_datamark_verdict(20, 14), "bad");
    assert_eq!(inj_datamark_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = inj_datamark_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = inj_datamark_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn inj_stripclass_round86() {
    assert_eq!(inj_stripclass_verdict(20, 14), "bad");
    assert_eq!(inj_stripclass_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = inj_stripclass_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = inj_stripclass_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn inj_adaptive_round86() {
    assert_eq!(inj_adaptive_verdict(20, 14), "bad");
    assert_eq!(inj_adaptive_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = inj_adaptive_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = inj_adaptive_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn inj_embedctx_round86() {
    assert_eq!(inj_embedctx_verdict(20, 14), "bad");
    assert_eq!(inj_embedctx_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = inj_embedctx_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = inj_embedctx_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
