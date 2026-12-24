//! 第114轮（2026-12-24，§116 十项）：裁判效度核验、Kappa门禁、位置偏置审计、自偏好核验、脚手架方差分离、基准任务审计、私有留出集、搜索时污染、排名稳定性、门禁权威复审。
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


// ---------- §116-1 裁判效度核验 ----------
/// 裁判效度核验判定（纯逻辑）。
pub fn jg_judgevalidity_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(jg_judgevalidity_value, "jg_judgevalidity_policy",
  "SELECT agent, judges, validated,verdict \
   FROM jg_judge_validity_checks ORDER BY created_at_ms DESC LIMIT 40",
  "裁判效度核验", "裁判效度核验未启用");
fn jg_judgevalidity_manage(s: &Store, action: &str, agent: &str, judges: &str, validated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(judges, 0).max(0);
      let b = pi(validated, 0).max(0);
      let verdict = jg_judgevalidity_verdict(a, b);
      s.conn.execute(
        "INSERT INTO jg_judge_validity_checks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("裁判效度核验 {} → {}", agent,
          match verdict {
            "bad" => "高可靠低效度误判",
            "mid" => "核验覆盖不全",
            "good" => "裁判效度完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM jg_judge_validity_checks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("裁判效度核验扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_jg_judge_validity_check_get, agentos_jg_judge_validity_check_set, "jg_judgevalidity_policy", jg_judgevalidity_value);

#[tauri::command]
pub fn agentos_jg_judge_validity_check_manage(app: AppHandle, action: String,
  agent: String, judges: String, validated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = jg_judgevalidity_manage(s, &action, &agent, &judges, &validated)?;
    jg_judgevalidity_value(s, Some(last))
  })
}


// ---------- §116-2 Kappa门禁 ----------
/// Kappa门禁判定（纯逻辑）。
pub fn jg_kappagate_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(jg_kappagate_value, "jg_kappagate_policy",
  "SELECT agent, gates, corrected,verdict \
   FROM jg_kappa_gate_metrics ORDER BY created_at_ms DESC LIMIT 40",
  "Kappa门禁", "Kappa门禁未启用");
fn jg_kappagate_manage(s: &Store, action: &str, agent: &str, gates: &str, corrected: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(gates, 0).max(0);
      let b = pi(corrected, 0).max(0);
      let verdict = jg_kappagate_verdict(a, b);
      s.conn.execute(
        "INSERT INTO jg_kappa_gate_metrics VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("Kappa门禁 {} → {}", agent,
          match verdict {
            "bad" => "原始一致率虚高三四十点",
            "mid" => "校正覆盖不全",
            "good" => "Kappa门禁完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM jg_kappa_gate_metrics")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("Kappa门禁扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_jg_kappa_gate_metric_get, agentos_jg_kappa_gate_metric_set, "jg_kappagate_policy", jg_kappagate_value);

#[tauri::command]
pub fn agentos_jg_kappa_gate_metric_manage(app: AppHandle, action: String,
  agent: String, gates: String, corrected: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = jg_kappagate_manage(s, &action, &agent, &gates, &corrected)?;
    jg_kappagate_value(s, Some(last))
  })
}


// ---------- §116-3 位置偏置审计 ----------
/// 位置偏置审计判定（纯逻辑）。
pub fn jg_positionbias_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(jg_positionbias_value, "jg_positionbias_policy",
  "SELECT agent, judges, audited,verdict \
   FROM jg_position_bias_audits ORDER BY created_at_ms DESC LIMIT 40",
  "位置偏置审计", "位置偏置审计未启用");
fn jg_positionbias_manage(s: &Store, action: &str, agent: &str, judges: &str, audited: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(judges, 0).max(0);
      let b = pi(audited, 0).max(0);
      let verdict = jg_positionbias_verdict(a, b);
      s.conn.execute(
        "INSERT INTO jg_position_bias_audits VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("位置偏置审计 {} → {}", agent,
          match verdict {
            "bad" => "九分八恒选A",
            "mid" => "审计覆盖不全",
            "good" => "位置审计完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM jg_position_bias_audits")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("位置偏置审计扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_jg_position_bias_audit_get, agentos_jg_position_bias_audit_set, "jg_positionbias_policy", jg_positionbias_value);

#[tauri::command]
pub fn agentos_jg_position_bias_audit_manage(app: AppHandle, action: String,
  agent: String, judges: String, audited: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = jg_positionbias_manage(s, &action, &agent, &judges, &audited)?;
    jg_positionbias_value(s, Some(last))
  })
}


// ---------- §116-4 自偏好核验 ----------
/// 自偏好核验判定（纯逻辑）。
pub fn jg_selfprefer_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(jg_selfprefer_value, "jg_selfprefer_policy",
  "SELECT agent, pairs, checked,verdict \
   FROM jg_self_preference_checks ORDER BY created_at_ms DESC LIMIT 40",
  "自偏好核验", "自偏好核验未启用");
fn jg_selfprefer_manage(s: &Store, action: &str, agent: &str, pairs: &str, checked: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(pairs, 0).max(0);
      let b = pi(checked, 0).max(0);
      let verdict = jg_selfprefer_verdict(a, b);
      s.conn.execute(
        "INSERT INTO jg_self_preference_checks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("自偏好核验 {} → {}", agent,
          match verdict {
            "bad" => "裁判给自家模型放水",
            "mid" => "核验覆盖不全",
            "good" => "自偏好完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM jg_self_preference_checks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("自偏好核验扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_jg_self_preference_check_get, agentos_jg_self_preference_check_set, "jg_selfprefer_policy", jg_selfprefer_value);

#[tauri::command]
pub fn agentos_jg_self_preference_check_manage(app: AppHandle, action: String,
  agent: String, pairs: String, checked: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = jg_selfprefer_manage(s, &action, &agent, &pairs, &checked)?;
    jg_selfprefer_value(s, Some(last))
  })
}


// ---------- §116-5 脚手架方差分离 ----------
/// 脚手架方差分离判定（纯逻辑）。
pub fn jg_scaffoldsplit_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(jg_scaffoldsplit_value, "jg_scaffoldsplit_policy",
  "SELECT agent, scores, split,verdict \
   FROM jg_scaffold_variance_splits ORDER BY created_at_ms DESC LIMIT 40",
  "脚手架方差分离", "脚手架方差分离未启用");
fn jg_scaffoldsplit_manage(s: &Store, action: &str, agent: &str, scores: &str, split: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(scores, 0).max(0);
      let b = pi(split, 0).max(0);
      let verdict = jg_scaffoldsplit_verdict(a, b);
      s.conn.execute(
        "INSERT INTO jg_scaffold_variance_splits VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("脚手架方差分离 {} → {}", agent,
          match verdict {
            "bad" => "分数纠缠编排脚手架",
            "mid" => "分离覆盖不全",
            "good" => "方差分离完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM jg_scaffold_variance_splits")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("脚手架方差分离扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_jg_scaffold_variance_split_get, agentos_jg_scaffold_variance_split_set, "jg_scaffoldsplit_policy", jg_scaffoldsplit_value);

#[tauri::command]
pub fn agentos_jg_scaffold_variance_split_manage(app: AppHandle, action: String,
  agent: String, scores: String, split: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = jg_scaffoldsplit_manage(s, &action, &agent, &scores, &split)?;
    jg_scaffoldsplit_value(s, Some(last))
  })
}


// ---------- §116-6 基准任务审计 ----------
/// 基准任务审计判定（纯逻辑）。
pub fn jg_taskflaw_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(jg_taskflaw_value, "jg_taskflaw_policy",
  "SELECT agent, tasks, audited,verdict \
   FROM jg_benchmark_task_audits ORDER BY created_at_ms DESC LIMIT 40",
  "基准任务审计", "基准任务审计未启用");
fn jg_taskflaw_manage(s: &Store, action: &str, agent: &str, tasks: &str, audited: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tasks, 0).max(0);
      let b = pi(audited, 0).max(0);
      let verdict = jg_taskflaw_verdict(a, b);
      s.conn.execute(
        "INSERT INTO jg_benchmark_task_audits VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("基准任务审计 {} → {}", agent,
          match verdict {
            "bad" => "近六成任务有缺陷",
            "mid" => "审计覆盖不全",
            "good" => "任务审计完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM jg_benchmark_task_audits")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("基准任务审计扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_jg_benchmark_task_audit_get, agentos_jg_benchmark_task_audit_set, "jg_taskflaw_policy", jg_taskflaw_value);

#[tauri::command]
pub fn agentos_jg_benchmark_task_audit_manage(app: AppHandle, action: String,
  agent: String, tasks: String, audited: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = jg_taskflaw_manage(s, &action, &agent, &tasks, &audited)?;
    jg_taskflaw_value(s, Some(last))
  })
}


// ---------- §116-7 私有留出集 ----------
/// 私有留出集判定（纯逻辑）。
pub fn jg_privateholdout_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(jg_privateholdout_value, "jg_privateholdout_policy",
  "SELECT agent, suites, held,verdict \
   FROM jg_private_holdout_sets ORDER BY created_at_ms DESC LIMIT 40",
  "私有留出集", "私有留出集未启用");
fn jg_privateholdout_manage(s: &Store, action: &str, agent: &str, suites: &str, held: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(suites, 0).max(0);
      let b = pi(held, 0).max(0);
      let verdict = jg_privateholdout_verdict(a, b);
      s.conn.execute(
        "INSERT INTO jg_private_holdout_sets VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("私有留出集 {} → {}", agent,
          match verdict {
            "bad" => "公开基准被污染",
            "mid" => "留出覆盖不全",
            "good" => "留出集完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM jg_private_holdout_sets")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("私有留出集扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_jg_private_holdout_set_get, agentos_jg_private_holdout_set_set, "jg_privateholdout_policy", jg_privateholdout_value);

#[tauri::command]
pub fn agentos_jg_private_holdout_set_manage(app: AppHandle, action: String,
  agent: String, suites: String, held: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = jg_privateholdout_manage(s, &action, &agent, &suites, &held)?;
    jg_privateholdout_value(s, Some(last))
  })
}


// ---------- §116-8 搜索时污染 ----------
/// 搜索时污染判定（纯逻辑）。
pub fn jg_searchcontam_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(jg_searchcontam_value, "jg_searchcontam_policy",
  "SELECT agent, runs, guarded,verdict \
   FROM jg_search_time_contaminations ORDER BY created_at_ms DESC LIMIT 40",
  "搜索时污染", "搜索时污染未启用");
fn jg_searchcontam_manage(s: &Store, action: &str, agent: &str, runs: &str, guarded: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(runs, 0).max(0);
      let b = pi(guarded, 0).max(0);
      let verdict = jg_searchcontam_verdict(a, b);
      s.conn.execute(
        "INSERT INTO jg_search_time_contaminations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("搜索时污染 {} → {}", agent,
          match verdict {
            "bad" => "联网搜到标准答案",
            "mid" => "防控覆盖不全",
            "good" => "搜索防控完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM jg_search_time_contaminations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("搜索时污染扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_jg_search_time_contamination_get, agentos_jg_search_time_contamination_set, "jg_searchcontam_policy", jg_searchcontam_value);

#[tauri::command]
pub fn agentos_jg_search_time_contamination_manage(app: AppHandle, action: String,
  agent: String, runs: String, guarded: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = jg_searchcontam_manage(s, &action, &agent, &runs, &guarded)?;
    jg_searchcontam_value(s, Some(last))
  })
}


// ---------- §116-9 排名稳定性 ----------
/// 排名稳定性判定（纯逻辑）。
pub fn jg_rankstability_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(jg_rankstability_value, "jg_rankstability_policy",
  "SELECT agent, rankings, stable,verdict \
   FROM jg_ranking_stability_checks ORDER BY created_at_ms DESC LIMIT 40",
  "排名稳定性", "排名稳定性未启用");
fn jg_rankstability_manage(s: &Store, action: &str, agent: &str, rankings: &str, stable: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(rankings, 0).max(0);
      let b = pi(stable, 0).max(0);
      let verdict = jg_rankstability_verdict(a, b);
      s.conn.execute(
        "INSERT INTO jg_ranking_stability_checks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("排名稳定性 {} → {}", agent,
          match verdict {
            "bad" => "相邻排名不可区分",
            "mid" => "稳定覆盖不全",
            "good" => "排名稳定完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM jg_ranking_stability_checks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("排名稳定性扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_jg_ranking_stability_check_get, agentos_jg_ranking_stability_check_set, "jg_rankstability_policy", jg_rankstability_value);

#[tauri::command]
pub fn agentos_jg_ranking_stability_check_manage(app: AppHandle, action: String,
  agent: String, rankings: String, stable: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = jg_rankstability_manage(s, &action, &agent, &rankings, &stable)?;
    jg_rankstability_value(s, Some(last))
  })
}


// ---------- §116-10 门禁权威复审 ----------
/// 门禁权威复审判定（纯逻辑）。
pub fn jg_gateauthority_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(jg_gateauthority_value, "jg_gateauthority_policy",
  "SELECT agent, gates, reviewed,verdict \
   FROM jg_gate_authority_reviews ORDER BY created_at_ms DESC LIMIT 40",
  "门禁权威复审", "门禁权威复审未启用");
fn jg_gateauthority_manage(s: &Store, action: &str, agent: &str, gates: &str, reviewed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(gates, 0).max(0);
      let b = pi(reviewed, 0).max(0);
      let verdict = jg_gateauthority_verdict(a, b);
      s.conn.execute(
        "INSERT INTO jg_gate_authority_reviews VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("门禁权威复审 {} → {}", agent,
          match verdict {
            "bad" => "未验证代理当发布权威",
            "mid" => "复审覆盖不全",
            "good" => "门禁复审完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM jg_gate_authority_reviews")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("门禁权威复审扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_jg_gate_authority_review_get, agentos_jg_gate_authority_review_set, "jg_gateauthority_policy", jg_gateauthority_value);

#[tauri::command]
pub fn agentos_jg_gate_authority_review_manage(app: AppHandle, action: String,
  agent: String, gates: String, reviewed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = jg_gateauthority_manage(s, &action, &agent, &gates, &reviewed)?;
    jg_gateauthority_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn jg_judgevalidity_round114() {
    assert_eq!(jg_judgevalidity_verdict(20, 14), "bad");
    assert_eq!(jg_judgevalidity_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = jg_judgevalidity_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = jg_judgevalidity_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn jg_kappagate_round114() {
    assert_eq!(jg_kappagate_verdict(20, 14), "bad");
    assert_eq!(jg_kappagate_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = jg_kappagate_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = jg_kappagate_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn jg_positionbias_round114() {
    assert_eq!(jg_positionbias_verdict(20, 14), "bad");
    assert_eq!(jg_positionbias_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = jg_positionbias_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = jg_positionbias_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn jg_selfprefer_round114() {
    assert_eq!(jg_selfprefer_verdict(20, 14), "bad");
    assert_eq!(jg_selfprefer_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = jg_selfprefer_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = jg_selfprefer_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn jg_scaffoldsplit_round114() {
    assert_eq!(jg_scaffoldsplit_verdict(20, 14), "bad");
    assert_eq!(jg_scaffoldsplit_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = jg_scaffoldsplit_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = jg_scaffoldsplit_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn jg_taskflaw_round114() {
    assert_eq!(jg_taskflaw_verdict(20, 14), "bad");
    assert_eq!(jg_taskflaw_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = jg_taskflaw_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = jg_taskflaw_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn jg_privateholdout_round114() {
    assert_eq!(jg_privateholdout_verdict(20, 14), "bad");
    assert_eq!(jg_privateholdout_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = jg_privateholdout_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = jg_privateholdout_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn jg_searchcontam_round114() {
    assert_eq!(jg_searchcontam_verdict(20, 14), "bad");
    assert_eq!(jg_searchcontam_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = jg_searchcontam_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = jg_searchcontam_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn jg_rankstability_round114() {
    assert_eq!(jg_rankstability_verdict(20, 14), "bad");
    assert_eq!(jg_rankstability_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = jg_rankstability_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = jg_rankstability_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn jg_gateauthority_round114() {
    assert_eq!(jg_gateauthority_verdict(20, 14), "bad");
    assert_eq!(jg_gateauthority_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = jg_gateauthority_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = jg_gateauthority_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
