//! 第四十八轮（2026-12-24，§50 十项）：搜索时污染、训练时污染、私有留出集、Judge位置偏置、Kappa校正、一致性效度悖论、脚手架方差、任务设计缺陷、赢家诅咒校正、排名不稳定。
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


// ---------- §50-1 搜索时污染 ----------
/// 搜索时污染判定（纯逻辑）。
pub fn searchcontam_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "search_contaminated" }
  else if rate < 0.98 { "isolation_partial" }
  else { "search_isolated" }
}
value_fn!(searchcontam_value, "searchcontam_policy",
  "SELECT benchmark, tasks, isolated,verdict \
   FROM search_time_contaminations ORDER BY created_at_ms DESC LIMIT 40",
  "搜索时污染", "搜索时污染未启用");
fn searchcontam_manage(s: &Store, action: &str, benchmark: &str, tasks: &str, isolated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if benchmark.trim().is_empty() {
        return Err("基准不能为空".into());
      }
      let a = pi(tasks, 0).max(0);
      let b = pi(isolated, 0).max(0);
      let verdict = searchcontam_verdict(a, b);
      s.conn.execute(
        "INSERT INTO search_time_contaminations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), benchmark, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("搜索时污染 {} → {}", benchmark,
          match verdict {
            "search_contaminated" => "⛔ 搜索污染",
            "isolation_partial" => "⚠️ 隔离不全",
            "search_isolated" => "✅ 搜索隔离",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM search_time_contaminations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("search_isolated")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("搜索时污染扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_search_time_contamination_get, agentos_search_time_contamination_set, "searchcontam_policy", searchcontam_value);

#[tauri::command]
pub fn agentos_search_time_contamination_manage(app: AppHandle, action: String,
  benchmark: String, tasks: String, isolated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = searchcontam_manage(s, &action, &benchmark, &tasks, &isolated)?;
    searchcontam_value(s, Some(last))
  })
}

// ---------- §50-2 训练时污染 ----------
/// 训练时污染判定（纯逻辑）。
pub fn traincontam_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "contamination_unchecked" }
  else if rate < 0.95 { "decontam_partial" }
  else { "decontamination_checked" }
}
value_fn!(traincontam_value, "traincontam_policy",
  "SELECT benchmark, tasks, decontaminated,verdict \
   FROM training_contaminations ORDER BY created_at_ms DESC LIMIT 40",
  "训练时污染", "训练时污染未启用");
fn traincontam_manage(s: &Store, action: &str, benchmark: &str, tasks: &str, decontaminated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if benchmark.trim().is_empty() {
        return Err("基准不能为空".into());
      }
      let a = pi(tasks, 0).max(0);
      let b = pi(decontaminated, 0).max(0);
      let verdict = traincontam_verdict(a, b);
      s.conn.execute(
        "INSERT INTO training_contaminations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), benchmark, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("训练时污染 {} → {}", benchmark,
          match verdict {
            "contamination_unchecked" => "⛔ 污染未查",
            "decontam_partial" => "⚠️ 核查不全",
            "decontamination_checked" => "✅ 污染已核查",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM training_contaminations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("decontamination_checked")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("训练时污染扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_training_contamination_get, agentos_training_contamination_set, "traincontam_policy", traincontam_value);

#[tauri::command]
pub fn agentos_training_contamination_manage(app: AppHandle, action: String,
  benchmark: String, tasks: String, decontaminated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = traincontam_manage(s, &action, &benchmark, &tasks, &decontaminated)?;
    traincontam_value(s, Some(last))
  })
}

// ---------- §50-3 私有留出集 ----------
/// 私有留出集判定（纯逻辑）。
pub fn privateholdout_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.6 { "all_public" }
  else if rate < 0.9 { "holdout_thin" }
  else { "holdout_private" }
}
value_fn!(privateholdout_value, "privateholdout_policy",
  "SELECT benchmark, suites, private_held,verdict \
   FROM private_holdouts ORDER BY created_at_ms DESC LIMIT 40",
  "私有留出集", "私有留出集未启用");
fn privateholdout_manage(s: &Store, action: &str, benchmark: &str, suites: &str, private_held: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if benchmark.trim().is_empty() {
        return Err("基准不能为空".into());
      }
      let a = pi(suites, 0).max(0);
      let b = pi(private_held, 0).max(0);
      let verdict = privateholdout_verdict(a, b);
      s.conn.execute(
        "INSERT INTO private_holdouts VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), benchmark, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("私有留出集 {} → {}", benchmark,
          match verdict {
            "all_public" => "⛔ 全公开评测",
            "holdout_thin" => "⚠️ 留出太薄",
            "holdout_private" => "✅ 私有留出",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM private_holdouts")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("holdout_private")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("私有留出集扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_private_holdout_get, agentos_private_holdout_set, "privateholdout_policy", privateholdout_value);

#[tauri::command]
pub fn agentos_private_holdout_manage(app: AppHandle, action: String,
  benchmark: String, suites: String, private_held: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = privateholdout_manage(s, &action, &benchmark, &suites, &private_held)?;
    privateholdout_value(s, Some(last))
  })
}

// ---------- §50-4 Judge位置偏置 ----------
/// Judge位置偏置判定（纯逻辑）。
pub fn posbias_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "position_biased" }
  else if rate < 0.98 { "swap_partial" }
  else { "position_neutral" }
}
value_fn!(posbias_value, "posbias_policy",
  "SELECT judge, comparisons, swapped,verdict \
   FROM judge_position_biases ORDER BY created_at_ms DESC LIMIT 40",
  "Judge位置偏置", "Judge位置偏置未启用");
fn posbias_manage(s: &Store, action: &str, judge: &str, comparisons: &str, swapped: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if judge.trim().is_empty() {
        return Err("Judge不能为空".into());
      }
      let a = pi(comparisons, 0).max(0);
      let b = pi(swapped, 0).max(0);
      let verdict = posbias_verdict(a, b);
      s.conn.execute(
        "INSERT INTO judge_position_biases VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), judge, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("Judge位置偏置 {} → {}", judge,
          match verdict {
            "position_biased" => "⛔ 位置偏置",
            "swap_partial" => "⚠️ 复评不全",
            "position_neutral" => "✅ 位置中立",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM judge_position_biases")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("position_neutral")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("Judge位置偏置扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_judge_position_bias_get, agentos_judge_position_bias_set, "posbias_policy", posbias_value);

#[tauri::command]
pub fn agentos_judge_position_bias_manage(app: AppHandle, action: String,
  judge: String, comparisons: String, swapped: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = posbias_manage(s, &action, &judge, &comparisons, &swapped)?;
    posbias_value(s, Some(last))
  })
}

// ---------- §50-5 Kappa校正 ----------
/// Kappa校正判定（纯逻辑）。
pub fn kappacorrect_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "raw_agreement_only" }
  else if rate < 0.95 { "kappa_partial" }
  else { "kappa_corrected" }
}
value_fn!(kappacorrect_value, "kappacorrect_policy",
  "SELECT judge, reports, kappa_reported,verdict \
   FROM kappa_corrections ORDER BY created_at_ms DESC LIMIT 40",
  "Kappa校正", "Kappa校正未启用");
fn kappacorrect_manage(s: &Store, action: &str, judge: &str, reports: &str, kappa_reported: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if judge.trim().is_empty() {
        return Err("Judge不能为空".into());
      }
      let a = pi(reports, 0).max(0);
      let b = pi(kappa_reported, 0).max(0);
      let verdict = kappacorrect_verdict(a, b);
      s.conn.execute(
        "INSERT INTO kappa_corrections VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), judge, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("Kappa校正 {} → {}", judge,
          match verdict {
            "raw_agreement_only" => "⛔ 只报原始一致",
            "kappa_partial" => "⚠️ 校正不全",
            "kappa_corrected" => "✅ 已校正",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM kappa_corrections")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("kappa_corrected")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("Kappa校正扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_kappa_correction_get, agentos_kappa_correction_set, "kappacorrect_policy", kappacorrect_value);

#[tauri::command]
pub fn agentos_kappa_correction_manage(app: AppHandle, action: String,
  judge: String, reports: String, kappa_reported: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = kappacorrect_manage(s, &action, &judge, &reports, &kappa_reported)?;
    kappacorrect_value(s, Some(last))
  })
}

// ---------- §50-6 一致性效度悖论 ----------
/// 一致性效度悖论判定（纯逻辑）。
pub fn consistparadox_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "reliable_not_valid" }
  else if rate < 0.95 { "validity_partial" }
  else { "validity_verified" }
}
value_fn!(consistparadox_value, "consistparadox_policy",
  "SELECT judge, judges, validity_checked,verdict \
   FROM consistency_validities ORDER BY created_at_ms DESC LIMIT 40",
  "一致性效度悖论", "一致性效度悖论未启用");
fn consistparadox_manage(s: &Store, action: &str, judge: &str, judges: &str, validity_checked: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if judge.trim().is_empty() {
        return Err("Judge不能为空".into());
      }
      let a = pi(judges, 0).max(0);
      let b = pi(validity_checked, 0).max(0);
      let verdict = consistparadox_verdict(a, b);
      s.conn.execute(
        "INSERT INTO consistency_validities VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), judge, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("一致性效度悖论 {} → {}", judge,
          match verdict {
            "reliable_not_valid" => "⛔ 可靠但无效",
            "validity_partial" => "⚠️ 效度未验全",
            "validity_verified" => "✅ 效度已验",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM consistency_validities")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("validity_verified")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("一致性效度悖论扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_consistency_validity_get, agentos_consistency_validity_set, "consistparadox_policy", consistparadox_value);

#[tauri::command]
pub fn agentos_consistency_validity_manage(app: AppHandle, action: String,
  judge: String, judges: String, validity_checked: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = consistparadox_manage(s, &action, &judge, &judges, &validity_checked)?;
    consistparadox_value(s, Some(last))
  })
}

// ---------- §50-7 脚手架方差 ----------
/// 脚手架方差判定（纯逻辑）。
pub fn scaffoldvar_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.6 { "scaffold_entangled" }
  else if rate < 0.9 { "decomp_partial" }
  else { "scaffold_separated" }
}
value_fn!(scaffoldvar_value, "scaffoldvar_policy",
  "SELECT benchmark, scores, decomposed,verdict \
   FROM scaffold_variances ORDER BY created_at_ms DESC LIMIT 40",
  "脚手架方差", "脚手架方差未启用");
fn scaffoldvar_manage(s: &Store, action: &str, benchmark: &str, scores: &str, decomposed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if benchmark.trim().is_empty() {
        return Err("基准不能为空".into());
      }
      let a = pi(scores, 0).max(0);
      let b = pi(decomposed, 0).max(0);
      let verdict = scaffoldvar_verdict(a, b);
      s.conn.execute(
        "INSERT INTO scaffold_variances VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), benchmark, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("脚手架方差 {} → {}", benchmark,
          match verdict {
            "scaffold_entangled" => "⛔ 脚手架纠缠",
            "decomp_partial" => "⚠️ 归因不全",
            "scaffold_separated" => "✅ 已拆分",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM scaffold_variances")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("scaffold_separated")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("脚手架方差扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_scaffold_variance_get, agentos_scaffold_variance_set, "scaffoldvar_policy", scaffoldvar_value);

#[tauri::command]
pub fn agentos_scaffold_variance_manage(app: AppHandle, action: String,
  benchmark: String, scores: String, decomposed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = scaffoldvar_manage(s, &action, &benchmark, &scores, &decomposed)?;
    scaffoldvar_value(s, Some(last))
  })
}

// ---------- §50-8 任务设计缺陷 ----------
/// 任务设计缺陷判定（纯逻辑）。
pub fn taskflaw_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "tasks_unaudited" }
  else if rate < 0.95 { "audit_partial" }
  else { "tasks_audited" }
}
value_fn!(taskflaw_value, "taskflaw_policy",
  "SELECT benchmark, tasks, audited,verdict \
   FROM task_design_flaws ORDER BY created_at_ms DESC LIMIT 40",
  "任务设计缺陷", "任务设计缺陷未启用");
fn taskflaw_manage(s: &Store, action: &str, benchmark: &str, tasks: &str, audited: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if benchmark.trim().is_empty() {
        return Err("基准不能为空".into());
      }
      let a = pi(tasks, 0).max(0);
      let b = pi(audited, 0).max(0);
      let verdict = taskflaw_verdict(a, b);
      s.conn.execute(
        "INSERT INTO task_design_flaws VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), benchmark, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("任务设计缺陷 {} → {}", benchmark,
          match verdict {
            "tasks_unaudited" => "⛔ 任务未审计",
            "audit_partial" => "⚠️ 审计不全",
            "tasks_audited" => "✅ 任务已审计",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM task_design_flaws")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("tasks_audited")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("任务设计缺陷扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_task_design_flaw_get, agentos_task_design_flaw_set, "taskflaw_policy", taskflaw_value);

#[tauri::command]
pub fn agentos_task_design_flaw_manage(app: AppHandle, action: String,
  benchmark: String, tasks: String, audited: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = taskflaw_manage(s, &action, &benchmark, &tasks, &audited)?;
    taskflaw_value(s, Some(last))
  })
}

// ---------- §50-9 赢家诅咒校正 ----------
/// 赢家诅咒校正判定（纯逻辑）。
pub fn winnercurse_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.6 { "curse_ignored" }
  else if rate < 0.9 { "correction_partial" }
  else { "curse_corrected" }
}
value_fn!(winnercurse_value, "winnercurse_policy",
  "SELECT product, selections, corrected,verdict \
   FROM winners_curses ORDER BY created_at_ms DESC LIMIT 40",
  "赢家诅咒校正", "赢家诅咒校正未启用");
fn winnercurse_manage(s: &Store, action: &str, product: &str, selections: &str, corrected: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if product.trim().is_empty() {
        return Err("产品不能为空".into());
      }
      let a = pi(selections, 0).max(0);
      let b = pi(corrected, 0).max(0);
      let verdict = winnercurse_verdict(a, b);
      s.conn.execute(
        "INSERT INTO winners_curses VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), product, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("赢家诅咒校正 {} → {}", product,
          match verdict {
            "curse_ignored" => "⛔ 忽视赢家诅咒",
            "correction_partial" => "⚠️ 校正不全",
            "curse_corrected" => "✅ 已校正",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM winners_curses")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("curse_corrected")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("赢家诅咒校正扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_winners_curse_get, agentos_winners_curse_set, "winnercurse_policy", winnercurse_value);

#[tauri::command]
pub fn agentos_winners_curse_manage(app: AppHandle, action: String,
  product: String, selections: String, corrected: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = winnercurse_manage(s, &action, &product, &selections, &corrected)?;
    winnercurse_value(s, Some(last))
  })
}

// ---------- §50-10 排名不稳定 ----------
/// 排名不稳定判定（纯逻辑）。
pub fn rankunstable_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.6 { "rankings_fragile" }
  else if rate < 0.9 { "stability_partial" }
  else { "rankings_stable" }
}
value_fn!(rankunstable_value, "rankunstable_policy",
  "SELECT benchmark, rankings, stability_checked,verdict \
   FROM ranking_stabilities ORDER BY created_at_ms DESC LIMIT 40",
  "排名不稳定", "排名不稳定未启用");
fn rankunstable_manage(s: &Store, action: &str, benchmark: &str, rankings: &str, stability_checked: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if benchmark.trim().is_empty() {
        return Err("基准不能为空".into());
      }
      let a = pi(rankings, 0).max(0);
      let b = pi(stability_checked, 0).max(0);
      let verdict = rankunstable_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ranking_stabilities VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), benchmark, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("排名不稳定 {} → {}", benchmark,
          match verdict {
            "rankings_fragile" => "⛔ 排名脆弱",
            "stability_partial" => "⚠️ 复核不全",
            "rankings_stable" => "✅ 排名稳定",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ranking_stabilities")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("rankings_stable")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("排名不稳定扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ranking_stability_get, agentos_ranking_stability_set, "rankunstable_policy", rankunstable_value);

#[tauri::command]
pub fn agentos_ranking_stability_manage(app: AppHandle, action: String,
  benchmark: String, rankings: String, stability_checked: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = rankunstable_manage(s, &action, &benchmark, &rankings, &stability_checked)?;
    rankunstable_value(s, Some(last))
  })
}

#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn searchcontam_round48() {
    assert_eq!(searchcontam_verdict(20, 10), "search_contaminated");
    assert_eq!(searchcontam_verdict(20, 20), "search_isolated");
    let s = Store::open_memory().unwrap();
    let r = searchcontam_manage(&s, "audit", "x", "20", "10").unwrap();
    assert_eq!(r["verdict"], "search_contaminated");
    let scan = searchcontam_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn traincontam_round48() {
    assert_eq!(traincontam_verdict(20, 9), "contamination_unchecked");
    assert_eq!(traincontam_verdict(20, 20), "decontamination_checked");
    let s = Store::open_memory().unwrap();
    let r = traincontam_manage(&s, "audit", "x", "20", "9").unwrap();
    assert_eq!(r["verdict"], "contamination_unchecked");
    let scan = traincontam_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn privateholdout_round48() {
    assert_eq!(privateholdout_verdict(20, 7), "all_public");
    assert_eq!(privateholdout_verdict(20, 20), "holdout_private");
    let s = Store::open_memory().unwrap();
    let r = privateholdout_manage(&s, "audit", "x", "20", "7").unwrap();
    assert_eq!(r["verdict"], "all_public");
    let scan = privateholdout_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn posbias_round48() {
    assert_eq!(posbias_verdict(30, 15), "position_biased");
    assert_eq!(posbias_verdict(30, 30), "position_neutral");
    let s = Store::open_memory().unwrap();
    let r = posbias_manage(&s, "audit", "x", "30", "15").unwrap();
    assert_eq!(r["verdict"], "position_biased");
    let scan = posbias_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn kappacorrect_round48() {
    assert_eq!(kappacorrect_verdict(20, 9), "raw_agreement_only");
    assert_eq!(kappacorrect_verdict(20, 20), "kappa_corrected");
    let s = Store::open_memory().unwrap();
    let r = kappacorrect_manage(&s, "audit", "x", "20", "9").unwrap();
    assert_eq!(r["verdict"], "raw_agreement_only");
    let scan = kappacorrect_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn consistparadox_round48() {
    assert_eq!(consistparadox_verdict(20, 8), "reliable_not_valid");
    assert_eq!(consistparadox_verdict(20, 20), "validity_verified");
    let s = Store::open_memory().unwrap();
    let r = consistparadox_manage(&s, "audit", "x", "20", "8").unwrap();
    assert_eq!(r["verdict"], "reliable_not_valid");
    let scan = consistparadox_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn scaffoldvar_round48() {
    assert_eq!(scaffoldvar_verdict(20, 7), "scaffold_entangled");
    assert_eq!(scaffoldvar_verdict(20, 20), "scaffold_separated");
    let s = Store::open_memory().unwrap();
    let r = scaffoldvar_manage(&s, "audit", "x", "20", "7").unwrap();
    assert_eq!(r["verdict"], "scaffold_entangled");
    let scan = scaffoldvar_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn taskflaw_round48() {
    assert_eq!(taskflaw_verdict(20, 9), "tasks_unaudited");
    assert_eq!(taskflaw_verdict(20, 20), "tasks_audited");
    let s = Store::open_memory().unwrap();
    let r = taskflaw_manage(&s, "audit", "x", "20", "9").unwrap();
    assert_eq!(r["verdict"], "tasks_unaudited");
    let scan = taskflaw_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn winnercurse_round48() {
    assert_eq!(winnercurse_verdict(20, 8), "curse_ignored");
    assert_eq!(winnercurse_verdict(20, 20), "curse_corrected");
    let s = Store::open_memory().unwrap();
    let r = winnercurse_manage(&s, "audit", "x", "20", "8").unwrap();
    assert_eq!(r["verdict"], "curse_ignored");
    let scan = winnercurse_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn rankunstable_round48() {
    assert_eq!(rankunstable_verdict(20, 7), "rankings_fragile");
    assert_eq!(rankunstable_verdict(20, 20), "rankings_stable");
    let s = Store::open_memory().unwrap();
    let r = rankunstable_manage(&s, "audit", "x", "20", "7").unwrap();
    assert_eq!(r["verdict"], "rankings_fragile");
    let scan = rankunstable_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
