//! 第76轮（2026-12-24，§78 十项）：负例路由、触发率监测、三文件分离、指令高度、渐进披露、技能评测精度、约定简洁、程序配方、离线巩固、路由契约。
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


// ---------- §78-1 负例路由 ----------
/// 负例路由判定（纯逻辑）。
pub fn skill_negative_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "skill_no_negative" }
  else if rate < 0.98 { "negative_partial" }
  else { "skill_negative_all" }
}
value_fn!(skill_negative_value, "skill_negative_policy",
  "SELECT agent, skills, negative,verdict \
   FROM skill_negative_examples ORDER BY created_at_ms DESC LIMIT 40",
  "负例路由", "负例路由未启用");
fn skill_negative_manage(s: &Store, action: &str, agent: &str, skills: &str, negative: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(skills, 0).max(0);
      let b = pi(negative, 0).max(0);
      let verdict = skill_negative_verdict(a, b);
      s.conn.execute(
        "INSERT INTO skill_negative_examples VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("负例路由 {} → {}", agent,
          match verdict {
            "skill_no_negative" => "⛔ 技能无负例",
            "negative_partial" => "⚠️ 负例不全",
            "skill_negative_all" => "✅ 全负例",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM skill_negative_examples")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("skill_negative_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("负例路由扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_skill_negative_example_get, agentos_skill_negative_example_set, "skill_negative_policy", skill_negative_value);

#[tauri::command]
pub fn agentos_skill_negative_example_manage(app: AppHandle, action: String,
  agent: String, skills: String, negative: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = skill_negative_manage(s, &action, &agent, &skills, &negative)?;
    skill_negative_value(s, Some(last))
  })
}


// ---------- §78-2 触发率监测 ----------
/// 触发率监测判定（纯逻辑）。
pub fn skill_trigger_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "trigger_unmonitored" }
  else if rate < 0.98 { "trigger_partial" }
  else { "trigger_monitored_all" }
}
value_fn!(skill_trigger_value, "skill_trigger_policy",
  "SELECT agent, skills, monitored,verdict \
   FROM skill_trigger_rates ORDER BY created_at_ms DESC LIMIT 40",
  "触发率监测", "触发率监测未启用");
fn skill_trigger_manage(s: &Store, action: &str, agent: &str, skills: &str, monitored: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(skills, 0).max(0);
      let b = pi(monitored, 0).max(0);
      let verdict = skill_trigger_verdict(a, b);
      s.conn.execute(
        "INSERT INTO skill_trigger_rates VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("触发率监测 {} → {}", agent,
          match verdict {
            "trigger_unmonitored" => "⛔ 触发未监测",
            "trigger_partial" => "⚠️ 监测不全",
            "trigger_monitored_all" => "✅ 全监测",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM skill_trigger_rates")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("trigger_monitored_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("触发率监测扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_skill_trigger_rate_get, agentos_skill_trigger_rate_set, "skill_trigger_policy", skill_trigger_value);

#[tauri::command]
pub fn agentos_skill_trigger_rate_manage(app: AppHandle, action: String,
  agent: String, skills: String, monitored: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = skill_trigger_manage(s, &action, &agent, &skills, &monitored)?;
    skill_trigger_value(s, Some(last))
  })
}


// ---------- §78-3 三文件分离 ----------
/// 三文件分离判定（纯逻辑）。
pub fn skill_threefile_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "files_mixed" }
  else if rate < 0.98 { "threefile_partial" }
  else { "three_file_all" }
}
value_fn!(skill_threefile_value, "skill_threefile_policy",
  "SELECT agent, projects, separated,verdict \
   FROM skill_three_file_separations ORDER BY created_at_ms DESC LIMIT 40",
  "三文件分离", "三文件分离未启用");
fn skill_threefile_manage(s: &Store, action: &str, agent: &str, projects: &str, separated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(projects, 0).max(0);
      let b = pi(separated, 0).max(0);
      let verdict = skill_threefile_verdict(a, b);
      s.conn.execute(
        "INSERT INTO skill_three_file_separations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("三文件分离 {} → {}", agent,
          match verdict {
            "files_mixed" => "⛔ 文件混杂",
            "threefile_partial" => "⚠️ 分离不全",
            "three_file_all" => "✅ 全分离",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM skill_three_file_separations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("three_file_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("三文件分离扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_skill_three_file_separation_get, agentos_skill_three_file_separation_set, "skill_threefile_policy", skill_threefile_value);

#[tauri::command]
pub fn agentos_skill_three_file_separation_manage(app: AppHandle, action: String,
  agent: String, projects: String, separated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = skill_threefile_manage(s, &action, &agent, &projects, &separated)?;
    skill_threefile_value(s, Some(last))
  })
}


// ---------- §78-4 指令高度 ----------
/// 指令高度判定（纯逻辑）。
pub fn skill_altitude_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "altitude_wrong" }
  else if rate < 0.98 { "altitude_partial" }
  else { "altitude_ok_all" }
}
value_fn!(skill_altitude_value, "skill_altitude_policy",
  "SELECT agent, prompts, calibrated,verdict \
   FROM skill_instruction_altitudes ORDER BY created_at_ms DESC LIMIT 40",
  "指令高度", "指令高度未启用");
fn skill_altitude_manage(s: &Store, action: &str, agent: &str, prompts: &str, calibrated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(prompts, 0).max(0);
      let b = pi(calibrated, 0).max(0);
      let verdict = skill_altitude_verdict(a, b);
      s.conn.execute(
        "INSERT INTO skill_instruction_altitudes VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("指令高度 {} → {}", agent,
          match verdict {
            "altitude_wrong" => "⛔ 指令高度失当",
            "altitude_partial" => "⚠️ 校准不全",
            "altitude_ok_all" => "✅ 全适中",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM skill_instruction_altitudes")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("altitude_ok_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("指令高度扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_skill_instruction_altitude_get, agentos_skill_instruction_altitude_set, "skill_altitude_policy", skill_altitude_value);

#[tauri::command]
pub fn agentos_skill_instruction_altitude_manage(app: AppHandle, action: String,
  agent: String, prompts: String, calibrated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = skill_altitude_manage(s, &action, &agent, &prompts, &calibrated)?;
    skill_altitude_value(s, Some(last))
  })
}


// ---------- §78-5 渐进披露 ----------
/// 渐进披露判定（纯逻辑）。
pub fn skill_progressive_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bulk_disclosed" }
  else if rate < 0.98 { "progressive_partial" }
  else { "progressive_all" }
}
value_fn!(skill_progressive_value, "skill_progressive_policy",
  "SELECT agent, skills, progressive,verdict \
   FROM skill_progressive_disclosures ORDER BY created_at_ms DESC LIMIT 40",
  "渐进披露", "渐进披露未启用");
fn skill_progressive_manage(s: &Store, action: &str, agent: &str, skills: &str, progressive: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(skills, 0).max(0);
      let b = pi(progressive, 0).max(0);
      let verdict = skill_progressive_verdict(a, b);
      s.conn.execute(
        "INSERT INTO skill_progressive_disclosures VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("渐进披露 {} → {}", agent,
          match verdict {
            "bulk_disclosed" => "⛔ 全量披露",
            "progressive_partial" => "⚠️ 渐进不全",
            "progressive_all" => "✅ 全渐进",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM skill_progressive_disclosures")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("progressive_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("渐进披露扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_skill_progressive_disclosure_get, agentos_skill_progressive_disclosure_set, "skill_progressive_policy", skill_progressive_value);

#[tauri::command]
pub fn agentos_skill_progressive_disclosure_manage(app: AppHandle, action: String,
  agent: String, skills: String, progressive: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = skill_progressive_manage(s, &action, &agent, &skills, &progressive)?;
    skill_progressive_value(s, Some(last))
  })
}


// ---------- §78-6 技能评测精度 ----------
/// 技能评测精度判定（纯逻辑）。
pub fn skill_evalacc_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "skill_unevaluated" }
  else if rate < 0.98 { "skill_eval_partial" }
  else { "skill_evaluated_all" }
}
value_fn!(skill_evalacc_value, "skill_evalacc_policy",
  "SELECT agent, skills, evaluated,verdict \
   FROM skill_eval_accuracies ORDER BY created_at_ms DESC LIMIT 40",
  "技能评测精度", "技能评测精度未启用");
fn skill_evalacc_manage(s: &Store, action: &str, agent: &str, skills: &str, evaluated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(skills, 0).max(0);
      let b = pi(evaluated, 0).max(0);
      let verdict = skill_evalacc_verdict(a, b);
      s.conn.execute(
        "INSERT INTO skill_eval_accuracies VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("技能评测精度 {} → {}", agent,
          match verdict {
            "skill_unevaluated" => "⛔ 技能未评测",
            "skill_eval_partial" => "⚠️ 评测不全",
            "skill_evaluated_all" => "✅ 全评测",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM skill_eval_accuracies")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("skill_evaluated_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("技能评测精度扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_skill_eval_accuracy_get, agentos_skill_eval_accuracy_set, "skill_evalacc_policy", skill_evalacc_value);

#[tauri::command]
pub fn agentos_skill_eval_accuracy_manage(app: AppHandle, action: String,
  agent: String, skills: String, evaluated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = skill_evalacc_manage(s, &action, &agent, &skills, &evaluated)?;
    skill_evalacc_value(s, Some(last))
  })
}


// ---------- §78-7 约定简洁 ----------
/// 约定简洁判定（纯逻辑）。
pub fn skill_concise_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "convention_bloated" }
  else if rate < 0.98 { "concise_partial" }
  else { "convention_concise_all" }
}
value_fn!(skill_concise_value, "skill_concise_policy",
  "SELECT agent, files, concise,verdict \
   FROM skill_convention_concises ORDER BY created_at_ms DESC LIMIT 40",
  "约定简洁", "约定简洁未启用");
fn skill_concise_manage(s: &Store, action: &str, agent: &str, files: &str, concise: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(files, 0).max(0);
      let b = pi(concise, 0).max(0);
      let verdict = skill_concise_verdict(a, b);
      s.conn.execute(
        "INSERT INTO skill_convention_concises VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("约定简洁 {} → {}", agent,
          match verdict {
            "convention_bloated" => "⛔ 约定臃肿",
            "concise_partial" => "⚠️ 简洁不全",
            "convention_concise_all" => "✅ 全简洁",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM skill_convention_concises")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("convention_concise_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("约定简洁扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_skill_convention_concise_get, agentos_skill_convention_concise_set, "skill_concise_policy", skill_concise_value);

#[tauri::command]
pub fn agentos_skill_convention_concise_manage(app: AppHandle, action: String,
  agent: String, files: String, concise: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = skill_concise_manage(s, &action, &agent, &files, &concise)?;
    skill_concise_value(s, Some(last))
  })
}


// ---------- §78-8 程序配方 ----------
/// 程序配方判定（纯逻辑）。
pub fn skill_recipe_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "recipe_preloaded" }
  else if rate < 0.98 { "recipe_partial" }
  else { "recipe_ondemand_all" }
}
value_fn!(skill_recipe_value, "skill_recipe_policy",
  "SELECT agent, recipes, ondemand,verdict \
   FROM skill_procedural_recipes ORDER BY created_at_ms DESC LIMIT 40",
  "程序配方", "程序配方未启用");
fn skill_recipe_manage(s: &Store, action: &str, agent: &str, recipes: &str, ondemand: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(recipes, 0).max(0);
      let b = pi(ondemand, 0).max(0);
      let verdict = skill_recipe_verdict(a, b);
      s.conn.execute(
        "INSERT INTO skill_procedural_recipes VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("程序配方 {} → {}", agent,
          match verdict {
            "recipe_preloaded" => "⛔ 配方预载",
            "recipe_partial" => "⚠️ 按需不全",
            "recipe_ondemand_all" => "✅ 全按需",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM skill_procedural_recipes")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("recipe_ondemand_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("程序配方扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_skill_procedural_recipe_get, agentos_skill_procedural_recipe_set, "skill_recipe_policy", skill_recipe_value);

#[tauri::command]
pub fn agentos_skill_procedural_recipe_manage(app: AppHandle, action: String,
  agent: String, recipes: String, ondemand: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = skill_recipe_manage(s, &action, &agent, &recipes, &ondemand)?;
    skill_recipe_value(s, Some(last))
  })
}


// ---------- §78-9 离线巩固 ----------
/// 离线巩固判定（纯逻辑）。
pub fn skill_dreaming_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "experience_lost" }
  else if rate < 0.98 { "consolidation_partial" }
  else { "experience_consolidated_all" }
}
value_fn!(skill_dreaming_value, "skill_dreaming_policy",
  "SELECT agent, sessions, consolidated,verdict \
   FROM skill_memory_consolidations ORDER BY created_at_ms DESC LIMIT 40",
  "离线巩固", "离线巩固未启用");
fn skill_dreaming_manage(s: &Store, action: &str, agent: &str, sessions: &str, consolidated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(sessions, 0).max(0);
      let b = pi(consolidated, 0).max(0);
      let verdict = skill_dreaming_verdict(a, b);
      s.conn.execute(
        "INSERT INTO skill_memory_consolidations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("离线巩固 {} → {}", agent,
          match verdict {
            "experience_lost" => "⛔ 经验丢失",
            "consolidation_partial" => "⚠️ 巩固不全",
            "experience_consolidated_all" => "✅ 全巩固",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM skill_memory_consolidations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("experience_consolidated_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("离线巩固扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_skill_memory_consolidation_get, agentos_skill_memory_consolidation_set, "skill_dreaming_policy", skill_dreaming_value);

#[tauri::command]
pub fn agentos_skill_memory_consolidation_manage(app: AppHandle, action: String,
  agent: String, sessions: String, consolidated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = skill_dreaming_manage(s, &action, &agent, &sessions, &consolidated)?;
    skill_dreaming_value(s, Some(last))
  })
}


// ---------- §78-10 路由契约 ----------
/// 路由契约判定（纯逻辑）。
pub fn skill_routing_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "routing_ambiguous" }
  else if rate < 0.98 { "routing_partial" }
  else { "routing_contract_all" }
}
value_fn!(skill_routing_value, "skill_routing_policy",
  "SELECT agent, skills, contracted,verdict \
   FROM skill_routing_contracts ORDER BY created_at_ms DESC LIMIT 40",
  "路由契约", "路由契约未启用");
fn skill_routing_manage(s: &Store, action: &str, agent: &str, skills: &str, contracted: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(skills, 0).max(0);
      let b = pi(contracted, 0).max(0);
      let verdict = skill_routing_verdict(a, b);
      s.conn.execute(
        "INSERT INTO skill_routing_contracts VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("路由契约 {} → {}", agent,
          match verdict {
            "routing_ambiguous" => "⛔ 路由含糊",
            "routing_partial" => "⚠️ 契约不全",
            "routing_contract_all" => "✅ 全契约",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM skill_routing_contracts")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("routing_contract_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("路由契约扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_skill_routing_contract_get, agentos_skill_routing_contract_set, "skill_routing_policy", skill_routing_value);

#[tauri::command]
pub fn agentos_skill_routing_contract_manage(app: AppHandle, action: String,
  agent: String, skills: String, contracted: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = skill_routing_manage(s, &action, &agent, &skills, &contracted)?;
    skill_routing_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn skill_negative_round76() {
    assert_eq!(skill_negative_verdict(20, 14), "skill_no_negative");
    assert_eq!(skill_negative_verdict(20, 20), "skill_negative_all");
    let s = Store::open_memory().unwrap();
    let r = skill_negative_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "skill_no_negative");
    let scan = skill_negative_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn skill_trigger_round76() {
    assert_eq!(skill_trigger_verdict(20, 14), "trigger_unmonitored");
    assert_eq!(skill_trigger_verdict(20, 20), "trigger_monitored_all");
    let s = Store::open_memory().unwrap();
    let r = skill_trigger_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "trigger_unmonitored");
    let scan = skill_trigger_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn skill_threefile_round76() {
    assert_eq!(skill_threefile_verdict(20, 14), "files_mixed");
    assert_eq!(skill_threefile_verdict(20, 20), "three_file_all");
    let s = Store::open_memory().unwrap();
    let r = skill_threefile_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "files_mixed");
    let scan = skill_threefile_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn skill_altitude_round76() {
    assert_eq!(skill_altitude_verdict(20, 14), "altitude_wrong");
    assert_eq!(skill_altitude_verdict(20, 20), "altitude_ok_all");
    let s = Store::open_memory().unwrap();
    let r = skill_altitude_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "altitude_wrong");
    let scan = skill_altitude_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn skill_progressive_round76() {
    assert_eq!(skill_progressive_verdict(20, 14), "bulk_disclosed");
    assert_eq!(skill_progressive_verdict(20, 20), "progressive_all");
    let s = Store::open_memory().unwrap();
    let r = skill_progressive_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bulk_disclosed");
    let scan = skill_progressive_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn skill_evalacc_round76() {
    assert_eq!(skill_evalacc_verdict(20, 14), "skill_unevaluated");
    assert_eq!(skill_evalacc_verdict(20, 20), "skill_evaluated_all");
    let s = Store::open_memory().unwrap();
    let r = skill_evalacc_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "skill_unevaluated");
    let scan = skill_evalacc_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn skill_concise_round76() {
    assert_eq!(skill_concise_verdict(20, 14), "convention_bloated");
    assert_eq!(skill_concise_verdict(20, 20), "convention_concise_all");
    let s = Store::open_memory().unwrap();
    let r = skill_concise_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "convention_bloated");
    let scan = skill_concise_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn skill_recipe_round76() {
    assert_eq!(skill_recipe_verdict(20, 14), "recipe_preloaded");
    assert_eq!(skill_recipe_verdict(20, 20), "recipe_ondemand_all");
    let s = Store::open_memory().unwrap();
    let r = skill_recipe_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "recipe_preloaded");
    let scan = skill_recipe_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn skill_dreaming_round76() {
    assert_eq!(skill_dreaming_verdict(20, 14), "experience_lost");
    assert_eq!(skill_dreaming_verdict(20, 20), "experience_consolidated_all");
    let s = Store::open_memory().unwrap();
    let r = skill_dreaming_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "experience_lost");
    let scan = skill_dreaming_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn skill_routing_round76() {
    assert_eq!(skill_routing_verdict(20, 14), "routing_ambiguous");
    assert_eq!(skill_routing_verdict(20, 20), "routing_contract_all");
    let s = Store::open_memory().unwrap();
    let r = skill_routing_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "routing_ambiguous");
    let scan = skill_routing_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
