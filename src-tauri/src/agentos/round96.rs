//! 第96轮（2026-12-24，§98 十项）：成败差异蒸馏、失败教训提炼、分层技能库、经验成败标注、程序锚定、技能格式标准化、检索精度规模、边界故障权衡、递归技能进化、教师模型依赖。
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


// ---------- §98-1 成败差异蒸馏 ----------
/// 成败差异蒸馏判定（纯逻辑）。
pub fn sd_differential_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sd_differential_value, "sd_differential_policy",
  "SELECT agent, trajectories, distilled,verdict \
   FROM sd_differential_distillations ORDER BY created_at_ms DESC LIMIT 40",
  "成败差异蒸馏", "成败差异蒸馏未启用");
fn sd_differential_manage(s: &Store, action: &str, agent: &str, trajectories: &str, distilled: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(trajectories, 0).max(0);
      let b = pi(distilled, 0).max(0);
      let verdict = sd_differential_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sd_differential_distillations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("成败差异蒸馏 {} → {}", agent,
          match verdict {
            "bad" => "原始轨迹噪声入库",
            "mid" => "蒸馏覆盖不全",
            "good" => "差异蒸馏完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sd_differential_distillations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("成败差异蒸馏扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sd_differential_distillation_get, agentos_sd_differential_distillation_set, "sd_differential_policy", sd_differential_value);

#[tauri::command]
pub fn agentos_sd_differential_distillation_manage(app: AppHandle, action: String,
  agent: String, trajectories: String, distilled: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sd_differential_manage(s, &action, &agent, &trajectories, &distilled)?;
    sd_differential_value(s, Some(last))
  })
}


// ---------- §98-2 失败教训提炼 ----------
/// 失败教训提炼判定（纯逻辑）。
pub fn sd_failurelesson_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sd_failurelesson_value, "sd_failurelesson_policy",
  "SELECT agent, failures, lesson,verdict \
   FROM sd_failure_lessons ORDER BY created_at_ms DESC LIMIT 40",
  "失败教训提炼", "失败教训提炼未启用");
fn sd_failurelesson_manage(s: &Store, action: &str, agent: &str, failures: &str, lesson: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(failures, 0).max(0);
      let b = pi(lesson, 0).max(0);
      let verdict = sd_failurelesson_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sd_failure_lessons VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("失败教训提炼 {} → {}", agent,
          match verdict {
            "bad" => "失败轨迹直接丢弃",
            "mid" => "教训覆盖不全",
            "good" => "失败教训完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sd_failure_lessons")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("失败教训提炼扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sd_failure_lesson_get, agentos_sd_failure_lesson_set, "sd_failurelesson_policy", sd_failurelesson_value);

#[tauri::command]
pub fn agentos_sd_failure_lesson_manage(app: AppHandle, action: String,
  agent: String, failures: String, lesson: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sd_failurelesson_manage(s, &action, &agent, &failures, &lesson)?;
    sd_failurelesson_value(s, Some(last))
  })
}


// ---------- §98-3 分层技能库 ----------
/// 分层技能库判定（纯逻辑）。
pub fn sd_hierarchy_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sd_hierarchy_value, "sd_hierarchy_policy",
  "SELECT agent, skills, layered,verdict \
   FROM sd_hierarchical_skillbanks ORDER BY created_at_ms DESC LIMIT 40",
  "分层技能库", "分层技能库未启用");
fn sd_hierarchy_manage(s: &Store, action: &str, agent: &str, skills: &str, layered: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(skills, 0).max(0);
      let b = pi(layered, 0).max(0);
      let verdict = sd_hierarchy_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sd_hierarchical_skillbanks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("分层技能库 {} → {}", agent,
          match verdict {
            "bad" => "技能平铺难检索",
            "mid" => "分层覆盖不全",
            "good" => "分层技能库完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sd_hierarchical_skillbanks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("分层技能库扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sd_hierarchical_skillbank_get, agentos_sd_hierarchical_skillbank_set, "sd_hierarchy_policy", sd_hierarchy_value);

#[tauri::command]
pub fn agentos_sd_hierarchical_skillbank_manage(app: AppHandle, action: String,
  agent: String, skills: String, layered: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sd_hierarchy_manage(s, &action, &agent, &skills, &layered)?;
    sd_hierarchy_value(s, Some(last))
  })
}


// ---------- §98-4 经验成败标注 ----------
/// 经验成败标注判定（纯逻辑）。
pub fn sd_label_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sd_label_value, "sd_label_policy",
  "SELECT agent, episodes, labeled,verdict \
   FROM sd_experience_labelings ORDER BY created_at_ms DESC LIMIT 40",
  "经验成败标注", "经验成败标注未启用");
fn sd_label_manage(s: &Store, action: &str, agent: &str, episodes: &str, labeled: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(episodes, 0).max(0);
      let b = pi(labeled, 0).max(0);
      let verdict = sd_label_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sd_experience_labelings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("经验成败标注 {} → {}", agent,
          match verdict {
            "bad" => "无标注经验有毒",
            "mid" => "标注覆盖不全",
            "good" => "经验标注完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sd_experience_labelings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("经验成败标注扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sd_experience_labeling_get, agentos_sd_experience_labeling_set, "sd_label_policy", sd_label_value);

#[tauri::command]
pub fn agentos_sd_experience_labeling_manage(app: AppHandle, action: String,
  agent: String, episodes: String, labeled: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sd_label_manage(s, &action, &agent, &episodes, &labeled)?;
    sd_label_value(s, Some(last))
  })
}


// ---------- §98-5 程序锚定 ----------
/// 程序锚定判定（纯逻辑）。
pub fn sd_anchor_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sd_anchor_value, "sd_anchor_policy",
  "SELECT agent, runs, anchored,verdict \
   FROM sd_procedural_anchorings ORDER BY created_at_ms DESC LIMIT 40",
  "程序锚定", "程序锚定未启用");
fn sd_anchor_manage(s: &Store, action: &str, agent: &str, runs: &str, anchored: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(runs, 0).max(0);
      let b = pi(anchored, 0).max(0);
      let verdict = sd_anchor_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sd_procedural_anchorings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("程序锚定 {} → {}", agent,
          match verdict {
            "bad" => "技能当百科塞事实",
            "mid" => "锚定覆盖不全",
            "good" => "程序锚定完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sd_procedural_anchorings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("程序锚定扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sd_procedural_anchoring_get, agentos_sd_procedural_anchoring_set, "sd_anchor_policy", sd_anchor_value);

#[tauri::command]
pub fn agentos_sd_procedural_anchoring_manage(app: AppHandle, action: String,
  agent: String, runs: String, anchored: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sd_anchor_manage(s, &action, &agent, &runs, &anchored)?;
    sd_anchor_value(s, Some(last))
  })
}


// ---------- §98-6 技能格式标准化 ----------
/// 技能格式标准化判定（纯逻辑）。
pub fn sd_format_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sd_format_value, "sd_format_policy",
  "SELECT agent, skills, standardized,verdict \
   FROM sd_skill_format_standards ORDER BY created_at_ms DESC LIMIT 40",
  "技能格式标准化", "技能格式标准化未启用");
fn sd_format_manage(s: &Store, action: &str, agent: &str, skills: &str, standardized: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(skills, 0).max(0);
      let b = pi(standardized, 0).max(0);
      let verdict = sd_format_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sd_skill_format_standards VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("技能格式标准化 {} → {}", agent,
          match verdict {
            "bad" => "原始日志直接注入",
            "mid" => "标准化不全",
            "good" => "技能格式完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sd_skill_format_standards")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("技能格式标准化扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sd_skill_format_standard_get, agentos_sd_skill_format_standard_set, "sd_format_policy", sd_format_value);

#[tauri::command]
pub fn agentos_sd_skill_format_standard_manage(app: AppHandle, action: String,
  agent: String, skills: String, standardized: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sd_format_manage(s, &action, &agent, &skills, &standardized)?;
    sd_format_value(s, Some(last))
  })
}


// ---------- §98-7 检索精度规模 ----------
/// 检索精度规模判定（纯逻辑）。
pub fn sd_retrievalscale_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sd_retrievalscale_value, "sd_retrievalscale_policy",
  "SELECT agent, queries, precise,verdict \
   FROM sd_retrieval_precision_scales ORDER BY created_at_ms DESC LIMIT 40",
  "检索精度规模", "检索精度规模未启用");
fn sd_retrievalscale_manage(s: &Store, action: &str, agent: &str, queries: &str, precise: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(queries, 0).max(0);
      let b = pi(precise, 0).max(0);
      let verdict = sd_retrievalscale_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sd_retrieval_precision_scales VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("检索精度规模 {} → {}", agent,
          match verdict {
            "bad" => "技能越多检索越糊",
            "mid" => "精度监控不全",
            "good" => "检索精度完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sd_retrieval_precision_scales")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("检索精度规模扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sd_retrieval_precision_scale_get, agentos_sd_retrieval_precision_scale_set, "sd_retrievalscale_policy", sd_retrievalscale_value);

#[tauri::command]
pub fn agentos_sd_retrieval_precision_scale_manage(app: AppHandle, action: String,
  agent: String, queries: String, precise: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sd_retrievalscale_manage(s, &action, &agent, &queries, &precise)?;
    sd_retrievalscale_value(s, Some(last))
  })
}


// ---------- §98-8 边界故障权衡 ----------
/// 边界故障权衡判定（纯逻辑）。
pub fn sd_boundaryfault_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sd_boundaryfault_value, "sd_boundaryfault_policy",
  "SELECT agent, runs, controlled,verdict \
   FROM sd_boundary_fault_tradeoffs ORDER BY created_at_ms DESC LIMIT 40",
  "边界故障权衡", "边界故障权衡未启用");
fn sd_boundaryfault_manage(s: &Store, action: &str, agent: &str, runs: &str, controlled: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(runs, 0).max(0);
      let b = pi(controlled, 0).max(0);
      let verdict = sd_boundaryfault_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sd_boundary_fault_tradeoffs VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("边界故障权衡 {} → {}", agent,
          match verdict {
            "bad" => "消基础设施故障增边界故障",
            "mid" => "权衡覆盖不全",
            "good" => "边界权衡完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sd_boundary_fault_tradeoffs")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("边界故障权衡扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sd_boundary_fault_tradeoff_get, agentos_sd_boundary_fault_tradeoff_set, "sd_boundaryfault_policy", sd_boundaryfault_value);

#[tauri::command]
pub fn agentos_sd_boundary_fault_tradeoff_manage(app: AppHandle, action: String,
  agent: String, runs: String, controlled: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sd_boundaryfault_manage(s, &action, &agent, &runs, &controlled)?;
    sd_boundaryfault_value(s, Some(last))
  })
}


// ---------- §98-9 递归技能进化 ----------
/// 递归技能进化判定（纯逻辑）。
pub fn sd_recursive_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sd_recursive_value, "sd_recursive_policy",
  "SELECT agent, iterations, evolved,verdict \
   FROM sd_recursive_evolutions ORDER BY created_at_ms DESC LIMIT 40",
  "递归技能进化", "递归技能进化未启用");
fn sd_recursive_manage(s: &Store, action: &str, agent: &str, iterations: &str, evolved: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(iterations, 0).max(0);
      let b = pi(evolved, 0).max(0);
      let verdict = sd_recursive_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sd_recursive_evolutions VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("递归技能进化 {} → {}", agent,
          match verdict {
            "bad" => "技能库一次定型",
            "mid" => "进化覆盖不全",
            "good" => "递归进化完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sd_recursive_evolutions")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("递归技能进化扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sd_recursive_evolution_get, agentos_sd_recursive_evolution_set, "sd_recursive_policy", sd_recursive_value);

#[tauri::command]
pub fn agentos_sd_recursive_evolution_manage(app: AppHandle, action: String,
  agent: String, iterations: String, evolved: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sd_recursive_manage(s, &action, &agent, &iterations, &evolved)?;
    sd_recursive_value(s, Some(last))
  })
}


// ---------- §98-10 教师模型依赖 ----------
/// 教师模型依赖判定（纯逻辑）。
pub fn sd_teacherdep_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sd_teacherdep_value, "sd_teacherdep_policy",
  "SELECT agent, skills, controlled,verdict \
   FROM sd_teacher_dependencies ORDER BY created_at_ms DESC LIMIT 40",
  "教师模型依赖", "教师模型依赖未启用");
fn sd_teacherdep_manage(s: &Store, action: &str, agent: &str, skills: &str, controlled: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(skills, 0).max(0);
      let b = pi(controlled, 0).max(0);
      let verdict = sd_teacherdep_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sd_teacher_dependencies VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("教师模型依赖 {} → {}", agent,
          match verdict {
            "bad" => "强教师单点依赖",
            "mid" => "依赖评估不全",
            "good" => "教师依赖完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sd_teacher_dependencies")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("教师模型依赖扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sd_teacher_dependency_get, agentos_sd_teacher_dependency_set, "sd_teacherdep_policy", sd_teacherdep_value);

#[tauri::command]
pub fn agentos_sd_teacher_dependency_manage(app: AppHandle, action: String,
  agent: String, skills: String, controlled: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sd_teacherdep_manage(s, &action, &agent, &skills, &controlled)?;
    sd_teacherdep_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn sd_differential_round96() {
    assert_eq!(sd_differential_verdict(20, 14), "bad");
    assert_eq!(sd_differential_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sd_differential_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sd_differential_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sd_failurelesson_round96() {
    assert_eq!(sd_failurelesson_verdict(20, 14), "bad");
    assert_eq!(sd_failurelesson_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sd_failurelesson_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sd_failurelesson_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sd_hierarchy_round96() {
    assert_eq!(sd_hierarchy_verdict(20, 14), "bad");
    assert_eq!(sd_hierarchy_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sd_hierarchy_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sd_hierarchy_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sd_label_round96() {
    assert_eq!(sd_label_verdict(20, 14), "bad");
    assert_eq!(sd_label_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sd_label_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sd_label_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sd_anchor_round96() {
    assert_eq!(sd_anchor_verdict(20, 14), "bad");
    assert_eq!(sd_anchor_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sd_anchor_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sd_anchor_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sd_format_round96() {
    assert_eq!(sd_format_verdict(20, 14), "bad");
    assert_eq!(sd_format_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sd_format_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sd_format_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sd_retrievalscale_round96() {
    assert_eq!(sd_retrievalscale_verdict(20, 14), "bad");
    assert_eq!(sd_retrievalscale_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sd_retrievalscale_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sd_retrievalscale_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sd_boundaryfault_round96() {
    assert_eq!(sd_boundaryfault_verdict(20, 14), "bad");
    assert_eq!(sd_boundaryfault_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sd_boundaryfault_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sd_boundaryfault_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sd_recursive_round96() {
    assert_eq!(sd_recursive_verdict(20, 14), "bad");
    assert_eq!(sd_recursive_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sd_recursive_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sd_recursive_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sd_teacherdep_round96() {
    assert_eq!(sd_teacherdep_verdict(20, 14), "bad");
    assert_eq!(sd_teacherdep_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sd_teacherdep_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sd_teacherdep_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
