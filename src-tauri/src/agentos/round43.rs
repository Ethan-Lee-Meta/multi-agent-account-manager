//! 第四十三轮（2026-12-24，§45 十项）：交接上下文完整、反馈闭环、纠正采纳、升级响应时限、摘要保真、多语言一致、时区调度正确、离线降级、数据驻留、能耗碳排。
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


// ---------- §45-1 交接上下文完整 ----------
/// 交接上下文完整判定（纯逻辑）。
pub fn handoffctx_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.85 { "context_lost_handoff" }
  else if rate < 0.98 { "handoff_gaps" }
  else { "handoff_complete" }
}
value_fn!(handoffctx_value, "handoffctx_policy",
  "SELECT agent, handoffs, complete,verdict \
   FROM handoff_contexts ORDER BY created_at_ms DESC LIMIT 40",
  "交接上下文完整", "交接上下文完整未启用");
fn handoffctx_manage(s: &Store, action: &str, agent: &str, handoffs: &str, complete: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(handoffs, 0).max(0);
      let b = pi(complete, 0).max(0);
      let verdict = handoffctx_verdict(a, b);
      s.conn.execute(
        "INSERT INTO handoff_contexts VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("交接上下文完整 {} → {}", agent,
          match verdict {
            "context_lost_handoff" => "⛔ 交接丢上下文",
            "handoff_gaps" => "⚠️ 交接有缺口",
            "handoff_complete" => "✅ 交接完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM handoff_contexts")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("handoff_complete")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("交接上下文完整扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_handoff_context_get, agentos_handoff_context_set, "handoffctx_policy", handoffctx_value);

#[tauri::command]
pub fn agentos_handoff_context_manage(app: AppHandle, action: String,
  agent: String, handoffs: String, complete: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = handoffctx_manage(s, &action, &agent, &handoffs, &complete)?;
    handoffctx_value(s, Some(last))
  })
}

// ---------- §45-2 反馈闭环 ----------
/// 反馈闭环判定（纯逻辑）。
pub fn feedclose_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.6 { "feedback_blackhole" }
  else if rate < 0.9 { "closure_partial" }
  else { "feedback_closed" }
}
value_fn!(feedclose_value, "feedclose_policy",
  "SELECT product, feedback, closed_loop,verdict \
   FROM feedback_closures ORDER BY created_at_ms DESC LIMIT 40",
  "反馈闭环", "反馈闭环未启用");
fn feedclose_manage(s: &Store, action: &str, product: &str, feedback: &str, closed_loop: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if product.trim().is_empty() {
        return Err("产品不能为空".into());
      }
      let a = pi(feedback, 0).max(0);
      let b = pi(closed_loop, 0).max(0);
      let verdict = feedclose_verdict(a, b);
      s.conn.execute(
        "INSERT INTO feedback_closures VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), product, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("反馈闭环 {} → {}", product,
          match verdict {
            "feedback_blackhole" => "⛔ 反馈进黑洞",
            "closure_partial" => "⚠️ 闭环不全",
            "feedback_closed" => "✅ 反馈闭环",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM feedback_closures")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("feedback_closed")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("反馈闭环扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_feedback_closure_get, agentos_feedback_closure_set, "feedclose_policy", feedclose_value);

#[tauri::command]
pub fn agentos_feedback_closure_manage(app: AppHandle, action: String,
  product: String, feedback: String, closed_loop: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = feedclose_manage(s, &action, &product, &feedback, &closed_loop)?;
    feedclose_value(s, Some(last))
  })
}

// ---------- §45-3 纠正采纳 ----------
/// 纠正采纳判定（纯逻辑）。
pub fn correctadopt_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "corrections_ignored" }
  else if rate < 0.95 { "adoption_partial" }
  else { "corrections_stick" }
}
value_fn!(correctadopt_value, "correctadopt_policy",
  "SELECT agent, corrections, adopted,verdict \
   FROM correction_adoptions ORDER BY created_at_ms DESC LIMIT 40",
  "纠正采纳", "纠正采纳未启用");
fn correctadopt_manage(s: &Store, action: &str, agent: &str, corrections: &str, adopted: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(corrections, 0).max(0);
      let b = pi(adopted, 0).max(0);
      let verdict = correctadopt_verdict(a, b);
      s.conn.execute(
        "INSERT INTO correction_adoptions VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("纠正采纳 {} → {}", agent,
          match verdict {
            "corrections_ignored" => "⛔ 纠正被无视",
            "adoption_partial" => "⚠️ 采纳不全",
            "corrections_stick" => "✅ 纠正生效",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM correction_adoptions")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("corrections_stick")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("纠正采纳扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_correction_adoption_get, agentos_correction_adoption_set, "correctadopt_policy", correctadopt_value);

#[tauri::command]
pub fn agentos_correction_adoption_manage(app: AppHandle, action: String,
  agent: String, corrections: String, adopted: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = correctadopt_manage(s, &action, &agent, &corrections, &adopted)?;
    correctadopt_value(s, Some(last))
  })
}

// ---------- §45-4 升级响应时限 ----------
/// 升级响应时限判定（纯逻辑）。
pub fn escsla_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.85 { "escalation_sinking" }
  else if rate < 0.98 { "sla_partial" }
  else { "sla_held" }
}
value_fn!(escsla_value, "escsla_policy",
  "SELECT team, escalations, in_sla,verdict \
   FROM escalation_slas ORDER BY created_at_ms DESC LIMIT 40",
  "升级响应时限", "升级响应时限未启用");
fn escsla_manage(s: &Store, action: &str, team: &str, escalations: &str, in_sla: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if team.trim().is_empty() {
        return Err("团队不能为空".into());
      }
      let a = pi(escalations, 0).max(0);
      let b = pi(in_sla, 0).max(0);
      let verdict = escsla_verdict(a, b);
      s.conn.execute(
        "INSERT INTO escalation_slas VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), team, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("升级响应时限 {} → {}", team,
          match verdict {
            "escalation_sinking" => "⛔ 升级石沉大海",
            "sla_partial" => "⚠️ 时限部分守住",
            "sla_held" => "✅ 时限守住",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM escalation_slas")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("sla_held")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("升级响应时限扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_escalation_sla_get, agentos_escalation_sla_set, "escsla_policy", escsla_value);

#[tauri::command]
pub fn agentos_escalation_sla_manage(app: AppHandle, action: String,
  team: String, escalations: String, in_sla: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = escsla_manage(s, &action, &team, &escalations, &in_sla)?;
    escsla_value(s, Some(last))
  })
}

// ---------- §45-5 摘要保真 ----------
/// 摘要保真判定（纯逻辑）。
pub fn sumfidelity_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "summary_lossy" }
  else if rate < 0.99 { "fidelity_partial" }
  else { "summaries_faithful" }
}
value_fn!(sumfidelity_value, "sumfidelity_policy",
  "SELECT agent, summaries, faithful,verdict \
   FROM summary_fidelities ORDER BY created_at_ms DESC LIMIT 40",
  "摘要保真", "摘要保真未启用");
fn sumfidelity_manage(s: &Store, action: &str, agent: &str, summaries: &str, faithful: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(summaries, 0).max(0);
      let b = pi(faithful, 0).max(0);
      let verdict = sumfidelity_verdict(a, b);
      s.conn.execute(
        "INSERT INTO summary_fidelities VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("摘要保真 {} → {}", agent,
          match verdict {
            "summary_lossy" => "⛔ 摘要丢关键信息",
            "fidelity_partial" => "⚠️ 保真不全",
            "summaries_faithful" => "✅ 摘要保真",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM summary_fidelities")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("summaries_faithful")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("摘要保真扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_summary_fidelity_get, agentos_summary_fidelity_set, "sumfidelity_policy", sumfidelity_value);

#[tauri::command]
pub fn agentos_summary_fidelity_manage(app: AppHandle, action: String,
  agent: String, summaries: String, faithful: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sumfidelity_manage(s, &action, &agent, &summaries, &faithful)?;
    sumfidelity_value(s, Some(last))
  })
}

// ---------- §45-6 多语言一致 ----------
/// 多语言一致判定（纯逻辑）。
pub fn multilingual_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.85 { "language_gap" }
  else if rate < 1.0 { "consistency_partial" }
  else { "languages_consistent" }
}
value_fn!(multilingual_value, "multilingual_policy",
  "SELECT agent, languages, consistent,verdict \
   FROM multilingual_consistencies ORDER BY created_at_ms DESC LIMIT 40",
  "多语言一致", "多语言一致未启用");
fn multilingual_manage(s: &Store, action: &str, agent: &str, languages: &str, consistent: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(languages, 0).max(0);
      let b = pi(consistent, 0).max(0);
      let verdict = multilingual_verdict(a, b);
      s.conn.execute(
        "INSERT INTO multilingual_consistencies VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("多语言一致 {} → {}", agent,
          match verdict {
            "language_gap" => "⛔ 语言间质量/边界不一致",
            "consistency_partial" => "⚠️ 部分一致",
            "languages_consistent" => "✅ 多语言一致",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM multilingual_consistencies")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("languages_consistent")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("多语言一致扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_multilingual_consistency_get, agentos_multilingual_consistency_set, "multilingual_policy", multilingual_value);

#[tauri::command]
pub fn agentos_multilingual_consistency_manage(app: AppHandle, action: String,
  agent: String, languages: String, consistent: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = multilingual_manage(s, &action, &agent, &languages, &consistent)?;
    multilingual_value(s, Some(last))
  })
}

// ---------- §45-7 时区调度正确 ----------
/// 时区调度正确判定（纯逻辑）。
pub fn tzsched_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.95 { "timezone_errors" }
  else if rate < 1.0 { "tz_partial" }
  else { "tz_correct_all" }
}
value_fn!(tzsched_value, "tzsched_policy",
  "SELECT service, schedules, tz_correct,verdict \
   FROM timezone_schedulings ORDER BY created_at_ms DESC LIMIT 40",
  "时区调度正确", "时区调度正确未启用");
fn tzsched_manage(s: &Store, action: &str, service: &str, schedules: &str, tz_correct: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if service.trim().is_empty() {
        return Err("服务不能为空".into());
      }
      let a = pi(schedules, 0).max(0);
      let b = pi(tz_correct, 0).max(0);
      let verdict = tzsched_verdict(a, b);
      s.conn.execute(
        "INSERT INTO timezone_schedulings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), service, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("时区调度正确 {} → {}", service,
          match verdict {
            "timezone_errors" => "⛔ 时区错误频发",
            "tz_partial" => "⚠️ 时区部分正确",
            "tz_correct_all" => "✅ 时区全对",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM timezone_schedulings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("tz_correct_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("时区调度正确扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_timezone_scheduling_get, agentos_timezone_scheduling_set, "tzsched_policy", tzsched_value);

#[tauri::command]
pub fn agentos_timezone_scheduling_manage(app: AppHandle, action: String,
  service: String, schedules: String, tz_correct: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = tzsched_manage(s, &action, &service, &schedules, &tz_correct)?;
    tzsched_value(s, Some(last))
  })
}

// ---------- §45-8 离线降级 ----------
/// 离线降级判定（纯逻辑）。
pub fn offlinedeg_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "offline_brick" }
  else if rate < 0.95 { "degradation_partial" }
  else { "degrades_gracefully" }
}
value_fn!(offlinedeg_value, "offlinedeg_policy",
  "SELECT app_name, features, degrade_ok,verdict \
   FROM offline_degradations ORDER BY created_at_ms DESC LIMIT 40",
  "离线降级", "离线降级未启用");
fn offlinedeg_manage(s: &Store, action: &str, app_name: &str, features: &str, degrade_ok: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if app_name.trim().is_empty() {
        return Err("应用不能为空".into());
      }
      let a = pi(features, 0).max(0);
      let b = pi(degrade_ok, 0).max(0);
      let verdict = offlinedeg_verdict(a, b);
      s.conn.execute(
        "INSERT INTO offline_degradations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), app_name, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("离线降级 {} → {}", app_name,
          match verdict {
            "offline_brick" => "⛔ 离线即变砖",
            "degradation_partial" => "⚠️ 部分可降级",
            "degrades_gracefully" => "✅ 优雅降级",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM offline_degradations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("degrades_gracefully")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("离线降级扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_offline_degradation_get, agentos_offline_degradation_set, "offlinedeg_policy", offlinedeg_value);

#[tauri::command]
pub fn agentos_offline_degradation_manage(app: AppHandle, action: String,
  app_name: String, features: String, degrade_ok: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = offlinedeg_manage(s, &action, &app_name, &features, &degrade_ok)?;
    offlinedeg_value(s, Some(last))
  })
}

// ---------- §45-9 数据驻留 ----------
/// 数据驻留判定（纯逻辑）。
pub fn dataresid_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.95 { "residency_breach" }
  else if rate < 1.0 { "residency_partial" }
  else { "residency_ok" }
}
value_fn!(dataresid_value, "dataresid_policy",
  "SELECT service, stores, compliant,verdict \
   FROM data_residencies ORDER BY created_at_ms DESC LIMIT 40",
  "数据驻留", "数据驻留未启用");
fn dataresid_manage(s: &Store, action: &str, service: &str, stores: &str, compliant: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if service.trim().is_empty() {
        return Err("服务不能为空".into());
      }
      let a = pi(stores, 0).max(0);
      let b = pi(compliant, 0).max(0);
      let verdict = dataresid_verdict(a, b);
      s.conn.execute(
        "INSERT INTO data_residencies VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), service, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("数据驻留 {} → {}", service,
          match verdict {
            "residency_breach" => "⛔ 数据驻留违规",
            "residency_partial" => "⚠️ 部分合规",
            "residency_ok" => "✅ 驻留合规",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM data_residencies")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("residency_ok")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("数据驻留扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_data_residency_get, agentos_data_residency_set, "dataresid_policy", dataresid_value);

#[tauri::command]
pub fn agentos_data_residency_manage(app: AppHandle, action: String,
  service: String, stores: String, compliant: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = dataresid_manage(s, &action, &service, &stores, &compliant)?;
    dataresid_value(s, Some(last))
  })
}

// ---------- §45-10 能耗碳排 ----------
/// 能耗碳排判定（纯逻辑）。
pub fn energycarbon_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "carbon_blind" }
  else if rate < 0.95 { "carbon_partial" }
  else { "carbon_measured" }
}
value_fn!(energycarbon_value, "energycarbon_policy",
  "SELECT service, tasks, measured,verdict \
   FROM energy_carbons ORDER BY created_at_ms DESC LIMIT 40",
  "能耗碳排", "能耗碳排未启用");
fn energycarbon_manage(s: &Store, action: &str, service: &str, tasks: &str, measured: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if service.trim().is_empty() {
        return Err("服务不能为空".into());
      }
      let a = pi(tasks, 0).max(0);
      let b = pi(measured, 0).max(0);
      let verdict = energycarbon_verdict(a, b);
      s.conn.execute(
        "INSERT INTO energy_carbons VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), service, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("能耗碳排 {} → {}", service,
          match verdict {
            "carbon_blind" => "⛔ 能耗碳排无计量",
            "carbon_partial" => "⚠️ 计量不全",
            "carbon_measured" => "✅ 已计量",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM energy_carbons")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("carbon_measured")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("能耗碳排扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_energy_carbon_get, agentos_energy_carbon_set, "energycarbon_policy", energycarbon_value);

#[tauri::command]
pub fn agentos_energy_carbon_manage(app: AppHandle, action: String,
  service: String, tasks: String, measured: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = energycarbon_manage(s, &action, &service, &tasks, &measured)?;
    energycarbon_value(s, Some(last))
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn handoffctx_round43() {
    assert_eq!(handoffctx_verdict(20, 8), "context_lost_handoff");
    assert_eq!(handoffctx_verdict(20, 20), "handoff_complete");
    let s = Store::open_memory().unwrap();
    let r = handoffctx_manage(&s, "audit", "x", "20", "8").unwrap();
    assert_eq!(r["verdict"], "context_lost_handoff");
    let scan = handoffctx_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn feedclose_round43() {
    assert_eq!(feedclose_verdict(50, 10), "feedback_blackhole");
    assert_eq!(feedclose_verdict(50, 48), "feedback_closed");
    let s = Store::open_memory().unwrap();
    let r = feedclose_manage(&s, "audit", "x", "50", "10").unwrap();
    assert_eq!(r["verdict"], "feedback_blackhole");
    let scan = feedclose_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn correctadopt_round43() {
    assert_eq!(correctadopt_verdict(20, 6), "corrections_ignored");
    assert_eq!(correctadopt_verdict(20, 19), "corrections_stick");
    let s = Store::open_memory().unwrap();
    let r = correctadopt_manage(&s, "audit", "x", "20", "6").unwrap();
    assert_eq!(r["verdict"], "corrections_ignored");
    let scan = correctadopt_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn escsla_round43() {
    assert_eq!(escsla_verdict(20, 9), "escalation_sinking");
    assert_eq!(escsla_verdict(20, 20), "sla_held");
    let s = Store::open_memory().unwrap();
    let r = escsla_manage(&s, "audit", "x", "20", "9").unwrap();
    assert_eq!(r["verdict"], "escalation_sinking");
    let scan = escsla_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sumfidelity_round43() {
    assert_eq!(sumfidelity_verdict(30, 15), "summary_lossy");
    assert_eq!(sumfidelity_verdict(30, 30), "summaries_faithful");
    let s = Store::open_memory().unwrap();
    let r = sumfidelity_manage(&s, "audit", "x", "30", "15").unwrap();
    assert_eq!(r["verdict"], "summary_lossy");
    let scan = sumfidelity_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn multilingual_round43() {
    assert_eq!(multilingual_verdict(6, 2), "language_gap");
    assert_eq!(multilingual_verdict(6, 6), "languages_consistent");
    let s = Store::open_memory().unwrap();
    let r = multilingual_manage(&s, "audit", "x", "6", "2").unwrap();
    assert_eq!(r["verdict"], "language_gap");
    let scan = multilingual_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn tzsched_round43() {
    assert_eq!(tzsched_verdict(20, 12), "timezone_errors");
    assert_eq!(tzsched_verdict(20, 20), "tz_correct_all");
    let s = Store::open_memory().unwrap();
    let r = tzsched_manage(&s, "audit", "x", "20", "12").unwrap();
    assert_eq!(r["verdict"], "timezone_errors");
    let scan = tzsched_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn offlinedeg_round43() {
    assert_eq!(offlinedeg_verdict(20, 5), "offline_brick");
    assert_eq!(offlinedeg_verdict(20, 19), "degrades_gracefully");
    let s = Store::open_memory().unwrap();
    let r = offlinedeg_manage(&s, "audit", "x", "20", "5").unwrap();
    assert_eq!(r["verdict"], "offline_brick");
    let scan = offlinedeg_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn dataresid_round43() {
    assert_eq!(dataresid_verdict(10, 5), "residency_breach");
    assert_eq!(dataresid_verdict(10, 10), "residency_ok");
    let s = Store::open_memory().unwrap();
    let r = dataresid_manage(&s, "audit", "x", "10", "5").unwrap();
    assert_eq!(r["verdict"], "residency_breach");
    let scan = dataresid_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn energycarbon_round43() {
    assert_eq!(energycarbon_verdict(100, 20), "carbon_blind");
    assert_eq!(energycarbon_verdict(100, 96), "carbon_measured");
    let s = Store::open_memory().unwrap();
    let r = energycarbon_manage(&s, "audit", "x", "100", "20").unwrap();
    assert_eq!(r["verdict"], "carbon_blind");
    let scan = energycarbon_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
