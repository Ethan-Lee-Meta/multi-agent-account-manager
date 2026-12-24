//! 第82轮（2026-12-24，§84 十项）：工具选择准确、任务完成率、递归循环检测、成本漂移、幻觉率、成功码藏失败、空工具结果、标注队列、事故闭环、决策图。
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


// ---------- §84-1 工具选择准确 ----------
/// 工具选择准确判定（纯逻辑）。
pub fn obs_toolsel_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "tool_selection_wrong" }
  else if rate < 0.98 { "toolsel_partial" }
  else { "tool_selection_right_all" }
}
value_fn!(obs_toolsel_value, "obs_toolsel_policy",
  "SELECT agent, calls, correct,verdict \
   FROM obs_tool_selection_accuracies ORDER BY created_at_ms DESC LIMIT 40",
  "工具选择准确", "工具选择准确未启用");
fn obs_toolsel_manage(s: &Store, action: &str, agent: &str, calls: &str, correct: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(calls, 0).max(0);
      let b = pi(correct, 0).max(0);
      let verdict = obs_toolsel_verdict(a, b);
      s.conn.execute(
        "INSERT INTO obs_tool_selection_accuracies VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("工具选择准确 {} → {}", agent,
          match verdict {
            "tool_selection_wrong" => "⛔ 工具选错",
            "toolsel_partial" => "⚠️ 选对不全",
            "tool_selection_right_all" => "✅ 全选对",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM obs_tool_selection_accuracies")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("tool_selection_right_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("工具选择准确扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_obs_tool_selection_accuracy_get, agentos_obs_tool_selection_accuracy_set, "obs_toolsel_policy", obs_toolsel_value);

#[tauri::command]
pub fn agentos_obs_tool_selection_accuracy_manage(app: AppHandle, action: String,
  agent: String, calls: String, correct: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = obs_toolsel_manage(s, &action, &agent, &calls, &correct)?;
    obs_toolsel_value(s, Some(last))
  })
}


// ---------- §84-2 任务完成率 ----------
/// 任务完成率判定（纯逻辑）。
pub fn obs_completion_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "silent_incomplete" }
  else if rate < 0.98 { "completion_partial" }
  else { "task_completed_all" }
}
value_fn!(obs_completion_value, "obs_completion_policy",
  "SELECT agent, tasks, completed,verdict \
   FROM obs_task_completions ORDER BY created_at_ms DESC LIMIT 40",
  "任务完成率", "任务完成率未启用");
fn obs_completion_manage(s: &Store, action: &str, agent: &str, tasks: &str, completed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tasks, 0).max(0);
      let b = pi(completed, 0).max(0);
      let verdict = obs_completion_verdict(a, b);
      s.conn.execute(
        "INSERT INTO obs_task_completions VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("任务完成率 {} → {}", agent,
          match verdict {
            "silent_incomplete" => "⛔ 静默未完成",
            "completion_partial" => "⚠️ 完成不全",
            "task_completed_all" => "✅ 全完成",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM obs_task_completions")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("task_completed_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("任务完成率扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_obs_task_completion_get, agentos_obs_task_completion_set, "obs_completion_policy", obs_completion_value);

#[tauri::command]
pub fn agentos_obs_task_completion_manage(app: AppHandle, action: String,
  agent: String, tasks: String, completed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = obs_completion_manage(s, &action, &agent, &tasks, &completed)?;
    obs_completion_value(s, Some(last))
  })
}


// ---------- §84-3 递归循环检测 ----------
/// 递归循环检测判定（纯逻辑）。
pub fn obs_loopdetect_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "loop_undetected" }
  else if rate < 0.98 { "loopdetect_partial" }
  else { "loop_detected_all" }
}
value_fn!(obs_loopdetect_value, "obs_loopdetect_policy",
  "SELECT agent, loops, detected,verdict \
   FROM obs_recursive_loops ORDER BY created_at_ms DESC LIMIT 40",
  "递归循环检测", "递归循环检测未启用");
fn obs_loopdetect_manage(s: &Store, action: &str, agent: &str, loops: &str, detected: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(loops, 0).max(0);
      let b = pi(detected, 0).max(0);
      let verdict = obs_loopdetect_verdict(a, b);
      s.conn.execute(
        "INSERT INTO obs_recursive_loops VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("递归循环检测 {} → {}", agent,
          match verdict {
            "loop_undetected" => "⛔ 循环未检",
            "loopdetect_partial" => "⚠️ 检测不全",
            "loop_detected_all" => "✅ 全检测",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM obs_recursive_loops")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("loop_detected_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("递归循环检测扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_obs_recursive_loop_get, agentos_obs_recursive_loop_set, "obs_loopdetect_policy", obs_loopdetect_value);

#[tauri::command]
pub fn agentos_obs_recursive_loop_manage(app: AppHandle, action: String,
  agent: String, loops: String, detected: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = obs_loopdetect_manage(s, &action, &agent, &loops, &detected)?;
    obs_loopdetect_value(s, Some(last))
  })
}


// ---------- §84-4 成本漂移 ----------
/// 成本漂移判定（纯逻辑）。
pub fn obs_costdrift_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "cost_drifted" }
  else if rate < 0.98 { "costdrift_partial" }
  else { "cost_stable_all" }
}
value_fn!(obs_costdrift_value, "obs_costdrift_policy",
  "SELECT agent, workflows, stable,verdict \
   FROM obs_cost_drifts ORDER BY created_at_ms DESC LIMIT 40",
  "成本漂移", "成本漂移未启用");
fn obs_costdrift_manage(s: &Store, action: &str, agent: &str, workflows: &str, stable: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(workflows, 0).max(0);
      let b = pi(stable, 0).max(0);
      let verdict = obs_costdrift_verdict(a, b);
      s.conn.execute(
        "INSERT INTO obs_cost_drifts VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("成本漂移 {} → {}", agent,
          match verdict {
            "cost_drifted" => "⛔ 成本漂移",
            "costdrift_partial" => "⚠️ 稳定不全",
            "cost_stable_all" => "✅ 成本稳",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM obs_cost_drifts")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("cost_stable_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("成本漂移扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_obs_cost_drift_get, agentos_obs_cost_drift_set, "obs_costdrift_policy", obs_costdrift_value);

#[tauri::command]
pub fn agentos_obs_cost_drift_manage(app: AppHandle, action: String,
  agent: String, workflows: String, stable: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = obs_costdrift_manage(s, &action, &agent, &workflows, &stable)?;
    obs_costdrift_value(s, Some(last))
  })
}


// ---------- §84-5 幻觉率 ----------
/// 幻觉率判定（纯逻辑）。
pub fn obs_hallucination_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "hallucination_high" }
  else if rate < 0.98 { "hallucination_partial" }
  else { "output_grounded_all" }
}
value_fn!(obs_hallucination_value, "obs_hallucination_policy",
  "SELECT agent, outputs, grounded,verdict \
   FROM obs_hallucination_rates ORDER BY created_at_ms DESC LIMIT 40",
  "幻觉率", "幻觉率未启用");
fn obs_hallucination_manage(s: &Store, action: &str, agent: &str, outputs: &str, grounded: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(outputs, 0).max(0);
      let b = pi(grounded, 0).max(0);
      let verdict = obs_hallucination_verdict(a, b);
      s.conn.execute(
        "INSERT INTO obs_hallucination_rates VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("幻觉率 {} → {}", agent,
          match verdict {
            "hallucination_high" => "⛔ 幻觉高",
            "hallucination_partial" => "⚠️ 有据不全",
            "output_grounded_all" => "✅ 全有据",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM obs_hallucination_rates")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("output_grounded_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("幻觉率扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_obs_hallucination_rate_get, agentos_obs_hallucination_rate_set, "obs_hallucination_policy", obs_hallucination_value);

#[tauri::command]
pub fn agentos_obs_hallucination_rate_manage(app: AppHandle, action: String,
  agent: String, outputs: String, grounded: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = obs_hallucination_manage(s, &action, &agent, &outputs, &grounded)?;
    obs_hallucination_value(s, Some(last))
  })
}


// ---------- §84-6 成功码藏失败 ----------
/// 成功码藏失败判定（纯逻辑）。
pub fn obs_http200_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "failure_behind_200" }
  else if rate < 0.98 { "http200_partial" }
  else { "call_verified_all" }
}
value_fn!(obs_http200_value, "obs_http200_policy",
  "SELECT agent, calls, verified,verdict \
   FROM obs_http200_failures ORDER BY created_at_ms DESC LIMIT 40",
  "成功码藏失败", "成功码藏失败未启用");
fn obs_http200_manage(s: &Store, action: &str, agent: &str, calls: &str, verified: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(calls, 0).max(0);
      let b = pi(verified, 0).max(0);
      let verdict = obs_http200_verdict(a, b);
      s.conn.execute(
        "INSERT INTO obs_http200_failures VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("成功码藏失败 {} → {}", agent,
          match verdict {
            "failure_behind_200" => "⛔ 成功码藏失败",
            "http200_partial" => "⚠️ 核验不全",
            "call_verified_all" => "✅ 全核验",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM obs_http200_failures")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("call_verified_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("成功码藏失败扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_obs_http200_failure_get, agentos_obs_http200_failure_set, "obs_http200_policy", obs_http200_value);

#[tauri::command]
pub fn agentos_obs_http200_failure_manage(app: AppHandle, action: String,
  agent: String, calls: String, verified: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = obs_http200_manage(s, &action, &agent, &calls, &verified)?;
    obs_http200_value(s, Some(last))
  })
}


// ---------- §84-7 空工具结果 ----------
/// 空工具结果判定（纯逻辑）。
pub fn obs_emptytool_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "empty_result_fabricated" }
  else if rate < 0.98 { "emptytool_partial" }
  else { "tool_result_valid_all" }
}
value_fn!(obs_emptytool_value, "obs_emptytool_policy",
  "SELECT agent, results, valid,verdict \
   FROM obs_empty_tool_results ORDER BY created_at_ms DESC LIMIT 40",
  "空工具结果", "空工具结果未启用");
fn obs_emptytool_manage(s: &Store, action: &str, agent: &str, results: &str, valid: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(results, 0).max(0);
      let b = pi(valid, 0).max(0);
      let verdict = obs_emptytool_verdict(a, b);
      s.conn.execute(
        "INSERT INTO obs_empty_tool_results VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("空工具结果 {} → {}", agent,
          match verdict {
            "empty_result_fabricated" => "⛔ 空结果编造",
            "emptytool_partial" => "⚠️ 有效不全",
            "tool_result_valid_all" => "✅ 全有效",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM obs_empty_tool_results")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("tool_result_valid_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("空工具结果扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_obs_empty_tool_result_get, agentos_obs_empty_tool_result_set, "obs_emptytool_policy", obs_emptytool_value);

#[tauri::command]
pub fn agentos_obs_empty_tool_result_manage(app: AppHandle, action: String,
  agent: String, results: String, valid: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = obs_emptytool_manage(s, &action, &agent, &results, &valid)?;
    obs_emptytool_value(s, Some(last))
  })
}


// ---------- §84-8 标注队列 ----------
/// 标注队列判定（纯逻辑）。
pub fn obs_annotation_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "annotation_missing" }
  else if rate < 0.98 { "annotation_partial" }
  else { "trace_annotated_all" }
}
value_fn!(obs_annotation_value, "obs_annotation_policy",
  "SELECT agent, traces, annotated,verdict \
   FROM obs_annotation_queues ORDER BY created_at_ms DESC LIMIT 40",
  "标注队列", "标注队列未启用");
fn obs_annotation_manage(s: &Store, action: &str, agent: &str, traces: &str, annotated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(traces, 0).max(0);
      let b = pi(annotated, 0).max(0);
      let verdict = obs_annotation_verdict(a, b);
      s.conn.execute(
        "INSERT INTO obs_annotation_queues VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("标注队列 {} → {}", agent,
          match verdict {
            "annotation_missing" => "⛔ 无标注",
            "annotation_partial" => "⚠️ 标注不全",
            "trace_annotated_all" => "✅ 全标注",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM obs_annotation_queues")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("trace_annotated_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("标注队列扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_obs_annotation_queue_get, agentos_obs_annotation_queue_set, "obs_annotation_policy", obs_annotation_value);

#[tauri::command]
pub fn agentos_obs_annotation_queue_manage(app: AppHandle, action: String,
  agent: String, traces: String, annotated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = obs_annotation_manage(s, &action, &agent, &traces, &annotated)?;
    obs_annotation_value(s, Some(last))
  })
}


// ---------- §84-9 事故闭环 ----------
/// 事故闭环判定（纯逻辑）。
pub fn obs_incident_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "incident_open_loop" }
  else if rate < 0.98 { "incident_partial" }
  else { "incident_closed_all" }
}
value_fn!(obs_incident_value, "obs_incident_policy",
  "SELECT agent, incidents, closed,verdict \
   FROM obs_incident_loops ORDER BY created_at_ms DESC LIMIT 40",
  "事故闭环", "事故闭环未启用");
fn obs_incident_manage(s: &Store, action: &str, agent: &str, incidents: &str, closed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(incidents, 0).max(0);
      let b = pi(closed, 0).max(0);
      let verdict = obs_incident_verdict(a, b);
      s.conn.execute(
        "INSERT INTO obs_incident_loops VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("事故闭环 {} → {}", agent,
          match verdict {
            "incident_open_loop" => "⛔ 事故未闭环",
            "incident_partial" => "⚠️ 闭环不全",
            "incident_closed_all" => "✅ 全闭环",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM obs_incident_loops")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("incident_closed_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("事故闭环扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_obs_incident_loop_get, agentos_obs_incident_loop_set, "obs_incident_policy", obs_incident_value);

#[tauri::command]
pub fn agentos_obs_incident_loop_manage(app: AppHandle, action: String,
  agent: String, incidents: String, closed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = obs_incident_manage(s, &action, &agent, &incidents, &closed)?;
    obs_incident_value(s, Some(last))
  })
}


// ---------- §84-10 决策图 ----------
/// 决策图判定（纯逻辑）。
pub fn obs_decisiongraph_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "decision_opaque" }
  else if rate < 0.98 { "graph_partial" }
  else { "decision_graphed_all" }
}
value_fn!(obs_decisiongraph_value, "obs_decisiongraph_policy",
  "SELECT agent, runs, graphed,verdict \
   FROM obs_decision_graphs ORDER BY created_at_ms DESC LIMIT 40",
  "决策图", "决策图未启用");
fn obs_decisiongraph_manage(s: &Store, action: &str, agent: &str, runs: &str, graphed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(runs, 0).max(0);
      let b = pi(graphed, 0).max(0);
      let verdict = obs_decisiongraph_verdict(a, b);
      s.conn.execute(
        "INSERT INTO obs_decision_graphs VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("决策图 {} → {}", agent,
          match verdict {
            "decision_opaque" => "⛔ 决策不透明",
            "graph_partial" => "⚠️ 成图不全",
            "decision_graphed_all" => "✅ 全成图",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM obs_decision_graphs")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("decision_graphed_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("决策图扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_obs_decision_graph_get, agentos_obs_decision_graph_set, "obs_decisiongraph_policy", obs_decisiongraph_value);

#[tauri::command]
pub fn agentos_obs_decision_graph_manage(app: AppHandle, action: String,
  agent: String, runs: String, graphed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = obs_decisiongraph_manage(s, &action, &agent, &runs, &graphed)?;
    obs_decisiongraph_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn obs_toolsel_round82() {
    assert_eq!(obs_toolsel_verdict(20, 14), "tool_selection_wrong");
    assert_eq!(obs_toolsel_verdict(20, 20), "tool_selection_right_all");
    let s = Store::open_memory().unwrap();
    let r = obs_toolsel_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "tool_selection_wrong");
    let scan = obs_toolsel_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn obs_completion_round82() {
    assert_eq!(obs_completion_verdict(20, 14), "silent_incomplete");
    assert_eq!(obs_completion_verdict(20, 20), "task_completed_all");
    let s = Store::open_memory().unwrap();
    let r = obs_completion_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "silent_incomplete");
    let scan = obs_completion_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn obs_loopdetect_round82() {
    assert_eq!(obs_loopdetect_verdict(20, 14), "loop_undetected");
    assert_eq!(obs_loopdetect_verdict(20, 20), "loop_detected_all");
    let s = Store::open_memory().unwrap();
    let r = obs_loopdetect_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "loop_undetected");
    let scan = obs_loopdetect_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn obs_costdrift_round82() {
    assert_eq!(obs_costdrift_verdict(20, 14), "cost_drifted");
    assert_eq!(obs_costdrift_verdict(20, 20), "cost_stable_all");
    let s = Store::open_memory().unwrap();
    let r = obs_costdrift_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "cost_drifted");
    let scan = obs_costdrift_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn obs_hallucination_round82() {
    assert_eq!(obs_hallucination_verdict(20, 14), "hallucination_high");
    assert_eq!(obs_hallucination_verdict(20, 20), "output_grounded_all");
    let s = Store::open_memory().unwrap();
    let r = obs_hallucination_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "hallucination_high");
    let scan = obs_hallucination_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn obs_http200_round82() {
    assert_eq!(obs_http200_verdict(20, 14), "failure_behind_200");
    assert_eq!(obs_http200_verdict(20, 20), "call_verified_all");
    let s = Store::open_memory().unwrap();
    let r = obs_http200_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "failure_behind_200");
    let scan = obs_http200_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn obs_emptytool_round82() {
    assert_eq!(obs_emptytool_verdict(20, 14), "empty_result_fabricated");
    assert_eq!(obs_emptytool_verdict(20, 20), "tool_result_valid_all");
    let s = Store::open_memory().unwrap();
    let r = obs_emptytool_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "empty_result_fabricated");
    let scan = obs_emptytool_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn obs_annotation_round82() {
    assert_eq!(obs_annotation_verdict(20, 14), "annotation_missing");
    assert_eq!(obs_annotation_verdict(20, 20), "trace_annotated_all");
    let s = Store::open_memory().unwrap();
    let r = obs_annotation_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "annotation_missing");
    let scan = obs_annotation_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn obs_incident_round82() {
    assert_eq!(obs_incident_verdict(20, 14), "incident_open_loop");
    assert_eq!(obs_incident_verdict(20, 20), "incident_closed_all");
    let s = Store::open_memory().unwrap();
    let r = obs_incident_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "incident_open_loop");
    let scan = obs_incident_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn obs_decisiongraph_round82() {
    assert_eq!(obs_decisiongraph_verdict(20, 14), "decision_opaque");
    assert_eq!(obs_decisiongraph_verdict(20, 20), "decision_graphed_all");
    let s = Store::open_memory().unwrap();
    let r = obs_decisiongraph_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "decision_opaque");
    let scan = obs_decisiongraph_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
