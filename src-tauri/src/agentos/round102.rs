//! 第102轮（2026-12-24，§104 十项）：输入漂移监测、模型金丝雀巡检、检索漂移监测、提示版本溯源、轨迹可回放、采纳率追踪、护栏触发率、任务级成本、影子辅助上线、反馈转评测。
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


// ---------- §104-1 输入漂移监测 ----------
/// 输入漂移监测判定（纯逻辑）。
pub fn od_inputdrift_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(od_inputdrift_value, "od_inputdrift_policy",
  "SELECT agent, inputs, classified,verdict \
   FROM od_input_drift_watches ORDER BY created_at_ms DESC LIMIT 40",
  "输入漂移监测", "输入漂移监测未启用");
fn od_inputdrift_manage(s: &Store, action: &str, agent: &str, inputs: &str, classified: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(inputs, 0).max(0);
      let b = pi(classified, 0).max(0);
      let verdict = od_inputdrift_verdict(a, b);
      s.conn.execute(
        "INSERT INTO od_input_drift_watches VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("输入漂移监测 {} → {}", agent,
          match verdict {
            "bad" => "新问法无人察觉",
            "mid" => "识别覆盖不全",
            "good" => "输入漂移完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM od_input_drift_watches")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("输入漂移监测扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_od_input_drift_watch_get, agentos_od_input_drift_watch_set, "od_inputdrift_policy", od_inputdrift_value);

#[tauri::command]
pub fn agentos_od_input_drift_watch_manage(app: AppHandle, action: String,
  agent: String, inputs: String, classified: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = od_inputdrift_manage(s, &action, &agent, &inputs, &classified)?;
    od_inputdrift_value(s, Some(last))
  })
}


// ---------- §104-2 模型金丝雀巡检 ----------
/// 模型金丝雀巡检判定（纯逻辑）。
pub fn od_modelcanary_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(od_modelcanary_value, "od_modelcanary_policy",
  "SELECT agent, runs, completed,verdict \
   FROM od_model_canary_runs ORDER BY created_at_ms DESC LIMIT 40",
  "模型金丝雀巡检", "模型金丝雀巡检未启用");
fn od_modelcanary_manage(s: &Store, action: &str, agent: &str, runs: &str, completed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(runs, 0).max(0);
      let b = pi(completed, 0).max(0);
      let verdict = od_modelcanary_verdict(a, b);
      s.conn.execute(
        "INSERT INTO od_model_canary_runs VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("模型金丝雀巡检 {} → {}", agent,
          match verdict {
            "bad" => "供应商静默更新",
            "mid" => "巡检覆盖不全",
            "good" => "金丝雀完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM od_model_canary_runs")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("模型金丝雀巡检扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_od_model_canary_run_get, agentos_od_model_canary_run_set, "od_modelcanary_policy", od_modelcanary_value);

#[tauri::command]
pub fn agentos_od_model_canary_run_manage(app: AppHandle, action: String,
  agent: String, runs: String, completed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = od_modelcanary_manage(s, &action, &agent, &runs, &completed)?;
    od_modelcanary_value(s, Some(last))
  })
}


// ---------- §104-3 检索漂移监测 ----------
/// 检索漂移监测判定（纯逻辑）。
pub fn od_retrdrift_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(od_retrdrift_value, "od_retrdrift_policy",
  "SELECT agent, queries, tracked,verdict \
   FROM od_retrieval_drift_watches ORDER BY created_at_ms DESC LIMIT 40",
  "检索漂移监测", "检索漂移监测未启用");
fn od_retrdrift_manage(s: &Store, action: &str, agent: &str, queries: &str, tracked: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(queries, 0).max(0);
      let b = pi(tracked, 0).max(0);
      let verdict = od_retrdrift_verdict(a, b);
      s.conn.execute(
        "INSERT INTO od_retrieval_drift_watches VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("检索漂移监测 {} → {}", agent,
          match verdict {
            "bad" => "知识库变了不知",
            "mid" => "追踪覆盖不全",
            "good" => "检索漂移完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM od_retrieval_drift_watches")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("检索漂移监测扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_od_retrieval_drift_watch_get, agentos_od_retrieval_drift_watch_set, "od_retrdrift_policy", od_retrdrift_value);

#[tauri::command]
pub fn agentos_od_retrieval_drift_watch_manage(app: AppHandle, action: String,
  agent: String, queries: String, tracked: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = od_retrdrift_manage(s, &action, &agent, &queries, &tracked)?;
    od_retrdrift_value(s, Some(last))
  })
}


// ---------- §104-4 提示版本溯源 ----------
/// 提示版本溯源判定（纯逻辑）。
pub fn od_promptver_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(od_promptver_value, "od_promptver_policy",
  "SELECT agent, traces, versioned,verdict \
   FROM od_prompt_version_traces ORDER BY created_at_ms DESC LIMIT 40",
  "提示版本溯源", "提示版本溯源未启用");
fn od_promptver_manage(s: &Store, action: &str, agent: &str, traces: &str, versioned: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(traces, 0).max(0);
      let b = pi(versioned, 0).max(0);
      let verdict = od_promptver_verdict(a, b);
      s.conn.execute(
        "INSERT INTO od_prompt_version_traces VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("提示版本溯源 {} → {}", agent,
          match verdict {
            "bad" => "回归无法归因",
            "mid" => "带版覆盖不全",
            "good" => "版本溯源完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM od_prompt_version_traces")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("提示版本溯源扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_od_prompt_version_trace_get, agentos_od_prompt_version_trace_set, "od_promptver_policy", od_promptver_value);

#[tauri::command]
pub fn agentos_od_prompt_version_trace_manage(app: AppHandle, action: String,
  agent: String, traces: String, versioned: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = od_promptver_manage(s, &action, &agent, &traces, &versioned)?;
    od_promptver_value(s, Some(last))
  })
}


// ---------- §104-5 轨迹可回放 ----------
/// 轨迹可回放判定（纯逻辑）。
pub fn od_tracereplay_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(od_tracereplay_value, "od_tracereplay_policy",
  "SELECT agent, traces, replayable,verdict \
   FROM od_trace_replay_readies ORDER BY created_at_ms DESC LIMIT 40",
  "轨迹可回放", "轨迹可回放未启用");
fn od_tracereplay_manage(s: &Store, action: &str, agent: &str, traces: &str, replayable: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(traces, 0).max(0);
      let b = pi(replayable, 0).max(0);
      let verdict = od_tracereplay_verdict(a, b);
      s.conn.execute(
        "INSERT INTO od_trace_replay_readies VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("轨迹可回放 {} → {}", agent,
          match verdict {
            "bad" => "出事无法重现",
            "mid" => "回放覆盖不全",
            "good" => "轨迹回放完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM od_trace_replay_readies")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("轨迹可回放扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_od_trace_replay_ready_get, agentos_od_trace_replay_ready_set, "od_tracereplay_policy", od_tracereplay_value);

#[tauri::command]
pub fn agentos_od_trace_replay_ready_manage(app: AppHandle, action: String,
  agent: String, traces: String, replayable: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = od_tracereplay_manage(s, &action, &agent, &traces, &replayable)?;
    od_tracereplay_value(s, Some(last))
  })
}


// ---------- §104-6 采纳率追踪 ----------
/// 采纳率追踪判定（纯逻辑）。
pub fn od_acceptrate_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(od_acceptrate_value, "od_acceptrate_policy",
  "SELECT agent, drafts, measured,verdict \
   FROM od_acceptance_rate_tracks ORDER BY created_at_ms DESC LIMIT 40",
  "采纳率追踪", "采纳率追踪未启用");
fn od_acceptrate_manage(s: &Store, action: &str, agent: &str, drafts: &str, measured: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(drafts, 0).max(0);
      let b = pi(measured, 0).max(0);
      let verdict = od_acceptrate_verdict(a, b);
      s.conn.execute(
        "INSERT INTO od_acceptance_rate_tracks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("采纳率追踪 {} → {}", agent,
          match verdict {
            "bad" => "质量无真实信号",
            "mid" => "统计覆盖不全",
            "good" => "采纳率完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM od_acceptance_rate_tracks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("采纳率追踪扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_od_acceptance_rate_track_get, agentos_od_acceptance_rate_track_set, "od_acceptrate_policy", od_acceptrate_value);

#[tauri::command]
pub fn agentos_od_acceptance_rate_track_manage(app: AppHandle, action: String,
  agent: String, drafts: String, measured: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = od_acceptrate_manage(s, &action, &agent, &drafts, &measured)?;
    od_acceptrate_value(s, Some(last))
  })
}


// ---------- §104-7 护栏触发率 ----------
/// 护栏触发率判定（纯逻辑）。
pub fn od_guardrate_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(od_guardrate_value, "od_guardrate_policy",
  "SELECT agent, triggers, classified,verdict \
   FROM od_guardrail_trigger_rates ORDER BY created_at_ms DESC LIMIT 40",
  "护栏触发率", "护栏触发率未启用");
fn od_guardrate_manage(s: &Store, action: &str, agent: &str, triggers: &str, classified: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(triggers, 0).max(0);
      let b = pi(classified, 0).max(0);
      let verdict = od_guardrate_verdict(a, b);
      s.conn.execute(
        "INSERT INTO od_guardrail_trigger_rates VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("护栏触发率 {} → {}", agent,
          match verdict {
            "bad" => "护栏触发无感知",
            "mid" => "分类覆盖不全",
            "good" => "触发率完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM od_guardrail_trigger_rates")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("护栏触发率扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_od_guardrail_trigger_rate_get, agentos_od_guardrail_trigger_rate_set, "od_guardrate_policy", od_guardrate_value);

#[tauri::command]
pub fn agentos_od_guardrail_trigger_rate_manage(app: AppHandle, action: String,
  agent: String, triggers: String, classified: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = od_guardrate_manage(s, &action, &agent, &triggers, &classified)?;
    od_guardrate_value(s, Some(last))
  })
}


// ---------- §104-8 任务级成本 ----------
/// 任务级成本判定（纯逻辑）。
pub fn od_costtask_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(od_costtask_value, "od_costtask_policy",
  "SELECT agent, tasks, costed,verdict \
   FROM od_cost_per_task_tracks ORDER BY created_at_ms DESC LIMIT 40",
  "任务级成本", "任务级成本未启用");
fn od_costtask_manage(s: &Store, action: &str, agent: &str, tasks: &str, costed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tasks, 0).max(0);
      let b = pi(costed, 0).max(0);
      let verdict = od_costtask_verdict(a, b);
      s.conn.execute(
        "INSERT INTO od_cost_per_task_tracks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("任务级成本 {} → {}", agent,
          match verdict {
            "bad" => "只知单价不知总价",
            "mid" => "核算覆盖不全",
            "good" => "任务成本完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM od_cost_per_task_tracks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("任务级成本扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_od_cost_per_task_track_get, agentos_od_cost_per_task_track_set, "od_costtask_policy", od_costtask_value);

#[tauri::command]
pub fn agentos_od_cost_per_task_track_manage(app: AppHandle, action: String,
  agent: String, tasks: String, costed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = od_costtask_manage(s, &action, &agent, &tasks, &costed)?;
    od_costtask_value(s, Some(last))
  })
}


// ---------- §104-9 影子辅助上线 ----------
/// 影子辅助上线判定（纯逻辑）。
pub fn od_shadowroll_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(od_shadowroll_value, "od_shadowroll_policy",
  "SELECT agent, releases, shadowed,verdict \
   FROM od_shadow_assist_rollouts ORDER BY created_at_ms DESC LIMIT 40",
  "影子辅助上线", "影子辅助上线未启用");
fn od_shadowroll_manage(s: &Store, action: &str, agent: &str, releases: &str, shadowed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(releases, 0).max(0);
      let b = pi(shadowed, 0).max(0);
      let verdict = od_shadowroll_verdict(a, b);
      s.conn.execute(
        "INSERT INTO od_shadow_assist_rollouts VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("影子辅助上线 {} → {}", agent,
          match verdict {
            "bad" => "直接全量上线",
            "mid" => "影子覆盖不全",
            "good" => "影子上线完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM od_shadow_assist_rollouts")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("影子辅助上线扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_od_shadow_assist_rollout_get, agentos_od_shadow_assist_rollout_set, "od_shadowroll_policy", od_shadowroll_value);

#[tauri::command]
pub fn agentos_od_shadow_assist_rollout_manage(app: AppHandle, action: String,
  agent: String, releases: String, shadowed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = od_shadowroll_manage(s, &action, &agent, &releases, &shadowed)?;
    od_shadowroll_value(s, Some(last))
  })
}


// ---------- §104-10 反馈转评测 ----------
/// 反馈转评测判定（纯逻辑）。
pub fn od_feedcase_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(od_feedcase_value, "od_feedcase_policy",
  "SELECT agent, feedbacks, converted,verdict \
   FROM od_feedback_to_eval_cases ORDER BY created_at_ms DESC LIMIT 40",
  "反馈转评测", "反馈转评测未启用");
fn od_feedcase_manage(s: &Store, action: &str, agent: &str, feedbacks: &str, converted: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(feedbacks, 0).max(0);
      let b = pi(converted, 0).max(0);
      let verdict = od_feedcase_verdict(a, b);
      s.conn.execute(
        "INSERT INTO od_feedback_to_eval_cases VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("反馈转评测 {} → {}", agent,
          match verdict {
            "bad" => "失败不进评测",
            "mid" => "转化覆盖不全",
            "good" => "反馈转评测完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM od_feedback_to_eval_cases")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("反馈转评测扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_od_feedback_to_eval_case_get, agentos_od_feedback_to_eval_case_set, "od_feedcase_policy", od_feedcase_value);

#[tauri::command]
pub fn agentos_od_feedback_to_eval_case_manage(app: AppHandle, action: String,
  agent: String, feedbacks: String, converted: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = od_feedcase_manage(s, &action, &agent, &feedbacks, &converted)?;
    od_feedcase_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn od_inputdrift_round102() {
    assert_eq!(od_inputdrift_verdict(20, 14), "bad");
    assert_eq!(od_inputdrift_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = od_inputdrift_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = od_inputdrift_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn od_modelcanary_round102() {
    assert_eq!(od_modelcanary_verdict(20, 14), "bad");
    assert_eq!(od_modelcanary_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = od_modelcanary_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = od_modelcanary_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn od_retrdrift_round102() {
    assert_eq!(od_retrdrift_verdict(20, 14), "bad");
    assert_eq!(od_retrdrift_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = od_retrdrift_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = od_retrdrift_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn od_promptver_round102() {
    assert_eq!(od_promptver_verdict(20, 14), "bad");
    assert_eq!(od_promptver_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = od_promptver_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = od_promptver_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn od_tracereplay_round102() {
    assert_eq!(od_tracereplay_verdict(20, 14), "bad");
    assert_eq!(od_tracereplay_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = od_tracereplay_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = od_tracereplay_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn od_acceptrate_round102() {
    assert_eq!(od_acceptrate_verdict(20, 14), "bad");
    assert_eq!(od_acceptrate_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = od_acceptrate_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = od_acceptrate_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn od_guardrate_round102() {
    assert_eq!(od_guardrate_verdict(20, 14), "bad");
    assert_eq!(od_guardrate_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = od_guardrate_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = od_guardrate_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn od_costtask_round102() {
    assert_eq!(od_costtask_verdict(20, 14), "bad");
    assert_eq!(od_costtask_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = od_costtask_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = od_costtask_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn od_shadowroll_round102() {
    assert_eq!(od_shadowroll_verdict(20, 14), "bad");
    assert_eq!(od_shadowroll_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = od_shadowroll_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = od_shadowroll_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn od_feedcase_round102() {
    assert_eq!(od_feedcase_verdict(20, 14), "bad");
    assert_eq!(od_feedcase_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = od_feedcase_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = od_feedcase_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
