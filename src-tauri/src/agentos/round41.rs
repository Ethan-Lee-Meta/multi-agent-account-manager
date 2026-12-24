//! 第四十一轮（2026-12-24，§43 十项）：检查点覆盖、重放副作用安全、耐久等待、发布存活、引擎托管重试、进度文件交接、队列解耦、结构化放弃、最小智能体设计、失败分类覆盖。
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


// ---------- §43-1 检查点覆盖 ----------
/// 检查点覆盖判定（纯逻辑）。
pub fn ckptcover_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "restart_from_zero" }
  else if rate < 0.98 { "checkpoint_partial" }
  else { "resume_ready" }
}
value_fn!(ckptcover_value, "ckptcover_policy",
  "SELECT agent, steps, checkpointed,verdict \
   FROM checkpoint_coverages ORDER BY created_at_ms DESC LIMIT 40",
  "检查点覆盖", "检查点覆盖未启用");
fn ckptcover_manage(s: &Store, action: &str, agent: &str, steps: &str, checkpointed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(steps, 0).max(0);
      let b = pi(checkpointed, 0).max(0);
      let verdict = ckptcover_verdict(a, b);
      s.conn.execute(
        "INSERT INTO checkpoint_coverages VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("检查点覆盖 {} → {}", agent,
          match verdict {
            "restart_from_zero" => "⛔ 无检查点：崩溃即从头重跑",
            "checkpoint_partial" => "⚠️ 检查点不全",
            "resume_ready" => "✅ 可断点恢复",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM checkpoint_coverages")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("resume_ready")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("检查点覆盖扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_checkpoint_coverage_get, agentos_checkpoint_coverage_set, "ckptcover_policy", ckptcover_value);

#[tauri::command]
pub fn agentos_checkpoint_coverage_manage(app: AppHandle, action: String,
  agent: String, steps: String, checkpointed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ckptcover_manage(s, &action, &agent, &steps, &checkpointed)?;
    ckptcover_value(s, Some(last))
  })
}

// ---------- §43-2 重放副作用安全 ----------
/// 重放副作用安全判定（纯逻辑）。
pub fn replayside_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "double_effect_risk" }
  else if rate < 1.0 { "replay_partial" }
  else { "replay_safe" }
}
value_fn!(replayside_value, "replayside_policy",
  "SELECT workflow, effects, guarded,verdict \
   FROM replay_side_effects ORDER BY created_at_ms DESC LIMIT 40",
  "重放副作用安全", "重放副作用安全未启用");
fn replayside_manage(s: &Store, action: &str, workflow: &str, effects: &str, guarded: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if workflow.trim().is_empty() {
        return Err("工作流不能为空".into());
      }
      let a = pi(effects, 0).max(0);
      let b = pi(guarded, 0).max(0);
      let verdict = replayside_verdict(a, b);
      s.conn.execute(
        "INSERT INTO replay_side_effects VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), workflow, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("重放副作用安全 {} → {}", workflow,
          match verdict {
            "double_effect_risk" => "⛔ 重放会重复执行副作用",
            "replay_partial" => "⚠️ 防护不全",
            "replay_safe" => "✅ 重放安全",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM replay_side_effects")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("replay_safe")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("重放副作用安全扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_replay_side_effect_get, agentos_replay_side_effect_set, "replayside_policy", replayside_value);

#[tauri::command]
pub fn agentos_replay_side_effect_manage(app: AppHandle, action: String,
  workflow: String, effects: String, guarded: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = replayside_manage(s, &action, &workflow, &effects, &guarded)?;
    replayside_value(s, Some(last))
  })
}

// ---------- §43-3 耐久等待 ----------
/// 耐久等待判定（纯逻辑）。
pub fn durablewait_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "connection_held" }
  else if rate < 0.98 { "wait_partial" }
  else { "waits_durable" }
}
value_fn!(durablewait_value, "durablewait_policy",
  "SELECT agent, waits, durable,verdict \
   FROM durable_waits ORDER BY created_at_ms DESC LIMIT 40",
  "耐久等待", "耐久等待未启用");
fn durablewait_manage(s: &Store, action: &str, agent: &str, waits: &str, durable: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(waits, 0).max(0);
      let b = pi(durable, 0).max(0);
      let verdict = durablewait_verdict(a, b);
      s.conn.execute(
        "INSERT INTO durable_waits VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("耐久等待 {} → {}", agent,
          match verdict {
            "connection_held" => "⛔ 等待占用连接/进程",
            "wait_partial" => "⚠️ 部分耐久",
            "waits_durable" => "✅ 等待耐久化",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM durable_waits")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("waits_durable")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("耐久等待扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_durable_wait_get, agentos_durable_wait_set, "durablewait_policy", durablewait_value);

#[tauri::command]
pub fn agentos_durable_wait_manage(app: AppHandle, action: String,
  agent: String, waits: String, durable: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = durablewait_manage(s, &action, &agent, &waits, &durable)?;
    durablewait_value(s, Some(last))
  })
}

// ---------- §43-4 发布存活 ----------
/// 发布存活判定（纯逻辑）。
pub fn deploysurv_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "deploy_kills_runs" }
  else if rate < 0.98 { "survival_partial" }
  else { "runs_survive_deploy" }
}
value_fn!(deploysurv_value, "deploysurv_policy",
  "SELECT service, inflight, pinned,verdict \
   FROM deploy_survivals ORDER BY created_at_ms DESC LIMIT 40",
  "发布存活", "发布存活未启用");
fn deploysurv_manage(s: &Store, action: &str, service: &str, inflight: &str, pinned: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if service.trim().is_empty() {
        return Err("服务不能为空".into());
      }
      let a = pi(inflight, 0).max(0);
      let b = pi(pinned, 0).max(0);
      let verdict = deploysurv_verdict(a, b);
      s.conn.execute(
        "INSERT INTO deploy_survivals VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), service, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("发布存活 {} → {}", service,
          match verdict {
            "deploy_kills_runs" => "⛔ 发布会打断在途任务",
            "survival_partial" => "⚠️ 部分存活",
            "runs_survive_deploy" => "✅ 在途任务熬过发布",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM deploy_survivals")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("runs_survive_deploy")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("发布存活扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_deploy_survival_get, agentos_deploy_survival_set, "deploysurv_policy", deploysurv_value);

#[tauri::command]
pub fn agentos_deploy_survival_manage(app: AppHandle, action: String,
  service: String, inflight: String, pinned: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = deploysurv_manage(s, &action, &service, &inflight, &pinned)?;
    deploysurv_value(s, Some(last))
  })
}

// ---------- §43-5 引擎托管重试 ----------
/// 引擎托管重试判定（纯逻辑）。
pub fn engineretry_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "handrolled_retries" }
  else if rate < 0.95 { "retry_partial" }
  else { "retries_managed" }
}
value_fn!(engineretry_value, "engineretry_policy",
  "SELECT agent, retry_points, engine_managed,verdict \
   FROM engine_retries ORDER BY created_at_ms DESC LIMIT 40",
  "引擎托管重试", "引擎托管重试未启用");
fn engineretry_manage(s: &Store, action: &str, agent: &str, retry_points: &str, engine_managed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(retry_points, 0).max(0);
      let b = pi(engine_managed, 0).max(0);
      let verdict = engineretry_verdict(a, b);
      s.conn.execute(
        "INSERT INTO engine_retries VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("引擎托管重试 {} → {}", agent,
          match verdict {
            "handrolled_retries" => "⛔ 手写重试散落各处",
            "retry_partial" => "⚠️ 部分托管",
            "retries_managed" => "✅ 重试由引擎托管",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM engine_retries")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("retries_managed")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("引擎托管重试扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_engine_retry_get, agentos_engine_retry_set, "engineretry_policy", engineretry_value);

#[tauri::command]
pub fn agentos_engine_retry_manage(app: AppHandle, action: String,
  agent: String, retry_points: String, engine_managed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = engineretry_manage(s, &action, &agent, &retry_points, &engine_managed)?;
    engineretry_value(s, Some(last))
  })
}

// ---------- §43-6 进度文件交接 ----------
/// 进度文件交接判定（纯逻辑）。
pub fn proghandoff_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "context_reinferred" }
  else if rate < 0.95 { "handoff_partial" }
  else { "handoff_structured" }
}
value_fn!(proghandoff_value, "proghandoff_policy",
  "SELECT project, sessions, with_progress,verdict \
   FROM progress_handoffs ORDER BY created_at_ms DESC LIMIT 40",
  "进度文件交接", "进度文件交接未启用");
fn proghandoff_manage(s: &Store, action: &str, project: &str, sessions: &str, with_progress: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if project.trim().is_empty() {
        return Err("项目不能为空".into());
      }
      let a = pi(sessions, 0).max(0);
      let b = pi(with_progress, 0).max(0);
      let verdict = proghandoff_verdict(a, b);
      s.conn.execute(
        "INSERT INTO progress_handoffs VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), project, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("进度文件交接 {} → {}", project,
          match verdict {
            "context_reinferred" => "⛔ 靠重新推断上下文",
            "handoff_partial" => "⚠️ 交接不全",
            "handoff_structured" => "✅ 交接结构化",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM progress_handoffs")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("handoff_structured")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("进度文件交接扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_progress_handoff_get, agentos_progress_handoff_set, "proghandoff_policy", proghandoff_value);

#[tauri::command]
pub fn agentos_progress_handoff_manage(app: AppHandle, action: String,
  project: String, sessions: String, with_progress: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = proghandoff_manage(s, &action, &project, &sessions, &with_progress)?;
    proghandoff_value(s, Some(last))
  })
}

// ---------- §43-7 队列解耦 ----------
/// 队列解耦判定（纯逻辑）。
pub fn queuedecouple_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "caller_blocked" }
  else if rate < 0.95 { "decoupling_partial" }
  else { "decoupled" }
}
value_fn!(queuedecouple_value, "queuedecouple_policy",
  "SELECT service, tasks, queued,verdict \
   FROM queue_decouplings ORDER BY created_at_ms DESC LIMIT 40",
  "队列解耦", "队列解耦未启用");
fn queuedecouple_manage(s: &Store, action: &str, service: &str, tasks: &str, queued: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if service.trim().is_empty() {
        return Err("服务不能为空".into());
      }
      let a = pi(tasks, 0).max(0);
      let b = pi(queued, 0).max(0);
      let verdict = queuedecouple_verdict(a, b);
      s.conn.execute(
        "INSERT INTO queue_decouplings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), service, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("队列解耦 {} → {}", service,
          match verdict {
            "caller_blocked" => "⛔ 调用方被长任务阻塞",
            "decoupling_partial" => "⚠️ 部分解耦",
            "decoupled" => "✅ 已队列解耦",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM queue_decouplings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("decoupled")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("队列解耦扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_queue_decoupling_get, agentos_queue_decoupling_set, "queuedecouple_policy", queuedecouple_value);

#[tauri::command]
pub fn agentos_queue_decoupling_manage(app: AppHandle, action: String,
  service: String, tasks: String, queued: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = queuedecouple_manage(s, &action, &service, &tasks, &queued)?;
    queuedecouple_value(s, Some(last))
  })
}

// ---------- §43-8 结构化放弃 ----------
/// 结构化放弃判定（纯逻辑）。
pub fn giveup_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "silent_failure" }
  else if rate < 0.98 { "giveup_partial" }
  else { "giveup_structured" }
}
value_fn!(giveup_value, "giveup_policy",
  "SELECT agent, failures, structured,verdict \
   FROM structured_giveups ORDER BY created_at_ms DESC LIMIT 40",
  "结构化放弃", "结构化放弃未启用");
fn giveup_manage(s: &Store, action: &str, agent: &str, failures: &str, structured: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(failures, 0).max(0);
      let b = pi(structured, 0).max(0);
      let verdict = giveup_verdict(a, b);
      s.conn.execute(
        "INSERT INTO structured_giveups VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("结构化放弃 {} → {}", agent,
          match verdict {
            "silent_failure" => "⛔ 失败无结构化交接",
            "giveup_partial" => "⚠️ 部分结构化",
            "giveup_structured" => "✅ 放弃有交代",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM structured_giveups")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("giveup_structured")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("结构化放弃扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_structured_giveup_get, agentos_structured_giveup_set, "giveup_policy", giveup_value);

#[tauri::command]
pub fn agentos_structured_giveup_manage(app: AppHandle, action: String,
  agent: String, failures: String, structured: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = giveup_manage(s, &action, &agent, &failures, &structured)?;
    giveup_value(s, Some(last))
  })
}

// ---------- §43-9 最小智能体设计 ----------
/// 最小智能体设计判定（纯逻辑）。
pub fn leastagentic_verdict(a: i64, b: i64) -> &'static str {
  let share = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if a >= 20 && share < 0.5 { "over_agentic" }
  else if share < 0.7 { "agentic_heavy" }
  else { "least_agentic_ok" }
}
value_fn!(leastagentic_value, "leastagentic_policy",
  "SELECT workflow, steps, deterministic,verdict \
   FROM least_agentics ORDER BY created_at_ms DESC LIMIT 40",
  "最小智能体设计", "最小智能体设计未启用");
fn leastagentic_manage(s: &Store, action: &str, workflow: &str, steps: &str, deterministic: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "assess" => {
      if workflow.trim().is_empty() {
        return Err("工作流不能为空".into());
      }
      let a = pi(steps, 0).max(0);
      let b = pi(deterministic, 0).max(0);
      let verdict = leastagentic_verdict(a, b);
      s.conn.execute(
        "INSERT INTO least_agentics VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), workflow, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("最小智能体设计 {} → {}", workflow,
          match verdict {
            "over_agentic" => "⛔ 过度智能体化：先删步数",
            "agentic_heavy" => "⚠️ 智能体步偏多",
            "least_agentic_ok" => "✅ 设计克制",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM least_agentics")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("least_agentic_ok")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("最小智能体设计扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 assess 或 scan".into()),
  }
}

policy_cmds!(agentos_least_agentic_get, agentos_least_agentic_set, "leastagentic_policy", leastagentic_value);

#[tauri::command]
pub fn agentos_least_agentic_manage(app: AppHandle, action: String,
  workflow: String, steps: String, deterministic: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = leastagentic_manage(s, &action, &workflow, &steps, &deterministic)?;
    leastagentic_value(s, Some(last))
  })
}

// ---------- §43-10 失败分类覆盖 ----------
/// 失败分类覆盖判定（纯逻辑）。
pub fn failtax_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "undefended_failures" }
  else if rate < 1.0 { "taxonomy_partial" }
  else { "taxonomy_covered" }
}
value_fn!(failtax_value, "failtax_policy",
  "SELECT agent, classes, defended,verdict \
   FROM failure_taxonomies ORDER BY created_at_ms DESC LIMIT 40",
  "失败分类覆盖", "失败分类覆盖未启用");
fn failtax_manage(s: &Store, action: &str, agent: &str, classes: &str, defended: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(classes, 0).max(0);
      let b = pi(defended, 0).max(0);
      let verdict = failtax_verdict(a, b);
      s.conn.execute(
        "INSERT INTO failure_taxonomies VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("失败分类覆盖 {} → {}", agent,
          match verdict {
            "undefended_failures" => "⛔ 有失败类无防线",
            "taxonomy_partial" => "⚠️ 防线不全",
            "taxonomy_covered" => "✅ 分类全覆盖",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM failure_taxonomies")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("taxonomy_covered")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("失败分类覆盖扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_failure_taxonomy_get, agentos_failure_taxonomy_set, "failtax_policy", failtax_value);

#[tauri::command]
pub fn agentos_failure_taxonomy_manage(app: AppHandle, action: String,
  agent: String, classes: String, defended: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = failtax_manage(s, &action, &agent, &classes, &defended)?;
    failtax_value(s, Some(last))
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn ckptcover_round41() {
    assert_eq!(ckptcover_verdict(20, 5), "restart_from_zero");
    assert_eq!(ckptcover_verdict(20, 20), "resume_ready");
    let s = Store::open_memory().unwrap();
    let r = ckptcover_manage(&s, "audit", "x", "20", "5").unwrap();
    assert_eq!(r["verdict"], "restart_from_zero");
    let scan = ckptcover_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn replayside_round41() {
    assert_eq!(replayside_verdict(10, 3), "double_effect_risk");
    assert_eq!(replayside_verdict(10, 10), "replay_safe");
    let s = Store::open_memory().unwrap();
    let r = replayside_manage(&s, "audit", "x", "10", "3").unwrap();
    assert_eq!(r["verdict"], "double_effect_risk");
    let scan = replayside_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn durablewait_round41() {
    assert_eq!(durablewait_verdict(10, 2), "connection_held");
    assert_eq!(durablewait_verdict(10, 10), "waits_durable");
    let s = Store::open_memory().unwrap();
    let r = durablewait_manage(&s, "audit", "x", "10", "2").unwrap();
    assert_eq!(r["verdict"], "connection_held");
    let scan = durablewait_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn deploysurv_round41() {
    assert_eq!(deploysurv_verdict(10, 1), "deploy_kills_runs");
    assert_eq!(deploysurv_verdict(10, 10), "runs_survive_deploy");
    let s = Store::open_memory().unwrap();
    let r = deploysurv_manage(&s, "audit", "x", "10", "1").unwrap();
    assert_eq!(r["verdict"], "deploy_kills_runs");
    let scan = deploysurv_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn engineretry_round41() {
    assert_eq!(engineretry_verdict(10, 2), "handrolled_retries");
    assert_eq!(engineretry_verdict(10, 10), "retries_managed");
    let s = Store::open_memory().unwrap();
    let r = engineretry_manage(&s, "audit", "x", "10", "2").unwrap();
    assert_eq!(r["verdict"], "handrolled_retries");
    let scan = engineretry_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn proghandoff_round41() {
    assert_eq!(proghandoff_verdict(10, 3), "context_reinferred");
    assert_eq!(proghandoff_verdict(10, 10), "handoff_structured");
    let s = Store::open_memory().unwrap();
    let r = proghandoff_manage(&s, "audit", "x", "10", "3").unwrap();
    assert_eq!(r["verdict"], "context_reinferred");
    let scan = proghandoff_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn queuedecouple_round41() {
    assert_eq!(queuedecouple_verdict(10, 2), "caller_blocked");
    assert_eq!(queuedecouple_verdict(10, 10), "decoupled");
    let s = Store::open_memory().unwrap();
    let r = queuedecouple_manage(&s, "audit", "x", "10", "2").unwrap();
    assert_eq!(r["verdict"], "caller_blocked");
    let scan = queuedecouple_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn giveup_round41() {
    assert_eq!(giveup_verdict(10, 2), "silent_failure");
    assert_eq!(giveup_verdict(10, 10), "giveup_structured");
    let s = Store::open_memory().unwrap();
    let r = giveup_manage(&s, "audit", "x", "10", "2").unwrap();
    assert_eq!(r["verdict"], "silent_failure");
    let scan = giveup_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn leastagentic_round41() {
    assert_eq!(leastagentic_verdict(30, 5), "over_agentic");
    assert_eq!(leastagentic_verdict(10, 9), "least_agentic_ok");
    let s = Store::open_memory().unwrap();
    let r = leastagentic_manage(&s, "assess", "x", "30", "5").unwrap();
    assert_eq!(r["verdict"], "over_agentic");
    let scan = leastagentic_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn failtax_round41() {
    assert_eq!(failtax_verdict(8, 3), "undefended_failures");
    assert_eq!(failtax_verdict(8, 8), "taxonomy_covered");
    let s = Store::open_memory().unwrap();
    let r = failtax_manage(&s, "audit", "x", "8", "3").unwrap();
    assert_eq!(r["verdict"], "undefended_failures");
    let scan = failtax_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
