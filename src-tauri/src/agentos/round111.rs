//! 第111轮（2026-12-24，§113 十项）：故障注入评测、级联半径度量、恢复分层、失败归因、完整轨迹保留、架构任务对齐、少数正确压制、错误放大监测、枢纽感染防护、检查挑战者。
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


// ---------- §113-1 故障注入评测 ----------
/// 故障注入评测判定（纯逻辑）。
pub fn ma_failinject_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ma_failinject_value, "ma_failinject_policy",
  "SELECT agent, scenarios, injected,verdict \
   FROM ma_failure_injection_harnesses ORDER BY created_at_ms DESC LIMIT 40",
  "故障注入评测", "故障注入评测未启用");
fn ma_failinject_manage(s: &Store, action: &str, agent: &str, scenarios: &str, injected: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(scenarios, 0).max(0);
      let b = pi(injected, 0).max(0);
      let verdict = ma_failinject_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ma_failure_injection_harnesses VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("故障注入评测 {} → {}", agent,
          match verdict {
            "bad" => "只测成功路径",
            "mid" => "注入覆盖不全",
            "good" => "故障注入完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ma_failure_injection_harnesses")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("故障注入评测扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ma_failure_injection_harness_get, agentos_ma_failure_injection_harness_set, "ma_failinject_policy", ma_failinject_value);

#[tauri::command]
pub fn agentos_ma_failure_injection_harness_manage(app: AppHandle, action: String,
  agent: String, scenarios: String, injected: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ma_failinject_manage(s, &action, &agent, &scenarios, &injected)?;
    ma_failinject_value(s, Some(last))
  })
}


// ---------- §113-2 级联半径度量 ----------
/// 级联半径度量判定（纯逻辑）。
pub fn ma_cascaderadius_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ma_cascaderadius_value, "ma_cascaderadius_policy",
  "SELECT agent, failures, measured,verdict \
   FROM ma_cascade_radius_metrics ORDER BY created_at_ms DESC LIMIT 40",
  "级联半径度量", "级联半径度量未启用");
fn ma_cascaderadius_manage(s: &Store, action: &str, agent: &str, failures: &str, measured: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(failures, 0).max(0);
      let b = pi(measured, 0).max(0);
      let verdict = ma_cascaderadius_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ma_cascade_radius_metrics VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("级联半径度量 {} → {}", agent,
          match verdict {
            "bad" => "错误扩散无人知",
            "mid" => "度量覆盖不全",
            "good" => "级联半径完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ma_cascade_radius_metrics")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("级联半径度量扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ma_cascade_radius_metric_get, agentos_ma_cascade_radius_metric_set, "ma_cascaderadius_policy", ma_cascaderadius_value);

#[tauri::command]
pub fn agentos_ma_cascade_radius_metric_manage(app: AppHandle, action: String,
  agent: String, failures: String, measured: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ma_cascaderadius_manage(s, &action, &agent, &failures, &measured)?;
    ma_cascaderadius_value(s, Some(last))
  })
}


// ---------- §113-3 恢复分层 ----------
/// 恢复分层判定（纯逻辑）。
pub fn ma_recoverytier_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ma_recoverytier_value, "ma_recoverytier_policy",
  "SELECT agent, modes, classified,verdict \
   FROM ma_recovery_tier_classifies ORDER BY created_at_ms DESC LIMIT 40",
  "恢复分层", "恢复分层未启用");
fn ma_recoverytier_manage(s: &Store, action: &str, agent: &str, modes: &str, classified: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(modes, 0).max(0);
      let b = pi(classified, 0).max(0);
      let verdict = ma_recoverytier_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ma_recovery_tier_classifies VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("恢复分层 {} → {}", agent,
          match verdict {
            "bad" => "潜伏故障当可重试",
            "mid" => "分层覆盖不全",
            "good" => "恢复分层完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ma_recovery_tier_classifies")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("恢复分层扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ma_recovery_tier_classify_get, agentos_ma_recovery_tier_classify_set, "ma_recoverytier_policy", ma_recoverytier_value);

#[tauri::command]
pub fn agentos_ma_recovery_tier_classify_manage(app: AppHandle, action: String,
  agent: String, modes: String, classified: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ma_recoverytier_manage(s, &action, &agent, &modes, &classified)?;
    ma_recoverytier_value(s, Some(last))
  })
}


// ---------- §113-4 失败归因 ----------
/// 失败归因判定（纯逻辑）。
pub fn ma_attribution_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ma_attribution_value, "ma_attribution_policy",
  "SELECT agent, failures, attributed,verdict \
   FROM ma_failure_attributions ORDER BY created_at_ms DESC LIMIT 40",
  "失败归因", "失败归因未启用");
fn ma_attribution_manage(s: &Store, action: &str, agent: &str, failures: &str, attributed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(failures, 0).max(0);
      let b = pi(attributed, 0).max(0);
      let verdict = ma_attribution_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ma_failure_attributions VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("失败归因 {} → {}", agent,
          match verdict {
            "bad" => "只知失败不知谁错",
            "mid" => "归因覆盖不全",
            "good" => "失败归因完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ma_failure_attributions")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("失败归因扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ma_failure_attribution_get, agentos_ma_failure_attribution_set, "ma_attribution_policy", ma_attribution_value);

#[tauri::command]
pub fn agentos_ma_failure_attribution_manage(app: AppHandle, action: String,
  agent: String, failures: String, attributed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ma_attribution_manage(s, &action, &agent, &failures, &attributed)?;
    ma_attribution_value(s, Some(last))
  })
}


// ---------- §113-5 完整轨迹保留 ----------
/// 完整轨迹保留判定（纯逻辑）。
pub fn ma_fulltrace_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ma_fulltrace_value, "ma_fulltrace_policy",
  "SELECT agent, runs, retained,verdict \
   FROM ma_full_trace_retentions ORDER BY created_at_ms DESC LIMIT 40",
  "完整轨迹保留", "完整轨迹保留未启用");
fn ma_fulltrace_manage(s: &Store, action: &str, agent: &str, runs: &str, retained: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(runs, 0).max(0);
      let b = pi(retained, 0).max(0);
      let verdict = ma_fulltrace_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ma_full_trace_retentions VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("完整轨迹保留 {} → {}", agent,
          match verdict {
            "bad" => "只存输出难归因",
            "mid" => "保留覆盖不全",
            "good" => "轨迹保留完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ma_full_trace_retentions")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("完整轨迹保留扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ma_full_trace_retention_get, agentos_ma_full_trace_retention_set, "ma_fulltrace_policy", ma_fulltrace_value);

#[tauri::command]
pub fn agentos_ma_full_trace_retention_manage(app: AppHandle, action: String,
  agent: String, runs: String, retained: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ma_fulltrace_manage(s, &action, &agent, &runs, &retained)?;
    ma_fulltrace_value(s, Some(last))
  })
}


// ---------- §113-6 架构任务对齐 ----------
/// 架构任务对齐判定（纯逻辑）。
pub fn ma_archalign_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ma_archalign_value, "ma_archalign_policy",
  "SELECT agent, tasks, aligned,verdict \
   FROM ma_architecture_task_alignments ORDER BY created_at_ms DESC LIMIT 40",
  "架构任务对齐", "架构任务对齐未启用");
fn ma_archalign_manage(s: &Store, action: &str, agent: &str, tasks: &str, aligned: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tasks, 0).max(0);
      let b = pi(aligned, 0).max(0);
      let verdict = ma_archalign_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ma_architecture_task_alignments VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("架构任务对齐 {} → {}", agent,
          match verdict {
            "bad" => "顺序规划硬上多智能体",
            "mid" => "对齐覆盖不全",
            "good" => "架构对齐完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ma_architecture_task_alignments")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("架构任务对齐扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ma_architecture_task_alignment_get, agentos_ma_architecture_task_alignment_set, "ma_archalign_policy", ma_archalign_value);

#[tauri::command]
pub fn agentos_ma_architecture_task_alignment_manage(app: AppHandle, action: String,
  agent: String, tasks: String, aligned: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ma_archalign_manage(s, &action, &agent, &tasks, &aligned)?;
    ma_archalign_value(s, Some(last))
  })
}


// ---------- §113-7 少数正确压制 ----------
/// 少数正确压制判定（纯逻辑）。
pub fn ma_minoritysuppress_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ma_minoritysuppress_value, "ma_minoritysuppress_policy",
  "SELECT agent, discussions, preserved,verdict \
   FROM ma_minority_suppression_watches ORDER BY created_at_ms DESC LIMIT 40",
  "少数正确压制", "少数正确压制未启用");
fn ma_minoritysuppress_manage(s: &Store, action: &str, agent: &str, discussions: &str, preserved: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(discussions, 0).max(0);
      let b = pi(preserved, 0).max(0);
      let verdict = ma_minoritysuppress_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ma_minority_suppression_watches VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("少数正确压制 {} → {}", agent,
          match verdict {
            "bad" => "多数抱团压对答",
            "mid" => "保留覆盖不全",
            "good" => "少数保留完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ma_minority_suppression_watches")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("少数正确压制扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ma_minority_suppression_watch_get, agentos_ma_minority_suppression_watch_set, "ma_minoritysuppress_policy", ma_minoritysuppress_value);

#[tauri::command]
pub fn agentos_ma_minority_suppression_watch_manage(app: AppHandle, action: String,
  agent: String, discussions: String, preserved: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ma_minoritysuppress_manage(s, &action, &agent, &discussions, &preserved)?;
    ma_minoritysuppress_value(s, Some(last))
  })
}


// ---------- §113-8 错误放大监测 ----------
/// 错误放大监测判定（纯逻辑）。
pub fn ma_erroramplify_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ma_erroramplify_value, "ma_erroramplify_policy",
  "SELECT agent, runs, controlled,verdict \
   FROM ma_error_amplification_watches ORDER BY created_at_ms DESC LIMIT 40",
  "错误放大监测", "错误放大监测未启用");
fn ma_erroramplify_manage(s: &Store, action: &str, agent: &str, runs: &str, controlled: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(runs, 0).max(0);
      let b = pi(controlled, 0).max(0);
      let verdict = ma_erroramplify_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ma_error_amplification_watches VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("错误放大监测 {} → {}", agent,
          match verdict {
            "bad" => "无协调错误放大17倍",
            "mid" => "受控覆盖不全",
            "good" => "放大监测完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ma_error_amplification_watches")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("错误放大监测扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ma_error_amplification_watch_get, agentos_ma_error_amplification_watch_set, "ma_erroramplify_policy", ma_erroramplify_value);

#[tauri::command]
pub fn agentos_ma_error_amplification_watch_manage(app: AppHandle, action: String,
  agent: String, runs: String, controlled: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ma_erroramplify_manage(s, &action, &agent, &runs, &controlled)?;
    ma_erroramplify_value(s, Some(last))
  })
}


// ---------- §113-9 枢纽感染防护 ----------
/// 枢纽感染防护判定（纯逻辑）。
pub fn ma_hubinfection_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ma_hubinfection_value, "ma_hubinfection_policy",
  "SELECT agent, hubs, guarded,verdict \
   FROM ma_hub_infection_guards ORDER BY created_at_ms DESC LIMIT 40",
  "枢纽感染防护", "枢纽感染防护未启用");
fn ma_hubinfection_manage(s: &Store, action: &str, agent: &str, hubs: &str, guarded: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(hubs, 0).max(0);
      let b = pi(guarded, 0).max(0);
      let verdict = ma_hubinfection_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ma_hub_infection_guards VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("枢纽感染防护 {} → {}", agent,
          match verdict {
            "bad" => "枢纽一错全队感染",
            "mid" => "防护覆盖不全",
            "good" => "枢纽防护完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ma_hub_infection_guards")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("枢纽感染防护扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ma_hub_infection_guard_get, agentos_ma_hub_infection_guard_set, "ma_hubinfection_policy", ma_hubinfection_value);

#[tauri::command]
pub fn agentos_ma_hub_infection_guard_manage(app: AppHandle, action: String,
  agent: String, hubs: String, guarded: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ma_hubinfection_manage(s, &action, &agent, &hubs, &guarded)?;
    ma_hubinfection_value(s, Some(last))
  })
}


// ---------- §113-10 检查挑战者 ----------
/// 检查挑战者判定（纯逻辑）。
pub fn ma_inspector_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ma_inspector_value, "ma_inspector_policy",
  "SELECT agent, runs, inspected,verdict \
   FROM ma_inspector_challengers ORDER BY created_at_ms DESC LIMIT 40",
  "检查挑战者", "检查挑战者未启用");
fn ma_inspector_manage(s: &Store, action: &str, agent: &str, runs: &str, inspected: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(runs, 0).max(0);
      let b = pi(inspected, 0).max(0);
      let verdict = ma_inspector_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ma_inspector_challengers VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("检查挑战者 {} → {}", agent,
          match verdict {
            "bad" => "故障智能体无人挑战",
            "mid" => "检查覆盖不全",
            "good" => "检查挑战完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ma_inspector_challengers")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("检查挑战者扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ma_inspector_challenger_get, agentos_ma_inspector_challenger_set, "ma_inspector_policy", ma_inspector_value);

#[tauri::command]
pub fn agentos_ma_inspector_challenger_manage(app: AppHandle, action: String,
  agent: String, runs: String, inspected: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ma_inspector_manage(s, &action, &agent, &runs, &inspected)?;
    ma_inspector_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn ma_failinject_round111() {
    assert_eq!(ma_failinject_verdict(20, 14), "bad");
    assert_eq!(ma_failinject_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ma_failinject_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ma_failinject_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ma_cascaderadius_round111() {
    assert_eq!(ma_cascaderadius_verdict(20, 14), "bad");
    assert_eq!(ma_cascaderadius_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ma_cascaderadius_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ma_cascaderadius_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ma_recoverytier_round111() {
    assert_eq!(ma_recoverytier_verdict(20, 14), "bad");
    assert_eq!(ma_recoverytier_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ma_recoverytier_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ma_recoverytier_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ma_attribution_round111() {
    assert_eq!(ma_attribution_verdict(20, 14), "bad");
    assert_eq!(ma_attribution_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ma_attribution_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ma_attribution_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ma_fulltrace_round111() {
    assert_eq!(ma_fulltrace_verdict(20, 14), "bad");
    assert_eq!(ma_fulltrace_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ma_fulltrace_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ma_fulltrace_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ma_archalign_round111() {
    assert_eq!(ma_archalign_verdict(20, 14), "bad");
    assert_eq!(ma_archalign_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ma_archalign_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ma_archalign_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ma_minoritysuppress_round111() {
    assert_eq!(ma_minoritysuppress_verdict(20, 14), "bad");
    assert_eq!(ma_minoritysuppress_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ma_minoritysuppress_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ma_minoritysuppress_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ma_erroramplify_round111() {
    assert_eq!(ma_erroramplify_verdict(20, 14), "bad");
    assert_eq!(ma_erroramplify_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ma_erroramplify_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ma_erroramplify_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ma_hubinfection_round111() {
    assert_eq!(ma_hubinfection_verdict(20, 14), "bad");
    assert_eq!(ma_hubinfection_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ma_hubinfection_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ma_hubinfection_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ma_inspector_round111() {
    assert_eq!(ma_inspector_verdict(20, 14), "bad");
    assert_eq!(ma_inspector_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ma_inspector_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ma_inspector_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
