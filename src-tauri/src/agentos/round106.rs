//! 第106轮（2026-12-24，§108 十项）：信息素协调、信息素衰减、法定人数感知、工作窃取认领、阈值任务分配、涌现行为监测、涌现死锁检出、分层群体角色、混合协调机制、群体生命周期。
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


// ---------- §108-1 信息素协调 ----------
/// 信息素协调判定（纯逻辑）。
pub fn sw_stigmergy_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sw_stigmergy_value, "sw_stigmergy_policy",
  "SELECT agent, tasks, marked,verdict \
   FROM sw_stigmergic_coordinations ORDER BY created_at_ms DESC LIMIT 40",
  "信息素协调", "信息素协调未启用");
fn sw_stigmergy_manage(s: &Store, action: &str, agent: &str, tasks: &str, marked: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tasks, 0).max(0);
      let b = pi(marked, 0).max(0);
      let verdict = sw_stigmergy_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sw_stigmergic_coordinations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("信息素协调 {} → {}", agent,
          match verdict {
            "bad" => "无标记重复抢活",
            "mid" => "标记覆盖不全",
            "good" => "信息素协调完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sw_stigmergic_coordinations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("信息素协调扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sw_stigmergic_coordination_get, agentos_sw_stigmergic_coordination_set, "sw_stigmergy_policy", sw_stigmergy_value);

#[tauri::command]
pub fn agentos_sw_stigmergic_coordination_manage(app: AppHandle, action: String,
  agent: String, tasks: String, marked: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sw_stigmergy_manage(s, &action, &agent, &tasks, &marked)?;
    sw_stigmergy_value(s, Some(last))
  })
}


// ---------- §108-2 信息素衰减 ----------
/// 信息素衰减判定（纯逻辑）。
pub fn sw_pherodecay_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sw_pherodecay_value, "sw_pherodecay_policy",
  "SELECT agent, marks, decayed,verdict \
   FROM sw_pheromone_decays ORDER BY created_at_ms DESC LIMIT 40",
  "信息素衰减", "信息素衰减未启用");
fn sw_pherodecay_manage(s: &Store, action: &str, agent: &str, marks: &str, decayed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(marks, 0).max(0);
      let b = pi(decayed, 0).max(0);
      let verdict = sw_pherodecay_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sw_pheromone_decays VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("信息素衰减 {} → {}", agent,
          match verdict {
            "bad" => "旧标记误导路由",
            "mid" => "衰减覆盖不全",
            "good" => "信息素衰减完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sw_pheromone_decays")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("信息素衰减扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sw_pheromone_decay_get, agentos_sw_pheromone_decay_set, "sw_pherodecay_policy", sw_pherodecay_value);

#[tauri::command]
pub fn agentos_sw_pheromone_decay_manage(app: AppHandle, action: String,
  agent: String, marks: String, decayed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sw_pherodecay_manage(s, &action, &agent, &marks, &decayed)?;
    sw_pherodecay_value(s, Some(last))
  })
}


// ---------- §108-3 法定人数感知 ----------
/// 法定人数感知判定（纯逻辑）。
pub fn sw_quorum_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sw_quorum_value, "sw_quorum_policy",
  "SELECT agent, decisions, quorate,verdict \
   FROM sw_quorum_sensing_thresholds ORDER BY created_at_ms DESC LIMIT 40",
  "法定人数感知", "法定人数感知未启用");
fn sw_quorum_manage(s: &Store, action: &str, agent: &str, decisions: &str, quorate: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(decisions, 0).max(0);
      let b = pi(quorate, 0).max(0);
      let verdict = sw_quorum_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sw_quorum_sensing_thresholds VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("法定人数感知 {} → {}", agent,
          match verdict {
            "bad" => "少数信号触发行动",
            "mid" => "达阈覆盖不全",
            "good" => "法定感知完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sw_quorum_sensing_thresholds")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("法定人数感知扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sw_quorum_sensing_threshold_get, agentos_sw_quorum_sensing_threshold_set, "sw_quorum_policy", sw_quorum_value);

#[tauri::command]
pub fn agentos_sw_quorum_sensing_threshold_manage(app: AppHandle, action: String,
  agent: String, decisions: String, quorate: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sw_quorum_manage(s, &action, &agent, &decisions, &quorate)?;
    sw_quorum_value(s, Some(last))
  })
}


// ---------- §108-4 工作窃取认领 ----------
/// 工作窃取认领判定（纯逻辑）。
pub fn sw_worksteal_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sw_worksteal_value, "sw_worksteal_policy",
  "SELECT agent, tasks, claimed,verdict \
   FROM sw_work_stealing_claims ORDER BY created_at_ms DESC LIMIT 40",
  "工作窃取认领", "工作窃取认领未启用");
fn sw_worksteal_manage(s: &Store, action: &str, agent: &str, tasks: &str, claimed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tasks, 0).max(0);
      let b = pi(claimed, 0).max(0);
      let verdict = sw_worksteal_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sw_work_stealing_claims VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("工作窃取认领 {} → {}", agent,
          match verdict {
            "bad" => "忙闲不均积压",
            "mid" => "认领覆盖不全",
            "good" => "工作窃取完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sw_work_stealing_claims")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("工作窃取认领扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sw_work_stealing_claim_get, agentos_sw_work_stealing_claim_set, "sw_worksteal_policy", sw_worksteal_value);

#[tauri::command]
pub fn agentos_sw_work_stealing_claim_manage(app: AppHandle, action: String,
  agent: String, tasks: String, claimed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sw_worksteal_manage(s, &action, &agent, &tasks, &claimed)?;
    sw_worksteal_value(s, Some(last))
  })
}


// ---------- §108-5 阈值任务分配 ----------
/// 阈值任务分配判定（纯逻辑）。
pub fn sw_thresholdalloc_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sw_thresholdalloc_value, "sw_thresholdalloc_policy",
  "SELECT agent, tasks, selfselected,verdict \
   FROM sw_threshold_task_allocations ORDER BY created_at_ms DESC LIMIT 40",
  "阈值任务分配", "阈值任务分配未启用");
fn sw_thresholdalloc_manage(s: &Store, action: &str, agent: &str, tasks: &str, selfselected: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tasks, 0).max(0);
      let b = pi(selfselected, 0).max(0);
      let verdict = sw_thresholdalloc_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sw_threshold_task_allocations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("阈值任务分配 {} → {}", agent,
          match verdict {
            "bad" => "中央分配成瓶颈",
            "mid" => "自选覆盖不全",
            "good" => "阈值分配完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sw_threshold_task_allocations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("阈值任务分配扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sw_threshold_task_allocation_get, agentos_sw_threshold_task_allocation_set, "sw_thresholdalloc_policy", sw_thresholdalloc_value);

#[tauri::command]
pub fn agentos_sw_threshold_task_allocation_manage(app: AppHandle, action: String,
  agent: String, tasks: String, selfselected: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sw_thresholdalloc_manage(s, &action, &agent, &tasks, &selfselected)?;
    sw_thresholdalloc_value(s, Some(last))
  })
}


// ---------- §108-6 涌现行为监测 ----------
/// 涌现行为监测判定（纯逻辑）。
pub fn sw_emergmonitor_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sw_emergmonitor_value, "sw_emergmonitor_policy",
  "SELECT agent, behaviors, monitored,verdict \
   FROM sw_emergence_monitorings ORDER BY created_at_ms DESC LIMIT 40",
  "涌现行为监测", "涌现行为监测未启用");
fn sw_emergmonitor_manage(s: &Store, action: &str, agent: &str, behaviors: &str, monitored: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(behaviors, 0).max(0);
      let b = pi(monitored, 0).max(0);
      let verdict = sw_emergmonitor_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sw_emergence_monitorings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("涌现行为监测 {} → {}", agent,
          match verdict {
            "bad" => "集体振荡无人察",
            "mid" => "监测覆盖不全",
            "good" => "涌现监测完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sw_emergence_monitorings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("涌现行为监测扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sw_emergence_monitoring_get, agentos_sw_emergence_monitoring_set, "sw_emergmonitor_policy", sw_emergmonitor_value);

#[tauri::command]
pub fn agentos_sw_emergence_monitoring_manage(app: AppHandle, action: String,
  agent: String, behaviors: String, monitored: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sw_emergmonitor_manage(s, &action, &agent, &behaviors, &monitored)?;
    sw_emergmonitor_value(s, Some(last))
  })
}


// ---------- §108-7 涌现死锁检出 ----------
/// 涌现死锁检出判定（纯逻辑）。
pub fn sw_deadlockdetect_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sw_deadlockdetect_value, "sw_deadlockdetect_policy",
  "SELECT agent, stalls, detected,verdict \
   FROM sw_emergent_deadlock_detects ORDER BY created_at_ms DESC LIMIT 40",
  "涌现死锁检出", "涌现死锁检出未启用");
fn sw_deadlockdetect_manage(s: &Store, action: &str, agent: &str, stalls: &str, detected: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(stalls, 0).max(0);
      let b = pi(detected, 0).max(0);
      let verdict = sw_deadlockdetect_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sw_emergent_deadlock_detects VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("涌现死锁检出 {} → {}", agent,
          match verdict {
            "bad" => "互等停滞无告警",
            "mid" => "检出覆盖不全",
            "good" => "死锁检出完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sw_emergent_deadlock_detects")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("涌现死锁检出扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sw_emergent_deadlock_detect_get, agentos_sw_emergent_deadlock_detect_set, "sw_deadlockdetect_policy", sw_deadlockdetect_value);

#[tauri::command]
pub fn agentos_sw_emergent_deadlock_detect_manage(app: AppHandle, action: String,
  agent: String, stalls: String, detected: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sw_deadlockdetect_manage(s, &action, &agent, &stalls, &detected)?;
    sw_deadlockdetect_value(s, Some(last))
  })
}


// ---------- §108-8 分层群体角色 ----------
/// 分层群体角色判定（纯逻辑）。
pub fn sw_layeredswarm_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sw_layeredswarm_value, "sw_layeredswarm_policy",
  "SELECT agent, agents, layered,verdict \
   FROM sw_layered_swarm_roles ORDER BY created_at_ms DESC LIMIT 40",
  "分层群体角色", "分层群体角色未启用");
fn sw_layeredswarm_manage(s: &Store, action: &str, agent: &str, agents: &str, layered: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(agents, 0).max(0);
      let b = pi(layered, 0).max(0);
      let verdict = sw_layeredswarm_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sw_layered_swarm_roles VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("分层群体角色 {} → {}", agent,
          match verdict {
            "bad" => "同质群体无分工",
            "mid" => "分层覆盖不全",
            "good" => "分层群体完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sw_layered_swarm_roles")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("分层群体角色扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sw_layered_swarm_roles_get, agentos_sw_layered_swarm_roles_set, "sw_layeredswarm_policy", sw_layeredswarm_value);

#[tauri::command]
pub fn agentos_sw_layered_swarm_roles_manage(app: AppHandle, action: String,
  agent: String, agents: String, layered: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sw_layeredswarm_manage(s, &action, &agent, &agents, &layered)?;
    sw_layeredswarm_value(s, Some(last))
  })
}


// ---------- §108-9 混合协调机制 ----------
/// 混合协调机制判定（纯逻辑）。
pub fn sw_hybridcoord_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sw_hybridcoord_value, "sw_hybridcoord_policy",
  "SELECT agent, workflows, hybrid,verdict \
   FROM sw_hybrid_coordination_mixes ORDER BY created_at_ms DESC LIMIT 40",
  "混合协调机制", "混合协调机制未启用");
fn sw_hybridcoord_manage(s: &Store, action: &str, agent: &str, workflows: &str, hybrid: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(workflows, 0).max(0);
      let b = pi(hybrid, 0).max(0);
      let verdict = sw_hybridcoord_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sw_hybrid_coordination_mixes VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("混合协调机制 {} → {}", agent,
          match verdict {
            "bad" => "单机制失效全崩",
            "mid" => "混合覆盖不全",
            "good" => "混合协调完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sw_hybrid_coordination_mixes")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("混合协调机制扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sw_hybrid_coordination_mix_get, agentos_sw_hybrid_coordination_mix_set, "sw_hybridcoord_policy", sw_hybridcoord_value);

#[tauri::command]
pub fn agentos_sw_hybrid_coordination_mix_manage(app: AppHandle, action: String,
  agent: String, workflows: String, hybrid: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sw_hybridcoord_manage(s, &action, &agent, &workflows, &hybrid)?;
    sw_hybridcoord_value(s, Some(last))
  })
}


// ---------- §108-10 群体生命周期 ----------
/// 群体生命周期判定（纯逻辑）。
pub fn sw_population_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sw_population_value, "sw_population_policy",
  "SELECT agent, agents, governed,verdict \
   FROM sw_population_lifecycles ORDER BY created_at_ms DESC LIMIT 40",
  "群体生命周期", "群体生命周期未启用");
fn sw_population_manage(s: &Store, action: &str, agent: &str, agents: &str, governed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(agents, 0).max(0);
      let b = pi(governed, 0).max(0);
      let verdict = sw_population_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sw_population_lifecycles VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("群体生命周期 {} → {}", agent,
          match verdict {
            "bad" => "群体无限增殖",
            "mid" => "受控覆盖不全",
            "good" => "生命周期完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sw_population_lifecycles")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("群体生命周期扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sw_population_lifecycle_get, agentos_sw_population_lifecycle_set, "sw_population_policy", sw_population_value);

#[tauri::command]
pub fn agentos_sw_population_lifecycle_manage(app: AppHandle, action: String,
  agent: String, agents: String, governed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sw_population_manage(s, &action, &agent, &agents, &governed)?;
    sw_population_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn sw_stigmergy_round106() {
    assert_eq!(sw_stigmergy_verdict(20, 14), "bad");
    assert_eq!(sw_stigmergy_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sw_stigmergy_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sw_stigmergy_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sw_pherodecay_round106() {
    assert_eq!(sw_pherodecay_verdict(20, 14), "bad");
    assert_eq!(sw_pherodecay_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sw_pherodecay_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sw_pherodecay_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sw_quorum_round106() {
    assert_eq!(sw_quorum_verdict(20, 14), "bad");
    assert_eq!(sw_quorum_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sw_quorum_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sw_quorum_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sw_worksteal_round106() {
    assert_eq!(sw_worksteal_verdict(20, 14), "bad");
    assert_eq!(sw_worksteal_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sw_worksteal_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sw_worksteal_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sw_thresholdalloc_round106() {
    assert_eq!(sw_thresholdalloc_verdict(20, 14), "bad");
    assert_eq!(sw_thresholdalloc_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sw_thresholdalloc_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sw_thresholdalloc_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sw_emergmonitor_round106() {
    assert_eq!(sw_emergmonitor_verdict(20, 14), "bad");
    assert_eq!(sw_emergmonitor_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sw_emergmonitor_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sw_emergmonitor_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sw_deadlockdetect_round106() {
    assert_eq!(sw_deadlockdetect_verdict(20, 14), "bad");
    assert_eq!(sw_deadlockdetect_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sw_deadlockdetect_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sw_deadlockdetect_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sw_layeredswarm_round106() {
    assert_eq!(sw_layeredswarm_verdict(20, 14), "bad");
    assert_eq!(sw_layeredswarm_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sw_layeredswarm_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sw_layeredswarm_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sw_hybridcoord_round106() {
    assert_eq!(sw_hybridcoord_verdict(20, 14), "bad");
    assert_eq!(sw_hybridcoord_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sw_hybridcoord_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sw_hybridcoord_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sw_population_round106() {
    assert_eq!(sw_population_verdict(20, 14), "bad");
    assert_eq!(sw_population_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sw_population_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sw_population_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
