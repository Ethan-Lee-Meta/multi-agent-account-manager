//! 第92轮（2026-12-24，§94 十项）：分层目标分解、显式重规划环、里程碑验证门、目标漂移防护、前瞻价值规划、滚动有限承诺、目标锚定、约束持续追踪、可靠性时域、子规划错误拦截。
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


// ---------- §94-1 分层目标分解 ----------
/// 分层目标分解判定（纯逻辑）。
pub fn lh_hierarchy_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(lh_hierarchy_value, "lh_hierarchy_policy",
  "SELECT agent, tasks, decomposed,verdict \
   FROM lh_hierarchical_decompositions ORDER BY created_at_ms DESC LIMIT 40",
  "分层目标分解", "分层目标分解未启用");
fn lh_hierarchy_manage(s: &Store, action: &str, agent: &str, tasks: &str, decomposed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tasks, 0).max(0);
      let b = pi(decomposed, 0).max(0);
      let verdict = lh_hierarchy_verdict(a, b);
      s.conn.execute(
        "INSERT INTO lh_hierarchical_decompositions VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("分层目标分解 {} → {}", agent,
          match verdict {
            "bad" => "单层计划硬扛长程",
            "mid" => "分解覆盖不全",
            "good" => "分层分解完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM lh_hierarchical_decompositions")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("分层目标分解扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_lh_hierarchical_decomposition_get, agentos_lh_hierarchical_decomposition_set, "lh_hierarchy_policy", lh_hierarchy_value);

#[tauri::command]
pub fn agentos_lh_hierarchical_decomposition_manage(app: AppHandle, action: String,
  agent: String, tasks: String, decomposed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = lh_hierarchy_manage(s, &action, &agent, &tasks, &decomposed)?;
    lh_hierarchy_value(s, Some(last))
  })
}


// ---------- §94-2 显式重规划环 ----------
/// 显式重规划环判定（纯逻辑）。
pub fn lh_replan_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(lh_replan_value, "lh_replan_policy",
  "SELECT agent, deviations, replanned,verdict \
   FROM lh_replanning_loops ORDER BY created_at_ms DESC LIMIT 40",
  "显式重规划环", "显式重规划环未启用");
fn lh_replan_manage(s: &Store, action: &str, agent: &str, deviations: &str, replanned: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(deviations, 0).max(0);
      let b = pi(replanned, 0).max(0);
      let verdict = lh_replan_verdict(a, b);
      s.conn.execute(
        "INSERT INTO lh_replanning_loops VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("显式重规划环 {} → {}", agent,
          match verdict {
            "bad" => "偏离计划硬走到底",
            "mid" => "重规划覆盖不全",
            "good" => "重规划环完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM lh_replanning_loops")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("显式重规划环扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_lh_replanning_loop_get, agentos_lh_replanning_loop_set, "lh_replan_policy", lh_replan_value);

#[tauri::command]
pub fn agentos_lh_replanning_loop_manage(app: AppHandle, action: String,
  agent: String, deviations: String, replanned: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = lh_replan_manage(s, &action, &agent, &deviations, &replanned)?;
    lh_replan_value(s, Some(last))
  })
}


// ---------- §94-3 里程碑验证门 ----------
/// 里程碑验证门判定（纯逻辑）。
pub fn lh_milestone_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(lh_milestone_value, "lh_milestone_policy",
  "SELECT agent, milestones, gated,verdict \
   FROM lh_milestone_gates ORDER BY created_at_ms DESC LIMIT 40",
  "里程碑验证门", "里程碑验证门未启用");
fn lh_milestone_manage(s: &Store, action: &str, agent: &str, milestones: &str, gated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(milestones, 0).max(0);
      let b = pi(gated, 0).max(0);
      let verdict = lh_milestone_verdict(a, b);
      s.conn.execute(
        "INSERT INTO lh_milestone_gates VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("里程碑验证门 {} → {}", agent,
          match verdict {
            "bad" => "无验收一路狂奔",
            "mid" => "里程碑门不全",
            "good" => "里程碑门完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM lh_milestone_gates")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("里程碑验证门扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_lh_milestone_gate_get, agentos_lh_milestone_gate_set, "lh_milestone_policy", lh_milestone_value);

#[tauri::command]
pub fn agentos_lh_milestone_gate_manage(app: AppHandle, action: String,
  agent: String, milestones: String, gated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = lh_milestone_manage(s, &action, &agent, &milestones, &gated)?;
    lh_milestone_value(s, Some(last))
  })
}


// ---------- §94-4 目标漂移防护 ----------
/// 目标漂移防护判定（纯逻辑）。
pub fn lh_drift_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(lh_drift_value, "lh_drift_policy",
  "SELECT agent, trajectories, aligned,verdict \
   FROM lh_goal_drift_guards ORDER BY created_at_ms DESC LIMIT 40",
  "目标漂移防护", "目标漂移防护未启用");
fn lh_drift_manage(s: &Store, action: &str, agent: &str, trajectories: &str, aligned: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(trajectories, 0).max(0);
      let b = pi(aligned, 0).max(0);
      let verdict = lh_drift_verdict(a, b);
      s.conn.execute(
        "INSERT INTO lh_goal_drift_guards VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("目标漂移防护 {} → {}", agent,
          match verdict {
            "bad" => "继承弱轨迹漂移",
            "mid" => "漂移防护不全",
            "good" => "目标漂移防护完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM lh_goal_drift_guards")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("目标漂移防护扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_lh_goal_drift_guard_get, agentos_lh_goal_drift_guard_set, "lh_drift_policy", lh_drift_value);

#[tauri::command]
pub fn agentos_lh_goal_drift_guard_manage(app: AppHandle, action: String,
  agent: String, trajectories: String, aligned: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = lh_drift_manage(s, &action, &agent, &trajectories, &aligned)?;
    lh_drift_value(s, Some(last))
  })
}


// ---------- §94-5 前瞻价值规划 ----------
/// 前瞻价值规划判定（纯逻辑）。
pub fn lh_lookahead_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(lh_lookahead_value, "lh_lookahead_policy",
  "SELECT agent, decisions, lookahead,verdict \
   FROM lh_lookahead_plannings ORDER BY created_at_ms DESC LIMIT 40",
  "前瞻价值规划", "前瞻价值规划未启用");
fn lh_lookahead_manage(s: &Store, action: &str, agent: &str, decisions: &str, lookahead: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(decisions, 0).max(0);
      let b = pi(lookahead, 0).max(0);
      let verdict = lh_lookahead_verdict(a, b);
      s.conn.execute(
        "INSERT INTO lh_lookahead_plannings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("前瞻价值规划 {} → {}", agent,
          match verdict {
            "bad" => "贪心短视承诺",
            "mid" => "前瞻覆盖不全",
            "good" => "前瞻规划完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM lh_lookahead_plannings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("前瞻价值规划扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_lh_lookahead_planning_get, agentos_lh_lookahead_planning_set, "lh_lookahead_policy", lh_lookahead_value);

#[tauri::command]
pub fn agentos_lh_lookahead_planning_manage(app: AppHandle, action: String,
  agent: String, decisions: String, lookahead: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = lh_lookahead_manage(s, &action, &agent, &decisions, &lookahead)?;
    lh_lookahead_value(s, Some(last))
  })
}


// ---------- §94-6 滚动有限承诺 ----------
/// 滚动有限承诺判定（纯逻辑）。
pub fn lh_commit_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(lh_commit_value, "lh_commit_policy",
  "SELECT agent, plans, bounded,verdict \
   FROM lh_receding_commitments ORDER BY created_at_ms DESC LIMIT 40",
  "滚动有限承诺", "滚动有限承诺未启用");
fn lh_commit_manage(s: &Store, action: &str, agent: &str, plans: &str, bounded: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(plans, 0).max(0);
      let b = pi(bounded, 0).max(0);
      let verdict = lh_commit_verdict(a, b);
      s.conn.execute(
        "INSERT INTO lh_receding_commitments VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("滚动有限承诺 {} → {}", agent,
          match verdict {
            "bad" => "全程锁死不可改",
            "mid" => "有限承诺不全",
            "good" => "滚动承诺完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM lh_receding_commitments")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("滚动有限承诺扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_lh_receding_commitment_get, agentos_lh_receding_commitment_set, "lh_commit_policy", lh_commit_value);

#[tauri::command]
pub fn agentos_lh_receding_commitment_manage(app: AppHandle, action: String,
  agent: String, plans: String, bounded: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = lh_commit_manage(s, &action, &agent, &plans, &bounded)?;
    lh_commit_value(s, Some(last))
  })
}


// ---------- §94-7 目标锚定 ----------
/// 目标锚定判定（纯逻辑）。
pub fn lh_anchor_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(lh_anchor_value, "lh_anchor_policy",
  "SELECT agent, subtasks, anchored,verdict \
   FROM lh_goal_anchorings ORDER BY created_at_ms DESC LIMIT 40",
  "目标锚定", "目标锚定未启用");
fn lh_anchor_manage(s: &Store, action: &str, agent: &str, subtasks: &str, anchored: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(subtasks, 0).max(0);
      let b = pi(anchored, 0).max(0);
      let verdict = lh_anchor_verdict(a, b);
      s.conn.execute(
        "INSERT INTO lh_goal_anchorings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("目标锚定 {} → {}", agent,
          match verdict {
            "bad" => "子任务游离总目标",
            "mid" => "锚定覆盖不全",
            "good" => "目标锚定完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM lh_goal_anchorings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("目标锚定扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_lh_goal_anchoring_get, agentos_lh_goal_anchoring_set, "lh_anchor_policy", lh_anchor_value);

#[tauri::command]
pub fn agentos_lh_goal_anchoring_manage(app: AppHandle, action: String,
  agent: String, subtasks: String, anchored: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = lh_anchor_manage(s, &action, &agent, &subtasks, &anchored)?;
    lh_anchor_value(s, Some(last))
  })
}


// ---------- §94-8 约束持续追踪 ----------
/// 约束持续追踪判定（纯逻辑）。
pub fn lh_constraint_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(lh_constraint_value, "lh_constraint_policy",
  "SELECT agent, constraints, honored,verdict \
   FROM lh_constraint_trackings ORDER BY created_at_ms DESC LIMIT 40",
  "约束持续追踪", "约束持续追踪未启用");
fn lh_constraint_manage(s: &Store, action: &str, agent: &str, constraints: &str, honored: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(constraints, 0).max(0);
      let b = pi(honored, 0).max(0);
      let verdict = lh_constraint_verdict(a, b);
      s.conn.execute(
        "INSERT INTO lh_constraint_trackings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("约束持续追踪 {} → {}", agent,
          match verdict {
            "bad" => "约束在上下文仍被忘",
            "mid" => "约束追踪不全",
            "good" => "约束追踪完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM lh_constraint_trackings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("约束持续追踪扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_lh_constraint_tracking_get, agentos_lh_constraint_tracking_set, "lh_constraint_policy", lh_constraint_value);

#[tauri::command]
pub fn agentos_lh_constraint_tracking_manage(app: AppHandle, action: String,
  agent: String, constraints: String, honored: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = lh_constraint_manage(s, &action, &agent, &constraints, &honored)?;
    lh_constraint_value(s, Some(last))
  })
}


// ---------- §94-9 可靠性时域 ----------
/// 可靠性时域判定（纯逻辑）。
pub fn lh_horizon_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(lh_horizon_value, "lh_horizon_policy",
  "SELECT agent, tasks, reliable,verdict \
   FROM lh_reliability_horizons ORDER BY created_at_ms DESC LIMIT 40",
  "可靠性时域", "可靠性时域未启用");
fn lh_horizon_manage(s: &Store, action: &str, agent: &str, tasks: &str, reliable: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tasks, 0).max(0);
      let b = pi(reliable, 0).max(0);
      let verdict = lh_horizon_verdict(a, b);
      s.conn.execute(
        "INSERT INTO lh_reliability_horizons VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("可靠性时域 {} → {}", agent,
          match verdict {
            "bad" => "超时域硬接任务",
            "mid" => "时域评估不全",
            "good" => "可靠性时域完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM lh_reliability_horizons")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("可靠性时域扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_lh_reliability_horizon_get, agentos_lh_reliability_horizon_set, "lh_horizon_policy", lh_horizon_value);

#[tauri::command]
pub fn agentos_lh_reliability_horizon_manage(app: AppHandle, action: String,
  agent: String, tasks: String, reliable: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = lh_horizon_manage(s, &action, &agent, &tasks, &reliable)?;
    lh_horizon_value(s, Some(last))
  })
}


// ---------- §94-10 子规划错误拦截 ----------
/// 子规划错误拦截判定（纯逻辑）。
pub fn lh_subplan_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(lh_subplan_value, "lh_subplan_policy",
  "SELECT agent, errors, caught,verdict \
   FROM lh_subplanning_errors ORDER BY created_at_ms DESC LIMIT 40",
  "子规划错误拦截", "子规划错误拦截未启用");
fn lh_subplan_manage(s: &Store, action: &str, agent: &str, errors: &str, caught: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(errors, 0).max(0);
      let b = pi(caught, 0).max(0);
      let verdict = lh_subplan_verdict(a, b);
      s.conn.execute(
        "INSERT INTO lh_subplanning_errors VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("子规划错误拦截 {} → {}", agent,
          match verdict {
            "bad" => "早期错误路径依赖放大",
            "mid" => "拦截覆盖不全",
            "good" => "子规划拦截完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM lh_subplanning_errors")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("子规划错误拦截扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_lh_subplanning_error_get, agentos_lh_subplanning_error_set, "lh_subplan_policy", lh_subplan_value);

#[tauri::command]
pub fn agentos_lh_subplanning_error_manage(app: AppHandle, action: String,
  agent: String, errors: String, caught: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = lh_subplan_manage(s, &action, &agent, &errors, &caught)?;
    lh_subplan_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn lh_hierarchy_round92() {
    assert_eq!(lh_hierarchy_verdict(20, 14), "bad");
    assert_eq!(lh_hierarchy_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = lh_hierarchy_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = lh_hierarchy_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn lh_replan_round92() {
    assert_eq!(lh_replan_verdict(20, 14), "bad");
    assert_eq!(lh_replan_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = lh_replan_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = lh_replan_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn lh_milestone_round92() {
    assert_eq!(lh_milestone_verdict(20, 14), "bad");
    assert_eq!(lh_milestone_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = lh_milestone_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = lh_milestone_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn lh_drift_round92() {
    assert_eq!(lh_drift_verdict(20, 14), "bad");
    assert_eq!(lh_drift_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = lh_drift_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = lh_drift_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn lh_lookahead_round92() {
    assert_eq!(lh_lookahead_verdict(20, 14), "bad");
    assert_eq!(lh_lookahead_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = lh_lookahead_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = lh_lookahead_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn lh_commit_round92() {
    assert_eq!(lh_commit_verdict(20, 14), "bad");
    assert_eq!(lh_commit_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = lh_commit_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = lh_commit_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn lh_anchor_round92() {
    assert_eq!(lh_anchor_verdict(20, 14), "bad");
    assert_eq!(lh_anchor_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = lh_anchor_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = lh_anchor_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn lh_constraint_round92() {
    assert_eq!(lh_constraint_verdict(20, 14), "bad");
    assert_eq!(lh_constraint_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = lh_constraint_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = lh_constraint_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn lh_horizon_round92() {
    assert_eq!(lh_horizon_verdict(20, 14), "bad");
    assert_eq!(lh_horizon_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = lh_horizon_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = lh_horizon_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn lh_subplan_round92() {
    assert_eq!(lh_subplan_verdict(20, 14), "bad");
    assert_eq!(lh_subplan_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = lh_subplan_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = lh_subplan_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
