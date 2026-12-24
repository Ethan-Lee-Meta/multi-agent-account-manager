//! 第93轮（2026-12-24，§95 十项）：观察掩码、批量掩码保缓存、掩码窗口调优、轨迹拉长检出、动作保持压缩、缺失历史鲁棒、观察占比监控、混合压缩策略、失败信号保留、摘要缓存敌意。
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


// ---------- §95-1 观察掩码 ----------
/// 观察掩码判定（纯逻辑）。
pub fn oc_masking_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(oc_masking_value, "oc_masking_policy",
  "SELECT agent, observations, masked,verdict \
   FROM oc_observation_maskings ORDER BY created_at_ms DESC LIMIT 40",
  "观察掩码", "观察掩码未启用");
fn oc_masking_manage(s: &Store, action: &str, agent: &str, observations: &str, masked: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(observations, 0).max(0);
      let b = pi(masked, 0).max(0);
      let verdict = oc_masking_verdict(a, b);
      s.conn.execute(
        "INSERT INTO oc_observation_maskings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("观察掩码 {} → {}", agent,
          match verdict {
            "bad" => "原始观察淹没上下文",
            "mid" => "掩码覆盖不全",
            "good" => "观察掩码完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM oc_observation_maskings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("观察掩码扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_oc_observation_masking_get, agentos_oc_observation_masking_set, "oc_masking_policy", oc_masking_value);

#[tauri::command]
pub fn agentos_oc_observation_masking_manage(app: AppHandle, action: String,
  agent: String, observations: String, masked: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = oc_masking_manage(s, &action, &agent, &observations, &masked)?;
    oc_masking_value(s, Some(last))
  })
}


// ---------- §95-2 批量掩码保缓存 ----------
/// 批量掩码保缓存判定（纯逻辑）。
pub fn oc_batchmask_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(oc_batchmask_value, "oc_batchmask_policy",
  "SELECT agent, batches, preserved,verdict \
   FROM oc_batched_maskings ORDER BY created_at_ms DESC LIMIT 40",
  "批量掩码保缓存", "批量掩码保缓存未启用");
fn oc_batchmask_manage(s: &Store, action: &str, agent: &str, batches: &str, preserved: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(batches, 0).max(0);
      let b = pi(preserved, 0).max(0);
      let verdict = oc_batchmask_verdict(a, b);
      s.conn.execute(
        "INSERT INTO oc_batched_maskings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("批量掩码保缓存 {} → {}", agent,
          match verdict {
            "bad" => "逐步改写毁前缀缓存",
            "mid" => "批量掩码不全",
            "good" => "批量掩码完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM oc_batched_maskings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("批量掩码保缓存扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_oc_batched_masking_get, agentos_oc_batched_masking_set, "oc_batchmask_policy", oc_batchmask_value);

#[tauri::command]
pub fn agentos_oc_batched_masking_manage(app: AppHandle, action: String,
  agent: String, batches: String, preserved: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = oc_batchmask_manage(s, &action, &agent, &batches, &preserved)?;
    oc_batchmask_value(s, Some(last))
  })
}


// ---------- §95-3 掩码窗口调优 ----------
/// 掩码窗口调优判定（纯逻辑）。
pub fn oc_window_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(oc_window_value, "oc_window_policy",
  "SELECT agent, agents, tuned,verdict \
   FROM oc_masking_windows ORDER BY created_at_ms DESC LIMIT 40",
  "掩码窗口调优", "掩码窗口调优未启用");
fn oc_window_manage(s: &Store, action: &str, agent: &str, agents: &str, tuned: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(agents, 0).max(0);
      let b = pi(tuned, 0).max(0);
      let verdict = oc_window_verdict(a, b);
      s.conn.execute(
        "INSERT INTO oc_masking_windows VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("掩码窗口调优 {} → {}", agent,
          match verdict {
            "bad" => "照搬他人窗口参数",
            "mid" => "窗口调优不全",
            "good" => "掩码窗口完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM oc_masking_windows")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("掩码窗口调优扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_oc_masking_window_get, agentos_oc_masking_window_set, "oc_window_policy", oc_window_value);

#[tauri::command]
pub fn agentos_oc_masking_window_manage(app: AppHandle, action: String,
  agent: String, agents: String, tuned: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = oc_window_manage(s, &action, &agent, &agents, &tuned)?;
    oc_window_value(s, Some(last))
  })
}


// ---------- §95-4 轨迹拉长检出 ----------
/// 轨迹拉长检出判定（纯逻辑）。
pub fn oc_elongation_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(oc_elongation_value, "oc_elongation_policy",
  "SELECT agent, trajectories, detected,verdict \
   FROM oc_trajectory_elongations ORDER BY created_at_ms DESC LIMIT 40",
  "轨迹拉长检出", "轨迹拉长检出未启用");
fn oc_elongation_manage(s: &Store, action: &str, agent: &str, trajectories: &str, detected: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(trajectories, 0).max(0);
      let b = pi(detected, 0).max(0);
      let verdict = oc_elongation_verdict(a, b);
      s.conn.execute(
        "INSERT INTO oc_trajectory_elongations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("轨迹拉长检出 {} → {}", agent,
          match verdict {
            "bad" => "摘要抹掉失败信号",
            "mid" => "拉长检出不全",
            "good" => "轨迹拉长检出完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM oc_trajectory_elongations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("轨迹拉长检出扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_oc_trajectory_elongation_get, agentos_oc_trajectory_elongation_set, "oc_elongation_policy", oc_elongation_value);

#[tauri::command]
pub fn agentos_oc_trajectory_elongation_manage(app: AppHandle, action: String,
  agent: String, trajectories: String, detected: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = oc_elongation_manage(s, &action, &agent, &trajectories, &detected)?;
    oc_elongation_value(s, Some(last))
  })
}


// ---------- §95-5 动作保持压缩 ----------
/// 动作保持压缩判定（纯逻辑）。
pub fn oc_actionkeep_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(oc_actionkeep_value, "oc_actionkeep_policy",
  "SELECT agent, steps, preserved,verdict \
   FROM oc_action_preservings ORDER BY created_at_ms DESC LIMIT 40",
  "动作保持压缩", "动作保持压缩未启用");
fn oc_actionkeep_manage(s: &Store, action: &str, agent: &str, steps: &str, preserved: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(steps, 0).max(0);
      let b = pi(preserved, 0).max(0);
      let verdict = oc_actionkeep_verdict(a, b);
      s.conn.execute(
        "INSERT INTO oc_action_preservings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("动作保持压缩 {} → {}", agent,
          match verdict {
            "bad" => "压缩改变决策",
            "mid" => "动作保持不全",
            "good" => "动作保持完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM oc_action_preservings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("动作保持压缩扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_oc_action_preserving_get, agentos_oc_action_preserving_set, "oc_actionkeep_policy", oc_actionkeep_value);

#[tauri::command]
pub fn agentos_oc_action_preserving_manage(app: AppHandle, action: String,
  agent: String, steps: String, preserved: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = oc_actionkeep_manage(s, &action, &agent, &steps, &preserved)?;
    oc_actionkeep_value(s, Some(last))
  })
}


// ---------- §95-6 缺失历史鲁棒 ----------
/// 缺失历史鲁棒判定（纯逻辑）。
pub fn oc_missinghist_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(oc_missinghist_value, "oc_missinghist_policy",
  "SELECT agent, trials, succeeded,verdict \
   FROM oc_missing_histories ORDER BY created_at_ms DESC LIMIT 40",
  "缺失历史鲁棒", "缺失历史鲁棒未启用");
fn oc_missinghist_manage(s: &Store, action: &str, agent: &str, trials: &str, succeeded: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(trials, 0).max(0);
      let b = pi(succeeded, 0).max(0);
      let verdict = oc_missinghist_verdict(a, b);
      s.conn.execute(
        "INSERT INTO oc_missing_histories VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("缺失历史鲁棒 {} → {}", agent,
          match verdict {
            "bad" => "缺历史即崩溃",
            "mid" => "鲁棒覆盖不全",
            "good" => "缺失历史鲁棒完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM oc_missing_histories")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("缺失历史鲁棒扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_oc_missing_history_get, agentos_oc_missing_history_set, "oc_missinghist_policy", oc_missinghist_value);

#[tauri::command]
pub fn agentos_oc_missing_history_manage(app: AppHandle, action: String,
  agent: String, trials: String, succeeded: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = oc_missinghist_manage(s, &action, &agent, &trials, &succeeded)?;
    oc_missinghist_value(s, Some(last))
  })
}


// ---------- §95-7 观察占比监控 ----------
/// 观察占比监控判定（纯逻辑）。
pub fn oc_obsshare_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(oc_obsshare_value, "oc_obsshare_policy",
  "SELECT agent, turns, controlled,verdict \
   FROM oc_observation_shares ORDER BY created_at_ms DESC LIMIT 40",
  "观察占比监控", "观察占比监控未启用");
fn oc_obsshare_manage(s: &Store, action: &str, agent: &str, turns: &str, controlled: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(turns, 0).max(0);
      let b = pi(controlled, 0).max(0);
      let verdict = oc_obsshare_verdict(a, b);
      s.conn.execute(
        "INSERT INTO oc_observation_shares VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("观察占比监控 {} → {}", agent,
          match verdict {
            "bad" => "观察占九成上下文",
            "mid" => "占比监控不全",
            "good" => "观察占比完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM oc_observation_shares")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("观察占比监控扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_oc_observation_share_get, agentos_oc_observation_share_set, "oc_obsshare_policy", oc_obsshare_value);

#[tauri::command]
pub fn agentos_oc_observation_share_manage(app: AppHandle, action: String,
  agent: String, turns: String, controlled: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = oc_obsshare_manage(s, &action, &agent, &turns, &controlled)?;
    oc_obsshare_value(s, Some(last))
  })
}


// ---------- §95-8 混合压缩策略 ----------
/// 混合压缩策略判定（纯逻辑）。
pub fn oc_hybrid_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(oc_hybrid_value, "oc_hybrid_policy",
  "SELECT agent, sessions, hybrid,verdict \
   FROM oc_hybrid_compactions ORDER BY created_at_ms DESC LIMIT 40",
  "混合压缩策略", "混合压缩策略未启用");
fn oc_hybrid_manage(s: &Store, action: &str, agent: &str, sessions: &str, hybrid: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(sessions, 0).max(0);
      let b = pi(hybrid, 0).max(0);
      let verdict = oc_hybrid_verdict(a, b);
      s.conn.execute(
        "INSERT INTO oc_hybrid_compactions VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("混合压缩策略 {} → {}", agent,
          match verdict {
            "bad" => "单一策略硬套",
            "mid" => "混合覆盖不全",
            "good" => "混合压缩完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM oc_hybrid_compactions")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("混合压缩策略扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_oc_hybrid_compaction_get, agentos_oc_hybrid_compaction_set, "oc_hybrid_policy", oc_hybrid_value);

#[tauri::command]
pub fn agentos_oc_hybrid_compaction_manage(app: AppHandle, action: String,
  agent: String, sessions: String, hybrid: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = oc_hybrid_manage(s, &action, &agent, &sessions, &hybrid)?;
    oc_hybrid_value(s, Some(last))
  })
}


// ---------- §95-9 失败信号保留 ----------
/// 失败信号保留判定（纯逻辑）。
pub fn oc_failsignal_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(oc_failsignal_value, "oc_failsignal_policy",
  "SELECT agent, failures, kept,verdict \
   FROM oc_failure_signal_keeps ORDER BY created_at_ms DESC LIMIT 40",
  "失败信号保留", "失败信号保留未启用");
fn oc_failsignal_manage(s: &Store, action: &str, agent: &str, failures: &str, kept: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(failures, 0).max(0);
      let b = pi(kept, 0).max(0);
      let verdict = oc_failsignal_verdict(a, b);
      s.conn.execute(
        "INSERT INTO oc_failure_signal_keeps VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("失败信号保留 {} → {}", agent,
          match verdict {
            "bad" => "失败证据被摘要抹平",
            "mid" => "保留覆盖不全",
            "good" => "失败信号保留完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM oc_failure_signal_keeps")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("失败信号保留扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_oc_failure_signal_keep_get, agentos_oc_failure_signal_keep_set, "oc_failsignal_policy", oc_failsignal_value);

#[tauri::command]
pub fn agentos_oc_failure_signal_keep_manage(app: AppHandle, action: String,
  agent: String, failures: String, kept: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = oc_failsignal_manage(s, &action, &agent, &failures, &kept)?;
    oc_failsignal_value(s, Some(last))
  })
}


// ---------- §95-10 摘要缓存敌意 ----------
/// 摘要缓存敌意判定（纯逻辑）。
pub fn oc_cachehostile_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(oc_cachehostile_value, "oc_cachehostile_policy",
  "SELECT agent, summaries, friendly,verdict \
   FROM oc_cache_hostile_summaries ORDER BY created_at_ms DESC LIMIT 40",
  "摘要缓存敌意", "摘要缓存敌意未启用");
fn oc_cachehostile_manage(s: &Store, action: &str, agent: &str, summaries: &str, friendly: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(summaries, 0).max(0);
      let b = pi(friendly, 0).max(0);
      let verdict = oc_cachehostile_verdict(a, b);
      s.conn.execute(
        "INSERT INTO oc_cache_hostile_summaries VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("摘要缓存敌意 {} → {}", agent,
          match verdict {
            "bad" => "摘要毁缓存还收费",
            "mid" => "友好覆盖不全",
            "good" => "摘要缓存完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM oc_cache_hostile_summaries")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("摘要缓存敌意扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_oc_cache_hostile_summary_get, agentos_oc_cache_hostile_summary_set, "oc_cachehostile_policy", oc_cachehostile_value);

#[tauri::command]
pub fn agentos_oc_cache_hostile_summary_manage(app: AppHandle, action: String,
  agent: String, summaries: String, friendly: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = oc_cachehostile_manage(s, &action, &agent, &summaries, &friendly)?;
    oc_cachehostile_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn oc_masking_round93() {
    assert_eq!(oc_masking_verdict(20, 14), "bad");
    assert_eq!(oc_masking_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = oc_masking_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = oc_masking_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn oc_batchmask_round93() {
    assert_eq!(oc_batchmask_verdict(20, 14), "bad");
    assert_eq!(oc_batchmask_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = oc_batchmask_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = oc_batchmask_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn oc_window_round93() {
    assert_eq!(oc_window_verdict(20, 14), "bad");
    assert_eq!(oc_window_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = oc_window_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = oc_window_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn oc_elongation_round93() {
    assert_eq!(oc_elongation_verdict(20, 14), "bad");
    assert_eq!(oc_elongation_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = oc_elongation_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = oc_elongation_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn oc_actionkeep_round93() {
    assert_eq!(oc_actionkeep_verdict(20, 14), "bad");
    assert_eq!(oc_actionkeep_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = oc_actionkeep_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = oc_actionkeep_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn oc_missinghist_round93() {
    assert_eq!(oc_missinghist_verdict(20, 14), "bad");
    assert_eq!(oc_missinghist_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = oc_missinghist_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = oc_missinghist_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn oc_obsshare_round93() {
    assert_eq!(oc_obsshare_verdict(20, 14), "bad");
    assert_eq!(oc_obsshare_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = oc_obsshare_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = oc_obsshare_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn oc_hybrid_round93() {
    assert_eq!(oc_hybrid_verdict(20, 14), "bad");
    assert_eq!(oc_hybrid_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = oc_hybrid_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = oc_hybrid_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn oc_failsignal_round93() {
    assert_eq!(oc_failsignal_verdict(20, 14), "bad");
    assert_eq!(oc_failsignal_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = oc_failsignal_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = oc_failsignal_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn oc_cachehostile_round93() {
    assert_eq!(oc_cachehostile_verdict(20, 14), "bad");
    assert_eq!(oc_cachehostile_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = oc_cachehostile_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = oc_cachehostile_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
