//! 第94轮（2026-12-24，§96 十项）：共识有效性、共识活性、拜占庭容忍、组规模上限、对手警告提示、终止投票、双面消息防护、辩论共识成本、约束复述核验、共识失败回退。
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


// ---------- §96-1 共识有效性 ----------
/// 共识有效性判定（纯逻辑）。
pub fn cs_validity_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(cs_validity_value, "cs_validity_policy",
  "SELECT agent, runs, valid,verdict \
   FROM cs_consensus_validities ORDER BY created_at_ms DESC LIMIT 40",
  "共识有效性", "共识有效性未启用");
fn cs_validity_manage(s: &Store, action: &str, agent: &str, runs: &str, valid: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(runs, 0).max(0);
      let b = pi(valid, 0).max(0);
      let verdict = cs_validity_verdict(a, b);
      s.conn.execute(
        "INSERT INTO cs_consensus_validities VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("共识有效性 {} → {}", agent,
          match verdict {
            "bad" => "达成无效共识",
            "mid" => "有效性不全",
            "good" => "共识有效性完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cs_consensus_validities")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("共识有效性扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_cs_consensus_validity_get, agentos_cs_consensus_validity_set, "cs_validity_policy", cs_validity_value);

#[tauri::command]
pub fn agentos_cs_consensus_validity_manage(app: AppHandle, action: String,
  agent: String, runs: String, valid: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cs_validity_manage(s, &action, &agent, &runs, &valid)?;
    cs_validity_value(s, Some(last))
  })
}


// ---------- §96-2 共识活性 ----------
/// 共识活性判定（纯逻辑）。
pub fn cs_liveness_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(cs_liveness_value, "cs_liveness_policy",
  "SELECT agent, runs, converged,verdict \
   FROM cs_consensus_livenesses ORDER BY created_at_ms DESC LIMIT 40",
  "共识活性", "共识活性未启用");
fn cs_liveness_manage(s: &Store, action: &str, agent: &str, runs: &str, converged: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(runs, 0).max(0);
      let b = pi(converged, 0).max(0);
      let verdict = cs_liveness_verdict(a, b);
      s.conn.execute(
        "INSERT INTO cs_consensus_livenesses VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("共识活性 {} → {}", agent,
          match verdict {
            "bad" => "超时停滞无共识",
            "mid" => "活性覆盖不全",
            "good" => "共识活性完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cs_consensus_livenesses")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("共识活性扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_cs_consensus_liveness_get, agentos_cs_consensus_liveness_set, "cs_liveness_policy", cs_liveness_value);

#[tauri::command]
pub fn agentos_cs_consensus_liveness_manage(app: AppHandle, action: String,
  agent: String, runs: String, converged: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cs_liveness_manage(s, &action, &agent, &runs, &converged)?;
    cs_liveness_value(s, Some(last))
  })
}


// ---------- §96-3 拜占庭容忍 ----------
/// 拜占庭容忍判定（纯逻辑）。
pub fn cs_byzantine_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(cs_byzantine_value, "cs_byzantine_policy",
  "SELECT agent, runs, tolerated,verdict \
   FROM cs_byzantine_tolerances ORDER BY created_at_ms DESC LIMIT 40",
  "拜占庭容忍", "拜占庭容忍未启用");
fn cs_byzantine_manage(s: &Store, action: &str, agent: &str, runs: &str, tolerated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(runs, 0).max(0);
      let b = pi(tolerated, 0).max(0);
      let verdict = cs_byzantine_verdict(a, b);
      s.conn.execute(
        "INSERT INTO cs_byzantine_tolerances VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("拜占庭容忍 {} → {}", agent,
          match verdict {
            "bad" => "一恶意即崩共识",
            "mid" => "容忍覆盖不全",
            "good" => "拜占庭容忍完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cs_byzantine_tolerances")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("拜占庭容忍扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_cs_byzantine_tolerance_get, agentos_cs_byzantine_tolerance_set, "cs_byzantine_policy", cs_byzantine_value);

#[tauri::command]
pub fn agentos_cs_byzantine_tolerance_manage(app: AppHandle, action: String,
  agent: String, runs: String, tolerated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cs_byzantine_manage(s, &action, &agent, &runs, &tolerated)?;
    cs_byzantine_value(s, Some(last))
  })
}


// ---------- §96-4 组规模上限 ----------
/// 组规模上限判定（纯逻辑）。
pub fn cs_groupsize_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(cs_groupsize_value, "cs_groupsize_policy",
  "SELECT agent, groups, bounded,verdict \
   FROM cs_group_size_limits ORDER BY created_at_ms DESC LIMIT 40",
  "组规模上限", "组规模上限未启用");
fn cs_groupsize_manage(s: &Store, action: &str, agent: &str, groups: &str, bounded: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(groups, 0).max(0);
      let b = pi(bounded, 0).max(0);
      let verdict = cs_groupsize_verdict(a, b);
      s.conn.execute(
        "INSERT INTO cs_group_size_limits VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("组规模上限 {} → {}", agent,
          match verdict {
            "bad" => "组越大共识越烂",
            "mid" => "规模控制不全",
            "good" => "组规模完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cs_group_size_limits")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("组规模上限扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_cs_group_size_limit_get, agentos_cs_group_size_limit_set, "cs_groupsize_policy", cs_groupsize_value);

#[tauri::command]
pub fn agentos_cs_group_size_limit_manage(app: AppHandle, action: String,
  agent: String, groups: String, bounded: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cs_groupsize_manage(s, &action, &agent, &groups, &bounded)?;
    cs_groupsize_value(s, Some(last))
  })
}


// ---------- §96-5 对手警告提示 ----------
/// 对手警告提示判定（纯逻辑）。
pub fn cs_promptwarn_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(cs_promptwarn_value, "cs_promptwarn_policy",
  "SELECT agent, runs, unharmed,verdict \
   FROM cs_adversary_prompts ORDER BY created_at_ms DESC LIMIT 40",
  "对手警告提示", "对手警告提示未启用");
fn cs_promptwarn_manage(s: &Store, action: &str, agent: &str, runs: &str, unharmed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(runs, 0).max(0);
      let b = pi(unharmed, 0).max(0);
      let verdict = cs_promptwarn_verdict(a, b);
      s.conn.execute(
        "INSERT INTO cs_adversary_prompts VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("对手警告提示 {} → {}", agent,
          match verdict {
            "bad" => "警告反而拖慢共识",
            "mid" => "提示评估不全",
            "good" => "对手提示完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cs_adversary_prompts")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("对手警告提示扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_cs_adversary_prompt_get, agentos_cs_adversary_prompt_set, "cs_promptwarn_policy", cs_promptwarn_value);

#[tauri::command]
pub fn agentos_cs_adversary_prompt_manage(app: AppHandle, action: String,
  agent: String, runs: String, unharmed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cs_promptwarn_manage(s, &action, &agent, &runs, &unharmed)?;
    cs_promptwarn_value(s, Some(last))
  })
}


// ---------- §96-6 终止投票 ----------
/// 终止投票判定（纯逻辑）。
pub fn cs_termination_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(cs_termination_value, "cs_termination_policy",
  "SELECT agent, votes, quorate,verdict \
   FROM cs_termination_votes ORDER BY created_at_ms DESC LIMIT 40",
  "终止投票", "终止投票未启用");
fn cs_termination_manage(s: &Store, action: &str, agent: &str, votes: &str, quorate: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(votes, 0).max(0);
      let b = pi(quorate, 0).max(0);
      let verdict = cs_termination_verdict(a, b);
      s.conn.execute(
        "INSERT INTO cs_termination_votes VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("终止投票 {} → {}", agent,
          match verdict {
            "bad" => "未达门槛擅自终止",
            "mid" => "终止投票不全",
            "good" => "终止投票完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cs_termination_votes")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("终止投票扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_cs_termination_vote_get, agentos_cs_termination_vote_set, "cs_termination_policy", cs_termination_value);

#[tauri::command]
pub fn agentos_cs_termination_vote_manage(app: AppHandle, action: String,
  agent: String, votes: String, quorate: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cs_termination_manage(s, &action, &agent, &votes, &quorate)?;
    cs_termination_value(s, Some(last))
  })
}


// ---------- §96-7 双面消息防护 ----------
/// 双面消息防护判定（纯逻辑）。
pub fn cs_equivocation_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(cs_equivocation_value, "cs_equivocation_policy",
  "SELECT agent, messages, consistent,verdict \
   FROM cs_equivocation_guards ORDER BY created_at_ms DESC LIMIT 40",
  "双面消息防护", "双面消息防护未启用");
fn cs_equivocation_manage(s: &Store, action: &str, agent: &str, messages: &str, consistent: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(messages, 0).max(0);
      let b = pi(consistent, 0).max(0);
      let verdict = cs_equivocation_verdict(a, b);
      s.conn.execute(
        "INSERT INTO cs_equivocation_guards VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("双面消息防护 {} → {}", agent,
          match verdict {
            "bad" => "双面消息未检",
            "mid" => "防护覆盖不全",
            "good" => "双面防护完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cs_equivocation_guards")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("双面消息防护扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_cs_equivocation_guard_get, agentos_cs_equivocation_guard_set, "cs_equivocation_policy", cs_equivocation_value);

#[tauri::command]
pub fn agentos_cs_equivocation_guard_manage(app: AppHandle, action: String,
  agent: String, messages: String, consistent: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cs_equivocation_manage(s, &action, &agent, &messages, &consistent)?;
    cs_equivocation_value(s, Some(last))
  })
}


// ---------- §96-8 辩论共识成本 ----------
/// 辩论共识成本判定（纯逻辑）。
pub fn cs_debatecost_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(cs_debatecost_value, "cs_debatecost_policy",
  "SELECT agent, debates, beneficial,verdict \
   FROM cs_debate_costs ORDER BY created_at_ms DESC LIMIT 40",
  "辩论共识成本", "辩论共识成本未启用");
fn cs_debatecost_manage(s: &Store, action: &str, agent: &str, debates: &str, beneficial: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(debates, 0).max(0);
      let b = pi(beneficial, 0).max(0);
      let verdict = cs_debatecost_verdict(a, b);
      s.conn.execute(
        "INSERT INTO cs_debate_costs VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("辩论共识成本 {} → {}", agent,
          match verdict {
            "bad" => "无引导辩论反降质",
            "mid" => "成本评估不全",
            "good" => "辩论成本完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cs_debate_costs")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("辩论共识成本扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_cs_debate_cost_get, agentos_cs_debate_cost_set, "cs_debatecost_policy", cs_debatecost_value);

#[tauri::command]
pub fn agentos_cs_debate_cost_manage(app: AppHandle, action: String,
  agent: String, debates: String, beneficial: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cs_debatecost_manage(s, &action, &agent, &debates, &beneficial)?;
    cs_debatecost_value(s, Some(last))
  })
}


// ---------- §96-9 约束复述核验 ----------
/// 约束复述核验判定（纯逻辑）。
pub fn cs_constraintrestate_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(cs_constraintrestate_value, "cs_constraintrestate_policy",
  "SELECT agent, checks, honored,verdict \
   FROM cs_constraint_restatements ORDER BY created_at_ms DESC LIMIT 40",
  "约束复述核验", "约束复述核验未启用");
fn cs_constraintrestate_manage(s: &Store, action: &str, agent: &str, checks: &str, honored: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(checks, 0).max(0);
      let b = pi(honored, 0).max(0);
      let verdict = cs_constraintrestate_verdict(a, b);
      s.conn.execute(
        "INSERT INTO cs_constraint_restatements VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("约束复述核验 {} → {}", agent,
          match verdict {
            "bad" => "会复述却违反",
            "mid" => "核验覆盖不全",
            "good" => "约束复述完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cs_constraint_restatements")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("约束复述核验扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_cs_constraint_restatement_get, agentos_cs_constraint_restatement_set, "cs_constraintrestate_policy", cs_constraintrestate_value);

#[tauri::command]
pub fn agentos_cs_constraint_restatement_manage(app: AppHandle, action: String,
  agent: String, checks: String, honored: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cs_constraintrestate_manage(s, &action, &agent, &checks, &honored)?;
    cs_constraintrestate_value(s, Some(last))
  })
}


// ---------- §96-10 共识失败回退 ----------
/// 共识失败回退判定（纯逻辑）。
pub fn cs_fallback_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(cs_fallback_value, "cs_fallback_policy",
  "SELECT agent, failures, fallback,verdict \
   FROM cs_consensus_fallbacks ORDER BY created_at_ms DESC LIMIT 40",
  "共识失败回退", "共识失败回退未启用");
fn cs_fallback_manage(s: &Store, action: &str, agent: &str, failures: &str, fallback: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(failures, 0).max(0);
      let b = pi(fallback, 0).max(0);
      let verdict = cs_fallback_verdict(a, b);
      s.conn.execute(
        "INSERT INTO cs_consensus_fallbacks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("共识失败回退 {} → {}", agent,
          match verdict {
            "bad" => "共识失败无下文",
            "mid" => "回退覆盖不全",
            "good" => "共识回退完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cs_consensus_fallbacks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("共识失败回退扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_cs_consensus_fallback_get, agentos_cs_consensus_fallback_set, "cs_fallback_policy", cs_fallback_value);

#[tauri::command]
pub fn agentos_cs_consensus_fallback_manage(app: AppHandle, action: String,
  agent: String, failures: String, fallback: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cs_fallback_manage(s, &action, &agent, &failures, &fallback)?;
    cs_fallback_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn cs_validity_round94() {
    assert_eq!(cs_validity_verdict(20, 14), "bad");
    assert_eq!(cs_validity_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = cs_validity_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = cs_validity_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn cs_liveness_round94() {
    assert_eq!(cs_liveness_verdict(20, 14), "bad");
    assert_eq!(cs_liveness_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = cs_liveness_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = cs_liveness_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn cs_byzantine_round94() {
    assert_eq!(cs_byzantine_verdict(20, 14), "bad");
    assert_eq!(cs_byzantine_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = cs_byzantine_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = cs_byzantine_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn cs_groupsize_round94() {
    assert_eq!(cs_groupsize_verdict(20, 14), "bad");
    assert_eq!(cs_groupsize_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = cs_groupsize_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = cs_groupsize_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn cs_promptwarn_round94() {
    assert_eq!(cs_promptwarn_verdict(20, 14), "bad");
    assert_eq!(cs_promptwarn_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = cs_promptwarn_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = cs_promptwarn_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn cs_termination_round94() {
    assert_eq!(cs_termination_verdict(20, 14), "bad");
    assert_eq!(cs_termination_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = cs_termination_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = cs_termination_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn cs_equivocation_round94() {
    assert_eq!(cs_equivocation_verdict(20, 14), "bad");
    assert_eq!(cs_equivocation_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = cs_equivocation_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = cs_equivocation_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn cs_debatecost_round94() {
    assert_eq!(cs_debatecost_verdict(20, 14), "bad");
    assert_eq!(cs_debatecost_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = cs_debatecost_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = cs_debatecost_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn cs_constraintrestate_round94() {
    assert_eq!(cs_constraintrestate_verdict(20, 14), "bad");
    assert_eq!(cs_constraintrestate_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = cs_constraintrestate_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = cs_constraintrestate_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn cs_fallback_round94() {
    assert_eq!(cs_fallback_verdict(20, 14), "bad");
    assert_eq!(cs_fallback_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = cs_fallback_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = cs_fallback_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
