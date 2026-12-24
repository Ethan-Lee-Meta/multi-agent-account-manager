//! 第113轮（2026-12-24，§115 十项）：拓扑选型、协调税计量、智能体数平台期、中央熔断协调、简单模式优先、扇出汇合、监督瓶颈、证据型留言板、规则生命周期、共享资源配额。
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


// ---------- §115-1 拓扑选型 ----------
/// 拓扑选型判定（纯逻辑）。
pub fn tp_topologyfit_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(tp_topologyfit_value, "tp_topologyfit_policy",
  "SELECT agent, tasks, fitted,verdict \
   FROM tp_topology_selections ORDER BY created_at_ms DESC LIMIT 40",
  "拓扑选型", "拓扑选型未启用");
fn tp_topologyfit_manage(s: &Store, action: &str, agent: &str, tasks: &str, fitted: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tasks, 0).max(0);
      let b = pi(fitted, 0).max(0);
      let verdict = tp_topologyfit_verdict(a, b);
      s.conn.execute(
        "INSERT INTO tp_topology_selections VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("拓扑选型 {} → {}", agent,
          match verdict {
            "bad" => "拓扑与任务结构错配",
            "mid" => "选型覆盖不全",
            "good" => "拓扑选型完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM tp_topology_selections")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("拓扑选型扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_tp_topology_selection_get, agentos_tp_topology_selection_set, "tp_topologyfit_policy", tp_topologyfit_value);

#[tauri::command]
pub fn agentos_tp_topology_selection_manage(app: AppHandle, action: String,
  agent: String, tasks: String, fitted: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = tp_topologyfit_manage(s, &action, &agent, &tasks, &fitted)?;
    tp_topologyfit_value(s, Some(last))
  })
}


// ---------- §115-2 协调税计量 ----------
/// 协调税计量判定（纯逻辑）。
pub fn tp_coordtax_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(tp_coordtax_value, "tp_coordtax_policy",
  "SELECT agent, runs, measured,verdict \
   FROM tp_coordination_taxes ORDER BY created_at_ms DESC LIMIT 40",
  "协调税计量", "协调税计量未启用");
fn tp_coordtax_manage(s: &Store, action: &str, agent: &str, runs: &str, measured: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(runs, 0).max(0);
      let b = pi(measured, 0).max(0);
      let verdict = tp_coordtax_verdict(a, b);
      s.conn.execute(
        "INSERT INTO tp_coordination_taxes VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("协调税计量 {} → {}", agent,
          match verdict {
            "bad" => "加智能体只增开销",
            "mid" => "计量覆盖不全",
            "good" => "协调税完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM tp_coordination_taxes")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("协调税计量扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_tp_coordination_tax_get, agentos_tp_coordination_tax_set, "tp_coordtax_policy", tp_coordtax_value);

#[tauri::command]
pub fn agentos_tp_coordination_tax_manage(app: AppHandle, action: String,
  agent: String, runs: String, measured: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = tp_coordtax_manage(s, &action, &agent, &runs, &measured)?;
    tp_coordtax_value(s, Some(last))
  })
}


// ---------- §115-3 智能体数平台期 ----------
/// 智能体数平台期判定（纯逻辑）。
pub fn tp_agentplateau_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(tp_agentplateau_value, "tp_agentplateau_policy",
  "SELECT agent, teams, capped,verdict \
   FROM tp_agent_count_plateaus ORDER BY created_at_ms DESC LIMIT 40",
  "智能体数平台期", "智能体数平台期未启用");
fn tp_agentplateau_manage(s: &Store, action: &str, agent: &str, teams: &str, capped: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(teams, 0).max(0);
      let b = pi(capped, 0).max(0);
      let verdict = tp_agentplateau_verdict(a, b);
      s.conn.execute(
        "INSERT INTO tp_agent_count_plateaus VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("智能体数平台期 {} → {}", agent,
          match verdict {
            "bad" => "超四智能体收益递减",
            "mid" => "受控覆盖不全",
            "good" => "规模受控完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM tp_agent_count_plateaus")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("智能体数平台期扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_tp_agent_count_plateau_get, agentos_tp_agent_count_plateau_set, "tp_agentplateau_policy", tp_agentplateau_value);

#[tauri::command]
pub fn agentos_tp_agent_count_plateau_manage(app: AppHandle, action: String,
  agent: String, teams: String, capped: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = tp_agentplateau_manage(s, &action, &agent, &teams, &capped)?;
    tp_agentplateau_value(s, Some(last))
  })
}


// ---------- §115-4 中央熔断协调 ----------
/// 中央熔断协调判定（纯逻辑）。
pub fn tp_centralbreaker_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(tp_centralbreaker_value, "tp_centralbreaker_policy",
  "SELECT agent, runs, broken,verdict \
   FROM tp_central_circuit_breakers ORDER BY created_at_ms DESC LIMIT 40",
  "中央熔断协调", "中央熔断协调未启用");
fn tp_centralbreaker_manage(s: &Store, action: &str, agent: &str, runs: &str, broken: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(runs, 0).max(0);
      let b = pi(broken, 0).max(0);
      let verdict = tp_centralbreaker_verdict(a, b);
      s.conn.execute(
        "INSERT INTO tp_central_circuit_breakers VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("中央熔断协调 {} → {}", agent,
          match verdict {
            "bad" => "无结构错误放大17倍",
            "mid" => "熔断覆盖不全",
            "good" => "中央熔断完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM tp_central_circuit_breakers")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("中央熔断协调扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_tp_central_circuit_breaker_get, agentos_tp_central_circuit_breaker_set, "tp_centralbreaker_policy", tp_centralbreaker_value);

#[tauri::command]
pub fn agentos_tp_central_circuit_breaker_manage(app: AppHandle, action: String,
  agent: String, runs: String, broken: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = tp_centralbreaker_manage(s, &action, &agent, &runs, &broken)?;
    tp_centralbreaker_value(s, Some(last))
  })
}


// ---------- §115-5 简单模式优先 ----------
/// 简单模式优先判定（纯逻辑）。
pub fn tp_simplefirst_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(tp_simplefirst_value, "tp_simplefirst_policy",
  "SELECT agent, features, simplified,verdict \
   FROM tp_simple_pattern_firsts ORDER BY created_at_ms DESC LIMIT 40",
  "简单模式优先", "简单模式优先未启用");
fn tp_simplefirst_manage(s: &Store, action: &str, agent: &str, features: &str, simplified: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(features, 0).max(0);
      let b = pi(simplified, 0).max(0);
      let verdict = tp_simplefirst_verdict(a, b);
      s.conn.execute(
        "INSERT INTO tp_simple_pattern_firsts VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("简单模式优先 {} → {}", agent,
          match verdict {
            "bad" => "一上来全自治框架",
            "mid" => "简化覆盖不全",
            "good" => "简单优先完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM tp_simple_pattern_firsts")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("简单模式优先扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_tp_simple_pattern_first_get, agentos_tp_simple_pattern_first_set, "tp_simplefirst_policy", tp_simplefirst_value);

#[tauri::command]
pub fn agentos_tp_simple_pattern_first_manage(app: AppHandle, action: String,
  agent: String, features: String, simplified: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = tp_simplefirst_manage(s, &action, &agent, &features, &simplified)?;
    tp_simplefirst_value(s, Some(last))
  })
}


// ---------- §115-6 扇出汇合 ----------
/// 扇出汇合判定（纯逻辑）。
pub fn tp_fanoutmerge_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(tp_fanoutmerge_value, "tp_fanoutmerge_policy",
  "SELECT agent, tasks, merged,verdict \
   FROM tp_fanout_fanin_merges ORDER BY created_at_ms DESC LIMIT 40",
  "扇出汇合", "扇出汇合未启用");
fn tp_fanoutmerge_manage(s: &Store, action: &str, agent: &str, tasks: &str, merged: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tasks, 0).max(0);
      let b = pi(merged, 0).max(0);
      let verdict = tp_fanoutmerge_verdict(a, b);
      s.conn.execute(
        "INSERT INTO tp_fanout_fanin_merges VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("扇出汇合 {} → {}", agent,
          match verdict {
            "bad" => "独立子任务串行跑",
            "mid" => "汇合覆盖不全",
            "good" => "扇出汇合完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM tp_fanout_fanin_merges")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("扇出汇合扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_tp_fanout_fanin_merge_get, agentos_tp_fanout_fanin_merge_set, "tp_fanoutmerge_policy", tp_fanoutmerge_value);

#[tauri::command]
pub fn agentos_tp_fanout_fanin_merge_manage(app: AppHandle, action: String,
  agent: String, tasks: String, merged: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = tp_fanoutmerge_manage(s, &action, &agent, &tasks, &merged)?;
    tp_fanoutmerge_value(s, Some(last))
  })
}


// ---------- §115-7 监督瓶颈 ----------
/// 监督瓶颈判定（纯逻辑）。
pub fn tp_supervisorload_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(tp_supervisorload_value, "tp_supervisorload_policy",
  "SELECT agent, supervisors, balanced,verdict \
   FROM tp_supervisor_bottlenecks ORDER BY created_at_ms DESC LIMIT 40",
  "监督瓶颈", "监督瓶颈未启用");
fn tp_supervisorload_manage(s: &Store, action: &str, agent: &str, supervisors: &str, balanced: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(supervisors, 0).max(0);
      let b = pi(balanced, 0).max(0);
      let verdict = tp_supervisorload_verdict(a, b);
      s.conn.execute(
        "INSERT INTO tp_supervisor_bottlenecks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("监督瓶颈 {} → {}", agent,
          match verdict {
            "bad" => "编排者成单点瓶颈",
            "mid" => "均衡覆盖不全",
            "good" => "监督负载完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM tp_supervisor_bottlenecks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("监督瓶颈扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_tp_supervisor_bottleneck_get, agentos_tp_supervisor_bottleneck_set, "tp_supervisorload_policy", tp_supervisorload_value);

#[tauri::command]
pub fn agentos_tp_supervisor_bottleneck_manage(app: AppHandle, action: String,
  agent: String, supervisors: String, balanced: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = tp_supervisorload_manage(s, &action, &agent, &supervisors, &balanced)?;
    tp_supervisorload_value(s, Some(last))
  })
}


// ---------- §115-8 证据型留言板 ----------
/// 证据型留言板判定（纯逻辑）。
pub fn tp_evidenceboard_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(tp_evidenceboard_value, "tp_evidenceboard_policy",
  "SELECT agent, posts, evidenced,verdict \
   FROM tp_evidence_only_boards ORDER BY created_at_ms DESC LIMIT 40",
  "证据型留言板", "证据型留言板未启用");
fn tp_evidenceboard_manage(s: &Store, action: &str, agent: &str, posts: &str, evidenced: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(posts, 0).max(0);
      let b = pi(evidenced, 0).max(0);
      let verdict = tp_evidenceboard_verdict(a, b);
      s.conn.execute(
        "INSERT INTO tp_evidence_only_boards VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("证据型留言板 {} → {}", agent,
          match verdict {
            "bad" => "共享板抱团答错",
            "mid" => "贴证覆盖不全",
            "good" => "证据板完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM tp_evidence_only_boards")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("证据型留言板扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_tp_evidence_only_board_get, agentos_tp_evidence_only_board_set, "tp_evidenceboard_policy", tp_evidenceboard_value);

#[tauri::command]
pub fn agentos_tp_evidence_only_board_manage(app: AppHandle, action: String,
  agent: String, posts: String, evidenced: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = tp_evidenceboard_manage(s, &action, &agent, &posts, &evidenced)?;
    tp_evidenceboard_value(s, Some(last))
  })
}


// ---------- §115-9 规则生命周期 ----------
/// 规则生命周期判定（纯逻辑）。
pub fn tp_rulelifecycle_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(tp_rulelifecycle_value, "tp_rulelifecycle_policy",
  "SELECT agent, rules, pruned,verdict \
   FROM tp_rule_lifecycle_prunings ORDER BY created_at_ms DESC LIMIT 40",
  "规则生命周期", "规则生命周期未启用");
fn tp_rulelifecycle_manage(s: &Store, action: &str, agent: &str, rules: &str, pruned: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(rules, 0).max(0);
      let b = pi(pruned, 0).max(0);
      let verdict = tp_rulelifecycle_verdict(a, b);
      s.conn.execute(
        "INSERT INTO tp_rule_lifecycle_prunings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("规则生命周期 {} → {}", agent,
          match verdict {
            "bad" => "规则只增不删增殖",
            "mid" => "清理覆盖不全",
            "good" => "规则清理完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM tp_rule_lifecycle_prunings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("规则生命周期扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_tp_rule_lifecycle_pruning_get, agentos_tp_rule_lifecycle_pruning_set, "tp_rulelifecycle_policy", tp_rulelifecycle_value);

#[tauri::command]
pub fn agentos_tp_rule_lifecycle_pruning_manage(app: AppHandle, action: String,
  agent: String, rules: String, pruned: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = tp_rulelifecycle_manage(s, &action, &agent, &rules, &pruned)?;
    tp_rulelifecycle_value(s, Some(last))
  })
}


// ---------- §115-10 共享资源配额 ----------
/// 共享资源配额判定（纯逻辑）。
pub fn tp_commonsquota_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(tp_commonsquota_value, "tp_commonsquota_policy",
  "SELECT agent, resources, quotaed,verdict \
   FROM tp_shared_resource_quotas ORDER BY created_at_ms DESC LIMIT 40",
  "共享资源配额", "共享资源配额未启用");
fn tp_commonsquota_manage(s: &Store, action: &str, agent: &str, resources: &str, quotaed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(resources, 0).max(0);
      let b = pi(quotaed, 0).max(0);
      let verdict = tp_commonsquota_verdict(a, b);
      s.conn.execute(
        "INSERT INTO tp_shared_resource_quotas VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("共享资源配额 {} → {}", agent,
          match verdict {
            "bad" => "公地悲剧耗尽限额",
            "mid" => "配额覆盖不全",
            "good" => "资源配额完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM tp_shared_resource_quotas")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("共享资源配额扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_tp_shared_resource_quota_get, agentos_tp_shared_resource_quota_set, "tp_commonsquota_policy", tp_commonsquota_value);

#[tauri::command]
pub fn agentos_tp_shared_resource_quota_manage(app: AppHandle, action: String,
  agent: String, resources: String, quotaed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = tp_commonsquota_manage(s, &action, &agent, &resources, &quotaed)?;
    tp_commonsquota_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn tp_topologyfit_round113() {
    assert_eq!(tp_topologyfit_verdict(20, 14), "bad");
    assert_eq!(tp_topologyfit_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = tp_topologyfit_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = tp_topologyfit_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn tp_coordtax_round113() {
    assert_eq!(tp_coordtax_verdict(20, 14), "bad");
    assert_eq!(tp_coordtax_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = tp_coordtax_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = tp_coordtax_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn tp_agentplateau_round113() {
    assert_eq!(tp_agentplateau_verdict(20, 14), "bad");
    assert_eq!(tp_agentplateau_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = tp_agentplateau_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = tp_agentplateau_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn tp_centralbreaker_round113() {
    assert_eq!(tp_centralbreaker_verdict(20, 14), "bad");
    assert_eq!(tp_centralbreaker_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = tp_centralbreaker_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = tp_centralbreaker_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn tp_simplefirst_round113() {
    assert_eq!(tp_simplefirst_verdict(20, 14), "bad");
    assert_eq!(tp_simplefirst_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = tp_simplefirst_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = tp_simplefirst_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn tp_fanoutmerge_round113() {
    assert_eq!(tp_fanoutmerge_verdict(20, 14), "bad");
    assert_eq!(tp_fanoutmerge_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = tp_fanoutmerge_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = tp_fanoutmerge_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn tp_supervisorload_round113() {
    assert_eq!(tp_supervisorload_verdict(20, 14), "bad");
    assert_eq!(tp_supervisorload_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = tp_supervisorload_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = tp_supervisorload_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn tp_evidenceboard_round113() {
    assert_eq!(tp_evidenceboard_verdict(20, 14), "bad");
    assert_eq!(tp_evidenceboard_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = tp_evidenceboard_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = tp_evidenceboard_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn tp_rulelifecycle_round113() {
    assert_eq!(tp_rulelifecycle_verdict(20, 14), "bad");
    assert_eq!(tp_rulelifecycle_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = tp_rulelifecycle_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = tp_rulelifecycle_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn tp_commonsquota_round113() {
    assert_eq!(tp_commonsquota_verdict(20, 14), "bad");
    assert_eq!(tp_commonsquota_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = tp_commonsquota_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = tp_commonsquota_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
