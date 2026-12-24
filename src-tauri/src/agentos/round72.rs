//! 第72轮（2026-12-24，§74 十项）：任务认领租约、去重键、工作区隔离、自评禁止、合并清扫、作用域记忆、权威边界、契约状态机、上下文污染、共享状态覆写。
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


// ---------- §74-1 任务认领租约 ----------
/// 任务认领租约判定（纯逻辑）。
pub fn orch_claim_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "claim_unlocked" }
  else if rate < 0.98 { "lease_partial" }
  else { "claim_leased_all" }
}
value_fn!(orch_claim_value, "orch_claim_policy",
  "SELECT agent, claims, leased,verdict \
   FROM orch_claim_leases ORDER BY created_at_ms DESC LIMIT 40",
  "任务认领租约", "任务认领租约未启用");
fn orch_claim_manage(s: &Store, action: &str, agent: &str, claims: &str, leased: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(claims, 0).max(0);
      let b = pi(leased, 0).max(0);
      let verdict = orch_claim_verdict(a, b);
      s.conn.execute(
        "INSERT INTO orch_claim_leases VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("任务认领租约 {} → {}", agent,
          match verdict {
            "claim_unlocked" => "⛔ 认领无锁",
            "lease_partial" => "⚠️ 租约不全",
            "claim_leased_all" => "✅ 全租约",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM orch_claim_leases")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("claim_leased_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("任务认领租约扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_orch_claim_lease_get, agentos_orch_claim_lease_set, "orch_claim_policy", orch_claim_value);

#[tauri::command]
pub fn agentos_orch_claim_lease_manage(app: AppHandle, action: String,
  agent: String, claims: String, leased: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = orch_claim_manage(s, &action, &agent, &claims, &leased)?;
    orch_claim_value(s, Some(last))
  })
}


// ---------- §74-2 去重键 ----------
/// 去重键判定（纯逻辑）。
pub fn orch_dedup_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "dedup_missing" }
  else if rate < 0.98 { "dedup_partial" }
  else { "dedup_keyed_all" }
}
value_fn!(orch_dedup_value, "orch_dedup_policy",
  "SELECT agent, tasks, keyed,verdict \
   FROM orch_dedup_keys ORDER BY created_at_ms DESC LIMIT 40",
  "去重键", "去重键未启用");
fn orch_dedup_manage(s: &Store, action: &str, agent: &str, tasks: &str, keyed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tasks, 0).max(0);
      let b = pi(keyed, 0).max(0);
      let verdict = orch_dedup_verdict(a, b);
      s.conn.execute(
        "INSERT INTO orch_dedup_keys VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("去重键 {} → {}", agent,
          match verdict {
            "dedup_missing" => "⛔ 无去重键",
            "dedup_partial" => "⚠️ 去重不全",
            "dedup_keyed_all" => "✅ 全去重",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM orch_dedup_keys")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("dedup_keyed_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("去重键扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_orch_dedup_key_get, agentos_orch_dedup_key_set, "orch_dedup_policy", orch_dedup_value);

#[tauri::command]
pub fn agentos_orch_dedup_key_manage(app: AppHandle, action: String,
  agent: String, tasks: String, keyed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = orch_dedup_manage(s, &action, &agent, &tasks, &keyed)?;
    orch_dedup_value(s, Some(last))
  })
}


// ---------- §74-3 工作区隔离 ----------
/// 工作区隔离判定（纯逻辑）。
pub fn orch_isolation_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "workspace_shared_dirty" }
  else if rate < 0.98 { "isolation_partial" }
  else { "workspace_isolated_all" }
}
value_fn!(orch_isolation_value, "orch_isolation_policy",
  "SELECT agent, workers, isolated,verdict \
   FROM orch_workspace_isolations ORDER BY created_at_ms DESC LIMIT 40",
  "工作区隔离", "工作区隔离未启用");
fn orch_isolation_manage(s: &Store, action: &str, agent: &str, workers: &str, isolated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(workers, 0).max(0);
      let b = pi(isolated, 0).max(0);
      let verdict = orch_isolation_verdict(a, b);
      s.conn.execute(
        "INSERT INTO orch_workspace_isolations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("工作区隔离 {} → {}", agent,
          match verdict {
            "workspace_shared_dirty" => "⛔ 工作区共享污染",
            "isolation_partial" => "⚠️ 隔离不全",
            "workspace_isolated_all" => "✅ 全隔离",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM orch_workspace_isolations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("workspace_isolated_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("工作区隔离扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_orch_workspace_isolation_get, agentos_orch_workspace_isolation_set, "orch_isolation_policy", orch_isolation_value);

#[tauri::command]
pub fn agentos_orch_workspace_isolation_manage(app: AppHandle, action: String,
  agent: String, workers: String, isolated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = orch_isolation_manage(s, &action, &agent, &workers, &isolated)?;
    orch_isolation_value(s, Some(last))
  })
}


// ---------- §74-4 自评禁止 ----------
/// 自评禁止判定（纯逻辑）。
pub fn orch_selfgrade_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "self_graded" }
  else if rate < 0.98 { "verification_partial" }
  else { "independently_verified_all" }
}
value_fn!(orch_selfgrade_value, "orch_selfgrade_policy",
  "SELECT agent, outputs, verified,verdict \
   FROM orch_self_gradings ORDER BY created_at_ms DESC LIMIT 40",
  "自评禁止", "自评禁止未启用");
fn orch_selfgrade_manage(s: &Store, action: &str, agent: &str, outputs: &str, verified: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(outputs, 0).max(0);
      let b = pi(verified, 0).max(0);
      let verdict = orch_selfgrade_verdict(a, b);
      s.conn.execute(
        "INSERT INTO orch_self_gradings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("自评禁止 {} → {}", agent,
          match verdict {
            "self_graded" => "⛔ 自评自验",
            "verification_partial" => "⚠️ 独立验证不全",
            "independently_verified_all" => "✅ 全独立验证",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM orch_self_gradings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("independently_verified_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("自评禁止扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_orch_self_grading_get, agentos_orch_self_grading_set, "orch_selfgrade_policy", orch_selfgrade_value);

#[tauri::command]
pub fn agentos_orch_self_grading_manage(app: AppHandle, action: String,
  agent: String, outputs: String, verified: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = orch_selfgrade_manage(s, &action, &agent, &outputs, &verified)?;
    orch_selfgrade_value(s, Some(last))
  })
}


// ---------- §74-5 合并清扫 ----------
/// 合并清扫判定（纯逻辑）。
pub fn orch_mergesweep_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "merge_unswept" }
  else if rate < 0.98 { "sweep_partial" }
  else { "merge_swept_all" }
}
value_fn!(orch_mergesweep_value, "orch_mergesweep_policy",
  "SELECT agent, merges, swept,verdict \
   FROM orch_merge_sweeps ORDER BY created_at_ms DESC LIMIT 40",
  "合并清扫", "合并清扫未启用");
fn orch_mergesweep_manage(s: &Store, action: &str, agent: &str, merges: &str, swept: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(merges, 0).max(0);
      let b = pi(swept, 0).max(0);
      let verdict = orch_mergesweep_verdict(a, b);
      s.conn.execute(
        "INSERT INTO orch_merge_sweeps VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("合并清扫 {} → {}", agent,
          match verdict {
            "merge_unswept" => "⛔ 合并未清扫",
            "sweep_partial" => "⚠️ 清扫不全",
            "merge_swept_all" => "✅ 全清扫",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM orch_merge_sweeps")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("merge_swept_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("合并清扫扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_orch_merge_sweep_get, agentos_orch_merge_sweep_set, "orch_mergesweep_policy", orch_mergesweep_value);

#[tauri::command]
pub fn agentos_orch_merge_sweep_manage(app: AppHandle, action: String,
  agent: String, merges: String, swept: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = orch_mergesweep_manage(s, &action, &agent, &merges, &swept)?;
    orch_mergesweep_value(s, Some(last))
  })
}


// ---------- §74-6 作用域记忆 ----------
/// 作用域记忆判定（纯逻辑）。
pub fn orch_scopedmem_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "memory_pool_shared" }
  else if rate < 0.98 { "scoping_partial" }
  else { "memory_scoped_all" }
}
value_fn!(orch_scopedmem_value, "orch_scopedmem_policy",
  "SELECT agent, pools, scoped,verdict \
   FROM orch_scoped_memories ORDER BY created_at_ms DESC LIMIT 40",
  "作用域记忆", "作用域记忆未启用");
fn orch_scopedmem_manage(s: &Store, action: &str, agent: &str, pools: &str, scoped: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(pools, 0).max(0);
      let b = pi(scoped, 0).max(0);
      let verdict = orch_scopedmem_verdict(a, b);
      s.conn.execute(
        "INSERT INTO orch_scoped_memories VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("作用域记忆 {} → {}", agent,
          match verdict {
            "memory_pool_shared" => "⛔ 记忆池共享",
            "scoping_partial" => "⚠️ 分域不全",
            "memory_scoped_all" => "✅ 全分域",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM orch_scoped_memories")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("memory_scoped_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("作用域记忆扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_orch_scoped_memory_get, agentos_orch_scoped_memory_set, "orch_scopedmem_policy", orch_scopedmem_value);

#[tauri::command]
pub fn agentos_orch_scoped_memory_manage(app: AppHandle, action: String,
  agent: String, pools: String, scoped: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = orch_scopedmem_manage(s, &action, &agent, &pools, &scoped)?;
    orch_scopedmem_value(s, Some(last))
  })
}


// ---------- §74-7 权威边界 ----------
/// 权威边界判定（纯逻辑）。
pub fn orch_authority_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "authority_bypassed" }
  else if rate < 0.98 { "signoff_partial" }
  else { "authority_signed_all" }
}
value_fn!(orch_authority_value, "orch_authority_policy",
  "SELECT agent, actions, signed,verdict \
   FROM orch_authority_gates ORDER BY created_at_ms DESC LIMIT 40",
  "权威边界", "权威边界未启用");
fn orch_authority_manage(s: &Store, action: &str, agent: &str, actions: &str, signed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(actions, 0).max(0);
      let b = pi(signed, 0).max(0);
      let verdict = orch_authority_verdict(a, b);
      s.conn.execute(
        "INSERT INTO orch_authority_gates VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("权威边界 {} → {}", agent,
          match verdict {
            "authority_bypassed" => "⛔ 权威绕过",
            "signoff_partial" => "⚠️ 签核不全",
            "authority_signed_all" => "✅ 全签核",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM orch_authority_gates")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("authority_signed_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("权威边界扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_orch_authority_gate_get, agentos_orch_authority_gate_set, "orch_authority_policy", orch_authority_value);

#[tauri::command]
pub fn agentos_orch_authority_gate_manage(app: AppHandle, action: String,
  agent: String, actions: String, signed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = orch_authority_manage(s, &action, &agent, &actions, &signed)?;
    orch_authority_value(s, Some(last))
  })
}


// ---------- §74-8 契约状态机 ----------
/// 契约状态机判定（纯逻辑）。
pub fn orch_contract_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "contract_stuck" }
  else if rate < 0.98 { "closure_partial" }
  else { "contract_closed_all" }
}
value_fn!(orch_contract_value, "orch_contract_policy",
  "SELECT agent, contracts, closed,verdict \
   FROM orch_contract_states ORDER BY created_at_ms DESC LIMIT 40",
  "契约状态机", "契约状态机未启用");
fn orch_contract_manage(s: &Store, action: &str, agent: &str, contracts: &str, closed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(contracts, 0).max(0);
      let b = pi(closed, 0).max(0);
      let verdict = orch_contract_verdict(a, b);
      s.conn.execute(
        "INSERT INTO orch_contract_states VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("契约状态机 {} → {}", agent,
          match verdict {
            "contract_stuck" => "⛔ 契约卡死",
            "closure_partial" => "⚠️ 关闭不全",
            "contract_closed_all" => "✅ 全关闭",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM orch_contract_states")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("contract_closed_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("契约状态机扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_orch_contract_state_get, agentos_orch_contract_state_set, "orch_contract_policy", orch_contract_value);

#[tauri::command]
pub fn agentos_orch_contract_state_manage(app: AppHandle, action: String,
  agent: String, contracts: String, closed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = orch_contract_manage(s, &action, &agent, &contracts, &closed)?;
    orch_contract_value(s, Some(last))
  })
}


// ---------- §74-9 上下文污染 ----------
/// 上下文污染判定（纯逻辑）。
pub fn orch_ctxpollution_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "context_polluted" }
  else if rate < 0.98 { "pruning_partial" }
  else { "context_pruned_all" }
}
value_fn!(orch_ctxpollution_value, "orch_ctxpollution_policy",
  "SELECT agent, threads, pruned,verdict \
   FROM orch_context_pollutions ORDER BY created_at_ms DESC LIMIT 40",
  "上下文污染", "上下文污染未启用");
fn orch_ctxpollution_manage(s: &Store, action: &str, agent: &str, threads: &str, pruned: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(threads, 0).max(0);
      let b = pi(pruned, 0).max(0);
      let verdict = orch_ctxpollution_verdict(a, b);
      s.conn.execute(
        "INSERT INTO orch_context_pollutions VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("上下文污染 {} → {}", agent,
          match verdict {
            "context_polluted" => "⛔ 上下文污染",
            "pruning_partial" => "⚠️ 修剪不全",
            "context_pruned_all" => "✅ 全修剪",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM orch_context_pollutions")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("context_pruned_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("上下文污染扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_orch_context_pollution_get, agentos_orch_context_pollution_set, "orch_ctxpollution_policy", orch_ctxpollution_value);

#[tauri::command]
pub fn agentos_orch_context_pollution_manage(app: AppHandle, action: String,
  agent: String, threads: String, pruned: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = orch_ctxpollution_manage(s, &action, &agent, &threads, &pruned)?;
    orch_ctxpollution_value(s, Some(last))
  })
}


// ---------- §74-10 共享状态覆写 ----------
/// 共享状态覆写判定（纯逻辑）。
pub fn orch_sharedwrite_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "shared_state_overwritten" }
  else if rate < 0.98 { "locking_partial" }
  else { "shared_write_locked_all" }
}
value_fn!(orch_sharedwrite_value, "orch_sharedwrite_policy",
  "SELECT agent, writes, locked,verdict \
   FROM orch_shared_state_writes ORDER BY created_at_ms DESC LIMIT 40",
  "共享状态覆写", "共享状态覆写未启用");
fn orch_sharedwrite_manage(s: &Store, action: &str, agent: &str, writes: &str, locked: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(writes, 0).max(0);
      let b = pi(locked, 0).max(0);
      let verdict = orch_sharedwrite_verdict(a, b);
      s.conn.execute(
        "INSERT INTO orch_shared_state_writes VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("共享状态覆写 {} → {}", agent,
          match verdict {
            "shared_state_overwritten" => "⛔ 共享状态被覆写",
            "locking_partial" => "⚠️ 加锁不全",
            "shared_write_locked_all" => "✅ 全加锁",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM orch_shared_state_writes")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("shared_write_locked_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("共享状态覆写扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_orch_shared_state_write_get, agentos_orch_shared_state_write_set, "orch_sharedwrite_policy", orch_sharedwrite_value);

#[tauri::command]
pub fn agentos_orch_shared_state_write_manage(app: AppHandle, action: String,
  agent: String, writes: String, locked: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = orch_sharedwrite_manage(s, &action, &agent, &writes, &locked)?;
    orch_sharedwrite_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn orch_claim_round72() {
    assert_eq!(orch_claim_verdict(20, 14), "claim_unlocked");
    assert_eq!(orch_claim_verdict(20, 20), "claim_leased_all");
    let s = Store::open_memory().unwrap();
    let r = orch_claim_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "claim_unlocked");
    let scan = orch_claim_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn orch_dedup_round72() {
    assert_eq!(orch_dedup_verdict(20, 14), "dedup_missing");
    assert_eq!(orch_dedup_verdict(20, 20), "dedup_keyed_all");
    let s = Store::open_memory().unwrap();
    let r = orch_dedup_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "dedup_missing");
    let scan = orch_dedup_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn orch_isolation_round72() {
    assert_eq!(orch_isolation_verdict(20, 14), "workspace_shared_dirty");
    assert_eq!(orch_isolation_verdict(20, 20), "workspace_isolated_all");
    let s = Store::open_memory().unwrap();
    let r = orch_isolation_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "workspace_shared_dirty");
    let scan = orch_isolation_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn orch_selfgrade_round72() {
    assert_eq!(orch_selfgrade_verdict(20, 14), "self_graded");
    assert_eq!(orch_selfgrade_verdict(20, 20), "independently_verified_all");
    let s = Store::open_memory().unwrap();
    let r = orch_selfgrade_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "self_graded");
    let scan = orch_selfgrade_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn orch_mergesweep_round72() {
    assert_eq!(orch_mergesweep_verdict(20, 14), "merge_unswept");
    assert_eq!(orch_mergesweep_verdict(20, 20), "merge_swept_all");
    let s = Store::open_memory().unwrap();
    let r = orch_mergesweep_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "merge_unswept");
    let scan = orch_mergesweep_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn orch_scopedmem_round72() {
    assert_eq!(orch_scopedmem_verdict(20, 14), "memory_pool_shared");
    assert_eq!(orch_scopedmem_verdict(20, 20), "memory_scoped_all");
    let s = Store::open_memory().unwrap();
    let r = orch_scopedmem_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "memory_pool_shared");
    let scan = orch_scopedmem_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn orch_authority_round72() {
    assert_eq!(orch_authority_verdict(20, 14), "authority_bypassed");
    assert_eq!(orch_authority_verdict(20, 20), "authority_signed_all");
    let s = Store::open_memory().unwrap();
    let r = orch_authority_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "authority_bypassed");
    let scan = orch_authority_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn orch_contract_round72() {
    assert_eq!(orch_contract_verdict(20, 14), "contract_stuck");
    assert_eq!(orch_contract_verdict(20, 20), "contract_closed_all");
    let s = Store::open_memory().unwrap();
    let r = orch_contract_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "contract_stuck");
    let scan = orch_contract_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn orch_ctxpollution_round72() {
    assert_eq!(orch_ctxpollution_verdict(20, 14), "context_polluted");
    assert_eq!(orch_ctxpollution_verdict(20, 20), "context_pruned_all");
    let s = Store::open_memory().unwrap();
    let r = orch_ctxpollution_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "context_polluted");
    let scan = orch_ctxpollution_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn orch_sharedwrite_round72() {
    assert_eq!(orch_sharedwrite_verdict(20, 14), "shared_state_overwritten");
    assert_eq!(orch_sharedwrite_verdict(20, 20), "shared_write_locked_all");
    let s = Store::open_memory().unwrap();
    let r = orch_sharedwrite_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "shared_state_overwritten");
    let scan = orch_sharedwrite_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
