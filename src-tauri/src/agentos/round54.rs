//! 第54轮（2026-12-24，§56 十项）：简报约束携带、警示回传、决策理由记录、交接跳数上限、交接契约校验、上下文最小化、分布式状态可见、授权保真委托、评审真实性、意外循环防护。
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





// ---------- §56-1 简报约束携带 ----------
/// 简报约束携带判定（纯逻辑）。
pub fn briefconstr_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "limits_omitted" }
  else if rate < 0.98 { "constraints_partial" }
  else { "constraints_carried_all" }
}
value_fn!(briefconstr_value, "briefconstr_policy",
  "SELECT agent, briefs, constraints_carried,verdict \
   FROM brief_constraint_carries ORDER BY created_at_ms DESC LIMIT 40",
  "简报约束携带", "简报约束携带未启用");
fn briefconstr_manage(s: &Store, action: &str, agent: &str, briefs: &str, constraints_carried: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(briefs, 0).max(0);
      let b = pi(constraints_carried, 0).max(0);
      let verdict = briefconstr_verdict(a, b);
      s.conn.execute(
        "INSERT INTO brief_constraint_carries VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("简报约束携带 {} → {}", agent,
          match verdict {
            "limits_omitted" => "⛔ 限制遗漏",
            "constraints_partial" => "⚠️ 约束不全",
            "constraints_carried_all" => "✅ 约束已携带",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM brief_constraint_carries")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("constraints_carried_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("简报约束携带扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_brief_constraint_carry_get, agentos_brief_constraint_carry_set, "briefconstr_policy", briefconstr_value);

#[tauri::command]
pub fn agentos_brief_constraint_carry_manage(app: AppHandle, action: String,
  agent: String, briefs: String, constraints_carried: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = briefconstr_manage(s, &action, &agent, &briefs, &constraints_carried)?;
    briefconstr_value(s, Some(last))
  })
}


// ---------- §56-2 警示回传 ----------
/// 警示回传判定（纯逻辑）。
pub fn caveatcarry_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "caveat_dropped" }
  else if rate < 0.98 { "caveats_partial" }
  else { "caveats_carried_all" }
}
value_fn!(caveatcarry_value, "caveatcarry_policy",
  "SELECT agent, reports, caveats_carried,verdict \
   FROM caveat_handback_carries ORDER BY created_at_ms DESC LIMIT 40",
  "警示回传", "警示回传未启用");
fn caveatcarry_manage(s: &Store, action: &str, agent: &str, reports: &str, caveats_carried: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(reports, 0).max(0);
      let b = pi(caveats_carried, 0).max(0);
      let verdict = caveatcarry_verdict(a, b);
      s.conn.execute(
        "INSERT INTO caveat_handback_carries VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("警示回传 {} → {}", agent,
          match verdict {
            "caveat_dropped" => "⛔ 警示丢失",
            "caveats_partial" => "⚠️ 警示不全",
            "caveats_carried_all" => "✅ 警示已回传",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM caveat_handback_carries")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("caveats_carried_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("警示回传扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_caveat_handback_carry_get, agentos_caveat_handback_carry_set, "caveatcarry_policy", caveatcarry_value);

#[tauri::command]
pub fn agentos_caveat_handback_carry_manage(app: AppHandle, action: String,
  agent: String, reports: String, caveats_carried: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = caveatcarry_manage(s, &action, &agent, &reports, &caveats_carried)?;
    caveatcarry_value(s, Some(last))
  })
}


// ---------- §56-3 决策理由记录 ----------
/// 决策理由记录判定（纯逻辑）。
pub fn whyrecord_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "what_not_why" }
  else if rate < 0.95 { "why_partial" }
  else { "why_recorded_all" }
}
value_fn!(whyrecord_value, "whyrecord_policy",
  "SELECT agent, notes, why_recorded,verdict \
   FROM decision_why_records ORDER BY created_at_ms DESC LIMIT 40",
  "决策理由记录", "决策理由记录未启用");
fn whyrecord_manage(s: &Store, action: &str, agent: &str, notes: &str, why_recorded: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(notes, 0).max(0);
      let b = pi(why_recorded, 0).max(0);
      let verdict = whyrecord_verdict(a, b);
      s.conn.execute(
        "INSERT INTO decision_why_records VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("决策理由记录 {} → {}", agent,
          match verdict {
            "what_not_why" => "⛔ 只记事不记因",
            "why_partial" => "⚠️ 理由不全",
            "why_recorded_all" => "✅ 理由已记",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM decision_why_records")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("why_recorded_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("决策理由记录扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_decision_why_record_get, agentos_decision_why_record_set, "whyrecord_policy", whyrecord_value);

#[tauri::command]
pub fn agentos_decision_why_record_manage(app: AppHandle, action: String,
  agent: String, notes: String, why_recorded: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = whyrecord_manage(s, &action, &agent, &notes, &why_recorded)?;
    whyrecord_value(s, Some(last))
  })
}


// ---------- §56-4 交接跳数上限 ----------
/// 交接跳数上限判定（纯逻辑）。
pub fn hopdepth_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "hop_chain_long" }
  else if rate < 0.95 { "hop_partial" }
  else { "within_hops_all" }
}
value_fn!(hopdepth_value, "hopdepth_policy",
  "SELECT agent, chains, within_hops,verdict \
   FROM handoff_hop_limits ORDER BY created_at_ms DESC LIMIT 40",
  "交接跳数上限", "交接跳数上限未启用");
fn hopdepth_manage(s: &Store, action: &str, agent: &str, chains: &str, within_hops: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(chains, 0).max(0);
      let b = pi(within_hops, 0).max(0);
      let verdict = hopdepth_verdict(a, b);
      s.conn.execute(
        "INSERT INTO handoff_hop_limits VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("交接跳数上限 {} → {}", agent,
          match verdict {
            "hop_chain_long" => "⛔ 长链交接",
            "hop_partial" => "⚠️ 跳数部分受控",
            "within_hops_all" => "✅ 跳数受控",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM handoff_hop_limits")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("within_hops_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("交接跳数上限扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_handoff_hop_limit_get, agentos_handoff_hop_limit_set, "hopdepth_policy", hopdepth_value);

#[tauri::command]
pub fn agentos_handoff_hop_limit_manage(app: AppHandle, action: String,
  agent: String, chains: String, within_hops: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = hopdepth_manage(s, &action, &agent, &chains, &within_hops)?;
    hopdepth_value(s, Some(last))
  })
}


// ---------- §56-5 交接契约校验 ----------
/// 交接契约校验判定（纯逻辑）。
pub fn handoffschem_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "implicit_contract" }
  else if rate < 0.98 { "schema_partial" }
  else { "schema_validated_all" }
}
value_fn!(handoffschem_value, "handoffschem_policy",
  "SELECT agent, handoffs, schema_validated,verdict \
   FROM handoff_schema_contracts ORDER BY created_at_ms DESC LIMIT 40",
  "交接契约校验", "交接契约校验未启用");
fn handoffschem_manage(s: &Store, action: &str, agent: &str, handoffs: &str, schema_validated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(handoffs, 0).max(0);
      let b = pi(schema_validated, 0).max(0);
      let verdict = handoffschem_verdict(a, b);
      s.conn.execute(
        "INSERT INTO handoff_schema_contracts VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("交接契约校验 {} → {}", agent,
          match verdict {
            "implicit_contract" => "⛔ 隐式契约",
            "schema_partial" => "⚠️ 校验不全",
            "schema_validated_all" => "✅ 契约已校验",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM handoff_schema_contracts")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("schema_validated_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("交接契约校验扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_handoff_schema_contract_get, agentos_handoff_schema_contract_set, "handoffschem_policy", handoffschem_value);

#[tauri::command]
pub fn agentos_handoff_schema_contract_manage(app: AppHandle, action: String,
  agent: String, handoffs: String, schema_validated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = handoffschem_manage(s, &action, &agent, &handoffs, &schema_validated)?;
    handoffschem_value(s, Some(last))
  })
}


// ---------- §56-6 上下文最小化 ----------
/// 上下文最小化判定（纯逻辑）。
pub fn contextmin_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "context_bloated" }
  else if rate < 0.95 { "context_partial" }
  else { "context_minimal_all" }
}
value_fn!(contextmin_value, "contextmin_policy",
  "SELECT agent, handoffs, minimized,verdict \
   FROM handoff_context_minimals ORDER BY created_at_ms DESC LIMIT 40",
  "上下文最小化", "上下文最小化未启用");
fn contextmin_manage(s: &Store, action: &str, agent: &str, handoffs: &str, minimized: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(handoffs, 0).max(0);
      let b = pi(minimized, 0).max(0);
      let verdict = contextmin_verdict(a, b);
      s.conn.execute(
        "INSERT INTO handoff_context_minimals VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("上下文最小化 {} → {}", agent,
          match verdict {
            "context_bloated" => "⛔ 上下文膨胀",
            "context_partial" => "⚠️ 最小化不全",
            "context_minimal_all" => "✅ 上下文最小",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM handoff_context_minimals")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("context_minimal_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("上下文最小化扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_handoff_context_minimal_get, agentos_handoff_context_minimal_set, "contextmin_policy", contextmin_value);

#[tauri::command]
pub fn agentos_handoff_context_minimal_manage(app: AppHandle, action: String,
  agent: String, handoffs: String, minimized: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = contextmin_manage(s, &action, &agent, &handoffs, &minimized)?;
    contextmin_value(s, Some(last))
  })
}


// ---------- §56-7 分布式状态可见 ----------
/// 分布式状态可见判定（纯逻辑）。
pub fn statevisible_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "state_invisible" }
  else if rate < 0.95 { "state_partial" }
  else { "state_visible_all" }
}
value_fn!(statevisible_value, "statevisible_policy",
  "SELECT agent, agents, state_emitted,verdict \
   FROM distributed_state_visibles ORDER BY created_at_ms DESC LIMIT 40",
  "分布式状态可见", "分布式状态可见未启用");
fn statevisible_manage(s: &Store, action: &str, agent: &str, agents: &str, state_emitted: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(agents, 0).max(0);
      let b = pi(state_emitted, 0).max(0);
      let verdict = statevisible_verdict(a, b);
      s.conn.execute(
        "INSERT INTO distributed_state_visibles VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("分布式状态可见 {} → {}", agent,
          match verdict {
            "state_invisible" => "⛔ 状态不可见",
            "state_partial" => "⚠️ 事件不全",
            "state_visible_all" => "✅ 状态可见",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM distributed_state_visibles")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("state_visible_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("分布式状态可见扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_distributed_state_visible_get, agentos_distributed_state_visible_set, "statevisible_policy", statevisible_value);

#[tauri::command]
pub fn agentos_distributed_state_visible_manage(app: AppHandle, action: String,
  agent: String, agents: String, state_emitted: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = statevisible_manage(s, &action, &agent, &agents, &state_emitted)?;
    statevisible_value(s, Some(last))
  })
}


// ---------- §56-8 授权保真委托 ----------
/// 授权保真委托判定（纯逻辑）。
pub fn authpreserve_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "scope_distorted" }
  else if rate < 0.98 { "auth_partial" }
  else { "auth_preserved_all" }
}
value_fn!(authpreserve_value, "authpreserve_policy",
  "SELECT agent, delegations, auth_anchored,verdict \
   FROM authorization_preservations ORDER BY created_at_ms DESC LIMIT 40",
  "授权保真委托", "授权保真委托未启用");
fn authpreserve_manage(s: &Store, action: &str, agent: &str, delegations: &str, auth_anchored: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(delegations, 0).max(0);
      let b = pi(auth_anchored, 0).max(0);
      let verdict = authpreserve_verdict(a, b);
      s.conn.execute(
        "INSERT INTO authorization_preservations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("授权保真委托 {} → {}", agent,
          match verdict {
            "scope_distorted" => "⛔ 范围扭曲",
            "auth_partial" => "⚠️ 锚定不全",
            "auth_preserved_all" => "✅ 授权保真",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM authorization_preservations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("auth_preserved_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("授权保真委托扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_authorization_preservation_get, agentos_authorization_preservation_set, "authpreserve_policy", authpreserve_value);

#[tauri::command]
pub fn agentos_authorization_preservation_manage(app: AppHandle, action: String,
  agent: String, delegations: String, auth_anchored: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = authpreserve_manage(s, &action, &agent, &delegations, &auth_anchored)?;
    authpreserve_value(s, Some(last))
  })
}


// ---------- §56-9 评审真实性 ----------
/// 评审真实性判定（纯逻辑）。
pub fn reviewerreal_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "rubber_review" }
  else if rate < 0.95 { "review_partial" }
  else { "review_substantive_all" }
}
value_fn!(reviewerreal_value, "reviewerreal_policy",
  "SELECT agent, reviews, substantive,verdict \
   FROM reviewer_substance_checks ORDER BY created_at_ms DESC LIMIT 40",
  "评审真实性", "评审真实性未启用");
fn reviewerreal_manage(s: &Store, action: &str, agent: &str, reviews: &str, substantive: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(reviews, 0).max(0);
      let b = pi(substantive, 0).max(0);
      let verdict = reviewerreal_verdict(a, b);
      s.conn.execute(
        "INSERT INTO reviewer_substance_checks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("评审真实性 {} → {}", agent,
          match verdict {
            "rubber_review" => "⛔ 橡皮评审",
            "review_partial" => "⚠️ 评审不实",
            "review_substantive_all" => "✅ 实质评审",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM reviewer_substance_checks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("review_substantive_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("评审真实性扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_reviewer_substance_check_get, agentos_reviewer_substance_check_set, "reviewerreal_policy", reviewerreal_value);

#[tauri::command]
pub fn agentos_reviewer_substance_check_manage(app: AppHandle, action: String,
  agent: String, reviews: String, substantive: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = reviewerreal_manage(s, &action, &agent, &reviews, &substantive)?;
    reviewerreal_value(s, Some(last))
  })
}


// ---------- §56-10 意外循环防护 ----------
/// 意外循环防护判定（纯逻辑）。
pub fn loopguard_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "loop_unguarded" }
  else if rate < 0.98 { "loop_partial" }
  else { "loop_guarded_all" }
}
value_fn!(loopguard_value, "loopguard_policy",
  "SELECT agent, runs, loop_guarded,verdict \
   FROM accidental_loop_guards ORDER BY created_at_ms DESC LIMIT 40",
  "意外循环防护", "意外循环防护未启用");
fn loopguard_manage(s: &Store, action: &str, agent: &str, runs: &str, loop_guarded: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(runs, 0).max(0);
      let b = pi(loop_guarded, 0).max(0);
      let verdict = loopguard_verdict(a, b);
      s.conn.execute(
        "INSERT INTO accidental_loop_guards VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("意外循环防护 {} → {}", agent,
          match verdict {
            "loop_unguarded" => "⛔ 循环无防护",
            "loop_partial" => "⚠️ 防护不全",
            "loop_guarded_all" => "✅ 循环已防护",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM accidental_loop_guards")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("loop_guarded_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("意外循环防护扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_accidental_loop_guard_get, agentos_accidental_loop_guard_set, "loopguard_policy", loopguard_value);

#[tauri::command]
pub fn agentos_accidental_loop_guard_manage(app: AppHandle, action: String,
  agent: String, runs: String, loop_guarded: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = loopguard_manage(s, &action, &agent, &runs, &loop_guarded)?;
    loopguard_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn briefconstr_round54() {
    assert_eq!(briefconstr_verdict(20, 14), "limits_omitted");
    assert_eq!(briefconstr_verdict(20, 20), "constraints_carried_all");
    let s = Store::open_memory().unwrap();
    let r = briefconstr_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "limits_omitted");
    let scan = briefconstr_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn caveatcarry_round54() {
    assert_eq!(caveatcarry_verdict(20, 14), "caveat_dropped");
    assert_eq!(caveatcarry_verdict(20, 20), "caveats_carried_all");
    let s = Store::open_memory().unwrap();
    let r = caveatcarry_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "caveat_dropped");
    let scan = caveatcarry_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn whyrecord_round54() {
    assert_eq!(whyrecord_verdict(20, 12), "what_not_why");
    assert_eq!(whyrecord_verdict(20, 20), "why_recorded_all");
    let s = Store::open_memory().unwrap();
    let r = whyrecord_manage(&s, "audit", "x", "20", "12").unwrap();
    assert_eq!(r["verdict"], "what_not_why");
    let scan = whyrecord_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn hopdepth_round54() {
    assert_eq!(hopdepth_verdict(20, 12), "hop_chain_long");
    assert_eq!(hopdepth_verdict(20, 20), "within_hops_all");
    let s = Store::open_memory().unwrap();
    let r = hopdepth_manage(&s, "audit", "x", "20", "12").unwrap();
    assert_eq!(r["verdict"], "hop_chain_long");
    let scan = hopdepth_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn handoffschem_round54() {
    assert_eq!(handoffschem_verdict(20, 14), "implicit_contract");
    assert_eq!(handoffschem_verdict(20, 20), "schema_validated_all");
    let s = Store::open_memory().unwrap();
    let r = handoffschem_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "implicit_contract");
    let scan = handoffschem_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn contextmin_round54() {
    assert_eq!(contextmin_verdict(20, 12), "context_bloated");
    assert_eq!(contextmin_verdict(20, 20), "context_minimal_all");
    let s = Store::open_memory().unwrap();
    let r = contextmin_manage(&s, "audit", "x", "20", "12").unwrap();
    assert_eq!(r["verdict"], "context_bloated");
    let scan = contextmin_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn statevisible_round54() {
    assert_eq!(statevisible_verdict(20, 12), "state_invisible");
    assert_eq!(statevisible_verdict(20, 20), "state_visible_all");
    let s = Store::open_memory().unwrap();
    let r = statevisible_manage(&s, "audit", "x", "20", "12").unwrap();
    assert_eq!(r["verdict"], "state_invisible");
    let scan = statevisible_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn authpreserve_round54() {
    assert_eq!(authpreserve_verdict(20, 14), "scope_distorted");
    assert_eq!(authpreserve_verdict(20, 20), "auth_preserved_all");
    let s = Store::open_memory().unwrap();
    let r = authpreserve_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "scope_distorted");
    let scan = authpreserve_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn reviewerreal_round54() {
    assert_eq!(reviewerreal_verdict(20, 12), "rubber_review");
    assert_eq!(reviewerreal_verdict(20, 20), "review_substantive_all");
    let s = Store::open_memory().unwrap();
    let r = reviewerreal_manage(&s, "audit", "x", "20", "12").unwrap();
    assert_eq!(r["verdict"], "rubber_review");
    let scan = reviewerreal_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn loopguard_round54() {
    assert_eq!(loopguard_verdict(20, 14), "loop_unguarded");
    assert_eq!(loopguard_verdict(20, 20), "loop_guarded_all");
    let s = Store::open_memory().unwrap();
    let r = loopguard_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "loop_unguarded");
    let scan = loopguard_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
