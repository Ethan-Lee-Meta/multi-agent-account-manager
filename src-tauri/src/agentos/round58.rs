//! 第58轮（2026-12-24，§60 十项）：事故定义分级、逐代理急停、最窄遏制、事故证据保全、下游产物冻结、最后良好回滚、安全夹具复现、受控恢复服务、事故责任人、事故转评测用例。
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


// ---------- §60-1 事故定义分级 ----------
/// 事故定义分级判定（纯逻辑）。
pub fn incidentdef_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "incident_undefined" }
  else if rate < 0.98 { "definition_partial" }
  else { "incident_defined_all" }
}
value_fn!(incidentdef_value, "incidentdef_policy",
  "SELECT agent, workflows, defined,verdict \
   FROM agent_incident_definitions ORDER BY created_at_ms DESC LIMIT 40",
  "事故定义分级", "事故定义分级未启用");
fn incidentdef_manage(s: &Store, action: &str, agent: &str, workflows: &str, defined: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(workflows, 0).max(0);
      let b = pi(defined, 0).max(0);
      let verdict = incidentdef_verdict(a, b);
      s.conn.execute(
        "INSERT INTO agent_incident_definitions VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("事故定义分级 {} → {}", agent,
          match verdict {
            "incident_undefined" => "⛔ 事故未定义",
            "definition_partial" => "⚠️ 定义不全",
            "incident_defined_all" => "✅ 事故已定义",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM agent_incident_definitions")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("incident_defined_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("事故定义分级扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_agent_incident_definition_get, agentos_agent_incident_definition_set, "incidentdef_policy", incidentdef_value);

#[tauri::command]
pub fn agentos_agent_incident_definition_manage(app: AppHandle, action: String,
  agent: String, workflows: String, defined: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = incidentdef_manage(s, &action, &agent, &workflows, &defined)?;
    incidentdef_value(s, Some(last))
  })
}


// ---------- §60-2 逐代理急停 ----------
/// 逐代理急停判定（纯逻辑）。
pub fn killswitch_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "no_kill_switch" }
  else if rate < 0.98 { "kill_partial" }
  else { "killable_all" }
}
value_fn!(killswitch_value, "killswitch_policy",
  "SELECT agent, agents, killable,verdict \
   FROM per_agent_kill_switches ORDER BY created_at_ms DESC LIMIT 40",
  "逐代理急停", "逐代理急停未启用");
fn killswitch_manage(s: &Store, action: &str, agent: &str, agents: &str, killable: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(agents, 0).max(0);
      let b = pi(killable, 0).max(0);
      let verdict = killswitch_verdict(a, b);
      s.conn.execute(
        "INSERT INTO per_agent_kill_switches VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("逐代理急停 {} → {}", agent,
          match verdict {
            "no_kill_switch" => "⛔ 无急停",
            "kill_partial" => "⚠️ 急停不全",
            "killable_all" => "✅ 可急停",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM per_agent_kill_switches")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("killable_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("逐代理急停扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_per_agent_kill_switch_get, agentos_per_agent_kill_switch_set, "killswitch_policy", killswitch_value);

#[tauri::command]
pub fn agentos_per_agent_kill_switch_manage(app: AppHandle, action: String,
  agent: String, agents: String, killable: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = killswitch_manage(s, &action, &agent, &agents, &killable)?;
    killswitch_value(s, Some(last))
  })
}


// ---------- §60-3 最窄遏制 ----------
/// 最窄遏制判定（纯逻辑）。
pub fn narrowcontain_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "overbroad_shutdown" }
  else if rate < 0.98 { "contain_partial" }
  else { "narrow_contained_all" }
}
value_fn!(narrowcontain_value, "narrowcontain_policy",
  "SELECT agent, incidents, narrow_contained,verdict \
   FROM narrowest_containments ORDER BY created_at_ms DESC LIMIT 40",
  "最窄遏制", "最窄遏制未启用");
fn narrowcontain_manage(s: &Store, action: &str, agent: &str, incidents: &str, narrow_contained: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(incidents, 0).max(0);
      let b = pi(narrow_contained, 0).max(0);
      let verdict = narrowcontain_verdict(a, b);
      s.conn.execute(
        "INSERT INTO narrowest_containments VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("最窄遏制 {} → {}", agent,
          match verdict {
            "overbroad_shutdown" => "⛔ 遏制过宽",
            "contain_partial" => "⚠️ 遏制不全",
            "narrow_contained_all" => "✅ 最窄遏制",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM narrowest_containments")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("narrow_contained_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("最窄遏制扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_narrowest_containment_get, agentos_narrowest_containment_set, "narrowcontain_policy", narrowcontain_value);

#[tauri::command]
pub fn agentos_narrowest_containment_manage(app: AppHandle, action: String,
  agent: String, incidents: String, narrow_contained: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = narrowcontain_manage(s, &action, &agent, &incidents, &narrow_contained)?;
    narrowcontain_value(s, Some(last))
  })
}


// ---------- §60-4 事故证据保全 ----------
/// 事故证据保全判定（纯逻辑）。
pub fn evidencepreserve_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "evidence_not_preserved" }
  else if rate < 0.98 { "preserve_partial" }
  else { "evidence_preserved_all" }
}
value_fn!(evidencepreserve_value, "evidencepreserve_policy",
  "SELECT agent, incidents, preserved,verdict \
   FROM incident_evidence_preserves ORDER BY created_at_ms DESC LIMIT 40",
  "事故证据保全", "事故证据保全未启用");
fn evidencepreserve_manage(s: &Store, action: &str, agent: &str, incidents: &str, preserved: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(incidents, 0).max(0);
      let b = pi(preserved, 0).max(0);
      let verdict = evidencepreserve_verdict(a, b);
      s.conn.execute(
        "INSERT INTO incident_evidence_preserves VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("事故证据保全 {} → {}", agent,
          match verdict {
            "evidence_not_preserved" => "⛔ 证据未保全",
            "preserve_partial" => "⚠️ 保全不全",
            "evidence_preserved_all" => "✅ 证据保全",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM incident_evidence_preserves")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("evidence_preserved_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("事故证据保全扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_incident_evidence_preserve_get, agentos_incident_evidence_preserve_set, "evidencepreserve_policy", evidencepreserve_value);

#[tauri::command]
pub fn agentos_incident_evidence_preserve_manage(app: AppHandle, action: String,
  agent: String, incidents: String, preserved: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = evidencepreserve_manage(s, &action, &agent, &incidents, &preserved)?;
    evidencepreserve_value(s, Some(last))
  })
}


// ---------- §60-5 下游产物冻结 ----------
/// 下游产物冻结判定（纯逻辑）。
pub fn statefreeze_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "outputs_not_frozen" }
  else if rate < 0.98 { "freeze_partial" }
  else { "outputs_frozen_all" }
}
value_fn!(statefreeze_value, "statefreeze_policy",
  "SELECT agent, outputs, frozen,verdict \
   FROM downstream_output_freezes ORDER BY created_at_ms DESC LIMIT 40",
  "下游产物冻结", "下游产物冻结未启用");
fn statefreeze_manage(s: &Store, action: &str, agent: &str, outputs: &str, frozen: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(outputs, 0).max(0);
      let b = pi(frozen, 0).max(0);
      let verdict = statefreeze_verdict(a, b);
      s.conn.execute(
        "INSERT INTO downstream_output_freezes VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("下游产物冻结 {} → {}", agent,
          match verdict {
            "outputs_not_frozen" => "⛔ 产物未冻结",
            "freeze_partial" => "⚠️ 冻结不全",
            "outputs_frozen_all" => "✅ 产物冻结",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM downstream_output_freezes")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("outputs_frozen_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("下游产物冻结扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_downstream_output_freeze_get, agentos_downstream_output_freeze_set, "statefreeze_policy", statefreeze_value);

#[tauri::command]
pub fn agentos_downstream_output_freeze_manage(app: AppHandle, action: String,
  agent: String, outputs: String, frozen: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = statefreeze_manage(s, &action, &agent, &outputs, &frozen)?;
    statefreeze_value(s, Some(last))
  })
}


// ---------- §60-6 最后良好回滚 ----------
/// 最后良好回滚判定（纯逻辑）。
pub fn lastgood_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "no_known_good" }
  else if rate < 0.98 { "rollback_partial" }
  else { "rollback_ready_all" }
}
value_fn!(lastgood_value, "lastgood_policy",
  "SELECT agent, agents, rollback_ready,verdict \
   FROM last_known_good_rollbacks ORDER BY created_at_ms DESC LIMIT 40",
  "最后良好回滚", "最后良好回滚未启用");
fn lastgood_manage(s: &Store, action: &str, agent: &str, agents: &str, rollback_ready: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(agents, 0).max(0);
      let b = pi(rollback_ready, 0).max(0);
      let verdict = lastgood_verdict(a, b);
      s.conn.execute(
        "INSERT INTO last_known_good_rollbacks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("最后良好回滚 {} → {}", agent,
          match verdict {
            "no_known_good" => "⛔ 无良好点",
            "rollback_partial" => "⚠️ 回滚不全",
            "rollback_ready_all" => "✅ 可回滚",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM last_known_good_rollbacks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("rollback_ready_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("最后良好回滚扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_last_known_good_rollback_get, agentos_last_known_good_rollback_set, "lastgood_policy", lastgood_value);

#[tauri::command]
pub fn agentos_last_known_good_rollback_manage(app: AppHandle, action: String,
  agent: String, agents: String, rollback_ready: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = lastgood_manage(s, &action, &agent, &agents, &rollback_ready)?;
    lastgood_value(s, Some(last))
  })
}


// ---------- §60-7 安全夹具复现 ----------
/// 安全夹具复现判定（纯逻辑）。
pub fn saferepro_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "repro_on_live_data" }
  else if rate < 0.98 { "repro_partial" }
  else { "fixture_reproduced_all" }
}
value_fn!(saferepro_value, "saferepro_policy",
  "SELECT agent, incidents, fixture_reproduced,verdict \
   FROM safe_fixture_reproduces ORDER BY created_at_ms DESC LIMIT 40",
  "安全夹具复现", "安全夹具复现未启用");
fn saferepro_manage(s: &Store, action: &str, agent: &str, incidents: &str, fixture_reproduced: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(incidents, 0).max(0);
      let b = pi(fixture_reproduced, 0).max(0);
      let verdict = saferepro_verdict(a, b);
      s.conn.execute(
        "INSERT INTO safe_fixture_reproduces VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("安全夹具复现 {} → {}", agent,
          match verdict {
            "repro_on_live_data" => "⛔ 真实数据复现",
            "repro_partial" => "⚠️ 复现不全",
            "fixture_reproduced_all" => "✅ 夹具复现",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM safe_fixture_reproduces")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("fixture_reproduced_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("安全夹具复现扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_safe_fixture_reproduce_get, agentos_safe_fixture_reproduce_set, "saferepro_policy", saferepro_value);

#[tauri::command]
pub fn agentos_safe_fixture_reproduce_manage(app: AppHandle, action: String,
  agent: String, incidents: String, fixture_reproduced: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = saferepro_manage(s, &action, &agent, &incidents, &fixture_reproduced)?;
    saferepro_value(s, Some(last))
  })
}


// ---------- §60-8 受控恢复服务 ----------
/// 受控恢复服务判定（纯逻辑）。
pub fn returnservice_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "ungated_return" }
  else if rate < 0.98 { "return_partial" }
  else { "gated_return_all" }
}
value_fn!(returnservice_value, "returnservice_policy",
  "SELECT agent, incidents, gated_return,verdict \
   FROM controlled_return_services ORDER BY created_at_ms DESC LIMIT 40",
  "受控恢复服务", "受控恢复服务未启用");
fn returnservice_manage(s: &Store, action: &str, agent: &str, incidents: &str, gated_return: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(incidents, 0).max(0);
      let b = pi(gated_return, 0).max(0);
      let verdict = returnservice_verdict(a, b);
      s.conn.execute(
        "INSERT INTO controlled_return_services VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("受控恢复服务 {} → {}", agent,
          match verdict {
            "ungated_return" => "⛔ 无门恢复",
            "return_partial" => "⚠️ 恢复门不全",
            "gated_return_all" => "✅ 受控恢复",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM controlled_return_services")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("gated_return_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("受控恢复服务扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_controlled_return_service_get, agentos_controlled_return_service_set, "returnservice_policy", returnservice_value);

#[tauri::command]
pub fn agentos_controlled_return_service_manage(app: AppHandle, action: String,
  agent: String, incidents: String, gated_return: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = returnservice_manage(s, &action, &agent, &incidents, &gated_return)?;
    returnservice_value(s, Some(last))
  })
}


// ---------- §60-9 事故责任人 ----------
/// 事故责任人判定（纯逻辑）。
pub fn incidentowner_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "owner_unnamed" }
  else if rate < 0.98 { "owner_partial" }
  else { "owner_named_all" }
}
value_fn!(incidentowner_value, "incidentowner_policy",
  "SELECT agent, workflows, owner_named,verdict \
   FROM incident_owner_nameds ORDER BY created_at_ms DESC LIMIT 40",
  "事故责任人", "事故责任人未启用");
fn incidentowner_manage(s: &Store, action: &str, agent: &str, workflows: &str, owner_named: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(workflows, 0).max(0);
      let b = pi(owner_named, 0).max(0);
      let verdict = incidentowner_verdict(a, b);
      s.conn.execute(
        "INSERT INTO incident_owner_nameds VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("事故责任人 {} → {}", agent,
          match verdict {
            "owner_unnamed" => "⛔ 责任人未命名",
            "owner_partial" => "⚠️ 命名不全",
            "owner_named_all" => "✅ 责任人已命名",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM incident_owner_nameds")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("owner_named_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("事故责任人扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_incident_owner_named_get, agentos_incident_owner_named_set, "incidentowner_policy", incidentowner_value);

#[tauri::command]
pub fn agentos_incident_owner_named_manage(app: AppHandle, action: String,
  agent: String, workflows: String, owner_named: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = incidentowner_manage(s, &action, &agent, &workflows, &owner_named)?;
    incidentowner_value(s, Some(last))
  })
}


// ---------- §60-10 事故转评测用例 ----------
/// 事故转评测用例判定（纯逻辑）。
pub fn evalfromincident_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "incident_not_eval" }
  else if rate < 0.98 { "eval_partial" }
  else { "eval_added_all" }
}
value_fn!(evalfromincident_value, "evalfromincident_policy",
  "SELECT agent, incidents, eval_added,verdict \
   FROM incident_to_eval_cases ORDER BY created_at_ms DESC LIMIT 40",
  "事故转评测用例", "事故转评测用例未启用");
fn evalfromincident_manage(s: &Store, action: &str, agent: &str, incidents: &str, eval_added: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(incidents, 0).max(0);
      let b = pi(eval_added, 0).max(0);
      let verdict = evalfromincident_verdict(a, b);
      s.conn.execute(
        "INSERT INTO incident_to_eval_cases VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("事故转评测用例 {} → {}", agent,
          match verdict {
            "incident_not_eval" => "⛔ 事故未转用例",
            "eval_partial" => "⚠️ 转用例不全",
            "eval_added_all" => "✅ 已转用例",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM incident_to_eval_cases")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("eval_added_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("事故转评测用例扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_incident_to_eval_case_get, agentos_incident_to_eval_case_set, "evalfromincident_policy", evalfromincident_value);

#[tauri::command]
pub fn agentos_incident_to_eval_case_manage(app: AppHandle, action: String,
  agent: String, incidents: String, eval_added: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = evalfromincident_manage(s, &action, &agent, &incidents, &eval_added)?;
    evalfromincident_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn incidentdef_round58() {
    assert_eq!(incidentdef_verdict(20, 14), "incident_undefined");
    assert_eq!(incidentdef_verdict(20, 20), "incident_defined_all");
    let s = Store::open_memory().unwrap();
    let r = incidentdef_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "incident_undefined");
    let scan = incidentdef_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn killswitch_round58() {
    assert_eq!(killswitch_verdict(20, 14), "no_kill_switch");
    assert_eq!(killswitch_verdict(20, 20), "killable_all");
    let s = Store::open_memory().unwrap();
    let r = killswitch_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "no_kill_switch");
    let scan = killswitch_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn narrowcontain_round58() {
    assert_eq!(narrowcontain_verdict(20, 12), "overbroad_shutdown");
    assert_eq!(narrowcontain_verdict(20, 20), "narrow_contained_all");
    let s = Store::open_memory().unwrap();
    let r = narrowcontain_manage(&s, "audit", "x", "20", "12").unwrap();
    assert_eq!(r["verdict"], "overbroad_shutdown");
    let scan = narrowcontain_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn evidencepreserve_round58() {
    assert_eq!(evidencepreserve_verdict(20, 14), "evidence_not_preserved");
    assert_eq!(evidencepreserve_verdict(20, 20), "evidence_preserved_all");
    let s = Store::open_memory().unwrap();
    let r = evidencepreserve_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "evidence_not_preserved");
    let scan = evidencepreserve_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn statefreeze_round58() {
    assert_eq!(statefreeze_verdict(20, 14), "outputs_not_frozen");
    assert_eq!(statefreeze_verdict(20, 20), "outputs_frozen_all");
    let s = Store::open_memory().unwrap();
    let r = statefreeze_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "outputs_not_frozen");
    let scan = statefreeze_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn lastgood_round58() {
    assert_eq!(lastgood_verdict(20, 14), "no_known_good");
    assert_eq!(lastgood_verdict(20, 20), "rollback_ready_all");
    let s = Store::open_memory().unwrap();
    let r = lastgood_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "no_known_good");
    let scan = lastgood_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn saferepro_round58() {
    assert_eq!(saferepro_verdict(20, 14), "repro_on_live_data");
    assert_eq!(saferepro_verdict(20, 20), "fixture_reproduced_all");
    let s = Store::open_memory().unwrap();
    let r = saferepro_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "repro_on_live_data");
    let scan = saferepro_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn returnservice_round58() {
    assert_eq!(returnservice_verdict(20, 14), "ungated_return");
    assert_eq!(returnservice_verdict(20, 20), "gated_return_all");
    let s = Store::open_memory().unwrap();
    let r = returnservice_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "ungated_return");
    let scan = returnservice_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn incidentowner_round58() {
    assert_eq!(incidentowner_verdict(20, 14), "owner_unnamed");
    assert_eq!(incidentowner_verdict(20, 20), "owner_named_all");
    let s = Store::open_memory().unwrap();
    let r = incidentowner_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "owner_unnamed");
    let scan = incidentowner_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn evalfromincident_round58() {
    assert_eq!(evalfromincident_verdict(20, 14), "incident_not_eval");
    assert_eq!(evalfromincident_verdict(20, 20), "eval_added_all");
    let s = Store::open_memory().unwrap();
    let r = evalfromincident_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "incident_not_eval");
    let scan = evalfromincident_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
