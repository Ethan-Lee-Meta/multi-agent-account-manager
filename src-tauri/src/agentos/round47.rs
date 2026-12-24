//! 第四十七轮（2026-12-24，§49 十项）：交接正确性损耗、顺序任务降级、级联半径、意图路由、潜伏故障不可重试、故障注入恢复率、单Agent优先、静默部分失败、协调死锁、边界信任校验。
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


// ---------- §49-1 交接正确性损耗 ----------
/// 交接正确性损耗判定（纯逻辑）。
pub fn handoffloss_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "correctness_discarded" }
  else if rate < 0.95 { "handoff_lossy" }
  else { "handoff_faithful" }
}
value_fn!(handoffloss_value, "handoffloss_policy",
  "SELECT workflow, handoffs, preserved,verdict \
   FROM handoff_correctness_losses ORDER BY created_at_ms DESC LIMIT 40",
  "交接正确性损耗", "交接正确性损耗未启用");
fn handoffloss_manage(s: &Store, action: &str, workflow: &str, handoffs: &str, preserved: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if workflow.trim().is_empty() {
        return Err("工作流不能为空".into());
      }
      let a = pi(handoffs, 0).max(0);
      let b = pi(preserved, 0).max(0);
      let verdict = handoffloss_verdict(a, b);
      s.conn.execute(
        "INSERT INTO handoff_correctness_losses VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), workflow, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("交接正确性损耗 {} → {}", workflow,
          match verdict {
            "correctness_discarded" => "⛔ 交接丢正确性",
            "handoff_lossy" => "⚠️ 交接有损",
            "handoff_faithful" => "✅ 交接保真",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM handoff_correctness_losses")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("handoff_faithful")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("交接正确性损耗扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_handoff_correctness_loss_get, agentos_handoff_correctness_loss_set, "handoffloss_policy", handoffloss_value);

#[tauri::command]
pub fn agentos_handoff_correctness_loss_manage(app: AppHandle, action: String,
  workflow: String, handoffs: String, preserved: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = handoffloss_manage(s, &action, &workflow, &handoffs, &preserved)?;
    handoffloss_value(s, Some(last))
  })
}

// ---------- §49-2 顺序任务降级 ----------
/// 顺序任务降级判定（纯逻辑）。
pub fn seqdegrade_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "topology_misfit" }
  else if rate < 0.92 { "fit_partial" }
  else { "topology_fit" }
}
value_fn!(seqdegrade_value, "seqdegrade_policy",
  "SELECT product, tasks, fit_checked,verdict \
   FROM sequential_degradations ORDER BY created_at_ms DESC LIMIT 40",
  "顺序任务降级", "顺序任务降级未启用");
fn seqdegrade_manage(s: &Store, action: &str, product: &str, tasks: &str, fit_checked: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if product.trim().is_empty() {
        return Err("产品不能为空".into());
      }
      let a = pi(tasks, 0).max(0);
      let b = pi(fit_checked, 0).max(0);
      let verdict = seqdegrade_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sequential_degradations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), product, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("顺序任务降级 {} → {}", product,
          match verdict {
            "topology_misfit" => "⛔ 拓扑不适配",
            "fit_partial" => "⚠️ 适配不全",
            "topology_fit" => "✅ 拓扑适配",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sequential_degradations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("topology_fit")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("顺序任务降级扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sequential_degradation_get, agentos_sequential_degradation_set, "seqdegrade_policy", seqdegrade_value);

#[tauri::command]
pub fn agentos_sequential_degradation_manage(app: AppHandle, action: String,
  product: String, tasks: String, fit_checked: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = seqdegrade_manage(s, &action, &product, &tasks, &fit_checked)?;
    seqdegrade_value(s, Some(last))
  })
}

// ---------- §49-3 级联半径 ----------
/// 级联半径判定（纯逻辑）。
pub fn cascaderadius_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "cascade_wide" }
  else if rate < 0.95 { "cascade_risk" }
  else { "cascade_contained" }
}
value_fn!(cascaderadius_value, "cascaderadius_policy",
  "SELECT workflow, pipelines, depth_capped,verdict \
   FROM cascade_radii ORDER BY created_at_ms DESC LIMIT 40",
  "级联半径", "级联半径未启用");
fn cascaderadius_manage(s: &Store, action: &str, workflow: &str, pipelines: &str, depth_capped: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if workflow.trim().is_empty() {
        return Err("工作流不能为空".into());
      }
      let a = pi(pipelines, 0).max(0);
      let b = pi(depth_capped, 0).max(0);
      let verdict = cascaderadius_verdict(a, b);
      s.conn.execute(
        "INSERT INTO cascade_radii VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), workflow, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("级联半径 {} → {}", workflow,
          match verdict {
            "cascade_wide" => "⛔ 级联半径大",
            "cascade_risk" => "⚠️ 级联风险",
            "cascade_contained" => "✅ 级联受控",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cascade_radii")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("cascade_contained")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("级联半径扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_cascade_radius_get, agentos_cascade_radius_set, "cascaderadius_policy", cascaderadius_value);

#[tauri::command]
pub fn agentos_cascade_radius_manage(app: AppHandle, action: String,
  workflow: String, pipelines: String, depth_capped: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cascaderadius_manage(s, &action, &workflow, &pipelines, &depth_capped)?;
    cascaderadius_value(s, Some(last))
  })
}

// ---------- §49-4 意图路由 ----------
/// 意图路由判定（纯逻辑）。
pub fn intentroute_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "keyword_routing" }
  else if rate < 0.95 { "routing_mixed" }
  else { "intent_routed" }
}
value_fn!(intentroute_value, "intentroute_policy",
  "SELECT service, routers, intent_based,verdict \
   FROM intent_routings ORDER BY created_at_ms DESC LIMIT 40",
  "意图路由", "意图路由未启用");
fn intentroute_manage(s: &Store, action: &str, service: &str, routers: &str, intent_based: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if service.trim().is_empty() {
        return Err("服务不能为空".into());
      }
      let a = pi(routers, 0).max(0);
      let b = pi(intent_based, 0).max(0);
      let verdict = intentroute_verdict(a, b);
      s.conn.execute(
        "INSERT INTO intent_routings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), service, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("意图路由 {} → {}", service,
          match verdict {
            "keyword_routing" => "⛔ 关键词路由盲区",
            "routing_mixed" => "⚠️ 路由混杂",
            "intent_routed" => "✅ 意图路由",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM intent_routings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("intent_routed")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("意图路由扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_intent_routing_get, agentos_intent_routing_set, "intentroute_policy", intentroute_value);

#[tauri::command]
pub fn agentos_intent_routing_manage(app: AppHandle, action: String,
  service: String, routers: String, intent_based: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = intentroute_manage(s, &action, &service, &routers, &intent_based)?;
    intentroute_value(s, Some(last))
  })
}

// ---------- §49-5 潜伏故障不可重试 ----------
/// 潜伏故障不可重试判定（纯逻辑）。
pub fn latentfault_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "blind_retry" }
  else if rate < 0.95 { "attribution_partial" }
  else { "faults_attributed" }
}
value_fn!(latentfault_value, "latentfault_policy",
  "SELECT workflow, faults, attributed,verdict \
   FROM latent_fault_retries ORDER BY created_at_ms DESC LIMIT 40",
  "潜伏故障不可重试", "潜伏故障不可重试未启用");
fn latentfault_manage(s: &Store, action: &str, workflow: &str, faults: &str, attributed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if workflow.trim().is_empty() {
        return Err("工作流不能为空".into());
      }
      let a = pi(faults, 0).max(0);
      let b = pi(attributed, 0).max(0);
      let verdict = latentfault_verdict(a, b);
      s.conn.execute(
        "INSERT INTO latent_fault_retries VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), workflow, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("潜伏故障不可重试 {} → {}", workflow,
          match verdict {
            "blind_retry" => "⛔ 盲重试潜伏故障",
            "attribution_partial" => "⚠️ 归因不全",
            "faults_attributed" => "✅ 故障已归因",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM latent_fault_retries")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("faults_attributed")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("潜伏故障不可重试扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_latent_fault_retry_get, agentos_latent_fault_retry_set, "latentfault_policy", latentfault_value);

#[tauri::command]
pub fn agentos_latent_fault_retry_manage(app: AppHandle, action: String,
  workflow: String, faults: String, attributed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = latentfault_manage(s, &action, &workflow, &faults, &attributed)?;
    latentfault_value(s, Some(last))
  })
}

// ---------- §49-6 故障注入恢复率 ----------
/// 故障注入恢复率判定（纯逻辑）。
pub fn faultinject_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.6 { "recovery_unknown" }
  else if rate < 0.9 { "drills_partial" }
  else { "recovery_known" }
}
value_fn!(faultinject_value, "faultinject_policy",
  "SELECT service, fault_types, drilled,verdict \
   FROM fault_injection_recoveries ORDER BY created_at_ms DESC LIMIT 40",
  "故障注入恢复率", "故障注入恢复率未启用");
fn faultinject_manage(s: &Store, action: &str, service: &str, fault_types: &str, drilled: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if service.trim().is_empty() {
        return Err("服务不能为空".into());
      }
      let a = pi(fault_types, 0).max(0);
      let b = pi(drilled, 0).max(0);
      let verdict = faultinject_verdict(a, b);
      s.conn.execute(
        "INSERT INTO fault_injection_recoveries VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), service, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("故障注入恢复率 {} → {}", service,
          match verdict {
            "recovery_unknown" => "⛔ 恢复率未知",
            "drills_partial" => "⚠️ 演练不全",
            "recovery_known" => "✅ 恢复率已知",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM fault_injection_recoveries")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("recovery_known")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("故障注入恢复率扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_fault_injection_recovery_get, agentos_fault_injection_recovery_set, "faultinject_policy", faultinject_value);

#[tauri::command]
pub fn agentos_fault_injection_recovery_manage(app: AppHandle, action: String,
  service: String, fault_types: String, drilled: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = faultinject_manage(s, &action, &service, &fault_types, &drilled)?;
    faultinject_value(s, Some(last))
  })
}

// ---------- §49-7 单Agent优先 ----------
/// 单Agent优先判定（纯逻辑）。
pub fn singlefirst_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "agents_by_hype" }
  else if rate < 0.95 { "justification_partial" }
  else { "decomposition_justified" }
}
value_fn!(singlefirst_value, "singlefirst_policy",
  "SELECT product, systems, justified,verdict \
   FROM single_agent_firsts ORDER BY created_at_ms DESC LIMIT 40",
  "单Agent优先", "单Agent优先未启用");
fn singlefirst_manage(s: &Store, action: &str, product: &str, systems: &str, justified: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if product.trim().is_empty() {
        return Err("产品不能为空".into());
      }
      let a = pi(systems, 0).max(0);
      let b = pi(justified, 0).max(0);
      let verdict = singlefirst_verdict(a, b);
      s.conn.execute(
        "INSERT INTO single_agent_firsts VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), product, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("单Agent优先 {} → {}", product,
          match verdict {
            "agents_by_hype" => "⛔ 为拆而拆",
            "justification_partial" => "⚠️ 依据不全",
            "decomposition_justified" => "✅ 拆分有据",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM single_agent_firsts")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("decomposition_justified")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("单Agent优先扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_single_agent_first_get, agentos_single_agent_first_set, "singlefirst_policy", singlefirst_value);

#[tauri::command]
pub fn agentos_single_agent_first_manage(app: AppHandle, action: String,
  product: String, systems: String, justified: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = singlefirst_manage(s, &action, &product, &systems, &justified)?;
    singlefirst_value(s, Some(last))
  })
}

// ---------- §49-8 静默部分失败 ----------
/// 静默部分失败判定（纯逻辑）。
pub fn silentpartial_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "silent_wrong" }
  else if rate < 0.98 { "loudness_partial" }
  else { "fails_loudly" }
}
value_fn!(silentpartial_value, "silentpartial_policy",
  "SELECT workflow, subtasks, loud_fail,verdict \
   FROM silent_partial_failures ORDER BY created_at_ms DESC LIMIT 40",
  "静默部分失败", "静默部分失败未启用");
fn silentpartial_manage(s: &Store, action: &str, workflow: &str, subtasks: &str, loud_fail: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if workflow.trim().is_empty() {
        return Err("工作流不能为空".into());
      }
      let a = pi(subtasks, 0).max(0);
      let b = pi(loud_fail, 0).max(0);
      let verdict = silentpartial_verdict(a, b);
      s.conn.execute(
        "INSERT INTO silent_partial_failures VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), workflow, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("静默部分失败 {} → {}", workflow,
          match verdict {
            "silent_wrong" => "⛔ 静默交付错误",
            "loudness_partial" => "⚠️ 失败不显形",
            "fails_loudly" => "✅ 失败大声",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM silent_partial_failures")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("fails_loudly")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("静默部分失败扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_silent_partial_failure_get, agentos_silent_partial_failure_set, "silentpartial_policy", silentpartial_value);

#[tauri::command]
pub fn agentos_silent_partial_failure_manage(app: AppHandle, action: String,
  workflow: String, subtasks: String, loud_fail: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = silentpartial_manage(s, &action, &workflow, &subtasks, &loud_fail)?;
    silentpartial_value(s, Some(last))
  })
}

// ---------- §49-9 协调死锁 ----------
/// 协调死锁判定（纯逻辑）。
pub fn deadlockwatch_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "deadlock_prone" }
  else if rate < 0.98 { "bounds_partial" }
  else { "waits_bounded" }
}
value_fn!(deadlockwatch_value, "deadlockwatch_policy",
  "SELECT workflow, waits, bounded,verdict \
   FROM coordination_deadlocks ORDER BY created_at_ms DESC LIMIT 40",
  "协调死锁", "协调死锁未启用");
fn deadlockwatch_manage(s: &Store, action: &str, workflow: &str, waits: &str, bounded: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if workflow.trim().is_empty() {
        return Err("工作流不能为空".into());
      }
      let a = pi(waits, 0).max(0);
      let b = pi(bounded, 0).max(0);
      let verdict = deadlockwatch_verdict(a, b);
      s.conn.execute(
        "INSERT INTO coordination_deadlocks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), workflow, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("协调死锁 {} → {}", workflow,
          match verdict {
            "deadlock_prone" => "⛔ 死锁易发",
            "bounds_partial" => "⚠️ 边界不全",
            "waits_bounded" => "✅ 等待有界",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM coordination_deadlocks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("waits_bounded")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("协调死锁扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_coordination_deadlock_get, agentos_coordination_deadlock_set, "deadlockwatch_policy", deadlockwatch_value);

#[tauri::command]
pub fn agentos_coordination_deadlock_manage(app: AppHandle, action: String,
  workflow: String, waits: String, bounded: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = deadlockwatch_manage(s, &action, &workflow, &waits, &bounded)?;
    deadlockwatch_value(s, Some(last))
  })
}

// ---------- §49-10 边界信任校验 ----------
/// 边界信任校验判定（纯逻辑）。
pub fn boundarytrust_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "boundaries_trusted" }
  else if rate < 0.98 { "validation_partial" }
  else { "boundaries_validated" }
}
value_fn!(boundarytrust_value, "boundarytrust_policy",
  "SELECT workflow, boundaries, validated,verdict \
   FROM boundary_validations ORDER BY created_at_ms DESC LIMIT 40",
  "边界信任校验", "边界信任校验未启用");
fn boundarytrust_manage(s: &Store, action: &str, workflow: &str, boundaries: &str, validated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if workflow.trim().is_empty() {
        return Err("工作流不能为空".into());
      }
      let a = pi(boundaries, 0).max(0);
      let b = pi(validated, 0).max(0);
      let verdict = boundarytrust_verdict(a, b);
      s.conn.execute(
        "INSERT INTO boundary_validations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), workflow, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("边界信任校验 {} → {}", workflow,
          match verdict {
            "boundaries_trusted" => "⛔ 边界盲信",
            "validation_partial" => "⚠️ 校验不全",
            "boundaries_validated" => "✅ 边界已校验",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM boundary_validations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("boundaries_validated")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("边界信任校验扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_boundary_validation_get, agentos_boundary_validation_set, "boundarytrust_policy", boundarytrust_value);

#[tauri::command]
pub fn agentos_boundary_validation_manage(app: AppHandle, action: String,
  workflow: String, boundaries: String, validated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = boundarytrust_manage(s, &action, &workflow, &boundaries, &validated)?;
    boundarytrust_value(s, Some(last))
  })
}

#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn handoffloss_round47() {
    assert_eq!(handoffloss_verdict(20, 10), "correctness_discarded");
    assert_eq!(handoffloss_verdict(20, 20), "handoff_faithful");
    let s = Store::open_memory().unwrap();
    let r = handoffloss_manage(&s, "audit", "x", "20", "10").unwrap();
    assert_eq!(r["verdict"], "correctness_discarded");
    let scan = handoffloss_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn seqdegrade_round47() {
    assert_eq!(seqdegrade_verdict(20, 9), "topology_misfit");
    assert_eq!(seqdegrade_verdict(20, 20), "topology_fit");
    let s = Store::open_memory().unwrap();
    let r = seqdegrade_manage(&s, "audit", "x", "20", "9").unwrap();
    assert_eq!(r["verdict"], "topology_misfit");
    let scan = seqdegrade_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn cascaderadius_round47() {
    assert_eq!(cascaderadius_verdict(20, 8), "cascade_wide");
    assert_eq!(cascaderadius_verdict(20, 20), "cascade_contained");
    let s = Store::open_memory().unwrap();
    let r = cascaderadius_manage(&s, "audit", "x", "20", "8").unwrap();
    assert_eq!(r["verdict"], "cascade_wide");
    let scan = cascaderadius_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn intentroute_round47() {
    assert_eq!(intentroute_verdict(20, 9), "keyword_routing");
    assert_eq!(intentroute_verdict(20, 20), "intent_routed");
    let s = Store::open_memory().unwrap();
    let r = intentroute_manage(&s, "audit", "x", "20", "9").unwrap();
    assert_eq!(r["verdict"], "keyword_routing");
    let scan = intentroute_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn latentfault_round47() {
    assert_eq!(latentfault_verdict(20, 8), "blind_retry");
    assert_eq!(latentfault_verdict(20, 20), "faults_attributed");
    let s = Store::open_memory().unwrap();
    let r = latentfault_manage(&s, "audit", "x", "20", "8").unwrap();
    assert_eq!(r["verdict"], "blind_retry");
    let scan = latentfault_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn faultinject_round47() {
    assert_eq!(faultinject_verdict(20, 7), "recovery_unknown");
    assert_eq!(faultinject_verdict(20, 20), "recovery_known");
    let s = Store::open_memory().unwrap();
    let r = faultinject_manage(&s, "audit", "x", "20", "7").unwrap();
    assert_eq!(r["verdict"], "recovery_unknown");
    let scan = faultinject_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn singlefirst_round47() {
    assert_eq!(singlefirst_verdict(20, 9), "agents_by_hype");
    assert_eq!(singlefirst_verdict(20, 20), "decomposition_justified");
    let s = Store::open_memory().unwrap();
    let r = singlefirst_manage(&s, "audit", "x", "20", "9").unwrap();
    assert_eq!(r["verdict"], "agents_by_hype");
    let scan = singlefirst_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn silentpartial_round47() {
    assert_eq!(silentpartial_verdict(30, 15), "silent_wrong");
    assert_eq!(silentpartial_verdict(30, 30), "fails_loudly");
    let s = Store::open_memory().unwrap();
    let r = silentpartial_manage(&s, "audit", "x", "30", "15").unwrap();
    assert_eq!(r["verdict"], "silent_wrong");
    let scan = silentpartial_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn deadlockwatch_round47() {
    assert_eq!(deadlockwatch_verdict(20, 10), "deadlock_prone");
    assert_eq!(deadlockwatch_verdict(20, 20), "waits_bounded");
    let s = Store::open_memory().unwrap();
    let r = deadlockwatch_manage(&s, "audit", "x", "20", "10").unwrap();
    assert_eq!(r["verdict"], "deadlock_prone");
    let scan = deadlockwatch_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn boundarytrust_round47() {
    assert_eq!(boundarytrust_verdict(30, 16), "boundaries_trusted");
    assert_eq!(boundarytrust_verdict(30, 30), "boundaries_validated");
    let s = Store::open_memory().unwrap();
    let r = boundarytrust_manage(&s, "audit", "x", "30", "16").unwrap();
    assert_eq!(r["verdict"], "boundaries_trusted");
    let scan = boundarytrust_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
