//! 第60轮（2026-12-24，§62 十项）：准入控制、资源向量、配额与限速分离、有界队列早拒、卸载顺序、优先级老化、租户公平份额、令牌桶余量、背压信号、容量档案调度。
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




// ---------- §62-1 准入控制 ----------
/// 准入控制判定（纯逻辑）。
pub fn admission_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "accept_all_queue" }
  else if rate < 0.98 { "admission_partial" }
  else { "admission_all" }
}
value_fn!(admission_value, "admission_policy",
  "SELECT agent, requests, admitted_decided,verdict \
   FROM admission_controls ORDER BY created_at_ms DESC LIMIT 40",
  "准入控制", "准入控制未启用");
fn admission_manage(s: &Store, action: &str, agent: &str, requests: &str, admitted_decided: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(requests, 0).max(0);
      let b = pi(admitted_decided, 0).max(0);
      let verdict = admission_verdict(a, b);
      s.conn.execute(
        "INSERT INTO admission_controls VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("准入控制 {} → {}", agent,
          match verdict {
            "accept_all_queue" => "⛔ 全收排队",
            "admission_partial" => "⚠️ 准入不全",
            "admission_all" => "✅ 全准入判定",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM admission_controls")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("admission_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("准入控制扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_admission_control_get, agentos_admission_control_set, "admission_policy", admission_value);

#[tauri::command]
pub fn agentos_admission_control_manage(app: AppHandle, action: String,
  agent: String, requests: String, admitted_decided: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = admission_manage(s, &action, &agent, &requests, &admitted_decided)?;
    admission_value(s, Some(last))
  })
}


// ---------- §62-2 资源向量 ----------
/// 资源向量判定（纯逻辑）。
pub fn resvector_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "single_concurrency_only" }
  else if rate < 0.98 { "vector_partial" }
  else { "vector_all" }
}
value_fn!(resvector_value, "resvector_policy",
  "SELECT agent, runs, vector_declared,verdict \
   FROM resource_vectors ORDER BY created_at_ms DESC LIMIT 40",
  "资源向量", "资源向量未启用");
fn resvector_manage(s: &Store, action: &str, agent: &str, runs: &str, vector_declared: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(runs, 0).max(0);
      let b = pi(vector_declared, 0).max(0);
      let verdict = resvector_verdict(a, b);
      s.conn.execute(
        "INSERT INTO resource_vectors VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("资源向量 {} → {}", agent,
          match verdict {
            "single_concurrency_only" => "⛔ 只有单一并发",
            "vector_partial" => "⚠️ 向量不全",
            "vector_all" => "✅ 全声明向量",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM resource_vectors")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("vector_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("资源向量扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_resource_vector_get, agentos_resource_vector_set, "resvector_policy", resvector_value);

#[tauri::command]
pub fn agentos_resource_vector_manage(app: AppHandle, action: String,
  agent: String, runs: String, vector_declared: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = resvector_manage(s, &action, &agent, &runs, &vector_declared)?;
    resvector_value(s, Some(last))
  })
}


// ---------- §62-3 配额与限速分离 ----------
/// 配额与限速分离判定（纯逻辑）。
pub fn quotarate_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "quota_rate_conflated" }
  else if rate < 0.98 { "separation_partial" }
  else { "separated_all" }
}
value_fn!(quotarate_value, "quotarate_policy",
  "SELECT agent, tenants, separated,verdict \
   FROM quota_ratelimit_separations ORDER BY created_at_ms DESC LIMIT 40",
  "配额与限速分离", "配额与限速分离未启用");
fn quotarate_manage(s: &Store, action: &str, agent: &str, tenants: &str, separated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tenants, 0).max(0);
      let b = pi(separated, 0).max(0);
      let verdict = quotarate_verdict(a, b);
      s.conn.execute(
        "INSERT INTO quota_ratelimit_separations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("配额与限速分离 {} → {}", agent,
          match verdict {
            "quota_rate_conflated" => "⛔ 配额限速混同",
            "separation_partial" => "⚠️ 分离不全",
            "separated_all" => "✅ 全分离",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM quota_ratelimit_separations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("separated_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("配额与限速分离扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_quota_ratelimit_separation_get, agentos_quota_ratelimit_separation_set, "quotarate_policy", quotarate_value);

#[tauri::command]
pub fn agentos_quota_ratelimit_separation_manage(app: AppHandle, action: String,
  agent: String, tenants: String, separated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = quotarate_manage(s, &action, &agent, &tenants, &separated)?;
    quotarate_value(s, Some(last))
  })
}


// ---------- §62-4 有界队列早拒 ----------
/// 有界队列早拒判定（纯逻辑）。
pub fn boundedq_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "unbounded_queue" }
  else if rate < 0.98 { "bounded_partial" }
  else { "bounded_all" }
}
value_fn!(boundedq_value, "boundedq_policy",
  "SELECT agent, queues, bounded,verdict \
   FROM bounded_queue_rejects ORDER BY created_at_ms DESC LIMIT 40",
  "有界队列早拒", "有界队列早拒未启用");
fn boundedq_manage(s: &Store, action: &str, agent: &str, queues: &str, bounded: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(queues, 0).max(0);
      let b = pi(bounded, 0).max(0);
      let verdict = boundedq_verdict(a, b);
      s.conn.execute(
        "INSERT INTO bounded_queue_rejects VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("有界队列早拒 {} → {}", agent,
          match verdict {
            "unbounded_queue" => "⛔ 无界队列",
            "bounded_partial" => "⚠️ 有界不全",
            "bounded_all" => "✅ 全有界",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM bounded_queue_rejects")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("bounded_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("有界队列早拒扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_bounded_queue_reject_get, agentos_bounded_queue_reject_set, "boundedq_policy", boundedq_value);

#[tauri::command]
pub fn agentos_bounded_queue_reject_manage(app: AppHandle, action: String,
  agent: String, queues: String, bounded: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = boundedq_manage(s, &action, &agent, &queues, &bounded)?;
    boundedq_value(s, Some(last))
  })
}


// ---------- §62-5 卸载顺序 ----------
/// 卸载顺序判定（纯逻辑）。
pub fn shedorder_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "no_shed_order" }
  else if rate < 0.98 { "shed_partial" }
  else { "shed_defined_all" }
}
value_fn!(shedorder_value, "shedorder_policy",
  "SELECT agent, services, shed_defined,verdict \
   FROM shed_orders ORDER BY created_at_ms DESC LIMIT 40",
  "卸载顺序", "卸载顺序未启用");
fn shedorder_manage(s: &Store, action: &str, agent: &str, services: &str, shed_defined: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(services, 0).max(0);
      let b = pi(shed_defined, 0).max(0);
      let verdict = shedorder_verdict(a, b);
      s.conn.execute(
        "INSERT INTO shed_orders VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("卸载顺序 {} → {}", agent,
          match verdict {
            "no_shed_order" => "⛔ 无卸载顺序",
            "shed_partial" => "⚠️ 卸载不全",
            "shed_defined_all" => "✅ 全定义卸载",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM shed_orders")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("shed_defined_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("卸载顺序扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_shed_order_get, agentos_shed_order_set, "shedorder_policy", shedorder_value);

#[tauri::command]
pub fn agentos_shed_order_manage(app: AppHandle, action: String,
  agent: String, services: String, shed_defined: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = shedorder_manage(s, &action, &agent, &services, &shed_defined)?;
    shedorder_value(s, Some(last))
  })
}


// ---------- §62-6 优先级老化 ----------
/// 优先级老化判定（纯逻辑）。
pub fn prioaging_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "starvation_risk" }
  else if rate < 0.98 { "aging_partial" }
  else { "aging_all" }
}
value_fn!(prioaging_value, "prioaging_policy",
  "SELECT agent, queues, aging,verdict \
   FROM priority_agings ORDER BY created_at_ms DESC LIMIT 40",
  "优先级老化", "优先级老化未启用");
fn prioaging_manage(s: &Store, action: &str, agent: &str, queues: &str, aging: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(queues, 0).max(0);
      let b = pi(aging, 0).max(0);
      let verdict = prioaging_verdict(a, b);
      s.conn.execute(
        "INSERT INTO priority_agings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("优先级老化 {} → {}", agent,
          match verdict {
            "starvation_risk" => "⛔ 饥饿风险",
            "aging_partial" => "⚠️ 老化不全",
            "aging_all" => "✅ 全老化",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM priority_agings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("aging_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("优先级老化扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_priority_aging_get, agentos_priority_aging_set, "prioaging_policy", prioaging_value);

#[tauri::command]
pub fn agentos_priority_aging_manage(app: AppHandle, action: String,
  agent: String, queues: String, aging: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = prioaging_manage(s, &action, &agent, &queues, &aging)?;
    prioaging_value(s, Some(last))
  })
}


// ---------- §62-7 租户公平份额 ----------
/// 租户公平份额判定（纯逻辑）。
pub fn fairshare_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "unfair_share" }
  else if rate < 0.98 { "fair_partial" }
  else { "fair_all" }
}
value_fn!(fairshare_value, "fairshare_policy",
  "SELECT agent, tenants, weighted,verdict \
   FROM tenant_fair_shares ORDER BY created_at_ms DESC LIMIT 40",
  "租户公平份额", "租户公平份额未启用");
fn fairshare_manage(s: &Store, action: &str, agent: &str, tenants: &str, weighted: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tenants, 0).max(0);
      let b = pi(weighted, 0).max(0);
      let verdict = fairshare_verdict(a, b);
      s.conn.execute(
        "INSERT INTO tenant_fair_shares VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("租户公平份额 {} → {}", agent,
          match verdict {
            "unfair_share" => "⛔ 份额不公",
            "fair_partial" => "⚠️ 公平不全",
            "fair_all" => "✅ 全公平",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM tenant_fair_shares")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("fair_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("租户公平份额扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_tenant_fair_share_get, agentos_tenant_fair_share_set, "fairshare_policy", fairshare_value);

#[tauri::command]
pub fn agentos_tenant_fair_share_manage(app: AppHandle, action: String,
  agent: String, tenants: String, weighted: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = fairshare_manage(s, &action, &agent, &tenants, &weighted)?;
    fairshare_value(s, Some(last))
  })
}


// ---------- §62-8 令牌桶余量 ----------
/// 令牌桶余量判定（纯逻辑）。
pub fn buckethead_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "no_headroom" }
  else if rate < 0.98 { "headroom_partial" }
  else { "headroom_all" }
}
value_fn!(buckethead_value, "buckethead_policy",
  "SELECT agent, providers, headroom,verdict \
   FROM token_bucket_headrooms ORDER BY created_at_ms DESC LIMIT 40",
  "令牌桶余量", "令牌桶余量未启用");
fn buckethead_manage(s: &Store, action: &str, agent: &str, providers: &str, headroom: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(providers, 0).max(0);
      let b = pi(headroom, 0).max(0);
      let verdict = buckethead_verdict(a, b);
      s.conn.execute(
        "INSERT INTO token_bucket_headrooms VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("令牌桶余量 {} → {}", agent,
          match verdict {
            "no_headroom" => "⛔ 无余量",
            "headroom_partial" => "⚠️ 余量不全",
            "headroom_all" => "✅ 全留余量",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM token_bucket_headrooms")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("headroom_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("令牌桶余量扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_token_bucket_headroom_get, agentos_token_bucket_headroom_set, "buckethead_policy", buckethead_value);

#[tauri::command]
pub fn agentos_token_bucket_headroom_manage(app: AppHandle, action: String,
  agent: String, providers: String, headroom: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = buckethead_manage(s, &action, &agent, &providers, &headroom)?;
    buckethead_value(s, Some(last))
  })
}


// ---------- §62-9 背压信号 ----------
/// 背压信号判定（纯逻辑）。
pub fn backpress_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "silent_overload" }
  else if rate < 0.98 { "backpressure_partial" }
  else { "backpressure_all" }
}
value_fn!(backpress_value, "backpress_policy",
  "SELECT agent, ensembles, signaling,verdict \
   FROM backpressure_signals ORDER BY created_at_ms DESC LIMIT 40",
  "背压信号", "背压信号未启用");
fn backpress_manage(s: &Store, action: &str, agent: &str, ensembles: &str, signaling: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(ensembles, 0).max(0);
      let b = pi(signaling, 0).max(0);
      let verdict = backpress_verdict(a, b);
      s.conn.execute(
        "INSERT INTO backpressure_signals VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("背压信号 {} → {}", agent,
          match verdict {
            "silent_overload" => "⛔ 静默过载",
            "backpressure_partial" => "⚠️ 背压不全",
            "backpressure_all" => "✅ 全背压",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM backpressure_signals")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("backpressure_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("背压信号扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_backpressure_signal_get, agentos_backpressure_signal_set, "backpress_policy", backpress_value);

#[tauri::command]
pub fn agentos_backpressure_signal_manage(app: AppHandle, action: String,
  agent: String, ensembles: String, signaling: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = backpress_manage(s, &action, &agent, &ensembles, &signaling)?;
    backpress_value(s, Some(last))
  })
}


// ---------- §62-10 容量档案调度 ----------
/// 容量档案调度判定（纯逻辑）。
pub fn capprofile_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "reactive_only" }
  else if rate < 0.98 { "profile_partial" }
  else { "profile_all" }
}
value_fn!(capprofile_value, "capprofile_policy",
  "SELECT agent, profiles, scheduled,verdict \
   FROM capacity_profile_schedules ORDER BY created_at_ms DESC LIMIT 40",
  "容量档案调度", "容量档案调度未启用");
fn capprofile_manage(s: &Store, action: &str, agent: &str, profiles: &str, scheduled: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(profiles, 0).max(0);
      let b = pi(scheduled, 0).max(0);
      let verdict = capprofile_verdict(a, b);
      s.conn.execute(
        "INSERT INTO capacity_profile_schedules VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("容量档案调度 {} → {}", agent,
          match verdict {
            "reactive_only" => "⛔ 纯被动",
            "profile_partial" => "⚠️ 档案不全",
            "profile_all" => "✅ 全调度档案",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM capacity_profile_schedules")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("profile_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("容量档案调度扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_capacity_profile_schedule_get, agentos_capacity_profile_schedule_set, "capprofile_policy", capprofile_value);

#[tauri::command]
pub fn agentos_capacity_profile_schedule_manage(app: AppHandle, action: String,
  agent: String, profiles: String, scheduled: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = capprofile_manage(s, &action, &agent, &profiles, &scheduled)?;
    capprofile_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn admission_round60() {
    assert_eq!(admission_verdict(20, 14), "accept_all_queue");
    assert_eq!(admission_verdict(20, 20), "admission_all");
    let s = Store::open_memory().unwrap();
    let r = admission_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "accept_all_queue");
    let scan = admission_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn resvector_round60() {
    assert_eq!(resvector_verdict(20, 14), "single_concurrency_only");
    assert_eq!(resvector_verdict(20, 20), "vector_all");
    let s = Store::open_memory().unwrap();
    let r = resvector_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "single_concurrency_only");
    let scan = resvector_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn quotarate_round60() {
    assert_eq!(quotarate_verdict(20, 14), "quota_rate_conflated");
    assert_eq!(quotarate_verdict(20, 20), "separated_all");
    let s = Store::open_memory().unwrap();
    let r = quotarate_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "quota_rate_conflated");
    let scan = quotarate_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn boundedq_round60() {
    assert_eq!(boundedq_verdict(20, 14), "unbounded_queue");
    assert_eq!(boundedq_verdict(20, 20), "bounded_all");
    let s = Store::open_memory().unwrap();
    let r = boundedq_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "unbounded_queue");
    let scan = boundedq_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn shedorder_round60() {
    assert_eq!(shedorder_verdict(20, 14), "no_shed_order");
    assert_eq!(shedorder_verdict(20, 20), "shed_defined_all");
    let s = Store::open_memory().unwrap();
    let r = shedorder_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "no_shed_order");
    let scan = shedorder_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn prioaging_round60() {
    assert_eq!(prioaging_verdict(20, 14), "starvation_risk");
    assert_eq!(prioaging_verdict(20, 20), "aging_all");
    let s = Store::open_memory().unwrap();
    let r = prioaging_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "starvation_risk");
    let scan = prioaging_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn fairshare_round60() {
    assert_eq!(fairshare_verdict(20, 14), "unfair_share");
    assert_eq!(fairshare_verdict(20, 20), "fair_all");
    let s = Store::open_memory().unwrap();
    let r = fairshare_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "unfair_share");
    let scan = fairshare_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn buckethead_round60() {
    assert_eq!(buckethead_verdict(20, 14), "no_headroom");
    assert_eq!(buckethead_verdict(20, 20), "headroom_all");
    let s = Store::open_memory().unwrap();
    let r = buckethead_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "no_headroom");
    let scan = buckethead_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn backpress_round60() {
    assert_eq!(backpress_verdict(20, 14), "silent_overload");
    assert_eq!(backpress_verdict(20, 20), "backpressure_all");
    let s = Store::open_memory().unwrap();
    let r = backpress_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "silent_overload");
    let scan = backpress_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn capprofile_round60() {
    assert_eq!(capprofile_verdict(20, 14), "reactive_only");
    assert_eq!(capprofile_verdict(20, 20), "profile_all");
    let s = Store::open_memory().unwrap();
    let r = capprofile_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "reactive_only");
    let scan = capprofile_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
