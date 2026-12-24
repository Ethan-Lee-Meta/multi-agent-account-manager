//! 第79轮（2026-12-24，§81 十项）：缓存写占比、粘性路由、缓存盈亏平衡、前缀排序、升级双付、路由器费用、批处理接口、成功任务成本、循环倍增、系统提示缓存。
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


// ---------- §81-1 缓存写占比 ----------
/// 缓存写占比判定（纯逻辑）。
pub fn cost_cachewrite_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "cache_write_blind" }
  else if rate < 0.98 { "cachewrite_partial" }
  else { "cache_write_tracked_all" }
}
value_fn!(cost_cachewrite_value, "cost_cachewrite_policy",
  "SELECT agent, spend, tracked,verdict \
   FROM cost_cache_write_shares ORDER BY created_at_ms DESC LIMIT 40",
  "缓存写占比", "缓存写占比未启用");
fn cost_cachewrite_manage(s: &Store, action: &str, agent: &str, spend: &str, tracked: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(spend, 0).max(0);
      let b = pi(tracked, 0).max(0);
      let verdict = cost_cachewrite_verdict(a, b);
      s.conn.execute(
        "INSERT INTO cost_cache_write_shares VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("缓存写占比 {} → {}", agent,
          match verdict {
            "cache_write_blind" => "⛔ 缓存写盲区",
            "cachewrite_partial" => "⚠️ 追踪不全",
            "cache_write_tracked_all" => "✅ 全追踪",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cost_cache_write_shares")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("cache_write_tracked_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("缓存写占比扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_cost_cache_write_share_get, agentos_cost_cache_write_share_set, "cost_cachewrite_policy", cost_cachewrite_value);

#[tauri::command]
pub fn agentos_cost_cache_write_share_manage(app: AppHandle, action: String,
  agent: String, spend: String, tracked: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cost_cachewrite_manage(s, &action, &agent, &spend, &tracked)?;
    cost_cachewrite_value(s, Some(last))
  })
}


// ---------- §81-2 粘性路由 ----------
/// 粘性路由判定（纯逻辑）。
pub fn cost_sticky_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "routing_breaks_cache" }
  else if rate < 0.98 { "sticky_partial" }
  else { "routing_sticky_all" }
}
value_fn!(cost_sticky_value, "cost_sticky_policy",
  "SELECT agent, routes, sticky,verdict \
   FROM cost_sticky_routings ORDER BY created_at_ms DESC LIMIT 40",
  "粘性路由", "粘性路由未启用");
fn cost_sticky_manage(s: &Store, action: &str, agent: &str, routes: &str, sticky: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(routes, 0).max(0);
      let b = pi(sticky, 0).max(0);
      let verdict = cost_sticky_verdict(a, b);
      s.conn.execute(
        "INSERT INTO cost_sticky_routings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("粘性路由 {} → {}", agent,
          match verdict {
            "routing_breaks_cache" => "⛔ 路由毁缓存",
            "sticky_partial" => "⚠️ 粘性不全",
            "routing_sticky_all" => "✅ 全粘性",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cost_sticky_routings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("routing_sticky_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("粘性路由扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_cost_sticky_routing_get, agentos_cost_sticky_routing_set, "cost_sticky_policy", cost_sticky_value);

#[tauri::command]
pub fn agentos_cost_sticky_routing_manage(app: AppHandle, action: String,
  agent: String, routes: String, sticky: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cost_sticky_manage(s, &action, &agent, &routes, &sticky)?;
    cost_sticky_value(s, Some(last))
  })
}


// ---------- §81-3 缓存盈亏平衡 ----------
/// 缓存盈亏平衡判定（纯逻辑）。
pub fn cost_breakeven_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "cache_below_breakeven" }
  else if rate < 0.98 { "breakeven_partial" }
  else { "cache_profitable_all" }
}
value_fn!(cost_breakeven_value, "cost_breakeven_policy",
  "SELECT agent, caches, profitable,verdict \
   FROM cost_cache_breakevens ORDER BY created_at_ms DESC LIMIT 40",
  "缓存盈亏平衡", "缓存盈亏平衡未启用");
fn cost_breakeven_manage(s: &Store, action: &str, agent: &str, caches: &str, profitable: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(caches, 0).max(0);
      let b = pi(profitable, 0).max(0);
      let verdict = cost_breakeven_verdict(a, b);
      s.conn.execute(
        "INSERT INTO cost_cache_breakevens VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("缓存盈亏平衡 {} → {}", agent,
          match verdict {
            "cache_below_breakeven" => "⛔ 缓存亏本",
            "breakeven_partial" => "⚠️ 盈利不全",
            "cache_profitable_all" => "✅ 全盈利",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cost_cache_breakevens")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("cache_profitable_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("缓存盈亏平衡扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_cost_cache_breakeven_get, agentos_cost_cache_breakeven_set, "cost_breakeven_policy", cost_breakeven_value);

#[tauri::command]
pub fn agentos_cost_cache_breakeven_manage(app: AppHandle, action: String,
  agent: String, caches: String, profitable: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cost_breakeven_manage(s, &action, &agent, &caches, &profitable)?;
    cost_breakeven_value(s, Some(last))
  })
}


// ---------- §81-4 前缀排序 ----------
/// 前缀排序判定（纯逻辑）。
pub fn cost_prefixorder_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "prefix_disordered" }
  else if rate < 0.98 { "order_partial" }
  else { "prefix_ordered_all" }
}
value_fn!(cost_prefixorder_value, "cost_prefixorder_policy",
  "SELECT agent, prompts, ordered,verdict \
   FROM cost_prefix_orderings ORDER BY created_at_ms DESC LIMIT 40",
  "前缀排序", "前缀排序未启用");
fn cost_prefixorder_manage(s: &Store, action: &str, agent: &str, prompts: &str, ordered: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(prompts, 0).max(0);
      let b = pi(ordered, 0).max(0);
      let verdict = cost_prefixorder_verdict(a, b);
      s.conn.execute(
        "INSERT INTO cost_prefix_orderings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("前缀排序 {} → {}", agent,
          match verdict {
            "prefix_disordered" => "⛔ 前缀乱序",
            "order_partial" => "⚠️ 排序不全",
            "prefix_ordered_all" => "✅ 全排序",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cost_prefix_orderings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("prefix_ordered_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("前缀排序扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_cost_prefix_ordering_get, agentos_cost_prefix_ordering_set, "cost_prefixorder_policy", cost_prefixorder_value);

#[tauri::command]
pub fn agentos_cost_prefix_ordering_manage(app: AppHandle, action: String,
  agent: String, prompts: String, ordered: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cost_prefixorder_manage(s, &action, &agent, &prompts, &ordered)?;
    cost_prefixorder_value(s, Some(last))
  })
}


// ---------- §81-5 升级双付 ----------
/// 升级双付判定（纯逻辑）。
pub fn cost_escalation_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "escalation_unaccounted" }
  else if rate < 0.98 { "escalation_partial" }
  else { "escalation_accounted_all" }
}
value_fn!(cost_escalation_value, "cost_escalation_policy",
  "SELECT agent, escalations, accounted,verdict \
   FROM cost_escalation_doubles ORDER BY created_at_ms DESC LIMIT 40",
  "升级双付", "升级双付未启用");
fn cost_escalation_manage(s: &Store, action: &str, agent: &str, escalations: &str, accounted: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(escalations, 0).max(0);
      let b = pi(accounted, 0).max(0);
      let verdict = cost_escalation_verdict(a, b);
      s.conn.execute(
        "INSERT INTO cost_escalation_doubles VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("升级双付 {} → {}", agent,
          match verdict {
            "escalation_unaccounted" => "⛔ 升级未核算",
            "escalation_partial" => "⚠️ 核算不全",
            "escalation_accounted_all" => "✅ 全核算",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cost_escalation_doubles")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("escalation_accounted_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("升级双付扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_cost_escalation_double_get, agentos_cost_escalation_double_set, "cost_escalation_policy", cost_escalation_value);

#[tauri::command]
pub fn agentos_cost_escalation_double_manage(app: AppHandle, action: String,
  agent: String, escalations: String, accounted: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cost_escalation_manage(s, &action, &agent, &escalations, &accounted)?;
    cost_escalation_value(s, Some(last))
  })
}


// ---------- §81-6 路由器费用 ----------
/// 路由器费用判定（纯逻辑）。
pub fn cost_routerfee_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "router_fee_ignored" }
  else if rate < 0.98 { "routerfee_partial" }
  else { "router_fee_accounted_all" }
}
value_fn!(cost_routerfee_value, "cost_routerfee_policy",
  "SELECT agent, routers, accounted,verdict \
   FROM cost_router_fees ORDER BY created_at_ms DESC LIMIT 40",
  "路由器费用", "路由器费用未启用");
fn cost_routerfee_manage(s: &Store, action: &str, agent: &str, routers: &str, accounted: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(routers, 0).max(0);
      let b = pi(accounted, 0).max(0);
      let verdict = cost_routerfee_verdict(a, b);
      s.conn.execute(
        "INSERT INTO cost_router_fees VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("路由器费用 {} → {}", agent,
          match verdict {
            "router_fee_ignored" => "⛔ 路由费忽视",
            "routerfee_partial" => "⚠️ 核算不全",
            "router_fee_accounted_all" => "✅ 全核算",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cost_router_fees")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("router_fee_accounted_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("路由器费用扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_cost_router_fee_get, agentos_cost_router_fee_set, "cost_routerfee_policy", cost_routerfee_value);

#[tauri::command]
pub fn agentos_cost_router_fee_manage(app: AppHandle, action: String,
  agent: String, routers: String, accounted: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cost_routerfee_manage(s, &action, &agent, &routers, &accounted)?;
    cost_routerfee_value(s, Some(last))
  })
}


// ---------- §81-7 批处理接口 ----------
/// 批处理接口判定（纯逻辑）。
pub fn cost_batch_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "batch_unused" }
  else if rate < 0.98 { "batch_partial" }
  else { "batch_used_all" }
}
value_fn!(cost_batch_value, "cost_batch_policy",
  "SELECT agent, jobs, batched,verdict \
   FROM cost_batch_apis ORDER BY created_at_ms DESC LIMIT 40",
  "批处理接口", "批处理接口未启用");
fn cost_batch_manage(s: &Store, action: &str, agent: &str, jobs: &str, batched: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(jobs, 0).max(0);
      let b = pi(batched, 0).max(0);
      let verdict = cost_batch_verdict(a, b);
      s.conn.execute(
        "INSERT INTO cost_batch_apis VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("批处理接口 {} → {}", agent,
          match verdict {
            "batch_unused" => "⛔ 批处理未用",
            "batch_partial" => "⚠️ 批处理不全",
            "batch_used_all" => "✅ 全批处理",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cost_batch_apis")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("batch_used_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("批处理接口扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_cost_batch_api_get, agentos_cost_batch_api_set, "cost_batch_policy", cost_batch_value);

#[tauri::command]
pub fn agentos_cost_batch_api_manage(app: AppHandle, action: String,
  agent: String, jobs: String, batched: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cost_batch_manage(s, &action, &agent, &jobs, &batched)?;
    cost_batch_value(s, Some(last))
  })
}


// ---------- §81-8 成功任务成本 ----------
/// 成功任务成本判定（纯逻辑）。
pub fn cost_pertask_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "cost_per_attempt_only" }
  else if rate < 0.98 { "pertask_partial" }
  else { "cost_per_success_all" }
}
value_fn!(cost_pertask_value, "cost_pertask_policy",
  "SELECT agent, tasks, succeeded,verdict \
   FROM cost_per_successful_tasks ORDER BY created_at_ms DESC LIMIT 40",
  "成功任务成本", "成功任务成本未启用");
fn cost_pertask_manage(s: &Store, action: &str, agent: &str, tasks: &str, succeeded: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tasks, 0).max(0);
      let b = pi(succeeded, 0).max(0);
      let verdict = cost_pertask_verdict(a, b);
      s.conn.execute(
        "INSERT INTO cost_per_successful_tasks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("成功任务成本 {} → {}", agent,
          match verdict {
            "cost_per_attempt_only" => "⛔ 只算尝试成本",
            "pertask_partial" => "⚠️ 成功不全",
            "cost_per_success_all" => "✅ 全成功口径",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cost_per_successful_tasks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("cost_per_success_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("成功任务成本扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_cost_per_successful_task_get, agentos_cost_per_successful_task_set, "cost_pertask_policy", cost_pertask_value);

#[tauri::command]
pub fn agentos_cost_per_successful_task_manage(app: AppHandle, action: String,
  agent: String, tasks: String, succeeded: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cost_pertask_manage(s, &action, &agent, &tasks, &succeeded)?;
    cost_pertask_value(s, Some(last))
  })
}


// ---------- §81-9 循环倍增 ----------
/// 循环倍增判定（纯逻辑）。
pub fn cost_loop_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "loop_cost_runaway2" }
  else if rate < 0.98 { "loop_partial" }
  else { "loop_bounded_all" }
}
value_fn!(cost_loop_value, "cost_loop_policy",
  "SELECT agent, loops, bounded,verdict \
   FROM cost_loop_multipliers ORDER BY created_at_ms DESC LIMIT 40",
  "循环倍增", "循环倍增未启用");
fn cost_loop_manage(s: &Store, action: &str, agent: &str, loops: &str, bounded: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(loops, 0).max(0);
      let b = pi(bounded, 0).max(0);
      let verdict = cost_loop_verdict(a, b);
      s.conn.execute(
        "INSERT INTO cost_loop_multipliers VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("循环倍增 {} → {}", agent,
          match verdict {
            "loop_cost_runaway2" => "⛔ 循环成本失控",
            "loop_partial" => "⚠️ 有界不全",
            "loop_bounded_all" => "✅ 全有界",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cost_loop_multipliers")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("loop_bounded_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("循环倍增扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_cost_loop_multiplier_get, agentos_cost_loop_multiplier_set, "cost_loop_policy", cost_loop_value);

#[tauri::command]
pub fn agentos_cost_loop_multiplier_manage(app: AppHandle, action: String,
  agent: String, loops: String, bounded: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cost_loop_manage(s, &action, &agent, &loops, &bounded)?;
    cost_loop_value(s, Some(last))
  })
}


// ---------- §81-10 系统提示缓存 ----------
/// 系统提示缓存判定（纯逻辑）。
pub fn cost_systemcache_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "system_uncached" }
  else if rate < 0.98 { "syscache_partial" }
  else { "system_cached_all" }
}
value_fn!(cost_systemcache_value, "cost_systemcache_policy",
  "SELECT agent, prompts, cached,verdict \
   FROM cost_system_prompt_caches ORDER BY created_at_ms DESC LIMIT 40",
  "系统提示缓存", "系统提示缓存未启用");
fn cost_systemcache_manage(s: &Store, action: &str, agent: &str, prompts: &str, cached: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(prompts, 0).max(0);
      let b = pi(cached, 0).max(0);
      let verdict = cost_systemcache_verdict(a, b);
      s.conn.execute(
        "INSERT INTO cost_system_prompt_caches VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("系统提示缓存 {} → {}", agent,
          match verdict {
            "system_uncached" => "⛔ 系统提示未缓存",
            "syscache_partial" => "⚠️ 缓存不全",
            "system_cached_all" => "✅ 全缓存",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cost_system_prompt_caches")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("system_cached_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("系统提示缓存扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_cost_system_prompt_cache_get, agentos_cost_system_prompt_cache_set, "cost_systemcache_policy", cost_systemcache_value);

#[tauri::command]
pub fn agentos_cost_system_prompt_cache_manage(app: AppHandle, action: String,
  agent: String, prompts: String, cached: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cost_systemcache_manage(s, &action, &agent, &prompts, &cached)?;
    cost_systemcache_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn cost_cachewrite_round79() {
    assert_eq!(cost_cachewrite_verdict(20, 14), "cache_write_blind");
    assert_eq!(cost_cachewrite_verdict(20, 20), "cache_write_tracked_all");
    let s = Store::open_memory().unwrap();
    let r = cost_cachewrite_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "cache_write_blind");
    let scan = cost_cachewrite_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn cost_sticky_round79() {
    assert_eq!(cost_sticky_verdict(20, 14), "routing_breaks_cache");
    assert_eq!(cost_sticky_verdict(20, 20), "routing_sticky_all");
    let s = Store::open_memory().unwrap();
    let r = cost_sticky_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "routing_breaks_cache");
    let scan = cost_sticky_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn cost_breakeven_round79() {
    assert_eq!(cost_breakeven_verdict(20, 14), "cache_below_breakeven");
    assert_eq!(cost_breakeven_verdict(20, 20), "cache_profitable_all");
    let s = Store::open_memory().unwrap();
    let r = cost_breakeven_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "cache_below_breakeven");
    let scan = cost_breakeven_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn cost_prefixorder_round79() {
    assert_eq!(cost_prefixorder_verdict(20, 14), "prefix_disordered");
    assert_eq!(cost_prefixorder_verdict(20, 20), "prefix_ordered_all");
    let s = Store::open_memory().unwrap();
    let r = cost_prefixorder_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "prefix_disordered");
    let scan = cost_prefixorder_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn cost_escalation_round79() {
    assert_eq!(cost_escalation_verdict(20, 14), "escalation_unaccounted");
    assert_eq!(cost_escalation_verdict(20, 20), "escalation_accounted_all");
    let s = Store::open_memory().unwrap();
    let r = cost_escalation_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "escalation_unaccounted");
    let scan = cost_escalation_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn cost_routerfee_round79() {
    assert_eq!(cost_routerfee_verdict(20, 14), "router_fee_ignored");
    assert_eq!(cost_routerfee_verdict(20, 20), "router_fee_accounted_all");
    let s = Store::open_memory().unwrap();
    let r = cost_routerfee_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "router_fee_ignored");
    let scan = cost_routerfee_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn cost_batch_round79() {
    assert_eq!(cost_batch_verdict(20, 14), "batch_unused");
    assert_eq!(cost_batch_verdict(20, 20), "batch_used_all");
    let s = Store::open_memory().unwrap();
    let r = cost_batch_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "batch_unused");
    let scan = cost_batch_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn cost_pertask_round79() {
    assert_eq!(cost_pertask_verdict(20, 14), "cost_per_attempt_only");
    assert_eq!(cost_pertask_verdict(20, 20), "cost_per_success_all");
    let s = Store::open_memory().unwrap();
    let r = cost_pertask_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "cost_per_attempt_only");
    let scan = cost_pertask_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn cost_loop_round79() {
    assert_eq!(cost_loop_verdict(20, 14), "loop_cost_runaway2");
    assert_eq!(cost_loop_verdict(20, 20), "loop_bounded_all");
    let s = Store::open_memory().unwrap();
    let r = cost_loop_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "loop_cost_runaway2");
    let scan = cost_loop_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn cost_systemcache_round79() {
    assert_eq!(cost_systemcache_verdict(20, 14), "system_uncached");
    assert_eq!(cost_systemcache_verdict(20, 20), "system_cached_all");
    let s = Store::open_memory().unwrap();
    let r = cost_systemcache_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "system_uncached");
    let scan = cost_systemcache_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
