//! 第四十轮（2026-12-24，§42 十项）：语义缓存命中、工具输出截断、输出上限防御、级联路由升级率、上下文膨胀增速、成本预测偏差、并行工具占比、缓存写费回收、廉价层流量占比、二次成本增长。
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

// ---------- §42-1 语义缓存命中 ----------
/// 语义缓存命中判定（纯逻辑）。
pub fn semanticcache_verdict(requests: i64, cache_hits: i64) -> &'static str {
  let rate = if requests > 0 { cache_hits as f64 / requests as f64 } else { 0.0 };
  if rate < 0.1 { "cache_cold" }
  else if rate < 0.3 { "cache_warming" }
  else { "cache_paying" }
}
value_fn!(semanticcache_value, "semanticcache_policy",
  "SELECT service, requests, cache_hits AS cacheHits,verdict \
   FROM semantic_caches ORDER BY created_at_ms DESC LIMIT 40",
  "语义缓存命中", "语义缓存命中未启用");
fn semanticcache_manage(s: &Store, action: &str, service: &str, requests: &str, cache_hits: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if service.trim().is_empty() {
        return Err("服务不能为空".into());
      }
            let requests = pi(requests, 0).max(0);
      let cache_hits = pi(cache_hits, 0).max(0);
      let verdict = semanticcache_verdict(requests, cache_hits);
      s.conn.execute(
        "INSERT INTO semantic_caches VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), service, requests, cache_hits, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("语义缓存命中 {} → {}", service,
          match verdict {
            "cache_cold" => "⛔ 缓存冷：两层缓存+阈值调优",
            "cache_warming" => "⚠️ 缓存升温中",
            "cache_paying" => "✅ 缓存回本",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM semantic_caches")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("cache_paying")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("语义缓存命中扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_semantic_cache_get, agentos_semantic_cache_set, "semanticcache_policy", semanticcache_value);

#[tauri::command]
pub fn agentos_semantic_cache_manage(app: AppHandle, action: String,
  service: String, requests: String, cache_hits: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = semanticcache_manage(s, &action,
      &service, &requests, &cache_hits)?;
    semanticcache_value(s, Some(last))
  })
}

// ---------- §42-2 工具输出截断 ----------
/// 工具输出截断判定（纯逻辑）。
pub fn tooltruncate_verdict(tool_calls: i64, capped: i64) -> &'static str {
  let rate = if tool_calls > 0 { capped as f64 / tool_calls as f64 } else { 1.0 };
  if rate < 0.8 { "tool_output_flood" }
  else if rate < 0.98 { "truncate_partial" }
  else { "outputs_capped" }
}
value_fn!(tooltruncate_value, "tooltruncate_policy",
  "SELECT agent, tool_calls AS toolCalls, capped,verdict \
   FROM tool_truncates ORDER BY created_at_ms DESC LIMIT 40",
  "工具输出截断", "工具输出截断未启用");
fn tooltruncate_manage(s: &Store, action: &str, agent: &str, tool_calls: &str, capped: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
            let tool_calls = pi(tool_calls, 0).max(0);
      let capped = pi(capped, 0).max(0);
      let verdict = tooltruncate_verdict(tool_calls, capped);
      s.conn.execute(
        "INSERT INTO tool_truncates VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, tool_calls, capped, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("工具输出截断 {} → {}", agent,
          match verdict {
            "tool_output_flood" => "⛔ 工具输出灌爆上下文：封顶+摘要",
            "truncate_partial" => "⚠️ 截断不全",
            "outputs_capped" => "✅ 输出已封顶",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM tool_truncates")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("outputs_capped")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("工具输出截断扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_tool_truncate_get, agentos_tool_truncate_set, "tooltruncate_policy", tooltruncate_value);

#[tauri::command]
pub fn agentos_tool_truncate_manage(app: AppHandle, action: String,
  agent: String, tool_calls: String, capped: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = tooltruncate_manage(s, &action,
      &agent, &tool_calls, &capped)?;
    tooltruncate_value(s, Some(last))
  })
}

// ---------- §42-3 输出上限防御 ----------
/// 输出上限防御判定（纯逻辑）。
pub fn outputcap_verdict(calls: i64, capped_calls: i64) -> &'static str {
  let rate = if calls > 0 { capped_calls as f64 / calls as f64 } else { 1.0 };
  if rate < 0.9 { "output_unbounded" }
  else if rate < 1.0 { "output_cap_partial" }
  else { "output_capped" }
}
value_fn!(outputcap_value, "outputcap_policy",
  "SELECT agent, calls, capped_calls AS cappedCalls,verdict \
   FROM output_caps ORDER BY created_at_ms DESC LIMIT 40",
  "输出上限防御", "输出上限防御未启用");
fn outputcap_manage(s: &Store, action: &str, agent: &str, calls: &str, capped_calls: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
            let calls = pi(calls, 0).max(0);
      let capped_calls = pi(capped_calls, 0).max(0);
      let verdict = outputcap_verdict(calls, capped_calls);
      s.conn.execute(
        "INSERT INTO output_caps VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, calls, capped_calls, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("输出上限防御 {} → {}", agent,
          match verdict {
            "output_unbounded" => "⛔ 输出无界：每调用设 max_tokens",
            "output_cap_partial" => "⚠️ 上限不全",
            "output_capped" => "✅ 输出封顶",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM output_caps")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("output_capped")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("输出上限防御扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_output_cap_get, agentos_output_cap_set, "outputcap_policy", outputcap_value);

#[tauri::command]
pub fn agentos_output_cap_manage(app: AppHandle, action: String,
  agent: String, calls: String, capped_calls: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = outputcap_manage(s, &action,
      &agent, &calls, &capped_calls)?;
    outputcap_value(s, Some(last))
  })
}

// ---------- §42-4 级联路由升级率 ----------
/// 级联路由升级率判定（纯逻辑）。
pub fn cascade_verdict(requests: i64, escalated: i64) -> &'static str {
  let rate = if requests > 0 { escalated as f64 / requests as f64 } else { 0.0 };
  if rate >= 0.6 { "cascade_ineffective" }
  else if rate <= 0.02 && requests >= 100 { "cascade_never_escalates" }
  else { "cascade_balanced" }
}
value_fn!(cascade_value, "cascade_policy",
  "SELECT service, requests, escalated,verdict \
   FROM cascade_routes ORDER BY created_at_ms DESC LIMIT 40",
  "级联路由升级率", "级联路由升级率未启用");
fn cascade_manage(s: &Store, action: &str, service: &str, requests: &str, escalated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if service.trim().is_empty() {
        return Err("服务不能为空".into());
      }
            let requests = pi(requests, 0).max(0);
      let escalated = pi(escalated, 0).max(0);
      let verdict = cascade_verdict(requests, escalated);
      s.conn.execute(
        "INSERT INTO cascade_routes VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), service, requests, escalated, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("级联路由升级率 {} → {}", service,
          match verdict {
            "cascade_ineffective" => "⛔ 级联失效：多数请求直达贵模型",
            "cascade_never_escalates" => "⚠️ 从不升级：查置信阈值",
            "cascade_balanced" => "✅ 级联平衡",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cascade_routes")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("cascade_balanced")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("级联路由升级率扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_cascade_route_get, agentos_cascade_route_set, "cascade_policy", cascade_value);

#[tauri::command]
pub fn agentos_cascade_route_manage(app: AppHandle, action: String,
  service: String, requests: String, escalated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cascade_manage(s, &action,
      &service, &requests, &escalated)?;
    cascade_value(s, Some(last))
  })
}

// ---------- §42-5 上下文膨胀增速 ----------
/// 上下文膨胀增速判定（纯逻辑）。
pub fn contextbloat_verdict(start_k: f64, now_k: f64) -> &'static str {
  let growth = if start_k > 0.0 { now_k / start_k } else { 1.0 };
  if now_k >= 80.0 || growth >= 4.0 { "context_bloated" }
  else if growth >= 2.0 { "context_growing" }
  else { "context_lean" }
}
value_fn!(contextbloat_value, "contextbloat_policy",
  "SELECT agent, start_k AS startK, now_k AS nowK,verdict \
   FROM context_bloats ORDER BY created_at_ms DESC LIMIT 40",
  "上下文膨胀增速", "上下文膨胀增速未启用");
fn contextbloat_manage(s: &Store, action: &str, agent: &str, start_k: &str, now_k: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
            let start_k = pf(start_k, 0.0);
      let now_k = pf(now_k, 0.0);
      let verdict = contextbloat_verdict(start_k, now_k);
      s.conn.execute(
        "INSERT INTO context_bloats VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, start_k, now_k, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("上下文膨胀增速 {} → {}", agent,
          match verdict {
            "context_bloated" => "⛔ 上下文膨胀：检索注入替代全量历史",
            "context_growing" => "⚠️ 上下文增长中",
            "context_lean" => "✅ 上下文精瘦",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM context_bloats")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("context_lean")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("上下文膨胀增速扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_context_bloat_get, agentos_context_bloat_set, "contextbloat_policy", contextbloat_value);

#[tauri::command]
pub fn agentos_context_bloat_manage(app: AppHandle, action: String,
  agent: String, start_k: String, now_k: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = contextbloat_manage(s, &action,
      &agent, &start_k, &now_k)?;
    contextbloat_value(s, Some(last))
  })
}

// ---------- §42-6 成本预测偏差 ----------
/// 成本预测偏差判定（纯逻辑）。
pub fn forecastmiss_verdict(forecast: f64, actual: f64) -> &'static str {
  let dev = if forecast > 0.0 { (actual - forecast).abs() / forecast } else { 0.0 };
  if dev >= 0.5 { "forecast_blind" }
  else if dev >= 0.1 { "forecast_off" }
  else { "forecast_accurate" }
}
value_fn!(forecastmiss_value, "forecastmiss_policy",
  "SELECT period, forecast, actual,verdict \
   FROM forecast_misses ORDER BY created_at_ms DESC LIMIT 40",
  "成本预测偏差", "成本预测偏差未启用");
fn forecastmiss_manage(s: &Store, action: &str, period: &str, forecast: &str, actual: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if period.trim().is_empty() {
        return Err("周期不能为空".into());
      }
            let forecast = pf(forecast, 0.0);
      let actual = pf(actual, 0.0);
      let verdict = forecastmiss_verdict(forecast, actual);
      s.conn.execute(
        "INSERT INTO forecast_misses VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), period, forecast, actual, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("成本预测偏差 {} → {}", period,
          match verdict {
            "forecast_blind" => "⛔ 预测失明：步级归因+预算熔断",
            "forecast_off" => "⚠️ 预测偏差",
            "forecast_accurate" => "✅ 预测准确",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM forecast_misses")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("forecast_accurate")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("成本预测偏差扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_forecast_miss_get, agentos_forecast_miss_set, "forecastmiss_policy", forecastmiss_value);

#[tauri::command]
pub fn agentos_forecast_miss_manage(app: AppHandle, action: String,
  period: String, forecast: String, actual: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = forecastmiss_manage(s, &action,
      &period, &forecast, &actual)?;
    forecastmiss_value(s, Some(last))
  })
}

// ---------- §42-7 并行工具占比 ----------
/// 并行工具占比判定（纯逻辑）。
pub fn paralleltools_verdict(independent: i64, parallelized: i64) -> &'static str {
  let rate = if independent > 0 { parallelized as f64 / independent as f64 } else { 1.0 };
  if rate < 0.5 { "tools_serialized" }
  else if rate < 0.9 { "parallel_partial" }
  else { "tools_parallel" }
}
value_fn!(paralleltools_value, "paralleltools_policy",
  "SELECT agent, independent, parallelized,verdict \
   FROM parallel_tools ORDER BY created_at_ms DESC LIMIT 40",
  "并行工具占比", "并行工具占比未启用");
fn paralleltools_manage(s: &Store, action: &str, agent: &str, independent: &str, parallelized: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
            let independent = pi(independent, 0).max(0);
      let parallelized = pi(parallelized, 0).max(0);
      let verdict = paralleltools_verdict(independent, parallelized);
      s.conn.execute(
        "INSERT INTO parallel_tools VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, independent, parallelized, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("并行工具占比 {} → {}", agent,
          match verdict {
            "tools_serialized" => "⛔ 工具串行化：独立调用同轮并行",
            "parallel_partial" => "⚠️ 并行不全",
            "tools_parallel" => "✅ 工具并行",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM parallel_tools")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("tools_parallel")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("并行工具占比扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_parallel_tools_get, agentos_parallel_tools_set, "paralleltools_policy", paralleltools_value);

#[tauri::command]
pub fn agentos_parallel_tools_manage(app: AppHandle, action: String,
  agent: String, independent: String, parallelized: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = paralleltools_manage(s, &action,
      &agent, &independent, &parallelized)?;
    paralleltools_value(s, Some(last))
  })
}

// ---------- §42-8 缓存写费回收 ----------
/// 缓存写费回收判定（纯逻辑）。
pub fn cachewritefee_verdict(writes: i64, reads: i64) -> &'static str {
  let per = if writes > 0 { reads as f64 / writes as f64 } else { 0.0 };
  if per < 1.0 { "cache_write_wasted" }
  else if per < 2.0 { "cache_write_marginal" }
  else { "cache_write_recovered" }
}
value_fn!(cachewritefee_value, "cachewritefee_policy",
  "SELECT service, writes, reads,verdict \
   FROM cache_write_fees ORDER BY created_at_ms DESC LIMIT 40",
  "缓存写费回收", "缓存写费回收未启用");
fn cachewritefee_manage(s: &Store, action: &str, service: &str, writes: &str, reads: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if service.trim().is_empty() {
        return Err("服务不能为空".into());
      }
            let writes = pi(writes, 0).max(0);
      let reads = pi(reads, 0).max(0);
      let verdict = cachewritefee_verdict(writes, reads);
      s.conn.execute(
        "INSERT INTO cache_write_fees VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), service, writes, reads, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("缓存写费回收 {} → {}", service,
          match verdict {
            "cache_write_wasted" => "⛔ 写缓存白写：低复用别开缓存",
            "cache_write_marginal" => "⚠️ 写费勉强回收",
            "cache_write_recovered" => "✅ 写费回收",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cache_write_fees")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("cache_write_recovered")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("缓存写费回收扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_cache_write_fee_get, agentos_cache_write_fee_set, "cachewritefee_policy", cachewritefee_value);

#[tauri::command]
pub fn agentos_cache_write_fee_manage(app: AppHandle, action: String,
  service: String, writes: String, reads: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cachewritefee_manage(s, &action,
      &service, &writes, &reads)?;
    cachewritefee_value(s, Some(last))
  })
}

// ---------- §42-9 廉价层流量占比 ----------
/// 廉价层流量占比判定（纯逻辑）。
pub fn cheapshare_verdict(requests: i64, cheap: i64) -> &'static str {
  let rate = if requests > 0 { cheap as f64 / requests as f64 } else { 0.0 };
  if rate < 0.4 { "frontier_for_everything" }
  else if rate < 0.7 { "tiering_partial" }
  else { "tiering_effective" }
}
value_fn!(cheapshare_value, "cheapshare_policy",
  "SELECT service, requests, cheap,verdict \
   FROM cheap_tier_shares ORDER BY created_at_ms DESC LIMIT 40",
  "廉价层流量占比", "廉价层流量占比未启用");
fn cheapshare_manage(s: &Store, action: &str, service: &str, requests: &str, cheap: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if service.trim().is_empty() {
        return Err("服务不能为空".into());
      }
            let requests = pi(requests, 0).max(0);
      let cheap = pi(cheap, 0).max(0);
      let verdict = cheapshare_verdict(requests, cheap);
      s.conn.execute(
        "INSERT INTO cheap_tier_shares VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), service, requests, cheap, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("廉价层流量占比 {} → {}", service,
          match verdict {
            "frontier_for_everything" => "⛔ 全走前沿模型：简单任务下放廉价层",
            "tiering_partial" => "⚠️ 分层不全",
            "tiering_effective" => "✅ 分层有效",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cheap_tier_shares")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("tiering_effective")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("廉价层流量占比扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_cheap_tier_share_get, agentos_cheap_tier_share_set, "cheapshare_policy", cheapshare_value);

#[tauri::command]
pub fn agentos_cheap_tier_share_manage(app: AppHandle, action: String,
  service: String, requests: String, cheap: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cheapshare_manage(s, &action,
      &service, &requests, &cheap)?;
    cheapshare_value(s, Some(last))
  })
}

// ---------- §42-10 二次成本增长 ----------
/// 二次成本增长判定（纯逻辑）。
pub fn quadraticcost_verdict(steps: i64, resend_share: f64) -> &'static str {
  if steps >= 10 && resend_share >= 0.7 { "quadratic_cost" }
  else if resend_share >= 0.5 { "resend_heavy" }
  else { "cost_linear" }
}
value_fn!(quadraticcost_value, "quadraticcost_policy",
  "SELECT agent, steps, resend_share AS resendShare,verdict \
   FROM quadratic_costs ORDER BY created_at_ms DESC LIMIT 40",
  "二次成本增长", "二次成本增长未启用");
fn quadraticcost_manage(s: &Store, action: &str, agent: &str, steps: &str, resend_share: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "assess" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
            let steps = pi(steps, 0).max(0);
      let resend_share = pf(resend_share, 0.0);
      let verdict = quadraticcost_verdict(steps, resend_share);
      s.conn.execute(
        "INSERT INTO quadratic_costs VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, steps, resend_share, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("二次成本增长 {} → {}", agent,
          match verdict {
            "quadratic_cost" => "⛔ 二次成本：前缀缓存+历史压缩",
            "resend_heavy" => "⚠️ 重发偏重",
            "cost_linear" => "✅ 成本线性",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM quadratic_costs")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("cost_linear")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("二次成本增长扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 assess 或 scan".into()),
  }
}

policy_cmds!(agentos_quadratic_cost_get, agentos_quadratic_cost_set, "quadraticcost_policy", quadraticcost_value);

#[tauri::command]
pub fn agentos_quadratic_cost_manage(app: AppHandle, action: String,
  agent: String, steps: String, resend_share: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = quadraticcost_manage(s, &action,
      &agent, &steps, &resend_share)?;
    quadraticcost_value(s, Some(last))
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn semanticcache_round40() {
    assert_eq!(semanticcache_verdict(100, 5), "cache_cold");
    assert_eq!(semanticcache_verdict(100, 50), "cache_paying");
    let s = Store::open_memory().unwrap();
    let r = semanticcache_manage(&s, "audit", "svc", "100", "5").unwrap();
    assert_eq!(r["verdict"], "cache_cold");
    let scan = semanticcache_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn tooltruncate_round40() {
    assert_eq!(tooltruncate_verdict(100, 30), "tool_output_flood");
    assert_eq!(tooltruncate_verdict(100, 100), "outputs_capped");
    let s = Store::open_memory().unwrap();
    let r = tooltruncate_manage(&s, "audit", "agent-a", "100", "30").unwrap();
    assert_eq!(r["verdict"], "tool_output_flood");
    let scan = tooltruncate_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn outputcap_round40() {
    assert_eq!(outputcap_verdict(100, 50), "output_unbounded");
    assert_eq!(outputcap_verdict(100, 100), "output_capped");
    let s = Store::open_memory().unwrap();
    let r = outputcap_manage(&s, "audit", "agent-a", "100", "50").unwrap();
    assert_eq!(r["verdict"], "output_unbounded");
    let scan = outputcap_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn cascade_round40() {
    assert_eq!(cascade_verdict(100, 80), "cascade_ineffective");
    assert_eq!(cascade_verdict(100, 20), "cascade_balanced");
    let s = Store::open_memory().unwrap();
    let r = cascade_manage(&s, "audit", "svc", "100", "80").unwrap();
    assert_eq!(r["verdict"], "cascade_ineffective");
    let scan = cascade_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn contextbloat_round40() {
    assert_eq!(contextbloat_verdict(10.0, 100.0), "context_bloated");
    assert_eq!(contextbloat_verdict(10.0, 12.0), "context_lean");
    let s = Store::open_memory().unwrap();
    let r = contextbloat_manage(&s, "audit", "agent-a", "10", "100").unwrap();
    assert_eq!(r["verdict"], "context_bloated");
    let scan = contextbloat_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn forecastmiss_round40() {
    assert_eq!(forecastmiss_verdict(100.0, 200.0), "forecast_blind");
    assert_eq!(forecastmiss_verdict(100.0, 105.0), "forecast_accurate");
    let s = Store::open_memory().unwrap();
    let r = forecastmiss_manage(&s, "audit", "2026-12", "100", "200").unwrap();
    assert_eq!(r["verdict"], "forecast_blind");
    let scan = forecastmiss_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn paralleltools_round40() {
    assert_eq!(paralleltools_verdict(100, 20), "tools_serialized");
    assert_eq!(paralleltools_verdict(100, 95), "tools_parallel");
    let s = Store::open_memory().unwrap();
    let r = paralleltools_manage(&s, "audit", "agent-a", "100", "20").unwrap();
    assert_eq!(r["verdict"], "tools_serialized");
    let scan = paralleltools_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn cachewritefee_round40() {
    assert_eq!(cachewritefee_verdict(100, 50), "cache_write_wasted");
    assert_eq!(cachewritefee_verdict(100, 300), "cache_write_recovered");
    let s = Store::open_memory().unwrap();
    let r = cachewritefee_manage(&s, "audit", "svc", "100", "50").unwrap();
    assert_eq!(r["verdict"], "cache_write_wasted");
    let scan = cachewritefee_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn cheapshare_round40() {
    assert_eq!(cheapshare_verdict(100, 20), "frontier_for_everything");
    assert_eq!(cheapshare_verdict(100, 80), "tiering_effective");
    let s = Store::open_memory().unwrap();
    let r = cheapshare_manage(&s, "audit", "svc", "100", "20").unwrap();
    assert_eq!(r["verdict"], "frontier_for_everything");
    let scan = cheapshare_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn quadraticcost_round40() {
    assert_eq!(quadraticcost_verdict(15, 0.85), "quadratic_cost");
    assert_eq!(quadraticcost_verdict(5, 0.3), "cost_linear");
    let s = Store::open_memory().unwrap();
    let r = quadraticcost_manage(&s, "assess", "agent-a", "15", "0.85").unwrap();
    assert_eq!(r["verdict"], "quadratic_cost");
    let scan = quadraticcost_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
