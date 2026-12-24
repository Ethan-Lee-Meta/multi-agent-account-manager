//! 第97轮（2026-12-24，§99 十项）：首字延迟预算、流式置信门控、流式竞态防护、投机工具调用、写操作缓冲、异步IO重叠、投机取消、并行工具延迟、状态行流式、部分结果纠正。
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


// ---------- §99-1 首字延迟预算 ----------
/// 首字延迟预算判定（纯逻辑）。
pub fn lt_ttft_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(lt_ttft_value, "lt_ttft_policy",
  "SELECT agent, requests, within,verdict \
   FROM lt_ttft_budgets ORDER BY created_at_ms DESC LIMIT 40",
  "首字延迟预算", "首字延迟预算未启用");
fn lt_ttft_manage(s: &Store, action: &str, agent: &str, requests: &str, within: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(requests, 0).max(0);
      let b = pi(within, 0).max(0);
      let verdict = lt_ttft_verdict(a, b);
      s.conn.execute(
        "INSERT INTO lt_ttft_budgets VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("首字延迟预算 {} → {}", agent,
          match verdict {
            "bad" => "批处理首字过慢",
            "mid" => "预算覆盖不全",
            "good" => "首字预算完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM lt_ttft_budgets")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("首字延迟预算扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_lt_ttft_budget_get, agentos_lt_ttft_budget_set, "lt_ttft_policy", lt_ttft_value);

#[tauri::command]
pub fn agentos_lt_ttft_budget_manage(app: AppHandle, action: String,
  agent: String, requests: String, within: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = lt_ttft_manage(s, &action, &agent, &requests, &within)?;
    lt_ttft_value(s, Some(last))
  })
}


// ---------- §99-2 流式置信门控 ----------
/// 流式置信门控判定（纯逻辑）。
pub fn lt_streamgate_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(lt_streamgate_value, "lt_streamgate_policy",
  "SELECT agent, streams, gated,verdict \
   FROM lt_streaming_confidence_gates ORDER BY created_at_ms DESC LIMIT 40",
  "流式置信门控", "流式置信门控未启用");
fn lt_streamgate_manage(s: &Store, action: &str, agent: &str, streams: &str, gated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(streams, 0).max(0);
      let b = pi(gated, 0).max(0);
      let verdict = lt_streamgate_verdict(a, b);
      s.conn.execute(
        "INSERT INTO lt_streaming_confidence_gates VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("流式置信门控 {} → {}", agent,
          match verdict {
            "bad" => "裸流式竞态频发",
            "mid" => "门控覆盖不全",
            "good" => "流式门控完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM lt_streaming_confidence_gates")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("流式置信门控扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_lt_streaming_confidence_gate_get, agentos_lt_streaming_confidence_gate_set, "lt_streamgate_policy", lt_streamgate_value);

#[tauri::command]
pub fn agentos_lt_streaming_confidence_gate_manage(app: AppHandle, action: String,
  agent: String, streams: String, gated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = lt_streamgate_manage(s, &action, &agent, &streams, &gated)?;
    lt_streamgate_value(s, Some(last))
  })
}


// ---------- §99-3 流式竞态防护 ----------
/// 流式竞态防护判定（纯逻辑）。
pub fn lt_race_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(lt_race_value, "lt_race_policy",
  "SELECT agent, runs, guarded,verdict \
   FROM lt_streaming_race_guards ORDER BY created_at_ms DESC LIMIT 40",
  "流式竞态防护", "流式竞态防护未启用");
fn lt_race_manage(s: &Store, action: &str, agent: &str, runs: &str, guarded: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(runs, 0).max(0);
      let b = pi(guarded, 0).max(0);
      let verdict = lt_race_verdict(a, b);
      s.conn.execute(
        "INSERT INTO lt_streaming_race_guards VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("流式竞态防护 {} → {}", agent,
          match verdict {
            "bad" => "下游吃半截输出",
            "mid" => "防护覆盖不全",
            "good" => "竞态防护完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM lt_streaming_race_guards")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("流式竞态防护扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_lt_streaming_race_guard_get, agentos_lt_streaming_race_guard_set, "lt_race_policy", lt_race_value);

#[tauri::command]
pub fn agentos_lt_streaming_race_guard_manage(app: AppHandle, action: String,
  agent: String, runs: String, guarded: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = lt_race_manage(s, &action, &agent, &runs, &guarded)?;
    lt_race_value(s, Some(last))
  })
}


// ---------- §99-4 投机工具调用 ----------
/// 投机工具调用判定（纯逻辑）。
pub fn lt_speculative_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(lt_speculative_value, "lt_speculative_policy",
  "SELECT agent, calls, speculated,verdict \
   FROM lt_speculative_tool_calls ORDER BY created_at_ms DESC LIMIT 40",
  "投机工具调用", "投机工具调用未启用");
fn lt_speculative_manage(s: &Store, action: &str, agent: &str, calls: &str, speculated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(calls, 0).max(0);
      let b = pi(speculated, 0).max(0);
      let verdict = lt_speculative_verdict(a, b);
      s.conn.execute(
        "INSERT INTO lt_speculative_tool_calls VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("投机工具调用 {} → {}", agent,
          match verdict {
            "bad" => "等全输入才动手",
            "mid" => "投机覆盖不全",
            "good" => "投机调用完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM lt_speculative_tool_calls")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("投机工具调用扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_lt_speculative_tool_call_get, agentos_lt_speculative_tool_call_set, "lt_speculative_policy", lt_speculative_value);

#[tauri::command]
pub fn agentos_lt_speculative_tool_call_manage(app: AppHandle, action: String,
  agent: String, calls: String, speculated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = lt_speculative_manage(s, &action, &agent, &calls, &speculated)?;
    lt_speculative_value(s, Some(last))
  })
}


// ---------- §99-5 写操作缓冲 ----------
/// 写操作缓冲判定（纯逻辑）。
pub fn lt_writebuffer_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(lt_writebuffer_value, "lt_writebuffer_policy",
  "SELECT agent, writes, buffered,verdict \
   FROM lt_unsafe_write_buffers ORDER BY created_at_ms DESC LIMIT 40",
  "写操作缓冲", "写操作缓冲未启用");
fn lt_writebuffer_manage(s: &Store, action: &str, agent: &str, writes: &str, buffered: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(writes, 0).max(0);
      let b = pi(buffered, 0).max(0);
      let verdict = lt_writebuffer_verdict(a, b);
      s.conn.execute(
        "INSERT INTO lt_unsafe_write_buffers VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("写操作缓冲 {} → {}", agent,
          match verdict {
            "bad" => "投机执行写操作",
            "mid" => "缓冲覆盖不全",
            "good" => "写缓冲完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM lt_unsafe_write_buffers")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("写操作缓冲扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_lt_unsafe_write_buffer_get, agentos_lt_unsafe_write_buffer_set, "lt_writebuffer_policy", lt_writebuffer_value);

#[tauri::command]
pub fn agentos_lt_unsafe_write_buffer_manage(app: AppHandle, action: String,
  agent: String, writes: String, buffered: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = lt_writebuffer_manage(s, &action, &agent, &writes, &buffered)?;
    lt_writebuffer_value(s, Some(last))
  })
}


// ---------- §99-6 异步IO重叠 ----------
/// 异步IO重叠判定（纯逻辑）。
pub fn lt_asyncio_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(lt_asyncio_value, "lt_asyncio_policy",
  "SELECT agent, turns, overlapped,verdict \
   FROM lt_async_io_overlaps ORDER BY created_at_ms DESC LIMIT 40",
  "异步IO重叠", "异步IO重叠未启用");
fn lt_asyncio_manage(s: &Store, action: &str, agent: &str, turns: &str, overlapped: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(turns, 0).max(0);
      let b = pi(overlapped, 0).max(0);
      let verdict = lt_asyncio_verdict(a, b);
      s.conn.execute(
        "INSERT INTO lt_async_io_overlaps VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("异步IO重叠 {} → {}", agent,
          match verdict {
            "bad" => "串行等待全程阻塞",
            "mid" => "重叠覆盖不全",
            "good" => "异步重叠完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM lt_async_io_overlaps")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("异步IO重叠扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_lt_async_io_overlap_get, agentos_lt_async_io_overlap_set, "lt_asyncio_policy", lt_asyncio_value);

#[tauri::command]
pub fn agentos_lt_async_io_overlap_manage(app: AppHandle, action: String,
  agent: String, turns: String, overlapped: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = lt_asyncio_manage(s, &action, &agent, &turns, &overlapped)?;
    lt_asyncio_value(s, Some(last))
  })
}


// ---------- §99-7 投机取消 ----------
/// 投机取消判定（纯逻辑）。
pub fn lt_cancel_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(lt_cancel_value, "lt_cancel_policy",
  "SELECT agent, speculations, cancelled,verdict \
   FROM lt_speculation_cancellations ORDER BY created_at_ms DESC LIMIT 40",
  "投机取消", "投机取消未启用");
fn lt_cancel_manage(s: &Store, action: &str, agent: &str, speculations: &str, cancelled: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(speculations, 0).max(0);
      let b = pi(cancelled, 0).max(0);
      let verdict = lt_cancel_verdict(a, b);
      s.conn.execute(
        "INSERT INTO lt_speculation_cancellations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("投机取消 {} → {}", agent,
          match verdict {
            "bad" => "失效投机照常执行",
            "mid" => "取消覆盖不全",
            "good" => "投机取消完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM lt_speculation_cancellations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("投机取消扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_lt_speculation_cancellation_get, agentos_lt_speculation_cancellation_set, "lt_cancel_policy", lt_cancel_value);

#[tauri::command]
pub fn agentos_lt_speculation_cancellation_manage(app: AppHandle, action: String,
  agent: String, speculations: String, cancelled: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = lt_cancel_manage(s, &action, &agent, &speculations, &cancelled)?;
    lt_cancel_value(s, Some(last))
  })
}


// ---------- §99-8 并行工具延迟 ----------
/// 并行工具延迟判定（纯逻辑）。
pub fn lt_parallel_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(lt_parallel_value, "lt_parallel_policy",
  "SELECT agent, batches, parallel,verdict \
   FROM lt_parallel_tool_latencies ORDER BY created_at_ms DESC LIMIT 40",
  "并行工具延迟", "并行工具延迟未启用");
fn lt_parallel_manage(s: &Store, action: &str, agent: &str, batches: &str, parallel: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(batches, 0).max(0);
      let b = pi(parallel, 0).max(0);
      let verdict = lt_parallel_verdict(a, b);
      s.conn.execute(
        "INSERT INTO lt_parallel_tool_latencies VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("并行工具延迟 {} → {}", agent,
          match verdict {
            "bad" => "独立工具串行跑",
            "mid" => "并行覆盖不全",
            "good" => "并行延迟完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM lt_parallel_tool_latencies")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("并行工具延迟扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_lt_parallel_tool_latency_get, agentos_lt_parallel_tool_latency_set, "lt_parallel_policy", lt_parallel_value);

#[tauri::command]
pub fn agentos_lt_parallel_tool_latency_manage(app: AppHandle, action: String,
  agent: String, batches: String, parallel: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = lt_parallel_manage(s, &action, &agent, &batches, &parallel)?;
    lt_parallel_value(s, Some(last))
  })
}


// ---------- §99-9 状态行流式 ----------
/// 状态行流式判定（纯逻辑）。
pub fn lt_statusline_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(lt_statusline_value, "lt_statusline_policy",
  "SELECT agent, runs, visible,verdict \
   FROM lt_status_streamings ORDER BY created_at_ms DESC LIMIT 40",
  "状态行流式", "状态行流式未启用");
fn lt_statusline_manage(s: &Store, action: &str, agent: &str, runs: &str, visible: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(runs, 0).max(0);
      let b = pi(visible, 0).max(0);
      let verdict = lt_statusline_verdict(a, b);
      s.conn.execute(
        "INSERT INTO lt_status_streamings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("状态行流式 {} → {}", agent,
          match verdict {
            "bad" => "工具期长时间空白",
            "mid" => "状态覆盖不全",
            "good" => "状态流式完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM lt_status_streamings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("状态行流式扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_lt_status_streaming_get, agentos_lt_status_streaming_set, "lt_statusline_policy", lt_statusline_value);

#[tauri::command]
pub fn agentos_lt_status_streaming_manage(app: AppHandle, action: String,
  agent: String, runs: String, visible: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = lt_statusline_manage(s, &action, &agent, &runs, &visible)?;
    lt_statusline_value(s, Some(last))
  })
}


// ---------- §99-10 部分结果纠正 ----------
/// 部分结果纠正判定（纯逻辑）。
pub fn lt_partialcorrect_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(lt_partialcorrect_value, "lt_partialcorrect_policy",
  "SELECT agent, corrections, disclosed,verdict \
   FROM lt_partial_corrections ORDER BY created_at_ms DESC LIMIT 40",
  "部分结果纠正", "部分结果纠正未启用");
fn lt_partialcorrect_manage(s: &Store, action: &str, agent: &str, corrections: &str, disclosed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(corrections, 0).max(0);
      let b = pi(disclosed, 0).max(0);
      let verdict = lt_partialcorrect_verdict(a, b);
      s.conn.execute(
        "INSERT INTO lt_partial_corrections VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("部分结果纠正 {} → {}", agent,
          match verdict {
            "bad" => "半答被悄悄改掉",
            "mid" => "纠正覆盖不全",
            "good" => "部分纠正完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM lt_partial_corrections")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("部分结果纠正扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_lt_partial_correction_get, agentos_lt_partial_correction_set, "lt_partialcorrect_policy", lt_partialcorrect_value);

#[tauri::command]
pub fn agentos_lt_partial_correction_manage(app: AppHandle, action: String,
  agent: String, corrections: String, disclosed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = lt_partialcorrect_manage(s, &action, &agent, &corrections, &disclosed)?;
    lt_partialcorrect_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn lt_ttft_round97() {
    assert_eq!(lt_ttft_verdict(20, 14), "bad");
    assert_eq!(lt_ttft_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = lt_ttft_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = lt_ttft_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn lt_streamgate_round97() {
    assert_eq!(lt_streamgate_verdict(20, 14), "bad");
    assert_eq!(lt_streamgate_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = lt_streamgate_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = lt_streamgate_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn lt_race_round97() {
    assert_eq!(lt_race_verdict(20, 14), "bad");
    assert_eq!(lt_race_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = lt_race_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = lt_race_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn lt_speculative_round97() {
    assert_eq!(lt_speculative_verdict(20, 14), "bad");
    assert_eq!(lt_speculative_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = lt_speculative_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = lt_speculative_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn lt_writebuffer_round97() {
    assert_eq!(lt_writebuffer_verdict(20, 14), "bad");
    assert_eq!(lt_writebuffer_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = lt_writebuffer_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = lt_writebuffer_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn lt_asyncio_round97() {
    assert_eq!(lt_asyncio_verdict(20, 14), "bad");
    assert_eq!(lt_asyncio_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = lt_asyncio_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = lt_asyncio_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn lt_cancel_round97() {
    assert_eq!(lt_cancel_verdict(20, 14), "bad");
    assert_eq!(lt_cancel_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = lt_cancel_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = lt_cancel_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn lt_parallel_round97() {
    assert_eq!(lt_parallel_verdict(20, 14), "bad");
    assert_eq!(lt_parallel_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = lt_parallel_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = lt_parallel_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn lt_statusline_round97() {
    assert_eq!(lt_statusline_verdict(20, 14), "bad");
    assert_eq!(lt_statusline_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = lt_statusline_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = lt_statusline_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn lt_partialcorrect_round97() {
    assert_eq!(lt_partialcorrect_verdict(20, 14), "bad");
    assert_eq!(lt_partialcorrect_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = lt_partialcorrect_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = lt_partialcorrect_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
