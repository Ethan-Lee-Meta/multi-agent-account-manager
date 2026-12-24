//! 第87轮（2026-12-24，§89 十项）：首字延迟、每字延迟、连续批处理、分页 KV、投机解码、量化质量、前缀缓存、预填解码分离、KV 量化、输出长度杠杆。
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


// ---------- §89-1 首字延迟 ----------
/// 首字延迟判定（纯逻辑）。
pub fn inf_ttft_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(inf_ttft_value, "inf_ttft_policy",
  "SELECT agent, requests, within,verdict \
   FROM inf_ttft_budgets ORDER BY created_at_ms DESC LIMIT 40",
  "首字延迟", "首字延迟未启用");
fn inf_ttft_manage(s: &Store, action: &str, agent: &str, requests: &str, within: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(requests, 0).max(0);
      let b = pi(within, 0).max(0);
      let verdict = inf_ttft_verdict(a, b);
      s.conn.execute(
        "INSERT INTO inf_ttft_budgets VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("首字延迟 {} → {}", agent,
          match verdict {
            "bad" => "首字延迟超标",
            "mid" => "首字延迟偏高",
            "good" => "首字延迟达标",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM inf_ttft_budgets")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("首字延迟扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_inf_ttft_budget_get, agentos_inf_ttft_budget_set, "inf_ttft_policy", inf_ttft_value);

#[tauri::command]
pub fn agentos_inf_ttft_budget_manage(app: AppHandle, action: String,
  agent: String, requests: String, within: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = inf_ttft_manage(s, &action, &agent, &requests, &within)?;
    inf_ttft_value(s, Some(last))
  })
}


// ---------- §89-2 每字延迟 ----------
/// 每字延迟判定（纯逻辑）。
pub fn inf_tpot_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(inf_tpot_value, "inf_tpot_policy",
  "SELECT agent, requests, within,verdict \
   FROM inf_tpot_budgets ORDER BY created_at_ms DESC LIMIT 40",
  "每字延迟", "每字延迟未启用");
fn inf_tpot_manage(s: &Store, action: &str, agent: &str, requests: &str, within: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(requests, 0).max(0);
      let b = pi(within, 0).max(0);
      let verdict = inf_tpot_verdict(a, b);
      s.conn.execute(
        "INSERT INTO inf_tpot_budgets VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("每字延迟 {} → {}", agent,
          match verdict {
            "bad" => "每字延迟超标",
            "mid" => "每字延迟偏高",
            "good" => "每字延迟达标",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM inf_tpot_budgets")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("每字延迟扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_inf_tpot_budget_get, agentos_inf_tpot_budget_set, "inf_tpot_policy", inf_tpot_value);

#[tauri::command]
pub fn agentos_inf_tpot_budget_manage(app: AppHandle, action: String,
  agent: String, requests: String, within: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = inf_tpot_manage(s, &action, &agent, &requests, &within)?;
    inf_tpot_value(s, Some(last))
  })
}


// ---------- §89-3 连续批处理 ----------
/// 连续批处理判定（纯逻辑）。
pub fn inf_contbatch_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(inf_contbatch_value, "inf_contbatch_policy",
  "SELECT agent, steps, filled,verdict \
   FROM inf_continuous_batches ORDER BY created_at_ms DESC LIMIT 40",
  "连续批处理", "连续批处理未启用");
fn inf_contbatch_manage(s: &Store, action: &str, agent: &str, steps: &str, filled: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(steps, 0).max(0);
      let b = pi(filled, 0).max(0);
      let verdict = inf_contbatch_verdict(a, b);
      s.conn.execute(
        "INSERT INTO inf_continuous_batches VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("连续批处理 {} → {}", agent,
          match verdict {
            "bad" => "槽位闲置浪费",
            "mid" => "补位覆盖不全",
            "good" => "连续批处理完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM inf_continuous_batches")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("连续批处理扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_inf_continuous_batch_get, agentos_inf_continuous_batch_set, "inf_contbatch_policy", inf_contbatch_value);

#[tauri::command]
pub fn agentos_inf_continuous_batch_manage(app: AppHandle, action: String,
  agent: String, steps: String, filled: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = inf_contbatch_manage(s, &action, &agent, &steps, &filled)?;
    inf_contbatch_value(s, Some(last))
  })
}


// ---------- §89-4 分页 KV ----------
/// 分页 KV判定（纯逻辑）。
pub fn inf_pagedkv_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(inf_pagedkv_value, "inf_pagedkv_policy",
  "SELECT agent, blocks, used,verdict \
   FROM inf_paged_kvs ORDER BY created_at_ms DESC LIMIT 40",
  "分页 KV", "分页 KV未启用");
fn inf_pagedkv_manage(s: &Store, action: &str, agent: &str, blocks: &str, used: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(blocks, 0).max(0);
      let b = pi(used, 0).max(0);
      let verdict = inf_pagedkv_verdict(a, b);
      s.conn.execute(
        "INSERT INTO inf_paged_kvs VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("分页 KV {} → {}", agent,
          match verdict {
            "bad" => "KV 预留浪费",
            "mid" => "KV 利用偏低",
            "good" => "分页 KV 完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM inf_paged_kvs")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("分页 KV扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_inf_paged_kv_get, agentos_inf_paged_kv_set, "inf_pagedkv_policy", inf_pagedkv_value);

#[tauri::command]
pub fn agentos_inf_paged_kv_manage(app: AppHandle, action: String,
  agent: String, blocks: String, used: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = inf_pagedkv_manage(s, &action, &agent, &blocks, &used)?;
    inf_pagedkv_value(s, Some(last))
  })
}


// ---------- §89-5 投机解码 ----------
/// 投机解码判定（纯逻辑）。
pub fn inf_specdec_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(inf_specdec_value, "inf_specdec_policy",
  "SELECT agent, drafts, accepted,verdict \
   FROM inf_speculative_decodes ORDER BY created_at_ms DESC LIMIT 40",
  "投机解码", "投机解码未启用");
fn inf_specdec_manage(s: &Store, action: &str, agent: &str, drafts: &str, accepted: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(drafts, 0).max(0);
      let b = pi(accepted, 0).max(0);
      let verdict = inf_specdec_verdict(a, b);
      s.conn.execute(
        "INSERT INTO inf_speculative_decodes VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("投机解码 {} → {}", agent,
          match verdict {
            "bad" => "投机接受率低",
            "mid" => "投机收益偏低",
            "good" => "投机解码完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM inf_speculative_decodes")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("投机解码扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_inf_speculative_decode_get, agentos_inf_speculative_decode_set, "inf_specdec_policy", inf_specdec_value);

#[tauri::command]
pub fn agentos_inf_speculative_decode_manage(app: AppHandle, action: String,
  agent: String, drafts: String, accepted: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = inf_specdec_manage(s, &action, &agent, &drafts, &accepted)?;
    inf_specdec_value(s, Some(last))
  })
}


// ---------- §89-6 量化质量 ----------
/// 量化质量判定（纯逻辑）。
pub fn inf_quant_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(inf_quant_value, "inf_quant_policy",
  "SELECT agent, evals, kept,verdict \
   FROM inf_quantizations ORDER BY created_at_ms DESC LIMIT 40",
  "量化质量", "量化质量未启用");
fn inf_quant_manage(s: &Store, action: &str, agent: &str, evals: &str, kept: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(evals, 0).max(0);
      let b = pi(kept, 0).max(0);
      let verdict = inf_quant_verdict(a, b);
      s.conn.execute(
        "INSERT INTO inf_quantizations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("量化质量 {} → {}", agent,
          match verdict {
            "bad" => "量化质量跌损",
            "mid" => "量化保持偏低",
            "good" => "量化质量完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM inf_quantizations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("量化质量扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_inf_quantization_get, agentos_inf_quantization_set, "inf_quant_policy", inf_quant_value);

#[tauri::command]
pub fn agentos_inf_quantization_manage(app: AppHandle, action: String,
  agent: String, evals: String, kept: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = inf_quant_manage(s, &action, &agent, &evals, &kept)?;
    inf_quant_value(s, Some(last))
  })
}


// ---------- §89-7 前缀缓存 ----------
/// 前缀缓存判定（纯逻辑）。
pub fn inf_prefixcache_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(inf_prefixcache_value, "inf_prefixcache_policy",
  "SELECT agent, requests, hit,verdict \
   FROM inf_prefix_caches ORDER BY created_at_ms DESC LIMIT 40",
  "前缀缓存", "前缀缓存未启用");
fn inf_prefixcache_manage(s: &Store, action: &str, agent: &str, requests: &str, hit: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(requests, 0).max(0);
      let b = pi(hit, 0).max(0);
      let verdict = inf_prefixcache_verdict(a, b);
      s.conn.execute(
        "INSERT INTO inf_prefix_caches VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("前缀缓存 {} → {}", agent,
          match verdict {
            "bad" => "重复预填充浪费",
            "mid" => "前缀命中偏低",
            "good" => "前缀缓存完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM inf_prefix_caches")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("前缀缓存扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_inf_prefix_cache_get, agentos_inf_prefix_cache_set, "inf_prefixcache_policy", inf_prefixcache_value);

#[tauri::command]
pub fn agentos_inf_prefix_cache_manage(app: AppHandle, action: String,
  agent: String, requests: String, hit: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = inf_prefixcache_manage(s, &action, &agent, &requests, &hit)?;
    inf_prefixcache_value(s, Some(last))
  })
}


// ---------- §89-8 预填解码分离 ----------
/// 预填解码分离判定（纯逻辑）。
pub fn inf_disagg_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(inf_disagg_value, "inf_disagg_policy",
  "SELECT agent, requests, within,verdict \
   FROM inf_disaggregations ORDER BY created_at_ms DESC LIMIT 40",
  "预填解码分离", "预填解码分离未启用");
fn inf_disagg_manage(s: &Store, action: &str, agent: &str, requests: &str, within: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(requests, 0).max(0);
      let b = pi(within, 0).max(0);
      let verdict = inf_disagg_verdict(a, b);
      s.conn.execute(
        "INSERT INTO inf_disaggregations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("预填解码分离 {} → {}", agent,
          match verdict {
            "bad" => "尾延迟失控",
            "mid" => "分离收益偏低",
            "good" => "分离部署完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM inf_disaggregations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("预填解码分离扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_inf_disaggregation_get, agentos_inf_disaggregation_set, "inf_disagg_policy", inf_disagg_value);

#[tauri::command]
pub fn agentos_inf_disaggregation_manage(app: AppHandle, action: String,
  agent: String, requests: String, within: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = inf_disagg_manage(s, &action, &agent, &requests, &within)?;
    inf_disagg_value(s, Some(last))
  })
}


// ---------- §89-9 KV 量化 ----------
/// KV 量化判定（纯逻辑）。
pub fn inf_kvquant_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(inf_kvquant_value, "inf_kvquant_policy",
  "SELECT agent, evals, kept,verdict \
   FROM inf_kv_quants ORDER BY created_at_ms DESC LIMIT 40",
  "KV 量化", "KV 量化未启用");
fn inf_kvquant_manage(s: &Store, action: &str, agent: &str, evals: &str, kept: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(evals, 0).max(0);
      let b = pi(kept, 0).max(0);
      let verdict = inf_kvquant_verdict(a, b);
      s.conn.execute(
        "INSERT INTO inf_kv_quants VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("KV 量化 {} → {}", agent,
          match verdict {
            "bad" => "KV 量化跌损",
            "mid" => "KV 保持偏低",
            "good" => "KV 量化完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM inf_kv_quants")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("KV 量化扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_inf_kv_quant_get, agentos_inf_kv_quant_set, "inf_kvquant_policy", inf_kvquant_value);

#[tauri::command]
pub fn agentos_inf_kv_quant_manage(app: AppHandle, action: String,
  agent: String, evals: String, kept: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = inf_kvquant_manage(s, &action, &agent, &evals, &kept)?;
    inf_kvquant_value(s, Some(last))
  })
}


// ---------- §89-10 输出长度杠杆 ----------
/// 输出长度杠杆判定（纯逻辑）。
pub fn inf_outlen_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(inf_outlen_value, "inf_outlen_policy",
  "SELECT agent, responses, capped,verdict \
   FROM inf_output_lengths ORDER BY created_at_ms DESC LIMIT 40",
  "输出长度杠杆", "输出长度杠杆未启用");
fn inf_outlen_manage(s: &Store, action: &str, agent: &str, responses: &str, capped: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(responses, 0).max(0);
      let b = pi(capped, 0).max(0);
      let verdict = inf_outlen_verdict(a, b);
      s.conn.execute(
        "INSERT INTO inf_output_lengths VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("输出长度杠杆 {} → {}", agent,
          match verdict {
            "bad" => "输出无界膨胀",
            "mid" => "输出封顶不全",
            "good" => "输出长度受控",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM inf_output_lengths")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("输出长度杠杆扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_inf_output_length_get, agentos_inf_output_length_set, "inf_outlen_policy", inf_outlen_value);

#[tauri::command]
pub fn agentos_inf_output_length_manage(app: AppHandle, action: String,
  agent: String, responses: String, capped: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = inf_outlen_manage(s, &action, &agent, &responses, &capped)?;
    inf_outlen_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn inf_ttft_round87() {
    assert_eq!(inf_ttft_verdict(20, 14), "bad");
    assert_eq!(inf_ttft_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = inf_ttft_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = inf_ttft_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn inf_tpot_round87() {
    assert_eq!(inf_tpot_verdict(20, 14), "bad");
    assert_eq!(inf_tpot_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = inf_tpot_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = inf_tpot_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn inf_contbatch_round87() {
    assert_eq!(inf_contbatch_verdict(20, 14), "bad");
    assert_eq!(inf_contbatch_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = inf_contbatch_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = inf_contbatch_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn inf_pagedkv_round87() {
    assert_eq!(inf_pagedkv_verdict(20, 14), "bad");
    assert_eq!(inf_pagedkv_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = inf_pagedkv_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = inf_pagedkv_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn inf_specdec_round87() {
    assert_eq!(inf_specdec_verdict(20, 14), "bad");
    assert_eq!(inf_specdec_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = inf_specdec_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = inf_specdec_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn inf_quant_round87() {
    assert_eq!(inf_quant_verdict(20, 14), "bad");
    assert_eq!(inf_quant_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = inf_quant_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = inf_quant_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn inf_prefixcache_round87() {
    assert_eq!(inf_prefixcache_verdict(20, 14), "bad");
    assert_eq!(inf_prefixcache_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = inf_prefixcache_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = inf_prefixcache_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn inf_disagg_round87() {
    assert_eq!(inf_disagg_verdict(20, 14), "bad");
    assert_eq!(inf_disagg_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = inf_disagg_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = inf_disagg_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn inf_kvquant_round87() {
    assert_eq!(inf_kvquant_verdict(20, 14), "bad");
    assert_eq!(inf_kvquant_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = inf_kvquant_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = inf_kvquant_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn inf_outlen_round87() {
    assert_eq!(inf_outlen_verdict(20, 14), "bad");
    assert_eq!(inf_outlen_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = inf_outlen_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = inf_outlen_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
