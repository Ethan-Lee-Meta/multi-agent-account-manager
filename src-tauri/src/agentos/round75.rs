//! 第75轮（2026-12-24，§77 十项）：检索采纳率、事实覆盖、文本检索对照、厂商基准核验、实现替换影响、事实变更完成、组合检索、后台整理、技巧实测、仓库上下文文件。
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


// ---------- §77-1 检索采纳率 ----------
/// 检索采纳率判定（纯逻辑）。
pub fn mem_acted_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "retrieved_ignored" }
  else if rate < 0.98 { "acted_partial" }
  else { "acted_on_all" }
}
value_fn!(mem_acted_value, "mem_acted_policy",
  "SELECT agent, retrievals, acted,verdict \
   FROM mem_acted_on_rates ORDER BY created_at_ms DESC LIMIT 40",
  "检索采纳率", "检索采纳率未启用");
fn mem_acted_manage(s: &Store, action: &str, agent: &str, retrievals: &str, acted: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(retrievals, 0).max(0);
      let b = pi(acted, 0).max(0);
      let verdict = mem_acted_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mem_acted_on_rates VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("检索采纳率 {} → {}", agent,
          match verdict {
            "retrieved_ignored" => "⛔ 检索被忽视",
            "acted_partial" => "⚠️ 采纳不全",
            "acted_on_all" => "✅ 全采纳",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mem_acted_on_rates")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("acted_on_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("检索采纳率扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mem_acted_on_rate_get, agentos_mem_acted_on_rate_set, "mem_acted_policy", mem_acted_value);

#[tauri::command]
pub fn agentos_mem_acted_on_rate_manage(app: AppHandle, action: String,
  agent: String, retrievals: String, acted: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mem_acted_manage(s, &action, &agent, &retrievals, &acted)?;
    mem_acted_value(s, Some(last))
  })
}


// ---------- §77-2 事实覆盖 ----------
/// 事实覆盖判定（纯逻辑）。
pub fn mem_overwrite_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "stale_fact_kept" }
  else if rate < 0.98 { "overwrite_partial" }
  else { "fact_overwritten_all" }
}
value_fn!(mem_overwrite_value, "mem_overwrite_policy",
  "SELECT agent, facts, overwritten,verdict \
   FROM mem_fact_overwrites ORDER BY created_at_ms DESC LIMIT 40",
  "事实覆盖", "事实覆盖未启用");
fn mem_overwrite_manage(s: &Store, action: &str, agent: &str, facts: &str, overwritten: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(facts, 0).max(0);
      let b = pi(overwritten, 0).max(0);
      let verdict = mem_overwrite_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mem_fact_overwrites VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("事实覆盖 {} → {}", agent,
          match verdict {
            "stale_fact_kept" => "⛔ 旧事实残留",
            "overwrite_partial" => "⚠️ 覆盖不全",
            "fact_overwritten_all" => "✅ 全覆盖",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mem_fact_overwrites")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("fact_overwritten_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("事实覆盖扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mem_fact_overwrite_get, agentos_mem_fact_overwrite_set, "mem_overwrite_policy", mem_overwrite_value);

#[tauri::command]
pub fn agentos_mem_fact_overwrite_manage(app: AppHandle, action: String,
  agent: String, facts: String, overwritten: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mem_overwrite_manage(s, &action, &agent, &facts, &overwritten)?;
    mem_overwrite_value(s, Some(last))
  })
}


// ---------- §77-3 文本检索对照 ----------
/// 文本检索对照判定（纯逻辑）。
pub fn mem_grep_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "retrieval_uncompared" }
  else if rate < 0.98 { "compare_partial" }
  else { "retrieval_compared_all" }
}
value_fn!(mem_grep_value, "mem_grep_policy",
  "SELECT agent, queries, compared,verdict \
   FROM mem_grep_retrievals ORDER BY created_at_ms DESC LIMIT 40",
  "文本检索对照", "文本检索对照未启用");
fn mem_grep_manage(s: &Store, action: &str, agent: &str, queries: &str, compared: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(queries, 0).max(0);
      let b = pi(compared, 0).max(0);
      let verdict = mem_grep_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mem_grep_retrievals VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("文本检索对照 {} → {}", agent,
          match verdict {
            "retrieval_uncompared" => "⛔ 检索未对照",
            "compare_partial" => "⚠️ 对照不全",
            "retrieval_compared_all" => "✅ 全对照",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mem_grep_retrievals")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("retrieval_compared_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("文本检索对照扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mem_grep_retrieval_get, agentos_mem_grep_retrieval_set, "mem_grep_policy", mem_grep_value);

#[tauri::command]
pub fn agentos_mem_grep_retrieval_manage(app: AppHandle, action: String,
  agent: String, queries: String, compared: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mem_grep_manage(s, &action, &agent, &queries, &compared)?;
    mem_grep_value(s, Some(last))
  })
}


// ---------- §77-4 厂商基准核验 ----------
/// 厂商基准核验判定（纯逻辑）。
pub fn mem_vendor_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "vendor_self_reported" }
  else if rate < 0.98 { "verify_partial" }
  else { "benchmark_verified_all" }
}
value_fn!(mem_vendor_value, "mem_vendor_policy",
  "SELECT agent, benchmarks, verified,verdict \
   FROM mem_vendor_benchmarks ORDER BY created_at_ms DESC LIMIT 40",
  "厂商基准核验", "厂商基准核验未启用");
fn mem_vendor_manage(s: &Store, action: &str, agent: &str, benchmarks: &str, verified: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(benchmarks, 0).max(0);
      let b = pi(verified, 0).max(0);
      let verdict = mem_vendor_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mem_vendor_benchmarks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("厂商基准核验 {} → {}", agent,
          match verdict {
            "vendor_self_reported" => "⛔ 厂商自报",
            "verify_partial" => "⚠️ 核验不全",
            "benchmark_verified_all" => "✅ 全核验",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mem_vendor_benchmarks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("benchmark_verified_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("厂商基准核验扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mem_vendor_benchmark_get, agentos_mem_vendor_benchmark_set, "mem_vendor_policy", mem_vendor_value);

#[tauri::command]
pub fn agentos_mem_vendor_benchmark_manage(app: AppHandle, action: String,
  agent: String, benchmarks: String, verified: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mem_vendor_manage(s, &action, &agent, &benchmarks, &verified)?;
    mem_vendor_value(s, Some(last))
  })
}


// ---------- §77-5 实现替换影响 ----------
/// 实现替换影响判定（纯逻辑）。
pub fn mem_swap_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "swap_unmeasured" }
  else if rate < 0.98 { "measure_partial" }
  else { "swap_measured_all" }
}
value_fn!(mem_swap_value, "mem_swap_policy",
  "SELECT agent, swaps, measured,verdict \
   FROM mem_implementation_swaps ORDER BY created_at_ms DESC LIMIT 40",
  "实现替换影响", "实现替换影响未启用");
fn mem_swap_manage(s: &Store, action: &str, agent: &str, swaps: &str, measured: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(swaps, 0).max(0);
      let b = pi(measured, 0).max(0);
      let verdict = mem_swap_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mem_implementation_swaps VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("实现替换影响 {} → {}", agent,
          match verdict {
            "swap_unmeasured" => "⛔ 替换未测",
            "measure_partial" => "⚠️ 测量不全",
            "swap_measured_all" => "✅ 全测量",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mem_implementation_swaps")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("swap_measured_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("实现替换影响扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mem_implementation_swap_get, agentos_mem_implementation_swap_set, "mem_swap_policy", mem_swap_value);

#[tauri::command]
pub fn agentos_mem_implementation_swap_manage(app: AppHandle, action: String,
  agent: String, swaps: String, measured: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mem_swap_manage(s, &action, &agent, &swaps, &measured)?;
    mem_swap_value(s, Some(last))
  })
}


// ---------- §77-6 事实变更完成 ----------
/// 事实变更完成判定（纯逻辑）。
pub fn mem_changed_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "changed_fact_failed" }
  else if rate < 0.98 { "changed_partial" }
  else { "changed_fact_done_all" }
}
value_fn!(mem_changed_value, "mem_changed_policy",
  "SELECT agent, episodes, completed,verdict \
   FROM mem_changed_facts ORDER BY created_at_ms DESC LIMIT 40",
  "事实变更完成", "事实变更完成未启用");
fn mem_changed_manage(s: &Store, action: &str, agent: &str, episodes: &str, completed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(episodes, 0).max(0);
      let b = pi(completed, 0).max(0);
      let verdict = mem_changed_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mem_changed_facts VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("事实变更完成 {} → {}", agent,
          match verdict {
            "changed_fact_failed" => "⛔ 变更后失败",
            "changed_partial" => "⚠️ 完成不全",
            "changed_fact_done_all" => "✅ 全完成",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mem_changed_facts")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("changed_fact_done_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("事实变更完成扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mem_changed_fact_get, agentos_mem_changed_fact_set, "mem_changed_policy", mem_changed_value);

#[tauri::command]
pub fn agentos_mem_changed_fact_manage(app: AppHandle, action: String,
  agent: String, episodes: String, completed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mem_changed_manage(s, &action, &agent, &episodes, &completed)?;
    mem_changed_value(s, Some(last))
  })
}


// ---------- §77-7 组合检索 ----------
/// 组合检索判定（纯逻辑）。
pub fn mem_combo_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "combo_unevaluated" }
  else if rate < 0.98 { "combo_partial" }
  else { "combo_evaluated_all" }
}
value_fn!(mem_combo_value, "mem_combo_policy",
  "SELECT agent, combos, evaluated,verdict \
   FROM mem_combined_retrievals ORDER BY created_at_ms DESC LIMIT 40",
  "组合检索", "组合检索未启用");
fn mem_combo_manage(s: &Store, action: &str, agent: &str, combos: &str, evaluated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(combos, 0).max(0);
      let b = pi(evaluated, 0).max(0);
      let verdict = mem_combo_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mem_combined_retrievals VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("组合检索 {} → {}", agent,
          match verdict {
            "combo_unevaluated" => "⛔ 组合未评估",
            "combo_partial" => "⚠️ 评估不全",
            "combo_evaluated_all" => "✅ 全评估",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mem_combined_retrievals")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("combo_evaluated_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("组合检索扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mem_combined_retrieval_get, agentos_mem_combined_retrieval_set, "mem_combo_policy", mem_combo_value);

#[tauri::command]
pub fn agentos_mem_combined_retrieval_manage(app: AppHandle, action: String,
  agent: String, combos: String, evaluated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mem_combo_manage(s, &action, &agent, &combos, &evaluated)?;
    mem_combo_value(s, Some(last))
  })
}


// ---------- §77-8 后台整理 ----------
/// 后台整理判定（纯逻辑）。
pub fn mem_tidy_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "memory_opaque" }
  else if rate < 0.98 { "tidy_partial" }
  else { "memory_editable_all" }
}
value_fn!(mem_tidy_value, "mem_tidy_policy",
  "SELECT agent, summaries, editable,verdict \
   FROM mem_background_tidies ORDER BY created_at_ms DESC LIMIT 40",
  "后台整理", "后台整理未启用");
fn mem_tidy_manage(s: &Store, action: &str, agent: &str, summaries: &str, editable: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(summaries, 0).max(0);
      let b = pi(editable, 0).max(0);
      let verdict = mem_tidy_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mem_background_tidies VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("后台整理 {} → {}", agent,
          match verdict {
            "memory_opaque" => "⛔ 记忆不透明",
            "tidy_partial" => "⚠️ 整理不全",
            "memory_editable_all" => "✅ 全可编辑",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mem_background_tidies")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("memory_editable_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("后台整理扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mem_background_tidy_get, agentos_mem_background_tidy_set, "mem_tidy_policy", mem_tidy_value);

#[tauri::command]
pub fn agentos_mem_background_tidy_manage(app: AppHandle, action: String,
  agent: String, summaries: String, editable: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mem_tidy_manage(s, &action, &agent, &summaries, &editable)?;
    mem_tidy_value(s, Some(last))
  })
}


// ---------- §77-9 技巧实测 ----------
/// 技巧实测判定（纯逻辑）。
pub fn mem_measure_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "technique_assumed" }
  else if rate < 0.98 { "technique_partial" }
  else { "technique_measured_all" }
}
value_fn!(mem_measure_value, "mem_measure_policy",
  "SELECT agent, techniques, measured,verdict \
   FROM mem_technique_measurements ORDER BY created_at_ms DESC LIMIT 40",
  "技巧实测", "技巧实测未启用");
fn mem_measure_manage(s: &Store, action: &str, agent: &str, techniques: &str, measured: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(techniques, 0).max(0);
      let b = pi(measured, 0).max(0);
      let verdict = mem_measure_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mem_technique_measurements VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("技巧实测 {} → {}", agent,
          match verdict {
            "technique_assumed" => "⛔ 技巧靠假设",
            "technique_partial" => "⚠️ 实测不全",
            "technique_measured_all" => "✅ 全实测",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mem_technique_measurements")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("technique_measured_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("技巧实测扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mem_technique_measurement_get, agentos_mem_technique_measurement_set, "mem_measure_policy", mem_measure_value);

#[tauri::command]
pub fn agentos_mem_technique_measurement_manage(app: AppHandle, action: String,
  agent: String, techniques: String, measured: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mem_measure_manage(s, &action, &agent, &techniques, &measured)?;
    mem_measure_value(s, Some(last))
  })
}


// ---------- §77-10 仓库上下文文件 ----------
/// 仓库上下文文件判定（纯逻辑）。
pub fn mem_repofile_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "repo_file_harmful" }
  else if rate < 0.98 { "repo_partial" }
  else { "repo_file_evaluated_all" }
}
value_fn!(mem_repofile_value, "mem_repofile_policy",
  "SELECT agent, files, evaluated,verdict \
   FROM mem_repo_context_files ORDER BY created_at_ms DESC LIMIT 40",
  "仓库上下文文件", "仓库上下文文件未启用");
fn mem_repofile_manage(s: &Store, action: &str, agent: &str, files: &str, evaluated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(files, 0).max(0);
      let b = pi(evaluated, 0).max(0);
      let verdict = mem_repofile_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mem_repo_context_files VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("仓库上下文文件 {} → {}", agent,
          match verdict {
            "repo_file_harmful" => "⛔ 上下文文件有害",
            "repo_partial" => "⚠️ 评估不全",
            "repo_file_evaluated_all" => "✅ 全评估",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mem_repo_context_files")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("repo_file_evaluated_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("仓库上下文文件扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mem_repo_context_file_get, agentos_mem_repo_context_file_set, "mem_repofile_policy", mem_repofile_value);

#[tauri::command]
pub fn agentos_mem_repo_context_file_manage(app: AppHandle, action: String,
  agent: String, files: String, evaluated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mem_repofile_manage(s, &action, &agent, &files, &evaluated)?;
    mem_repofile_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn mem_acted_round75() {
    assert_eq!(mem_acted_verdict(20, 14), "retrieved_ignored");
    assert_eq!(mem_acted_verdict(20, 20), "acted_on_all");
    let s = Store::open_memory().unwrap();
    let r = mem_acted_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "retrieved_ignored");
    let scan = mem_acted_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mem_overwrite_round75() {
    assert_eq!(mem_overwrite_verdict(20, 14), "stale_fact_kept");
    assert_eq!(mem_overwrite_verdict(20, 20), "fact_overwritten_all");
    let s = Store::open_memory().unwrap();
    let r = mem_overwrite_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "stale_fact_kept");
    let scan = mem_overwrite_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mem_grep_round75() {
    assert_eq!(mem_grep_verdict(20, 14), "retrieval_uncompared");
    assert_eq!(mem_grep_verdict(20, 20), "retrieval_compared_all");
    let s = Store::open_memory().unwrap();
    let r = mem_grep_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "retrieval_uncompared");
    let scan = mem_grep_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mem_vendor_round75() {
    assert_eq!(mem_vendor_verdict(20, 14), "vendor_self_reported");
    assert_eq!(mem_vendor_verdict(20, 20), "benchmark_verified_all");
    let s = Store::open_memory().unwrap();
    let r = mem_vendor_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "vendor_self_reported");
    let scan = mem_vendor_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mem_swap_round75() {
    assert_eq!(mem_swap_verdict(20, 14), "swap_unmeasured");
    assert_eq!(mem_swap_verdict(20, 20), "swap_measured_all");
    let s = Store::open_memory().unwrap();
    let r = mem_swap_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "swap_unmeasured");
    let scan = mem_swap_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mem_changed_round75() {
    assert_eq!(mem_changed_verdict(20, 14), "changed_fact_failed");
    assert_eq!(mem_changed_verdict(20, 20), "changed_fact_done_all");
    let s = Store::open_memory().unwrap();
    let r = mem_changed_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "changed_fact_failed");
    let scan = mem_changed_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mem_combo_round75() {
    assert_eq!(mem_combo_verdict(20, 14), "combo_unevaluated");
    assert_eq!(mem_combo_verdict(20, 20), "combo_evaluated_all");
    let s = Store::open_memory().unwrap();
    let r = mem_combo_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "combo_unevaluated");
    let scan = mem_combo_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mem_tidy_round75() {
    assert_eq!(mem_tidy_verdict(20, 14), "memory_opaque");
    assert_eq!(mem_tidy_verdict(20, 20), "memory_editable_all");
    let s = Store::open_memory().unwrap();
    let r = mem_tidy_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "memory_opaque");
    let scan = mem_tidy_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mem_measure_round75() {
    assert_eq!(mem_measure_verdict(20, 14), "technique_assumed");
    assert_eq!(mem_measure_verdict(20, 20), "technique_measured_all");
    let s = Store::open_memory().unwrap();
    let r = mem_measure_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "technique_assumed");
    let scan = mem_measure_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mem_repofile_round75() {
    assert_eq!(mem_repofile_verdict(20, 14), "repo_file_harmful");
    assert_eq!(mem_repofile_verdict(20, 20), "repo_file_evaluated_all");
    let s = Store::open_memory().unwrap();
    let r = mem_repofile_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "repo_file_harmful");
    let scan = mem_repofile_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
