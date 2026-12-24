//! 第103轮（2026-12-24，§105 十项）：检索质量门、记忆利用核验、原始片段保留、混合重排使用、过期事实覆盖、共存事实保留、条件事实保留、长程关联检索、记忆溯源暴露、派生状态暴露。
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


// ---------- §105-1 检索质量门 ----------
/// 检索质量门判定（纯逻辑）。
pub fn mu_retrquality_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mu_retrquality_value, "mu_retrquality_policy",
  "SELECT agent, queries, relevant,verdict \
   FROM mu_retrieval_quality_gates ORDER BY created_at_ms DESC LIMIT 40",
  "检索质量门", "检索质量门未启用");
fn mu_retrquality_manage(s: &Store, action: &str, agent: &str, queries: &str, relevant: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(queries, 0).max(0);
      let b = pi(relevant, 0).max(0);
      let verdict = mu_retrquality_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mu_retrieval_quality_gates VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("检索质量门 {} → {}", agent,
          match verdict {
            "bad" => "召回不相关记忆",
            "mid" => "相关覆盖不全",
            "good" => "检索质量完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mu_retrieval_quality_gates")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("检索质量门扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mu_retrieval_quality_gate_get, agentos_mu_retrieval_quality_gate_set, "mu_retrquality_policy", mu_retrquality_value);

#[tauri::command]
pub fn agentos_mu_retrieval_quality_gate_manage(app: AppHandle, action: String,
  agent: String, queries: String, relevant: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mu_retrquality_manage(s, &action, &agent, &queries, &relevant)?;
    mu_retrquality_value(s, Some(last))
  })
}


// ---------- §105-2 记忆利用核验 ----------
/// 记忆利用核验判定（纯逻辑）。
pub fn mu_memutil_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mu_memutil_value, "mu_memutil_policy",
  "SELECT agent, facts, used,verdict \
   FROM mu_memory_utilization_checks ORDER BY created_at_ms DESC LIMIT 40",
  "记忆利用核验", "记忆利用核验未启用");
fn mu_memutil_manage(s: &Store, action: &str, agent: &str, facts: &str, used: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(facts, 0).max(0);
      let b = pi(used, 0).max(0);
      let verdict = mu_memutil_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mu_memory_utilization_checks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("记忆利用核验 {} → {}", agent,
          match verdict {
            "bad" => "召回了却不用",
            "mid" => "采用覆盖不全",
            "good" => "记忆利用完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mu_memory_utilization_checks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("记忆利用核验扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mu_memory_utilization_check_get, agentos_mu_memory_utilization_check_set, "mu_memutil_policy", mu_memutil_value);

#[tauri::command]
pub fn agentos_mu_memory_utilization_check_manage(app: AppHandle, action: String,
  agent: String, facts: String, used: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mu_memutil_manage(s, &action, &agent, &facts, &used)?;
    mu_memutil_value(s, Some(last))
  })
}


// ---------- §105-3 原始片段保留 ----------
/// 原始片段保留判定（纯逻辑）。
pub fn mu_rawchunk_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mu_rawchunk_value, "mu_rawchunk_policy",
  "SELECT agent, memories, rawkept,verdict \
   FROM mu_raw_chunk_retentions ORDER BY created_at_ms DESC LIMIT 40",
  "原始片段保留", "原始片段保留未启用");
fn mu_rawchunk_manage(s: &Store, action: &str, agent: &str, memories: &str, rawkept: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(memories, 0).max(0);
      let b = pi(rawkept, 0).max(0);
      let verdict = mu_rawchunk_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mu_raw_chunk_retentions VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("原始片段保留 {} → {}", agent,
          match verdict {
            "bad" => "有损摘要丢细节",
            "mid" => "保留覆盖不全",
            "good" => "原始保留完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mu_raw_chunk_retentions")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("原始片段保留扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mu_raw_chunk_retention_get, agentos_mu_raw_chunk_retention_set, "mu_rawchunk_policy", mu_rawchunk_value);

#[tauri::command]
pub fn agentos_mu_raw_chunk_retention_manage(app: AppHandle, action: String,
  agent: String, memories: String, rawkept: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mu_rawchunk_manage(s, &action, &agent, &memories, &rawkept)?;
    mu_rawchunk_value(s, Some(last))
  })
}


// ---------- §105-4 混合重排使用 ----------
/// 混合重排使用判定（纯逻辑）。
pub fn mu_hybridrank_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mu_hybridrank_value, "mu_hybridrank_policy",
  "SELECT agent, queries, hybrid,verdict \
   FROM mu_hybrid_rerank_uses ORDER BY created_at_ms DESC LIMIT 40",
  "混合重排使用", "混合重排使用未启用");
fn mu_hybridrank_manage(s: &Store, action: &str, agent: &str, queries: &str, hybrid: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(queries, 0).max(0);
      let b = pi(hybrid, 0).max(0);
      let verdict = mu_hybridrank_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mu_hybrid_rerank_uses VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("混合重排使用 {} → {}", agent,
          match verdict {
            "bad" => "单一检索漏召回",
            "mid" => "混合覆盖不全",
            "good" => "混合重排完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mu_hybrid_rerank_uses")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("混合重排使用扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mu_hybrid_rerank_use_get, agentos_mu_hybrid_rerank_use_set, "mu_hybridrank_policy", mu_hybridrank_value);

#[tauri::command]
pub fn agentos_mu_hybrid_rerank_use_manage(app: AppHandle, action: String,
  agent: String, queries: String, hybrid: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mu_hybridrank_manage(s, &action, &agent, &queries, &hybrid)?;
    mu_hybridrank_value(s, Some(last))
  })
}


// ---------- §105-5 过期事实覆盖 ----------
/// 过期事实覆盖判定（纯逻辑）。
pub fn mu_stalefact_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mu_stalefact_value, "mu_stalefact_policy",
  "SELECT agent, facts, updated,verdict \
   FROM mu_stale_fact_overwrites ORDER BY created_at_ms DESC LIMIT 40",
  "过期事实覆盖", "过期事实覆盖未启用");
fn mu_stalefact_manage(s: &Store, action: &str, agent: &str, facts: &str, updated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(facts, 0).max(0);
      let b = pi(updated, 0).max(0);
      let verdict = mu_stalefact_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mu_stale_fact_overwrites VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("过期事实覆盖 {} → {}", agent,
          match verdict {
            "bad" => "旧事实残留误导",
            "mid" => "更新覆盖不全",
            "good" => "过期覆盖完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mu_stale_fact_overwrites")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("过期事实覆盖扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mu_stale_fact_overwrite_get, agentos_mu_stale_fact_overwrite_set, "mu_stalefact_policy", mu_stalefact_value);

#[tauri::command]
pub fn agentos_mu_stale_fact_overwrite_manage(app: AppHandle, action: String,
  agent: String, facts: String, updated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mu_stalefact_manage(s, &action, &agent, &facts, &updated)?;
    mu_stalefact_value(s, Some(last))
  })
}


// ---------- §105-6 共存事实保留 ----------
/// 共存事实保留判定（纯逻辑）。
pub fn mu_coexist_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mu_coexist_value, "mu_coexist_policy",
  "SELECT agent, facts, kept,verdict \
   FROM mu_coexisting_fact_keeps ORDER BY created_at_ms DESC LIMIT 40",
  "共存事实保留", "共存事实保留未启用");
fn mu_coexist_manage(s: &Store, action: &str, agent: &str, facts: &str, kept: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(facts, 0).max(0);
      let b = pi(kept, 0).max(0);
      let verdict = mu_coexist_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mu_coexisting_fact_keeps VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("共存事实保留 {} → {}", agent,
          match verdict {
            "bad" => "并存事实被误删",
            "mid" => "保留覆盖不全",
            "good" => "共存保留完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mu_coexisting_fact_keeps")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("共存事实保留扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mu_coexisting_fact_keep_get, agentos_mu_coexisting_fact_keep_set, "mu_coexist_policy", mu_coexist_value);

#[tauri::command]
pub fn agentos_mu_coexisting_fact_keep_manage(app: AppHandle, action: String,
  agent: String, facts: String, kept: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mu_coexist_manage(s, &action, &agent, &facts, &kept)?;
    mu_coexist_value(s, Some(last))
  })
}


// ---------- §105-7 条件事实保留 ----------
/// 条件事实保留判定（纯逻辑）。
pub fn mu_condfact_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mu_condfact_value, "mu_condfact_policy",
  "SELECT agent, facts, complete,verdict \
   FROM mu_conditional_fact_retentions ORDER BY created_at_ms DESC LIMIT 40",
  "条件事实保留", "条件事实保留未启用");
fn mu_condfact_manage(s: &Store, action: &str, agent: &str, facts: &str, complete: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(facts, 0).max(0);
      let b = pi(complete, 0).max(0);
      let verdict = mu_condfact_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mu_conditional_fact_retentions VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("条件事实保留 {} → {}", agent,
          match verdict {
            "bad" => "条件丢失致误用",
            "mid" => "完整覆盖不全",
            "good" => "条件保留完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mu_conditional_fact_retentions")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("条件事实保留扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mu_conditional_fact_retention_get, agentos_mu_conditional_fact_retention_set, "mu_condfact_policy", mu_condfact_value);

#[tauri::command]
pub fn agentos_mu_conditional_fact_retention_manage(app: AppHandle, action: String,
  agent: String, facts: String, complete: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mu_condfact_manage(s, &action, &agent, &facts, &complete)?;
    mu_condfact_value(s, Some(last))
  })
}


// ---------- §105-8 长程关联检索 ----------
/// 长程关联检索判定（纯逻辑）。
pub fn mu_longhop_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mu_longhop_value, "mu_longhop_policy",
  "SELECT agent, queries, recalled,verdict \
   FROM mu_long_hop_retrievals ORDER BY created_at_ms DESC LIMIT 40",
  "长程关联检索", "长程关联检索未启用");
fn mu_longhop_manage(s: &Store, action: &str, agent: &str, queries: &str, recalled: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(queries, 0).max(0);
      let b = pi(recalled, 0).max(0);
      let verdict = mu_longhop_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mu_long_hop_retrievals VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("长程关联检索 {} → {}", agent,
          match verdict {
            "bad" => "长链因果召不回",
            "mid" => "召回覆盖不全",
            "good" => "长程检索完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mu_long_hop_retrievals")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("长程关联检索扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mu_long_hop_retrieval_get, agentos_mu_long_hop_retrieval_set, "mu_longhop_policy", mu_longhop_value);

#[tauri::command]
pub fn agentos_mu_long_hop_retrieval_manage(app: AppHandle, action: String,
  agent: String, queries: String, recalled: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mu_longhop_manage(s, &action, &agent, &queries, &recalled)?;
    mu_longhop_value(s, Some(last))
  })
}


// ---------- §105-9 记忆溯源暴露 ----------
/// 记忆溯源暴露判定（纯逻辑）。
pub fn mu_memprov_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mu_memprov_value, "mu_memprov_policy",
  "SELECT agent, memories, sourced,verdict \
   FROM mu_memory_provenance_exposes ORDER BY created_at_ms DESC LIMIT 40",
  "记忆溯源暴露", "记忆溯源暴露未启用");
fn mu_memprov_manage(s: &Store, action: &str, agent: &str, memories: &str, sourced: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(memories, 0).max(0);
      let b = pi(sourced, 0).max(0);
      let verdict = mu_memprov_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mu_memory_provenance_exposes VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("记忆溯源暴露 {} → {}", agent,
          match verdict {
            "bad" => "记忆来源不明",
            "mid" => "带源覆盖不全",
            "good" => "记忆溯源完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mu_memory_provenance_exposes")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("记忆溯源暴露扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mu_memory_provenance_expose_get, agentos_mu_memory_provenance_expose_set, "mu_memprov_policy", mu_memprov_value);

#[tauri::command]
pub fn agentos_mu_memory_provenance_expose_manage(app: AppHandle, action: String,
  agent: String, memories: String, sourced: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mu_memprov_manage(s, &action, &agent, &memories, &sourced)?;
    mu_memprov_value(s, Some(last))
  })
}


// ---------- §105-10 派生状态暴露 ----------
/// 派生状态暴露判定（纯逻辑）。
pub fn mu_derivedst_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mu_derivedst_value, "mu_derivedst_policy",
  "SELECT agent, states, exposed,verdict \
   FROM mu_derived_state_exposes ORDER BY created_at_ms DESC LIMIT 40",
  "派生状态暴露", "派生状态暴露未启用");
fn mu_derivedst_manage(s: &Store, action: &str, agent: &str, states: &str, exposed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(states, 0).max(0);
      let b = pi(exposed, 0).max(0);
      let verdict = mu_derivedst_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mu_derived_state_exposes VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("派生状态暴露 {} → {}", agent,
          match verdict {
            "bad" => "派生状态查不到",
            "mid" => "暴露覆盖不全",
            "good" => "派生状态完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mu_derived_state_exposes")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("派生状态暴露扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mu_derived_state_expose_get, agentos_mu_derived_state_expose_set, "mu_derivedst_policy", mu_derivedst_value);

#[tauri::command]
pub fn agentos_mu_derived_state_expose_manage(app: AppHandle, action: String,
  agent: String, states: String, exposed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mu_derivedst_manage(s, &action, &agent, &states, &exposed)?;
    mu_derivedst_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn mu_retrquality_round103() {
    assert_eq!(mu_retrquality_verdict(20, 14), "bad");
    assert_eq!(mu_retrquality_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mu_retrquality_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mu_retrquality_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mu_memutil_round103() {
    assert_eq!(mu_memutil_verdict(20, 14), "bad");
    assert_eq!(mu_memutil_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mu_memutil_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mu_memutil_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mu_rawchunk_round103() {
    assert_eq!(mu_rawchunk_verdict(20, 14), "bad");
    assert_eq!(mu_rawchunk_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mu_rawchunk_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mu_rawchunk_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mu_hybridrank_round103() {
    assert_eq!(mu_hybridrank_verdict(20, 14), "bad");
    assert_eq!(mu_hybridrank_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mu_hybridrank_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mu_hybridrank_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mu_stalefact_round103() {
    assert_eq!(mu_stalefact_verdict(20, 14), "bad");
    assert_eq!(mu_stalefact_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mu_stalefact_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mu_stalefact_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mu_coexist_round103() {
    assert_eq!(mu_coexist_verdict(20, 14), "bad");
    assert_eq!(mu_coexist_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mu_coexist_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mu_coexist_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mu_condfact_round103() {
    assert_eq!(mu_condfact_verdict(20, 14), "bad");
    assert_eq!(mu_condfact_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mu_condfact_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mu_condfact_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mu_longhop_round103() {
    assert_eq!(mu_longhop_verdict(20, 14), "bad");
    assert_eq!(mu_longhop_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mu_longhop_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mu_longhop_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mu_memprov_round103() {
    assert_eq!(mu_memprov_verdict(20, 14), "bad");
    assert_eq!(mu_memprov_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mu_memprov_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mu_memprov_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mu_derivedst_round103() {
    assert_eq!(mu_derivedst_verdict(20, 14), "bad");
    assert_eq!(mu_derivedst_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mu_derivedst_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mu_derivedst_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
