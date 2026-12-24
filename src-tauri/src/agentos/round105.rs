//! 第105轮（2026-12-24，§107 十项）：提示边界最小化、标识符令牌化、输出回填还原、索引前消毒、分级标签传播、缓存键隔离、差分隐私聚合、飞地远程证明、标识库分离、派生物清除。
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


// ---------- §107-1 提示边界最小化 ----------
/// 提示边界最小化判定（纯逻辑）。
pub fn pv_promptmin_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(pv_promptmin_value, "pv_promptmin_policy",
  "SELECT agent, prompts, minimized,verdict \
   FROM pv_prompt_boundary_minimizes ORDER BY created_at_ms DESC LIMIT 40",
  "提示边界最小化", "提示边界最小化未启用");
fn pv_promptmin_manage(s: &Store, action: &str, agent: &str, prompts: &str, minimized: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(prompts, 0).max(0);
      let b = pi(minimized, 0).max(0);
      let verdict = pv_promptmin_verdict(a, b);
      s.conn.execute(
        "INSERT INTO pv_prompt_boundary_minimizes VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("提示边界最小化 {} → {}", agent,
          match verdict {
            "bad" => "无关数据全入模",
            "mid" => "最小化覆盖不全",
            "good" => "边界最小化完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM pv_prompt_boundary_minimizes")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("提示边界最小化扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_pv_prompt_boundary_minimize_get, agentos_pv_prompt_boundary_minimize_set, "pv_promptmin_policy", pv_promptmin_value);

#[tauri::command]
pub fn agentos_pv_prompt_boundary_minimize_manage(app: AppHandle, action: String,
  agent: String, prompts: String, minimized: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = pv_promptmin_manage(s, &action, &agent, &prompts, &minimized)?;
    pv_promptmin_value(s, Some(last))
  })
}


// ---------- §107-2 标识符令牌化 ----------
/// 标识符令牌化判定（纯逻辑）。
pub fn pv_tokenize_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(pv_tokenize_value, "pv_tokenize_policy",
  "SELECT agent, identifiers, tokenized,verdict \
   FROM pv_identifier_tokenizations ORDER BY created_at_ms DESC LIMIT 40",
  "标识符令牌化", "标识符令牌化未启用");
fn pv_tokenize_manage(s: &Store, action: &str, agent: &str, identifiers: &str, tokenized: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(identifiers, 0).max(0);
      let b = pi(tokenized, 0).max(0);
      let verdict = pv_tokenize_verdict(a, b);
      s.conn.execute(
        "INSERT INTO pv_identifier_tokenizations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("标识符令牌化 {} → {}", agent,
          match verdict {
            "bad" => "真实标识直入模",
            "mid" => "令牌化覆盖不全",
            "good" => "标识令牌化完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM pv_identifier_tokenizations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("标识符令牌化扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_pv_identifier_tokenization_get, agentos_pv_identifier_tokenization_set, "pv_tokenize_policy", pv_tokenize_value);

#[tauri::command]
pub fn agentos_pv_identifier_tokenization_manage(app: AppHandle, action: String,
  agent: String, identifiers: String, tokenized: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = pv_tokenize_manage(s, &action, &agent, &identifiers, &tokenized)?;
    pv_tokenize_value(s, Some(last))
  })
}


// ---------- §107-3 输出回填还原 ----------
/// 输出回填还原判定（纯逻辑）。
pub fn pv_rehydrate_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(pv_rehydrate_value, "pv_rehydrate_policy",
  "SELECT agent, outputs, rehydrated,verdict \
   FROM pv_output_rehydrations ORDER BY created_at_ms DESC LIMIT 40",
  "输出回填还原", "输出回填还原未启用");
fn pv_rehydrate_manage(s: &Store, action: &str, agent: &str, outputs: &str, rehydrated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(outputs, 0).max(0);
      let b = pi(rehydrated, 0).max(0);
      let verdict = pv_rehydrate_verdict(a, b);
      s.conn.execute(
        "INSERT INTO pv_output_rehydrations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("输出回填还原 {} → {}", agent,
          match verdict {
            "bad" => "模型侧见真实值",
            "mid" => "回填覆盖不全",
            "good" => "输出回填完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM pv_output_rehydrations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("输出回填还原扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_pv_output_rehydration_get, agentos_pv_output_rehydration_set, "pv_rehydrate_policy", pv_rehydrate_value);

#[tauri::command]
pub fn agentos_pv_output_rehydration_manage(app: AppHandle, action: String,
  agent: String, outputs: String, rehydrated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = pv_rehydrate_manage(s, &action, &agent, &outputs, &rehydrated)?;
    pv_rehydrate_value(s, Some(last))
  })
}


// ---------- §107-4 索引前消毒 ----------
/// 索引前消毒判定（纯逻辑）。
pub fn pv_preindex_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(pv_preindex_value, "pv_preindex_policy",
  "SELECT agent, documents, sanitized,verdict \
   FROM pv_pre_index_sanitizes ORDER BY created_at_ms DESC LIMIT 40",
  "索引前消毒", "索引前消毒未启用");
fn pv_preindex_manage(s: &Store, action: &str, agent: &str, documents: &str, sanitized: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(documents, 0).max(0);
      let b = pi(sanitized, 0).max(0);
      let verdict = pv_preindex_verdict(a, b);
      s.conn.execute(
        "INSERT INTO pv_pre_index_sanitizes VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("索引前消毒 {} → {}", agent,
          match verdict {
            "bad" => "原文先入向量库",
            "mid" => "消毒覆盖不全",
            "good" => "索引前消毒完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM pv_pre_index_sanitizes")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("索引前消毒扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_pv_pre_index_sanitize_get, agentos_pv_pre_index_sanitize_set, "pv_preindex_policy", pv_preindex_value);

#[tauri::command]
pub fn agentos_pv_pre_index_sanitize_manage(app: AppHandle, action: String,
  agent: String, documents: String, sanitized: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = pv_preindex_manage(s, &action, &agent, &documents, &sanitized)?;
    pv_preindex_value(s, Some(last))
  })
}


// ---------- §107-5 分级标签传播 ----------
/// 分级标签传播判定（纯逻辑）。
pub fn pv_tierprop_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(pv_tierprop_value, "pv_tierprop_policy",
  "SELECT agent, records, propagated,verdict \
   FROM pv_classification_tier_propagates ORDER BY created_at_ms DESC LIMIT 40",
  "分级标签传播", "分级标签传播未启用");
fn pv_tierprop_manage(s: &Store, action: &str, agent: &str, records: &str, propagated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(records, 0).max(0);
      let b = pi(propagated, 0).max(0);
      let verdict = pv_tierprop_verdict(a, b);
      s.conn.execute(
        "INSERT INTO pv_classification_tier_propagates VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("分级标签传播 {} → {}", agent,
          match verdict {
            "bad" => "下游不知敏感级",
            "mid" => "传播覆盖不全",
            "good" => "分级传播完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM pv_classification_tier_propagates")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("分级标签传播扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_pv_classification_tier_propagate_get, agentos_pv_classification_tier_propagate_set, "pv_tierprop_policy", pv_tierprop_value);

#[tauri::command]
pub fn agentos_pv_classification_tier_propagate_manage(app: AppHandle, action: String,
  agent: String, records: String, propagated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = pv_tierprop_manage(s, &action, &agent, &records, &propagated)?;
    pv_tierprop_value(s, Some(last))
  })
}


// ---------- §107-6 缓存键隔离 ----------
/// 缓存键隔离判定（纯逻辑）。
pub fn pv_cachekey_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(pv_cachekey_value, "pv_cachekey_policy",
  "SELECT agent, entries, isolated,verdict \
   FROM pv_cache_key_isolations ORDER BY created_at_ms DESC LIMIT 40",
  "缓存键隔离", "缓存键隔离未启用");
fn pv_cachekey_manage(s: &Store, action: &str, agent: &str, entries: &str, isolated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(entries, 0).max(0);
      let b = pi(isolated, 0).max(0);
      let verdict = pv_cachekey_verdict(a, b);
      s.conn.execute(
        "INSERT INTO pv_cache_key_isolations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("缓存键隔离 {} → {}", agent,
          match verdict {
            "bad" => "跨用户命中缓存",
            "mid" => "隔离覆盖不全",
            "good" => "缓存隔离完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM pv_cache_key_isolations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("缓存键隔离扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_pv_cache_key_isolation_get, agentos_pv_cache_key_isolation_set, "pv_cachekey_policy", pv_cachekey_value);

#[tauri::command]
pub fn agentos_pv_cache_key_isolation_manage(app: AppHandle, action: String,
  agent: String, entries: String, isolated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = pv_cachekey_manage(s, &action, &agent, &entries, &isolated)?;
    pv_cachekey_value(s, Some(last))
  })
}


// ---------- §107-7 差分隐私聚合 ----------
/// 差分隐私聚合判定（纯逻辑）。
pub fn pv_dpaggregate_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(pv_dpaggregate_value, "pv_dpaggregate_policy",
  "SELECT agent, releases, aggregated,verdict \
   FROM pv_dp_aggregate_onlies ORDER BY created_at_ms DESC LIMIT 40",
  "差分隐私聚合", "差分隐私聚合未启用");
fn pv_dpaggregate_manage(s: &Store, action: &str, agent: &str, releases: &str, aggregated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(releases, 0).max(0);
      let b = pi(aggregated, 0).max(0);
      let verdict = pv_dpaggregate_verdict(a, b);
      s.conn.execute(
        "INSERT INTO pv_dp_aggregate_onlies VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("差分隐私聚合 {} → {}", agent,
          match verdict {
            "bad" => "个体级误用DP",
            "mid" => "聚合覆盖不全",
            "good" => "DP聚合完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM pv_dp_aggregate_onlies")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("差分隐私聚合扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_pv_dp_aggregate_only_get, agentos_pv_dp_aggregate_only_set, "pv_dpaggregate_policy", pv_dpaggregate_value);

#[tauri::command]
pub fn agentos_pv_dp_aggregate_only_manage(app: AppHandle, action: String,
  agent: String, releases: String, aggregated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = pv_dpaggregate_manage(s, &action, &agent, &releases, &aggregated)?;
    pv_dpaggregate_value(s, Some(last))
  })
}


// ---------- §107-8 飞地远程证明 ----------
/// 飞地远程证明判定（纯逻辑）。
pub fn pv_teeattest_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(pv_teeattest_value, "pv_teeattest_policy",
  "SELECT agent, sessions, attested,verdict \
   FROM pv_tee_attestation_checks ORDER BY created_at_ms DESC LIMIT 40",
  "飞地远程证明", "飞地远程证明未启用");
fn pv_teeattest_manage(s: &Store, action: &str, agent: &str, sessions: &str, attested: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(sessions, 0).max(0);
      let b = pi(attested, 0).max(0);
      let verdict = pv_teeattest_verdict(a, b);
      s.conn.execute(
        "INSERT INTO pv_tee_attestation_checks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("飞地远程证明 {} → {}", agent,
          match verdict {
            "bad" => "未证先传明文",
            "mid" => "证明覆盖不全",
            "good" => "飞地证明完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM pv_tee_attestation_checks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("飞地远程证明扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_pv_tee_attestation_check_get, agentos_pv_tee_attestation_check_set, "pv_teeattest_policy", pv_teeattest_value);

#[tauri::command]
pub fn agentos_pv_tee_attestation_check_manage(app: AppHandle, action: String,
  agent: String, sessions: String, attested: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = pv_teeattest_manage(s, &action, &agent, &sessions, &attested)?;
    pv_teeattest_value(s, Some(last))
  })
}


// ---------- §107-9 标识库分离 ----------
/// 标识库分离判定（纯逻辑）。
pub fn pv_vaultsep_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(pv_vaultsep_value, "pv_vaultsep_policy",
  "SELECT agent, workflows, separated,verdict \
   FROM pv_identifier_vault_separations ORDER BY created_at_ms DESC LIMIT 40",
  "标识库分离", "标识库分离未启用");
fn pv_vaultsep_manage(s: &Store, action: &str, agent: &str, workflows: &str, separated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(workflows, 0).max(0);
      let b = pi(separated, 0).max(0);
      let verdict = pv_vaultsep_verdict(a, b);
      s.conn.execute(
        "INSERT INTO pv_identifier_vault_separations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("标识库分离 {} → {}", agent,
          match verdict {
            "bad" => "标识与数据同处",
            "mid" => "分离覆盖不全",
            "good" => "标识库分离完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM pv_identifier_vault_separations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("标识库分离扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_pv_identifier_vault_separation_get, agentos_pv_identifier_vault_separation_set, "pv_vaultsep_policy", pv_vaultsep_value);

#[tauri::command]
pub fn agentos_pv_identifier_vault_separation_manage(app: AppHandle, action: String,
  agent: String, workflows: String, separated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = pv_vaultsep_manage(s, &action, &agent, &workflows, &separated)?;
    pv_vaultsep_value(s, Some(last))
  })
}


// ---------- §107-10 派生物清除 ----------
/// 派生物清除判定（纯逻辑）。
pub fn pv_derivedpurge_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(pv_derivedpurge_value, "pv_derivedpurge_policy",
  "SELECT agent, artifacts, purged,verdict \
   FROM pv_derived_artifact_purges ORDER BY created_at_ms DESC LIMIT 40",
  "派生物清除", "派生物清除未启用");
fn pv_derivedpurge_manage(s: &Store, action: &str, agent: &str, artifacts: &str, purged: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(artifacts, 0).max(0);
      let b = pi(purged, 0).max(0);
      let verdict = pv_derivedpurge_verdict(a, b);
      s.conn.execute(
        "INSERT INTO pv_derived_artifact_purges VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("派生物清除 {} → {}", agent,
          match verdict {
            "bad" => "删原文留嵌入",
            "mid" => "清除覆盖不全",
            "good" => "派生物清除完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM pv_derived_artifact_purges")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("派生物清除扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_pv_derived_artifact_purge_get, agentos_pv_derived_artifact_purge_set, "pv_derivedpurge_policy", pv_derivedpurge_value);

#[tauri::command]
pub fn agentos_pv_derived_artifact_purge_manage(app: AppHandle, action: String,
  agent: String, artifacts: String, purged: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = pv_derivedpurge_manage(s, &action, &agent, &artifacts, &purged)?;
    pv_derivedpurge_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn pv_promptmin_round105() {
    assert_eq!(pv_promptmin_verdict(20, 14), "bad");
    assert_eq!(pv_promptmin_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = pv_promptmin_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = pv_promptmin_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn pv_tokenize_round105() {
    assert_eq!(pv_tokenize_verdict(20, 14), "bad");
    assert_eq!(pv_tokenize_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = pv_tokenize_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = pv_tokenize_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn pv_rehydrate_round105() {
    assert_eq!(pv_rehydrate_verdict(20, 14), "bad");
    assert_eq!(pv_rehydrate_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = pv_rehydrate_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = pv_rehydrate_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn pv_preindex_round105() {
    assert_eq!(pv_preindex_verdict(20, 14), "bad");
    assert_eq!(pv_preindex_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = pv_preindex_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = pv_preindex_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn pv_tierprop_round105() {
    assert_eq!(pv_tierprop_verdict(20, 14), "bad");
    assert_eq!(pv_tierprop_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = pv_tierprop_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = pv_tierprop_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn pv_cachekey_round105() {
    assert_eq!(pv_cachekey_verdict(20, 14), "bad");
    assert_eq!(pv_cachekey_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = pv_cachekey_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = pv_cachekey_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn pv_dpaggregate_round105() {
    assert_eq!(pv_dpaggregate_verdict(20, 14), "bad");
    assert_eq!(pv_dpaggregate_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = pv_dpaggregate_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = pv_dpaggregate_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn pv_teeattest_round105() {
    assert_eq!(pv_teeattest_verdict(20, 14), "bad");
    assert_eq!(pv_teeattest_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = pv_teeattest_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = pv_teeattest_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn pv_vaultsep_round105() {
    assert_eq!(pv_vaultsep_verdict(20, 14), "bad");
    assert_eq!(pv_vaultsep_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = pv_vaultsep_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = pv_vaultsep_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn pv_derivedpurge_round105() {
    assert_eq!(pv_derivedpurge_verdict(20, 14), "bad");
    assert_eq!(pv_derivedpurge_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = pv_derivedpurge_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = pv_derivedpurge_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
