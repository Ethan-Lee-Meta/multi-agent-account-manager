//! 第66轮（2026-12-24，§68 十项）：版本协商、TCK通过、工具表稳定、缓存元数据、鉴权发现链、Agent卡校验、弃用特性清退、跨运行时评测、组合安全、错误语义。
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


// ---------- §68-1 版本协商 ----------
/// 版本协商判定（纯逻辑）。
pub fn conform_version_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "version_unnegotiated" }
  else if rate < 0.98 { "negotiation_partial" }
  else { "negotiated_all" }
}
value_fn!(conform_version_value, "conform_version_policy",
  "SELECT agent, peers, negotiated,verdict \
   FROM protocol_version_negotiations ORDER BY created_at_ms DESC LIMIT 40",
  "版本协商", "版本协商未启用");
fn conform_version_manage(s: &Store, action: &str, agent: &str, peers: &str, negotiated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(peers, 0).max(0);
      let b = pi(negotiated, 0).max(0);
      let verdict = conform_version_verdict(a, b);
      s.conn.execute(
        "INSERT INTO protocol_version_negotiations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("版本协商 {} → {}", agent,
          match verdict {
            "version_unnegotiated" => "⛔ 未协商",
            "negotiation_partial" => "⚠️ 协商不全",
            "negotiated_all" => "✅ 全协商",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM protocol_version_negotiations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("negotiated_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("版本协商扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_protocol_version_negotiation_get, agentos_protocol_version_negotiation_set, "conform_version_policy", conform_version_value);

#[tauri::command]
pub fn agentos_protocol_version_negotiation_manage(app: AppHandle, action: String,
  agent: String, peers: String, negotiated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = conform_version_manage(s, &action, &agent, &peers, &negotiated)?;
    conform_version_value(s, Some(last))
  })
}

// ---------- §68-2 TCK通过 ----------
/// TCK通过判定（纯逻辑）。
pub fn conform_tck_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "tck_failed" }
  else if rate < 0.98 { "tck_partial" }
  else { "tck_passed_all" }
}
value_fn!(conform_tck_value, "conform_tck_policy",
  "SELECT agent, implementations, passed,verdict \
   FROM protocol_tck_passes ORDER BY created_at_ms DESC LIMIT 40",
  "TCK通过", "TCK通过未启用");
fn conform_tck_manage(s: &Store, action: &str, agent: &str, implementations: &str, passed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(implementations, 0).max(0);
      let b = pi(passed, 0).max(0);
      let verdict = conform_tck_verdict(a, b);
      s.conn.execute(
        "INSERT INTO protocol_tck_passes VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("TCK通过 {} → {}", agent,
          match verdict {
            "tck_failed" => "⛔ TCK失败",
            "tck_partial" => "⚠️ 通过不全",
            "tck_passed_all" => "✅ 全通过",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM protocol_tck_passes")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("tck_passed_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("TCK通过扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_protocol_tck_pass_get, agentos_protocol_tck_pass_set, "conform_tck_policy", conform_tck_value);

#[tauri::command]
pub fn agentos_protocol_tck_pass_manage(app: AppHandle, action: String,
  agent: String, implementations: String, passed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = conform_tck_manage(s, &action, &agent, &implementations, &passed)?;
    conform_tck_value(s, Some(last))
  })
}

// ---------- §68-3 工具表稳定 ----------
/// 工具表稳定判定（纯逻辑）。
pub fn conform_tools_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "tool_list_unstable" }
  else if rate < 0.98 { "stability_partial" }
  else { "stable_all" }
}
value_fn!(conform_tools_value, "conform_tools_policy",
  "SELECT agent, servers, stable,verdict \
   FROM protocol_tool_stabilities ORDER BY created_at_ms DESC LIMIT 40",
  "工具表稳定", "工具表稳定未启用");
fn conform_tools_manage(s: &Store, action: &str, agent: &str, servers: &str, stable: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(servers, 0).max(0);
      let b = pi(stable, 0).max(0);
      let verdict = conform_tools_verdict(a, b);
      s.conn.execute(
        "INSERT INTO protocol_tool_stabilities VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("工具表稳定 {} → {}", agent,
          match verdict {
            "tool_list_unstable" => "⛔ 工具表漂移",
            "stability_partial" => "⚠️ 稳定不全",
            "stable_all" => "✅ 全稳定",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM protocol_tool_stabilities")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("stable_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("工具表稳定扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_protocol_tool_stability_get, agentos_protocol_tool_stability_set, "conform_tools_policy", conform_tools_value);

#[tauri::command]
pub fn agentos_protocol_tool_stability_manage(app: AppHandle, action: String,
  agent: String, servers: String, stable: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = conform_tools_manage(s, &action, &agent, &servers, &stable)?;
    conform_tools_value(s, Some(last))
  })
}

// ---------- §68-4 缓存元数据 ----------
/// 缓存元数据判定（纯逻辑）。
pub fn conform_cache_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "cache_undeclared" }
  else if rate < 0.98 { "cache_partial" }
  else { "cache_declared_all" }
}
value_fn!(conform_cache_value, "conform_cache_policy",
  "SELECT agent, servers, declared,verdict \
   FROM protocol_cache_metadatas ORDER BY created_at_ms DESC LIMIT 40",
  "缓存元数据", "缓存元数据未启用");
fn conform_cache_manage(s: &Store, action: &str, agent: &str, servers: &str, declared: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(servers, 0).max(0);
      let b = pi(declared, 0).max(0);
      let verdict = conform_cache_verdict(a, b);
      s.conn.execute(
        "INSERT INTO protocol_cache_metadatas VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("缓存元数据 {} → {}", agent,
          match verdict {
            "cache_undeclared" => "⛔ 缓存未声明",
            "cache_partial" => "⚠️ 声明不全",
            "cache_declared_all" => "✅ 全声明",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM protocol_cache_metadatas")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("cache_declared_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("缓存元数据扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_protocol_cache_metadata_get, agentos_protocol_cache_metadata_set, "conform_cache_policy", conform_cache_value);

#[tauri::command]
pub fn agentos_protocol_cache_metadata_manage(app: AppHandle, action: String,
  agent: String, servers: String, declared: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = conform_cache_manage(s, &action, &agent, &servers, &declared)?;
    conform_cache_value(s, Some(last))
  })
}

// ---------- §68-5 鉴权发现链 ----------
/// 鉴权发现链判定（纯逻辑）。
pub fn conform_auth_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "auth_undiscoverable" }
  else if rate < 0.98 { "discovery_partial" }
  else { "discoverable_all" }
}
value_fn!(conform_auth_value, "conform_auth_policy",
  "SELECT agent, servers, discoverable,verdict \
   FROM protocol_auth_discoveries ORDER BY created_at_ms DESC LIMIT 40",
  "鉴权发现链", "鉴权发现链未启用");
fn conform_auth_manage(s: &Store, action: &str, agent: &str, servers: &str, discoverable: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(servers, 0).max(0);
      let b = pi(discoverable, 0).max(0);
      let verdict = conform_auth_verdict(a, b);
      s.conn.execute(
        "INSERT INTO protocol_auth_discoveries VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("鉴权发现链 {} → {}", agent,
          match verdict {
            "auth_undiscoverable" => "⛔ 鉴权不可发现",
            "discovery_partial" => "⚠️ 发现不全",
            "discoverable_all" => "✅ 全可发现",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM protocol_auth_discoveries")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("discoverable_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("鉴权发现链扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_protocol_auth_discovery_get, agentos_protocol_auth_discovery_set, "conform_auth_policy", conform_auth_value);

#[tauri::command]
pub fn agentos_protocol_auth_discovery_manage(app: AppHandle, action: String,
  agent: String, servers: String, discoverable: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = conform_auth_manage(s, &action, &agent, &servers, &discoverable)?;
    conform_auth_value(s, Some(last))
  })
}

// ---------- §68-6 Agent卡校验 ----------
/// Agent卡校验判定（纯逻辑）。
pub fn conform_card_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "card_invalid" }
  else if rate < 0.98 { "card_partial" }
  else { "card_valid_all" }
}
value_fn!(conform_card_value, "conform_card_policy",
  "SELECT agent, cards, valid,verdict \
   FROM protocol_agent_card_lints ORDER BY created_at_ms DESC LIMIT 40",
  "Agent卡校验", "Agent卡校验未启用");
fn conform_card_manage(s: &Store, action: &str, agent: &str, cards: &str, valid: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(cards, 0).max(0);
      let b = pi(valid, 0).max(0);
      let verdict = conform_card_verdict(a, b);
      s.conn.execute(
        "INSERT INTO protocol_agent_card_lints VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("Agent卡校验 {} → {}", agent,
          match verdict {
            "card_invalid" => "⛔ 卡片不合规",
            "card_partial" => "⚠️ 合规不全",
            "card_valid_all" => "✅ 全合规",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM protocol_agent_card_lints")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("card_valid_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("Agent卡校验扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_protocol_agent_card_lint_get, agentos_protocol_agent_card_lint_set, "conform_card_policy", conform_card_value);

#[tauri::command]
pub fn agentos_protocol_agent_card_lint_manage(app: AppHandle, action: String,
  agent: String, cards: String, valid: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = conform_card_manage(s, &action, &agent, &cards, &valid)?;
    conform_card_value(s, Some(last))
  })
}

// ---------- §68-7 弃用特性清退 ----------
/// 弃用特性清退判定（纯逻辑）。
pub fn conform_deprec_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "deprecated_in_use" }
  else if rate < 0.98 { "migration_partial" }
  else { "migrated_all" }
}
value_fn!(conform_deprec_value, "conform_deprec_policy",
  "SELECT agent, features, migrated,verdict \
   FROM protocol_deprecated_features ORDER BY created_at_ms DESC LIMIT 40",
  "弃用特性清退", "弃用特性清退未启用");
fn conform_deprec_manage(s: &Store, action: &str, agent: &str, features: &str, migrated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(features, 0).max(0);
      let b = pi(migrated, 0).max(0);
      let verdict = conform_deprec_verdict(a, b);
      s.conn.execute(
        "INSERT INTO protocol_deprecated_features VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("弃用特性清退 {} → {}", agent,
          match verdict {
            "deprecated_in_use" => "⛔ 弃用仍用",
            "migration_partial" => "⚠️ 迁移不全",
            "migrated_all" => "✅ 全迁移",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM protocol_deprecated_features")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("migrated_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("弃用特性清退扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_protocol_deprecated_feature_get, agentos_protocol_deprecated_feature_set, "conform_deprec_policy", conform_deprec_value);

#[tauri::command]
pub fn agentos_protocol_deprecated_feature_manage(app: AppHandle, action: String,
  agent: String, features: String, migrated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = conform_deprec_manage(s, &action, &agent, &features, &migrated)?;
    conform_deprec_value(s, Some(last))
  })
}

// ---------- §68-8 跨运行时评测 ----------
/// 跨运行时评测判定（纯逻辑）。
pub fn conform_cross_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "single_runtime_only" }
  else if rate < 0.98 { "cross_partial" }
  else { "cross_validated_all" }
}
value_fn!(conform_cross_value, "conform_cross_policy",
  "SELECT agent, suites, dual_run,verdict \
   FROM protocol_cross_runtimes ORDER BY created_at_ms DESC LIMIT 40",
  "跨运行时评测", "跨运行时评测未启用");
fn conform_cross_manage(s: &Store, action: &str, agent: &str, suites: &str, dual_run: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(suites, 0).max(0);
      let b = pi(dual_run, 0).max(0);
      let verdict = conform_cross_verdict(a, b);
      s.conn.execute(
        "INSERT INTO protocol_cross_runtimes VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("跨运行时评测 {} → {}", agent,
          match verdict {
            "single_runtime_only" => "⛔ 单运行时",
            "cross_partial" => "⚠️ 双跑不全",
            "cross_validated_all" => "✅ 全双跑",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM protocol_cross_runtimes")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("cross_validated_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("跨运行时评测扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_protocol_cross_runtime_get, agentos_protocol_cross_runtime_set, "conform_cross_policy", conform_cross_value);

#[tauri::command]
pub fn agentos_protocol_cross_runtime_manage(app: AppHandle, action: String,
  agent: String, suites: String, dual_run: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = conform_cross_manage(s, &action, &agent, &suites, &dual_run)?;
    conform_cross_value(s, Some(last))
  })
}

// ---------- §68-9 组合安全 ----------
/// 组合安全判定（纯逻辑）。
pub fn conform_compose_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "composition_gap" }
  else if rate < 0.98 { "composition_partial" }
  else { "composition_safe_all" }
}
value_fn!(conform_compose_value, "conform_compose_policy",
  "SELECT agent, compositions, checked,verdict \
   FROM protocol_composition_safeties ORDER BY created_at_ms DESC LIMIT 40",
  "组合安全", "组合安全未启用");
fn conform_compose_manage(s: &Store, action: &str, agent: &str, compositions: &str, checked: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(compositions, 0).max(0);
      let b = pi(checked, 0).max(0);
      let verdict = conform_compose_verdict(a, b);
      s.conn.execute(
        "INSERT INTO protocol_composition_safeties VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("组合安全 {} → {}", agent,
          match verdict {
            "composition_gap" => "⛔ 组合缺口",
            "composition_partial" => "⚠️ 检查不全",
            "composition_safe_all" => "✅ 全安全",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM protocol_composition_safeties")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("composition_safe_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("组合安全扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_protocol_composition_safety_get, agentos_protocol_composition_safety_set, "conform_compose_policy", conform_compose_value);

#[tauri::command]
pub fn agentos_protocol_composition_safety_manage(app: AppHandle, action: String,
  agent: String, compositions: String, checked: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = conform_compose_manage(s, &action, &agent, &compositions, &checked)?;
    conform_compose_value(s, Some(last))
  })
}

// ---------- §68-10 错误语义 ----------
/// 错误语义判定（纯逻辑）。
pub fn conform_error_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "error_opaque" }
  else if rate < 0.98 { "error_partial" }
  else { "error_structured_all" }
}
value_fn!(conform_error_value, "conform_error_policy",
  "SELECT agent, endpoints, structured,verdict \
   FROM protocol_error_semantics ORDER BY created_at_ms DESC LIMIT 40",
  "错误语义", "错误语义未启用");
fn conform_error_manage(s: &Store, action: &str, agent: &str, endpoints: &str, structured: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(endpoints, 0).max(0);
      let b = pi(structured, 0).max(0);
      let verdict = conform_error_verdict(a, b);
      s.conn.execute(
        "INSERT INTO protocol_error_semantics VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("错误语义 {} → {}", agent,
          match verdict {
            "error_opaque" => "⛔ 错误不透明",
            "error_partial" => "⚠️ 结构不全",
            "error_structured_all" => "✅ 全结构化",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM protocol_error_semantics")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("error_structured_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("错误语义扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_protocol_error_semantics_get, agentos_protocol_error_semantics_set, "conform_error_policy", conform_error_value);

#[tauri::command]
pub fn agentos_protocol_error_semantics_manage(app: AppHandle, action: String,
  agent: String, endpoints: String, structured: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = conform_error_manage(s, &action, &agent, &endpoints, &structured)?;
    conform_error_value(s, Some(last))
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn conform_version_round66() {
    assert_eq!(conform_version_verdict(20, 14), "version_unnegotiated");
    assert_eq!(conform_version_verdict(20, 20), "negotiated_all");
    let s = Store::open_memory().unwrap();
    let r = conform_version_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "version_unnegotiated");
    let scan = conform_version_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn conform_tck_round66() {
    assert_eq!(conform_tck_verdict(20, 14), "tck_failed");
    assert_eq!(conform_tck_verdict(20, 20), "tck_passed_all");
    let s = Store::open_memory().unwrap();
    let r = conform_tck_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "tck_failed");
    let scan = conform_tck_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn conform_tools_round66() {
    assert_eq!(conform_tools_verdict(20, 14), "tool_list_unstable");
    assert_eq!(conform_tools_verdict(20, 20), "stable_all");
    let s = Store::open_memory().unwrap();
    let r = conform_tools_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "tool_list_unstable");
    let scan = conform_tools_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn conform_cache_round66() {
    assert_eq!(conform_cache_verdict(20, 14), "cache_undeclared");
    assert_eq!(conform_cache_verdict(20, 20), "cache_declared_all");
    let s = Store::open_memory().unwrap();
    let r = conform_cache_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "cache_undeclared");
    let scan = conform_cache_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn conform_auth_round66() {
    assert_eq!(conform_auth_verdict(20, 14), "auth_undiscoverable");
    assert_eq!(conform_auth_verdict(20, 20), "discoverable_all");
    let s = Store::open_memory().unwrap();
    let r = conform_auth_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "auth_undiscoverable");
    let scan = conform_auth_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn conform_card_round66() {
    assert_eq!(conform_card_verdict(20, 14), "card_invalid");
    assert_eq!(conform_card_verdict(20, 20), "card_valid_all");
    let s = Store::open_memory().unwrap();
    let r = conform_card_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "card_invalid");
    let scan = conform_card_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn conform_deprec_round66() {
    assert_eq!(conform_deprec_verdict(20, 14), "deprecated_in_use");
    assert_eq!(conform_deprec_verdict(20, 20), "migrated_all");
    let s = Store::open_memory().unwrap();
    let r = conform_deprec_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "deprecated_in_use");
    let scan = conform_deprec_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn conform_cross_round66() {
    assert_eq!(conform_cross_verdict(20, 14), "single_runtime_only");
    assert_eq!(conform_cross_verdict(20, 20), "cross_validated_all");
    let s = Store::open_memory().unwrap();
    let r = conform_cross_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "single_runtime_only");
    let scan = conform_cross_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn conform_compose_round66() {
    assert_eq!(conform_compose_verdict(20, 14), "composition_gap");
    assert_eq!(conform_compose_verdict(20, 20), "composition_safe_all");
    let s = Store::open_memory().unwrap();
    let r = conform_compose_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "composition_gap");
    let scan = conform_compose_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn conform_error_round66() {
    assert_eq!(conform_error_verdict(20, 14), "error_opaque");
    assert_eq!(conform_error_verdict(20, 20), "error_structured_all");
    let s = Store::open_memory().unwrap();
    let r = conform_error_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "error_opaque");
    let scan = conform_error_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
