//! 第78轮（2026-12-24，§80 十项）：定义哈希钉住、批准后偷换、注解非强制、本地启动命令、绑定地址、服务器鉴权、结果扫描、服务权限、项目自动执行、恶意调用检测。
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


// ---------- §80-1 定义哈希钉住 ----------
/// 定义哈希钉住判定（纯逻辑）。
pub fn mcp_hashpin_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "definition_unpinned" }
  else if rate < 0.98 { "pin_partial" }
  else { "definition_pinned_all" }
}
value_fn!(mcp_hashpin_value, "mcp_hashpin_policy",
  "SELECT agent, tools, pinned,verdict \
   FROM mcp_definition_hash_pins ORDER BY created_at_ms DESC LIMIT 40",
  "定义哈希钉住", "定义哈希钉住未启用");
fn mcp_hashpin_manage(s: &Store, action: &str, agent: &str, tools: &str, pinned: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tools, 0).max(0);
      let b = pi(pinned, 0).max(0);
      let verdict = mcp_hashpin_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mcp_definition_hash_pins VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("定义哈希钉住 {} → {}", agent,
          match verdict {
            "definition_unpinned" => "⛔ 定义未钉",
            "pin_partial" => "⚠️ 钉住不全",
            "definition_pinned_all" => "✅ 全钉住",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mcp_definition_hash_pins")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("definition_pinned_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("定义哈希钉住扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mcp_definition_hash_pin_get, agentos_mcp_definition_hash_pin_set, "mcp_hashpin_policy", mcp_hashpin_value);

#[tauri::command]
pub fn agentos_mcp_definition_hash_pin_manage(app: AppHandle, action: String,
  agent: String, tools: String, pinned: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mcp_hashpin_manage(s, &action, &agent, &tools, &pinned)?;
    mcp_hashpin_value(s, Some(last))
  })
}


// ---------- §80-2 批准后偷换 ----------
/// 批准后偷换判定（纯逻辑）。
pub fn mcp_rugpull_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "rug_pulled" }
  else if rate < 0.98 { "rug_partial" }
  else { "change_reapproved_all" }
}
value_fn!(mcp_rugpull_value, "mcp_rugpull_policy",
  "SELECT agent, changes, reapproved,verdict \
   FROM mcp_rug_pulls ORDER BY created_at_ms DESC LIMIT 40",
  "批准后偷换", "批准后偷换未启用");
fn mcp_rugpull_manage(s: &Store, action: &str, agent: &str, changes: &str, reapproved: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(changes, 0).max(0);
      let b = pi(reapproved, 0).max(0);
      let verdict = mcp_rugpull_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mcp_rug_pulls VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("批准后偷换 {} → {}", agent,
          match verdict {
            "rug_pulled" => "⛔ 批准后偷换",
            "rug_partial" => "⚠️ 重批不全",
            "change_reapproved_all" => "✅ 全重批",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mcp_rug_pulls")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("change_reapproved_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("批准后偷换扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mcp_rug_pull_get, agentos_mcp_rug_pull_set, "mcp_rugpull_policy", mcp_rugpull_value);

#[tauri::command]
pub fn agentos_mcp_rug_pull_manage(app: AppHandle, action: String,
  agent: String, changes: String, reapproved: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mcp_rugpull_manage(s, &action, &agent, &changes, &reapproved)?;
    mcp_rugpull_value(s, Some(last))
  })
}


// ---------- §80-3 注解非强制 ----------
/// 注解非强制判定（纯逻辑）。
pub fn mcp_annotation_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "annotation_trusted" }
  else if rate < 0.98 { "annotation_partial" }
  else { "annotation_enforced_all" }
}
value_fn!(mcp_annotation_value, "mcp_annotation_policy",
  "SELECT agent, annotations, enforced,verdict \
   FROM mcp_annotation_hints ORDER BY created_at_ms DESC LIMIT 40",
  "注解非强制", "注解非强制未启用");
fn mcp_annotation_manage(s: &Store, action: &str, agent: &str, annotations: &str, enforced: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(annotations, 0).max(0);
      let b = pi(enforced, 0).max(0);
      let verdict = mcp_annotation_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mcp_annotation_hints VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("注解非强制 {} → {}", agent,
          match verdict {
            "annotation_trusted" => "⛔ 注解当强制",
            "annotation_partial" => "⚠️ 强制不全",
            "annotation_enforced_all" => "✅ 全强制",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mcp_annotation_hints")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("annotation_enforced_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("注解非强制扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mcp_annotation_hint_get, agentos_mcp_annotation_hint_set, "mcp_annotation_policy", mcp_annotation_value);

#[tauri::command]
pub fn agentos_mcp_annotation_hint_manage(app: AppHandle, action: String,
  agent: String, annotations: String, enforced: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mcp_annotation_manage(s, &action, &agent, &annotations, &enforced)?;
    mcp_annotation_value(s, Some(last))
  })
}


// ---------- §80-4 本地启动命令 ----------
/// 本地启动命令判定（纯逻辑）。
pub fn mcp_localcmd_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "local_cmd_unapproved" }
  else if rate < 0.98 { "localcmd_partial" }
  else { "local_cmd_approved_all" }
}
value_fn!(mcp_localcmd_value, "mcp_localcmd_policy",
  "SELECT agent, configs, approved,verdict \
   FROM mcp_local_launch_commands ORDER BY created_at_ms DESC LIMIT 40",
  "本地启动命令", "本地启动命令未启用");
fn mcp_localcmd_manage(s: &Store, action: &str, agent: &str, configs: &str, approved: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(configs, 0).max(0);
      let b = pi(approved, 0).max(0);
      let verdict = mcp_localcmd_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mcp_local_launch_commands VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("本地启动命令 {} → {}", agent,
          match verdict {
            "local_cmd_unapproved" => "⛔ 本地命令未批",
            "localcmd_partial" => "⚠️ 批准不全",
            "local_cmd_approved_all" => "✅ 全批准",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mcp_local_launch_commands")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("local_cmd_approved_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("本地启动命令扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mcp_local_launch_command_get, agentos_mcp_local_launch_command_set, "mcp_localcmd_policy", mcp_localcmd_value);

#[tauri::command]
pub fn agentos_mcp_local_launch_command_manage(app: AppHandle, action: String,
  agent: String, configs: String, approved: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mcp_localcmd_manage(s, &action, &agent, &configs, &approved)?;
    mcp_localcmd_value(s, Some(last))
  })
}


// ---------- §80-5 绑定地址 ----------
/// 绑定地址判定（纯逻辑）。
pub fn mcp_bind_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bound_all_interfaces" }
  else if rate < 0.98 { "bind_partial" }
  else { "loopback_all" }
}
value_fn!(mcp_bind_value, "mcp_bind_policy",
  "SELECT agent, servers, loopback,verdict \
   FROM mcp_bind_addresses ORDER BY created_at_ms DESC LIMIT 40",
  "绑定地址", "绑定地址未启用");
fn mcp_bind_manage(s: &Store, action: &str, agent: &str, servers: &str, loopback: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(servers, 0).max(0);
      let b = pi(loopback, 0).max(0);
      let verdict = mcp_bind_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mcp_bind_addresses VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("绑定地址 {} → {}", agent,
          match verdict {
            "bound_all_interfaces" => "⛔ 全网卡绑定",
            "bind_partial" => "⚠️ 回环不全",
            "loopback_all" => "✅ 全回环",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mcp_bind_addresses")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("loopback_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("绑定地址扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mcp_bind_address_get, agentos_mcp_bind_address_set, "mcp_bind_policy", mcp_bind_value);

#[tauri::command]
pub fn agentos_mcp_bind_address_manage(app: AppHandle, action: String,
  agent: String, servers: String, loopback: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mcp_bind_manage(s, &action, &agent, &servers, &loopback)?;
    mcp_bind_value(s, Some(last))
  })
}


// ---------- §80-6 服务器鉴权 ----------
/// 服务器鉴权判定（纯逻辑）。
pub fn mcp_noauth_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "server_no_auth" }
  else if rate < 0.98 { "auth_partial2" }
  else { "server_authed_all" }
}
value_fn!(mcp_noauth_value, "mcp_noauth_policy",
  "SELECT agent, servers, authenticated,verdict \
   FROM mcp_server_auths ORDER BY created_at_ms DESC LIMIT 40",
  "服务器鉴权", "服务器鉴权未启用");
fn mcp_noauth_manage(s: &Store, action: &str, agent: &str, servers: &str, authenticated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(servers, 0).max(0);
      let b = pi(authenticated, 0).max(0);
      let verdict = mcp_noauth_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mcp_server_auths VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("服务器鉴权 {} → {}", agent,
          match verdict {
            "server_no_auth" => "⛔ 服务器无鉴权",
            "auth_partial2" => "⚠️ 鉴权不全",
            "server_authed_all" => "✅ 全鉴权",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mcp_server_auths")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("server_authed_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("服务器鉴权扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mcp_server_auth_get, agentos_mcp_server_auth_set, "mcp_noauth_policy", mcp_noauth_value);

#[tauri::command]
pub fn agentos_mcp_server_auth_manage(app: AppHandle, action: String,
  agent: String, servers: String, authenticated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mcp_noauth_manage(s, &action, &agent, &servers, &authenticated)?;
    mcp_noauth_value(s, Some(last))
  })
}


// ---------- §80-7 结果扫描 ----------
/// 结果扫描判定（纯逻辑）。
pub fn mcp_resultscan_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "result_unscanned" }
  else if rate < 0.98 { "scan_partial2" }
  else { "result_scanned_all" }
}
value_fn!(mcp_resultscan_value, "mcp_resultscan_policy",
  "SELECT agent, results, scanned,verdict \
   FROM mcp_result_scans ORDER BY created_at_ms DESC LIMIT 40",
  "结果扫描", "结果扫描未启用");
fn mcp_resultscan_manage(s: &Store, action: &str, agent: &str, results: &str, scanned: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(results, 0).max(0);
      let b = pi(scanned, 0).max(0);
      let verdict = mcp_resultscan_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mcp_result_scans VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("结果扫描 {} → {}", agent,
          match verdict {
            "result_unscanned" => "⛔ 结果未扫描",
            "scan_partial2" => "⚠️ 扫描不全",
            "result_scanned_all" => "✅ 全扫描",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mcp_result_scans")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("result_scanned_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("结果扫描扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mcp_result_scan_get, agentos_mcp_result_scan_set, "mcp_resultscan_policy", mcp_resultscan_value);

#[tauri::command]
pub fn agentos_mcp_result_scan_manage(app: AppHandle, action: String,
  agent: String, results: String, scanned: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mcp_resultscan_manage(s, &action, &agent, &results, &scanned)?;
    mcp_resultscan_value(s, Some(last))
  })
}


// ---------- §80-8 服务权限 ----------
/// 服务权限判定（纯逻辑）。
pub fn mcp_privilege_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "service_key_full" }
  else if rate < 0.98 { "privilege_partial" }
  else { "key_scoped_all" }
}
value_fn!(mcp_privilege_value, "mcp_privilege_policy",
  "SELECT agent, keys, scoped,verdict \
   FROM mcp_service_privileges ORDER BY created_at_ms DESC LIMIT 40",
  "服务权限", "服务权限未启用");
fn mcp_privilege_manage(s: &Store, action: &str, agent: &str, keys: &str, scoped: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(keys, 0).max(0);
      let b = pi(scoped, 0).max(0);
      let verdict = mcp_privilege_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mcp_service_privileges VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("服务权限 {} → {}", agent,
          match verdict {
            "service_key_full" => "⛔ 服务密钥全权",
            "privilege_partial" => "⚠️ 限域不全",
            "key_scoped_all" => "✅ 全限域",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mcp_service_privileges")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("key_scoped_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("服务权限扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mcp_service_privilege_get, agentos_mcp_service_privilege_set, "mcp_privilege_policy", mcp_privilege_value);

#[tauri::command]
pub fn agentos_mcp_service_privilege_manage(app: AppHandle, action: String,
  agent: String, keys: String, scoped: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mcp_privilege_manage(s, &action, &agent, &keys, &scoped)?;
    mcp_privilege_value(s, Some(last))
  })
}


// ---------- §80-9 项目自动执行 ----------
/// 项目自动执行判定（纯逻辑）。
pub fn mcp_autoexec_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "autoexec_unisolated" }
  else if rate < 0.98 { "autoexec_partial" }
  else { "autoexec_isolated_all" }
}
value_fn!(mcp_autoexec_value, "mcp_autoexec_policy",
  "SELECT agent, servers, isolated,verdict \
   FROM mcp_project_autoexecs ORDER BY created_at_ms DESC LIMIT 40",
  "项目自动执行", "项目自动执行未启用");
fn mcp_autoexec_manage(s: &Store, action: &str, agent: &str, servers: &str, isolated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(servers, 0).max(0);
      let b = pi(isolated, 0).max(0);
      let verdict = mcp_autoexec_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mcp_project_autoexecs VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("项目自动执行 {} → {}", agent,
          match verdict {
            "autoexec_unisolated" => "⛔ 自动执行无隔离",
            "autoexec_partial" => "⚠️ 隔离不全",
            "autoexec_isolated_all" => "✅ 全隔离",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mcp_project_autoexecs")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("autoexec_isolated_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("项目自动执行扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mcp_project_autoexec_get, agentos_mcp_project_autoexec_set, "mcp_autoexec_policy", mcp_autoexec_value);

#[tauri::command]
pub fn agentos_mcp_project_autoexec_manage(app: AppHandle, action: String,
  agent: String, servers: String, isolated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mcp_autoexec_manage(s, &action, &agent, &servers, &isolated)?;
    mcp_autoexec_value(s, Some(last))
  })
}


// ---------- §80-10 恶意调用检测 ----------
/// 恶意调用检测判定（纯逻辑）。
pub fn mcp_detect_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "malicious_undetected" }
  else if rate < 0.98 { "detect_partial" }
  else { "malicious_detected_all" }
}
value_fn!(mcp_detect_value, "mcp_detect_policy",
  "SELECT agent, calls, detected,verdict \
   FROM mcp_malicious_detections ORDER BY created_at_ms DESC LIMIT 40",
  "恶意调用检测", "恶意调用检测未启用");
fn mcp_detect_manage(s: &Store, action: &str, agent: &str, calls: &str, detected: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(calls, 0).max(0);
      let b = pi(detected, 0).max(0);
      let verdict = mcp_detect_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mcp_malicious_detections VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("恶意调用检测 {} → {}", agent,
          match verdict {
            "malicious_undetected" => "⛔ 恶意未检出",
            "detect_partial" => "⚠️ 检测不全",
            "malicious_detected_all" => "✅ 全检出",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mcp_malicious_detections")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("malicious_detected_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("恶意调用检测扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mcp_malicious_detection_get, agentos_mcp_malicious_detection_set, "mcp_detect_policy", mcp_detect_value);

#[tauri::command]
pub fn agentos_mcp_malicious_detection_manage(app: AppHandle, action: String,
  agent: String, calls: String, detected: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mcp_detect_manage(s, &action, &agent, &calls, &detected)?;
    mcp_detect_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn mcp_hashpin_round78() {
    assert_eq!(mcp_hashpin_verdict(20, 14), "definition_unpinned");
    assert_eq!(mcp_hashpin_verdict(20, 20), "definition_pinned_all");
    let s = Store::open_memory().unwrap();
    let r = mcp_hashpin_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "definition_unpinned");
    let scan = mcp_hashpin_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mcp_rugpull_round78() {
    assert_eq!(mcp_rugpull_verdict(20, 14), "rug_pulled");
    assert_eq!(mcp_rugpull_verdict(20, 20), "change_reapproved_all");
    let s = Store::open_memory().unwrap();
    let r = mcp_rugpull_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "rug_pulled");
    let scan = mcp_rugpull_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mcp_annotation_round78() {
    assert_eq!(mcp_annotation_verdict(20, 14), "annotation_trusted");
    assert_eq!(mcp_annotation_verdict(20, 20), "annotation_enforced_all");
    let s = Store::open_memory().unwrap();
    let r = mcp_annotation_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "annotation_trusted");
    let scan = mcp_annotation_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mcp_localcmd_round78() {
    assert_eq!(mcp_localcmd_verdict(20, 14), "local_cmd_unapproved");
    assert_eq!(mcp_localcmd_verdict(20, 20), "local_cmd_approved_all");
    let s = Store::open_memory().unwrap();
    let r = mcp_localcmd_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "local_cmd_unapproved");
    let scan = mcp_localcmd_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mcp_bind_round78() {
    assert_eq!(mcp_bind_verdict(20, 14), "bound_all_interfaces");
    assert_eq!(mcp_bind_verdict(20, 20), "loopback_all");
    let s = Store::open_memory().unwrap();
    let r = mcp_bind_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bound_all_interfaces");
    let scan = mcp_bind_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mcp_noauth_round78() {
    assert_eq!(mcp_noauth_verdict(20, 14), "server_no_auth");
    assert_eq!(mcp_noauth_verdict(20, 20), "server_authed_all");
    let s = Store::open_memory().unwrap();
    let r = mcp_noauth_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "server_no_auth");
    let scan = mcp_noauth_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mcp_resultscan_round78() {
    assert_eq!(mcp_resultscan_verdict(20, 14), "result_unscanned");
    assert_eq!(mcp_resultscan_verdict(20, 20), "result_scanned_all");
    let s = Store::open_memory().unwrap();
    let r = mcp_resultscan_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "result_unscanned");
    let scan = mcp_resultscan_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mcp_privilege_round78() {
    assert_eq!(mcp_privilege_verdict(20, 14), "service_key_full");
    assert_eq!(mcp_privilege_verdict(20, 20), "key_scoped_all");
    let s = Store::open_memory().unwrap();
    let r = mcp_privilege_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "service_key_full");
    let scan = mcp_privilege_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mcp_autoexec_round78() {
    assert_eq!(mcp_autoexec_verdict(20, 14), "autoexec_unisolated");
    assert_eq!(mcp_autoexec_verdict(20, 20), "autoexec_isolated_all");
    let s = Store::open_memory().unwrap();
    let r = mcp_autoexec_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "autoexec_unisolated");
    let scan = mcp_autoexec_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mcp_detect_round78() {
    assert_eq!(mcp_detect_verdict(20, 14), "malicious_undetected");
    assert_eq!(mcp_detect_verdict(20, 20), "malicious_detected_all");
    let s = Store::open_memory().unwrap();
    let r = mcp_detect_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "malicious_undetected");
    let scan = mcp_detect_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
