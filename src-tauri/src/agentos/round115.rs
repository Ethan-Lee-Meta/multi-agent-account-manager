//! 第115轮（2026-12-24，§117 十项）：一次性运行时、出口代理白名单、密钥不入沙箱、只读根文件系统、能力剥离、逐任务工具集、短命窄凭据、策略在模型外、爆炸半径封顶、快照回滚。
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


// ---------- §117-1 一次性运行时 ----------
/// 一次性运行时判定（纯逻辑）。
pub fn sb_disposable_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sb_disposable_value, "sb_disposable_policy",
  "SELECT agent, runs, disposed,verdict \
   FROM sb_disposable_runtimes ORDER BY created_at_ms DESC LIMIT 40",
  "一次性运行时", "一次性运行时未启用");
fn sb_disposable_manage(s: &Store, action: &str, agent: &str, runs: &str, disposed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(runs, 0).max(0);
      let b = pi(disposed, 0).max(0);
      let verdict = sb_disposable_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sb_disposable_runtimes VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("一次性运行时 {} → {}", agent,
          match verdict {
            "bad" => "环境复用残留投毒",
            "mid" => "销毁覆盖不全",
            "good" => "一次性完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sb_disposable_runtimes")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("一次性运行时扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sb_disposable_runtime_get, agentos_sb_disposable_runtime_set, "sb_disposable_policy", sb_disposable_value);

#[tauri::command]
pub fn agentos_sb_disposable_runtime_manage(app: AppHandle, action: String,
  agent: String, runs: String, disposed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sb_disposable_manage(s, &action, &agent, &runs, &disposed)?;
    sb_disposable_value(s, Some(last))
  })
}


// ---------- §117-2 出口代理白名单 ----------
/// 出口代理白名单判定（纯逻辑）。
pub fn sb_egressproxy_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sb_egressproxy_value, "sb_egressproxy_policy",
  "SELECT agent, routes, allowlisted,verdict \
   FROM sb_egress_proxy_allowlists ORDER BY created_at_ms DESC LIMIT 40",
  "出口代理白名单", "出口代理白名单未启用");
fn sb_egressproxy_manage(s: &Store, action: &str, agent: &str, routes: &str, allowlisted: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(routes, 0).max(0);
      let b = pi(allowlisted, 0).max(0);
      let verdict = sb_egressproxy_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sb_egress_proxy_allowlists VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("出口代理白名单 {} → {}", agent,
          match verdict {
            "bad" => "默认放行任意外连",
            "mid" => "白名单覆盖不全",
            "good" => "出口代理完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sb_egress_proxy_allowlists")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("出口代理白名单扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sb_egress_proxy_allowlist_get, agentos_sb_egress_proxy_allowlist_set, "sb_egressproxy_policy", sb_egressproxy_value);

#[tauri::command]
pub fn agentos_sb_egress_proxy_allowlist_manage(app: AppHandle, action: String,
  agent: String, routes: String, allowlisted: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sb_egressproxy_manage(s, &action, &agent, &routes, &allowlisted)?;
    sb_egressproxy_value(s, Some(last))
  })
}


// ---------- §117-3 密钥不入沙箱 ----------
/// 密钥不入沙箱判定（纯逻辑）。
pub fn sb_secretsout_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sb_secretsout_value, "sb_secretsout_policy",
  "SELECT agent, runs, isolated,verdict \
   FROM sb_secrets_outside_sandboxes ORDER BY created_at_ms DESC LIMIT 40",
  "密钥不入沙箱", "密钥不入沙箱未启用");
fn sb_secretsout_manage(s: &Store, action: &str, agent: &str, runs: &str, isolated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(runs, 0).max(0);
      let b = pi(isolated, 0).max(0);
      let verdict = sb_secretsout_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sb_secrets_outside_sandboxes VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("密钥不入沙箱 {} → {}", agent,
          match verdict {
            "bad" => "挂载家目录泄密钥",
            "mid" => "隔离覆盖不全",
            "good" => "密钥隔离完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sb_secrets_outside_sandboxes")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("密钥不入沙箱扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sb_secrets_outside_sandbox_get, agentos_sb_secrets_outside_sandbox_set, "sb_secretsout_policy", sb_secretsout_value);

#[tauri::command]
pub fn agentos_sb_secrets_outside_sandbox_manage(app: AppHandle, action: String,
  agent: String, runs: String, isolated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sb_secretsout_manage(s, &action, &agent, &runs, &isolated)?;
    sb_secretsout_value(s, Some(last))
  })
}


// ---------- §117-4 只读根文件系统 ----------
/// 只读根文件系统判定（纯逻辑）。
pub fn sb_readonlyroot_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sb_readonlyroot_value, "sb_readonlyroot_policy",
  "SELECT agent, sandboxes, readonly,verdict \
   FROM sb_readonly_root_fses ORDER BY created_at_ms DESC LIMIT 40",
  "只读根文件系统", "只读根文件系统未启用");
fn sb_readonlyroot_manage(s: &Store, action: &str, agent: &str, sandboxes: &str, readonly: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(sandboxes, 0).max(0);
      let b = pi(readonly, 0).max(0);
      let verdict = sb_readonlyroot_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sb_readonly_root_fses VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("只读根文件系统 {} → {}", agent,
          match verdict {
            "bad" => "可写根被篡改",
            "mid" => "只读覆盖不全",
            "good" => "只读根完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sb_readonly_root_fses")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("只读根文件系统扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sb_readonly_root_fs_get, agentos_sb_readonly_root_fs_set, "sb_readonlyroot_policy", sb_readonlyroot_value);

#[tauri::command]
pub fn agentos_sb_readonly_root_fs_manage(app: AppHandle, action: String,
  agent: String, sandboxes: String, readonly: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sb_readonlyroot_manage(s, &action, &agent, &sandboxes, &readonly)?;
    sb_readonlyroot_value(s, Some(last))
  })
}


// ---------- §117-5 能力剥离 ----------
/// 能力剥离判定（纯逻辑）。
pub fn sb_capdrop_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sb_capdrop_value, "sb_capdrop_policy",
  "SELECT agent, sandboxes, dropped,verdict \
   FROM sb_capability_drops ORDER BY created_at_ms DESC LIMIT 40",
  "能力剥离", "能力剥离未启用");
fn sb_capdrop_manage(s: &Store, action: &str, agent: &str, sandboxes: &str, dropped: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(sandboxes, 0).max(0);
      let b = pi(dropped, 0).max(0);
      let verdict = sb_capdrop_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sb_capability_drops VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("能力剥离 {} → {}", agent,
          match verdict {
            "bad" => "原始套接字等能力闲置",
            "mid" => "剥离覆盖不全",
            "good" => "能力剥离完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sb_capability_drops")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("能力剥离扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sb_capability_drop_get, agentos_sb_capability_drop_set, "sb_capdrop_policy", sb_capdrop_value);

#[tauri::command]
pub fn agentos_sb_capability_drop_manage(app: AppHandle, action: String,
  agent: String, sandboxes: String, dropped: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sb_capdrop_manage(s, &action, &agent, &sandboxes, &dropped)?;
    sb_capdrop_value(s, Some(last))
  })
}


// ---------- §117-6 逐任务工具集 ----------
/// 逐任务工具集判定（纯逻辑）。
pub fn sb_pertasktools_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sb_pertasktools_value, "sb_pertasktools_policy",
  "SELECT agent, tasks, scoped,verdict \
   FROM sb_per_task_tool_scopes ORDER BY created_at_ms DESC LIMIT 40",
  "逐任务工具集", "逐任务工具集未启用");
fn sb_pertasktools_manage(s: &Store, action: &str, agent: &str, tasks: &str, scoped: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tasks, 0).max(0);
      let b = pi(scoped, 0).max(0);
      let verdict = sb_pertasktools_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sb_per_task_tool_scopes VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("逐任务工具集 {} → {}", agent,
          match verdict {
            "bad" => "全工具并集常开",
            "mid" => "收窄覆盖不全",
            "good" => "工具收窄完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sb_per_task_tool_scopes")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("逐任务工具集扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sb_per_task_tool_scope_get, agentos_sb_per_task_tool_scope_set, "sb_pertasktools_policy", sb_pertasktools_value);

#[tauri::command]
pub fn agentos_sb_per_task_tool_scope_manage(app: AppHandle, action: String,
  agent: String, tasks: String, scoped: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sb_pertasktools_manage(s, &action, &agent, &tasks, &scoped)?;
    sb_pertasktools_value(s, Some(last))
  })
}


// ---------- §117-7 短命窄凭据 ----------
/// 短命窄凭据判定（纯逻辑）。
pub fn sb_shortcred_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sb_shortcred_value, "sb_shortcred_policy",
  "SELECT agent, credentials, issued,verdict \
   FROM sb_short_lived_credentials ORDER BY created_at_ms DESC LIMIT 40",
  "短命窄凭据", "短命窄凭据未启用");
fn sb_shortcred_manage(s: &Store, action: &str, agent: &str, credentials: &str, issued: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(credentials, 0).max(0);
      let b = pi(issued, 0).max(0);
      let verdict = sb_shortcred_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sb_short_lived_credentials VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("短命窄凭据 {} → {}", agent,
          match verdict {
            "bad" => "长命宽权凭据泄漏",
            "mid" => "签发覆盖不全",
            "good" => "短命凭据完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sb_short_lived_credentials")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("短命窄凭据扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sb_short_lived_credentials_get, agentos_sb_short_lived_credentials_set, "sb_shortcred_policy", sb_shortcred_value);

#[tauri::command]
pub fn agentos_sb_short_lived_credentials_manage(app: AppHandle, action: String,
  agent: String, credentials: String, issued: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sb_shortcred_manage(s, &action, &agent, &credentials, &issued)?;
    sb_shortcred_value(s, Some(last))
  })
}


// ---------- §117-8 策略在模型外 ----------
/// 策略在模型外判定（纯逻辑）。
pub fn sb_policyoutside_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sb_policyoutside_value, "sb_policyoutside_policy",
  "SELECT agent, policies, externalized,verdict \
   FROM sb_policy_outside_models ORDER BY created_at_ms DESC LIMIT 40",
  "策略在模型外", "策略在模型外未启用");
fn sb_policyoutside_manage(s: &Store, action: &str, agent: &str, policies: &str, externalized: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(policies, 0).max(0);
      let b = pi(externalized, 0).max(0);
      let verdict = sb_policyoutside_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sb_policy_outside_models VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("策略在模型外 {} → {}", agent,
          match verdict {
            "bad" => "数据改写策略",
            "mid" => "外置覆盖不全",
            "good" => "策略外置完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sb_policy_outside_models")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("策略在模型外扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sb_policy_outside_model_get, agentos_sb_policy_outside_model_set, "sb_policyoutside_policy", sb_policyoutside_value);

#[tauri::command]
pub fn agentos_sb_policy_outside_model_manage(app: AppHandle, action: String,
  agent: String, policies: String, externalized: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sb_policyoutside_manage(s, &action, &agent, &policies, &externalized)?;
    sb_policyoutside_value(s, Some(last))
  })
}


// ---------- §117-9 爆炸半径封顶 ----------
/// 爆炸半径封顶判定（纯逻辑）。
pub fn sb_blastbound_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sb_blastbound_value, "sb_blastbound_policy",
  "SELECT agent, scenarios, bounded,verdict \
   FROM sb_blast_radius_bounds ORDER BY created_at_ms DESC LIMIT 40",
  "爆炸半径封顶", "爆炸半径封顶未启用");
fn sb_blastbound_manage(s: &Store, action: &str, agent: &str, scenarios: &str, bounded: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(scenarios, 0).max(0);
      let b = pi(bounded, 0).max(0);
      let verdict = sb_blastbound_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sb_blast_radius_bounds VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("爆炸半径封顶 {} → {}", agent,
          match verdict {
            "bad" => "假设劫持无边界",
            "mid" => "封顶覆盖不全",
            "good" => "半径封顶完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sb_blast_radius_bounds")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("爆炸半径封顶扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sb_blast_radius_bound_get, agentos_sb_blast_radius_bound_set, "sb_blastbound_policy", sb_blastbound_value);

#[tauri::command]
pub fn agentos_sb_blast_radius_bound_manage(app: AppHandle, action: String,
  agent: String, scenarios: String, bounded: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sb_blastbound_manage(s, &action, &agent, &scenarios, &bounded)?;
    sb_blastbound_value(s, Some(last))
  })
}


// ---------- §117-10 快照回滚 ----------
/// 快照回滚判定（纯逻辑）。
pub fn sb_snapshotrollback_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(sb_snapshotrollback_value, "sb_snapshotrollback_policy",
  "SELECT agent, runs, snapshotted,verdict \
   FROM sb_snapshot_rollbacks ORDER BY created_at_ms DESC LIMIT 40",
  "快照回滚", "快照回滚未启用");
fn sb_snapshotrollback_manage(s: &Store, action: &str, agent: &str, runs: &str, snapshotted: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(runs, 0).max(0);
      let b = pi(snapshotted, 0).max(0);
      let verdict = sb_snapshotrollback_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sb_snapshot_rollbacks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("快照回滚 {} → {}", agent,
          match verdict {
            "bad" => "误操作无回滚点",
            "mid" => "快照覆盖不全",
            "good" => "快照回滚完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sb_snapshot_rollbacks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("快照回滚扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sb_snapshot_rollback_get, agentos_sb_snapshot_rollback_set, "sb_snapshotrollback_policy", sb_snapshotrollback_value);

#[tauri::command]
pub fn agentos_sb_snapshot_rollback_manage(app: AppHandle, action: String,
  agent: String, runs: String, snapshotted: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sb_snapshotrollback_manage(s, &action, &agent, &runs, &snapshotted)?;
    sb_snapshotrollback_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn sb_disposable_round115() {
    assert_eq!(sb_disposable_verdict(20, 14), "bad");
    assert_eq!(sb_disposable_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sb_disposable_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sb_disposable_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sb_egressproxy_round115() {
    assert_eq!(sb_egressproxy_verdict(20, 14), "bad");
    assert_eq!(sb_egressproxy_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sb_egressproxy_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sb_egressproxy_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sb_secretsout_round115() {
    assert_eq!(sb_secretsout_verdict(20, 14), "bad");
    assert_eq!(sb_secretsout_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sb_secretsout_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sb_secretsout_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sb_readonlyroot_round115() {
    assert_eq!(sb_readonlyroot_verdict(20, 14), "bad");
    assert_eq!(sb_readonlyroot_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sb_readonlyroot_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sb_readonlyroot_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sb_capdrop_round115() {
    assert_eq!(sb_capdrop_verdict(20, 14), "bad");
    assert_eq!(sb_capdrop_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sb_capdrop_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sb_capdrop_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sb_pertasktools_round115() {
    assert_eq!(sb_pertasktools_verdict(20, 14), "bad");
    assert_eq!(sb_pertasktools_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sb_pertasktools_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sb_pertasktools_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sb_shortcred_round115() {
    assert_eq!(sb_shortcred_verdict(20, 14), "bad");
    assert_eq!(sb_shortcred_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sb_shortcred_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sb_shortcred_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sb_policyoutside_round115() {
    assert_eq!(sb_policyoutside_verdict(20, 14), "bad");
    assert_eq!(sb_policyoutside_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sb_policyoutside_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sb_policyoutside_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sb_blastbound_round115() {
    assert_eq!(sb_blastbound_verdict(20, 14), "bad");
    assert_eq!(sb_blastbound_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sb_blastbound_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sb_blastbound_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sb_snapshotrollback_round115() {
    assert_eq!(sb_snapshotrollback_verdict(20, 14), "bad");
    assert_eq!(sb_snapshotrollback_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = sb_snapshotrollback_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = sb_snapshotrollback_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
