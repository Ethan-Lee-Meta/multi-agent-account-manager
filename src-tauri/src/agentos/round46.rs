//! 第四十六轮（2026-12-24，§48 十项）：遗留文件即代码、参数级白名单、符号链接越界、出站域名白名单、DNS重绑定防护、参数绑定审批、短命凭据经纪、只读根文件系统、工具结果消毒、致命三要素拆解。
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


// ---------- §48-1 遗留文件即代码 ----------
/// 遗留文件即代码判定（纯逻辑）。
pub fn leftovercode_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "leftover_unreviewed" }
  else if rate < 0.98 { "review_partial" }
  else { "leftover_reviewed" }
}
value_fn!(leftovercode_value, "leftovercode_policy",
  "SELECT agent, leftover_files, reviewed,verdict \
   FROM leftover_file_codes ORDER BY created_at_ms DESC LIMIT 40",
  "遗留文件即代码", "遗留文件即代码未启用");
fn leftovercode_manage(s: &Store, action: &str, agent: &str, leftover_files: &str, reviewed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(leftover_files, 0).max(0);
      let b = pi(reviewed, 0).max(0);
      let verdict = leftovercode_verdict(a, b);
      s.conn.execute(
        "INSERT INTO leftover_file_codes VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("遗留文件即代码 {} → {}", agent,
          match verdict {
            "leftover_unreviewed" => "⛔ 遗留未审查",
            "review_partial" => "⚠️ 审查不全",
            "leftover_reviewed" => "✅ 遗留已审查",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM leftover_file_codes")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("leftover_reviewed")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("遗留文件即代码扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_leftover_file_code_get, agentos_leftover_file_code_set, "leftovercode_policy", leftovercode_value);

#[tauri::command]
pub fn agentos_leftover_file_code_manage(app: AppHandle, action: String,
  agent: String, leftover_files: String, reviewed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = leftovercode_manage(s, &action, &agent, &leftover_files, &reviewed)?;
    leftovercode_value(s, Some(last))
  })
}

// ---------- §48-2 参数级白名单 ----------
/// 参数级白名单判定（纯逻辑）。
pub fn argallowlist_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "name_only_allowlist" }
  else if rate < 0.98 { "arg_check_partial" }
  else { "args_checked" }
}
value_fn!(argallowlist_value, "argallowlist_policy",
  "SELECT service, commands, arg_checked,verdict \
   FROM argument_allowlists ORDER BY created_at_ms DESC LIMIT 40",
  "参数级白名单", "参数级白名单未启用");
fn argallowlist_manage(s: &Store, action: &str, service: &str, commands: &str, arg_checked: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if service.trim().is_empty() {
        return Err("服务不能为空".into());
      }
      let a = pi(commands, 0).max(0);
      let b = pi(arg_checked, 0).max(0);
      let verdict = argallowlist_verdict(a, b);
      s.conn.execute(
        "INSERT INTO argument_allowlists VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), service, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("参数级白名单 {} → {}", service,
          match verdict {
            "name_only_allowlist" => "⛔ 仅命令名放行",
            "arg_check_partial" => "⚠️ 参数校验不全",
            "args_checked" => "✅ 参数已校验",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM argument_allowlists")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("args_checked")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("参数级白名单扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_argument_allowlist_get, agentos_argument_allowlist_set, "argallowlist_policy", argallowlist_value);

#[tauri::command]
pub fn agentos_argument_allowlist_manage(app: AppHandle, action: String,
  service: String, commands: String, arg_checked: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = argallowlist_manage(s, &action, &service, &commands, &arg_checked)?;
    argallowlist_value(s, Some(last))
  })
}

// ---------- §48-3 符号链接越界 ----------
/// 符号链接越界判定（纯逻辑）。
pub fn symlinkescape_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "symlink_escape_open" }
  else if rate < 0.99 { "jail_partial" }
  else { "writes_jailed" }
}
value_fn!(symlinkescape_value, "symlinkescape_policy",
  "SELECT agent, writes, jailed,verdict \
   FROM symlink_escapes ORDER BY created_at_ms DESC LIMIT 40",
  "符号链接越界", "符号链接越界未启用");
fn symlinkescape_manage(s: &Store, action: &str, agent: &str, writes: &str, jailed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(writes, 0).max(0);
      let b = pi(jailed, 0).max(0);
      let verdict = symlinkescape_verdict(a, b);
      s.conn.execute(
        "INSERT INTO symlink_escapes VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("符号链接越界 {} → {}", agent,
          match verdict {
            "symlink_escape_open" => "⛔ 符号链接可逃逸",
            "jail_partial" => "⚠️ jail不全",
            "writes_jailed" => "✅ 写入已 jail",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM symlink_escapes")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("writes_jailed")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("符号链接越界扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_symlink_escape_get, agentos_symlink_escape_set, "symlinkescape_policy", symlinkescape_value);

#[tauri::command]
pub fn agentos_symlink_escape_manage(app: AppHandle, action: String,
  agent: String, writes: String, jailed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = symlinkescape_manage(s, &action, &agent, &writes, &jailed)?;
    symlinkescape_value(s, Some(last))
  })
}

// ---------- §48-4 出站域名白名单 ----------
/// 出站域名白名单判定（纯逻辑）。
pub fn egressallow_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "egress_open" }
  else if rate < 0.98 { "egress_partial" }
  else { "egress_gated_all" }
}
value_fn!(egressallow_value, "egressallow_policy",
  "SELECT service, agents, egress_gated,verdict \
   FROM egress_allowlists ORDER BY created_at_ms DESC LIMIT 40",
  "出站域名白名单", "出站域名白名单未启用");
fn egressallow_manage(s: &Store, action: &str, service: &str, agents: &str, egress_gated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if service.trim().is_empty() {
        return Err("服务不能为空".into());
      }
      let a = pi(agents, 0).max(0);
      let b = pi(egress_gated, 0).max(0);
      let verdict = egressallow_verdict(a, b);
      s.conn.execute(
        "INSERT INTO egress_allowlists VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), service, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("出站域名白名单 {} → {}", service,
          match verdict {
            "egress_open" => "⛔ 出口敞开",
            "egress_partial" => "⚠️ 出口部分受控",
            "egress_gated_all" => "✅ 出口全受控",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM egress_allowlists")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("egress_gated_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("出站域名白名单扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_egress_allowlist_get, agentos_egress_allowlist_set, "egressallow_policy", egressallow_value);

#[tauri::command]
pub fn agentos_egress_allowlist_manage(app: AppHandle, action: String,
  service: String, agents: String, egress_gated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = egressallow_manage(s, &action, &service, &agents, &egress_gated)?;
    egressallow_value(s, Some(last))
  })
}

// ---------- §48-5 DNS重绑定防护 ----------
/// DNS重绑定防护判定（纯逻辑）。
pub fn dnsrebind_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "rebinding_open" }
  else if rate < 0.99 { "guard_partial" }
  else { "rebinding_guarded" }
}
value_fn!(dnsrebind_value, "dnsrebind_policy",
  "SELECT service, fetchers, guarded,verdict \
   FROM dns_rebinding_guards ORDER BY created_at_ms DESC LIMIT 40",
  "DNS重绑定防护", "DNS重绑定防护未启用");
fn dnsrebind_manage(s: &Store, action: &str, service: &str, fetchers: &str, guarded: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if service.trim().is_empty() {
        return Err("服务不能为空".into());
      }
      let a = pi(fetchers, 0).max(0);
      let b = pi(guarded, 0).max(0);
      let verdict = dnsrebind_verdict(a, b);
      s.conn.execute(
        "INSERT INTO dns_rebinding_guards VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), service, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("DNS重绑定防护 {} → {}", service,
          match verdict {
            "rebinding_open" => "⛔ 重绑定敞开",
            "guard_partial" => "⚠️ 防护不全",
            "rebinding_guarded" => "✅ 重绑定已防",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM dns_rebinding_guards")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("rebinding_guarded")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("DNS重绑定防护扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_dns_rebinding_guard_get, agentos_dns_rebinding_guard_set, "dnsrebind_policy", dnsrebind_value);

#[tauri::command]
pub fn agentos_dns_rebinding_guard_manage(app: AppHandle, action: String,
  service: String, fetchers: String, guarded: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = dnsrebind_manage(s, &action, &service, &fetchers, &guarded)?;
    dnsrebind_value(s, Some(last))
  })
}

// ---------- §48-6 参数绑定审批 ----------
/// 参数绑定审批判定（纯逻辑）。
pub fn parambound_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "approval_unbound" }
  else if rate < 0.98 { "binding_partial" }
  else { "approvals_bound" }
}
value_fn!(parambound_value, "parambound_policy",
  "SELECT workflow, approvals, param_bound,verdict \
   FROM param_bound_approvals ORDER BY created_at_ms DESC LIMIT 40",
  "参数绑定审批", "参数绑定审批未启用");
fn parambound_manage(s: &Store, action: &str, workflow: &str, approvals: &str, param_bound: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if workflow.trim().is_empty() {
        return Err("工作流不能为空".into());
      }
      let a = pi(approvals, 0).max(0);
      let b = pi(param_bound, 0).max(0);
      let verdict = parambound_verdict(a, b);
      s.conn.execute(
        "INSERT INTO param_bound_approvals VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), workflow, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("参数绑定审批 {} → {}", workflow,
          match verdict {
            "approval_unbound" => "⛔ 审批未绑定",
            "binding_partial" => "⚠️ 绑定不全",
            "approvals_bound" => "✅ 审批已绑定",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM param_bound_approvals")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("approvals_bound")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("参数绑定审批扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_param_bound_approval_get, agentos_param_bound_approval_set, "parambound_policy", parambound_value);

#[tauri::command]
pub fn agentos_param_bound_approval_manage(app: AppHandle, action: String,
  workflow: String, approvals: String, param_bound: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = parambound_manage(s, &action, &workflow, &approvals, &param_bound)?;
    parambound_value(s, Some(last))
  })
}

// ---------- §48-7 短命凭据经纪 ----------
/// 短命凭据经纪判定（纯逻辑）。
pub fn credbroker_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "secrets_long_lived" }
  else if rate < 0.98 { "brokering_partial" }
  else { "secrets_brokered" }
}
value_fn!(credbroker_value, "credbroker_policy",
  "SELECT service, secrets, brokered,verdict \
   FROM credential_brokers ORDER BY created_at_ms DESC LIMIT 40",
  "短命凭据经纪", "短命凭据经纪未启用");
fn credbroker_manage(s: &Store, action: &str, service: &str, secrets: &str, brokered: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if service.trim().is_empty() {
        return Err("服务不能为空".into());
      }
      let a = pi(secrets, 0).max(0);
      let b = pi(brokered, 0).max(0);
      let verdict = credbroker_verdict(a, b);
      s.conn.execute(
        "INSERT INTO credential_brokers VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), service, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("短命凭据经纪 {} → {}", service,
          match verdict {
            "secrets_long_lived" => "⛔ 长命密钥直用",
            "brokering_partial" => "⚠️ 经纪不全",
            "secrets_brokered" => "✅ 凭据经纪",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM credential_brokers")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("secrets_brokered")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("短命凭据经纪扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_credential_broker_get, agentos_credential_broker_set, "credbroker_policy", credbroker_value);

#[tauri::command]
pub fn agentos_credential_broker_manage(app: AppHandle, action: String,
  service: String, secrets: String, brokered: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = credbroker_manage(s, &action, &service, &secrets, &brokered)?;
    credbroker_value(s, Some(last))
  })
}

// ---------- §48-8 只读根文件系统 ----------
/// 只读根文件系统判定（纯逻辑）。
pub fn readonlyroot_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "rootfs_writable" }
  else if rate < 0.98 { "readonly_partial" }
  else { "rootfs_readonly" }
}
value_fn!(readonlyroot_value, "readonlyroot_policy",
  "SELECT service, sandboxes, readonly,verdict \
   FROM readonly_rootfses ORDER BY created_at_ms DESC LIMIT 40",
  "只读根文件系统", "只读根文件系统未启用");
fn readonlyroot_manage(s: &Store, action: &str, service: &str, sandboxes: &str, readonly: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if service.trim().is_empty() {
        return Err("服务不能为空".into());
      }
      let a = pi(sandboxes, 0).max(0);
      let b = pi(readonly, 0).max(0);
      let verdict = readonlyroot_verdict(a, b);
      s.conn.execute(
        "INSERT INTO readonly_rootfses VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), service, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("只读根文件系统 {} → {}", service,
          match verdict {
            "rootfs_writable" => "⛔ 根可写",
            "readonly_partial" => "⚠️ 只读不全",
            "rootfs_readonly" => "✅ 根只读",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM readonly_rootfses")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("rootfs_readonly")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("只读根文件系统扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_readonly_rootfs_get, agentos_readonly_rootfs_set, "readonlyroot_policy", readonlyroot_value);

#[tauri::command]
pub fn agentos_readonly_rootfs_manage(app: AppHandle, action: String,
  service: String, sandboxes: String, readonly: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = readonlyroot_manage(s, &action, &service, &sandboxes, &readonly)?;
    readonlyroot_value(s, Some(last))
  })
}

// ---------- §48-9 工具结果消毒 ----------
/// 工具结果消毒判定（纯逻辑）。
pub fn resultdisinfect_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "results_raw" }
  else if rate < 0.98 { "disinfect_partial" }
  else { "results_disinfected" }
}
value_fn!(resultdisinfect_value, "resultdisinfect_policy",
  "SELECT agent, results, disinfected,verdict \
   FROM tool_result_disinfects ORDER BY created_at_ms DESC LIMIT 40",
  "工具结果消毒", "工具结果消毒未启用");
fn resultdisinfect_manage(s: &Store, action: &str, agent: &str, results: &str, disinfected: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(results, 0).max(0);
      let b = pi(disinfected, 0).max(0);
      let verdict = resultdisinfect_verdict(a, b);
      s.conn.execute(
        "INSERT INTO tool_result_disinfects VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("工具结果消毒 {} → {}", agent,
          match verdict {
            "results_raw" => "⛔ 结果裸入",
            "disinfect_partial" => "⚠️ 消毒不全",
            "results_disinfected" => "✅ 结果已消毒",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM tool_result_disinfects")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("results_disinfected")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("工具结果消毒扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_tool_result_disinfect_get, agentos_tool_result_disinfect_set, "resultdisinfect_policy", resultdisinfect_value);

#[tauri::command]
pub fn agentos_tool_result_disinfect_manage(app: AppHandle, action: String,
  agent: String, results: String, disinfected: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = resultdisinfect_manage(s, &action, &agent, &results, &disinfected)?;
    resultdisinfect_value(s, Some(last))
  })
}

// ---------- §48-10 致命三要素拆解 ----------
/// 致命三要素拆解判定（纯逻辑）。
pub fn trifectabreak_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "trifecta_intact" }
  else if rate < 0.99 { "trifecta_partial" }
  else { "trifecta_broken" }
}
value_fn!(trifectabreak_value, "trifectabreak_policy",
  "SELECT agent, workflows, broken,verdict \
   FROM lethal_trifecta_breaks ORDER BY created_at_ms DESC LIMIT 40",
  "致命三要素拆解", "致命三要素拆解未启用");
fn trifectabreak_manage(s: &Store, action: &str, agent: &str, workflows: &str, broken: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(workflows, 0).max(0);
      let b = pi(broken, 0).max(0);
      let verdict = trifectabreak_verdict(a, b);
      s.conn.execute(
        "INSERT INTO lethal_trifecta_breaks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("致命三要素拆解 {} → {}", agent,
          match verdict {
            "trifecta_intact" => "⛔ 三要素齐全",
            "trifecta_partial" => "⚠️ 拆解不全",
            "trifecta_broken" => "✅ 三要素已拆",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM lethal_trifecta_breaks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("trifecta_broken")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("致命三要素拆解扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_lethal_trifecta_break_get, agentos_lethal_trifecta_break_set, "trifectabreak_policy", trifectabreak_value);

#[tauri::command]
pub fn agentos_lethal_trifecta_break_manage(app: AppHandle, action: String,
  agent: String, workflows: String, broken: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = trifectabreak_manage(s, &action, &agent, &workflows, &broken)?;
    trifectabreak_value(s, Some(last))
  })
}

#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn leftovercode_round46() {
    assert_eq!(leftovercode_verdict(20, 10), "leftover_unreviewed");
    assert_eq!(leftovercode_verdict(20, 20), "leftover_reviewed");
    let s = Store::open_memory().unwrap();
    let r = leftovercode_manage(&s, "audit", "x", "20", "10").unwrap();
    assert_eq!(r["verdict"], "leftover_unreviewed");
    let scan = leftovercode_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn argallowlist_round46() {
    assert_eq!(argallowlist_verdict(20, 11), "name_only_allowlist");
    assert_eq!(argallowlist_verdict(20, 20), "args_checked");
    let s = Store::open_memory().unwrap();
    let r = argallowlist_manage(&s, "audit", "x", "20", "11").unwrap();
    assert_eq!(r["verdict"], "name_only_allowlist");
    let scan = argallowlist_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn symlinkescape_round46() {
    assert_eq!(symlinkescape_verdict(20, 12), "symlink_escape_open");
    assert_eq!(symlinkescape_verdict(20, 20), "writes_jailed");
    let s = Store::open_memory().unwrap();
    let r = symlinkescape_manage(&s, "audit", "x", "20", "12").unwrap();
    assert_eq!(r["verdict"], "symlink_escape_open");
    let scan = symlinkescape_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn egressallow_round46() {
    assert_eq!(egressallow_verdict(20, 10), "egress_open");
    assert_eq!(egressallow_verdict(20, 20), "egress_gated_all");
    let s = Store::open_memory().unwrap();
    let r = egressallow_manage(&s, "audit", "x", "20", "10").unwrap();
    assert_eq!(r["verdict"], "egress_open");
    let scan = egressallow_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn dnsrebind_round46() {
    assert_eq!(dnsrebind_verdict(20, 12), "rebinding_open");
    assert_eq!(dnsrebind_verdict(20, 20), "rebinding_guarded");
    let s = Store::open_memory().unwrap();
    let r = dnsrebind_manage(&s, "audit", "x", "20", "12").unwrap();
    assert_eq!(r["verdict"], "rebinding_open");
    let scan = dnsrebind_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn parambound_round46() {
    assert_eq!(parambound_verdict(20, 11), "approval_unbound");
    assert_eq!(parambound_verdict(20, 20), "approvals_bound");
    let s = Store::open_memory().unwrap();
    let r = parambound_manage(&s, "audit", "x", "20", "11").unwrap();
    assert_eq!(r["verdict"], "approval_unbound");
    let scan = parambound_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn credbroker_round46() {
    assert_eq!(credbroker_verdict(20, 10), "secrets_long_lived");
    assert_eq!(credbroker_verdict(20, 20), "secrets_brokered");
    let s = Store::open_memory().unwrap();
    let r = credbroker_manage(&s, "audit", "x", "20", "10").unwrap();
    assert_eq!(r["verdict"], "secrets_long_lived");
    let scan = credbroker_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn readonlyroot_round46() {
    assert_eq!(readonlyroot_verdict(20, 11), "rootfs_writable");
    assert_eq!(readonlyroot_verdict(20, 20), "rootfs_readonly");
    let s = Store::open_memory().unwrap();
    let r = readonlyroot_manage(&s, "audit", "x", "20", "11").unwrap();
    assert_eq!(r["verdict"], "rootfs_writable");
    let scan = readonlyroot_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn resultdisinfect_round46() {
    assert_eq!(resultdisinfect_verdict(30, 15), "results_raw");
    assert_eq!(resultdisinfect_verdict(30, 30), "results_disinfected");
    let s = Store::open_memory().unwrap();
    let r = resultdisinfect_manage(&s, "audit", "x", "30", "15").unwrap();
    assert_eq!(r["verdict"], "results_raw");
    let scan = resultdisinfect_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn trifectabreak_round46() {
    assert_eq!(trifectabreak_verdict(20, 12), "trifecta_intact");
    assert_eq!(trifectabreak_verdict(20, 20), "trifecta_broken");
    let s = Store::open_memory().unwrap();
    let r = trifectabreak_manage(&s, "audit", "x", "20", "12").unwrap();
    assert_eq!(r["verdict"], "trifecta_intact");
    let scan = trifectabreak_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
