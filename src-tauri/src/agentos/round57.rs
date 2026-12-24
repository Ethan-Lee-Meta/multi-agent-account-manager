//! 第57轮（2026-12-24，§59 十项）：工作负载身份、双重身份携带、令牌交换收窄、令牌受众绑定、共享服务账号、禁止冒充用户、逐调用鉴权、能力发现校验、身份秒级吊销、委托链记录。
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


// ---------- §59-1 工作负载身份 ----------
/// 工作负载身份判定（纯逻辑）。
pub fn workloadid_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "shared_identity" }
  else if rate < 0.98 { "identity_partial" }
  else { "own_identity_all" }
}
value_fn!(workloadid_value, "workloadid_policy",
  "SELECT agent, agents, own_identity,verdict \
   FROM workload_identity_issues ORDER BY created_at_ms DESC LIMIT 40",
  "工作负载身份", "工作负载身份未启用");
fn workloadid_manage(s: &Store, action: &str, agent: &str, agents: &str, own_identity: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(agents, 0).max(0);
      let b = pi(own_identity, 0).max(0);
      let verdict = workloadid_verdict(a, b);
      s.conn.execute(
        "INSERT INTO workload_identity_issues VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("工作负载身份 {} → {}", agent,
          match verdict {
            "shared_identity" => "⛔ 共享身份",
            "identity_partial" => "⚠️ 身份不全",
            "own_identity_all" => "✅ 独立身份",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM workload_identity_issues")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("own_identity_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("工作负载身份扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_workload_identity_issue_get, agentos_workload_identity_issue_set, "workloadid_policy", workloadid_value);

#[tauri::command]
pub fn agentos_workload_identity_issue_manage(app: AppHandle, action: String,
  agent: String, agents: String, own_identity: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = workloadid_manage(s, &action, &agent, &agents, &own_identity)?;
    workloadid_value(s, Some(last))
  })
}


// ---------- §59-2 双重身份携带 ----------
/// 双重身份携带判定（纯逻辑）。
pub fn dualidentity_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "single_identity_only" }
  else if rate < 0.98 { "dual_partial" }
  else { "dual_carried_all" }
}
value_fn!(dualidentity_value, "dualidentity_policy",
  "SELECT agent, calls, dual_carried,verdict \
   FROM dual_identity_carries ORDER BY created_at_ms DESC LIMIT 40",
  "双重身份携带", "双重身份携带未启用");
fn dualidentity_manage(s: &Store, action: &str, agent: &str, calls: &str, dual_carried: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(calls, 0).max(0);
      let b = pi(dual_carried, 0).max(0);
      let verdict = dualidentity_verdict(a, b);
      s.conn.execute(
        "INSERT INTO dual_identity_carries VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("双重身份携带 {} → {}", agent,
          match verdict {
            "single_identity_only" => "⛔ 仅单身份",
            "dual_partial" => "⚠️ 双重不全",
            "dual_carried_all" => "✅ 双重身份",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM dual_identity_carries")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("dual_carried_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("双重身份携带扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_dual_identity_carry_get, agentos_dual_identity_carry_set, "dualidentity_policy", dualidentity_value);

#[tauri::command]
pub fn agentos_dual_identity_carry_manage(app: AppHandle, action: String,
  agent: String, calls: String, dual_carried: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = dualidentity_manage(s, &action, &agent, &calls, &dual_carried)?;
    dualidentity_value(s, Some(last))
  })
}


// ---------- §59-3 令牌交换收窄 ----------
/// 令牌交换收窄判定（纯逻辑）。
pub fn tokenexchange_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "token_not_narrowed" }
  else if rate < 0.98 { "exchange_partial" }
  else { "token_narrowed_all" }
}
value_fn!(tokenexchange_value, "tokenexchange_policy",
  "SELECT agent, tokens, narrowed,verdict \
   FROM token_exchange_narrows ORDER BY created_at_ms DESC LIMIT 40",
  "令牌交换收窄", "令牌交换收窄未启用");
fn tokenexchange_manage(s: &Store, action: &str, agent: &str, tokens: &str, narrowed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tokens, 0).max(0);
      let b = pi(narrowed, 0).max(0);
      let verdict = tokenexchange_verdict(a, b);
      s.conn.execute(
        "INSERT INTO token_exchange_narrows VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("令牌交换收窄 {} → {}", agent,
          match verdict {
            "token_not_narrowed" => "⛔ 令牌未收窄",
            "exchange_partial" => "⚠️ 收窄不全",
            "token_narrowed_all" => "✅ 令牌已收窄",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM token_exchange_narrows")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("token_narrowed_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("令牌交换收窄扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_token_exchange_narrow_get, agentos_token_exchange_narrow_set, "tokenexchange_policy", tokenexchange_value);

#[tauri::command]
pub fn agentos_token_exchange_narrow_manage(app: AppHandle, action: String,
  agent: String, tokens: String, narrowed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = tokenexchange_manage(s, &action, &agent, &tokens, &narrowed)?;
    tokenexchange_value(s, Some(last))
  })
}


// ---------- §59-4 令牌受众绑定 ----------
/// 令牌受众绑定判定（纯逻辑）。
pub fn audiencebind_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "token_any_audience" }
  else if rate < 0.98 { "audience_partial" }
  else { "audience_bound_all" }
}
value_fn!(audiencebind_value, "audiencebind_policy",
  "SELECT agent, tokens, audience_bound,verdict \
   FROM token_audience_bindings ORDER BY created_at_ms DESC LIMIT 40",
  "令牌受众绑定", "令牌受众绑定未启用");
fn audiencebind_manage(s: &Store, action: &str, agent: &str, tokens: &str, audience_bound: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tokens, 0).max(0);
      let b = pi(audience_bound, 0).max(0);
      let verdict = audiencebind_verdict(a, b);
      s.conn.execute(
        "INSERT INTO token_audience_bindings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("令牌受众绑定 {} → {}", agent,
          match verdict {
            "token_any_audience" => "⛔ 令牌通用",
            "audience_partial" => "⚠️ 绑定不全",
            "audience_bound_all" => "✅ 受众绑定",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM token_audience_bindings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("audience_bound_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("令牌受众绑定扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_token_audience_binding_get, agentos_token_audience_binding_set, "audiencebind_policy", audiencebind_value);

#[tauri::command]
pub fn agentos_token_audience_binding_manage(app: AppHandle, action: String,
  agent: String, tokens: String, audience_bound: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = audiencebind_manage(s, &action, &agent, &tokens, &audience_bound)?;
    audiencebind_value(s, Some(last))
  })
}


// ---------- §59-5 共享服务账号 ----------
/// 共享服务账号判定（纯逻辑）。
pub fn sharedsvcacct_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "shared_account_used" }
  else if rate < 0.98 { "sharing_partial" }
  else { "not_shared_all" }
}
value_fn!(sharedsvcacct_value, "sharedsvcacct_policy",
  "SELECT agent, agents, not_shared,verdict \
   FROM shared_service_accounts ORDER BY created_at_ms DESC LIMIT 40",
  "共享服务账号", "共享服务账号未启用");
fn sharedsvcacct_manage(s: &Store, action: &str, agent: &str, agents: &str, not_shared: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(agents, 0).max(0);
      let b = pi(not_shared, 0).max(0);
      let verdict = sharedsvcacct_verdict(a, b);
      s.conn.execute(
        "INSERT INTO shared_service_accounts VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("共享服务账号 {} → {}", agent,
          match verdict {
            "shared_account_used" => "⛔ 共享账号",
            "sharing_partial" => "⚠️ 仍有共享",
            "not_shared_all" => "✅ 未共享",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM shared_service_accounts")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("not_shared_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("共享服务账号扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_shared_service_account_get, agentos_shared_service_account_set, "sharedsvcacct_policy", sharedsvcacct_value);

#[tauri::command]
pub fn agentos_shared_service_account_manage(app: AppHandle, action: String,
  agent: String, agents: String, not_shared: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sharedsvcacct_manage(s, &action, &agent, &agents, &not_shared)?;
    sharedsvcacct_value(s, Some(last))
  })
}


// ---------- §59-6 禁止冒充用户 ----------
/// 禁止冒充用户判定（纯逻辑）。
pub fn humanimpersonate_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "impersonates_human" }
  else if rate < 0.98 { "identifiable_partial" }
  else { "identifiable_all" }
}
value_fn!(humanimpersonate_value, "humanimpersonate_policy",
  "SELECT agent, agents, identifiable,verdict \
   FROM human_impersonation_guards ORDER BY created_at_ms DESC LIMIT 40",
  "禁止冒充用户", "禁止冒充用户未启用");
fn humanimpersonate_manage(s: &Store, action: &str, agent: &str, agents: &str, identifiable: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(agents, 0).max(0);
      let b = pi(identifiable, 0).max(0);
      let verdict = humanimpersonate_verdict(a, b);
      s.conn.execute(
        "INSERT INTO human_impersonation_guards VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("禁止冒充用户 {} → {}", agent,
          match verdict {
            "impersonates_human" => "⛔ 冒充用户",
            "identifiable_partial" => "⚠️ 可识别不全",
            "identifiable_all" => "✅ 可识别代理",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM human_impersonation_guards")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("identifiable_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("禁止冒充用户扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_human_impersonation_guard_get, agentos_human_impersonation_guard_set, "humanimpersonate_policy", humanimpersonate_value);

#[tauri::command]
pub fn agentos_human_impersonation_guard_manage(app: AppHandle, action: String,
  agent: String, agents: String, identifiable: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = humanimpersonate_manage(s, &action, &agent, &agents, &identifiable)?;
    humanimpersonate_value(s, Some(last))
  })
}


// ---------- §59-7 逐调用鉴权 ----------
/// 逐调用鉴权判定（纯逻辑）。
pub fn percallauth_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "auth_at_login_only" }
  else if rate < 0.98 { "percall_partial" }
  else { "percall_auth_all" }
}
value_fn!(percallauth_value, "percallauth_policy",
  "SELECT agent, calls, auth_checked,verdict \
   FROM per_invocation_auths ORDER BY created_at_ms DESC LIMIT 40",
  "逐调用鉴权", "逐调用鉴权未启用");
fn percallauth_manage(s: &Store, action: &str, agent: &str, calls: &str, auth_checked: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(calls, 0).max(0);
      let b = pi(auth_checked, 0).max(0);
      let verdict = percallauth_verdict(a, b);
      s.conn.execute(
        "INSERT INTO per_invocation_auths VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("逐调用鉴权 {} → {}", agent,
          match verdict {
            "auth_at_login_only" => "⛔ 仅登录鉴权",
            "percall_partial" => "⚠️ 逐调用不全",
            "percall_auth_all" => "✅ 逐调用鉴权",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM per_invocation_auths")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("percall_auth_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("逐调用鉴权扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_per_invocation_auth_get, agentos_per_invocation_auth_set, "percallauth_policy", percallauth_value);

#[tauri::command]
pub fn agentos_per_invocation_auth_manage(app: AppHandle, action: String,
  agent: String, calls: String, auth_checked: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = percallauth_manage(s, &action, &agent, &calls, &auth_checked)?;
    percallauth_value(s, Some(last))
  })
}


// ---------- §59-8 能力发现校验 ----------
/// 能力发现校验判定（纯逻辑）。
pub fn discoveryverify_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "capability_unverified" }
  else if rate < 0.98 { "discovery_partial" }
  else { "capability_verified_all" }
}
value_fn!(discoveryverify_value, "discoveryverify_policy",
  "SELECT agent, capabilities, verified,verdict \
   FROM capability_discovery_verifies ORDER BY created_at_ms DESC LIMIT 40",
  "能力发现校验", "能力发现校验未启用");
fn discoveryverify_manage(s: &Store, action: &str, agent: &str, capabilities: &str, verified: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(capabilities, 0).max(0);
      let b = pi(verified, 0).max(0);
      let verdict = discoveryverify_verdict(a, b);
      s.conn.execute(
        "INSERT INTO capability_discovery_verifies VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("能力发现校验 {} → {}", agent,
          match verdict {
            "capability_unverified" => "⛔ 能力未校验",
            "discovery_partial" => "⚠️ 校验不全",
            "capability_verified_all" => "✅ 能力已校验",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM capability_discovery_verifies")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("capability_verified_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("能力发现校验扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_capability_discovery_verify_get, agentos_capability_discovery_verify_set, "discoveryverify_policy", discoveryverify_value);

#[tauri::command]
pub fn agentos_capability_discovery_verify_manage(app: AppHandle, action: String,
  agent: String, capabilities: String, verified: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = discoveryverify_manage(s, &action, &agent, &capabilities, &verified)?;
    discoveryverify_value(s, Some(last))
  })
}


// ---------- §59-9 身份秒级吊销 ----------
/// 身份秒级吊销判定（纯逻辑）。
pub fn revokespeed_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "revocation_slow" }
  else if rate < 0.98 { "revoke_partial" }
  else { "revocable_fast_all" }
}
value_fn!(revokespeed_value, "revokespeed_policy",
  "SELECT agent, agents, revocable_fast,verdict \
   FROM identity_revocation_speeds ORDER BY created_at_ms DESC LIMIT 40",
  "身份秒级吊销", "身份秒级吊销未启用");
fn revokespeed_manage(s: &Store, action: &str, agent: &str, agents: &str, revocable_fast: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(agents, 0).max(0);
      let b = pi(revocable_fast, 0).max(0);
      let verdict = revokespeed_verdict(a, b);
      s.conn.execute(
        "INSERT INTO identity_revocation_speeds VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("身份秒级吊销 {} → {}", agent,
          match verdict {
            "revocation_slow" => "⛔ 吊销缓慢",
            "revoke_partial" => "⚠️ 吊销不全",
            "revocable_fast_all" => "✅ 秒级吊销",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM identity_revocation_speeds")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("revocable_fast_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("身份秒级吊销扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_identity_revocation_speed_get, agentos_identity_revocation_speed_set, "revokespeed_policy", revokespeed_value);

#[tauri::command]
pub fn agentos_identity_revocation_speed_manage(app: AppHandle, action: String,
  agent: String, agents: String, revocable_fast: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = revokespeed_manage(s, &action, &agent, &agents, &revocable_fast)?;
    revokespeed_value(s, Some(last))
  })
}


// ---------- §59-10 委托链记录 ----------
/// 委托链记录判定（纯逻辑）。
pub fn principalchain_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "chain_broken" }
  else if rate < 0.98 { "chain_partial" }
  else { "chain_recorded_all" }
}
value_fn!(principalchain_value, "principalchain_policy",
  "SELECT agent, delegations, chain_recorded,verdict \
   FROM principal_chain_records ORDER BY created_at_ms DESC LIMIT 40",
  "委托链记录", "委托链记录未启用");
fn principalchain_manage(s: &Store, action: &str, agent: &str, delegations: &str, chain_recorded: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(delegations, 0).max(0);
      let b = pi(chain_recorded, 0).max(0);
      let verdict = principalchain_verdict(a, b);
      s.conn.execute(
        "INSERT INTO principal_chain_records VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("委托链记录 {} → {}", agent,
          match verdict {
            "chain_broken" => "⛔ 委托链断裂",
            "chain_partial" => "⚠️ 链不全",
            "chain_recorded_all" => "✅ 委托链完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM principal_chain_records")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("chain_recorded_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("委托链记录扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_principal_chain_record_get, agentos_principal_chain_record_set, "principalchain_policy", principalchain_value);

#[tauri::command]
pub fn agentos_principal_chain_record_manage(app: AppHandle, action: String,
  agent: String, delegations: String, chain_recorded: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = principalchain_manage(s, &action, &agent, &delegations, &chain_recorded)?;
    principalchain_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn workloadid_round57() {
    assert_eq!(workloadid_verdict(20, 14), "shared_identity");
    assert_eq!(workloadid_verdict(20, 20), "own_identity_all");
    let s = Store::open_memory().unwrap();
    let r = workloadid_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "shared_identity");
    let scan = workloadid_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn dualidentity_round57() {
    assert_eq!(dualidentity_verdict(20, 14), "single_identity_only");
    assert_eq!(dualidentity_verdict(20, 20), "dual_carried_all");
    let s = Store::open_memory().unwrap();
    let r = dualidentity_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "single_identity_only");
    let scan = dualidentity_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn tokenexchange_round57() {
    assert_eq!(tokenexchange_verdict(20, 14), "token_not_narrowed");
    assert_eq!(tokenexchange_verdict(20, 20), "token_narrowed_all");
    let s = Store::open_memory().unwrap();
    let r = tokenexchange_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "token_not_narrowed");
    let scan = tokenexchange_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn audiencebind_round57() {
    assert_eq!(audiencebind_verdict(20, 14), "token_any_audience");
    assert_eq!(audiencebind_verdict(20, 20), "audience_bound_all");
    let s = Store::open_memory().unwrap();
    let r = audiencebind_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "token_any_audience");
    let scan = audiencebind_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sharedsvcacct_round57() {
    assert_eq!(sharedsvcacct_verdict(20, 14), "shared_account_used");
    assert_eq!(sharedsvcacct_verdict(20, 20), "not_shared_all");
    let s = Store::open_memory().unwrap();
    let r = sharedsvcacct_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "shared_account_used");
    let scan = sharedsvcacct_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn humanimpersonate_round57() {
    assert_eq!(humanimpersonate_verdict(20, 14), "impersonates_human");
    assert_eq!(humanimpersonate_verdict(20, 20), "identifiable_all");
    let s = Store::open_memory().unwrap();
    let r = humanimpersonate_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "impersonates_human");
    let scan = humanimpersonate_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn percallauth_round57() {
    assert_eq!(percallauth_verdict(20, 14), "auth_at_login_only");
    assert_eq!(percallauth_verdict(20, 20), "percall_auth_all");
    let s = Store::open_memory().unwrap();
    let r = percallauth_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "auth_at_login_only");
    let scan = percallauth_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn discoveryverify_round57() {
    assert_eq!(discoveryverify_verdict(20, 14), "capability_unverified");
    assert_eq!(discoveryverify_verdict(20, 20), "capability_verified_all");
    let s = Store::open_memory().unwrap();
    let r = discoveryverify_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "capability_unverified");
    let scan = discoveryverify_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn revokespeed_round57() {
    assert_eq!(revokespeed_verdict(20, 14), "revocation_slow");
    assert_eq!(revokespeed_verdict(20, 20), "revocable_fast_all");
    let s = Store::open_memory().unwrap();
    let r = revokespeed_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "revocation_slow");
    let scan = revokespeed_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn principalchain_round57() {
    assert_eq!(principalchain_verdict(20, 14), "chain_broken");
    assert_eq!(principalchain_verdict(20, 20), "chain_recorded_all");
    let s = Store::open_memory().unwrap();
    let r = principalchain_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "chain_broken");
    let scan = principalchain_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
