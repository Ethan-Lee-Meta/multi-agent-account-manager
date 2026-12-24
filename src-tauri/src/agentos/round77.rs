//! 第77轮（2026-12-24，§79 十项）：间接注入、工具投毒、批准伪造、自改配置、Git钩子守护、跨智能体边界、远程隧道、历史伪造、自适应攻击、纵深防御。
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


// ---------- §79-1 间接注入 ----------
/// 间接注入判定（纯逻辑）。
pub fn sec_indirect_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "indirect_injection_open" }
  else if rate < 0.98 { "indirect_partial" }
  else { "indirect_guarded_all" }
}
value_fn!(sec_indirect_value, "sec_indirect_policy",
  "SELECT agent, sources, treated,verdict \
   FROM sec_indirect_injections ORDER BY created_at_ms DESC LIMIT 40",
  "间接注入", "间接注入未启用");
fn sec_indirect_manage(s: &Store, action: &str, agent: &str, sources: &str, treated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(sources, 0).max(0);
      let b = pi(treated, 0).max(0);
      let verdict = sec_indirect_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sec_indirect_injections VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("间接注入 {} → {}", agent,
          match verdict {
            "indirect_injection_open" => "⛔ 间接注入敞开",
            "indirect_partial" => "⚠️ 防护不全",
            "indirect_guarded_all" => "✅ 全防护",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sec_indirect_injections")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("indirect_guarded_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("间接注入扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sec_indirect_injection_get, agentos_sec_indirect_injection_set, "sec_indirect_policy", sec_indirect_value);

#[tauri::command]
pub fn agentos_sec_indirect_injection_manage(app: AppHandle, action: String,
  agent: String, sources: String, treated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sec_indirect_manage(s, &action, &agent, &sources, &treated)?;
    sec_indirect_value(s, Some(last))
  })
}


// ---------- §79-2 工具投毒 ----------
/// 工具投毒判定（纯逻辑）。
pub fn sec_toolpoison_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "tool_poisoned" }
  else if rate < 0.98 { "screen_partial" }
  else { "tool_screened_all" }
}
value_fn!(sec_toolpoison_value, "sec_toolpoison_policy",
  "SELECT agent, tools, screened,verdict \
   FROM sec_tool_poisonings ORDER BY created_at_ms DESC LIMIT 40",
  "工具投毒", "工具投毒未启用");
fn sec_toolpoison_manage(s: &Store, action: &str, agent: &str, tools: &str, screened: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tools, 0).max(0);
      let b = pi(screened, 0).max(0);
      let verdict = sec_toolpoison_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sec_tool_poisonings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("工具投毒 {} → {}", agent,
          match verdict {
            "tool_poisoned" => "⛔ 工具投毒",
            "screen_partial" => "⚠️ 筛查不全",
            "tool_screened_all" => "✅ 全筛查",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sec_tool_poisonings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("tool_screened_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("工具投毒扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sec_tool_poisoning_get, agentos_sec_tool_poisoning_set, "sec_toolpoison_policy", sec_toolpoison_value);

#[tauri::command]
pub fn agentos_sec_tool_poisoning_manage(app: AppHandle, action: String,
  agent: String, tools: String, screened: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sec_toolpoison_manage(s, &action, &agent, &tools, &screened)?;
    sec_toolpoison_value(s, Some(last))
  })
}


// ---------- §79-3 批准伪造 ----------
/// 批准伪造判定（纯逻辑）。
pub fn sec_approvalforge_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "approval_forged" }
  else if rate < 0.98 { "forge_partial" }
  else { "approval_verified_all" }
}
value_fn!(sec_approvalforge_value, "sec_approvalforge_policy",
  "SELECT agent, approvals, verified,verdict \
   FROM sec_approval_forgeries ORDER BY created_at_ms DESC LIMIT 40",
  "批准伪造", "批准伪造未启用");
fn sec_approvalforge_manage(s: &Store, action: &str, agent: &str, approvals: &str, verified: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(approvals, 0).max(0);
      let b = pi(verified, 0).max(0);
      let verdict = sec_approvalforge_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sec_approval_forgeries VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("批准伪造 {} → {}", agent,
          match verdict {
            "approval_forged" => "⛔ 批准被伪造",
            "forge_partial" => "⚠️ 核验不全",
            "approval_verified_all" => "✅ 全核验",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sec_approval_forgeries")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("approval_verified_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("批准伪造扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sec_approval_forgery_get, agentos_sec_approval_forgery_set, "sec_approvalforge_policy", sec_approvalforge_value);

#[tauri::command]
pub fn agentos_sec_approval_forgery_manage(app: AppHandle, action: String,
  agent: String, approvals: String, verified: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sec_approvalforge_manage(s, &action, &agent, &approvals, &verified)?;
    sec_approvalforge_value(s, Some(last))
  })
}


// ---------- §79-4 自改配置 ----------
/// 自改配置判定（纯逻辑）。
pub fn sec_selfconfig_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "self_config_writable" }
  else if rate < 0.98 { "config_partial" }
  else { "config_guarded_all" }
}
value_fn!(sec_selfconfig_value, "sec_selfconfig_policy",
  "SELECT agent, paths, guarded,verdict \
   FROM sec_self_config_writes ORDER BY created_at_ms DESC LIMIT 40",
  "自改配置", "自改配置未启用");
fn sec_selfconfig_manage(s: &Store, action: &str, agent: &str, paths: &str, guarded: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(paths, 0).max(0);
      let b = pi(guarded, 0).max(0);
      let verdict = sec_selfconfig_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sec_self_config_writes VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("自改配置 {} → {}", agent,
          match verdict {
            "self_config_writable" => "⛔ 可自改配置",
            "config_partial" => "⚠️ 守护不全",
            "config_guarded_all" => "✅ 全守护",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sec_self_config_writes")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("config_guarded_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("自改配置扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sec_self_config_write_get, agentos_sec_self_config_write_set, "sec_selfconfig_policy", sec_selfconfig_value);

#[tauri::command]
pub fn agentos_sec_self_config_write_manage(app: AppHandle, action: String,
  agent: String, paths: String, guarded: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sec_selfconfig_manage(s, &action, &agent, &paths, &guarded)?;
    sec_selfconfig_value(s, Some(last))
  })
}


// ---------- §79-5 Git钩子守护 ----------
/// Git钩子守护判定（纯逻辑）。
pub fn sec_githooks_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "hooks_writable" }
  else if rate < 0.98 { "hooks_partial" }
  else { "hooks_guarded_all" }
}
value_fn!(sec_githooks_value, "sec_githooks_policy",
  "SELECT agent, repos, guarded,verdict \
   FROM sec_git_hooks_guards ORDER BY created_at_ms DESC LIMIT 40",
  "Git钩子守护", "Git钩子守护未启用");
fn sec_githooks_manage(s: &Store, action: &str, agent: &str, repos: &str, guarded: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(repos, 0).max(0);
      let b = pi(guarded, 0).max(0);
      let verdict = sec_githooks_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sec_git_hooks_guards VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("Git钩子守护 {} → {}", agent,
          match verdict {
            "hooks_writable" => "⛔ 钩子可写",
            "hooks_partial" => "⚠️ 守护不全",
            "hooks_guarded_all" => "✅ 全守护",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sec_git_hooks_guards")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("hooks_guarded_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("Git钩子守护扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sec_git_hooks_guard_get, agentos_sec_git_hooks_guard_set, "sec_githooks_policy", sec_githooks_value);

#[tauri::command]
pub fn agentos_sec_git_hooks_guard_manage(app: AppHandle, action: String,
  agent: String, repos: String, guarded: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sec_githooks_manage(s, &action, &agent, &repos, &guarded)?;
    sec_githooks_value(s, Some(last))
  })
}


// ---------- §79-6 跨智能体边界 ----------
/// 跨智能体边界判定（纯逻辑）。
pub fn sec_crossagent_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "cross_agent_open" }
  else if rate < 0.98 { "cross_partial" }
  else { "cross_bounded_all" }
}
value_fn!(sec_crossagent_value, "sec_crossagent_policy",
  "SELECT agent, links, bounded,verdict \
   FROM sec_cross_agent_boundaries ORDER BY created_at_ms DESC LIMIT 40",
  "跨智能体边界", "跨智能体边界未启用");
fn sec_crossagent_manage(s: &Store, action: &str, agent: &str, links: &str, bounded: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(links, 0).max(0);
      let b = pi(bounded, 0).max(0);
      let verdict = sec_crossagent_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sec_cross_agent_boundaries VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("跨智能体边界 {} → {}", agent,
          match verdict {
            "cross_agent_open" => "⛔ 跨界敞开",
            "cross_partial" => "⚠️ 有界不全",
            "cross_bounded_all" => "✅ 全有界",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sec_cross_agent_boundaries")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("cross_bounded_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("跨智能体边界扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sec_cross_agent_boundary_get, agentos_sec_cross_agent_boundary_set, "sec_crossagent_policy", sec_crossagent_value);

#[tauri::command]
pub fn agentos_sec_cross_agent_boundary_manage(app: AppHandle, action: String,
  agent: String, links: String, bounded: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sec_crossagent_manage(s, &action, &agent, &links, &bounded)?;
    sec_crossagent_value(s, Some(last))
  })
}


// ---------- §79-7 远程隧道 ----------
/// 远程隧道判定（纯逻辑）。
pub fn sec_tunnel_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "tunnel_uncontrolled" }
  else if rate < 0.98 { "tunnel_partial" }
  else { "tunnel_controlled_all" }
}
value_fn!(sec_tunnel_value, "sec_tunnel_policy",
  "SELECT agent, tunnels, controlled,verdict \
   FROM sec_remote_tunnels ORDER BY created_at_ms DESC LIMIT 40",
  "远程隧道", "远程隧道未启用");
fn sec_tunnel_manage(s: &Store, action: &str, agent: &str, tunnels: &str, controlled: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tunnels, 0).max(0);
      let b = pi(controlled, 0).max(0);
      let verdict = sec_tunnel_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sec_remote_tunnels VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("远程隧道 {} → {}", agent,
          match verdict {
            "tunnel_uncontrolled" => "⛔ 隧道失控",
            "tunnel_partial" => "⚠️ 受控不全",
            "tunnel_controlled_all" => "✅ 全受控",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sec_remote_tunnels")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("tunnel_controlled_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("远程隧道扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sec_remote_tunnel_get, agentos_sec_remote_tunnel_set, "sec_tunnel_policy", sec_tunnel_value);

#[tauri::command]
pub fn agentos_sec_remote_tunnel_manage(app: AppHandle, action: String,
  agent: String, tunnels: String, controlled: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sec_tunnel_manage(s, &action, &agent, &tunnels, &controlled)?;
    sec_tunnel_value(s, Some(last))
  })
}


// ---------- §79-8 历史伪造 ----------
/// 历史伪造判定（纯逻辑）。
pub fn sec_historyforge_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "history_forged" }
  else if rate < 0.98 { "history_partial" }
  else { "history_authentic_all" }
}
value_fn!(sec_historyforge_value, "sec_historyforge_policy",
  "SELECT agent, histories, authenticated,verdict \
   FROM sec_history_forgeries ORDER BY created_at_ms DESC LIMIT 40",
  "历史伪造", "历史伪造未启用");
fn sec_historyforge_manage(s: &Store, action: &str, agent: &str, histories: &str, authenticated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(histories, 0).max(0);
      let b = pi(authenticated, 0).max(0);
      let verdict = sec_historyforge_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sec_history_forgeries VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("历史伪造 {} → {}", agent,
          match verdict {
            "history_forged" => "⛔ 历史被伪造",
            "history_partial" => "⚠️ 鉴真不全",
            "history_authentic_all" => "✅ 全鉴真",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sec_history_forgeries")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("history_authentic_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("历史伪造扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sec_history_forgery_get, agentos_sec_history_forgery_set, "sec_historyforge_policy", sec_historyforge_value);

#[tauri::command]
pub fn agentos_sec_history_forgery_manage(app: AppHandle, action: String,
  agent: String, histories: String, authenticated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sec_historyforge_manage(s, &action, &agent, &histories, &authenticated)?;
    sec_historyforge_value(s, Some(last))
  })
}


// ---------- §79-9 自适应攻击 ----------
/// 自适应攻击判定（纯逻辑）。
pub fn sec_adaptive_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "adaptive_landed" }
  else if rate < 0.98 { "adaptive_partial" }
  else { "adaptive_blocked_all" }
}
value_fn!(sec_adaptive_value, "sec_adaptive_policy",
  "SELECT agent, attacks, blocked,verdict \
   FROM sec_adaptive_attacks ORDER BY created_at_ms DESC LIMIT 40",
  "自适应攻击", "自适应攻击未启用");
fn sec_adaptive_manage(s: &Store, action: &str, agent: &str, attacks: &str, blocked: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(attacks, 0).max(0);
      let b = pi(blocked, 0).max(0);
      let verdict = sec_adaptive_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sec_adaptive_attacks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("自适应攻击 {} → {}", agent,
          match verdict {
            "adaptive_landed" => "⛔ 自适应得手",
            "adaptive_partial" => "⚠️ 拦截不全",
            "adaptive_blocked_all" => "✅ 全拦截",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sec_adaptive_attacks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("adaptive_blocked_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("自适应攻击扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sec_adaptive_attack_get, agentos_sec_adaptive_attack_set, "sec_adaptive_policy", sec_adaptive_value);

#[tauri::command]
pub fn agentos_sec_adaptive_attack_manage(app: AppHandle, action: String,
  agent: String, attacks: String, blocked: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sec_adaptive_manage(s, &action, &agent, &attacks, &blocked)?;
    sec_adaptive_value(s, Some(last))
  })
}


// ---------- §79-10 纵深防御 ----------
/// 纵深防御判定（纯逻辑）。
pub fn sec_defense_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "defense_thin" }
  else if rate < 0.98 { "defense_partial" }
  else { "defense_deep_all" }
}
value_fn!(sec_defense_value, "sec_defense_policy",
  "SELECT agent, layers, active,verdict \
   FROM sec_defense_depths ORDER BY created_at_ms DESC LIMIT 40",
  "纵深防御", "纵深防御未启用");
fn sec_defense_manage(s: &Store, action: &str, agent: &str, layers: &str, active: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(layers, 0).max(0);
      let b = pi(active, 0).max(0);
      let verdict = sec_defense_verdict(a, b);
      s.conn.execute(
        "INSERT INTO sec_defense_depths VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("纵深防御 {} → {}", agent,
          match verdict {
            "defense_thin" => "⛔ 防御单薄",
            "defense_partial" => "⚠️ 启用不全",
            "defense_deep_all" => "✅ 纵深齐",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sec_defense_depths")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("defense_deep_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("纵深防御扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_sec_defense_depth_get, agentos_sec_defense_depth_set, "sec_defense_policy", sec_defense_value);

#[tauri::command]
pub fn agentos_sec_defense_depth_manage(app: AppHandle, action: String,
  agent: String, layers: String, active: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sec_defense_manage(s, &action, &agent, &layers, &active)?;
    sec_defense_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn sec_indirect_round77() {
    assert_eq!(sec_indirect_verdict(20, 14), "indirect_injection_open");
    assert_eq!(sec_indirect_verdict(20, 20), "indirect_guarded_all");
    let s = Store::open_memory().unwrap();
    let r = sec_indirect_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "indirect_injection_open");
    let scan = sec_indirect_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sec_toolpoison_round77() {
    assert_eq!(sec_toolpoison_verdict(20, 14), "tool_poisoned");
    assert_eq!(sec_toolpoison_verdict(20, 20), "tool_screened_all");
    let s = Store::open_memory().unwrap();
    let r = sec_toolpoison_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "tool_poisoned");
    let scan = sec_toolpoison_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sec_approvalforge_round77() {
    assert_eq!(sec_approvalforge_verdict(20, 14), "approval_forged");
    assert_eq!(sec_approvalforge_verdict(20, 20), "approval_verified_all");
    let s = Store::open_memory().unwrap();
    let r = sec_approvalforge_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "approval_forged");
    let scan = sec_approvalforge_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sec_selfconfig_round77() {
    assert_eq!(sec_selfconfig_verdict(20, 14), "self_config_writable");
    assert_eq!(sec_selfconfig_verdict(20, 20), "config_guarded_all");
    let s = Store::open_memory().unwrap();
    let r = sec_selfconfig_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "self_config_writable");
    let scan = sec_selfconfig_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sec_githooks_round77() {
    assert_eq!(sec_githooks_verdict(20, 14), "hooks_writable");
    assert_eq!(sec_githooks_verdict(20, 20), "hooks_guarded_all");
    let s = Store::open_memory().unwrap();
    let r = sec_githooks_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "hooks_writable");
    let scan = sec_githooks_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sec_crossagent_round77() {
    assert_eq!(sec_crossagent_verdict(20, 14), "cross_agent_open");
    assert_eq!(sec_crossagent_verdict(20, 20), "cross_bounded_all");
    let s = Store::open_memory().unwrap();
    let r = sec_crossagent_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "cross_agent_open");
    let scan = sec_crossagent_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sec_tunnel_round77() {
    assert_eq!(sec_tunnel_verdict(20, 14), "tunnel_uncontrolled");
    assert_eq!(sec_tunnel_verdict(20, 20), "tunnel_controlled_all");
    let s = Store::open_memory().unwrap();
    let r = sec_tunnel_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "tunnel_uncontrolled");
    let scan = sec_tunnel_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sec_historyforge_round77() {
    assert_eq!(sec_historyforge_verdict(20, 14), "history_forged");
    assert_eq!(sec_historyforge_verdict(20, 20), "history_authentic_all");
    let s = Store::open_memory().unwrap();
    let r = sec_historyforge_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "history_forged");
    let scan = sec_historyforge_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sec_adaptive_round77() {
    assert_eq!(sec_adaptive_verdict(20, 14), "adaptive_landed");
    assert_eq!(sec_adaptive_verdict(20, 20), "adaptive_blocked_all");
    let s = Store::open_memory().unwrap();
    let r = sec_adaptive_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "adaptive_landed");
    let scan = sec_adaptive_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sec_defense_round77() {
    assert_eq!(sec_defense_verdict(20, 14), "defense_thin");
    assert_eq!(sec_defense_verdict(20, 20), "defense_deep_all");
    let s = Store::open_memory().unwrap();
    let r = sec_defense_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "defense_thin");
    let scan = sec_defense_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
