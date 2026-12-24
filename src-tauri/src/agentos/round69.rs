//! 第69轮（2026-12-24，§71 十项）：网络发现、OAuth审计、支出发现、赦免申报、属主指派、风险分级、个人密钥迁移、处置决策、持续发现、平台内影子。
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

// ---------- §71-1 网络发现 ----------
/// 网络发现判定（纯逻辑）。
pub fn shadow_net_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "shadow_endpoints" }
  else if rate < 0.98 { "discovery_partial" }
  else { "endpoints_inventoried_all" }
}
value_fn!(shadow_net_value, "shadow_net_policy",
  "SELECT agent, endpoints, inventoried,verdict \
   FROM shadow_network_discoveries ORDER BY created_at_ms DESC LIMIT 40",
  "网络发现", "网络发现未启用");
fn shadow_net_manage(s: &Store, action: &str, agent: &str, endpoints: &str, inventoried: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(endpoints, 0).max(0);
      let b = pi(inventoried, 0).max(0);
      let verdict = shadow_net_verdict(a, b);
      s.conn.execute(
        "INSERT INTO shadow_network_discoveries VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("网络发现 {} → {}", agent,
          match verdict {
            "shadow_endpoints" => "⛔ 影子端点",
            "discovery_partial" => "⚠️ 登记不全",
            "endpoints_inventoried_all" => "✅ 全登记",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM shadow_network_discoveries")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("endpoints_inventoried_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("网络发现扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_shadow_network_discovery_get, agentos_shadow_network_discovery_set, "shadow_net_policy", shadow_net_value);

#[tauri::command]
pub fn agentos_shadow_network_discovery_manage(app: AppHandle, action: String,
  agent: String, endpoints: String, inventoried: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = shadow_net_manage(s, &action, &agent, &endpoints, &inventoried)?;
    shadow_net_value(s, Some(last))
  })
}

// ---------- §71-2 OAuth审计 ----------
/// OAuth审计判定（纯逻辑）。
pub fn shadow_oauth_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "oauth_unreviewed" }
  else if rate < 0.98 { "oauth_review_partial" }
  else { "oauth_reviewed_all" }
}
value_fn!(shadow_oauth_value, "shadow_oauth_policy",
  "SELECT agent, grants, reviewed,verdict \
   FROM shadow_oauth_audits ORDER BY created_at_ms DESC LIMIT 40",
  "OAuth审计", "OAuth审计未启用");
fn shadow_oauth_manage(s: &Store, action: &str, agent: &str, grants: &str, reviewed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(grants, 0).max(0);
      let b = pi(reviewed, 0).max(0);
      let verdict = shadow_oauth_verdict(a, b);
      s.conn.execute(
        "INSERT INTO shadow_oauth_audits VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("OAuth审计 {} → {}", agent,
          match verdict {
            "oauth_unreviewed" => "⛔ 授权未审",
            "oauth_review_partial" => "⚠️ 审查不全",
            "oauth_reviewed_all" => "✅ 全审查",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM shadow_oauth_audits")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("oauth_reviewed_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("OAuth审计扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_shadow_oauth_audit_get, agentos_shadow_oauth_audit_set, "shadow_oauth_policy", shadow_oauth_value);

#[tauri::command]
pub fn agentos_shadow_oauth_audit_manage(app: AppHandle, action: String,
  agent: String, grants: String, reviewed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = shadow_oauth_manage(s, &action, &agent, &grants, &reviewed)?;
    shadow_oauth_value(s, Some(last))
  })
}

// ---------- §71-3 支出发现 ----------
/// 支出发现判定（纯逻辑）。
pub fn shadow_spend_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "spend_untraced" }
  else if rate < 0.98 { "spend_trace_partial" }
  else { "spend_traced_all" }
}
value_fn!(shadow_spend_value, "shadow_spend_policy",
  "SELECT agent, charges, traced,verdict \
   FROM shadow_spend_discoveries ORDER BY created_at_ms DESC LIMIT 40",
  "支出发现", "支出发现未启用");
fn shadow_spend_manage(s: &Store, action: &str, agent: &str, charges: &str, traced: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(charges, 0).max(0);
      let b = pi(traced, 0).max(0);
      let verdict = shadow_spend_verdict(a, b);
      s.conn.execute(
        "INSERT INTO shadow_spend_discoveries VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("支出发现 {} → {}", agent,
          match verdict {
            "spend_untraced" => "⛔ 支出未溯",
            "spend_trace_partial" => "⚠️ 追溯不全",
            "spend_traced_all" => "✅ 全追溯",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM shadow_spend_discoveries")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("spend_traced_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("支出发现扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_shadow_spend_discovery_get, agentos_shadow_spend_discovery_set, "shadow_spend_policy", shadow_spend_value);

#[tauri::command]
pub fn agentos_shadow_spend_discovery_manage(app: AppHandle, action: String,
  agent: String, charges: String, traced: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = shadow_spend_manage(s, &action, &agent, &charges, &traced)?;
    shadow_spend_value(s, Some(last))
  })
}

// ---------- §71-4 赦免申报 ----------
/// 赦免申报判定（纯逻辑）。
pub fn shadow_amnesty_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "shadow_undeclared" }
  else if rate < 0.98 { "declaration_partial" }
  else { "declared_all" }
}
value_fn!(shadow_amnesty_value, "shadow_amnesty_policy",
  "SELECT agent, agents, declared,verdict \
   FROM shadow_amnesty_declarations ORDER BY created_at_ms DESC LIMIT 40",
  "赦免申报", "赦免申报未启用");
fn shadow_amnesty_manage(s: &Store, action: &str, agent: &str, agents: &str, declared: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(agents, 0).max(0);
      let b = pi(declared, 0).max(0);
      let verdict = shadow_amnesty_verdict(a, b);
      s.conn.execute(
        "INSERT INTO shadow_amnesty_declarations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("赦免申报 {} → {}", agent,
          match verdict {
            "shadow_undeclared" => "⛔ 未申报",
            "declaration_partial" => "⚠️ 申报不全",
            "declared_all" => "✅ 全申报",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM shadow_amnesty_declarations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("declared_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("赦免申报扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_shadow_amnesty_declaration_get, agentos_shadow_amnesty_declaration_set, "shadow_amnesty_policy", shadow_amnesty_value);

#[tauri::command]
pub fn agentos_shadow_amnesty_declaration_manage(app: AppHandle, action: String,
  agent: String, agents: String, declared: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = shadow_amnesty_manage(s, &action, &agent, &agents, &declared)?;
    shadow_amnesty_value(s, Some(last))
  })
}

// ---------- §71-5 属主指派 ----------
/// 属主指派判定（纯逻辑）。
pub fn shadow_owner_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "ownerless_shadow" }
  else if rate < 0.98 { "ownership_partial" }
  else { "owned_all" }
}
value_fn!(shadow_owner_value, "shadow_owner_policy",
  "SELECT agent, agents, owned,verdict \
   FROM shadow_owner_assignments ORDER BY created_at_ms DESC LIMIT 40",
  "属主指派", "属主指派未启用");
fn shadow_owner_manage(s: &Store, action: &str, agent: &str, agents: &str, owned: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(agents, 0).max(0);
      let b = pi(owned, 0).max(0);
      let verdict = shadow_owner_verdict(a, b);
      s.conn.execute(
        "INSERT INTO shadow_owner_assignments VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("属主指派 {} → {}", agent,
          match verdict {
            "ownerless_shadow" => "⛔ 无属主",
            "ownership_partial" => "⚠️ 属主不全",
            "owned_all" => "✅ 全有属主",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM shadow_owner_assignments")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("owned_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("属主指派扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_shadow_owner_assignment_get, agentos_shadow_owner_assignment_set, "shadow_owner_policy", shadow_owner_value);

#[tauri::command]
pub fn agentos_shadow_owner_assignment_manage(app: AppHandle, action: String,
  agent: String, agents: String, owned: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = shadow_owner_manage(s, &action, &agent, &agents, &owned)?;
    shadow_owner_value(s, Some(last))
  })
}

// ---------- §71-6 风险分级 ----------
/// 风险分级判定（纯逻辑）。
pub fn shadow_risk_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "risk_unclassified" }
  else if rate < 0.98 { "classification_partial" }
  else { "classified_all" }
}
value_fn!(shadow_risk_value, "shadow_risk_policy",
  "SELECT agent, agents, classified,verdict \
   FROM shadow_risk_classifications ORDER BY created_at_ms DESC LIMIT 40",
  "风险分级", "风险分级未启用");
fn shadow_risk_manage(s: &Store, action: &str, agent: &str, agents: &str, classified: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(agents, 0).max(0);
      let b = pi(classified, 0).max(0);
      let verdict = shadow_risk_verdict(a, b);
      s.conn.execute(
        "INSERT INTO shadow_risk_classifications VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("风险分级 {} → {}", agent,
          match verdict {
            "risk_unclassified" => "⛔ 未分级",
            "classification_partial" => "⚠️ 分级不全",
            "classified_all" => "✅ 全分级",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM shadow_risk_classifications")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("classified_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("风险分级扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_shadow_risk_classification_get, agentos_shadow_risk_classification_set, "shadow_risk_policy", shadow_risk_value);

#[tauri::command]
pub fn agentos_shadow_risk_classification_manage(app: AppHandle, action: String,
  agent: String, agents: String, classified: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = shadow_risk_manage(s, &action, &agent, &agents, &classified)?;
    shadow_risk_value(s, Some(last))
  })
}

// ---------- §71-7 个人密钥迁移 ----------
/// 个人密钥迁移判定（纯逻辑）。
pub fn shadow_key_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "personal_keys_live" }
  else if rate < 0.98 { "key_migration_partial" }
  else { "keys_migrated_all" }
}
value_fn!(shadow_key_value, "shadow_key_policy",
  "SELECT agent, agents, migrated,verdict \
   FROM shadow_personal_key_migrations ORDER BY created_at_ms DESC LIMIT 40",
  "个人密钥迁移", "个人密钥迁移未启用");
fn shadow_key_manage(s: &Store, action: &str, agent: &str, agents: &str, migrated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(agents, 0).max(0);
      let b = pi(migrated, 0).max(0);
      let verdict = shadow_key_verdict(a, b);
      s.conn.execute(
        "INSERT INTO shadow_personal_key_migrations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("个人密钥迁移 {} → {}", agent,
          match verdict {
            "personal_keys_live" => "⛔ 个人密钥仍用",
            "key_migration_partial" => "⚠️ 迁移不全",
            "keys_migrated_all" => "✅ 全迁移",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM shadow_personal_key_migrations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("keys_migrated_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("个人密钥迁移扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_shadow_personal_key_migration_get, agentos_shadow_personal_key_migration_set, "shadow_key_policy", shadow_key_value);

#[tauri::command]
pub fn agentos_shadow_personal_key_migration_manage(app: AppHandle, action: String,
  agent: String, agents: String, migrated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = shadow_key_manage(s, &action, &agent, &agents, &migrated)?;
    shadow_key_value(s, Some(last))
  })
}

// ---------- §71-8 处置决策 ----------
/// 处置决策判定（纯逻辑）。
pub fn shadow_disp_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "disposition_pending" }
  else if rate < 0.98 { "disposition_partial" }
  else { "decided_all" }
}
value_fn!(shadow_disp_value, "shadow_disp_policy",
  "SELECT agent, agents, decided,verdict \
   FROM shadow_disposition_decisions ORDER BY created_at_ms DESC LIMIT 40",
  "处置决策", "处置决策未启用");
fn shadow_disp_manage(s: &Store, action: &str, agent: &str, agents: &str, decided: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(agents, 0).max(0);
      let b = pi(decided, 0).max(0);
      let verdict = shadow_disp_verdict(a, b);
      s.conn.execute(
        "INSERT INTO shadow_disposition_decisions VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("处置决策 {} → {}", agent,
          match verdict {
            "disposition_pending" => "⛔ 处置悬置",
            "disposition_partial" => "⚠️ 处置不全",
            "decided_all" => "✅ 全处置",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM shadow_disposition_decisions")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("decided_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("处置决策扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_shadow_disposition_decision_get, agentos_shadow_disposition_decision_set, "shadow_disp_policy", shadow_disp_value);

#[tauri::command]
pub fn agentos_shadow_disposition_decision_manage(app: AppHandle, action: String,
  agent: String, agents: String, decided: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = shadow_disp_manage(s, &action, &agent, &agents, &decided)?;
    shadow_disp_value(s, Some(last))
  })
}

// ---------- §71-9 持续发现 ----------
/// 持续发现判定（纯逻辑）。
pub fn shadow_cont_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "discovery_one_off" }
  else if rate < 0.98 { "monitoring_partial" }
  else { "monitored_all" }
}
value_fn!(shadow_cont_value, "shadow_cont_policy",
  "SELECT agent, sources, monitored,verdict \
   FROM shadow_continuous_discoveries ORDER BY created_at_ms DESC LIMIT 40",
  "持续发现", "持续发现未启用");
fn shadow_cont_manage(s: &Store, action: &str, agent: &str, sources: &str, monitored: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(sources, 0).max(0);
      let b = pi(monitored, 0).max(0);
      let verdict = shadow_cont_verdict(a, b);
      s.conn.execute(
        "INSERT INTO shadow_continuous_discoveries VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("持续发现 {} → {}", agent,
          match verdict {
            "discovery_one_off" => "⛔ 一次性盘点",
            "monitoring_partial" => "⚠️ 监控不全",
            "monitored_all" => "✅ 全监控",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM shadow_continuous_discoveries")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("monitored_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("持续发现扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_shadow_continuous_discovery_get, agentos_shadow_continuous_discovery_set, "shadow_cont_policy", shadow_cont_value);

#[tauri::command]
pub fn agentos_shadow_continuous_discovery_manage(app: AppHandle, action: String,
  agent: String, sources: String, monitored: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = shadow_cont_manage(s, &action, &agent, &sources, &monitored)?;
    shadow_cont_value(s, Some(last))
  })
}

// ---------- §71-10 平台内影子 ----------
/// 平台内影子判定（纯逻辑）。
pub fn shadow_plat_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "platform_shadow_live" }
  else if rate < 0.98 { "registration_partial" }
  else { "registered_all" }
}
value_fn!(shadow_plat_value, "shadow_plat_policy",
  "SELECT agent, agents, registered,verdict \
   FROM shadow_platform_registrations ORDER BY created_at_ms DESC LIMIT 40",
  "平台内影子", "平台内影子未启用");
fn shadow_plat_manage(s: &Store, action: &str, agent: &str, agents: &str, registered: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(agents, 0).max(0);
      let b = pi(registered, 0).max(0);
      let verdict = shadow_plat_verdict(a, b);
      s.conn.execute(
        "INSERT INTO shadow_platform_registrations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("平台内影子 {} → {}", agent,
          match verdict {
            "platform_shadow_live" => "⛔ 平台影子仍活",
            "registration_partial" => "⚠️ 注册不全",
            "registered_all" => "✅ 全注册",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM shadow_platform_registrations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("registered_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("平台内影子扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_shadow_platform_registration_get, agentos_shadow_platform_registration_set, "shadow_plat_policy", shadow_plat_value);

#[tauri::command]
pub fn agentos_shadow_platform_registration_manage(app: AppHandle, action: String,
  agent: String, agents: String, registered: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = shadow_plat_manage(s, &action, &agent, &agents, &registered)?;
    shadow_plat_value(s, Some(last))
  })
}

#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn shadow_net_round69() {
    assert_eq!(shadow_net_verdict(20, 14), "shadow_endpoints");
    assert_eq!(shadow_net_verdict(20, 20), "endpoints_inventoried_all");
    let s = Store::open_memory().unwrap();
    let r = shadow_net_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "shadow_endpoints");
    let scan = shadow_net_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn shadow_oauth_round69() {
    assert_eq!(shadow_oauth_verdict(20, 14), "oauth_unreviewed");
    assert_eq!(shadow_oauth_verdict(20, 20), "oauth_reviewed_all");
    let s = Store::open_memory().unwrap();
    let r = shadow_oauth_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "oauth_unreviewed");
    let scan = shadow_oauth_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn shadow_spend_round69() {
    assert_eq!(shadow_spend_verdict(20, 14), "spend_untraced");
    assert_eq!(shadow_spend_verdict(20, 20), "spend_traced_all");
    let s = Store::open_memory().unwrap();
    let r = shadow_spend_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "spend_untraced");
    let scan = shadow_spend_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn shadow_amnesty_round69() {
    assert_eq!(shadow_amnesty_verdict(20, 14), "shadow_undeclared");
    assert_eq!(shadow_amnesty_verdict(20, 20), "declared_all");
    let s = Store::open_memory().unwrap();
    let r = shadow_amnesty_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "shadow_undeclared");
    let scan = shadow_amnesty_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn shadow_owner_round69() {
    assert_eq!(shadow_owner_verdict(20, 14), "ownerless_shadow");
    assert_eq!(shadow_owner_verdict(20, 20), "owned_all");
    let s = Store::open_memory().unwrap();
    let r = shadow_owner_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "ownerless_shadow");
    let scan = shadow_owner_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn shadow_risk_round69() {
    assert_eq!(shadow_risk_verdict(20, 14), "risk_unclassified");
    assert_eq!(shadow_risk_verdict(20, 20), "classified_all");
    let s = Store::open_memory().unwrap();
    let r = shadow_risk_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "risk_unclassified");
    let scan = shadow_risk_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn shadow_key_round69() {
    assert_eq!(shadow_key_verdict(20, 14), "personal_keys_live");
    assert_eq!(shadow_key_verdict(20, 20), "keys_migrated_all");
    let s = Store::open_memory().unwrap();
    let r = shadow_key_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "personal_keys_live");
    let scan = shadow_key_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn shadow_disp_round69() {
    assert_eq!(shadow_disp_verdict(20, 14), "disposition_pending");
    assert_eq!(shadow_disp_verdict(20, 20), "decided_all");
    let s = Store::open_memory().unwrap();
    let r = shadow_disp_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "disposition_pending");
    let scan = shadow_disp_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn shadow_cont_round69() {
    assert_eq!(shadow_cont_verdict(20, 14), "discovery_one_off");
    assert_eq!(shadow_cont_verdict(20, 20), "monitored_all");
    let s = Store::open_memory().unwrap();
    let r = shadow_cont_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "discovery_one_off");
    let scan = shadow_cont_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn shadow_plat_round69() {
    assert_eq!(shadow_plat_verdict(20, 14), "platform_shadow_live");
    assert_eq!(shadow_plat_verdict(20, 20), "registered_all");
    let s = Store::open_memory().unwrap();
    let r = shadow_plat_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "platform_shadow_live");
    let scan = shadow_plat_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
