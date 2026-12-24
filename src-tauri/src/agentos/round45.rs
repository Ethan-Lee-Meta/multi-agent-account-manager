//! 第四十五轮（2026-12-24，§47 十项）：职责分离自批、临时凭据作用域、决策权利分级、工具风险分级登记、干跑默认、红队月度包、影子金丝雀路径、成本每结果、轨迹三十秒定位、评测首日就绪。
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


// ---------- §47-1 职责分离自批 ----------
/// 职责分离自批判定（纯逻辑）。
pub fn sepduty_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "self_approval" }
  else if rate < 0.98 { "review_partial" }
  else { "duties_separated" }
}
value_fn!(sepduty_value, "sepduty_policy",
  "SELECT workflow, artifacts, independent_review,verdict \
   FROM separation_of_duties ORDER BY created_at_ms DESC LIMIT 40",
  "职责分离自批", "职责分离自批未启用");
fn sepduty_manage(s: &Store, action: &str, workflow: &str, artifacts: &str, independent_review: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if workflow.trim().is_empty() {
        return Err("工作流不能为空".into());
      }
      let a = pi(artifacts, 0).max(0);
      let b = pi(independent_review, 0).max(0);
      let verdict = sepduty_verdict(a, b);
      s.conn.execute(
        "INSERT INTO separation_of_duties VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), workflow, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("职责分离自批 {} → {}", workflow,
          match verdict {
            "self_approval" => "⛔ 自产自批",
            "review_partial" => "⚠️ 复核不全",
            "duties_separated" => "✅ 职责分离",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM separation_of_duties")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("duties_separated")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("职责分离自批扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_separation_of_duties_get, agentos_separation_of_duties_set, "sepduty_policy", sepduty_value);

#[tauri::command]
pub fn agentos_separation_of_duties_manage(app: AppHandle, action: String,
  workflow: String, artifacts: String, independent_review: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sepduty_manage(s, &action, &workflow, &artifacts, &independent_review)?;
    sepduty_value(s, Some(last))
  })
}

// ---------- §47-2 临时凭据作用域 ----------
/// 临时凭据作用域判定（纯逻辑）。
pub fn tempcred_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "credentials_overbroad" }
  else if rate < 0.98 { "scoping_partial" }
  else { "credentials_scoped" }
}
value_fn!(tempcred_value, "tempcred_policy",
  "SELECT service, credentials, scoped,verdict \
   FROM scoped_temp_credentials ORDER BY created_at_ms DESC LIMIT 40",
  "临时凭据作用域", "临时凭据作用域未启用");
fn tempcred_manage(s: &Store, action: &str, service: &str, credentials: &str, scoped: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if service.trim().is_empty() {
        return Err("服务不能为空".into());
      }
      let a = pi(credentials, 0).max(0);
      let b = pi(scoped, 0).max(0);
      let verdict = tempcred_verdict(a, b);
      s.conn.execute(
        "INSERT INTO scoped_temp_credentials VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), service, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("临时凭据作用域 {} → {}", service,
          match verdict {
            "credentials_overbroad" => "⛔ 凭据过宽",
            "scoping_partial" => "⚠️ 作用域不全",
            "credentials_scoped" => "✅ 凭据收窄",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM scoped_temp_credentials")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("credentials_scoped")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("临时凭据作用域扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_scoped_temp_credential_get, agentos_scoped_temp_credential_set, "tempcred_policy", tempcred_value);

#[tauri::command]
pub fn agentos_scoped_temp_credential_manage(app: AppHandle, action: String,
  service: String, credentials: String, scoped: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = tempcred_manage(s, &action, &service, &credentials, &scoped)?;
    tempcred_value(s, Some(last))
  })
}

// ---------- §47-3 决策权利分级 ----------
/// 决策权利分级判定（纯逻辑）。
pub fn decisionrights_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "autonomy_ungraded" }
  else if rate < 0.95 { "grading_partial" }
  else { "rights_tiered" }
}
value_fn!(decisionrights_value, "decisionrights_policy",
  "SELECT product, decisions, tiered,verdict \
   FROM decision_rights ORDER BY created_at_ms DESC LIMIT 40",
  "决策权利分级", "决策权利分级未启用");
fn decisionrights_manage(s: &Store, action: &str, product: &str, decisions: &str, tiered: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if product.trim().is_empty() {
        return Err("产品不能为空".into());
      }
      let a = pi(decisions, 0).max(0);
      let b = pi(tiered, 0).max(0);
      let verdict = decisionrights_verdict(a, b);
      s.conn.execute(
        "INSERT INTO decision_rights VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), product, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("决策权利分级 {} → {}", product,
          match verdict {
            "autonomy_ungraded" => "⛔ 自主未分级",
            "grading_partial" => "⚠️ 分级不全",
            "rights_tiered" => "✅ 权利分级",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM decision_rights")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("rights_tiered")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("决策权利分级扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_decision_rights_get, agentos_decision_rights_set, "decisionrights_policy", decisionrights_value);

#[tauri::command]
pub fn agentos_decision_rights_manage(app: AppHandle, action: String,
  product: String, decisions: String, tiered: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = decisionrights_manage(s, &action, &product, &decisions, &tiered)?;
    decisionrights_value(s, Some(last))
  })
}

// ---------- §47-4 工具风险分级登记 ----------
/// 工具风险分级登记判定（纯逻辑）。
pub fn toolrisktier_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "tools_untiered" }
  else if rate < 0.98 { "tiering_partial" }
  else { "tools_tiered" }
}
value_fn!(toolrisktier_value, "toolrisktier_policy",
  "SELECT registry, tools, tiered,verdict \
   FROM tool_risk_tierings ORDER BY created_at_ms DESC LIMIT 40",
  "工具风险分级登记", "工具风险分级登记未启用");
fn toolrisktier_manage(s: &Store, action: &str, registry: &str, tools: &str, tiered: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if registry.trim().is_empty() {
        return Err("注册表不能为空".into());
      }
      let a = pi(tools, 0).max(0);
      let b = pi(tiered, 0).max(0);
      let verdict = toolrisktier_verdict(a, b);
      s.conn.execute(
        "INSERT INTO tool_risk_tierings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), registry, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("工具风险分级登记 {} → {}", registry,
          match verdict {
            "tools_untiered" => "⛔ 工具未分级",
            "tiering_partial" => "⚠️ 分级不全",
            "tools_tiered" => "✅ 工具已分级",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM tool_risk_tierings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("tools_tiered")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("工具风险分级登记扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_tool_risk_tiering_get, agentos_tool_risk_tiering_set, "toolrisktier_policy", toolrisktier_value);

#[tauri::command]
pub fn agentos_tool_risk_tiering_manage(app: AppHandle, action: String,
  registry: String, tools: String, tiered: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = toolrisktier_manage(s, &action, &registry, &tools, &tiered)?;
    toolrisktier_value(s, Some(last))
  })
}

// ---------- §47-5 干跑默认 ----------
/// 干跑默认判定（纯逻辑）。
pub fn dryrundefault_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "live_by_default" }
  else if rate < 0.95 { "dryrun_partial" }
  else { "dryrun_default" }
}
value_fn!(dryrundefault_value, "dryrundefault_policy",
  "SELECT service, mutating_tools, dry_run,verdict \
   FROM dry_run_defaults ORDER BY created_at_ms DESC LIMIT 40",
  "干跑默认", "干跑默认未启用");
fn dryrundefault_manage(s: &Store, action: &str, service: &str, mutating_tools: &str, dry_run: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if service.trim().is_empty() {
        return Err("服务不能为空".into());
      }
      let a = pi(mutating_tools, 0).max(0);
      let b = pi(dry_run, 0).max(0);
      let verdict = dryrundefault_verdict(a, b);
      s.conn.execute(
        "INSERT INTO dry_run_defaults VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), service, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("干跑默认 {} → {}", service,
          match verdict {
            "live_by_default" => "⛔ 默认真执行",
            "dryrun_partial" => "⚠️ 干跑不全",
            "dryrun_default" => "✅ 干跑默认",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM dry_run_defaults")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("dryrun_default")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("干跑默认扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_dry_run_default_get, agentos_dry_run_default_set, "dryrundefault_policy", dryrundefault_value);

#[tauri::command]
pub fn agentos_dry_run_default_manage(app: AppHandle, action: String,
  service: String, mutating_tools: String, dry_run: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = dryrundefault_manage(s, &action, &service, &mutating_tools, &dry_run)?;
    dryrundefault_value(s, Some(last))
  })
}

// ---------- §47-6 红队月度包 ----------
/// 红队月度包判定（纯逻辑）。
pub fn redteammonthly_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "redteam_stale" }
  else if rate < 0.95 { "redteam_irregular" }
  else { "redteam_current" }
}
value_fn!(redteammonthly_value, "redteammonthly_policy",
  "SELECT agent, months, executed,verdict \
   FROM red_team_cadences ORDER BY created_at_ms DESC LIMIT 40",
  "红队月度包", "红队月度包未启用");
fn redteammonthly_manage(s: &Store, action: &str, agent: &str, months: &str, executed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(months, 0).max(0);
      let b = pi(executed, 0).max(0);
      let verdict = redteammonthly_verdict(a, b);
      s.conn.execute(
        "INSERT INTO red_team_cadences VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("红队月度包 {} → {}", agent,
          match verdict {
            "redteam_stale" => "⛔ 红队过期",
            "redteam_irregular" => "⚠️ 执行不规律",
            "redteam_current" => "✅ 红队按期",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM red_team_cadences")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("redteam_current")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("红队月度包扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_red_team_cadence_get, agentos_red_team_cadence_set, "redteammonthly_policy", redteammonthly_value);

#[tauri::command]
pub fn agentos_red_team_cadence_manage(app: AppHandle, action: String,
  agent: String, months: String, executed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = redteammonthly_manage(s, &action, &agent, &months, &executed)?;
    redteammonthly_value(s, Some(last))
  })
}

// ---------- §47-7 影子金丝雀路径 ----------
/// 影子金丝雀路径判定（纯逻辑）。
pub fn shadowcanary_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "shadow_skipped" }
  else if rate < 0.95 { "staging_partial" }
  else { "staged_release" }
}
value_fn!(shadowcanary_value, "shadowcanary_policy",
  "SELECT service, releases, staged,verdict \
   FROM shadow_canary_paths ORDER BY created_at_ms DESC LIMIT 40",
  "影子金丝雀路径", "影子金丝雀路径未启用");
fn shadowcanary_manage(s: &Store, action: &str, service: &str, releases: &str, staged: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if service.trim().is_empty() {
        return Err("服务不能为空".into());
      }
      let a = pi(releases, 0).max(0);
      let b = pi(staged, 0).max(0);
      let verdict = shadowcanary_verdict(a, b);
      s.conn.execute(
        "INSERT INTO shadow_canary_paths VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), service, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("影子金丝雀路径 {} → {}", service,
          match verdict {
            "shadow_skipped" => "⛔ 跳过影子",
            "staging_partial" => "⚠️ 分阶段不全",
            "staged_release" => "✅ 分阶段发布",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM shadow_canary_paths")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("staged_release")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("影子金丝雀路径扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_shadow_canary_path_get, agentos_shadow_canary_path_set, "shadowcanary_policy", shadowcanary_value);

#[tauri::command]
pub fn agentos_shadow_canary_path_manage(app: AppHandle, action: String,
  service: String, releases: String, staged: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = shadowcanary_manage(s, &action, &service, &releases, &staged)?;
    shadowcanary_value(s, Some(last))
  })
}

// ---------- §47-8 成本每结果 ----------
/// 成本每结果判定（纯逻辑）。
pub fn costoutcome_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.6 { "cost_unattributed" }
  else if rate < 0.9 { "attribution_partial" }
  else { "cost_attributed" }
}
value_fn!(costoutcome_value, "costoutcome_policy",
  "SELECT product, outcomes, attributed,verdict \
   FROM cost_per_outcomes ORDER BY created_at_ms DESC LIMIT 40",
  "成本每结果", "成本每结果未启用");
fn costoutcome_manage(s: &Store, action: &str, product: &str, outcomes: &str, attributed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if product.trim().is_empty() {
        return Err("产品不能为空".into());
      }
      let a = pi(outcomes, 0).max(0);
      let b = pi(attributed, 0).max(0);
      let verdict = costoutcome_verdict(a, b);
      s.conn.execute(
        "INSERT INTO cost_per_outcomes VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), product, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("成本每结果 {} → {}", product,
          match verdict {
            "cost_unattributed" => "⛔ 成本无归因",
            "attribution_partial" => "⚠️ 归因不全",
            "cost_attributed" => "✅ 成本可归因",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cost_per_outcomes")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("cost_attributed")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("成本每结果扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_cost_per_outcome_get, agentos_cost_per_outcome_set, "costoutcome_policy", costoutcome_value);

#[tauri::command]
pub fn agentos_cost_per_outcome_manage(app: AppHandle, action: String,
  product: String, outcomes: String, attributed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = costoutcome_manage(s, &action, &product, &outcomes, &attributed)?;
    costoutcome_value(s, Some(last))
  })
}

// ---------- §47-9 轨迹三十秒定位 ----------
/// 轨迹三十秒定位判定（纯逻辑）。
pub fn trace30s_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "traces_unfindable" }
  else if rate < 0.95 { "lookup_slow" }
  else { "traces_instant" }
}
value_fn!(trace30s_value, "trace30s_policy",
  "SELECT service, incidents, located_fast,verdict \
   FROM trace_lookup_speeds ORDER BY created_at_ms DESC LIMIT 40",
  "轨迹三十秒定位", "轨迹三十秒定位未启用");
fn trace30s_manage(s: &Store, action: &str, service: &str, incidents: &str, located_fast: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if service.trim().is_empty() {
        return Err("服务不能为空".into());
      }
      let a = pi(incidents, 0).max(0);
      let b = pi(located_fast, 0).max(0);
      let verdict = trace30s_verdict(a, b);
      s.conn.execute(
        "INSERT INTO trace_lookup_speeds VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), service, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("轨迹三十秒定位 {} → {}", service,
          match verdict {
            "traces_unfindable" => "⛔ 轨迹找不到",
            "lookup_slow" => "⚠️ 定位偏慢",
            "traces_instant" => "✅ 秒级定位",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM trace_lookup_speeds")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("traces_instant")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("轨迹三十秒定位扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_trace_lookup_speed_get, agentos_trace_lookup_speed_set, "trace30s_policy", trace30s_value);

#[tauri::command]
pub fn agentos_trace_lookup_speed_manage(app: AppHandle, action: String,
  service: String, incidents: String, located_fast: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = trace30s_manage(s, &action, &service, &incidents, &located_fast)?;
    trace30s_value(s, Some(last))
  })
}

// ---------- §47-10 评测首日就绪 ----------
/// 评测首日就绪判定（纯逻辑）。
pub fn evaldayone_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "eval_afterthought" }
  else if rate < 0.95 { "eval_partial" }
  else { "eval_day_one" }
}
value_fn!(evaldayone_value, "evaldayone_policy",
  "SELECT product, launches, eval_ready,verdict \
   FROM eval_harness_dayones ORDER BY created_at_ms DESC LIMIT 40",
  "评测首日就绪", "评测首日就绪未启用");
fn evaldayone_manage(s: &Store, action: &str, product: &str, launches: &str, eval_ready: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if product.trim().is_empty() {
        return Err("产品不能为空".into());
      }
      let a = pi(launches, 0).max(0);
      let b = pi(eval_ready, 0).max(0);
      let verdict = evaldayone_verdict(a, b);
      s.conn.execute(
        "INSERT INTO eval_harness_dayones VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), product, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("评测首日就绪 {} → {}", product,
          match verdict {
            "eval_afterthought" => "⛔ 评测后补",
            "eval_partial" => "⚠️ 评测不全",
            "eval_day_one" => "✅ 首日就绪",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM eval_harness_dayones")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("eval_day_one")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("评测首日就绪扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_eval_harness_dayone_get, agentos_eval_harness_dayone_set, "evaldayone_policy", evaldayone_value);

#[tauri::command]
pub fn agentos_eval_harness_dayone_manage(app: AppHandle, action: String,
  product: String, launches: String, eval_ready: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = evaldayone_manage(s, &action, &product, &launches, &eval_ready)?;
    evaldayone_value(s, Some(last))
  })
}

#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn sepduty_round45() {
    assert_eq!(sepduty_verdict(20, 10), "self_approval");
    assert_eq!(sepduty_verdict(20, 20), "duties_separated");
    let s = Store::open_memory().unwrap();
    let r = sepduty_manage(&s, "audit", "x", "20", "10").unwrap();
    assert_eq!(r["verdict"], "self_approval");
    let scan = sepduty_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn tempcred_round45() {
    assert_eq!(tempcred_verdict(20, 11), "credentials_overbroad");
    assert_eq!(tempcred_verdict(20, 20), "credentials_scoped");
    let s = Store::open_memory().unwrap();
    let r = tempcred_manage(&s, "audit", "x", "20", "11").unwrap();
    assert_eq!(r["verdict"], "credentials_overbroad");
    let scan = tempcred_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn decisionrights_round45() {
    assert_eq!(decisionrights_verdict(20, 9), "autonomy_ungraded");
    assert_eq!(decisionrights_verdict(20, 20), "rights_tiered");
    let s = Store::open_memory().unwrap();
    let r = decisionrights_manage(&s, "audit", "x", "20", "9").unwrap();
    assert_eq!(r["verdict"], "autonomy_ungraded");
    let scan = decisionrights_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn toolrisktier_round45() {
    assert_eq!(toolrisktier_verdict(30, 15), "tools_untiered");
    assert_eq!(toolrisktier_verdict(30, 30), "tools_tiered");
    let s = Store::open_memory().unwrap();
    let r = toolrisktier_manage(&s, "audit", "x", "30", "15").unwrap();
    assert_eq!(r["verdict"], "tools_untiered");
    let scan = toolrisktier_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn dryrundefault_round45() {
    assert_eq!(dryrundefault_verdict(20, 8), "live_by_default");
    assert_eq!(dryrundefault_verdict(20, 20), "dryrun_default");
    let s = Store::open_memory().unwrap();
    let r = dryrundefault_manage(&s, "audit", "x", "20", "8").unwrap();
    assert_eq!(r["verdict"], "live_by_default");
    let scan = dryrundefault_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn redteammonthly_round45() {
    assert_eq!(redteammonthly_verdict(12, 5), "redteam_stale");
    assert_eq!(redteammonthly_verdict(12, 12), "redteam_current");
    let s = Store::open_memory().unwrap();
    let r = redteammonthly_manage(&s, "audit", "x", "12", "5").unwrap();
    assert_eq!(r["verdict"], "redteam_stale");
    let scan = redteammonthly_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn shadowcanary_round45() {
    assert_eq!(shadowcanary_verdict(20, 9), "shadow_skipped");
    assert_eq!(shadowcanary_verdict(20, 20), "staged_release");
    let s = Store::open_memory().unwrap();
    let r = shadowcanary_manage(&s, "audit", "x", "20", "9").unwrap();
    assert_eq!(r["verdict"], "shadow_skipped");
    let scan = shadowcanary_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn costoutcome_round45() {
    assert_eq!(costoutcome_verdict(30, 12), "cost_unattributed");
    assert_eq!(costoutcome_verdict(30, 30), "cost_attributed");
    let s = Store::open_memory().unwrap();
    let r = costoutcome_manage(&s, "audit", "x", "30", "12").unwrap();
    assert_eq!(r["verdict"], "cost_unattributed");
    let scan = costoutcome_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn trace30s_round45() {
    assert_eq!(trace30s_verdict(20, 9), "traces_unfindable");
    assert_eq!(trace30s_verdict(20, 20), "traces_instant");
    let s = Store::open_memory().unwrap();
    let r = trace30s_manage(&s, "audit", "x", "20", "9").unwrap();
    assert_eq!(r["verdict"], "traces_unfindable");
    let scan = trace30s_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn evaldayone_round45() {
    assert_eq!(evaldayone_verdict(20, 8), "eval_afterthought");
    assert_eq!(evaldayone_verdict(20, 20), "eval_day_one");
    let s = Store::open_memory().unwrap();
    let r = evaldayone_manage(&s, "audit", "x", "20", "8").unwrap();
    assert_eq!(r["verdict"], "eval_afterthought");
    let scan = evaldayone_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
