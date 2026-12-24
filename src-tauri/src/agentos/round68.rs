//! 第68轮（2026-12-24，§70 十项）：退役评审、凭据吊销、触发器移除、记忆归档、下游通知、软删恢复窗、无实例确认、替代迁移、审计留存、僵尸清理。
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

// ---------- §70-1 退役评审 ----------
/// 退役评审判定（纯逻辑）。
pub fn retire_review_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "retirement_unreviewed" }
  else if rate < 0.98 { "retirement_review_partial" }
  else { "retirement_reviewed_all" }
}
value_fn!(retire_review_value, "retire_review_policy",
  "SELECT agent, agents, reviewed,verdict \
   FROM retire_review_cadences ORDER BY created_at_ms DESC LIMIT 40",
  "退役评审", "退役评审未启用");
fn retire_review_manage(s: &Store, action: &str, agent: &str, agents: &str, reviewed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(agents, 0).max(0);
      let b = pi(reviewed, 0).max(0);
      let verdict = retire_review_verdict(a, b);
      s.conn.execute(
        "INSERT INTO retire_review_cadences VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("退役评审 {} → {}", agent,
          match verdict {
            "retirement_unreviewed" => "⛔ 未评审",
            "retirement_review_partial" => "⚠️ 评审不全",
            "retirement_reviewed_all" => "✅ 全评审",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM retire_review_cadences")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("retirement_reviewed_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("退役评审扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_retire_review_cadence_get, agentos_retire_review_cadence_set, "retire_review_policy", retire_review_value);

#[tauri::command]
pub fn agentos_retire_review_cadence_manage(app: AppHandle, action: String,
  agent: String, agents: String, reviewed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = retire_review_manage(s, &action, &agent, &agents, &reviewed)?;
    retire_review_value(s, Some(last))
  })
}

// ---------- §70-2 凭据吊销 ----------
/// 凭据吊销判定（纯逻辑）。
pub fn retire_cred_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "credentials_live" }
  else if rate < 0.98 { "credentials_partly_revoked" }
  else { "credentials_revoked_all" }
}
value_fn!(retire_cred_value, "retire_cred_policy",
  "SELECT agent, credentials, revoked,verdict \
   FROM retire_credential_revokes ORDER BY created_at_ms DESC LIMIT 40",
  "凭据吊销", "凭据吊销未启用");
fn retire_cred_manage(s: &Store, action: &str, agent: &str, credentials: &str, revoked: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(credentials, 0).max(0);
      let b = pi(revoked, 0).max(0);
      let verdict = retire_cred_verdict(a, b);
      s.conn.execute(
        "INSERT INTO retire_credential_revokes VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("凭据吊销 {} → {}", agent,
          match verdict {
            "credentials_live" => "⛔ 凭据仍活",
            "credentials_partly_revoked" => "⚠️ 吊销不全",
            "credentials_revoked_all" => "✅ 全吊销",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM retire_credential_revokes")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("credentials_revoked_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("凭据吊销扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_retire_credential_revoke_get, agentos_retire_credential_revoke_set, "retire_cred_policy", retire_cred_value);

#[tauri::command]
pub fn agentos_retire_credential_revoke_manage(app: AppHandle, action: String,
  agent: String, credentials: String, revoked: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = retire_cred_manage(s, &action, &agent, &credentials, &revoked)?;
    retire_cred_value(s, Some(last))
  })
}

// ---------- §70-3 触发器移除 ----------
/// 触发器移除判定（纯逻辑）。
pub fn retire_trigger_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "triggers_live" }
  else if rate < 0.98 { "triggers_partly_removed" }
  else { "triggers_removed_all" }
}
value_fn!(retire_trigger_value, "retire_trigger_policy",
  "SELECT agent, triggers, removed,verdict \
   FROM retire_trigger_removals ORDER BY created_at_ms DESC LIMIT 40",
  "触发器移除", "触发器移除未启用");
fn retire_trigger_manage(s: &Store, action: &str, agent: &str, triggers: &str, removed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(triggers, 0).max(0);
      let b = pi(removed, 0).max(0);
      let verdict = retire_trigger_verdict(a, b);
      s.conn.execute(
        "INSERT INTO retire_trigger_removals VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("触发器移除 {} → {}", agent,
          match verdict {
            "triggers_live" => "⛔ 触发仍活",
            "triggers_partly_removed" => "⚠️ 移除不全",
            "triggers_removed_all" => "✅ 全移除",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM retire_trigger_removals")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("triggers_removed_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("触发器移除扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_retire_trigger_removal_get, agentos_retire_trigger_removal_set, "retire_trigger_policy", retire_trigger_value);

#[tauri::command]
pub fn agentos_retire_trigger_removal_manage(app: AppHandle, action: String,
  agent: String, triggers: String, removed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = retire_trigger_manage(s, &action, &agent, &triggers, &removed)?;
    retire_trigger_value(s, Some(last))
  })
}

// ---------- §70-4 记忆归档 ----------
/// 记忆归档判定（纯逻辑）。
pub fn retire_memory_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "memory_unhandled" }
  else if rate < 0.98 { "memory_partly_archived" }
  else { "memory_archived_all" }
}
value_fn!(retire_memory_value, "retire_memory_policy",
  "SELECT agent, stores, archived,verdict \
   FROM retire_memory_archives ORDER BY created_at_ms DESC LIMIT 40",
  "记忆归档", "记忆归档未启用");
fn retire_memory_manage(s: &Store, action: &str, agent: &str, stores: &str, archived: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(stores, 0).max(0);
      let b = pi(archived, 0).max(0);
      let verdict = retire_memory_verdict(a, b);
      s.conn.execute(
        "INSERT INTO retire_memory_archives VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("记忆归档 {} → {}", agent,
          match verdict {
            "memory_unhandled" => "⛔ 记忆未处置",
            "memory_partly_archived" => "⚠️ 归档不全",
            "memory_archived_all" => "✅ 全归档",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM retire_memory_archives")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("memory_archived_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("记忆归档扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_retire_memory_archive_get, agentos_retire_memory_archive_set, "retire_memory_policy", retire_memory_value);

#[tauri::command]
pub fn agentos_retire_memory_archive_manage(app: AppHandle, action: String,
  agent: String, stores: String, archived: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = retire_memory_manage(s, &action, &agent, &stores, &archived)?;
    retire_memory_value(s, Some(last))
  })
}

// ---------- §70-5 下游通知 ----------
/// 下游通知判定（纯逻辑）。
pub fn retire_down_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "downstream_surprised" }
  else if rate < 0.98 { "downstream_partly_notified" }
  else { "downstream_notified_all" }
}
value_fn!(retire_down_value, "retire_down_policy",
  "SELECT agent, consumers, notified,verdict \
   FROM retire_downstream_notices ORDER BY created_at_ms DESC LIMIT 40",
  "下游通知", "下游通知未启用");
fn retire_down_manage(s: &Store, action: &str, agent: &str, consumers: &str, notified: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(consumers, 0).max(0);
      let b = pi(notified, 0).max(0);
      let verdict = retire_down_verdict(a, b);
      s.conn.execute(
        "INSERT INTO retire_downstream_notices VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("下游通知 {} → {}", agent,
          match verdict {
            "downstream_surprised" => "⛔ 下游未通知",
            "downstream_partly_notified" => "⚠️ 通知不全",
            "downstream_notified_all" => "✅ 全通知",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM retire_downstream_notices")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("downstream_notified_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("下游通知扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_retire_downstream_notice_get, agentos_retire_downstream_notice_set, "retire_down_policy", retire_down_value);

#[tauri::command]
pub fn agentos_retire_downstream_notice_manage(app: AppHandle, action: String,
  agent: String, consumers: String, notified: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = retire_down_manage(s, &action, &agent, &consumers, &notified)?;
    retire_down_value(s, Some(last))
  })
}

// ---------- §70-6 软删恢复窗 ----------
/// 软删恢复窗判定（纯逻辑）。
pub fn retire_soft_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "hard_deleted" }
  else if rate < 0.98 { "soft_delete_partial" }
  else { "soft_delete_all" }
}
value_fn!(retire_soft_value, "retire_soft_policy",
  "SELECT agent, agents, windowed,verdict \
   FROM retire_soft_delete_windows ORDER BY created_at_ms DESC LIMIT 40",
  "软删恢复窗", "软删恢复窗未启用");
fn retire_soft_manage(s: &Store, action: &str, agent: &str, agents: &str, windowed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(agents, 0).max(0);
      let b = pi(windowed, 0).max(0);
      let verdict = retire_soft_verdict(a, b);
      s.conn.execute(
        "INSERT INTO retire_soft_delete_windows VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("软删恢复窗 {} → {}", agent,
          match verdict {
            "hard_deleted" => "⛔ 直接硬删",
            "soft_delete_partial" => "⚠️ 恢复窗不全",
            "soft_delete_all" => "✅ 全软删",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM retire_soft_delete_windows")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("soft_delete_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("软删恢复窗扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_retire_soft_delete_window_get, agentos_retire_soft_delete_window_set, "retire_soft_policy", retire_soft_value);

#[tauri::command]
pub fn agentos_retire_soft_delete_window_manage(app: AppHandle, action: String,
  agent: String, agents: String, windowed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = retire_soft_manage(s, &action, &agent, &agents, &windowed)?;
    retire_soft_value(s, Some(last))
  })
}

// ---------- §70-7 无实例确认 ----------
/// 无实例确认判定（纯逻辑）。
pub fn retire_inst_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "instances_running" }
  else if rate < 0.98 { "instances_partly_stopped" }
  else { "instances_stopped_all" }
}
value_fn!(retire_inst_value, "retire_inst_policy",
  "SELECT agent, instances, stopped,verdict \
   FROM retire_instance_confirms ORDER BY created_at_ms DESC LIMIT 40",
  "无实例确认", "无实例确认未启用");
fn retire_inst_manage(s: &Store, action: &str, agent: &str, instances: &str, stopped: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(instances, 0).max(0);
      let b = pi(stopped, 0).max(0);
      let verdict = retire_inst_verdict(a, b);
      s.conn.execute(
        "INSERT INTO retire_instance_confirms VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("无实例确认 {} → {}", agent,
          match verdict {
            "instances_running" => "⛔ 实例仍跑",
            "instances_partly_stopped" => "⚠️ 停止不全",
            "instances_stopped_all" => "✅ 全停止",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM retire_instance_confirms")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("instances_stopped_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("无实例确认扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_retire_instance_confirm_get, agentos_retire_instance_confirm_set, "retire_inst_policy", retire_inst_value);

#[tauri::command]
pub fn agentos_retire_instance_confirm_manage(app: AppHandle, action: String,
  agent: String, instances: String, stopped: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = retire_inst_manage(s, &action, &agent, &instances, &stopped)?;
    retire_inst_value(s, Some(last))
  })
}

// ---------- §70-8 替代迁移 ----------
/// 替代迁移判定（纯逻辑）。
pub fn retire_migr_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "replacement_unmigrated" }
  else if rate < 0.98 { "migration_partial" }
  else { "migrated_all" }
}
value_fn!(retire_migr_value, "retire_migr_policy",
  "SELECT agent, agents, migrated,verdict \
   FROM retire_replacement_migrations ORDER BY created_at_ms DESC LIMIT 40",
  "替代迁移", "替代迁移未启用");
fn retire_migr_manage(s: &Store, action: &str, agent: &str, agents: &str, migrated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(agents, 0).max(0);
      let b = pi(migrated, 0).max(0);
      let verdict = retire_migr_verdict(a, b);
      s.conn.execute(
        "INSERT INTO retire_replacement_migrations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("替代迁移 {} → {}", agent,
          match verdict {
            "replacement_unmigrated" => "⛔ 未迁移",
            "migration_partial" => "⚠️ 迁移不全",
            "migrated_all" => "✅ 全迁移",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM retire_replacement_migrations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("migrated_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("替代迁移扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_retire_replacement_migration_get, agentos_retire_replacement_migration_set, "retire_migr_policy", retire_migr_value);

#[tauri::command]
pub fn agentos_retire_replacement_migration_manage(app: AppHandle, action: String,
  agent: String, agents: String, migrated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = retire_migr_manage(s, &action, &agent, &agents, &migrated)?;
    retire_migr_value(s, Some(last))
  })
}

// ---------- §70-9 审计留存 ----------
/// 审计留存判定（纯逻辑）。
pub fn retire_arch_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "audit_purged_early" }
  else if rate < 0.98 { "retention_partial" }
  else { "retained_all" }
}
value_fn!(retire_arch_value, "retire_arch_policy",
  "SELECT agent, records, retained,verdict \
   FROM retire_audit_retentions ORDER BY created_at_ms DESC LIMIT 40",
  "审计留存", "审计留存未启用");
fn retire_arch_manage(s: &Store, action: &str, agent: &str, records: &str, retained: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(records, 0).max(0);
      let b = pi(retained, 0).max(0);
      let verdict = retire_arch_verdict(a, b);
      s.conn.execute(
        "INSERT INTO retire_audit_retentions VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("审计留存 {} → {}", agent,
          match verdict {
            "audit_purged_early" => "⛔ 过早清除",
            "retention_partial" => "⚠️ 留存不全",
            "retained_all" => "✅ 全留存",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM retire_audit_retentions")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("retained_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("审计留存扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_retire_audit_retention_get, agentos_retire_audit_retention_set, "retire_arch_policy", retire_arch_value);

#[tauri::command]
pub fn agentos_retire_audit_retention_manage(app: AppHandle, action: String,
  agent: String, records: String, retained: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = retire_arch_manage(s, &action, &agent, &records, &retained)?;
    retire_arch_value(s, Some(last))
  })
}

// ---------- §70-10 僵尸清理 ----------
/// 僵尸清理判定（纯逻辑）。
pub fn retire_zombie_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "zombies_active" }
  else if rate < 0.98 { "zombies_partly_disabled" }
  else { "zombies_disabled_all" }
}
value_fn!(retire_zombie_value, "retire_zombie_policy",
  "SELECT agent, stale, disabled,verdict \
   FROM retire_zombie_cleanups ORDER BY created_at_ms DESC LIMIT 40",
  "僵尸清理", "僵尸清理未启用");
fn retire_zombie_manage(s: &Store, action: &str, agent: &str, stale: &str, disabled: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(stale, 0).max(0);
      let b = pi(disabled, 0).max(0);
      let verdict = retire_zombie_verdict(a, b);
      s.conn.execute(
        "INSERT INTO retire_zombie_cleanups VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("僵尸清理 {} → {}", agent,
          match verdict {
            "zombies_active" => "⛔ 僵尸仍活",
            "zombies_partly_disabled" => "⚠️ 停用不全",
            "zombies_disabled_all" => "✅ 全停用",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM retire_zombie_cleanups")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("zombies_disabled_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("僵尸清理扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_retire_zombie_cleanup_get, agentos_retire_zombie_cleanup_set, "retire_zombie_policy", retire_zombie_value);

#[tauri::command]
pub fn agentos_retire_zombie_cleanup_manage(app: AppHandle, action: String,
  agent: String, stale: String, disabled: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = retire_zombie_manage(s, &action, &agent, &stale, &disabled)?;
    retire_zombie_value(s, Some(last))
  })
}

#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn retire_review_round68() {
    assert_eq!(retire_review_verdict(20, 14), "retirement_unreviewed");
    assert_eq!(retire_review_verdict(20, 20), "retirement_reviewed_all");
    let s = Store::open_memory().unwrap();
    let r = retire_review_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "retirement_unreviewed");
    let scan = retire_review_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn retire_cred_round68() {
    assert_eq!(retire_cred_verdict(20, 14), "credentials_live");
    assert_eq!(retire_cred_verdict(20, 20), "credentials_revoked_all");
    let s = Store::open_memory().unwrap();
    let r = retire_cred_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "credentials_live");
    let scan = retire_cred_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn retire_trigger_round68() {
    assert_eq!(retire_trigger_verdict(20, 14), "triggers_live");
    assert_eq!(retire_trigger_verdict(20, 20), "triggers_removed_all");
    let s = Store::open_memory().unwrap();
    let r = retire_trigger_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "triggers_live");
    let scan = retire_trigger_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn retire_memory_round68() {
    assert_eq!(retire_memory_verdict(20, 14), "memory_unhandled");
    assert_eq!(retire_memory_verdict(20, 20), "memory_archived_all");
    let s = Store::open_memory().unwrap();
    let r = retire_memory_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "memory_unhandled");
    let scan = retire_memory_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn retire_down_round68() {
    assert_eq!(retire_down_verdict(20, 14), "downstream_surprised");
    assert_eq!(retire_down_verdict(20, 20), "downstream_notified_all");
    let s = Store::open_memory().unwrap();
    let r = retire_down_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "downstream_surprised");
    let scan = retire_down_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn retire_soft_round68() {
    assert_eq!(retire_soft_verdict(20, 14), "hard_deleted");
    assert_eq!(retire_soft_verdict(20, 20), "soft_delete_all");
    let s = Store::open_memory().unwrap();
    let r = retire_soft_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "hard_deleted");
    let scan = retire_soft_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn retire_inst_round68() {
    assert_eq!(retire_inst_verdict(20, 14), "instances_running");
    assert_eq!(retire_inst_verdict(20, 20), "instances_stopped_all");
    let s = Store::open_memory().unwrap();
    let r = retire_inst_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "instances_running");
    let scan = retire_inst_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn retire_migr_round68() {
    assert_eq!(retire_migr_verdict(20, 14), "replacement_unmigrated");
    assert_eq!(retire_migr_verdict(20, 20), "migrated_all");
    let s = Store::open_memory().unwrap();
    let r = retire_migr_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "replacement_unmigrated");
    let scan = retire_migr_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn retire_arch_round68() {
    assert_eq!(retire_arch_verdict(20, 14), "audit_purged_early");
    assert_eq!(retire_arch_verdict(20, 20), "retained_all");
    let s = Store::open_memory().unwrap();
    let r = retire_arch_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "audit_purged_early");
    let scan = retire_arch_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn retire_zombie_round68() {
    assert_eq!(retire_zombie_verdict(20, 14), "zombies_active");
    assert_eq!(retire_zombie_verdict(20, 20), "zombies_disabled_all");
    let s = Store::open_memory().unwrap();
    let r = retire_zombie_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "zombies_active");
    let scan = retire_zombie_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
