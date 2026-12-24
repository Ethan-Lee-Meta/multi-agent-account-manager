//! 第108轮（2026-12-24，§110 十项）：模式身份声明、逐级升级链、读方先行、传递兼容、用户配置保留、迁移回执、破坏性变更分级、兼容矩阵、弃用窗口、迁移回滚。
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


// ---------- §110-1 模式身份声明 ----------
/// 模式身份声明判定（纯逻辑）。
pub fn mg_schemaid_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mg_schemaid_value, "mg_schemaid_policy",
  "SELECT agent, artifacts, declared,verdict \
   FROM mg_schema_identity_declares ORDER BY created_at_ms DESC LIMIT 40",
  "模式身份声明", "模式身份声明未启用");
fn mg_schemaid_manage(s: &Store, action: &str, agent: &str, artifacts: &str, declared: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(artifacts, 0).max(0);
      let b = pi(declared, 0).max(0);
      let verdict = mg_schemaid_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mg_schema_identity_declares VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("模式身份声明 {} → {}", agent,
          match verdict {
            "bad" => "不知产物哪版",
            "mid" => "声明覆盖不全",
            "good" => "模式声明完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mg_schema_identity_declares")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("模式身份声明扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mg_schema_identity_declare_get, agentos_mg_schema_identity_declare_set, "mg_schemaid_policy", mg_schemaid_value);

#[tauri::command]
pub fn agentos_mg_schema_identity_declare_manage(app: AppHandle, action: String,
  agent: String, artifacts: String, declared: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mg_schemaid_manage(s, &action, &agent, &artifacts, &declared)?;
    mg_schemaid_value(s, Some(last))
  })
}


// ---------- §110-2 逐级升级链 ----------
/// 逐级升级链判定（纯逻辑）。
pub fn mg_upcast_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mg_upcast_value, "mg_upcast_policy",
  "SELECT agent, artifacts, upcasted,verdict \
   FROM mg_upcast_chain_migrations ORDER BY created_at_ms DESC LIMIT 40",
  "逐级升级链", "逐级升级链未启用");
fn mg_upcast_manage(s: &Store, action: &str, agent: &str, artifacts: &str, upcasted: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(artifacts, 0).max(0);
      let b = pi(upcasted, 0).max(0);
      let verdict = mg_upcast_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mg_upcast_chain_migrations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("逐级升级链 {} → {}", agent,
          match verdict {
            "bad" => "跳级迁移改语义",
            "mid" => "升级覆盖不全",
            "good" => "升级链完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mg_upcast_chain_migrations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("逐级升级链扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mg_upcast_chain_migration_get, agentos_mg_upcast_chain_migration_set, "mg_upcast_policy", mg_upcast_value);

#[tauri::command]
pub fn agentos_mg_upcast_chain_migration_manage(app: AppHandle, action: String,
  agent: String, artifacts: String, upcasted: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mg_upcast_manage(s, &action, &agent, &artifacts, &upcasted)?;
    mg_upcast_value(s, Some(last))
  })
}


// ---------- §110-3 读方先行 ----------
/// 读方先行判定（纯逻辑）。
pub fn mg_readerfirst_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mg_readerfirst_value, "mg_readerfirst_policy",
  "SELECT agent, rollouts, readerfirst,verdict \
   FROM mg_reader_first_rollouts ORDER BY created_at_ms DESC LIMIT 40",
  "读方先行", "读方先行未启用");
fn mg_readerfirst_manage(s: &Store, action: &str, agent: &str, rollouts: &str, readerfirst: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(rollouts, 0).max(0);
      let b = pi(readerfirst, 0).max(0);
      let verdict = mg_readerfirst_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mg_reader_first_rollouts VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("读方先行 {} → {}", agent,
          match verdict {
            "bad" => "写新版读方不识",
            "mid" => "先行覆盖不全",
            "good" => "读方先行完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mg_reader_first_rollouts")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("读方先行扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mg_reader_first_rollout_get, agentos_mg_reader_first_rollout_set, "mg_readerfirst_policy", mg_readerfirst_value);

#[tauri::command]
pub fn agentos_mg_reader_first_rollout_manage(app: AppHandle, action: String,
  agent: String, rollouts: String, readerfirst: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mg_readerfirst_manage(s, &action, &agent, &rollouts, &readerfirst)?;
    mg_readerfirst_value(s, Some(last))
  })
}


// ---------- §110-4 传递兼容 ----------
/// 传递兼容判定（纯逻辑）。
pub fn mg_transitive_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mg_transitive_value, "mg_transitive_policy",
  "SELECT agent, versions, compatible,verdict \
   FROM mg_transitive_compatibilities ORDER BY created_at_ms DESC LIMIT 40",
  "传递兼容", "传递兼容未启用");
fn mg_transitive_manage(s: &Store, action: &str, agent: &str, versions: &str, compatible: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(versions, 0).max(0);
      let b = pi(compatible, 0).max(0);
      let verdict = mg_transitive_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mg_transitive_compatibilities VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("传递兼容 {} → {}", agent,
          match verdict {
            "bad" => "只测相邻版漏旧版",
            "mid" => "兼容覆盖不全",
            "good" => "传递兼容完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mg_transitive_compatibilities")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("传递兼容扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mg_transitive_compatibility_get, agentos_mg_transitive_compatibility_set, "mg_transitive_policy", mg_transitive_value);

#[tauri::command]
pub fn agentos_mg_transitive_compatibility_manage(app: AppHandle, action: String,
  agent: String, versions: String, compatible: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mg_transitive_manage(s, &action, &agent, &versions, &compatible)?;
    mg_transitive_value(s, Some(last))
  })
}


// ---------- §110-5 用户配置保留 ----------
/// 用户配置保留判定（纯逻辑）。
pub fn mg_configkeep_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mg_configkeep_value, "mg_configkeep_policy",
  "SELECT agent, configs, preserved,verdict \
   FROM mg_user_config_preservations ORDER BY created_at_ms DESC LIMIT 40",
  "用户配置保留", "用户配置保留未启用");
fn mg_configkeep_manage(s: &Store, action: &str, agent: &str, configs: &str, preserved: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(configs, 0).max(0);
      let b = pi(preserved, 0).max(0);
      let verdict = mg_configkeep_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mg_user_config_preservations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("用户配置保留 {} → {}", agent,
          match verdict {
            "bad" => "升级覆盖用户定制",
            "mid" => "保留覆盖不全",
            "good" => "配置保留完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mg_user_config_preservations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("用户配置保留扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mg_user_config_preservation_get, agentos_mg_user_config_preservation_set, "mg_configkeep_policy", mg_configkeep_value);

#[tauri::command]
pub fn agentos_mg_user_config_preservation_manage(app: AppHandle, action: String,
  agent: String, configs: String, preserved: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mg_configkeep_manage(s, &action, &agent, &configs, &preserved)?;
    mg_configkeep_value(s, Some(last))
  })
}


// ---------- §110-6 迁移回执 ----------
/// 迁移回执判定（纯逻辑）。
pub fn mg_migreceipt_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mg_migreceipt_value, "mg_migreceipt_policy",
  "SELECT agent, migrations, receipted,verdict \
   FROM mg_migration_receipts ORDER BY created_at_ms DESC LIMIT 40",
  "迁移回执", "迁移回执未启用");
fn mg_migreceipt_manage(s: &Store, action: &str, agent: &str, migrations: &str, receipted: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(migrations, 0).max(0);
      let b = pi(receipted, 0).max(0);
      let verdict = mg_migreceipt_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mg_migration_receipts VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("迁移回执 {} → {}", agent,
          match verdict {
            "bad" => "迁移无据难追溯",
            "mid" => "回执覆盖不全",
            "good" => "迁移回执完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mg_migration_receipts")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("迁移回执扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mg_migration_receipt_get, agentos_mg_migration_receipt_set, "mg_migreceipt_policy", mg_migreceipt_value);

#[tauri::command]
pub fn agentos_mg_migration_receipt_manage(app: AppHandle, action: String,
  agent: String, migrations: String, receipted: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mg_migreceipt_manage(s, &action, &agent, &migrations, &receipted)?;
    mg_migreceipt_value(s, Some(last))
  })
}


// ---------- §110-7 破坏性变更分级 ----------
/// 破坏性变更分级判定（纯逻辑）。
pub fn mg_breakingclass_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mg_breakingclass_value, "mg_breakingclass_policy",
  "SELECT agent, changes, classified,verdict \
   FROM mg_breaking_change_classifies ORDER BY created_at_ms DESC LIMIT 40",
  "破坏性变更分级", "破坏性变更分级未启用");
fn mg_breakingclass_manage(s: &Store, action: &str, agent: &str, changes: &str, classified: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(changes, 0).max(0);
      let b = pi(classified, 0).max(0);
      let verdict = mg_breakingclass_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mg_breaking_change_classifies VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("破坏性变更分级 {} → {}", agent,
          match verdict {
            "bad" => "改描述当无害变更",
            "mid" => "分级覆盖不全",
            "good" => "变更分级完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mg_breaking_change_classifies")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("破坏性变更分级扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mg_breaking_change_classify_get, agentos_mg_breaking_change_classify_set, "mg_breakingclass_policy", mg_breakingclass_value);

#[tauri::command]
pub fn agentos_mg_breaking_change_classify_manage(app: AppHandle, action: String,
  agent: String, changes: String, classified: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mg_breakingclass_manage(s, &action, &agent, &changes, &classified)?;
    mg_breakingclass_value(s, Some(last))
  })
}


// ---------- §110-8 兼容矩阵 ----------
/// 兼容矩阵判定（纯逻辑）。
pub fn mg_compatmatrix_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mg_compatmatrix_value, "mg_compatmatrix_policy",
  "SELECT agent, pairs, registered,verdict \
   FROM mg_compatibility_matrices ORDER BY created_at_ms DESC LIMIT 40",
  "兼容矩阵", "兼容矩阵未启用");
fn mg_compatmatrix_manage(s: &Store, action: &str, agent: &str, pairs: &str, registered: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(pairs, 0).max(0);
      let b = pi(registered, 0).max(0);
      let verdict = mg_compatmatrix_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mg_compatibility_matrices VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("兼容矩阵 {} → {}", agent,
          match verdict {
            "bad" => "谁用哪版无人知",
            "mid" => "登记覆盖不全",
            "good" => "兼容矩阵完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mg_compatibility_matrices")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("兼容矩阵扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mg_compatibility_matrix_get, agentos_mg_compatibility_matrix_set, "mg_compatmatrix_policy", mg_compatmatrix_value);

#[tauri::command]
pub fn agentos_mg_compatibility_matrix_manage(app: AppHandle, action: String,
  agent: String, pairs: String, registered: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mg_compatmatrix_manage(s, &action, &agent, &pairs, &registered)?;
    mg_compatmatrix_value(s, Some(last))
  })
}


// ---------- §110-9 弃用窗口 ----------
/// 弃用窗口判定（纯逻辑）。
pub fn mg_deprecwindow_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mg_deprecwindow_value, "mg_deprecwindow_policy",
  "SELECT agent, versions, windowed,verdict \
   FROM mg_deprecation_windows ORDER BY created_at_ms DESC LIMIT 40",
  "弃用窗口", "弃用窗口未启用");
fn mg_deprecwindow_manage(s: &Store, action: &str, agent: &str, versions: &str, windowed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(versions, 0).max(0);
      let b = pi(windowed, 0).max(0);
      let verdict = mg_deprecwindow_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mg_deprecation_windows VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("弃用窗口 {} → {}", agent,
          match verdict {
            "bad" => "新版上线旧版即删",
            "mid" => "并行覆盖不全",
            "good" => "弃用窗口完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mg_deprecation_windows")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("弃用窗口扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mg_deprecation_window_get, agentos_mg_deprecation_window_set, "mg_deprecwindow_policy", mg_deprecwindow_value);

#[tauri::command]
pub fn agentos_mg_deprecation_window_manage(app: AppHandle, action: String,
  agent: String, versions: String, windowed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mg_deprecwindow_manage(s, &action, &agent, &versions, &windowed)?;
    mg_deprecwindow_value(s, Some(last))
  })
}


// ---------- §110-10 迁移回滚 ----------
/// 迁移回滚判定（纯逻辑）。
pub fn mg_rollbackmig_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mg_rollbackmig_value, "mg_rollbackmig_policy",
  "SELECT agent, migrations, rollbackable,verdict \
   FROM mg_migration_rollbacks ORDER BY created_at_ms DESC LIMIT 40",
  "迁移回滚", "迁移回滚未启用");
fn mg_rollbackmig_manage(s: &Store, action: &str, agent: &str, migrations: &str, rollbackable: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(migrations, 0).max(0);
      let b = pi(rollbackable, 0).max(0);
      let verdict = mg_rollbackmig_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mg_migration_rollbacks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("迁移回滚 {} → {}", agent,
          match verdict {
            "bad" => "迁移失败无退路",
            "mid" => "回滚覆盖不全",
            "good" => "迁移回滚完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mg_migration_rollbacks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("迁移回滚扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mg_migration_rollback_get, agentos_mg_migration_rollback_set, "mg_rollbackmig_policy", mg_rollbackmig_value);

#[tauri::command]
pub fn agentos_mg_migration_rollback_manage(app: AppHandle, action: String,
  agent: String, migrations: String, rollbackable: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mg_rollbackmig_manage(s, &action, &agent, &migrations, &rollbackable)?;
    mg_rollbackmig_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn mg_schemaid_round108() {
    assert_eq!(mg_schemaid_verdict(20, 14), "bad");
    assert_eq!(mg_schemaid_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mg_schemaid_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mg_schemaid_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mg_upcast_round108() {
    assert_eq!(mg_upcast_verdict(20, 14), "bad");
    assert_eq!(mg_upcast_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mg_upcast_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mg_upcast_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mg_readerfirst_round108() {
    assert_eq!(mg_readerfirst_verdict(20, 14), "bad");
    assert_eq!(mg_readerfirst_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mg_readerfirst_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mg_readerfirst_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mg_transitive_round108() {
    assert_eq!(mg_transitive_verdict(20, 14), "bad");
    assert_eq!(mg_transitive_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mg_transitive_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mg_transitive_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mg_configkeep_round108() {
    assert_eq!(mg_configkeep_verdict(20, 14), "bad");
    assert_eq!(mg_configkeep_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mg_configkeep_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mg_configkeep_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mg_migreceipt_round108() {
    assert_eq!(mg_migreceipt_verdict(20, 14), "bad");
    assert_eq!(mg_migreceipt_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mg_migreceipt_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mg_migreceipt_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mg_breakingclass_round108() {
    assert_eq!(mg_breakingclass_verdict(20, 14), "bad");
    assert_eq!(mg_breakingclass_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mg_breakingclass_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mg_breakingclass_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mg_compatmatrix_round108() {
    assert_eq!(mg_compatmatrix_verdict(20, 14), "bad");
    assert_eq!(mg_compatmatrix_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mg_compatmatrix_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mg_compatmatrix_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mg_deprecwindow_round108() {
    assert_eq!(mg_deprecwindow_verdict(20, 14), "bad");
    assert_eq!(mg_deprecwindow_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mg_deprecwindow_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mg_deprecwindow_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mg_rollbackmig_round108() {
    assert_eq!(mg_rollbackmig_verdict(20, 14), "bad");
    assert_eq!(mg_rollbackmig_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mg_rollbackmig_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mg_rollbackmig_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
