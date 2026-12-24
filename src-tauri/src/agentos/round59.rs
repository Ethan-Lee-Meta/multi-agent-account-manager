//! 第59轮（2026-12-24，§61 十项）：写入分类、保留期限、删除传播、删除验证、备份删除重放、审计最小个人数据、记忆属主隔离、遗忘策略、派生摘要删除、同意后写入。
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




// ---------- §61-1 写入分类 ----------
/// 写入分类判定（纯逻辑）。
pub fn memclassify_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "unclassified_memory" }
  else if rate < 0.98 { "classify_partial" }
  else { "classified_all" }
}
value_fn!(memclassify_value, "memclassify_policy",
  "SELECT agent, memories, classified,verdict \
   FROM memory_write_classifications ORDER BY created_at_ms DESC LIMIT 40",
  "写入分类", "写入分类未启用");
fn memclassify_manage(s: &Store, action: &str, agent: &str, memories: &str, classified: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(memories, 0).max(0);
      let b = pi(classified, 0).max(0);
      let verdict = memclassify_verdict(a, b);
      s.conn.execute(
        "INSERT INTO memory_write_classifications VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("写入分类 {} → {}", agent,
          match verdict {
            "unclassified_memory" => "⛔ 未分类",
            "classify_partial" => "⚠️ 分类不全",
            "classified_all" => "✅ 全分类",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM memory_write_classifications")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("classified_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("写入分类扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_memory_classify_on_write_get, agentos_memory_classify_on_write_set, "memclassify_policy", memclassify_value);

#[tauri::command]
pub fn agentos_memory_classify_on_write_manage(app: AppHandle, action: String,
  agent: String, memories: String, classified: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = memclassify_manage(s, &action, &agent, &memories, &classified)?;
    memclassify_value(s, Some(last))
  })
}


// ---------- §61-2 保留期限 ----------
/// 保留期限判定（纯逻辑）。
pub fn memttl_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "no_ttl" }
  else if rate < 0.98 { "ttl_partial" }
  else { "ttl_bound_all" }
}
value_fn!(memttl_value, "memttl_policy",
  "SELECT agent, stores, ttl_bound,verdict \
   FROM memory_retention_ttls ORDER BY created_at_ms DESC LIMIT 40",
  "保留期限", "保留期限未启用");
fn memttl_manage(s: &Store, action: &str, agent: &str, stores: &str, ttl_bound: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(stores, 0).max(0);
      let b = pi(ttl_bound, 0).max(0);
      let verdict = memttl_verdict(a, b);
      s.conn.execute(
        "INSERT INTO memory_retention_ttls VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("保留期限 {} → {}", agent,
          match verdict {
            "no_ttl" => "⛔ 无期限",
            "ttl_partial" => "⚠️ 期限不全",
            "ttl_bound_all" => "✅ 全绑定期限",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM memory_retention_ttls")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("ttl_bound_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("保留期限扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_memory_retention_ttl_get, agentos_memory_retention_ttl_set, "memttl_policy", memttl_value);

#[tauri::command]
pub fn agentos_memory_retention_ttl_manage(app: AppHandle, action: String,
  agent: String, stores: String, ttl_bound: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = memttl_manage(s, &action, &agent, &stores, &ttl_bound)?;
    memttl_value(s, Some(last))
  })
}


// ---------- §61-3 删除传播 ----------
/// 删除传播判定（纯逻辑）。
pub fn eraseprop_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "erasure_incomplete" }
  else if rate < 0.98 { "erasure_partial" }
  else { "erasure_complete_all" }
}
value_fn!(eraseprop_value, "eraseprop_policy",
  "SELECT agent, copies, erased,verdict \
   FROM erasure_propagations ORDER BY created_at_ms DESC LIMIT 40",
  "删除传播", "删除传播未启用");
fn eraseprop_manage(s: &Store, action: &str, agent: &str, copies: &str, erased: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(copies, 0).max(0);
      let b = pi(erased, 0).max(0);
      let verdict = eraseprop_verdict(a, b);
      s.conn.execute(
        "INSERT INTO erasure_propagations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("删除传播 {} → {}", agent,
          match verdict {
            "erasure_incomplete" => "⛔ 删除未达",
            "erasure_partial" => "⚠️ 删除不全",
            "erasure_complete_all" => "✅ 删除全达",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM erasure_propagations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("erasure_complete_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("删除传播扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_erasure_propagation_get, agentos_erasure_propagation_set, "eraseprop_policy", eraseprop_value);

#[tauri::command]
pub fn agentos_erasure_propagation_manage(app: AppHandle, action: String,
  agent: String, copies: String, erased: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = eraseprop_manage(s, &action, &agent, &copies, &erased)?;
    eraseprop_value(s, Some(last))
  })
}


// ---------- §61-4 删除验证 ----------
/// 删除验证判定（纯逻辑）。
pub fn eraseverify_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "unverified_erasure" }
  else if rate < 0.98 { "verify_partial" }
  else { "verified_all" }
}
value_fn!(eraseverify_value, "eraseverify_policy",
  "SELECT agent, stores, confirmed,verdict \
   FROM erasure_verifications ORDER BY created_at_ms DESC LIMIT 40",
  "删除验证", "删除验证未启用");
fn eraseverify_manage(s: &Store, action: &str, agent: &str, stores: &str, confirmed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(stores, 0).max(0);
      let b = pi(confirmed, 0).max(0);
      let verdict = eraseverify_verdict(a, b);
      s.conn.execute(
        "INSERT INTO erasure_verifications VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("删除验证 {} → {}", agent,
          match verdict {
            "unverified_erasure" => "⛔ 未验证",
            "verify_partial" => "⚠️ 验证不全",
            "verified_all" => "✅ 全验证",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM erasure_verifications")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("verified_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("删除验证扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_erasure_verification_get, agentos_erasure_verification_set, "eraseverify_policy", eraseverify_value);

#[tauri::command]
pub fn agentos_erasure_verification_manage(app: AppHandle, action: String,
  agent: String, stores: String, confirmed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = eraseverify_manage(s, &action, &agent, &stores, &confirmed)?;
    eraseverify_value(s, Some(last))
  })
}


// ---------- §61-5 备份删除重放 ----------
/// 备份删除重放判定（纯逻辑）。
pub fn backupreplay_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "deletion_resurrects" }
  else if rate < 0.98 { "replay_partial" }
  else { "replay_all" }
}
value_fn!(backupreplay_value, "backupreplay_policy",
  "SELECT agent, restores, replayed,verdict \
   FROM backup_deletion_replays ORDER BY created_at_ms DESC LIMIT 40",
  "备份删除重放", "备份删除重放未启用");
fn backupreplay_manage(s: &Store, action: &str, agent: &str, restores: &str, replayed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(restores, 0).max(0);
      let b = pi(replayed, 0).max(0);
      let verdict = backupreplay_verdict(a, b);
      s.conn.execute(
        "INSERT INTO backup_deletion_replays VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("备份删除重放 {} → {}", agent,
          match verdict {
            "deletion_resurrects" => "⛔ 删除复活",
            "replay_partial" => "⚠️ 重放不全",
            "replay_all" => "✅ 全重放",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM backup_deletion_replays")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("replay_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("备份删除重放扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_backup_deletion_replay_get, agentos_backup_deletion_replay_set, "backupreplay_policy", backupreplay_value);

#[tauri::command]
pub fn agentos_backup_deletion_replay_manage(app: AppHandle, action: String,
  agent: String, restores: String, replayed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = backupreplay_manage(s, &action, &agent, &restores, &replayed)?;
    backupreplay_value(s, Some(last))
  })
}


// ---------- §61-6 审计最小个人数据 ----------
/// 审计最小个人数据判定（纯逻辑）。
pub fn auditminimal_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "audit_overcollects" }
  else if rate < 0.98 { "minimal_partial" }
  else { "minimal_all" }
}
value_fn!(auditminimal_value, "auditminimal_policy",
  "SELECT agent, records, minimized,verdict \
   FROM audit_minimal_personals ORDER BY created_at_ms DESC LIMIT 40",
  "审计最小个人数据", "审计最小个人数据未启用");
fn auditminimal_manage(s: &Store, action: &str, agent: &str, records: &str, minimized: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(records, 0).max(0);
      let b = pi(minimized, 0).max(0);
      let verdict = auditminimal_verdict(a, b);
      s.conn.execute(
        "INSERT INTO audit_minimal_personals VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("审计最小个人数据 {} → {}", agent,
          match verdict {
            "audit_overcollects" => "⛔ 过度收集",
            "minimal_partial" => "⚠️ 最小化不全",
            "minimal_all" => "✅ 全最小化",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM audit_minimal_personals")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("minimal_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("审计最小个人数据扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_audit_minimal_personal_get, agentos_audit_minimal_personal_set, "auditminimal_policy", auditminimal_value);

#[tauri::command]
pub fn agentos_audit_minimal_personal_manage(app: AppHandle, action: String,
  agent: String, records: String, minimized: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = auditminimal_manage(s, &action, &agent, &records, &minimized)?;
    auditminimal_value(s, Some(last))
  })
}


// ---------- §61-7 记忆属主隔离 ----------
/// 记忆属主隔离判定（纯逻辑）。
pub fn memowner_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "cross_owner_leak" }
  else if rate < 0.98 { "isolation_partial" }
  else { "isolated_all" }
}
value_fn!(memowner_value, "memowner_policy",
  "SELECT agent, retrievals, owner_scoped,verdict \
   FROM memory_owner_isolations ORDER BY created_at_ms DESC LIMIT 40",
  "记忆属主隔离", "记忆属主隔离未启用");
fn memowner_manage(s: &Store, action: &str, agent: &str, retrievals: &str, owner_scoped: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(retrievals, 0).max(0);
      let b = pi(owner_scoped, 0).max(0);
      let verdict = memowner_verdict(a, b);
      s.conn.execute(
        "INSERT INTO memory_owner_isolations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("记忆属主隔离 {} → {}", agent,
          match verdict {
            "cross_owner_leak" => "⛔ 跨属主泄漏",
            "isolation_partial" => "⚠️ 隔离不全",
            "isolated_all" => "✅ 全隔离",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM memory_owner_isolations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("isolated_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("记忆属主隔离扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_memory_owner_isolation_get, agentos_memory_owner_isolation_set, "memowner_policy", memowner_value);

#[tauri::command]
pub fn agentos_memory_owner_isolation_manage(app: AppHandle, action: String,
  agent: String, retrievals: String, owner_scoped: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = memowner_manage(s, &action, &agent, &retrievals, &owner_scoped)?;
    memowner_value(s, Some(last))
  })
}


// ---------- §61-8 遗忘策略 ----------
/// 遗忘策略判定（纯逻辑）。
pub fn forgetstrat_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "retain_forever" }
  else if rate < 0.98 { "strategy_partial" }
  else { "strategy_all" }
}
value_fn!(forgetstrat_value, "forgetstrat_policy",
  "SELECT agent, stores, strategy_bound,verdict \
   FROM forgetting_strategies ORDER BY created_at_ms DESC LIMIT 40",
  "遗忘策略", "遗忘策略未启用");
fn forgetstrat_manage(s: &Store, action: &str, agent: &str, stores: &str, strategy_bound: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(stores, 0).max(0);
      let b = pi(strategy_bound, 0).max(0);
      let verdict = forgetstrat_verdict(a, b);
      s.conn.execute(
        "INSERT INTO forgetting_strategies VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("遗忘策略 {} → {}", agent,
          match verdict {
            "retain_forever" => "⛔ 无限保留",
            "strategy_partial" => "⚠️ 策略不全",
            "strategy_all" => "✅ 全有策略",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM forgetting_strategies")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("strategy_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("遗忘策略扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_forgetting_strategy_get, agentos_forgetting_strategy_set, "forgetstrat_policy", forgetstrat_value);

#[tauri::command]
pub fn agentos_forgetting_strategy_manage(app: AppHandle, action: String,
  agent: String, stores: String, strategy_bound: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = forgetstrat_manage(s, &action, &agent, &stores, &strategy_bound)?;
    forgetstrat_value(s, Some(last))
  })
}


// ---------- §61-9 派生摘要删除 ----------
/// 派生摘要删除判定（纯逻辑）。
pub fn summaryerase_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "derived_remains" }
  else if rate < 0.98 { "derived_partial" }
  else { "derived_erased_all" }
}
value_fn!(summaryerase_value, "summaryerase_policy",
  "SELECT agent, derived, erased,verdict \
   FROM derived_summary_erasures ORDER BY created_at_ms DESC LIMIT 40",
  "派生摘要删除", "派生摘要删除未启用");
fn summaryerase_manage(s: &Store, action: &str, agent: &str, derived: &str, erased: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(derived, 0).max(0);
      let b = pi(erased, 0).max(0);
      let verdict = summaryerase_verdict(a, b);
      s.conn.execute(
        "INSERT INTO derived_summary_erasures VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("派生摘要删除 {} → {}", agent,
          match verdict {
            "derived_remains" => "⛔ 派生残留",
            "derived_partial" => "⚠️ 派生删除不全",
            "derived_erased_all" => "✅ 派生全删",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM derived_summary_erasures")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("derived_erased_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("派生摘要删除扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_derived_summary_erasure_get, agentos_derived_summary_erasure_set, "summaryerase_policy", summaryerase_value);

#[tauri::command]
pub fn agentos_derived_summary_erasure_manage(app: AppHandle, action: String,
  agent: String, derived: String, erased: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = summaryerase_manage(s, &action, &agent, &derived, &erased)?;
    summaryerase_value(s, Some(last))
  })
}


// ---------- §61-10 同意后写入 ----------
/// 同意后写入判定（纯逻辑）。
pub fn consentmem_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "no_consent_write" }
  else if rate < 0.98 { "consent_partial" }
  else { "consented_all" }
}
value_fn!(consentmem_value, "consentmem_policy",
  "SELECT agent, writes, consented,verdict \
   FROM consent_memory_writes ORDER BY created_at_ms DESC LIMIT 40",
  "同意后写入", "同意后写入未启用");
fn consentmem_manage(s: &Store, action: &str, agent: &str, writes: &str, consented: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(writes, 0).max(0);
      let b = pi(consented, 0).max(0);
      let verdict = consentmem_verdict(a, b);
      s.conn.execute(
        "INSERT INTO consent_memory_writes VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("同意后写入 {} → {}", agent,
          match verdict {
            "no_consent_write" => "⛔ 无同意写入",
            "consent_partial" => "⚠️ 同意不全",
            "consented_all" => "✅ 全同意",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM consent_memory_writes")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("consented_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("同意后写入扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_consent_memory_write_get, agentos_consent_memory_write_set, "consentmem_policy", consentmem_value);

#[tauri::command]
pub fn agentos_consent_memory_write_manage(app: AppHandle, action: String,
  agent: String, writes: String, consented: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = consentmem_manage(s, &action, &agent, &writes, &consented)?;
    consentmem_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn memclassify_round59() {
    assert_eq!(memclassify_verdict(20, 14), "unclassified_memory");
    assert_eq!(memclassify_verdict(20, 20), "classified_all");
    let s = Store::open_memory().unwrap();
    let r = memclassify_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "unclassified_memory");
    let scan = memclassify_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn memttl_round59() {
    assert_eq!(memttl_verdict(20, 14), "no_ttl");
    assert_eq!(memttl_verdict(20, 20), "ttl_bound_all");
    let s = Store::open_memory().unwrap();
    let r = memttl_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "no_ttl");
    let scan = memttl_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn eraseprop_round59() {
    assert_eq!(eraseprop_verdict(20, 14), "erasure_incomplete");
    assert_eq!(eraseprop_verdict(20, 20), "erasure_complete_all");
    let s = Store::open_memory().unwrap();
    let r = eraseprop_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "erasure_incomplete");
    let scan = eraseprop_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn eraseverify_round59() {
    assert_eq!(eraseverify_verdict(20, 14), "unverified_erasure");
    assert_eq!(eraseverify_verdict(20, 20), "verified_all");
    let s = Store::open_memory().unwrap();
    let r = eraseverify_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "unverified_erasure");
    let scan = eraseverify_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn backupreplay_round59() {
    assert_eq!(backupreplay_verdict(20, 14), "deletion_resurrects");
    assert_eq!(backupreplay_verdict(20, 20), "replay_all");
    let s = Store::open_memory().unwrap();
    let r = backupreplay_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "deletion_resurrects");
    let scan = backupreplay_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn auditminimal_round59() {
    assert_eq!(auditminimal_verdict(20, 14), "audit_overcollects");
    assert_eq!(auditminimal_verdict(20, 20), "minimal_all");
    let s = Store::open_memory().unwrap();
    let r = auditminimal_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "audit_overcollects");
    let scan = auditminimal_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn memowner_round59() {
    assert_eq!(memowner_verdict(20, 16), "cross_owner_leak");
    assert_eq!(memowner_verdict(20, 20), "isolated_all");
    let s = Store::open_memory().unwrap();
    let r = memowner_manage(&s, "audit", "x", "20", "16").unwrap();
    assert_eq!(r["verdict"], "cross_owner_leak");
    let scan = memowner_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn forgetstrat_round59() {
    assert_eq!(forgetstrat_verdict(20, 14), "retain_forever");
    assert_eq!(forgetstrat_verdict(20, 20), "strategy_all");
    let s = Store::open_memory().unwrap();
    let r = forgetstrat_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "retain_forever");
    let scan = forgetstrat_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn summaryerase_round59() {
    assert_eq!(summaryerase_verdict(20, 14), "derived_remains");
    assert_eq!(summaryerase_verdict(20, 20), "derived_erased_all");
    let s = Store::open_memory().unwrap();
    let r = summaryerase_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "derived_remains");
    let scan = summaryerase_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn consentmem_round59() {
    assert_eq!(consentmem_verdict(20, 14), "no_consent_write");
    assert_eq!(consentmem_verdict(20, 20), "consented_all");
    let s = Store::open_memory().unwrap();
    let r = consentmem_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "no_consent_write");
    let scan = consentmem_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
