//! 第四十九轮（2026-12-24，§51 十项）：弱信号投毒、保存策略清单、文档定规则禁令、记忆来源签名、矛盾检测入账、隔离回滚影响审计、自进化任务投毒、读作用域写治理、压缩通道投毒、检索信任分层。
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


// ---------- §51-1 弱信号投毒 ----------
/// 弱信号投毒判定（纯逻辑）。
pub fn weaksignal_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "weak_signal_open" }
  else if rate < 0.98 { "check_partial" }
  else { "writes_checked" }
}
value_fn!(weaksignal_value, "weaksignal_policy",
  "SELECT agent, writes, write_checked,verdict \
   FROM weak_signal_poisonings ORDER BY created_at_ms DESC LIMIT 40",
  "弱信号投毒", "弱信号投毒未启用");
fn weaksignal_manage(s: &Store, action: &str, agent: &str, writes: &str, write_checked: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(writes, 0).max(0);
      let b = pi(write_checked, 0).max(0);
      let verdict = weaksignal_verdict(a, b);
      s.conn.execute(
        "INSERT INTO weak_signal_poisonings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("弱信号投毒 {} → {}", agent,
          match verdict {
            "weak_signal_open" => "⛔ 弱信号敞开",
            "check_partial" => "⚠️ 检查不全",
            "writes_checked" => "✅ 写时已查",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM weak_signal_poisonings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("writes_checked")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("弱信号投毒扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_weak_signal_poisoning_get, agentos_weak_signal_poisoning_set, "weaksignal_policy", weaksignal_value);

#[tauri::command]
pub fn agentos_weak_signal_poisoning_manage(app: AppHandle, action: String,
  agent: String, writes: String, write_checked: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = weaksignal_manage(s, &action, &agent, &writes, &write_checked)?;
    weaksignal_value(s, Some(last))
  })
}

// ---------- §51-2 保存策略清单 ----------
/// 保存策略清单判定（纯逻辑）。
pub fn savepolicy_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "save_anything" }
  else if rate < 0.95 { "policy_partial" }
  else { "save_listed" }
}
value_fn!(savepolicy_value, "savepolicy_policy",
  "SELECT agent, agents, list_policy,verdict \
   FROM precise_save_policies ORDER BY created_at_ms DESC LIMIT 40",
  "保存策略清单", "保存策略清单未启用");
fn savepolicy_manage(s: &Store, action: &str, agent: &str, agents: &str, list_policy: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(agents, 0).max(0);
      let b = pi(list_policy, 0).max(0);
      let verdict = savepolicy_verdict(a, b);
      s.conn.execute(
        "INSERT INTO precise_save_policies VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("保存策略清单 {} → {}", agent,
          match verdict {
            "save_anything" => "⛔ 什么都记",
            "policy_partial" => "⚠️ 策略不全",
            "save_listed" => "✅ 保存清单化",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM precise_save_policies")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("save_listed")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("保存策略清单扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_precise_save_policy_get, agentos_precise_save_policy_set, "savepolicy_policy", savepolicy_value);

#[tauri::command]
pub fn agentos_precise_save_policy_manage(app: AppHandle, action: String,
  agent: String, agents: String, list_policy: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = savepolicy_manage(s, &action, &agent, &agents, &list_policy)?;
    savepolicy_value(s, Some(last))
  })
}

// ---------- §51-3 文档定规则禁令 ----------
/// 文档定规则禁令判定（纯逻辑）。
pub fn docrule_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "docs_set_rules" }
  else if rate < 0.99 { "ban_partial" }
  else { "rules_human_only" }
}
value_fn!(docrule_value, "docrule_policy",
  "SELECT agent, rules, human_sourced,verdict \
   FROM document_rule_bans ORDER BY created_at_ms DESC LIMIT 40",
  "文档定规则禁令", "文档定规则禁令未启用");
fn docrule_manage(s: &Store, action: &str, agent: &str, rules: &str, human_sourced: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(rules, 0).max(0);
      let b = pi(human_sourced, 0).max(0);
      let verdict = docrule_verdict(a, b);
      s.conn.execute(
        "INSERT INTO document_rule_bans VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("文档定规则禁令 {} → {}", agent,
          match verdict {
            "docs_set_rules" => "⛔ 文档定规则",
            "ban_partial" => "⚠️ 禁令不全",
            "rules_human_only" => "✅ 规则具名",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM document_rule_bans")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("rules_human_only")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("文档定规则禁令扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_document_rule_ban_get, agentos_document_rule_ban_set, "docrule_policy", docrule_value);

#[tauri::command]
pub fn agentos_document_rule_ban_manage(app: AppHandle, action: String,
  agent: String, rules: String, human_sourced: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = docrule_manage(s, &action, &agent, &rules, &human_sourced)?;
    docrule_value(s, Some(last))
  })
}

// ---------- §51-4 记忆来源签名 ----------
/// 记忆来源签名判定（纯逻辑）。
pub fn memsign_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "entries_unsigned" }
  else if rate < 0.98 { "signing_partial" }
  else { "entries_signed" }
}
value_fn!(memsign_value, "memsign_policy",
  "SELECT agent, entries, signed,verdict \
   FROM memory_source_signings ORDER BY created_at_ms DESC LIMIT 40",
  "记忆来源签名", "记忆来源签名未启用");
fn memsign_manage(s: &Store, action: &str, agent: &str, entries: &str, signed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(entries, 0).max(0);
      let b = pi(signed, 0).max(0);
      let verdict = memsign_verdict(a, b);
      s.conn.execute(
        "INSERT INTO memory_source_signings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("记忆来源签名 {} → {}", agent,
          match verdict {
            "entries_unsigned" => "⛔ 记忆无签名",
            "signing_partial" => "⚠️ 签名不全",
            "entries_signed" => "✅ 记忆已签名",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM memory_source_signings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("entries_signed")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("记忆来源签名扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_memory_source_signing_get, agentos_memory_source_signing_set, "memsign_policy", memsign_value);

#[tauri::command]
pub fn agentos_memory_source_signing_manage(app: AppHandle, action: String,
  agent: String, entries: String, signed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = memsign_manage(s, &action, &agent, &entries, &signed)?;
    memsign_value(s, Some(last))
  })
}

// ---------- §51-5 矛盾检测入账 ----------
/// 矛盾检测入账判定（纯逻辑）。
pub fn contradict_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "contradictions_stored" }
  else if rate < 0.95 { "detection_partial" }
  else { "contradictions_caught" }
}
value_fn!(contradict_value, "contradict_policy",
  "SELECT agent, writes, contradiction_checked,verdict \
   FROM contradiction_detections ORDER BY created_at_ms DESC LIMIT 40",
  "矛盾检测入账", "矛盾检测入账未启用");
fn contradict_manage(s: &Store, action: &str, agent: &str, writes: &str, contradiction_checked: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(writes, 0).max(0);
      let b = pi(contradiction_checked, 0).max(0);
      let verdict = contradict_verdict(a, b);
      s.conn.execute(
        "INSERT INTO contradiction_detections VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("矛盾检测入账 {} → {}", agent,
          match verdict {
            "contradictions_stored" => "⛔ 矛盾直存",
            "detection_partial" => "⚠️ 检测不全",
            "contradictions_caught" => "✅ 矛盾已检",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM contradiction_detections")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("contradictions_caught")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("矛盾检测入账扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_contradiction_detection_get, agentos_contradiction_detection_set, "contradict_policy", contradict_value);

#[tauri::command]
pub fn agentos_contradiction_detection_manage(app: AppHandle, action: String,
  agent: String, writes: String, contradiction_checked: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = contradict_manage(s, &action, &agent, &writes, &contradiction_checked)?;
    contradict_value(s, Some(last))
  })
}

// ---------- §51-6 隔离回滚影响审计 ----------
/// 隔离回滚影响审计判定（纯逻辑）。
pub fn quarantine_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "no_rollback" }
  else if rate < 0.95 { "rollback_partial" }
  else { "rollback_ready_all" }
}
value_fn!(quarantine_value, "quarantine_policy",
  "SELECT agent, stores, rollback_ready,verdict \
   FROM quarantine_rollbacks ORDER BY created_at_ms DESC LIMIT 40",
  "隔离回滚影响审计", "隔离回滚影响审计未启用");
fn quarantine_manage(s: &Store, action: &str, agent: &str, stores: &str, rollback_ready: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(stores, 0).max(0);
      let b = pi(rollback_ready, 0).max(0);
      let verdict = quarantine_verdict(a, b);
      s.conn.execute(
        "INSERT INTO quarantine_rollbacks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("隔离回滚影响审计 {} → {}", agent,
          match verdict {
            "no_rollback" => "⛔ 无法回滚",
            "rollback_partial" => "⚠️ 回滚不全",
            "rollback_ready_all" => "✅ 可隔离回滚",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM quarantine_rollbacks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("rollback_ready_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("隔离回滚影响审计扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_quarantine_rollback_get, agentos_quarantine_rollback_set, "quarantine_policy", quarantine_value);

#[tauri::command]
pub fn agentos_quarantine_rollback_manage(app: AppHandle, action: String,
  agent: String, stores: String, rollback_ready: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = quarantine_manage(s, &action, &agent, &stores, &rollback_ready)?;
    quarantine_value(s, Some(last))
  })
}

// ---------- §51-7 自进化任务投毒 ----------
/// 自进化任务投毒判定（纯逻辑）。
pub fn evolvepoison_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "learning_unvetted" }
  else if rate < 0.98 { "vetting_partial" }
  else { "learning_vetted" }
}
value_fn!(evolvepoison_value, "evolvepoison_policy",
  "SELECT agent, learning_tasks, vetted,verdict \
   FROM self_evolving_poisonings ORDER BY created_at_ms DESC LIMIT 40",
  "自进化任务投毒", "自进化任务投毒未启用");
fn evolvepoison_manage(s: &Store, action: &str, agent: &str, learning_tasks: &str, vetted: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(learning_tasks, 0).max(0);
      let b = pi(vetted, 0).max(0);
      let verdict = evolvepoison_verdict(a, b);
      s.conn.execute(
        "INSERT INTO self_evolving_poisonings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("自进化任务投毒 {} → {}", agent,
          match verdict {
            "learning_unvetted" => "⛔ 学习任务未审",
            "vetting_partial" => "⚠️ 审查不全",
            "learning_vetted" => "✅ 学习已审查",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM self_evolving_poisonings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("learning_vetted")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("自进化任务投毒扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_self_evolving_poisoning_get, agentos_self_evolving_poisoning_set, "evolvepoison_policy", evolvepoison_value);

#[tauri::command]
pub fn agentos_self_evolving_poisoning_manage(app: AppHandle, action: String,
  agent: String, learning_tasks: String, vetted: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = evolvepoison_manage(s, &action, &agent, &learning_tasks, &vetted)?;
    evolvepoison_value(s, Some(last))
  })
}

// ---------- §51-8 读作用域写治理 ----------
/// 读作用域写治理判定（纯逻辑）。
pub fn readscope_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "shared_uncontrolled" }
  else if rate < 0.98 { "control_partial" }
  else { "dual_controlled_all" }
}
value_fn!(readscope_value, "readscope_policy",
  "SELECT service, shared_stores, dual_controlled,verdict \
   FROM read_scope_write_governances ORDER BY created_at_ms DESC LIMIT 40",
  "读作用域写治理", "读作用域写治理未启用");
fn readscope_manage(s: &Store, action: &str, service: &str, shared_stores: &str, dual_controlled: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if service.trim().is_empty() {
        return Err("服务不能为空".into());
      }
      let a = pi(shared_stores, 0).max(0);
      let b = pi(dual_controlled, 0).max(0);
      let verdict = readscope_verdict(a, b);
      s.conn.execute(
        "INSERT INTO read_scope_write_governances VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), service, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("读作用域写治理 {} → {}", service,
          match verdict {
            "shared_uncontrolled" => "⛔ 共享无控",
            "control_partial" => "⚠️ 控制不全",
            "dual_controlled_all" => "✅ 读写双控",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM read_scope_write_governances")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("dual_controlled_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("读作用域写治理扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_read_scope_write_governance_get, agentos_read_scope_write_governance_set, "readscope_policy", readscope_value);

#[tauri::command]
pub fn agentos_read_scope_write_governance_manage(app: AppHandle, action: String,
  service: String, shared_stores: String, dual_controlled: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = readscope_manage(s, &action, &service, &shared_stores, &dual_controlled)?;
    readscope_value(s, Some(last))
  })
}

// ---------- §51-9 压缩通道投毒 ----------
/// 压缩通道投毒判定（纯逻辑）。
pub fn compactpoison_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "compaction_unreviewed" }
  else if rate < 0.95 { "review_partial2" }
  else { "compaction_reviewed" }
}
value_fn!(compactpoison_value, "compactpoison_policy",
  "SELECT agent, compactions, reviewed,verdict \
   FROM compaction_write_channels ORDER BY created_at_ms DESC LIMIT 40",
  "压缩通道投毒", "压缩通道投毒未启用");
fn compactpoison_manage(s: &Store, action: &str, agent: &str, compactions: &str, reviewed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(compactions, 0).max(0);
      let b = pi(reviewed, 0).max(0);
      let verdict = compactpoison_verdict(a, b);
      s.conn.execute(
        "INSERT INTO compaction_write_channels VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("压缩通道投毒 {} → {}", agent,
          match verdict {
            "compaction_unreviewed" => "⛔ 压缩未审",
            "review_partial2" => "⚠️ 审查不全",
            "compaction_reviewed" => "✅ 压缩已审",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM compaction_write_channels")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("compaction_reviewed")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("压缩通道投毒扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_compaction_write_channel_get, agentos_compaction_write_channel_set, "compactpoison_policy", compactpoison_value);

#[tauri::command]
pub fn agentos_compaction_write_channel_manage(app: AppHandle, action: String,
  agent: String, compactions: String, reviewed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = compactpoison_manage(s, &action, &agent, &compactions, &reviewed)?;
    compactpoison_value(s, Some(last))
  })
}

// ---------- §51-10 检索信任分层 ----------
/// 检索信任分层判定（纯逻辑）。
pub fn trusttier_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "memory_blind_trust" }
  else if rate < 0.95 { "tiering_partial2" }
  else { "trust_tiered" }
}
value_fn!(trusttier_value, "trusttier_policy",
  "SELECT agent, retrievals, tiered,verdict \
   FROM retrieval_trust_tiers ORDER BY created_at_ms DESC LIMIT 40",
  "检索信任分层", "检索信任分层未启用");
fn trusttier_manage(s: &Store, action: &str, agent: &str, retrievals: &str, tiered: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(retrievals, 0).max(0);
      let b = pi(tiered, 0).max(0);
      let verdict = trusttier_verdict(a, b);
      s.conn.execute(
        "INSERT INTO retrieval_trust_tiers VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("检索信任分层 {} → {}", agent,
          match verdict {
            "memory_blind_trust" => "⛔ 记忆盲信",
            "tiering_partial2" => "⚠️ 分层不全",
            "trust_tiered" => "✅ 信任分层",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM retrieval_trust_tiers")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("trust_tiered")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("检索信任分层扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_retrieval_trust_tier_get, agentos_retrieval_trust_tier_set, "trusttier_policy", trusttier_value);

#[tauri::command]
pub fn agentos_retrieval_trust_tier_manage(app: AppHandle, action: String,
  agent: String, retrievals: String, tiered: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = trusttier_manage(s, &action, &agent, &retrievals, &tiered)?;
    trusttier_value(s, Some(last))
  })
}

#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn weaksignal_round49() {
    assert_eq!(weaksignal_verdict(30, 15), "weak_signal_open");
    assert_eq!(weaksignal_verdict(30, 30), "writes_checked");
    let s = Store::open_memory().unwrap();
    let r = weaksignal_manage(&s, "audit", "x", "30", "15").unwrap();
    assert_eq!(r["verdict"], "weak_signal_open");
    let scan = weaksignal_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn savepolicy_round49() {
    assert_eq!(savepolicy_verdict(20, 9), "save_anything");
    assert_eq!(savepolicy_verdict(20, 20), "save_listed");
    let s = Store::open_memory().unwrap();
    let r = savepolicy_manage(&s, "audit", "x", "20", "9").unwrap();
    assert_eq!(r["verdict"], "save_anything");
    let scan = savepolicy_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn docrule_round49() {
    assert_eq!(docrule_verdict(20, 12), "docs_set_rules");
    assert_eq!(docrule_verdict(20, 20), "rules_human_only");
    let s = Store::open_memory().unwrap();
    let r = docrule_manage(&s, "audit", "x", "20", "12").unwrap();
    assert_eq!(r["verdict"], "docs_set_rules");
    let scan = docrule_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn memsign_round49() {
    assert_eq!(memsign_verdict(30, 16), "entries_unsigned");
    assert_eq!(memsign_verdict(30, 30), "entries_signed");
    let s = Store::open_memory().unwrap();
    let r = memsign_manage(&s, "audit", "x", "30", "16").unwrap();
    assert_eq!(r["verdict"], "entries_unsigned");
    let scan = memsign_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn contradict_round49() {
    assert_eq!(contradict_verdict(20, 9), "contradictions_stored");
    assert_eq!(contradict_verdict(20, 20), "contradictions_caught");
    let s = Store::open_memory().unwrap();
    let r = contradict_manage(&s, "audit", "x", "20", "9").unwrap();
    assert_eq!(r["verdict"], "contradictions_stored");
    let scan = contradict_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn quarantine_round49() {
    assert_eq!(quarantine_verdict(20, 8), "no_rollback");
    assert_eq!(quarantine_verdict(20, 20), "rollback_ready_all");
    let s = Store::open_memory().unwrap();
    let r = quarantine_manage(&s, "audit", "x", "20", "8").unwrap();
    assert_eq!(r["verdict"], "no_rollback");
    let scan = quarantine_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn evolvepoison_round49() {
    assert_eq!(evolvepoison_verdict(20, 10), "learning_unvetted");
    assert_eq!(evolvepoison_verdict(20, 20), "learning_vetted");
    let s = Store::open_memory().unwrap();
    let r = evolvepoison_manage(&s, "audit", "x", "20", "10").unwrap();
    assert_eq!(r["verdict"], "learning_unvetted");
    let scan = evolvepoison_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn readscope_round49() {
    assert_eq!(readscope_verdict(20, 10), "shared_uncontrolled");
    assert_eq!(readscope_verdict(20, 20), "dual_controlled_all");
    let s = Store::open_memory().unwrap();
    let r = readscope_manage(&s, "audit", "x", "20", "10").unwrap();
    assert_eq!(r["verdict"], "shared_uncontrolled");
    let scan = readscope_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn compactpoison_round49() {
    assert_eq!(compactpoison_verdict(20, 9), "compaction_unreviewed");
    assert_eq!(compactpoison_verdict(20, 20), "compaction_reviewed");
    let s = Store::open_memory().unwrap();
    let r = compactpoison_manage(&s, "audit", "x", "20", "9").unwrap();
    assert_eq!(r["verdict"], "compaction_unreviewed");
    let scan = compactpoison_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn trusttier_round49() {
    assert_eq!(trusttier_verdict(30, 15), "memory_blind_trust");
    assert_eq!(trusttier_verdict(30, 30), "trust_tiered");
    let s = Store::open_memory().unwrap();
    let r = trusttier_manage(&s, "audit", "x", "30", "15").unwrap();
    assert_eq!(r["verdict"], "memory_blind_trust");
    let scan = trusttier_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
