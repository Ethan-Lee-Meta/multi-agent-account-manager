//! 第四十四轮（2026-12-24，§46 十项）：上下文中毒、上下文分心、上下文混淆、上下文冲突、崩溃临界、工具错误语义、记忆契约、成功定义可测、集成契约测试、窄角色信任边界。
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


// ---------- §46-1 上下文中毒 ----------
/// 上下文中毒判定（纯逻辑）。
pub fn ctxpoison_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "context_poisoned" }
  else if rate < 0.95 { "poisoning_risk" }
  else { "context_clean" }
}
value_fn!(ctxpoison_value, "ctxpoison_policy",
  "SELECT agent, turns, poisoned_free,verdict \
   FROM context_poisonings ORDER BY created_at_ms DESC LIMIT 40",
  "上下文中毒", "上下文中毒未启用");
fn ctxpoison_manage(s: &Store, action: &str, agent: &str, turns: &str, poisoned_free: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(turns, 0).max(0);
      let b = pi(poisoned_free, 0).max(0);
      let verdict = ctxpoison_verdict(a, b);
      s.conn.execute(
        "INSERT INTO context_poisonings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("上下文中毒 {} → {}", agent,
          match verdict {
            "context_poisoned" => "⛔ 上下文已中毒",
            "poisoning_risk" => "⚠️ 中毒风险",
            "context_clean" => "✅ 上下文干净",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM context_poisonings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("context_clean")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("上下文中毒扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_context_poisoning_get, agentos_context_poisoning_set, "ctxpoison_policy", ctxpoison_value);

#[tauri::command]
pub fn agentos_context_poisoning_manage(app: AppHandle, action: String,
  agent: String, turns: String, poisoned_free: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ctxpoison_manage(s, &action, &agent, &turns, &poisoned_free)?;
    ctxpoison_value(s, Some(last))
  })
}

// ---------- §46-2 上下文分心 ----------
/// 上下文分心判定（纯逻辑）。
pub fn ctxdistract_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.75 { "distracted_long" }
  else if rate < 0.92 { "distraction_risk" }
  else { "focused_long" }
}
value_fn!(ctxdistract_value, "ctxdistract_policy",
  "SELECT agent, sessions, followed,verdict \
   FROM context_distractions ORDER BY created_at_ms DESC LIMIT 40",
  "上下文分心", "上下文分心未启用");
fn ctxdistract_manage(s: &Store, action: &str, agent: &str, sessions: &str, followed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(sessions, 0).max(0);
      let b = pi(followed, 0).max(0);
      let verdict = ctxdistract_verdict(a, b);
      s.conn.execute(
        "INSERT INTO context_distractions VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("上下文分心 {} → {}", agent,
          match verdict {
            "distracted_long" => "⛔ 长会话分心",
            "distraction_risk" => "⚠️ 分心风险",
            "focused_long" => "✅ 长会话聚焦",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM context_distractions")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("focused_long")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("上下文分心扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_context_distraction_get, agentos_context_distraction_set, "ctxdistract_policy", ctxdistract_value);

#[tauri::command]
pub fn agentos_context_distraction_manage(app: AppHandle, action: String,
  agent: String, sessions: String, followed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ctxdistract_manage(s, &action, &agent, &sessions, &followed)?;
    ctxdistract_value(s, Some(last))
  })
}

// ---------- §46-3 上下文混淆 ----------
/// 上下文混淆判定（纯逻辑）。
pub fn ctxconfuse_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "tool_confusion" }
  else if rate < 0.95 { "confusion_risk" }
  else { "selection_clear" }
}
value_fn!(ctxconfuse_value, "ctxconfuse_policy",
  "SELECT agent, selections, correct,verdict \
   FROM context_confusions ORDER BY created_at_ms DESC LIMIT 40",
  "上下文混淆", "上下文混淆未启用");
fn ctxconfuse_manage(s: &Store, action: &str, agent: &str, selections: &str, correct: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(selections, 0).max(0);
      let b = pi(correct, 0).max(0);
      let verdict = ctxconfuse_verdict(a, b);
      s.conn.execute(
        "INSERT INTO context_confusions VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("上下文混淆 {} → {}", agent,
          match verdict {
            "tool_confusion" => "⛔ 工具选择混淆",
            "confusion_risk" => "⚠️ 混淆风险",
            "selection_clear" => "✅ 选择清晰",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM context_confusions")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("selection_clear")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("上下文混淆扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_context_confusion_get, agentos_context_confusion_set, "ctxconfuse_policy", ctxconfuse_value);

#[tauri::command]
pub fn agentos_context_confusion_manage(app: AppHandle, action: String,
  agent: String, selections: String, correct: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ctxconfuse_manage(s, &action, &agent, &selections, &correct)?;
    ctxconfuse_value(s, Some(last))
  })
}

// ---------- §46-4 上下文冲突 ----------
/// 上下文冲突判定（纯逻辑）。
pub fn ctxclash_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "clash_unresolved" }
  else if rate < 0.92 { "clash_partial" }
  else { "clash_resolved" }
}
value_fn!(ctxclash_value, "ctxclash_policy",
  "SELECT workflow, conflicts, resolved,verdict \
   FROM context_clashes ORDER BY created_at_ms DESC LIMIT 40",
  "上下文冲突", "上下文冲突未启用");
fn ctxclash_manage(s: &Store, action: &str, workflow: &str, conflicts: &str, resolved: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if workflow.trim().is_empty() {
        return Err("工作流不能为空".into());
      }
      let a = pi(conflicts, 0).max(0);
      let b = pi(resolved, 0).max(0);
      let verdict = ctxclash_verdict(a, b);
      s.conn.execute(
        "INSERT INTO context_clashes VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), workflow, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("上下文冲突 {} → {}", workflow,
          match verdict {
            "clash_unresolved" => "⛔ 冲突未裁决",
            "clash_partial" => "⚠️ 裁决不全",
            "clash_resolved" => "✅ 冲突已裁决",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM context_clashes")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("clash_resolved")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("上下文冲突扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_context_clash_get, agentos_context_clash_set, "ctxclash_policy", ctxclash_value);

#[tauri::command]
pub fn agentos_context_clash_manage(app: AppHandle, action: String,
  workflow: String, conflicts: String, resolved: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ctxclash_manage(s, &action, &workflow, &conflicts, &resolved)?;
    ctxclash_value(s, Some(last))
  })
}

// ---------- §46-5 崩溃临界 ----------
/// 崩溃临界判定（纯逻辑）。
pub fn meltdown_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.6 { "meltdown_frequent" }
  else if rate < 0.88 { "meltdown_risk" }
  else { "meltdown_avoided" }
}
value_fn!(meltdown_value, "meltdown_policy",
  "SELECT agent, long_tasks, finished_early,verdict \
   FROM meltdown_onsets ORDER BY created_at_ms DESC LIMIT 40",
  "崩溃临界", "崩溃临界未启用");
fn meltdown_manage(s: &Store, action: &str, agent: &str, long_tasks: &str, finished_early: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(long_tasks, 0).max(0);
      let b = pi(finished_early, 0).max(0);
      let verdict = meltdown_verdict(a, b);
      s.conn.execute(
        "INSERT INTO meltdown_onsets VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("崩溃临界 {} → {}", agent,
          match verdict {
            "meltdown_frequent" => "⛔ 频繁熔毁",
            "meltdown_risk" => "⚠️ 熔毁风险",
            "meltdown_avoided" => "✅ 避开临界",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM meltdown_onsets")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("meltdown_avoided")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("崩溃临界扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_meltdown_onset_get, agentos_meltdown_onset_set, "meltdown_policy", meltdown_value);

#[tauri::command]
pub fn agentos_meltdown_onset_manage(app: AppHandle, action: String,
  agent: String, long_tasks: String, finished_early: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = meltdown_manage(s, &action, &agent, &long_tasks, &finished_early)?;
    meltdown_value(s, Some(last))
  })
}

// ---------- §46-6 工具错误语义 ----------
/// 工具错误语义判定（纯逻辑）。
pub fn toolerrsem_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.6 { "errors_opaque" }
  else if rate < 0.9 { "errors_partial" }
  else { "errors_actionable" }
}
value_fn!(toolerrsem_value, "toolerrsem_policy",
  "SELECT tool, errors, actionable,verdict \
   FROM tool_error_semantics ORDER BY created_at_ms DESC LIMIT 40",
  "工具错误语义", "工具错误语义未启用");
fn toolerrsem_manage(s: &Store, action: &str, tool: &str, errors: &str, actionable: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if tool.trim().is_empty() {
        return Err("工具不能为空".into());
      }
      let a = pi(errors, 0).max(0);
      let b = pi(actionable, 0).max(0);
      let verdict = toolerrsem_verdict(a, b);
      s.conn.execute(
        "INSERT INTO tool_error_semantics VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), tool, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("工具错误语义 {} → {}", tool,
          match verdict {
            "errors_opaque" => "⛔ 错误不可行动",
            "errors_partial" => "⚠️ 语义不全",
            "errors_actionable" => "✅ 错误可自愈",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM tool_error_semantics")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("errors_actionable")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("工具错误语义扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_tool_error_semantics_get, agentos_tool_error_semantics_set, "toolerrsem_policy", toolerrsem_value);

#[tauri::command]
pub fn agentos_tool_error_semantics_manage(app: AppHandle, action: String,
  tool: String, errors: String, actionable: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = toolerrsem_manage(s, &action, &tool, &errors, &actionable)?;
    toolerrsem_value(s, Some(last))
  })
}

// ---------- §46-7 记忆契约 ----------
/// 记忆契约判定（纯逻辑）。
pub fn memcontract_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "memory_uncontracted" }
  else if rate < 0.95 { "contract_partial" }
  else { "memory_contracted" }
}
value_fn!(memcontract_value, "memcontract_policy",
  "SELECT agent, memories, contracted,verdict \
   FROM memory_contracts ORDER BY created_at_ms DESC LIMIT 40",
  "记忆契约", "记忆契约未启用");
fn memcontract_manage(s: &Store, action: &str, agent: &str, memories: &str, contracted: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(memories, 0).max(0);
      let b = pi(contracted, 0).max(0);
      let verdict = memcontract_verdict(a, b);
      s.conn.execute(
        "INSERT INTO memory_contracts VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("记忆契约 {} → {}", agent,
          match verdict {
            "memory_uncontracted" => "⛔ 记忆无契约",
            "contract_partial" => "⚠️ 契约不全",
            "memory_contracted" => "✅ 契约齐全",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM memory_contracts")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("memory_contracted")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("记忆契约扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_memory_contract_get, agentos_memory_contract_set, "memcontract_policy", memcontract_value);

#[tauri::command]
pub fn agentos_memory_contract_manage(app: AppHandle, action: String,
  agent: String, memories: String, contracted: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = memcontract_manage(s, &action, &agent, &memories, &contracted)?;
    memcontract_value(s, Some(last))
  })
}

// ---------- §46-8 成功定义可测 ----------
/// 成功定义可测判定（纯逻辑）。
pub fn successdef_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "success_undefined" }
  else if rate < 0.95 { "success_vague" }
  else { "success_measurable" }
}
value_fn!(successdef_value, "successdef_policy",
  "SELECT product, tasks, measurable,verdict \
   FROM success_definitions ORDER BY created_at_ms DESC LIMIT 40",
  "成功定义可测", "成功定义可测未启用");
fn successdef_manage(s: &Store, action: &str, product: &str, tasks: &str, measurable: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if product.trim().is_empty() {
        return Err("产品不能为空".into());
      }
      let a = pi(tasks, 0).max(0);
      let b = pi(measurable, 0).max(0);
      let verdict = successdef_verdict(a, b);
      s.conn.execute(
        "INSERT INTO success_definitions VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), product, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("成功定义可测 {} → {}", product,
          match verdict {
            "success_undefined" => "⛔ 成功无定义",
            "success_vague" => "⚠️ 判据模糊",
            "success_measurable" => "✅ 成功可测",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM success_definitions")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("success_measurable")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("成功定义可测扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_success_definition_get, agentos_success_definition_set, "successdef_policy", successdef_value);

#[tauri::command]
pub fn agentos_success_definition_manage(app: AppHandle, action: String,
  product: String, tasks: String, measurable: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = successdef_manage(s, &action, &product, &tasks, &measurable)?;
    successdef_value(s, Some(last))
  })
}

// ---------- §46-9 集成契约测试 ----------
/// 集成契约测试判定（纯逻辑）。
pub fn contracttest_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.6 { "drift_unchecked" }
  else if rate < 0.9 { "contract_gaps" }
  else { "drift_guarded" }
}
value_fn!(contracttest_value, "contracttest_policy",
  "SELECT service, integrations, contract_tested,verdict \
   FROM integration_contracts ORDER BY created_at_ms DESC LIMIT 40",
  "集成契约测试", "集成契约测试未启用");
fn contracttest_manage(s: &Store, action: &str, service: &str, integrations: &str, contract_tested: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if service.trim().is_empty() {
        return Err("服务不能为空".into());
      }
      let a = pi(integrations, 0).max(0);
      let b = pi(contract_tested, 0).max(0);
      let verdict = contracttest_verdict(a, b);
      s.conn.execute(
        "INSERT INTO integration_contracts VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), service, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("集成契约测试 {} → {}", service,
          match verdict {
            "drift_unchecked" => "⛔ 漂移无检测",
            "contract_gaps" => "⚠️ 契约有缺口",
            "drift_guarded" => "✅ 漂移有防线",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM integration_contracts")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("drift_guarded")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("集成契约测试扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_integration_contract_get, agentos_integration_contract_set, "contracttest_policy", contracttest_value);

#[tauri::command]
pub fn agentos_integration_contract_manage(app: AppHandle, action: String,
  service: String, integrations: String, contract_tested: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = contracttest_manage(s, &action, &service, &integrations, &contract_tested)?;
    contracttest_value(s, Some(last))
  })
}

// ---------- §46-10 窄角色信任边界 ----------
/// 窄角色信任边界判定（纯逻辑）。
pub fn narrowrole_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "roles_too_wide" }
  else if rate < 0.92 { "roles_mixed" }
  else { "roles_narrow" }
}
value_fn!(narrowrole_value, "narrowrole_policy",
  "SELECT team, agents, narrow,verdict \
   FROM narrow_role_boundaries ORDER BY created_at_ms DESC LIMIT 40",
  "窄角色信任边界", "窄角色信任边界未启用");
fn narrowrole_manage(s: &Store, action: &str, team: &str, agents: &str, narrow: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if team.trim().is_empty() {
        return Err("团队不能为空".into());
      }
      let a = pi(agents, 0).max(0);
      let b = pi(narrow, 0).max(0);
      let verdict = narrowrole_verdict(a, b);
      s.conn.execute(
        "INSERT INTO narrow_role_boundaries VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), team, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("窄角色信任边界 {} → {}", team,
          match verdict {
            "roles_too_wide" => "⛔ 角色过宽",
            "roles_mixed" => "⚠️ 宽窄混杂",
            "roles_narrow" => "✅ 角色收窄",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM narrow_role_boundaries")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("roles_narrow")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("窄角色信任边界扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_narrow_role_boundary_get, agentos_narrow_role_boundary_set, "narrowrole_policy", narrowrole_value);

#[tauri::command]
pub fn agentos_narrow_role_boundary_manage(app: AppHandle, action: String,
  team: String, agents: String, narrow: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = narrowrole_manage(s, &action, &team, &agents, &narrow)?;
    narrowrole_value(s, Some(last))
  })
}

#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn ctxpoison_round44() {
    assert_eq!(ctxpoison_verdict(20, 9), "context_poisoned");
    assert_eq!(ctxpoison_verdict(20, 20), "context_clean");
    let s = Store::open_memory().unwrap();
    let r = ctxpoison_manage(&s, "audit", "x", "20", "9").unwrap();
    assert_eq!(r["verdict"], "context_poisoned");
    let scan = ctxpoison_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ctxdistract_round44() {
    assert_eq!(ctxdistract_verdict(20, 10), "distracted_long");
    assert_eq!(ctxdistract_verdict(20, 20), "focused_long");
    let s = Store::open_memory().unwrap();
    let r = ctxdistract_manage(&s, "audit", "x", "20", "10").unwrap();
    assert_eq!(r["verdict"], "distracted_long");
    let scan = ctxdistract_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ctxconfuse_round44() {
    assert_eq!(ctxconfuse_verdict(30, 15), "tool_confusion");
    assert_eq!(ctxconfuse_verdict(30, 30), "selection_clear");
    let s = Store::open_memory().unwrap();
    let r = ctxconfuse_manage(&s, "audit", "x", "30", "15").unwrap();
    assert_eq!(r["verdict"], "tool_confusion");
    let scan = ctxconfuse_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ctxclash_round44() {
    assert_eq!(ctxclash_verdict(20, 8), "clash_unresolved");
    assert_eq!(ctxclash_verdict(20, 20), "clash_resolved");
    let s = Store::open_memory().unwrap();
    let r = ctxclash_manage(&s, "audit", "x", "20", "8").unwrap();
    assert_eq!(r["verdict"], "clash_unresolved");
    let scan = ctxclash_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn meltdown_round44() {
    assert_eq!(meltdown_verdict(20, 7), "meltdown_frequent");
    assert_eq!(meltdown_verdict(20, 20), "meltdown_avoided");
    let s = Store::open_memory().unwrap();
    let r = meltdown_manage(&s, "audit", "x", "20", "7").unwrap();
    assert_eq!(r["verdict"], "meltdown_frequent");
    let scan = meltdown_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn toolerrsem_round44() {
    assert_eq!(toolerrsem_verdict(30, 12), "errors_opaque");
    assert_eq!(toolerrsem_verdict(30, 30), "errors_actionable");
    let s = Store::open_memory().unwrap();
    let r = toolerrsem_manage(&s, "audit", "x", "30", "12").unwrap();
    assert_eq!(r["verdict"], "errors_opaque");
    let scan = toolerrsem_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn memcontract_round44() {
    assert_eq!(memcontract_verdict(20, 8), "memory_uncontracted");
    assert_eq!(memcontract_verdict(20, 20), "memory_contracted");
    let s = Store::open_memory().unwrap();
    let r = memcontract_manage(&s, "audit", "x", "20", "8").unwrap();
    assert_eq!(r["verdict"], "memory_uncontracted");
    let scan = memcontract_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn successdef_round44() {
    assert_eq!(successdef_verdict(20, 9), "success_undefined");
    assert_eq!(successdef_verdict(20, 20), "success_measurable");
    let s = Store::open_memory().unwrap();
    let r = successdef_manage(&s, "audit", "x", "20", "9").unwrap();
    assert_eq!(r["verdict"], "success_undefined");
    let scan = successdef_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn contracttest_round44() {
    assert_eq!(contracttest_verdict(20, 7), "drift_unchecked");
    assert_eq!(contracttest_verdict(20, 20), "drift_guarded");
    let s = Store::open_memory().unwrap();
    let r = contracttest_manage(&s, "audit", "x", "20", "7").unwrap();
    assert_eq!(r["verdict"], "drift_unchecked");
    let scan = contracttest_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn narrowrole_round44() {
    assert_eq!(narrowrole_verdict(20, 9), "roles_too_wide");
    assert_eq!(narrowrole_verdict(20, 20), "roles_narrow");
    let s = Store::open_memory().unwrap();
    let r = narrowrole_manage(&s, "audit", "x", "20", "9").unwrap();
    assert_eq!(r["verdict"], "roles_too_wide");
    let scan = narrowrole_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
