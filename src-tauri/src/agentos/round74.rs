//! 第74轮（2026-12-24，§76 十项）：工作记忆分离、任务契约不可变、会话末压缩、单步压缩、证据不删、窗口定容、即时检索、结构化笔记、子代理净窗、分片预算。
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


// ---------- §76-1 工作记忆分离 ----------
/// 工作记忆分离判定（纯逻辑）。
pub fn ctx_workmem_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "memory_mixed" }
  else if rate < 0.98 { "separation_partial" }
  else { "memory_separated_all" }
}
value_fn!(ctx_workmem_value, "ctx_workmem_policy",
  "SELECT agent, agents, separated,verdict \
   FROM ctx_working_memories ORDER BY created_at_ms DESC LIMIT 40",
  "工作记忆分离", "工作记忆分离未启用");
fn ctx_workmem_manage(s: &Store, action: &str, agent: &str, agents: &str, separated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(agents, 0).max(0);
      let b = pi(separated, 0).max(0);
      let verdict = ctx_workmem_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ctx_working_memories VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("工作记忆分离 {} → {}", agent,
          match verdict {
            "memory_mixed" => "⛔ 记忆混杂",
            "separation_partial" => "⚠️ 分离不全",
            "memory_separated_all" => "✅ 全分离",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ctx_working_memories")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("memory_separated_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("工作记忆分离扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ctx_working_memory_get, agentos_ctx_working_memory_set, "ctx_workmem_policy", ctx_workmem_value);

#[tauri::command]
pub fn agentos_ctx_working_memory_manage(app: AppHandle, action: String,
  agent: String, agents: String, separated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ctx_workmem_manage(s, &action, &agent, &agents, &separated)?;
    ctx_workmem_value(s, Some(last))
  })
}


// ---------- §76-2 任务契约不可变 ----------
/// 任务契约不可变判定（纯逻辑）。
pub fn ctx_contract_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "contract_missing" }
  else if rate < 0.98 { "contract_partial" }
  else { "contract_kept_all" }
}
value_fn!(ctx_contract_value, "ctx_contract_policy",
  "SELECT agent, tasks, contracted,verdict \
   FROM ctx_task_contracts ORDER BY created_at_ms DESC LIMIT 40",
  "任务契约不可变", "任务契约不可变未启用");
fn ctx_contract_manage(s: &Store, action: &str, agent: &str, tasks: &str, contracted: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tasks, 0).max(0);
      let b = pi(contracted, 0).max(0);
      let verdict = ctx_contract_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ctx_task_contracts VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("任务契约不可变 {} → {}", agent,
          match verdict {
            "contract_missing" => "⛔ 无任务契约",
            "contract_partial" => "⚠️ 契约不全",
            "contract_kept_all" => "✅ 全契约",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ctx_task_contracts")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("contract_kept_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("任务契约不可变扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ctx_task_contract_get, agentos_ctx_task_contract_set, "ctx_contract_policy", ctx_contract_value);

#[tauri::command]
pub fn agentos_ctx_task_contract_manage(app: AppHandle, action: String,
  agent: String, tasks: String, contracted: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ctx_contract_manage(s, &action, &agent, &tasks, &contracted)?;
    ctx_contract_value(s, Some(last))
  })
}


// ---------- §76-3 会话末压缩 ----------
/// 会话末压缩判定（纯逻辑）。
pub fn ctx_eocc_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "history_accumulated" }
  else if rate < 0.98 { "compaction_partial" }
  else { "eocc_done_all" }
}
value_fn!(ctx_eocc_value, "ctx_eocc_policy",
  "SELECT agent, sessions, compacted,verdict \
   FROM ctx_eocc_compactions ORDER BY created_at_ms DESC LIMIT 40",
  "会话末压缩", "会话末压缩未启用");
fn ctx_eocc_manage(s: &Store, action: &str, agent: &str, sessions: &str, compacted: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(sessions, 0).max(0);
      let b = pi(compacted, 0).max(0);
      let verdict = ctx_eocc_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ctx_eocc_compactions VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("会话末压缩 {} → {}", agent,
          match verdict {
            "history_accumulated" => "⛔ 历史堆积",
            "compaction_partial" => "⚠️ 压缩不全",
            "eocc_done_all" => "✅ 全压缩",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ctx_eocc_compactions")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("eocc_done_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("会话末压缩扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ctx_eocc_compaction_get, agentos_ctx_eocc_compaction_set, "ctx_eocc_policy", ctx_eocc_value);

#[tauri::command]
pub fn agentos_ctx_eocc_compaction_manage(app: AppHandle, action: String,
  agent: String, sessions: String, compacted: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ctx_eocc_manage(s, &action, &agent, &sessions, &compacted)?;
    ctx_eocc_value(s, Some(last))
  })
}


// ---------- §76-4 单步压缩 ----------
/// 单步压缩判定（纯逻辑）。
pub fn ctx_sac_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "step_context_bloated" }
  else if rate < 0.98 { "sac_partial" }
  else { "sac_done_all" }
}
value_fn!(ctx_sac_value, "ctx_sac_policy",
  "SELECT agent, steps, compacted,verdict \
   FROM ctx_single_action_compactions ORDER BY created_at_ms DESC LIMIT 40",
  "单步压缩", "单步压缩未启用");
fn ctx_sac_manage(s: &Store, action: &str, agent: &str, steps: &str, compacted: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(steps, 0).max(0);
      let b = pi(compacted, 0).max(0);
      let verdict = ctx_sac_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ctx_single_action_compactions VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("单步压缩 {} → {}", agent,
          match verdict {
            "step_context_bloated" => "⛔ 步上下文膨胀",
            "sac_partial" => "⚠️ 单步压缩不全",
            "sac_done_all" => "✅ 全单步压缩",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ctx_single_action_compactions")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("sac_done_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("单步压缩扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ctx_single_action_compaction_get, agentos_ctx_single_action_compaction_set, "ctx_sac_policy", ctx_sac_value);

#[tauri::command]
pub fn agentos_ctx_single_action_compaction_manage(app: AppHandle, action: String,
  agent: String, steps: String, compacted: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ctx_sac_manage(s, &action, &agent, &steps, &compacted)?;
    ctx_sac_value(s, Some(last))
  })
}


// ---------- §76-5 证据不删 ----------
/// 证据不删判定（纯逻辑）。
pub fn ctx_evidence_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "evidence_deleted" }
  else if rate < 0.98 { "retention_partial" }
  else { "evidence_kept_all" }
}
value_fn!(ctx_evidence_value, "ctx_evidence_policy",
  "SELECT agent, artifacts, retained,verdict \
   FROM ctx_evidence_retentions ORDER BY created_at_ms DESC LIMIT 40",
  "证据不删", "证据不删未启用");
fn ctx_evidence_manage(s: &Store, action: &str, agent: &str, artifacts: &str, retained: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(artifacts, 0).max(0);
      let b = pi(retained, 0).max(0);
      let verdict = ctx_evidence_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ctx_evidence_retentions VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("证据不删 {} → {}", agent,
          match verdict {
            "evidence_deleted" => "⛔ 证据被删",
            "retention_partial" => "⚠️ 保留不全",
            "evidence_kept_all" => "✅ 全保留",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ctx_evidence_retentions")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("evidence_kept_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("证据不删扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ctx_evidence_retention_get, agentos_ctx_evidence_retention_set, "ctx_evidence_policy", ctx_evidence_value);

#[tauri::command]
pub fn agentos_ctx_evidence_retention_manage(app: AppHandle, action: String,
  agent: String, artifacts: String, retained: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ctx_evidence_manage(s, &action, &agent, &artifacts, &retained)?;
    ctx_evidence_value(s, Some(last))
  })
}


// ---------- §76-6 窗口定容 ----------
/// 窗口定容判定（纯逻辑）。
pub fn ctx_window_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "window_oversized" }
  else if rate < 0.98 { "sizing_partial" }
  else { "window_sized_all" }
}
value_fn!(ctx_window_value, "ctx_window_policy",
  "SELECT agent, agents, sized,verdict \
   FROM ctx_window_sizings ORDER BY created_at_ms DESC LIMIT 40",
  "窗口定容", "窗口定容未启用");
fn ctx_window_manage(s: &Store, action: &str, agent: &str, agents: &str, sized: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(agents, 0).max(0);
      let b = pi(sized, 0).max(0);
      let verdict = ctx_window_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ctx_window_sizings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("窗口定容 {} → {}", agent,
          match verdict {
            "window_oversized" => "⛔ 窗口过大",
            "sizing_partial" => "⚠️ 定容不全",
            "window_sized_all" => "✅ 全定容",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ctx_window_sizings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("window_sized_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("窗口定容扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ctx_window_sizing_get, agentos_ctx_window_sizing_set, "ctx_window_policy", ctx_window_value);

#[tauri::command]
pub fn agentos_ctx_window_sizing_manage(app: AppHandle, action: String,
  agent: String, agents: String, sized: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ctx_window_manage(s, &action, &agent, &agents, &sized)?;
    ctx_window_value(s, Some(last))
  })
}


// ---------- §76-7 即时检索 ----------
/// 即时检索判定（纯逻辑）。
pub fn ctx_jit_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bulk_preloaded" }
  else if rate < 0.98 { "jit_partial" }
  else { "jit_all" }
}
value_fn!(ctx_jit_value, "ctx_jit_policy",
  "SELECT agent, loads, ondemand,verdict \
   FROM ctx_jit_retrievals ORDER BY created_at_ms DESC LIMIT 40",
  "即时检索", "即时检索未启用");
fn ctx_jit_manage(s: &Store, action: &str, agent: &str, loads: &str, ondemand: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(loads, 0).max(0);
      let b = pi(ondemand, 0).max(0);
      let verdict = ctx_jit_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ctx_jit_retrievals VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("即时检索 {} → {}", agent,
          match verdict {
            "bulk_preloaded" => "⛔ 全量预载",
            "jit_partial" => "⚠️ 按需不全",
            "jit_all" => "✅ 全按需",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ctx_jit_retrievals")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("jit_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("即时检索扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ctx_jit_retrieval_get, agentos_ctx_jit_retrieval_set, "ctx_jit_policy", ctx_jit_value);

#[tauri::command]
pub fn agentos_ctx_jit_retrieval_manage(app: AppHandle, action: String,
  agent: String, loads: String, ondemand: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ctx_jit_manage(s, &action, &agent, &loads, &ondemand)?;
    ctx_jit_value(s, Some(last))
  })
}


// ---------- §76-8 结构化笔记 ----------
/// 结构化笔记判定（纯逻辑）。
pub fn ctx_notes_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "notes_unstructured" }
  else if rate < 0.98 { "notes_partial" }
  else { "notes_structured_all" }
}
value_fn!(ctx_notes_value, "ctx_notes_policy",
  "SELECT agent, notes, structured,verdict \
   FROM ctx_structured_noteses ORDER BY created_at_ms DESC LIMIT 40",
  "结构化笔记", "结构化笔记未启用");
fn ctx_notes_manage(s: &Store, action: &str, agent: &str, notes: &str, structured: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(notes, 0).max(0);
      let b = pi(structured, 0).max(0);
      let verdict = ctx_notes_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ctx_structured_noteses VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("结构化笔记 {} → {}", agent,
          match verdict {
            "notes_unstructured" => "⛔ 笔记无结构",
            "notes_partial" => "⚠️ 结构不全",
            "notes_structured_all" => "✅ 全结构化",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ctx_structured_noteses")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("notes_structured_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("结构化笔记扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ctx_structured_notes_get, agentos_ctx_structured_notes_set, "ctx_notes_policy", ctx_notes_value);

#[tauri::command]
pub fn agentos_ctx_structured_notes_manage(app: AppHandle, action: String,
  agent: String, notes: String, structured: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ctx_notes_manage(s, &action, &agent, &notes, &structured)?;
    ctx_notes_value(s, Some(last))
  })
}


// ---------- §76-9 子代理净窗 ----------
/// 子代理净窗判定（纯逻辑）。
pub fn ctx_subclean_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "subagent_polluted" }
  else if rate < 0.98 { "clean_partial" }
  else { "subagent_clean_all" }
}
value_fn!(ctx_subclean_value, "ctx_subclean_policy",
  "SELECT agent, subtasks, isolated,verdict \
   FROM ctx_subagent_clean_windows ORDER BY created_at_ms DESC LIMIT 40",
  "子代理净窗", "子代理净窗未启用");
fn ctx_subclean_manage(s: &Store, action: &str, agent: &str, subtasks: &str, isolated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(subtasks, 0).max(0);
      let b = pi(isolated, 0).max(0);
      let verdict = ctx_subclean_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ctx_subagent_clean_windows VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("子代理净窗 {} → {}", agent,
          match verdict {
            "subagent_polluted" => "⛔ 子代理污染",
            "clean_partial" => "⚠️ 净窗不全",
            "subagent_clean_all" => "✅ 全净窗",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ctx_subagent_clean_windows")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("subagent_clean_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("子代理净窗扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ctx_subagent_clean_window_get, agentos_ctx_subagent_clean_window_set, "ctx_subclean_policy", ctx_subclean_value);

#[tauri::command]
pub fn agentos_ctx_subagent_clean_window_manage(app: AppHandle, action: String,
  agent: String, subtasks: String, isolated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ctx_subclean_manage(s, &action, &agent, &subtasks, &isolated)?;
    ctx_subclean_value(s, Some(last))
  })
}


// ---------- §76-10 分片预算 ----------
/// 分片预算判定（纯逻辑）。
pub fn ctx_budget_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "slice_uncapped" }
  else if rate < 0.98 { "cap_partial2" }
  else { "slice_capped_all" }
}
value_fn!(ctx_budget_value, "ctx_budget_policy",
  "SELECT agent, slices, capped,verdict \
   FROM ctx_slice_budgets ORDER BY created_at_ms DESC LIMIT 40",
  "分片预算", "分片预算未启用");
fn ctx_budget_manage(s: &Store, action: &str, agent: &str, slices: &str, capped: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(slices, 0).max(0);
      let b = pi(capped, 0).max(0);
      let verdict = ctx_budget_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ctx_slice_budgets VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("分片预算 {} → {}", agent,
          match verdict {
            "slice_uncapped" => "⛔ 分片无封顶",
            "cap_partial2" => "⚠️ 封顶不全",
            "slice_capped_all" => "✅ 全封顶",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ctx_slice_budgets")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("slice_capped_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("分片预算扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ctx_slice_budget_get, agentos_ctx_slice_budget_set, "ctx_budget_policy", ctx_budget_value);

#[tauri::command]
pub fn agentos_ctx_slice_budget_manage(app: AppHandle, action: String,
  agent: String, slices: String, capped: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ctx_budget_manage(s, &action, &agent, &slices, &capped)?;
    ctx_budget_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn ctx_workmem_round74() {
    assert_eq!(ctx_workmem_verdict(20, 14), "memory_mixed");
    assert_eq!(ctx_workmem_verdict(20, 20), "memory_separated_all");
    let s = Store::open_memory().unwrap();
    let r = ctx_workmem_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "memory_mixed");
    let scan = ctx_workmem_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ctx_contract_round74() {
    assert_eq!(ctx_contract_verdict(20, 14), "contract_missing");
    assert_eq!(ctx_contract_verdict(20, 20), "contract_kept_all");
    let s = Store::open_memory().unwrap();
    let r = ctx_contract_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "contract_missing");
    let scan = ctx_contract_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ctx_eocc_round74() {
    assert_eq!(ctx_eocc_verdict(20, 14), "history_accumulated");
    assert_eq!(ctx_eocc_verdict(20, 20), "eocc_done_all");
    let s = Store::open_memory().unwrap();
    let r = ctx_eocc_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "history_accumulated");
    let scan = ctx_eocc_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ctx_sac_round74() {
    assert_eq!(ctx_sac_verdict(20, 14), "step_context_bloated");
    assert_eq!(ctx_sac_verdict(20, 20), "sac_done_all");
    let s = Store::open_memory().unwrap();
    let r = ctx_sac_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "step_context_bloated");
    let scan = ctx_sac_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ctx_evidence_round74() {
    assert_eq!(ctx_evidence_verdict(20, 14), "evidence_deleted");
    assert_eq!(ctx_evidence_verdict(20, 20), "evidence_kept_all");
    let s = Store::open_memory().unwrap();
    let r = ctx_evidence_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "evidence_deleted");
    let scan = ctx_evidence_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ctx_window_round74() {
    assert_eq!(ctx_window_verdict(20, 14), "window_oversized");
    assert_eq!(ctx_window_verdict(20, 20), "window_sized_all");
    let s = Store::open_memory().unwrap();
    let r = ctx_window_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "window_oversized");
    let scan = ctx_window_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ctx_jit_round74() {
    assert_eq!(ctx_jit_verdict(20, 14), "bulk_preloaded");
    assert_eq!(ctx_jit_verdict(20, 20), "jit_all");
    let s = Store::open_memory().unwrap();
    let r = ctx_jit_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bulk_preloaded");
    let scan = ctx_jit_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ctx_notes_round74() {
    assert_eq!(ctx_notes_verdict(20, 14), "notes_unstructured");
    assert_eq!(ctx_notes_verdict(20, 20), "notes_structured_all");
    let s = Store::open_memory().unwrap();
    let r = ctx_notes_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "notes_unstructured");
    let scan = ctx_notes_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ctx_subclean_round74() {
    assert_eq!(ctx_subclean_verdict(20, 14), "subagent_polluted");
    assert_eq!(ctx_subclean_verdict(20, 20), "subagent_clean_all");
    let s = Store::open_memory().unwrap();
    let r = ctx_subclean_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "subagent_polluted");
    let scan = ctx_subclean_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ctx_budget_round74() {
    assert_eq!(ctx_budget_verdict(20, 14), "slice_uncapped");
    assert_eq!(ctx_budget_verdict(20, 20), "slice_capped_all");
    let s = Store::open_memory().unwrap();
    let r = ctx_budget_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "slice_uncapped");
    let scan = ctx_budget_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
