//! 第88轮（2026-12-24，§90 十项）：睡眠巩固、干扰遗忘、记忆成熟、再巩固、多线索检索、退化遗忘、跨层迁移、受治理巩固、巩固致错、情节保留。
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


// ---------- §90-1 睡眠巩固 ----------
/// 睡眠巩固判定（纯逻辑）。
pub fn mem_sleepcons_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mem_sleepcons_value, "mem_sleepcons_policy",
  "SELECT agent, memories, kept,verdict \
   FROM mem_sleep_consolidations ORDER BY created_at_ms DESC LIMIT 40",
  "睡眠巩固", "睡眠巩固未启用");
fn mem_sleepcons_manage(s: &Store, action: &str, agent: &str, memories: &str, kept: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(memories, 0).max(0);
      let b = pi(kept, 0).max(0);
      let verdict = mem_sleepcons_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mem_sleep_consolidations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("睡眠巩固 {} → {}", agent,
          match verdict {
            "bad" => "巩固误删误留",
            "mid" => "巩固精度偏低",
            "good" => "睡眠巩固完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mem_sleep_consolidations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("睡眠巩固扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mem_sleep_consolidation_get, agentos_mem_sleep_consolidation_set, "mem_sleepcons_policy", mem_sleepcons_value);

#[tauri::command]
pub fn agentos_mem_sleep_consolidation_manage(app: AppHandle, action: String,
  agent: String, memories: String, kept: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mem_sleepcons_manage(s, &action, &agent, &memories, &kept)?;
    mem_sleepcons_value(s, Some(last))
  })
}


// ---------- §90-2 干扰遗忘 ----------
/// 干扰遗忘判定（纯逻辑）。
pub fn mem_interfere_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mem_interfere_value, "mem_interfere_policy",
  "SELECT agent, memories, pruned,verdict \
   FROM mem_interference_forgets ORDER BY created_at_ms DESC LIMIT 40",
  "干扰遗忘", "干扰遗忘未启用");
fn mem_interfere_manage(s: &Store, action: &str, agent: &str, memories: &str, pruned: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(memories, 0).max(0);
      let b = pi(pruned, 0).max(0);
      let verdict = mem_interfere_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mem_interference_forgets VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("干扰遗忘 {} → {}", agent,
          match verdict {
            "bad" => "陈旧记忆堆积",
            "mid" => "遗忘覆盖不全",
            "good" => "干扰遗忘完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mem_interference_forgets")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("干扰遗忘扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mem_interference_forget_get, agentos_mem_interference_forget_set, "mem_interfere_policy", mem_interfere_value);

#[tauri::command]
pub fn agentos_mem_interference_forget_manage(app: AppHandle, action: String,
  agent: String, memories: String, pruned: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mem_interfere_manage(s, &action, &agent, &memories, &pruned)?;
    mem_interfere_value(s, Some(last))
  })
}


// ---------- §90-3 记忆成熟 ----------
/// 记忆成熟判定（纯逻辑）。
pub fn mem_mature_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mem_mature_value, "mem_mature_policy",
  "SELECT agent, memories, matured,verdict \
   FROM mem_engram_maturations ORDER BY created_at_ms DESC LIMIT 40",
  "记忆成熟", "记忆成熟未启用");
fn mem_mature_manage(s: &Store, action: &str, agent: &str, memories: &str, matured: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(memories, 0).max(0);
      let b = pi(matured, 0).max(0);
      let verdict = mem_mature_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mem_engram_maturations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("记忆成熟 {} → {}", agent,
          match verdict {
            "bad" => "未验记忆直入长期",
            "mid" => "成熟门控不全",
            "good" => "记忆成熟完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mem_engram_maturations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("记忆成熟扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mem_engram_maturation_get, agentos_mem_engram_maturation_set, "mem_mature_policy", mem_mature_value);

#[tauri::command]
pub fn agentos_mem_engram_maturation_manage(app: AppHandle, action: String,
  agent: String, memories: String, matured: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mem_mature_manage(s, &action, &agent, &memories, &matured)?;
    mem_mature_value(s, Some(last))
  })
}


// ---------- §90-4 再巩固 ----------
/// 再巩固判定（纯逻辑）。
pub fn mem_recons_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mem_recons_value, "mem_recons_policy",
  "SELECT agent, retrievals, reconciled,verdict \
   FROM mem_reconsolidations ORDER BY created_at_ms DESC LIMIT 40",
  "再巩固", "再巩固未启用");
fn mem_recons_manage(s: &Store, action: &str, agent: &str, retrievals: &str, reconciled: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(retrievals, 0).max(0);
      let b = pi(reconciled, 0).max(0);
      let verdict = mem_recons_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mem_reconsolidations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("再巩固 {} → {}", agent,
          match verdict {
            "bad" => "矛盾记忆并存",
            "mid" => "再巩固不全",
            "good" => "再巩固完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mem_reconsolidations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("再巩固扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mem_reconsolidation_get, agentos_mem_reconsolidation_set, "mem_recons_policy", mem_recons_value);

#[tauri::command]
pub fn agentos_mem_reconsolidation_manage(app: AppHandle, action: String,
  agent: String, retrievals: String, reconciled: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mem_recons_manage(s, &action, &agent, &retrievals, &reconciled)?;
    mem_recons_value(s, Some(last))
  })
}


// ---------- §90-5 多线索检索 ----------
/// 多线索检索判定（纯逻辑）。
pub fn mem_multicue_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mem_multicue_value, "mem_multicue_policy",
  "SELECT agent, queries, recalled,verdict \
   FROM mem_multi_cues ORDER BY created_at_ms DESC LIMIT 40",
  "多线索检索", "多线索检索未启用");
fn mem_multicue_manage(s: &Store, action: &str, agent: &str, queries: &str, recalled: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(queries, 0).max(0);
      let b = pi(recalled, 0).max(0);
      let verdict = mem_multicue_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mem_multi_cues VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("多线索检索 {} → {}", agent,
          match verdict {
            "bad" => "单线索召回漏检",
            "mid" => "多线索覆盖不全",
            "good" => "多线索检索完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mem_multi_cues")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("多线索检索扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mem_multi_cue_get, agentos_mem_multi_cue_set, "mem_multicue_policy", mem_multicue_value);

#[tauri::command]
pub fn agentos_mem_multi_cue_manage(app: AppHandle, action: String,
  agent: String, queries: String, recalled: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mem_multicue_manage(s, &action, &agent, &queries, &recalled)?;
    mem_multicue_value(s, Some(last))
  })
}


// ---------- §90-6 退化遗忘 ----------
/// 退化遗忘判定（纯逻辑）。
pub fn mem_degenforget_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mem_degenforget_value, "mem_degenforget_policy",
  "SELECT agent, decisions, acted,verdict \
   FROM mem_degenerate_forgets ORDER BY created_at_ms DESC LIMIT 40",
  "退化遗忘", "退化遗忘未启用");
fn mem_degenforget_manage(s: &Store, action: &str, agent: &str, decisions: &str, acted: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(decisions, 0).max(0);
      let b = pi(acted, 0).max(0);
      let verdict = mem_degenforget_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mem_degenerate_forgets VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("退化遗忘 {} → {}", agent,
          match verdict {
            "bad" => "假高精度真惰性",
            "mid" => "行动率偏低",
            "good" => "巩固行动完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mem_degenerate_forgets")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("退化遗忘扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mem_degenerate_forget_get, agentos_mem_degenerate_forget_set, "mem_degenforget_policy", mem_degenforget_value);

#[tauri::command]
pub fn agentos_mem_degenerate_forget_manage(app: AppHandle, action: String,
  agent: String, decisions: String, acted: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mem_degenforget_manage(s, &action, &agent, &decisions, &acted)?;
    mem_degenforget_value(s, Some(last))
  })
}


// ---------- §90-7 跨层迁移 ----------
/// 跨层迁移判定（纯逻辑）。
pub fn mem_crosslevel_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mem_crosslevel_value, "mem_crosslevel_policy",
  "SELECT agent, episodes, transferred,verdict \
   FROM mem_cross_levels ORDER BY created_at_ms DESC LIMIT 40",
  "跨层迁移", "跨层迁移未启用");
fn mem_crosslevel_manage(s: &Store, action: &str, agent: &str, episodes: &str, transferred: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(episodes, 0).max(0);
      let b = pi(transferred, 0).max(0);
      let verdict = mem_crosslevel_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mem_cross_levels VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("跨层迁移 {} → {}", agent,
          match verdict {
            "bad" => "只保留不迁移",
            "mid" => "跨层迁移不全",
            "good" => "跨层迁移完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mem_cross_levels")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("跨层迁移扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mem_cross_level_get, agentos_mem_cross_level_set, "mem_crosslevel_policy", mem_crosslevel_value);

#[tauri::command]
pub fn agentos_mem_cross_level_manage(app: AppHandle, action: String,
  agent: String, episodes: String, transferred: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mem_crosslevel_manage(s, &action, &agent, &episodes, &transferred)?;
    mem_crosslevel_value(s, Some(last))
  })
}


// ---------- §90-8 受治理巩固 ----------
/// 受治理巩固判定（纯逻辑）。
pub fn mem_governed_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mem_governed_value, "mem_governed_policy",
  "SELECT agent, consolidations, gated,verdict \
   FROM mem_governed_consolidations ORDER BY created_at_ms DESC LIMIT 40",
  "受治理巩固", "受治理巩固未启用");
fn mem_governed_manage(s: &Store, action: &str, agent: &str, consolidations: &str, gated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(consolidations, 0).max(0);
      let b = pi(gated, 0).max(0);
      let verdict = mem_governed_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mem_governed_consolidations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("受治理巩固 {} → {}", agent,
          match verdict {
            "bad" => "巩固无治理",
            "mid" => "治理覆盖不全",
            "good" => "受治理巩固完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mem_governed_consolidations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("受治理巩固扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mem_governed_consolidation_get, agentos_mem_governed_consolidation_set, "mem_governed_policy", mem_governed_value);

#[tauri::command]
pub fn agentos_mem_governed_consolidation_manage(app: AppHandle, action: String,
  agent: String, consolidations: String, gated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mem_governed_manage(s, &action, &agent, &consolidations, &gated)?;
    mem_governed_value(s, Some(last))
  })
}


// ---------- §90-9 巩固致错 ----------
/// 巩固致错判定（纯逻辑）。
pub fn mem_faultycons_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mem_faultycons_value, "mem_faultycons_policy",
  "SELECT agent, tasks, kept,verdict \
   FROM mem_faulty_consolidations ORDER BY created_at_ms DESC LIMIT 40",
  "巩固致错", "巩固致错未启用");
fn mem_faultycons_manage(s: &Store, action: &str, agent: &str, tasks: &str, kept: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tasks, 0).max(0);
      let b = pi(kept, 0).max(0);
      let verdict = mem_faultycons_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mem_faulty_consolidations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("巩固致错 {} → {}", agent,
          match verdict {
            "bad" => "巩固反伤效用",
            "mid" => "效用保持偏低",
            "good" => "巩固效用完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mem_faulty_consolidations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("巩固致错扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mem_faulty_consolidation_get, agentos_mem_faulty_consolidation_set, "mem_faultycons_policy", mem_faultycons_value);

#[tauri::command]
pub fn agentos_mem_faulty_consolidation_manage(app: AppHandle, action: String,
  agent: String, tasks: String, kept: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mem_faultycons_manage(s, &action, &agent, &tasks, &kept)?;
    mem_faultycons_value(s, Some(last))
  })
}


// ---------- §90-10 情节保留 ----------
/// 情节保留判定（纯逻辑）。
pub fn mem_episodic_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mem_episodic_value, "mem_episodic_policy",
  "SELECT agent, episodes, retained,verdict \
   FROM mem_episodic_retentions ORDER BY created_at_ms DESC LIMIT 40",
  "情节保留", "情节保留未启用");
fn mem_episodic_manage(s: &Store, action: &str, agent: &str, episodes: &str, retained: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(episodes, 0).max(0);
      let b = pi(retained, 0).max(0);
      let verdict = mem_episodic_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mem_episodic_retentions VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("情节保留 {} → {}", agent,
          match verdict {
            "bad" => "强巩固毁情节",
            "mid" => "情节保留不全",
            "good" => "情节保留完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mem_episodic_retentions")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("情节保留扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mem_episodic_retention_get, agentos_mem_episodic_retention_set, "mem_episodic_policy", mem_episodic_value);

#[tauri::command]
pub fn agentos_mem_episodic_retention_manage(app: AppHandle, action: String,
  agent: String, episodes: String, retained: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mem_episodic_manage(s, &action, &agent, &episodes, &retained)?;
    mem_episodic_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn mem_sleepcons_round88() {
    assert_eq!(mem_sleepcons_verdict(20, 14), "bad");
    assert_eq!(mem_sleepcons_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mem_sleepcons_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mem_sleepcons_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mem_interfere_round88() {
    assert_eq!(mem_interfere_verdict(20, 14), "bad");
    assert_eq!(mem_interfere_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mem_interfere_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mem_interfere_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mem_mature_round88() {
    assert_eq!(mem_mature_verdict(20, 14), "bad");
    assert_eq!(mem_mature_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mem_mature_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mem_mature_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mem_recons_round88() {
    assert_eq!(mem_recons_verdict(20, 14), "bad");
    assert_eq!(mem_recons_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mem_recons_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mem_recons_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mem_multicue_round88() {
    assert_eq!(mem_multicue_verdict(20, 14), "bad");
    assert_eq!(mem_multicue_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mem_multicue_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mem_multicue_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mem_degenforget_round88() {
    assert_eq!(mem_degenforget_verdict(20, 14), "bad");
    assert_eq!(mem_degenforget_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mem_degenforget_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mem_degenforget_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mem_crosslevel_round88() {
    assert_eq!(mem_crosslevel_verdict(20, 14), "bad");
    assert_eq!(mem_crosslevel_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mem_crosslevel_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mem_crosslevel_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mem_governed_round88() {
    assert_eq!(mem_governed_verdict(20, 14), "bad");
    assert_eq!(mem_governed_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mem_governed_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mem_governed_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mem_faultycons_round88() {
    assert_eq!(mem_faultycons_verdict(20, 14), "bad");
    assert_eq!(mem_faultycons_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mem_faultycons_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mem_faultycons_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mem_episodic_round88() {
    assert_eq!(mem_episodic_verdict(20, 14), "bad");
    assert_eq!(mem_episodic_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mem_episodic_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mem_episodic_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
