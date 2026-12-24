//! 第95轮（2026-12-24，§97 十项）：组内相对信用、在场信用防护、首错定位、Shapley信用分配、信用守恒、带符号消息信用、修复感知偏好、交接信息使用审计、引入传播修复区分、技能改动靶向。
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


// ---------- §97-1 组内相对信用 ----------
/// 组内相对信用判定（纯逻辑）。
pub fn ca_grouprelative_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ca_grouprelative_value, "ca_grouprelative_policy",
  "SELECT agent, groups, attributed,verdict \
   FROM ca_group_relative_credits ORDER BY created_at_ms DESC LIMIT 40",
  "组内相对信用", "组内相对信用未启用");
fn ca_grouprelative_manage(s: &Store, action: &str, agent: &str, groups: &str, attributed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(groups, 0).max(0);
      let b = pi(attributed, 0).max(0);
      let verdict = ca_grouprelative_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ca_group_relative_credits VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("组内相对信用 {} → {}", agent,
          match verdict {
            "bad" => "按在场即给信用",
            "mid" => "对比归因不全",
            "good" => "组内相对信用完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ca_group_relative_credits")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("组内相对信用扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ca_group_relative_credit_get, agentos_ca_group_relative_credit_set, "ca_grouprelative_policy", ca_grouprelative_value);

#[tauri::command]
pub fn agentos_ca_group_relative_credit_manage(app: AppHandle, action: String,
  agent: String, groups: String, attributed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ca_grouprelative_manage(s, &action, &agent, &groups, &attributed)?;
    ca_grouprelative_value(s, Some(last))
  })
}


// ---------- §97-2 在场信用防护 ----------
/// 在场信用防护判定（纯逻辑）。
pub fn ca_presence_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ca_presence_value, "ca_presence_policy",
  "SELECT agent, skills, guarded,verdict \
   FROM ca_presence_credit_guards ORDER BY created_at_ms DESC LIMIT 40",
  "在场信用防护", "在场信用防护未启用");
fn ca_presence_manage(s: &Store, action: &str, agent: &str, skills: &str, guarded: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(skills, 0).max(0);
      let b = pi(guarded, 0).max(0);
      let verdict = ca_presence_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ca_presence_credit_guards VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("在场信用防护 {} → {}", agent,
          match verdict {
            "bad" => "有害技能蹭成功获奖",
            "mid" => "防护覆盖不全",
            "good" => "在场信用防护完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ca_presence_credit_guards")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("在场信用防护扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ca_presence_credit_guard_get, agentos_ca_presence_credit_guard_set, "ca_presence_policy", ca_presence_value);

#[tauri::command]
pub fn agentos_ca_presence_credit_guard_manage(app: AppHandle, action: String,
  agent: String, skills: String, guarded: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ca_presence_manage(s, &action, &agent, &skills, &guarded)?;
    ca_presence_value(s, Some(last))
  })
}


// ---------- §97-3 首错定位 ----------
/// 首错定位判定（纯逻辑）。
pub fn ca_firsterror_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ca_firsterror_value, "ca_firsterror_policy",
  "SELECT agent, failures, localized,verdict \
   FROM ca_first_error_localizations ORDER BY created_at_ms DESC LIMIT 40",
  "首错定位", "首错定位未启用");
fn ca_firsterror_manage(s: &Store, action: &str, agent: &str, failures: &str, localized: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(failures, 0).max(0);
      let b = pi(localized, 0).max(0);
      let verdict = ca_firsterror_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ca_first_error_localizations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("首错定位 {} → {}", agent,
          match verdict {
            "bad" => "只罚表面出错者",
            "mid" => "首错定位不全",
            "good" => "首错定位完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ca_first_error_localizations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("首错定位扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ca_first_error_localization_get, agentos_ca_first_error_localization_set, "ca_firsterror_policy", ca_firsterror_value);

#[tauri::command]
pub fn agentos_ca_first_error_localization_manage(app: AppHandle, action: String,
  agent: String, failures: String, localized: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ca_firsterror_manage(s, &action, &agent, &failures, &localized)?;
    ca_firsterror_value(s, Some(last))
  })
}


// ---------- §97-4 Shapley信用分配 ----------
/// Shapley信用分配判定（纯逻辑）。
pub fn ca_shapley_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ca_shapley_value, "ca_shapley_policy",
  "SELECT agent, episodes, allocated,verdict \
   FROM ca_shapley_credits ORDER BY created_at_ms DESC LIMIT 40",
  "Shapley信用分配", "Shapley信用分配未启用");
fn ca_shapley_manage(s: &Store, action: &str, agent: &str, episodes: &str, allocated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(episodes, 0).max(0);
      let b = pi(allocated, 0).max(0);
      let verdict = ca_shapley_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ca_shapley_credits VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("Shapley信用分配 {} → {}", agent,
          match verdict {
            "bad" => "信用分配失衡",
            "mid" => "分配覆盖不全",
            "good" => "Shapley分配完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ca_shapley_credits")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("Shapley信用分配扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ca_shapley_credit_get, agentos_ca_shapley_credit_set, "ca_shapley_policy", ca_shapley_value);

#[tauri::command]
pub fn agentos_ca_shapley_credit_manage(app: AppHandle, action: String,
  agent: String, episodes: String, allocated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ca_shapley_manage(s, &action, &agent, &episodes, &allocated)?;
    ca_shapley_value(s, Some(last))
  })
}


// ---------- §97-5 信用守恒 ----------
/// 信用守恒判定（纯逻辑）。
pub fn ca_conserving_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ca_conserving_value, "ca_conserving_policy",
  "SELECT agent, allocations, conserved,verdict \
   FROM ca_credit_conservations ORDER BY created_at_ms DESC LIMIT 40",
  "信用守恒", "信用守恒未启用");
fn ca_conserving_manage(s: &Store, action: &str, agent: &str, allocations: &str, conserved: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(allocations, 0).max(0);
      let b = pi(conserved, 0).max(0);
      let verdict = ca_conserving_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ca_credit_conservations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("信用守恒 {} → {}", agent,
          match verdict {
            "bad" => "信用凭空增减",
            "mid" => "守恒核查不全",
            "good" => "信用守恒完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ca_credit_conservations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("信用守恒扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ca_credit_conservation_get, agentos_ca_credit_conservation_set, "ca_conserving_policy", ca_conserving_value);

#[tauri::command]
pub fn agentos_ca_credit_conservation_manage(app: AppHandle, action: String,
  agent: String, allocations: String, conserved: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ca_conserving_manage(s, &action, &agent, &allocations, &conserved)?;
    ca_conserving_value(s, Some(last))
  })
}


// ---------- §97-6 带符号消息信用 ----------
/// 带符号消息信用判定（纯逻辑）。
pub fn ca_signedmsg_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ca_signedmsg_value, "ca_signedmsg_policy",
  "SELECT agent, messages, signed,verdict \
   FROM ca_signed_message_credits ORDER BY created_at_ms DESC LIMIT 40",
  "带符号消息信用", "带符号消息信用未启用");
fn ca_signedmsg_manage(s: &Store, action: &str, agent: &str, messages: &str, signed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(messages, 0).max(0);
      let b = pi(signed, 0).max(0);
      let verdict = ca_signedmsg_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ca_signed_message_credits VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("带符号消息信用 {} → {}", agent,
          match verdict {
            "bad" => "冗余破坏消息同奖",
            "mid" => "标注覆盖不全",
            "good" => "消息信用完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ca_signed_message_credits")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("带符号消息信用扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ca_signed_message_credit_get, agentos_ca_signed_message_credit_set, "ca_signedmsg_policy", ca_signedmsg_value);

#[tauri::command]
pub fn agentos_ca_signed_message_credit_manage(app: AppHandle, action: String,
  agent: String, messages: String, signed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ca_signedmsg_manage(s, &action, &agent, &messages, &signed)?;
    ca_signedmsg_value(s, Some(last))
  })
}


// ---------- §97-7 修复感知偏好 ----------
/// 修复感知偏好判定（纯逻辑）。
pub fn ca_repair_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ca_repair_value, "ca_repair_policy",
  "SELECT agent, repairs, rewarded,verdict \
   FROM ca_repair_aware_preferences ORDER BY created_at_ms DESC LIMIT 40",
  "修复感知偏好", "修复感知偏好未启用");
fn ca_repair_manage(s: &Store, action: &str, agent: &str, repairs: &str, rewarded: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(repairs, 0).max(0);
      let b = pi(rewarded, 0).max(0);
      let verdict = ca_repair_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ca_repair_aware_preferences VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("修复感知偏好 {} → {}", agent,
          match verdict {
            "bad" => "修复与肇事同罚",
            "mid" => "偏好覆盖不全",
            "good" => "修复感知完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ca_repair_aware_preferences")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("修复感知偏好扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ca_repair_aware_preference_get, agentos_ca_repair_aware_preference_set, "ca_repair_policy", ca_repair_value);

#[tauri::command]
pub fn agentos_ca_repair_aware_preference_manage(app: AppHandle, action: String,
  agent: String, repairs: String, rewarded: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ca_repair_manage(s, &action, &agent, &repairs, &rewarded)?;
    ca_repair_value(s, Some(last))
  })
}


// ---------- §97-8 交接信息使用审计 ----------
/// 交接信息使用审计判定（纯逻辑）。
pub fn ca_handoffaudit_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ca_handoffaudit_value, "ca_handoffaudit_policy",
  "SELECT agent, handoffs, faithful,verdict \
   FROM ca_handoff_use_audits ORDER BY created_at_ms DESC LIMIT 40",
  "交接信息使用审计", "交接信息使用审计未启用");
fn ca_handoffaudit_manage(s: &Store, action: &str, agent: &str, handoffs: &str, faithful: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(handoffs, 0).max(0);
      let b = pi(faithful, 0).max(0);
      let verdict = ca_handoffaudit_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ca_handoff_use_audits VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("交接信息使用审计 {} → {}", agent,
          match verdict {
            "bad" => "只追踪不审计使用",
            "mid" => "审计覆盖不全",
            "good" => "交接审计完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ca_handoff_use_audits")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("交接信息使用审计扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ca_handoff_use_audit_get, agentos_ca_handoff_use_audit_set, "ca_handoffaudit_policy", ca_handoffaudit_value);

#[tauri::command]
pub fn agentos_ca_handoff_use_audit_manage(app: AppHandle, action: String,
  agent: String, handoffs: String, faithful: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ca_handoffaudit_manage(s, &action, &agent, &handoffs, &faithful)?;
    ca_handoffaudit_value(s, Some(last))
  })
}


// ---------- §97-9 引入传播修复区分 ----------
/// 引入传播修复区分判定（纯逻辑）。
pub fn ca_intropagate_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ca_intropagate_value, "ca_intropagate_policy",
  "SELECT agent, errors, classified,verdict \
   FROM ca_error_intro_propagates ORDER BY created_at_ms DESC LIMIT 40",
  "引入传播修复区分", "引入传播修复区分未启用");
fn ca_intropagate_manage(s: &Store, action: &str, agent: &str, errors: &str, classified: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(errors, 0).max(0);
      let b = pi(classified, 0).max(0);
      let verdict = ca_intropagate_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ca_error_intro_propagates VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("引入传播修复区分 {} → {}", agent,
          match verdict {
            "bad" => "引入者与传播者混罚",
            "mid" => "分类覆盖不全",
            "good" => "三分类完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ca_error_intro_propagates")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("引入传播修复区分扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ca_error_intro_propagate_get, agentos_ca_error_intro_propagate_set, "ca_intropagate_policy", ca_intropagate_value);

#[tauri::command]
pub fn agentos_ca_error_intro_propagate_manage(app: AppHandle, action: String,
  agent: String, errors: String, classified: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ca_intropagate_manage(s, &action, &agent, &errors, &classified)?;
    ca_intropagate_value(s, Some(last))
  })
}


// ---------- §97-10 技能改动靶向 ----------
/// 技能改动靶向判定（纯逻辑）。
pub fn ca_skillchange_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ca_skillchange_value, "ca_skillchange_policy",
  "SELECT agent, edits, targeted,verdict \
   FROM ca_skill_change_targets ORDER BY created_at_ms DESC LIMIT 40",
  "技能改动靶向", "技能改动靶向未启用");
fn ca_skillchange_manage(s: &Store, action: &str, agent: &str, edits: &str, targeted: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(edits, 0).max(0);
      let b = pi(targeted, 0).max(0);
      let verdict = ca_skillchange_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ca_skill_change_targets VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("技能改动靶向 {} → {}", agent,
          match verdict {
            "bad" => "全队技能一起改",
            "mid" => "靶向覆盖不全",
            "good" => "技能靶向完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ca_skill_change_targets")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("技能改动靶向扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ca_skill_change_target_get, agentos_ca_skill_change_target_set, "ca_skillchange_policy", ca_skillchange_value);

#[tauri::command]
pub fn agentos_ca_skill_change_target_manage(app: AppHandle, action: String,
  agent: String, edits: String, targeted: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ca_skillchange_manage(s, &action, &agent, &edits, &targeted)?;
    ca_skillchange_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn ca_grouprelative_round95() {
    assert_eq!(ca_grouprelative_verdict(20, 14), "bad");
    assert_eq!(ca_grouprelative_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ca_grouprelative_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ca_grouprelative_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ca_presence_round95() {
    assert_eq!(ca_presence_verdict(20, 14), "bad");
    assert_eq!(ca_presence_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ca_presence_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ca_presence_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ca_firsterror_round95() {
    assert_eq!(ca_firsterror_verdict(20, 14), "bad");
    assert_eq!(ca_firsterror_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ca_firsterror_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ca_firsterror_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ca_shapley_round95() {
    assert_eq!(ca_shapley_verdict(20, 14), "bad");
    assert_eq!(ca_shapley_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ca_shapley_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ca_shapley_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ca_conserving_round95() {
    assert_eq!(ca_conserving_verdict(20, 14), "bad");
    assert_eq!(ca_conserving_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ca_conserving_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ca_conserving_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ca_signedmsg_round95() {
    assert_eq!(ca_signedmsg_verdict(20, 14), "bad");
    assert_eq!(ca_signedmsg_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ca_signedmsg_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ca_signedmsg_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ca_repair_round95() {
    assert_eq!(ca_repair_verdict(20, 14), "bad");
    assert_eq!(ca_repair_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ca_repair_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ca_repair_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ca_handoffaudit_round95() {
    assert_eq!(ca_handoffaudit_verdict(20, 14), "bad");
    assert_eq!(ca_handoffaudit_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ca_handoffaudit_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ca_handoffaudit_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ca_intropagate_round95() {
    assert_eq!(ca_intropagate_verdict(20, 14), "bad");
    assert_eq!(ca_intropagate_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ca_intropagate_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ca_intropagate_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ca_skillchange_round95() {
    assert_eq!(ca_skillchange_verdict(20, 14), "bad");
    assert_eq!(ca_skillchange_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ca_skillchange_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ca_skillchange_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
