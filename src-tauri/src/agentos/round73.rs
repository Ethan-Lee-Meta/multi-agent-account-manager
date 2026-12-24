//! 第73轮（2026-12-24，§75 十项）：私有约束披露、信息不足检测、替补连续性、披露成本、交接清单、规则遗漏、冗长成本、私有诊断共享、工具可见性、交接轮次。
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


// ---------- §75-1 私有约束披露 ----------
/// 私有约束披露判定（纯逻辑）。
pub fn hand_disclose_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "constraint_withheld" }
  else if rate < 0.98 { "disclosure_partial" }
  else { "constraint_disclosed_all" }
}
value_fn!(hand_disclose_value, "hand_disclose_policy",
  "SELECT agent, constraints, disclosed,verdict \
   FROM hand_constraint_disclosures ORDER BY created_at_ms DESC LIMIT 40",
  "私有约束披露", "私有约束披露未启用");
fn hand_disclose_manage(s: &Store, action: &str, agent: &str, constraints: &str, disclosed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(constraints, 0).max(0);
      let b = pi(disclosed, 0).max(0);
      let verdict = hand_disclose_verdict(a, b);
      s.conn.execute(
        "INSERT INTO hand_constraint_disclosures VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("私有约束披露 {} → {}", agent,
          match verdict {
            "constraint_withheld" => "⛔ 约束未披露",
            "disclosure_partial" => "⚠️ 披露不全",
            "constraint_disclosed_all" => "✅ 全披露",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM hand_constraint_disclosures")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("constraint_disclosed_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("私有约束披露扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_hand_constraint_disclosure_get, agentos_hand_constraint_disclosure_set, "hand_disclose_policy", hand_disclose_value);

#[tauri::command]
pub fn agentos_hand_constraint_disclosure_manage(app: AppHandle, action: String,
  agent: String, constraints: String, disclosed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = hand_disclose_manage(s, &action, &agent, &constraints, &disclosed)?;
    hand_disclose_value(s, Some(last))
  })
}


// ---------- §75-2 信息不足检测 ----------
/// 信息不足检测判定（纯逻辑）。
pub fn hand_underinfo_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "underinforming" }
  else if rate < 0.98 { "sufficiency_partial" }
  else { "handoff_sufficient_all" }
}
value_fn!(hand_underinfo_value, "hand_underinfo_policy",
  "SELECT agent, handoffs, sufficient,verdict \
   FROM hand_underinformings ORDER BY created_at_ms DESC LIMIT 40",
  "信息不足检测", "信息不足检测未启用");
fn hand_underinfo_manage(s: &Store, action: &str, agent: &str, handoffs: &str, sufficient: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(handoffs, 0).max(0);
      let b = pi(sufficient, 0).max(0);
      let verdict = hand_underinfo_verdict(a, b);
      s.conn.execute(
        "INSERT INTO hand_underinformings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("信息不足检测 {} → {}", agent,
          match verdict {
            "underinforming" => "⛔ 信息不足",
            "sufficiency_partial" => "⚠️ 充分不全",
            "handoff_sufficient_all" => "✅ 全充分",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM hand_underinformings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("handoff_sufficient_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("信息不足检测扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_hand_underinforming_get, agentos_hand_underinforming_set, "hand_underinfo_policy", hand_underinfo_value);

#[tauri::command]
pub fn agentos_hand_underinforming_manage(app: AppHandle, action: String,
  agent: String, handoffs: String, sufficient: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = hand_underinfo_manage(s, &action, &agent, &handoffs, &sufficient)?;
    hand_underinfo_value(s, Some(last))
  })
}


// ---------- §75-3 替补连续性 ----------
/// 替补连续性判定（纯逻辑）。
pub fn hand_replace_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "continuity_broken" }
  else if rate < 0.98 { "continuity_partial" }
  else { "continuity_kept_all" }
}
value_fn!(hand_replace_value, "hand_replace_policy",
  "SELECT agent, takeovers, completed,verdict \
   FROM hand_replacement_continuities ORDER BY created_at_ms DESC LIMIT 40",
  "替补连续性", "替补连续性未启用");
fn hand_replace_manage(s: &Store, action: &str, agent: &str, takeovers: &str, completed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(takeovers, 0).max(0);
      let b = pi(completed, 0).max(0);
      let verdict = hand_replace_verdict(a, b);
      s.conn.execute(
        "INSERT INTO hand_replacement_continuities VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("替补连续性 {} → {}", agent,
          match verdict {
            "continuity_broken" => "⛔ 接续中断",
            "continuity_partial" => "⚠️ 接续不全",
            "continuity_kept_all" => "✅ 全接续",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM hand_replacement_continuities")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("continuity_kept_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("替补连续性扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_hand_replacement_continuity_get, agentos_hand_replacement_continuity_set, "hand_replace_policy", hand_replace_value);

#[tauri::command]
pub fn agentos_hand_replacement_continuity_manage(app: AppHandle, action: String,
  agent: String, takeovers: String, completed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = hand_replace_manage(s, &action, &agent, &takeovers, &completed)?;
    hand_replace_value(s, Some(last))
  })
}


// ---------- §75-4 披露成本 ----------
/// 披露成本判定（纯逻辑）。
pub fn hand_disccost_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "disclosure_skipped" }
  else if rate < 0.98 { "sharing_partial" }
  else { "disclosure_shared_all" }
}
value_fn!(hand_disccost_value, "hand_disccost_policy",
  "SELECT agent, tasks, shared,verdict \
   FROM hand_disclosure_costs ORDER BY created_at_ms DESC LIMIT 40",
  "披露成本", "披露成本未启用");
fn hand_disccost_manage(s: &Store, action: &str, agent: &str, tasks: &str, shared: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tasks, 0).max(0);
      let b = pi(shared, 0).max(0);
      let verdict = hand_disccost_verdict(a, b);
      s.conn.execute(
        "INSERT INTO hand_disclosure_costs VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("披露成本 {} → {}", agent,
          match verdict {
            "disclosure_skipped" => "⛔ 省披露",
            "sharing_partial" => "⚠️ 共享不全",
            "disclosure_shared_all" => "✅ 全共享",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM hand_disclosure_costs")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("disclosure_shared_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("披露成本扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_hand_disclosure_cost_get, agentos_hand_disclosure_cost_set, "hand_disccost_policy", hand_disccost_value);

#[tauri::command]
pub fn agentos_hand_disclosure_cost_manage(app: AppHandle, action: String,
  agent: String, tasks: String, shared: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = hand_disccost_manage(s, &action, &agent, &tasks, &shared)?;
    hand_disccost_value(s, Some(last))
  })
}


// ---------- §75-5 交接清单 ----------
/// 交接清单判定（纯逻辑）。
pub fn hand_checklist_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "checklist_skipped" }
  else if rate < 0.98 { "checklist_partial" }
  else { "checklist_done_all" }
}
value_fn!(hand_checklist_value, "hand_checklist_policy",
  "SELECT agent, handoffs, checked,verdict \
   FROM hand_handoff_checklists ORDER BY created_at_ms DESC LIMIT 40",
  "交接清单", "交接清单未启用");
fn hand_checklist_manage(s: &Store, action: &str, agent: &str, handoffs: &str, checked: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(handoffs, 0).max(0);
      let b = pi(checked, 0).max(0);
      let verdict = hand_checklist_verdict(a, b);
      s.conn.execute(
        "INSERT INTO hand_handoff_checklists VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("交接清单 {} → {}", agent,
          match verdict {
            "checklist_skipped" => "⛔ 清单未核",
            "checklist_partial" => "⚠️ 核对不全",
            "checklist_done_all" => "✅ 全核对",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM hand_handoff_checklists")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("checklist_done_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("交接清单扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_hand_handoff_checklist_get, agentos_hand_handoff_checklist_set, "hand_checklist_policy", hand_checklist_value);

#[tauri::command]
pub fn agentos_hand_handoff_checklist_manage(app: AppHandle, action: String,
  agent: String, handoffs: String, checked: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = hand_checklist_manage(s, &action, &agent, &handoffs, &checked)?;
    hand_checklist_value(s, Some(last))
  })
}


// ---------- §75-6 规则遗漏 ----------
/// 规则遗漏判定（纯逻辑）。
pub fn hand_ruleomit_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "rule_omitted" }
  else if rate < 0.98 { "conveyance_partial" }
  else { "rule_conveyed_all" }
}
value_fn!(hand_ruleomit_value, "hand_ruleomit_policy",
  "SELECT agent, rules, conveyed,verdict \
   FROM hand_rule_omissions ORDER BY created_at_ms DESC LIMIT 40",
  "规则遗漏", "规则遗漏未启用");
fn hand_ruleomit_manage(s: &Store, action: &str, agent: &str, rules: &str, conveyed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(rules, 0).max(0);
      let b = pi(conveyed, 0).max(0);
      let verdict = hand_ruleomit_verdict(a, b);
      s.conn.execute(
        "INSERT INTO hand_rule_omissions VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("规则遗漏 {} → {}", agent,
          match verdict {
            "rule_omitted" => "⛔ 规则遗漏",
            "conveyance_partial" => "⚠️ 传达不全",
            "rule_conveyed_all" => "✅ 全传达",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM hand_rule_omissions")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("rule_conveyed_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("规则遗漏扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_hand_rule_omission_get, agentos_hand_rule_omission_set, "hand_ruleomit_policy", hand_ruleomit_value);

#[tauri::command]
pub fn agentos_hand_rule_omission_manage(app: AppHandle, action: String,
  agent: String, rules: String, conveyed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = hand_ruleomit_manage(s, &action, &agent, &rules, &conveyed)?;
    hand_ruleomit_value(s, Some(last))
  })
}


// ---------- §75-7 冗长成本 ----------
/// 冗长成本判定（纯逻辑）。
pub fn hand_verbose_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "verbosity_costly" }
  else if rate < 0.98 { "conciseness_partial" }
  else { "message_concise_all" }
}
value_fn!(hand_verbose_value, "hand_verbose_policy",
  "SELECT agent, messages, concise,verdict \
   FROM hand_verbosity_costs ORDER BY created_at_ms DESC LIMIT 40",
  "冗长成本", "冗长成本未启用");
fn hand_verbose_manage(s: &Store, action: &str, agent: &str, messages: &str, concise: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(messages, 0).max(0);
      let b = pi(concise, 0).max(0);
      let verdict = hand_verbose_verdict(a, b);
      s.conn.execute(
        "INSERT INTO hand_verbosity_costs VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("冗长成本 {} → {}", agent,
          match verdict {
            "verbosity_costly" => "⛔ 冗长费钱",
            "conciseness_partial" => "⚠️ 简洁不全",
            "message_concise_all" => "✅ 全简洁",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM hand_verbosity_costs")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("message_concise_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("冗长成本扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_hand_verbosity_cost_get, agentos_hand_verbosity_cost_set, "hand_verbose_policy", hand_verbose_value);

#[tauri::command]
pub fn agentos_hand_verbosity_cost_manage(app: AppHandle, action: String,
  agent: String, messages: String, concise: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = hand_verbose_manage(s, &action, &agent, &messages, &concise)?;
    hand_verbose_value(s, Some(last))
  })
}


// ---------- §75-8 私有诊断共享 ----------
/// 私有诊断共享判定（纯逻辑）。
pub fn hand_diag_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "diagnostic_kept" }
  else if rate < 0.98 { "diag_sharing_partial" }
  else { "diagnostic_shared_all" }
}
value_fn!(hand_diag_value, "hand_diag_policy",
  "SELECT agent, diagnostics, shared,verdict \
   FROM hand_diagnostic_sharings ORDER BY created_at_ms DESC LIMIT 40",
  "私有诊断共享", "私有诊断共享未启用");
fn hand_diag_manage(s: &Store, action: &str, agent: &str, diagnostics: &str, shared: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(diagnostics, 0).max(0);
      let b = pi(shared, 0).max(0);
      let verdict = hand_diag_verdict(a, b);
      s.conn.execute(
        "INSERT INTO hand_diagnostic_sharings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("私有诊断共享 {} → {}", agent,
          match verdict {
            "diagnostic_kept" => "⛔ 诊断未共享",
            "diag_sharing_partial" => "⚠️ 共享不全",
            "diagnostic_shared_all" => "✅ 全共享",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM hand_diagnostic_sharings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("diagnostic_shared_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("私有诊断共享扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_hand_diagnostic_sharing_get, agentos_hand_diagnostic_sharing_set, "hand_diag_policy", hand_diag_value);

#[tauri::command]
pub fn agentos_hand_diagnostic_sharing_manage(app: AppHandle, action: String,
  agent: String, diagnostics: String, shared: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = hand_diag_manage(s, &action, &agent, &diagnostics, &shared)?;
    hand_diag_value(s, Some(last))
  })
}


// ---------- §75-9 工具可见性 ----------
/// 工具可见性判定（纯逻辑）。
pub fn hand_toolvis_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "tool_hidden" }
  else if rate < 0.98 { "declaration_partial" }
  else { "tool_declared_all" }
}
value_fn!(hand_toolvis_value, "hand_toolvis_policy",
  "SELECT agent, tools, declared,verdict \
   FROM hand_tool_visibilities ORDER BY created_at_ms DESC LIMIT 40",
  "工具可见性", "工具可见性未启用");
fn hand_toolvis_manage(s: &Store, action: &str, agent: &str, tools: &str, declared: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tools, 0).max(0);
      let b = pi(declared, 0).max(0);
      let verdict = hand_toolvis_verdict(a, b);
      s.conn.execute(
        "INSERT INTO hand_tool_visibilities VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("工具可见性 {} → {}", agent,
          match verdict {
            "tool_hidden" => "⛔ 工具未声明",
            "declaration_partial" => "⚠️ 声明不全",
            "tool_declared_all" => "✅ 全声明",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM hand_tool_visibilities")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("tool_declared_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("工具可见性扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_hand_tool_visibility_get, agentos_hand_tool_visibility_set, "hand_toolvis_policy", hand_toolvis_value);

#[tauri::command]
pub fn agentos_hand_tool_visibility_manage(app: AppHandle, action: String,
  agent: String, tools: String, declared: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = hand_toolvis_manage(s, &action, &agent, &tools, &declared)?;
    hand_toolvis_value(s, Some(last))
  })
}


// ---------- §75-10 交接轮次 ----------
/// 交接轮次判定（纯逻辑）。
pub fn hand_rounds_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "handoff_unconverged" }
  else if rate < 0.98 { "convergence_partial" }
  else { "handoff_converged_all" }
}
value_fn!(hand_rounds_value, "hand_rounds_policy",
  "SELECT agent, tasks, converged,verdict \
   FROM hand_handoff_roundses ORDER BY created_at_ms DESC LIMIT 40",
  "交接轮次", "交接轮次未启用");
fn hand_rounds_manage(s: &Store, action: &str, agent: &str, tasks: &str, converged: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tasks, 0).max(0);
      let b = pi(converged, 0).max(0);
      let verdict = hand_rounds_verdict(a, b);
      s.conn.execute(
        "INSERT INTO hand_handoff_roundses VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("交接轮次 {} → {}", agent,
          match verdict {
            "handoff_unconverged" => "⛔ 交接不收敛",
            "convergence_partial" => "⚠️ 收敛不全",
            "handoff_converged_all" => "✅ 全收敛",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM hand_handoff_roundses")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("handoff_converged_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("交接轮次扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_hand_handoff_rounds_get, agentos_hand_handoff_rounds_set, "hand_rounds_policy", hand_rounds_value);

#[tauri::command]
pub fn agentos_hand_handoff_rounds_manage(app: AppHandle, action: String,
  agent: String, tasks: String, converged: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = hand_rounds_manage(s, &action, &agent, &tasks, &converged)?;
    hand_rounds_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn hand_disclose_round73() {
    assert_eq!(hand_disclose_verdict(20, 14), "constraint_withheld");
    assert_eq!(hand_disclose_verdict(20, 20), "constraint_disclosed_all");
    let s = Store::open_memory().unwrap();
    let r = hand_disclose_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "constraint_withheld");
    let scan = hand_disclose_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn hand_underinfo_round73() {
    assert_eq!(hand_underinfo_verdict(20, 14), "underinforming");
    assert_eq!(hand_underinfo_verdict(20, 20), "handoff_sufficient_all");
    let s = Store::open_memory().unwrap();
    let r = hand_underinfo_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "underinforming");
    let scan = hand_underinfo_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn hand_replace_round73() {
    assert_eq!(hand_replace_verdict(20, 14), "continuity_broken");
    assert_eq!(hand_replace_verdict(20, 20), "continuity_kept_all");
    let s = Store::open_memory().unwrap();
    let r = hand_replace_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "continuity_broken");
    let scan = hand_replace_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn hand_disccost_round73() {
    assert_eq!(hand_disccost_verdict(20, 14), "disclosure_skipped");
    assert_eq!(hand_disccost_verdict(20, 20), "disclosure_shared_all");
    let s = Store::open_memory().unwrap();
    let r = hand_disccost_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "disclosure_skipped");
    let scan = hand_disccost_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn hand_checklist_round73() {
    assert_eq!(hand_checklist_verdict(20, 14), "checklist_skipped");
    assert_eq!(hand_checklist_verdict(20, 20), "checklist_done_all");
    let s = Store::open_memory().unwrap();
    let r = hand_checklist_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "checklist_skipped");
    let scan = hand_checklist_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn hand_ruleomit_round73() {
    assert_eq!(hand_ruleomit_verdict(20, 14), "rule_omitted");
    assert_eq!(hand_ruleomit_verdict(20, 20), "rule_conveyed_all");
    let s = Store::open_memory().unwrap();
    let r = hand_ruleomit_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "rule_omitted");
    let scan = hand_ruleomit_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn hand_verbose_round73() {
    assert_eq!(hand_verbose_verdict(20, 14), "verbosity_costly");
    assert_eq!(hand_verbose_verdict(20, 20), "message_concise_all");
    let s = Store::open_memory().unwrap();
    let r = hand_verbose_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "verbosity_costly");
    let scan = hand_verbose_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn hand_diag_round73() {
    assert_eq!(hand_diag_verdict(20, 14), "diagnostic_kept");
    assert_eq!(hand_diag_verdict(20, 20), "diagnostic_shared_all");
    let s = Store::open_memory().unwrap();
    let r = hand_diag_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "diagnostic_kept");
    let scan = hand_diag_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn hand_toolvis_round73() {
    assert_eq!(hand_toolvis_verdict(20, 14), "tool_hidden");
    assert_eq!(hand_toolvis_verdict(20, 20), "tool_declared_all");
    let s = Store::open_memory().unwrap();
    let r = hand_toolvis_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "tool_hidden");
    let scan = hand_toolvis_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn hand_rounds_round73() {
    assert_eq!(hand_rounds_verdict(20, 14), "handoff_unconverged");
    assert_eq!(hand_rounds_verdict(20, 20), "handoff_converged_all");
    let s = Store::open_memory().unwrap();
    let r = hand_rounds_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "handoff_unconverged");
    let scan = hand_rounds_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
