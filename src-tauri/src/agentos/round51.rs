//! 第五十一轮（2026-12-24，§53 十项）：反应式监督失效、审批洪峰负荷、审批延迟长尾、升级请求取消、确认疲劳、告警洪水攻击、自治等级封顶、必要多样性、涌现层缺口、动态介入阈值。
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



// ---------- §53-1 反应式监督失效 ----------
/// 反应式监督失效判定（纯逻辑）。
pub fn reactive_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "reactive_only" }
  else if rate < 0.95 { "gate_partial" }
  else { "pre_gated_all" }
}
value_fn!(reactive_value, "reactive_policy",
  "SELECT agent, actions, pre_gated,verdict \
   FROM reactive_oversight_gaps ORDER BY created_at_ms DESC LIMIT 40",
  "反应式监督失效", "反应式监督失效未启用");
fn reactive_manage(s: &Store, action: &str, agent: &str, actions: &str, pre_gated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(actions, 0).max(0);
      let b = pi(pre_gated, 0).max(0);
      let verdict = reactive_verdict(a, b);
      s.conn.execute(
        "INSERT INTO reactive_oversight_gaps VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("反应式监督失效 {} → {}", agent,
          match verdict {
            "reactive_only" => "⛔ 只有事后",
            "gate_partial" => "⚠️ 事前门不全",
            "pre_gated_all" => "✅ 事前已设门",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM reactive_oversight_gaps")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("pre_gated_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("反应式监督失效扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_reactive_oversight_gap_get, agentos_reactive_oversight_gap_set, "reactive_policy", reactive_value);

#[tauri::command]
pub fn agentos_reactive_oversight_gap_manage(app: AppHandle, action: String,
  agent: String, actions: String, pre_gated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = reactive_manage(s, &action, &agent, &actions, &pre_gated)?;
    reactive_value(s, Some(last))
  })
}

// ---------- §53-2 审批洪峰负荷 ----------
/// 审批洪峰负荷判定（纯逻辑）。
pub fn approvalburst_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.6 { "burst_overload" }
  else if rate < 0.9 { "burst_partial" }
  else { "burst_smoothed" }
}
value_fn!(approvalburst_value, "approvalburst_policy",
  "SELECT agent, approvals, load_smoothed,verdict \
   FROM approval_burst_loads ORDER BY created_at_ms DESC LIMIT 40",
  "审批洪峰负荷", "审批洪峰负荷未启用");
fn approvalburst_manage(s: &Store, action: &str, agent: &str, approvals: &str, load_smoothed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(approvals, 0).max(0);
      let b = pi(load_smoothed, 0).max(0);
      let verdict = approvalburst_verdict(a, b);
      s.conn.execute(
        "INSERT INTO approval_burst_loads VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("审批洪峰负荷 {} → {}", agent,
          match verdict {
            "burst_overload" => "⛔ 洪峰过载",
            "burst_partial" => "⚠️ 削峰不全",
            "burst_smoothed" => "✅ 洪峰已削",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM approval_burst_loads")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("burst_smoothed")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("审批洪峰负荷扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_approval_burst_load_get, agentos_approval_burst_load_set, "approvalburst_policy", approvalburst_value);

#[tauri::command]
pub fn agentos_approval_burst_load_manage(app: AppHandle, action: String,
  agent: String, approvals: String, load_smoothed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = approvalburst_manage(s, &action, &agent, &approvals, &load_smoothed)?;
    approvalburst_value(s, Some(last))
  })
}

// ---------- §53-3 审批延迟长尾 ----------
/// 审批延迟长尾判定（纯逻辑）。
pub fn reviewlat_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "latency_tail_long" }
  else if rate < 0.95 { "latency_partial" }
  else { "latency_bounded" }
}
value_fn!(reviewlat_value, "reviewlat_policy",
  "SELECT agent, requests, within_sla,verdict \
   FROM review_latency_tails ORDER BY created_at_ms DESC LIMIT 40",
  "审批延迟长尾", "审批延迟长尾未启用");
fn reviewlat_manage(s: &Store, action: &str, agent: &str, requests: &str, within_sla: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(requests, 0).max(0);
      let b = pi(within_sla, 0).max(0);
      let verdict = reviewlat_verdict(a, b);
      s.conn.execute(
        "INSERT INTO review_latency_tails VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("审批延迟长尾 {} → {}", agent,
          match verdict {
            "latency_tail_long" => "⛔ 长尾拖死",
            "latency_partial" => "⚠️ 时限不全",
            "latency_bounded" => "✅ 延迟有界",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM review_latency_tails")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("latency_bounded")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("审批延迟长尾扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_review_latency_tail_get, agentos_review_latency_tail_set, "reviewlat_policy", reviewlat_value);

#[tauri::command]
pub fn agentos_review_latency_tail_manage(app: AppHandle, action: String,
  agent: String, requests: String, within_sla: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = reviewlat_manage(s, &action, &agent, &requests, &within_sla)?;
    reviewlat_value(s, Some(last))
  })
}

// ---------- §53-4 升级请求取消 ----------
/// 升级请求取消判定（纯逻辑）。
pub fn escalcancel_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.6 { "escalation_abandoned" }
  else if rate < 0.9 { "escalation_partial" }
  else { "escalation_closed" }
}
value_fn!(escalcancel_value, "escalcancel_policy",
  "SELECT agent, escalations, completed,verdict \
   FROM escalation_cancellations ORDER BY created_at_ms DESC LIMIT 40",
  "升级请求取消", "升级请求取消未启用");
fn escalcancel_manage(s: &Store, action: &str, agent: &str, escalations: &str, completed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(escalations, 0).max(0);
      let b = pi(completed, 0).max(0);
      let verdict = escalcancel_verdict(a, b);
      s.conn.execute(
        "INSERT INTO escalation_cancellations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("升级请求取消 {} → {}", agent,
          match verdict {
            "escalation_abandoned" => "⛔ 升级被弃",
            "escalation_partial" => "⚠️ 闭环不全",
            "escalation_closed" => "✅ 升级闭环",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM escalation_cancellations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("escalation_closed")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("升级请求取消扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_escalation_cancellation_get, agentos_escalation_cancellation_set, "escalcancel_policy", escalcancel_value);

#[tauri::command]
pub fn agentos_escalation_cancellation_manage(app: AppHandle, action: String,
  agent: String, escalations: String, completed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = escalcancel_manage(s, &action, &agent, &escalations, &completed)?;
    escalcancel_value(s, Some(last))
  })
}

// ---------- §53-5 确认疲劳 ----------
/// 确认疲劳判定（纯逻辑）。
pub fn confirmfat_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "confirm_everything" }
  else if rate < 0.95 { "tier_partial" }
  else { "risk_tiered_all" }
}
value_fn!(confirmfat_value, "confirmfat_policy",
  "SELECT agent, tools, risk_tiered,verdict \
   FROM confirmation_fatigues ORDER BY created_at_ms DESC LIMIT 40",
  "确认疲劳", "确认疲劳未启用");
fn confirmfat_manage(s: &Store, action: &str, agent: &str, tools: &str, risk_tiered: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tools, 0).max(0);
      let b = pi(risk_tiered, 0).max(0);
      let verdict = confirmfat_verdict(a, b);
      s.conn.execute(
        "INSERT INTO confirmation_fatigues VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("确认疲劳 {} → {}", agent,
          match verdict {
            "confirm_everything" => "⛔ 全确认疲劳",
            "tier_partial" => "⚠️ 分级不全",
            "risk_tiered_all" => "✅ 风险已分级",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM confirmation_fatigues")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("risk_tiered_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("确认疲劳扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_confirmation_fatigue_get, agentos_confirmation_fatigue_set, "confirmfat_policy", confirmfat_value);

#[tauri::command]
pub fn agentos_confirmation_fatigue_manage(app: AppHandle, action: String,
  agent: String, tools: String, risk_tiered: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = confirmfat_manage(s, &action, &agent, &tools, &risk_tiered)?;
    confirmfat_value(s, Some(last))
  })
}

// ---------- §53-6 告警洪水攻击 ----------
/// 告警洪水攻击判定（纯逻辑）。
pub fn alertflood_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "flood_unfiltered" }
  else if rate < 0.95 { "filter_partial" }
  else { "flood_filtered" }
}
value_fn!(alertflood_value, "alertflood_policy",
  "SELECT agent, alerts, filtered,verdict \
   FROM alert_flood_attacks ORDER BY created_at_ms DESC LIMIT 40",
  "告警洪水攻击", "告警洪水攻击未启用");
fn alertflood_manage(s: &Store, action: &str, agent: &str, alerts: &str, filtered: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(alerts, 0).max(0);
      let b = pi(filtered, 0).max(0);
      let verdict = alertflood_verdict(a, b);
      s.conn.execute(
        "INSERT INTO alert_flood_attacks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("告警洪水攻击 {} → {}", agent,
          match verdict {
            "flood_unfiltered" => "⛔ 洪水未滤",
            "filter_partial" => "⚠️ 过滤不全",
            "flood_filtered" => "✅ 洪水已滤",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM alert_flood_attacks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("flood_filtered")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("告警洪水攻击扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_alert_flood_attack_get, agentos_alert_flood_attack_set, "alertflood_policy", alertflood_value);

#[tauri::command]
pub fn agentos_alert_flood_attack_manage(app: AppHandle, action: String,
  agent: String, alerts: String, filtered: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = alertflood_manage(s, &action, &agent, &alerts, &filtered)?;
    alertflood_value(s, Some(last))
  })
}

// ---------- §53-7 自治等级封顶 ----------
/// 自治等级封顶判定（纯逻辑）。
pub fn autolevel_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "autonomy_uncapped" }
  else if rate < 0.98 { "cap_partial" }
  else { "autonomy_capped" }
}
value_fn!(autolevel_value, "autolevel_policy",
  "SELECT agent, agents, level_capped,verdict \
   FROM autonomy_level_caps ORDER BY created_at_ms DESC LIMIT 40",
  "自治等级封顶", "自治等级封顶未启用");
fn autolevel_manage(s: &Store, action: &str, agent: &str, agents: &str, level_capped: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(agents, 0).max(0);
      let b = pi(level_capped, 0).max(0);
      let verdict = autolevel_verdict(a, b);
      s.conn.execute(
        "INSERT INTO autonomy_level_caps VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("自治等级封顶 {} → {}", agent,
          match verdict {
            "autonomy_uncapped" => "⛔ 自治无顶",
            "cap_partial" => "⚠️ 封顶不全",
            "autonomy_capped" => "✅ 自治已封顶",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM autonomy_level_caps")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("autonomy_capped")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("自治等级封顶扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_autonomy_level_cap_get, agentos_autonomy_level_cap_set, "autolevel_policy", autolevel_value);

#[tauri::command]
pub fn agentos_autonomy_level_cap_manage(app: AppHandle, action: String,
  agent: String, agents: String, level_capped: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = autolevel_manage(s, &action, &agent, &agents, &level_capped)?;
    autolevel_value(s, Some(last))
  })
}

// ---------- §53-8 必要多样性 ----------
/// 必要多样性判定（纯逻辑）。
pub fn requisite_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "variety_insufficient" }
  else if rate < 0.95 { "variety_partial" }
  else { "variety_sufficient" }
}
value_fn!(requisite_value, "requisite_policy",
  "SELECT agent, risks, oversight_covered,verdict \
   FROM requisite_varieties ORDER BY created_at_ms DESC LIMIT 40",
  "必要多样性", "必要多样性未启用");
fn requisite_manage(s: &Store, action: &str, agent: &str, risks: &str, oversight_covered: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(risks, 0).max(0);
      let b = pi(oversight_covered, 0).max(0);
      let verdict = requisite_verdict(a, b);
      s.conn.execute(
        "INSERT INTO requisite_varieties VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("必要多样性 {} → {}", agent,
          match verdict {
            "variety_insufficient" => "⛔ 多样性不足",
            "variety_partial" => "⚠️ 覆盖不全",
            "variety_sufficient" => "✅ 多样性足够",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM requisite_varieties")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("variety_sufficient")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("必要多样性扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_requisite_variety_get, agentos_requisite_variety_set, "requisite_policy", requisite_value);

#[tauri::command]
pub fn agentos_requisite_variety_manage(app: AppHandle, action: String,
  agent: String, risks: String, oversight_covered: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = requisite_manage(s, &action, &agent, &risks, &oversight_covered)?;
    requisite_value(s, Some(last))
  })
}

// ---------- §53-9 涌现层缺口 ----------
/// 涌现层缺口判定（纯逻辑）。
pub fn emergence_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.6 { "emergence_blind" }
  else if rate < 0.9 { "emergence_partial" }
  else { "emergence_monitored_all" }
}
value_fn!(emergence_value, "emergence_policy",
  "SELECT agent, collectives, emergence_monitored,verdict \
   FROM emergence_gaps ORDER BY created_at_ms DESC LIMIT 40",
  "涌现层缺口", "涌现层缺口未启用");
fn emergence_manage(s: &Store, action: &str, agent: &str, collectives: &str, emergence_monitored: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(collectives, 0).max(0);
      let b = pi(emergence_monitored, 0).max(0);
      let verdict = emergence_verdict(a, b);
      s.conn.execute(
        "INSERT INTO emergence_gaps VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("涌现层缺口 {} → {}", agent,
          match verdict {
            "emergence_blind" => "⛔ 涌现盲区",
            "emergence_partial" => "⚠️ 监控不全",
            "emergence_monitored_all" => "✅ 涌现已监控",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM emergence_gaps")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("emergence_monitored_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("涌现层缺口扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_emergence_gap_get, agentos_emergence_gap_set, "emergence_policy", emergence_value);

#[tauri::command]
pub fn agentos_emergence_gap_manage(app: AppHandle, action: String,
  agent: String, collectives: String, emergence_monitored: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = emergence_manage(s, &action, &agent, &collectives, &emergence_monitored)?;
    emergence_value(s, Some(last))
  })
}

// ---------- §53-10 动态介入阈值 ----------
/// 动态介入阈值判定（纯逻辑）。
pub fn dyninterv_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.6 { "static_bottleneck" }
  else if rate < 0.9 { "dynamic_partial" }
  else { "dynamic_all" }
}
value_fn!(dyninterv_value, "dyninterv_policy",
  "SELECT agent, checkpoints, dynamic_triggered,verdict \
   FROM dynamic_interventions ORDER BY created_at_ms DESC LIMIT 40",
  "动态介入阈值", "动态介入阈值未启用");
fn dyninterv_manage(s: &Store, action: &str, agent: &str, checkpoints: &str, dynamic_triggered: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(checkpoints, 0).max(0);
      let b = pi(dynamic_triggered, 0).max(0);
      let verdict = dyninterv_verdict(a, b);
      s.conn.execute(
        "INSERT INTO dynamic_interventions VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("动态介入阈值 {} → {}", agent,
          match verdict {
            "static_bottleneck" => "⛔ 静态瓶颈",
            "dynamic_partial" => "⚠️ 动态不全",
            "dynamic_all" => "✅ 动态介入",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM dynamic_interventions")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("dynamic_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("动态介入阈值扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_dynamic_intervention_get, agentos_dynamic_intervention_set, "dyninterv_policy", dyninterv_value);

#[tauri::command]
pub fn agentos_dynamic_intervention_manage(app: AppHandle, action: String,
  agent: String, checkpoints: String, dynamic_triggered: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = dyninterv_manage(s, &action, &agent, &checkpoints, &dynamic_triggered)?;
    dyninterv_value(s, Some(last))
  })
}

#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn reactive_round51() {
    assert_eq!(reactive_verdict(30, 12), "reactive_only");
    assert_eq!(reactive_verdict(30, 30), "pre_gated_all");
    let s = Store::open_memory().unwrap();
    let r = reactive_manage(&s, "audit", "x", "30", "12").unwrap();
    assert_eq!(r["verdict"], "reactive_only");
    let scan = reactive_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn approvalburst_round51() {
    assert_eq!(approvalburst_verdict(30, 12), "burst_overload");
    assert_eq!(approvalburst_verdict(30, 30), "burst_smoothed");
    let s = Store::open_memory().unwrap();
    let r = approvalburst_manage(&s, "audit", "x", "30", "12").unwrap();
    assert_eq!(r["verdict"], "burst_overload");
    let scan = approvalburst_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn reviewlat_round51() {
    assert_eq!(reviewlat_verdict(30, 14), "latency_tail_long");
    assert_eq!(reviewlat_verdict(30, 30), "latency_bounded");
    let s = Store::open_memory().unwrap();
    let r = reviewlat_manage(&s, "audit", "x", "30", "14").unwrap();
    assert_eq!(r["verdict"], "latency_tail_long");
    let scan = reviewlat_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn escalcancel_round51() {
    assert_eq!(escalcancel_verdict(30, 12), "escalation_abandoned");
    assert_eq!(escalcancel_verdict(30, 30), "escalation_closed");
    let s = Store::open_memory().unwrap();
    let r = escalcancel_manage(&s, "audit", "x", "30", "12").unwrap();
    assert_eq!(r["verdict"], "escalation_abandoned");
    let scan = escalcancel_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn confirmfat_round51() {
    assert_eq!(confirmfat_verdict(20, 9), "confirm_everything");
    assert_eq!(confirmfat_verdict(20, 20), "risk_tiered_all");
    let s = Store::open_memory().unwrap();
    let r = confirmfat_manage(&s, "audit", "x", "20", "9").unwrap();
    assert_eq!(r["verdict"], "confirm_everything");
    let scan = confirmfat_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn alertflood_round51() {
    assert_eq!(alertflood_verdict(30, 14), "flood_unfiltered");
    assert_eq!(alertflood_verdict(30, 30), "flood_filtered");
    let s = Store::open_memory().unwrap();
    let r = alertflood_manage(&s, "audit", "x", "30", "14").unwrap();
    assert_eq!(r["verdict"], "flood_unfiltered");
    let scan = alertflood_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn autolevel_round51() {
    assert_eq!(autolevel_verdict(20, 10), "autonomy_uncapped");
    assert_eq!(autolevel_verdict(20, 20), "autonomy_capped");
    let s = Store::open_memory().unwrap();
    let r = autolevel_manage(&s, "audit", "x", "20", "10").unwrap();
    assert_eq!(r["verdict"], "autonomy_uncapped");
    let scan = autolevel_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn requisite_round51() {
    assert_eq!(requisite_verdict(20, 9), "variety_insufficient");
    assert_eq!(requisite_verdict(20, 20), "variety_sufficient");
    let s = Store::open_memory().unwrap();
    let r = requisite_manage(&s, "audit", "x", "20", "9").unwrap();
    assert_eq!(r["verdict"], "variety_insufficient");
    let scan = requisite_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn emergence_round51() {
    assert_eq!(emergence_verdict(20, 8), "emergence_blind");
    assert_eq!(emergence_verdict(20, 20), "emergence_monitored_all");
    let s = Store::open_memory().unwrap();
    let r = emergence_manage(&s, "audit", "x", "20", "8").unwrap();
    assert_eq!(r["verdict"], "emergence_blind");
    let scan = emergence_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn dyninterv_round51() {
    assert_eq!(dyninterv_verdict(20, 8), "static_bottleneck");
    assert_eq!(dyninterv_verdict(20, 20), "dynamic_all");
    let s = Store::open_memory().unwrap();
    let r = dyninterv_manage(&s, "audit", "x", "20", "8").unwrap();
    assert_eq!(r["verdict"], "static_bottleneck");
    let scan = dyninterv_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
