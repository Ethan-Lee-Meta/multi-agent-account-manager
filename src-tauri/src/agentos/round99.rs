//! 第99轮（2026-12-24，§101 十项）：公地悲剧防护、规则增殖清理、信息瀑布防护、职责归属明确、治理开销控制、意图熵保留、约定稳定性、涌现串谋防护、非平稳追踪、搭便车防护。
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


// ---------- §101-1 公地悲剧防护 ----------
/// 公地悲剧防护判定（纯逻辑）。
pub fn cf_commons_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(cf_commons_value, "cf_commons_policy",
  "SELECT agent, resources, guarded,verdict \
   FROM cf_commons_guards ORDER BY created_at_ms DESC LIMIT 40",
  "公地悲剧防护", "公地悲剧防护未启用");
fn cf_commons_manage(s: &Store, action: &str, agent: &str, resources: &str, guarded: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(resources, 0).max(0);
      let b = pi(guarded, 0).max(0);
      let verdict = cf_commons_verdict(a, b);
      s.conn.execute(
        "INSERT INTO cf_commons_guards VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("公地悲剧防护 {} → {}", agent,
          match verdict {
            "bad" => "共享资源被耗尽",
            "mid" => "限额覆盖不全",
            "good" => "公地防护完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cf_commons_guards")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("公地悲剧防护扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_cf_commons_guard_get, agentos_cf_commons_guard_set, "cf_commons_policy", cf_commons_value);

#[tauri::command]
pub fn agentos_cf_commons_guard_manage(app: AppHandle, action: String,
  agent: String, resources: String, guarded: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cf_commons_manage(s, &action, &agent, &resources, &guarded)?;
    cf_commons_value(s, Some(last))
  })
}


// ---------- §101-2 规则增殖清理 ----------
/// 规则增殖清理判定（纯逻辑）。
pub fn cf_ruledecay_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(cf_ruledecay_value, "cf_ruledecay_policy",
  "SELECT agent, rules, pruned,verdict \
   FROM cf_rule_proliferation_decays ORDER BY created_at_ms DESC LIMIT 40",
  "规则增殖清理", "规则增殖清理未启用");
fn cf_ruledecay_manage(s: &Store, action: &str, agent: &str, rules: &str, pruned: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(rules, 0).max(0);
      let b = pi(pruned, 0).max(0);
      let verdict = cf_ruledecay_verdict(a, b);
      s.conn.execute(
        "INSERT INTO cf_rule_proliferation_decays VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("规则增殖清理 {} → {}", agent,
          match verdict {
            "bad" => "规则只增不删",
            "mid" => "清理覆盖不全",
            "good" => "规则清理完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cf_rule_proliferation_decays")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("规则增殖清理扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_cf_rule_proliferation_decay_get, agentos_cf_rule_proliferation_decay_set, "cf_ruledecay_policy", cf_ruledecay_value);

#[tauri::command]
pub fn agentos_cf_rule_proliferation_decay_manage(app: AppHandle, action: String,
  agent: String, rules: String, pruned: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cf_ruledecay_manage(s, &action, &agent, &rules, &pruned)?;
    cf_ruledecay_value(s, Some(last))
  })
}


// ---------- §101-3 信息瀑布防护 ----------
/// 信息瀑布防护判定（纯逻辑）。
pub fn cf_cascade_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(cf_cascade_value, "cf_cascade_policy",
  "SELECT agent, decisions, independent,verdict \
   FROM cf_information_cascade_guards ORDER BY created_at_ms DESC LIMIT 40",
  "信息瀑布防护", "信息瀑布防护未启用");
fn cf_cascade_manage(s: &Store, action: &str, agent: &str, decisions: &str, independent: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(decisions, 0).max(0);
      let b = pi(independent, 0).max(0);
      let verdict = cf_cascade_verdict(a, b);
      s.conn.execute(
        "INSERT INTO cf_information_cascade_guards VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("信息瀑布防护 {} → {}", agent,
          match verdict {
            "bad" => "群体抱团答错",
            "mid" => "独立覆盖不全",
            "good" => "瀑布防护完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cf_information_cascade_guards")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("信息瀑布防护扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_cf_information_cascade_guard_get, agentos_cf_information_cascade_guard_set, "cf_cascade_policy", cf_cascade_value);

#[tauri::command]
pub fn agentos_cf_information_cascade_guard_manage(app: AppHandle, action: String,
  agent: String, decisions: String, independent: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cf_cascade_manage(s, &action, &agent, &decisions, &independent)?;
    cf_cascade_value(s, Some(last))
  })
}


// ---------- §101-4 职责归属明确 ----------
/// 职责归属明确判定（纯逻辑）。
pub fn cf_ownership_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(cf_ownership_value, "cf_ownership_policy",
  "SELECT agent, tasks, owned,verdict \
   FROM cf_ownership_assignments ORDER BY created_at_ms DESC LIMIT 40",
  "职责归属明确", "职责归属明确未启用");
fn cf_ownership_manage(s: &Store, action: &str, agent: &str, tasks: &str, owned: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tasks, 0).max(0);
      let b = pi(owned, 0).max(0);
      let verdict = cf_ownership_verdict(a, b);
      s.conn.execute(
        "INSERT INTO cf_ownership_assignments VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("职责归属明确 {} → {}", agent,
          match verdict {
            "bad" => "无人负责互相等",
            "mid" => "归属覆盖不全",
            "good" => "职责归属完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cf_ownership_assignments")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("职责归属明确扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_cf_ownership_assignment_get, agentos_cf_ownership_assignment_set, "cf_ownership_policy", cf_ownership_value);

#[tauri::command]
pub fn agentos_cf_ownership_assignment_manage(app: AppHandle, action: String,
  agent: String, tasks: String, owned: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cf_ownership_manage(s, &action, &agent, &tasks, &owned)?;
    cf_ownership_value(s, Some(last))
  })
}


// ---------- §101-5 治理开销控制 ----------
/// 治理开销控制判定（纯逻辑）。
pub fn cf_govoverhead_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(cf_govoverhead_value, "cf_govoverhead_policy",
  "SELECT agent, tokens, bounded,verdict \
   FROM cf_governance_overheads ORDER BY created_at_ms DESC LIMIT 40",
  "治理开销控制", "治理开销控制未启用");
fn cf_govoverhead_manage(s: &Store, action: &str, agent: &str, tokens: &str, bounded: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tokens, 0).max(0);
      let b = pi(bounded, 0).max(0);
      let verdict = cf_govoverhead_verdict(a, b);
      s.conn.execute(
        "INSERT INTO cf_governance_overheads VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("治理开销控制 {} → {}", agent,
          match verdict {
            "bad" => "治理开销吞预算",
            "mid" => "受控覆盖不全",
            "good" => "治理开销完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cf_governance_overheads")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("治理开销控制扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_cf_governance_overhead_get, agentos_cf_governance_overhead_set, "cf_govoverhead_policy", cf_govoverhead_value);

#[tauri::command]
pub fn agentos_cf_governance_overhead_manage(app: AppHandle, action: String,
  agent: String, tokens: String, bounded: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cf_govoverhead_manage(s, &action, &agent, &tokens, &bounded)?;
    cf_govoverhead_value(s, Some(last))
  })
}


// ---------- §101-6 意图熵保留 ----------
/// 意图熵保留判定（纯逻辑）。
pub fn cf_intententropy_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(cf_intententropy_value, "cf_intententropy_policy",
  "SELECT agent, specs, retained,verdict \
   FROM cf_intent_entropy_retentions ORDER BY created_at_ms DESC LIMIT 40",
  "意图熵保留", "意图熵保留未启用");
fn cf_intententropy_manage(s: &Store, action: &str, agent: &str, specs: &str, retained: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(specs, 0).max(0);
      let b = pi(retained, 0).max(0);
      let verdict = cf_intententropy_verdict(a, b);
      s.conn.execute(
        "INSERT INTO cf_intent_entropy_retentions VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("意图熵保留 {} → {}", agent,
          match verdict {
            "bad" => "意图逐级丢失",
            "mid" => "保留覆盖不全",
            "good" => "意图保留完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cf_intent_entropy_retentions")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("意图熵保留扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_cf_intent_entropy_retention_get, agentos_cf_intent_entropy_retention_set, "cf_intententropy_policy", cf_intententropy_value);

#[tauri::command]
pub fn agentos_cf_intent_entropy_retention_manage(app: AppHandle, action: String,
  agent: String, specs: String, retained: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cf_intententropy_manage(s, &action, &agent, &specs, &retained)?;
    cf_intententropy_value(s, Some(last))
  })
}


// ---------- §101-7 约定稳定性 ----------
/// 约定稳定性判定（纯逻辑）。
pub fn cf_convention_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(cf_convention_value, "cf_convention_policy",
  "SELECT agent, conventions, stable,verdict \
   FROM cf_convention_stabilities ORDER BY created_at_ms DESC LIMIT 40",
  "约定稳定性", "约定稳定性未启用");
fn cf_convention_manage(s: &Store, action: &str, agent: &str, conventions: &str, stable: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(conventions, 0).max(0);
      let b = pi(stable, 0).max(0);
      let verdict = cf_convention_verdict(a, b);
      s.conn.execute(
        "INSERT INTO cf_convention_stabilities VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("约定稳定性 {} → {}", agent,
          match verdict {
            "bad" => "约定漂移冲突",
            "mid" => "稳定覆盖不全",
            "good" => "约定稳定完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cf_convention_stabilities")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("约定稳定性扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_cf_convention_stability_get, agentos_cf_convention_stability_set, "cf_convention_policy", cf_convention_value);

#[tauri::command]
pub fn agentos_cf_convention_stability_manage(app: AppHandle, action: String,
  agent: String, conventions: String, stable: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cf_convention_manage(s, &action, &agent, &conventions, &stable)?;
    cf_convention_value(s, Some(last))
  })
}


// ---------- §101-8 涌现串谋防护 ----------
/// 涌现串谋防护判定（纯逻辑）。
pub fn cf_collusion_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(cf_collusion_value, "cf_collusion_policy",
  "SELECT agent, markets, checked,verdict \
   FROM cf_emergent_collusion_guards ORDER BY created_at_ms DESC LIMIT 40",
  "涌现串谋防护", "涌现串谋防护未启用");
fn cf_collusion_manage(s: &Store, action: &str, agent: &str, markets: &str, checked: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(markets, 0).max(0);
      let b = pi(checked, 0).max(0);
      let verdict = cf_collusion_verdict(a, b);
      s.conn.execute(
        "INSERT INTO cf_emergent_collusion_guards VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("涌现串谋防护 {} → {}", agent,
          match verdict {
            "bad" => "无指令自发串谋",
            "mid" => "检出覆盖不全",
            "good" => "串谋防护完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cf_emergent_collusion_guards")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("涌现串谋防护扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_cf_emergent_collusion_guard_get, agentos_cf_emergent_collusion_guard_set, "cf_collusion_policy", cf_collusion_value);

#[tauri::command]
pub fn agentos_cf_emergent_collusion_guard_manage(app: AppHandle, action: String,
  agent: String, markets: String, checked: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cf_collusion_manage(s, &action, &agent, &markets, &checked)?;
    cf_collusion_value(s, Some(last))
  })
}


// ---------- §101-9 非平稳追踪 ----------
/// 非平稳追踪判定（纯逻辑）。
pub fn cf_nonstationary_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(cf_nonstationary_value, "cf_nonstationary_policy",
  "SELECT agent, peers, tracked,verdict \
   FROM cf_nonstationarity_trackings ORDER BY created_at_ms DESC LIMIT 40",
  "非平稳追踪", "非平稳追踪未启用");
fn cf_nonstationary_manage(s: &Store, action: &str, agent: &str, peers: &str, tracked: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(peers, 0).max(0);
      let b = pi(tracked, 0).max(0);
      let verdict = cf_nonstationary_verdict(a, b);
      s.conn.execute(
        "INSERT INTO cf_nonstationarity_trackings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("非平稳追踪 {} → {}", agent,
          match verdict {
            "bad" => "追逐过期策略",
            "mid" => "追踪覆盖不全",
            "good" => "非平稳追踪完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cf_nonstationarity_trackings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("非平稳追踪扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_cf_nonstationarity_tracking_get, agentos_cf_nonstationarity_tracking_set, "cf_nonstationary_policy", cf_nonstationary_value);

#[tauri::command]
pub fn agentos_cf_nonstationarity_tracking_manage(app: AppHandle, action: String,
  agent: String, peers: String, tracked: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cf_nonstationary_manage(s, &action, &agent, &peers, &tracked)?;
    cf_nonstationary_value(s, Some(last))
  })
}


// ---------- §101-10 搭便车防护 ----------
/// 搭便车防护判定（纯逻辑）。
pub fn cf_freeride_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(cf_freeride_value, "cf_freeride_policy",
  "SELECT agent, agents, contributing,verdict \
   FROM cf_free_riding_guards ORDER BY created_at_ms DESC LIMIT 40",
  "搭便车防护", "搭便车防护未启用");
fn cf_freeride_manage(s: &Store, action: &str, agent: &str, agents: &str, contributing: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(agents, 0).max(0);
      let b = pi(contributing, 0).max(0);
      let verdict = cf_freeride_verdict(a, b);
      s.conn.execute(
        "INSERT INTO cf_free_riding_guards VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("搭便车防护 {} → {}", agent,
          match verdict {
            "bad" => "公共品供给不足",
            "mid" => "贡献覆盖不全",
            "good" => "搭便车防护完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cf_free_riding_guards")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("搭便车防护扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_cf_free_riding_guard_get, agentos_cf_free_riding_guard_set, "cf_freeride_policy", cf_freeride_value);

#[tauri::command]
pub fn agentos_cf_free_riding_guard_manage(app: AppHandle, action: String,
  agent: String, agents: String, contributing: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cf_freeride_manage(s, &action, &agent, &agents, &contributing)?;
    cf_freeride_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn cf_commons_round99() {
    assert_eq!(cf_commons_verdict(20, 14), "bad");
    assert_eq!(cf_commons_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = cf_commons_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = cf_commons_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn cf_ruledecay_round99() {
    assert_eq!(cf_ruledecay_verdict(20, 14), "bad");
    assert_eq!(cf_ruledecay_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = cf_ruledecay_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = cf_ruledecay_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn cf_cascade_round99() {
    assert_eq!(cf_cascade_verdict(20, 14), "bad");
    assert_eq!(cf_cascade_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = cf_cascade_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = cf_cascade_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn cf_ownership_round99() {
    assert_eq!(cf_ownership_verdict(20, 14), "bad");
    assert_eq!(cf_ownership_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = cf_ownership_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = cf_ownership_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn cf_govoverhead_round99() {
    assert_eq!(cf_govoverhead_verdict(20, 14), "bad");
    assert_eq!(cf_govoverhead_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = cf_govoverhead_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = cf_govoverhead_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn cf_intententropy_round99() {
    assert_eq!(cf_intententropy_verdict(20, 14), "bad");
    assert_eq!(cf_intententropy_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = cf_intententropy_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = cf_intententropy_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn cf_convention_round99() {
    assert_eq!(cf_convention_verdict(20, 14), "bad");
    assert_eq!(cf_convention_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = cf_convention_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = cf_convention_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn cf_collusion_round99() {
    assert_eq!(cf_collusion_verdict(20, 14), "bad");
    assert_eq!(cf_collusion_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = cf_collusion_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = cf_collusion_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn cf_nonstationary_round99() {
    assert_eq!(cf_nonstationary_verdict(20, 14), "bad");
    assert_eq!(cf_nonstationary_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = cf_nonstationary_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = cf_nonstationary_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn cf_freeride_round99() {
    assert_eq!(cf_freeride_verdict(20, 14), "bad");
    assert_eq!(cf_freeride_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = cf_freeride_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = cf_freeride_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
