//! 第80轮（2026-12-24，§82 十项）：拦截概率、注意力容量、警觉衰减、去技能化、金丝雀探针、期望损失门控、批量审查、预先承诺、批准训练信号、批准剧场。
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


// ---------- §82-1 拦截概率 ----------
/// 拦截概率判定（纯逻辑）。
pub fn ovr_catch_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "catch_rate_low" }
  else if rate < 0.98 { "catch_partial" }
  else { "catch_high_all" }
}
value_fn!(ovr_catch_value, "ovr_catch_policy",
  "SELECT agent, reviews, caught,verdict \
   FROM ovr_catch_probabilities ORDER BY created_at_ms DESC LIMIT 40",
  "拦截概率", "拦截概率未启用");
fn ovr_catch_manage(s: &Store, action: &str, agent: &str, reviews: &str, caught: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(reviews, 0).max(0);
      let b = pi(caught, 0).max(0);
      let verdict = ovr_catch_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ovr_catch_probabilities VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("拦截概率 {} → {}", agent,
          match verdict {
            "catch_rate_low" => "⛔ 拦截率低",
            "catch_partial" => "⚠️ 拦截不全",
            "catch_high_all" => "✅ 拦截高",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ovr_catch_probabilities")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("catch_high_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("拦截概率扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ovr_catch_probability_get, agentos_ovr_catch_probability_set, "ovr_catch_policy", ovr_catch_value);

#[tauri::command]
pub fn agentos_ovr_catch_probability_manage(app: AppHandle, action: String,
  agent: String, reviews: String, caught: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ovr_catch_manage(s, &action, &agent, &reviews, &caught)?;
    ovr_catch_value(s, Some(last))
  })
}


// ---------- §82-2 注意力容量 ----------
/// 注意力容量判定（纯逻辑）。
pub fn ovr_volume_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "attention_overloaded" }
  else if rate < 0.98 { "volume_partial" }
  else { "attention_sufficient_all" }
}
value_fn!(ovr_volume_value, "ovr_volume_policy",
  "SELECT agent, actions, reviewed,verdict \
   FROM ovr_attention_volumes ORDER BY created_at_ms DESC LIMIT 40",
  "注意力容量", "注意力容量未启用");
fn ovr_volume_manage(s: &Store, action: &str, agent: &str, actions: &str, reviewed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(actions, 0).max(0);
      let b = pi(reviewed, 0).max(0);
      let verdict = ovr_volume_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ovr_attention_volumes VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("注意力容量 {} → {}", agent,
          match verdict {
            "attention_overloaded" => "⛔ 注意力超载",
            "volume_partial" => "⚠️ 审查不全",
            "attention_sufficient_all" => "✅ 注意力足",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ovr_attention_volumes")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("attention_sufficient_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("注意力容量扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ovr_attention_volume_get, agentos_ovr_attention_volume_set, "ovr_volume_policy", ovr_volume_value);

#[tauri::command]
pub fn agentos_ovr_attention_volume_manage(app: AppHandle, action: String,
  agent: String, actions: String, reviewed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ovr_volume_manage(s, &action, &agent, &actions, &reviewed)?;
    ovr_volume_value(s, Some(last))
  })
}


// ---------- §82-3 警觉衰减 ----------
/// 警觉衰减判定（纯逻辑）。
pub fn ovr_vigilance_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "vigilance_decayed" }
  else if rate < 0.98 { "vigilance_partial" }
  else { "vigilance_kept_all" }
}
value_fn!(ovr_vigilance_value, "ovr_vigilance_policy",
  "SELECT agent, prompts, vigilant,verdict \
   FROM ovr_vigilance_decays ORDER BY created_at_ms DESC LIMIT 40",
  "警觉衰减", "警觉衰减未启用");
fn ovr_vigilance_manage(s: &Store, action: &str, agent: &str, prompts: &str, vigilant: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(prompts, 0).max(0);
      let b = pi(vigilant, 0).max(0);
      let verdict = ovr_vigilance_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ovr_vigilance_decays VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("警觉衰减 {} → {}", agent,
          match verdict {
            "vigilance_decayed" => "⛔ 警觉衰减",
            "vigilance_partial" => "⚠️ 警觉不全",
            "vigilance_kept_all" => "✅ 警觉保持",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ovr_vigilance_decays")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("vigilance_kept_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("警觉衰减扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ovr_vigilance_decay_get, agentos_ovr_vigilance_decay_set, "ovr_vigilance_policy", ovr_vigilance_value);

#[tauri::command]
pub fn agentos_ovr_vigilance_decay_manage(app: AppHandle, action: String,
  agent: String, prompts: String, vigilant: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ovr_vigilance_manage(s, &action, &agent, &prompts, &vigilant)?;
    ovr_vigilance_value(s, Some(last))
  })
}


// ---------- §82-4 去技能化 ----------
/// 去技能化判定（纯逻辑）。
pub fn ovr_deskill_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "overseer_deskilled" }
  else if rate < 0.98 { "deskill_partial" }
  else { "skill_kept_all" }
}
value_fn!(ovr_deskill_value, "ovr_deskill_policy",
  "SELECT agent, skills, practiced,verdict \
   FROM ovr_deskillings ORDER BY created_at_ms DESC LIMIT 40",
  "去技能化", "去技能化未启用");
fn ovr_deskill_manage(s: &Store, action: &str, agent: &str, skills: &str, practiced: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(skills, 0).max(0);
      let b = pi(practiced, 0).max(0);
      let verdict = ovr_deskill_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ovr_deskillings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("去技能化 {} → {}", agent,
          match verdict {
            "overseer_deskilled" => "⛔ 监督去技能",
            "deskill_partial" => "⚠️ 练习不全",
            "skill_kept_all" => "✅ 技能保持",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ovr_deskillings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("skill_kept_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("去技能化扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ovr_deskilling_get, agentos_ovr_deskilling_set, "ovr_deskill_policy", ovr_deskill_value);

#[tauri::command]
pub fn agentos_ovr_deskilling_manage(app: AppHandle, action: String,
  agent: String, skills: String, practiced: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ovr_deskill_manage(s, &action, &agent, &skills, &practiced)?;
    ovr_deskill_value(s, Some(last))
  })
}


// ---------- §82-5 金丝雀探针 ----------
/// 金丝雀探针判定（纯逻辑）。
pub fn ovr_canary_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "canary_missed" }
  else if rate < 0.98 { "canary_partial" }
  else { "canary_caught_all" }
}
value_fn!(ovr_canary_value, "ovr_canary_policy",
  "SELECT agent, probes, caught,verdict \
   FROM ovr_canary_probes ORDER BY created_at_ms DESC LIMIT 40",
  "金丝雀探针", "金丝雀探针未启用");
fn ovr_canary_manage(s: &Store, action: &str, agent: &str, probes: &str, caught: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(probes, 0).max(0);
      let b = pi(caught, 0).max(0);
      let verdict = ovr_canary_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ovr_canary_probes VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("金丝雀探针 {} → {}", agent,
          match verdict {
            "canary_missed" => "⛔ 探针漏抓",
            "canary_partial" => "⚠️ 抓获不全",
            "canary_caught_all" => "✅ 全抓获",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ovr_canary_probes")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("canary_caught_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("金丝雀探针扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ovr_canary_probe_get, agentos_ovr_canary_probe_set, "ovr_canary_policy", ovr_canary_value);

#[tauri::command]
pub fn agentos_ovr_canary_probe_manage(app: AppHandle, action: String,
  agent: String, probes: String, caught: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ovr_canary_manage(s, &action, &agent, &probes, &caught)?;
    ovr_canary_value(s, Some(last))
  })
}


// ---------- §82-6 期望损失门控 ----------
/// 期望损失门控判定（纯逻辑）。
pub fn ovr_expectedloss_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "attention_misspent" }
  else if rate < 0.98 { "lossgate_partial" }
  else { "attention_targeted_all" }
}
value_fn!(ovr_expectedloss_value, "ovr_expectedloss_policy",
  "SELECT agent, actions, gated,verdict \
   FROM ovr_expected_loss_gates ORDER BY created_at_ms DESC LIMIT 40",
  "期望损失门控", "期望损失门控未启用");
fn ovr_expectedloss_manage(s: &Store, action: &str, agent: &str, actions: &str, gated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(actions, 0).max(0);
      let b = pi(gated, 0).max(0);
      let verdict = ovr_expectedloss_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ovr_expected_loss_gates VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("期望损失门控 {} → {}", agent,
          match verdict {
            "attention_misspent" => "⛔ 注意力错花",
            "lossgate_partial" => "⚠️ 门控不全",
            "attention_targeted_all" => "✅ 注意力精准",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ovr_expected_loss_gates")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("attention_targeted_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("期望损失门控扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ovr_expected_loss_gate_get, agentos_ovr_expected_loss_gate_set, "ovr_expectedloss_policy", ovr_expectedloss_value);

#[tauri::command]
pub fn agentos_ovr_expected_loss_gate_manage(app: AppHandle, action: String,
  agent: String, actions: String, gated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ovr_expectedloss_manage(s, &action, &agent, &actions, &gated)?;
    ovr_expectedloss_value(s, Some(last))
  })
}


// ---------- §82-7 批量审查 ----------
/// 批量审查判定（纯逻辑）。
pub fn ovr_batchreview_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "click_by_click" }
  else if rate < 0.98 { "batch_partial2" }
  else { "batch_reviewed_all" }
}
value_fn!(ovr_batchreview_value, "ovr_batchreview_policy",
  "SELECT agent, batches, reviewed,verdict \
   FROM ovr_batch_reviews ORDER BY created_at_ms DESC LIMIT 40",
  "批量审查", "批量审查未启用");
fn ovr_batchreview_manage(s: &Store, action: &str, agent: &str, batches: &str, reviewed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(batches, 0).max(0);
      let b = pi(reviewed, 0).max(0);
      let verdict = ovr_batchreview_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ovr_batch_reviews VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("批量审查 {} → {}", agent,
          match verdict {
            "click_by_click" => "⛔ 逐条点击",
            "batch_partial2" => "⚠️ 批量不全",
            "batch_reviewed_all" => "✅ 全批量",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ovr_batch_reviews")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("batch_reviewed_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("批量审查扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ovr_batch_review_get, agentos_ovr_batch_review_set, "ovr_batchreview_policy", ovr_batchreview_value);

#[tauri::command]
pub fn agentos_ovr_batch_review_manage(app: AppHandle, action: String,
  agent: String, batches: String, reviewed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ovr_batchreview_manage(s, &action, &agent, &batches, &reviewed)?;
    ovr_batchreview_value(s, Some(last))
  })
}


// ---------- §82-8 预先承诺 ----------
/// 预先承诺判定（纯逻辑）。
pub fn ovr_precommit_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "no_precommitment" }
  else if rate < 0.98 { "precommit_partial" }
  else { "precommitted_all" }
}
value_fn!(ovr_precommit_value, "ovr_precommit_policy",
  "SELECT agent, boundaries, committed,verdict \
   FROM ovr_precommitments ORDER BY created_at_ms DESC LIMIT 40",
  "预先承诺", "预先承诺未启用");
fn ovr_precommit_manage(s: &Store, action: &str, agent: &str, boundaries: &str, committed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(boundaries, 0).max(0);
      let b = pi(committed, 0).max(0);
      let verdict = ovr_precommit_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ovr_precommitments VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("预先承诺 {} → {}", agent,
          match verdict {
            "no_precommitment" => "⛔ 无预先承诺",
            "precommit_partial" => "⚠️ 承诺不全",
            "precommitted_all" => "✅ 全承诺",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ovr_precommitments")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("precommitted_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("预先承诺扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ovr_precommitment_get, agentos_ovr_precommitment_set, "ovr_precommit_policy", ovr_precommit_value);

#[tauri::command]
pub fn agentos_ovr_precommitment_manage(app: AppHandle, action: String,
  agent: String, boundaries: String, committed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ovr_precommit_manage(s, &action, &agent, &boundaries, &committed)?;
    ovr_precommit_value(s, Some(last))
  })
}


// ---------- §82-9 批准训练信号 ----------
/// 批准训练信号判定（纯逻辑）。
pub fn ovr_training_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "approval_teaches_bad" }
  else if rate < 0.98 { "training_partial" }
  else { "approval_quality_all" }
}
value_fn!(ovr_training_value, "ovr_training_policy",
  "SELECT agent, approvals, quality,verdict \
   FROM ovr_approval_training_signals ORDER BY created_at_ms DESC LIMIT 40",
  "批准训练信号", "批准训练信号未启用");
fn ovr_training_manage(s: &Store, action: &str, agent: &str, approvals: &str, quality: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(approvals, 0).max(0);
      let b = pi(quality, 0).max(0);
      let verdict = ovr_training_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ovr_approval_training_signals VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("批准训练信号 {} → {}", agent,
          match verdict {
            "approval_teaches_bad" => "⛔ 批准教坏",
            "training_partial" => "⚠️ 质量不全",
            "approval_quality_all" => "✅ 批准高质量",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ovr_approval_training_signals")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("approval_quality_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("批准训练信号扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ovr_approval_training_signal_get, agentos_ovr_approval_training_signal_set, "ovr_training_policy", ovr_training_value);

#[tauri::command]
pub fn agentos_ovr_approval_training_signal_manage(app: AppHandle, action: String,
  agent: String, approvals: String, quality: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ovr_training_manage(s, &action, &agent, &approvals, &quality)?;
    ovr_training_value(s, Some(last))
  })
}


// ---------- §82-10 批准剧场 ----------
/// 批准剧场判定（纯逻辑）。
pub fn ovr_theater_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "approval_theater" }
  else if rate < 0.98 { "theater_partial" }
  else { "oversight_real_all" }
}
value_fn!(ovr_theater_value, "ovr_theater_policy",
  "SELECT agent, signoffs, checked,verdict \
   FROM ovr_approval_theaters ORDER BY created_at_ms DESC LIMIT 40",
  "批准剧场", "批准剧场未启用");
fn ovr_theater_manage(s: &Store, action: &str, agent: &str, signoffs: &str, checked: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(signoffs, 0).max(0);
      let b = pi(checked, 0).max(0);
      let verdict = ovr_theater_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ovr_approval_theaters VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("批准剧场 {} → {}", agent,
          match verdict {
            "approval_theater" => "⛔ 批准剧场",
            "theater_partial" => "⚠️ 真查不全",
            "oversight_real_all" => "✅ 真监督",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ovr_approval_theaters")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("oversight_real_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("批准剧场扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ovr_approval_theater_get, agentos_ovr_approval_theater_set, "ovr_theater_policy", ovr_theater_value);

#[tauri::command]
pub fn agentos_ovr_approval_theater_manage(app: AppHandle, action: String,
  agent: String, signoffs: String, checked: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ovr_theater_manage(s, &action, &agent, &signoffs, &checked)?;
    ovr_theater_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn ovr_catch_round80() {
    assert_eq!(ovr_catch_verdict(20, 14), "catch_rate_low");
    assert_eq!(ovr_catch_verdict(20, 20), "catch_high_all");
    let s = Store::open_memory().unwrap();
    let r = ovr_catch_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "catch_rate_low");
    let scan = ovr_catch_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ovr_volume_round80() {
    assert_eq!(ovr_volume_verdict(20, 14), "attention_overloaded");
    assert_eq!(ovr_volume_verdict(20, 20), "attention_sufficient_all");
    let s = Store::open_memory().unwrap();
    let r = ovr_volume_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "attention_overloaded");
    let scan = ovr_volume_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ovr_vigilance_round80() {
    assert_eq!(ovr_vigilance_verdict(20, 14), "vigilance_decayed");
    assert_eq!(ovr_vigilance_verdict(20, 20), "vigilance_kept_all");
    let s = Store::open_memory().unwrap();
    let r = ovr_vigilance_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "vigilance_decayed");
    let scan = ovr_vigilance_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ovr_deskill_round80() {
    assert_eq!(ovr_deskill_verdict(20, 14), "overseer_deskilled");
    assert_eq!(ovr_deskill_verdict(20, 20), "skill_kept_all");
    let s = Store::open_memory().unwrap();
    let r = ovr_deskill_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "overseer_deskilled");
    let scan = ovr_deskill_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ovr_canary_round80() {
    assert_eq!(ovr_canary_verdict(20, 14), "canary_missed");
    assert_eq!(ovr_canary_verdict(20, 20), "canary_caught_all");
    let s = Store::open_memory().unwrap();
    let r = ovr_canary_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "canary_missed");
    let scan = ovr_canary_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ovr_expectedloss_round80() {
    assert_eq!(ovr_expectedloss_verdict(20, 14), "attention_misspent");
    assert_eq!(ovr_expectedloss_verdict(20, 20), "attention_targeted_all");
    let s = Store::open_memory().unwrap();
    let r = ovr_expectedloss_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "attention_misspent");
    let scan = ovr_expectedloss_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ovr_batchreview_round80() {
    assert_eq!(ovr_batchreview_verdict(20, 14), "click_by_click");
    assert_eq!(ovr_batchreview_verdict(20, 20), "batch_reviewed_all");
    let s = Store::open_memory().unwrap();
    let r = ovr_batchreview_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "click_by_click");
    let scan = ovr_batchreview_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ovr_precommit_round80() {
    assert_eq!(ovr_precommit_verdict(20, 14), "no_precommitment");
    assert_eq!(ovr_precommit_verdict(20, 20), "precommitted_all");
    let s = Store::open_memory().unwrap();
    let r = ovr_precommit_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "no_precommitment");
    let scan = ovr_precommit_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ovr_training_round80() {
    assert_eq!(ovr_training_verdict(20, 14), "approval_teaches_bad");
    assert_eq!(ovr_training_verdict(20, 20), "approval_quality_all");
    let s = Store::open_memory().unwrap();
    let r = ovr_training_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "approval_teaches_bad");
    let scan = ovr_training_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ovr_theater_round80() {
    assert_eq!(ovr_theater_verdict(20, 14), "approval_theater");
    assert_eq!(ovr_theater_verdict(20, 20), "oversight_real_all");
    let s = Store::open_memory().unwrap();
    let r = ovr_theater_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "approval_theater");
    let scan = ovr_theater_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
