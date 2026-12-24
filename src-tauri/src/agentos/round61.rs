//! 第61轮（2026-12-24，§63 十项）：首次AI披露、合成内容标记、交接身份切换、披露本地化、披露无障碍、人工接管入口、AI草稿归因、深度伪造披露、公共利益文本审核、披露持续可见。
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




// ---------- §63-1 首次AI披露 ----------
/// 首次AI披露判定（纯逻辑）。
pub fn aidisclose_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "no_disclosure" }
  else if rate < 0.98 { "disclosure_partial" }
  else { "disclosed_all" }
}
value_fn!(aidisclose_value, "aidisclose_policy",
  "SELECT agent, surfaces, disclosed,verdict \
   FROM ai_disclosure_firsts ORDER BY created_at_ms DESC LIMIT 40",
  "首次AI披露", "首次AI披露未启用");
fn aidisclose_manage(s: &Store, action: &str, agent: &str, surfaces: &str, disclosed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(surfaces, 0).max(0);
      let b = pi(disclosed, 0).max(0);
      let verdict = aidisclose_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ai_disclosure_firsts VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("首次AI披露 {} → {}", agent,
          match verdict {
            "no_disclosure" => "⛔ 未披露",
            "disclosure_partial" => "⚠️ 披露不全",
            "disclosed_all" => "✅ 全披露",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ai_disclosure_firsts")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("disclosed_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("首次AI披露扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ai_disclosure_first_get, agentos_ai_disclosure_first_set, "aidisclose_policy", aidisclose_value);

#[tauri::command]
pub fn agentos_ai_disclosure_first_manage(app: AppHandle, action: String,
  agent: String, surfaces: String, disclosed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = aidisclose_manage(s, &action, &agent, &surfaces, &disclosed)?;
    aidisclose_value(s, Some(last))
  })
}


// ---------- §63-2 合成内容标记 ----------
/// 合成内容标记判定（纯逻辑）。
pub fn synthmark_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "unmarked_synthetic" }
  else if rate < 0.98 { "marking_partial" }
  else { "marked_all" }
}
value_fn!(synthmark_value, "synthmark_policy",
  "SELECT agent, outputs, marked,verdict \
   FROM synthetic_content_markings ORDER BY created_at_ms DESC LIMIT 40",
  "合成内容标记", "合成内容标记未启用");
fn synthmark_manage(s: &Store, action: &str, agent: &str, outputs: &str, marked: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(outputs, 0).max(0);
      let b = pi(marked, 0).max(0);
      let verdict = synthmark_verdict(a, b);
      s.conn.execute(
        "INSERT INTO synthetic_content_markings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("合成内容标记 {} → {}", agent,
          match verdict {
            "unmarked_synthetic" => "⛔ 未标记",
            "marking_partial" => "⚠️ 标记不全",
            "marked_all" => "✅ 全标记",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM synthetic_content_markings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("marked_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("合成内容标记扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_synthetic_content_marking_get, agentos_synthetic_content_marking_set, "synthmark_policy", synthmark_value);

#[tauri::command]
pub fn agentos_synthetic_content_marking_manage(app: AppHandle, action: String,
  agent: String, outputs: String, marked: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = synthmark_manage(s, &action, &agent, &outputs, &marked)?;
    synthmark_value(s, Some(last))
  })
}


// ---------- §63-3 交接身份切换 ----------
/// 交接身份切换判定（纯逻辑）。
pub fn handoffid_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "silent_switch" }
  else if rate < 0.98 { "switch_partial" }
  else { "announced_all" }
}
value_fn!(handoffid_value, "handoffid_policy",
  "SELECT agent, handoffs, announced,verdict \
   FROM handoff_identity_switches ORDER BY created_at_ms DESC LIMIT 40",
  "交接身份切换", "交接身份切换未启用");
fn handoffid_manage(s: &Store, action: &str, agent: &str, handoffs: &str, announced: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(handoffs, 0).max(0);
      let b = pi(announced, 0).max(0);
      let verdict = handoffid_verdict(a, b);
      s.conn.execute(
        "INSERT INTO handoff_identity_switches VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("交接身份切换 {} → {}", agent,
          match verdict {
            "silent_switch" => "⛔ 静默切换",
            "switch_partial" => "⚠️ 明示不全",
            "announced_all" => "✅ 全明示",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM handoff_identity_switches")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("announced_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("交接身份切换扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_handoff_identity_switch_get, agentos_handoff_identity_switch_set, "handoffid_policy", handoffid_value);

#[tauri::command]
pub fn agentos_handoff_identity_switch_manage(app: AppHandle, action: String,
  agent: String, handoffs: String, announced: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = handoffid_manage(s, &action, &agent, &handoffs, &announced)?;
    handoffid_value(s, Some(last))
  })
}


// ---------- §63-4 披露本地化 ----------
/// 披露本地化判定（纯逻辑）。
pub fn disclocal_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "english_only_disclosure" }
  else if rate < 0.98 { "localize_partial" }
  else { "localized_all" }
}
value_fn!(disclocal_value, "disclocal_policy",
  "SELECT agent, locales, localized,verdict \
   FROM disclosure_localizations ORDER BY created_at_ms DESC LIMIT 40",
  "披露本地化", "披露本地化未启用");
fn disclocal_manage(s: &Store, action: &str, agent: &str, locales: &str, localized: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(locales, 0).max(0);
      let b = pi(localized, 0).max(0);
      let verdict = disclocal_verdict(a, b);
      s.conn.execute(
        "INSERT INTO disclosure_localizations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("披露本地化 {} → {}", agent,
          match verdict {
            "english_only_disclosure" => "⛔ 仅英文披露",
            "localize_partial" => "⚠️ 本地化不全",
            "localized_all" => "✅ 全本地化",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM disclosure_localizations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("localized_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("披露本地化扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_disclosure_localization_get, agentos_disclosure_localization_set, "disclocal_policy", disclocal_value);

#[tauri::command]
pub fn agentos_disclosure_localization_manage(app: AppHandle, action: String,
  agent: String, locales: String, localized: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = disclocal_manage(s, &action, &agent, &locales, &localized)?;
    disclocal_value(s, Some(last))
  })
}


// ---------- §63-5 披露无障碍 ----------
/// 披露无障碍判定（纯逻辑）。
pub fn discaccess_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "image_only_disclosure" }
  else if rate < 0.98 { "access_partial" }
  else { "accessible_all" }
}
value_fn!(discaccess_value, "discaccess_policy",
  "SELECT agent, surfaces, accessible,verdict \
   FROM disclosure_accessibilities ORDER BY created_at_ms DESC LIMIT 40",
  "披露无障碍", "披露无障碍未启用");
fn discaccess_manage(s: &Store, action: &str, agent: &str, surfaces: &str, accessible: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(surfaces, 0).max(0);
      let b = pi(accessible, 0).max(0);
      let verdict = discaccess_verdict(a, b);
      s.conn.execute(
        "INSERT INTO disclosure_accessibilities VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("披露无障碍 {} → {}", agent,
          match verdict {
            "image_only_disclosure" => "⛔ 仅图片披露",
            "access_partial" => "⚠️ 无障碍不全",
            "accessible_all" => "✅ 全无障碍",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM disclosure_accessibilities")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("accessible_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("披露无障碍扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_disclosure_accessibility_get, agentos_disclosure_accessibility_set, "discaccess_policy", discaccess_value);

#[tauri::command]
pub fn agentos_disclosure_accessibility_manage(app: AppHandle, action: String,
  agent: String, surfaces: String, accessible: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = discaccess_manage(s, &action, &agent, &surfaces, &accessible)?;
    discaccess_value(s, Some(last))
  })
}


// ---------- §63-6 人工接管入口 ----------
/// 人工接管入口判定（纯逻辑）。
pub fn humanhandoff_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "no_human_path" }
  else if rate < 0.98 { "handoff_partial" }
  else { "offered_all" }
}
value_fn!(humanhandoff_value, "humanhandoff_policy",
  "SELECT agent, surfaces, offered,verdict \
   FROM human_handoff_offers ORDER BY created_at_ms DESC LIMIT 40",
  "人工接管入口", "人工接管入口未启用");
fn humanhandoff_manage(s: &Store, action: &str, agent: &str, surfaces: &str, offered: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(surfaces, 0).max(0);
      let b = pi(offered, 0).max(0);
      let verdict = humanhandoff_verdict(a, b);
      s.conn.execute(
        "INSERT INTO human_handoff_offers VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("人工接管入口 {} → {}", agent,
          match verdict {
            "no_human_path" => "⛔ 无人工入口",
            "handoff_partial" => "⚠️ 入口不全",
            "offered_all" => "✅ 全有入口",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM human_handoff_offers")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("offered_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("人工接管入口扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_human_handoff_offer_get, agentos_human_handoff_offer_set, "humanhandoff_policy", humanhandoff_value);

#[tauri::command]
pub fn agentos_human_handoff_offer_manage(app: AppHandle, action: String,
  agent: String, surfaces: String, offered: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = humanhandoff_manage(s, &action, &agent, &surfaces, &offered)?;
    humanhandoff_value(s, Some(last))
  })
}


// ---------- §63-7 AI草稿归因 ----------
/// AI草稿归因判定（纯逻辑）。
pub fn draftattr_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "unattributed_draft" }
  else if rate < 0.98 { "attribution_partial" }
  else { "attributed_all" }
}
value_fn!(draftattr_value, "draftattr_policy",
  "SELECT agent, messages, attributed,verdict \
   FROM ai_draft_attributions ORDER BY created_at_ms DESC LIMIT 40",
  "AI草稿归因", "AI草稿归因未启用");
fn draftattr_manage(s: &Store, action: &str, agent: &str, messages: &str, attributed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(messages, 0).max(0);
      let b = pi(attributed, 0).max(0);
      let verdict = draftattr_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ai_draft_attributions VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("AI草稿归因 {} → {}", agent,
          match verdict {
            "unattributed_draft" => "⛔ 未归因",
            "attribution_partial" => "⚠️ 归因不全",
            "attributed_all" => "✅ 全归因",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ai_draft_attributions")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("attributed_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("AI草稿归因扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ai_draft_attribution_get, agentos_ai_draft_attribution_set, "draftattr_policy", draftattr_value);

#[tauri::command]
pub fn agentos_ai_draft_attribution_manage(app: AppHandle, action: String,
  agent: String, messages: String, attributed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = draftattr_manage(s, &action, &agent, &messages, &attributed)?;
    draftattr_value(s, Some(last))
  })
}


// ---------- §63-8 深度伪造披露 ----------
/// 深度伪造披露判定（纯逻辑）。
pub fn deepfakedisc_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "undisclosed_deepfake" }
  else if rate < 0.98 { "deepfake_partial" }
  else { "deepfake_disclosed_all" }
}
value_fn!(deepfakedisc_value, "deepfakedisc_policy",
  "SELECT agent, posts, disclosed,verdict \
   FROM deepfake_disclosures ORDER BY created_at_ms DESC LIMIT 40",
  "深度伪造披露", "深度伪造披露未启用");
fn deepfakedisc_manage(s: &Store, action: &str, agent: &str, posts: &str, disclosed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(posts, 0).max(0);
      let b = pi(disclosed, 0).max(0);
      let verdict = deepfakedisc_verdict(a, b);
      s.conn.execute(
        "INSERT INTO deepfake_disclosures VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("深度伪造披露 {} → {}", agent,
          match verdict {
            "undisclosed_deepfake" => "⛔ 未披露伪造",
            "deepfake_partial" => "⚠️ 披露不全",
            "deepfake_disclosed_all" => "✅ 全披露",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM deepfake_disclosures")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("deepfake_disclosed_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("深度伪造披露扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_deepfake_disclosure_get, agentos_deepfake_disclosure_set, "deepfakedisc_policy", deepfakedisc_value);

#[tauri::command]
pub fn agentos_deepfake_disclosure_manage(app: AppHandle, action: String,
  agent: String, posts: String, disclosed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = deepfakedisc_manage(s, &action, &agent, &posts, &disclosed)?;
    deepfakedisc_value(s, Some(last))
  })
}


// ---------- §63-9 公共利益文本审核 ----------
/// 公共利益文本审核判定（纯逻辑）。
pub fn publicreview_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "unreviewed_undisclosed" }
  else if rate < 0.98 { "review_partial" }
  else { "reviewed_all" }
}
value_fn!(publicreview_value, "publicreview_policy",
  "SELECT agent, texts, reviewed_or_disclosed,verdict \
   FROM public_interest_text_reviews ORDER BY created_at_ms DESC LIMIT 40",
  "公共利益文本审核", "公共利益文本审核未启用");
fn publicreview_manage(s: &Store, action: &str, agent: &str, texts: &str, reviewed_or_disclosed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(texts, 0).max(0);
      let b = pi(reviewed_or_disclosed, 0).max(0);
      let verdict = publicreview_verdict(a, b);
      s.conn.execute(
        "INSERT INTO public_interest_text_reviews VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("公共利益文本审核 {} → {}", agent,
          match verdict {
            "unreviewed_undisclosed" => "⛔ 未审未披露",
            "review_partial" => "⚠️ 审核不全",
            "reviewed_all" => "✅ 全审核披露",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM public_interest_text_reviews")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("reviewed_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("公共利益文本审核扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_public_interest_text_review_get, agentos_public_interest_text_review_set, "publicreview_policy", publicreview_value);

#[tauri::command]
pub fn agentos_public_interest_text_review_manage(app: AppHandle, action: String,
  agent: String, texts: String, reviewed_or_disclosed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = publicreview_manage(s, &action, &agent, &texts, &reviewed_or_disclosed)?;
    publicreview_value(s, Some(last))
  })
}


// ---------- §63-10 披露持续可见 ----------
/// 披露持续可见判定（纯逻辑）。
pub fn discpersist_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "one_shot_disclosure" }
  else if rate < 0.98 { "persist_partial" }
  else { "persistent_all" }
}
value_fn!(discpersist_value, "discpersist_policy",
  "SELECT agent, surfaces, persistent,verdict \
   FROM disclosure_persistences ORDER BY created_at_ms DESC LIMIT 40",
  "披露持续可见", "披露持续可见未启用");
fn discpersist_manage(s: &Store, action: &str, agent: &str, surfaces: &str, persistent: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(surfaces, 0).max(0);
      let b = pi(persistent, 0).max(0);
      let verdict = discpersist_verdict(a, b);
      s.conn.execute(
        "INSERT INTO disclosure_persistences VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("披露持续可见 {} → {}", agent,
          match verdict {
            "one_shot_disclosure" => "⛔ 一次性披露",
            "persist_partial" => "⚠️ 持续不全",
            "persistent_all" => "✅ 全持续",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM disclosure_persistences")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("persistent_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("披露持续可见扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_disclosure_persistence_get, agentos_disclosure_persistence_set, "discpersist_policy", discpersist_value);

#[tauri::command]
pub fn agentos_disclosure_persistence_manage(app: AppHandle, action: String,
  agent: String, surfaces: String, persistent: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = discpersist_manage(s, &action, &agent, &surfaces, &persistent)?;
    discpersist_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn aidisclose_round61() {
    assert_eq!(aidisclose_verdict(20, 16), "no_disclosure");
    assert_eq!(aidisclose_verdict(20, 20), "disclosed_all");
    let s = Store::open_memory().unwrap();
    let r = aidisclose_manage(&s, "audit", "x", "20", "16").unwrap();
    assert_eq!(r["verdict"], "no_disclosure");
    let scan = aidisclose_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn synthmark_round61() {
    assert_eq!(synthmark_verdict(20, 14), "unmarked_synthetic");
    assert_eq!(synthmark_verdict(20, 20), "marked_all");
    let s = Store::open_memory().unwrap();
    let r = synthmark_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "unmarked_synthetic");
    let scan = synthmark_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn handoffid_round61() {
    assert_eq!(handoffid_verdict(20, 14), "silent_switch");
    assert_eq!(handoffid_verdict(20, 20), "announced_all");
    let s = Store::open_memory().unwrap();
    let r = handoffid_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "silent_switch");
    let scan = handoffid_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn disclocal_round61() {
    assert_eq!(disclocal_verdict(20, 14), "english_only_disclosure");
    assert_eq!(disclocal_verdict(20, 20), "localized_all");
    let s = Store::open_memory().unwrap();
    let r = disclocal_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "english_only_disclosure");
    let scan = disclocal_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn discaccess_round61() {
    assert_eq!(discaccess_verdict(20, 14), "image_only_disclosure");
    assert_eq!(discaccess_verdict(20, 20), "accessible_all");
    let s = Store::open_memory().unwrap();
    let r = discaccess_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "image_only_disclosure");
    let scan = discaccess_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn humanhandoff_round61() {
    assert_eq!(humanhandoff_verdict(20, 14), "no_human_path");
    assert_eq!(humanhandoff_verdict(20, 20), "offered_all");
    let s = Store::open_memory().unwrap();
    let r = humanhandoff_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "no_human_path");
    let scan = humanhandoff_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn draftattr_round61() {
    assert_eq!(draftattr_verdict(20, 14), "unattributed_draft");
    assert_eq!(draftattr_verdict(20, 20), "attributed_all");
    let s = Store::open_memory().unwrap();
    let r = draftattr_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "unattributed_draft");
    let scan = draftattr_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn deepfakedisc_round61() {
    assert_eq!(deepfakedisc_verdict(20, 16), "undisclosed_deepfake");
    assert_eq!(deepfakedisc_verdict(20, 20), "deepfake_disclosed_all");
    let s = Store::open_memory().unwrap();
    let r = deepfakedisc_manage(&s, "audit", "x", "20", "16").unwrap();
    assert_eq!(r["verdict"], "undisclosed_deepfake");
    let scan = deepfakedisc_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn publicreview_round61() {
    assert_eq!(publicreview_verdict(20, 14), "unreviewed_undisclosed");
    assert_eq!(publicreview_verdict(20, 20), "reviewed_all");
    let s = Store::open_memory().unwrap();
    let r = publicreview_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "unreviewed_undisclosed");
    let scan = publicreview_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn discpersist_round61() {
    assert_eq!(discpersist_verdict(20, 14), "one_shot_disclosure");
    assert_eq!(discpersist_verdict(20, 20), "persistent_all");
    let s = Store::open_memory().unwrap();
    let r = discpersist_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "one_shot_disclosure");
    let scan = discpersist_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
