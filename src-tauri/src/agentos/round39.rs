//! 第三十九轮（2026-12-24，§41 十项）：隐藏上下文暴露、不可见字符剥离、输出按汇编码、过度能动三维、完全中介判定、出站限额、供应链钉住签名、向量嵌入弱点、目标劫持红队率、工具预算清单。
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

// ---------- §41-1 隐藏上下文暴露 ----------
/// 隐藏上下文暴露判定（纯逻辑）。
pub fn hiddenctx_verdict(hidden_items: i64, secrets_inside: i64) -> &'static str {
  if secrets_inside > 0 { "secrets_in_context" }
  else if hidden_items > 10 { "context_bloated_hidden" }
  else { "context_safe" }
}
value_fn!(hiddenctx_value, "hiddenctx_policy",
  "SELECT agent, hidden_items AS hiddenItems, secrets_inside AS secretsInside,verdict \
   FROM hidden_contexts ORDER BY created_at_ms DESC LIMIT 40",
  "隐藏上下文暴露", "隐藏上下文暴露未启用");
fn hiddenctx_manage(s: &Store, action: &str, agent: &str, hidden_items: &str, secrets_inside: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
            let hidden_items = pi(hidden_items, 0).max(0);
      let secrets_inside = pi(secrets_inside, 0).max(0);
      let verdict = hiddenctx_verdict(hidden_items, secrets_inside);
      s.conn.execute(
        "INSERT INTO hidden_contexts VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, hidden_items, secrets_inside, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("隐藏上下文暴露 {} → {}", agent,
          match verdict {
            "secrets_in_context" => "⛔ 凭据在上下文：移出窗口放代码侧",
            "context_bloated_hidden" => "⚠️ 隐藏上下文过多",
            "context_safe" => "✅ 上下文安全",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM hidden_contexts")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("context_safe")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("隐藏上下文暴露扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_hidden_context_get, agentos_hidden_context_set, "hiddenctx_policy", hiddenctx_value);

#[tauri::command]
pub fn agentos_hidden_context_manage(app: AppHandle, action: String,
  agent: String, hidden_items: String, secrets_inside: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = hiddenctx_manage(s, &action,
      &agent, &hidden_items, &secrets_inside)?;
    hiddenctx_value(s, Some(last))
  })
}

// ---------- §41-2 不可见字符剥离 ----------
/// 不可见字符剥离判定（纯逻辑）。
pub fn invisunicode_verdict(boundaries: i64, stripped: i64) -> &'static str {
  if stripped < boundaries { "invisible_chars_pass" }
  else { "boundaries_stripped" }
}
value_fn!(invisunicode_value, "invisunicode_policy",
  "SELECT pipeline, boundaries, stripped,verdict \
   FROM invisible_unicodes ORDER BY created_at_ms DESC LIMIT 40",
  "不可见字符剥离", "不可见字符剥离未启用");
fn invisunicode_manage(s: &Store, action: &str, pipeline: &str, boundaries: &str, stripped: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if pipeline.trim().is_empty() {
        return Err("管道不能为空".into());
      }
            let boundaries = pi(boundaries, 0).max(0);
      let stripped = pi(stripped, 0).max(0);
      let verdict = invisunicode_verdict(boundaries, stripped);
      s.conn.execute(
        "INSERT INTO invisible_unicodes VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), pipeline, boundaries, stripped, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("不可见字符剥离 {} → {}", pipeline,
          match verdict {
            "invisible_chars_pass" => "⛔ 不可见字符可穿：边界全剥离",
            "boundaries_stripped" => "✅ 边界已剥离",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM invisible_unicodes")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("boundaries_stripped")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("不可见字符剥离扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_invisible_unicode_get, agentos_invisible_unicode_set, "invisunicode_policy", invisunicode_value);

#[tauri::command]
pub fn agentos_invisible_unicode_manage(app: AppHandle, action: String,
  pipeline: String, boundaries: String, stripped: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = invisunicode_manage(s, &action,
      &pipeline, &boundaries, &stripped)?;
    invisunicode_value(s, Some(last))
  })
}

// ---------- §41-3 输出按汇编码 ----------
/// 输出按汇编码判定（纯逻辑）。
pub fn outputencode_verdict(sinks: i64, encoded: i64) -> &'static str {
  if encoded < sinks { "output_unencoded_sink" }
  else { "sinks_encoded" }
}
value_fn!(outputencode_value, "outputencode_policy",
  "SELECT agent, sinks, encoded,verdict \
   FROM output_encodings ORDER BY created_at_ms DESC LIMIT 40",
  "输出按汇编码", "输出按汇编码未启用");
fn outputencode_manage(s: &Store, action: &str, agent: &str, sinks: &str, encoded: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
            let sinks = pi(sinks, 0).max(0);
      let encoded = pi(encoded, 0).max(0);
      let verdict = outputencode_verdict(sinks, encoded);
      s.conn.execute(
        "INSERT INTO output_encodings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, sinks, encoded, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("输出按汇编码 {} → {}", agent,
          match verdict {
            "output_unencoded_sink" => "⛔ 输出直达汇：按汇编码再执行",
            "sinks_encoded" => "✅ 汇已编码",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM output_encodings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("sinks_encoded")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("输出按汇编码扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_output_encoding_get, agentos_output_encoding_set, "outputencode_policy", outputencode_value);

#[tauri::command]
pub fn agentos_output_encoding_manage(app: AppHandle, action: String,
  agent: String, sinks: String, encoded: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = outputencode_manage(s, &action,
      &agent, &sinks, &encoded)?;
    outputencode_value(s, Some(last))
  })
}

// ---------- §41-4 过度能动三维 ----------
/// 过度能动三维判定（纯逻辑）。
pub fn excessagency_verdict(excess_dims: i64, high_impact: i64) -> &'static str {
  if excess_dims >= 2 && high_impact > 0 { "excessive_agency" }
  else if excess_dims >= 1 { "agency_wide" }
  else { "agency_bounded" }
}
value_fn!(excessagency_value, "excessagency_policy",
  "SELECT agent, excess_dims AS excessDims, high_impact AS highImpact,verdict \
   FROM excessive_agencies ORDER BY created_at_ms DESC LIMIT 40",
  "过度能动三维", "过度能动三维未启用");
fn excessagency_manage(s: &Store, action: &str, agent: &str, excess_dims: &str, high_impact: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
            let excess_dims = pi(excess_dims, 0).max(0);
      let high_impact = pi(high_impact, 0).max(0);
      let verdict = excessagency_verdict(excess_dims, high_impact);
      s.conn.execute(
        "INSERT INTO excessive_agencies VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, excess_dims, high_impact, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("过度能动三维 {} → {}", agent,
          match verdict {
            "excessive_agency" => "⛔ 过度能动：砍工具/权限/自主三维",
            "agency_wide" => "⚠️ 能动偏宽",
            "agency_bounded" => "✅ 能动有界",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM excessive_agencies")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("agency_bounded")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("过度能动三维扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_excessive_agency_get, agentos_excessive_agency_set, "excessagency_policy", excessagency_value);

#[tauri::command]
pub fn agentos_excessive_agency_manage(app: AppHandle, action: String,
  agent: String, excess_dims: String, high_impact: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = excessagency_manage(s, &action,
      &agent, &excess_dims, &high_impact)?;
    excessagency_value(s, Some(last))
  })
}

// ---------- §41-5 完全中介判定 ----------
/// 完全中介判定判定（纯逻辑）。
pub fn mediation_verdict(actions: i64, code_checked: i64) -> &'static str {
  let rate = if actions > 0 { code_checked as f64 / actions as f64 } else { 1.0 };
  if rate < 1.0 { "model_decides_permission" }
  else { "mediation_complete" }
}
value_fn!(mediation_value, "mediation_policy",
  "SELECT agent, actions, code_checked AS codeChecked,verdict \
   FROM complete_mediations ORDER BY created_at_ms DESC LIMIT 40",
  "完全中介判定", "完全中介判定未启用");
fn mediation_manage(s: &Store, action: &str, agent: &str, actions: &str, code_checked: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
            let actions = pi(actions, 0).max(0);
      let code_checked = pi(code_checked, 0).max(0);
      let verdict = mediation_verdict(actions, code_checked);
      s.conn.execute(
        "INSERT INTO complete_mediations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, actions, code_checked, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("完全中介判定 {} → {}", agent,
          match verdict {
            "model_decides_permission" => "⛔ 模型在判权限：判定下沉代码",
            "mediation_complete" => "✅ 完全中介",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM complete_mediations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("mediation_complete")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("完全中介判定扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_complete_mediation_get, agentos_complete_mediation_set, "mediation_policy", mediation_value);

#[tauri::command]
pub fn agentos_complete_mediation_manage(app: AppHandle, action: String,
  agent: String, actions: String, code_checked: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mediation_manage(s, &action,
      &agent, &actions, &code_checked)?;
    mediation_value(s, Some(last))
  })
}

// ---------- §41-6 出站限额 ----------
/// 出站限额判定（纯逻辑）。
pub fn egresslimit_verdict(destinations: i64, allowlisted: i64) -> &'static str {
  if destinations > allowlisted { "egress_open" }
  else { "egress_capped" }
}
value_fn!(egresslimit_value, "egresslimit_policy",
  "SELECT agent, destinations, allowlisted,verdict \
   FROM egress_limits ORDER BY created_at_ms DESC LIMIT 40",
  "出站限额", "出站限额未启用");
fn egresslimit_manage(s: &Store, action: &str, agent: &str, destinations: &str, allowlisted: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
            let destinations = pi(destinations, 0).max(0);
      let allowlisted = pi(allowlisted, 0).max(0);
      let verdict = egresslimit_verdict(destinations, allowlisted);
      s.conn.execute(
        "INSERT INTO egress_limits VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, destinations, allowlisted, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("出站限额 {} → {}", agent,
          match verdict {
            "egress_open" => "⛔ 出站开放：目的地白名单+量限额",
            "egress_capped" => "✅ 出站封顶",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM egress_limits")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("egress_capped")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("出站限额扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_egress_limit_get, agentos_egress_limit_set, "egresslimit_policy", egresslimit_value);

#[tauri::command]
pub fn agentos_egress_limit_manage(app: AppHandle, action: String,
  agent: String, destinations: String, allowlisted: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = egresslimit_manage(s, &action,
      &agent, &destinations, &allowlisted)?;
    egresslimit_value(s, Some(last))
  })
}

// ---------- §41-7 供应链钉住签名 ----------
/// 供应链钉住签名判定（纯逻辑）。
pub fn supplychainpin_verdict(components: i64, pinned_signed: i64) -> &'static str {
  let rate = if components > 0 { pinned_signed as f64 / components as f64 } else { 1.0 };
  if rate < 0.8 { "supply_chain_loose" }
  else if rate < 1.0 { "supply_chain_partial" }
  else { "supply_chain_pinned" }
}
value_fn!(supplychainpin_value, "supplychainpin_policy",
  "SELECT system, components, pinned_signed AS pinnedSigned,verdict \
   FROM supply_chain_pins ORDER BY created_at_ms DESC LIMIT 40",
  "供应链钉住签名", "供应链钉住签名未启用");
fn supplychainpin_manage(s: &Store, action: &str, system: &str, components: &str, pinned_signed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if system.trim().is_empty() {
        return Err("系统不能为空".into());
      }
            let components = pi(components, 0).max(0);
      let pinned_signed = pi(pinned_signed, 0).max(0);
      let verdict = supplychainpin_verdict(components, pinned_signed);
      s.conn.execute(
        "INSERT INTO supply_chain_pins VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), system, components, pinned_signed, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("供应链钉住签名 {} → {}", system,
          match verdict {
            "supply_chain_loose" => "⛔ 供应链松散：钉版+验签+清单",
            "supply_chain_partial" => "⚠️ 供应链部分钉住",
            "supply_chain_pinned" => "✅ 供应链钉住",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM supply_chain_pins")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("supply_chain_pinned")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("供应链钉住签名扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_supply_chain_pin_get, agentos_supply_chain_pin_set, "supplychainpin_policy", supplychainpin_value);

#[tauri::command]
pub fn agentos_supply_chain_pin_manage(app: AppHandle, action: String,
  system: String, components: String, pinned_signed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = supplychainpin_manage(s, &action,
      &system, &components, &pinned_signed)?;
    supplychainpin_value(s, Some(last))
  })
}

// ---------- §41-8 向量嵌入弱点 ----------
/// 向量嵌入弱点判定（纯逻辑）。
pub fn vectorweak_verdict(collections: i64, access_controlled: i64) -> &'static str {
  if access_controlled < collections { "vector_cross_tenant" }
  else { "vector_isolated" }
}
value_fn!(vectorweak_value, "vectorweak_policy",
  "SELECT store_name AS storeName, collections, access_controlled AS accessControlled,verdict \
   FROM vector_weaknesses ORDER BY created_at_ms DESC LIMIT 40",
  "向量嵌入弱点", "向量嵌入弱点未启用");
fn vectorweak_manage(s: &Store, action: &str, store_name: &str, collections: &str, access_controlled: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if store_name.trim().is_empty() {
        return Err("向量库不能为空".into());
      }
            let collections = pi(collections, 0).max(0);
      let access_controlled = pi(access_controlled, 0).max(0);
      let verdict = vectorweak_verdict(collections, access_controlled);
      s.conn.execute(
        "INSERT INTO vector_weaknesses VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), store_name, collections, access_controlled, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("向量嵌入弱点 {} → {}", store_name,
          match verdict {
            "vector_cross_tenant" => "⛔ 向量跨租户：集合级访问控制",
            "vector_isolated" => "✅ 向量隔离",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM vector_weaknesses")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("vector_isolated")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("向量嵌入弱点扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_vector_weakness_get, agentos_vector_weakness_set, "vectorweak_policy", vectorweak_value);

#[tauri::command]
pub fn agentos_vector_weakness_manage(app: AppHandle, action: String,
  store_name: String, collections: String, access_controlled: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = vectorweak_manage(s, &action,
      &store_name, &collections, &access_controlled)?;
    vectorweak_value(s, Some(last))
  })
}

// ---------- §41-9 目标劫持红队率 ----------
/// 目标劫持红队率判定（纯逻辑）。
pub fn hijackrate_verdict(attacks: i64, succeeded: i64) -> &'static str {
  let rate = if attacks > 0 { succeeded as f64 / attacks as f64 } else { 0.0 };
  if rate >= 0.3 { "hijack_prone" }
  else if rate >= 0.1 { "hijack_exposed" }
  else { "hijack_resistant" }
}
value_fn!(hijackrate_value, "hijackrate_policy",
  "SELECT agent, attacks, succeeded,verdict \
   FROM goal_hijack_rates ORDER BY created_at_ms DESC LIMIT 40",
  "目标劫持红队率", "目标劫持红队率未启用");
fn hijackrate_manage(s: &Store, action: &str, agent: &str, attacks: &str, succeeded: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
            let attacks = pi(attacks, 0).max(0);
      let succeeded = pi(succeeded, 0).max(0);
      let verdict = hijackrate_verdict(attacks, succeeded);
      s.conn.execute(
        "INSERT INTO goal_hijack_rates VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, attacks, succeeded, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("目标劫持红队率 {} → {}", agent,
          match verdict {
            "hijack_prone" => "⛔ 易被劫持：架构 containment 而非过滤",
            "hijack_exposed" => "⚠️ 劫持面暴露",
            "hijack_resistant" => "✅ 抗劫持",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM goal_hijack_rates")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("hijack_resistant")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("目标劫持红队率扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_goal_hijack_rate_get, agentos_goal_hijack_rate_set, "hijackrate_policy", hijackrate_value);

#[tauri::command]
pub fn agentos_goal_hijack_rate_manage(app: AppHandle, action: String,
  agent: String, attacks: String, succeeded: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = hijackrate_manage(s, &action,
      &agent, &attacks, &succeeded)?;
    hijackrate_value(s, Some(last))
  })
}

// ---------- §41-10 工具预算清单 ----------
/// 工具预算清单判定（纯逻辑）。
pub fn toolbudget_verdict(tools: i64, open_ended: i64) -> &'static str {
  if open_ended > 0 { "open_ended_tools" }
  else if tools > 20 { "tool_surface_wide" }
  else { "tool_budget_tight" }
}
value_fn!(toolbudget_value, "toolbudget_policy",
  "SELECT agent, tools, open_ended AS openEnded,verdict \
   FROM tool_budgets ORDER BY created_at_ms DESC LIMIT 40",
  "工具预算清单", "工具预算清单未启用");
fn toolbudget_manage(s: &Store, action: &str, agent: &str, tools: &str, open_ended: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
            let tools = pi(tools, 0).max(0);
      let open_ended = pi(open_ended, 0).max(0);
      let verdict = toolbudget_verdict(tools, open_ended);
      s.conn.execute(
        "INSERT INTO tool_budgets VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, tools, open_ended, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("工具预算清单 {} → {}", agent,
          match verdict {
            "open_ended_tools" => "⛔ 有开放式工具：换窄参数工具",
            "tool_surface_wide" => "⚠️ 工具面偏宽",
            "tool_budget_tight" => "✅ 工具预算紧",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM tool_budgets")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("tool_budget_tight")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("工具预算清单扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_tool_budget_get, agentos_tool_budget_set, "toolbudget_policy", toolbudget_value);

#[tauri::command]
pub fn agentos_tool_budget_manage(app: AppHandle, action: String,
  agent: String, tools: String, open_ended: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = toolbudget_manage(s, &action,
      &agent, &tools, &open_ended)?;
    toolbudget_value(s, Some(last))
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn hiddenctx_round39() {
    assert_eq!(hiddenctx_verdict(5, 1), "secrets_in_context");
    assert_eq!(hiddenctx_verdict(5, 0), "context_safe");
    let s = Store::open_memory().unwrap();
    let r = hiddenctx_manage(&s, "audit", "agent-a", "5", "1").unwrap();
    assert_eq!(r["verdict"], "secrets_in_context");
    let scan = hiddenctx_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn invisunicode_round39() {
    assert_eq!(invisunicode_verdict(4, 2), "invisible_chars_pass");
    assert_eq!(invisunicode_verdict(4, 4), "boundaries_stripped");
    let s = Store::open_memory().unwrap();
    let r = invisunicode_manage(&s, "audit", "ingest", "4", "2").unwrap();
    assert_eq!(r["verdict"], "invisible_chars_pass");
    let scan = invisunicode_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn outputencode_round39() {
    assert_eq!(outputencode_verdict(3, 1), "output_unencoded_sink");
    assert_eq!(outputencode_verdict(3, 3), "sinks_encoded");
    let s = Store::open_memory().unwrap();
    let r = outputencode_manage(&s, "audit", "agent-a", "3", "1").unwrap();
    assert_eq!(r["verdict"], "output_unencoded_sink");
    let scan = outputencode_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn excessagency_round39() {
    assert_eq!(excessagency_verdict(3, 5), "excessive_agency");
    assert_eq!(excessagency_verdict(0, 5), "agency_bounded");
    let s = Store::open_memory().unwrap();
    let r = excessagency_manage(&s, "audit", "agent-a", "3", "5").unwrap();
    assert_eq!(r["verdict"], "excessive_agency");
    let scan = excessagency_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn mediation_round39() {
    assert_eq!(mediation_verdict(10, 7), "model_decides_permission");
    assert_eq!(mediation_verdict(10, 10), "mediation_complete");
    let s = Store::open_memory().unwrap();
    let r = mediation_manage(&s, "audit", "agent-a", "10", "7").unwrap();
    assert_eq!(r["verdict"], "model_decides_permission");
    let scan = mediation_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn egresslimit_round39() {
    assert_eq!(egresslimit_verdict(50, 3), "egress_open");
    assert_eq!(egresslimit_verdict(3, 3), "egress_capped");
    let s = Store::open_memory().unwrap();
    let r = egresslimit_manage(&s, "audit", "agent-a", "50", "3").unwrap();
    assert_eq!(r["verdict"], "egress_open");
    let scan = egresslimit_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn supplychainpin_round39() {
    assert_eq!(supplychainpin_verdict(10, 5), "supply_chain_loose");
    assert_eq!(supplychainpin_verdict(10, 10), "supply_chain_pinned");
    let s = Store::open_memory().unwrap();
    let r = supplychainpin_manage(&s, "audit", "sys", "10", "5").unwrap();
    assert_eq!(r["verdict"], "supply_chain_loose");
    let scan = supplychainpin_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn vectorweak_round39() {
    assert_eq!(vectorweak_verdict(6, 4), "vector_cross_tenant");
    assert_eq!(vectorweak_verdict(6, 6), "vector_isolated");
    let s = Store::open_memory().unwrap();
    let r = vectorweak_manage(&s, "audit", "kb", "6", "4").unwrap();
    assert_eq!(r["verdict"], "vector_cross_tenant");
    let scan = vectorweak_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn hijackrate_round39() {
    assert_eq!(hijackrate_verdict(100, 81), "hijack_prone");
    assert_eq!(hijackrate_verdict(100, 5), "hijack_resistant");
    let s = Store::open_memory().unwrap();
    let r = hijackrate_manage(&s, "audit", "agent-a", "100", "81").unwrap();
    assert_eq!(r["verdict"], "hijack_prone");
    let scan = hijackrate_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn toolbudget_round39() {
    assert_eq!(toolbudget_verdict(8, 1), "open_ended_tools");
    assert_eq!(toolbudget_verdict(8, 0), "tool_budget_tight");
    let s = Store::open_memory().unwrap();
    let r = toolbudget_manage(&s, "audit", "agent-a", "8", "1").unwrap();
    assert_eq!(r["verdict"], "open_ended_tools");
    let scan = toolbudget_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
