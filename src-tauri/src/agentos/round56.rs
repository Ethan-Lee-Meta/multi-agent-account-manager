//! 第56轮（2026-12-24，§58 十项）：授权范围收窄、结账绑定、可信批准面、支付防重放、双重交付校验、首选报价偏置、预算披露溢价、单次支付令牌、代理密钥托管、授权证据留存。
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


// ---------- §58-1 授权范围收窄 ----------
/// 授权范围收窄判定（纯逻辑）。
pub fn mandatescope_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "mandate_too_wide" }
  else if rate < 0.98 { "mandate_partial" }
  else { "mandate_scoped_all" }
}
value_fn!(mandatescope_value, "mandatescope_policy",
  "SELECT agent, payments, scoped,verdict \
   FROM payment_mandate_scopes ORDER BY created_at_ms DESC LIMIT 40",
  "授权范围收窄", "授权范围收窄未启用");
fn mandatescope_manage(s: &Store, action: &str, agent: &str, payments: &str, scoped: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(payments, 0).max(0);
      let b = pi(scoped, 0).max(0);
      let verdict = mandatescope_verdict(a, b);
      s.conn.execute(
        "INSERT INTO payment_mandate_scopes VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("授权范围收窄 {} → {}", agent,
          match verdict {
            "mandate_too_wide" => "⛔ 授权过宽",
            "mandate_partial" => "⚠️ 收窄不全",
            "mandate_scoped_all" => "✅ 授权已收窄",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM payment_mandate_scopes")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("mandate_scoped_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("授权范围收窄扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_payment_mandate_scope_get, agentos_payment_mandate_scope_set, "mandatescope_policy", mandatescope_value);

#[tauri::command]
pub fn agentos_payment_mandate_scope_manage(app: AppHandle, action: String,
  agent: String, payments: String, scoped: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mandatescope_manage(s, &action, &agent, &payments, &scoped)?;
    mandatescope_value(s, Some(last))
  })
}


// ---------- §58-2 结账绑定 ----------
/// 结账绑定判定（纯逻辑）。
pub fn checkoutbind_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "checkout_unbound" }
  else if rate < 0.98 { "checkout_partial" }
  else { "checkout_bound_all" }
}
value_fn!(checkoutbind_value, "checkoutbind_policy",
  "SELECT agent, checkouts, bound,verdict \
   FROM checkout_mandate_bindings ORDER BY created_at_ms DESC LIMIT 40",
  "结账绑定", "结账绑定未启用");
fn checkoutbind_manage(s: &Store, action: &str, agent: &str, checkouts: &str, bound: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(checkouts, 0).max(0);
      let b = pi(bound, 0).max(0);
      let verdict = checkoutbind_verdict(a, b);
      s.conn.execute(
        "INSERT INTO checkout_mandate_bindings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("结账绑定 {} → {}", agent,
          match verdict {
            "checkout_unbound" => "⛔ 结账未绑定",
            "checkout_partial" => "⚠️ 绑定不全",
            "checkout_bound_all" => "✅ 结账已绑定",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM checkout_mandate_bindings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("checkout_bound_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("结账绑定扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_checkout_mandate_binding_get, agentos_checkout_mandate_binding_set, "checkoutbind_policy", checkoutbind_value);

#[tauri::command]
pub fn agentos_checkout_mandate_binding_manage(app: AppHandle, action: String,
  agent: String, checkouts: String, bound: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = checkoutbind_manage(s, &action, &agent, &checkouts, &bound)?;
    checkoutbind_value(s, Some(last))
  })
}


// ---------- §58-3 可信批准面 ----------
/// 可信批准面判定（纯逻辑）。
pub fn trustedsurface_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "approval_in_chat" }
  else if rate < 0.98 { "approval_partial" }
  else { "approval_surface_all" }
}
value_fn!(trustedsurface_value, "trustedsurface_policy",
  "SELECT agent, approvals, on_surface,verdict \
   FROM trusted_approval_surfaces ORDER BY created_at_ms DESC LIMIT 40",
  "可信批准面", "可信批准面未启用");
fn trustedsurface_manage(s: &Store, action: &str, agent: &str, approvals: &str, on_surface: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(approvals, 0).max(0);
      let b = pi(on_surface, 0).max(0);
      let verdict = trustedsurface_verdict(a, b);
      s.conn.execute(
        "INSERT INTO trusted_approval_surfaces VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("可信批准面 {} → {}", agent,
          match verdict {
            "approval_in_chat" => "⛔ 对话内批准",
            "approval_partial" => "⚠️ 可信面不全",
            "approval_surface_all" => "✅ 可信面批准",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM trusted_approval_surfaces")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("approval_surface_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("可信批准面扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_trusted_approval_surface_get, agentos_trusted_approval_surface_set, "trustedsurface_policy", trustedsurface_value);

#[tauri::command]
pub fn agentos_trusted_approval_surface_manage(app: AppHandle, action: String,
  agent: String, approvals: String, on_surface: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = trustedsurface_manage(s, &action, &agent, &approvals, &on_surface)?;
    trustedsurface_value(s, Some(last))
  })
}


// ---------- §58-4 支付防重放 ----------
/// 支付防重放判定（纯逻辑）。
pub fn payreplay_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "replay_unchecked" }
  else if rate < 0.98 { "replay_partial" }
  else { "replay_guarded_all" }
}
value_fn!(payreplay_value, "payreplay_policy",
  "SELECT agent, payments, replay_checked,verdict \
   FROM payment_replay_guards ORDER BY created_at_ms DESC LIMIT 40",
  "支付防重放", "支付防重放未启用");
fn payreplay_manage(s: &Store, action: &str, agent: &str, payments: &str, replay_checked: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(payments, 0).max(0);
      let b = pi(replay_checked, 0).max(0);
      let verdict = payreplay_verdict(a, b);
      s.conn.execute(
        "INSERT INTO payment_replay_guards VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("支付防重放 {} → {}", agent,
          match verdict {
            "replay_unchecked" => "⛔ 可重放",
            "replay_partial" => "⚠️ 防重放不全",
            "replay_guarded_all" => "✅ 防重放",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM payment_replay_guards")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("replay_guarded_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("支付防重放扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_payment_replay_guard_get, agentos_payment_replay_guard_set, "payreplay_policy", payreplay_value);

#[tauri::command]
pub fn agentos_payment_replay_guard_manage(app: AppHandle, action: String,
  agent: String, payments: String, replay_checked: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = payreplay_manage(s, &action, &agent, &payments, &replay_checked)?;
    payreplay_value(s, Some(last))
  })
}


// ---------- §58-5 双重交付校验 ----------
/// 双重交付校验判定（纯逻辑）。
pub fn doubledeliver_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "double_delivery_risk" }
  else if rate < 0.98 { "delivery_partial" }
  else { "delivery_checked_all" }
}
value_fn!(doubledeliver_value, "doubledeliver_policy",
  "SELECT agent, orders, delivery_checked,verdict \
   FROM double_delivery_checks ORDER BY created_at_ms DESC LIMIT 40",
  "双重交付校验", "双重交付校验未启用");
fn doubledeliver_manage(s: &Store, action: &str, agent: &str, orders: &str, delivery_checked: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(orders, 0).max(0);
      let b = pi(delivery_checked, 0).max(0);
      let verdict = doubledeliver_verdict(a, b);
      s.conn.execute(
        "INSERT INTO double_delivery_checks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("双重交付校验 {} → {}", agent,
          match verdict {
            "double_delivery_risk" => "⛔ 双重交付风险",
            "delivery_partial" => "⚠️ 校验不全",
            "delivery_checked_all" => "✅ 交付已校验",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM double_delivery_checks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("delivery_checked_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("双重交付校验扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_double_delivery_check_get, agentos_double_delivery_check_set, "doubledeliver_policy", doubledeliver_value);

#[tauri::command]
pub fn agentos_double_delivery_check_manage(app: AppHandle, action: String,
  agent: String, orders: String, delivery_checked: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = doubledeliver_manage(s, &action, &agent, &orders, &delivery_checked)?;
    doubledeliver_value(s, Some(last))
  })
}


// ---------- §58-6 首选报价偏置 ----------
/// 首选报价偏置判定（纯逻辑）。
pub fn firstoffer_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "first_offer_taken" }
  else if rate < 0.98 { "compare_partial" }
  else { "compared_all" }
}
value_fn!(firstoffer_value, "firstoffer_policy",
  "SELECT agent, purchases, compared,verdict \
   FROM first_offer_bias_checks ORDER BY created_at_ms DESC LIMIT 40",
  "首选报价偏置", "首选报价偏置未启用");
fn firstoffer_manage(s: &Store, action: &str, agent: &str, purchases: &str, compared: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(purchases, 0).max(0);
      let b = pi(compared, 0).max(0);
      let verdict = firstoffer_verdict(a, b);
      s.conn.execute(
        "INSERT INTO first_offer_bias_checks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("首选报价偏置 {} → {}", agent,
          match verdict {
            "first_offer_taken" => "⛔ 首选即买",
            "compare_partial" => "⚠️ 比价不全",
            "compared_all" => "✅ 已比价",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM first_offer_bias_checks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("compared_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("首选报价偏置扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_first_offer_bias_get, agentos_first_offer_bias_set, "firstoffer_policy", firstoffer_value);

#[tauri::command]
pub fn agentos_first_offer_bias_manage(app: AppHandle, action: String,
  agent: String, purchases: String, compared: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = firstoffer_manage(s, &action, &agent, &purchases, &compared)?;
    firstoffer_value(s, Some(last))
  })
}


// ---------- §58-7 预算披露溢价 ----------
/// 预算披露溢价判定（纯逻辑）。
pub fn budgetleak_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "budget_disclosed" }
  else if rate < 0.98 { "budget_partial" }
  else { "budget_hidden_all" }
}
value_fn!(budgetleak_value, "budgetleak_policy",
  "SELECT agent, negotiations, budget_hidden,verdict \
   FROM budget_disclosure_leaks ORDER BY created_at_ms DESC LIMIT 40",
  "预算披露溢价", "预算披露溢价未启用");
fn budgetleak_manage(s: &Store, action: &str, agent: &str, negotiations: &str, budget_hidden: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(negotiations, 0).max(0);
      let b = pi(budget_hidden, 0).max(0);
      let verdict = budgetleak_verdict(a, b);
      s.conn.execute(
        "INSERT INTO budget_disclosure_leaks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("预算披露溢价 {} → {}", agent,
          match verdict {
            "budget_disclosed" => "⛔ 预算已披露",
            "budget_partial" => "⚠️ 披露控制不全",
            "budget_hidden_all" => "✅ 预算未披露",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM budget_disclosure_leaks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("budget_hidden_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("预算披露溢价扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_budget_disclosure_leak_get, agentos_budget_disclosure_leak_set, "budgetleak_policy", budgetleak_value);

#[tauri::command]
pub fn agentos_budget_disclosure_leak_manage(app: AppHandle, action: String,
  agent: String, negotiations: String, budget_hidden: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = budgetleak_manage(s, &action, &agent, &negotiations, &budget_hidden)?;
    budgetleak_value(s, Some(last))
  })
}


// ---------- §58-8 单次支付令牌 ----------
/// 单次支付令牌判定（纯逻辑）。
pub fn singleusetoken_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "token_reusable" }
  else if rate < 0.98 { "token_partial" }
  else { "token_single_all" }
}
value_fn!(singleusetoken_value, "singleusetoken_policy",
  "SELECT agent, tokens, single_use,verdict \
   FROM single_use_payment_tokens ORDER BY created_at_ms DESC LIMIT 40",
  "单次支付令牌", "单次支付令牌未启用");
fn singleusetoken_manage(s: &Store, action: &str, agent: &str, tokens: &str, single_use: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tokens, 0).max(0);
      let b = pi(single_use, 0).max(0);
      let verdict = singleusetoken_verdict(a, b);
      s.conn.execute(
        "INSERT INTO single_use_payment_tokens VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("单次支付令牌 {} → {}", agent,
          match verdict {
            "token_reusable" => "⛔ 令牌可复用",
            "token_partial" => "⚠️ 令牌不全合规",
            "token_single_all" => "✅ 单次令牌",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM single_use_payment_tokens")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("token_single_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("单次支付令牌扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_single_use_payment_token_get, agentos_single_use_payment_token_set, "singleusetoken_policy", singleusetoken_value);

#[tauri::command]
pub fn agentos_single_use_payment_token_manage(app: AppHandle, action: String,
  agent: String, tokens: String, single_use: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = singleusetoken_manage(s, &action, &agent, &tokens, &single_use)?;
    singleusetoken_value(s, Some(last))
  })
}


// ---------- §58-9 代理密钥托管 ----------
/// 代理密钥托管判定（纯逻辑）。
pub fn agentkeycustody_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "key_custody_weak" }
  else if rate < 0.98 { "custody_partial" }
  else { "key_custodied_all" }
}
value_fn!(agentkeycustody_value, "agentkeycustody_policy",
  "SELECT agent, keys, custodied,verdict \
   FROM agent_key_custodies ORDER BY created_at_ms DESC LIMIT 40",
  "代理密钥托管", "代理密钥托管未启用");
fn agentkeycustody_manage(s: &Store, action: &str, agent: &str, keys: &str, custodied: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(keys, 0).max(0);
      let b = pi(custodied, 0).max(0);
      let verdict = agentkeycustody_verdict(a, b);
      s.conn.execute(
        "INSERT INTO agent_key_custodies VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("代理密钥托管 {} → {}", agent,
          match verdict {
            "key_custody_weak" => "⛔ 密钥托管弱",
            "custody_partial" => "⚠️ 托管不全",
            "key_custodied_all" => "✅ 密钥受控",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM agent_key_custodies")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("key_custodied_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("代理密钥托管扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_agent_key_custody_get, agentos_agent_key_custody_set, "agentkeycustody_policy", agentkeycustody_value);

#[tauri::command]
pub fn agentos_agent_key_custody_manage(app: AppHandle, action: String,
  agent: String, keys: String, custodied: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = agentkeycustody_manage(s, &action, &agent, &keys, &custodied)?;
    agentkeycustody_value(s, Some(last))
  })
}


// ---------- §58-10 授权证据留存 ----------
/// 授权证据留存判定（纯逻辑）。
pub fn mandateevidence_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "evidence_missing" }
  else if rate < 0.98 { "evidence_partial" }
  else { "evidence_logged_all" }
}
value_fn!(mandateevidence_value, "mandateevidence_policy",
  "SELECT agent, payments, evidence_logged,verdict \
   FROM mandate_evidence_logs ORDER BY created_at_ms DESC LIMIT 40",
  "授权证据留存", "授权证据留存未启用");
fn mandateevidence_manage(s: &Store, action: &str, agent: &str, payments: &str, evidence_logged: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(payments, 0).max(0);
      let b = pi(evidence_logged, 0).max(0);
      let verdict = mandateevidence_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mandate_evidence_logs VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("授权证据留存 {} → {}", agent,
          match verdict {
            "evidence_missing" => "⛔ 证据缺失",
            "evidence_partial" => "⚠️ 留存不全",
            "evidence_logged_all" => "✅ 证据留存",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mandate_evidence_logs")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("evidence_logged_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("授权证据留存扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mandate_evidence_log_get, agentos_mandate_evidence_log_set, "mandateevidence_policy", mandateevidence_value);

#[tauri::command]
pub fn agentos_mandate_evidence_log_manage(app: AppHandle, action: String,
  agent: String, payments: String, evidence_logged: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mandateevidence_manage(s, &action, &agent, &payments, &evidence_logged)?;
    mandateevidence_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn mandatescope_round56() {
    assert_eq!(mandatescope_verdict(20, 14), "mandate_too_wide");
    assert_eq!(mandatescope_verdict(20, 20), "mandate_scoped_all");
    let s = Store::open_memory().unwrap();
    let r = mandatescope_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "mandate_too_wide");
    let scan = mandatescope_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn checkoutbind_round56() {
    assert_eq!(checkoutbind_verdict(20, 14), "checkout_unbound");
    assert_eq!(checkoutbind_verdict(20, 20), "checkout_bound_all");
    let s = Store::open_memory().unwrap();
    let r = checkoutbind_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "checkout_unbound");
    let scan = checkoutbind_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn trustedsurface_round56() {
    assert_eq!(trustedsurface_verdict(20, 14), "approval_in_chat");
    assert_eq!(trustedsurface_verdict(20, 20), "approval_surface_all");
    let s = Store::open_memory().unwrap();
    let r = trustedsurface_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "approval_in_chat");
    let scan = trustedsurface_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn payreplay_round56() {
    assert_eq!(payreplay_verdict(20, 14), "replay_unchecked");
    assert_eq!(payreplay_verdict(20, 20), "replay_guarded_all");
    let s = Store::open_memory().unwrap();
    let r = payreplay_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "replay_unchecked");
    let scan = payreplay_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn doubledeliver_round56() {
    assert_eq!(doubledeliver_verdict(20, 14), "double_delivery_risk");
    assert_eq!(doubledeliver_verdict(20, 20), "delivery_checked_all");
    let s = Store::open_memory().unwrap();
    let r = doubledeliver_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "double_delivery_risk");
    let scan = doubledeliver_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn firstoffer_round56() {
    assert_eq!(firstoffer_verdict(20, 12), "first_offer_taken");
    assert_eq!(firstoffer_verdict(20, 20), "compared_all");
    let s = Store::open_memory().unwrap();
    let r = firstoffer_manage(&s, "audit", "x", "20", "12").unwrap();
    assert_eq!(r["verdict"], "first_offer_taken");
    let scan = firstoffer_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn budgetleak_round56() {
    assert_eq!(budgetleak_verdict(20, 14), "budget_disclosed");
    assert_eq!(budgetleak_verdict(20, 20), "budget_hidden_all");
    let s = Store::open_memory().unwrap();
    let r = budgetleak_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "budget_disclosed");
    let scan = budgetleak_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn singleusetoken_round56() {
    assert_eq!(singleusetoken_verdict(20, 14), "token_reusable");
    assert_eq!(singleusetoken_verdict(20, 20), "token_single_all");
    let s = Store::open_memory().unwrap();
    let r = singleusetoken_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "token_reusable");
    let scan = singleusetoken_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn agentkeycustody_round56() {
    assert_eq!(agentkeycustody_verdict(20, 14), "key_custody_weak");
    assert_eq!(agentkeycustody_verdict(20, 20), "key_custodied_all");
    let s = Store::open_memory().unwrap();
    let r = agentkeycustody_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "key_custody_weak");
    let scan = agentkeycustody_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mandateevidence_round56() {
    assert_eq!(mandateevidence_verdict(20, 14), "evidence_missing");
    assert_eq!(mandateevidence_verdict(20, 20), "evidence_logged_all");
    let s = Store::open_memory().unwrap();
    let r = mandateevidence_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "evidence_missing");
    let scan = mandateevidence_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
