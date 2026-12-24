//! 第四十二轮（2026-12-24，§44 十项）：模型别名钉版、静默更新哨兵、分段回归、影子晋升门槛、回滚就绪、退役提前量、提示词语义版本、默认模型切换、端点质量差、指令文件陈旧。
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


// ---------- §44-1 模型别名钉版 ----------
/// 模型别名钉版判定（纯逻辑）。
pub fn aliaspin_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "floating_alias" }
  else if rate < 1.0 { "pin_partial" }
  else { "versions_pinned" }
}
value_fn!(aliaspin_value, "aliaspin_policy",
  "SELECT service, refs, pinned,verdict \
   FROM model_alias_pins ORDER BY created_at_ms DESC LIMIT 40",
  "模型别名钉版", "模型别名钉版未启用");
fn aliaspin_manage(s: &Store, action: &str, service: &str, refs: &str, pinned: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if service.trim().is_empty() {
        return Err("服务不能为空".into());
      }
      let a = pi(refs, 0).max(0);
      let b = pi(pinned, 0).max(0);
      let verdict = aliaspin_verdict(a, b);
      s.conn.execute(
        "INSERT INTO model_alias_pins VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), service, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("模型别名钉版 {} → {}", service,
          match verdict {
            "floating_alias" => "⛔ 浮动别名会被静默换模型",
            "pin_partial" => "⚠️ 钉版不全",
            "versions_pinned" => "✅ 版本已钉",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM model_alias_pins")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("versions_pinned")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("模型别名钉版扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_model_alias_pin_get, agentos_model_alias_pin_set, "aliaspin_policy", aliaspin_value);

#[tauri::command]
pub fn agentos_model_alias_pin_manage(app: AppHandle, action: String,
  service: String, refs: String, pinned: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = aliaspin_manage(s, &action, &service, &refs, &pinned)?;
    aliaspin_value(s, Some(last))
  })
}

// ---------- §44-2 静默更新哨兵 ----------
/// 静默更新哨兵判定（纯逻辑）。
pub fn sentinel_verdict(a: i64, b: i64) -> &'static str {
  if a < 7 { "sentinel_blind" }
  else if b as f64 / a as f64 > 0.3 { "provider_churning" }
  else { "sentinel_calm" }
}
value_fn!(sentinel_value, "sentinel_policy",
  "SELECT model, nights, alerted,verdict \
   FROM silent_update_sentinels ORDER BY created_at_ms DESC LIMIT 40",
  "静默更新哨兵", "静默更新哨兵未启用");
fn sentinel_manage(s: &Store, action: &str, model: &str, nights: &str, alerted: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "assess" => {
      if model.trim().is_empty() {
        return Err("模型不能为空".into());
      }
      let a = pi(nights, 0).max(0);
      let b = pi(alerted, 0).max(0);
      let verdict = sentinel_verdict(a, b);
      s.conn.execute(
        "INSERT INTO silent_update_sentinels VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), model, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("静默更新哨兵 {} → {}", model,
          match verdict {
            "sentinel_blind" => "⛔ 哨兵未常态运行",
            "provider_churning" => "⚠️ 供应商频繁静默变更",
            "sentinel_calm" => "✅ 哨兵平稳",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM silent_update_sentinels")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("sentinel_calm")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("静默更新哨兵扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 assess 或 scan".into()),
  }
}

policy_cmds!(agentos_silent_update_sentinel_get, agentos_silent_update_sentinel_set, "sentinel_policy", sentinel_value);

#[tauri::command]
pub fn agentos_silent_update_sentinel_manage(app: AppHandle, action: String,
  model: String, nights: String, alerted: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sentinel_manage(s, &action, &model, &nights, &alerted)?;
    sentinel_value(s, Some(last))
  })
}

// ---------- §44-3 分段回归 ----------
/// 分段回归判定（纯逻辑）。
pub fn segregress_verdict(a: i64, b: i64) -> &'static str {
  if b >= 2 { "segment_regression" }
  else if b == 1 { "segment_watch" }
  else { "segments_clean" }
}
value_fn!(segregress_value, "segregress_policy",
  "SELECT model, segments, regressed,verdict \
   FROM segment_regressions ORDER BY created_at_ms DESC LIMIT 40",
  "分段回归", "分段回归未启用");
fn segregress_manage(s: &Store, action: &str, model: &str, segments: &str, regressed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "assess" => {
      if model.trim().is_empty() {
        return Err("模型不能为空".into());
      }
      let a = pi(segments, 0).max(0);
      let b = pi(regressed, 0).max(0);
      let verdict = segregress_verdict(a, b);
      s.conn.execute(
        "INSERT INTO segment_regressions VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), model, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("分段回归 {} → {}", model,
          match verdict {
            "segment_regression" => "⛔ 多段退化，勿升级",
            "segment_watch" => "⚠️ 一段退化需裁决",
            "segments_clean" => "✅ 分段无退化",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM segment_regressions")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("segments_clean")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("分段回归扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 assess 或 scan".into()),
  }
}

policy_cmds!(agentos_segment_regression_get, agentos_segment_regression_set, "segregress_policy", segregress_value);

#[tauri::command]
pub fn agentos_segment_regression_manage(app: AppHandle, action: String,
  model: String, segments: String, regressed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = segregress_manage(s, &action, &model, &segments, &regressed)?;
    segregress_value(s, Some(last))
  })
}

// ---------- §44-4 影子晋升门槛 ----------
/// 影子晋升门槛判定（纯逻辑）。
pub fn shadowpromo_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 0.0 };
  if rate < 0.9 { "shadow_losing" }
  else if rate < 1.0 { "shadow_close" }
  else { "shadow_promotable" }
}
value_fn!(shadowpromo_value, "shadowpromo_policy",
  "SELECT model, critical, won_or_tied,verdict \
   FROM shadow_promotions ORDER BY created_at_ms DESC LIMIT 40",
  "影子晋升门槛", "影子晋升门槛未启用");
fn shadowpromo_manage(s: &Store, action: &str, model: &str, critical: &str, won_or_tied: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "assess" => {
      if model.trim().is_empty() {
        return Err("模型不能为空".into());
      }
      let a = pi(critical, 0).max(0);
      let b = pi(won_or_tied, 0).max(0);
      let verdict = shadowpromo_verdict(a, b);
      s.conn.execute(
        "INSERT INTO shadow_promotions VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), model, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("影子晋升门槛 {} → {}", model,
          match verdict {
            "shadow_losing" => "⛔ 影子版关键段落败",
            "shadow_close" => "⚠️ 接近晋升线",
            "shadow_promotable" => "✅ 可晋升",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM shadow_promotions")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("shadow_promotable")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("影子晋升门槛扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 assess 或 scan".into()),
  }
}

policy_cmds!(agentos_shadow_promotion_get, agentos_shadow_promotion_set, "shadowpromo_policy", shadowpromo_value);

#[tauri::command]
pub fn agentos_shadow_promotion_manage(app: AppHandle, action: String,
  model: String, critical: String, won_or_tied: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = shadowpromo_manage(s, &action, &model, &critical, &won_or_tied)?;
    shadowpromo_value(s, Some(last))
  })
}

// ---------- §44-5 回滚就绪 ----------
/// 回滚就绪判定（纯逻辑）。
pub fn rollbackready_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "no_rollback" }
  else if rate < 1.0 { "rollback_partial" }
  else { "rollback_ready" }
}
value_fn!(rollbackready_value, "rollbackready_policy",
  "SELECT service, deps, rollbackable,verdict \
   FROM rollback_readinesses ORDER BY created_at_ms DESC LIMIT 40",
  "回滚就绪", "回滚就绪未启用");
fn rollbackready_manage(s: &Store, action: &str, service: &str, deps: &str, rollbackable: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if service.trim().is_empty() {
        return Err("服务不能为空".into());
      }
      let a = pi(deps, 0).max(0);
      let b = pi(rollbackable, 0).max(0);
      let verdict = rollbackready_verdict(a, b);
      s.conn.execute(
        "INSERT INTO rollback_readinesses VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), service, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("回滚就绪 {} → {}", service,
          match verdict {
            "no_rollback" => "⛔ 无回滚路径",
            "rollback_partial" => "⚠️ 回滚不全",
            "rollback_ready" => "✅ 回滚就绪",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM rollback_readinesses")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("rollback_ready")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("回滚就绪扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_rollback_readiness_get, agentos_rollback_readiness_set, "rollbackready_policy", rollbackready_value);

#[tauri::command]
pub fn agentos_rollback_readiness_manage(app: AppHandle, action: String,
  service: String, deps: String, rollbackable: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = rollbackready_manage(s, &action, &service, &deps, &rollbackable)?;
    rollbackready_value(s, Some(last))
  })
}

// ---------- §44-6 退役提前量 ----------
/// 退役提前量判定（纯逻辑）。
pub fn deprecnotice_verdict(a: i64, b: i64) -> &'static str {
  if a < b { "deprecation_cliff" }
  else if a < b * 2 { "deprecation_tight" }
  else { "deprecation_ample" }
}
value_fn!(deprecnotice_value, "deprecnotice_policy",
  "SELECT model, notice_days, needed_days,verdict \
   FROM deprecation_notices ORDER BY created_at_ms DESC LIMIT 40",
  "退役提前量", "退役提前量未启用");
fn deprecnotice_manage(s: &Store, action: &str, model: &str, notice_days: &str, needed_days: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "assess" => {
      if model.trim().is_empty() {
        return Err("模型不能为空".into());
      }
      let a = pi(notice_days, 0).max(0);
      let b = pi(needed_days, 0).max(0);
      let verdict = deprecnotice_verdict(a, b);
      s.conn.execute(
        "INSERT INTO deprecation_notices VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), model, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("退役提前量 {} → {}", model,
          match verdict {
            "deprecation_cliff" => "⛔ 提前量不够迁移",
            "deprecation_tight" => "⚠️ 窗口紧张",
            "deprecation_ample" => "✅ 窗口充裕",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM deprecation_notices")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("deprecation_ample")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("退役提前量扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 assess 或 scan".into()),
  }
}

policy_cmds!(agentos_deprecation_notice_get, agentos_deprecation_notice_set, "deprecnotice_policy", deprecnotice_value);

#[tauri::command]
pub fn agentos_deprecation_notice_manage(app: AppHandle, action: String,
  model: String, notice_days: String, needed_days: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = deprecnotice_manage(s, &action, &model, &notice_days, &needed_days)?;
    deprecnotice_value(s, Some(last))
  })
}

// ---------- §44-7 提示词语义版本 ----------
/// 提示词语义版本判定（纯逻辑）。
pub fn promptver_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "prompt_drift_risk" }
  else if rate < 1.0 { "prompt_partial" }
  else { "prompts_versioned" }
}
value_fn!(promptver_value, "promptver_policy",
  "SELECT agent, prompts, versioned,verdict \
   FROM prompt_semvers ORDER BY created_at_ms DESC LIMIT 40",
  "提示词语义版本", "提示词语义版本未启用");
fn promptver_manage(s: &Store, action: &str, agent: &str, prompts: &str, versioned: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(prompts, 0).max(0);
      let b = pi(versioned, 0).max(0);
      let verdict = promptver_verdict(a, b);
      s.conn.execute(
        "INSERT INTO prompt_semvers VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("提示词语义版本 {} → {}", agent,
          match verdict {
            "prompt_drift_risk" => "⛔ 提示词无版本，漂移无据",
            "prompt_partial" => "⚠️ 版本化不全",
            "prompts_versioned" => "✅ 提示词已版本化",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM prompt_semvers")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("prompts_versioned")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("提示词语义版本扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_prompt_semver_get, agentos_prompt_semver_set, "promptver_policy", promptver_value);

#[tauri::command]
pub fn agentos_prompt_semver_manage(app: AppHandle, action: String,
  agent: String, prompts: String, versioned: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = promptver_manage(s, &action, &agent, &prompts, &versioned)?;
    promptver_value(s, Some(last))
  })
}

// ---------- §44-8 默认模型切换 ----------
/// 默认模型切换判定（纯逻辑）。
pub fn defaultswap_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "default_swap_blind" }
  else if rate < 1.0 { "swap_partial" }
  else { "swaps_monitored" }
}
value_fn!(defaultswap_value, "defaultswap_policy",
  "SELECT service, refs, monitored,verdict \
   FROM default_model_swaps ORDER BY created_at_ms DESC LIMIT 40",
  "默认模型切换", "默认模型切换未启用");
fn defaultswap_manage(s: &Store, action: &str, service: &str, refs: &str, monitored: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if service.trim().is_empty() {
        return Err("服务不能为空".into());
      }
      let a = pi(refs, 0).max(0);
      let b = pi(monitored, 0).max(0);
      let verdict = defaultswap_verdict(a, b);
      s.conn.execute(
        "INSERT INTO default_model_swaps VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), service, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("默认模型切换 {} → {}", service,
          match verdict {
            "default_swap_blind" => "⛔ 默认切换无监测",
            "swap_partial" => "⚠️ 监测不全",
            "swaps_monitored" => "✅ 切换可监测",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM default_model_swaps")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("swaps_monitored")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("默认模型切换扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_default_model_swap_get, agentos_default_model_swap_set, "defaultswap_policy", defaultswap_value);

#[tauri::command]
pub fn agentos_default_model_swap_manage(app: AppHandle, action: String,
  service: String, refs: String, monitored: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = defaultswap_manage(s, &action, &service, &refs, &monitored)?;
    defaultswap_value(s, Some(last))
  })
}

// ---------- §44-9 端点质量差 ----------
/// 端点质量差判定（纯逻辑）。
pub fn endpointgap_verdict(a: i64, b: i64) -> &'static str {
  let share = if a > 0 { b as f64 / a as f64 } else { 0.0 };
  if share >= 0.25 { "endpoint_lottery" }
  else if share > 0.0 { "endpoint_variance" }
  else { "endpoints_consistent" }
}
value_fn!(endpointgap_value, "endpointgap_policy",
  "SELECT model, endpoints, below_ref,verdict \
   FROM endpoint_quality_gaps ORDER BY created_at_ms DESC LIMIT 40",
  "端点质量差", "端点质量差未启用");
fn endpointgap_manage(s: &Store, action: &str, model: &str, endpoints: &str, below_ref: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "assess" => {
      if model.trim().is_empty() {
        return Err("模型不能为空".into());
      }
      let a = pi(endpoints, 0).max(0);
      let b = pi(below_ref, 0).max(0);
      let verdict = endpointgap_verdict(a, b);
      s.conn.execute(
        "INSERT INTO endpoint_quality_gaps VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), model, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("端点质量差 {} → {}", model,
          match verdict {
            "endpoint_lottery" => "⛔ 端点质量抽奖",
            "endpoint_variance" => "⚠️ 端点有方差",
            "endpoints_consistent" => "✅ 端点一致",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM endpoint_quality_gaps")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("endpoints_consistent")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("端点质量差扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 assess 或 scan".into()),
  }
}

policy_cmds!(agentos_endpoint_quality_gap_get, agentos_endpoint_quality_gap_set, "endpointgap_policy", endpointgap_value);

#[tauri::command]
pub fn agentos_endpoint_quality_gap_manage(app: AppHandle, action: String,
  model: String, endpoints: String, below_ref: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = endpointgap_manage(s, &action, &model, &endpoints, &below_ref)?;
    endpointgap_value(s, Some(last))
  })
}

// ---------- §44-10 指令文件陈旧 ----------
/// 指令文件陈旧判定（纯逻辑）。
pub fn instrstale_verdict(a: i64, b: i64) -> &'static str {
  let share = if a > 0 { b as f64 / a as f64 } else { 0.0 };
  if share >= 0.2 { "instructions_rotting" }
  else if share > 0.0 { "instructions_aging" }
  else { "instructions_fresh" }
}
value_fn!(instrstale_value, "instrstale_policy",
  "SELECT repo, rules, stale,verdict \
   FROM instruction_stalenesses ORDER BY created_at_ms DESC LIMIT 40",
  "指令文件陈旧", "指令文件陈旧未启用");
fn instrstale_manage(s: &Store, action: &str, repo: &str, rules: &str, stale: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "assess" => {
      if repo.trim().is_empty() {
        return Err("仓库不能为空".into());
      }
      let a = pi(rules, 0).max(0);
      let b = pi(stale, 0).max(0);
      let verdict = instrstale_verdict(a, b);
      s.conn.execute(
        "INSERT INTO instruction_stalenesses VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), repo, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("指令文件陈旧 {} → {}", repo,
          match verdict {
            "instructions_rotting" => "⛔ 指令文件腐烂",
            "instructions_aging" => "⚠️ 有陈旧规则",
            "instructions_fresh" => "✅ 指令新鲜",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM instruction_stalenesses")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("instructions_fresh")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("指令文件陈旧扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 assess 或 scan".into()),
  }
}

policy_cmds!(agentos_instruction_staleness_get, agentos_instruction_staleness_set, "instrstale_policy", instrstale_value);

#[tauri::command]
pub fn agentos_instruction_staleness_manage(app: AppHandle, action: String,
  repo: String, rules: String, stale: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = instrstale_manage(s, &action, &repo, &rules, &stale)?;
    instrstale_value(s, Some(last))
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn aliaspin_round42() {
    assert_eq!(aliaspin_verdict(10, 4), "floating_alias");
    assert_eq!(aliaspin_verdict(10, 10), "versions_pinned");
    let s = Store::open_memory().unwrap();
    let r = aliaspin_manage(&s, "audit", "x", "10", "4").unwrap();
    assert_eq!(r["verdict"], "floating_alias");
    let scan = aliaspin_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn sentinel_round42() {
    assert_eq!(sentinel_verdict(3, 0), "sentinel_blind");
    assert_eq!(sentinel_verdict(30, 1), "sentinel_calm");
    let s = Store::open_memory().unwrap();
    let r = sentinel_manage(&s, "assess", "x", "3", "0").unwrap();
    assert_eq!(r["verdict"], "sentinel_blind");
    let scan = sentinel_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn segregress_round42() {
    assert_eq!(segregress_verdict(8, 3), "segment_regression");
    assert_eq!(segregress_verdict(8, 0), "segments_clean");
    let s = Store::open_memory().unwrap();
    let r = segregress_manage(&s, "assess", "x", "8", "3").unwrap();
    assert_eq!(r["verdict"], "segment_regression");
    let scan = segregress_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn shadowpromo_round42() {
    assert_eq!(shadowpromo_verdict(5, 2), "shadow_losing");
    assert_eq!(shadowpromo_verdict(5, 5), "shadow_promotable");
    let s = Store::open_memory().unwrap();
    let r = shadowpromo_manage(&s, "assess", "x", "5", "2").unwrap();
    assert_eq!(r["verdict"], "shadow_losing");
    let scan = shadowpromo_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn rollbackready_round42() {
    assert_eq!(rollbackready_verdict(10, 3), "no_rollback");
    assert_eq!(rollbackready_verdict(10, 10), "rollback_ready");
    let s = Store::open_memory().unwrap();
    let r = rollbackready_manage(&s, "audit", "x", "10", "3").unwrap();
    assert_eq!(r["verdict"], "no_rollback");
    let scan = rollbackready_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn deprecnotice_round42() {
    assert_eq!(deprecnotice_verdict(30, 60), "deprecation_cliff");
    assert_eq!(deprecnotice_verdict(180, 30), "deprecation_ample");
    let s = Store::open_memory().unwrap();
    let r = deprecnotice_manage(&s, "assess", "x", "30", "60").unwrap();
    assert_eq!(r["verdict"], "deprecation_cliff");
    let scan = deprecnotice_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn promptver_round42() {
    assert_eq!(promptver_verdict(10, 3), "prompt_drift_risk");
    assert_eq!(promptver_verdict(10, 10), "prompts_versioned");
    let s = Store::open_memory().unwrap();
    let r = promptver_manage(&s, "audit", "x", "10", "3").unwrap();
    assert_eq!(r["verdict"], "prompt_drift_risk");
    let scan = promptver_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn defaultswap_round42() {
    assert_eq!(defaultswap_verdict(10, 2), "default_swap_blind");
    assert_eq!(defaultswap_verdict(10, 10), "swaps_monitored");
    let s = Store::open_memory().unwrap();
    let r = defaultswap_manage(&s, "audit", "x", "10", "2").unwrap();
    assert_eq!(r["verdict"], "default_swap_blind");
    let scan = defaultswap_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn endpointgap_round42() {
    assert_eq!(endpointgap_verdict(8, 3), "endpoint_lottery");
    assert_eq!(endpointgap_verdict(8, 0), "endpoints_consistent");
    let s = Store::open_memory().unwrap();
    let r = endpointgap_manage(&s, "assess", "x", "8", "3").unwrap();
    assert_eq!(r["verdict"], "endpoint_lottery");
    let scan = endpointgap_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn instrstale_round42() {
    assert_eq!(instrstale_verdict(50, 15), "instructions_rotting");
    assert_eq!(instrstale_verdict(50, 0), "instructions_fresh");
    let s = Store::open_memory().unwrap();
    let r = instrstale_manage(&s, "assess", "x", "50", "15").unwrap();
    assert_eq!(r["verdict"], "instructions_rotting");
    let scan = instrstale_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
