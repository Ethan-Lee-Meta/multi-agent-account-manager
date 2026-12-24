//! 第五十二轮（2026-12-24，§54 十项）：Span 完整性、轨迹成本归因、尾部采样保留、黄金评测集、在线评测采样、漂移来源分层、行为基线告警、结果探针校验、Judge 校准周期、Span 版本钉住。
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



// ---------- §54-1 Span 完整性 ----------
/// Span 完整性判定（纯逻辑）。
pub fn spancomplete_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "steps_invisible" }
  else if rate < 0.98 { "span_partial" }
  else { "span_complete" }
}
value_fn!(spancomplete_value, "spancomplete_policy",
  "SELECT agent, steps, spanned,verdict \
   FROM span_completenesses ORDER BY created_at_ms DESC LIMIT 40",
  "Span 完整性", "Span 完整性未启用");
fn spancomplete_manage(s: &Store, action: &str, agent: &str, steps: &str, spanned: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(steps, 0).max(0);
      let b = pi(spanned, 0).max(0);
      let verdict = spancomplete_verdict(a, b);
      s.conn.execute(
        "INSERT INTO span_completenesses VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("Span 完整性 {} → {}", agent,
          match verdict {
            "steps_invisible" => "⛔ 步骤不可见",
            "span_partial" => "⚠️ Span不全",
            "span_complete" => "✅ Span完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM span_completenesses")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("span_complete")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("Span 完整性扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_span_completeness_get, agentos_span_completeness_set, "spancomplete_policy", spancomplete_value);

#[tauri::command]
pub fn agentos_span_completeness_manage(app: AppHandle, action: String,
  agent: String, steps: String, spanned: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = spancomplete_manage(s, &action, &agent, &steps, &spanned)?;
    spancomplete_value(s, Some(last))
  })
}

// ---------- §54-2 轨迹成本归因 ----------
/// 轨迹成本归因判定（纯逻辑）。
pub fn tracecost_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "cost_unattributed" }
  else if rate < 0.95 { "attribution_partial" }
  else { "cost_attributed_all" }
}
value_fn!(tracecost_value, "tracecost_policy",
  "SELECT agent, traces, cost_attributed,verdict \
   FROM trace_cost_attributions ORDER BY created_at_ms DESC LIMIT 40",
  "轨迹成本归因", "轨迹成本归因未启用");
fn tracecost_manage(s: &Store, action: &str, agent: &str, traces: &str, cost_attributed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(traces, 0).max(0);
      let b = pi(cost_attributed, 0).max(0);
      let verdict = tracecost_verdict(a, b);
      s.conn.execute(
        "INSERT INTO trace_cost_attributions VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("轨迹成本归因 {} → {}", agent,
          match verdict {
            "cost_unattributed" => "⛔ 成本无主",
            "attribution_partial" => "⚠️ 归因不全",
            "cost_attributed_all" => "✅ 成本已归因",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM trace_cost_attributions")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("cost_attributed_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("轨迹成本归因扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_trace_cost_attribution_get, agentos_trace_cost_attribution_set, "tracecost_policy", tracecost_value);

#[tauri::command]
pub fn agentos_trace_cost_attribution_manage(app: AppHandle, action: String,
  agent: String, traces: String, cost_attributed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = tracecost_manage(s, &action, &agent, &traces, &cost_attributed)?;
    tracecost_value(s, Some(last))
  })
}

// ---------- §54-3 尾部采样保留 ----------
/// 尾部采样保留判定（纯逻辑）。
pub fn tailsample_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "tail_dropped" }
  else if rate < 0.99 { "keep_partial" }
  else { "tail_kept" }
}
value_fn!(tailsample_value, "tailsample_policy",
  "SELECT agent, flagged_traces, kept,verdict \
   FROM tail_sampling_keeps ORDER BY created_at_ms DESC LIMIT 40",
  "尾部采样保留", "尾部采样保留未启用");
fn tailsample_manage(s: &Store, action: &str, agent: &str, flagged_traces: &str, kept: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(flagged_traces, 0).max(0);
      let b = pi(kept, 0).max(0);
      let verdict = tailsample_verdict(a, b);
      s.conn.execute(
        "INSERT INTO tail_sampling_keeps VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("尾部采样保留 {} → {}", agent,
          match verdict {
            "tail_dropped" => "⛔ 尾部被丢",
            "keep_partial" => "⚠️ 保留不全",
            "tail_kept" => "✅ 尾部保留",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM tail_sampling_keeps")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("tail_kept")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("尾部采样保留扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_tail_sampling_keep_get, agentos_tail_sampling_keep_set, "tailsample_policy", tailsample_value);

#[tauri::command]
pub fn agentos_tail_sampling_keep_manage(app: AppHandle, action: String,
  agent: String, flagged_traces: String, kept: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = tailsample_manage(s, &action, &agent, &flagged_traces, &kept)?;
    tailsample_value(s, Some(last))
  })
}

// ---------- §54-4 黄金评测集 ----------
/// 黄金评测集判定（纯逻辑）。
pub fn goldenset_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "no_golden" }
  else if rate < 0.95 { "golden_partial" }
  else { "golden_covered_all" }
}
value_fn!(goldenset_value, "goldenset_policy",
  "SELECT agent, features, golden_covered,verdict \
   FROM golden_eval_sets ORDER BY created_at_ms DESC LIMIT 40",
  "黄金评测集", "黄金评测集未启用");
fn goldenset_manage(s: &Store, action: &str, agent: &str, features: &str, golden_covered: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(features, 0).max(0);
      let b = pi(golden_covered, 0).max(0);
      let verdict = goldenset_verdict(a, b);
      s.conn.execute(
        "INSERT INTO golden_eval_sets VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("黄金评测集 {} → {}", agent,
          match verdict {
            "no_golden" => "⛔ 无黄金集",
            "golden_partial" => "⚠️ 覆盖不全",
            "golden_covered_all" => "✅ 黄金已覆盖",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM golden_eval_sets")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("golden_covered_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("黄金评测集扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_golden_eval_set_get, agentos_golden_eval_set_set, "goldenset_policy", goldenset_value);

#[tauri::command]
pub fn agentos_golden_eval_set_manage(app: AppHandle, action: String,
  agent: String, features: String, golden_covered: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = goldenset_manage(s, &action, &agent, &features, &golden_covered)?;
    goldenset_value(s, Some(last))
  })
}

// ---------- §54-5 在线评测采样 ----------
/// 在线评测采样判定（纯逻辑）。
pub fn onlineeval_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.6 { "offline_only" }
  else if rate < 0.9 { "online_partial" }
  else { "online_sampled_all" }
}
value_fn!(onlineeval_value, "onlineeval_policy",
  "SELECT agent, agents, online_sampled,verdict \
   FROM online_eval_samplings ORDER BY created_at_ms DESC LIMIT 40",
  "在线评测采样", "在线评测采样未启用");
fn onlineeval_manage(s: &Store, action: &str, agent: &str, agents: &str, online_sampled: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(agents, 0).max(0);
      let b = pi(online_sampled, 0).max(0);
      let verdict = onlineeval_verdict(a, b);
      s.conn.execute(
        "INSERT INTO online_eval_samplings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("在线评测采样 {} → {}", agent,
          match verdict {
            "offline_only" => "⛔ 只有离线",
            "online_partial" => "⚠️ 采样不全",
            "online_sampled_all" => "✅ 在线已采样",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM online_eval_samplings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("online_sampled_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("在线评测采样扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_online_eval_sampling_get, agentos_online_eval_sampling_set, "onlineeval_policy", onlineeval_value);

#[tauri::command]
pub fn agentos_online_eval_sampling_manage(app: AppHandle, action: String,
  agent: String, agents: String, online_sampled: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = onlineeval_manage(s, &action, &agent, &agents, &online_sampled)?;
    onlineeval_value(s, Some(last))
  })
}

// ---------- §54-6 漂移来源分层 ----------
/// 漂移来源分层判定（纯逻辑）。
pub fn driftlayer_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "drift_unlayered" }
  else if rate < 0.95 { "layer_partial" }
  else { "drift_layered" }
}
value_fn!(driftlayer_value, "driftlayer_policy",
  "SELECT agent, signals, layered,verdict \
   FROM drift_source_layers ORDER BY created_at_ms DESC LIMIT 40",
  "漂移来源分层", "漂移来源分层未启用");
fn driftlayer_manage(s: &Store, action: &str, agent: &str, signals: &str, layered: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(signals, 0).max(0);
      let b = pi(layered, 0).max(0);
      let verdict = driftlayer_verdict(a, b);
      s.conn.execute(
        "INSERT INTO drift_source_layers VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("漂移来源分层 {} → {}", agent,
          match verdict {
            "drift_unlayered" => "⛔ 漂移未分层",
            "layer_partial" => "⚠️ 分层不全",
            "drift_layered" => "✅ 漂移已分层",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM drift_source_layers")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("drift_layered")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("漂移来源分层扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_drift_source_layer_get, agentos_drift_source_layer_set, "driftlayer_policy", driftlayer_value);

#[tauri::command]
pub fn agentos_drift_source_layer_manage(app: AppHandle, action: String,
  agent: String, signals: String, layered: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = driftlayer_manage(s, &action, &agent, &signals, &layered)?;
    driftlayer_value(s, Some(last))
  })
}

// ---------- §54-7 行为基线告警 ----------
/// 行为基线告警判定（纯逻辑）。
pub fn behavioralert_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "error_alerts_only" }
  else if rate < 0.95 { "baseline_partial" }
  else { "baseline_alerted_all" }
}
value_fn!(behavioralert_value, "behavioralert_policy",
  "SELECT agent, metrics, baseline_alerted,verdict \
   FROM behavior_alert_baselines ORDER BY created_at_ms DESC LIMIT 40",
  "行为基线告警", "行为基线告警未启用");
fn behavioralert_manage(s: &Store, action: &str, agent: &str, metrics: &str, baseline_alerted: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(metrics, 0).max(0);
      let b = pi(baseline_alerted, 0).max(0);
      let verdict = behavioralert_verdict(a, b);
      s.conn.execute(
        "INSERT INTO behavior_alert_baselines VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("行为基线告警 {} → {}", agent,
          match verdict {
            "error_alerts_only" => "⛔ 只报错误",
            "baseline_partial" => "⚠️ 基线不全",
            "baseline_alerted_all" => "✅ 基线已告警",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM behavior_alert_baselines")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("baseline_alerted_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("行为基线告警扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_behavior_alert_baseline_get, agentos_behavior_alert_baseline_set, "behavioralert_policy", behavioralert_value);

#[tauri::command]
pub fn agentos_behavior_alert_baseline_manage(app: AppHandle, action: String,
  agent: String, metrics: String, baseline_alerted: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = behavioralert_manage(s, &action, &agent, &metrics, &baseline_alerted)?;
    behavioralert_value(s, Some(last))
  })
}

// ---------- §54-8 结果探针校验 ----------
/// 结果探针校验判定（纯逻辑）。
pub fn outcomeprobe_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "success_assumed" }
  else if rate < 0.98 { "probe_partial" }
  else { "outcome_probed" }
}
value_fn!(outcomeprobe_value, "outcomeprobe_policy",
  "SELECT agent, write_actions, probed,verdict \
   FROM outcome_probe_checks ORDER BY created_at_ms DESC LIMIT 40",
  "结果探针校验", "结果探针校验未启用");
fn outcomeprobe_manage(s: &Store, action: &str, agent: &str, write_actions: &str, probed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(write_actions, 0).max(0);
      let b = pi(probed, 0).max(0);
      let verdict = outcomeprobe_verdict(a, b);
      s.conn.execute(
        "INSERT INTO outcome_probe_checks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("结果探针校验 {} → {}", agent,
          match verdict {
            "success_assumed" => "⛔ 假定成功",
            "probe_partial" => "⚠️ 探针不全",
            "outcome_probed" => "✅ 结果已探",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM outcome_probe_checks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("outcome_probed")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("结果探针校验扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_outcome_probe_check_get, agentos_outcome_probe_check_set, "outcomeprobe_policy", outcomeprobe_value);

#[tauri::command]
pub fn agentos_outcome_probe_check_manage(app: AppHandle, action: String,
  agent: String, write_actions: String, probed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = outcomeprobe_manage(s, &action, &agent, &write_actions, &probed)?;
    outcomeprobe_value(s, Some(last))
  })
}

// ---------- §54-9 Judge 校准周期 ----------
/// Judge 校准周期判定（纯逻辑）。
pub fn judgecalib_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "judge_uncalibrated" }
  else if rate < 0.98 { "calibration_partial" }
  else { "judge_calibrated" }
}
value_fn!(judgecalib_value, "judgecalib_policy",
  "SELECT agent, judges, calibrated,verdict \
   FROM judge_calibration_cycles ORDER BY created_at_ms DESC LIMIT 40",
  "Judge 校准周期", "Judge 校准周期未启用");
fn judgecalib_manage(s: &Store, action: &str, agent: &str, judges: &str, calibrated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(judges, 0).max(0);
      let b = pi(calibrated, 0).max(0);
      let verdict = judgecalib_verdict(a, b);
      s.conn.execute(
        "INSERT INTO judge_calibration_cycles VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("Judge 校准周期 {} → {}", agent,
          match verdict {
            "judge_uncalibrated" => "⛔ Judge未校准",
            "calibration_partial" => "⚠️ 校准不全",
            "judge_calibrated" => "✅ Judge已校准",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM judge_calibration_cycles")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("judge_calibrated")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("Judge 校准周期扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_judge_calibration_cycle_get, agentos_judge_calibration_cycle_set, "judgecalib_policy", judgecalib_value);

#[tauri::command]
pub fn agentos_judge_calibration_cycle_manage(app: AppHandle, action: String,
  agent: String, judges: String, calibrated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = judgecalib_manage(s, &action, &agent, &judges, &calibrated)?;
    judgecalib_value(s, Some(last))
  })
}

// ---------- §54-10 Span 版本钉住 ----------
/// Span 版本钉住判定（纯逻辑）。
pub fn versionpinspan_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "version_missing" }
  else if rate < 0.98 { "version_partial" }
  else { "version_pinned" }
}
value_fn!(versionpinspan_value, "versionpinspan_policy",
  "SELECT agent, spans, versioned,verdict \
   FROM span_version_pinnings ORDER BY created_at_ms DESC LIMIT 40",
  "Span 版本钉住", "Span 版本钉住未启用");
fn versionpinspan_manage(s: &Store, action: &str, agent: &str, spans: &str, versioned: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(spans, 0).max(0);
      let b = pi(versioned, 0).max(0);
      let verdict = versionpinspan_verdict(a, b);
      s.conn.execute(
        "INSERT INTO span_version_pinnings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("Span 版本钉住 {} → {}", agent,
          match verdict {
            "version_missing" => "⛔ 版本缺失",
            "version_partial" => "⚠️ 版本不全",
            "version_pinned" => "✅ 版本已钉",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM span_version_pinnings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("version_pinned")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("Span 版本钉住扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_span_version_pinning_get, agentos_span_version_pinning_set, "versionpinspan_policy", versionpinspan_value);

#[tauri::command]
pub fn agentos_span_version_pinning_manage(app: AppHandle, action: String,
  agent: String, spans: String, versioned: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = versionpinspan_manage(s, &action, &agent, &spans, &versioned)?;
    versionpinspan_value(s, Some(last))
  })
}

#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn spancomplete_round52() {
    assert_eq!(spancomplete_verdict(30, 16), "steps_invisible");
    assert_eq!(spancomplete_verdict(30, 30), "span_complete");
    let s = Store::open_memory().unwrap();
    let r = spancomplete_manage(&s, "audit", "x", "30", "16").unwrap();
    assert_eq!(r["verdict"], "steps_invisible");
    let scan = spancomplete_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn tracecost_round52() {
    assert_eq!(tracecost_verdict(30, 14), "cost_unattributed");
    assert_eq!(tracecost_verdict(30, 30), "cost_attributed_all");
    let s = Store::open_memory().unwrap();
    let r = tracecost_manage(&s, "audit", "x", "30", "14").unwrap();
    assert_eq!(r["verdict"], "cost_unattributed");
    let scan = tracecost_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn tailsample_round52() {
    assert_eq!(tailsample_verdict(30, 20), "tail_dropped");
    assert_eq!(tailsample_verdict(30, 30), "tail_kept");
    let s = Store::open_memory().unwrap();
    let r = tailsample_manage(&s, "audit", "x", "30", "20").unwrap();
    assert_eq!(r["verdict"], "tail_dropped");
    let scan = tailsample_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn goldenset_round52() {
    assert_eq!(goldenset_verdict(20, 9), "no_golden");
    assert_eq!(goldenset_verdict(20, 20), "golden_covered_all");
    let s = Store::open_memory().unwrap();
    let r = goldenset_manage(&s, "audit", "x", "20", "9").unwrap();
    assert_eq!(r["verdict"], "no_golden");
    let scan = goldenset_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn onlineeval_round52() {
    assert_eq!(onlineeval_verdict(20, 8), "offline_only");
    assert_eq!(onlineeval_verdict(20, 20), "online_sampled_all");
    let s = Store::open_memory().unwrap();
    let r = onlineeval_manage(&s, "audit", "x", "20", "8").unwrap();
    assert_eq!(r["verdict"], "offline_only");
    let scan = onlineeval_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn driftlayer_round52() {
    assert_eq!(driftlayer_verdict(20, 9), "drift_unlayered");
    assert_eq!(driftlayer_verdict(20, 20), "drift_layered");
    let s = Store::open_memory().unwrap();
    let r = driftlayer_manage(&s, "audit", "x", "20", "9").unwrap();
    assert_eq!(r["verdict"], "drift_unlayered");
    let scan = driftlayer_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn behavioralert_round52() {
    assert_eq!(behavioralert_verdict(20, 9), "error_alerts_only");
    assert_eq!(behavioralert_verdict(20, 20), "baseline_alerted_all");
    let s = Store::open_memory().unwrap();
    let r = behavioralert_manage(&s, "audit", "x", "20", "9").unwrap();
    assert_eq!(r["verdict"], "error_alerts_only");
    let scan = behavioralert_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn outcomeprobe_round52() {
    assert_eq!(outcomeprobe_verdict(20, 10), "success_assumed");
    assert_eq!(outcomeprobe_verdict(20, 20), "outcome_probed");
    let s = Store::open_memory().unwrap();
    let r = outcomeprobe_manage(&s, "audit", "x", "20", "10").unwrap();
    assert_eq!(r["verdict"], "success_assumed");
    let scan = outcomeprobe_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn judgecalib_round52() {
    assert_eq!(judgecalib_verdict(20, 10), "judge_uncalibrated");
    assert_eq!(judgecalib_verdict(20, 20), "judge_calibrated");
    let s = Store::open_memory().unwrap();
    let r = judgecalib_manage(&s, "audit", "x", "20", "10").unwrap();
    assert_eq!(r["verdict"], "judge_uncalibrated");
    let scan = judgecalib_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn versionpinspan_round52() {
    assert_eq!(versionpinspan_verdict(30, 16), "version_missing");
    assert_eq!(versionpinspan_verdict(30, 30), "version_pinned");
    let s = Store::open_memory().unwrap();
    let r = versionpinspan_manage(&s, "audit", "x", "30", "16").unwrap();
    assert_eq!(r["verdict"], "version_missing");
    let scan = versionpinspan_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
