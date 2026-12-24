//! 第100轮（2026-12-24，§102 十项）：全对率pass^k、多跑估计、功效分析、工具序列一致、参数一致性、早期分歧追踪、零温方差登记、基准任务审计、方差分解、相邻排名可分。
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


// ---------- §102-1 全对率pass^k ----------
/// 全对率pass^k判定（纯逻辑）。
pub fn er_passk_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(er_passk_value, "er_passk_policy",
  "SELECT agent, tasks, allpass,verdict \
   FROM er_pass_caret_ks ORDER BY created_at_ms DESC LIMIT 40",
  "全对率pass^k", "全对率pass^k未启用");
fn er_passk_manage(s: &Store, action: &str, agent: &str, tasks: &str, allpass: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tasks, 0).max(0);
      let b = pi(allpass, 0).max(0);
      let verdict = er_passk_verdict(a, b);
      s.conn.execute(
        "INSERT INTO er_pass_caret_ks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("全对率pass^k {} → {}", agent,
          match verdict {
            "bad" => "单次成功误判可靠",
            "mid" => "全对覆盖不全",
            "good" => "全对率完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM er_pass_caret_ks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("全对率pass^k扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_er_pass_caret_k_get, agentos_er_pass_caret_k_set, "er_passk_policy", er_passk_value);

#[tauri::command]
pub fn agentos_er_pass_caret_k_manage(app: AppHandle, action: String,
  agent: String, tasks: String, allpass: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = er_passk_manage(s, &action, &agent, &tasks, &allpass)?;
    er_passk_value(s, Some(last))
  })
}


// ---------- §102-2 多跑估计 ----------
/// 多跑估计判定（纯逻辑）。
pub fn er_multirun_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(er_multirun_value, "er_multirun_policy",
  "SELECT agent, evals, multirun,verdict \
   FROM er_multi_run_estimates ORDER BY created_at_ms DESC LIMIT 40",
  "多跑估计", "多跑估计未启用");
fn er_multirun_manage(s: &Store, action: &str, agent: &str, evals: &str, multirun: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(evals, 0).max(0);
      let b = pi(multirun, 0).max(0);
      let verdict = er_multirun_verdict(a, b);
      s.conn.execute(
        "INSERT INTO er_multi_run_estimates VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("多跑估计 {} → {}", agent,
          match verdict {
            "bad" => "单跑分数噪声大",
            "mid" => "多跑覆盖不全",
            "good" => "多跑估计完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM er_multi_run_estimates")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("多跑估计扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_er_multi_run_estimate_get, agentos_er_multi_run_estimate_set, "er_multirun_policy", er_multirun_value);

#[tauri::command]
pub fn agentos_er_multi_run_estimate_manage(app: AppHandle, action: String,
  agent: String, evals: String, multirun: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = er_multirun_manage(s, &action, &agent, &evals, &multirun)?;
    er_multirun_value(s, Some(last))
  })
}


// ---------- §102-3 功效分析 ----------
/// 功效分析判定（纯逻辑）。
pub fn er_poweranalysis_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(er_poweranalysis_value, "er_poweranalysis_policy",
  "SELECT agent, evals, powered,verdict \
   FROM er_power_analyses ORDER BY created_at_ms DESC LIMIT 40",
  "功效分析", "功效分析未启用");
fn er_poweranalysis_manage(s: &Store, action: &str, agent: &str, evals: &str, powered: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(evals, 0).max(0);
      let b = pi(powered, 0).max(0);
      let verdict = er_poweranalysis_verdict(a, b);
      s.conn.execute(
        "INSERT INTO er_power_analyses VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("功效分析 {} → {}", agent,
          match verdict {
            "bad" => "跑数不足测不出差异",
            "mid" => "分析覆盖不全",
            "good" => "功效分析完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM er_power_analyses")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("功效分析扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_er_power_analysis_get, agentos_er_power_analysis_set, "er_poweranalysis_policy", er_poweranalysis_value);

#[tauri::command]
pub fn agentos_er_power_analysis_manage(app: AppHandle, action: String,
  agent: String, evals: String, powered: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = er_poweranalysis_manage(s, &action, &agent, &evals, &powered)?;
    er_poweranalysis_value(s, Some(last))
  })
}


// ---------- §102-4 工具序列一致 ----------
/// 工具序列一致判定（纯逻辑）。
pub fn er_toolseq_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(er_toolseq_value, "er_toolseq_policy",
  "SELECT agent, traces, consistent,verdict \
   FROM er_tool_sequence_consistencies ORDER BY created_at_ms DESC LIMIT 40",
  "工具序列一致", "工具序列一致未启用");
fn er_toolseq_manage(s: &Store, action: &str, agent: &str, traces: &str, consistent: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(traces, 0).max(0);
      let b = pi(consistent, 0).max(0);
      let verdict = er_toolseq_verdict(a, b);
      s.conn.execute(
        "INSERT INTO er_tool_sequence_consistencies VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("工具序列一致 {} → {}", agent,
          match verdict {
            "bad" => "结构行为不稳定",
            "mid" => "一致覆盖不全",
            "good" => "序列一致完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM er_tool_sequence_consistencies")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("工具序列一致扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_er_tool_sequence_consistency_get, agentos_er_tool_sequence_consistency_set, "er_toolseq_policy", er_toolseq_value);

#[tauri::command]
pub fn agentos_er_tool_sequence_consistency_manage(app: AppHandle, action: String,
  agent: String, traces: String, consistent: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = er_toolseq_manage(s, &action, &agent, &traces, &consistent)?;
    er_toolseq_value(s, Some(last))
  })
}


// ---------- §102-5 参数一致性 ----------
/// 参数一致性判定（纯逻辑）。
pub fn er_argconsist_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(er_argconsist_value, "er_argconsist_policy",
  "SELECT agent, calls, consistent,verdict \
   FROM er_argument_consistencies ORDER BY created_at_ms DESC LIMIT 40",
  "参数一致性", "参数一致性未启用");
fn er_argconsist_manage(s: &Store, action: &str, agent: &str, calls: &str, consistent: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(calls, 0).max(0);
      let b = pi(consistent, 0).max(0);
      let verdict = er_argconsist_verdict(a, b);
      s.conn.execute(
        "INSERT INTO er_argument_consistencies VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("参数一致性 {} → {}", agent,
          match verdict {
            "bad" => "参数方差过大",
            "mid" => "一致覆盖不全",
            "good" => "参数一致完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM er_argument_consistencies")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("参数一致性扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_er_argument_consistency_get, agentos_er_argument_consistency_set, "er_argconsist_policy", er_argconsist_value);

#[tauri::command]
pub fn agentos_er_argument_consistency_manage(app: AppHandle, action: String,
  agent: String, calls: String, consistent: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = er_argconsist_manage(s, &action, &agent, &calls, &consistent)?;
    er_argconsist_value(s, Some(last))
  })
}


// ---------- §102-6 早期分歧追踪 ----------
/// 早期分歧追踪判定（纯逻辑）。
pub fn er_earlydiverge_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(er_earlydiverge_value, "er_earlydiverge_policy",
  "SELECT agent, runs, located,verdict \
   FROM er_early_divergence_trackings ORDER BY created_at_ms DESC LIMIT 40",
  "早期分歧追踪", "早期分歧追踪未启用");
fn er_earlydiverge_manage(s: &Store, action: &str, agent: &str, runs: &str, located: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(runs, 0).max(0);
      let b = pi(located, 0).max(0);
      let verdict = er_earlydiverge_verdict(a, b);
      s.conn.execute(
        "INSERT INTO er_early_divergence_trackings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("早期分歧追踪 {} → {}", agent,
          match verdict {
            "bad" => "分歧源头不明",
            "mid" => "定位覆盖不全",
            "good" => "分歧追踪完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM er_early_divergence_trackings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("早期分歧追踪扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_er_early_divergence_tracking_get, agentos_er_early_divergence_tracking_set, "er_earlydiverge_policy", er_earlydiverge_value);

#[tauri::command]
pub fn agentos_er_early_divergence_tracking_manage(app: AppHandle, action: String,
  agent: String, runs: String, located: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = er_earlydiverge_manage(s, &action, &agent, &runs, &located)?;
    er_earlydiverge_value(s, Some(last))
  })
}


// ---------- §102-7 零温方差登记 ----------
/// 零温方差登记判定（纯逻辑）。
pub fn er_tempzero_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(er_tempzero_value, "er_tempzero_policy",
  "SELECT agent, evals, measured,verdict \
   FROM er_temperature_zero_variances ORDER BY created_at_ms DESC LIMIT 40",
  "零温方差登记", "零温方差登记未启用");
fn er_tempzero_manage(s: &Store, action: &str, agent: &str, evals: &str, measured: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(evals, 0).max(0);
      let b = pi(measured, 0).max(0);
      let verdict = er_tempzero_verdict(a, b);
      s.conn.execute(
        "INSERT INTO er_temperature_zero_variances VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("零温方差登记 {} → {}", agent,
          match verdict {
            "bad" => "误认零温即确定",
            "mid" => "测量覆盖不全",
            "good" => "零温方差完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM er_temperature_zero_variances")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("零温方差登记扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_er_temperature_zero_variance_get, agentos_er_temperature_zero_variance_set, "er_tempzero_policy", er_tempzero_value);

#[tauri::command]
pub fn agentos_er_temperature_zero_variance_manage(app: AppHandle, action: String,
  agent: String, evals: String, measured: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = er_tempzero_manage(s, &action, &agent, &evals, &measured)?;
    er_tempzero_value(s, Some(last))
  })
}


// ---------- §102-8 基准任务审计 ----------
/// 基准任务审计判定（纯逻辑）。
pub fn er_taskaudit_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(er_taskaudit_value, "er_taskaudit_policy",
  "SELECT agent, tasks, audited,verdict \
   FROM er_benchmark_task_audits ORDER BY created_at_ms DESC LIMIT 40",
  "基准任务审计", "基准任务审计未启用");
fn er_taskaudit_manage(s: &Store, action: &str, agent: &str, tasks: &str, audited: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tasks, 0).max(0);
      let b = pi(audited, 0).max(0);
      let verdict = er_taskaudit_verdict(a, b);
      s.conn.execute(
        "INSERT INTO er_benchmark_task_audits VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("基准任务审计 {} → {}", agent,
          match verdict {
            "bad" => "任务错误扭曲分数",
            "mid" => "审计覆盖不全",
            "good" => "任务审计完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM er_benchmark_task_audits")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("基准任务审计扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_er_benchmark_task_audit_get, agentos_er_benchmark_task_audit_set, "er_taskaudit_policy", er_taskaudit_value);

#[tauri::command]
pub fn agentos_er_benchmark_task_audit_manage(app: AppHandle, action: String,
  agent: String, tasks: String, audited: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = er_taskaudit_manage(s, &action, &agent, &tasks, &audited)?;
    er_taskaudit_value(s, Some(last))
  })
}


// ---------- §102-9 方差分解 ----------
/// 方差分解判定（纯逻辑）。
pub fn er_variancecomp_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(er_variancecomp_value, "er_variancecomp_policy",
  "SELECT agent, evals, decomposed,verdict \
   FROM er_variance_decompositions ORDER BY created_at_ms DESC LIMIT 40",
  "方差分解", "方差分解未启用");
fn er_variancecomp_manage(s: &Store, action: &str, agent: &str, evals: &str, decomposed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(evals, 0).max(0);
      let b = pi(decomposed, 0).max(0);
      let verdict = er_variancecomp_verdict(a, b);
      s.conn.execute(
        "INSERT INTO er_variance_decompositions VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("方差分解 {} → {}", agent,
          match verdict {
            "bad" => "信号噪声不分",
            "mid" => "分解覆盖不全",
            "good" => "方差分解完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM er_variance_decompositions")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("方差分解扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_er_variance_decomposition_get, agentos_er_variance_decomposition_set, "er_variancecomp_policy", er_variancecomp_value);

#[tauri::command]
pub fn agentos_er_variance_decomposition_manage(app: AppHandle, action: String,
  agent: String, evals: String, decomposed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = er_variancecomp_manage(s, &action, &agent, &evals, &decomposed)?;
    er_variancecomp_value(s, Some(last))
  })
}


// ---------- §102-10 相邻排名可分 ----------
/// 相邻排名可分判定（纯逻辑）。
pub fn er_adjacentrank_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(er_adjacentrank_value, "er_adjacentrank_policy",
  "SELECT agent, pairs, distinguishable,verdict \
   FROM er_adjacent_rank_distinguishes ORDER BY created_at_ms DESC LIMIT 40",
  "相邻排名可分", "相邻排名可分未启用");
fn er_adjacentrank_manage(s: &Store, action: &str, agent: &str, pairs: &str, distinguishable: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(pairs, 0).max(0);
      let b = pi(distinguishable, 0).max(0);
      let verdict = er_adjacentrank_verdict(a, b);
      s.conn.execute(
        "INSERT INTO er_adjacent_rank_distinguishes VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("相邻排名可分 {} → {}", agent,
          match verdict {
            "bad" => "排名差异是噪声",
            "mid" => "可分覆盖不全",
            "good" => "排名可分完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM er_adjacent_rank_distinguishes")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("相邻排名可分扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_er_adjacent_rank_distinguish_get, agentos_er_adjacent_rank_distinguish_set, "er_adjacentrank_policy", er_adjacentrank_value);

#[tauri::command]
pub fn agentos_er_adjacent_rank_distinguish_manage(app: AppHandle, action: String,
  agent: String, pairs: String, distinguishable: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = er_adjacentrank_manage(s, &action, &agent, &pairs, &distinguishable)?;
    er_adjacentrank_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn er_passk_round100() {
    assert_eq!(er_passk_verdict(20, 14), "bad");
    assert_eq!(er_passk_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = er_passk_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = er_passk_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn er_multirun_round100() {
    assert_eq!(er_multirun_verdict(20, 14), "bad");
    assert_eq!(er_multirun_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = er_multirun_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = er_multirun_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn er_poweranalysis_round100() {
    assert_eq!(er_poweranalysis_verdict(20, 14), "bad");
    assert_eq!(er_poweranalysis_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = er_poweranalysis_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = er_poweranalysis_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn er_toolseq_round100() {
    assert_eq!(er_toolseq_verdict(20, 14), "bad");
    assert_eq!(er_toolseq_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = er_toolseq_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = er_toolseq_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn er_argconsist_round100() {
    assert_eq!(er_argconsist_verdict(20, 14), "bad");
    assert_eq!(er_argconsist_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = er_argconsist_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = er_argconsist_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn er_earlydiverge_round100() {
    assert_eq!(er_earlydiverge_verdict(20, 14), "bad");
    assert_eq!(er_earlydiverge_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = er_earlydiverge_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = er_earlydiverge_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn er_tempzero_round100() {
    assert_eq!(er_tempzero_verdict(20, 14), "bad");
    assert_eq!(er_tempzero_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = er_tempzero_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = er_tempzero_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn er_taskaudit_round100() {
    assert_eq!(er_taskaudit_verdict(20, 14), "bad");
    assert_eq!(er_taskaudit_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = er_taskaudit_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = er_taskaudit_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn er_variancecomp_round100() {
    assert_eq!(er_variancecomp_verdict(20, 14), "bad");
    assert_eq!(er_variancecomp_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = er_variancecomp_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = er_variancecomp_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn er_adjacentrank_round100() {
    assert_eq!(er_adjacentrank_verdict(20, 14), "bad");
    assert_eq!(er_adjacentrank_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = er_adjacentrank_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = er_adjacentrank_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
