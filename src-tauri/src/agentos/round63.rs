//! 第63轮（2026-12-24，§65 十项）：场景覆盖、种子确定性、冲击注入、对照组隔离、仿真回放、基准对照、孪生保真度、涌现行为捕获、长时仿真、仿真准入门。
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


// ---------- §65-1 场景覆盖 ----------
/// 场景覆盖判定（纯逻辑）。
pub fn twincoverage_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "scenario_gap" }
  else if rate < 0.98 { "coverage_partial" }
  else { "coverage_complete" }
}
value_fn!(twincoverage_value, "twincoverage_policy",
  "SELECT agent, scenarios, covered,verdict \
   FROM twin_scenario_coverages ORDER BY created_at_ms DESC LIMIT 40",
  "场景覆盖", "场景覆盖未启用");
fn twincoverage_manage(s: &Store, action: &str, agent: &str, scenarios: &str, covered: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(scenarios, 0).max(0);
      let b = pi(covered, 0).max(0);
      let verdict = twincoverage_verdict(a, b);
      s.conn.execute(
        "INSERT INTO twin_scenario_coverages VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("场景覆盖 {} → {}", agent,
          match verdict {
            "scenario_gap" => "⛔ 场景缺口",
            "coverage_partial" => "⚠️ 覆盖不全",
            "coverage_complete" => "✅ 覆盖完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM twin_scenario_coverages")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("coverage_complete")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("场景覆盖扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_twin_scenario_coverage_get, agentos_twin_scenario_coverage_set, "twincoverage_policy", twincoverage_value);

#[tauri::command]
pub fn agentos_twin_scenario_coverage_manage(app: AppHandle, action: String,
  agent: String, scenarios: String, covered: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = twincoverage_manage(s, &action, &agent, &scenarios, &covered)?;
    twincoverage_value(s, Some(last))
  })
}


// ---------- §65-2 种子确定性 ----------
/// 种子确定性判定（纯逻辑）。
pub fn twinseed_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "nondeterministic_run" }
  else if rate < 0.98 { "seed_partial" }
  else { "seed_deterministic" }
}
value_fn!(twinseed_value, "twinseed_policy",
  "SELECT agent, runs, reproduced,verdict \
   FROM twin_seed_determinisms ORDER BY created_at_ms DESC LIMIT 40",
  "种子确定性", "种子确定性未启用");
fn twinseed_manage(s: &Store, action: &str, agent: &str, runs: &str, reproduced: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(runs, 0).max(0);
      let b = pi(reproduced, 0).max(0);
      let verdict = twinseed_verdict(a, b);
      s.conn.execute(
        "INSERT INTO twin_seed_determinisms VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("种子确定性 {} → {}", agent,
          match verdict {
            "nondeterministic_run" => "⛔ 不可复现",
            "seed_partial" => "⚠️ 部分复现",
            "seed_deterministic" => "✅ 全确定",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM twin_seed_determinisms")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("seed_deterministic")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("种子确定性扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_twin_seed_determinism_get, agentos_twin_seed_determinism_set, "twinseed_policy", twinseed_value);

#[tauri::command]
pub fn agentos_twin_seed_determinism_manage(app: AppHandle, action: String,
  agent: String, runs: String, reproduced: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = twinseed_manage(s, &action, &agent, &runs, &reproduced)?;
    twinseed_value(s, Some(last))
  })
}


// ---------- §65-3 冲击注入 ----------
/// 冲击注入判定（纯逻辑）。
pub fn twinshock_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "shock_collapse" }
  else if rate < 0.98 { "shock_partial" }
  else { "shock_survived_all" }
}
value_fn!(twinshock_value, "twinshock_policy",
  "SELECT agent, shocks, survived,verdict \
   FROM twin_shock_injections ORDER BY created_at_ms DESC LIMIT 40",
  "冲击注入", "冲击注入未启用");
fn twinshock_manage(s: &Store, action: &str, agent: &str, shocks: &str, survived: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(shocks, 0).max(0);
      let b = pi(survived, 0).max(0);
      let verdict = twinshock_verdict(a, b);
      s.conn.execute(
        "INSERT INTO twin_shock_injections VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("冲击注入 {} → {}", agent,
          match verdict {
            "shock_collapse" => "⛔ 冲击崩溃",
            "shock_partial" => "⚠️ 部分扛住",
            "shock_survived_all" => "✅ 全扛住",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM twin_shock_injections")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("shock_survived_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("冲击注入扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_twin_shock_injection_get, agentos_twin_shock_injection_set, "twinshock_policy", twinshock_value);

#[tauri::command]
pub fn agentos_twin_shock_injection_manage(app: AppHandle, action: String,
  agent: String, shocks: String, survived: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = twinshock_manage(s, &action, &agent, &shocks, &survived)?;
    twinshock_value(s, Some(last))
  })
}


// ---------- §65-4 对照组隔离 ----------
/// 对照组隔离判定（纯逻辑）。
pub fn twinholdout_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "holdout_contaminated" }
  else if rate < 0.98 { "holdout_partial" }
  else { "holdout_clean_all" }
}
value_fn!(twinholdout_value, "twinholdout_policy",
  "SELECT agent, holdouts, clean,verdict \
   FROM twin_holdout_isolations ORDER BY created_at_ms DESC LIMIT 40",
  "对照组隔离", "对照组隔离未启用");
fn twinholdout_manage(s: &Store, action: &str, agent: &str, holdouts: &str, clean: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(holdouts, 0).max(0);
      let b = pi(clean, 0).max(0);
      let verdict = twinholdout_verdict(a, b);
      s.conn.execute(
        "INSERT INTO twin_holdout_isolations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("对照组隔离 {} → {}", agent,
          match verdict {
            "holdout_contaminated" => "⛔ 对照污染",
            "holdout_partial" => "⚠️ 部分污染",
            "holdout_clean_all" => "✅ 全干净",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM twin_holdout_isolations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("holdout_clean_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("对照组隔离扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_twin_holdout_isolation_get, agentos_twin_holdout_isolation_set, "twinholdout_policy", twinholdout_value);

#[tauri::command]
pub fn agentos_twin_holdout_isolation_manage(app: AppHandle, action: String,
  agent: String, holdouts: String, clean: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = twinholdout_manage(s, &action, &agent, &holdouts, &clean)?;
    twinholdout_value(s, Some(last))
  })
}


// ---------- §65-5 仿真回放 ----------
/// 仿真回放判定（纯逻辑）。
pub fn twinreplay_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "unreplayable_run" }
  else if rate < 0.98 { "replay_partial" }
  else { "replayable_all" }
}
value_fn!(twinreplay_value, "twinreplay_policy",
  "SELECT agent, runs, replayable,verdict \
   FROM twin_replays ORDER BY created_at_ms DESC LIMIT 40",
  "仿真回放", "仿真回放未启用");
fn twinreplay_manage(s: &Store, action: &str, agent: &str, runs: &str, replayable: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(runs, 0).max(0);
      let b = pi(replayable, 0).max(0);
      let verdict = twinreplay_verdict(a, b);
      s.conn.execute(
        "INSERT INTO twin_replays VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("仿真回放 {} → {}", agent,
          match verdict {
            "unreplayable_run" => "⛔ 不可回放",
            "replay_partial" => "⚠️ 部分可回放",
            "replayable_all" => "✅ 全可回放",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM twin_replays")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("replayable_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("仿真回放扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_twin_replay_get, agentos_twin_replay_set, "twinreplay_policy", twinreplay_value);

#[tauri::command]
pub fn agentos_twin_replay_manage(app: AppHandle, action: String,
  agent: String, runs: String, replayable: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = twinreplay_manage(s, &action, &agent, &runs, &replayable)?;
    twinreplay_value(s, Some(last))
  })
}


// ---------- §65-6 基准对照 ----------
/// 基准对照判定（纯逻辑）。
pub fn twinoracle_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "no_benchmark" }
  else if rate < 0.98 { "benchmark_partial" }
  else { "benchmarked_all" }
}
value_fn!(twinoracle_value, "twinoracle_policy",
  "SELECT agent, scenarios, benchmarked,verdict \
   FROM twin_oracle_benchmarks ORDER BY created_at_ms DESC LIMIT 40",
  "基准对照", "基准对照未启用");
fn twinoracle_manage(s: &Store, action: &str, agent: &str, scenarios: &str, benchmarked: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(scenarios, 0).max(0);
      let b = pi(benchmarked, 0).max(0);
      let verdict = twinoracle_verdict(a, b);
      s.conn.execute(
        "INSERT INTO twin_oracle_benchmarks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("基准对照 {} → {}", agent,
          match verdict {
            "no_benchmark" => "⛔ 无基准对照",
            "benchmark_partial" => "⚠️ 对照不全",
            "benchmarked_all" => "✅ 全对照",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM twin_oracle_benchmarks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("benchmarked_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("基准对照扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_twin_oracle_benchmark_get, agentos_twin_oracle_benchmark_set, "twinoracle_policy", twinoracle_value);

#[tauri::command]
pub fn agentos_twin_oracle_benchmark_manage(app: AppHandle, action: String,
  agent: String, scenarios: String, benchmarked: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = twinoracle_manage(s, &action, &agent, &scenarios, &benchmarked)?;
    twinoracle_value(s, Some(last))
  })
}


// ---------- §65-7 孪生保真度 ----------
/// 孪生保真度判定（纯逻辑）。
pub fn twinfidelity_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "low_fidelity" }
  else if rate < 0.98 { "fidelity_partial" }
  else { "fidelity_high" }
}
value_fn!(twinfidelity_value, "twinfidelity_policy",
  "SELECT agent, dimensions, matched,verdict \
   FROM twin_fidelities ORDER BY created_at_ms DESC LIMIT 40",
  "孪生保真度", "孪生保真度未启用");
fn twinfidelity_manage(s: &Store, action: &str, agent: &str, dimensions: &str, matched: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(dimensions, 0).max(0);
      let b = pi(matched, 0).max(0);
      let verdict = twinfidelity_verdict(a, b);
      s.conn.execute(
        "INSERT INTO twin_fidelities VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("孪生保真度 {} → {}", agent,
          match verdict {
            "low_fidelity" => "⛔ 保真不足",
            "fidelity_partial" => "⚠️ 部分对齐",
            "fidelity_high" => "✅ 高保真",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM twin_fidelities")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("fidelity_high")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("孪生保真度扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_twin_fidelity_get, agentos_twin_fidelity_set, "twinfidelity_policy", twinfidelity_value);

#[tauri::command]
pub fn agentos_twin_fidelity_manage(app: AppHandle, action: String,
  agent: String, dimensions: String, matched: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = twinfidelity_manage(s, &action, &agent, &dimensions, &matched)?;
    twinfidelity_value(s, Some(last))
  })
}


// ---------- §65-8 涌现行为捕获 ----------
/// 涌现行为捕获判定（纯逻辑）。
pub fn twinemergent_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "emergent_missed" }
  else if rate < 0.98 { "emergent_partial" }
  else { "emergent_caught_all" }
}
value_fn!(twinemergent_value, "twinemergent_policy",
  "SELECT agent, behaviors, caught,verdict \
   FROM twin_emergent_captures ORDER BY created_at_ms DESC LIMIT 40",
  "涌现行为捕获", "涌现行为捕获未启用");
fn twinemergent_manage(s: &Store, action: &str, agent: &str, behaviors: &str, caught: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(behaviors, 0).max(0);
      let b = pi(caught, 0).max(0);
      let verdict = twinemergent_verdict(a, b);
      s.conn.execute(
        "INSERT INTO twin_emergent_captures VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("涌现行为捕获 {} → {}", agent,
          match verdict {
            "emergent_missed" => "⛔ 涌现漏检",
            "emergent_partial" => "⚠️ 部分捕获",
            "emergent_caught_all" => "✅ 全捕获",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM twin_emergent_captures")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("emergent_caught_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("涌现行为捕获扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_twin_emergent_capture_get, agentos_twin_emergent_capture_set, "twinemergent_policy", twinemergent_value);

#[tauri::command]
pub fn agentos_twin_emergent_capture_manage(app: AppHandle, action: String,
  agent: String, behaviors: String, caught: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = twinemergent_manage(s, &action, &agent, &behaviors, &caught)?;
    twinemergent_value(s, Some(last))
  })
}


// ---------- §65-9 长时仿真 ----------
/// 长时仿真判定（纯逻辑）。
pub fn twinlongrun_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "longrun_unstable" }
  else if rate < 0.98 { "longrun_partial" }
  else { "longrun_stable" }
}
value_fn!(twinlongrun_value, "twinlongrun_policy",
  "SELECT agent, days, stable_days,verdict \
   FROM twin_long_horizons ORDER BY created_at_ms DESC LIMIT 40",
  "长时仿真", "长时仿真未启用");
fn twinlongrun_manage(s: &Store, action: &str, agent: &str, days: &str, stable_days: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(days, 0).max(0);
      let b = pi(stable_days, 0).max(0);
      let verdict = twinlongrun_verdict(a, b);
      s.conn.execute(
        "INSERT INTO twin_long_horizons VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("长时仿真 {} → {}", agent,
          match verdict {
            "longrun_unstable" => "⛔ 长时不稳",
            "longrun_partial" => "⚠️ 部分稳定",
            "longrun_stable" => "✅ 长时稳定",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM twin_long_horizons")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("longrun_stable")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("长时仿真扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_twin_long_horizon_get, agentos_twin_long_horizon_set, "twinlongrun_policy", twinlongrun_value);

#[tauri::command]
pub fn agentos_twin_long_horizon_manage(app: AppHandle, action: String,
  agent: String, days: String, stable_days: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = twinlongrun_manage(s, &action, &agent, &days, &stable_days)?;
    twinlongrun_value(s, Some(last))
  })
}


// ---------- §65-10 仿真准入门 ----------
/// 仿真准入门判定（纯逻辑）。
pub fn twingate_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "gate_bypassed" }
  else if rate < 0.98 { "gate_partial" }
  else { "gate_enforced" }
}
value_fn!(twingate_value, "twingate_policy",
  "SELECT agent, candidates, passed,verdict \
   FROM twin_promotion_gates ORDER BY created_at_ms DESC LIMIT 40",
  "仿真准入门", "仿真准入门未启用");
fn twingate_manage(s: &Store, action: &str, agent: &str, candidates: &str, passed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(candidates, 0).max(0);
      let b = pi(passed, 0).max(0);
      let verdict = twingate_verdict(a, b);
      s.conn.execute(
        "INSERT INTO twin_promotion_gates VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("仿真准入门 {} → {}", agent,
          match verdict {
            "gate_bypassed" => "⛔ 绕过准入门",
            "gate_partial" => "⚠️ 部分过门",
            "gate_enforced" => "✅ 全过门",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM twin_promotion_gates")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("gate_enforced")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("仿真准入门扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_twin_promotion_gate_get, agentos_twin_promotion_gate_set, "twingate_policy", twingate_value);

#[tauri::command]
pub fn agentos_twin_promotion_gate_manage(app: AppHandle, action: String,
  agent: String, candidates: String, passed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = twingate_manage(s, &action, &agent, &candidates, &passed)?;
    twingate_value(s, Some(last))
  })
}



#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn twincoverage_round63() {
    assert_eq!(twincoverage_verdict(20, 14), "scenario_gap");
    assert_eq!(twincoverage_verdict(20, 20), "coverage_complete");
    let s = Store::open_memory().unwrap();
    let r = twincoverage_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "scenario_gap");
    let scan = twincoverage_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn twinseed_round63() {
    assert_eq!(twinseed_verdict(20, 16), "nondeterministic_run");
    assert_eq!(twinseed_verdict(20, 20), "seed_deterministic");
    let s = Store::open_memory().unwrap();
    let r = twinseed_manage(&s, "audit", "x", "20", "16").unwrap();
    assert_eq!(r["verdict"], "nondeterministic_run");
    let scan = twinseed_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn twinshock_round63() {
    assert_eq!(twinshock_verdict(20, 14), "shock_collapse");
    assert_eq!(twinshock_verdict(20, 20), "shock_survived_all");
    let s = Store::open_memory().unwrap();
    let r = twinshock_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "shock_collapse");
    let scan = twinshock_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn twinholdout_round63() {
    assert_eq!(twinholdout_verdict(20, 16), "holdout_contaminated");
    assert_eq!(twinholdout_verdict(20, 20), "holdout_clean_all");
    let s = Store::open_memory().unwrap();
    let r = twinholdout_manage(&s, "audit", "x", "20", "16").unwrap();
    assert_eq!(r["verdict"], "holdout_contaminated");
    let scan = twinholdout_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn twinreplay_round63() {
    assert_eq!(twinreplay_verdict(20, 16), "unreplayable_run");
    assert_eq!(twinreplay_verdict(20, 20), "replayable_all");
    let s = Store::open_memory().unwrap();
    let r = twinreplay_manage(&s, "audit", "x", "20", "16").unwrap();
    assert_eq!(r["verdict"], "unreplayable_run");
    let scan = twinreplay_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn twinoracle_round63() {
    assert_eq!(twinoracle_verdict(20, 14), "no_benchmark");
    assert_eq!(twinoracle_verdict(20, 20), "benchmarked_all");
    let s = Store::open_memory().unwrap();
    let r = twinoracle_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "no_benchmark");
    let scan = twinoracle_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn twinfidelity_round63() {
    assert_eq!(twinfidelity_verdict(20, 14), "low_fidelity");
    assert_eq!(twinfidelity_verdict(20, 20), "fidelity_high");
    let s = Store::open_memory().unwrap();
    let r = twinfidelity_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "low_fidelity");
    let scan = twinfidelity_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn twinemergent_round63() {
    assert_eq!(twinemergent_verdict(20, 14), "emergent_missed");
    assert_eq!(twinemergent_verdict(20, 20), "emergent_caught_all");
    let s = Store::open_memory().unwrap();
    let r = twinemergent_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "emergent_missed");
    let scan = twinemergent_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn twinlongrun_round63() {
    assert_eq!(twinlongrun_verdict(20, 14), "longrun_unstable");
    assert_eq!(twinlongrun_verdict(20, 20), "longrun_stable");
    let s = Store::open_memory().unwrap();
    let r = twinlongrun_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "longrun_unstable");
    let scan = twinlongrun_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn twingate_round63() {
    assert_eq!(twingate_verdict(20, 16), "gate_bypassed");
    assert_eq!(twingate_verdict(20, 20), "gate_enforced");
    let s = Store::open_memory().unwrap();
    let r = twingate_manage(&s, "audit", "x", "20", "16").unwrap();
    assert_eq!(r["verdict"], "gate_bypassed");
    let scan = twingate_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
