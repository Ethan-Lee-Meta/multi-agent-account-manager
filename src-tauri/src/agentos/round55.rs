//! 第55轮（2026-12-24，§57 十项）：黄金集生产来源、用例四类覆盖、事故用例入集、门禁阻断合并、方差阈值、工具确定性模拟、冒烟子集、夜间全量套件、专家一致标注、行为而非形状。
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





// ---------- §57-1 黄金集生产来源 ----------
/// 黄金集生产来源判定（纯逻辑）。
pub fn goldensource_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "invented_cases" }
  else if rate < 0.95 { "source_partial" }
  else { "from_production_all" }
}
value_fn!(goldensource_value, "goldensource_policy",
  "SELECT agent, cases, from_production,verdict \
   FROM golden_production_sources ORDER BY created_at_ms DESC LIMIT 40",
  "黄金集生产来源", "黄金集生产来源未启用");
fn goldensource_manage(s: &Store, action: &str, agent: &str, cases: &str, from_production: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(cases, 0).max(0);
      let b = pi(from_production, 0).max(0);
      let verdict = goldensource_verdict(a, b);
      s.conn.execute(
        "INSERT INTO golden_production_sources VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("黄金集生产来源 {} → {}", agent,
          match verdict {
            "invented_cases" => "⛔ 编造用例",
            "source_partial" => "⚠️ 来源不全",
            "from_production_all" => "✅ 生产来源",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM golden_production_sources")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("from_production_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("黄金集生产来源扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_golden_production_source_get, agentos_golden_production_source_set, "goldensource_policy", goldensource_value);

#[tauri::command]
pub fn agentos_golden_production_source_manage(app: AppHandle, action: String,
  agent: String, cases: String, from_production: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = goldensource_manage(s, &action, &agent, &cases, &from_production)?;
    goldensource_value(s, Some(last))
  })
}


// ---------- §57-2 用例四类覆盖 ----------
/// 用例四类覆盖判定（纯逻辑）。
pub fn casekinds_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "kinds_missing" }
  else if rate < 0.98 { "kinds_partial" }
  else { "kinds_covered_all" }
}
value_fn!(casekinds_value, "casekinds_policy",
  "SELECT agent, cases, classified,verdict \
   FROM golden_case_kind_sets ORDER BY created_at_ms DESC LIMIT 40",
  "用例四类覆盖", "用例四类覆盖未启用");
fn casekinds_manage(s: &Store, action: &str, agent: &str, cases: &str, classified: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(cases, 0).max(0);
      let b = pi(classified, 0).max(0);
      let verdict = casekinds_verdict(a, b);
      s.conn.execute(
        "INSERT INTO golden_case_kind_sets VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("用例四类覆盖 {} → {}", agent,
          match verdict {
            "kinds_missing" => "⛔ 类别缺失",
            "kinds_partial" => "⚠️ 分类不全",
            "kinds_covered_all" => "✅ 四类覆盖",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM golden_case_kind_sets")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("kinds_covered_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("用例四类覆盖扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_golden_case_kinds_get, agentos_golden_case_kinds_set, "casekinds_policy", casekinds_value);

#[tauri::command]
pub fn agentos_golden_case_kinds_manage(app: AppHandle, action: String,
  agent: String, cases: String, classified: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = casekinds_manage(s, &action, &agent, &cases, &classified)?;
    casekinds_value(s, Some(last))
  })
}


// ---------- §57-3 事故用例入集 ----------
/// 事故用例入集判定（纯逻辑）。
pub fn incidentcase_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "incident_not_captured" }
  else if rate < 0.98 { "incident_partial" }
  else { "incident_captured_all" }
}
value_fn!(incidentcase_value, "incidentcase_policy",
  "SELECT agent, incidents, added,verdict \
   FROM incident_case_intakes ORDER BY created_at_ms DESC LIMIT 40",
  "事故用例入集", "事故用例入集未启用");
fn incidentcase_manage(s: &Store, action: &str, agent: &str, incidents: &str, added: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(incidents, 0).max(0);
      let b = pi(added, 0).max(0);
      let verdict = incidentcase_verdict(a, b);
      s.conn.execute(
        "INSERT INTO incident_case_intakes VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("事故用例入集 {} → {}", agent,
          match verdict {
            "incident_not_captured" => "⛔ 事故未入集",
            "incident_partial" => "⚠️ 入集不全",
            "incident_captured_all" => "✅ 事故已入集",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM incident_case_intakes")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("incident_captured_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("事故用例入集扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_incident_case_intake_get, agentos_incident_case_intake_set, "incidentcase_policy", incidentcase_value);

#[tauri::command]
pub fn agentos_incident_case_intake_manage(app: AppHandle, action: String,
  agent: String, incidents: String, added: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = incidentcase_manage(s, &action, &agent, &incidents, &added)?;
    incidentcase_value(s, Some(last))
  })
}


// ---------- §57-4 门禁阻断合并 ----------
/// 门禁阻断合并判定（纯逻辑）。
pub fn gateblock_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "merge_ungated" }
  else if rate < 0.98 { "gate_partial" }
  else { "gate_blocking_all" }
}
value_fn!(gateblock_value, "gateblock_policy",
  "SELECT agent, changes, gated,verdict \
   FROM regression_gate_blocks ORDER BY created_at_ms DESC LIMIT 40",
  "门禁阻断合并", "门禁阻断合并未启用");
fn gateblock_manage(s: &Store, action: &str, agent: &str, changes: &str, gated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(changes, 0).max(0);
      let b = pi(gated, 0).max(0);
      let verdict = gateblock_verdict(a, b);
      s.conn.execute(
        "INSERT INTO regression_gate_blocks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("门禁阻断合并 {} → {}", agent,
          match verdict {
            "merge_ungated" => "⛔ 合并无门禁",
            "gate_partial" => "⚠️ 门禁不全",
            "gate_blocking_all" => "✅ 门禁阻断",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM regression_gate_blocks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("gate_blocking_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("门禁阻断合并扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_regression_gate_block_get, agentos_regression_gate_block_set, "gateblock_policy", gateblock_value);

#[tauri::command]
pub fn agentos_regression_gate_block_manage(app: AppHandle, action: String,
  agent: String, changes: String, gated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = gateblock_manage(s, &action, &agent, &changes, &gated)?;
    gateblock_value(s, Some(last))
  })
}


// ---------- §57-5 方差阈值 ----------
/// 方差阈值判定（纯逻辑）。
pub fn variancethr_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "threshold_arbitrary" }
  else if rate < 0.95 { "variance_partial" }
  else { "variance_based_all" }
}
value_fn!(variancethr_value, "variancethr_policy",
  "SELECT agent, gates, variance_based,verdict \
   FROM variance_threshold_gates ORDER BY created_at_ms DESC LIMIT 40",
  "方差阈值", "方差阈值未启用");
fn variancethr_manage(s: &Store, action: &str, agent: &str, gates: &str, variance_based: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(gates, 0).max(0);
      let b = pi(variance_based, 0).max(0);
      let verdict = variancethr_verdict(a, b);
      s.conn.execute(
        "INSERT INTO variance_threshold_gates VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("方差阈值 {} → {}", agent,
          match verdict {
            "threshold_arbitrary" => "⛔ 阈值拍脑袋",
            "variance_partial" => "⚠️ 方差不全",
            "variance_based_all" => "✅ 方差定阈",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM variance_threshold_gates")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("variance_based_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("方差阈值扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_variance_threshold_gate_get, agentos_variance_threshold_gate_set, "variancethr_policy", variancethr_value);

#[tauri::command]
pub fn agentos_variance_threshold_gate_manage(app: AppHandle, action: String,
  agent: String, gates: String, variance_based: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = variancethr_manage(s, &action, &agent, &gates, &variance_based)?;
    variancethr_value(s, Some(last))
  })
}


// ---------- §57-6 工具确定性模拟 ----------
/// 工具确定性模拟判定（纯逻辑）。
pub fn toolmock_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "live_tools_in_ci" }
  else if rate < 0.95 { "mock_partial" }
  else { "tools_mocked_all" }
}
value_fn!(toolmock_value, "toolmock_policy",
  "SELECT agent, tools, mocked,verdict \
   FROM deterministic_tool_mocks ORDER BY created_at_ms DESC LIMIT 40",
  "工具确定性模拟", "工具确定性模拟未启用");
fn toolmock_manage(s: &Store, action: &str, agent: &str, tools: &str, mocked: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tools, 0).max(0);
      let b = pi(mocked, 0).max(0);
      let verdict = toolmock_verdict(a, b);
      s.conn.execute(
        "INSERT INTO deterministic_tool_mocks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("工具确定性模拟 {} → {}", agent,
          match verdict {
            "live_tools_in_ci" => "⛔ CI打真实工具",
            "mock_partial" => "⚠️ 模拟不全",
            "tools_mocked_all" => "✅ 工具已模拟",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM deterministic_tool_mocks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("tools_mocked_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("工具确定性模拟扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_deterministic_tool_mock_get, agentos_deterministic_tool_mock_set, "toolmock_policy", toolmock_value);

#[tauri::command]
pub fn agentos_deterministic_tool_mock_manage(app: AppHandle, action: String,
  agent: String, tools: String, mocked: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = toolmock_manage(s, &action, &agent, &tools, &mocked)?;
    toolmock_value(s, Some(last))
  })
}


// ---------- §57-7 冒烟子集 ----------
/// 冒烟子集判定（纯逻辑）。
pub fn smokesubset_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "no_smoke_subset" }
  else if rate < 0.98 { "smoke_partial" }
  else { "smoke_subset_all" }
}
value_fn!(smokesubset_value, "smokesubset_policy",
  "SELECT agent, changes, smoke_run,verdict \
   FROM pr_smoke_subsets ORDER BY created_at_ms DESC LIMIT 40",
  "冒烟子集", "冒烟子集未启用");
fn smokesubset_manage(s: &Store, action: &str, agent: &str, changes: &str, smoke_run: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(changes, 0).max(0);
      let b = pi(smoke_run, 0).max(0);
      let verdict = smokesubset_verdict(a, b);
      s.conn.execute(
        "INSERT INTO pr_smoke_subsets VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("冒烟子集 {} → {}", agent,
          match verdict {
            "no_smoke_subset" => "⛔ 无冒烟子集",
            "smoke_partial" => "⚠️ 冒烟不全",
            "smoke_subset_all" => "✅ 冒烟已跑",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM pr_smoke_subsets")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("smoke_subset_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("冒烟子集扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_pr_smoke_subset_get, agentos_pr_smoke_subset_set, "smokesubset_policy", smokesubset_value);

#[tauri::command]
pub fn agentos_pr_smoke_subset_manage(app: AppHandle, action: String,
  agent: String, changes: String, smoke_run: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = smokesubset_manage(s, &action, &agent, &changes, &smoke_run)?;
    smokesubset_value(s, Some(last))
  })
}


// ---------- §57-8 夜间全量套件 ----------
/// 夜间全量套件判定（纯逻辑）。
pub fn nightlyfull_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "full_suite_skipped" }
  else if rate < 0.98 { "nightly_partial" }
  else { "nightly_full_all" }
}
value_fn!(nightlyfull_value, "nightlyfull_policy",
  "SELECT agent, nights, full_run,verdict \
   FROM nightly_full_suites ORDER BY created_at_ms DESC LIMIT 40",
  "夜间全量套件", "夜间全量套件未启用");
fn nightlyfull_manage(s: &Store, action: &str, agent: &str, nights: &str, full_run: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(nights, 0).max(0);
      let b = pi(full_run, 0).max(0);
      let verdict = nightlyfull_verdict(a, b);
      s.conn.execute(
        "INSERT INTO nightly_full_suites VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("夜间全量套件 {} → {}", agent,
          match verdict {
            "full_suite_skipped" => "⛔ 全量未跑",
            "nightly_partial" => "⚠️ 全量不全",
            "nightly_full_all" => "✅ 夜间全量",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM nightly_full_suites")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("nightly_full_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("夜间全量套件扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_nightly_full_suite_get, agentos_nightly_full_suite_set, "nightlyfull_policy", nightlyfull_value);

#[tauri::command]
pub fn agentos_nightly_full_suite_manage(app: AppHandle, action: String,
  agent: String, nights: String, full_run: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = nightlyfull_manage(s, &action, &agent, &nights, &full_run)?;
    nightlyfull_value(s, Some(last))
  })
}


// ---------- §57-9 专家一致标注 ----------
/// 专家一致标注判定（纯逻辑）。
pub fn expertagree_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "label_ambiguous" }
  else if rate < 0.98 { "agreement_partial" }
  else { "expert_agreed_all" }
}
value_fn!(expertagree_value, "expertagree_policy",
  "SELECT agent, cases, expert_agreed,verdict \
   FROM expert_agreement_labels ORDER BY created_at_ms DESC LIMIT 40",
  "专家一致标注", "专家一致标注未启用");
fn expertagree_manage(s: &Store, action: &str, agent: &str, cases: &str, expert_agreed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(cases, 0).max(0);
      let b = pi(expert_agreed, 0).max(0);
      let verdict = expertagree_verdict(a, b);
      s.conn.execute(
        "INSERT INTO expert_agreement_labels VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("专家一致标注 {} → {}", agent,
          match verdict {
            "label_ambiguous" => "⛔ 标注含糊",
            "agreement_partial" => "⚠️ 一致不全",
            "expert_agreed_all" => "✅ 专家一致",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM expert_agreement_labels")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("expert_agreed_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("专家一致标注扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_expert_agreement_label_get, agentos_expert_agreement_label_set, "expertagree_policy", expertagree_value);

#[tauri::command]
pub fn agentos_expert_agreement_label_manage(app: AppHandle, action: String,
  agent: String, cases: String, expert_agreed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = expertagree_manage(s, &action, &agent, &cases, &expert_agreed)?;
    expertagree_value(s, Some(last))
  })
}


// ---------- §57-10 行为而非形状 ----------
/// 行为而非形状判定（纯逻辑）。
pub fn structshape_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "shape_only_green" }
  else if rate < 0.95 { "behavior_partial" }
  else { "behavior_checked_all" }
}
value_fn!(structshape_value, "structshape_policy",
  "SELECT agent, checks, behavior_checked,verdict \
   FROM behavior_vs_shape_checks ORDER BY created_at_ms DESC LIMIT 40",
  "行为而非形状", "行为而非形状未启用");
fn structshape_manage(s: &Store, action: &str, agent: &str, checks: &str, behavior_checked: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(checks, 0).max(0);
      let b = pi(behavior_checked, 0).max(0);
      let verdict = structshape_verdict(a, b);
      s.conn.execute(
        "INSERT INTO behavior_vs_shape_checks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("行为而非形状 {} → {}", agent,
          match verdict {
            "shape_only_green" => "⛔ 只验形状",
            "behavior_partial" => "⚠️ 行为校验不全",
            "behavior_checked_all" => "✅ 行为已验",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM behavior_vs_shape_checks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("behavior_checked_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("行为而非形状扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_behavior_vs_shape_check_get, agentos_behavior_vs_shape_check_set, "structshape_policy", structshape_value);

#[tauri::command]
pub fn agentos_behavior_vs_shape_check_manage(app: AppHandle, action: String,
  agent: String, checks: String, behavior_checked: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = structshape_manage(s, &action, &agent, &checks, &behavior_checked)?;
    structshape_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn goldensource_round55() {
    assert_eq!(goldensource_verdict(20, 12), "invented_cases");
    assert_eq!(goldensource_verdict(20, 20), "from_production_all");
    let s = Store::open_memory().unwrap();
    let r = goldensource_manage(&s, "audit", "x", "20", "12").unwrap();
    assert_eq!(r["verdict"], "invented_cases");
    let scan = goldensource_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn casekinds_round55() {
    assert_eq!(casekinds_verdict(20, 14), "kinds_missing");
    assert_eq!(casekinds_verdict(20, 20), "kinds_covered_all");
    let s = Store::open_memory().unwrap();
    let r = casekinds_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "kinds_missing");
    let scan = casekinds_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn incidentcase_round55() {
    assert_eq!(incidentcase_verdict(20, 14), "incident_not_captured");
    assert_eq!(incidentcase_verdict(20, 20), "incident_captured_all");
    let s = Store::open_memory().unwrap();
    let r = incidentcase_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "incident_not_captured");
    let scan = incidentcase_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn gateblock_round55() {
    assert_eq!(gateblock_verdict(20, 14), "merge_ungated");
    assert_eq!(gateblock_verdict(20, 20), "gate_blocking_all");
    let s = Store::open_memory().unwrap();
    let r = gateblock_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "merge_ungated");
    let scan = gateblock_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn variancethr_round55() {
    assert_eq!(variancethr_verdict(20, 12), "threshold_arbitrary");
    assert_eq!(variancethr_verdict(20, 20), "variance_based_all");
    let s = Store::open_memory().unwrap();
    let r = variancethr_manage(&s, "audit", "x", "20", "12").unwrap();
    assert_eq!(r["verdict"], "threshold_arbitrary");
    let scan = variancethr_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn toolmock_round55() {
    assert_eq!(toolmock_verdict(20, 12), "live_tools_in_ci");
    assert_eq!(toolmock_verdict(20, 20), "tools_mocked_all");
    let s = Store::open_memory().unwrap();
    let r = toolmock_manage(&s, "audit", "x", "20", "12").unwrap();
    assert_eq!(r["verdict"], "live_tools_in_ci");
    let scan = toolmock_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn smokesubset_round55() {
    assert_eq!(smokesubset_verdict(20, 14), "no_smoke_subset");
    assert_eq!(smokesubset_verdict(20, 20), "smoke_subset_all");
    let s = Store::open_memory().unwrap();
    let r = smokesubset_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "no_smoke_subset");
    let scan = smokesubset_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn nightlyfull_round55() {
    assert_eq!(nightlyfull_verdict(20, 14), "full_suite_skipped");
    assert_eq!(nightlyfull_verdict(20, 20), "nightly_full_all");
    let s = Store::open_memory().unwrap();
    let r = nightlyfull_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "full_suite_skipped");
    let scan = nightlyfull_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn expertagree_round55() {
    assert_eq!(expertagree_verdict(20, 14), "label_ambiguous");
    assert_eq!(expertagree_verdict(20, 20), "expert_agreed_all");
    let s = Store::open_memory().unwrap();
    let r = expertagree_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "label_ambiguous");
    let scan = expertagree_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn structshape_round55() {
    assert_eq!(structshape_verdict(20, 12), "shape_only_green");
    assert_eq!(structshape_verdict(20, 20), "behavior_checked_all");
    let s = Store::open_memory().unwrap();
    let r = structshape_manage(&s, "audit", "x", "20", "12").unwrap();
    assert_eq!(r["verdict"], "shape_only_green");
    let scan = structshape_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
