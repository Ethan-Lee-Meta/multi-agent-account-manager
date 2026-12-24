//! 第三十七轮（2026-12-24，§39 十项）：PR洪水、Diff上限、修复声称、意面债、幻觉依赖、测试剧场、Schema漂移、静默失败、枚举扩张、MCP拓宽。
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

// ---------- §39-1 PR洪水审查瓶颈 ----------
/// PR洪水审查瓶颈判定（纯逻辑）。
pub fn prflood_verdict(gen_min: f64, review_min: f64) -> &'static str {
  let ratio = if gen_min > 0.0 { review_min / gen_min } else { 0.0 };
  if ratio >= 6.0 { "review_bottleneck" }
  else if ratio >= 3.0 { "review_strained" }
  else { "review_sustainable" }
}
value_fn!(prflood_value, "prflood_policy",
  "SELECT repo, gen_min AS genMin, review_min AS reviewMin,verdict \
   FROM pr_floods ORDER BY created_at_ms DESC LIMIT 40",
  "PR洪水审查瓶颈", "PR洪水审查瓶颈未启用");
fn prflood_manage(s: &Store, action: &str, repo: &str, gen_min: &str, review_min: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "assess" => {
      if repo.trim().is_empty() {
        return Err("仓库不能为空".into());
      }
            let gen_min = pf(gen_min, 0.0);
      let review_min = pf(review_min, 0.0);
      let verdict = prflood_verdict(gen_min, review_min);
      s.conn.execute(
        "INSERT INTO pr_floods VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), repo, gen_min, review_min, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("PR洪水审查瓶颈 {} → {}", repo,
          match verdict {
            "review_bottleneck" => "⛔ 审查瓶颈：限PR大小+按审查容量排产",
            "review_strained" => "⚠️ 审查吃紧",
            "review_sustainable" => "✅ 审查可持续",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM pr_floods")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("review_sustainable")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("PR洪水审查瓶颈扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 assess 或 scan".into()),
  }
}

policy_cmds!(agentos_pr_flood_get, agentos_pr_flood_set, "prflood_policy", prflood_value);

#[tauri::command]
pub fn agentos_pr_flood_manage(app: AppHandle, action: String,
  repo: String, gen_min: String, review_min: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = prflood_manage(s, &action,
      &repo, &gen_min, &review_min)?;
    prflood_value(s, Some(last))
  })
}

// ---------- §39-2 Diff大小上限 ----------
/// Diff大小上限判定（纯逻辑）。
pub fn diff_verdict(lines: i64, files: i64) -> &'static str {
  if lines > 400 || files > 20 { "diff_unreviewable" }
  else if lines > 200 { "diff_large" }
  else { "diff_reviewable" }
}
value_fn!(diffsize_value, "diffsize_policy",
  "SELECT pr, lines, files,verdict \
   FROM diff_sizes ORDER BY created_at_ms DESC LIMIT 40",
  "Diff大小上限", "Diff大小上限未启用");
fn diffsize_manage(s: &Store, action: &str, pr: &str, lines: &str, files: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "assess" => {
      if pr.trim().is_empty() {
        return Err("PR不能为空".into());
      }
            let lines = pi(lines, 0).max(0);
      let files = pi(files, 0).max(0);
      let verdict = diff_verdict(lines, files);
      s.conn.execute(
        "INSERT INTO diff_sizes VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), pr, lines, files, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("Diff大小上限 {} → {}", pr,
          match verdict {
            "diff_unreviewable" => "⛔ 不可审查：拆分PR并限任务范围",
            "diff_large" => "⚠️ 偏大",
            "diff_reviewable" => "✅ 可审查",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM diff_sizes")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("diff_reviewable")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("Diff大小上限扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 assess 或 scan".into()),
  }
}

policy_cmds!(agentos_diff_size_get, agentos_diff_size_set, "diffsize_policy", diffsize_value);

#[tauri::command]
pub fn agentos_diff_size_manage(app: AppHandle, action: String,
  pr: String, lines: String, files: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = diffsize_manage(s, &action,
      &pr, &lines, &files)?;
    diffsize_value(s, Some(last))
  })
}

// ---------- §39-3 修复声称验证 ----------
/// 修复声称验证判定（纯逻辑）。
pub fn fixclaim_verdict(claims: i64, supported: i64) -> &'static str {
  let rate = if claims > 0 { supported as f64 / claims as f64 } else { 0.0 };
  if rate < 0.5 { "verification_gap" }
  else if rate < 0.8 { "claims_weak" }
  else { "claims_verified" }
}
value_fn!(fixclaim_value, "fixclaim_policy",
  "SELECT batch, claims, supported,verdict \
   FROM fix_claims ORDER BY created_at_ms DESC LIMIT 40",
  "修复声称验证", "修复声称验证未启用");
fn fixclaim_manage(s: &Store, action: &str, batch: &str, claims: &str, supported: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if batch.trim().is_empty() {
        return Err("批次不能为空".into());
      }
            let claims = pi(claims, 0).max(0);
      let supported = pi(supported, 0).max(0);
      let verdict = fixclaim_verdict(claims, supported);
      s.conn.execute(
        "INSERT INTO fix_claims VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), batch, claims, supported, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("修复声称验证 {} → {}", batch,
          match verdict {
            "verification_gap" => "⛔ 验证缺口：警告适用吗/改了吗/解决了吗/回归了吗",
            "claims_weak" => "⚠️ 声称偏弱",
            "claims_verified" => "✅ 声称可信",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM fix_claims")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("claims_verified")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("修复声称验证扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_fix_claim_get, agentos_fix_claim_set, "fixclaim_policy", fixclaim_value);

#[tauri::command]
pub fn agentos_fix_claim_manage(app: AppHandle, action: String,
  batch: String, claims: String, supported: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = fixclaim_manage(s, &action,
      &batch, &claims, &supported)?;
    fixclaim_value(s, Some(last))
  })
}

// ---------- §39-4 意面代码债 ----------
/// 意面代码债判定（纯逻辑）。
pub fn spaghetti_verdict(future_pass: f64, token_mult: f64) -> &'static str {
  if future_pass < 0.75 || token_mult >= 1.5 { "spaghetti_debt_high" }
  else if future_pass < 0.9 { "debt_growing" }
  else { "debt_low" }
}
value_fn!(spaghetti_value, "spaghetti_policy",
  "SELECT repo, future_pass AS futurePass, token_mult AS tokenMult,verdict \
   FROM spaghetti_debts ORDER BY created_at_ms DESC LIMIT 40",
  "意面代码债", "意面代码债未启用");
fn spaghetti_manage(s: &Store, action: &str, repo: &str, future_pass: &str, token_mult: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "assess" => {
      if repo.trim().is_empty() {
        return Err("仓库不能为空".into());
      }
            let future_pass = pf(future_pass, 0.0);
      let token_mult = pf(token_mult, 0.0);
      let verdict = spaghetti_verdict(future_pass, token_mult);
      s.conn.execute(
        "INSERT INTO spaghetti_debts VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), repo, future_pass, token_mult, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("意面代码债 {} → {}", repo,
          match verdict {
            "spaghetti_debt_high" => "⛔ 债务高：契约测试+架构约束再扩产",
            "debt_growing" => "⚠️ 债务增长",
            "debt_low" => "✅ 债务低",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM spaghetti_debts")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("debt_low")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("意面代码债扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 assess 或 scan".into()),
  }
}

policy_cmds!(agentos_spaghetti_debt_get, agentos_spaghetti_debt_set, "spaghetti_policy", spaghetti_value);

#[tauri::command]
pub fn agentos_spaghetti_debt_manage(app: AppHandle, action: String,
  repo: String, future_pass: String, token_mult: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = spaghetti_manage(s, &action,
      &repo, &future_pass, &token_mult)?;
    spaghetti_value(s, Some(last))
  })
}

// ---------- §39-5 幻觉依赖检测 ----------
/// 幻觉依赖检测判定（纯逻辑）。
pub fn halludep_verdict(new_deps: i64, allowlisted: i64) -> &'static str {
  if new_deps > allowlisted { "unvetted_deps" }
  else { "deps_clean" }
}
value_fn!(halludep_value, "halludep_policy",
  "SELECT repo, new_deps AS newDeps, allowlisted,verdict \
   FROM hallucinated_deps ORDER BY created_at_ms DESC LIMIT 40",
  "幻觉依赖检测", "幻觉依赖检测未启用");
fn halludep_manage(s: &Store, action: &str, repo: &str, new_deps: &str, allowlisted: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if repo.trim().is_empty() {
        return Err("仓库不能为空".into());
      }
            let new_deps = pi(new_deps, 0).max(0);
      let allowlisted = pi(allowlisted, 0).max(0);
      let verdict = halludep_verdict(new_deps, allowlisted);
      s.conn.execute(
        "INSERT INTO hallucinated_deps VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), repo, new_deps, allowlisted, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("幻觉依赖检测 {} → {}", repo,
          match verdict {
            "unvetted_deps" => "⛔ 有未审查依赖：核存在性与维护者再装",
            "deps_clean" => "✅ 依赖干净",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM hallucinated_deps")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("deps_clean")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("幻觉依赖检测扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_hallucinated_dep_get, agentos_hallucinated_dep_set, "halludep_policy", halludep_value);

#[tauri::command]
pub fn agentos_hallucinated_dep_manage(app: AppHandle, action: String,
  repo: String, new_deps: String, allowlisted: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = halludep_manage(s, &action,
      &repo, &new_deps, &allowlisted)?;
    halludep_value(s, Some(last))
  })
}

// ---------- §39-6 测试剧场检测 ----------
/// 测试剧场检测判定（纯逻辑）。
pub fn theater_verdict(coverage_delta: f64, defect_catch_delta: f64) -> &'static str {
  if coverage_delta >= 5.0 && defect_catch_delta <= 0.0 { "test_theater" }
  else if defect_catch_delta <= 0.0 { "tests_stagnant" }
  else { "tests_meaningful" }
}
value_fn!(testtheater_value, "testtheater_policy",
  "SELECT repo, coverage_delta AS coverageDelta, defect_catch_delta AS defectCatchDelta,verdict \
   FROM test_theaters ORDER BY created_at_ms DESC LIMIT 40",
  "测试剧场检测", "测试剧场检测未启用");
fn testtheater_manage(s: &Store, action: &str, repo: &str, coverage_delta: &str, defect_catch_delta: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if repo.trim().is_empty() {
        return Err("仓库不能为空".into());
      }
            let coverage_delta = pf(coverage_delta, 0.0);
      let defect_catch_delta = pf(defect_catch_delta, 0.0);
      let verdict = theater_verdict(coverage_delta, defect_catch_delta);
      s.conn.execute(
        "INSERT INTO test_theaters VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), repo, coverage_delta, defect_catch_delta, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("测试剧场检测 {} → {}", repo,
          match verdict {
            "test_theater" => "⛔ 测试剧场：独立验收测试+保护测试路径",
            "tests_stagnant" => "⚠️ 检出停滞",
            "tests_meaningful" => "✅ 测试有意义",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM test_theaters")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("tests_meaningful")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("测试剧场检测扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_test_theater_get, agentos_test_theater_set, "testtheater_policy", testtheater_value);

#[tauri::command]
pub fn agentos_test_theater_manage(app: AppHandle, action: String,
  repo: String, coverage_delta: String, defect_catch_delta: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = testtheater_manage(s, &action,
      &repo, &coverage_delta, &defect_catch_delta)?;
    testtheater_value(s, Some(last))
  })
}

// ---------- §39-7 工具Schema漂移 ----------
/// 工具Schema漂移判定（纯逻辑）。
pub fn drift_verdict(breaking_changes: i64, pinned: bool) -> &'static str {
  if breaking_changes > 0 && !pinned { "drift_breaking_runs" }
  else if breaking_changes > 0 { "drift_managed" }
  else { "schema_pinned" }
}
value_fn!(schemadrift_value, "schemadrift_policy",
  "SELECT tool, breaking_changes AS breakingChanges, pinned,verdict \
   FROM schema_drifts ORDER BY created_at_ms DESC LIMIT 40",
  "工具Schema漂移", "工具Schema漂移未启用");
fn schemadrift_manage(s: &Store, action: &str, tool: &str, breaking_changes: &str, pinned: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if tool.trim().is_empty() {
        return Err("工具不能为空".into());
      }
            let breaking_changes = pi(breaking_changes, 0).max(0);
      let pinned = pb(pinned);
      let verdict = drift_verdict(breaking_changes, pinned);
      s.conn.execute(
        "INSERT INTO schema_drifts VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), tool, breaking_changes, pinned as i64, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("工具Schema漂移 {} → {}", tool,
          match verdict {
            "drift_breaking_runs" => "⛔ 漂移在打断运行：版本后缀+钉住bundle",
            "drift_managed" => "⚠️ 有变更但已钉版",
            "schema_pinned" => "✅ Schema稳定",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM schema_drifts")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("schema_pinned")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("工具Schema漂移扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_schema_drift_get, agentos_schema_drift_set, "schemadrift_policy", schemadrift_value);

#[tauri::command]
pub fn agentos_schema_drift_manage(app: AppHandle, action: String,
  tool: String, breaking_changes: String, pinned: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = schemadrift_manage(s, &action,
      &tool, &breaking_changes, &pinned)?;
    schemadrift_value(s, Some(last))
  })
}

// ---------- §39-8 工具静默失败 ----------
/// 工具静默失败判定（纯逻辑）。
pub fn silent_verdict(error_rate: f64, surfaced_share: f64) -> &'static str {
  if error_rate >= 0.05 && surfaced_share < 0.5 { "silent_failure" }
  else if surfaced_share < 0.8 { "partially_silent" }
  else { "failures_surfaced" }
}
value_fn!(silenttool_value, "silenttool_policy",
  "SELECT tool, error_rate AS errorRate, surfaced_share AS surfacedShare,verdict \
   FROM silent_tools ORDER BY created_at_ms DESC LIMIT 40",
  "工具静默失败", "工具静默失败未启用");
fn silenttool_manage(s: &Store, action: &str, tool: &str, error_rate: &str, surfaced_share: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if tool.trim().is_empty() {
        return Err("工具不能为空".into());
      }
            let error_rate = pf(error_rate, 0.0);
      let surfaced_share = pf(surfaced_share, 0.0);
      let verdict = silent_verdict(error_rate, surfaced_share);
      s.conn.execute(
        "INSERT INTO silent_tools VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), tool, error_rate, surfaced_share, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("工具静默失败 {} → {}", tool,
          match verdict {
            "silent_failure" => "⛔ 静默失败：错误结构化显形+告警",
            "partially_silent" => "⚠️ 部分静默",
            "failures_surfaced" => "✅ 失败显形",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM silent_tools")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("failures_surfaced")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("工具静默失败扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_silent_tool_get, agentos_silent_tool_set, "silenttool_policy", silenttool_value);

#[tauri::command]
pub fn agentos_silent_tool_manage(app: AppHandle, action: String,
  tool: String, error_rate: String, surfaced_share: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = silenttool_manage(s, &action,
      &tool, &error_rate, &surfaced_share)?;
    silenttool_value(s, Some(last))
  })
}

// ---------- §39-9 枚举扩张漂移 ----------
/// 枚举扩张漂移判定（纯逻辑）。
pub fn enum_verdict(known_states: i64, new_states: i64) -> &'static str {
  if new_states > 0 && known_states <= 3 { "enum_improvisation" }
  else if new_states > 0 { "enum_growing" }
  else { "enum_stable" }
}
value_fn!(enumexp_value, "enumexp_policy",
  "SELECT field, known_states AS knownStates, new_states AS newStates,verdict \
   FROM enum_expansions ORDER BY created_at_ms DESC LIMIT 40",
  "枚举扩张漂移", "枚举扩张漂移未启用");
fn enumexp_manage(s: &Store, action: &str, field: &str, known_states: &str, new_states: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if field.trim().is_empty() {
        return Err("字段不能为空".into());
      }
            let known_states = pi(known_states, 0).max(0);
      let new_states = pi(new_states, 0).max(0);
      let verdict = enum_verdict(known_states, new_states);
      s.conn.execute(
        "INSERT INTO enum_expansions VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), field, known_states, new_states, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("枚举扩张漂移 {} → {}", field,
          match verdict {
            "enum_improvisation" => "⛔ 模型在即兴处理新状态：更新提示与兜底",
            "enum_growing" => "⚠️ 枚举增长",
            "enum_stable" => "✅ 枚举稳定",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM enum_expansions")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("enum_stable")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("枚举扩张漂移扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_enum_expansion_get, agentos_enum_expansion_set, "enumexp_policy", enumexp_value);

#[tauri::command]
pub fn agentos_enum_expansion_manage(app: AppHandle, action: String,
  field: String, known_states: String, new_states: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = enumexp_manage(s, &action,
      &field, &known_states, &new_states)?;
    enumexp_value(s, Some(last))
  })
}

// ---------- §39-10 MCP批准拓宽 ----------
/// MCP批准拓宽判定（纯逻辑）。
pub fn widen_verdict(tool_changes: i64, widened: i64) -> &'static str {
  let rate = if tool_changes > 0 { widened as f64 / tool_changes as f64 } else { 0.0 };
  if rate >= 0.25 { "approval_widening" }
  else if widened > 0 { "some_widening" }
  else { "approvals_sound" }
}
value_fn!(mcpwiden_value, "mcpwiden_policy",
  "SELECT server, tool_changes AS toolChanges, widened,verdict \
   FROM mcp_widenings ORDER BY created_at_ms DESC LIMIT 40",
  "MCP批准拓宽", "MCP批准拓宽未启用");
fn mcpwiden_manage(s: &Store, action: &str, server: &str, tool_changes: &str, widened: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if server.trim().is_empty() {
        return Err("MCP服务不能为空".into());
      }
            let tool_changes = pi(tool_changes, 0).max(0);
      let widened = pi(widened, 0).max(0);
      let verdict = widen_verdict(tool_changes, widened);
      s.conn.execute(
        "INSERT INTO mcp_widenings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), server, tool_changes, widened, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("MCP批准拓宽 {} → {}", server,
          match verdict {
            "approval_widening" => "⛔ 批准被拓宽：变更后重新批准",
            "some_widening" => "⚠️ 有拓宽",
            "approvals_sound" => "✅ 批准健全",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mcp_widenings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("approvals_sound")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("MCP批准拓宽扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mcp_widening_get, agentos_mcp_widening_set, "mcpwiden_policy", mcpwiden_value);

#[tauri::command]
pub fn agentos_mcp_widening_manage(app: AppHandle, action: String,
  server: String, tool_changes: String, widened: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mcpwiden_manage(s, &action,
      &server, &tool_changes, &widened)?;
    mcpwiden_value(s, Some(last))
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn prflood_round37() {
    assert_eq!(prflood_verdict(10.0, 90.0), "review_bottleneck");
    assert_eq!(prflood_verdict(30.0, 60.0), "review_sustainable");
    let s = Store::open_memory().unwrap();
    let r = prflood_manage(&s, "assess", "repo", "10", "90").unwrap();
    assert_eq!(r["verdict"], "review_bottleneck");
    let scan = prflood_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn diffsize_round37() {
    assert_eq!(diff_verdict(600, 30), "diff_unreviewable");
    assert_eq!(diff_verdict(100, 3), "diff_reviewable");
    let s = Store::open_memory().unwrap();
    let r = diffsize_manage(&s, "assess", "PR-1", "600", "30").unwrap();
    assert_eq!(r["verdict"], "diff_unreviewable");
    let scan = diffsize_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn fixclaim_round37() {
    assert_eq!(fixclaim_verdict(55, 15), "verification_gap");
    assert_eq!(fixclaim_verdict(10, 9), "claims_verified");
    let s = Store::open_memory().unwrap();
    let r = fixclaim_manage(&s, "audit", "安全批次", "55", "15").unwrap();
    assert_eq!(r["verdict"], "verification_gap");
    let scan = fixclaim_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn spaghetti_round37() {
    assert_eq!(spaghetti_verdict(0.6, 1.8), "spaghetti_debt_high");
    assert_eq!(spaghetti_verdict(0.93, 1.0), "debt_low");
    let s = Store::open_memory().unwrap();
    let r = spaghetti_manage(&s, "assess", "repo", "0.6", "1.8").unwrap();
    assert_eq!(r["verdict"], "spaghetti_debt_high");
    let scan = spaghetti_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn halludep_round37() {
    assert_eq!(halludep_verdict(5, 3), "unvetted_deps");
    assert_eq!(halludep_verdict(3, 3), "deps_clean");
    let s = Store::open_memory().unwrap();
    let r = halludep_manage(&s, "audit", "repo", "5", "3").unwrap();
    assert_eq!(r["verdict"], "unvetted_deps");
    let scan = halludep_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn testtheater_round37() {
    assert_eq!(theater_verdict(10.0, 0.0), "test_theater");
    assert_eq!(theater_verdict(5.0, 3.0), "tests_meaningful");
    let s = Store::open_memory().unwrap();
    let r = testtheater_manage(&s, "audit", "repo", "10", "0").unwrap();
    assert_eq!(r["verdict"], "test_theater");
    let scan = testtheater_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn schemadrift_round37() {
    assert_eq!(drift_verdict(2, false), "drift_breaking_runs");
    assert_eq!(drift_verdict(0, true), "schema_pinned");
    let s = Store::open_memory().unwrap();
    let r = schemadrift_manage(&s, "audit", "create_ticket", "2", "no").unwrap();
    assert_eq!(r["verdict"], "drift_breaking_runs");
    let scan = schemadrift_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn silenttool_round37() {
    assert_eq!(silent_verdict(0.1, 0.2), "silent_failure");
    assert_eq!(silent_verdict(0.01, 0.95), "failures_surfaced");
    let s = Store::open_memory().unwrap();
    let r = silenttool_manage(&s, "audit", "search", "0.1", "0.2").unwrap();
    assert_eq!(r["verdict"], "silent_failure");
    let scan = silenttool_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn enumexp_round37() {
    assert_eq!(enum_verdict(3, 1), "enum_improvisation");
    assert_eq!(enum_verdict(3, 0), "enum_stable");
    let s = Store::open_memory().unwrap();
    let r = enumexp_manage(&s, "audit", "status", "3", "1").unwrap();
    assert_eq!(r["verdict"], "enum_improvisation");
    let scan = enumexp_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn mcpwiden_round37() {
    assert_eq!(widen_verdict(20, 6), "approval_widening");
    assert_eq!(widen_verdict(20, 0), "approvals_sound");
    let s = Store::open_memory().unwrap();
    let r = mcpwiden_manage(&s, "audit", "tools", "20", "6").unwrap();
    assert_eq!(r["verdict"], "approval_widening");
    let scan = mcpwiden_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
