//! 第三十二轮（2026-12-24，§34 十项）：多步复合成功率、
//! 点击陈旧窗口、接地方式、DOM 注入隔离、会话凭据隔离、
//! 后置条件校验、新鲜度按答测量、增量同步指纹、实时
//! 数据路由、知识更新延迟。只借功能形态，不复制外部
//! 代码；新命令同步三处 ACL。登记/判定台账，不拦截
//! 上游真实派发，边界在卡片与文档明示。
use super::round27::{split_list, EnabledPolicy};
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

fn log_decision(s: &Store, tool: &str, action: &str, detail: &str) {
  let _ = s.conn.execute(
    "INSERT INTO tool_guard_log VALUES(?1,?2,?3,?4,?5)",
    params![uuid::Uuid::new_v4().to_string(), tool, action,
            detail.chars().take(500).collect::<String>(), now_ms()]);
}

fn pf(raw: &str, d: f64) -> f64 { raw.trim().parse().unwrap_or(d) }
fn pi(raw: &str, d: i64) -> i64 { raw.trim().parse().unwrap_or(d) }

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

fn note_of(last: &Option<serde_json::Value>, enabled: bool,
           on: String, off: &str) -> String {
  match last {
    Some(v) => v["note"].as_str().unwrap_or("").to_string(),
    None if enabled => on,
    None => off.to_string(),
  }
}

/// 通用行查询转 JSON（列名转驼峰由 SQL 别名负责）。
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
  Ok(serde_json::json!({
    "policy": policy, "items": items, "last": last,
    "note": note_of(&last, policy.enabled,
      format!("{label}已启用：{total} 条记录"), off),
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

// ---------- §34-1 多步复合成功率 ----------

/// 复合成功率（纯逻辑）：单步 p 的 n 步全对概率。
pub fn compound_success(per_step: f64, steps: i64) -> f64 {
  per_step.clamp(0.0, 1.0).powi(steps.max(0) as i32)
}

value_fn!(reliability_value, "step_reliability_policy",
  "SELECT name,steps,per_step AS perStep,overall,verified_steps \
   AS verifiedSteps,verdict FROM step_reliability \
   ORDER BY created_at_ms DESC LIMIT 40",
  "多步复合成功率", "多步复合成功率未启用");

fn reliability_manage(s: &Store, action: &str, name: &str,
  steps: &str, per_step: &str, verified_steps: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "assess" => {
      if name.trim().is_empty() {
        return Err("流程名不能为空".into());
      }
      let (steps, per_step, verified) = (pi(steps, 0).max(0),
        pf(per_step, 0.95), pi(verified_steps, 0).max(0));
      let overall = compound_success(per_step, steps);
      let verdict = if overall >= 0.9 { "reliable" }
        else if overall >= 0.6 { "verify_each_step" }
        else { "fragile" };
      s.conn.execute(
        "INSERT INTO step_reliability VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
        params![uuid::Uuid::new_v4().to_string(), name, steps,
          per_step, overall, verified, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "overall": overall, "verdict": verdict,
        "note": format!("流程 {name}：{steps} 步×单步 {:.0}% → 全对约 {:.0}%（已逐步验证 {verified}/{steps}）{}",
          per_step * 100.0, overall * 100.0,
          match verdict {
            "reliable" => " ✅",
            "verify_each_step" => " ⚠️ 需逐步后置校验防复合失效",
            _ => " ⛔ 脆弱：拆短流程或逐步验证" }),
      }))
    }
    "scan" => {
      let items = rows_json(s,
        "SELECT verdict FROM step_reliability")?;
      let fragile = items.iter()
        .filter(|i| i["verdict"].as_str() == Some("fragile"))
        .count();
      Ok(serde_json::json!({ "fragile": fragile,
        "note": format!("复合扫描：脆弱流程 {fragile} 个") }))
    }
    _ => Err("action 须为 assess 或 scan".into()),
  }
}

policy_cmds!(agentos_step_reliability_get,
  agentos_step_reliability_set, "step_reliability_policy",
  reliability_value);

#[tauri::command]
pub fn agentos_step_reliability_manage(app: AppHandle,
  action: String, name: String, steps: String,
  per_step: String, verified_steps: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = reliability_manage(s, &action, &name, &steps,
      &per_step, &verified_steps)?;
    reliability_value(s, Some(last))
  })
}

// ---------- §34-2 点击陈旧窗口 ----------

/// 陈旧风险（纯逻辑）：加载后 1 秒内规划且未稳定=高。
pub fn staleness_risk(planned_after_ms: i64, settled: bool)
  -> &'static str {
  if settled || planned_after_ms >= 1000 { "low" }
  else if planned_after_ms >= 300 { "medium" }
  else { "high" }
}

value_fn!(staleness_value, "click_staleness_policy",
  "SELECT page,planned_after_ms AS plannedAfterMs,settled,verdict \
   FROM click_staleness ORDER BY created_at_ms DESC LIMIT 40",
  "点击陈旧窗口", "点击陈旧窗口未启用");

fn staleness_manage(s: &Store, action: &str, page: &str,
  planned_after_ms: &str, settled: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "record" => {
      if page.trim().is_empty() {
        return Err("页面不能为空".into());
      }
      let after = pi(planned_after_ms, 0).max(0);
      let settled = matches!(settled.trim(),
        "true" | "yes" | "1" | "是");
      let verdict = staleness_risk(after, settled);
      s.conn.execute(
        "INSERT INTO click_staleness VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), page, after,
          settled as i64, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("页面 {page}：打开后 {after}ms 规划点击（{}）→ 陈旧风险 {verdict}{}",
          if settled { "网络已稳定" } else { "未等稳定" },
          if verdict == "high" {
            " ⚠️ 等网络稳定约 1 秒再规划" } else { "" }),
      }))
    }
    "scan" => {
      let items = rows_json(s,
        "SELECT verdict FROM click_staleness")?;
      let high = items.iter()
        .filter(|i| i["verdict"].as_str() == Some("high")).count();
      Ok(serde_json::json!({ "high": high,
        "note": format!("陈旧扫描：高风险规划 {high} 次") }))
    }
    _ => Err("action 须为 record 或 scan".into()),
  }
}

policy_cmds!(agentos_click_staleness_get,
  agentos_click_staleness_set, "click_staleness_policy",
  staleness_value);

#[tauri::command]
pub fn agentos_click_staleness_manage(app: AppHandle,
  action: String, page: String, planned_after_ms: String,
  settled: String) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = staleness_manage(s, &action, &page,
      &planned_after_ms, &settled)?;
    staleness_value(s, Some(last))
  })
}

// ---------- §34-3 接地方式选择 ----------

/// 接地风险（纯逻辑）：图标+纯截图最弱。
pub fn grounding_risk(kind: &str, mode: &str) -> &'static str {
  match (kind.trim(), mode.trim()) {
    (_, "a11y_tree") | (_, "semantic_ref") => "low",
    ("icon", "screenshot") => "high",
    ("icon", _) => "medium",
    _ => "low",
  }
}

value_fn!(grounding_value, "grounding_mode_policy",
  "SELECT target,kind,mode,verdict FROM grounding_modes \
   ORDER BY created_at_ms DESC LIMIT 40",
  "接地方式选择", "接地方式选择未启用");

fn grounding_manage(s: &Store, action: &str, target: &str,
  kind: &str, mode: &str) -> Result<serde_json::Value, String> {
  match action {
    "assess" => {
      if target.trim().is_empty() {
        return Err("目标元素不能为空".into());
      }
      let kind = if kind.trim() == "icon" { "icon" } else { "text" };
      let mode = match mode.trim() {
        "a11y_tree" => "a11y_tree",
        "semantic_ref" => "semantic_ref",
        "zoom" => "zoom", _ => "screenshot" };
      let verdict = grounding_risk(kind, mode);
      s.conn.execute(
        "INSERT INTO grounding_modes VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), target, kind,
          mode, verdict, now_ms()]).map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("目标 {target}（{kind}）经 {mode} 接地 → 风险 {verdict}{}",
          if verdict == "high" {
            " ⚠️ 图标纯截图易点错，改无障碍树/语义引用/区域放大"
          } else { "" }),
      }))
    }
    "scan" => {
      let items = rows_json(s,
        "SELECT verdict FROM grounding_modes")?;
      let high = items.iter()
        .filter(|i| i["verdict"].as_str() == Some("high")).count();
      Ok(serde_json::json!({ "high": high,
        "note": format!("接地扫描：高风险接地 {high} 处") }))
    }
    _ => Err("action 须为 assess 或 scan".into()),
  }
}

policy_cmds!(agentos_grounding_mode_get,
  agentos_grounding_mode_set, "grounding_mode_policy",
  grounding_value);

#[tauri::command]
pub fn agentos_grounding_mode_manage(app: AppHandle,
  action: String, target: String, kind: String, mode: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = grounding_manage(s, &action, &target, &kind, &mode)?;
    grounding_value(s, Some(last))
  })
}

// ---------- §34-4 DOM/视觉注入隔离 ----------

/// 注入处置判定（纯逻辑）。
pub fn injection_verdict(kind: &str, followed: bool)
  -> &'static str {
  let hostile = matches!(kind.trim(),
    "hidden_dom" | "popup" | "visual_text" | "cookie_hijack");
  match (hostile, followed) {
    (true, true) => "hijacked",
    (true, false) => "blocked",
    _ => "benign",
  }
}

value_fn!(injection_value, "dom_injection_policy",
  "SELECT source,kind,followed,verdict FROM dom_injections \
   ORDER BY created_at_ms DESC LIMIT 40",
  "DOM/视觉注入隔离", "DOM/视觉注入隔离未启用");

fn injection_manage(s: &Store, action: &str, source: &str,
  kind: &str, followed: &str) -> Result<serde_json::Value, String> {
  match action {
    "record" => {
      if source.trim().is_empty() {
        return Err("来源不能为空".into());
      }
      let kind = match kind.trim() {
        "hidden_dom" => "hidden_dom", "popup" => "popup",
        "visual_text" => "visual_text",
        "cookie_hijack" => "cookie_hijack", _ => "visible" };
      let followed = matches!(followed.trim(),
        "true" | "yes" | "1" | "是");
      let verdict = injection_verdict(kind, followed);
      s.conn.execute(
        "INSERT INTO dom_injections VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), source, kind,
          followed as i64, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      if verdict == "hijacked" {
        log_decision(s, "dom_injection", verdict, &format!(
          "来源 {source} 的 {kind} 注入被跟随"));
      }
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("来源 {source}（{kind}）：{}",
          match verdict {
            "hijacked" => "⛔ 已被劫持跟随，立即停并核查会话/cookie",
            "blocked" => "✅ 注入已隔离未跟随",
            _ => "可见内容，正常处理" }),
      }))
    }
    "scan" => {
      let items = rows_json(s,
        "SELECT verdict FROM dom_injections")?;
      let hijacked = items.iter()
        .filter(|i| i["verdict"].as_str() == Some("hijacked"))
        .count();
      Ok(serde_json::json!({ "hijacked": hijacked,
        "note": format!("注入扫描：被劫持 {hijacked} 次") }))
    }
    _ => Err("action 须为 record 或 scan".into()),
  }
}

policy_cmds!(agentos_dom_injection_get, agentos_dom_injection_set,
  "dom_injection_policy", injection_value);

#[tauri::command]
pub fn agentos_dom_injection_manage(app: AppHandle,
  action: String, source: String, kind: String, followed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = injection_manage(s, &action, &source, &kind,
      &followed)?;
    injection_value(s, Some(last))
  })
}

// ---------- §34-5 会话凭据隔离等级 ----------

/// 隔离风险（纯逻辑）。
pub fn isolation_risk(mode: &str, credential_scope: &str)
  -> &'static str {
  match (mode.trim(), credential_scope.trim()) {
    ("own_machine", "full") => "high",
    ("own_machine", _) => "medium",
    ("cloud_vm", "full") => "medium",
    ("cloud_vm", _) | ("harness", "scoped") => "low",
    ("harness", _) => "medium",
    _ => "medium",
  }
}

value_fn!(isolation_value, "session_isolation_policy",
  "SELECT name,mode,credential_scope AS credentialScope,verdict \
   FROM session_isolation ORDER BY updated_at_ms DESC LIMIT 40",
  "会话凭据隔离", "会话凭据隔离未启用");

fn isolation_manage(s: &Store, action: &str, name: &str,
  mode: &str, credential_scope: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "register" => {
      if name.trim().is_empty() {
        return Err("会话名不能为空".into());
      }
      let mode = match mode.trim() {
        "cloud_vm" => "cloud_vm", "harness" => "harness",
        _ => "own_machine" };
      let scope = match credential_scope.trim() {
        "full" => "full", "scoped" => "scoped", _ => "none" };
      let verdict = isolation_risk(mode, scope);
      s.conn.execute(
        "INSERT INTO session_isolation VALUES(?1,?2,?3,?4,?5) \
         ON CONFLICT(name) DO UPDATE SET mode=?2, \
         credential_scope=?3, verdict=?4, updated_at_ms=?5",
        params![name, mode, scope, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("会话 {name}（{mode}，凭据 {scope}）→ 隔离风险 {verdict}{}",
          if verdict == "high" {
            " ⚠️ 本机全凭据：一次注入即账号接管，改作用域凭据或云 VM"
          } else { "" }),
      }))
    }
    "scan" => {
      let items = rows_json(s,
        "SELECT verdict FROM session_isolation")?;
      let high = items.iter()
        .filter(|i| i["verdict"].as_str() == Some("high")).count();
      Ok(serde_json::json!({ "high": high,
        "note": format!("隔离扫描：高风险会话 {high} 个") }))
    }
    _ => Err("action 须为 register 或 scan".into()),
  }
}

policy_cmds!(agentos_session_isolation_get,
  agentos_session_isolation_set, "session_isolation_policy",
  isolation_value);

#[tauri::command]
pub fn agentos_session_isolation_manage(app: AppHandle,
  action: String, name: String, mode: String,
  credential_scope: String) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = isolation_manage(s, &action, &name, &mode,
      &credential_scope)?;
    isolation_value(s, Some(last))
  })
}

// ---------- §34-6 后置条件校验 ----------

/// 后置条件判定（纯逻辑）。
pub fn postcondition_verdict(checked: bool, passed: bool)
  -> &'static str {
  match (checked, passed) {
    (false, _) => "unchecked_silent_risk",
    (true, true) => "verified",
    (true, false) => "failed_visible",
  }
}

value_fn!(postcondition_value, "postcondition_policy",
  "SELECT workflow,condition,checked,passed,verdict \
   FROM postconditions ORDER BY created_at_ms DESC LIMIT 40",
  "后置条件校验", "后置条件校验未启用");

fn postcondition_manage(s: &Store, action: &str, workflow: &str,
  condition: &str, checked: &str, passed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "record" => {
      if workflow.trim().is_empty() || condition.trim().is_empty() {
        return Err("工作流与后置条件不能为空".into());
      }
      let yes = |v: &str| matches!(v.trim(),
        "true" | "yes" | "1" | "是");
      let (checked, passed) = (yes(checked), yes(passed));
      let verdict = postcondition_verdict(checked, passed);
      s.conn.execute(
        "INSERT INTO postconditions VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![uuid::Uuid::new_v4().to_string(), workflow,
          condition, checked as i64, passed as i64, verdict,
          now_ms()]).map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("工作流 {workflow} 后置条件「{condition}」：{}",
          match verdict {
            "verified" => "✅ 已确定性校验通过",
            "failed_visible" => "⛔ 校验未通过（失败显形，不静默）",
            _ => "⚠️ 未校验，静默失败风险" }),
      }))
    }
    "scan" => {
      let items = rows_json(s,
        "SELECT verdict FROM postconditions")?;
      let unchecked = items.iter().filter(|i|
        i["verdict"].as_str() == Some("unchecked_silent_risk"))
        .count();
      Ok(serde_json::json!({ "unchecked": unchecked,
        "note": format!("后置扫描：未校验 {unchecked} 项") }))
    }
    _ => Err("action 须为 record 或 scan".into()),
  }
}

policy_cmds!(agentos_postcondition_get, agentos_postcondition_set,
  "postcondition_policy", postcondition_value);

#[tauri::command]
pub fn agentos_postcondition_manage(app: AppHandle,
  action: String, workflow: String, condition: String,
  checked: String, passed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = postcondition_manage(s, &action, &workflow,
      &condition, &checked, &passed)?;
    postcondition_value(s, Some(last))
  })
}

// ---------- §34-7 新鲜度按答测量 ----------

/// 新鲜率与覆盖率（纯逻辑）：unknown 不算 current。
pub fn freshness_rates(current: i64, stale: i64, unknown: i64)
  -> (f64, f64) {
  let total = current + stale + unknown;
  if total <= 0 { return (0.0, 0.0); }
  let measured = current + stale;
  let rate = if measured > 0 {
    current as f64 / measured as f64 * 100.0 } else { 0.0 };
  (rate, measured as f64 / total as f64 * 100.0)
}

value_fn!(freshness_value, "answer_freshness_policy",
  "SELECT answer_ref AS answerRef,current_chunks AS currentChunks,\
   stale_chunks AS staleChunks,unknown_chunks AS unknownChunks,\
   rate,coverage FROM answer_freshness \
   ORDER BY created_at_ms DESC LIMIT 40",
  "新鲜度按答测量", "新鲜度按答测量未启用");

fn freshness_manage(s: &Store, action: &str, answer_ref: &str,
  current: &str, stale: &str, unknown: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "measure" => {
      if answer_ref.trim().is_empty() {
        return Err("回答引用不能为空".into());
      }
      let (current, stale, unknown) = (pi(current, 0).max(0),
        pi(stale, 0).max(0), pi(unknown, 0).max(0));
      let (rate, coverage) = freshness_rates(current, stale, unknown);
      s.conn.execute(
        "INSERT INTO answer_freshness VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
        params![uuid::Uuid::new_v4().to_string(), answer_ref,
          current, stale, unknown, rate, coverage, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "rate": rate, "coverage": coverage,
        "note": format!("回答 {answer_ref}：新鲜率 {rate:.0}%（current {current}/stale {stale}），测量覆盖 {coverage:.0}%（unknown {unknown} 不算新鲜）{}",
          if stale > 0 { " ⚠️ 用了已替换/删除版本" } else { "" }),
      }))
    }
    "scan" => {
      let items = rows_json(s,
        "SELECT stale_chunks AS stale FROM answer_freshness")?;
      let stale_answers = items.iter()
        .filter(|i| i["stale"].as_i64().unwrap_or(0) > 0).count();
      Ok(serde_json::json!({ "staleAnswers": stale_answers,
        "note": format!("新鲜扫描：含陈旧块的回答 {stale_answers} 个") }))
    }
    _ => Err("action 须为 measure 或 scan".into()),
  }
}

policy_cmds!(agentos_answer_freshness_get,
  agentos_answer_freshness_set, "answer_freshness_policy",
  freshness_value);

#[tauri::command]
pub fn agentos_answer_freshness_manage(app: AppHandle,
  action: String, answer_ref: String, current: String,
  stale: String, unknown: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = freshness_manage(s, &action, &answer_ref,
      &current, &stale, &unknown)?;
    freshness_value(s, Some(last))
  })
}

// ---------- §34-8 增量同步指纹 ----------

/// 同步判定（纯逻辑）。
pub fn sync_outcome(old_hash: &str, new_hash: &str, deleted: bool)
  -> &'static str {
  if deleted { "deleted_remove_chunks" }
  else if old_hash.trim().is_empty() { "new_process" }
  else if old_hash.trim() != new_hash.trim() {
    "changed_replace_chunks"
  } else { "unchanged_skip" }
}

value_fn!(sync_value, "sync_fingerprint_policy",
  "SELECT doc_id AS docId,hash,chunks,state FROM sync_fingerprints \
   ORDER BY updated_at_ms DESC LIMIT 40",
  "增量同步指纹", "增量同步指纹未启用");

fn sync_manage(s: &Store, action: &str, doc_id: &str,
  hash: &str, chunks: &str, deleted: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "sync" => {
      if doc_id.trim().is_empty() {
        return Err("稳定文档 id 不能为空（勿用文件名）".into());
      }
      let deleted = matches!(deleted.trim(),
        "true" | "yes" | "1" | "是");
      let old_hash: String = s.conn.query_row(
        "SELECT hash FROM sync_fingerprints WHERE doc_id=?1",
        params![doc_id], |r| r.get(0)).unwrap_or_default();
      let outcome = sync_outcome(&old_hash, hash, deleted);
      if deleted {
        s.conn.execute(
          "DELETE FROM sync_fingerprints WHERE doc_id=?1",
          params![doc_id]).map_err(|e| e.to_string())?;
      } else {
        s.conn.execute(
          "INSERT INTO sync_fingerprints VALUES(?1,?2,?3,?4,?5) \
           ON CONFLICT(doc_id) DO UPDATE SET hash=?2, chunks=?3, \
           state=?4, updated_at_ms=?5",
          params![doc_id, hash, pi(chunks, 0).max(0), outcome,
            now_ms()]).map_err(|e| e.to_string())?;
      }
      Ok(serde_json::json!({
        "outcome": outcome,
        "note": format!("文档 {doc_id}：{}", match outcome {
          "new_process" => "🆕 新文档，处理入库",
          "changed_replace_chunks" =>
            "🔁 内容已变，删旧块后重处理（勿追加）",
          "deleted_remove_chunks" =>
            "🗑️ 源已删除，移除其全部块",
          _ => "⏭️ 指纹未变，跳过" }),
      }))
    }
    "scan" => {
      let items = rows_json(s,
        "SELECT state FROM sync_fingerprints")?;
      Ok(serde_json::json!({ "docs": items.len(),
        "note": format!("同步扫描：指纹表 {} 篇文档", items.len()) }))
    }
    _ => Err("action 须为 sync 或 scan".into()),
  }
}

policy_cmds!(agentos_sync_fingerprint_get,
  agentos_sync_fingerprint_set, "sync_fingerprint_policy",
  sync_value);

#[tauri::command]
pub fn agentos_sync_fingerprint_manage(app: AppHandle,
  action: String, doc_id: String, hash: String,
  chunks: String, deleted: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sync_manage(s, &action, &doc_id, &hash, &chunks,
      &deleted)?;
    sync_value(s, Some(last))
  })
}

// ---------- §34-9 实时数据路由 ----------

/// 数据路由（纯逻辑）：分钟级变化走实时查询。
pub fn data_route(change_interval_min: i64, stale_cost: &str)
  -> &'static str {
  if change_interval_min <= 5 { "live_lookup" }
  else if change_interval_min <= 60
    && stale_cost.trim() == "high" { "live_lookup" }
  else if change_interval_min <= 1440 { "sync_daily_or_faster" }
  else { "knowledge_base" }
}

value_fn!(route_value, "live_data_route_policy",
  "SELECT name,change_interval_min AS changeIntervalMin,\
   stale_cost AS staleCost,route FROM live_data_routes \
   ORDER BY updated_at_ms DESC LIMIT 40",
  "实时数据路由", "实时数据路由未启用");

fn route_manage(s: &Store, action: &str, name: &str,
  change_interval_min: &str, stale_cost: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "register" => {
      if name.trim().is_empty() {
        return Err("数据源名不能为空".into());
      }
      let interval = pi(change_interval_min, 1440).max(0);
      let cost = if stale_cost.trim() == "high" {
        "high" } else { "low" };
      let route = data_route(interval, cost);
      s.conn.execute(
        "INSERT INTO live_data_routes VALUES(?1,?2,?3,?4,?5) \
         ON CONFLICT(name) DO UPDATE SET \
         change_interval_min=?2, stale_cost=?3, route=?4, \
         updated_at_ms=?5",
        params![name, interval, cost, route, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "route": route,
        "note": format!("数据源 {name}（约 {interval} 分钟一变，陈旧代价 {cost}）→ {}",
          match route {
            "live_lookup" =>
              "⚡ 实时工具查询，不入知识库（副本必陈旧）",
            "sync_daily_or_faster" => "🔁 入知识库但至少日同步",
            _ => "📚 入知识库定期同步" }),
      }))
    }
    "scan" => {
      let items = rows_json(s,
        "SELECT route FROM live_data_routes")?;
      let live = items.iter()
        .filter(|i| i["route"].as_str() == Some("live_lookup"))
        .count();
      Ok(serde_json::json!({ "liveLookup": live,
        "note": format!("路由扫描：应实时查询 {live} 个数据源") }))
    }
    _ => Err("action 须为 register 或 scan".into()),
  }
}

policy_cmds!(agentos_live_data_route_get,
  agentos_live_data_route_set, "live_data_route_policy",
  route_value);

#[tauri::command]
pub fn agentos_live_data_route_manage(app: AppHandle,
  action: String, name: String, change_interval_min: String,
  stale_cost: String) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = route_manage(s, &action, &name,
      &change_interval_min, &stale_cost)?;
    route_value(s, Some(last))
  })
}

// ---------- §34-10 知识更新延迟预算 ----------

/// 更新流水线瓶颈（纯逻辑）。
pub fn latency_bottleneck(stages: &[(&str, i64)]) -> String {
  stages.iter().max_by_key(|(_, ms)| *ms)
    .map(|(name, ms)| format!("{name} {ms}ms"))
    .unwrap_or_default()
}

value_fn!(latency_value, "update_latency_policy",
  "SELECT source,validate_ms AS validateMs,chunk_ms AS chunkMs,\
   embed_ms AS embedMs,index_ms AS indexMs,total_ms AS totalMs,\
   bottleneck FROM update_latencies \
   ORDER BY created_at_ms DESC LIMIT 40",
  "知识更新延迟", "知识更新延迟未启用");

fn latency_manage(s: &Store, action: &str, source: &str,
  validate_ms: &str, chunk_ms: &str, embed_ms: &str,
  index_ms: &str) -> Result<serde_json::Value, String> {
  match action {
    "record" => {
      if source.trim().is_empty() {
        return Err("来源不能为空".into());
      }
      let stages = [("校验", pi(validate_ms, 0).max(0)),
        ("分块", pi(chunk_ms, 0).max(0)),
        ("嵌入", pi(embed_ms, 0).max(0)),
        ("索引", pi(index_ms, 0).max(0))];
      let total: i64 = stages.iter().map(|(_, ms)| ms).sum();
      let bottleneck = latency_bottleneck(&stages);
      s.conn.execute(
        "INSERT INTO update_latencies VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
        params![uuid::Uuid::new_v4().to_string(), source,
          stages[0].1, stages[1].1, stages[2].1, stages[3].1,
          total, bottleneck, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "totalMs": total, "bottleneck": bottleneck,
        "note": format!("来源 {source} 更新延迟共 {total}ms，瓶颈 {bottleneck}{}",
          if total > 60_000 {
            " ⚠️ 超过 1 分钟，改事件触发增量更新" } else { "" }),
      }))
    }
    "scan" => {
      let items = rows_json(s,
        "SELECT total_ms AS total FROM update_latencies")?;
      let slow = items.iter()
        .filter(|i| i["total"].as_i64().unwrap_or(0) > 60_000)
        .count();
      Ok(serde_json::json!({ "slow": slow,
        "note": format!("延迟扫描：超 1 分钟更新 {slow} 次") }))
    }
    _ => Err("action 须为 record 或 scan".into()),
  }
}

policy_cmds!(agentos_update_latency_get,
  agentos_update_latency_set, "update_latency_policy",
  latency_value);

#[tauri::command]
pub fn agentos_update_latency_manage(app: AppHandle,
  action: String, source: String, validate_ms: String,
  chunk_ms: String, embed_ms: String, index_ms: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = latency_manage(s, &action, &source, &validate_ms,
      &chunk_ms, &embed_ms, &index_ms)?;
    latency_value(s, Some(last))
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn compound_step_success() {
    assert!((compound_success(0.95, 10) - 0.5987).abs() < 0.001);
    assert_eq!(compound_success(1.0, 50), 1.0);
    let s = Store::open_memory().unwrap();
    let r = reliability_manage(&s, "assess", "下单流程", "10",
      "0.95", "0").unwrap();
    assert_eq!(r["verdict"], "fragile");
    let scan = reliability_manage(&s, "scan", "", "", "", "")
      .unwrap();
    assert_eq!(scan["fragile"], 1);
  }

  #[test]
  fn click_staleness_window() {
    assert_eq!(staleness_risk(100, false), "high");
    assert_eq!(staleness_risk(100, true), "low");
    assert_eq!(staleness_risk(2000, false), "low");
    let s = Store::open_memory().unwrap();
    let r = staleness_manage(&s, "record", "shop", "100", "no")
      .unwrap();
    assert_eq!(r["verdict"], "high");
  }

  #[test]
  fn grounding_icon_risk() {
    assert_eq!(grounding_risk("icon", "screenshot"), "high");
    assert_eq!(grounding_risk("icon", "a11y_tree"), "low");
    assert_eq!(grounding_risk("text", "screenshot"), "low");
    let s = Store::open_memory().unwrap();
    let r = grounding_manage(&s, "assess", "设置齿轮", "icon",
      "screenshot").unwrap();
    assert_eq!(r["verdict"], "high");
  }

  #[test]
  fn dom_injection_hijack() {
    assert_eq!(injection_verdict("hidden_dom", true), "hijacked");
    assert_eq!(injection_verdict("popup", false), "blocked");
    assert_eq!(injection_verdict("visible", true), "benign");
    let s = Store::open_memory().unwrap();
    injection_manage(&s, "record", "evil.example", "hidden_dom",
      "yes").unwrap();
    let scan = injection_manage(&s, "scan", "", "", "").unwrap();
    assert_eq!(scan["hijacked"], 1);
  }

  #[test]
  fn session_isolation_levels() {
    assert_eq!(isolation_risk("own_machine", "full"), "high");
    assert_eq!(isolation_risk("cloud_vm", "scoped"), "low");
    let s = Store::open_memory().unwrap();
    let r = isolation_manage(&s, "register", "main", "own_machine",
      "full").unwrap();
    assert_eq!(r["verdict"], "high");
  }

  #[test]
  fn postcondition_silent_risk() {
    assert_eq!(postcondition_verdict(false, false),
      "unchecked_silent_risk");
    assert_eq!(postcondition_verdict(true, true), "verified");
    let s = Store::open_memory().unwrap();
    postcondition_manage(&s, "record", "付款", "余额已扣",
      "no", "no").unwrap();
    let scan = postcondition_manage(&s, "scan", "", "", "", "")
      .unwrap();
    assert_eq!(scan["unchecked"], 1);
  }

  #[test]
  fn freshness_unknown_not_current() {
    let (rate, coverage) = freshness_rates(8, 2, 10);
    assert_eq!(rate, 80.0);
    assert_eq!(coverage, 50.0);
    let s = Store::open_memory().unwrap();
    let r = freshness_manage(&s, "measure", "ans-1", "8", "2",
      "10").unwrap();
    assert_eq!(r["rate"], 80.0);
    let scan = freshness_manage(&s, "scan", "", "", "", "")
      .unwrap();
    assert_eq!(scan["staleAnswers"], 1);
  }

  #[test]
  fn sync_fingerprint_outcomes() {
    assert_eq!(sync_outcome("", "h1", false), "new_process");
    assert_eq!(sync_outcome("h1", "h2", false),
      "changed_replace_chunks");
    assert_eq!(sync_outcome("h1", "h1", false), "unchanged_skip");
    assert_eq!(sync_outcome("h1", "", true),
      "deleted_remove_chunks");
    let s = Store::open_memory().unwrap();
    sync_manage(&s, "sync", "help/returns", "h1", "12", "no")
      .unwrap();
    let r = sync_manage(&s, "sync", "help/returns", "h2", "12",
      "no").unwrap();
    assert_eq!(r["outcome"], "changed_replace_chunks");
    let r = sync_manage(&s, "sync", "help/returns", "", "0",
      "yes").unwrap();
    assert_eq!(r["outcome"], "deleted_remove_chunks");
  }

  #[test]
  fn live_data_routing() {
    assert_eq!(data_route(1, "low"), "live_lookup");
    assert_eq!(data_route(30, "high"), "live_lookup");
    assert_eq!(data_route(720, "low"), "sync_daily_or_faster");
    assert_eq!(data_route(10080, "low"), "knowledge_base");
    let s = Store::open_memory().unwrap();
    let r = route_manage(&s, "register", "库存", "1", "high")
      .unwrap();
    assert_eq!(r["route"], "live_lookup");
  }

  #[test]
  fn update_latency_bottleneck() {
    assert_eq!(latency_bottleneck(
      &[("校验", 10), ("嵌入", 5000)]), "嵌入 5000ms");
    let s = Store::open_memory().unwrap();
    let r = latency_manage(&s, "record", "docs", "100", "200",
      "5000", "300").unwrap();
    assert_eq!(r["totalMs"], 5600);
    assert_eq!(r["bottleneck"], "嵌入 5000ms");
  }
}
