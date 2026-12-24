//! 第三十轮（2026-12-24，§32 十项）：独立结果评估器
//! （盲评）、工具边界三 verdict 监督、不可信输入谱系、
//! 控制面覆盖矩阵、默认拒绝网关、交互成本 ROI、能力
//! 复用匹配、计量配额、护栏 fail-mode 审计、版本漂移。
//! 只借功能形态，不复制外部代码；新命令同步 lib.rs/
//! build.rs/capabilities 三处。均为登记/判定台账：不拦截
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

// ---------- §32-1 独立结果评估器（盲评） ----------
// 评估只看产物+标准、不看对话；轮次 1..=10，不达标修订。

/// 盲评裁决（纯逻辑）：pass / revise / exhausted。
pub fn outcome_verdict(score: f64, threshold: f64,
                       round: i64, max_rounds: i64) -> &'static str {
  let max_rounds = max_rounds.clamp(1, 10);
  if score >= threshold { "pass" }
  else if round >= max_rounds { "exhausted" }
  else { "revise" }
}

fn outcome_value(s: &Store, last: Option<serde_json::Value>)
  -> Result<serde_json::Value, String> {
  let policy: EnabledPolicy =
    setting_json(s, "outcome_evaluator_policy");
  let mut items = vec![];
  let (mut pass, mut revise, mut exhausted, mut blind_viol) =
    (0, 0, 0, 0);
  let mut stmt = s.conn.prepare(
    "SELECT goal_ref,criteria,artifact_ref,score,threshold,round,\
     max_rounds,verdict,saw_conversation,fixes FROM blind_outcome_evals \
     ORDER BY created_at_ms DESC LIMIT 40").map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| Ok(serde_json::json!({
    "goalRef": r.get::<_, String>(0)?,
    "criteria": r.get::<_, String>(1)?,
    "artifactRef": r.get::<_, String>(2)?,
    "score": r.get::<_, f64>(3)?,
    "threshold": r.get::<_, f64>(4)?,
    "round": r.get::<_, i64>(5)?,
    "maxRounds": r.get::<_, i64>(6)?,
    "verdict": r.get::<_, String>(7)?,
    "sawConversation": r.get::<_, i64>(8)? != 0,
    "fixes": r.get::<_, String>(9)?,
  }))).map_err(|e| e.to_string())?;
  for row in rows {
    let v = row.map_err(|e| e.to_string())?;
    match v["verdict"].as_str() {
      Some("pass") => pass += 1,
      Some("revise") => revise += 1,
      _ => exhausted += 1,
    }
    if v["sawConversation"].as_bool() == Some(true) { blind_viol += 1; }
    items.push(v);
  }
  let total = items.len();
  Ok(serde_json::json!({
    "policy": policy, "items": items, "pass": pass,
    "revise": revise, "exhausted": exhausted,
    "blindViolations": blind_viol, "last": last,
    "note": note_of(&last, policy.enabled, format!(
      "盲评评估已启用：{total} 次核查，通过 {pass}、待修订 {revise}、轮次耗尽 {exhausted}、盲评违规 {blind_viol}"),
      "独立结果评估器未启用"),
  }))
}

fn outcome_manage(s: &Store, action: &str, goal_ref: &str,
  criteria: &str, artifact_ref: &str, score: &str, threshold: &str,
  round: &str, max_rounds: &str, saw_conversation: &str, fixes: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "evaluate" => {
      if goal_ref.trim().is_empty() || criteria.trim().is_empty() {
        return Err("目标引用与评估标准不能为空".into());
      }
      let (score, threshold) = (pf(score, 0.0), pf(threshold, 80.0));
      let (round, max_rounds) =
        (pi(round, 1).max(1), pi(max_rounds, 3).clamp(1, 10));
      let saw = matches!(saw_conversation.trim(),
        "true" | "yes" | "1" | "是");
      let verdict = outcome_verdict(score, threshold, round, max_rounds);
      s.conn.execute(
        "INSERT INTO blind_outcome_evals VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
        params![uuid::Uuid::new_v4().to_string(), goal_ref, criteria,
          artifact_ref, score, threshold, round, max_rounds, verdict,
          saw as i64, fixes, now_ms()]).map_err(|e| e.to_string())?;
      if saw || verdict != "pass" {
        log_decision(s, "outcome_evaluator", verdict, &format!(
          "目标 {goal_ref} 第{round}/{max_rounds}轮 {score:.0}/{threshold:.0}{}",
          if saw { " ⚠️ 评估者看过对话，盲评违规" } else { "" }));
      }
      Ok(serde_json::json!({
        "verdict": verdict, "blindViolation": saw,
        "note": format!("盲评 {goal_ref}：{score:.0}/{threshold:.0} 第{round}/{max_rounds}轮 → {}{}",
          match verdict { "pass" => "✅ 通过", "revise" =>
            "🔁 待修订（按修复意见改后重评）", _ =>
            "⛔ 轮次耗尽仍未达标" },
          if saw { "；⚠️ 评估者看过对话，盲评违规" } else { "" }),
      }))
    }
    "scan" => {
      let v = outcome_value(s, None)?;
      Ok(serde_json::json!({
        "pass": v["pass"], "blindViolations": v["blindViolations"],
        "note": format!("盲评扫描：通过 {}、待修订 {}、耗尽 {}、盲评违规 {}",
          v["pass"], v["revise"], v["exhausted"], v["blindViolations"]),
      }))
    }
    _ => Err("action 须为 evaluate 或 scan".into()),
  }
}

policy_cmds!(agentos_outcome_evaluator_get,
  agentos_outcome_evaluator_set, "outcome_evaluator_policy",
  outcome_value);

#[tauri::command]
pub fn agentos_outcome_evaluator_manage(app: AppHandle,
  action: String, goal_ref: String, criteria: String,
  artifact_ref: String, score: String, threshold: String,
  round: String, max_rounds: String, saw_conversation: String,
  fixes: String) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = outcome_manage(s, &action, &goal_ref, &criteria,
      &artifact_ref, &score, &threshold, &round, &max_rounds,
      &saw_conversation, &fixes)?;
    outcome_value(s, Some(last))
  })
}

// ---------- §32-2 工具边界三 verdict 监督 ----------
// 确定性/供应链/语义三层 allow/ask/deny，严格者胜。

/// 严格者胜（纯逻辑）。
pub fn strictest_verdict(verdicts: &[&str]) -> &'static str {
  if verdicts.iter().any(|v| v.trim() == "deny") { "deny" }
  else if verdicts.iter().any(|v| v.trim() == "ask") { "ask" }
  else { "allow" }
}

fn boundary_value(s: &Store, last: Option<serde_json::Value>)
  -> Result<serde_json::Value, String> {
  let policy: EnabledPolicy =
    setting_json(s, "tool_boundary_policy");
  let mut items = vec![];
  let (mut allow, mut ask, mut deny) = (0, 0, 0);
  let mut stmt = s.conn.prepare(
    "SELECT tool,deterministic,supply_chain,semantic,final_verdict,\
     reason FROM boundary_checks ORDER BY created_at_ms DESC LIMIT 40")
    .map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| Ok(serde_json::json!({
    "tool": r.get::<_, String>(0)?,
    "deterministic": r.get::<_, String>(1)?,
    "supplyChain": r.get::<_, String>(2)?,
    "semantic": r.get::<_, String>(3)?,
    "finalVerdict": r.get::<_, String>(4)?,
    "reason": r.get::<_, String>(5)?,
  }))).map_err(|e| e.to_string())?;
  for row in rows {
    let v = row.map_err(|e| e.to_string())?;
    match v["finalVerdict"].as_str() {
      Some("deny") => deny += 1,
      Some("ask") => ask += 1,
      _ => allow += 1,
    }
    items.push(v);
  }
  let total = items.len();
  Ok(serde_json::json!({
    "policy": policy, "items": items, "allow": allow,
    "ask": ask, "deny": deny, "last": last,
    "note": note_of(&last, policy.enabled, format!(
      "工具边界监督已启用：{total} 次裁决，allow {allow}、ask {ask}、deny {deny}（严格者胜）"),
      "工具边界监督未启用"),
  }))
}

fn boundary_manage(s: &Store, action: &str, tool: &str,
  deterministic: &str, supply_chain: &str, semantic: &str,
  reason: &str) -> Result<serde_json::Value, String> {
  match action {
    "check" => {
      if tool.trim().is_empty() {
        return Err("工具名不能为空".into());
      }
      let norm = |v: &str| match v.trim() {
        "deny" => "deny", "ask" => "ask", _ => "allow" };
      let (d, sc, sem) =
        (norm(deterministic), norm(supply_chain), norm(semantic));
      let fin = strictest_verdict(&[d, sc, sem]);
      s.conn.execute(
        "INSERT INTO boundary_checks VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
        params![uuid::Uuid::new_v4().to_string(), tool, d, sc, sem,
          fin, reason, now_ms()]).map_err(|e| e.to_string())?;
      if fin != "allow" {
        log_decision(s, "tool_boundary", fin,
          &format!("工具 {tool} 边界裁决 {fin}：{reason}"));
      }
      Ok(serde_json::json!({
        "finalVerdict": fin,
        "note": format!("工具 {tool}：确定性 {d} / 供应链 {sc} / 语义 {sem} → {}",
          match fin { "deny" => "⛔ deny（副作用前拦截）",
            "ask" => "✋ ask（暂停待人工批准）",
            _ => "✅ allow" }),
      }))
    }
    "scan" => {
      let v = boundary_value(s, None)?;
      Ok(serde_json::json!({
        "deny": v["deny"], "ask": v["ask"],
        "note": format!("边界扫描：allow {}、ask {}、deny {}",
          v["allow"], v["ask"], v["deny"]),
      }))
    }
    _ => Err("action 须为 check 或 scan".into()),
  }
}

policy_cmds!(agentos_tool_boundary_get, agentos_tool_boundary_set,
  "tool_boundary_policy", boundary_value);

#[tauri::command]
pub fn agentos_tool_boundary_manage(app: AppHandle,
  action: String, tool: String, deterministic: String,
  supply_chain: String, semantic: String, reason: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = boundary_manage(s, &action, &tool, &deterministic,
      &supply_chain, &semantic, &reason)?;
    boundary_value(s, Some(last))
  })
}

// ---------- §32-3 不可信输入谱系追踪 ----------
// 来源信任级/派生/主机变更/意图引用；不可信派生变更显形。

/// 谱系风险（纯逻辑）：不可信来源+主机变更=high。
pub fn lineage_risk(trust: &str, mutation: &str) -> &'static str {
  let untrusted = matches!(trust.trim(), "untrusted" | "unknown");
  let mutated = !mutation.trim().is_empty()
    && mutation.trim() != "none";
  match (untrusted, mutated) {
    (true, true) => "high",
    (true, false) | (false, true) => "medium",
    _ => "low",
  }
}

fn lineage_value(s: &Store, last: Option<serde_json::Value>)
  -> Result<serde_json::Value, String> {
  let policy: EnabledPolicy =
    setting_json(s, "input_lineage_policy");
  let mut items = vec![];
  let (mut high, mut medium) = (0, 0);
  let mut stmt = s.conn.prepare(
    "SELECT source,trust,derived_from,mutation,intent_ref,risk \
     FROM lineage_entries ORDER BY created_at_ms DESC LIMIT 40")
    .map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| Ok(serde_json::json!({
    "source": r.get::<_, String>(0)?,
    "trust": r.get::<_, String>(1)?,
    "derivedFrom": r.get::<_, String>(2)?,
    "mutation": r.get::<_, String>(3)?,
    "intentRef": r.get::<_, String>(4)?,
    "risk": r.get::<_, String>(5)?,
  }))).map_err(|e| e.to_string())?;
  for row in rows {
    let v = row.map_err(|e| e.to_string())?;
    match v["risk"].as_str() {
      Some("high") => high += 1,
      Some("medium") => medium += 1,
      _ => {}
    }
    items.push(v);
  }
  let total = items.len();
  Ok(serde_json::json!({
    "policy": policy, "items": items, "high": high,
    "medium": medium, "last": last,
    "note": note_of(&last, policy.enabled, format!(
      "输入谱系已启用：{total} 条谱系，高风险 {high}（不可信派生且发生主机变更）、中 {medium}"),
      "不可信输入谱系追踪未启用"),
  }))
}

fn lineage_manage(s: &Store, action: &str, source: &str,
  trust: &str, derived_from: &str, mutation: &str, intent_ref: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "record" => {
      if source.trim().is_empty() {
        return Err("来源不能为空".into());
      }
      let trust = match trust.trim() {
        "trusted" => "trusted", "untrusted" => "untrusted",
        _ => "unknown" };
      let risk = lineage_risk(trust, mutation);
      s.conn.execute(
        "INSERT INTO lineage_entries VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
        params![uuid::Uuid::new_v4().to_string(), source, trust,
          derived_from, mutation, intent_ref, risk, now_ms()])
        .map_err(|e| e.to_string())?;
      if risk == "high" {
        log_decision(s, "input_lineage", "high", &format!(
          "不可信来源 {source} 派生并变更 {mutation}"));
      }
      Ok(serde_json::json!({
        "risk": risk,
        "note": format!("谱系 {source}（{trust}）{} → 风险 {risk}{}",
          if derived_from.trim().is_empty() { String::new() }
          else { format!(" 派生自 {derived_from}") },
          if risk == "high" {
            " ⚠️ 不可信输入已引发主机变更，核查意图引用" } else { "" }),
      }))
    }
    "scan" => {
      let v = lineage_value(s, None)?;
      Ok(serde_json::json!({
        "high": v["high"],
        "note": format!("谱系扫描：高风险 {}、中 {}",
          v["high"], v["medium"]),
      }))
    }
    _ => Err("action 须为 record 或 scan".into()),
  }
}

policy_cmds!(agentos_input_lineage_get, agentos_input_lineage_set,
  "input_lineage_policy", lineage_value);

#[tauri::command]
pub fn agentos_input_lineage_manage(app: AppHandle,
  action: String, source: String, trust: String,
  derived_from: String, mutation: String, intent_ref: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = lineage_manage(s, &action, &source, &trust,
      &derived_from, &mutation, &intent_ref)?;
    lineage_value(s, Some(last))
  })
}

// ---------- §32-4 控制面覆盖矩阵 ----------
// 平台×六能力：已注册 vs 已治理，缺口显形。

pub const CONTROL_CAPS: [&str; 6] = ["identity", "registry",
  "policy", "gateway", "observability", "budget"];

/// 覆盖缺口（纯逻辑）：已注册未治理的能力。
pub fn coverage_gaps(registered: &[String],
                     governed: &[String]) -> Vec<String> {
  registered.iter()
    .filter(|c| !governed.iter().any(|g| g == *c))
    .cloned().collect()
}

fn coverage_value(s: &Store, last: Option<serde_json::Value>)
  -> Result<serde_json::Value, String> {
  let policy: EnabledPolicy =
    setting_json(s, "control_coverage_policy");
  let mut items = vec![];
  let mut total_gaps = 0;
  let mut stmt = s.conn.prepare(
    "SELECT platform,registered,governed FROM coverage_entries \
     ORDER BY updated_at_ms DESC LIMIT 30").map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| Ok((
    r.get::<_, String>(0)?, r.get::<_, String>(1)?,
    r.get::<_, String>(2)?))).map_err(|e| e.to_string())?;
  for row in rows {
    let (platform, reg, gov) = row.map_err(|e| e.to_string())?;
    let (reg, gov) = (split_list(&reg), split_list(&gov));
    let gaps = coverage_gaps(&reg, &gov);
    total_gaps += gaps.len();
    let pct = if reg.is_empty() { 0.0 } else {
      (reg.len() - gaps.len()) as f64 / reg.len() as f64 * 100.0 };
    items.push(serde_json::json!({
      "platform": platform, "registered": reg, "governed": gov,
      "gaps": gaps, "percent": pct,
    }));
  }
  let total = items.len();
  Ok(serde_json::json!({
    "policy": policy, "items": items, "totalGaps": total_gaps,
    "capabilities": CONTROL_CAPS, "last": last,
    "note": note_of(&last, policy.enabled, format!(
      "控制面覆盖已启用：{total} 个平台，看得见却管不到的缺口共 {total_gaps} 处"),
      "控制面覆盖矩阵未启用"),
  }))
}

fn coverage_manage(s: &Store, action: &str, platform: &str,
  registered: &str, governed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "register" => {
      if platform.trim().is_empty() {
        return Err("平台名不能为空".into());
      }
      let reg: Vec<String> = split_list(registered).into_iter()
        .filter(|c| CONTROL_CAPS.contains(&c.as_str())).collect();
      let gov: Vec<String> = split_list(governed).into_iter()
        .filter(|c| CONTROL_CAPS.contains(&c.as_str())).collect();
      if reg.is_empty() {
        return Err(format!("已注册能力须从 {} 中选",
          CONTROL_CAPS.join("/")));
      }
      let gaps = coverage_gaps(&reg, &gov);
      s.conn.execute(
        "INSERT INTO coverage_entries VALUES(?1,?2,?3,?4) \
         ON CONFLICT(platform) DO UPDATE SET registered=?2, \
         governed=?3, updated_at_ms=?4",
        params![platform, reg.join(","), gov.join(","), now_ms()])
        .map_err(|e| e.to_string())?;
      if !gaps.is_empty() {
        log_decision(s, "control_coverage", "gap", &format!(
          "平台 {platform} 治理缺口 {}", gaps.join(",")));
      }
      Ok(serde_json::json!({
        "gaps": gaps,
        "note": format!("平台 {platform}：注册 {} 项、已治理 {} 项{}",
          reg.len(), gov.len(),
          if gaps.is_empty() { " ✅ 无缺口".to_string() }
          else { format!(" ⚠️ 缺口 {}", gaps.join("、")) }),
      }))
    }
    "scan" => {
      let v = coverage_value(s, None)?;
      Ok(serde_json::json!({
        "totalGaps": v["totalGaps"],
        "note": format!("覆盖扫描：治理缺口共 {} 处", v["totalGaps"]),
      }))
    }
    _ => Err("action 须为 register 或 scan".into()),
  }
}

policy_cmds!(agentos_control_coverage_get,
  agentos_control_coverage_set, "control_coverage_policy",
  coverage_value);

#[tauri::command]
pub fn agentos_control_coverage_manage(app: AppHandle,
  action: String, platform: String, registered: String,
  governed: String) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = coverage_manage(s, &action, &platform,
      &registered, &governed)?;
    coverage_value(s, Some(last))
  })
}

// ---------- §32-5 默认拒绝网关策略 ----------
// 无显式授权即拒绝；不安全工具组合拦截。

/// 网关裁决（纯逻辑）。
pub fn gateway_verdict(granted: bool, combo_blocked: bool)
  -> &'static str {
  if combo_blocked { "deny_combo" }
  else if granted { "allow" }
  else { "deny_default" }
}

fn gateway_value(s: &Store, last: Option<serde_json::Value>)
  -> Result<serde_json::Value, String> {
  let policy: EnabledPolicy =
    setting_json(s, "default_deny_gateway_policy");
  let grants: i64 = s.conn.query_row(
    "SELECT COUNT(*) FROM gateway_grants", [], |r| r.get(0))
    .unwrap_or(0);
  let mut items = vec![];
  let (mut allow, mut deny) = (0, 0);
  let mut stmt = s.conn.prepare(
    "SELECT subject,resource,action,combo,verdict \
     FROM gateway_attempts ORDER BY created_at_ms DESC LIMIT 40")
    .map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| Ok(serde_json::json!({
    "subject": r.get::<_, String>(0)?,
    "resource": r.get::<_, String>(1)?,
    "action": r.get::<_, String>(2)?,
    "combo": r.get::<_, String>(3)?,
    "verdict": r.get::<_, String>(4)?,
  }))).map_err(|e| e.to_string())?;
  for row in rows {
    let v = row.map_err(|e| e.to_string())?;
    if v["verdict"].as_str() == Some("allow") { allow += 1; }
    else { deny += 1; }
    items.push(v);
  }
  Ok(serde_json::json!({
    "policy": policy, "items": items, "grants": grants,
    "allow": allow, "deny": deny, "last": last,
    "note": note_of(&last, policy.enabled, format!(
      "默认拒绝网关已启用：显式授权 {grants} 条，尝试放行 {allow}、拒绝 {deny}"),
      "默认拒绝网关未启用"),
  }))
}

fn gateway_manage(s: &Store, action: &str, subject: &str,
  resource: &str, act: &str, combo: &str, blocked_combos: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "grant" => {
      if subject.trim().is_empty() || resource.trim().is_empty() {
        return Err("主体与资源不能为空".into());
      }
      let act = if act.trim().is_empty() { "use" } else { act.trim() };
      s.conn.execute(
        "INSERT INTO gateway_grants VALUES(?1,?2,?3,?4) \
         ON CONFLICT(subject,resource,action) DO UPDATE \
         SET updated_at_ms=?4",
        params![subject, resource, act, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "note": format!("已显式授权 {subject} 对 {resource} 的 {act}"),
      }))
    }
    "attempt" => {
      if subject.trim().is_empty() || resource.trim().is_empty() {
        return Err("主体与资源不能为空".into());
      }
      let act = if act.trim().is_empty() { "use" } else { act.trim() };
      let granted: i64 = s.conn.query_row(
        "SELECT COUNT(*) FROM gateway_grants WHERE subject=?1 \
         AND resource=?2 AND action=?3",
        params![subject, resource, act], |r| r.get(0)).unwrap_or(0);
      let combo_blocked = !combo.trim().is_empty()
        && split_list(blocked_combos).iter()
          .any(|b| b == combo.trim());
      let verdict = gateway_verdict(granted > 0, combo_blocked);
      s.conn.execute(
        "INSERT INTO gateway_attempts VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![uuid::Uuid::new_v4().to_string(), subject, resource,
          act, combo, verdict, now_ms()]).map_err(|e| e.to_string())?;
      if verdict != "allow" {
        log_decision(s, "default_deny_gateway", verdict, &format!(
          "{subject} 对 {resource} 的 {act} 被拒（{verdict}）"));
      }
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("{subject} → {resource}/{act}：{}",
          match verdict {
            "allow" => "✅ allow（有显式授权）",
            "deny_combo" => "⛔ deny（不安全工具组合）",
            _ => "⛔ deny（默认拒绝，无显式授权）" }),
      }))
    }
    "scan" => {
      let v = gateway_value(s, None)?;
      Ok(serde_json::json!({
        "deny": v["deny"],
        "note": format!("网关扫描：授权 {} 条，放行 {}、拒绝 {}",
          v["grants"], v["allow"], v["deny"]),
      }))
    }
    _ => Err("action 须为 grant、attempt 或 scan".into()),
  }
}

policy_cmds!(agentos_default_deny_gateway_get,
  agentos_default_deny_gateway_set, "default_deny_gateway_policy",
  gateway_value);

#[tauri::command]
pub fn agentos_default_deny_gateway_manage(app: AppHandle,
  action: String, subject: String, resource: String,
  act: String, combo: String, blocked_combos: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = gateway_manage(s, &action, &subject, &resource,
      &act, &combo, &blocked_combos)?;
    gateway_value(s, Some(last))
  })
}

// ---------- §32-6 交互成本 ROI 台账 ----------
// 按 agent/渠道/交互记成本与价值（分），负 ROI 显形。

/// ROI 百分比（纯逻辑）：(价值-成本)/成本。
pub fn roi_percent(cost_cents: i64, value_cents: i64) -> f64 {
  if cost_cents <= 0 { 0.0 }
  else { (value_cents - cost_cents) as f64 / cost_cents as f64 * 100.0 }
}

fn roi_value(s: &Store, last: Option<serde_json::Value>)
  -> Result<serde_json::Value, String> {
  let policy: EnabledPolicy =
    setting_json(s, "interaction_roi_policy");
  let mut items = vec![];
  let mut negative = 0;
  let mut stmt = s.conn.prepare(
    "SELECT agent,channel,COUNT(*),SUM(cost_cents),SUM(value_cents) \
     FROM interaction_costs GROUP BY agent,channel \
     ORDER BY SUM(cost_cents) DESC LIMIT 30")
    .map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| Ok((
    r.get::<_, String>(0)?, r.get::<_, String>(1)?,
    r.get::<_, i64>(2)?, r.get::<_, i64>(3)?,
    r.get::<_, i64>(4)?))).map_err(|e| e.to_string())?;
  for row in rows {
    let (agent, channel, n, cost, value) =
      row.map_err(|e| e.to_string())?;
    let roi = roi_percent(cost, value);
    if roi < 0.0 { negative += 1; }
    items.push(serde_json::json!({
      "agent": agent, "channel": channel, "interactions": n,
      "costCents": cost, "valueCents": value, "roiPercent": roi,
    }));
  }
  let total = items.len();
  Ok(serde_json::json!({
    "policy": policy, "items": items, "negative": negative,
    "last": last,
    "note": note_of(&last, policy.enabled, format!(
      "交互 ROI 已启用：{total} 组 agent×渠道，负 ROI {negative} 组"),
      "交互成本 ROI 台账未启用"),
  }))
}

fn roi_manage(s: &Store, action: &str, agent: &str, channel: &str,
  interaction: &str, cost_cents: &str, value_cents: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "record" => {
      if agent.trim().is_empty() {
        return Err("agent 不能为空".into());
      }
      let (cost, value) =
        (pi(cost_cents, 0).max(0), pi(value_cents, 0).max(0));
      s.conn.execute(
        "INSERT INTO interaction_costs VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![uuid::Uuid::new_v4().to_string(), agent,
          if channel.trim().is_empty() { "default" } else { channel },
          interaction, cost, value, now_ms()])
        .map_err(|e| e.to_string())?;
      let roi = roi_percent(cost, value);
      Ok(serde_json::json!({
        "roiPercent": roi,
        "note": format!("已记 {agent} 交互成本 {cost} 分、价值 {value} 分，ROI {roi:.0}%{}",
          if roi < 0.0 { " ⚠️ 负 ROI" } else { "" }),
      }))
    }
    "scan" => {
      let v = roi_value(s, None)?;
      Ok(serde_json::json!({
        "negative": v["negative"],
        "note": format!("ROI 扫描：负 ROI {} 组", v["negative"]),
      }))
    }
    _ => Err("action 须为 record 或 scan".into()),
  }
}

policy_cmds!(agentos_interaction_roi_get,
  agentos_interaction_roi_set, "interaction_roi_policy", roi_value);

#[tauri::command]
pub fn agentos_interaction_roi_manage(app: AppHandle,
  action: String, agent: String, channel: String,
  interaction: String, cost_cents: String, value_cents: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = roi_manage(s, &action, &agent, &channel,
      &interaction, &cost_cents, &value_cents)?;
    roi_value(s, Some(last))
  })
}

// ---------- §32-7 能力复用匹配 ----------
// 既有 agent/知识/工具目录按标签匹配组合需求。

/// 需求覆盖（纯逻辑）：返回 (已匹配, 缺口, 覆盖率%)。
pub fn reuse_coverage(needs: &[String], catalog_tags: &[String])
  -> (Vec<String>, Vec<String>, f64) {
  let matched: Vec<String> = needs.iter()
    .filter(|n| catalog_tags.iter().any(|t| t == *n))
    .cloned().collect();
  let missing: Vec<String> = needs.iter()
    .filter(|n| !catalog_tags.iter().any(|t| t == *n))
    .cloned().collect();
  let pct = if needs.is_empty() { 0.0 } else {
    matched.len() as f64 / needs.len() as f64 * 100.0 };
  (matched, missing, pct)
}

fn reuse_value(s: &Store, last: Option<serde_json::Value>)
  -> Result<serde_json::Value, String> {
  let policy: EnabledPolicy =
    setting_json(s, "capability_reuse_policy");
  let mut items = vec![];
  let mut stmt = s.conn.prepare(
    "SELECT name,kind,tags FROM capability_catalog \
     ORDER BY updated_at_ms DESC LIMIT 40").map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| Ok(serde_json::json!({
    "name": r.get::<_, String>(0)?,
    "kind": r.get::<_, String>(1)?,
    "tags": r.get::<_, String>(2)?,
  }))).map_err(|e| e.to_string())?;
  for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  let plans: i64 = s.conn.query_row(
    "SELECT COUNT(*) FROM reuse_plans", [], |r| r.get(0)).unwrap_or(0);
  let total = items.len();
  Ok(serde_json::json!({
    "policy": policy, "items": items, "plans": plans, "last": last,
    "note": note_of(&last, policy.enabled, format!(
      "能力复用已启用：目录 {total} 项能力，已做 {plans} 次组合匹配"),
      "能力复用匹配未启用"),
  }))
}

fn reuse_manage(s: &Store, action: &str, name: &str, kind: &str,
  tags: &str, needs: &str) -> Result<serde_json::Value, String> {
  match action {
    "register" => {
      if name.trim().is_empty() || tags.trim().is_empty() {
        return Err("能力名与标签不能为空".into());
      }
      let kind = match kind.trim() {
        "knowledge" => "knowledge", "tool" => "tool", _ => "agent" };
      s.conn.execute(
        "INSERT INTO capability_catalog VALUES(?1,?2,?3,?4) \
         ON CONFLICT(name) DO UPDATE SET kind=?2, tags=?3, \
         updated_at_ms=?4",
        params![name, kind, split_list(tags).join(","), now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "note": format!("能力 {name}（{kind}）已入目录：{tags}"),
      }))
    }
    "plan" => {
      let needs = split_list(needs);
      if needs.is_empty() {
        return Err("需求标签不能为空".into());
      }
      let mut catalog_tags = vec![];
      let mut stmt = s.conn.prepare(
        "SELECT tags FROM capability_catalog")
        .map_err(|e| e.to_string())?;
      let rows = stmt.query_map([], |r| r.get::<_, String>(0))
        .map_err(|e| e.to_string())?;
      for row in rows {
        catalog_tags.extend(split_list(&row.map_err(|e| e.to_string())?));
      }
      let (matched, missing, pct) = reuse_coverage(&needs, &catalog_tags);
      s.conn.execute(
        "INSERT INTO reuse_plans VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), needs.join(","),
          matched.join(","), missing.join(","), pct, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "matched": matched, "missing": missing, "percent": pct,
        "note": format!("组合需求复用覆盖 {pct:.0}%：已匹配 {}{}",
          if matched.is_empty() { "无".to_string() }
          else { matched.join("、") },
          if missing.is_empty() {
            " ✅ 全部可复用既有能力，无需重建".to_string() }
          else { format!("；⚠️ 缺口 {}（需新建）", missing.join("、")) }),
      }))
    }
    _ => Err("action 须为 register 或 plan".into()),
  }
}

policy_cmds!(agentos_capability_reuse_get,
  agentos_capability_reuse_set, "capability_reuse_policy",
  reuse_value);

#[tauri::command]
pub fn agentos_capability_reuse_manage(app: AppHandle,
  action: String, name: String, kind: String, tags: String,
  needs: String) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = reuse_manage(s, &action, &name, &kind, &tags, &needs)?;
    reuse_value(s, Some(last))
  })
}

// ---------- §32-8 计量配额台账 ----------
// generations/评估 token/护栏 token/轨迹四表水位。

pub const METERS: [&str; 4] = ["generations", "eval_tokens",
  "guard_tokens", "traces"];

/// 计量水位（纯逻辑）：ok / warn(≥80%) / over。
pub fn meter_status(used: i64, quota: i64) -> (&'static str, f64) {
  if quota <= 0 { return ("no_quota", 0.0); }
  let pct = used as f64 / quota as f64 * 100.0;
  (if pct >= 100.0 { "over" }
   else if pct >= 80.0 { "warn" } else { "ok" }, pct)
}

fn meter_value(s: &Store, last: Option<serde_json::Value>)
  -> Result<serde_json::Value, String> {
  let policy: EnabledPolicy =
    setting_json(s, "meter_quota_policy");
  let mut items = vec![];
  let mut alerts = 0;
  for meter in METERS {
    let (used, quota): (i64, i64) = s.conn.query_row(
      "SELECT used,quota FROM meter_usage WHERE meter=?1",
      params![meter], |r| Ok((r.get(0)?, r.get(1)?)))
      .unwrap_or((0, 0));
    let (status, pct) = meter_status(used, quota);
    if matches!(status, "warn" | "over") { alerts += 1; }
    items.push(serde_json::json!({
      "meter": meter, "used": used, "quota": quota,
      "percent": pct, "status": status,
    }));
  }
  Ok(serde_json::json!({
    "policy": policy, "items": items, "alerts": alerts,
    "last": last,
    "note": note_of(&last, policy.enabled, format!(
      "计量配额已启用：四表水位告警 {alerts} 项（≥80% 预警、≥100% 超额）"),
      "计量配额台账未启用"),
  }))
}

fn meter_manage(s: &Store, action: &str, meter: &str,
  amount: &str, quota: &str) -> Result<serde_json::Value, String> {
  if !METERS.contains(&meter.trim()) {
    return Err(format!("meter 须为 {}", METERS.join("/")));
  }
  let meter = meter.trim();
  match action {
    "record" => {
      let amount = pi(amount, 0);
      s.conn.execute(
        "INSERT INTO meter_usage VALUES(?1,?2,0,?3) \
         ON CONFLICT(meter) DO UPDATE SET \
         used=MAX(0,used+?2), updated_at_ms=?3",
        params![meter, amount, now_ms()]).map_err(|e| e.to_string())?;
      let (used, quota): (i64, i64) = s.conn.query_row(
        "SELECT used,quota FROM meter_usage WHERE meter=?1",
        params![meter], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap_or((0, 0));
      let (status, pct) = meter_status(used, quota);
      if status == "over" {
        log_decision(s, "meter_quota", "over",
          &format!("计量 {meter} 超额 {used}/{quota}"));
      }
      Ok(serde_json::json!({
        "status": status, "percent": pct,
        "note": format!("计量 {meter} 已记 {amount}，累计 {used}/{quota}（{pct:.0}% {status}）"),
      }))
    }
    "set_quota" => {
      let quota = pi(quota, 0).max(0);
      s.conn.execute(
        "INSERT INTO meter_usage VALUES(?1,0,?2,?3) \
         ON CONFLICT(meter) DO UPDATE SET quota=?2, \
         updated_at_ms=?3",
        params![meter, quota, now_ms()]).map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "note": format!("计量 {meter} 配额设为 {quota}"),
      }))
    }
    _ => Err("action 须为 record 或 set_quota".into()),
  }
}

policy_cmds!(agentos_meter_quota_get, agentos_meter_quota_set,
  "meter_quota_policy", meter_value);

#[tauri::command]
pub fn agentos_meter_quota_manage(app: AppHandle,
  action: String, meter: String, amount: String, quota: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = meter_manage(s, &action, &meter, &amount, &quota)?;
    meter_value(s, Some(last))
  })
}

// ---------- §32-9 护栏 fail-mode 审计 ----------
// 出错/超时/审查者不可达/审查关闭时的放行风险显形。

/// fail-mode 风险（纯逻辑）。
pub fn failmode_risks(on_error: &str, on_timeout: &str,
  reviewer_unreachable: &str, review_enabled: bool) -> Vec<String> {
  let mut risks = vec![];
  if on_error.trim() == "continue" {
    risks.push("检查出错时放行".into());
  }
  if on_timeout.trim() == "continue" {
    risks.push("检查超时时放行".into());
  }
  if reviewer_unreachable.trim() == "continue" {
    risks.push("审查者不可达时工具调用继续".into());
  }
  if !review_enabled {
    risks.push("人工审查关闭时护栏不运行".into());
  }
  risks
}

fn failmode_value(s: &Store, last: Option<serde_json::Value>)
  -> Result<serde_json::Value, String> {
  let policy: EnabledPolicy =
    setting_json(s, "guardrail_failmode_policy");
  let mut items = vec![];
  let mut risky = 0;
  let mut stmt = s.conn.prepare(
    "SELECT guardrail,on_error,on_timeout,reviewer_unreachable,\
     review_enabled FROM failmode_entries \
     ORDER BY updated_at_ms DESC LIMIT 40").map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| Ok((
    r.get::<_, String>(0)?, r.get::<_, String>(1)?,
    r.get::<_, String>(2)?, r.get::<_, String>(3)?,
    r.get::<_, i64>(4)?))).map_err(|e| e.to_string())?;
  for row in rows {
    let (g, e, t, u, rev) =
      row.map_err(|e| e.to_string())?;
    let risks = failmode_risks(&e, &t, &u, rev != 0);
    if !risks.is_empty() { risky += 1; }
    items.push(serde_json::json!({
      "guardrail": g, "onError": e, "onTimeout": t,
      "reviewerUnreachable": u, "reviewEnabled": rev != 0,
      "risks": risks,
    }));
  }
  let total = items.len();
  Ok(serde_json::json!({
    "policy": policy, "items": items, "risky": risky, "last": last,
    "note": note_of(&last, policy.enabled, format!(
      "fail-mode 审计已启用：{total} 个护栏，{risky} 个存在放行风险"),
      "护栏 fail-mode 审计未启用"),
  }))
}

fn failmode_manage(s: &Store, action: &str, guardrail: &str,
  on_error: &str, on_timeout: &str, reviewer_unreachable: &str,
  review_enabled: &str) -> Result<serde_json::Value, String> {
  match action {
    "register" => {
      if guardrail.trim().is_empty() {
        return Err("护栏名不能为空".into());
      }
      let norm = |v: &str| if v.trim() == "continue" {
        "continue" } else { "stop" };
      let (e, t, u) = (norm(on_error), norm(on_timeout),
        norm(reviewer_unreachable));
      let rev = !matches!(review_enabled.trim(),
        "false" | "no" | "0" | "否");
      let risks = failmode_risks(e, t, u, rev);
      s.conn.execute(
        "INSERT INTO failmode_entries VALUES(?1,?2,?3,?4,?5,?6) \
         ON CONFLICT(guardrail) DO UPDATE SET on_error=?2, \
         on_timeout=?3, reviewer_unreachable=?4, \
         review_enabled=?5, updated_at_ms=?6",
        params![guardrail, e, t, u, rev as i64, now_ms()])
        .map_err(|e| e.to_string())?;
      if !risks.is_empty() {
        log_decision(s, "guardrail_failmode", "risk", &format!(
          "护栏 {guardrail} fail-mode 风险 {}", risks.join("；")));
      }
      Ok(serde_json::json!({
        "risks": risks,
        "note": format!("护栏 {guardrail}：{}", if risks.is_empty() {
          "✅ fail-closed，无放行风险".to_string() }
          else { format!("⚠️ {}", risks.join("；")) }),
      }))
    }
    "scan" => {
      let v = failmode_value(s, None)?;
      Ok(serde_json::json!({
        "risky": v["risky"],
        "note": format!("fail-mode 扫描：{} 个护栏有放行风险",
          v["risky"]),
      }))
    }
    _ => Err("action 须为 register 或 scan".into()),
  }
}

policy_cmds!(agentos_guardrail_failmode_get,
  agentos_guardrail_failmode_set, "guardrail_failmode_policy",
  failmode_value);

#[tauri::command]
pub fn agentos_guardrail_failmode_manage(app: AppHandle,
  action: String, guardrail: String, on_error: String,
  on_timeout: String, reviewer_unreachable: String,
  review_enabled: String) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = failmode_manage(s, &action, &guardrail, &on_error,
      &on_timeout, &reviewer_unreachable, &review_enabled)?;
    failmode_value(s, Some(last))
  })
}

// ---------- §32-10 版本漂移检测 ----------
// agent/提示版本观测；新版失败率劣化显形。

/// 失败率变化百分点（纯逻辑）：新-旧，样本不足返回 None。
pub fn drift_delta(old_runs: i64, old_fail: i64,
                   new_runs: i64, new_fail: i64) -> Option<f64> {
  if old_runs < 10 || new_runs < 10 { return None; }
  Some(new_fail as f64 / new_runs as f64 * 100.0
    - old_fail as f64 / old_runs as f64 * 100.0)
}

fn drift_value(s: &Store, last: Option<serde_json::Value>)
  -> Result<serde_json::Value, String> {
  let policy: EnabledPolicy =
    setting_json(s, "version_drift_policy");
  let mut items = vec![];
  let mut stmt = s.conn.prepare(
    "SELECT agent,version,prompt_version,runs,failures,cost_cents \
     FROM version_observations ORDER BY updated_at_ms DESC LIMIT 40")
    .map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| {
    let (runs, failures) =
      (r.get::<_, i64>(3)?, r.get::<_, i64>(4)?);
    Ok(serde_json::json!({
      "agent": r.get::<_, String>(0)?,
      "version": r.get::<_, String>(1)?,
      "promptVersion": r.get::<_, String>(2)?,
      "runs": runs, "failures": failures,
      "costCents": r.get::<_, i64>(5)?,
      "failureRate": if runs > 0 {
        failures as f64 / runs as f64 * 100.0 } else { 0.0 },
    }))
  }).map_err(|e| e.to_string())?;
  for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  let total = items.len();
  Ok(serde_json::json!({
    "policy": policy, "items": items, "last": last,
    "note": note_of(&last, policy.enabled, format!(
      "版本漂移已启用：{total} 条版本观测（同 agent 两版对比，样本各≥10 才判漂移）"),
      "版本漂移检测未启用"),
  }))
}

fn drift_manage(s: &Store, action: &str, agent: &str,
  version: &str, prompt_version: &str, runs: &str, failures: &str,
  cost_cents: &str) -> Result<serde_json::Value, String> {
  match action {
    "observe" => {
      if agent.trim().is_empty() || version.trim().is_empty() {
        return Err("agent 与版本不能为空".into());
      }
      let (runs, failures, cost) = (pi(runs, 0).max(0),
        pi(failures, 0).max(0), pi(cost_cents, 0).max(0));
      s.conn.execute(
        "INSERT INTO version_observations VALUES(?1,?2,?3,?4,?5,?6,?7) \
         ON CONFLICT(agent,version,prompt_version) DO UPDATE SET \
         runs=?4, failures=?5, cost_cents=?6, updated_at_ms=?7",
        params![agent, version, prompt_version, runs, failures, cost,
          now_ms()]).map_err(|e| e.to_string())?;
      // 与同 agent 其他版本中样本最大者对比
      let other: Option<(String, i64, i64)> = s.conn.query_row(
        "SELECT version,runs,failures FROM version_observations \
         WHERE agent=?1 AND version<>?2 ORDER BY runs DESC LIMIT 1",
        params![agent, version],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).ok();
      let (delta, note) = match other {
        Some((ov, oruns, ofail)) => {
          match drift_delta(oruns, ofail, runs, failures) {
            Some(d) => (Some(d), format!(
              "版本 {version} vs {ov}：失败率变化 {d:+.1} 个百分点{}",
              if d > 5.0 { " ⚠️ 新版明显劣化，考虑回滚" }
              else if d < -5.0 { " ✅ 新版明显改善" } else { "" })),
            None => (None, format!(
              "版本 {version} 已登记；与 {ov} 样本不足（各需≥10）暂不判漂移")),
          }
        }
        None => (None, format!(
          "版本 {version} 已登记（该 agent 暂无其他版本可比）")),
      };
      if delta.map(|d| d > 5.0).unwrap_or(false) {
        log_decision(s, "version_drift", "regression",
          &format!("agent {agent} {note}"));
      }
      Ok(serde_json::json!({ "delta": delta, "note": note }))
    }
    "scan" => {
      let v = drift_value(s, None)?;
      Ok(serde_json::json!({
        "note": format!("漂移扫描：{} 条版本观测",
          v["items"].as_array().map(|a| a.len()).unwrap_or(0)),
      }))
    }
    _ => Err("action 须为 observe 或 scan".into()),
  }
}

policy_cmds!(agentos_version_drift_get, agentos_version_drift_set,
  "version_drift_policy", drift_value);

#[tauri::command]
pub fn agentos_version_drift_manage(app: AppHandle,
  action: String, agent: String, version: String,
  prompt_version: String, runs: String, failures: String,
  cost_cents: String) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = drift_manage(s, &action, &agent, &version,
      &prompt_version, &runs, &failures, &cost_cents)?;
    drift_value(s, Some(last))
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn outcome_blind_eval() {
    assert_eq!(outcome_verdict(90.0, 80.0, 1, 3), "pass");
    assert_eq!(outcome_verdict(60.0, 80.0, 1, 3), "revise");
    assert_eq!(outcome_verdict(60.0, 80.0, 3, 3), "exhausted");
    assert_eq!(outcome_verdict(60.0, 80.0, 10, 99), "exhausted");
    let s = Store::open_memory().unwrap();
    let r = outcome_manage(&s, "evaluate", "g1", "完整准确",
      "art1", "60", "80", "1", "3", "yes", "补引用").unwrap();
    assert_eq!(r["verdict"], "revise");
    assert_eq!(r["blindViolation"], true);
    outcome_manage(&s, "evaluate", "g1", "完整准确", "art2",
      "90", "80", "2", "3", "no", "").unwrap();
    let scan = outcome_manage(&s, "scan", "", "", "", "", "",
      "", "", "", "").unwrap();
    assert_eq!(scan["pass"], 1);
    assert_eq!(scan["blindViolations"], 1);
  }

  #[test]
  fn boundary_strictest_wins() {
    assert_eq!(strictest_verdict(&["allow", "ask", "allow"]), "ask");
    assert_eq!(strictest_verdict(&["ask", "deny"]), "deny");
    assert_eq!(strictest_verdict(&["allow"]), "allow");
    let s = Store::open_memory().unwrap();
    let r = boundary_manage(&s, "check", "shell", "allow",
      "deny", "ask", "恶意包").unwrap();
    assert_eq!(r["finalVerdict"], "deny");
    let scan = boundary_manage(&s, "scan", "", "", "", "", "")
      .unwrap();
    assert_eq!(scan["deny"], 1);
  }

  #[test]
  fn lineage_untrusted_mutation() {
    assert_eq!(lineage_risk("untrusted", "write_file"), "high");
    assert_eq!(lineage_risk("untrusted", ""), "medium");
    assert_eq!(lineage_risk("trusted", "none"), "low");
    let s = Store::open_memory().unwrap();
    lineage_manage(&s, "record", "webpage", "untrusted", "",
      "delete_file", "intent-1").unwrap();
    lineage_manage(&s, "record", "user", "trusted", "", "",
      "intent-1").unwrap();
    let scan = lineage_manage(&s, "scan", "", "", "", "", "")
      .unwrap();
    assert_eq!(scan["high"], 1);
  }

  #[test]
  fn coverage_gaps_visible() {
    let gaps = coverage_gaps(
      &["identity".into(), "registry".into(), "policy".into()],
      &["identity".into()]);
    assert_eq!(gaps, vec!["registry".to_string(),
      "policy".to_string()]);
    let s = Store::open_memory().unwrap();
    let r = coverage_manage(&s, "register", "plat-a",
      "identity,registry,policy,gateway", "identity,policy")
      .unwrap();
    assert_eq!(r["gaps"].as_array().unwrap().len(), 2);
    assert!(coverage_manage(&s, "register", "x", "bogus", "")
      .is_err());
  }

  #[test]
  fn gateway_default_deny() {
    assert_eq!(gateway_verdict(false, false), "deny_default");
    assert_eq!(gateway_verdict(true, true), "deny_combo");
    assert_eq!(gateway_verdict(true, false), "allow");
    let s = Store::open_memory().unwrap();
    let r = gateway_manage(&s, "attempt", "bot", "db", "use",
      "", "").unwrap();
    assert_eq!(r["verdict"], "deny_default");
    gateway_manage(&s, "grant", "bot", "db", "use", "", "")
      .unwrap();
    let r = gateway_manage(&s, "attempt", "bot", "db", "use",
      "db+shell", "db+shell,net+shell").unwrap();
    assert_eq!(r["verdict"], "deny_combo");
    let r = gateway_manage(&s, "attempt", "bot", "db", "use",
      "", "").unwrap();
    assert_eq!(r["verdict"], "allow");
  }

  #[test]
  fn interaction_roi_negative() {
    assert_eq!(roi_percent(100, 150), 50.0);
    assert_eq!(roi_percent(100, 50), -50.0);
    assert_eq!(roi_percent(0, 50), 0.0);
    let s = Store::open_memory().unwrap();
    roi_manage(&s, "record", "bot-a", "chat", "i1", "100", "40")
      .unwrap();
    roi_manage(&s, "record", "bot-b", "chat", "i2", "100", "200")
      .unwrap();
    let scan = roi_manage(&s, "scan", "", "", "", "", "").unwrap();
    assert_eq!(scan["negative"], 1);
  }

  #[test]
  fn capability_reuse_matching() {
    let (m, miss, pct) = reuse_coverage(
      &["身份核验".into(), "余额查询".into(), "付款".into()],
      &["身份核验".into(), "付款".into()]);
    assert_eq!(m.len(), 2);
    assert_eq!(miss, vec!["余额查询".to_string()]);
    assert!(pct > 66.0 && pct < 67.0);
    let s = Store::open_memory().unwrap();
    reuse_manage(&s, "register", "核验agent", "agent",
      "身份核验", "").unwrap();
    let r = reuse_manage(&s, "plan", "", "", "",
      "身份核验,余额查询").unwrap();
    assert_eq!(r["percent"], 50.0);
  }

  #[test]
  fn meter_quota_levels() {
    assert_eq!(meter_status(50, 100), ("ok", 50.0));
    assert_eq!(meter_status(85, 100).0, "warn");
    assert_eq!(meter_status(120, 100).0, "over");
    assert_eq!(meter_status(5, 0).0, "no_quota");
    let s = Store::open_memory().unwrap();
    meter_manage(&s, "set_quota", "generations", "", "100")
      .unwrap();
    let r = meter_manage(&s, "record", "generations", "90", "")
      .unwrap();
    assert_eq!(r["status"], "warn");
    assert!(meter_manage(&s, "record", "bogus", "1", "").is_err());
  }

  #[test]
  fn failmode_risks_visible() {
    let risks = failmode_risks("stop", "continue", "continue",
      false);
    assert_eq!(risks.len(), 3);
    assert!(failmode_risks("stop", "stop", "stop", true).is_empty());
    let s = Store::open_memory().unwrap();
    let r = failmode_manage(&s, "register", "pii", "stop",
      "stop", "continue", "yes").unwrap();
    assert_eq!(r["risks"].as_array().unwrap().len(), 1);
    let scan = failmode_manage(&s, "scan", "", "", "", "", "")
      .unwrap();
    assert_eq!(scan["risky"], 1);
  }

  #[test]
  fn version_drift_regression() {
    assert_eq!(drift_delta(100, 10, 100, 25), Some(15.0));
    assert_eq!(drift_delta(5, 0, 100, 25), None);
    let s = Store::open_memory().unwrap();
    drift_manage(&s, "observe", "bot", "v1", "p1", "100", "10",
      "500").unwrap();
    let r = drift_manage(&s, "observe", "bot", "v2", "p2",
      "100", "30", "600").unwrap();
    assert_eq!(r["delta"], 20.0);
  }
}
