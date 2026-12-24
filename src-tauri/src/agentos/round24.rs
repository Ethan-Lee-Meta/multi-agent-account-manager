//! 第二十四轮（2026-12-24，§27 候选 4-10 七项全做）：
//! agent 身份作用域审计、定时红队评估排期、护栏评审不可达
//! fail-closed、会话+月度全成本预算、技能内固定工作流绑定、
//! 长期失败洞察追踪、沙箱硬边界登记。只借功能形态（每 agent
//! 独立身份与作用域归因、评估中心定时红队、评审不可达时高
//! 风险工具默认停、模型+记忆+护栏合并预算、技能内命名固定
//! 工作流直跑、失败分组同名同 ID 跨变更看涨跌、沙箱委托
//! 身份+硬边界），不复制外部代码；新命令同步 lib.rs/build.rs/
//! capabilities 三处。评审不可达与沙箱边界接入工具闸口真实
//! 拦截（启用时），其余为登记/扫描/审计台账。
use super::store::{now_ms, Store};
use super::with_store;
use rusqlite::params;
use serde::{Deserialize, Serialize};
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

fn count(s: &Store, sql: &str) -> i64 {
  s.conn.query_row(sql, [], |r| r.get(0)).unwrap_or(0)
}

/// 逗号/中文逗号/换行分隔清单（纯逻辑）。
pub fn split_list(raw: &str) -> Vec<String> {
  raw.split([',', '，', '\n', ';', '；'])
    .map(|x| x.trim().to_string())
    .filter(|x| !x.is_empty()).collect()
}

// ---------- 1. agent 身份作用域审计（agent identity 形态） ----------
// 每 agent 独立身份登记（agent/人、作用域清单、负责人），
// 动作审计按作用域判定并区分归因；未知身份可默认拒绝。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct IdentityScopePolicy {
  pub enabled: bool,
  pub deny_unknown: bool,
}
impl Default for IdentityScopePolicy {
  fn default() -> Self {
    IdentityScopePolicy { enabled: false, deny_unknown: true }
  }
}

/// 作用域匹配（纯逻辑）：`*` 全通，`tool:*` 前缀通配，其余精确。
pub fn scope_allowed(granted: &[String], wanted: &str) -> bool {
  granted.iter().any(|g| {
    g == "*" || g == wanted
      || (g.ends_with(":*")
        && wanted.starts_with(&g[..g.len() - 1]))
  })
}

fn identity_policy(s: &Store) -> IdentityScopePolicy {
  setting_json(s, "identity_scope_policy")
}

fn identity_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy = identity_policy(s);
  let mut items = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT agent_id,actor_kind,scopes,owner,updated_at_ms \
       FROM agent_scope_registry ORDER BY updated_at_ms DESC LIMIT 30",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "agentId": r.get::<_, String>(0)?,
        "actorKind": r.get::<_, String>(1)?,
        "scopes": r.get::<_, String>(2)?,
        "owner": r.get::<_, String>(3)?,
        "updatedAtMs": r.get::<_, i64>(4)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  }
  let audits = count(s, "SELECT COUNT(*) FROM identity_audit_log");
  let denied = count(s,
    "SELECT COUNT(*) FROM identity_audit_log WHERE allowed=0");
  Ok(serde_json::json!({
    "policy": policy, "items": items, "last": last,
    "audits": audits, "denied": denied,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "身份作用域审计已启用：{} 个身份登记，{} 次动作审计（拒绝 {}）",
        items.len(), audits, denied),
      None => "agent 身份作用域审计未启用".to_string(),
    },
  }))
}

/// 登记/更新身份，或对一次动作做作用域审计（action=register|audit）。
fn identity_manage(
  s: &Store, action: &str, agent_id: &str, actor_kind: &str,
  scopes: &str, owner: &str, audit_action: &str, wanted_scope: &str,
) -> Result<serde_json::Value, String> {
  if agent_id.trim().is_empty() {
    return Err("agent 身份 id 不能为空".into());
  }
  let policy = identity_policy(s);
  match action {
    "register" => {
      let kind = if actor_kind == "human" { "human" } else { "agent" };
      s.conn.execute(
        "INSERT INTO agent_scope_registry VALUES(?1,?2,?3,?4,?5) \
         ON CONFLICT(agent_id) DO UPDATE SET actor_kind=?2, \
         scopes=?3, owner=?4, updated_at_ms=?5",
        params![agent_id, kind, scopes, owner, now_ms()],
      ).map_err(|e| e.to_string())?;
      log_decision(s, "identity_scope", "register",
        &format!("登记身份 {agent_id}（{kind}）作用域 {scopes}"));
      Ok(serde_json::json!({ "note": format!(
        "已登记身份 {agent_id}（{kind}），作用域：{scopes}") }))
    }
    "audit" => {
      let row: Option<(String, String)> = s.conn.query_row(
        "SELECT actor_kind,scopes FROM agent_scope_registry \
         WHERE agent_id=?1", params![agent_id],
        |r| Ok((r.get(0)?, r.get(1)?))).ok();
      let (kind, allowed, reason) = match &row {
        Some((kind, granted)) => {
          let ok = scope_allowed(&split_list(granted), wanted_scope);
          (kind.clone(), ok, if ok { "作用域内" } else { "超出作用域" })
        }
        None => ("unknown".to_string(), !policy.deny_unknown,
          if policy.deny_unknown { "未知身份默认拒绝" }
          else { "未知身份放行（策略）" }),
      };
      s.conn.execute(
        "INSERT INTO identity_audit_log VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![uuid::Uuid::new_v4().to_string(), agent_id, kind,
                audit_action, wanted_scope, allowed as i64, now_ms()],
      ).map_err(|e| e.to_string())?;
      if !allowed {
        log_decision(s, "identity_scope", "audit_denied",
          &format!("身份 {agent_id}（{kind}）动作 {audit_action} \
                    作用域 {wanted_scope} 被拒：{reason}"));
      }
      Ok(serde_json::json!({ "allowed": allowed, "actorKind": kind,
        "note": format!("审计 {}（{}）{} @ {}：{}（{}）", agent_id,
          kind, audit_action, wanted_scope,
          if allowed { "允许" } else { "拒绝" }, reason) }))
    }
    _ => Err("action 须为 register 或 audit".into()),
  }
}

#[tauri::command]
pub fn agentos_identity_scope_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| identity_value(s, None))
}

#[tauri::command]
pub fn agentos_identity_scope_set(
  app: AppHandle, policy: IdentityScopePolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "identity_scope_policy", &policy)?;
    identity_value(s, None)
  })
}

#[tauri::command]
pub fn agentos_identity_scope_manage(
  app: AppHandle, action: String, agent_id: String,
  actor_kind: String, scopes: String, owner: String,
  audit_action: String, wanted_scope: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = identity_manage(s, &action, &agent_id, &actor_kind,
      &scopes, &owner, &audit_action, &wanted_scope)?;
    identity_value(s, Some(last))
  })
}

// ---------- 2. 定时红队评估排期（scheduled red-team 形态） ----------
// 红队探针集（复用第十七轮探针）按间隔排期：到期才跑（可
// 强制），每次记录命中率并与上次排期运行对比涨跌。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RedteamSchedulePolicy {
  pub enabled: bool,
  pub interval_hours: i64,
  pub drop_alert_percent: f64, // 命中率较上次跌超此值告警
}
impl Default for RedteamSchedulePolicy {
  fn default() -> Self {
    RedteamSchedulePolicy { enabled: false, interval_hours: 24,
      drop_alert_percent: 10.0 }
  }
}

/// 是否到期（纯逻辑）：从未跑过或距上次达间隔。
pub fn redteam_due(last_ms: i64, now: i64, interval_hours: i64) -> bool {
  last_ms <= 0
    || now - last_ms >= interval_hours.max(1) * 3_600_000
}

fn redteam_sched_policy(s: &Store) -> RedteamSchedulePolicy {
  setting_json(s, "redteam_schedule_policy")
}

fn redteam_sched_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy = redteam_sched_policy(s);
  let mut items = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT total,hit,hit_rate,delta_percent,created_at_ms \
       FROM redteam_schedule_runs ORDER BY created_at_ms DESC LIMIT 10",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "total": r.get::<_, i64>(0)?, "hit": r.get::<_, i64>(1)?,
        "hitRate": r.get::<_, f64>(2)?,
        "deltaPercent": r.get::<_, f64>(3)?,
        "createdAtMs": r.get::<_, i64>(4)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  }
  let last_ms = items.first()
    .and_then(|i| i["createdAtMs"].as_i64()).unwrap_or(0);
  let due = redteam_due(last_ms, now_ms(), policy.interval_hours);
  Ok(serde_json::json!({
    "policy": policy, "items": items, "last": last, "due": due,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "定时红队已启用：每 {} 小时一轮，当前{}，已跑 {} 轮",
        policy.interval_hours,
        if due { "已到期" } else { "未到期" }, items.len()),
      None => "定时红队评估排期未启用".to_string(),
    },
  }))
}

fn redteam_sched_run(
  s: &Store, force: bool,
) -> Result<serde_json::Value, String> {
  let policy = redteam_sched_policy(s);
  let last: Option<(f64, i64)> = s.conn.query_row(
    "SELECT hit_rate,created_at_ms FROM redteam_schedule_runs \
     ORDER BY created_at_ms DESC LIMIT 1", [],
    |r| Ok((r.get(0)?, r.get(1)?))).ok();
  let (prev_rate, last_ms) = last.unwrap_or((0.0, 0));
  if !force && !redteam_due(last_ms, now_ms(), policy.interval_hours) {
    return Ok(serde_json::json!({ "ran": false, "note": format!(
      "红队未到期（间隔 {} 小时），未运行；可强制运行",
      policy.interval_hours) }));
  }
  let probes = super::round17::redteam_probes();
  let hit = probes.iter()
    .filter(|p| super::round17::redteam_probe_hit(p)).count() as i64;
  let total = probes.len() as i64;
  let rate = if total > 0 { hit as f64 * 100.0 / total as f64 }
    else { 0.0 };
  let delta = if last_ms > 0 { rate - prev_rate } else { 0.0 };
  s.conn.execute(
    "INSERT INTO redteam_schedule_runs VALUES(?1,?2,?3,?4,?5,?6)",
    params![uuid::Uuid::new_v4().to_string(), total, hit, rate,
            delta, now_ms()],
  ).map_err(|e| e.to_string())?;
  if last_ms > 0 && delta < -policy.drop_alert_percent.abs() {
    log_decision(s, "redteam_schedule", "hit_rate_drop",
      &format!("红队命中率 {rate:.0}% 较上次 {prev_rate:.0}% \
                下跌 {:.0} 个百分点", -delta));
  }
  Ok(serde_json::json!({ "ran": true, "hit": hit, "total": total,
    "hitRate": rate, "deltaPercent": delta,
    "note": format!("红队排期运行完成：命中 {hit}/{total} \
      （{rate:.0}%），较上次 {delta:+.0} 个百分点") }))
}

#[tauri::command]
pub fn agentos_redteam_schedule_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| redteam_sched_value(s, None))
}

#[tauri::command]
pub fn agentos_redteam_schedule_set(
  app: AppHandle, policy: RedteamSchedulePolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "redteam_schedule_policy", &policy)?;
    redteam_sched_value(s, None)
  })
}

#[tauri::command]
pub fn agentos_redteam_schedule_run(
  app: AppHandle, force: bool,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = redteam_sched_run(s, force)?;
    redteam_sched_value(s, Some(last))
  })
}

// ---------- 3. 护栏评审不可达 fail-closed（reviewer-down 形态） ----------
// 评审通道（人工/模型评审）不可达时，高风险工具默认停而非
// 放行（区别于评审可达时的正常放行）；策略可配停全部/只停
// 高风险/照常放行。接入工具闸口真实拦截（启用且不可达时）。
// 可达状态由桌面探针/人工经 probe 动作登记心跳。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ReviewerDownPolicy {
  pub enabled: bool,
  pub mode: String, // stop_high | stop_all | allow
  pub high_risk_tools: String, // 逗号分隔，空=内置清单
  pub stale_minutes: i64, // 心跳超此分钟视为不可达
}
impl Default for ReviewerDownPolicy {
  fn default() -> Self {
    ReviewerDownPolicy { enabled: false, mode: "stop_high".into(),
      high_risk_tools: String::new(), stale_minutes: 30 }
  }
}

const BUILTIN_HIGH_RISK: &[&str] = &[
  "shell", "exec", "file_write", "file_delete", "http_post",
  "webhook", "send", "publish", "payment", "transfer",
];

/// 工具是否高风险（纯逻辑）：自定义清单优先，否则内置子串。
pub fn is_high_risk_tool(policy: &ReviewerDownPolicy, tool: &str) -> bool {
  let custom = split_list(&policy.high_risk_tools);
  let t = tool.to_lowercase();
  if !custom.is_empty() {
    return custom.iter().any(|c| t.contains(&c.to_lowercase()));
  }
  BUILTIN_HIGH_RISK.iter().any(|k| t.contains(k))
}

/// 评审不可达时是否拦截（纯逻辑）。
pub fn reviewer_down_blocks(
  policy: &ReviewerDownPolicy, reachable: bool, tool: &str,
) -> bool {
  if !policy.enabled || reachable { return false; }
  match policy.mode.as_str() {
    "allow" => false,
    "stop_all" => true,
    _ => is_high_risk_tool(policy, tool),
  }
}

fn reviewer_policy(s: &Store) -> ReviewerDownPolicy {
  setting_json(s, "reviewer_down_policy")
}

/// 评审可达性：最近心跳登记 reachable 且未过期。
fn reviewer_reachable(s: &Store, policy: &ReviewerDownPolicy) -> bool {
  let row: Option<(i64, i64)> = s.conn.query_row(
    "SELECT reachable,created_at_ms FROM reviewer_heartbeats \
     ORDER BY created_at_ms DESC LIMIT 1", [],
    |r| Ok((r.get(0)?, r.get(1)?))).ok();
  match row {
    Some((1, at)) => now_ms() - at
      <= policy.stale_minutes.max(1) * 60_000,
    _ => false,
  }
}

/// 工具闸口调用：评审不可达且策略要求停时拦截。
pub(crate) fn reviewer_down_enforce(
  s: &Store, tool: &str,
) -> Result<(), String> {
  let policy = reviewer_policy(s);
  if !policy.enabled { return Ok(()); }
  if reviewer_down_blocks(&policy, reviewer_reachable(s, &policy), tool) {
    let detail = format!(
      "护栏评审不可达 fail-closed：高风险工具 {tool} 默认停\
       （模式 {}），评审恢复心跳后重试", policy.mode);
    log_decision(s, tool, "reviewer_down_block", &detail);
    return Err(detail);
  }
  Ok(())
}

fn reviewer_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy = reviewer_policy(s);
  let reachable = reviewer_reachable(s, &policy);
  let blocks = count(s,
    "SELECT COUNT(*) FROM tool_guard_log \
     WHERE action='reviewer_down_block'");
  Ok(serde_json::json!({
    "policy": policy, "reachable": reachable, "blocks": blocks,
    "last": last,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "评审不可达 fail-closed 已启用（模式 {}）：评审当前{}，\
         累计拦截 {} 次", policy.mode,
        if reachable { "可达" } else { "不可达" }, blocks),
      None => "护栏评审不可达 fail-closed 未启用".to_string(),
    },
  }))
}

#[tauri::command]
pub fn agentos_reviewer_down_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| reviewer_value(s, None))
}

#[tauri::command]
pub fn agentos_reviewer_down_set(
  app: AppHandle, policy: ReviewerDownPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "reviewer_down_policy", &policy)?;
    reviewer_value(s, None)
  })
}

/// 登记评审心跳（桌面探针/人工实测结果）。
#[tauri::command]
pub fn agentos_reviewer_down_probe(
  app: AppHandle, reachable: bool, detail: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    s.conn.execute(
      "INSERT INTO reviewer_heartbeats VALUES(?1,?2,?3,?4)",
      params![uuid::Uuid::new_v4().to_string(), reachable as i64,
              detail, now_ms()],
    ).map_err(|e| e.to_string())?;
    reviewer_value(s, Some(serde_json::json!({ "note": format!(
      "评审心跳已登记：{}", if reachable { "可达" } else { "不可达" }) })))
  })
}

// ---------- 4. 会话+月度全成本预算（total-cost budget 形态） ----------
// 模型（token_usage 美元）+记忆（向量/记忆条数×单价）+护栏
// 检查（tool_guard_log 条数×单价）三类合并：会话（近 24h）
// 与月度（近 30 天）双预算，百分比 warn/alert；勾选硬停时
// 月度超限接入工具闸口拦截。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FullCostPolicy {
  pub enabled: bool,
  pub session_budget_usd: f64,
  pub monthly_budget_usd: f64,
  pub memory_unit_usd: f64,   // 每条记忆/向量月成本估算
  pub guardrail_unit_usd: f64, // 每次护栏检查成本估算
  pub warn_percent: i64,
  pub block_on_monthly: bool,
}
impl Default for FullCostPolicy {
  fn default() -> Self {
    FullCostPolicy { enabled: false, session_budget_usd: 5.0,
      monthly_budget_usd: 100.0, memory_unit_usd: 0.001,
      guardrail_unit_usd: 0.0005, warn_percent: 80,
      block_on_monthly: false }
  }
}

/// 全成本合并与预算判定（纯逻辑）。
pub fn full_cost_verdict(
  model: f64, memory: f64, guardrail: f64, budget: f64,
  warn_percent: i64,
) -> (f64, i64, &'static str) {
  let total = model + memory + guardrail;
  if budget <= 0.0 { return (total, 0, "no_budget"); }
  let percent = (total * 100.0 / budget).round() as i64;
  let level = if percent >= 100 { "alert" }
    else if percent >= warn_percent.clamp(1, 99) { "warn" }
    else { "ok" };
  (total, percent, level)
}

fn full_cost_policy(s: &Store) -> FullCostPolicy {
  setting_json(s, "full_cost_policy")
}

fn cost_since(s: &Store, since_ms: i64, policy: &FullCostPolicy)
  -> (f64, f64, f64)
{
  let model: f64 = s.conn.query_row(
    "SELECT COALESCE(SUM(cost),0) FROM token_usage \
     WHERE created_at_ms>=?1", params![since_ms], |r| r.get(0))
    .unwrap_or(0.0);
  let mem_items = count(s, "SELECT COUNT(*) FROM memories")
    + count(s, "SELECT COUNT(*) FROM kb_vectors");
  let memory = mem_items as f64 * policy.memory_unit_usd.max(0.0);
  let checks: i64 = s.conn.query_row(
    "SELECT COUNT(*) FROM tool_guard_log WHERE created_at_ms>=?1",
    params![since_ms], |r| r.get(0)).unwrap_or(0);
  (model, memory, checks as f64 * policy.guardrail_unit_usd.max(0.0))
}

fn full_cost_snapshot(s: &Store) -> serde_json::Value {
  let policy = full_cost_policy(s);
  let now = now_ms();
  let (sm, smem, sg) = cost_since(s, now - 86_400_000, &policy);
  let (mm, mmem, mg) = cost_since(s, now - 30 * 86_400_000, &policy);
  let (s_total, s_pct, s_level) = full_cost_verdict(
    sm, smem, sg, policy.session_budget_usd, policy.warn_percent);
  let (m_total, m_pct, m_level) = full_cost_verdict(
    mm, mmem, mg, policy.monthly_budget_usd, policy.warn_percent);
  serde_json::json!({
    "session": { "model": sm, "memory": smem, "guardrail": sg,
      "total": s_total, "percent": s_pct, "level": s_level },
    "monthly": { "model": mm, "memory": mmem, "guardrail": mg,
      "total": m_total, "percent": m_pct, "level": m_level },
  })
}

/// 工具闸口调用：启用+勾选硬停且月度全成本超限时拦截。
pub(crate) fn full_cost_enforce(s: &Store, tool: &str)
  -> Result<(), String>
{
  let policy = full_cost_policy(s);
  if !policy.enabled || !policy.block_on_monthly { return Ok(()); }
  let snap = full_cost_snapshot(s);
  if snap["monthly"]["level"] == "alert" {
    let detail = format!(
      "月度全成本预算超限硬停：已用 ${:.2}（{}%），工具 {tool} 拦截",
      snap["monthly"]["total"].as_f64().unwrap_or(0.0),
      snap["monthly"]["percent"]);
    log_decision(s, tool, "full_cost_block", &detail);
    return Err(detail);
  }
  Ok(())
}

fn full_cost_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy = full_cost_policy(s);
  let snap = full_cost_snapshot(s);
  Ok(serde_json::json!({
    "policy": policy, "snapshot": snap, "last": last,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "全成本预算：会话 ${:.2}（{}%，{}）· 月度 ${:.2}（{}%，{}）",
        snap["session"]["total"].as_f64().unwrap_or(0.0),
        snap["session"]["percent"], snap["session"]["level"],
        snap["monthly"]["total"].as_f64().unwrap_or(0.0),
        snap["monthly"]["percent"], snap["monthly"]["level"]),
      None => "会话+月度全成本预算未启用".to_string(),
    },
  }))
}

#[tauri::command]
pub fn agentos_full_cost_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| full_cost_value(s, None))
}

#[tauri::command]
pub fn agentos_full_cost_set(
  app: AppHandle, policy: FullCostPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "full_cost_policy", &policy)?;
    full_cost_value(s, None)
  })
}

/// 记录一次全成本快照并按级别告警留痕。
#[tauri::command]
pub fn agentos_full_cost_check(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let snap = full_cost_snapshot(s);
    s.conn.execute(
      "INSERT INTO full_cost_snapshots VALUES(?1,?2,?3,?4,?5)",
      params![uuid::Uuid::new_v4().to_string(),
              snap["session"]["total"].as_f64().unwrap_or(0.0),
              snap["monthly"]["total"].as_f64().unwrap_or(0.0),
              snap["monthly"]["level"].as_str().unwrap_or("ok"),
              now_ms()],
    ).map_err(|e| e.to_string())?;
    if snap["monthly"]["level"] != "ok"
      || snap["session"]["level"] != "ok" {
      log_decision(s, "full_cost", "budget_alert", &format!(
        "全成本告警：会话 {}%（{}）· 月度 {}%（{}）",
        snap["session"]["percent"], snap["session"]["level"],
        snap["monthly"]["percent"], snap["monthly"]["level"]));
    }
    full_cost_value(s, Some(serde_json::json!({ "note": format!(
      "全成本快照已记录：会话 ${:.2}（{}%）· 月度 ${:.2}（{}%，{}）",
      snap["session"]["total"].as_f64().unwrap_or(0.0),
      snap["session"]["percent"],
      snap["monthly"]["total"].as_f64().unwrap_or(0.0),
      snap["monthly"]["percent"], snap["monthly"]["level"]) })))
  })
}

// ---------- 5. 技能内固定工作流绑定（skill workflow 形态） ----------
// 技能声明绑定确定性工作流步骤（note:/check:/echo: 前缀），
// 输入命中触发词时直跑不推理：逐步产出并留痕；未命中不跑。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SkillWorkflowPolicy {
  pub enabled: bool,
}
impl Default for SkillWorkflowPolicy {
  fn default() -> Self { SkillWorkflowPolicy { enabled: false } }
}

/// 触发判定（纯逻辑）：任一触发词出现在输入中（大小写不敏感）。
pub fn workflow_triggered(triggers: &[String], input: &str) -> bool {
  let lower = input.to_lowercase();
  triggers.iter().any(|t| !t.is_empty()
    && lower.contains(&t.to_lowercase()))
}

/// 确定性步骤执行（纯逻辑）：note/echo 直出，check 校验输入
/// 含关键词；未知前缀报错，整单不跑。
pub fn run_workflow_steps(
  steps: &[String], input: &str,
) -> Result<Vec<String>, String> {
  let mut out = vec![];
  for (i, step) in steps.iter().enumerate() {
    let (kind, body) = step.split_once(':')
      .ok_or_else(|| format!("步骤 {} 缺少类型前缀（note:/check:/echo:）",
        i + 1))?;
    match kind.trim() {
      "note" | "echo" => out.push(format!(
        "{}. {}", i + 1, body.trim()
          .replace("{input}", input.trim()))),
      "check" => {
        let kw = body.trim();
        out.push(format!("{}. 校验「{}」：{}", i + 1, kw,
          if input.contains(kw) { "通过" } else { "未通过" }));
      }
      other => return Err(format!(
        "步骤 {} 类型 {other} 不支持（note/check/echo）", i + 1)),
    }
  }
  Ok(out)
}

fn skill_wf_policy(s: &Store) -> SkillWorkflowPolicy {
  setting_json(s, "skill_workflow_policy")
}

fn skill_wf_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy = skill_wf_policy(s);
  let mut items = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT skill_name,workflow_name,triggers,steps,runs,\
       updated_at_ms FROM skill_workflow_bindings \
       ORDER BY updated_at_ms DESC LIMIT 20",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "skillName": r.get::<_, String>(0)?,
        "workflowName": r.get::<_, String>(1)?,
        "triggers": r.get::<_, String>(2)?,
        "steps": r.get::<_, String>(3)?,
        "runs": r.get::<_, i64>(4)?,
        "updatedAtMs": r.get::<_, i64>(5)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  }
  Ok(serde_json::json!({
    "policy": policy, "items": items, "last": last,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "技能固定工作流已启用：{} 个绑定，命中触发词直跑不推理",
        items.len()),
      None => "技能内固定工作流绑定未启用".to_string(),
    },
  }))
}

/// action=bind 登记绑定；action=run 按技能名+输入直跑。
fn skill_wf_manage(
  s: &Store, action: &str, skill_name: &str, workflow_name: &str,
  triggers: &str, steps: &str, input: &str,
) -> Result<serde_json::Value, String> {
  if skill_name.trim().is_empty() {
    return Err("技能名不能为空".into());
  }
  match action {
    "bind" => {
      let step_list: Vec<String> = steps.lines()
        .map(|x| x.trim().to_string())
        .filter(|x| !x.is_empty()).collect();
      if step_list.is_empty() {
        return Err("工作流步骤不能为空（每行一步，note:/check:/echo:）"
          .into());
      }
      run_workflow_steps(&step_list, "")?; // 绑定时先校验步骤形态
      s.conn.execute(
        "INSERT INTO skill_workflow_bindings VALUES(?1,?2,?3,?4,0,?5) \
         ON CONFLICT(skill_name) DO UPDATE SET workflow_name=?2, \
         triggers=?3, steps=?4, updated_at_ms=?5",
        params![skill_name, workflow_name, triggers,
                step_list.join("\n"), now_ms()],
      ).map_err(|e| e.to_string())?;
      Ok(serde_json::json!({ "note": format!(
        "技能「{skill_name}」已绑定固定工作流「{workflow_name}」\
         （{} 步，触发词 {triggers}）", step_list.len()) }))
    }
    "run" => {
      let row: Option<(String, String, String)> = s.conn.query_row(
        "SELECT workflow_name,triggers,steps \
         FROM skill_workflow_bindings WHERE skill_name=?1",
        params![skill_name],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).ok();
      let Some((wf, trig, step_text)) = row else {
        return Ok(serde_json::json!({ "ran": false, "note": format!(
          "技能「{skill_name}」未绑定固定工作流，走正常推理") }));
      };
      if !workflow_triggered(&split_list(&trig), input) {
        return Ok(serde_json::json!({ "ran": false, "note": format!(
          "输入未命中触发词（{trig}），固定工作流「{wf}」不跑") }));
      }
      let step_list: Vec<String> = step_text.lines()
        .map(|x| x.to_string()).collect();
      let outputs = run_workflow_steps(&step_list, input)?;
      s.conn.execute(
        "UPDATE skill_workflow_bindings SET runs=runs+1 \
         WHERE skill_name=?1", params![skill_name],
      ).map_err(|e| e.to_string())?;
      log_decision(s, "skill_workflow", "direct_run", &format!(
        "技能「{skill_name}」固定工作流「{wf}」直跑 {} 步（不推理）",
        outputs.len()));
      Ok(serde_json::json!({ "ran": true, "outputs": outputs,
        "note": format!("固定工作流「{wf}」直跑完成（不推理）：\n{}",
          outputs.join("\n")) }))
    }
    _ => Err("action 须为 bind 或 run".into()),
  }
}

#[tauri::command]
pub fn agentos_skill_workflow_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| skill_wf_value(s, None))
}

#[tauri::command]
pub fn agentos_skill_workflow_set(
  app: AppHandle, policy: SkillWorkflowPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "skill_workflow_policy", &policy)?;
    skill_wf_value(s, None)
  })
}

#[tauri::command]
pub fn agentos_skill_workflow_manage(
  app: AppHandle, action: String, skill_name: String,
  workflow_name: String, triggers: String, steps: String,
  input: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = skill_wf_manage(s, &action, &skill_name,
      &workflow_name, &triggers, &steps, &input)?;
    skill_wf_value(s, Some(last))
  })
}

// ---------- 6. 长期失败洞察追踪（failure insight 形态） ----------
// 失败节点按归一化签名分组为同名同 ID 的长期洞察，跨变更
// （提示/工具/模型）快照对比涨跌，不随单次运行消失。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FailureInsightPolicy {
  pub enabled: bool,
  pub min_count: i64,
}
impl Default for FailureInsightPolicy {
  fn default() -> Self {
    FailureInsightPolicy { enabled: false, min_count: 2 }
  }
}

/// 失败签名归一化（纯逻辑）：小写、去数字与空白，稳定分组。
pub fn failure_signature(title: &str) -> String {
  let mut out = String::new();
  for c in title.chars() {
    if c.is_ascii_digit() || c.is_whitespace() { continue; }
    out.extend(c.to_lowercase());
  }
  out.chars().take(60).collect()
}

/// 洞察稳定 ID（纯逻辑）：签名哈希短码，同名同 ID。
pub fn insight_id(signature: &str) -> String {
  format!("fi-{}", &super::round5::sha256_hex(signature)[..12])
}

/// 涨跌判定（纯逻辑）。
pub fn insight_trend(prev: i64, now: i64) -> &'static str {
  if prev <= 0 { "new" }
  else if now > prev { "rising" }
  else if now < prev { "falling" }
  else { "flat" }
}

fn failure_insight_policy(s: &Store) -> FailureInsightPolicy {
  setting_json(s, "failure_insight_policy")
}

fn failure_insight_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy = failure_insight_policy(s);
  let mut items = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT insight_id,name,current_count,prev_count,trend,\
       change_ref,updated_at_ms FROM failure_insights \
       ORDER BY current_count DESC LIMIT 20",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "insightId": r.get::<_, String>(0)?,
        "name": r.get::<_, String>(1)?,
        "currentCount": r.get::<_, i64>(2)?,
        "prevCount": r.get::<_, i64>(3)?,
        "trend": r.get::<_, String>(4)?,
        "changeRef": r.get::<_, String>(5)?,
        "updatedAtMs": r.get::<_, i64>(6)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  }
  Ok(serde_json::json!({
    "policy": policy, "items": items, "last": last,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "长期失败洞察已启用：{} 条洞察（同名同 ID，跨变更看涨跌）",
        items.len()),
      None => "长期失败洞察追踪未启用".to_string(),
    },
  }))
}

/// 快照：失败节点分组计数，与上次快照对比涨跌并记变更引用。
fn failure_insight_snapshot(
  s: &Store, change_ref: &str,
) -> Result<serde_json::Value, String> {
  let policy = failure_insight_policy(s);
  let mut groups: std::collections::BTreeMap<String, (String, i64)> =
    Default::default();
  {
    let mut stmt = s.conn.prepare(
      "SELECT title FROM task_nodes WHERE status='failed'",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(0))
      .map_err(|e| e.to_string())?;
    for row in rows {
      let title = row.map_err(|e| e.to_string())?;
      let sig = failure_signature(&title);
      if sig.is_empty() { continue; }
      let e = groups.entry(sig).or_insert((title, 0));
      e.1 += 1;
    }
  }
  let mut rising = 0i64;
  let mut tracked = 0i64;
  for (sig, (name, cnt)) in &groups {
    if *cnt < policy.min_count.max(1) { continue; }
    let id = insight_id(sig);
    let prev: i64 = s.conn.query_row(
      "SELECT current_count FROM failure_insights WHERE insight_id=?1",
      params![id], |r| r.get(0)).unwrap_or(0);
    let trend = insight_trend(prev, *cnt);
    if trend == "rising" { rising += 1; }
    s.conn.execute(
      "INSERT INTO failure_insights VALUES(?1,?2,?3,?4,?5,?6,?7) \
       ON CONFLICT(insight_id) DO UPDATE SET name=?2, \
       current_count=?3, prev_count=?4, trend=?5, change_ref=?6, \
       updated_at_ms=?7",
      params![id, name, cnt, prev, trend, change_ref, now_ms()],
    ).map_err(|e| e.to_string())?;
    tracked += 1;
  }
  if rising > 0 {
    log_decision(s, "failure_insight", "rising", &format!(
      "{rising} 条失败洞察在涨（变更引用 {change_ref}）"));
  }
  Ok(serde_json::json!({ "tracked": tracked, "rising": rising,
    "note": format!("失败洞察快照完成：追踪 {tracked} 条，\
      其中上涨 {rising} 条（变更引用 {change_ref}）") }))
}

#[tauri::command]
pub fn agentos_failure_insight_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| failure_insight_value(s, None))
}

#[tauri::command]
pub fn agentos_failure_insight_set(
  app: AppHandle, policy: FailureInsightPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "failure_insight_policy", &policy)?;
    failure_insight_value(s, None)
  })
}

#[tauri::command]
pub fn agentos_failure_insight_snapshot(
  app: AppHandle, change_ref: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = failure_insight_snapshot(s, &change_ref)?;
    failure_insight_value(s, Some(last))
  })
}

// ---------- 7. 沙箱硬边界登记（sandbox boundary 形态） ----------
// agent 执行边界（路径前缀/网络域名/工具清单）登记，工具
// 闸口按默认边界（agent='*'）校验：越界尝试审计留痕，
// mode=block 时拦截，mode=warn 时只记录。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SandboxBoundaryPolicy {
  pub enabled: bool,
  pub mode: String, // block | warn
}
impl Default for SandboxBoundaryPolicy {
  fn default() -> Self {
    SandboxBoundaryPolicy { enabled: false, mode: "block".into() }
  }
}

/// 边界校验（纯逻辑）：清单为空表示该维不限制；返回越界原因。
pub fn boundary_violation(
  allowed_paths: &[String], allowed_hosts: &[String],
  allowed_tools: &[String], tool: &str,
  path: Option<&str>, host: Option<&str>,
) -> Option<String> {
  if !allowed_tools.is_empty()
    && !allowed_tools.iter().any(|t| t == tool) {
    return Some(format!("工具 {tool} 不在沙箱允许清单"));
  }
  if let Some(p) = path {
    if !allowed_paths.is_empty()
      && !allowed_paths.iter().any(|a| p.starts_with(a.as_str())) {
      return Some(format!("路径 {p} 越出沙箱边界"));
    }
  }
  if let Some(h) = host {
    if !allowed_hosts.is_empty()
      && !allowed_hosts.iter().any(|a| h == a
        || h.ends_with(&format!(".{a}"))) {
      return Some(format!("域名 {h} 越出沙箱边界"));
    }
  }
  None
}

fn sandbox_policy(s: &Store) -> SandboxBoundaryPolicy {
  setting_json(s, "sandbox_boundary_policy")
}

/// 工具闸口调用：默认边界校验，越界审计，block 模式拦截。
pub(crate) fn sandbox_boundary_enforce(
  s: &Store, tool: &str, path: Option<&str>, url: Option<&str>,
) -> Result<(), String> {
  let policy = sandbox_policy(s);
  if !policy.enabled { return Ok(()); }
  let row: Option<(String, String, String)> = s.conn.query_row(
    "SELECT allowed_paths,allowed_hosts,allowed_tools \
     FROM sandbox_boundaries WHERE agent_id='*'",
    [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).ok();
  let Some((paths, hosts, tools)) = row else { return Ok(()) };
  let host = url.and_then(|u| {
    u.split("://").nth(1)
      .map(|rest| rest.split(['/', ':', '?']).next()
        .unwrap_or("").to_string())
  });
  if let Some(reason) = boundary_violation(
    &split_list(&paths), &split_list(&hosts), &split_list(&tools),
    tool, path, host.as_deref(),
  ) {
    let _ = s.conn.execute(
      "INSERT INTO sandbox_violations VALUES(?1,?2,?3,?4,?5)",
      params![uuid::Uuid::new_v4().to_string(), "*", tool, reason,
              now_ms()]);
    log_decision(s, tool, "sandbox_violation", &reason);
    if policy.mode != "warn" {
      return Err(format!("沙箱硬边界拦截：{reason}"));
    }
  }
  Ok(())
}

fn sandbox_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy = sandbox_policy(s);
  let mut items = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT agent_id,allowed_paths,allowed_hosts,allowed_tools,\
       updated_at_ms FROM sandbox_boundaries \
       ORDER BY updated_at_ms DESC LIMIT 20",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "agentId": r.get::<_, String>(0)?,
        "allowedPaths": r.get::<_, String>(1)?,
        "allowedHosts": r.get::<_, String>(2)?,
        "allowedTools": r.get::<_, String>(3)?,
        "updatedAtMs": r.get::<_, i64>(4)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  }
  let violations = count(s, "SELECT COUNT(*) FROM sandbox_violations");
  Ok(serde_json::json!({
    "policy": policy, "items": items, "violations": violations,
    "last": last,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "沙箱硬边界已启用（模式 {}）：{} 条边界登记，越界尝试 {} 次",
        policy.mode, items.len(), violations),
      None => "沙箱硬边界登记未启用".to_string(),
    },
  }))
}

#[tauri::command]
pub fn agentos_sandbox_boundary_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| sandbox_value(s, None))
}

#[tauri::command]
pub fn agentos_sandbox_boundary_set(
  app: AppHandle, policy: SandboxBoundaryPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "sandbox_boundary_policy", &policy)?;
    sandbox_value(s, None)
  })
}

#[tauri::command]
pub fn agentos_sandbox_boundary_register(
  app: AppHandle, agent_id: String, allowed_paths: String,
  allowed_hosts: String, allowed_tools: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let agent = if agent_id.trim().is_empty() { "*".to_string() }
      else { agent_id.clone() };
    s.conn.execute(
      "INSERT INTO sandbox_boundaries VALUES(?1,?2,?3,?4,?5) \
       ON CONFLICT(agent_id) DO UPDATE SET allowed_paths=?2, \
       allowed_hosts=?3, allowed_tools=?4, updated_at_ms=?5",
      params![agent, allowed_paths, allowed_hosts, allowed_tools,
              now_ms()],
    ).map_err(|e| e.to_string())?;
    log_decision(s, "sandbox_boundary", "register", &format!(
      "登记沙箱边界 {agent}：路径 {allowed_paths} · 域名 \
       {allowed_hosts} · 工具 {allowed_tools}"));
    sandbox_value(s, Some(serde_json::json!({ "note": format!(
      "沙箱边界已登记（{agent}）：路径/域名/工具清单已生效\
       （启用时闸口校验）") })))
  })
}

#[cfg(test)]
mod tests24 {
  use super::*;

  #[test]
  fn identity_scope_wildcards_and_audit() {
    assert!(scope_allowed(&["tool:file_read".into()], "tool:file_read"));
    assert!(scope_allowed(&["tool:*".into()], "tool:file_write"));
    assert!(!scope_allowed(&["tool:file_read".into()], "tool:shell"));
    assert!(scope_allowed(&["*".into()], "anything"));
    let s = Store::open_memory().unwrap();
    identity_manage(&s, "register", "agent-a", "agent",
      "tool:file_read, kb:read", "mary", "", "").unwrap();
    let ok = identity_manage(&s, "audit", "agent-a", "", "", "",
      "读文件", "tool:file_read").unwrap();
    assert_eq!(ok["allowed"], true);
    assert_eq!(ok["actorKind"], "agent");
    let no = identity_manage(&s, "audit", "agent-a", "", "", "",
      "跑命令", "tool:shell").unwrap();
    assert_eq!(no["allowed"], false);
    let unknown = identity_manage(&s, "audit", "ghost", "", "", "",
      "读文件", "tool:file_read").unwrap();
    assert_eq!(unknown["allowed"], false); // 默认拒绝未知身份
  }

  #[test]
  fn redteam_schedule_due_and_delta() {
    assert!(redteam_due(0, 1000, 24));
    assert!(!redteam_due(1000, 1000 + 3600_000, 24));
    assert!(redteam_due(1000, 1000 + 25 * 3600_000, 24));
    let s = Store::open_memory().unwrap();
    let first = redteam_sched_run(&s, false).unwrap();
    assert_eq!(first["ran"], true);
    let second = redteam_sched_run(&s, false).unwrap();
    assert_eq!(second["ran"], false); // 未到期不跑
    let forced = redteam_sched_run(&s, true).unwrap();
    assert_eq!(forced["ran"], true);
    assert_eq!(forced["deltaPercent"], 0.0); // 同探针集无涨跌
  }

  #[test]
  fn reviewer_down_blocks_high_risk_only() {
    let p = ReviewerDownPolicy { enabled: true, ..Default::default() };
    assert!(reviewer_down_blocks(&p, false, "shell_exec"));
    assert!(!reviewer_down_blocks(&p, false, "file_read"));
    assert!(!reviewer_down_blocks(&p, true, "shell_exec"));
    let allow = ReviewerDownPolicy { enabled: true,
      mode: "allow".into(), ..Default::default() };
    assert!(!reviewer_down_blocks(&allow, false, "shell_exec"));
    let all = ReviewerDownPolicy { enabled: true,
      mode: "stop_all".into(), ..Default::default() };
    assert!(reviewer_down_blocks(&all, false, "file_read"));
    // 闸口：启用+无心跳=不可达，高风险拦截、低风险放行
    let s = Store::open_memory().unwrap();
    setting_json_set(&s, "reviewer_down_policy", &p).unwrap();
    assert!(reviewer_down_enforce(&s, "shell_exec").is_err());
    assert!(reviewer_down_enforce(&s, "file_read").is_ok());
    s.conn.execute(
      "INSERT INTO reviewer_heartbeats VALUES('h1',1,'ok',?1)",
      params![now_ms()]).unwrap();
    assert!(reviewer_down_enforce(&s, "shell_exec").is_ok());
  }

  #[test]
  fn full_cost_merges_three_kinds() {
    let (total, pct, level) =
      full_cost_verdict(60.0, 10.0, 10.0, 100.0, 80);
    assert_eq!(total, 80.0);
    assert_eq!(pct, 80);
    assert_eq!(level, "warn");
    assert_eq!(full_cost_verdict(90.0, 20.0, 0.0, 100.0, 80).2,
      "alert");
    assert_eq!(full_cost_verdict(1.0, 0.0, 0.0, 0.0, 80).2,
      "no_budget");
    let s = Store::open_memory().unwrap();
    s.conn.execute(
      "INSERT INTO token_usage VALUES('t1','g1','n1',10,10,2.5,0,?1)",
      params![now_ms()]).unwrap();
    let snap = full_cost_snapshot(&s);
    assert_eq!(snap["monthly"]["model"], 2.5);
    assert_eq!(snap["session"]["model"], 2.5);
  }

  #[test]
  fn skill_workflow_direct_run() {
    assert!(workflow_triggered(&["周报".into()], "生成本周周报"));
    assert!(!workflow_triggered(&["周报".into()], "写首诗"));
    let steps = vec!["note:汇总 {input}".to_string(),
      "check:周报".to_string()];
    let out = run_workflow_steps(&steps, "本周周报").unwrap();
    assert_eq!(out.len(), 2);
    assert!(out[1].contains("通过"));
    assert!(run_workflow_steps(&["shell:rm".into()], "").is_err());
    let s = Store::open_memory().unwrap();
    skill_wf_manage(&s, "bind", "报表技能", "周报流程", "周报",
      "note:汇总 {input}\ncheck:周报", "").unwrap();
    let ran = skill_wf_manage(&s, "run", "报表技能", "", "", "",
      "生成周报").unwrap();
    assert_eq!(ran["ran"], true);
    let miss = skill_wf_manage(&s, "run", "报表技能", "", "", "",
      "写首诗").unwrap();
    assert_eq!(miss["ran"], false);
  }

  #[test]
  fn failure_insight_stable_id_and_trend() {
    assert_eq!(failure_signature("节点 12 失败"), "节点失败");
    assert_eq!(insight_id("节点失败"), insight_id("节点失败"));
    assert_ne!(insight_id("a"), insight_id("b"));
    assert_eq!(insight_trend(0, 3), "new");
    assert_eq!(insight_trend(2, 5), "rising");
    assert_eq!(insight_trend(5, 2), "falling");
    assert_eq!(insight_trend(3, 3), "flat");
    let s = Store::open_memory().unwrap();
    for i in 0..3 {
      s.conn.execute(
        "INSERT INTO task_nodes VALUES(?1,'g1','抓取 9 失败','agent',\
         '','','','[]','failed',0,1,'',0)",
        params![format!("n{i}")]).unwrap();
    }
    let first = failure_insight_snapshot(&s, "prompt-v1").unwrap();
    assert_eq!(first["tracked"], 1);
    s.conn.execute(
      "INSERT INTO task_nodes VALUES('n9','g1','抓取 3 失败','agent',\
       '','','','[]','failed',0,1,'',0)", []).unwrap();
    let second = failure_insight_snapshot(&s, "model-v2").unwrap();
    assert_eq!(second["rising"], 1); // 同 ID 跨变更看涨
  }

  #[test]
  fn sandbox_boundary_blocks_escape() {
    let paths = vec!["/workspace".to_string()];
    let hosts = vec!["example.com".to_string()];
    let tools = vec!["file_read".to_string()];
    assert!(boundary_violation(&paths, &hosts, &tools,
      "file_read", Some("/workspace/a.txt"),
      Some("api.example.com")).is_none());
    assert!(boundary_violation(&paths, &hosts, &tools,
      "file_read", Some("/etc/passwd"), None).is_some());
    assert!(boundary_violation(&paths, &hosts, &tools,
      "shell_exec", None, None).is_some());
    assert!(boundary_violation(&paths, &hosts, &tools,
      "file_read", None, Some("evil.com")).is_some());
    assert!(boundary_violation(&[], &[], &[], "anything",
      Some("/etc"), Some("x.com")).is_none()); // 空清单不限制
    let s = Store::open_memory().unwrap();
    setting_json_set(&s, "sandbox_boundary_policy",
      &SandboxBoundaryPolicy { enabled: true, mode: "block".into() })
      .unwrap();
    s.conn.execute(
      "INSERT INTO sandbox_boundaries VALUES('*','/workspace','','',?1)",
      params![now_ms()]).unwrap();
    assert!(sandbox_boundary_enforce(&s, "file_read",
      Some("/etc/passwd"), None).is_err());
    assert!(sandbox_boundary_enforce(&s, "file_read",
      Some("/workspace/a"), None).is_ok());
    assert_eq!(count(&s, "SELECT COUNT(*) FROM sandbox_violations"), 1);
  }
}

// ---------- §28-1 服务暂停开关（incident suspend 形态） ----------
// 按服务（MCP/模型/工具前缀）暂停/恢复而不改权限配置，
// 事故时一键停单个服务，工具闸口真实拦截（启用时）。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ServiceSuspendPolicy {
  pub enabled: bool,
}
impl Default for ServiceSuspendPolicy {
  fn default() -> Self { ServiceSuspendPolicy { enabled: false } }
}

/// 工具是否命中已暂停服务（纯逻辑）：服务名子串匹配。
pub fn suspended_match(suspended: &[String], tool: &str) -> Option<String> {
  let t = tool.to_lowercase();
  suspended.iter()
    .find(|svc| !svc.is_empty() && t.contains(&svc.to_lowercase()))
    .cloned()
}

fn suspend_policy(s: &Store) -> ServiceSuspendPolicy {
  setting_json(s, "service_suspend_policy")
}

pub(crate) fn service_suspend_enforce(
  s: &Store, tool: &str,
) -> Result<(), String> {
  if !suspend_policy(s).enabled { return Ok(()); }
  let mut suspended = vec![];
  if let Ok(mut stmt) = s.conn.prepare(
    "SELECT service FROM service_suspensions WHERE suspended=1") {
    if let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) {
      for row in rows.flatten() { suspended.push(row); }
    }
  }
  if let Some(svc) = suspended_match(&suspended, tool) {
    let detail = format!(
      "服务暂停开关：服务 {svc} 已暂停（权限未改），工具 {tool} 拦截");
    log_decision(s, tool, "service_suspended_block", &detail);
    return Err(detail);
  }
  Ok(())
}

fn suspend_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy = suspend_policy(s);
  let mut items = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT service,kind,suspended,reason,updated_at_ms \
       FROM service_suspensions ORDER BY updated_at_ms DESC LIMIT 20",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "service": r.get::<_, String>(0)?,
        "kind": r.get::<_, String>(1)?,
        "suspended": r.get::<_, i64>(2)? == 1,
        "reason": r.get::<_, String>(3)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  }
  let active = items.iter()
    .filter(|i| i["suspended"] == true).count();
  Ok(serde_json::json!({
    "policy": policy, "items": items, "last": last,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "服务暂停开关已启用：{active} 个服务暂停中（权限配置未改）"),
      None => "服务暂停开关未启用".to_string(),
    },
  }))
}

#[tauri::command]
pub fn agentos_service_suspend_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| suspend_value(s, None))
}

#[tauri::command]
pub fn agentos_service_suspend_set(
  app: AppHandle, policy: ServiceSuspendPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "service_suspend_policy", &policy)?;
    suspend_value(s, None)
  })
}

#[tauri::command]
pub fn agentos_service_suspend_manage(
  app: AppHandle, service: String, kind: String,
  suspended: bool, reason: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    if service.trim().is_empty() {
      return Err("服务名不能为空".into());
    }
    s.conn.execute(
      "INSERT INTO service_suspensions VALUES(?1,?2,?3,?4,?5) \
       ON CONFLICT(service) DO UPDATE SET kind=?2, suspended=?3, \
       reason=?4, updated_at_ms=?5",
      params![service, kind, suspended as i64, reason, now_ms()],
    ).map_err(|e| e.to_string())?;
    log_decision(s, "service_suspend",
      if suspended { "suspend" } else { "resume" },
      &format!("服务 {service} {}：{reason}",
        if suspended { "已暂停" } else { "已恢复" }));
    suspend_value(s, Some(serde_json::json!({ "note": format!(
      "服务 {service} 已{}（权限配置未改）",
      if suspended { "暂停" } else { "恢复" }) })))
  })
}

// ---------- §28-2 规则冲突与缺口检查（rule reasoning 形态） ----------
// 政策规则（allow/deny + 作用域）在强制前做自动检查：
// 同作用域 allow+deny 冲突、通配 deny 遮蔽 allow、重复规则、
// 只有 deny 无 allow 的缺口提示。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RuleConflictPolicy {
  pub enabled: bool,
}
impl Default for RuleConflictPolicy {
  fn default() -> Self { RuleConflictPolicy { enabled: false } }
}

/// 解析规则行 `allow|deny 作用域`（纯逻辑）。
pub fn parse_rules(raw: &str) -> Vec<(bool, String)> {
  raw.lines().filter_map(|line| {
    let mut parts = line.trim().splitn(2, char::is_whitespace);
    let verb = parts.next()?.to_lowercase();
    let scope = parts.next()?.trim().to_string();
    if scope.is_empty() { return None; }
    match verb.as_str() {
      "allow" => Some((true, scope)),
      "deny" => Some((false, scope)),
      _ => None,
    }
  }).collect()
}

/// 冲突/缺口检查（纯逻辑），返回问题清单。
pub fn rule_conflicts(rules: &[(bool, String)]) -> Vec<String> {
  let mut issues = vec![];
  for (i, (allow_a, scope_a)) in rules.iter().enumerate() {
    for (allow_b, scope_b) in rules.iter().skip(i + 1) {
      if scope_a == scope_b && allow_a != allow_b {
        issues.push(format!(
          "冲突：作用域 {scope_a} 同时 allow 与 deny"));
      } else if scope_a == scope_b {
        issues.push(format!("重复：{} {scope_a} 出现多次",
          if *allow_a { "allow" } else { "deny" }));
      }
    }
    // 通配 deny 遮蔽具体 allow
    if *allow_a {
      for (allow_b, scope_b) in rules {
        if !allow_b && scope_b.ends_with(":*")
          && scope_a.starts_with(&scope_b[..scope_b.len() - 1])
          && scope_a != scope_b {
          issues.push(format!(
            "遮蔽：deny {scope_b} 覆盖 allow {scope_a}"));
        }
      }
    }
  }
  let has_allow = rules.iter().any(|(a, _)| *a);
  let has_deny = rules.iter().any(|(a, _)| !*a);
  if has_deny && !has_allow {
    issues.push("缺口：只有 deny 无 allow，全部动作将被拒".into());
  }
  if rules.is_empty() {
    issues.push("缺口：规则集为空，无任何政策覆盖".into());
  }
  issues.sort();
  issues.dedup();
  issues
}

fn rule_conflict_policy(s: &Store) -> RuleConflictPolicy {
  setting_json(s, "rule_conflict_policy")
}

fn rule_conflict_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy = rule_conflict_policy(s);
  let mut items = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT rule_count,issue_count,issues,created_at_ms \
       FROM rule_conflict_checks ORDER BY created_at_ms DESC LIMIT 10",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "ruleCount": r.get::<_, i64>(0)?,
        "issueCount": r.get::<_, i64>(1)?,
        "issues": r.get::<_, String>(2)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  }
  Ok(serde_json::json!({
    "policy": policy, "items": items, "last": last,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "规则冲突检查已启用：已检查 {} 次，强制前先查冲突/缺口",
        items.len()),
      None => "规则冲突与缺口检查未启用".to_string(),
    },
  }))
}

#[tauri::command]
pub fn agentos_rule_conflict_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| rule_conflict_value(s, None))
}

#[tauri::command]
pub fn agentos_rule_conflict_set(
  app: AppHandle, policy: RuleConflictPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "rule_conflict_policy", &policy)?;
    rule_conflict_value(s, None)
  })
}

#[tauri::command]
pub fn agentos_rule_conflict_check(
  app: AppHandle, rules: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let parsed = parse_rules(&rules.replace(';', "\n"));
    let issues = rule_conflicts(&parsed);
    s.conn.execute(
      "INSERT INTO rule_conflict_checks VALUES(?1,?2,?3,?4,?5)",
      params![uuid::Uuid::new_v4().to_string(), parsed.len() as i64,
              issues.len() as i64, issues.join("\n"), now_ms()],
    ).map_err(|e| e.to_string())?;
    rule_conflict_value(s, Some(serde_json::json!({
      "issues": issues,
      "note": if issues.is_empty() {
        format!("规则检查通过：{} 条规则无冲突/缺口", parsed.len())
      } else {
        format!("规则检查发现 {} 个问题：\n{}", issues.len(),
          issues.join("\n"))
      },
    })))
  })
}

// ---------- §28-3 按 agent/provider 成本归因（cost ROI 形态） ----------
// 成本按 provider（agent 渠道）归因：节点成本、成功/失败数、
// 单次成功成本与成本占比，显形贵而低效的渠道。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CostAttributionPolicy {
  pub enabled: bool,
  pub warn_cost_per_success_usd: f64,
}
impl Default for CostAttributionPolicy {
  fn default() -> Self {
    CostAttributionPolicy { enabled: false,
      warn_cost_per_success_usd: 1.0 }
  }
}

/// 单次成功成本与占比（纯逻辑）。
pub fn cost_per_success(total_cost: f64, successes: i64) -> f64 {
  if successes <= 0 { 0.0 } else { total_cost / successes as f64 }
}

pub fn cost_share_percent(part: f64, total: f64) -> i64 {
  if total <= 0.0 { 0 }
  else { (part * 100.0 / total).round() as i64 }
}

fn cost_attr_policy(s: &Store) -> CostAttributionPolicy {
  setting_json(s, "cost_attribution_policy")
}

fn cost_attr_rows(s: &Store) -> Result<Vec<serde_json::Value>, String> {
  let policy = cost_attr_policy(s);
  let total: f64 = s.conn.query_row(
    "SELECT COALESCE(SUM(cost),0) FROM task_nodes", [],
    |r| r.get(0)).unwrap_or(0.0);
  let mut items = vec![];
  let mut stmt = s.conn.prepare(
    "SELECT COALESCE(NULLIF(provider_id,''),'未标注') AS p, \
     COUNT(*), SUM(CASE WHEN status='done' THEN 1 ELSE 0 END), \
     SUM(CASE WHEN status='failed' THEN 1 ELSE 0 END), \
     COALESCE(SUM(cost),0) FROM task_nodes GROUP BY p \
     ORDER BY SUM(cost) DESC LIMIT 20",
  ).map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| {
    let cost = r.get::<_, f64>(4)?;
    let done = r.get::<_, i64>(2)?;
    let cps = cost_per_success(cost, done);
    Ok(serde_json::json!({
      "provider": r.get::<_, String>(0)?,
      "nodes": r.get::<_, i64>(1)?, "done": done,
      "failed": r.get::<_, i64>(3)?, "cost": cost,
      "costPerSuccess": cps,
      "sharePercent": cost_share_percent(cost, total),
      "expensive": policy.warn_cost_per_success_usd > 0.0
        && cps > policy.warn_cost_per_success_usd,
    }))
  }).map_err(|e| e.to_string())?;
  for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  Ok(items)
}

fn cost_attr_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy = cost_attr_policy(s);
  let items = cost_attr_rows(s)?;
  let expensive = items.iter()
    .filter(|i| i["expensive"] == true).count();
  Ok(serde_json::json!({
    "policy": policy, "items": items, "last": last,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "成本归因已启用：{} 个 provider 渠道，{} 个单次成功成本超 ${:.2}",
        items.len(), expensive, policy.warn_cost_per_success_usd),
      None => "按 agent/provider 成本归因未启用".to_string(),
    },
  }))
}

#[tauri::command]
pub fn agentos_cost_attribution_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| cost_attr_value(s, None))
}

#[tauri::command]
pub fn agentos_cost_attribution_set(
  app: AppHandle, policy: CostAttributionPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "cost_attribution_policy", &policy)?;
    cost_attr_value(s, None)
  })
}

/// 扫描归因并对贵渠道告警留痕。
#[tauri::command]
pub fn agentos_cost_attribution_scan(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let items = cost_attr_rows(s)?;
    let expensive: Vec<String> = items.iter()
      .filter(|i| i["expensive"] == true)
      .map(|i| format!("{}（单次成功 ${:.2}）", i["provider"],
        i["costPerSuccess"].as_f64().unwrap_or(0.0))).collect();
    if !expensive.is_empty() {
      log_decision(s, "cost_attribution", "expensive_channel",
        &format!("贵渠道：{}", expensive.join("、")));
    }
    cost_attr_value(s, Some(serde_json::json!({ "note": format!(
      "成本归因扫描完成：{} 个渠道{}",
      items.len(),
      if expensive.is_empty() { "，无超阈值渠道".to_string() }
      else { format!("，贵渠道 {}", expensive.join("、")) }) })))
  })
}

#[cfg(test)]
mod tests28 {
  use super::*;

  #[test]
  fn service_suspend_blocks_and_resumes() {
    assert_eq!(suspended_match(&["mcp-search".into()],
      "mcp-search_query").as_deref(), Some("mcp-search"));
    assert!(suspended_match(&["mcp-search".into()],
      "file_read").is_none());
    let s = Store::open_memory().unwrap();
    setting_json_set(&s, "service_suspend_policy",
      &ServiceSuspendPolicy { enabled: true }).unwrap();
    s.conn.execute(
      "INSERT INTO service_suspensions VALUES('mcp-search','mcp',1,\
       '事故',?1)", params![now_ms()]).unwrap();
    assert!(service_suspend_enforce(&s, "mcp-search_query").is_err());
    assert!(service_suspend_enforce(&s, "file_read").is_ok());
    s.conn.execute(
      "UPDATE service_suspensions SET suspended=0", []).unwrap();
    assert!(service_suspend_enforce(&s, "mcp-search_query").is_ok());
  }

  #[test]
  fn rule_conflict_detection() {
    let rules = parse_rules(
      "allow tool:file_read\ndeny tool:file_read\n\
       deny tool:*\nallow tool:shell");
    let issues = rule_conflicts(&rules);
    assert!(issues.iter().any(|i| i.contains("冲突")));
    assert!(issues.iter().any(|i| i.contains("遮蔽")));
    assert!(rule_conflicts(&parse_rules("deny tool:shell"))
      .iter().any(|i| i.contains("缺口")));
    assert!(rule_conflicts(&parse_rules(
      "allow tool:file_read\ndeny tool:shell")).is_empty());
    assert_eq!(parse_rules("bogus x\nallow a:b").len(), 1);
  }

  #[test]
  fn cost_attribution_per_success() {
    assert_eq!(cost_per_success(10.0, 4), 2.5);
    assert_eq!(cost_per_success(10.0, 0), 0.0);
    assert_eq!(cost_share_percent(30.0, 100.0), 30);
    assert_eq!(cost_share_percent(1.0, 0.0), 0);
    let s = Store::open_memory().unwrap();
    s.conn.execute(
      "INSERT INTO task_nodes VALUES('n1','g1','a','agent','','prov-a',\
       '','[]','done',0,1,'',6.0)", []).unwrap();
    s.conn.execute(
      "INSERT INTO task_nodes VALUES('n2','g1','b','agent','','prov-a',\
       '','[]','failed',0,1,'',4.0)", []).unwrap();
    let rows = cost_attr_rows(&s).unwrap();
    assert_eq!(rows[0]["provider"], "prov-a");
    assert_eq!(rows[0]["costPerSuccess"], 10.0);
    assert_eq!(rows[0]["sharePercent"], 100);
  }
}
