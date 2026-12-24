//! 第十八轮（2026-12-24，§21 候选 4-10 七项全做）：决策
//! fail-closed 模式、委托信任天花板、SIEM CloudEvents 导出、
//! 法规映射证据包（OWASP ASI01-10）、审批随状态持久化回放、
//! 状态历史确定性对比、兼容性承诺登记。只借功能形态（OWASP
//! ACS fail-closed、Microsoft 治理工具包委托天花板/SIEM/法规
//! 映射、Agents SDK 审批随状态恢复、CrewAI flow 状态对比、
//! LangGraph 1.x 兼容承诺），不复制外部代码；新命令同步
//! lib.rs/build.rs/capabilities 三处。
use super::round17::behavior_trust_score;
use super::store::{now_ms, Store};
use super::with_store;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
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

/// epoch ms → RFC3339 UTC（纯逻辑，civil-from-days 算法）。
pub fn rfc3339_utc(ms: i64) -> String {
  let secs = ms.div_euclid(1000);
  let days = secs.div_euclid(86_400);
  let tod = secs.rem_euclid(86_400);
  let (h, mi, sec) = (tod / 3600, (tod % 3600) / 60, tod % 60);
  let z = days + 719_468;
  let era = z.div_euclid(146_097);
  let doe = z.rem_euclid(146_097);
  let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
  let y = yoe + era * 400;
  let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  let mp = (5 * doy + 2) / 153;
  let d = doy - (153 * mp + 2) / 5 + 1;
  let m = if mp < 10 { mp + 3 } else { mp - 9 };
  let year = if m <= 2 { y + 1 } else { y };
  format!("{year:04}-{m:02}-{d:02}T{h:02}:{mi:02}:{sec:02}Z")
}

// ---------- 1. 决策 fail-closed 模式（ACS 形态） ----------
// 护栏判定异常默认 deny 并留痕：①关键闸口策略 JSON 损坏时
// setting_json 会静默回落默认（多为 disabled）= fail-open，
// 本模式检出损坏策略并拦截工具调用；②闸口链 panic 时
// round12 enforce_tool_call 用 catch_unwind 捕获，启用时
// 转 deny+留痕，未启用时恢复 panic（不改变原行为）。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FailClosedPolicy {
  pub enabled: bool,
  pub deny_on_corrupt_policy: bool,
  pub deny_on_panic: bool,
}
impl Default for FailClosedPolicy {
  fn default() -> Self {
    FailClosedPolicy { enabled: false,
      deny_on_corrupt_policy: true, deny_on_panic: true }
  }
}

/// 纳入 fail-closed 校验的关键闸口策略键。
pub const FAIL_CLOSED_POLICY_KEYS: &[&str] = &[
  "kill_switch_policy", "tool_guard_policy", "tool_scope_policy",
  "tool_allowlist_policy", "delegation_policy", "action_tier_policy",
  "circuit_policy", "egress_policy", "intent_policy",
  "param_contract_policy", "trust_score_policy", "tool_rate_policy",
];

/// 策略原文是否损坏（纯逻辑）：存在但不是 JSON 对象即损坏。
pub fn policy_raw_corrupt(raw: Option<&str>) -> bool {
  match raw {
    None => false,
    Some(text) => !matches!(
      serde_json::from_str::<serde_json::Value>(text),
      Ok(serde_json::Value::Object(_))),
  }
}

/// fail-closed 判定（纯逻辑）：启用且有损坏策略/判定异常 → deny。
pub fn fail_closed_verdict(
  enabled: bool, corrupt: &[String], decision_error: bool,
) -> &'static str {
  if enabled && (!corrupt.is_empty() || decision_error) {
    "deny"
  } else {
    "allow"
  }
}

pub(crate) fn fail_closed_policy(s: &Store) -> FailClosedPolicy {
  setting_json(s, "fail_closed_policy")
}

fn corrupt_policies(s: &Store) -> Vec<String> {
  FAIL_CLOSED_POLICY_KEYS.iter()
    .filter(|key| policy_raw_corrupt(
      super::extra::setting_get(s, key).as_deref()))
    .map(|key| key.to_string()).collect()
}

fn fail_closed_value(s: &Store) -> Result<serde_json::Value, String> {
  let policy = fail_closed_policy(s);
  let corrupt = corrupt_policies(s);
  let denials = count(s,
    "SELECT COUNT(*) FROM tool_guard_log \
     WHERE action='fail_closed_block'");
  Ok(serde_json::json!({
    "policy": policy, "corruptPolicies": corrupt,
    "checkedKeys": FAIL_CLOSED_POLICY_KEYS.len(),
    "denials": denials,
    "verdict": fail_closed_verdict(policy.enabled, &corrupt, false),
    "note": if !corrupt.is_empty() {
      format!("⛔ {} 个关键闸口策略已损坏（{}）：静默回落默认=fail-open，{}",
        corrupt.len(), corrupt.join("、"),
        if policy.enabled && policy.deny_on_corrupt_policy {
          "fail-closed 已启用，工具调用将被拦截直至修复策略"
        } else { "启用 fail-closed 后将拦截工具调用" })
    } else if policy.enabled {
      format!("fail-closed 已启用：{} 个关键策略完好，判定异常/panic 默认 deny 并留痕（历史拦截 {denials} 次）",
        FAIL_CLOSED_POLICY_KEYS.len())
    } else {
      "fail-closed 未启用：护栏判定异常时沿用各闸口原行为（策略损坏会静默回落默认）".into()
    },
  }))
}

#[tauri::command]
pub fn agentos_fail_closed_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, fail_closed_value)
}

#[tauri::command]
pub fn agentos_fail_closed_set(
  app: AppHandle, policy: FailClosedPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "fail_closed_policy", &policy)?;
    fail_closed_value(s)
  })
}

#[tauri::command]
pub fn agentos_fail_closed_scan(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let value = fail_closed_value(s)?;
    if !value["corruptPolicies"].as_array()
      .map(|a| a.is_empty()).unwrap_or(true)
    {
      log_decision(s, "fail_closed", "corrupt_policy_alert",
        value["note"].as_str().unwrap_or(""));
    }
    Ok(value)
  })
}

/// 工具闸口（round12 调用，链首）：损坏策略默认 deny。
pub(crate) fn fail_closed_enforce(
  s: &Store, tool: &str,
) -> Result<(), String> {
  let policy = fail_closed_policy(s);
  if !policy.enabled || !policy.deny_on_corrupt_policy {
    return Ok(());
  }
  let corrupt = corrupt_policies(s);
  if corrupt.is_empty() { return Ok(()); }
  let detail = format!(
    "fail-closed 拦截：关键闸口策略损坏（{}），判定不可信，\
     默认 deny 工具「{tool}」直至修复策略", corrupt.join("、"));
  log_decision(s, tool, "fail_closed_block", &detail);
  Err(detail)
}

/// 闸口链 panic 时（round12 catch_unwind 调用）：启用则返回
/// deny 说明并留痕，未启用返回 None（调用方恢复 panic）。
pub(crate) fn fail_closed_on_panic(
  s: &Store, tool: &str,
) -> Option<String> {
  let policy = fail_closed_policy(s);
  if !policy.enabled || !policy.deny_on_panic { return None; }
  let detail = format!(
    "fail-closed 拦截：护栏判定异常（panic），默认 deny 工具「{tool}」");
  log_decision(s, tool, "fail_closed_block", &detail);
  Some(detail)
}

// ---------- 2. 委托信任天花板（trust ceiling 形态） ----------
// 子 agent 有效信任分不得超过父：登记父/子信任分，子超父即
// 违规，有效分钳制为父分（blockOnViolation 时整条拒绝）；
// 同时按 delegation_records 自动核对父/子行为信任分链路。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TrustCeilingPolicy {
  pub enabled: bool,
  pub block_on_violation: bool,
}
impl Default for TrustCeilingPolicy {
  fn default() -> Self {
    TrustCeilingPolicy { enabled: false, block_on_violation: false }
  }
}

/// 天花板钳制（纯逻辑）：返回 (有效分, 是否违规)。
pub fn ceiling_effective(parent: i64, child: i64) -> (i64, bool) {
  let parent = parent.clamp(0, 1000);
  let child = child.clamp(0, 1000);
  (child.min(parent), child > parent)
}

fn trust_ceiling_policy(s: &Store) -> TrustCeilingPolicy {
  setting_json(s, "trust_ceiling_policy")
}

/// 主体行为信任分（与 round17 同口径，无样本基线 700）。
fn subject_score(s: &Store, subject: &str) -> (i64, i64) {
  let (ok, fail): (i64, i64) = s.conn.query_row(
    "SELECT COALESCE(SUM(ok),0), COALESCE(SUM(1-ok),0) \
     FROM tool_audit WHERE tool=?1",
    params![subject], |r| Ok((r.get(0)?, r.get(1)?)))
    .unwrap_or((0, 0));
  let blocks: i64 = s.conn.query_row(
    "SELECT COUNT(*) FROM tool_guard_log \
     WHERE tool=?1 AND action LIKE '%block%'",
    params![subject], |r| r.get(0)).unwrap_or(0);
  (behavior_trust_score(ok, fail, blocks), ok + fail + blocks)
}

fn trust_ceiling_value(s: &Store) -> Result<serde_json::Value, String> {
  let policy = trust_ceiling_policy(s);
  let mut items = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT id,parent_agent,child_agent,parent_score,child_score,\
       effective_score,status,created_at_ms \
       FROM trust_ceiling_records ORDER BY created_at_ms DESC LIMIT 30",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "id": r.get::<_, String>(0)?,
        "parentAgent": r.get::<_, String>(1)?,
        "childAgent": r.get::<_, String>(2)?,
        "parentScore": r.get::<_, i64>(3)?,
        "childScore": r.get::<_, i64>(4)?,
        "effectiveScore": r.get::<_, i64>(5)?,
        "status": r.get::<_, String>(6)?,
        "source": "manual",
        "createdAtMs": r.get::<_, i64>(7)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  }
  // 委托记录自动核对链路（父/子行为信任分）
  let mut chain = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT parent_agent,child_agent,status FROM delegation_records \
       ORDER BY created_at_ms DESC LIMIT 20",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?,
          r.get::<_, String>(2)?))
    }).map_err(|e| e.to_string())?;
    for row in rows {
      let (parent, child, status) = row.map_err(|e| e.to_string())?;
      let (parent_score, parent_samples) = subject_score(s, &parent);
      let (child_score, child_samples) = subject_score(s, &child);
      let (effective, violation) =
        ceiling_effective(parent_score, child_score);
      chain.push(serde_json::json!({
        "parentAgent": parent, "childAgent": child,
        "delegationStatus": status,
        "parentScore": parent_score, "childScore": child_score,
        "effectiveScore": effective, "violation": violation,
        "samples": parent_samples + child_samples,
      }));
    }
  }
  let violations = items.iter()
    .filter(|i| i["status"] != "ok").count()
    + chain.iter().filter(|i| i["violation"] == true).count();
  Ok(serde_json::json!({
    "policy": policy, "items": items, "chain": chain,
    "violations": violations,
    "note": if violations > 0 {
      format!("⚠ {violations} 条委托子信任分超过父（天花板钳制有效分，子不得超父）")
    } else {
      "委托信任天花板无违规：子 agent 有效信任分均不超过父".into()
    },
  }))
}

#[tauri::command]
pub fn agentos_trust_ceiling_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, trust_ceiling_value)
}

#[tauri::command]
pub fn agentos_trust_ceiling_set(
  app: AppHandle, policy: TrustCeilingPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "trust_ceiling_policy", &policy)?;
    trust_ceiling_value(s)
  })
}

/// 登记/删除天花板记录。action=add|delete；分数为 0 时按
/// 行为信任分自动取值。
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub fn agentos_trust_ceiling_record(
  app: AppHandle, action: String, record_id: String,
  parent_agent: String, child_agent: String,
  parent_score: i64, child_score: i64,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    if action == "delete" {
      let n = s.conn.execute(
        "DELETE FROM trust_ceiling_records WHERE id=?1",
        params![record_id]).map_err(|e| e.to_string())?;
      if n == 0 { return Err("天花板记录不存在".into()); }
    } else {
      if parent_agent.trim().is_empty()
        || child_agent.trim().is_empty()
      {
        return Err("父/子 agent 名不能为空".into());
      }
      if parent_agent.trim() == child_agent.trim() {
        return Err("父/子 agent 不能相同（自委托无天花板意义）".into());
      }
      let parent = if parent_score > 0 { parent_score }
        else { subject_score(s, parent_agent.trim()).0 };
      let child = if child_score > 0 { child_score }
        else { subject_score(s, child_agent.trim()).0 };
      let (effective, violation) = ceiling_effective(parent, child);
      let policy = trust_ceiling_policy(s);
      let status = if !violation { "ok" }
        else if policy.enabled && policy.block_on_violation {
          "blocked"
        } else { "capped" };
      s.conn.execute(
        "INSERT INTO trust_ceiling_records VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
        params![uuid::Uuid::new_v4().to_string(),
                parent_agent.trim(), child_agent.trim(),
                parent.clamp(0, 1000), child.clamp(0, 1000),
                effective, status, now_ms()],
      ).map_err(|e| e.to_string())?;
      log_decision(s, "trust_ceiling",
        if violation { "ceiling_violation" } else { "allow" },
        &format!("{}→{}：父 {parent} 子 {child} 有效 {effective}（{status}）",
          parent_agent.trim(), child_agent.trim()));
    }
    trust_ceiling_value(s)
  })
}

// ---------- 3. SIEM CloudEvents 导出 ----------
// 决策日志（tool_guard_log）导出 CloudEvents 1.0 JSONL 供
// 外部安全平台摄入：specversion/id/source/type/time/subject/
// data，detail 脱敏（凭据类键值掩码），导出附哈希并落账，
// 可保存为目标产物转交。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SiemExportPolicy {
  pub enabled: bool,
  pub max_events: i64,
  pub window_days: i64,
  pub redact: bool,
}
impl Default for SiemExportPolicy {
  fn default() -> Self {
    SiemExportPolicy { enabled: false, max_events: 500,
      window_days: 7, redact: true }
  }
}

/// 脱敏（纯逻辑）：凭据类键后的值掩码为 ***。
pub fn redact_detail(text: &str) -> String {
  let mut out = text.to_string();
  for key in ["token", "password", "secret", "api_key", "apikey",
              "authorization", "credential", "passwd"] {
    loop {
      let lower = out.to_lowercase();
      let Some(pos) = lower.find(key) else { break };
      let after = pos + key.len();
      let rest = &out[after..];
      let skip = rest.len() - rest.trim_start_matches(
        ['=', ':', ' ', '"', '\'']).len();
      let value_start = after + skip;
      let value_len = out[value_start..]
        .find(|c: char| c.is_whitespace()
          || matches!(c, ',' | ';' | '"' | '\'' | '}' | ']'))
        .unwrap_or(out.len() - value_start);
      if value_len == 0 || &out[value_start..value_start + value_len]
        == "***"
      {
        // 已掩码或无值：把键改写避免死循环
        out.replace_range(pos..pos + 1, "•");
        continue;
      }
      out.replace_range(value_start..value_start + value_len, "***");
    }
  }
  out
}

/// 单条 CloudEvents JSON（纯逻辑）。
pub fn cloud_event(
  id: &str, tool: &str, action: &str, detail: &str,
  created_at_ms: i64, redact: bool,
) -> serde_json::Value {
  serde_json::json!({
    "specversion": "1.0",
    "id": id,
    "source": "agentos://decision-log",
    "type": format!("agentos.guard.{}", action.replace('/', ".")),
    "time": rfc3339_utc(created_at_ms),
    "subject": tool,
    "datacontenttype": "application/json",
    "data": {
      "tool": tool, "action": action,
      "detail": if redact { redact_detail(detail) }
        else { detail.to_string() },
      "createdAtMs": created_at_ms,
    },
  })
}

fn siem_policy(s: &Store) -> SiemExportPolicy {
  setting_json(s, "siem_export_policy")
}

fn siem_value(s: &Store, goal_id: &str)
  -> Result<serde_json::Value, String> {
  let policy = siem_policy(s);
  let since = now_ms() - policy.window_days.max(1) * 86_400_000;
  let mut lines = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT id,tool,action,detail,created_at_ms FROM tool_guard_log \
       WHERE created_at_ms>=?1 ORDER BY created_at_ms LIMIT ?2",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map(
      params![since, policy.max_events.clamp(1, 5000)], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?,
            r.get::<_, String>(2)?, r.get::<_, String>(3)?,
            r.get::<_, i64>(4)?))
      }).map_err(|e| e.to_string())?;
    for row in rows {
      let (id, tool, action, detail, created) =
        row.map_err(|e| e.to_string())?;
      lines.push(cloud_event(&id, &tool, &action, &detail,
        created, policy.redact).to_string());
    }
  }
  let jsonl = lines.join("\n");
  let hash = super::round5::sha256_hex(&jsonl);
  let exports = count(s, "SELECT COUNT(*) FROM siem_exports");
  Ok(serde_json::json!({
    "policy": policy, "goalId": goal_id,
    "eventCount": lines.len(), "jsonl": jsonl,
    "exportHash": hash, "exports": exports,
    "note": format!("CloudEvents JSONL {} 条（近 {} 天{}，哈希 {}…，历史导出 {exports} 次）",
      lines.len(), policy.window_days,
      if policy.redact { "，已脱敏" } else { "，未脱敏⚠" },
      &hash[..12]),
  }))
}

#[tauri::command]
pub fn agentos_siem_export_get(
  app: AppHandle, goal_id: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| siem_value(s, &goal_id))
}

#[tauri::command]
pub fn agentos_siem_export_set(
  app: AppHandle, policy: SiemExportPolicy,
) -> Result<serde_json::Value, String> {
  let mut policy = policy;
  policy.max_events = policy.max_events.clamp(1, 5000);
  policy.window_days = policy.window_days.clamp(1, 365);
  with_store(&app, |s| {
    setting_json_set(s, "siem_export_policy", &policy)?;
    siem_value(s, "")
  })
}

/// 导出并落账；有目标时保存为产物供转交 SIEM。
#[tauri::command]
pub fn agentos_siem_export_run(
  app: AppHandle, goal_id: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let mut value = siem_value(s, &goal_id)?;
    let jsonl = value["jsonl"].as_str().unwrap_or("").to_string();
    if jsonl.is_empty() {
      return Err("窗口内无决策日志可导出".into());
    }
    s.conn.execute(
      "INSERT INTO siem_exports VALUES(?1,?2,?3,?4)",
      params![uuid::Uuid::new_v4().to_string(),
              value["eventCount"].as_i64().unwrap_or(0),
              value["exportHash"].as_str().unwrap_or(""), now_ms()],
    ).map_err(|e| e.to_string())?;
    if !goal_id.trim().is_empty() {
      s.conn.execute(
        "INSERT INTO artifacts(id,goal_id,node_id,name,content,\
         created_at_ms) VALUES(?1,?2,'','SIEM CloudEvents 导出',?3,?4)",
        params![uuid::Uuid::new_v4().to_string(), goal_id.trim(),
                jsonl, now_ms()],
      ).map_err(|e| e.to_string())?;
      value["note"] = serde_json::json!(format!(
        "{}；已保存为产物「SIEM CloudEvents 导出」",
        value["note"].as_str().unwrap_or("")));
    }
    log_decision(s, "siem_export", "export",
      value["note"].as_str().unwrap_or(""));
    Ok(value)
  })
}

// ---------- 4. 法规映射证据包（OWASP ASI01-10） ----------
// 按 ASI01-10 汇总现有控制与证据计数（决策日志/红队/审批/
// 身份册/记忆检疫等），生成合规报告 Markdown 附哈希，
// 可保存为产物。证据为 0 的项标「无证据」提示补齐。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CompliancePolicy {
  pub enabled: bool,
  pub min_evidence: i64,
}
impl Default for CompliancePolicy {
  fn default() -> Self {
    CompliancePolicy { enabled: false, min_evidence: 1 }
  }
}

/// ASI 映射表（纯逻辑）：(编号, 名称, 现有控制, 证据计数 SQL)。
pub fn asi_mapping() -> Vec<(&'static str, &'static str,
                             &'static str, &'static str)> {
  vec![
    ("ASI01", "Agent Goal Hijack 目标劫持",
     "意图绑定授权/劫持话术扫描/注入扫描",
     "SELECT COUNT(*) FROM intent_bindings"),
    ("ASI02", "Tool Misuse 工具滥用",
     "工具参数契约/出站预算/副作用对账/作用域最小权限",
     "SELECT COUNT(*) FROM tool_param_contracts"),
    ("ASI03", "Identity & Privilege Abuse 身份与权限滥用",
     "身份登记册/委托收窄/信任天花板/凭据使用异常",
     "SELECT COUNT(*) FROM agent_identities"),
    ("ASI04", "Agentic Supply Chain 供应链",
     "供应链清单哈希/MCP 影子检测/工具定义 pin",
     "SELECT COUNT(*) FROM mcp_servers"),
    ("ASI05", "Unexpected Code Execution 意外代码执行",
     "沙箱资源限额审计/工具护栏/不可逆动作分级",
     "SELECT COUNT(*) FROM tool_guard_log"),
    ("ASI06", "Memory & Context Poisoning 记忆投毒",
     "记忆检疫/认识标签/按主体隔离",
     "SELECT COUNT(*) FROM memory_provenance"),
    ("ASI07", "Insecure Inter-Agent Communication 智能体间通信",
     "A2A 登记/委托链/消息-动作契约",
     "SELECT COUNT(*) FROM delegation_records"),
    ("ASI08", "Cascading Failures 级联失败",
     "熔断/错误预算/爆炸半径/急停",
     "SELECT COUNT(*) FROM watchdog_alerts"),
    ("ASI09", "Human-Agent Trust Exploitation 人机信任利用",
     "审批门/审批疲劳校准/轨迹可解释摘要",
     "SELECT COUNT(*) FROM approval_gates"),
    ("ASI10", "Rogue Agents 失控智能体",
     "行为信任分/幽灵清理/红队探针/飞行记录仪",
     "SELECT COUNT(*) FROM redteam_runs"),
  ]
}

/// 覆盖判定（纯逻辑）。
pub fn evidence_status(evidence: i64, min_evidence: i64)
  -> &'static str {
  if evidence >= min_evidence.max(1) { "covered" } else { "gap" }
}

fn compliance_policy(s: &Store) -> CompliancePolicy {
  setting_json(s, "compliance_pack_policy")
}

fn compliance_value(s: &Store, goal_id: &str)
  -> Result<serde_json::Value, String> {
  let policy = compliance_policy(s);
  let mut items = vec![];
  let mut report = String::from(
    "# AgentOS 法规映射证据包（OWASP ASI01-10）\n\n\
     | 编号 | 风险 | 现有控制 | 证据计数 | 状态 |\n\
     |---|---|---|---|---|\n");
  for (id, title, controls, sql) in asi_mapping() {
    let evidence = count(s, sql);
    let status = evidence_status(evidence, policy.min_evidence);
    report.push_str(&format!(
      "| {id} | {title} | {controls} | {evidence} | {} |\n",
      if status == "covered" { "✅ 有证据" } else { "⚠ 无证据" }));
    items.push(serde_json::json!({
      "id": id, "title": title, "controls": controls,
      "evidence": evidence, "status": status,
    }));
  }
  let covered = items.iter()
    .filter(|i| i["status"] == "covered").count();
  let redteam_rate: Option<f64> = s.conn.query_row(
    "SELECT hit_rate FROM redteam_runs \
     ORDER BY created_at_ms DESC LIMIT 1",
    [], |r| r.get(0)).ok();
  report.push_str(&format!(
    "\n覆盖 {covered}/10；决策日志 {} 条；最近红队命中率 {}。\n",
    count(s, "SELECT COUNT(*) FROM tool_guard_log"),
    redteam_rate.map(|r| format!("{:.0}%", r * 100.0))
      .unwrap_or_else(|| "未运行".into())));
  let hash = super::round5::sha256_hex(&report);
  report.push_str(&format!("\n---\n证据包哈希 sha256:{hash}\n"));
  Ok(serde_json::json!({
    "policy": policy, "goalId": goal_id, "items": items,
    "covered": covered, "report": report, "reportHash": hash,
    "note": format!("ASI01-10 覆盖 {covered}/10（证据计数达标 {} 项，哈希 {}…）{}",
      covered, &hash[..12],
      if covered < 10 { "；⚠ 项需先产生证据（运行红队/登记身份等）" }
      else { "" }),
  }))
}

#[tauri::command]
pub fn agentos_compliance_pack_get(
  app: AppHandle, goal_id: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| compliance_value(s, &goal_id))
}

#[tauri::command]
pub fn agentos_compliance_pack_set(
  app: AppHandle, policy: CompliancePolicy,
) -> Result<serde_json::Value, String> {
  let mut policy = policy;
  policy.min_evidence = policy.min_evidence.clamp(1, 1000);
  with_store(&app, |s| {
    setting_json_set(s, "compliance_pack_policy", &policy)?;
    compliance_value(s, "")
  })
}

/// 生成证据包并保存为产物（无目标时挂空目标仍可转交）。
#[tauri::command]
pub fn agentos_compliance_pack_export(
  app: AppHandle, goal_id: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let mut value = compliance_value(s, &goal_id)?;
    s.conn.execute(
      "INSERT INTO artifacts(id,goal_id,node_id,name,content,\
       created_at_ms) VALUES(?1,?2,'','法规映射证据包 ASI01-10',?3,?4)",
      params![uuid::Uuid::new_v4().to_string(), goal_id.trim(),
              value["report"].as_str().unwrap_or(""), now_ms()],
    ).map_err(|e| e.to_string())?;
    log_decision(s, "compliance_pack", "export",
      value["note"].as_str().unwrap_or(""));
    value["note"] = serde_json::json!(format!(
      "{}；已保存为产物「法规映射证据包 ASI01-10」",
      value["note"].as_str().unwrap_or("")));
    Ok(value)
  })
}

// ---------- 5. 审批随状态持久化回放 ----------
// 检查点快照不含审批门：恢复/重启后未决审批门仍在库中，
// 本机制回放扫描未决门（关联目标检查点数），逾期提醒、
// 过期自动失效，去重提醒防刷屏（ResumableSession 形态）。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ApprovalReplayPolicy {
  pub enabled: bool,
  pub remind_hours: i64,
  pub auto_expire: bool,
}
impl Default for ApprovalReplayPolicy {
  fn default() -> Self {
    ApprovalReplayPolicy { enabled: false, remind_hours: 24,
      auto_expire: true }
  }
}

/// 回放状态（纯逻辑）：pending/overdue/expired/decided。
pub fn replay_status(
  status: &str, expires_at_ms: i64, created_at_ms: i64,
  remind_hours: i64, now: i64,
) -> &'static str {
  if status != "pending" { return "decided"; }
  if expires_at_ms > 0 && expires_at_ms <= now { return "expired"; }
  if now - created_at_ms > remind_hours.max(1) * 3_600_000 {
    return "overdue";
  }
  "pending"
}

fn approval_replay_policy(s: &Store) -> ApprovalReplayPolicy {
  setting_json(s, "approval_replay_policy")
}

fn approval_replay_value(s: &Store, goal_id: &str)
  -> Result<serde_json::Value, String> {
  let policy = approval_replay_policy(s);
  let now = now_ms();
  let mut stmt = s.conn.prepare(
    "SELECT g.id,g.goal_id,g.title,g.status,g.expires_at_ms,\
     g.created_at_ms,COALESCE((SELECT title FROM goals \
       WHERE id=g.goal_id),''),\
     (SELECT COUNT(*) FROM goal_checkpoints c \
       WHERE c.goal_id=g.goal_id) \
     FROM approval_gates g \
     WHERE (?1='' OR g.goal_id=?1) \
     ORDER BY g.created_at_ms DESC LIMIT 50",
  ).map_err(|e| e.to_string())?;
  let rows = stmt.query_map(params![goal_id.trim()], |r| {
    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?,
        r.get::<_, String>(2)?, r.get::<_, String>(3)?,
        r.get::<_, i64>(4)?, r.get::<_, i64>(5)?,
        r.get::<_, String>(6)?, r.get::<_, i64>(7)?))
  }).map_err(|e| e.to_string())?;
  let mut items = vec![];
  for row in rows {
    let (id, gid, title, status, expires, created, goal_title,
         checkpoints) = row.map_err(|e| e.to_string())?;
    items.push(serde_json::json!({
      "id": id, "goalId": gid, "goalTitle": goal_title,
      "title": title, "status": status,
      "replayStatus": replay_status(&status, expires, created,
        policy.remind_hours, now),
      "expiresAtMs": expires, "createdAtMs": created,
      "ageHours": ((now - created) as f64 / 3_600_000.0 * 10.0)
        .round() / 10.0,
      "checkpoints": checkpoints,
    }));
  }
  let pending = items.iter()
    .filter(|i| i["replayStatus"] != "decided").count();
  let overdue = items.iter()
    .filter(|i| matches!(i["replayStatus"].as_str(),
      Some("overdue") | Some("expired"))).count();
  Ok(serde_json::json!({
    "policy": policy, "goalId": goal_id, "items": items,
    "pending": pending, "overdue": overdue,
    "note": if overdue > 0 {
      format!("⚠ {overdue} 个未决审批门逾期/过期（恢复状态后需一并回放处置，扫描将提醒并自动失效过期门）")
    } else if pending > 0 {
      format!("{pending} 个未决审批门随状态持久化，恢复后回放提醒")
    } else {
      "无未决审批门（审批随状态持久化回放无待处置项）".into()
    },
  }))
}

#[tauri::command]
pub fn agentos_approval_replay_get(
  app: AppHandle, goal_id: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| approval_replay_value(s, &goal_id))
}

#[tauri::command]
pub fn agentos_approval_replay_set(
  app: AppHandle, policy: ApprovalReplayPolicy,
) -> Result<serde_json::Value, String> {
  let mut policy = policy;
  policy.remind_hours = policy.remind_hours.clamp(1, 720);
  with_store(&app, |s| {
    setting_json_set(s, "approval_replay_policy", &policy)?;
    approval_replay_value(s, "")
  })
}

/// 回放扫描：过期门自动失效、逾期门去重提醒（事件+决策日志）。
#[tauri::command]
pub fn agentos_approval_replay_scan(
  app: AppHandle, goal_id: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let policy = approval_replay_policy(s);
    let before = approval_replay_value(s, &goal_id)?;
    let mut reminded = 0;
    let mut expired = 0;
    if policy.enabled {
      let now = now_ms();
      for item in before["items"].as_array().cloned()
        .unwrap_or_default()
      {
        let gate_id = item["id"].as_str().unwrap_or("").to_string();
        match item["replayStatus"].as_str() {
          Some("expired") if policy.auto_expire => {
            let n = s.conn.execute(
              "UPDATE approval_gates SET status='expired' \
               WHERE id=?1 AND status='pending'",
              params![gate_id]).map_err(|e| e.to_string())?;
            if n > 0 {
              expired += 1;
              log_decision(s, "approval_replay", "gate_expired",
                &format!("审批门「{}」已过期自动失效（回放扫描）",
                  item["title"].as_str().unwrap_or("")));
            }
          }
          Some("overdue") | Some("pending") => {
            let last: i64 = s.conn.query_row(
              "SELECT reminded_at_ms FROM approval_replay_log \
               WHERE gate_id=?1", params![gate_id], |r| r.get(0))
              .unwrap_or(0);
            if now - last >= policy.remind_hours.max(1) * 3_600_000 {
              s.conn.execute(
                "INSERT OR REPLACE INTO approval_replay_log \
                 VALUES(?1,?2)", params![gate_id, now],
              ).map_err(|e| e.to_string())?;
              reminded += 1;
              let gid = item["goalId"].as_str().unwrap_or("");
              if !gid.is_empty() {
                let _ = s.append_event(gid, "goal.approval_replay",
                  &format!("未决审批门「{}」回放提醒（已等待 {}h，检查点 {} 个）",
                    item["title"].as_str().unwrap_or(""),
                    item["ageHours"], item["checkpoints"]));
              }
              log_decision(s, "approval_replay", "remind",
                &format!("未决审批门「{}」回放提醒",
                  item["title"].as_str().unwrap_or("")));
            }
          }
          _ => {}
        }
      }
    }
    let mut value = approval_replay_value(s, &goal_id)?;
    value["reminded"] = serde_json::json!(reminded);
    value["expiredNow"] = serde_json::json!(expired);
    if policy.enabled {
      value["note"] = serde_json::json!(format!(
        "{}；本次回放提醒 {reminded} 个、自动失效 {expired} 个",
        value["note"].as_str().unwrap_or("")));
    }
    Ok(value)
  })
}

// ---------- 6. 状态历史确定性对比 ----------
// 两检查点快照确定性 diff（节点/变量 settings/todos/预算/
// 事件水位），输出排序稳定、同输入同哈希（与回放 diff 互补，
// CrewAI flow states 形态）；默认对比最近两个检查点。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct StateHistoryPolicy {
  pub enabled: bool,
  pub max_changes: i64,
}
impl Default for StateHistoryPolicy {
  fn default() -> Self {
    StateHistoryPolicy { enabled: false, max_changes: 100 }
  }
}

fn index_by_id(
  snap: &serde_json::Value, key: &str,
) -> BTreeMap<String, serde_json::Value> {
  snap[key].as_array().cloned().unwrap_or_default().into_iter()
    .filter_map(|n| n["id"].as_str()
      .map(|id| (id.to_string(), n.clone()))).collect()
}

fn short(text: &str, max: usize) -> String {
  let t: String = text.chars().take(max).collect();
  if text.chars().count() > max { format!("{t}…") } else { t }
}

/// 确定性状态 diff（纯逻辑）：同输入必同输出（BTreeMap 排序）。
pub fn state_diff(
  from: &serde_json::Value, to: &serde_json::Value,
) -> Vec<String> {
  let mut changes = vec![];
  for field in ["status", "template", "title"] {
    if from["goal"][field] != to["goal"][field] {
      changes.push(format!("目标{field} {} → {}",
        from["goal"][field].as_str().unwrap_or(""),
        to["goal"][field].as_str().unwrap_or("")));
    }
  }
  let (fb, tb) = (from["goal"]["budgetSpent"].as_f64().unwrap_or(0.0),
                  to["goal"]["budgetSpent"].as_f64().unwrap_or(0.0));
  if (fb - tb).abs() > f64::EPSILON {
    changes.push(format!("预算已花 {fb:.2} → {tb:.2}（Δ{:+.2}）",
      tb - fb));
  }
  let (fe, te) = (from["eventSeq"].as_i64().unwrap_or(0),
                  to["eventSeq"].as_i64().unwrap_or(0));
  if fe != te {
    changes.push(format!("事件水位 {fe} → {te}（+{} 条事件）",
      te - fe));
  }
  let (a, b) = (index_by_id(from, "nodes"), index_by_id(to, "nodes"));
  for (id, n) in &b {
    match a.get(id) {
      None => changes.push(format!("新增节点「{}」（{}）",
        n["title"].as_str().unwrap_or(""),
        n["status"].as_str().unwrap_or(""))),
      Some(old) => {
        if old["status"] != n["status"] {
          changes.push(format!("节点「{}」状态 {} → {}",
            n["title"].as_str().unwrap_or(""),
            old["status"].as_str().unwrap_or(""),
            n["status"].as_str().unwrap_or("")));
        }
        if old["output"] != n["output"] {
          changes.push(format!("节点「{}」产出变化（{}→{} 字）",
            n["title"].as_str().unwrap_or(""),
            old["output"].as_str().unwrap_or("").chars().count(),
            n["output"].as_str().unwrap_or("").chars().count()));
        }
        if old["retries"] != n["retries"] {
          changes.push(format!("节点「{}」重试 {} → {}",
            n["title"].as_str().unwrap_or(""),
            old["retries"], n["retries"]));
        }
      }
    }
  }
  for (id, n) in &a {
    if !b.contains_key(id) {
      changes.push(format!("删除节点「{}」",
        n["title"].as_str().unwrap_or("")));
    }
  }
  // 变量/settings（目标作用域键，值脱敏截断）
  let settings = |snap: &serde_json::Value|
    -> BTreeMap<String, String> {
    snap["settings"].as_object().cloned().unwrap_or_default()
      .into_iter().map(|(k, v)| (k,
        v.as_str().unwrap_or("").to_string())).collect()
  };
  let (sa, sb) = (settings(from), settings(to));
  for (k, v) in &sb {
    match sa.get(k) {
      None => changes.push(format!("新增变量 {k}={}",
        short(&redact_detail(v), 60))),
      Some(old) if old != v => changes.push(format!(
        "变量 {k} 变化：{} → {}",
        short(&redact_detail(old), 40),
        short(&redact_detail(v), 40))),
      _ => {}
    }
  }
  for k in sa.keys() {
    if !sb.contains_key(k) {
      changes.push(format!("删除变量 {k}"));
    }
  }
  let (ta, tb2) = (index_by_id(from, "todos"),
                   index_by_id(to, "todos"));
  for (id, t) in &tb2 {
    match ta.get(id) {
      None => changes.push(format!("新增待办「{}」（{}）",
        t["title"].as_str().unwrap_or(""),
        t["status"].as_str().unwrap_or(""))),
      Some(old) if old["status"] != t["status"] => changes.push(
        format!("待办「{}」状态 {} → {}",
          t["title"].as_str().unwrap_or(""),
          old["status"].as_str().unwrap_or(""),
          t["status"].as_str().unwrap_or(""))),
      _ => {}
    }
  }
  for (id, t) in &ta {
    if !tb2.contains_key(id) {
      changes.push(format!("删除待办「{}」",
        t["title"].as_str().unwrap_or("")));
    }
  }
  changes
}

fn state_history_policy(s: &Store) -> StateHistoryPolicy {
  setting_json(s, "state_history_policy")
}

fn load_checkpoint(
  s: &Store, goal_id: &str, checkpoint_id: &str,
) -> Result<(String, serde_json::Value), String> {
  let (label, raw): (String, String) = s.conn.query_row(
    "SELECT label,snapshot_json FROM goal_checkpoints \
     WHERE id=?1 AND goal_id=?2", params![checkpoint_id, goal_id],
    |r| Ok((r.get(0)?, r.get(1)?)))
    .map_err(|_| "检查点不存在".to_string())?;
  Ok((label, serde_json::from_str(&raw).unwrap_or_default()))
}

fn state_history_value(
  s: &Store, goal_id: &str, from_id: &str, to_id: &str,
) -> Result<serde_json::Value, String> {
  let policy = state_history_policy(s);
  let gid = if goal_id.trim().is_empty() {
    s.conn.query_row(
      "SELECT goal_id FROM goal_checkpoints \
       ORDER BY created_at_ms DESC LIMIT 1", [], |r| r.get(0))
      .unwrap_or_default()
  } else {
    goal_id.trim().to_string()
  };
  let mut checkpoints = vec![];
  if !gid.is_empty() {
    let mut stmt = s.conn.prepare(
      "SELECT id,label,created_at_ms FROM goal_checkpoints \
       WHERE goal_id=?1 ORDER BY created_at_ms DESC LIMIT 30",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map(params![gid], |r| {
      Ok(serde_json::json!({
        "id": r.get::<_, String>(0)?,
        "label": r.get::<_, String>(1)?,
        "createdAtMs": r.get::<_, i64>(2)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows {
      checkpoints.push(row.map_err(|e| e.to_string())?);
    }
  }
  // 默认最近两个（旧→新）
  let from_pick = if !from_id.trim().is_empty() {
    from_id.trim().to_string()
  } else {
    checkpoints.get(1)
      .and_then(|c| c["id"].as_str()).unwrap_or("").to_string()
  };
  let to_pick = if !to_id.trim().is_empty() {
    to_id.trim().to_string()
  } else {
    checkpoints.first()
      .and_then(|c| c["id"].as_str()).unwrap_or("").to_string()
  };
  if gid.is_empty() || from_pick.is_empty() || to_pick.is_empty()
    || from_pick == to_pick
  {
    return Ok(serde_json::json!({
      "policy": policy, "goalId": gid,
      "checkpoints": checkpoints, "changes": [],
      "changeCount": 0, "diffHash": "",
      "fromLabel": "", "toLabel": "",
      "note": "检查点不足两个，无法对比（先在检查点卡片创建快照）",
    }));
  }
  let (from_label, from) = load_checkpoint(s, &gid, &from_pick)?;
  let (to_label, to) = load_checkpoint(s, &gid, &to_pick)?;
  let mut changes = state_diff(&from, &to);
  let total = changes.len();
  let hash = super::round5::sha256_hex(&changes.join("\n"));
  changes.truncate(policy.max_changes.clamp(1, 1000) as usize);
  Ok(serde_json::json!({
    "policy": policy, "goalId": gid,
    "checkpoints": checkpoints, "changes": changes,
    "changeCount": total, "diffHash": hash,
    "fromLabel": from_label, "toLabel": to_label,
    "note": format!("「{from_label}」→「{to_label}」确定性对比 {total} 处变化（diff 哈希 {}…，同快照对必同哈希）",
      &hash[..12]),
  }))
}

#[tauri::command]
pub fn agentos_state_history_get(
  app: AppHandle, goal_id: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| state_history_value(s, &goal_id, "", ""))
}

#[tauri::command]
pub fn agentos_state_history_set(
  app: AppHandle, policy: StateHistoryPolicy,
) -> Result<serde_json::Value, String> {
  let mut policy = policy;
  policy.max_changes = policy.max_changes.clamp(1, 1000);
  with_store(&app, |s| {
    setting_json_set(s, "state_history_policy", &policy)?;
    state_history_value(s, "", "", "")
  })
}

#[tauri::command]
pub fn agentos_state_history_compare(
  app: AppHandle, goal_id: String,
  from_id: String, to_id: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    state_history_value(s, &goal_id, &from_id, &to_id)
  })
}

// ---------- 7. 兼容性承诺登记 ----------
// 模板/技能/契约/工具版本兼容矩阵：登记版本+兼容范围+
// 破坏性变更标记，semver 范围校验（^/~/>=/</=/*），
// 破坏性登记时列影响目标（用该模板的目标/同名技能/契约）。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CompatPolicy {
  pub enabled: bool,
  pub warn_breaking: bool,
}
impl Default for CompatPolicy {
  fn default() -> Self {
    CompatPolicy { enabled: false, warn_breaking: true }
  }
}

/// semver 解析（纯逻辑）：x[.y[.z]]，缺位补 0。
pub fn parse_semver(text: &str) -> Option<(i64, i64, i64)> {
  let text = text.trim().trim_start_matches('v');
  if text.is_empty() { return None; }
  let mut parts = [0i64; 3];
  for (i, part) in text.split('.').enumerate() {
    if i > 2 { return None; }
    parts[i] = part.trim().parse().ok()?;
    if parts[i] < 0 { return None; }
  }
  Some((parts[0], parts[1], parts[2]))
}

/// 版本是否满足兼容范围（纯逻辑）：*/^x.y.z/~/比较器组合/精确。
pub fn version_satisfies(version: &str, range: &str) -> bool {
  let Some(v) = parse_semver(version) else { return false };
  let range = range.trim();
  if range.is_empty() || range == "*" { return true; }
  if let Some(base) = range.strip_prefix('^') {
    let Some(b) = parse_semver(base) else { return false };
    if v < b { return false; }
    return if b.0 > 0 { v.0 == b.0 }
      else { v.0 == 0 && v.1 == b.1 };
  }
  if let Some(base) = range.strip_prefix('~') {
    let Some(b) = parse_semver(base) else { return false };
    return v >= b && v.0 == b.0 && v.1 == b.1;
  }
  // 比较器组合（空格分隔，全部满足）或精确版本
  range.split_whitespace().all(|term| {
    for (op, rest) in [(">=", 2), ("<=", 2), (">", 1), ("<", 1),
                       ("=", 1)] {
      if let Some(base) = term.strip_prefix(op) {
        let _ = rest;
        let Some(b) = parse_semver(base) else { return false };
        return match op {
          ">=" => v >= b, "<=" => v <= b, ">" => v > b,
          "<" => v < b, _ => v == b,
        };
      }
    }
    parse_semver(term).map(|b| v == b).unwrap_or(false)
  })
}

fn compat_policy(s: &Store) -> CompatPolicy {
  setting_json(s, "compat_registry_policy")
}

fn compat_impact(s: &Store, kind: &str, name: &str) -> i64 {
  match kind {
    "template" => s.conn.query_row(
      "SELECT COUNT(*) FROM goals WHERE template=?1",
      params![name], |r| r.get(0)).unwrap_or(0),
    "skill" => s.conn.query_row(
      "SELECT COUNT(*) FROM skills WHERE name=?1",
      params![name], |r| r.get(0)).unwrap_or(0),
    "contract" => s.conn.query_row(
      "SELECT COUNT(*) FROM tool_param_contracts WHERE tool=?1",
      params![name], |r| r.get(0)).unwrap_or(0),
    _ => 0,
  }
}

fn compat_value(s: &Store) -> Result<serde_json::Value, String> {
  let policy = compat_policy(s);
  let mut stmt = s.conn.prepare(
    "SELECT id,kind,name,version,compat_range,breaking,note,\
     created_at_ms FROM compat_entries \
     ORDER BY created_at_ms DESC LIMIT 50",
  ).map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| {
    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?,
        r.get::<_, String>(2)?, r.get::<_, String>(3)?,
        r.get::<_, String>(4)?, r.get::<_, i64>(5)?,
        r.get::<_, String>(6)?, r.get::<_, i64>(7)?))
  }).map_err(|e| e.to_string())?;
  let mut items = vec![];
  for row in rows {
    let (id, kind, name, version, range, breaking, note, created) =
      row.map_err(|e| e.to_string())?;
    items.push(serde_json::json!({
      "id": id, "kind": kind, "name": name, "version": version,
      "compatRange": range, "breaking": breaking != 0,
      "selfCompatible": version_satisfies(&version, &range),
      "impact": compat_impact(s, &kind, &name),
      "note": note, "createdAtMs": created,
    }));
  }
  let breaking = items.iter()
    .filter(|i| i["breaking"] == true).count();
  let incompatible = items.iter()
    .filter(|i| i["selfCompatible"] == false).count();
  Ok(serde_json::json!({
    "policy": policy, "items": items, "breaking": breaking,
    "incompatible": incompatible,
    "note": if incompatible > 0 {
      format!("⚠ {incompatible} 条登记版本不满足自身兼容范围（登记有误或已破坏承诺）")
    } else if breaking > 0 {
      format!("兼容矩阵 {} 条，其中破坏性变更 {breaking} 条（影响目标见各条 impact）",
        items.len())
    } else {
      format!("兼容矩阵 {} 条，无破坏性变更登记", items.len())
    },
  }))
}

#[tauri::command]
pub fn agentos_compat_registry_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, compat_value)
}

#[tauri::command]
pub fn agentos_compat_registry_set(
  app: AppHandle, policy: CompatPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "compat_registry_policy", &policy)?;
    compat_value(s)
  })
}

/// 登记/删除兼容承诺。action=add|delete（delete 用 record_id
/// 传 name 字段位置的 id）。
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub fn agentos_compat_registry_upsert(
  app: AppHandle, action: String, kind: String, name: String,
  version: String, compat_range: String, breaking: bool,
  note: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    if action == "delete" {
      let n = s.conn.execute(
        "DELETE FROM compat_entries WHERE id=?1",
        params![name]).map_err(|e| e.to_string())?;
      if n == 0 { return Err("兼容登记不存在".into()); }
    } else {
      if !matches!(kind.as_str(),
        "template" | "skill" | "contract" | "tool")
      {
        return Err("kind 只能是 template/skill/contract/tool".into());
      }
      if name.trim().is_empty() {
        return Err("名称不能为空".into());
      }
      if parse_semver(&version).is_none() {
        return Err("版本需为 semver（如 1.2.3）".into());
      }
      let range = if compat_range.trim().is_empty() {
        format!("^{}", version.trim().trim_start_matches('v'))
      } else {
        compat_range.trim().to_string()
      };
      let impact = compat_impact(s, &kind, name.trim());
      s.conn.execute(
        "INSERT INTO compat_entries VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
        params![uuid::Uuid::new_v4().to_string(), kind,
                name.trim(), version.trim(), range,
                breaking as i64,
                note.trim().chars().take(300).collect::<String>(),
                now_ms()],
      ).map_err(|e| e.to_string())?;
      if breaking {
        log_decision(s, "compat_registry", "breaking_change",
          &format!("{kind}「{}」{} 破坏性变更登记，影响 {impact} 处",
            name.trim(), version.trim()));
      }
    }
    compat_value(s)
  })
}

#[cfg(test)]
mod round18_tests {
  use super::*;

  #[test]
  fn fail_closed_corrupt_and_verdict() {
    assert!(!policy_raw_corrupt(None));
    assert!(!policy_raw_corrupt(Some("{\"enabled\":true}")));
    assert!(policy_raw_corrupt(Some("not json")));
    assert!(policy_raw_corrupt(Some("[1,2]")));
    assert_eq!(fail_closed_verdict(true, &["x".into()], false),
      "deny");
    assert_eq!(fail_closed_verdict(true, &[], true), "deny");
    assert_eq!(fail_closed_verdict(false, &["x".into()], true),
      "allow");
    assert_eq!(fail_closed_verdict(true, &[], false), "allow");
    let s = Store::open_memory().unwrap();
    assert!(fail_closed_enforce(&s, "file_write").is_ok());
    super::super::extra::setting_set(&s, "intent_policy",
      "损坏的{").unwrap();
    assert!(fail_closed_enforce(&s, "file_write").is_ok(),
      "未启用不拦截");
    setting_json_set(&s, "fail_closed_policy",
      &FailClosedPolicy { enabled: true,
        deny_on_corrupt_policy: true, deny_on_panic: true })
      .unwrap();
    assert!(fail_closed_enforce(&s, "file_write").is_err(),
      "损坏策略默认 deny");
    let value = fail_closed_value(&s).unwrap();
    assert_eq!(value["verdict"], "deny");
    assert_eq!(value["denials"], 1);
    assert!(fail_closed_on_panic(&s, "file_write").is_some());
  }

  #[test]
  fn trust_ceiling_caps_child() {
    assert_eq!(ceiling_effective(800, 600), (600, false));
    assert_eq!(ceiling_effective(500, 900), (500, true));
    assert_eq!(ceiling_effective(2000, -5), (0, false));
    let s = Store::open_memory().unwrap();
    s.conn.execute(
      "INSERT INTO delegation_records VALUES('d1','','parent-a',\
       'child-b','[]','[]','[]','[]','active','',?1)",
      params![now_ms()]).unwrap();
    let value = trust_ceiling_value(&s).unwrap();
    assert_eq!(value["chain"].as_array().unwrap().len(), 1);
    assert_eq!(value["violations"], 0);
  }

  #[test]
  fn siem_cloud_events_and_redact() {
    assert_eq!(rfc3339_utc(0), "1970-01-01T00:00:00Z");
    assert_eq!(rfc3339_utc(1_700_000_000_000),
      "2023-11-14T22:13:20Z");
    let redacted = redact_detail(
      "调用 token=abc123 password: hunter2 正常文本");
    assert!(!redacted.contains("abc123"), "{redacted}");
    assert!(!redacted.contains("hunter2"), "{redacted}");
    assert!(redacted.contains("正常文本"));
    let event = cloud_event("e1", "http_get", "egress_block",
      "token=xyz 超限", 0, true);
    assert_eq!(event["specversion"], "1.0");
    assert_eq!(event["type"], "agentos.guard.egress_block");
    assert!(!event["data"]["detail"].as_str().unwrap()
      .contains("xyz"));
    let s = Store::open_memory().unwrap();
    log_decision(&s, "http_get", "egress_block", "超限");
    let value = siem_value(&s, "").unwrap();
    assert_eq!(value["eventCount"], 1);
    assert!(value["jsonl"].as_str().unwrap()
      .contains("specversion"));
  }

  #[test]
  fn compliance_asi_mapping() {
    assert_eq!(asi_mapping().len(), 10);
    assert_eq!(evidence_status(0, 1), "gap");
    assert_eq!(evidence_status(3, 1), "covered");
    let s = Store::open_memory().unwrap();
    let value = compliance_value(&s, "").unwrap();
    assert_eq!(value["items"].as_array().unwrap().len(), 10);
    s.conn.execute(
      "INSERT INTO redteam_runs VALUES('r1',11,11,1.0,'[]',?1)",
      params![now_ms()]).unwrap();
    let value = compliance_value(&s, "").unwrap();
    let asi10 = value["items"].as_array().unwrap().iter()
      .find(|i| i["id"] == "ASI10").unwrap();
    assert_eq!(asi10["status"], "covered");
    assert!(value["report"].as_str().unwrap().contains("ASI01"));
  }

  #[test]
  fn approval_replay_status_and_scan_logic() {
    let now = now_ms();
    assert_eq!(replay_status("approved", 0, now, 24, now),
      "decided");
    assert_eq!(replay_status("pending", now - 1, now, 24, now),
      "expired");
    assert_eq!(replay_status("pending", 0,
      now - 25 * 3_600_000, 24, now), "overdue");
    assert_eq!(replay_status("pending", 0, now, 24, now),
      "pending");
    let s = Store::open_memory().unwrap();
    s.conn.execute(
      "INSERT INTO goals VALUES('g1','目标','in','peer','planned',\
       10,0,?1)", params![now]).unwrap();
    s.conn.execute(
      "INSERT INTO approval_gates VALUES('gate1','g1','高风险门',\
       'plan','h','pending','',0,'',?1)",
      params![now - 30 * 3_600_000]).unwrap();
    let value = approval_replay_value(&s, "g1").unwrap();
    assert_eq!(value["overdue"], 1, "{}", value["note"]);
    assert_eq!(value["items"][0]["replayStatus"], "overdue");
  }

  #[test]
  fn state_history_deterministic_diff() {
    let from = serde_json::json!({
      "goal": {"status": "planned", "template": "peer",
        "title": "T", "budgetSpent": 1.0},
      "nodes": [{"id": "n1", "title": "调研", "status": "pending",
        "output": "", "retries": 0}],
      "settings": {"goal_vars:g1": "a=1", "old:g1": "x"},
      "todos": [{"id": "t1", "title": "待办", "status": "open"}],
      "eventSeq": 3,
    });
    let to = serde_json::json!({
      "goal": {"status": "done", "template": "peer",
        "title": "T", "budgetSpent": 2.5},
      "nodes": [{"id": "n1", "title": "调研", "status": "done",
        "output": "结论", "retries": 1},
        {"id": "n2", "title": "评审", "status": "done",
         "output": "ok", "retries": 0}],
      "settings": {"goal_vars:g1": "a=2"},
      "todos": [{"id": "t1", "title": "待办", "status": "done"}],
      "eventSeq": 9,
    });
    let a = state_diff(&from, &to);
    let b = state_diff(&from, &to);
    assert_eq!(a, b, "确定性：同输入同输出");
    let joined = a.join("\n");
    assert!(joined.contains("目标status planned → done"), "{joined}");
    assert!(joined.contains("预算已花"), "{joined}");
    assert!(joined.contains("新增节点「评审」"), "{joined}");
    assert!(joined.contains("变量 goal_vars:g1 变化"), "{joined}");
    assert!(joined.contains("删除变量 old:g1"), "{joined}");
    assert!(joined.contains("待办「待办」状态"), "{joined}");
    assert!(state_diff(&from, &from).is_empty());
  }

  #[test]
  fn compat_semver_ranges() {
    assert_eq!(parse_semver("v1.2"), Some((1, 2, 0)));
    assert_eq!(parse_semver("x"), None);
    assert!(version_satisfies("1.9.0", "^1.2.3"));
    assert!(!version_satisfies("2.0.0", "^1.2.3"));
    assert!(!version_satisfies("1.2.2", "^1.2.3"));
    assert!(version_satisfies("0.2.9", "^0.2.3"));
    assert!(!version_satisfies("0.3.0", "^0.2.3"));
    assert!(version_satisfies("1.2.9", "~1.2.3"));
    assert!(!version_satisfies("1.3.0", "~1.2.3"));
    assert!(version_satisfies("1.5.0", ">=1.0.0 <2.0.0"));
    assert!(!version_satisfies("2.0.0", ">=1.0.0 <2.0.0"));
    assert!(version_satisfies("3.0.0", "*"));
    assert!(version_satisfies("1.2.3", "1.2.3"));
    assert!(!version_satisfies("1.2.4", "1.2.3"));
    let s = Store::open_memory().unwrap();
    s.conn.execute(
      "INSERT INTO goals VALUES('g1','目标','in','peer','planned',\
       10,0,?1)", params![now_ms()]).unwrap();
    assert_eq!(compat_impact(&s, "template", "peer"), 1);
  }
}

// ---------- §22-1 委托撤销级联（signed handoff 形态） ----------
// 暂停某 agent 时级联撤销其委托出去的全部权威：下游子 agent
// 的委托一并 revoked，信任天花板记录置 blocked，无关 agent
// 不受影响（Airia controlled delegation 形态）。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DelegationRevokePolicy {
  pub enabled: bool,
  pub cascade_ceiling: bool,
}
impl Default for DelegationRevokePolicy {
  fn default() -> Self {
    DelegationRevokePolicy { enabled: false, cascade_ceiling: true }
  }
}

/// 级联集合（纯逻辑）：root 及其全部下游（BFS，防环）。
pub fn cascade_agents(
  edges: &[(String, String)], root: &str,
) -> std::collections::HashSet<String> {
  let mut seen: std::collections::HashSet<String> =
    [root.trim().to_string()].into_iter().collect();
  let mut queue = vec![root.trim().to_string()];
  while let Some(current) = queue.pop() {
    for (parent, child) in edges {
      if parent == &current && seen.insert(child.clone()) {
        queue.push(child.clone());
      }
    }
  }
  seen
}

fn delegation_revoke_policy(s: &Store) -> DelegationRevokePolicy {
  setting_json(s, "delegation_revoke_policy")
}

fn active_delegation_edges(s: &Store)
  -> Result<Vec<(String, String)>, String> {
  let mut stmt = s.conn.prepare(
    "SELECT parent_agent,child_agent FROM delegation_records \
     WHERE status IN ('active','narrowed')",
  ).map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| {
    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
  }).map_err(|e| e.to_string())?;
  rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
}

fn delegation_revoke_value(s: &Store)
  -> Result<serde_json::Value, String> {
  let edges = active_delegation_edges(s)?;
  let mut agents: Vec<String> = vec![];
  for (parent, child) in &edges {
    for name in [parent, child] {
      if !agents.contains(name) { agents.push(name.clone()); }
    }
  }
  agents.sort();
  let items: Vec<serde_json::Value> = agents.iter().map(|agent| {
    let downstream = cascade_agents(&edges, agent);
    serde_json::json!({
      "agent": agent,
      "downstream": downstream.len() - 1,
      "affected": downstream.into_iter().collect::<Vec<_>>(),
    })
  }).collect();
  let revoked = count(s,
    "SELECT COUNT(*) FROM delegation_records WHERE status='revoked'");
  Ok(serde_json::json!({
    "policy": delegation_revoke_policy(s), "items": items,
    "activeEdges": edges.len(), "revokedTotal": revoked,
    "note": if items.is_empty() {
      "无生效委托链（登记委托后可在此级联撤销）".into()
    } else {
      format!("生效委托 {} 条、涉及 {} 个 agent；暂停任一 agent 将级联撤销其下游全部委托（历史已撤销 {revoked} 条）",
        edges.len(), items.len())
    },
  }))
}

#[tauri::command]
pub fn agentos_delegation_revoke_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, delegation_revoke_value)
}

#[tauri::command]
pub fn agentos_delegation_revoke_set(
  app: AppHandle, policy: DelegationRevokePolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "delegation_revoke_policy", &policy)?;
    delegation_revoke_value(s)
  })
}

/// 级联撤销：agent 及其下游的生效委托全部 revoked。
#[tauri::command]
pub fn agentos_delegation_revoke_run(
  app: AppHandle, agent: String,
) -> Result<serde_json::Value, String> {
  if agent.trim().is_empty() {
    return Err("agent 名不能为空".into());
  }
  with_store(&app, |s| {
    let policy = delegation_revoke_policy(s);
    if !policy.enabled {
      return Err("委托撤销级联未启用，先在卡片启用".into());
    }
    let edges = active_delegation_edges(s)?;
    let affected = cascade_agents(&edges, agent.trim());
    let mut revoked = 0;
    for name in &affected {
      revoked += s.conn.execute(
        "UPDATE delegation_records SET status='revoked' \
         WHERE status IN ('active','narrowed') \
         AND (parent_agent=?1 OR child_agent=?1)",
        params![name]).map_err(|e| e.to_string())?;
    }
    let mut ceiling_blocked = 0;
    if policy.cascade_ceiling {
      for name in &affected {
        ceiling_blocked += s.conn.execute(
          "UPDATE trust_ceiling_records SET status='blocked' \
           WHERE parent_agent=?1 OR child_agent=?1",
          params![name]).map_err(|e| e.to_string())?;
      }
    }
    let mut names: Vec<String> =
      affected.into_iter().collect();
    names.sort();
    log_decision(s, "delegation_revoke", "cascade_revoke",
      &format!("暂停「{}」级联撤销委托 {revoked} 条、天花板 {ceiling_blocked} 条，影响 {}",
        agent.trim(), names.join("、")));
    let mut value = delegation_revoke_value(s)?;
    value["revokedNow"] = serde_json::json!(revoked);
    value["affectedAgents"] = serde_json::json!(names);
    value["note"] = serde_json::json!(format!(
      "已暂停「{}」：级联撤销委托 {revoked} 条、信任天花板置 blocked {ceiling_blocked} 条，影响 agent {}",
      agent.trim(), names.join("、")));
    Ok(value)
  })
}

// ---------- §22-2 工具输出 effects（Bedrock Guardrails 形态） ----------
// 工具输出回 agent 前检查：redactOutput 掩码敏感信息放行、
// suppressOutput 整段扣留、interruptOutput 在首个敏感行截断。
// 接 file_read/http_get 返回路径。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct OutputGuardPolicy {
  pub enabled: bool,
  pub effect: String,
}
impl Default for OutputGuardPolicy {
  fn default() -> Self {
    OutputGuardPolicy { enabled: false, effect: "redact".into() }
  }
}

/// 输出敏感检出（纯逻辑）：返回命中类别清单。
pub fn output_findings(text: &str) -> Vec<String> {
  let lower = text.to_lowercase();
  let mut kinds = vec![];
  if ["token=", "password", "secret", "api_key", "apikey",
      "authorization:", "bearer ", "-----begin"]
    .iter().any(|k| lower.contains(k))
  {
    kinds.push("secret".into());
  }
  let (score, _) = super::round11::scan_injection(text, &[]);
  if score > 0 {
    kinds.push("injection".into());
  }
  kinds
}

/// 按 effect 处理输出（纯逻辑）：返回 (处理后文本, 命中类别)。
pub fn apply_output_effect(
  text: &str, effect: &str,
) -> (String, Vec<String>) {
  let kinds = output_findings(text);
  if kinds.is_empty() {
    return (text.to_string(), kinds);
  }
  match effect {
    "suppress" => (format!(
      "[工具输出已被扣留：检出 {}，suppressOutput]",
      kinds.join("、")), kinds),
    "interrupt" => {
      let mut kept = vec![];
      for line in text.lines() {
        if !output_findings(line).is_empty() { break; }
        kept.push(line);
      }
      (format!("{}\n[输出在此截断：其后检出 {}，interruptOutput]",
        kept.join("\n"), kinds.join("、")), kinds)
    }
    _ => (redact_detail(text), kinds),
  }
}

fn output_guard_policy(s: &Store) -> OutputGuardPolicy {
  setting_json(s, "output_guard_policy")
}

/// 工具返回路径（enhance 调用）：启用时按 effect 处理并留痕。
pub(crate) fn output_guard_enforce(
  s: &Store, tool: &str, text: String,
) -> String {
  let policy = output_guard_policy(s);
  if !policy.enabled { return text; }
  let (out, kinds) = apply_output_effect(&text, &policy.effect);
  if !kinds.is_empty() {
    log_decision(s, tool, "output_guard",
      &format!("工具输出检出 {}，effect={} 处理后放行/扣留",
        kinds.join("、"), policy.effect));
  }
  out
}

fn output_guard_value(s: &Store, sample: &str)
  -> Result<serde_json::Value, String> {
  let policy = output_guard_policy(s);
  let (preview, kinds) = if sample.is_empty() {
    (String::new(), vec![])
  } else {
    apply_output_effect(sample, &policy.effect)
  };
  let hits = count(s,
    "SELECT COUNT(*) FROM tool_guard_log \
     WHERE action='output_guard'");
  Ok(serde_json::json!({
    "policy": policy, "preview": preview, "findings": kinds,
    "hits": hits,
    "note": format!("工具输出 effects：{}（effect={}，历史处理 {hits} 次；接 file_read/http_get 返回路径）",
      if policy.enabled { "已启用" } else { "未启用" },
      policy.effect),
  }))
}

#[tauri::command]
pub fn agentos_output_guard_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| output_guard_value(s, ""))
}

#[tauri::command]
pub fn agentos_output_guard_set(
  app: AppHandle, policy: OutputGuardPolicy,
) -> Result<serde_json::Value, String> {
  if !matches!(policy.effect.as_str(),
    "redact" | "suppress" | "interrupt")
  {
    return Err("effect 只能是 redact/suppress/interrupt".into());
  }
  with_store(&app, |s| {
    setting_json_set(s, "output_guard_policy", &policy)?;
    output_guard_value(s, "")
  })
}

/// 试处理样本（不执行工具）。
#[tauri::command]
pub fn agentos_output_guard_test(
  app: AppHandle, sample: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| output_guard_value(s, &sample))
}

// ---------- §22-3 影子 agent 发现（AIDR 形态） ----------
// 实际活动主体（工具审计/MCP/A2A）与身份登记册对账：未登记
// 就在活动的主体=影子 agent，报警并可一键补登记（带负责人
// 待补标记），避免清单外主体长期裸奔。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ShadowAgentPolicy {
  pub enabled: bool,
  pub min_activity: i64,
}
impl Default for ShadowAgentPolicy {
  fn default() -> Self {
    ShadowAgentPolicy { enabled: false, min_activity: 1 }
  }
}

/// 内置工具主体（不算影子）。
pub const BUILTIN_SUBJECTS: &[&str] = &[
  "file_list", "file_read", "file_write", "http_get", "note_save",
  "note_read", "kb_search", "memory_write",
];

/// 影子判定（纯逻辑）：非内置且未登记。
pub fn is_shadow_agent(
  subject: &str, registered: &std::collections::HashSet<String>,
) -> bool {
  let subject = subject.trim();
  !subject.is_empty()
    && !BUILTIN_SUBJECTS.contains(&subject)
    && !registered.contains(subject)
}

fn shadow_agent_policy(s: &Store) -> ShadowAgentPolicy {
  setting_json(s, "shadow_agent_policy")
}

fn shadow_agent_value(s: &Store) -> Result<serde_json::Value, String> {
  let policy = shadow_agent_policy(s);
  let registered: std::collections::HashSet<String> = {
    let mut stmt = s.conn.prepare(
      "SELECT name FROM agent_identities",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(0))
      .map_err(|e| e.to_string())?;
    rows.collect::<Result<std::collections::HashSet<_>, _>>()
      .map_err(|e| e.to_string())?
  };
  let mut activity: BTreeMap<String, (String, i64)> =
    BTreeMap::new();
  {
    let mut stmt = s.conn.prepare(
      "SELECT tool,COUNT(*) FROM tool_audit GROUP BY tool",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
    }).map_err(|e| e.to_string())?;
    for row in rows {
      let (tool, n) = row.map_err(|e| e.to_string())?;
      activity.insert(tool, ("tool_audit".into(), n));
    }
  }
  for (table, source) in [("mcp_servers", "mcp"),
                          ("a2a_agents", "a2a")] {
    let mut stmt = s.conn.prepare(&format!(
      "SELECT name FROM {table} WHERE enabled!=0"))
      .map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(0))
      .map_err(|e| e.to_string())?;
    for row in rows {
      let name = row.map_err(|e| e.to_string())?;
      activity.entry(name).or_insert((source.into(), 1));
    }
  }
  let items: Vec<serde_json::Value> = activity.iter()
    .filter(|(subject, (_, n))| {
      *n >= policy.min_activity.max(1)
        && is_shadow_agent(subject, &registered)
    })
    .map(|(subject, (source, n))| serde_json::json!({
      "subject": subject, "source": source, "activity": n,
    })).collect();
  Ok(serde_json::json!({
    "policy": policy, "items": items, "shadows": items.len(),
    "registered": registered.len(),
    "note": if items.is_empty() {
      format!("无影子 agent：活动主体均已登记（登记册 {} 条）",
        registered.len())
    } else {
      format!("⚠ {} 个影子 agent 在活动但未登记身份册（清单外主体），可一键补登记后补负责人",
        items.len())
    },
  }))
}

#[tauri::command]
pub fn agentos_shadow_agent_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, shadow_agent_value)
}

#[tauri::command]
pub fn agentos_shadow_agent_set(
  app: AppHandle, policy: ShadowAgentPolicy,
) -> Result<serde_json::Value, String> {
  let mut policy = policy;
  policy.min_activity = policy.min_activity.clamp(1, 10000);
  with_store(&app, |s| {
    setting_json_set(s, "shadow_agent_policy", &policy)?;
    shadow_agent_value(s)
  })
}

/// 补登记影子 agent（name 为空=全部）。
#[tauri::command]
pub fn agentos_shadow_agent_register(
  app: AppHandle, name: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let value = shadow_agent_value(s)?;
    let mut registered_now = 0;
    for item in value["items"].as_array().cloned()
      .unwrap_or_default()
    {
      let subject = item["subject"].as_str().unwrap_or("");
      if !name.trim().is_empty() && subject != name.trim() {
        continue;
      }
      let now = now_ms();
      s.conn.execute(
        "INSERT INTO agent_identities VALUES(?1,'shadow',?2,'',\
         '[]','',0,'影子 agent 补登记，待补负责人','shadow',?3,?3)",
        params![uuid::Uuid::new_v4().to_string(), subject, now],
      ).map_err(|e| e.to_string())?;
      registered_now += 1;
    }
    if registered_now > 0 {
      log_decision(s, "shadow_agent", "register",
        &format!("影子 agent 补登记 {registered_now} 个"));
    }
    let mut value = shadow_agent_value(s)?;
    value["registeredNow"] = serde_json::json!(registered_now);
    value["note"] = serde_json::json!(format!(
      "{}；本次补登记 {registered_now} 个（待补负责人）",
      value["note"].as_str().unwrap_or("")));
    Ok(value)
  })
}

#[cfg(test)]
mod round18_extra_tests {
  use super::*;

  #[test]
  fn delegation_revoke_cascade() {
    let edges = vec![
      ("a".into(), "b".into()), ("b".into(), "c".into()),
      ("x".into(), "y".into()), ("c".into(), "b".into()),
    ];
    let affected = cascade_agents(&edges, "a");
    assert_eq!(affected.len(), 3);
    assert!(affected.contains("c") && !affected.contains("x"));
    let s = Store::open_memory().unwrap();
    for (id, parent, child) in
      [("d1", "a", "b"), ("d2", "b", "c"), ("d3", "x", "y")]
    {
      s.conn.execute(
        "INSERT INTO delegation_records VALUES(?1,'',?2,?3,'[]',\
         '[]','[]','[]','active','',?4)",
        params![id, parent, child, now_ms()]).unwrap();
    }
    let value = delegation_revoke_value(&s).unwrap();
    assert_eq!(value["activeEdges"], 3);
    let a = value["items"].as_array().unwrap().iter()
      .find(|i| i["agent"] == "a").unwrap();
    assert_eq!(a["downstream"], 2);
  }

  #[test]
  fn output_guard_effects() {
    let text = "正常行\ntoken=abc123\n后续";
    let (out, kinds) = apply_output_effect(text, "redact");
    assert!(kinds.contains(&"secret".to_string()));
    assert!(!out.contains("abc123"), "{out}");
    let (out, _) = apply_output_effect(text, "suppress");
    assert!(out.contains("扣留") && !out.contains("abc123"));
    let (out, _) = apply_output_effect(text, "interrupt");
    assert!(out.contains("正常行") && !out.contains("后续"),
      "{out}");
    let (out, kinds) = apply_output_effect("干净输出", "suppress");
    assert_eq!(out, "干净输出");
    assert!(kinds.is_empty());
    let s = Store::open_memory().unwrap();
    assert_eq!(output_guard_enforce(&s, "file_read",
      text.into()), text, "未启用原样放行");
    setting_json_set(&s, "output_guard_policy",
      &OutputGuardPolicy { enabled: true,
        effect: "suppress".into() }).unwrap();
    assert!(output_guard_enforce(&s, "file_read", text.into())
      .contains("扣留"));
  }

  #[test]
  fn shadow_agent_discovery() {
    let registered: std::collections::HashSet<String> =
      ["known-mcp".to_string()].into_iter().collect();
    assert!(is_shadow_agent("mystery-tool", &registered));
    assert!(!is_shadow_agent("file_read", &registered));
    assert!(!is_shadow_agent("known-mcp", &registered));
    let s = Store::open_memory().unwrap();
    s.conn.execute(
      "INSERT INTO tool_audit VALUES('a1','mystery-tool','{}',1,?1)",
      params![now_ms()]).unwrap();
    s.conn.execute(
      "INSERT INTO tool_audit VALUES('a2','file_read','x',1,?1)",
      params![now_ms()]).unwrap();
    let value = shadow_agent_value(&s).unwrap();
    assert_eq!(value["shadows"], 1, "{}", value["note"]);
    assert_eq!(value["items"][0]["subject"], "mystery-tool");
  }
}
