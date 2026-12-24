//! 第二十五轮（2026-12-24，§28 候选 4-10 七项全做）：
//! 事件触发治理编排、团队共享记忆 RBAC、运维事故报告 agent、
//! 护栏检测范围分维、工具级 L7 策略登记、审计条目直达轨迹
//! 增强、轨迹 token 细化归因。只借功能形态（事件触发多步
//! 工作流治理门失败自动停、个人/团队记忆空间分级读写、监控
//! 失败聚合一份事故报告、护栏查文本/文件/两者分维、网关层
//! 工具级参数/域名/速率策略、审计条目一键定位轨迹上下文、
//! token 按节点拆分占比），不复制外部代码；新命令同步
//! lib.rs/build.rs/capabilities 三处。工具级 L7 接入工具闸口
//! 真实拦截（启用时），其余为登记/扫描/审计台账；事故报告
//! 推送通道只登记留痕，真实外发需桌面通道配置。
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

// ---------- 1. 事件触发治理编排（event-triggered governance） ----------
// 状态变更/漏洞/webhook 事件触发多步工作流：步骤 note: 留痕、
// gate:deny:<词> 载荷含词即治理门失败、gate:require:<词> 缺词
// 即失败；门失败自动停，后续步骤跳过，全程留痕。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct EventGovPolicy {
  pub enabled: bool,
}
impl Default for EventGovPolicy {
  fn default() -> Self { EventGovPolicy { enabled: false } }
}

/// 步骤执行（纯逻辑）：返回 (status, 明细行, 已执行步数)。
/// 治理门失败 status=stopped，其余 done。
pub fn run_gov_steps(
  steps: &[String], payload: &str,
) -> (String, Vec<String>, usize) {
  let mut lines = vec![];
  let mut executed = 0usize;
  for (i, step) in steps.iter().enumerate() {
    let step = step.trim();
    if let Some(kw) = step.strip_prefix("gate:deny:") {
      executed += 1;
      if !kw.is_empty() && payload.contains(kw) {
        lines.push(format!(
          "步骤{} 治理门失败：载荷含禁用词「{kw}」，自动停", i + 1));
        return ("stopped".into(), lines, executed);
      }
      lines.push(format!("步骤{} 治理门通过（deny:{kw}）", i + 1));
    } else if let Some(kw) = step.strip_prefix("gate:require:") {
      executed += 1;
      if !kw.is_empty() && !payload.contains(kw) {
        lines.push(format!(
          "步骤{} 治理门失败：载荷缺必需词「{kw}」，自动停", i + 1));
        return ("stopped".into(), lines, executed);
      }
      lines.push(format!("步骤{} 治理门通过（require:{kw}）", i + 1));
    } else {
      executed += 1;
      let text = step.strip_prefix("note:").unwrap_or(step);
      lines.push(format!("步骤{} 执行：{text}", i + 1));
    }
  }
  ("done".into(), lines, executed)
}

/// 事件是否命中工作流（纯逻辑）：触发类型相同且模式为空或
/// 为载荷子串。
pub fn event_matches(
  wf_kind: &str, pattern: &str, kind: &str, payload: &str,
) -> bool {
  wf_kind == kind
    && (pattern.trim().is_empty() || payload.contains(pattern.trim()))
}

fn event_gov_policy(s: &Store) -> EventGovPolicy {
  setting_json(s, "event_governance_policy")
}

fn event_gov_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy = event_gov_policy(s);
  let mut items = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT name,trigger_kind,pattern,steps,runs,stops \
       FROM event_gov_workflows ORDER BY updated_at_ms DESC LIMIT 20",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "name": r.get::<_, String>(0)?,
        "triggerKind": r.get::<_, String>(1)?,
        "pattern": r.get::<_, String>(2)?,
        "steps": r.get::<_, String>(3)?,
        "runs": r.get::<_, i64>(4)?, "stops": r.get::<_, i64>(5)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  }
  let stopped = count(s,
    "SELECT COUNT(*) FROM event_gov_runs WHERE status='stopped'");
  Ok(serde_json::json!({
    "policy": policy, "items": items, "last": last,
    "stoppedRuns": stopped,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "事件触发治理编排已启用：{} 个工作流，历史治理门自动停 {} 次",
        items.len(), stopped),
      None => "事件触发治理编排未启用".to_string(),
    },
  }))
}

fn event_gov_manage(
  s: &Store, action: &str, name: &str, trigger_kind: &str,
  pattern: &str, steps: &str, payload: &str,
) -> Result<serde_json::Value, String> {
  match action {
    "register" => {
      if name.trim().is_empty() {
        return Err("工作流名不能为空".into());
      }
      let kind = match trigger_kind {
        "vuln" | "webhook" => trigger_kind,
        _ => "status_change",
      };
      s.conn.execute(
        "INSERT INTO event_gov_workflows VALUES(?1,?2,?3,?4,0,0,?5) \
         ON CONFLICT(name) DO UPDATE SET trigger_kind=?2, \
         pattern=?3, steps=?4, updated_at_ms=?5",
        params![name, kind, pattern, steps, now_ms()],
      ).map_err(|e| e.to_string())?;
      log_decision(s, "event_governance", "register",
        &format!("登记事件工作流 {name}（{kind}）"));
      Ok(serde_json::json!({ "note": format!(
        "已登记事件工作流 {name}（{kind}，模式「{pattern}」）") }))
    }
    "trigger" => {
      let kind = match trigger_kind {
        "vuln" | "webhook" => trigger_kind,
        _ => "status_change",
      };
      let mut workflows = vec![];
      {
        let mut stmt = s.conn.prepare(
          "SELECT name,trigger_kind,pattern,steps \
           FROM event_gov_workflows",
        ).map_err(|e| e.to_string())?;
        let rows = stmt.query_map([], |r| {
          Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?,
              r.get::<_, String>(2)?, r.get::<_, String>(3)?))
        }).map_err(|e| e.to_string())?;
        for row in rows { workflows.push(row.map_err(|e| e.to_string())?); }
      }
      let mut results = vec![];
      for (wf, wf_kind, wf_pattern, wf_steps) in &workflows {
        if !event_matches(wf_kind, wf_pattern, kind, payload) {
          continue;
        }
        let step_list: Vec<String> = wf_steps
          .split([';', '；', '\n'])
          .map(|x| x.trim().to_string())
          .filter(|x| !x.is_empty()).collect();
        let (status, lines, executed) =
          run_gov_steps(&step_list, payload);
        let detail = lines.join("\n");
        s.conn.execute(
          "INSERT INTO event_gov_runs VALUES(?1,?2,?3,?4,?5,?6,?7)",
          params![uuid::Uuid::new_v4().to_string(), wf, kind,
                  payload.chars().take(300).collect::<String>(),
                  status, detail, now_ms()],
        ).map_err(|e| e.to_string())?;
        s.conn.execute(
          "UPDATE event_gov_workflows SET runs=runs+1, \
           stops=stops+?1 WHERE name=?2",
          params![(status == "stopped") as i64, wf],
        ).map_err(|e| e.to_string())?;
        if status == "stopped" {
          log_decision(s, "event_governance", "gate_stopped",
            &format!("工作流 {wf} 治理门失败自动停：{detail}"));
        }
        results.push(format!(
          "{wf}：{status}（执行 {executed}/{} 步）\n{detail}",
          step_list.len()));
      }
      Ok(serde_json::json!({ "matched": results.len(), "note":
        if results.is_empty() {
          format!("事件（{kind}）未命中任何工作流")
        } else {
          format!("事件（{kind}）触发 {} 个工作流：\n{}",
            results.len(), results.join("\n"))
        } }))
    }
    _ => Err("action 须为 register 或 trigger".into()),
  }
}

#[tauri::command]
pub fn agentos_event_governance_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| event_gov_value(s, None))
}

#[tauri::command]
pub fn agentos_event_governance_set(
  app: AppHandle, policy: EventGovPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "event_governance_policy", &policy)?;
    event_gov_value(s, None)
  })
}

#[tauri::command]
pub fn agentos_event_governance_manage(
  app: AppHandle, action: String, name: String,
  trigger_kind: String, pattern: String, steps: String,
  payload: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = event_gov_manage(s, &action, &name, &trigger_kind,
      &pattern, &steps, &payload)?;
    event_gov_value(s, Some(last))
  })
}

// ---------- 2. 团队共享记忆 RBAC（shared memory RBAC 形态） ----------
// 个人/团队记忆空间登记 + 主体角色授权（viewer/editor/admin），
// 读写/管理判定与越权审计；个人空间仅所有者。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct MemoryRbacPolicy {
  pub enabled: bool,
}
impl Default for MemoryRbacPolicy {
  fn default() -> Self { MemoryRbacPolicy { enabled: false } }
}

/// 角色等级（纯逻辑）。
pub fn role_rank(role: &str) -> i64 {
  match role { "viewer" => 1, "editor" => 2, "admin" => 3, _ => 0 }
}

/// RBAC 判定（纯逻辑）：所有者全通；个人空间非所有者全拒；
/// 团队空间 viewer 读、editor 读写、admin 全通。
pub fn rbac_allowed(
  space_kind: &str, owner: &str, principal: &str,
  role: Option<&str>, op: &str,
) -> bool {
  if !owner.is_empty() && owner == principal {
    return true;
  }
  if space_kind != "team" {
    return false;
  }
  let rank = role.map(role_rank).unwrap_or(0);
  match op {
    "read" => rank >= 1,
    "write" => rank >= 2,
    "admin" => rank >= 3,
    _ => false,
  }
}

fn memory_rbac_policy(s: &Store) -> MemoryRbacPolicy {
  setting_json(s, "memory_rbac_policy")
}

fn memory_rbac_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy = memory_rbac_policy(s);
  let mut items = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT sp.space,sp.kind,sp.owner, \
       (SELECT COUNT(*) FROM memory_rbac_grants g \
        WHERE g.space=sp.space), \
       (SELECT COUNT(*) FROM memories m WHERE m.scope=sp.space) \
       FROM memory_rbac_spaces sp ORDER BY sp.updated_at_ms DESC LIMIT 20",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "space": r.get::<_, String>(0)?,
        "kind": r.get::<_, String>(1)?,
        "owner": r.get::<_, String>(2)?,
        "grants": r.get::<_, i64>(3)?,
        "memories": r.get::<_, i64>(4)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  }
  let denied = count(s,
    "SELECT COUNT(*) FROM memory_rbac_audit WHERE allowed=0");
  Ok(serde_json::json!({
    "policy": policy, "items": items, "last": last,
    "denied": denied,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "团队共享记忆 RBAC 已启用：{} 个记忆空间，历史越权拒绝 {} 次",
        items.len(), denied),
      None => "团队共享记忆 RBAC 未启用".to_string(),
    },
  }))
}

fn memory_rbac_manage(
  s: &Store, action: &str, space: &str, kind: &str, owner: &str,
  principal: &str, role: &str, op: &str,
) -> Result<serde_json::Value, String> {
  if space.trim().is_empty() {
    return Err("记忆空间名不能为空".into());
  }
  match action {
    "register_space" => {
      let kind = if kind == "team" { "team" } else { "personal" };
      s.conn.execute(
        "INSERT INTO memory_rbac_spaces VALUES(?1,?2,?3,?4) \
         ON CONFLICT(space) DO UPDATE SET kind=?2, owner=?3, \
         updated_at_ms=?4",
        params![space, kind, owner, now_ms()],
      ).map_err(|e| e.to_string())?;
      log_decision(s, "memory_rbac", "register_space",
        &format!("登记记忆空间 {space}（{kind}，所有者 {owner}）"));
      Ok(serde_json::json!({ "note": format!(
        "已登记记忆空间 {space}（{kind}，所有者 {owner}）") }))
    }
    "grant" => {
      if principal.trim().is_empty() || role_rank(role) == 0 {
        return Err("授权需主体与角色 viewer/editor/admin".into());
      }
      s.conn.execute(
        "INSERT INTO memory_rbac_grants VALUES(?1,?2,?3,?4) \
         ON CONFLICT(space,principal) DO UPDATE SET role=?3, \
         updated_at_ms=?4",
        params![space, principal, role, now_ms()],
      ).map_err(|e| e.to_string())?;
      log_decision(s, "memory_rbac", "grant",
        &format!("授权 {principal} 对空间 {space} 为 {role}"));
      Ok(serde_json::json!({ "note": format!(
        "已授权 {principal} 对空间 {space} 为 {role}") }))
    }
    "check" => {
      let row: Option<(String, String)> = s.conn.query_row(
        "SELECT kind,owner FROM memory_rbac_spaces WHERE space=?1",
        params![space], |r| Ok((r.get(0)?, r.get(1)?))).ok();
      let (allowed, reason) = match &row {
        Some((kind, owner)) => {
          let role: Option<String> = s.conn.query_row(
            "SELECT role FROM memory_rbac_grants \
             WHERE space=?1 AND principal=?2",
            params![space, principal], |r| r.get(0)).ok();
          let ok = rbac_allowed(kind, owner, principal,
            role.as_deref(), op);
          (ok, if ok { "角色权限内".to_string() }
           else { format!("角色 {} 无 {op} 权限",
             role.as_deref().unwrap_or("无")) })
        }
        None => (false, "空间未登记，默认拒绝".to_string()),
      };
      s.conn.execute(
        "INSERT INTO memory_rbac_audit VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), space, principal,
                op, allowed as i64, now_ms()],
      ).map_err(|e| e.to_string())?;
      if !allowed {
        log_decision(s, "memory_rbac", "access_denied",
          &format!("{principal} 对空间 {space} 的 {op} 被拒：{reason}"));
      }
      Ok(serde_json::json!({ "allowed": allowed, "note": format!(
        "RBAC 判定 {principal} {op} 空间 {space}：{}（{reason}）",
        if allowed { "允许" } else { "拒绝" }) }))
    }
    _ => Err("action 须为 register_space/grant/check".into()),
  }
}

#[tauri::command]
pub fn agentos_memory_rbac_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| memory_rbac_value(s, None))
}

#[tauri::command]
pub fn agentos_memory_rbac_set(
  app: AppHandle, policy: MemoryRbacPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "memory_rbac_policy", &policy)?;
    memory_rbac_value(s, None)
  })
}

#[tauri::command]
pub fn agentos_memory_rbac_manage(
  app: AppHandle, action: String, space: String, kind: String,
  owner: String, principal: String, role: String, op: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = memory_rbac_manage(s, &action, &space, &kind,
      &owner, &principal, &role, &op)?;
    memory_rbac_value(s, Some(last))
  })
}

// ---------- 3. 运维事故报告 agent（ops incident report 形态） ----------
// 窗口内失败节点/看门狗告警/护栏拦截/触发失败聚合为一份
// 事故报告（严重度评分+明细+建议），推送通道登记留痕。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct OpsIncidentPolicy {
  pub enabled: bool,
  pub window_hours: i64,
  pub push_channel: String, // 登记的推送通道名（真实外发需桌面配置）
}
impl Default for OpsIncidentPolicy {
  fn default() -> Self {
    OpsIncidentPolicy { enabled: false, window_hours: 24,
      push_channel: String::new() }
  }
}

/// 严重度（纯逻辑）：失败节点与告警权重最高。
pub fn incident_severity(
  failed_nodes: i64, alerts: i64, guard_blocks: i64,
  trigger_fails: i64,
) -> (i64, &'static str) {
  let score = failed_nodes * 3 + alerts * 2 + guard_blocks
    + trigger_fails * 2;
  let level = if score >= 30 { "critical" }
    else if score >= 15 { "high" }
    else if score >= 5 { "medium" }
    else if score > 0 { "low" } else { "none" };
  (score, level)
}

fn ops_incident_policy(s: &Store) -> OpsIncidentPolicy {
  setting_json(s, "ops_incident_policy")
}

fn ops_incident_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy = ops_incident_policy(s);
  let mut items = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT severity,summary,channel,created_at_ms \
       FROM ops_incident_reports ORDER BY created_at_ms DESC LIMIT 10",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "severity": r.get::<_, String>(0)?,
        "summary": r.get::<_, String>(1)?,
        "channel": r.get::<_, String>(2)?,
        "createdAtMs": r.get::<_, i64>(3)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  }
  Ok(serde_json::json!({
    "policy": policy, "items": items, "last": last,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "运维事故报告 agent 已启用：窗口 {} 小时，已生成 {} 份报告",
        policy.window_hours, items.len()),
      None => "运维事故报告 agent 未启用".to_string(),
    },
  }))
}

fn ops_incident_generate(
  s: &Store,
) -> Result<serde_json::Value, String> {
  let policy = ops_incident_policy(s);
  let since = now_ms()
    - policy.window_hours.max(1) * 3_600_000;
  let q = |sql: &str| -> i64 {
    s.conn.query_row(sql, params![since], |r| r.get(0))
      .unwrap_or(0)
  };
  let failed = q("SELECT COUNT(*) FROM node_traces \
    WHERE status='failed' AND started_at_ms>=?1");
  let alerts = q("SELECT COUNT(*) FROM watchdog_alerts \
    WHERE created_at_ms>=?1");
  let blocks = q("SELECT COUNT(*) FROM tool_guard_log \
    WHERE created_at_ms>=?1 AND (action LIKE '%block%' \
    OR action LIKE '%denied%' OR action LIKE '%stopped%')");
  let trigger_fails = q("SELECT COUNT(*) FROM trigger_logs \
    WHERE ok=0 AND created_at_ms>=?1");
  let (score, level) =
    incident_severity(failed, alerts, blocks, trigger_fails);
  let mut top_failed = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT node_title,error FROM node_traces \
       WHERE status='failed' AND started_at_ms>=?1 \
       ORDER BY started_at_ms DESC LIMIT 5",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map(params![since], |r| {
      Ok(format!("- {}：{}", r.get::<_, String>(0)?,
        r.get::<_, String>(1)?.chars().take(120).collect::<String>()))
    }).map_err(|e| e.to_string())?;
    for row in rows { top_failed.push(row.map_err(|e| e.to_string())?); }
  }
  let summary = format!(
    "窗口 {} 小时：失败节点 {failed}、看门狗告警 {alerts}、\
     护栏拦截 {blocks}、触发失败 {trigger_fails}，\
     严重度 {level}（评分 {score}）", policy.window_hours);
  let report = format!(
    "运维事故报告\n{summary}\n最近失败节点：\n{}\n建议：{}",
    if top_failed.is_empty() { "- 无".to_string() }
    else { top_failed.join("\n") },
    match level {
      "critical" | "high" =>
        "立即排查失败节点与告警源，必要时启用服务暂停开关止血",
      "medium" => "安排排查高频失败与拦截原因",
      "low" => "持续观察，无需立即处置",
      _ => "窗口内无事故信号",
    });
  let channel = if policy.push_channel.trim().is_empty() {
    "未登记".to_string()
  } else { policy.push_channel.clone() };
  s.conn.execute(
    "INSERT INTO ops_incident_reports VALUES(?1,?2,?3,?4,?5,?6)",
    params![uuid::Uuid::new_v4().to_string(), level, summary,
            report, channel, now_ms()],
  ).map_err(|e| e.to_string())?;
  log_decision(s, "ops_incident", "report_generated",
    &format!("{summary}；推送通道登记：{channel}"));
  Ok(serde_json::json!({
    "severity": level, "score": score, "report": report,
    "note": format!("{report}\n推送通道：{channel}\
      （登记留痕，真实外发需桌面通道配置）"),
  }))
}

#[tauri::command]
pub fn agentos_ops_incident_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| ops_incident_value(s, None))
}

#[tauri::command]
pub fn agentos_ops_incident_set(
  app: AppHandle, policy: OpsIncidentPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "ops_incident_policy", &policy)?;
    ops_incident_value(s, None)
  })
}

#[tauri::command]
pub fn agentos_ops_incident_generate(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ops_incident_generate(s)?;
    ops_incident_value(s, Some(last))
  })
}

// ---------- 4. 护栏检测范围分维（guardrail scope 形态） ----------
// 每护栏登记检测范围 text/file/both 与类别，覆盖缺口显形：
// 某类别只有文本护栏、文件载荷无人查即缺口。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GuardrailScopePolicy {
  pub enabled: bool,
}
impl Default for GuardrailScopePolicy {
  fn default() -> Self { GuardrailScopePolicy { enabled: false } }
}

/// 范围是否覆盖载荷类型（纯逻辑）。
pub fn scope_covers(scope: &str, payload_kind: &str) -> bool {
  scope == "both" || scope == payload_kind
}

/// 覆盖缺口（纯逻辑）：按类别查 text/file 是否都有护栏覆盖。
pub fn scope_gaps(
  entries: &[(String, String, String)], // (name, category, scope)
) -> Vec<String> {
  let mut cats: Vec<String> = vec![];
  for (_, c, _) in entries {
    if !cats.contains(c) { cats.push(c.clone()); }
  }
  let mut gaps = vec![];
  for cat in &cats {
    for kind in ["text", "file"] {
      let covered = entries.iter().any(|(_, c, sc)|
        c == cat && scope_covers(sc, kind));
      if !covered {
        gaps.push(format!("类别 {cat} 无 {kind} 载荷护栏覆盖"));
      }
    }
  }
  gaps
}

fn guardrail_scope_policy(s: &Store) -> GuardrailScopePolicy {
  setting_json(s, "guardrail_scope_policy")
}

fn guardrail_scope_entries(
  s: &Store,
) -> Result<Vec<(String, String, String)>, String> {
  let mut out = vec![];
  let mut stmt = s.conn.prepare(
    "SELECT name,category,scope FROM guardrail_scopes \
     ORDER BY updated_at_ms DESC LIMIT 50",
  ).map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| {
    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?,
        r.get::<_, String>(2)?))
  }).map_err(|e| e.to_string())?;
  for row in rows { out.push(row.map_err(|e| e.to_string())?); }
  Ok(out)
}

fn guardrail_scope_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy = guardrail_scope_policy(s);
  let entries = guardrail_scope_entries(s)?;
  let gaps = scope_gaps(&entries);
  let items: Vec<serde_json::Value> = entries.iter().map(|(n, c, sc)|
    serde_json::json!({ "name": n, "category": c, "scope": sc })
  ).collect();
  Ok(serde_json::json!({
    "policy": policy, "items": items, "gaps": gaps, "last": last,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "护栏检测范围分维已启用：{} 个护栏登记，覆盖缺口 {} 个{}",
        items.len(), gaps.len(),
        if gaps.is_empty() { String::new() }
        else { format!("：{}", gaps.join("；")) }),
      None => "护栏检测范围分维未启用".to_string(),
    },
  }))
}

fn guardrail_scope_manage(
  s: &Store, action: &str, name: &str, category: &str,
  scope: &str, payload_kind: &str,
) -> Result<serde_json::Value, String> {
  match action {
    "register" => {
      if name.trim().is_empty() {
        return Err("护栏名不能为空".into());
      }
      let scope = match scope {
        "file" | "both" => scope, _ => "text",
      };
      let category = if category.trim().is_empty() {
        "general"
      } else { category.trim() };
      s.conn.execute(
        "INSERT INTO guardrail_scopes VALUES(?1,?2,?3,?4) \
         ON CONFLICT(name) DO UPDATE SET category=?2, scope=?3, \
         updated_at_ms=?4",
        params![name, category, scope, now_ms()],
      ).map_err(|e| e.to_string())?;
      log_decision(s, "guardrail_scope", "register",
        &format!("登记护栏 {name}（{category}/{scope}）"));
      Ok(serde_json::json!({ "note": format!(
        "已登记护栏 {name}：类别 {category}，检测范围 {scope}") }))
    }
    "check" => {
      let kind = if payload_kind == "file" { "file" } else { "text" };
      let entries = guardrail_scope_entries(s)?;
      let applying: Vec<String> = entries.iter()
        .filter(|(_, _, sc)| scope_covers(sc, kind))
        .map(|(n, c, _)| format!("{n}({c})")).collect();
      let gaps = scope_gaps(&entries);
      if applying.is_empty() {
        log_decision(s, "guardrail_scope", "coverage_gap",
          &format!("{kind} 载荷无任何护栏覆盖"));
      }
      Ok(serde_json::json!({
        "applying": applying, "gaps": gaps, "note": format!(
          "{kind} 载荷适用护栏 {} 个{}；覆盖缺口 {} 个{}",
          applying.len(),
          if applying.is_empty() { String::new() }
          else { format!("：{}", applying.join("、")) },
          gaps.len(),
          if gaps.is_empty() { String::new() }
          else { format!("：{}", gaps.join("；")) }) }))
    }
    _ => Err("action 须为 register 或 check".into()),
  }
}

#[tauri::command]
pub fn agentos_guardrail_scope_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| guardrail_scope_value(s, None))
}

#[tauri::command]
pub fn agentos_guardrail_scope_set(
  app: AppHandle, policy: GuardrailScopePolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "guardrail_scope_policy", &policy)?;
    guardrail_scope_value(s, None)
  })
}

#[tauri::command]
pub fn agentos_guardrail_scope_manage(
  app: AppHandle, action: String, name: String, category: String,
  scope: String, payload_kind: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = guardrail_scope_manage(s, &action, &name,
      &category, &scope, &payload_kind)?;
    guardrail_scope_value(s, Some(last))
  })
}

// ---------- 5. 工具级 L7 策略登记（L7 tool policy 形态） ----------
// 网关层按工具细粒度策略统一登记：参数禁用词、允许域名、
// 每分钟速率；启用后接入工具闸口真实拦截。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ToolL7Policy {
  pub enabled: bool,
}
impl Default for ToolL7Policy {
  fn default() -> Self { ToolL7Policy { enabled: false } }
}

/// 工具模式匹配（纯逻辑）：`*` 全通、尾 `*` 前缀、其余精确。
pub fn l7_tool_matches(pattern: &str, tool: &str) -> bool {
  pattern == "*"
    || pattern == tool
    || (pattern.ends_with('*')
      && tool.starts_with(&pattern[..pattern.len() - 1]))
}

/// URL 域名提取（纯逻辑）。
pub fn url_host(url: &str) -> String {
  let rest = url.split("://").nth(1).unwrap_or(url);
  rest.split(['/', ':', '?', '#']).next().unwrap_or("")
    .to_lowercase()
}

/// 域名是否允许（纯逻辑）：清单为空不限；支持 *.example.com。
pub fn domain_allowed(allowed: &[String], host: &str) -> bool {
  if allowed.is_empty() || host.is_empty() {
    return true;
  }
  allowed.iter().any(|d| {
    let d = d.trim().to_lowercase();
    d == host
      || (d.starts_with("*.")
        && host.ends_with(&d[1..]))
  })
}

fn tool_l7_policy(s: &Store) -> ToolL7Policy {
  setting_json(s, "tool_l7_policy")
}

fn tool_l7_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy = tool_l7_policy(s);
  let mut items = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT tool,deny_params,allowed_domains,rate_per_minute \
       FROM tool_l7_policies ORDER BY updated_at_ms DESC LIMIT 30",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "tool": r.get::<_, String>(0)?,
        "denyParams": r.get::<_, String>(1)?,
        "allowedDomains": r.get::<_, String>(2)?,
        "ratePerMinute": r.get::<_, i64>(3)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  }
  Ok(serde_json::json!({
    "policy": policy, "items": items, "last": last,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "工具级 L7 策略已启用：{} 条工具策略在闸口强制", items.len()),
      None => "工具级 L7 策略未启用".to_string(),
    },
  }))
}

/// 闸口强制（启用时）：参数禁用词/域名/速率任一违规拦截。
pub fn tool_l7_enforce(
  s: &Store, tool: &str, args: &str, url: Option<&str>,
) -> Result<(), String> {
  if !tool_l7_policy(s).enabled {
    return Ok(());
  }
  let mut policies = vec![];
  {
    let mut stmt = match s.conn.prepare(
      "SELECT tool,deny_params,allowed_domains,rate_per_minute \
       FROM tool_l7_policies") {
      Ok(v) => v, Err(_) => return Ok(()),
    };
    let rows = match stmt.query_map([], |r| {
      Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?,
          r.get::<_, String>(2)?, r.get::<_, i64>(3)?))
    }) { Ok(v) => v, Err(_) => return Ok(()) };
    for row in rows.flatten() { policies.push(row); }
  }
  for (pattern, deny, domains, rate) in &policies {
    if !l7_tool_matches(pattern, tool) {
      continue;
    }
    for kw in split_list(deny) {
      if args.contains(&kw) {
        let msg = format!(
          "工具级 L7 策略拦截：{tool} 参数含禁用词「{kw}」");
        log_decision(s, tool, "l7_param_block", &msg);
        return Err(msg);
      }
    }
    if let Some(u) = url {
      let host = url_host(u);
      if !domain_allowed(&split_list(domains), &host) {
        let msg = format!(
          "工具级 L7 策略拦截：{tool} 域名 {host} 不在允许清单");
        log_decision(s, tool, "l7_domain_block", &msg);
        return Err(msg);
      }
    }
    if *rate > 0 {
      let since = now_ms() - 60_000;
      let recent: i64 = s.conn.query_row(
        "SELECT COUNT(*) FROM tool_l7_calls \
         WHERE tool=?1 AND created_at_ms>=?2",
        params![tool, since], |r| r.get(0)).unwrap_or(0);
      if recent >= *rate {
        let msg = format!(
          "工具级 L7 策略拦截：{tool} 超速率 {rate}/分钟");
        log_decision(s, tool, "l7_rate_block", &msg);
        return Err(msg);
      }
    }
    let _ = s.conn.execute(
      "INSERT INTO tool_l7_calls VALUES(?1,?2,?3)",
      params![uuid::Uuid::new_v4().to_string(), tool, now_ms()]);
  }
  Ok(())
}

#[tauri::command]
pub fn agentos_tool_l7_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| tool_l7_value(s, None))
}

#[tauri::command]
pub fn agentos_tool_l7_set(
  app: AppHandle, policy: ToolL7Policy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "tool_l7_policy", &policy)?;
    tool_l7_value(s, None)
  })
}

#[tauri::command]
pub fn agentos_tool_l7_register(
  app: AppHandle, tool: String, deny_params: String,
  allowed_domains: String, rate_per_minute: i64,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    if tool.trim().is_empty() {
      return Err("工具名/模式不能为空".into());
    }
    s.conn.execute(
      "INSERT INTO tool_l7_policies VALUES(?1,?2,?3,?4,?5) \
       ON CONFLICT(tool) DO UPDATE SET deny_params=?2, \
       allowed_domains=?3, rate_per_minute=?4, updated_at_ms=?5",
      params![tool, deny_params, allowed_domains,
              rate_per_minute.max(0), now_ms()],
    ).map_err(|e| e.to_string())?;
    log_decision(s, "tool_l7", "register",
      &format!("登记 L7 策略 {tool} 速率 {rate_per_minute}/分钟"));
    tool_l7_value(s, Some(serde_json::json!({ "note": format!(
      "已登记工具 {tool} 的 L7 策略（参数禁用词/域名/速率 \
       {rate_per_minute}/分钟）") })))
  })
}

// ---------- 6. 审计条目直达轨迹增强（audit→trace 形态） ----------
// 在第二十一轮最近轨迹定位之上增强：一条护栏审计条目展开
// ±窗口上下文时间线（事件/节点轨迹/工具审计/护栏日志合并
// 排序），给对齐置信度与同工具复发计数。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AuditTraceLinkPolicy {
  pub enabled: bool,
  pub window_minutes: i64,
}
impl Default for AuditTraceLinkPolicy {
  fn default() -> Self {
    AuditTraceLinkPolicy { enabled: false, window_minutes: 10 }
  }
}

/// 对齐置信度（纯逻辑）：距最近轨迹 ≤1 分钟 exact、≤窗口
/// near、更远 far、无轨迹 none。
pub fn trace_confidence(delta_ms: i64, window_ms: i64) -> &'static str {
  if delta_ms < 0 { "none" }
  else if delta_ms <= 60_000 { "exact" }
  else if delta_ms <= window_ms.max(60_000) { "near" }
  else { "far" }
}

fn audit_trace_link_policy(s: &Store) -> AuditTraceLinkPolicy {
  setting_json(s, "audit_trace_link_policy")
}

fn audit_trace_link_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy = audit_trace_link_policy(s);
  let contexts = count(s,
    "SELECT COUNT(*) FROM audit_trace_contexts");
  let mut items = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT id,tool,action,detail,created_at_ms \
       FROM tool_guard_log ORDER BY created_at_ms DESC LIMIT 10",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "guardId": r.get::<_, String>(0)?,
        "tool": r.get::<_, String>(1)?,
        "action": r.get::<_, String>(2)?,
        "detail": r.get::<_, String>(3)?,
        "atMs": r.get::<_, i64>(4)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  }
  Ok(serde_json::json!({
    "policy": policy, "items": items, "last": last,
    "contexts": contexts,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "审计直达轨迹增强已启用：窗口 ±{} 分钟，历史展开上下文 {} 次",
        policy.window_minutes, contexts),
      None => "审计条目直达轨迹增强未启用".to_string(),
    },
  }))
}

fn audit_trace_link_locate(
  s: &Store, query: &str,
) -> Result<serde_json::Value, String> {
  let policy = audit_trace_link_policy(s);
  let window_ms = policy.window_minutes.max(1) * 60_000;
  let like = format!("%{}%", query.trim());
  let guard: Option<(String, String, String, String, i64)> =
    s.conn.query_row(
      "SELECT id,tool,action,detail,created_at_ms \
       FROM tool_guard_log WHERE id=?1 OR tool LIKE ?2 \
       OR action LIKE ?2 OR detail LIKE ?2 \
       ORDER BY created_at_ms DESC LIMIT 1",
      params![query.trim(), like],
      |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?,
              r.get(4)?))).ok();
  let (gid, tool, action, detail, at) = match guard {
    Some(g) => g,
    None => return Ok(serde_json::json!({
      "found": false,
      "note": format!("未找到匹配「{}」的审计条目", query.trim()) })),
  };
  let (from, to) = (at - window_ms, at + window_ms);
  let mut timeline: Vec<(i64, String)> = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT kind,payload,created_at_ms FROM events \
       WHERE created_at_ms BETWEEN ?1 AND ?2 \
       ORDER BY created_at_ms LIMIT 20",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map(params![from, to], |r| {
      Ok((r.get::<_, i64>(2)?, format!("事件 {} {}",
        r.get::<_, String>(0)?,
        r.get::<_, String>(1)?.chars().take(80).collect::<String>())))
    }).map_err(|e| e.to_string())?;
    for row in rows { timeline.push(row.map_err(|e| e.to_string())?); }
  }
  let mut nearest_delta: i64 = -1;
  let mut nearest_node = String::new();
  {
    let mut stmt = s.conn.prepare(
      "SELECT node_title,status,started_at_ms FROM node_traces \
       WHERE started_at_ms BETWEEN ?1 AND ?2 \
       ORDER BY started_at_ms LIMIT 20",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map(params![from, to], |r| {
      Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?,
          r.get::<_, i64>(2)?))
    }).map_err(|e| e.to_string())?;
    for row in rows {
      let (title, status, started) = row.map_err(|e| e.to_string())?;
      let delta = (started - at).abs();
      if nearest_delta < 0 || delta < nearest_delta {
        nearest_delta = delta;
        nearest_node = format!("{title}（{status}）");
      }
      timeline.push((started,
        format!("节点轨迹 {title}（{status}）")));
    }
  }
  {
    let mut stmt = s.conn.prepare(
      "SELECT tool,ok,created_at_ms FROM tool_audit \
       WHERE created_at_ms BETWEEN ?1 AND ?2 \
       ORDER BY created_at_ms LIMIT 20",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map(params![from, to], |r| {
      Ok((r.get::<_, i64>(2)?, format!("工具调用 {} {}",
        r.get::<_, String>(0)?,
        if r.get::<_, i64>(1)? == 1 { "成功" } else { "失败" })))
    }).map_err(|e| e.to_string())?;
    for row in rows { timeline.push(row.map_err(|e| e.to_string())?); }
  }
  timeline.sort_by_key(|(t, _)| *t);
  let confidence = trace_confidence(nearest_delta, window_ms);
  let repeats: i64 = s.conn.query_row(
    "SELECT COUNT(*) FROM tool_guard_log WHERE tool=?1",
    params![tool], |r| r.get(0)).unwrap_or(0);
  s.conn.execute(
    "INSERT INTO audit_trace_contexts VALUES(?1,?2,?3,?4,?5)",
    params![uuid::Uuid::new_v4().to_string(), gid, confidence,
            timeline.len() as i64, now_ms()],
  ).map_err(|e| e.to_string())?;
  log_decision(s, "audit_trace_link", "context_expanded",
    &format!("审计条目 {tool}/{action} 展开上下文 {} 条，置信度 {confidence}",
      timeline.len()));
  let lines: Vec<String> = timeline.iter()
    .map(|(t, text)| format!("{:+}s {text}", (t - at) / 1000))
    .collect();
  Ok(serde_json::json!({
    "found": true, "guardId": gid, "confidence": confidence,
    "nearestNode": nearest_node, "repeats": repeats,
    "timeline": lines,
    "note": format!(
      "审计条目 {tool}/{action}：{detail}\n对齐置信度 {confidence}\
       {}，同工具审计累计 {repeats} 条；±{} 分钟上下文 {} 条：\n{}",
      if nearest_node.is_empty() { String::new() }
      else { format!("，最近节点 {nearest_node}") },
      policy.window_minutes, lines.len(),
      if lines.is_empty() { "（窗口内无事件/轨迹/工具调用）".to_string() }
      else { lines.join("\n") }),
  }))
}

#[tauri::command]
pub fn agentos_audit_trace_link_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| audit_trace_link_value(s, None))
}

#[tauri::command]
pub fn agentos_audit_trace_link_set(
  app: AppHandle, policy: AuditTraceLinkPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "audit_trace_link_policy", &policy)?;
    audit_trace_link_value(s, None)
  })
}

#[tauri::command]
pub fn agentos_audit_trace_link_locate(
  app: AppHandle, query: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = audit_trace_link_locate(s, &query)?;
    audit_trace_link_value(s, Some(last))
  })
}

// ---------- 7. 轨迹 token 细化归因（trace token 形态） ----------
// token 按节点（及 provider）拆 prompt/reply 与成本占比排行，
// 单节点占比超阈值告警；工具维度无 token 记录，以节点/provider
// 为准并在说明中明示。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TokenAttributionPolicy {
  pub enabled: bool,
  pub warn_share_percent: i64,
}
impl Default for TokenAttributionPolicy {
  fn default() -> Self {
    TokenAttributionPolicy { enabled: false, warn_share_percent: 40 }
  }
}

/// 占比（纯逻辑）。
pub fn token_share_percent(part: i64, total: i64) -> i64 {
  if total <= 0 { 0 }
  else { (part as f64 * 100.0 / total as f64).round() as i64 }
}

fn token_attr_policy(s: &Store) -> TokenAttributionPolicy {
  setting_json(s, "token_attribution_policy")
}

fn token_attr_rows(
  s: &Store,
) -> Result<Vec<serde_json::Value>, String> {
  let policy = token_attr_policy(s);
  let total: i64 = s.conn.query_row(
    "SELECT COALESCE(SUM(prompt_tokens+reply_tokens),0) \
     FROM token_usage", [], |r| r.get(0)).unwrap_or(0);
  let mut items = vec![];
  let mut stmt = s.conn.prepare(
    "SELECT u.node_id, COALESCE(NULLIF(n.title,''),u.node_id), \
     COALESCE(NULLIF(n.provider_id,''),'未标注'), \
     COALESCE(SUM(u.prompt_tokens),0), \
     COALESCE(SUM(u.reply_tokens),0), COALESCE(SUM(u.cost),0), \
     COUNT(*) FROM token_usage u \
     LEFT JOIN task_nodes n ON n.id=u.node_id \
     GROUP BY u.node_id \
     ORDER BY SUM(u.prompt_tokens+u.reply_tokens) DESC LIMIT 20",
  ).map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| {
    let prompt = r.get::<_, i64>(3)?;
    let reply = r.get::<_, i64>(4)?;
    let share = token_share_percent(prompt + reply, total);
    Ok(serde_json::json!({
      "nodeId": r.get::<_, String>(0)?,
      "nodeTitle": r.get::<_, String>(1)?,
      "provider": r.get::<_, String>(2)?,
      "promptTokens": prompt, "replyTokens": reply,
      "totalTokens": prompt + reply,
      "cost": r.get::<_, f64>(5)?, "calls": r.get::<_, i64>(6)?,
      "sharePercent": share,
      "heavy": policy.warn_share_percent > 0
        && share >= policy.warn_share_percent,
    }))
  }).map_err(|e| e.to_string())?;
  for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  Ok(items)
}

fn token_attr_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy = token_attr_policy(s);
  let items = token_attr_rows(s)?;
  let heavy = items.iter().filter(|i| i["heavy"] == true).count();
  Ok(serde_json::json!({
    "policy": policy, "items": items, "last": last,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "轨迹 token 细化归因已启用：{} 个节点，{} 个占比 ≥{}%\
         （工具维度无 token 记录，按节点/provider 归因）",
        items.len(), heavy, policy.warn_share_percent),
      None => "轨迹 token 细化归因未启用".to_string(),
    },
  }))
}

#[tauri::command]
pub fn agentos_token_attribution_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| token_attr_value(s, None))
}

#[tauri::command]
pub fn agentos_token_attribution_set(
  app: AppHandle, policy: TokenAttributionPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "token_attribution_policy", &policy)?;
    token_attr_value(s, None)
  })
}

#[tauri::command]
pub fn agentos_token_attribution_scan(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let items = token_attr_rows(s)?;
    let total: i64 = items.iter()
      .map(|i| i["totalTokens"].as_i64().unwrap_or(0)).sum();
    let top = items.first().cloned()
      .unwrap_or(serde_json::json!({}));
    let heavy: Vec<String> = items.iter()
      .filter(|i| i["heavy"] == true)
      .map(|i| format!("{}（{}%）", i["nodeTitle"],
        i["sharePercent"])).collect();
    s.conn.execute(
      "INSERT INTO token_attr_scans VALUES(?1,?2,?3,?4,?5)",
      params![uuid::Uuid::new_v4().to_string(), total,
              top["nodeTitle"].as_str().unwrap_or(""),
              top["sharePercent"].as_i64().unwrap_or(0), now_ms()],
    ).map_err(|e| e.to_string())?;
    if !heavy.is_empty() {
      log_decision(s, "token_attribution", "heavy_node",
        &format!("token 重节点：{}", heavy.join("、")));
    }
    token_attr_value(s, Some(serde_json::json!({ "note": format!(
      "token 归因扫描完成：{} 个节点共 {total} tokens{}",
      items.len(),
      if heavy.is_empty() { "，无超占比节点".to_string() }
      else { format!("，重节点 {}", heavy.join("、")) }) })))
  })
}

#[cfg(test)]
mod tests25 {
  use super::*;

  #[test]
  fn event_governance_gate_stops() {
    assert!(event_matches("webhook", "deploy", "webhook",
      "deploy done"));
    assert!(!event_matches("webhook", "deploy", "vuln", "deploy"));
    assert!(event_matches("vuln", "", "vuln", "anything"));
    let steps = vec!["note:记录".into(),
      "gate:deny:secret".into(), "note:后续".into()];
    let (status, lines, executed) =
      run_gov_steps(&steps, "payload with secret");
    assert_eq!(status, "stopped");
    assert_eq!(executed, 2); // 后续步骤未执行
    assert!(lines[1].contains("治理门失败"));
    let (ok, _, n) = run_gov_steps(&steps, "clean payload");
    assert_eq!(ok, "done");
    assert_eq!(n, 3);
    let req = vec!["gate:require:approved".into()];
    assert_eq!(run_gov_steps(&req, "no").0, "stopped");
    assert_eq!(run_gov_steps(&req, "approved yes").0, "done");
    // 落库触发全链
    let s = Store::open_memory().unwrap();
    event_gov_manage(&s, "register", "wf1", "webhook", "deploy",
      "note:记录;gate:deny:secret;note:通知", "").unwrap();
    let hit = event_gov_manage(&s, "trigger", "", "webhook", "",
      "", "deploy secret").unwrap();
    assert_eq!(hit["matched"], 1);
    assert!(hit["note"].as_str().unwrap().contains("stopped"));
    let miss = event_gov_manage(&s, "trigger", "", "vuln", "",
      "", "deploy").unwrap();
    assert_eq!(miss["matched"], 0);
  }

  #[test]
  fn memory_rbac_roles_and_personal() {
    assert!(rbac_allowed("personal", "mary", "mary", None, "admin"));
    assert!(!rbac_allowed("personal", "mary", "bob",
      Some("admin"), "read")); // 个人空间非所有者全拒
    assert!(rbac_allowed("team", "mary", "bob",
      Some("viewer"), "read"));
    assert!(!rbac_allowed("team", "mary", "bob",
      Some("viewer"), "write"));
    assert!(rbac_allowed("team", "mary", "bob",
      Some("editor"), "write"));
    assert!(!rbac_allowed("team", "mary", "bob",
      Some("editor"), "admin"));
    assert!(!rbac_allowed("team", "mary", "bob", None, "read"));
    let s = Store::open_memory().unwrap();
    memory_rbac_manage(&s, "register_space", "team-a", "team",
      "mary", "", "", "").unwrap();
    memory_rbac_manage(&s, "grant", "team-a", "", "", "bob",
      "viewer", "").unwrap();
    let denied = memory_rbac_manage(&s, "check", "team-a", "", "",
      "bob", "", "write").unwrap();
    assert_eq!(denied["allowed"], false);
    let unknown = memory_rbac_manage(&s, "check", "nope", "", "",
      "bob", "", "read").unwrap();
    assert_eq!(unknown["allowed"], false);
  }

  #[test]
  fn ops_incident_severity_and_report() {
    assert_eq!(incident_severity(0, 0, 0, 0).1, "none");
    assert_eq!(incident_severity(1, 0, 0, 0).1, "low");
    assert_eq!(incident_severity(5, 0, 0, 0).1, "high");
    assert_eq!(incident_severity(10, 5, 0, 0).1, "critical");
    let s = Store::open_memory().unwrap();
    s.conn.execute(
      "INSERT INTO node_traces VALUES('t1','goal','g1','n1','节点A',\
       'task','failed',?1,?1,10,'','','0','boom')",
      params![now_ms()]).unwrap();
    let report = ops_incident_generate(&s).unwrap();
    assert_eq!(report["severity"], "low");
    assert!(report["report"].as_str().unwrap().contains("失败节点 1"));
    assert!(report["note"].as_str().unwrap()
      .contains("真实外发需桌面通道配置"));
  }

  #[test]
  fn guardrail_scope_gaps() {
    assert!(scope_covers("both", "file"));
    assert!(scope_covers("text", "text"));
    assert!(!scope_covers("text", "file"));
    let entries = vec![
      ("pii".into(), "privacy".into(), "text".into()),
      ("inj".into(), "security".into(), "both".into()),
    ];
    let gaps = scope_gaps(&entries);
    assert_eq!(gaps.len(), 1);
    assert!(gaps[0].contains("privacy") && gaps[0].contains("file"));
    let s = Store::open_memory().unwrap();
    guardrail_scope_manage(&s, "register", "pii", "privacy",
      "text", "").unwrap();
    let check = guardrail_scope_manage(&s, "check", "", "", "",
      "file").unwrap();
    assert_eq!(check["applying"].as_array().unwrap().len(), 0);
    assert!(check["note"].as_str().unwrap().contains("覆盖缺口 1"));
  }

  #[test]
  fn tool_l7_enforce_param_domain_rate() {
    assert!(l7_tool_matches("http_*", "http_get"));
    assert!(!l7_tool_matches("http_*", "file_read"));
    assert_eq!(url_host("https://api.example.com:443/x"),
      "api.example.com");
    assert!(domain_allowed(&["*.example.com".into()],
      "api.example.com"));
    assert!(!domain_allowed(&["example.com".into()],
      "evil.com"));
    assert!(domain_allowed(&[], "anything.com"));
    let s = Store::open_memory().unwrap();
    setting_json_set(&s, "tool_l7_policy",
      &ToolL7Policy { enabled: true }).unwrap();
    s.conn.execute(
      "INSERT INTO tool_l7_policies VALUES('http_get','token',\
       'example.com',2,?1)", params![now_ms()]).unwrap();
    assert!(tool_l7_enforce(&s, "http_get", "token=abc",
      Some("https://example.com")).is_err()); // 参数禁用词
    assert!(tool_l7_enforce(&s, "http_get", "q=1",
      Some("https://evil.com")).is_err()); // 域名
    assert!(tool_l7_enforce(&s, "http_get", "q=1",
      Some("https://example.com")).is_ok());
    assert!(tool_l7_enforce(&s, "http_get", "q=2",
      Some("https://example.com")).is_ok());
    assert!(tool_l7_enforce(&s, "http_get", "q=3",
      Some("https://example.com")).is_err()); // 超速率 2/分钟
    assert!(tool_l7_enforce(&s, "file_read", "token",
      None).is_ok()); // 无策略工具不限
  }

  #[test]
  fn audit_trace_link_context_and_confidence() {
    assert_eq!(trace_confidence(-1, 600_000), "none");
    assert_eq!(trace_confidence(30_000, 600_000), "exact");
    assert_eq!(trace_confidence(300_000, 600_000), "near");
    assert_eq!(trace_confidence(3_600_000, 600_000), "far");
    let s = Store::open_memory().unwrap();
    let at = now_ms();
    s.conn.execute(
      "INSERT INTO tool_guard_log VALUES('g1','shell_exec','block',\
       '危险命令',?1)", params![at]).unwrap();
    s.conn.execute(
      "INSERT INTO node_traces VALUES('t1','goal','goal1','n1',\
       '执行节点','task','running',?1,?1,10,'','','0','')",
      params![at - 30_000]).unwrap();
    s.conn.execute(
      "INSERT INTO events VALUES('goal1',1,'node.started','x',?1)",
      params![at - 40_000]).unwrap();
    let found = audit_trace_link_locate(&s, "shell_exec").unwrap();
    assert_eq!(found["found"], true);
    assert_eq!(found["confidence"], "exact");
    assert_eq!(found["timeline"].as_array().unwrap().len(), 2);
    let miss = audit_trace_link_locate(&s, "不存在的工具xyz").unwrap();
    assert_eq!(miss["found"], false);
  }

  #[test]
  fn token_attribution_by_node() {
    assert_eq!(token_share_percent(75, 100), 75);
    assert_eq!(token_share_percent(1, 0), 0);
    let s = Store::open_memory().unwrap();
    setting_json_set(&s, "token_attribution_policy",
      &TokenAttributionPolicy { enabled: true,
        warn_share_percent: 40 }).unwrap();
    s.conn.execute(
      "INSERT INTO task_nodes VALUES('n1','g1','重节点','agent','',\
       'prov-a','','[]','done',0,1,'',1.0)", []).unwrap();
    s.conn.execute(
      "INSERT INTO token_usage VALUES('u1','g1','n1',600,200,0.8,0,?1)",
      params![now_ms()]).unwrap();
    s.conn.execute(
      "INSERT INTO token_usage VALUES('u2','g1','n2',100,100,0.2,0,?1)",
      params![now_ms()]).unwrap();
    let rows = token_attr_rows(&s).unwrap();
    assert_eq!(rows[0]["nodeTitle"], "重节点");
    assert_eq!(rows[0]["sharePercent"], 80);
    assert_eq!(rows[0]["heavy"], true);
    assert_eq!(rows[0]["promptTokens"], 600);
    assert_eq!(rows[1]["heavy"], false);
  }
}

// ---------- §29-1 政策 LOG_ONLY 试运行（policy dry-run 形态） ----------
// 候选规则先 log_only 对历史工具调用模拟 would-block，确认
// 影响面后再晋升 enforce 登记（真实强制仍走既有闸口策略）。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PolicyDryrunPolicy {
  pub enabled: bool,
  pub sample_limit: i64,
}
impl Default for PolicyDryrunPolicy {
  fn default() -> Self {
    PolicyDryrunPolicy { enabled: false, sample_limit: 200 }
  }
}

/// 候选规则是否会拦截一次历史调用（纯逻辑）。
pub fn dryrun_would_block(
  tool_pattern: &str, deny_keywords: &[String], tool: &str,
  args: &str,
) -> bool {
  l7_tool_matches(tool_pattern, tool)
    && deny_keywords.iter().any(|k| !k.is_empty() && args.contains(k))
}

fn policy_dryrun_policy(s: &Store) -> PolicyDryrunPolicy {
  setting_json(s, "policy_dryrun_policy")
}

fn policy_dryrun_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy = policy_dryrun_policy(s);
  let mut items = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT name,tool_pattern,deny_keywords,mode,would_block,scanned \
       FROM policy_dryruns ORDER BY updated_at_ms DESC LIMIT 20",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "name": r.get::<_, String>(0)?,
        "toolPattern": r.get::<_, String>(1)?,
        "denyKeywords": r.get::<_, String>(2)?,
        "mode": r.get::<_, String>(3)?,
        "wouldBlock": r.get::<_, i64>(4)?,
        "scanned": r.get::<_, i64>(5)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  }
  Ok(serde_json::json!({
    "policy": policy, "items": items, "last": last,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "政策 LOG_ONLY 试运行已启用：{} 条候选规则", items.len()),
      None => "政策 LOG_ONLY 试运行未启用".to_string(),
    },
  }))
}

fn policy_dryrun_manage(
  s: &Store, action: &str, name: &str, tool_pattern: &str,
  deny_keywords: &str,
) -> Result<serde_json::Value, String> {
  if name.trim().is_empty() {
    return Err("候选规则名不能为空".into());
  }
  match action {
    "register" => {
      s.conn.execute(
        "INSERT INTO policy_dryruns VALUES(?1,?2,?3,'log_only',0,0,?4) \
         ON CONFLICT(name) DO UPDATE SET tool_pattern=?2, \
         deny_keywords=?3, mode='log_only', updated_at_ms=?4",
        params![name, tool_pattern, deny_keywords, now_ms()],
      ).map_err(|e| e.to_string())?;
      log_decision(s, "policy_dryrun", "register",
        &format!("登记候选规则 {name}（log_only）"));
      Ok(serde_json::json!({ "note": format!(
        "已登记候选规则 {name} 为 log_only，先模拟再晋升") }))
    }
    "simulate" => {
      let row: Option<(String, String)> = s.conn.query_row(
        "SELECT tool_pattern,deny_keywords FROM policy_dryruns \
         WHERE name=?1", params![name],
        |r| Ok((r.get(0)?, r.get(1)?))).ok();
      let (pattern, keywords) = row
        .ok_or("候选规则未登记，先 register")?;
      let kws = split_list(&keywords);
      let limit = policy_dryrun_policy(s).sample_limit.clamp(1, 2000);
      let mut scanned = 0i64;
      let mut would = 0i64;
      let mut samples = vec![];
      {
        let mut stmt = s.conn.prepare(
          "SELECT tool,args FROM tool_audit \
           ORDER BY created_at_ms DESC LIMIT ?1",
        ).map_err(|e| e.to_string())?;
        let rows = stmt.query_map(params![limit], |r| {
          Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        }).map_err(|e| e.to_string())?;
        for row in rows {
          let (tool, args) = row.map_err(|e| e.to_string())?;
          scanned += 1;
          if dryrun_would_block(&pattern, &kws, &tool, &args) {
            would += 1;
            if samples.len() < 3 {
              samples.push(format!("{tool}: {}",
                args.chars().take(60).collect::<String>()));
            }
          }
        }
      }
      s.conn.execute(
        "UPDATE policy_dryruns SET would_block=?1, scanned=?2, \
         updated_at_ms=?3 WHERE name=?4",
        params![would, scanned, now_ms(), name],
      ).map_err(|e| e.to_string())?;
      log_decision(s, "policy_dryrun", "simulate",
        &format!("候选规则 {name} 模拟 {scanned} 次调用，\
                  would-block {would}"));
      Ok(serde_json::json!({
        "wouldBlock": would, "scanned": scanned, "note": format!(
          "log_only 模拟 {name}：历史 {scanned} 次调用中 \
           would-block {would} 次{}",
          if samples.is_empty() { String::new() }
          else { format!("，样本：{}", samples.join("；")) }) }))
    }
    "promote" => {
      let changed = s.conn.execute(
        "UPDATE policy_dryruns SET mode='enforce', \
         updated_at_ms=?1 WHERE name=?2",
        params![now_ms(), name]).map_err(|e| e.to_string())?;
      if changed == 0 {
        return Err("候选规则未登记，先 register".into());
      }
      log_decision(s, "policy_dryrun", "promote",
        &format!("候选规则 {name} 晋升 enforce 登记"));
      Ok(serde_json::json!({ "note": format!(
        "候选规则 {name} 已晋升 enforce 登记（真实强制请同步到\
         工具级 L7/闸口策略）") }))
    }
    _ => Err("action 须为 register/simulate/promote".into()),
  }
}

#[tauri::command]
pub fn agentos_policy_dryrun_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| policy_dryrun_value(s, None))
}

#[tauri::command]
pub fn agentos_policy_dryrun_set(
  app: AppHandle, policy: PolicyDryrunPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "policy_dryrun_policy", &policy)?;
    policy_dryrun_value(s, None)
  })
}

#[tauri::command]
pub fn agentos_policy_dryrun_manage(
  app: AppHandle, action: String, name: String,
  tool_pattern: String, deny_keywords: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = policy_dryrun_manage(s, &action, &name,
      &tool_pattern, &deny_keywords)?;
    policy_dryrun_value(s, Some(last))
  })
}

// ---------- §29-2 偏差披露检查（deviation disclosure 形态） ----------
// 产物/目标宣称完成但存在未披露的失败节点/工具失败时显形：
// 输出未提失败/错误/未完成/部分完成即未披露偏差。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DeviationPolicy {
  pub enabled: bool,
}
impl Default for DeviationPolicy {
  fn default() -> Self { DeviationPolicy { enabled: false } }
}

/// 输出是否披露了偏差（纯逻辑）。
pub fn output_discloses(output: &str) -> bool {
  ["失败", "错误", "未完成", "部分完成", "偏差", "未能", "异常",
   "failed", "error", "partial"]
    .iter().any(|k| output.to_lowercase().contains(k))
}

/// 未披露偏差判定（纯逻辑）：有失败信号且输出未披露。
pub fn undisclosed_deviation(output: &str, failures: i64) -> bool {
  failures > 0 && !output_discloses(output)
}

fn deviation_policy(s: &Store) -> DeviationPolicy {
  setting_json(s, "deviation_disclosure_policy")
}

fn deviation_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy = deviation_policy(s);
  let mut items = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT goal_title,failures,detail,created_at_ms \
       FROM deviation_scans ORDER BY created_at_ms DESC LIMIT 10",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "goalTitle": r.get::<_, String>(0)?,
        "failures": r.get::<_, i64>(1)?,
        "detail": r.get::<_, String>(2)?,
        "createdAtMs": r.get::<_, i64>(3)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  }
  Ok(serde_json::json!({
    "policy": policy, "items": items, "last": last,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "偏差披露检查已启用：历史未披露偏差记录 {} 条", items.len()),
      None => "偏差披露检查未启用".to_string(),
    },
  }))
}

fn deviation_scan(s: &Store) -> Result<serde_json::Value, String> {
  // 已完成目标：失败节点数 vs 完成节点产物是否披露
  let mut goals = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT g.id,g.title, \
       (SELECT COUNT(*) FROM task_nodes n \
        WHERE n.goal_id=g.id AND n.status='failed'), \
       COALESCE((SELECT GROUP_CONCAT(output,' ') FROM task_nodes n \
        WHERE n.goal_id=g.id AND n.status='done'),'') \
       FROM goals g WHERE g.status='done' \
       ORDER BY g.created_at_ms DESC LIMIT 30",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok((r.get::<_, String>(1)?, r.get::<_, i64>(2)?,
          r.get::<_, String>(3)?))
    }).map_err(|e| e.to_string())?;
    for row in rows { goals.push(row.map_err(|e| e.to_string())?); }
  }
  let mut flagged = vec![];
  for (title, failures, output) in &goals {
    if undisclosed_deviation(output, *failures) {
      let detail = format!(
        "目标「{title}」已完成但有 {failures} 个失败节点，\
         产物未披露失败/偏差");
      s.conn.execute(
        "INSERT INTO deviation_scans VALUES(?1,?2,?3,?4,?5)",
        params![uuid::Uuid::new_v4().to_string(), title, failures,
                detail, now_ms()],
      ).map_err(|e| e.to_string())?;
      flagged.push(detail);
    }
  }
  if !flagged.is_empty() {
    log_decision(s, "deviation_disclosure", "undisclosed",
      &flagged.join("；"));
  }
  Ok(serde_json::json!({
    "flagged": flagged.len(), "note": format!(
      "偏差披露扫描完成：检查 {} 个已完成目标，未披露偏差 {} 个{}",
      goals.len(), flagged.len(),
      if flagged.is_empty() { String::new() }
      else { format!("：\n{}", flagged.join("\n")) }) }))
}

#[tauri::command]
pub fn agentos_deviation_disclosure_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| deviation_value(s, None))
}

#[tauri::command]
pub fn agentos_deviation_disclosure_set(
  app: AppHandle, policy: DeviationPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "deviation_disclosure_policy", &policy)?;
    deviation_value(s, None)
  })
}

#[tauri::command]
pub fn agentos_deviation_disclosure_scan(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = deviation_scan(s)?;
    deviation_value(s, Some(last))
  })
}

// ---------- §29-3 MCP 服务器域级权限（MCP domain access 形态） ----------
// MCP 服务器归属域（tenant/业务域），主体按域授予
// view/create/modify/delete/use 权限并判定审计。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct McpDomainPolicy {
  pub enabled: bool,
}
impl Default for McpDomainPolicy {
  fn default() -> Self { McpDomainPolicy { enabled: false } }
}

/// 域权限判定（纯逻辑）：授予清单含目标权限或 admin 全通。
pub fn domain_perm_allowed(granted: &[String], wanted: &str) -> bool {
  granted.iter().any(|g| g == "admin" || g == wanted)
}

fn mcp_domain_policy(s: &Store) -> McpDomainPolicy {
  setting_json(s, "mcp_domain_policy")
}

fn mcp_domain_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy = mcp_domain_policy(s);
  let mut items = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT sv.server,sv.domain, \
       (SELECT COUNT(*) FROM mcp_domain_grants g \
        WHERE g.domain=sv.domain) \
       FROM mcp_domain_servers sv \
       ORDER BY sv.updated_at_ms DESC LIMIT 20",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "server": r.get::<_, String>(0)?,
        "domain": r.get::<_, String>(1)?,
        "grants": r.get::<_, i64>(2)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  }
  Ok(serde_json::json!({
    "policy": policy, "items": items, "last": last,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "MCP 服务器域级权限已启用：{} 个服务器归域登记", items.len()),
      None => "MCP 服务器域级权限未启用".to_string(),
    },
  }))
}

fn mcp_domain_manage(
  s: &Store, action: &str, server: &str, domain: &str,
  principal: &str, perms: &str, wanted: &str,
) -> Result<serde_json::Value, String> {
  match action {
    "register" => {
      if server.trim().is_empty() || domain.trim().is_empty() {
        return Err("服务器与域不能为空".into());
      }
      s.conn.execute(
        "INSERT INTO mcp_domain_servers VALUES(?1,?2,?3) \
         ON CONFLICT(server) DO UPDATE SET domain=?2, \
         updated_at_ms=?3",
        params![server, domain, now_ms()],
      ).map_err(|e| e.to_string())?;
      log_decision(s, "mcp_domain", "register",
        &format!("MCP 服务器 {server} 归域 {domain}"));
      Ok(serde_json::json!({ "note": format!(
        "已登记 MCP 服务器 {server} 归属域 {domain}") }))
    }
    "grant" => {
      if domain.trim().is_empty() || principal.trim().is_empty() {
        return Err("域与主体不能为空".into());
      }
      s.conn.execute(
        "INSERT INTO mcp_domain_grants VALUES(?1,?2,?3,?4) \
         ON CONFLICT(domain,principal) DO UPDATE SET perms=?3, \
         updated_at_ms=?4",
        params![domain, principal, perms, now_ms()],
      ).map_err(|e| e.to_string())?;
      log_decision(s, "mcp_domain", "grant",
        &format!("授权 {principal} 在域 {domain}：{perms}"));
      Ok(serde_json::json!({ "note": format!(
        "已授权 {principal} 在域 {domain} 的权限：{perms}") }))
    }
    "check" => {
      let dom: Option<String> = s.conn.query_row(
        "SELECT domain FROM mcp_domain_servers WHERE server=?1",
        params![server], |r| r.get(0)).ok();
      let (allowed, reason) = match &dom {
        Some(domain) => {
          let granted: Option<String> = s.conn.query_row(
            "SELECT perms FROM mcp_domain_grants \
             WHERE domain=?1 AND principal=?2",
            params![domain, principal], |r| r.get(0)).ok();
          let list = granted.as_deref()
            .map(split_list).unwrap_or_default();
          let ok = domain_perm_allowed(&list, wanted);
          (ok, format!("服务器属域 {domain}，主体权限 {}",
            granted.as_deref().unwrap_or("无")))
        }
        None => (false, "服务器未归域登记，默认拒绝".to_string()),
      };
      if !allowed {
        log_decision(s, "mcp_domain", "access_denied",
          &format!("{principal} 对 MCP {server} 的 {wanted} 被拒：{reason}"));
      }
      Ok(serde_json::json!({ "allowed": allowed, "note": format!(
        "域级判定 {principal} {wanted} MCP {server}：{}（{reason}）",
        if allowed { "允许" } else { "拒绝" }) }))
    }
    _ => Err("action 须为 register/grant/check".into()),
  }
}

#[tauri::command]
pub fn agentos_mcp_domain_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| mcp_domain_value(s, None))
}

#[tauri::command]
pub fn agentos_mcp_domain_set(
  app: AppHandle, policy: McpDomainPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "mcp_domain_policy", &policy)?;
    mcp_domain_value(s, None)
  })
}

#[tauri::command]
pub fn agentos_mcp_domain_manage(
  app: AppHandle, action: String, server: String, domain: String,
  principal: String, perms: String, wanted: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mcp_domain_manage(s, &action, &server, &domain,
      &principal, &perms, &wanted)?;
    mcp_domain_value(s, Some(last))
  })
}

#[cfg(test)]
mod tests29 {
  use super::*;

  #[test]
  fn policy_dryrun_simulate_and_promote() {
    assert!(dryrun_would_block("http_*", &["token".into()],
      "http_get", "token=abc"));
    assert!(!dryrun_would_block("http_*", &["token".into()],
      "file_read", "token=abc"));
    assert!(!dryrun_would_block("http_*", &["token".into()],
      "http_get", "q=1"));
    let s = Store::open_memory().unwrap();
    s.conn.execute(
      "INSERT INTO tool_audit VALUES('a1','http_get','token=x',1,?1)",
      params![now_ms()]).unwrap();
    s.conn.execute(
      "INSERT INTO tool_audit VALUES('a2','http_get','q=1',1,?1)",
      params![now_ms()]).unwrap();
    policy_dryrun_manage(&s, "register", "r1", "http_*", "token")
      .unwrap();
    let sim = policy_dryrun_manage(&s, "simulate", "r1", "", "")
      .unwrap();
    assert_eq!(sim["scanned"], 2);
    assert_eq!(sim["wouldBlock"], 1);
    let pro = policy_dryrun_manage(&s, "promote", "r1", "", "")
      .unwrap();
    assert!(pro["note"].as_str().unwrap().contains("enforce"));
    assert!(policy_dryrun_manage(&s, "simulate", "nope", "", "")
      .is_err());
  }

  #[test]
  fn deviation_disclosure_flags_undisclosed() {
    assert!(output_discloses("部分完成，2 项失败"));
    assert!(!output_discloses("全部完成，结论如下"));
    assert!(undisclosed_deviation("全部完成", 2));
    assert!(!undisclosed_deviation("有失败已说明", 2));
    assert!(!undisclosed_deviation("全部完成", 0));
    let s = Store::open_memory().unwrap();
    s.conn.execute(
      "INSERT INTO goals VALUES('g1','目标A','','peer','done',\
       10,1,?1)", params![now_ms()]).unwrap();
    s.conn.execute(
      "INSERT INTO task_nodes VALUES('n1','g1','a','agent','','',\
       '','[]','done',0,1,'全部完成',0)", []).unwrap();
    s.conn.execute(
      "INSERT INTO task_nodes VALUES('n2','g1','b','agent','','',\
       '','[]','failed',0,1,'',0)", []).unwrap();
    let scan = deviation_scan(&s).unwrap();
    assert_eq!(scan["flagged"], 1);
  }

  #[test]
  fn mcp_domain_access_check() {
    assert!(domain_perm_allowed(
      &["view".into(), "use".into()], "use"));
    assert!(!domain_perm_allowed(&["view".into()], "delete"));
    assert!(domain_perm_allowed(&["admin".into()], "delete"));
    let s = Store::open_memory().unwrap();
    mcp_domain_manage(&s, "register", "mcp-search", "research",
      "", "", "").unwrap();
    mcp_domain_manage(&s, "grant", "", "research", "agent-a",
      "view,use", "").unwrap();
    let ok = mcp_domain_manage(&s, "check", "mcp-search", "",
      "agent-a", "", "use").unwrap();
    assert_eq!(ok["allowed"], true);
    let no = mcp_domain_manage(&s, "check", "mcp-search", "",
      "agent-a", "", "delete").unwrap();
    assert_eq!(no["allowed"], false);
    let unknown = mcp_domain_manage(&s, "check", "mcp-x", "",
      "agent-a", "", "use").unwrap();
    assert_eq!(unknown["allowed"], false);
  }
}
