//! 第十九轮（2026-12-24，§22 候选 4-10 七项全做）：轨迹
//! 循环/漂移实时检测、技能注册表访问控制、沙箱快照 fork、
//! 治理成熟度评分、风险登记→政策映射、活动谱系时间机器、
//! 响应前置声明门。只借功能形态（Agent Anomaly Detection、
//! Skills in Agent Registry、Snapshot API fork、maturity
//! assessment、IRP 风险→政策、Agent Time Machine、policy
//! hold-until-notice），不复制外部代码；新命令同步
//! lib.rs/build.rs/capabilities 三处。
use super::store::{now_ms, Store};
use super::with_store;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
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

/// 策略键当前是否启用（风险映射/成熟度共用）：键不存在→None，
/// 存在但无 enabled 字段或为 false→Some(false)。
pub fn policy_enabled_state(
  raw: Option<&str>,
) -> Option<bool> {
  let text = raw?;
  let v: serde_json::Value = serde_json::from_str(text).ok()?;
  Some(v.get("enabled").and_then(|e| e.as_bool()).unwrap_or(false))
}

fn policy_on(s: &Store, key: &str) -> Option<bool> {
  policy_enabled_state(super::extra::setting_get(s, key).as_deref())
}

// ---------- 1. 轨迹循环/漂移实时检测（Anomaly Detection 形态） ----------
// 同工具同参数在窗口内重复达阈值=循环（闸口实时拦截/报警）；
// 近期工具集合与基线期集合的 Jaccard 距离超阈值=行为漂移。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TrajectoryWatchPolicy {
  pub enabled: bool,
  pub repeat_threshold: i64,
  pub window_minutes: i64,
  pub block_on_loop: bool,
  pub drift_threshold: f64,
}
impl Default for TrajectoryWatchPolicy {
  fn default() -> Self {
    TrajectoryWatchPolicy { enabled: false, repeat_threshold: 3,
      window_minutes: 60, block_on_loop: false, drift_threshold: 0.5 }
  }
}

/// 循环检出（纯逻辑）：同 (tool,args) 计数达阈值的签名，按次数降序。
pub fn loop_findings(
  calls: &[(String, String)], threshold: i64,
) -> Vec<(String, String, i64)> {
  let mut counts: BTreeMap<(String, String), i64> = BTreeMap::new();
  for call in calls { *counts.entry(call.clone()).or_insert(0) += 1; }
  let mut hits: Vec<(String, String, i64)> = counts.into_iter()
    .filter(|(_, n)| *n >= threshold.max(2))
    .map(|((tool, args), n)| (tool, args, n)).collect();
  hits.sort_by(|a, b| b.2.cmp(&a.2).then(a.0.cmp(&b.0)));
  hits
}

/// 漂移分（纯逻辑）：工具集合 Jaccard 距离 0-1，任一为空→0。
pub fn drift_score(baseline: &[String], recent: &[String]) -> f64 {
  let a: BTreeSet<&String> = baseline.iter().collect();
  let b: BTreeSet<&String> = recent.iter().collect();
  if a.is_empty() || b.is_empty() { return 0.0; }
  let inter = a.intersection(&b).count() as f64;
  let union = a.union(&b).count() as f64;
  ((1.0 - inter / union) * 1000.0).round() / 1000.0
}

fn trajectory_watch_policy(s: &Store) -> TrajectoryWatchPolicy {
  setting_json(s, "trajectory_watch_policy")
}

fn audit_calls_since(
  s: &Store, since_ms: i64, until_ms: i64,
) -> Vec<(String, String)> {
  let mut stmt = match s.conn.prepare(
    "SELECT tool,args FROM tool_audit \
     WHERE created_at_ms>=?1 AND created_at_ms<?2 \
     ORDER BY created_at_ms DESC LIMIT 500") {
    Ok(stmt) => stmt,
    Err(_) => return vec![],
  };
  let rows = stmt.query_map(params![since_ms, until_ms], |r| {
    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
  });
  match rows {
    Ok(rows) => rows.filter_map(|r| r.ok()).collect(),
    Err(_) => vec![],
  }
}

fn trajectory_watch_value(s: &Store) -> Result<serde_json::Value, String> {
  let policy = trajectory_watch_policy(s);
  let now = now_ms();
  let window_ms = policy.window_minutes.max(1) * 60_000;
  let recent = audit_calls_since(s, now - window_ms, now + 1);
  let baseline = audit_calls_since(s, now - window_ms * 24, now - window_ms);
  let loops = loop_findings(&recent, policy.repeat_threshold);
  let recent_tools: Vec<String> =
    recent.iter().map(|(t, _)| t.clone()).collect();
  let baseline_tools: Vec<String> =
    baseline.iter().map(|(t, _)| t.clone()).collect();
  let drift = drift_score(&baseline_tools, &recent_tools);
  let alerts = count(s,
    "SELECT COUNT(*) FROM tool_guard_log \
     WHERE action IN ('trajectory_loop','trajectory_drift',\
     'trajectory_loop_block')");
  Ok(serde_json::json!({
    "policy": policy,
    "recentCalls": recent.len(), "baselineCalls": baseline.len(),
    "loops": loops.iter().take(12).map(|(tool, args, n)| {
      serde_json::json!({ "tool": tool,
        "args": args.chars().take(120).collect::<String>(),
        "count": n })
    }).collect::<Vec<_>>(),
    "drift": drift, "alerts": alerts,
    "note": if !loops.is_empty() {
      format!("⚠ 检出 {} 组轨迹循环（窗口 {} 分钟内同工具同参数 ≥{} 次）{}",
        loops.len(), policy.window_minutes, policy.repeat_threshold,
        if policy.enabled && policy.block_on_loop {
          "，闸口将拦截下一次重复调用"
        } else { "，启用并勾选拦截后闸口实时阻断" })
    } else if drift > policy.drift_threshold && !baseline.is_empty() {
      format!("⚠ 行为漂移 {drift} 超阈值 {}：近期工具集合与基线期差异过大",
        policy.drift_threshold)
    } else if policy.enabled {
      format!("轨迹监测中：窗口内 {} 次调用无循环，漂移 {drift}（历史报警 {alerts} 次）",
        recent.len())
    } else {
      "轨迹循环/漂移检测未启用（扫描仍可试算）".into()
    },
  }))
}

#[tauri::command]
pub fn agentos_trajectory_watch_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, trajectory_watch_value)
}

#[tauri::command]
pub fn agentos_trajectory_watch_set(
  app: AppHandle, policy: TrajectoryWatchPolicy,
) -> Result<serde_json::Value, String> {
  if !(2..=100).contains(&policy.repeat_threshold) {
    return Err("重复阈值需在 2-100".into());
  }
  if !(0.0..=1.0).contains(&policy.drift_threshold) {
    return Err("漂移阈值需在 0-1".into());
  }
  with_store(&app, |s| {
    setting_json_set(s, "trajectory_watch_policy", &policy)?;
    trajectory_watch_value(s)
  })
}

#[tauri::command]
pub fn agentos_trajectory_watch_scan(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let value = trajectory_watch_value(s)?;
    let policy = trajectory_watch_policy(s);
    if let Some(loops) = value["loops"].as_array() {
      for item in loops.iter().take(5) {
        log_decision(s,
          item["tool"].as_str().unwrap_or("trajectory"),
          "trajectory_loop",
          &format!("窗口内同工具同参数重复 {} 次（args 前缀 {}）",
            item["count"], item["args"].as_str().unwrap_or("")));
      }
    }
    let drift = value["drift"].as_f64().unwrap_or(0.0);
    if drift > policy.drift_threshold
      && value["baselineCalls"].as_i64().unwrap_or(0) > 0
    {
      log_decision(s, "trajectory", "trajectory_drift",
        &format!("行为漂移 {drift} 超阈值 {}", policy.drift_threshold));
    }
    trajectory_watch_value(s)
  })
}

/// 工具闸口（round12 调用）：窗口内同工具同参数已达阈值-1 次，
/// 本次即成循环——报警留痕，block_on_loop 时拦截。
pub(crate) fn trajectory_watch_enforce(
  s: &Store, tool: &str, args: &str,
) -> Result<(), String> {
  let policy = trajectory_watch_policy(s);
  if !policy.enabled { return Ok(()); }
  let since = now_ms() - policy.window_minutes.max(1) * 60_000;
  let prefix: String = args.chars().take(300).collect();
  let seen: i64 = s.conn.query_row(
    "SELECT COUNT(*) FROM tool_audit \
     WHERE tool=?1 AND args=?2 AND created_at_ms>=?3",
    params![tool, prefix, since], |r| r.get(0)).unwrap_or(0);
  if seen + 1 < policy.repeat_threshold.max(2) { return Ok(()); }
  let detail = format!(
    "轨迹循环检测：工具「{tool}」同参数在 {} 分钟内已调用 {seen} 次，\
     本次为第 {} 次（阈值 {}）",
    policy.window_minutes, seen + 1, policy.repeat_threshold);
  if policy.block_on_loop {
    log_decision(s, tool, "trajectory_loop_block", &detail);
    return Err(format!("{detail}，已拦截（疑似无限循环）"));
  }
  log_decision(s, tool, "trajectory_loop", &detail);
  Ok(())
}

// ---------- 2. 技能注册表访问控制（Skills Registry 形态） ----------
// 技能版本+每目标可用技能白名单：授权条目 (goal_id 或 *,
// skill, max_version)；启用且 default_deny 时无授权技能不进
// 匹配结果（round6 skill_match 过滤），每次判定记访问审计。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SkillAccessPolicy {
  pub enabled: bool,
  pub default_deny: bool,
}
impl Default for SkillAccessPolicy {
  fn default() -> Self {
    SkillAccessPolicy { enabled: false, default_deny: true }
  }
}

/// 访问判定（纯逻辑）：grants=(scope, skill, max_version)，
/// scope 命中 goal 或 * 且 version≤max_version（0=不限）即放行；
/// 未启用全放行；启用且非 default_deny 时无授权也放行（仅审计）。
pub fn skill_access_allowed(
  enabled: bool, default_deny: bool,
  grants: &[(String, String, i64)],
  goal_id: &str, skill: &str, version: i64,
) -> bool {
  if !enabled { return true; }
  let granted = grants.iter().any(|(scope, name, max_version)| {
    (scope == "*" || scope == goal_id) && name == skill
      && (*max_version <= 0 || version <= *max_version)
  });
  granted || !default_deny
}

fn skill_access_policy(s: &Store) -> SkillAccessPolicy {
  setting_json(s, "skill_access_policy")
}

fn skill_grants(s: &Store) -> Vec<(String, String, String, i64)> {
  let mut stmt = match s.conn.prepare(
    "SELECT id,goal_id,skill_name,max_version \
     FROM skill_access_grants ORDER BY created_at_ms DESC LIMIT 100") {
    Ok(stmt) => stmt,
    Err(_) => return vec![],
  };
  let rows = stmt.query_map([], |r| {
    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?,
        r.get::<_, String>(2)?, r.get::<_, i64>(3)?))
  });
  match rows {
    Ok(rows) => rows.filter_map(|r| r.ok()).collect(),
    Err(_) => vec![],
  }
}

fn skill_access_value(s: &Store) -> Result<serde_json::Value, String> {
  let policy = skill_access_policy(s);
  let grants = skill_grants(s);
  let grant_tuples: Vec<(String, String, i64)> = grants.iter()
    .map(|(_, scope, name, max)| (scope.clone(), name.clone(), *max))
    .collect();
  let mut skills = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT name,version,enabled FROM skills ORDER BY name LIMIT 100",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?,
          r.get::<_, i64>(2)?))
    }).map_err(|e| e.to_string())?;
    for row in rows {
      let (name, version, enabled) = row.map_err(|e| e.to_string())?;
      skills.push(serde_json::json!({
        "name": name, "version": version, "enabled": enabled != 0,
        "allowedGlobal": skill_access_allowed(policy.enabled,
          policy.default_deny, &grant_tuples, "", &name, version),
      }));
    }
  }
  let denied = count(s,
    "SELECT COUNT(*) FROM tool_guard_log \
     WHERE action='skill_access_denied'");
  let allowed = count(s,
    "SELECT COUNT(*) FROM tool_guard_log \
     WHERE action='skill_access_allowed'");
  Ok(serde_json::json!({
    "policy": policy, "skills": skills,
    "grants": grants.iter().map(|(id, scope, name, max)| {
      serde_json::json!({ "id": id, "scope": scope,
        "skill": name, "maxVersion": max })
    }).collect::<Vec<_>>(),
    "denied": denied, "allowedAudits": allowed,
    "note": if policy.enabled {
      format!("技能访问控制已启用（{}）：{} 条授权，历史放行审计 {allowed} 次、拒绝 {denied} 次；无授权技能不进匹配结果",
        if policy.default_deny { "默认拒绝" } else { "默认放行仅审计" },
        grants.len())
    } else {
      "技能访问控制未启用：全部已启用技能可被匹配（授权表可先登记）".into()
    },
  }))
}

#[tauri::command]
pub fn agentos_skill_access_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, skill_access_value)
}

#[tauri::command]
pub fn agentos_skill_access_set(
  app: AppHandle, policy: SkillAccessPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "skill_access_policy", &policy)?;
    skill_access_value(s)
  })
}

#[tauri::command]
pub fn agentos_skill_access_grant(
  app: AppHandle, action: String, grant_id: String,
  scope: String, skill: String, max_version: i64,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    match action.as_str() {
      "add" => {
        let skill = skill.trim();
        if skill.is_empty() { return Err("技能名不能为空".into()); }
        let exists: i64 = s.conn.query_row(
          "SELECT COUNT(*) FROM skills WHERE name=?1",
          params![skill], |r| r.get(0)).unwrap_or(0);
        if exists == 0 {
          return Err(format!("技能「{skill}」不在注册表中"));
        }
        let scope = if scope.trim().is_empty() {
          "*".to_string()
        } else { scope.trim().to_string() };
        s.conn.execute(
          "INSERT INTO skill_access_grants VALUES(?1,?2,?3,?4,?5)",
          params![uuid::Uuid::new_v4().to_string(), scope, skill,
                  max_version.max(0), now_ms()],
        ).map_err(|e| e.to_string())?;
        log_decision(s, skill, "skill_access_grant",
          &format!("授权范围 {scope}，版本上限 {}",
            if max_version <= 0 { "不限".into() }
            else { max_version.to_string() }));
      }
      "delete" => {
        s.conn.execute(
          "DELETE FROM skill_access_grants WHERE id=?1",
          params![grant_id]).map_err(|e| e.to_string())?;
      }
      _ => return Err("action 只能是 add/delete".into()),
    }
    skill_access_value(s)
  })
}

/// 匹配过滤（round6 skill_match 调用）：启用时剔除无授权技能
/// 并记访问审计（放行/拒绝各一条汇总，避免刷屏）。
pub(crate) fn skill_access_filter(
  s: &Store, goal_id: &str, matched: Vec<serde_json::Value>,
) -> Vec<serde_json::Value> {
  let policy = skill_access_policy(s);
  if !policy.enabled { return matched; }
  let grants: Vec<(String, String, i64)> = skill_grants(s).into_iter()
    .map(|(_, scope, name, max)| (scope, name, max)).collect();
  let mut kept = vec![];
  let mut denied_names = vec![];
  for item in matched {
    let name = item["name"].as_str().unwrap_or("");
    let version = item["version"].as_i64().unwrap_or(0);
    if skill_access_allowed(true, policy.default_deny, &grants,
      goal_id, name, version)
    {
      kept.push(item);
    } else {
      denied_names.push(name.to_string());
    }
  }
  if !kept.is_empty() {
    log_decision(s, "skill_registry", "skill_access_allowed",
      &format!("匹配放行 {} 个技能（范围 {}）", kept.len(),
        if goal_id.is_empty() { "全局" } else { goal_id }));
  }
  if !denied_names.is_empty() {
    log_decision(s, "skill_registry", "skill_access_denied",
      &format!("无授权技能已剔除匹配结果：{}", denied_names.join("、")));
  }
  kept
}

// ---------- 3. 沙箱快照 fork（Snapshot API 形态） ----------
// 目标检查点 fork 为新目标并行试跑：复制目标行/节点（新 id、
// 依赖重映射、running→pending）/目标作用域 settings（键后缀
// 换新 goal）/todos；原目标与原检查点不受影响，fork 谱系落账。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SnapshotForkPolicy {
  pub enabled: bool,
  pub copy_todos: bool,
}
impl Default for SnapshotForkPolicy {
  fn default() -> Self {
    SnapshotForkPolicy { enabled: false, copy_todos: true }
  }
}

/// fork 节点 id 重映射（纯逻辑）：旧 id→新 id，依赖只保留
/// 快照内存在的节点，running 状态降 pending 防悬挂。
pub fn fork_node_plan(
  nodes: &[serde_json::Value],
) -> Vec<(String, String, Vec<String>, String)> {
  let ids: BTreeSet<String> = nodes.iter()
    .filter_map(|n| n["id"].as_str().map(|s| s.to_string()))
    .collect();
  nodes.iter().enumerate().map(|(i, n)| {
    let old = n["id"].as_str().unwrap_or("").to_string();
    let deps: Vec<String> = n["dependsOn"].as_array()
      .map(|a| a.iter()
        .filter_map(|d| d.as_str().map(|s| s.to_string()))
        .filter(|d| ids.contains(d)).collect())
      .unwrap_or_default();
    let status = n["status"].as_str().unwrap_or("pending");
    let status = if status == "running" { "pending" } else { status };
    (old, format!("fork-{i}"), deps, status.to_string())
  }).collect()
}

fn snapshot_fork_policy(s: &Store) -> SnapshotForkPolicy {
  setting_json(s, "snapshot_fork_policy")
}

fn snapshot_fork_value(
  s: &Store, goal_id: &str,
) -> Result<serde_json::Value, String> {
  let policy = snapshot_fork_policy(s);
  let mut checkpoints = vec![];
  if !goal_id.trim().is_empty() {
    let mut stmt = s.conn.prepare(
      "SELECT id,label,created_at_ms FROM goal_checkpoints \
       WHERE goal_id=?1 ORDER BY created_at_ms DESC LIMIT 30",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map(params![goal_id], |r| {
      Ok(serde_json::json!({ "id": r.get::<_, String>(0)?,
        "label": r.get::<_, String>(1)?,
        "createdAtMs": r.get::<_, i64>(2)? }))
    }).map_err(|e| e.to_string())?;
    for row in rows { checkpoints.push(row.map_err(|e| e.to_string())?); }
  }
  let mut forks = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT source_goal_id,new_goal_id,checkpoint_label,node_count,\
       created_at_ms FROM fork_log ORDER BY created_at_ms DESC LIMIT 20",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "sourceGoalId": r.get::<_, String>(0)?,
        "newGoalId": r.get::<_, String>(1)?,
        "checkpointLabel": r.get::<_, String>(2)?,
        "nodeCount": r.get::<_, i64>(3)?,
        "createdAtMs": r.get::<_, i64>(4)? }))
    }).map_err(|e| e.to_string())?;
    for row in rows { forks.push(row.map_err(|e| e.to_string())?); }
  }
  Ok(serde_json::json!({
    "policy": policy, "checkpoints": checkpoints, "forks": forks,
    "note": if policy.enabled {
      format!("快照 fork 已启用：选中目标 {} 个检查点可 fork 为新目标并行试跑（原目标不受影响），历史 fork {} 次",
        checkpoints.len(), forks.len())
    } else {
      "快照 fork 未启用：启用后可把检查点 fork 为新目标".into()
    },
  }))
}

#[tauri::command]
pub fn agentos_snapshot_fork_get(
  app: AppHandle, goal_id: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| snapshot_fork_value(s, &goal_id))
}

#[tauri::command]
pub fn agentos_snapshot_fork_set(
  app: AppHandle, goal_id: String, policy: SnapshotForkPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "snapshot_fork_policy", &policy)?;
    snapshot_fork_value(s, &goal_id)
  })
}

#[tauri::command]
pub fn agentos_snapshot_fork_run(
  app: AppHandle, goal_id: String, checkpoint_id: String,
  title_suffix: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let policy = snapshot_fork_policy(s);
    if !policy.enabled {
      return Err("快照 fork 未启用（先在卡片启用）".into());
    }
    let (label, raw): (String, String) = s.conn.query_row(
      "SELECT label,snapshot_json FROM goal_checkpoints \
       WHERE id=?1 AND goal_id=?2",
      params![checkpoint_id, goal_id],
      |r| Ok((r.get(0)?, r.get(1)?)))
      .map_err(|_| "检查点不存在（先选中目标并建检查点）".to_string())?;
    let snap: serde_json::Value = serde_json::from_str(&raw)
      .map_err(|e| format!("检查点快照损坏：{e}"))?;
    let new_goal_id = uuid::Uuid::new_v4().to_string();
    let suffix = if title_suffix.trim().is_empty() {
      "fork".to_string()
    } else { title_suffix.trim().to_string() };
    let title = format!("{}（{}）",
      snap["goal"]["title"].as_str().unwrap_or("目标"), suffix);
    s.conn.execute(
      "INSERT INTO goals VALUES(?1,?2,?3,?4,'planned',?5,0,?6)",
      params![new_goal_id, title,
              snap["goal"]["input"].as_str().unwrap_or(""),
              snap["goal"]["template"].as_str().unwrap_or(""),
              snap["goal"]["budgetLimit"].as_f64().unwrap_or(0.0),
              now_ms()],
    ).map_err(|e| e.to_string())?;
    // 节点：新 id + 依赖重映射
    let nodes = snap["nodes"].as_array().cloned().unwrap_or_default();
    let plan = fork_node_plan(&nodes);
    let id_map: BTreeMap<String, String> = plan.iter()
      .map(|(old, placeholder, _, _)| {
        (old.clone(), format!("{placeholder}-{}",
          uuid::Uuid::new_v4().to_string()))
      }).collect();
    for (node, (old, _, deps, status)) in nodes.iter().zip(plan.iter()) {
      let new_deps: Vec<String> = deps.iter()
        .filter_map(|d| id_map.get(d).cloned()).collect();
      s.conn.execute(
        "INSERT INTO task_nodes VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,\
         ?10,?11,?12,?13)",
        params![
          id_map.get(old).cloned().unwrap_or_default(), new_goal_id,
          node["title"].as_str().unwrap_or(""),
          node["kind"].as_str().unwrap_or("task"),
          node["prompt"].as_str().unwrap_or(""),
          node["providerId"].as_str().unwrap_or(""),
          node["accountUuid"].as_str().unwrap_or(""),
          serde_json::to_string(&new_deps).unwrap(), status,
          node["retries"].as_i64().unwrap_or(0),
          node["maxRetries"].as_i64().unwrap_or(2),
          node["output"].as_str().unwrap_or(""),
          node["cost"].as_f64().unwrap_or(0.0),
        ],
      ).map_err(|e| e.to_string())?;
    }
    // 目标作用域 settings：键后缀 :旧goal → :新goal
    if let Some(settings) = snap["settings"].as_object() {
      let old_suffix = format!(":{goal_id}");
      for (key, value) in settings {
        if key.starts_with("checkpoint_auto:") { continue; }
        if let (Some(stem), Some(text)) =
          (key.strip_suffix(&old_suffix), value.as_str())
        {
          super::extra::setting_set(s,
            &format!("{stem}:{new_goal_id}"), text)?;
        }
      }
    }
    if policy.copy_todos {
      if let Some(todos) = snap["todos"].as_array() {
        for todo in todos {
          s.conn.execute(
            "INSERT INTO todos VALUES(?1,?2,?3,?4,?5,?6,?7)",
            params![uuid::Uuid::new_v4().to_string(), new_goal_id,
                    todo["title"].as_str().unwrap_or(""),
                    todo["status"].as_str().unwrap_or("pending"),
                    "", now_ms(), 0],
          ).map_err(|e| e.to_string())?;
        }
      }
    }
    s.conn.execute(
      "INSERT INTO fork_log VALUES(?1,?2,?3,?4,?5,?6)",
      params![uuid::Uuid::new_v4().to_string(), goal_id, new_goal_id,
              label, nodes.len() as i64, now_ms()],
    ).map_err(|e| e.to_string())?;
    s.append_event(&new_goal_id, "goal.forked_from", &format!(
      "由目标 {goal_id} 检查点「{label}」fork（{} 节点，原目标不受影响）",
      nodes.len()))?;
    s.append_event(&goal_id, "goal.fork_created", &format!(
      "检查点「{label}」已 fork 为新目标 {new_goal_id}"))?;
    let mut value = snapshot_fork_value(s, &goal_id)?;
    value["newGoalId"] = serde_json::json!(new_goal_id);
    value["note"] = serde_json::json!(format!(
      "已 fork 为新目标「{title}」（{} 节点，planned 待派发；原目标与检查点未改动）",
      nodes.len()));
    Ok(value)
  })
}

// ---------- 4. 治理成熟度评分（maturity assessment 形态） ----------
// 各控制维度启用率+证据量合成 0-100 分与 L1-L5 等级，输出
// 未达标维度补齐清单；可设目标等级并导出报告产物。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct MaturityPolicy {
  pub enabled: bool,
  pub target_level: i64,
}
impl Default for MaturityPolicy {
  fn default() -> Self {
    MaturityPolicy { enabled: false, target_level: 3 }
  }
}

/// 成熟度合成（纯逻辑）：维度 (权重, 达成率 0-1) → 0-100 分。
pub fn maturity_score(dimensions: &[(f64, f64)]) -> i64 {
  let total_weight: f64 = dimensions.iter().map(|(w, _)| *w).sum();
  if total_weight <= 0.0 { return 0; }
  let weighted: f64 = dimensions.iter()
    .map(|(w, ratio)| w * ratio.clamp(0.0, 1.0)).sum();
  (weighted / total_weight * 100.0).round() as i64
}

/// 分数→等级（纯逻辑）：<20 L1 / <40 L2 / <60 L3 / <80 L4 / 其余 L5。
pub fn maturity_level(score: i64) -> i64 {
  match score {
    s if s < 20 => 1,
    s if s < 40 => 2,
    s if s < 60 => 3,
    s if s < 80 => 4,
    _ => 5,
  }
}

/// 维度定义：(名称, 权重, 控制策略键, 证据表计数 SQL)。
const MATURITY_DIMENSIONS: &[(&str, f64, &[&str], &str)] = &[
  ("身份与委托", 1.0,
   &["delegation_policy", "delegation_revoke_policy",
     "shadow_agent_policy"],
   "SELECT COUNT(*) FROM agent_identities"),
  ("工具护栏", 1.5,
   &["tool_guard_policy", "tool_scope_policy", "param_contract_policy",
     "output_guard_policy", "fail_closed_policy"],
   "SELECT COUNT(*) FROM tool_guard_log"),
  ("审批与急停", 1.0,
   &["kill_switch_policy", "approval_replay_policy",
     "action_tier_policy"],
   "SELECT COUNT(*) FROM approval_gates"),
  ("审计与证据", 1.0,
   &["siem_export_policy", "flight_recorder_policy",
     "audit_chain_policy"],
   "SELECT COUNT(*) FROM siem_exports"),
  ("记忆治理", 0.8,
   &["memory_isolation_policy", "epistemic_policy",
     "memory_quarantine_policy"],
   "SELECT COUNT(*) FROM memory_epistemic"),
  ("异常检测", 1.0,
   &["trajectory_watch_policy", "tool_anomaly_policy",
     "circuit_policy", "egress_policy"],
   "SELECT COUNT(*) FROM watchdog_alerts"),
  ("合规映射", 0.8,
   &["compliance_pack_policy", "compat_registry_policy",
     "policy_exception_policy"],
   "SELECT COUNT(*) FROM compat_entries"),
  ("技能治理", 0.7,
   &["skill_access_policy", "supply_chain_policy"],
   "SELECT COUNT(*) FROM skill_access_grants"),
];

fn maturity_policy(s: &Store) -> MaturityPolicy {
  setting_json(s, "maturity_policy")
}

fn maturity_value(s: &Store) -> Result<serde_json::Value, String> {
  let policy = maturity_policy(s);
  let mut dimensions = vec![];
  let mut weighted = vec![];
  let mut gaps = vec![];
  for (name, weight, keys, evidence_sql) in MATURITY_DIMENSIONS {
    let on = keys.iter()
      .filter(|key| policy_on(s, key) == Some(true)).count();
    let evidence = count(s, evidence_sql);
    // 达成率：启用率 70% + 有证据 30%
    let ratio = on as f64 / keys.len() as f64 * 0.7
      + if evidence > 0 { 0.3 } else { 0.0 };
    weighted.push((*weight, ratio));
    if ratio < 0.6 {
      let off: Vec<&str> = keys.iter()
        .filter(|key| policy_on(s, key) != Some(true))
        .cloned().collect();
      gaps.push(format!("{name}：启用 {on}/{}（未启用 {}）{}",
        keys.len(), off.join("、"),
        if evidence == 0 { "，且无证据记录" } else { "" }));
    }
    dimensions.push(serde_json::json!({
      "name": name, "weight": weight,
      "controlsOn": on, "controlsTotal": keys.len(),
      "evidence": evidence,
      "ratio": (ratio * 1000.0).round() / 1000.0,
    }));
  }
  let score = maturity_score(&weighted);
  let level = maturity_level(score);
  Ok(serde_json::json!({
    "policy": policy, "score": score, "level": level,
    "dimensions": dimensions, "gaps": gaps,
    "note": format!("治理成熟度 {score} 分（L{level}，目标 L{}）：{} 个维度，{} 项待补齐{}",
      policy.target_level, dimensions.len(), gaps.len(),
      if level >= policy.target_level { "，已达目标等级" }
      else { "，见补齐清单" }),
  }))
}

#[tauri::command]
pub fn agentos_maturity_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, maturity_value)
}

#[tauri::command]
pub fn agentos_maturity_set(
  app: AppHandle, policy: MaturityPolicy,
) -> Result<serde_json::Value, String> {
  if !(1..=5).contains(&policy.target_level) {
    return Err("目标等级需在 L1-L5".into());
  }
  with_store(&app, |s| {
    setting_json_set(s, "maturity_policy", &policy)?;
    maturity_value(s)
  })
}

#[tauri::command]
pub fn agentos_maturity_export(
  app: AppHandle, goal_id: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let mut value = maturity_value(s)?;
    let mut report = format!(
      "# 治理成熟度报告\n\n总分 {}（L{}，目标 L{}）\n\n## 维度\n",
      value["score"], value["level"], value["policy"]["targetLevel"]);
    if let Some(dims) = value["dimensions"].as_array() {
      for dim in dims {
        report.push_str(&format!(
          "- {}：控制启用 {}/{}，证据 {}，达成率 {}\n",
          dim["name"].as_str().unwrap_or(""), dim["controlsOn"],
          dim["controlsTotal"], dim["evidence"], dim["ratio"]));
      }
    }
    report.push_str("\n## 补齐清单\n");
    if let Some(gaps) = value["gaps"].as_array() {
      if gaps.is_empty() { report.push_str("- 无\n"); }
      for gap in gaps {
        report.push_str(&format!("- {}\n",
          gap.as_str().unwrap_or("")));
      }
    }
    let hash = super::round5::sha256_hex(&report);
    report.push_str(&format!("\n---\n报告哈希 sha256:{hash}\n"));
    value["report"] = serde_json::json!(report);
    value["reportHash"] = serde_json::json!(hash);
    if !goal_id.trim().is_empty() {
      s.conn.execute(
        "INSERT INTO artifacts(id,goal_id,node_id,name,content,\
         created_at_ms) VALUES(?1,?2,'','治理成熟度报告',?3,?4)",
        params![uuid::Uuid::new_v4().to_string(), goal_id.trim(),
                report, now_ms()],
      ).map_err(|e| e.to_string())?;
      value["note"] = serde_json::json!(format!(
        "{}；已保存为产物「治理成熟度报告」",
        value["note"].as_str().unwrap_or("")));
    }
    log_decision(s, "maturity", "export",
      &format!("成熟度 {} 分 L{}，哈希 {}…",
        value["score"], value["level"],
        hash.chars().take(12).collect::<String>()));
    Ok(value)
  })
}

// ---------- 5. 风险登记→政策映射（IRP 形态） ----------
// 风险条目关联政策键与控制说明：政策启用=已缓解，政策关闭
// 或不存在=未缓解（高严重度优先报警），政策被关时自动显形。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RiskRegisterPolicy {
  pub enabled: bool,
  pub alert_on_unmitigated: bool,
}
impl Default for RiskRegisterPolicy {
  fn default() -> Self {
    RiskRegisterPolicy { enabled: false, alert_on_unmitigated: true }
  }
}

/// 风险状态（纯逻辑）：政策启用→mitigated；关闭→unmitigated；
/// 政策键不存在→unmapped（映射失效同样未缓解）。
pub fn risk_status(policy_state: Option<bool>) -> &'static str {
  match policy_state {
    Some(true) => "mitigated",
    Some(false) => "unmitigated",
    None => "unmapped",
  }
}

/// 严重度排序权重（纯逻辑）。
pub fn severity_rank(severity: &str) -> i64 {
  match severity {
    "critical" => 4, "high" => 3, "medium" => 2, _ => 1,
  }
}

fn risk_register_policy(s: &Store) -> RiskRegisterPolicy {
  setting_json(s, "risk_register_policy")
}

fn risk_register_value(s: &Store) -> Result<serde_json::Value, String> {
  let policy = risk_register_policy(s);
  let mut items = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT id,title,severity,policy_key,control,created_at_ms \
       FROM risk_entries ORDER BY created_at_ms DESC LIMIT 100",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?,
          r.get::<_, String>(2)?, r.get::<_, String>(3)?,
          r.get::<_, String>(4)?, r.get::<_, i64>(5)?))
    }).map_err(|e| e.to_string())?;
    for row in rows {
      let (id, title, severity, policy_key, control, created) =
        row.map_err(|e| e.to_string())?;
      let status = risk_status(policy_on(s, &policy_key));
      items.push(serde_json::json!({
        "id": id, "title": title, "severity": severity,
        "policyKey": policy_key, "control": control,
        "status": status, "createdAtMs": created,
        "rank": severity_rank(&severity),
      }));
    }
  }
  items.sort_by(|a, b| {
    let rank = |v: &serde_json::Value| v["rank"].as_i64().unwrap_or(0);
    let open = |v: &serde_json::Value|
      v["status"].as_str() != Some("mitigated");
    open(b).cmp(&open(a)).then(rank(b).cmp(&rank(a)))
  });
  let unmitigated = items.iter()
    .filter(|i| i["status"].as_str() != Some("mitigated")).count();
  let critical_open = items.iter().filter(|i| {
    i["status"].as_str() != Some("mitigated")
      && severity_rank(i["severity"].as_str().unwrap_or("")) >= 3
  }).count();
  Ok(serde_json::json!({
    "policy": policy, "items": items,
    "unmitigated": unmitigated, "criticalOpen": critical_open,
    "note": if items.is_empty() {
      "风险登记为空：登记风险并关联政策键（如 tool_guard_policy），政策关闭时自动标未缓解".into()
    } else if critical_open > 0 {
      format!("⛔ {critical_open} 项高/危风险未缓解（共 {unmitigated} 项未缓解）：关联政策未启用或映射失效")
    } else if unmitigated > 0 {
      format!("⚠ {unmitigated} 项风险未缓解（关联政策未启用）")
    } else {
      format!("全部 {} 项风险已缓解（关联政策均启用）", items.len())
    },
  }))
}

#[tauri::command]
pub fn agentos_risk_register_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, risk_register_value)
}

#[tauri::command]
pub fn agentos_risk_register_set(
  app: AppHandle, policy: RiskRegisterPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "risk_register_policy", &policy)?;
    risk_register_value(s)
  })
}

#[tauri::command]
pub fn agentos_risk_register_upsert(
  app: AppHandle, action: String, entry_id: String, title: String,
  severity: String, policy_key: String, control: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    match action.as_str() {
      "add" => {
        if title.trim().is_empty() || policy_key.trim().is_empty() {
          return Err("风险标题与关联政策键不能为空".into());
        }
        if !matches!(severity.as_str(),
          "critical" | "high" | "medium" | "low")
        {
          return Err("severity 只能是 critical/high/medium/low".into());
        }
        s.conn.execute(
          "INSERT INTO risk_entries VALUES(?1,?2,?3,?4,?5,?6)",
          params![uuid::Uuid::new_v4().to_string(), title.trim(),
                  severity, policy_key.trim(), control.trim(),
                  now_ms()],
        ).map_err(|e| e.to_string())?;
        let status = risk_status(policy_on(s, policy_key.trim()));
        log_decision(s, "risk_register", "risk_registered",
          &format!("风险「{}」（{severity}）关联 {}，当前 {status}",
            title.trim(), policy_key.trim()));
        let policy = risk_register_policy(s);
        if policy.enabled && policy.alert_on_unmitigated
          && status != "mitigated" && severity_rank(&severity) >= 3
        {
          log_decision(s, "risk_register", "risk_unmitigated_alert",
            &format!("高/危风险「{}」未缓解：政策 {} 未启用",
              title.trim(), policy_key.trim()));
        }
      }
      "delete" => {
        s.conn.execute("DELETE FROM risk_entries WHERE id=?1",
          params![entry_id]).map_err(|e| e.to_string())?;
      }
      _ => return Err("action 只能是 add/delete".into()),
    }
    risk_register_value(s)
  })
}

// ---------- 6. 活动谱系时间机器（Agent Time Machine 形态） ----------
// 按事件 seq 重构目标历史状态视图：取事件水位 ≤ 目标 seq 的
// 最近检查点快照为基线，叠加其后至目标 seq 的事件增量与
// 类型统计；无检查点时从事件账本头回放。只读，不改状态。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TimeMachinePolicy {
  pub enabled: bool,
  pub max_delta_events: i64,
}
impl Default for TimeMachinePolicy {
  fn default() -> Self {
    TimeMachinePolicy { enabled: false, max_delta_events: 100 }
  }
}

/// 基线检查点选择（纯逻辑）：checkpoints=(id,event_seq)，
/// 返回 event_seq≤target 中最大者下标，无则 None。
pub fn pick_base_checkpoint(
  checkpoints: &[(String, i64)], target_seq: i64,
) -> Option<usize> {
  checkpoints.iter().enumerate()
    .filter(|(_, (_, seq))| *seq <= target_seq)
    .max_by_key(|(_, (_, seq))| *seq)
    .map(|(i, _)| i)
}

/// 事件类型计数（纯逻辑）：按 kind 汇总，计数降序。
pub fn event_kind_counts(kinds: &[String]) -> Vec<(String, i64)> {
  let mut counts: BTreeMap<String, i64> = BTreeMap::new();
  for kind in kinds { *counts.entry(kind.clone()).or_insert(0) += 1; }
  let mut items: Vec<(String, i64)> = counts.into_iter().collect();
  items.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
  items
}

/// 由事件序列推断目标状态（纯逻辑）：最后一个状态事件胜出。
pub fn goal_status_at(kinds: &[String]) -> &'static str {
  let mut status = "planned";
  for kind in kinds {
    status = match kind.as_str() {
      "goal.created" => "planned",
      "node.started" => "running",
      "goal.budget_paused" => "paused",
      "goal.done" => "done",
      "goal.checkpoint_restore" => "planned",
      _ => status,
    };
  }
  status
}

fn time_machine_policy(s: &Store) -> TimeMachinePolicy {
  setting_json(s, "time_machine_policy")
}

fn goal_event_bounds(s: &Store, goal_id: &str) -> (i64, i64, String) {
  let (min_seq, max_seq): (i64, i64) = s.conn.query_row(
    "SELECT COALESCE(MIN(seq),0),COALESCE(MAX(seq),0) \
     FROM events WHERE goal_id=?1",
    params![goal_id], |r| Ok((r.get(0)?, r.get(1)?)))
    .unwrap_or((0, 0));
  let title: String = s.conn.query_row(
    "SELECT title FROM goals WHERE id=?1", params![goal_id],
    |r| r.get(0)).unwrap_or_default();
  (min_seq, max_seq, title)
}

fn time_machine_value(
  s: &Store, goal_id: &str,
) -> Result<serde_json::Value, String> {
  let policy = time_machine_policy(s);
  let (min_seq, max_seq, title) = if goal_id.trim().is_empty() {
    (0, 0, String::new())
  } else {
    goal_event_bounds(s, goal_id)
  };
  let checkpoints = count(s,
    "SELECT COUNT(*) FROM goal_checkpoints");
  Ok(serde_json::json!({
    "policy": policy, "goalId": goal_id, "goalTitle": title,
    "minSeq": min_seq, "maxSeq": max_seq,
    "view": serde_json::Value::Null,
    "note": if goal_id.trim().is_empty() {
      "先选中目标，再输入事件 seq 回放该时点状态视图".into()
    } else if max_seq == 0 {
      format!("目标「{title}」暂无事件账本记录")
    } else {
      format!("目标「{title}」事件 seq {min_seq}-{max_seq}，全库检查点 {checkpoints} 个；输入 seq 回放（基线快照+事件增量，只读）")
    },
  }))
}

#[tauri::command]
pub fn agentos_time_machine_get(
  app: AppHandle, goal_id: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| time_machine_value(s, &goal_id))
}

#[tauri::command]
pub fn agentos_time_machine_set(
  app: AppHandle, goal_id: String, policy: TimeMachinePolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "time_machine_policy", &policy)?;
    time_machine_value(s, &goal_id)
  })
}

#[tauri::command]
pub fn agentos_time_machine_replay(
  app: AppHandle, goal_id: String, target_seq: i64,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    if goal_id.trim().is_empty() {
      return Err("先选中目标".into());
    }
    let policy = time_machine_policy(s);
    let (_, max_seq, title) = goal_event_bounds(s, &goal_id);
    if max_seq == 0 {
      return Err("该目标暂无事件账本记录".into());
    }
    let target = target_seq.clamp(1, max_seq);
    // 检查点基线（快照事件水位 ≤ target 的最近一个）
    let mut checkpoint_rows: Vec<(String, String, String)> = vec![];
    {
      let mut stmt = s.conn.prepare(
        "SELECT id,label,snapshot_json FROM goal_checkpoints \
         WHERE goal_id=?1 ORDER BY created_at_ms",
      ).map_err(|e| e.to_string())?;
      let rows = stmt.query_map(params![goal_id], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?,
            r.get::<_, String>(2)?))
      }).map_err(|e| e.to_string())?;
      for row in rows {
        checkpoint_rows.push(row.map_err(|e| e.to_string())?);
      }
    }
    let seq_of = |raw: &str| -> i64 {
      serde_json::from_str::<serde_json::Value>(raw)
        .map(|v| v["eventSeq"].as_i64().unwrap_or(0)).unwrap_or(0)
    };
    let indexed: Vec<(String, i64)> = checkpoint_rows.iter()
      .map(|(id, _, raw)| (id.clone(), seq_of(raw))).collect();
    let base = pick_base_checkpoint(&indexed, target);
    let (base_seq, base_label, base_summary) = match base {
      Some(i) => {
        let (_, label, raw) = &checkpoint_rows[i];
        let snap: serde_json::Value =
          serde_json::from_str(raw).unwrap_or_default();
        let nodes = snap["nodes"].as_array().cloned().unwrap_or_default();
        let mut by_status: BTreeMap<String, i64> = BTreeMap::new();
        for node in &nodes {
          *by_status.entry(node["status"].as_str()
            .unwrap_or("pending").to_string()).or_insert(0) += 1;
        }
        (indexed[i].1, label.clone(), serde_json::json!({
          "goalStatus": snap["goal"]["status"],
          "budgetSpent": snap["goal"]["budgetSpent"],
          "nodeTotal": nodes.len(),
          "nodesByStatus": by_status,
          "todos": snap["todos"].as_array().map(|a| a.len())
            .unwrap_or(0),
        }))
      }
      None => (0, "（无基线检查点，从账本头回放）".into(),
               serde_json::Value::Null),
    };
    // 增量事件：(base_seq, target]
    let mut delta = vec![];
    let mut kinds = vec![];
    {
      let mut stmt = s.conn.prepare(
        "SELECT seq,kind,payload,created_at_ms FROM events \
         WHERE goal_id=?1 AND seq>?2 AND seq<=?3 ORDER BY seq LIMIT ?4",
      ).map_err(|e| e.to_string())?;
      let rows = stmt.query_map(
        params![goal_id, base_seq, target,
                policy.max_delta_events.clamp(1, 1000)], |r| {
          Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?,
              r.get::<_, String>(2)?, r.get::<_, i64>(3)?))
        }).map_err(|e| e.to_string())?;
      for row in rows {
        let (seq, kind, payload, created) =
          row.map_err(|e| e.to_string())?;
        kinds.push(kind.clone());
        delta.push(serde_json::json!({
          "seq": seq, "kind": kind,
          "payload": payload.chars().take(160).collect::<String>(),
          "createdAtMs": created,
        }));
      }
    }
    // 状态推断需全程事件类型（≤target）
    let mut all_kinds = vec![];
    {
      let mut stmt = s.conn.prepare(
        "SELECT kind FROM events WHERE goal_id=?1 AND seq<=?2 \
         ORDER BY seq",
      ).map_err(|e| e.to_string())?;
      let rows = stmt.query_map(params![goal_id, target], |r| {
        r.get::<_, String>(0)
      }).map_err(|e| e.to_string())?;
      for row in rows { all_kinds.push(row.map_err(|e| e.to_string())?); }
    }
    let mut value = time_machine_value(s, &goal_id)?;
    value["view"] = serde_json::json!({
      "targetSeq": target, "baseSeq": base_seq,
      "baseLabel": base_label, "baseSummary": base_summary,
      "inferredGoalStatus": goal_status_at(&all_kinds),
      "kindCounts": event_kind_counts(&kinds).into_iter()
        .map(|(kind, n)| serde_json::json!({ "kind": kind, "count": n }))
        .collect::<Vec<_>>(),
      "deltaEvents": delta,
    });
    value["note"] = serde_json::json!(format!(
      "时间机器回放到 seq {target}（目标「{title}」）：基线「{base_label}」水位 {base_seq}，增量事件 {} 条，推断状态 {}（只读视图，未改动任何状态）",
      kinds.len(), goal_status_at(&all_kinds)));
    Ok(value)
  })
}

// ---------- 7. 响应前置声明门（hold-until-notice 形态） ----------
// 节点产出须含声明/披露标记才放行落 done：缺失则扣留产出
// （节点 awaiting_approval + 扣留表），人工补声明放行或丢弃。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DeclarationGatePolicy {
  pub enabled: bool,
  pub markers: Vec<String>,
  pub min_chars: i64,
}
impl Default for DeclarationGatePolicy {
  fn default() -> Self {
    DeclarationGatePolicy { enabled: false,
      markers: vec!["声明".into(), "AI 生成".into(), "披露".into(),
                    "disclaimer".into()],
      min_chars: 0 }
  }
}

/// 声明检出（纯逻辑）：任一标记出现（ASCII 不分大小写）即通过；
/// min_chars>0 时短于该长度的产出豁免（返回 true）。
pub fn declaration_present(
  text: &str, markers: &[String], min_chars: i64,
) -> bool {
  if min_chars > 0 && (text.chars().count() as i64) < min_chars {
    return true;
  }
  let lower = text.to_lowercase();
  markers.iter().filter(|m| !m.trim().is_empty())
    .any(|m| lower.contains(&m.trim().to_lowercase()))
}

fn declaration_gate_policy(s: &Store) -> DeclarationGatePolicy {
  setting_json(s, "declaration_gate_policy")
}

fn declaration_gate_value(
  s: &Store, sample: &str,
) -> Result<serde_json::Value, String> {
  let policy = declaration_gate_policy(s);
  let mut holds = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT h.id,h.goal_id,h.node_id,h.output,h.status,\
       h.created_at_ms,COALESCE(g.title,''),COALESCE(n.title,'') \
       FROM declaration_holds h \
       LEFT JOIN goals g ON g.id=h.goal_id \
       LEFT JOIN task_nodes n ON n.id=h.node_id \
       WHERE h.status='held' ORDER BY h.created_at_ms DESC LIMIT 30",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "id": r.get::<_, String>(0)?,
        "goalId": r.get::<_, String>(1)?,
        "nodeId": r.get::<_, String>(2)?,
        "preview": r.get::<_, String>(3)?.chars().take(200)
          .collect::<String>(),
        "status": r.get::<_, String>(4)?,
        "createdAtMs": r.get::<_, i64>(5)?,
        "goalTitle": r.get::<_, String>(6)?,
        "nodeTitle": r.get::<_, String>(7)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { holds.push(row.map_err(|e| e.to_string())?); }
  }
  let released = count(s,
    "SELECT COUNT(*) FROM declaration_holds WHERE status='released'");
  Ok(serde_json::json!({
    "policy": policy, "holds": holds, "released": released,
    "sampleVerdict": if sample.is_empty() { "" }
      else if declaration_present(sample, &policy.markers,
        policy.min_chars) { "pass" } else { "hold" },
    "note": if policy.enabled {
      format!("声明门已启用：产出须含标记（{}）才落 done，当前扣留 {} 项，历史补声明放行 {released} 项",
        policy.markers.join("、"), holds.len())
    } else {
      "声明门未启用：节点产出不查声明直接落 done".into()
    },
  }))
}

#[tauri::command]
pub fn agentos_declaration_gate_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| declaration_gate_value(s, ""))
}

#[tauri::command]
pub fn agentos_declaration_gate_set(
  app: AppHandle, policy: DeclarationGatePolicy,
) -> Result<serde_json::Value, String> {
  if policy.enabled
    && policy.markers.iter().all(|m| m.trim().is_empty())
  {
    return Err("启用声明门需至少一个声明标记".into());
  }
  with_store(&app, |s| {
    setting_json_set(s, "declaration_gate_policy", &policy)?;
    declaration_gate_value(s, "")
  })
}

#[tauri::command]
pub fn agentos_declaration_gate_release(
  app: AppHandle, action: String, hold_id: String, text: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    match action.as_str() {
      "check" => return declaration_gate_value(s, &text),
      "release" | "discard" => {
        let (goal_id, node_id, output, cost): (String, String, String, f64) =
          s.conn.query_row(
            "SELECT goal_id,node_id,output,cost FROM declaration_holds \
             WHERE id=?1 AND status='held'",
            params![hold_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .map_err(|_| "扣留项不存在或已处理".to_string())?;
        if action == "release" {
          let declaration = if text.trim().is_empty() {
            "【声明】本产出由 AI 生成，需人工复核后使用。".to_string()
          } else { text.trim().to_string() };
          let final_output = format!("{declaration}\n\n{output}");
          s.conn.execute(
            "UPDATE task_nodes SET status='done',output=?1,cost=?2 \
             WHERE id=?3",
            params![final_output, cost, node_id],
          ).map_err(|e| e.to_string())?;
          s.conn.execute(
            "UPDATE goals SET budget_spent=budget_spent+?1 WHERE id=?2",
            params![cost, goal_id]).map_err(|e| e.to_string())?;
          super::round7::artifact_save_in_store(s, &goal_id, &node_id,
            "output", &final_output, "补声明放行")?;
          s.append_event(&goal_id, "node.done", &final_output)?;
          s.conn.execute(
            "UPDATE declaration_holds SET status='released' WHERE id=?1",
            params![hold_id]).map_err(|e| e.to_string())?;
          log_decision(s, "declaration_gate", "declaration_released",
            &format!("节点 {node_id} 补声明后放行落 done"));
        } else {
          s.conn.execute(
            "UPDATE task_nodes SET status='failed',\
             output='声明门扣留后人工丢弃' WHERE id=?1",
            params![node_id]).map_err(|e| e.to_string())?;
          s.append_event(&goal_id, "node.failed",
            "声明门扣留产出被人工丢弃")?;
          s.conn.execute(
            "UPDATE declaration_holds SET status='discarded' WHERE id=?1",
            params![hold_id]).map_err(|e| e.to_string())?;
          log_decision(s, "declaration_gate", "declaration_discarded",
            &format!("节点 {node_id} 扣留产出被丢弃"));
        }
      }
      _ => return Err("action 只能是 check/release/discard".into()),
    }
    declaration_gate_value(s, "")
  })
}

/// 节点完成闸口（mod.rs agentos_complete_node 调用）：启用且
/// 产出缺声明→扣留（节点 awaiting_approval）返回 true。
pub(crate) fn declaration_gate_hold(
  s: &Store, goal_id: &str, node_id: &str, output: &str, cost: f64,
) -> Result<bool, String> {
  let policy = declaration_gate_policy(s);
  if !policy.enabled
    || declaration_present(output, &policy.markers, policy.min_chars)
  {
    return Ok(false);
  }
  s.conn.execute(
    "INSERT INTO declaration_holds VALUES(?1,?2,?3,?4,?5,'held',?6)",
    params![uuid::Uuid::new_v4().to_string(), goal_id, node_id,
            output, cost, now_ms()],
  ).map_err(|e| e.to_string())?;
  s.conn.execute(
    "UPDATE task_nodes SET status='awaiting_approval',\
     output='【声明门扣留】产出缺声明/披露标记，补声明后放行' \
     WHERE id=?1",
    params![node_id]).map_err(|e| e.to_string())?;
  s.append_event(goal_id, "node.declaration_hold", &format!(
    "节点产出缺声明标记（{}）被扣留，等待补声明放行",
    policy.markers.join("、")))?;
  log_decision(s, "declaration_gate", "declaration_hold",
    &format!("节点 {node_id} 产出缺声明被扣留"));
  Ok(true)
}

// ---------- §23-1 证据门记忆晋升（EvidenceMemoryGate 形态） ----------
// 长期记忆写入门：来源白名单（tool_output/verified_test/
// sealed_user/external_doc）+按作用域分级佐证，模型推测/
// 未验证群聊无条件拒绝；通过生成 SHA-256 回执并真写入 memories。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct EvidenceMemoryPolicy {
  pub enabled: bool,
}
impl Default for EvidenceMemoryPolicy {
  fn default() -> Self { EvidenceMemoryPolicy { enabled: false } }
}

/// 来源是否可信（纯逻辑）。
pub fn provenance_trusted(source: &str) -> bool {
  matches!(source.trim(),
    "tool_output" | "verified_test" | "sealed_user" | "external_doc")
}

/// 晋升判定（纯逻辑）：episodic_local 需 ≥1 可信来源+≥1 证据
/// 哈希；shared_swarm 需 ≥2 个不同证据哈希且来源全可信；
/// policy_memory 需 ≥2 证据且来源仅 sealed_user/verified_test。
pub fn promotion_verdict(
  scope: &str, sources: &[String], evidence: &[String],
) -> (bool, String) {
  let distinct_evidence: BTreeSet<&String> =
    evidence.iter().filter(|e| !e.trim().is_empty()).collect();
  if sources.is_empty() || distinct_evidence.is_empty() {
    return (false, "缺来源或证据哈希".into());
  }
  let untrusted: Vec<&String> = sources.iter()
    .filter(|s| !provenance_trusted(s)).collect();
  if !untrusted.is_empty() {
    return (false, format!("不可信来源无条件拒绝：{}",
      untrusted.iter().map(|s| s.as_str())
        .collect::<Vec<_>>().join("、")));
  }
  match scope {
    "episodic_local" => (true, "本地情景记忆：可信来源+证据齐备".into()),
    "shared_swarm" => {
      if distinct_evidence.len() >= 2 {
        (true, "共享记忆：双证据佐证齐备".into())
      } else {
        (false, "共享记忆需 ≥2 个不同证据哈希".into())
      }
    }
    "policy_memory" => {
      let strong = sources.iter().all(|s| matches!(s.trim(),
        "sealed_user" | "verified_test"));
      if strong && distinct_evidence.len() >= 2 {
        (true, "政策记忆：强来源双证据齐备".into())
      } else {
        (false, "政策记忆需 ≥2 证据且来源仅 sealed_user/verified_test"
          .into())
      }
    }
    _ => (false, format!("未知作用域 {scope}")),
  }
}

fn evidence_memory_policy(s: &Store) -> EvidenceMemoryPolicy {
  setting_json(s, "evidence_memory_policy")
}

fn evidence_memory_value(s: &Store) -> Result<serde_json::Value, String> {
  let policy = evidence_memory_policy(s);
  let mut items = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT id,claim,scope,sources,receipt,status,created_at_ms \
       FROM memory_promotions ORDER BY created_at_ms DESC LIMIT 30",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "id": r.get::<_, String>(0)?,
        "claim": r.get::<_, String>(1)?,
        "scope": r.get::<_, String>(2)?,
        "sources": r.get::<_, String>(3)?,
        "receipt": r.get::<_, String>(4)?,
        "status": r.get::<_, String>(5)?,
        "createdAtMs": r.get::<_, i64>(6)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  }
  let promoted = items.iter()
    .filter(|i| i["status"].as_str() == Some("promoted")).count();
  Ok(serde_json::json!({
    "policy": policy, "items": items,
    "note": format!("证据门记忆晋升{}：近 {} 次提交通过 {promoted} 次（通过者已写入长期记忆并生成哈希回执）",
      if policy.enabled { "已启用" } else { "未启用（提交仍试判）" },
      items.len()),
  }))
}

#[tauri::command]
pub fn agentos_evidence_memory_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, evidence_memory_value)
}

#[tauri::command]
pub fn agentos_evidence_memory_set(
  app: AppHandle, policy: EvidenceMemoryPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "evidence_memory_policy", &policy)?;
    evidence_memory_value(s)
  })
}

#[tauri::command]
pub fn agentos_evidence_memory_submit(
  app: AppHandle, claim: String, scope: String,
  sources: String, evidence: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    if claim.trim().is_empty() {
      return Err("记忆主张不能为空".into());
    }
    let source_list: Vec<String> = sources.split(|c| c == ',' || c == '，')
      .map(|x| x.trim().to_string()).filter(|x| !x.is_empty())
      .collect();
    let evidence_list: Vec<String> = evidence.split(|c| c == ',' || c == '，')
      .map(|x| x.trim().to_string()).filter(|x| !x.is_empty())
      .collect();
    let (passed, reason) =
      promotion_verdict(&scope, &source_list, &evidence_list);
    let mut sorted_evidence = evidence_list.clone();
    sorted_evidence.sort();
    let receipt = if passed {
      super::round5::sha256_hex(&format!("{}|{}|{}",
        claim.trim(), scope, sorted_evidence.join(",")))
    } else { String::new() };
    s.conn.execute(
      "INSERT INTO memory_promotions VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
      params![uuid::Uuid::new_v4().to_string(), claim.trim(), scope,
              source_list.join(","), evidence_list.join(","),
              receipt, if passed { "promoted" } else { "rejected" },
              now_ms()],
    ).map_err(|e| e.to_string())?;
    if passed {
      s.conn.execute(
        "INSERT INTO memories VALUES(?1,?2,?3,?4,'',?5)",
        params![uuid::Uuid::new_v4().to_string(), scope,
                claim.trim().chars().take(80).collect::<String>(),
                format!("{}\n【晋升回执 sha256:{}】", claim.trim(),
                        receipt),
                now_ms()],
      ).map_err(|e| e.to_string())?;
    }
    log_decision(s, "evidence_memory",
      if passed { "memory_promoted" } else { "memory_promotion_rejected" },
      &format!("主张「{}」作用域 {scope}：{reason}",
        claim.trim().chars().take(80).collect::<String>()));
    let mut value = evidence_memory_value(s)?;
    value["note"] = serde_json::json!(format!(
      "{}：{reason}{}", if passed { "✅ 已晋升写入长期记忆" }
        else { "⛔ 已拒绝" },
      if passed { format!("，回执 {}…",
        receipt.chars().take(12).collect::<String>()) }
        else { String::new() }));
    Ok(value)
  })
}

// ---------- §23-2 压缩钉住不变量（CompactionLivelockGuard 形态） ----------
// 关键契约/规格钉住登记（token 预算内），上下文压缩不得驱逐；
// 记录驱逐-重取事件，循环达阈值报警（活锁征兆）。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CompactionPinPolicy {
  pub enabled: bool,
  pub max_pinned_tokens: i64,
  pub cycle_threshold: i64,
}
impl Default for CompactionPinPolicy {
  fn default() -> Self {
    CompactionPinPolicy { enabled: false,
      max_pinned_tokens: 4000, cycle_threshold: 3 }
  }
}

/// 粗估 token（纯逻辑）：中英混排按字符数/2 上取整，至少 1。
pub fn estimate_tokens(text: &str) -> i64 {
  ((text.chars().count() as i64) + 1) / 2
}

/// 钉住预算判定（纯逻辑）：现有+新增 ≤ 预算才可钉。
pub fn pin_within_budget(
  current_tokens: i64, add_tokens: i64, budget: i64,
) -> bool {
  current_tokens + add_tokens <= budget.max(0)
}

fn compaction_pin_policy(s: &Store) -> CompactionPinPolicy {
  setting_json(s, "compaction_pin_policy")
}

fn compaction_pin_value(s: &Store) -> Result<serde_json::Value, String> {
  let policy = compaction_pin_policy(s);
  let mut pins = vec![];
  let mut total_tokens = 0i64;
  {
    let mut stmt = s.conn.prepare(
      "SELECT id,goal_id,label,content,tokens,cycles,created_at_ms \
       FROM compaction_pins ORDER BY created_at_ms DESC LIMIT 50",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?,
          r.get::<_, String>(2)?, r.get::<_, String>(3)?,
          r.get::<_, i64>(4)?, r.get::<_, i64>(5)?,
          r.get::<_, i64>(6)?))
    }).map_err(|e| e.to_string())?;
    for row in rows {
      let (id, goal_id, label, content, tokens, cycles, created) =
        row.map_err(|e| e.to_string())?;
      total_tokens += tokens;
      pins.push(serde_json::json!({
        "id": id, "goalId": goal_id, "label": label,
        "preview": content.chars().take(120).collect::<String>(),
        "tokens": tokens, "cycles": cycles, "createdAtMs": created,
        "livelock": cycles >= policy.cycle_threshold.max(1),
      }));
    }
  }
  let livelocks = pins.iter()
    .filter(|p| p["livelock"].as_bool() == Some(true)).count();
  Ok(serde_json::json!({
    "policy": policy, "pins": pins, "totalTokens": total_tokens,
    "note": if livelocks > 0 {
      format!("⛔ {livelocks} 个钉住项驱逐-重取循环达阈值 {}（压缩活锁征兆，检查压缩策略）",
        policy.cycle_threshold)
    } else {
      format!("钉住 {} 项共约 {total_tokens}/{} token{}（压缩时不可驱逐）",
        pins.len(), policy.max_pinned_tokens,
        if policy.enabled { "" } else { "，未启用仅登记" })
    },
  }))
}

#[tauri::command]
pub fn agentos_compaction_pin_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, compaction_pin_value)
}

#[tauri::command]
pub fn agentos_compaction_pin_set(
  app: AppHandle, policy: CompactionPinPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "compaction_pin_policy", &policy)?;
    compaction_pin_value(s)
  })
}

#[tauri::command]
pub fn agentos_compaction_pin_upsert(
  app: AppHandle, action: String, pin_id: String,
  goal_id: String, label: String, content: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let policy = compaction_pin_policy(s);
    match action.as_str() {
      "add" => {
        if label.trim().is_empty() || content.trim().is_empty() {
          return Err("钉住标签与内容不能为空".into());
        }
        let tokens = estimate_tokens(&content);
        let current: i64 = s.conn.query_row(
          "SELECT COALESCE(SUM(tokens),0) FROM compaction_pins",
          [], |r| r.get(0)).unwrap_or(0);
        if !pin_within_budget(current, tokens,
          policy.max_pinned_tokens)
        {
          return Err(format!(
            "钉住预算超限：现有约 {current} + 新增约 {tokens} > 预算 {} token（先解除旧钉住或调大预算）",
            policy.max_pinned_tokens));
        }
        s.conn.execute(
          "INSERT INTO compaction_pins VALUES(?1,?2,?3,?4,?5,0,?6)",
          params![uuid::Uuid::new_v4().to_string(), goal_id,
                  label.trim(), content, tokens, now_ms()],
        ).map_err(|e| e.to_string())?;
        log_decision(s, "compaction_pin", "pinned",
          &format!("钉住「{}」约 {tokens} token", label.trim()));
      }
      "remove" => {
        s.conn.execute("DELETE FROM compaction_pins WHERE id=?1",
          params![pin_id]).map_err(|e| e.to_string())?;
      }
      "reacquire" => {
        // 驱逐后被重读一次：循环计数+1，达阈值报警留痕
        let cycles: i64 = s.conn.query_row(
          "SELECT cycles FROM compaction_pins WHERE id=?1",
          params![pin_id], |r| r.get::<_, i64>(0))
          .map_err(|_| "钉住项不存在".to_string())? + 1;
        s.conn.execute(
          "UPDATE compaction_pins SET cycles=?1 WHERE id=?2",
          params![cycles, pin_id]).map_err(|e| e.to_string())?;
        if cycles >= policy.cycle_threshold.max(1) {
          log_decision(s, "compaction_pin", "compaction_livelock",
            &format!("钉住项 {pin_id} 驱逐-重取循环 {cycles} 次达阈值，疑似压缩活锁"));
        }
      }
      _ => return Err("action 只能是 add/remove/reacquire".into()),
    }
    compaction_pin_value(s)
  })
}

// ---------- §23-3 升级先例记忆（escalation memory 形态） ----------
// 评审决定登记为先例（关键词→决定/理由），新审批标题匹配
// 先例时建议复用旧决定，减少重复人工等待；仅建议不自动批。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct EscalationMemoryPolicy {
  pub enabled: bool,
  pub min_overlap: i64,
}
impl Default for EscalationMemoryPolicy {
  fn default() -> Self {
    EscalationMemoryPolicy { enabled: false, min_overlap: 1 }
  }
}

/// 先例匹配分（纯逻辑）：标题与先例关键词的命中数
/// （ASCII 不分大小写，子串命中）。
pub fn precedent_overlap(title: &str, keywords: &[String]) -> i64 {
  let lower = title.to_lowercase();
  keywords.iter().filter(|k| !k.trim().is_empty())
    .filter(|k| lower.contains(&k.trim().to_lowercase()))
    .count() as i64
}

fn escalation_memory_policy(s: &Store) -> EscalationMemoryPolicy {
  setting_json(s, "escalation_memory_policy")
}

fn escalation_memory_value(
  s: &Store, match_title: &str,
) -> Result<serde_json::Value, String> {
  let policy = escalation_memory_policy(s);
  let mut items = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT id,keywords,decision,reason,applied,created_at_ms \
       FROM escalation_precedents ORDER BY created_at_ms DESC LIMIT 50",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?,
          r.get::<_, String>(2)?, r.get::<_, String>(3)?,
          r.get::<_, i64>(4)?, r.get::<_, i64>(5)?))
    }).map_err(|e| e.to_string())?;
    for row in rows {
      let (id, keywords, decision, reason, applied, created) =
        row.map_err(|e| e.to_string())?;
      let keyword_list: Vec<String> = keywords.split(|c| c == ',' || c == '，')
        .map(|k| k.trim().to_string()).collect();
      let overlap = if match_title.is_empty() { 0 }
        else { precedent_overlap(match_title, &keyword_list) };
      items.push(serde_json::json!({
        "id": id, "keywords": keywords, "decision": decision,
        "reason": reason, "applied": applied,
        "createdAtMs": created, "overlap": overlap,
        "matched": !match_title.is_empty()
          && overlap >= policy.min_overlap.max(1),
      }));
    }
  }
  items.sort_by(|a, b| {
    b["overlap"].as_i64().unwrap_or(0)
      .cmp(&a["overlap"].as_i64().unwrap_or(0))
  });
  let matched = items.iter()
    .filter(|i| i["matched"].as_bool() == Some(true)).count();
  Ok(serde_json::json!({
    "policy": policy, "items": items, "matched": matched,
    "note": if !match_title.is_empty() {
      if matched > 0 {
        format!("标题「{match_title}」命中 {matched} 条评审先例，可参考旧决定（仅建议，仍需人工确认）")
      } else {
        format!("标题「{match_title}」无先例命中，按正常审批处理")
      }
    } else {
      format!("升级先例记忆{}：已登记 {} 条评审先例",
        if policy.enabled { "已启用" } else { "未启用" },
        items.len())
    },
  }))
}

#[tauri::command]
pub fn agentos_escalation_memory_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| escalation_memory_value(s, ""))
}

#[tauri::command]
pub fn agentos_escalation_memory_set(
  app: AppHandle, policy: EscalationMemoryPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "escalation_memory_policy", &policy)?;
    escalation_memory_value(s, "")
  })
}

#[tauri::command]
pub fn agentos_escalation_memory_upsert(
  app: AppHandle, action: String, precedent_id: String,
  keywords: String, decision: String, reason: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    match action.as_str() {
      "add" => {
        if keywords.trim().is_empty()
          || !matches!(decision.as_str(), "approve" | "reject")
        {
          return Err("先例关键词不能为空，decision 只能是 approve/reject"
            .into());
        }
        s.conn.execute(
          "INSERT INTO escalation_precedents VALUES(?1,?2,?3,?4,0,?5)",
          params![uuid::Uuid::new_v4().to_string(), keywords.trim(),
                  decision, reason.trim(), now_ms()],
        ).map_err(|e| e.to_string())?;
        log_decision(s, "escalation_memory", "precedent_recorded",
          &format!("登记先例「{}」→ {decision}", keywords.trim()));
        escalation_memory_value(s, "")
      }
      "delete" => {
        s.conn.execute(
          "DELETE FROM escalation_precedents WHERE id=?1",
          params![precedent_id]).map_err(|e| e.to_string())?;
        escalation_memory_value(s, "")
      }
      "match" => {
        // keywords 字段复用作待匹配审批标题；命中先例 applied+1
        let value = escalation_memory_value(s, keywords.trim())?;
        if let Some(items) = value["items"].as_array() {
          for item in items.iter()
            .filter(|i| i["matched"].as_bool() == Some(true))
          {
            let _ = s.conn.execute(
              "UPDATE escalation_precedents \
               SET applied=applied+1 WHERE id=?1",
              params![item["id"].as_str().unwrap_or("")]);
          }
        }
        escalation_memory_value(s, keywords.trim())
      }
      _ => Err("action 只能是 add/delete/match".into()),
    }
  })
}


#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn loop_and_drift_detection() {
    let calls: Vec<(String, String)> = vec![
      ("file_read".into(), "a.txt".into()),
      ("file_read".into(), "a.txt".into()),
      ("file_read".into(), "a.txt".into()),
      ("http_get".into(), "u".into()),
    ];
    let hits = loop_findings(&calls, 3);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].2, 3);
    assert!(loop_findings(&calls, 4).is_empty());
    assert_eq!(drift_score(&["a".into()], &["a".into()]), 0.0);
    assert_eq!(drift_score(&["a".into()], &["b".into()]), 1.0);
    assert_eq!(drift_score(&[], &["b".into()]), 0.0);
    let half = drift_score(
      &["a".into(), "b".into()], &["a".into(), "c".into()]);
    assert!((half - 0.667).abs() < 0.01);
  }

  #[test]
  fn trajectory_enforce_blocks_loop() {
    let s = Store::open_memory().unwrap();
    setting_json_set(&s, "trajectory_watch_policy",
      &TrajectoryWatchPolicy { enabled: true, repeat_threshold: 3,
        window_minutes: 60, block_on_loop: true,
        drift_threshold: 0.5 }).unwrap();
    for i in 0..2 {
      s.conn.execute(
        "INSERT INTO tool_audit VALUES(?1,'file_read','a.txt',1,?2)",
        params![format!("a{i}"), now_ms()]).unwrap();
    }
    // 已 2 次 + 本次 = 3 达阈值 → 拦截
    assert!(trajectory_watch_enforce(&s, "file_read", "a.txt").is_err());
    // 不同参数不拦
    assert!(trajectory_watch_enforce(&s, "file_read", "b.txt").is_ok());
  }

  #[test]
  fn skill_access_grants_and_versions() {
    let grants = vec![
      ("*".to_string(), "writer".to_string(), 2),
      ("g1".to_string(), "coder".to_string(), 0),
    ];
    assert!(skill_access_allowed(false, true, &[], "", "x", 1));
    assert!(skill_access_allowed(true, true, &grants, "g2", "writer", 2));
    // 超版本上限拒绝
    assert!(!skill_access_allowed(true, true, &grants, "g2", "writer", 3));
    // 目标专属授权不外溢
    assert!(skill_access_allowed(true, true, &grants, "g1", "coder", 9));
    assert!(!skill_access_allowed(true, true, &grants, "g2", "coder", 1));
    // 非默认拒绝时无授权放行
    assert!(skill_access_allowed(true, false, &grants, "g2", "coder", 1));
  }

  #[test]
  fn fork_plan_remaps_and_demotes_running() {
    let nodes = vec![
      serde_json::json!({ "id": "n1", "status": "done",
        "dependsOn": [] }),
      serde_json::json!({ "id": "n2", "status": "running",
        "dependsOn": ["n1", "ghost"] }),
    ];
    let plan = fork_node_plan(&nodes);
    assert_eq!(plan.len(), 2);
    assert_eq!(plan[1].2, vec!["n1".to_string()]);
    assert_eq!(plan[1].3, "pending");
    assert_eq!(plan[0].3, "done");
  }

  #[test]
  fn maturity_score_and_level() {
    assert_eq!(maturity_score(&[(1.0, 1.0), (1.0, 0.0)]), 50);
    assert_eq!(maturity_score(&[]), 0);
    assert_eq!(maturity_level(10), 1);
    assert_eq!(maturity_level(50), 3);
    assert_eq!(maturity_level(95), 5);
    let s = Store::open_memory().unwrap();
    let value = maturity_value(&s).unwrap();
    assert_eq!(value["dimensions"].as_array().unwrap().len(), 8);
    // 全未启用无证据 → 低分有缺口
    assert!(value["score"].as_i64().unwrap() < 20);
    assert!(!value["gaps"].as_array().unwrap().is_empty());
  }

  #[test]
  fn risk_mapping_status() {
    assert_eq!(risk_status(Some(true)), "mitigated");
    assert_eq!(risk_status(Some(false)), "unmitigated");
    assert_eq!(risk_status(None), "unmapped");
    assert_eq!(policy_enabled_state(None), None);
    assert_eq!(policy_enabled_state(Some(r#"{"enabled":true}"#)),
      Some(true));
    assert_eq!(policy_enabled_state(Some(r#"{"other":1}"#)),
      Some(false));
    assert!(severity_rank("critical") > severity_rank("low"));
    // 政策关闭→未缓解，启用后自动已缓解
    let s = Store::open_memory().unwrap();
    s.conn.execute(
      "INSERT INTO risk_entries VALUES('r1','注入','high',\
       'tool_guard_policy','护栏',0)", []).unwrap();
    let value = risk_register_value(&s).unwrap();
    assert_eq!(value["unmitigated"], 1);
    crate::agentos::extra::setting_set(&s, "tool_guard_policy",
      r#"{"enabled":true}"#).unwrap();
    let value = risk_register_value(&s).unwrap();
    assert_eq!(value["unmitigated"], 0);
  }

  #[test]
  fn time_machine_pick_and_status() {
    let checkpoints = vec![
      ("c1".to_string(), 5), ("c2".to_string(), 12),
      ("c3".to_string(), 30)];
    assert_eq!(pick_base_checkpoint(&checkpoints, 20), Some(1));
    assert_eq!(pick_base_checkpoint(&checkpoints, 3), None);
    assert_eq!(pick_base_checkpoint(&checkpoints, 30), Some(2));
    let kinds: Vec<String> = ["goal.created", "node.started",
      "node.done", "goal.done"].iter().map(|s| s.to_string()).collect();
    assert_eq!(goal_status_at(&kinds), "done");
    assert_eq!(goal_status_at(&kinds[..2]), "running");
    let counts = event_kind_counts(&kinds);
    assert_eq!(counts.len(), 4);
  }

  #[test]
  fn declaration_gate_hold_and_release() {
    let markers = vec!["声明".to_string(), "Disclaimer".to_string()];
    assert!(declaration_present("【声明】AI 生成", &markers, 0));
    assert!(declaration_present("see DISCLAIMER below", &markers, 0));
    assert!(!declaration_present("正文无标记", &markers, 0));
    // 短产出豁免
    assert!(declaration_present("短", &markers, 10));
    let s = Store::open_memory().unwrap();
    s.conn.execute(
      "INSERT INTO goals VALUES('g','目标','in','peer','running',0,0,0)",
      []).unwrap();
    s.conn.execute(
      "INSERT INTO task_nodes VALUES('n','g','节点','task','p','','',\
       '[]','running',0,2,'',0)", []).unwrap();
    // 未启用不扣留
    assert!(!declaration_gate_hold(&s, "g", "n", "正文", 1.0).unwrap());
    setting_json_set(&s, "declaration_gate_policy",
      &DeclarationGatePolicy::default()).unwrap();
    // 默认未启用仍不扣留；启用后缺声明扣留
    let mut policy = DeclarationGatePolicy::default();
    policy.enabled = true;
    setting_json_set(&s, "declaration_gate_policy", &policy).unwrap();
    assert!(declaration_gate_hold(&s, "g", "n", "正文无标记", 1.0)
      .unwrap());
    let status: String = s.conn.query_row(
      "SELECT status FROM task_nodes WHERE id='n'", [],
      |r| r.get(0)).unwrap();
    assert_eq!(status, "awaiting_approval");
    // 含声明放行
    assert!(!declaration_gate_hold(&s, "g", "n",
      "【声明】本产出由 AI 生成", 1.0).unwrap());
  }
  #[test]
  fn evidence_memory_promotion_rules() {
    assert!(provenance_trusted("tool_output"));
    assert!(!provenance_trusted("model_speculation"));
    let src = vec!["tool_output".to_string()];
    let ev = vec!["abc".to_string()];
    assert!(promotion_verdict("episodic_local", &src, &ev).0);
    // 共享需双证据
    assert!(!promotion_verdict("shared_swarm", &src, &ev).0);
    let ev2 = vec!["abc".to_string(), "def".to_string()];
    assert!(promotion_verdict("shared_swarm", &src, &ev2).0);
    // 政策记忆强来源
    assert!(!promotion_verdict("policy_memory", &src, &ev2).0);
    let strong = vec!["sealed_user".to_string()];
    assert!(promotion_verdict("policy_memory", &strong, &ev2).0);
    // 不可信来源无条件拒绝
    let bad = vec!["unverified_swarm_chat".to_string()];
    assert!(!promotion_verdict("episodic_local", &bad, &ev2).0);
  }

  #[test]
  fn compaction_pin_budget_and_tokens() {
    assert_eq!(estimate_tokens(""), 0);
    assert_eq!(estimate_tokens("abcd"), 2);
    assert!(pin_within_budget(100, 50, 150));
    assert!(!pin_within_budget(100, 51, 150));
  }

  #[test]
  fn escalation_precedent_overlap() {
    let keywords = vec!["退款".to_string(), "Refund".to_string(),
                        "删除".to_string()];
    assert_eq!(precedent_overlap("大额退款审批", &keywords), 1);
    assert_eq!(precedent_overlap("refund 删除确认", &keywords), 2);
    assert_eq!(precedent_overlap("普通任务", &keywords), 0);
  }

}
