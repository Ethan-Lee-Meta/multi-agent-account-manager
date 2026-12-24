//! 第二十九轮（2026-12-24，§31 候选 5-10 六项）：引导式
//! 确定性标记、并行动作延迟分析、看板泳道视图、记忆版本
//! 回滚、合规证据收集包、共享记忆访问审计。只借功能形态
//! （确定性/LLM 分工标记、并行等最慢、泳道按真实状态、
//! 记忆版本回滚、证据引用完整性、共享记忆读写审计），
//! 不复制外部代码；新命令同步 lib.rs/build.rs/
//! capabilities 三处。登记/扫描台账；记忆回滚只恢复
//! memories 表内容并留快照。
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

fn count(s: &Store, sql: &str) -> i64 {
  s.conn.query_row(sql, [], |r| r.get(0)).unwrap_or(0)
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

// ---------- §31-5 引导式确定性标记 ----------
// 节点标 deterministic/llm；确定性却走账号派发=误标显形。

pub fn normalize_mode(raw: &str) -> &'static str {
  if raw.trim() == "deterministic" { "deterministic" } else { "llm" }
}

/// 误标判定（纯逻辑）。
pub fn mode_mislabeled(mode: &str, executor: &str) -> bool {
  normalize_mode(mode) == "deterministic"
    && matches!(executor.trim(), "account" | "llm" | "dispatch")
}

fn determinism_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy: EnabledPolicy =
    setting_json(s, "guided_determinism_policy");
  let mut items = vec![];
  let (mut det, mut mis) = (0, 0);
  let mut stmt = s.conn.prepare(
    "SELECT node_ref,mode,executor FROM determinism_marks \
     ORDER BY updated_at_ms DESC LIMIT 60",
  ).map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| {
    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?,
        r.get::<_, String>(2)?))
  }).map_err(|e| e.to_string())?;
  for row in rows {
    let (node_ref, mode, executor) = row.map_err(|e| e.to_string())?;
    if normalize_mode(&mode) == "deterministic" { det += 1; }
    let mislabeled = mode_mislabeled(&mode, &executor);
    if mislabeled { mis += 1; }
    items.push(serde_json::json!({
      "nodeRef": node_ref, "mode": mode, "executor": executor,
      "mislabeled": mislabeled,
    }));
  }
  let total = items.len();
  let ratio = if total > 0 {
    det as f64 / total as f64 * 100.0
  } else { 0.0 };
  Ok(serde_json::json!({
    "policy": policy, "items": items, "deterministic": det,
    "mislabeled": mis, "ratioPercent": ratio, "last": last,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "引导式确定性已启用：{total} 个节点标记，确定性 {det}（{ratio:.0}%），误标 {mis}"),
      None => "引导式确定性标记未启用".to_string(),
    },
  }))
}

fn determinism_manage(
  s: &Store, action: &str, node_ref: &str, mode: &str,
  executor: &str,
) -> Result<serde_json::Value, String> {
  match action {
    "mark" => {
      if node_ref.trim().is_empty() {
        return Err("节点引用不能为空".into());
      }
      let mode = normalize_mode(mode);
      s.conn.execute(
        "INSERT INTO determinism_marks VALUES(?1,?2,?3,?4) \
         ON CONFLICT(node_ref) DO UPDATE SET mode=?2, \
         executor=?3, updated_at_ms=?4",
        params![node_ref, mode, executor, now_ms()],
      ).map_err(|e| e.to_string())?;
      let mis = mode_mislabeled(mode, executor);
      if mis {
        log_decision(s, "guided_determinism", "mislabeled",
          &format!("节点 {node_ref} 标确定性却走 {executor}"));
      }
      Ok(serde_json::json!({
        "mislabeled": mis,
        "note": format!("节点 {node_ref} 已标记 {mode}（执行器 {executor}）{}",
          if mis { " ⚠️ 误标：确定性节点不应走账号/LLM 派发" }
          else { "" }),
      }))
    }
    "scan" => {
      let v = determinism_value(s, None)?;
      Ok(serde_json::json!({
        "mislabeled": v["mislabeled"],
        "note": format!("确定性扫描：占比 {:.0}%，误标 {} 个",
          v["ratioPercent"].as_f64().unwrap_or(0.0), v["mislabeled"]),
      }))
    }
    _ => Err("action 须为 mark 或 scan".into()),
  }
}

policy_cmds!(agentos_guided_determinism_get,
  agentos_guided_determinism_set, "guided_determinism_policy",
  determinism_value);

#[tauri::command]
pub fn agentos_guided_determinism_manage(
  app: AppHandle, action: String, node_ref: String,
  mode: String, executor: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = determinism_manage(s, &action, &node_ref, &mode, &executor)?;
    determinism_value(s, Some(last))
  })
}

// ---------- §31-6 并行动作延迟分析 ----------
// 串行求和 vs 并行等最慢，节省估算。

/// 并行节省（纯逻辑）：返回 (serial, parallel, saved, saved%)。
pub fn parallel_saving(durations: &[i64]) -> (i64, i64, i64, f64) {
  let serial: i64 = durations.iter().sum();
  let parallel = durations.iter().max().copied().unwrap_or(0);
  let saved = (serial - parallel).max(0);
  let pct = if serial > 0 {
    saved as f64 / serial as f64 * 100.0
  } else { 0.0 };
  (serial, parallel, saved, pct)
}

fn parallel_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy: EnabledPolicy =
    setting_json(s, "parallel_latency_policy");
  let mut items = vec![];
  let mut stmt = s.conn.prepare(
    "SELECT name,actions,serial_ms,parallel_ms,saved_ms \
     FROM parallel_analyses ORDER BY created_at_ms DESC LIMIT 30",
  ).map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| {
    Ok(serde_json::json!({
      "name": r.get::<_, String>(0)?,
      "actions": r.get::<_, i64>(1)?,
      "serialMs": r.get::<_, i64>(2)?,
      "parallelMs": r.get::<_, i64>(3)?,
      "savedMs": r.get::<_, i64>(4)?,
    }))
  }).map_err(|e| e.to_string())?;
  for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  Ok(serde_json::json!({
    "policy": policy, "items": items, "last": last,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "并行延迟分析已启用：最近 {} 次分析", items.len()),
      None => "并行动作延迟分析未启用".to_string(),
    },
  }))
}

fn parallel_manage(
  s: &Store, action: &str, name: &str, durations_raw: &str,
  goal_id: &str,
) -> Result<serde_json::Value, String> {
  match action {
    "analyze" => {
      let durations: Vec<i64> = split_list(durations_raw).iter()
        .filter_map(|x| x.parse::<i64>().ok())
        .filter(|x| *x > 0).collect();
      if durations.is_empty() {
        return Err("请填各动作耗时 ms（逗号分隔）".into());
      }
      let (serial, parallel, saved, pct) = parallel_saving(&durations);
      let name = if name.trim().is_empty() { "未命名分析" } else { name };
      s.conn.execute(
        "INSERT INTO parallel_analyses VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![uuid::Uuid::new_v4().to_string(), name,
                durations.len() as i64, serial, parallel, saved,
                now_ms()],
      ).map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "serialMs": serial, "parallelMs": parallel,
        "savedMs": saved, "savedPercent": pct,
        "note": format!(
          "{name}：{} 个动作串行 {serial}ms，并行等最慢 {parallel}ms，节省 {saved}ms（{pct:.0}%）",
          durations.len()),
      }))
    }
    "analyze_goal" => {
      // 用目标 node_traces 耗时做并行潜力分析
      let mut durations = vec![];
      let mut stmt = s.conn.prepare(
        "SELECT duration_ms FROM node_traces \
         WHERE scope='goal' AND owner_id=?1 AND duration_ms>0",
      ).map_err(|e| e.to_string())?;
      let rows = stmt.query_map(params![goal_id], |r| {
        r.get::<_, i64>(0)
      }).map_err(|e| e.to_string())?;
      for row in rows { durations.push(row.map_err(|e| e.to_string())?); }
      if durations.is_empty() {
        return Err("该目标暂无运行记录".into());
      }
      let raw = durations.iter().map(|d| d.to_string())
        .collect::<Vec<_>>().join(",");
      parallel_manage(s, "analyze",
        &format!("目标 {goal_id}"), &raw, "")
    }
    _ => Err("action 须为 analyze 或 analyze_goal".into()),
  }
}

policy_cmds!(agentos_parallel_latency_get,
  agentos_parallel_latency_set, "parallel_latency_policy",
  parallel_value);

#[tauri::command]
pub fn agentos_parallel_latency_manage(
  app: AppHandle, action: String, name: String,
  durations: String, goal_id: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = parallel_manage(s, &action, &name, &durations, &goal_id)?;
    parallel_value(s, Some(last))
  })
}

// ---------- §31-7 看板泳道视图 ----------
// 目标按真实状态分泳道：待办/运行/待审批/完成/失败。

pub const LANES: [&str; 5] =
  ["todo", "running", "waiting", "done", "failed"];

pub fn lane_for_status(status: &str) -> &'static str {
  match status {
    "running" | "in_progress" => "running",
    "paused" | "waiting" | "escalated" | "approval" => "waiting",
    "done" | "completed" => "done",
    "failed" | "error" => "failed",
    _ => "todo",
  }
}

fn kanban_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy: EnabledPolicy = setting_json(s, "kanban_lanes_policy");
  let mut lanes: Vec<serde_json::Value> = LANES.iter().map(|l|
    serde_json::json!({ "lane": l, "count": 0, "cards": [] })
  ).collect();
  let mut stmt = s.conn.prepare(
    "SELECT id,title,status FROM goals \
     ORDER BY created_at_ms DESC LIMIT 100",
  ).map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| {
    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?,
        r.get::<_, String>(2)?))
  }).map_err(|e| e.to_string())?;
  for row in rows {
    let (id, title, status) = row.map_err(|e| e.to_string())?;
    let lane = lane_for_status(&status);
    if let Some(l) = lanes.iter_mut()
      .find(|l| l["lane"] == lane)
    {
      l["count"] = serde_json::json!(l["count"].as_i64().unwrap_or(0) + 1);
      if l["cards"].as_array().map(|a| a.len()).unwrap_or(0) < 10 {
        l["cards"].as_array_mut().unwrap().push(
          serde_json::json!({ "id": id, "title": title,
                              "status": status }));
      }
    }
  }
  let summary: Vec<String> = lanes.iter().map(|l|
    format!("{} {}", l["lane"].as_str().unwrap_or(""), l["count"])
  ).collect();
  Ok(serde_json::json!({
    "policy": policy, "lanes": lanes, "last": last,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "看板泳道：{}", summary.join(" · ")),
      None => "看板泳道视图未启用".to_string(),
    },
  }))
}

fn kanban_manage(
  s: &Store, action: &str,
) -> Result<serde_json::Value, String> {
  match action {
    "refresh" | "scan" => {
      let v = kanban_value(s, None)?;
      Ok(serde_json::json!({
        "note": v["note"].as_str().unwrap_or("").to_string(),
      }))
    }
    _ => Err("action 须为 refresh".into()),
  }
}

policy_cmds!(agentos_kanban_lanes_get, agentos_kanban_lanes_set,
  "kanban_lanes_policy", kanban_value);

#[tauri::command]
pub fn agentos_kanban_lanes_manage(
  app: AppHandle, action: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = kanban_manage(s, &action)?;
    kanban_value(s, Some(last))
  })
}

// ---------- §31-8 记忆版本回滚 ----------
// 记忆条目快照版本， 回滚恢复 memories 内容（回滚前自动
// 快照当前版本，可再回滚回来）。

fn memory_version_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy: EnabledPolicy =
    setting_json(s, "memory_version_policy");
  let mut items = vec![];
  let mut stmt = s.conn.prepare(
    "SELECT id,memory_id,title,version FROM memory_versions \
     ORDER BY created_at_ms DESC LIMIT 40",
  ).map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| {
    Ok(serde_json::json!({
      "id": r.get::<_, String>(0)?,
      "memoryId": r.get::<_, String>(1)?,
      "title": r.get::<_, String>(2)?,
      "version": r.get::<_, i64>(3)?,
    }))
  }).map_err(|e| e.to_string())?;
  for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  Ok(serde_json::json!({
    "policy": policy, "items": items, "last": last,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "记忆版本回滚已启用：{} 个快照版本", items.len()),
      None => "记忆版本回滚未启用".to_string(),
    },
  }))
}

fn snapshot_memory(s: &Store, memory_id: &str) -> Result<i64, String> {
  let (title, content): (String, String) = s.conn.query_row(
    "SELECT title,content FROM memories WHERE id=?1",
    params![memory_id], |r| Ok((r.get(0)?, r.get(1)?)),
  ).map_err(|_| format!("记忆 {memory_id} 不存在"))?;
  let version: i64 = s.conn.query_row(
    "SELECT COALESCE(MAX(version),0)+1 FROM memory_versions \
     WHERE memory_id=?1", params![memory_id], |r| r.get(0),
  ).map_err(|e| e.to_string())?;
  s.conn.execute(
    "INSERT INTO memory_versions VALUES(?1,?2,?3,?4,?5,?6)",
    params![uuid::Uuid::new_v4().to_string(), memory_id, title,
            content, version, now_ms()],
  ).map_err(|e| e.to_string())?;
  Ok(version)
}

fn memory_version_manage(
  s: &Store, action: &str, memory_id: &str, version: i64,
) -> Result<serde_json::Value, String> {
  match action {
    "snapshot" => {
      let v = snapshot_memory(s, memory_id)?;
      log_decision(s, "memory_version", "snapshot",
        &format!("记忆 {memory_id} 快照 v{v}"));
      Ok(serde_json::json!({
        "version": v,
        "note": format!("记忆 {memory_id} 已快照为版本 v{v}"),
      }))
    }
    "rollback" => {
      let (title, content): (String, String) = s.conn.query_row(
        "SELECT title,content FROM memory_versions \
         WHERE memory_id=?1 AND version=?2",
        params![memory_id, version], |r| Ok((r.get(0)?, r.get(1)?)),
      ).map_err(|_| format!("记忆 {memory_id} 版本 v{version} 不存在"))?;
      // 回滚前快照当前内容（可逆）
      let backup = snapshot_memory(s, memory_id).unwrap_or(0);
      let n = s.conn.execute(
        "UPDATE memories SET title=?1, content=?2 WHERE id=?3",
        params![title, content, memory_id],
      ).map_err(|e| e.to_string())?;
      if n == 0 { return Err(format!("记忆 {memory_id} 不存在")); }
      log_decision(s, "memory_version", "rollback",
        &format!("记忆 {memory_id} 回滚到 v{version}（当前已快照 v{backup}）"));
      Ok(serde_json::json!({
        "version": version, "backupVersion": backup,
        "note": format!(
          "记忆 {memory_id} 已回滚到 v{version}（回滚前内容快照为 v{backup}，可再恢复）"),
      }))
    }
    _ => Err("action 须为 snapshot 或 rollback".into()),
  }
}

policy_cmds!(agentos_memory_version_get,
  agentos_memory_version_set, "memory_version_policy",
  memory_version_value);

#[tauri::command]
pub fn agentos_memory_version_manage(
  app: AppHandle, action: String, memory_id: String,
  version: i64,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = memory_version_manage(s, &action, &memory_id, version)?;
    memory_version_value(s, Some(last))
  })
}

// ---------- §31-9 合规证据收集包 ----------
// 按框架条目登记证据引用，完整性校验（缺证据条目显形）。

/// 证据完整性（纯逻辑）：返回 (percent, missing)。
pub fn evidence_completeness(
  required: &[String], provided: &[String],
) -> (f64, Vec<String>) {
  let missing: Vec<String> = required.iter()
    .filter(|r| !provided.contains(r)).cloned().collect();
  let pct = if required.is_empty() {
    100.0
  } else {
    (required.len() - missing.len()) as f64
      / required.len() as f64 * 100.0
  };
  (pct, missing)
}

fn evidence_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy: EnabledPolicy =
    setting_json(s, "compliance_evidence_policy");
  let mut items = vec![];
  let mut stmt = s.conn.prepare(
    "SELECT framework,required_items,provided_items \
     FROM compliance_evidence ORDER BY updated_at_ms DESC LIMIT 30",
  ).map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| {
    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?,
        r.get::<_, String>(2)?))
  }).map_err(|e| e.to_string())?;
  for row in rows {
    let (framework, required, provided) =
      row.map_err(|e| e.to_string())?;
    let (pct, missing) = evidence_completeness(
      &split_list(&required), &split_list(&provided));
    items.push(serde_json::json!({
      "framework": framework, "percent": pct, "missing": missing,
    }));
  }
  Ok(serde_json::json!({
    "policy": policy, "items": items, "last": last,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "合规证据包已启用：{} 个框架登记", items.len()),
      None => "合规证据收集包未启用".to_string(),
    },
  }))
}

fn evidence_manage(
  s: &Store, action: &str, framework: &str, required: &str,
  provided: &str,
) -> Result<serde_json::Value, String> {
  match action {
    "register" => {
      if framework.trim().is_empty() {
        return Err("框架名不能为空".into());
      }
      s.conn.execute(
        "INSERT INTO compliance_evidence VALUES(?1,?2,?3,?4) \
         ON CONFLICT(framework) DO UPDATE SET required_items=?2, \
         provided_items=?3, updated_at_ms=?4",
        params![framework, required, provided, now_ms()],
      ).map_err(|e| e.to_string())?;
      let (pct, missing) = evidence_completeness(
        &split_list(required), &split_list(provided));
      if !missing.is_empty() {
        log_decision(s, "compliance_evidence", "missing",
          &format!("{framework} 缺证据：{}", missing.join("、")));
      }
      Ok(serde_json::json!({
        "percent": pct, "missing": missing,
        "note": format!("框架 {framework} 证据完整度 {pct:.0}%{}",
          if missing.is_empty() { "，齐全".to_string() }
          else { format!("，缺：{}", missing.join("、")) }),
      }))
    }
    "export" => {
      let v = evidence_value(s, None)?;
      let pkg = serde_json::json!({
        "kind": "agentos-compliance-evidence",
        "frameworks": v["items"],
      });
      Ok(serde_json::json!({
        "packageJson": pkg.to_string(),
        "note": format!("证据包已导出（{} 个框架）：{}",
          v["items"].as_array().map(|a| a.len()).unwrap_or(0),
          pkg.to_string().chars().take(400).collect::<String>()),
      }))
    }
    _ => Err("action 须为 register 或 export".into()),
  }
}

policy_cmds!(agentos_compliance_evidence_get,
  agentos_compliance_evidence_set, "compliance_evidence_policy",
  evidence_value);

#[tauri::command]
pub fn agentos_compliance_evidence_manage(
  app: AppHandle, action: String, framework: String,
  required_items: String, provided_items: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = evidence_manage(
      s, &action, &framework, &required_items, &provided_items)?;
    evidence_value(s, Some(last))
  })
}

// ---------- §31-10 共享记忆访问审计 ----------
// 跨 agent 共享记忆读写登记审计，写操作与跨属主读显形。

/// 访问风险标记（纯逻辑）。
pub fn shared_access_flag(
  agent: &str, owner: &str, op: &str,
) -> &'static str {
  let cross = !owner.is_empty() && agent != owner;
  match (cross, op.trim()) {
    (true, "write") => "cross_write",
    (true, _) => "cross_read",
    (false, "write") => "own_write",
    _ => "own_read",
  }
}

fn shared_memory_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy: EnabledPolicy =
    setting_json(s, "shared_memory_audit_policy");
  let mut items = vec![];
  let mut stmt = s.conn.prepare(
    "SELECT agent,memory_ref,owner,op,flag \
     FROM shared_memory_access ORDER BY created_at_ms DESC LIMIT 30",
  ).map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| {
    Ok(serde_json::json!({
      "agent": r.get::<_, String>(0)?,
      "memoryRef": r.get::<_, String>(1)?,
      "owner": r.get::<_, String>(2)?,
      "op": r.get::<_, String>(3)?,
      "flag": r.get::<_, String>(4)?,
    }))
  }).map_err(|e| e.to_string())?;
  for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  let cross_writes = count(s,
    "SELECT COUNT(*) FROM shared_memory_access \
     WHERE flag='cross_write'");
  Ok(serde_json::json!({
    "policy": policy, "items": items,
    "crossWrites": cross_writes, "last": last,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "共享记忆访问审计已启用：最近 {} 条，跨属主写 {} 次",
        items.len(), cross_writes),
      None => "共享记忆访问审计未启用".to_string(),
    },
  }))
}

fn shared_memory_manage(
  s: &Store, action: &str, agent: &str, memory_ref: &str,
  owner: &str, op: &str,
) -> Result<serde_json::Value, String> {
  match action {
    "record" => {
      if agent.trim().is_empty() || memory_ref.trim().is_empty() {
        return Err("agent 与记忆引用不能为空".into());
      }
      let op = if op.trim() == "write" { "write" } else { "read" };
      let flag = shared_access_flag(agent, owner, op);
      s.conn.execute(
        "INSERT INTO shared_memory_access VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![uuid::Uuid::new_v4().to_string(), agent, memory_ref,
                owner, op, flag, now_ms()],
      ).map_err(|e| e.to_string())?;
      log_decision(s, "shared_memory", flag,
        &format!("{agent} {op} 记忆 {memory_ref}（属主 {owner}）"));
      Ok(serde_json::json!({
        "flag": flag,
        "note": format!("已审计 {agent} 对记忆 {memory_ref} 的 {op}{}",
          if flag == "cross_write" {
            " ⚠️ 跨属主写，请确认授权"
          } else { "" }),
      }))
    }
    "scan" => {
      let v = shared_memory_value(s, None)?;
      Ok(serde_json::json!({
        "crossWrites": v["crossWrites"],
        "note": format!("共享记忆审计扫描：跨属主写 {} 次",
          v["crossWrites"]),
      }))
    }
    _ => Err("action 须为 record 或 scan".into()),
  }
}

policy_cmds!(agentos_shared_memory_audit_get,
  agentos_shared_memory_audit_set, "shared_memory_audit_policy",
  shared_memory_value);

#[tauri::command]
pub fn agentos_shared_memory_audit_manage(
  app: AppHandle, action: String, agent: String,
  memory_ref: String, owner: String, op: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = shared_memory_manage(
      s, &action, &agent, &memory_ref, &owner, &op)?;
    shared_memory_value(s, Some(last))
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn determinism_mislabel() {
    assert!(mode_mislabeled("deterministic", "account"));
    assert!(!mode_mislabeled("deterministic", "local_tool"));
    assert!(!mode_mislabeled("llm", "account"));
    let s = Store::open_memory().unwrap();
    determinism_manage(&s, "mark", "n1", "deterministic", "account")
      .unwrap();
    determinism_manage(&s, "mark", "n2", "llm", "account").unwrap();
    let scan = determinism_manage(&s, "scan", "", "", "").unwrap();
    assert_eq!(scan["mislabeled"], 1);
  }

  #[test]
  fn parallel_latency_saving() {
    let (serial, parallel, saved, pct) =
      parallel_saving(&[1000, 2000, 3000]);
    assert_eq!((serial, parallel, saved), (6000, 3000, 3000));
    assert_eq!(pct, 50.0);
    assert_eq!(parallel_saving(&[]), (0, 0, 0, 0.0));
    let s = Store::open_memory().unwrap();
    let r = parallel_manage(&s, "analyze", "批处理", "1000,2000", "")
      .unwrap();
    assert_eq!(r["savedMs"], 1000);
  }

  #[test]
  fn kanban_lanes_by_status() {
    assert_eq!(lane_for_status("running"), "running");
    assert_eq!(lane_for_status("paused"), "waiting");
    assert_eq!(lane_for_status("done"), "done");
    assert_eq!(lane_for_status("whatever"), "todo");
    let s = Store::open_memory().unwrap();
    for (id, status) in [("g1", "done"), ("g2", "running"),
                         ("g3", "failed"), ("g4", "pending")] {
      s.conn.execute(
        "INSERT INTO goals VALUES(?1,'t','','peer',?2,10,0,?3)",
        params![id, status, now_ms()]).unwrap();
    }
    let v = kanban_value(&s, None).unwrap();
    let lanes = v["lanes"].as_array().unwrap();
    assert_eq!(lanes.iter().find(|l| l["lane"] == "done").unwrap()
      ["count"], 1);
    assert_eq!(lanes.iter().find(|l| l["lane"] == "todo").unwrap()
      ["count"], 1);
  }

  #[test]
  fn memory_version_rollback() {
    let s = Store::open_memory().unwrap();
    s.conn.execute(
      "INSERT INTO memories VALUES('m1','global','偏好','旧内容','',?1)",
      params![now_ms()]).unwrap();
    let v = memory_version_manage(&s, "snapshot", "m1", 0).unwrap();
    assert_eq!(v["version"], 1);
    s.conn.execute(
      "UPDATE memories SET content='新内容' WHERE id='m1'", [])
      .unwrap();
    let r = memory_version_manage(&s, "rollback", "m1", 1).unwrap();
    assert_eq!(r["backupVersion"], 2);
    let content: String = s.conn.query_row(
      "SELECT content FROM memories WHERE id='m1'", [],
      |r| r.get(0)).unwrap();
    assert_eq!(content, "旧内容");
    // 回滚到备份 v2 恢复新内容
    memory_version_manage(&s, "rollback", "m1", 2).unwrap();
    let content: String = s.conn.query_row(
      "SELECT content FROM memories WHERE id='m1'", [],
      |r| r.get(0)).unwrap();
    assert_eq!(content, "新内容");
  }

  #[test]
  fn compliance_evidence_completeness() {
    let (pct, missing) = evidence_completeness(
      &["审计日志".into(), "访问控制".into(), "加密".into()],
      &["审计日志".into(), "加密".into()]);
    assert!(pct > 66.0 && pct < 67.0);
    assert_eq!(missing, vec!["访问控制".to_string()]);
    let s = Store::open_memory().unwrap();
    let r = evidence_manage(&s, "register", "SOC2",
      "审计日志,访问控制", "审计日志").unwrap();
    assert_eq!(r["percent"], 50.0);
    let e = evidence_manage(&s, "export", "", "", "").unwrap();
    assert!(e["packageJson"].as_str().unwrap()
      .contains("agentos-compliance-evidence"));
  }

  #[test]
  fn shared_memory_access_flags() {
    assert_eq!(shared_access_flag("a", "b", "write"), "cross_write");
    assert_eq!(shared_access_flag("a", "b", "read"), "cross_read");
    assert_eq!(shared_access_flag("a", "a", "write"), "own_write");
    let s = Store::open_memory().unwrap();
    shared_memory_manage(&s, "record", "bot-a", "m1", "bot-b",
      "write").unwrap();
    shared_memory_manage(&s, "record", "bot-a", "m2", "bot-a",
      "read").unwrap();
    let scan = shared_memory_manage(&s, "scan", "", "", "", "")
      .unwrap();
    assert_eq!(scan["crossWrites"], 1);
  }
}
