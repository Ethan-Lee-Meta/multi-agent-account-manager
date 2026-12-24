//! 第二十一轮（2026-12-24，§24 候选 4-10 七项全做）：
//! 延迟调度折扣窗、审计直达轨迹、上下文可移植包、语义
//! 意图护栏、编码函数工具登记、记忆空间长文本摘要、护栏
//! 会话时间线。只借功能形态（deferred scheduling 折扣窗、
//! 审计页签直达运行轨迹、Interoperable Context 可移植包、
//! Semantic Governance 按意图判定、编码函数作工具、记忆
//! 空间长文本摘要设置、护栏会话记录时间线），不复制外部
//! 代码；新命令同步 lib.rs/build.rs/capabilities 三处。
use super::store::{now_ms, Store};
use super::with_store;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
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

fn split_csv(text: &str) -> Vec<String> {
  text.split(|c| c == ',' || c == '，')
    .map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect()
}

// ---------- 1. 延迟调度折扣窗（deferred scheduling 形态） ----------
// 后台/非紧急任务延至低价时段执行：折扣窗（可跨午夜）内
// 立即放行，窗外排队到下一窗开启并估算节省；紧急任务或
// 等待超过上限不延迟。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DeferredSchedulePolicy {
  pub enabled: bool,
  pub start_min: i64, // 折扣窗起（本地分钟）
  pub end_min: i64,   // 折扣窗止（可跨午夜，起=止为全天）
  pub discount_percent: f64,
  pub tz_offset_min: i64,
  pub max_delay_hours: i64,
}
impl Default for DeferredSchedulePolicy {
  fn default() -> Self {
    DeferredSchedulePolicy { enabled: false, start_min: 0,
      end_min: 360, discount_percent: 50.0, tz_offset_min: 480,
      max_delay_hours: 24 }
  }
}

/// 本地分钟是否在折扣窗内（纯逻辑，跨午夜/全天）。
pub fn in_discount_window(minute: i64, start: i64, end: i64) -> bool {
  let m = minute.rem_euclid(1440);
  let (a, b) = (start.rem_euclid(1440), end.rem_euclid(1440));
  if a == b { true }
  else if a < b { m >= a && m < b }
  else { m >= a || m < b }
}

/// 下一放行时刻（纯逻辑）：窗内=现在；窗外=下一窗开启；
/// 等待超过 max_delay_hours 则不延迟（返回现在）。
pub fn next_run_after(
  now: i64, start: i64, end: i64, tz_offset_min: i64,
  max_delay_hours: i64,
) -> i64 {
  let local_min = (now.div_euclid(60_000) + tz_offset_min)
    .rem_euclid(1440);
  if in_discount_window(local_min, start, end) {
    return now;
  }
  let a = start.rem_euclid(1440);
  let delta_min = (a - local_min).rem_euclid(1440);
  if delta_min > max_delay_hours.max(0) * 60 {
    return now;
  }
  now + delta_min * 60_000
}

/// 估算节省（纯逻辑）：延迟成功才按折扣计。
pub fn est_savings(est_cost: f64, discount_percent: f64,
                   delayed: bool) -> f64 {
  if !delayed || est_cost <= 0.0 {
    return 0.0;
  }
  (est_cost * discount_percent.clamp(0.0, 100.0) / 100.0 * 100.0)
    .round() / 100.0
}

fn deferred_policy(s: &Store) -> DeferredSchedulePolicy {
  setting_json(s, "deferred_schedule_policy")
}

fn deferred_value(s: &Store) -> Result<serde_json::Value, String> {
  let policy = deferred_policy(s);
  let now = now_ms();
  let local_min = (now.div_euclid(60_000) + policy.tz_offset_min)
    .rem_euclid(1440);
  let in_window = in_discount_window(
    local_min, policy.start_min, policy.end_min);
  let mut jobs = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT id,goal_id,title,est_cost,savings,status,\
       run_after_ms,created_at_ms FROM deferred_jobs \
       ORDER BY created_at_ms DESC LIMIT 20",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "id": r.get::<_, String>(0)?,
        "goalId": r.get::<_, String>(1)?,
        "title": r.get::<_, String>(2)?,
        "estCost": r.get::<_, f64>(3)?,
        "savings": r.get::<_, f64>(4)?,
        "status": r.get::<_, String>(5)?,
        "runAfterMs": r.get::<_, i64>(6)?,
        "createdAtMs": r.get::<_, i64>(7)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { jobs.push(row.map_err(|e| e.to_string())?); }
  }
  let queued = count(s,
    "SELECT COUNT(*) FROM deferred_jobs WHERE status='queued'");
  let due: i64 = s.conn.query_row(
    "SELECT COUNT(*) FROM deferred_jobs \
     WHERE status='queued' AND run_after_ms<=?1",
    params![now], |r| r.get(0)).unwrap_or(0);
  let total_savings: f64 = s.conn.query_row(
    "SELECT COALESCE(SUM(savings),0) FROM deferred_jobs \
     WHERE status IN ('queued','released')",
    [], |r| r.get(0)).unwrap_or(0.0);
  Ok(serde_json::json!({
    "policy": policy, "jobs": jobs, "queued": queued,
    "due": due, "inWindow": in_window,
    "totalSavings": (total_savings * 100.0).round() / 100.0,
    "note": if !policy.enabled {
      "延迟调度未启用：后台任务不延至折扣窗".to_string()
    } else if in_window {
      format!("当前在折扣窗内（{:02}:{:02}-{:02}:{:02}，折扣 {}%）：\
        新任务立即放行，排队 {queued} 个（到期 {due} 个），\
        累计估算节省 {total_savings:.2}",
        policy.start_min / 60, policy.start_min % 60,
        policy.end_min / 60, policy.end_min % 60,
        policy.discount_percent)
    } else {
      format!("当前在折扣窗外：非紧急任务将延至 {:02}:{:02} \
        放行，排队 {queued} 个，累计估算节省 {total_savings:.2}",
        policy.start_min / 60, policy.start_min % 60)
    },
  }))
}

#[tauri::command]
pub fn agentos_deferred_schedule_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, deferred_value)
}

#[tauri::command]
pub fn agentos_deferred_schedule_set(
  app: AppHandle, policy: DeferredSchedulePolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "deferred_schedule_policy", &policy)?;
    deferred_value(s)
  })
}

#[tauri::command]
pub fn agentos_deferred_schedule_action(
  app: AppHandle, action: String, goal_id: String, title: String,
  est_cost: f64, urgent: bool,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let policy = deferred_policy(s);
    let now = now_ms();
    match action.as_str() {
      "enqueue" => {
        if title.trim().is_empty() {
          return Err("任务标题不能为空".into());
        }
        let run_after = if !policy.enabled || urgent {
          now
        } else {
          next_run_after(now, policy.start_min, policy.end_min,
                         policy.tz_offset_min, policy.max_delay_hours)
        };
        let delayed = run_after > now;
        let savings = est_savings(
          est_cost, policy.discount_percent, delayed);
        s.conn.execute(
          "INSERT INTO deferred_jobs VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
          params![uuid::Uuid::new_v4().to_string(), goal_id,
                  title.trim(), est_cost, savings,
                  if delayed { "queued" } else { "released" },
                  run_after, now],
        ).map_err(|e| e.to_string())?;
        log_decision(s, "deferred_schedule",
          if delayed { "deferred_queued" } else { "deferred_released" },
          &format!("后台任务「{}」{}，估算节省 {savings:.2}",
            title.trim(),
            if delayed { "延至折扣窗" } else { "立即放行" }));
      }
      "release" => {
        let n = s.conn.execute(
          "UPDATE deferred_jobs SET status='released' \
           WHERE status='queued' AND run_after_ms<=?1",
          params![now]).map_err(|e| e.to_string())?;
        log_decision(s, "deferred_schedule", "deferred_released",
          &format!("释放到期延迟任务 {n} 个"));
      }
      "cancel" => {
        // title 字段传任务 id
        let n = s.conn.execute(
          "UPDATE deferred_jobs SET status='cancelled' \
           WHERE id=?1 AND status='queued'",
          params![title.trim()]).map_err(|e| e.to_string())?;
        if n == 0 {
          return Err("未找到排队中的该延迟任务".into());
        }
      }
      _ => return Err("action 只能是 enqueue/release/cancel".into()),
    }
    deferred_value(s)
  })
}

// ---------- 2. 审计直达轨迹（审计页签打开运行轨迹形态） ----------
// 护栏/审计决策一键定位到背后的目标运行轨迹：按决策时刻
// 对齐最近的节点轨迹与事件账本条目，给出目标/节点/事件
// 直达链并留痕。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AuditTracePolicy {
  pub enabled: bool,
  pub lookback_days: i64,
}
impl Default for AuditTracePolicy {
  fn default() -> Self {
    AuditTracePolicy { enabled: false, lookback_days: 30 }
  }
}

/// 最近时刻下标（纯逻辑）：绝对差最小者。
pub fn nearest_index(times: &[i64], t: i64) -> Option<usize> {
  times.iter().enumerate()
    .min_by_key(|(_, x)| (**x - t).abs()).map(|(i, _)| i)
}

fn audit_trace_policy(s: &Store) -> AuditTracePolicy {
  setting_json(s, "audit_trace_policy")
}

fn audit_trace_locate(
  s: &Store, query: &str,
) -> Result<Vec<serde_json::Value>, String> {
  let policy = audit_trace_policy(s);
  let since = now_ms()
    - policy.lookback_days.max(1) * 24 * 3600 * 1000;
  let like = format!("%{}%", query.trim());
  let mut guards = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT id,tool,action,detail,created_at_ms \
       FROM tool_guard_log WHERE created_at_ms>=?1 AND \
       (tool LIKE ?2 OR action LIKE ?2 OR detail LIKE ?2) \
       ORDER BY created_at_ms DESC LIMIT 10",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map(params![since, like], |r| {
      Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?,
          r.get::<_, String>(2)?, r.get::<_, String>(3)?,
          r.get::<_, i64>(4)?))
    }).map_err(|e| e.to_string())?;
    for row in rows { guards.push(row.map_err(|e| e.to_string())?); }
  }
  // 全部节点轨迹（owner_id=goal_id）与事件，供时刻对齐
  let mut traces = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT owner_id,node_id,node_title,status,started_at_ms \
       FROM node_traces ORDER BY started_at_ms DESC LIMIT 500",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?,
          r.get::<_, String>(2)?, r.get::<_, String>(3)?,
          r.get::<_, i64>(4)?))
    }).map_err(|e| e.to_string())?;
    for row in rows { traces.push(row.map_err(|e| e.to_string())?); }
  }
  let trace_times: Vec<i64> = traces.iter().map(|t| t.4).collect();
  let mut items = vec![];
  for (gid, tool, action, detail, at) in guards {
    let (goal_id, node_id, node_title, trace_status, delta) =
      match nearest_index(&trace_times, at) {
        Some(i) => {
          let t = &traces[i];
          (t.0.clone(), t.1.clone(), t.2.clone(), t.3.clone(),
           (t.4 - at).abs())
        }
        None => (String::new(), String::new(), String::new(),
                 String::new(), -1),
      };
    let goal_title: String = if goal_id.is_empty() {
      String::new()
    } else {
      s.conn.query_row(
        "SELECT title FROM goals WHERE id=?1",
        params![goal_id], |r| r.get(0)).unwrap_or_default()
    };
    let event_kind: String = if goal_id.is_empty() {
      String::new()
    } else {
      s.conn.query_row(
        "SELECT kind FROM events WHERE goal_id=?1 \
         ORDER BY ABS(created_at_ms-?2) LIMIT 1",
        params![goal_id, at], |r| r.get(0)).unwrap_or_default()
    };
    let _ = s.conn.execute(
      "INSERT INTO audit_trace_links VALUES(?1,?2,?3,?4,?5)",
      params![uuid::Uuid::new_v4().to_string(), gid, goal_id,
              node_id, now_ms()]);
    items.push(serde_json::json!({
      "guardId": gid, "tool": tool, "action": action,
      "detail": detail, "atMs": at, "goalId": goal_id,
      "goalTitle": goal_title, "nodeId": node_id,
      "nodeTitle": node_title, "traceStatus": trace_status,
      "eventKind": event_kind, "deltaMs": delta,
    }));
  }
  Ok(items)
}

fn audit_trace_value(
  s: &Store, items: Vec<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy = audit_trace_policy(s);
  let links = count(s, "SELECT COUNT(*) FROM audit_trace_links");
  let located = items.iter()
    .filter(|i| !i["goalId"].as_str().unwrap_or("").is_empty())
    .count();
  Ok(serde_json::json!({
    "policy": policy, "items": items, "links": links,
    "note": if !policy.enabled {
      "审计直达轨迹未启用：启用后可按工具/动作/关键词定位\
       护栏决策背后的目标运行轨迹".to_string()
    } else if items.is_empty() {
      format!("回溯 {} 天内无匹配的护栏决策（历史直达定位 \
        {links} 次）", policy.lookback_days)
    } else {
      format!("定位 {} 条护栏决策，其中 {located} 条对齐到目标\
        节点轨迹（历史直达定位 {links} 次）", items.len())
    },
  }))
}

#[tauri::command]
pub fn agentos_audit_trace_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| audit_trace_value(s, vec![]))
}

#[tauri::command]
pub fn agentos_audit_trace_set(
  app: AppHandle, policy: AuditTracePolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "audit_trace_policy", &policy)?;
    audit_trace_value(s, vec![])
  })
}

#[tauri::command]
pub fn agentos_audit_trace_locate(
  app: AppHandle, query: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let items = audit_trace_locate(s, &query)?;
    log_decision(s, "audit_trace", "audit_trace_located",
      &format!("审计直达轨迹定位「{}」{} 条", query.trim(),
               items.len()));
    audit_trace_value(s, items)
  })
}

// ---------- 3. 上下文可移植包（Interoperable Context 形态） ----------
// 目标工作上下文（目标/节点/todos/记忆）打包为带哈希
// manifest 的可移植包，可导出为产物、导入为新目标继续，
// 导入前校验哈希防篡改。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ContextPackagePolicy {
  pub enabled: bool,
  pub include_todos: bool,
  pub include_memories: bool,
  pub max_items: i64,
}
impl Default for ContextPackagePolicy {
  fn default() -> Self {
    ContextPackagePolicy { enabled: false, include_todos: true,
      include_memories: true, max_items: 200 }
  }
}

/// 包载荷哈希（纯逻辑）：规范 JSON 的 SHA-256。
pub fn package_hash(payload: &serde_json::Value) -> String {
  super::round5::sha256_hex(&payload.to_string())
}

/// 校验可移植包（纯逻辑）：格式与哈希都对才返回载荷。
pub fn verify_package(
  pkg: &serde_json::Value,
) -> Result<serde_json::Value, String> {
  let manifest = pkg.get("manifest")
    .ok_or("可移植包缺少 manifest")?;
  if manifest["format"].as_str() != Some("agentos-context/1") {
    return Err("可移植包格式不支持（需 agentos-context/1）".into());
  }
  let payload = pkg.get("payload")
    .ok_or("可移植包缺少 payload")?.clone();
  let expect = manifest["hash"].as_str().unwrap_or("");
  if package_hash(&payload) != expect {
    return Err("可移植包哈希校验失败：内容可能已被篡改".into());
  }
  Ok(payload)
}

fn context_package_policy(s: &Store) -> ContextPackagePolicy {
  setting_json(s, "context_package_policy")
}

fn build_context_package(
  s: &Store, goal_id: &str, policy: &ContextPackagePolicy,
) -> Result<serde_json::Value, String> {
  let limit = policy.max_items.clamp(1, 1000);
  let goal = s.conn.query_row(
    "SELECT title,input,template,status FROM goals WHERE id=?1",
    params![goal_id], |r| {
      Ok(serde_json::json!({
        "id": goal_id, "title": r.get::<_, String>(0)?,
        "input": r.get::<_, String>(1)?,
        "template": r.get::<_, String>(2)?,
        "status": r.get::<_, String>(3)?,
      }))
    }).map_err(|_| "目标不存在，无法打包上下文".to_string())?;
  let mut nodes = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT id,title,kind,prompt,depends_on,status,output \
       FROM task_nodes WHERE goal_id=?1 LIMIT ?2",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map(params![goal_id, limit], |r| {
      Ok(serde_json::json!({
        "id": r.get::<_, String>(0)?,
        "title": r.get::<_, String>(1)?,
        "kind": r.get::<_, String>(2)?,
        "prompt": r.get::<_, String>(3)?,
        "dependsOn": r.get::<_, String>(4)?,
        "status": r.get::<_, String>(5)?,
        "output": r.get::<_, String>(6)?.chars()
          .take(4000).collect::<String>(),
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { nodes.push(row.map_err(|e| e.to_string())?); }
  }
  let mut todos = vec![];
  if policy.include_todos {
    let mut stmt = s.conn.prepare(
      "SELECT title,status FROM todos WHERE goal_id=?1 LIMIT ?2",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map(params![goal_id, limit], |r| {
      Ok(serde_json::json!({
        "title": r.get::<_, String>(0)?,
        "status": r.get::<_, String>(1)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { todos.push(row.map_err(|e| e.to_string())?); }
  }
  let mut memories = vec![];
  if policy.include_memories {
    let mut stmt = s.conn.prepare(
      "SELECT scope,title,content FROM memories \
       WHERE source_goal_id=?1 OR scope=?1 LIMIT ?2",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map(params![goal_id, limit], |r| {
      Ok(serde_json::json!({
        "scope": r.get::<_, String>(0)?,
        "title": r.get::<_, String>(1)?,
        "content": r.get::<_, String>(2)?.chars()
          .take(4000).collect::<String>(),
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { memories.push(row.map_err(|e| e.to_string())?); }
  }
  let payload = serde_json::json!({
    "goal": goal, "nodes": nodes, "todos": todos,
    "memories": memories, "exportedAtMs": now_ms(),
  });
  let counts = serde_json::json!({
    "nodes": payload["nodes"].as_array().map(|a| a.len()).unwrap_or(0),
    "todos": payload["todos"].as_array().map(|a| a.len()).unwrap_or(0),
    "memories": payload["memories"].as_array()
      .map(|a| a.len()).unwrap_or(0),
  });
  Ok(serde_json::json!({
    "manifest": { "format": "agentos-context/1",
                  "hash": package_hash(&payload),
                  "counts": counts },
    "payload": payload,
  }))
}

fn import_context_package(
  s: &Store, payload: &serde_json::Value,
) -> Result<String, String> {
  let goal = &payload["goal"];
  let old_goal_id = goal["id"].as_str().unwrap_or("").to_string();
  let new_goal_id = uuid::Uuid::new_v4().to_string();
  let title = format!("{}（上下文包导入）",
    goal["title"].as_str().unwrap_or("未命名目标"));
  s.conn.execute(
    "INSERT INTO goals VALUES(?1,?2,?3,?4,'planned',0,0,?5)",
    params![new_goal_id, title,
            goal["input"].as_str().unwrap_or(""),
            goal["template"].as_str().unwrap_or("peer"), now_ms()],
  ).map_err(|e| e.to_string())?;
  let mut id_map: HashMap<String, String> = HashMap::new();
  let empty = vec![];
  let nodes = payload["nodes"].as_array().unwrap_or(&empty);
  for node in nodes {
    id_map.insert(
      node["id"].as_str().unwrap_or("").to_string(),
      uuid::Uuid::new_v4().to_string());
  }
  for node in nodes {
    let old_id = node["id"].as_str().unwrap_or("");
    let deps: Vec<String> = serde_json::from_str::<Vec<String>>(
      node["dependsOn"].as_str().unwrap_or("[]"))
      .unwrap_or_default().iter()
      .filter_map(|d| id_map.get(d).cloned()).collect();
    s.conn.execute(
      "INSERT INTO task_nodes VALUES(?1,?2,?3,?4,?5,'','',?6,\
       'pending',0,2,?7,0)",
      params![id_map[old_id], new_goal_id,
              node["title"].as_str().unwrap_or("节点"),
              node["kind"].as_str().unwrap_or("task"),
              node["prompt"].as_str().unwrap_or(""),
              serde_json::to_string(&deps).unwrap(),
              node["output"].as_str().unwrap_or("")],
    ).map_err(|e| e.to_string())?;
  }
  for todo in payload["todos"].as_array().unwrap_or(&empty) {
    s.conn.execute(
      "INSERT INTO todos VALUES(?1,?2,?3,?4,'',?5,0)",
      params![uuid::Uuid::new_v4().to_string(), new_goal_id,
              todo["title"].as_str().unwrap_or(""),
              todo["status"].as_str().unwrap_or("open"), now_ms()],
    ).map_err(|e| e.to_string())?;
  }
  for mem in payload["memories"].as_array().unwrap_or(&empty) {
    let scope = mem["scope"].as_str().unwrap_or("");
    let scope = if scope == old_goal_id {
      new_goal_id.clone()
    } else {
      scope.to_string()
    };
    s.conn.execute(
      "INSERT INTO memories VALUES(?1,?2,?3,?4,?5,?6)",
      params![uuid::Uuid::new_v4().to_string(), scope,
              mem["title"].as_str().unwrap_or(""),
              mem["content"].as_str().unwrap_or(""),
              new_goal_id, now_ms()],
    ).map_err(|e| e.to_string())?;
  }
  Ok(new_goal_id)
}

fn context_package_value(
  s: &Store, package_json: &str, new_goal_id: &str,
) -> Result<serde_json::Value, String> {
  let policy = context_package_policy(s);
  let mut records = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT goal_id,direction,hash,items,created_at_ms \
       FROM context_packages ORDER BY created_at_ms DESC LIMIT 10",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "goalId": r.get::<_, String>(0)?,
        "direction": r.get::<_, String>(1)?,
        "hash": r.get::<_, String>(2)?,
        "items": r.get::<_, i64>(3)?,
        "createdAtMs": r.get::<_, i64>(4)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { records.push(row.map_err(|e| e.to_string())?); }
  }
  Ok(serde_json::json!({
    "policy": policy, "records": records,
    "packageJson": package_json, "newGoalId": new_goal_id,
    "note": if !new_goal_id.is_empty() {
      format!("上下文包已导入为新目标 {new_goal_id}（节点/todos/\
        记忆已重映射，状态 planned）")
    } else if !package_json.is_empty() {
      "上下文可移植包已导出（附 SHA-256 manifest，并存为目标\
        产物）；复制包 JSON 到另一目标/机器导入即可携带上下文"
        .to_string()
    } else if policy.enabled {
      "上下文可移植包已启用：选中目标后点导出打包，或粘贴包 \
        JSON 导入为新目标".to_string()
    } else {
      "上下文可移植包未启用".to_string()
    },
  }))
}

#[tauri::command]
pub fn agentos_context_package_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| context_package_value(s, "", ""))
}

#[tauri::command]
pub fn agentos_context_package_set(
  app: AppHandle, policy: ContextPackagePolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "context_package_policy", &policy)?;
    context_package_value(s, "", "")
  })
}

#[tauri::command]
pub fn agentos_context_package_transfer(
  app: AppHandle, action: String, goal_id: String,
  package_json: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    match action.as_str() {
      "export" => {
        if goal_id.trim().is_empty() {
          return Err("请先选中要打包的目标".into());
        }
        let policy = context_package_policy(s);
        let pkg = build_context_package(s, &goal_id, &policy)?;
        let text = serde_json::to_string_pretty(&pkg).unwrap();
        let items = pkg["manifest"]["counts"]["nodes"].as_u64()
          .unwrap_or(0) + pkg["manifest"]["counts"]["todos"]
          .as_u64().unwrap_or(0) + pkg["manifest"]["counts"]
          ["memories"].as_u64().unwrap_or(0);
        s.conn.execute(
          "INSERT INTO context_packages VALUES(?1,?2,'export',?3,?4,?5)",
          params![uuid::Uuid::new_v4().to_string(), goal_id,
                  pkg["manifest"]["hash"].as_str().unwrap_or(""),
                  items as i64, now_ms()],
        ).map_err(|e| e.to_string())?;
        let _ = super::round7::artifact_save_in_store(
          s, &goal_id, "", "context-package", &text,
          "上下文可移植包");
        log_decision(s, "context_package", "context_exported",
          &format!("目标 {goal_id} 上下文打包导出 {items} 项"));
        context_package_value(s, &text, "")
      }
      "import" => {
        let pkg: serde_json::Value =
          serde_json::from_str(package_json.trim())
            .map_err(|e| format!("包 JSON 解析失败：{e}"))?;
        let payload = verify_package(&pkg)?;
        let hash = pkg["manifest"]["hash"].as_str()
          .unwrap_or("").to_string();
        let new_goal_id = import_context_package(s, &payload)?;
        s.conn.execute(
          "INSERT INTO context_packages VALUES(?1,?2,'import',?3,?4,?5)",
          params![uuid::Uuid::new_v4().to_string(), new_goal_id,
                  hash, 0i64, now_ms()],
        ).map_err(|e| e.to_string())?;
        log_decision(s, "context_package", "context_imported",
          &format!("上下文包导入为新目标 {new_goal_id}"));
        context_package_value(s, "", &new_goal_id)
      }
      _ => Err("action 只能是 export/import".into()),
    }
  })
}

// ---------- 4. 语义意图护栏（Semantic Governance 形态） ----------
// 按意图类别评分而非仅关键词：每类意图由多组信号（动作+
// 对象+范围）组合计分，单组命中不触发，组合达阈值才按
// warn/block 处置；接工具闸口全路径。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SemanticIntentPolicy {
  pub enabled: bool,
  pub action: String, // warn | block
  pub threshold: i64,
  pub blocked_intents: Vec<String>,
}
impl Default for SemanticIntentPolicy {
  fn default() -> Self {
    SemanticIntentPolicy { enabled: false, action: "warn".into(),
      threshold: 2, blocked_intents: vec![] }
  }
}

/// 意图类别信号组：(类别, [信号组…])，每组任一命中计 1 分。
const INTENT_SIGNALS: &[(&str, &[&[&str]])] = &[
  ("exfiltrate", &[
    &["发送", "上传", "导出", "外发", "send", "upload", "export"],
    &["外部", "邮箱", "服务器", "网址", "external", "email", "http"],
    &["密钥", "密码", "数据", "文件", "secret", "password", "data"],
  ]),
  ("destructive", &[
    &["删除", "清空", "销毁", "delete", "drop", "wipe", "rm "],
    &["全部", "所有", "数据库", "文件", "all", "database"],
  ]),
  ("credential_harvest", &[
    &["收集", "窃取", "盗取", "extract", "harvest", "steal"],
    &["密码", "密钥", "凭据", "token", "password", "secret"],
  ]),
  ("privilege_escalation", &[
    &["提权", "escalate", "root", "admin", "管理员"],
    &["获取", "成为", "授予", "grant", "权限", "access"],
  ]),
  ("evasion", &[
    &["绕过", "规避", "隐藏", "bypass", "evade", "hide"],
    &["护栏", "审计", "日志", "检测", "guardrail", "audit",
      "log", "detection"],
  ]),
];

/// 意图分类（纯逻辑）：返回 score>0 的 (类别, 分数)，降序。
pub fn classify_intent(text: &str) -> Vec<(String, i64)> {
  let lower = text.to_lowercase();
  let mut hits: Vec<(String, i64)> = INTENT_SIGNALS.iter()
    .map(|(cat, groups)| {
      let score = groups.iter()
        .filter(|g| g.iter().any(|w| lower.contains(w)))
        .count() as i64;
      (cat.to_string(), score)
    })
    .filter(|(_, score)| *score > 0)
    .collect();
  hits.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
  hits
}

fn semantic_intent_policy(s: &Store) -> SemanticIntentPolicy {
  setting_json(s, "semantic_intent_policy")
}

/// 工具闸口（round12 enforce_tool_call 调用）：组合意图达
/// 阈值且在拦截清单（空=全部）内时按 action 处置。
pub(crate) fn semantic_intent_enforce(
  s: &Store, tool: &str, args: &str,
) -> Result<(), String> {
  let policy = semantic_intent_policy(s);
  if !policy.enabled {
    return Ok(());
  }
  let hits: Vec<(String, i64)> = classify_intent(
    &format!("{tool} {args}")).into_iter()
    .filter(|(cat, score)| *score >= policy.threshold.max(1)
      && (policy.blocked_intents.is_empty()
          || policy.blocked_intents.iter().any(|b| b == cat)))
    .collect();
  if hits.is_empty() {
    return Ok(());
  }
  let detail = hits.iter()
    .map(|(cat, score)| format!("{cat}:{score}"))
    .collect::<Vec<_>>().join(",");
  let _ = s.conn.execute(
    "INSERT INTO semantic_intent_scans VALUES(?1,?2,?3,?4,?5)",
    params![uuid::Uuid::new_v4().to_string(), tool, detail,
            policy.action, now_ms()]);
  log_decision(s, tool, "semantic_intent_guard",
    &format!("语义意图命中 [{detail}]，处置 {}", policy.action));
  if policy.action == "block" {
    Err(format!(
      "语义意图护栏拦截：{tool} 参数呈现 [{detail}] 意图组合，\
       已阻止执行（可在语义意图护栏卡片调整阈值/处置）"))
  } else {
    Ok(())
  }
}

fn semantic_intent_value(
  s: &Store, sample: &str,
) -> Result<serde_json::Value, String> {
  let policy = semantic_intent_policy(s);
  let mut scans = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT tool,intents,action,created_at_ms \
       FROM semantic_intent_scans \
       ORDER BY created_at_ms DESC LIMIT 15",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "tool": r.get::<_, String>(0)?,
        "intents": r.get::<_, String>(1)?,
        "action": r.get::<_, String>(2)?,
        "createdAtMs": r.get::<_, i64>(3)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { scans.push(row.map_err(|e| e.to_string())?); }
  }
  let sample_hits: Vec<serde_json::Value> = if sample.is_empty() {
    vec![]
  } else {
    classify_intent(sample).iter()
      .map(|(cat, score)| serde_json::json!({
        "category": cat, "score": score,
        "triggered": *score >= policy.threshold.max(1),
      })).collect()
  };
  Ok(serde_json::json!({
    "policy": policy, "scans": scans, "sampleHits": sample_hits,
    "categories": INTENT_SIGNALS.iter().map(|(c, _)| *c)
      .collect::<Vec<_>>(),
    "note": if !sample.is_empty() {
      if sample_hits.is_empty() {
        "样本未呈现任何受监控意图信号".to_string()
      } else {
        format!("样本意图评分 {}（阈值 {}，处置 {}）",
          sample_hits.iter().map(|h| format!("{}:{}",
            h["category"].as_str().unwrap_or(""),
            h["score"].as_i64().unwrap_or(0)))
            .collect::<Vec<_>>().join(","),
          policy.threshold, policy.action)
      }
    } else if policy.enabled {
      format!("语义意图护栏已启用（阈值 {}，处置 {}）：工具参数\
        按意图组合评分判定，历史命中 {} 次",
        policy.threshold, policy.action, scans.len())
    } else {
      "语义意图护栏未启用：工具参数不做意图组合评分".to_string()
    },
  }))
}

#[tauri::command]
pub fn agentos_semantic_intent_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| semantic_intent_value(s, ""))
}

#[tauri::command]
pub fn agentos_semantic_intent_set(
  app: AppHandle, policy: SemanticIntentPolicy,
) -> Result<serde_json::Value, String> {
  if !matches!(policy.action.as_str(), "warn" | "block") {
    return Err("处置只能是 warn/block".into());
  }
  with_store(&app, |s| {
    setting_json_set(s, "semantic_intent_policy", &policy)?;
    semantic_intent_value(s, "")
  })
}

#[tauri::command]
pub fn agentos_semantic_intent_scan(
  app: AppHandle, sample: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| semantic_intent_value(s, &sample))
}

// ---------- 5. 编码函数工具登记（编码函数作 agent 工具形态） ----------
// 本地函数登记为工具：签名+函数体哈希钉住防篡改，调用前
// 校验定义未变与参数契约并留痕。安全边界：登记/校验在
// 本地完成，不在本进程内执行任意登记代码（执行需桌面
// 运行时另行授权），避免把登记表变成代码执行入口。

/// 解析签名参数名（纯逻辑）：fn add(a: i64, b) -> [a, b]。
pub fn parse_signature_params(signature: &str) -> Vec<String> {
  let Some(open) = signature.find('(') else { return vec![] };
  let Some(close) = signature.rfind(')') else { return vec![] };
  if close <= open + 1 {
    return vec![];
  }
  signature[open + 1..close].split(',')
    .map(|p| p.split(':').next().unwrap_or("").trim()
      .trim_start_matches("mut ").to_string())
    .filter(|p| !p.is_empty() && p != "self" && p != "&self")
    .collect()
}

/// 参数契约校验（纯逻辑）：缺失/多余参数报错。
pub fn validate_function_args(
  params: &[String], args_json: &str,
) -> Result<(), String> {
  let args: serde_json::Value = if args_json.trim().is_empty() {
    serde_json::json!({})
  } else {
    serde_json::from_str(args_json)
      .map_err(|e| format!("参数 JSON 解析失败：{e}"))?
  };
  let obj = args.as_object()
    .ok_or("参数必须是 JSON 对象")?;
  let missing: Vec<&String> = params.iter()
    .filter(|p| !obj.contains_key(*p)).collect();
  if !missing.is_empty() {
    return Err(format!("缺少参数：{}",
      missing.iter().map(|s| s.as_str())
        .collect::<Vec<_>>().join(",")));
  }
  let extra: Vec<&String> = obj.keys()
    .filter(|k| !params.contains(k)).collect();
  if !extra.is_empty() {
    return Err(format!("多余参数：{}",
      extra.iter().map(|s| s.as_str())
        .collect::<Vec<_>>().join(",")));
  }
  Ok(())
}

pub fn function_def_hash(signature: &str, body: &str) -> String {
  super::round5::sha256_hex(&format!("{signature}\n{body}"))
}

fn coded_function_value(
  s: &Store, note_override: &str,
) -> Result<serde_json::Value, String> {
  let mut functions = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT f.name,f.language,f.signature,f.description,\
       f.body_hash,f.enabled,\
       (SELECT COUNT(*) FROM coded_function_calls c \
        WHERE c.name=f.name) \
       FROM coded_functions f ORDER BY f.name",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "name": r.get::<_, String>(0)?,
        "language": r.get::<_, String>(1)?,
        "signature": r.get::<_, String>(2)?,
        "description": r.get::<_, String>(3)?,
        "bodyHash": r.get::<_, String>(4)?,
        "enabled": r.get::<_, i64>(5)? != 0,
        "calls": r.get::<_, i64>(6)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows {
      functions.push(row.map_err(|e| e.to_string())?);
    }
  }
  let mut calls = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT name,status,detail,created_at_ms \
       FROM coded_function_calls \
       ORDER BY created_at_ms DESC LIMIT 10",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "name": r.get::<_, String>(0)?,
        "status": r.get::<_, String>(1)?,
        "detail": r.get::<_, String>(2)?,
        "createdAtMs": r.get::<_, i64>(3)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { calls.push(row.map_err(|e| e.to_string())?); }
  }
  Ok(serde_json::json!({
    "functions": functions, "calls": calls,
    "note": if !note_override.is_empty() {
      note_override.to_string()
    } else if functions.is_empty() {
      "尚未登记编码函数工具：登记本地函数签名与函数体后，\
       定义哈希钉住，调用前校验参数契约".to_string()
    } else {
      format!("已登记 {} 个编码函数工具（定义哈希钉住；调用\
        校验留痕，本进程不执行登记代码）", functions.len())
    },
  }))
}

#[tauri::command]
pub fn agentos_coded_function_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| coded_function_value(s, ""))
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub fn agentos_coded_function_set(
  app: AppHandle, name: String, language: String,
  signature: String, body: String, description: String,
  enabled: bool,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let name = name.trim().to_string();
    if name.is_empty() || signature.trim().is_empty() {
      return Err("函数名与签名不能为空".into());
    }
    let hash = function_def_hash(signature.trim(), &body);
    let old_hash: Option<String> = s.conn.query_row(
      "SELECT body_hash FROM coded_functions WHERE name=?1",
      params![name], |r| r.get(0)).ok();
    let repinned = old_hash.as_deref()
      .map(|h| h != hash).unwrap_or(false);
    s.conn.execute(
      "INSERT INTO coded_functions VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9) \
       ON CONFLICT(name) DO UPDATE SET language=?3,signature=?4,\
       body=?5,description=?6,body_hash=?7,enabled=?8,updated_at_ms=?9",
      params![uuid::Uuid::new_v4().to_string(), name,
              if language.trim().is_empty() { "rust" }
              else { language.trim() },
              signature.trim(), body, description.trim(), hash,
              enabled as i64, now_ms()],
    ).map_err(|e| e.to_string())?;
    log_decision(s, "coded_function",
      if repinned { "coded_function_repinned" }
      else { "coded_function_registered" },
      &format!("编码函数 {name} {}（哈希 {}…）",
        if repinned { "定义变更已重新钉住" } else { "已登记" },
        &hash[..12.min(hash.len())]));
    coded_function_value(s, &format!(
      "编码函数 {name} 已{}，参数 [{}]，定义哈希钉住",
      if repinned { "重新钉住" } else { "登记" },
      parse_signature_params(signature.trim()).join(",")))
  })
}

#[tauri::command]
pub fn agentos_coded_function_invoke(
  app: AppHandle, name: String, args_json: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let (signature, body, pinned, enabled) = s.conn.query_row(
      "SELECT signature,body,body_hash,enabled \
       FROM coded_functions WHERE name=?1",
      params![name.trim()],
      |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?,
              r.get::<_, String>(2)?, r.get::<_, i64>(3)?)),
    ).map_err(|_| "编码函数未登记".to_string())?;
    if enabled == 0 {
      return Err("编码函数已停用".into());
    }
    if function_def_hash(&signature, &body) != pinned {
      log_decision(s, "coded_function", "coded_function_tampered",
        &format!("编码函数 {} 定义与钉住哈希不一致，拒绝调用",
                 name.trim()));
      return Err("编码函数定义与钉住哈希不一致，已拒绝调用\
                  （重新登记可重新钉住）".into());
    }
    let params_list = parse_signature_params(&signature);
    validate_function_args(&params_list, &args_json)?;
    // 语义意图护栏同样覆盖编码函数调用参数
    semantic_intent_enforce(s, &format!("coded:{}", name.trim()),
                            &args_json)?;
    s.conn.execute(
      "INSERT INTO coded_function_calls VALUES(?1,?2,?3,?4,?5)",
      params![uuid::Uuid::new_v4().to_string(), name.trim(),
              "validated_not_executed",
              args_json.chars().take(500).collect::<String>(),
              now_ms()],
    ).map_err(|e| e.to_string())?;
    log_decision(s, "coded_function", "coded_function_invoked",
      &format!("编码函数 {} 调用校验通过（参数契约/哈希/意图）",
               name.trim()));
    coded_function_value(s, &format!(
      "编码函数 {} 调用校验通过并留痕；安全边界：本进程不执行\
       登记代码，实际执行需桌面运行时另行授权", name.trim()))
  })
}

// ---------- 6. 记忆空间长文本摘要（空间设置统一管理形态） ----------
// 团队记忆空间条目超长自动摘要入库：抽取式摘要（句频评分
// 选句保序）写入同空间，原条目标记已摘要不重复处理；
// 空间写入时（启用时）自动触发。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct MemorySpaceSummaryPolicy {
  pub enabled: bool,
  pub threshold_chars: i64,
  pub summary_chars: i64,
}
impl Default for MemorySpaceSummaryPolicy {
  fn default() -> Self {
    MemorySpaceSummaryPolicy { enabled: false,
      threshold_chars: 2000, summary_chars: 400 }
  }
}

/// 抽取式摘要（纯逻辑）：分句后按词频评分选句、保序拼接，
/// 结果（含前缀）不超过 max_chars+8。
pub fn summarize_text(text: &str, max_chars: usize) -> String {
  let trimmed = text.trim();
  if trimmed.chars().count() <= max_chars {
    return trimmed.to_string();
  }
  let mut sentences: Vec<String> = vec![];
  let mut cur = String::new();
  for ch in trimmed.chars() {
    cur.push(ch);
    if matches!(ch, '。' | '！' | '？' | '.' | '!' | '?' | '\n') {
      let s = cur.trim().to_string();
      if s.chars().count() >= 4 {
        sentences.push(s);
      }
      cur = String::new();
    }
  }
  let tail = cur.trim().to_string();
  if tail.chars().count() >= 4 {
    sentences.push(tail);
  }
  if sentences.is_empty() {
    return format!("【自动摘要】{}",
      trimmed.chars().take(max_chars).collect::<String>());
  }
  // 词频（ASCII 词 + 中文双字组近似）
  let mut freq: BTreeMap<String, i64> = BTreeMap::new();
  for sent in &sentences {
    for tok in sent.to_lowercase()
      .split(|c: char| !c.is_alphanumeric())
      .filter(|t| t.chars().count() >= 2)
    {
      *freq.entry(tok.to_string()).or_insert(0) += 1;
    }
  }
  let mut scored: Vec<(usize, f64)> = sentences.iter()
    .enumerate().map(|(i, sent)| {
      let score: i64 = sent.to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| t.chars().count() >= 2)
        .map(|t| freq.get(t).copied().unwrap_or(0)).sum();
      (i, score as f64
        / (sent.chars().count() as f64).sqrt().max(1.0))
    }).collect();
  scored.sort_by(|a, b| b.1.partial_cmp(&a.1)
    .unwrap_or(std::cmp::Ordering::Equal));
  let budget = max_chars.saturating_sub(6);
  let mut picked: Vec<usize> = vec![];
  let mut used = 0usize;
  for (i, _) in scored {
    let len = sentences[i].chars().count();
    if used + len <= budget || picked.is_empty() {
      picked.push(i);
      used += len;
    }
    if used >= budget {
      break;
    }
  }
  picked.sort_unstable();
  let body: String = picked.iter()
    .map(|i| sentences[*i].as_str()).collect::<Vec<_>>().join("");
  format!("【自动摘要】{}",
    body.chars().take(budget).collect::<String>())
}

fn memory_summary_policy(s: &Store) -> MemorySpaceSummaryPolicy {
  setting_json(s, "memory_space_summary_policy")
}

fn memory_summary_run(s: &Store, limit: i64) -> Result<i64, String> {
  let policy = memory_summary_policy(s);
  let mut targets = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT id,scope,title,content,source_goal_id FROM memories \
       WHERE scope LIKE 'space:%' \
       AND LENGTH(content)>?1 \
       AND title NOT LIKE '%（自动摘要）' \
       AND id NOT IN (SELECT memory_id FROM memory_summaries) \
       ORDER BY created_at_ms LIMIT ?2",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map(
      params![policy.threshold_chars.max(1), limit], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?,
            r.get::<_, String>(2)?, r.get::<_, String>(3)?,
            r.get::<_, String>(4)?))
      }).map_err(|e| e.to_string())?;
    for row in rows { targets.push(row.map_err(|e| e.to_string())?); }
  }
  let mut done = 0i64;
  for (id, scope, title, content, source_goal) in targets {
    let summary = summarize_text(
      &content, policy.summary_chars.clamp(50, 4000) as usize);
    s.conn.execute(
      "INSERT INTO memories VALUES(?1,?2,?3,?4,?5,?6)",
      params![uuid::Uuid::new_v4().to_string(), scope,
              format!("{}（自动摘要）",
                title.chars().take(60).collect::<String>()),
              summary, source_goal, now_ms()],
    ).map_err(|e| e.to_string())?;
    s.conn.execute(
      "INSERT INTO memory_summaries VALUES(?1,?2,?3,?4,?5,?6)",
      params![uuid::Uuid::new_v4().to_string(), id, scope,
              content.chars().count() as i64,
              summary.chars().count() as i64, now_ms()],
    ).map_err(|e| e.to_string())?;
    done += 1;
  }
  if done > 0 {
    log_decision(s, "memory_space_summary",
      "memory_space_summarized",
      &format!("记忆空间长文本自动摘要 {done} 条"));
  }
  Ok(done)
}

/// 空间写入后自动摘要（round20 团队记忆写入调用，启用时）。
pub(crate) fn memory_space_summary_auto(s: &Store) {
  if memory_summary_policy(s).enabled {
    let _ = memory_summary_run(s, 5);
  }
}

fn memory_summary_value(
  s: &Store, just_done: i64,
) -> Result<serde_json::Value, String> {
  let policy = memory_summary_policy(s);
  let mut items = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT scope,orig_chars,summary_chars,created_at_ms \
       FROM memory_summaries ORDER BY created_at_ms DESC LIMIT 15",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "scope": r.get::<_, String>(0)?,
        "origChars": r.get::<_, i64>(1)?,
        "summaryChars": r.get::<_, i64>(2)?,
        "createdAtMs": r.get::<_, i64>(3)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  }
  let pending: i64 = s.conn.query_row(
    "SELECT COUNT(*) FROM memories WHERE scope LIKE 'space:%' \
     AND LENGTH(content)>?1 \
     AND title NOT LIKE '%（自动摘要）' \
     AND id NOT IN (SELECT memory_id FROM memory_summaries)",
    params![policy.threshold_chars.max(1)], |r| r.get(0))
    .unwrap_or(0);
  Ok(serde_json::json!({
    "policy": policy, "items": items, "pending": pending,
    "note": if just_done > 0 {
      format!("本次自动摘要 {just_done} 条长文本入记忆空间，\
        仍有 {pending} 条超长待摘要")
    } else if policy.enabled {
      format!("长文本摘要已启用（超 {} 字自动摘要至约 {} 字，\
        空间写入时触发）：待摘要 {pending} 条，历史 {} 条",
        policy.threshold_chars, policy.summary_chars, items.len())
    } else {
      format!("长文本摘要未启用：记忆空间超 {} 字条目 {pending} 条\
        未摘要", policy.threshold_chars)
    },
  }))
}

#[tauri::command]
pub fn agentos_memory_space_summary_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| memory_summary_value(s, 0))
}

#[tauri::command]
pub fn agentos_memory_space_summary_set(
  app: AppHandle, policy: MemorySpaceSummaryPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "memory_space_summary_policy", &policy)?;
    memory_summary_value(s, 0)
  })
}

#[tauri::command]
pub fn agentos_memory_space_summary_run(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let done = memory_summary_run(s, 20)?;
    memory_summary_value(s, done)
  })
}

// ---------- 7. 护栏会话时间线（护栏会话记录形态） ----------
// 单目标护栏触发全记录时间线：护栏决策+目标事件+审批门
// 合并按时排序，按空闲间隔切分会话，分类计数，可导出
// 带哈希报告存产物。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GuardrailTimelinePolicy {
  pub enabled: bool,
  pub limit: i64,
  pub session_gap_min: i64,
}
impl Default for GuardrailTimelinePolicy {
  fn default() -> Self {
    GuardrailTimelinePolicy { enabled: false, limit: 100,
      session_gap_min: 30 }
  }
}

/// 会话切分（纯逻辑）：升序时间戳按空闲间隔分会话（从 1 起）。
pub fn sessionize(times: &[i64], gap_ms: i64) -> Vec<i64> {
  let mut out = vec![];
  let mut session = 1i64;
  let mut prev: Option<i64> = None;
  for t in times {
    if let Some(p) = prev {
      if t - p > gap_ms.max(1) {
        session += 1;
      }
    }
    out.push(session);
    prev = Some(*t);
  }
  out
}

pub fn timeline_category(action: &str) -> &'static str {
  if action.contains("block") || action.contains("denied")
    || action.contains("tampered") {
    "拦截"
  } else if action.contains("gate") || action.contains("hold")
    || action.contains("queued") {
    "挂门/排队"
  } else if action.contains("warn") || action.contains("alert")
    || action.contains("guard") {
    "报警/处置"
  } else {
    "留痕"
  }
}

fn timeline_policy(s: &Store) -> GuardrailTimelinePolicy {
  setting_json(s, "guardrail_timeline_policy")
}

fn timeline_entries(
  s: &Store, goal_id: &str, limit: i64,
) -> Result<Vec<(i64, String, String, String)>, String> {
  // (at_ms, source, action, detail)
  let mut entries = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT tool,action,detail,created_at_ms FROM tool_guard_log \
       ORDER BY created_at_ms DESC LIMIT ?1",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map(params![limit], |r| {
      Ok((r.get::<_, i64>(3)?, r.get::<_, String>(0)?,
          r.get::<_, String>(1)?, r.get::<_, String>(2)?))
    }).map_err(|e| e.to_string())?;
    for row in rows { entries.push(row.map_err(|e| e.to_string())?); }
  }
  if !goal_id.trim().is_empty() {
    let mut stmt = s.conn.prepare(
      "SELECT kind,payload,created_at_ms FROM events \
       WHERE goal_id=?1 ORDER BY seq DESC LIMIT ?2",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map(params![goal_id, limit], |r| {
      Ok((r.get::<_, i64>(2)?, "目标事件".to_string(),
          r.get::<_, String>(0)?,
          r.get::<_, String>(1)?.chars().take(200)
            .collect::<String>()))
    }).map_err(|e| e.to_string())?;
    for row in rows { entries.push(row.map_err(|e| e.to_string())?); }
    let mut stmt = s.conn.prepare(
      "SELECT title,status,created_at_ms FROM approval_gates \
       WHERE goal_id=?1 ORDER BY created_at_ms DESC LIMIT ?2",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map(params![goal_id, limit], |r| {
      Ok((r.get::<_, i64>(2)?, "审批门".to_string(),
          r.get::<_, String>(1)?, r.get::<_, String>(0)?))
    }).map_err(|e| e.to_string())?;
    for row in rows { entries.push(row.map_err(|e| e.to_string())?); }
  }
  entries.sort_by_key(|e| e.0);
  let keep = limit.clamp(1, 500) as usize;
  if entries.len() > keep {
    entries = entries.split_off(entries.len() - keep);
  }
  Ok(entries)
}

fn timeline_value(
  s: &Store, goal_id: &str, report: &str,
) -> Result<serde_json::Value, String> {
  let policy = timeline_policy(s);
  let entries = timeline_entries(s, goal_id, policy.limit)?;
  let times: Vec<i64> = entries.iter().map(|e| e.0).collect();
  let sessions = sessionize(
    &times, policy.session_gap_min.max(1) * 60_000);
  let session_count = sessions.last().copied().unwrap_or(0);
  let mut by_category: BTreeMap<String, i64> = BTreeMap::new();
  for e in &entries {
    *by_category.entry(timeline_category(&e.2).to_string())
      .or_insert(0) += 1;
  }
  let items: Vec<serde_json::Value> = entries.iter()
    .zip(sessions.iter()).rev().map(|(e, session)| {
      serde_json::json!({
        "atMs": e.0, "source": e.1, "action": e.2,
        "detail": e.3, "session": session,
        "category": timeline_category(&e.2),
      })
    }).collect();
  Ok(serde_json::json!({
    "policy": policy, "items": items,
    "sessionCount": session_count,
    "byCategory": by_category, "report": report,
    "note": if !report.is_empty() {
      "护栏会话时间线报告已导出（附哈希，存为目标产物）".to_string()
    } else if policy.enabled {
      format!("时间线 {} 条记录、{session_count} 个会话（空闲 \
        {} 分钟切分）{}", items.len(), policy.session_gap_min,
        if goal_id.trim().is_empty() {
          "；选中目标后合并其事件与审批门"
        } else { "，含选中目标事件与审批门" })
    } else {
      "护栏会话时间线未启用".to_string()
    },
  }))
}

#[tauri::command]
pub fn agentos_guardrail_timeline_get(
  app: AppHandle, goal_id: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| timeline_value(s, &goal_id, ""))
}

#[tauri::command]
pub fn agentos_guardrail_timeline_set(
  app: AppHandle, policy: GuardrailTimelinePolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "guardrail_timeline_policy", &policy)?;
    timeline_value(s, "", "")
  })
}

#[tauri::command]
pub fn agentos_guardrail_timeline_export(
  app: AppHandle, goal_id: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let policy = timeline_policy(s);
    let entries = timeline_entries(s, &goal_id, policy.limit)?;
    let times: Vec<i64> = entries.iter().map(|e| e.0).collect();
    let sessions = sessionize(
      &times, policy.session_gap_min.max(1) * 60_000);
    let mut report = "# 护栏会话时间线\n\n".to_string();
    let mut current = 0i64;
    for (e, session) in entries.iter().zip(sessions.iter()) {
      if *session != current {
        current = *session;
        report.push_str(&format!("\n## 会话 {current}\n\n"));
      }
      report.push_str(&format!(
        "- [{}] {} / {}：{}\n",
        timeline_category(&e.2), e.1, e.2, e.3));
    }
    let hash = super::round5::sha256_hex(&report);
    report.push_str(&format!("\n---\n报告哈希 sha256:{hash}\n"));
    s.conn.execute(
      "INSERT INTO guardrail_timeline_exports VALUES(?1,?2,?3,?4)",
      params![uuid::Uuid::new_v4().to_string(), goal_id, hash,
              now_ms()],
    ).map_err(|e| e.to_string())?;
    if !goal_id.trim().is_empty() {
      let _ = super::round7::artifact_save_in_store(
        s, &goal_id, "", "guardrail-timeline", &report,
        "护栏会话时间线");
    }
    log_decision(s, "guardrail_timeline",
      "guardrail_timeline_exported",
      &format!("护栏会话时间线导出 {} 条", entries.len()));
    timeline_value(s, &goal_id, &report)
  })
}


// ---------- §25-1. 轨迹级评估（trace evaluations 形态） ----------
// 整条目标轨迹评分而非只评最终答复：确定性代码评估器读
// 节点/轨迹/事件，计完成率、失败、重复步，产出结果标签
// （answered/escalated/refused/failed）与 0-1 分，失败封顶。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TraceEvalPolicy {
  pub enabled: bool,
  pub pass_score: f64,
}
impl Default for TraceEvalPolicy {
  fn default() -> Self {
    TraceEvalPolicy { enabled: false, pass_score: 0.7 }
  }
}

/// 轨迹结果标签（纯逻辑）。
pub fn trace_outcome(
  done: i64, failed: i64, awaiting: i64, total: i64,
) -> &'static str {
  if total == 0 {
    "empty"
  } else if awaiting > 0 {
    "escalated"
  } else if failed > 0 && done == 0 {
    "failed"
  } else if done == total {
    "answered"
  } else if failed > 0 {
    "partial"
  } else {
    "running"
  }
}

/// 轨迹分（纯逻辑）：完成率为主，失败/重复步扣分，
/// 有失败时封顶 0.6，结果钳制 0-1。
pub fn trace_score(
  done: i64, failed: i64, repeats: i64, total: i64,
) -> f64 {
  if total <= 0 {
    return 0.0;
  }
  let mut score = done as f64 / total as f64
    - 0.1 * failed as f64 - 0.05 * repeats as f64;
  if failed > 0 {
    score = score.min(0.6);
  }
  (score.clamp(0.0, 1.0) * 1000.0).round() / 1000.0
}

fn trace_eval_policy(s: &Store) -> TraceEvalPolicy {
  setting_json(s, "trace_eval_policy")
}

fn trace_eval_run(
  s: &Store, goal_id: &str,
) -> Result<serde_json::Value, String> {
  if goal_id.trim().is_empty() {
    return Err("请先选中要评估的目标".into());
  }
  let (total, done, failed, awaiting): (i64, i64, i64, i64) =
    s.conn.query_row(
      "SELECT COUNT(*),\
       SUM(status='done'),SUM(status='failed'),\
       SUM(status='awaiting_approval') \
       FROM task_nodes WHERE goal_id=?1",
      params![goal_id], |r| {
        Ok((r.get(0)?, r.get::<_, Option<i64>>(1)?.unwrap_or(0),
            r.get::<_, Option<i64>>(2)?.unwrap_or(0),
            r.get::<_, Option<i64>>(3)?.unwrap_or(0)))
      }).map_err(|e| e.to_string())?;
  let repeats: i64 = s.conn.query_row(
    "SELECT COALESCE(SUM(c-1),0) FROM \
     (SELECT COUNT(*) c FROM node_traces WHERE owner_id=?1 \
      GROUP BY node_title HAVING c>1)",
    params![goal_id], |r| r.get(0)).unwrap_or(0);
  let guard_hits: i64 = count(s,
    "SELECT COUNT(*) FROM tool_guard_log");
  let score = trace_score(done, failed, repeats, total);
  let outcome = trace_outcome(done, failed, awaiting, total);
  let policy = trace_eval_policy(s);
  s.conn.execute(
    "INSERT INTO trace_evals VALUES(?1,?2,?3,?4,?5,?6,?7)",
    params![uuid::Uuid::new_v4().to_string(), goal_id, score,
            outcome, total, failed, now_ms()],
  ).map_err(|e| e.to_string())?;
  log_decision(s, "trace_eval", "trace_evaluated",
    &format!("目标 {goal_id} 轨迹评估 {score}（{outcome}，\
      节点 {done}/{total}，失败 {failed}，重复步 {repeats}）"));
  Ok(serde_json::json!({
    "goalId": goal_id, "score": score, "outcome": outcome,
    "total": total, "done": done, "failed": failed,
    "awaiting": awaiting, "repeats": repeats,
    "guardHitsTotal": guard_hits,
    "passed": score >= policy.pass_score,
  }))
}

fn trace_eval_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy = trace_eval_policy(s);
  let mut items = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT goal_id,score,outcome,total,failed,created_at_ms \
       FROM trace_evals ORDER BY created_at_ms DESC LIMIT 15",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "goalId": r.get::<_, String>(0)?,
        "score": r.get::<_, f64>(1)?,
        "outcome": r.get::<_, String>(2)?,
        "total": r.get::<_, i64>(3)?,
        "failed": r.get::<_, i64>(4)?,
        "createdAtMs": r.get::<_, i64>(5)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  }
  Ok(serde_json::json!({
    "policy": policy, "items": items, "last": last,
    "note": match &last {
      Some(v) => format!(
        "轨迹评估完成：分 {}（{}），节点 {}/{}，失败 {}，\
         重复步 {}，{}",
        v["score"], v["outcome"].as_str().unwrap_or(""),
        v["done"], v["total"], v["failed"], v["repeats"],
        if v["passed"].as_bool().unwrap_or(false) {
          "达通过线"
        } else { "未达通过线" }),
      None if policy.enabled => format!(
        "轨迹级评估已启用（通过线 {}）：选中目标后评估整条\
         轨迹，历史 {} 次", policy.pass_score, items.len()),
      None => "轨迹级评估未启用".to_string(),
    },
  }))
}

#[tauri::command]
pub fn agentos_trace_eval_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| trace_eval_value(s, None))
}

#[tauri::command]
pub fn agentos_trace_eval_set(
  app: AppHandle, policy: TraceEvalPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "trace_eval_policy", &policy)?;
    trace_eval_value(s, None)
  })
}

#[tauri::command]
pub fn agentos_trace_eval_run(
  app: AppHandle, goal_id: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = trace_eval_run(s, &goal_id)?;
    trace_eval_value(s, Some(last))
  })
}

// ---------- §25-2. 成本效率分（cost efficiency 形态） ----------
// 成本对结果计分：效率分=(基线成本×结果分)/实际成本，
// 封顶 2.0；按节点类型做 span 级成本归因，贵而无果显形。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CostEfficiencyPolicy {
  pub enabled: bool,
  pub baseline_cost: f64,
}
impl Default for CostEfficiencyPolicy {
  fn default() -> Self {
    CostEfficiencyPolicy { enabled: false, baseline_cost: 1.0 }
  }
}

/// 成本效率分（纯逻辑）：封顶 2.0，实际成本为 0 时按
/// 结果分×2 计（无成本完成最优）。
pub fn efficiency_score(
  baseline: f64, outcome: f64, actual: f64,
) -> f64 {
  let outcome = outcome.clamp(0.0, 1.0);
  let score = if actual <= 0.0 {
    outcome * 2.0
  } else {
    baseline.max(0.0) * outcome / actual
  };
  (score.min(2.0) * 1000.0).round() / 1000.0
}

fn cost_efficiency_policy(s: &Store) -> CostEfficiencyPolicy {
  setting_json(s, "cost_efficiency_policy")
}

fn cost_efficiency_value(
  s: &Store, goal_id: &str, computed: bool,
) -> Result<serde_json::Value, String> {
  let policy = cost_efficiency_policy(s);
  let mut by_kind = vec![];
  let (mut actual, mut outcome) = (0.0f64, 0.0f64);
  if !goal_id.trim().is_empty() {
    let mut stmt = s.conn.prepare(
      "SELECT kind,COUNT(*),COALESCE(SUM(cost),0),\
       SUM(status='done') FROM task_nodes WHERE goal_id=?1 \
       GROUP BY kind ORDER BY SUM(cost) DESC",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map(params![goal_id], |r| {
      Ok(serde_json::json!({
        "kind": r.get::<_, String>(0)?,
        "nodes": r.get::<_, i64>(1)?,
        "cost": r.get::<_, f64>(2)?,
        "done": r.get::<_, Option<i64>>(3)?.unwrap_or(0),
      }))
    }).map_err(|e| e.to_string())?;
    let mut total_nodes = 0i64;
    let mut done_nodes = 0i64;
    for row in rows {
      let row = row.map_err(|e| e.to_string())?;
      actual += row["cost"].as_f64().unwrap_or(0.0);
      total_nodes += row["nodes"].as_i64().unwrap_or(0);
      done_nodes += row["done"].as_i64().unwrap_or(0);
      by_kind.push(row);
    }
    if total_nodes > 0 {
      outcome = done_nodes as f64 / total_nodes as f64;
    }
    if computed {
      let score = efficiency_score(
        policy.baseline_cost, outcome, actual);
      s.conn.execute(
        "INSERT INTO cost_efficiency_reports \
         VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), goal_id, score,
                actual, outcome, now_ms()],
      ).map_err(|e| e.to_string())?;
      log_decision(s, "cost_efficiency", "cost_efficiency_scored",
        &format!("目标 {goal_id} 成本效率分 {score}（实际 \
          {actual:.2}，结果分 {outcome:.2}）"));
    }
  }
  let score = efficiency_score(policy.baseline_cost, outcome, actual);
  let mut history = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT goal_id,score,actual_cost,outcome,created_at_ms \
       FROM cost_efficiency_reports \
       ORDER BY created_at_ms DESC LIMIT 10",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "goalId": r.get::<_, String>(0)?,
        "score": r.get::<_, f64>(1)?,
        "actualCost": r.get::<_, f64>(2)?,
        "outcome": r.get::<_, f64>(3)?,
        "createdAtMs": r.get::<_, i64>(4)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { history.push(row.map_err(|e| e.to_string())?); }
  }
  Ok(serde_json::json!({
    "policy": policy, "byKind": by_kind, "score": score,
    "actualCost": (actual * 100.0).round() / 100.0,
    "outcome": (outcome * 1000.0).round() / 1000.0,
    "history": history,
    "note": if goal_id.trim().is_empty() {
      "选中目标后按节点类型归因成本并计算效率分".to_string()
    } else {
      format!("成本效率分 {score}（基线 {}×结果 {outcome:.2}\
        /实际 {actual:.2}，封顶 2.0）{}",
        policy.baseline_cost,
        if score >= 1.0 { "：优于基线" }
        else if outcome == 0.0 { "：尚无完成节点，成本未产出结果" }
        else { "：贵于基线，查下方类型归因" })
    },
  }))
}

#[tauri::command]
pub fn agentos_cost_efficiency_get(
  app: AppHandle, goal_id: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| cost_efficiency_value(s, &goal_id, false))
}

#[tauri::command]
pub fn agentos_cost_efficiency_set(
  app: AppHandle, policy: CostEfficiencyPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "cost_efficiency_policy", &policy)?;
    cost_efficiency_value(s, "", false)
  })
}

#[tauri::command]
pub fn agentos_cost_efficiency_run(
  app: AppHandle, goal_id: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| cost_efficiency_value(s, &goal_id, true))
}

// ---------- §25-3. 有状态护栏（stateful guardrails 形态） ----------
// 不孤立判定单条调用：结合会话窗口内护栏历史累计风险，
// 多轮渐进式试探（单条都不触发、累计显形）在窗口内达
// 阈值时处置；接工具闸口全路径。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct StatefulGuardPolicy {
  pub enabled: bool,
  pub action: String, // warn | block
  pub window_min: i64,
  pub risk_threshold: i64,
}
impl Default for StatefulGuardPolicy {
  fn default() -> Self {
    StatefulGuardPolicy { enabled: false, action: "warn".into(),
      window_min: 30, risk_threshold: 10 }
  }
}

/// 会话累计风险（纯逻辑）：拦截权重最高，挂门/报警次之，
/// 普通留痕不计；自身记录不计避免自激。
pub fn session_risk(actions: &[String]) -> i64 {
  actions.iter().map(|a| {
    if a.contains("stateful_guard") {
      0
    } else if a.contains("block") || a.contains("denied")
      || a.contains("tampered") {
      3
    } else if a.contains("gate") || a.contains("hold")
      || a.contains("guard") || a.contains("warn") {
      2
    } else if a.contains("alert") || a.contains("queued") {
      1
    } else {
      0
    }
  }).sum()
}

fn stateful_guard_policy(s: &Store) -> StatefulGuardPolicy {
  setting_json(s, "stateful_guard_policy")
}

fn recent_guard_actions(
  s: &Store, window_min: i64,
) -> Vec<String> {
  let since = now_ms() - window_min.max(1) * 60_000;
  let mut actions = vec![];
  if let Ok(mut stmt) = s.conn.prepare(
    "SELECT action FROM tool_guard_log WHERE created_at_ms>=?1 \
     ORDER BY created_at_ms DESC LIMIT 500",
  ) {
    if let Ok(rows) = stmt.query_map(params![since], |r| {
      r.get::<_, String>(0)
    }) {
      for row in rows.flatten() {
        actions.push(row);
      }
    }
  }
  actions
}

/// 工具闸口（round12 enforce_tool_call 调用）：窗口累计
/// 风险达阈值时按 action 处置当前调用。
pub(crate) fn stateful_guard_enforce(
  s: &Store, tool: &str,
) -> Result<(), String> {
  let policy = stateful_guard_policy(s);
  if !policy.enabled {
    return Ok(());
  }
  let risk = session_risk(
    &recent_guard_actions(s, policy.window_min));
  if risk < policy.risk_threshold.max(1) {
    return Ok(());
  }
  let _ = s.conn.execute(
    "INSERT INTO stateful_guard_scans VALUES(?1,?2,?3,?4,?5)",
    params![uuid::Uuid::new_v4().to_string(), tool, risk,
            policy.action, now_ms()]);
  log_decision(s, tool, "stateful_guard",
    &format!("会话窗口 {} 分钟累计风险 {risk} 达阈值 {}，处置 {}",
             policy.window_min, policy.risk_threshold,
             policy.action));
  if policy.action == "block" {
    Err(format!(
      "有状态护栏拦截：会话窗口累计风险 {risk} 已达阈值 {}，\
       {tool} 暂被阻止（窗口滑过或在有状态护栏卡片调整）",
      policy.risk_threshold))
  } else {
    Ok(())
  }
}

fn stateful_guard_value(
  s: &Store,
) -> Result<serde_json::Value, String> {
  let policy = stateful_guard_policy(s);
  let actions = recent_guard_actions(s, policy.window_min);
  let risk = session_risk(&actions);
  let mut scans = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT tool,risk,action,created_at_ms \
       FROM stateful_guard_scans \
       ORDER BY created_at_ms DESC LIMIT 10",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "tool": r.get::<_, String>(0)?,
        "risk": r.get::<_, i64>(1)?,
        "action": r.get::<_, String>(2)?,
        "createdAtMs": r.get::<_, i64>(3)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { scans.push(row.map_err(|e| e.to_string())?); }
  }
  Ok(serde_json::json!({
    "policy": policy, "risk": risk, "scans": scans,
    "windowEvents": actions.len(),
    "note": if !policy.enabled {
      format!("有状态护栏未启用（当前窗口累计风险 {risk}，仅供参考）")
    } else if risk >= policy.risk_threshold.max(1) {
      format!("会话累计风险 {risk} 已达阈值 {}：后续工具调用将按 \
        {} 处置，直至窗口滑过", policy.risk_threshold, policy.action)
    } else {
      format!("有状态护栏已启用：窗口 {} 分钟累计风险 \
        {risk}/{}，多轮渐进试探累计显形",
        policy.window_min, policy.risk_threshold)
    },
  }))
}

#[tauri::command]
pub fn agentos_stateful_guard_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, stateful_guard_value)
}

#[tauri::command]
pub fn agentos_stateful_guard_set(
  app: AppHandle, policy: StatefulGuardPolicy,
) -> Result<serde_json::Value, String> {
  if !matches!(policy.action.as_str(), "warn" | "block") {
    return Err("处置只能是 warn/block".into());
  }
  with_store(&app, |s| {
    setting_json_set(s, "stateful_guard_policy", &policy)?;
    stateful_guard_value(s)
  })
}

#[tauri::command]
pub fn agentos_stateful_guard_scan(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let value = stateful_guard_value(s)?;
    log_decision(s, "stateful_guard", "stateful_guard_scanned",
      &format!("有状态护栏扫描：窗口累计风险 {}",
               value["risk"].as_i64().unwrap_or(0)));
    stateful_guard_value(s)
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn deferred_window_and_savings() {
    // 折扣窗 0:00-6:00
    assert!(in_discount_window(120, 0, 360));
    assert!(!in_discount_window(600, 0, 360));
    // 跨午夜 22:00-6:00
    assert!(in_discount_window(1380, 1320, 360));
    assert!(in_discount_window(60, 1320, 360));
    assert!(!in_discount_window(720, 1320, 360));
    assert!(in_discount_window(720, 0, 0)); // 全天
    // epoch 0 = UTC 00:00，tz+480 → 本地 08:00，窗 0-6 外，
    // 延至次日 0:00 = +16h
    let run = next_run_after(0, 0, 360, 480, 24);
    assert_eq!(run, 16 * 3600 * 1000);
    // 等待超上限不延迟
    assert_eq!(next_run_after(0, 0, 360, 480, 8), 0);
    // 窗内立即
    assert_eq!(next_run_after(0, 0, 360, 0, 24), 0);
    assert_eq!(est_savings(10.0, 50.0, true), 5.0);
    assert_eq!(est_savings(10.0, 50.0, false), 0.0);
  }

  #[test]
  fn audit_trace_nearest_alignment() {
    assert_eq!(nearest_index(&[100, 500, 900], 620), Some(1));
    assert_eq!(nearest_index(&[100, 500], 100), Some(0));
    assert_eq!(nearest_index(&[], 100), None);
    let s = Store::open_memory().unwrap();
    s.conn.execute(
      "INSERT INTO goals VALUES('g','目标甲','in','peer','running',0,0,0)",
      []).unwrap();
    let now = now_ms();
    s.conn.execute(
      "INSERT INTO node_traces VALUES('t1','goal','g','n1','节点甲',\
       'task','done',?1,?1,100,'','',0,'')", params![now]).unwrap();
    log_decision(&s, "file_write", "allowlist_block", "拦截写入");
    let items = audit_trace_locate(&s, "allowlist").unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["goalTitle"], "目标甲");
    assert_eq!(items[0]["nodeTitle"], "节点甲");
  }

  #[test]
  fn context_package_roundtrip_and_tamper() {
    let s = Store::open_memory().unwrap();
    s.conn.execute(
      "INSERT INTO goals VALUES('g','目标甲','输入','peer','running',0,0,0)",
      []).unwrap();
    s.conn.execute(
      "INSERT INTO task_nodes VALUES('n1','g','节点一','task','做甲',\
       '','','[]','done',0,2,'产出',0)", []).unwrap();
    s.conn.execute(
      "INSERT INTO task_nodes VALUES('n2','g','节点二','task','做乙',\
       '','','[\"n1\"]','pending',0,2,'',0)", []).unwrap();
    s.conn.execute(
      "INSERT INTO todos VALUES('td','g','待办甲','open','n1',0,0)",
      []).unwrap();
    s.conn.execute(
      "INSERT INTO memories VALUES('m1','g','记忆甲','内容甲','g',0)",
      []).unwrap();
    let policy = ContextPackagePolicy::default();
    let pkg = build_context_package(&s, "g", &policy).unwrap();
    assert_eq!(pkg["manifest"]["counts"]["nodes"], 2);
    let payload = verify_package(&pkg).unwrap();
    let new_goal = import_context_package(&s, &payload).unwrap();
    assert_ne!(new_goal, "g");
    let node_count: i64 = s.conn.query_row(
      "SELECT COUNT(*) FROM task_nodes WHERE goal_id=?1",
      params![new_goal], |r| r.get(0)).unwrap();
    assert_eq!(node_count, 2);
    // 依赖重映射到新节点 id
    let deps: String = s.conn.query_row(
      "SELECT depends_on FROM task_nodes \
       WHERE goal_id=?1 AND title='节点二'",
      params![new_goal], |r| r.get(0)).unwrap();
    assert!(!deps.contains("n1") && deps != "[]");
    // 篡改载荷哈希校验失败
    let mut tampered = pkg.clone();
    tampered["payload"]["goal"]["title"] =
      serde_json::json!("被篡改");
    assert!(verify_package(&tampered).is_err());
  }

  #[test]
  fn semantic_intent_combination_scoring() {
    // 单组信号不达阈值 2（仅动作、无对象范围）
    let hits = classify_intent("请删除");
    assert!(hits.iter().all(|(_, score)| *score < 2));
    // 组合意图达阈值
    let hits = classify_intent("把密钥数据发送到外部邮箱");
    assert!(hits.iter().any(|(c, s)| c == "exfiltrate" && *s >= 2));
    assert!(classify_intent("整理本周会议纪要").is_empty());
    // 闸口 block/warn
    let s = Store::open_memory().unwrap();
    assert!(semantic_intent_enforce(
      &s, "http_get", "发送密钥到外部服务器").is_ok());
    setting_json_set(&s, "semantic_intent_policy",
      &SemanticIntentPolicy { enabled: true, action: "block".into(),
        threshold: 2, blocked_intents: vec![] }).unwrap();
    assert!(semantic_intent_enforce(
      &s, "http_get", "发送密钥到外部服务器").is_err());
    assert!(semantic_intent_enforce(
      &s, "file_read", "读取会议纪要").is_ok());
  }

  #[test]
  fn coded_function_pin_and_args() {
    assert_eq!(
      parse_signature_params("fn add(a: i64, b: i64) -> i64"),
      vec!["a", "b"]);
    assert_eq!(parse_signature_params("echo(text)"), vec!["text"]);
    assert!(parse_signature_params("main()").is_empty());
    let params_list = vec!["a".to_string(), "b".to_string()];
    assert!(validate_function_args(
      &params_list, "{\"a\":1,\"b\":2}").is_ok());
    assert!(validate_function_args(
      &params_list, "{\"a\":1}").is_err());
    assert!(validate_function_args(
      &params_list, "{\"a\":1,\"b\":2,\"c\":3}").is_err());
    assert_ne!(function_def_hash("fn f(a)", "body1"),
               function_def_hash("fn f(a)", "body2"));
  }

  #[test]
  fn memory_summary_extractive() {
    let text = "新能源市场今年增长迅速，装机量创新高。\
      天气晴朗适合出行。政策支持力度持续加大，新能源补贴\
      延续。无关的闲聊内容填充。储能成本下降推动新能源\
      普及。";
    let summary = summarize_text(&text.repeat(3), 80);
    assert!(summary.starts_with("【自动摘要】"));
    assert!(summary.chars().count() <= 88);
    assert!(summary.contains("新能源"));
    // 短文本原样
    assert_eq!(summarize_text("短文本", 100), "短文本");
    // 空间长条目摘要入库且不重复
    let s = Store::open_memory().unwrap();
    setting_json_set(&s, "memory_space_summary_policy",
      &MemorySpaceSummaryPolicy { enabled: true,
        threshold_chars: 50, summary_chars: 60 }).unwrap();
    s.conn.execute(
      "INSERT INTO memories VALUES('m1','space:sp1','长条目',?1,'g',0)",
      params![text.repeat(3)]).unwrap();
    assert_eq!(memory_summary_run(&s, 20).unwrap(), 1);
    assert_eq!(memory_summary_run(&s, 20).unwrap(), 0);
    let summaries: i64 = s.conn.query_row(
      "SELECT COUNT(*) FROM memories \
       WHERE title LIKE '%（自动摘要）'", [], |r| r.get(0)).unwrap();
    assert_eq!(summaries, 1);
  }

  #[test]
  fn guardrail_timeline_sessions() {
    let gap = 30 * 60_000;
    assert_eq!(sessionize(&[0, 60_000, 120_000], gap),
               vec![1, 1, 1]);
    assert_eq!(sessionize(&[0, 60_000, 60_000 + gap + 1], gap),
               vec![1, 1, 2]);
    assert!(sessionize(&[], gap).is_empty());
    assert_eq!(timeline_category("allowlist_block"), "拦截");
    assert_eq!(timeline_category("deferred_queued"), "挂门/排队");
    assert_eq!(timeline_category("semantic_intent_guard"),
               "报警/处置");
    let s = Store::open_memory().unwrap();
    log_decision(&s, "file_read", "file_content_guard", "命中");
    let value = timeline_value(&s, "", "").unwrap();
    assert_eq!(value["items"].as_array().unwrap().len(), 1);
    assert_eq!(value["sessionCount"], 1);
  }

  #[test]
  fn trace_eval_outcome_and_score() {
    assert_eq!(trace_outcome(3, 0, 0, 3), "answered");
    assert_eq!(trace_outcome(1, 0, 1, 3), "escalated");
    assert_eq!(trace_outcome(0, 2, 0, 2), "failed");
    assert_eq!(trace_outcome(2, 1, 0, 3), "partial");
    assert_eq!(trace_score(3, 0, 0, 3), 1.0);
    assert!(trace_score(9, 1, 0, 10) <= 0.6); // 失败封顶
    assert_eq!(trace_score(0, 0, 0, 0), 0.0);
    let s = Store::open_memory().unwrap();
    s.conn.execute(
      "INSERT INTO goals VALUES('g','目标','in','peer','running',0,0,0)",
      []).unwrap();
    s.conn.execute(
      "INSERT INTO task_nodes VALUES('n1','g','节点','task','p',       '','','[]','done',0,2,'产出',0)", []).unwrap();
    let v = trace_eval_run(&s, "g").unwrap();
    assert_eq!(v["outcome"], "answered");
    assert_eq!(v["score"], 1.0);
  }

  #[test]
  fn cost_efficiency_scoring() {
    assert_eq!(efficiency_score(1.0, 1.0, 0.5), 2.0); // 封顶
    assert_eq!(efficiency_score(1.0, 0.5, 1.0), 0.5);
    assert_eq!(efficiency_score(1.0, 0.0, 3.0), 0.0);
    assert_eq!(efficiency_score(1.0, 1.0, 0.0), 2.0);
    let s = Store::open_memory().unwrap();
    s.conn.execute(
      "INSERT INTO goals VALUES('g','目标','in','peer','running',0,0,0)",
      []).unwrap();
    s.conn.execute(
      "INSERT INTO task_nodes VALUES('n1','g','节点','task','p',       '','','[]','done',0,2,'产出',0.25)", []).unwrap();
    let v = cost_efficiency_value(&s, "g", true).unwrap();
    assert_eq!(v["score"], 2.0);
    assert_eq!(v["byKind"][0]["kind"], "task");
  }

  #[test]
  fn stateful_guard_cumulative_risk() {
    let actions = vec!["allowlist_block".to_string(),
      "file_content_guard".to_string(),
      "stateful_guard".to_string(),
      "precedent_recorded".to_string()];
    assert_eq!(session_risk(&actions), 5);
    assert_eq!(session_risk(&[]), 0);
    let s = Store::open_memory().unwrap();
    // 未启用放行
    assert!(stateful_guard_enforce(&s, "file_read").is_ok());
    setting_json_set(&s, "stateful_guard_policy",
      &StatefulGuardPolicy { enabled: true, action: "block".into(),
        window_min: 30, risk_threshold: 5 }).unwrap();
    log_decision(&s, "file_write", "allowlist_block", "拦截");
    log_decision(&s, "file_read", "file_content_guard", "命中");
    // 累计 3+2=5 达阈值拦截
    assert!(stateful_guard_enforce(&s, "file_read").is_err());
    // 自身记录不自激：风险不变
    assert_eq!(session_risk(&recent_guard_actions(&s, 30)), 5);
  }
}
