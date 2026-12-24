//! 第二十六轮（2026-12-24，§29 候选 4-10 七项 + §30 候选
//! 1-3 三项）：护栏评估点分维、记忆遗忘传播验证、事故关联
//! 一键关闭、全会话评估、应用发布包、护栏延迟指标、语义
//! 治理政策、护栏四效果、用户意图一致性检查、护栏检查
//! 成本预算。只借功能形态（评估点三处分维、删除后检索
//! 验证、失败轨迹关联批量关闭、整段会话打分回归、agent+
//! 知识+房间打包清单、延迟 p50/p95/超时率、意图/上下文
//! 政策、四种护栏效果、意图双检、护栏成本入预算），不复制
//! 外部代码；新命令同步 lib.rs/build.rs/capabilities 三处。
//! 多为登记/扫描/审计台账；语义政策为规则化意图标签匹配
//! （非真语义模型，明示）；应用发布包只登记/导出/校验清单
//! 不真安装；护栏延迟以登记样本聚合（现有日志无延迟字段）。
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

/// 工具名模式匹配（纯逻辑）：空/* 全通，尾 * 前缀，其余精确。
pub fn tool_matches(pattern: &str, tool: &str) -> bool {
  let p = pattern.trim();
  if p.is_empty() || p == "*" { return true; }
  if let Some(prefix) = p.strip_suffix('*') {
    return tool.starts_with(prefix);
  }
  p == tool
}

// ---------- §29-4 护栏评估点分维（eval point 形态） ----------
// 登记护栏跑在进程内 in_process / Gate 服务 gate / LLM 网关
// gateway 哪一处，按评估点×类别查覆盖盲区：某类别在某评估
// 点无人跑即盲区（如网关层无 PII 护栏，绕过进程内即漏检）。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct EvalPointPolicy {
  pub enabled: bool,
}
impl Default for EvalPointPolicy {
  fn default() -> Self { EvalPointPolicy { enabled: false } }
}

pub const EVAL_POINTS: [&str; 3] = ["in_process", "gate", "gateway"];

/// 评估点归一（纯逻辑）。
pub fn normalize_eval_point(raw: &str) -> &'static str {
  match raw.trim() {
    "gate" => "gate",
    "gateway" => "gateway",
    _ => "in_process",
  }
}

/// 覆盖盲区（纯逻辑）：按类别查三处评估点是否都有护栏。
pub fn evalpoint_gaps(
  entries: &[(String, String, String)], // (name, category, point)
) -> Vec<String> {
  let mut cats: Vec<String> = vec![];
  for (_, c, _) in entries {
    if !cats.contains(c) { cats.push(c.clone()); }
  }
  let mut gaps = vec![];
  for cat in &cats {
    for point in EVAL_POINTS {
      let covered = entries.iter().any(|(_, c, p)|
        c == cat && normalize_eval_point(p) == point);
      if !covered {
        gaps.push(format!("类别 {cat} 在评估点 {point} 无护栏（盲区）"));
      }
    }
  }
  gaps
}

fn evalpoint_policy(s: &Store) -> EvalPointPolicy {
  setting_json(s, "guardrail_evalpoint_policy")
}

fn evalpoint_entries(
  s: &Store,
) -> Result<Vec<(String, String, String)>, String> {
  let mut out = vec![];
  let mut stmt = s.conn.prepare(
    "SELECT name,category,point FROM guardrail_evalpoints \
     ORDER BY updated_at_ms DESC LIMIT 60",
  ).map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| {
    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?,
        r.get::<_, String>(2)?))
  }).map_err(|e| e.to_string())?;
  for row in rows { out.push(row.map_err(|e| e.to_string())?); }
  Ok(out)
}

fn evalpoint_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy = evalpoint_policy(s);
  let entries = evalpoint_entries(s)?;
  let gaps = evalpoint_gaps(&entries);
  let items: Vec<serde_json::Value> = entries.iter().map(|(n, c, p)|
    serde_json::json!({ "name": n, "category": c, "point": p })
  ).collect();
  // 与既有护栏范围登记交叉提示：范围表有而评估点表无的护栏
  let unregistered = count(s,
    "SELECT COUNT(*) FROM guardrail_scopes gs WHERE NOT EXISTS \
     (SELECT 1 FROM guardrail_evalpoints ge WHERE ge.name=gs.name)");
  Ok(serde_json::json!({
    "policy": policy, "items": items, "gaps": gaps,
    "unregistered": unregistered, "last": last,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "护栏评估点分维已启用：{} 个护栏登记评估点，盲区 {} 个{}{}",
        items.len(), gaps.len(),
        if gaps.is_empty() { String::new() }
        else { format!("：{}", gaps.join("；")) },
        if unregistered > 0 {
          format!("；另有 {unregistered} 个已登记范围的护栏未登记评估点")
        } else { String::new() }),
      None => "护栏评估点分维未启用".to_string(),
    },
  }))
}

fn evalpoint_manage(
  s: &Store, action: &str, name: &str, category: &str,
  point: &str,
) -> Result<serde_json::Value, String> {
  match action {
    "register" => {
      if name.trim().is_empty() {
        return Err("护栏名不能为空".into());
      }
      let point = normalize_eval_point(point);
      let category = if category.trim().is_empty() {
        "general"
      } else { category.trim() };
      s.conn.execute(
        "INSERT INTO guardrail_evalpoints VALUES(?1,?2,?3,?4) \
         ON CONFLICT(name) DO UPDATE SET category=?2, point=?3, \
         updated_at_ms=?4",
        params![name, category, point, now_ms()],
      ).map_err(|e| e.to_string())?;
      log_decision(s, "guardrail_evalpoint", "register",
        &format!("护栏 {name}（{category}）评估点登记为 {point}"));
      Ok(serde_json::json!({ "note": format!(
        "已登记护栏 {name}（类别 {category}）跑在评估点 {point}") }))
    }
    "scan" => {
      let entries = evalpoint_entries(s)?;
      let gaps = evalpoint_gaps(&entries);
      if !gaps.is_empty() {
        log_decision(s, "guardrail_evalpoint", "blind_spots",
          &gaps.join("；"));
      }
      Ok(serde_json::json!({ "gaps": gaps.len(), "note": format!(
        "评估点覆盖扫描：{} 个护栏，盲区 {} 个{}",
        entries.len(), gaps.len(),
        if gaps.is_empty() { "，三处评估点全覆盖".to_string() }
        else { format!("：\n{}", gaps.join("\n")) }) }))
    }
    _ => Err("action 须为 register 或 scan".into()),
  }
}

#[tauri::command]
pub fn agentos_guardrail_evalpoint_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| evalpoint_value(s, None))
}

#[tauri::command]
pub fn agentos_guardrail_evalpoint_set(
  app: AppHandle, policy: EvalPointPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "guardrail_evalpoint_policy", &policy)?;
    evalpoint_value(s, None)
  })
}

#[tauri::command]
pub fn agentos_guardrail_evalpoint_manage(
  app: AppHandle, action: String, name: String,
  category: String, point: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = evalpoint_manage(s, &action, &name, &category, &point)?;
    evalpoint_value(s, Some(last))
  })
}

// ---------- §29-5 记忆遗忘传播验证（forget propagation 形态） ----------
// 删除记忆后验证检索不再返回：查 memories 表与知识库
// collection=memory 同步副本（文档+分块）是否还有残留，
// 传播不完整显形并留痕。purge_verify 先删三处再验证。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ForgetVerifyPolicy {
  pub enabled: bool,
}
impl Default for ForgetVerifyPolicy {
  fn default() -> Self { ForgetVerifyPolicy { enabled: false } }
}

/// 遗忘完整性判定（纯逻辑）：三处残留皆零才算传播完整。
pub fn forget_verdict(
  mem_remaining: i64, kb_remaining: i64, chunk_hits: i64,
) -> (bool, String) {
  let complete = mem_remaining == 0 && kb_remaining == 0
    && chunk_hits == 0;
  let detail = if complete {
    "memories/知识库副本/分块三处均无残留，检索不再返回".to_string()
  } else {
    format!("传播不完整：memories 残留 {mem_remaining}、\
      知识库副本残留 {kb_remaining}、分块命中 {chunk_hits}")
  };
  (complete, detail)
}

fn forget_policy(s: &Store) -> ForgetVerifyPolicy {
  setting_json(s, "memory_forget_verify_policy")
}

fn forget_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy = forget_policy(s);
  let mut items = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT title,complete,detail,created_at_ms \
       FROM memory_forget_verifications \
       ORDER BY created_at_ms DESC LIMIT 10",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "title": r.get::<_, String>(0)?,
        "complete": r.get::<_, i64>(1)? != 0,
        "detail": r.get::<_, String>(2)?,
        "createdAtMs": r.get::<_, i64>(3)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  }
  let incomplete = count(s,
    "SELECT COUNT(*) FROM memory_forget_verifications \
     WHERE complete=0");
  Ok(serde_json::json!({
    "policy": policy, "items": items, "incomplete": incomplete,
    "last": last,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "记忆遗忘传播验证已启用：历史验证 {} 条，传播不完整 {} 条",
        items.len(), incomplete),
      None => "记忆遗忘传播验证未启用".to_string(),
    },
  }))
}

/// 按 id/标题定位残留计数（memories、kb 副本、kb 分块）。
fn forget_residuals(
  s: &Store, memory_id: &str, title: &str,
) -> (i64, i64, i64) {
  let mem = s.conn.query_row(
    "SELECT COUNT(*) FROM memories WHERE (?1<>'' AND id=?1) \
     OR (?2<>'' AND title=?2)",
    params![memory_id, title], |r| r.get::<_, i64>(0)).unwrap_or(0);
  let kb_name = format!("记忆：{title}");
  let kb = s.conn.query_row(
    "SELECT COUNT(*) FROM kb_docs WHERE collection='memory' \
     AND name=?1",
    params![kb_name], |r| r.get::<_, i64>(0)).unwrap_or(0);
  let chunks = s.conn.query_row(
    "SELECT COUNT(*) FROM kb_chunks c JOIN kb_docs d \
     ON d.id=c.doc_id WHERE d.collection='memory' AND d.name=?1",
    params![kb_name], |r| r.get::<_, i64>(0)).unwrap_or(0);
  (mem, kb, chunks)
}

fn forget_manage(
  s: &Store, action: &str, memory_id: &str, title: &str,
) -> Result<serde_json::Value, String> {
  if memory_id.trim().is_empty() && title.trim().is_empty() {
    return Err("需提供记忆 id 或标题".into());
  }
  // 先解析标题（purge 后就查不到了）
  let resolved_title: String = if !title.trim().is_empty() {
    title.trim().to_string()
  } else {
    s.conn.query_row(
      "SELECT title FROM memories WHERE id=?1",
      params![memory_id], |r| r.get(0)).unwrap_or_default()
  };
  let mut purged = String::new();
  if action == "purge_verify" {
    let kb_name = format!("记忆：{resolved_title}");
    let chunk_del = s.conn.execute(
      "DELETE FROM kb_chunks WHERE doc_id IN \
       (SELECT id FROM kb_docs WHERE collection='memory' \
        AND name=?1)", params![kb_name]).unwrap_or(0);
    let kb_del = s.conn.execute(
      "DELETE FROM kb_docs WHERE collection='memory' AND name=?1",
      params![kb_name]).unwrap_or(0);
    let mem_del = s.conn.execute(
      "DELETE FROM memories WHERE (?1<>'' AND id=?1) \
       OR (?2<>'' AND title=?2)",
      params![memory_id, resolved_title]).unwrap_or(0);
    purged = format!("已删除 memories {mem_del}、知识库副本 \
      {kb_del}、分块 {chunk_del}；");
    log_decision(s, "memory_forget_verify", "purge",
      &format!("遗忘删除「{resolved_title}」：{purged}"));
  } else if action != "verify" {
    return Err("action 须为 verify 或 purge_verify".into());
  }
  let (mem, kb, chunks) =
    forget_residuals(s, memory_id, &resolved_title);
  let (complete, detail) = forget_verdict(mem, kb, chunks);
  s.conn.execute(
    "INSERT INTO memory_forget_verifications \
     VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
    params![uuid::Uuid::new_v4().to_string(), memory_id,
            resolved_title, mem, kb, chunks, complete as i64,
            detail, now_ms()],
  ).map_err(|e| e.to_string())?;
  if !complete {
    log_decision(s, "memory_forget_verify", "incomplete",
      &format!("记忆「{resolved_title}」{detail}"));
  }
  Ok(serde_json::json!({
    "complete": complete, "memRemaining": mem, "kbRemaining": kb,
    "chunkHits": chunks,
    "note": format!("{purged}遗忘验证「{resolved_title}」：{}（{detail}）",
      if complete { "传播完整" } else { "传播不完整" }) }))
}

#[tauri::command]
pub fn agentos_memory_forget_verify_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| forget_value(s, None))
}

#[tauri::command]
pub fn agentos_memory_forget_verify_set(
  app: AppHandle, policy: ForgetVerifyPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "memory_forget_verify_policy", &policy)?;
    forget_value(s, None)
  })
}

#[tauri::command]
pub fn agentos_memory_forget_verify_manage(
  app: AppHandle, action: String, memory_id: String,
  title: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = forget_manage(s, &action, &memory_id, &title)?;
    forget_value(s, Some(last))
  })
}

// ---------- §29-6 事故关联一键关闭（incident close 形态） ----------
// 失败轨迹关联的告警/事故批量关闭：按目标/关键词关联
// watchdog 告警（真实置 closed）、触发失败与运维事故报告
// （无状态字段，记关闭台账不改历史），批量标记+审计。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct IncidentClosePolicy {
  pub enabled: bool,
  pub window_hours: i64,
}
impl Default for IncidentClosePolicy {
  fn default() -> Self {
    IncidentClosePolicy { enabled: false, window_hours: 72 }
  }
}

/// 关联汇总（纯逻辑）：可关闭项与仅台账项分开计数。
pub fn closure_summary(
  watchdog_open: i64, trigger_fails: i64, ops_reports: i64,
  failed_traces: i64,
) -> (i64, String) {
  let total = watchdog_open + trigger_fails + ops_reports;
  (total, format!(
    "关联失败轨迹 {failed_traces} 条；看门狗未关告警 \
     {watchdog_open}（可置 closed）、触发失败 {trigger_fails}、\
     运维事故报告 {ops_reports}（后两者无状态字段，记关闭台账）"))
}

fn incident_close_policy(s: &Store) -> IncidentClosePolicy {
  setting_json(s, "incident_close_policy")
}

fn incident_close_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy = incident_close_policy(s);
  let mut items = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT goal_id,keyword,watchdog_closed,detail,created_at_ms \
       FROM incident_closures ORDER BY created_at_ms DESC LIMIT 10",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "goalId": r.get::<_, String>(0)?,
        "keyword": r.get::<_, String>(1)?,
        "watchdogClosed": r.get::<_, i64>(2)?,
        "detail": r.get::<_, String>(3)?,
        "createdAtMs": r.get::<_, i64>(4)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  }
  let open_alerts = count(s,
    "SELECT COUNT(*) FROM watchdog_alerts WHERE status<>'closed'");
  Ok(serde_json::json!({
    "policy": policy, "items": items, "openAlerts": open_alerts,
    "last": last,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "事故关联一键关闭已启用：看门狗未关告警 {open_alerts} 条，\
         历史批量关闭 {} 次", items.len()),
      None => "事故关联一键关闭未启用".to_string(),
    },
  }))
}

fn incident_close_manage(
  s: &Store, action: &str, goal_id: &str, keyword: &str,
) -> Result<serde_json::Value, String> {
  if goal_id.trim().is_empty() && keyword.trim().is_empty() {
    return Err("需提供目标 id 或关键词以关联事故".into());
  }
  let policy = incident_close_policy(s);
  let since = now_ms() - policy.window_hours.max(1) * 3_600_000;
  let like = format!("%{}%", keyword.trim());
  let q = |sql: &str| -> i64 {
    s.conn.query_row(sql,
      params![goal_id, keyword.trim(), like, since],
      |r| r.get(0)).unwrap_or(0)
  };
  let failed_traces = q(
    "SELECT COUNT(*) FROM node_traces WHERE status='failed' \
     AND started_at_ms>=?4 AND ((?1<>'' AND owner_id=?1) \
     OR (?2<>'' AND (node_title LIKE ?3 OR error LIKE ?3)))");
  let watchdog_open = q(
    "SELECT COUNT(*) FROM watchdog_alerts WHERE status<>'closed' \
     AND created_at_ms>=?4 AND ((?1<>'' AND goal_id=?1) \
     OR (?2<>'' AND detail LIKE ?3))");
  let trigger_fails = q(
    "SELECT COUNT(*) FROM trigger_logs WHERE ok=0 \
     AND created_at_ms>=?4 AND (?2='' OR detail LIKE ?3 \
     OR source LIKE ?3)");
  let ops_reports = q(
    "SELECT COUNT(*) FROM ops_incident_reports \
     WHERE created_at_ms>=?4 AND (?2='' OR summary LIKE ?3)");
  let (total, summary) = closure_summary(
    watchdog_open, trigger_fails, ops_reports, failed_traces);
  match action {
    "preview" => Ok(serde_json::json!({
      "total": total, "watchdogOpen": watchdog_open,
      "note": format!("一键关闭预览（窗口 {} 小时）：{summary}",
        policy.window_hours) })),
    "close" => {
      let closed = s.conn.execute(
        "UPDATE watchdog_alerts SET status='closed' \
         WHERE status<>'closed' AND created_at_ms>=?4 \
         AND ((?1<>'' AND goal_id=?1) \
         OR (?2<>'' AND detail LIKE ?3))",
        params![goal_id, keyword.trim(), like, since],
      ).map_err(|e| e.to_string())? as i64;
      let detail = format!("{summary}；实际置 closed {closed} 条");
      s.conn.execute(
        "INSERT INTO incident_closures \
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
        params![uuid::Uuid::new_v4().to_string(), goal_id,
                keyword.trim(), closed, trigger_fails, ops_reports,
                failed_traces, detail, now_ms()],
      ).map_err(|e| e.to_string())?;
      log_decision(s, "incident_close", "bulk_close",
        &format!("目标 {goal_id} 关键词 {keyword}：{detail}"));
      Ok(serde_json::json!({
        "total": total, "watchdogClosed": closed,
        "note": format!("事故关联一键关闭完成：{detail}") }))
    }
    _ => Err("action 须为 preview 或 close".into()),
  }
}

#[tauri::command]
pub fn agentos_incident_close_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| incident_close_value(s, None))
}

#[tauri::command]
pub fn agentos_incident_close_set(
  app: AppHandle, policy: IncidentClosePolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "incident_close_policy", &policy)?;
    incident_close_value(s, None)
  })
}

#[tauri::command]
pub fn agentos_incident_close_manage(
  app: AppHandle, action: String, goal_id: String,
  keyword: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = incident_close_manage(s, &action, &goal_id, &keyword)?;
    incident_close_value(s, Some(last))
  })
}

// ---------- §29-7 全会话评估（session eval 形态） ----------
// 整段会话而非单答打分：按目标聚合节点完成/失败/重试/成本
// 打分，与历史基线（同目标上次评估，无则全量均分）对比，
// 退化超阈值显形留痕。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SessionEvalPolicy {
  pub enabled: bool,
  pub regression_drop: f64, // 跌幅超此值判退化
}
impl Default for SessionEvalPolicy {
  fn default() -> Self {
    SessionEvalPolicy { enabled: false, regression_drop: 10.0 }
  }
}

/// 全会话打分（纯逻辑，0-100）：完成率为主，失败与重试扣分。
pub fn session_score(
  done: i64, failed: i64, retries: i64, total: i64,
) -> f64 {
  if total <= 0 { return 0.0; }
  let completion = done as f64 / total as f64 * 100.0;
  let penalty = failed as f64 * 5.0 + retries as f64 * 2.0;
  (completion - penalty).clamp(0.0, 100.0)
}

/// 回归判定（纯逻辑）。
pub fn regression_verdict(
  score: f64, baseline: Option<f64>, drop_threshold: f64,
) -> (String, f64) {
  match baseline {
    None => ("no_baseline".into(), 0.0),
    Some(b) => {
      let delta = score - b;
      let verdict = if delta <= -drop_threshold.max(0.0) {
        "regressed"
      } else if delta >= drop_threshold.max(0.0) {
        "improved"
      } else { "stable" };
      (verdict.into(), delta)
    }
  }
}

fn session_eval_policy(s: &Store) -> SessionEvalPolicy {
  setting_json(s, "session_eval_policy")
}

fn session_eval_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy = session_eval_policy(s);
  let mut items = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT goal_title,score,baseline,delta,verdict,created_at_ms \
       FROM session_evals ORDER BY created_at_ms DESC LIMIT 10",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "goalTitle": r.get::<_, String>(0)?,
        "score": r.get::<_, f64>(1)?,
        "baseline": r.get::<_, f64>(2)?,
        "delta": r.get::<_, f64>(3)?,
        "verdict": r.get::<_, String>(4)?,
        "createdAtMs": r.get::<_, i64>(5)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  }
  let regressed = count(s,
    "SELECT COUNT(*) FROM session_evals WHERE verdict='regressed'");
  Ok(serde_json::json!({
    "policy": policy, "items": items, "regressed": regressed,
    "last": last,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "全会话评估已启用：历史评估 {} 次，退化 {} 次",
        items.len(), regressed),
      None => "全会话评估未启用".to_string(),
    },
  }))
}

fn session_eval_run(
  s: &Store, goal_id: &str,
) -> Result<serde_json::Value, String> {
  let policy = session_eval_policy(s);
  let goal: Option<(String, String)> = if goal_id.trim().is_empty() {
    s.conn.query_row(
      "SELECT id,title FROM goals ORDER BY created_at_ms DESC LIMIT 1",
      [], |r| Ok((r.get(0)?, r.get(1)?))).ok()
  } else {
    s.conn.query_row(
      "SELECT id,title FROM goals WHERE id=?1 OR title LIKE ?2 \
       ORDER BY created_at_ms DESC LIMIT 1",
      params![goal_id, format!("%{}%", goal_id.trim())],
      |r| Ok((r.get(0)?, r.get(1)?))).ok()
  };
  let Some((gid, title)) = goal else {
    return Err("无可评估的目标（先创建并运行目标）".into());
  };
  let agg = |sql: &str| -> i64 {
    s.conn.query_row(sql, params![gid], |r| r.get(0)).unwrap_or(0)
  };
  let total = agg("SELECT COUNT(*) FROM task_nodes WHERE goal_id=?1");
  let done = agg("SELECT COUNT(*) FROM task_nodes \
    WHERE goal_id=?1 AND status='done'");
  let failed = agg("SELECT COUNT(*) FROM task_nodes \
    WHERE goal_id=?1 AND status='failed'");
  let retries = agg("SELECT COALESCE(SUM(retries),0) \
    FROM task_nodes WHERE goal_id=?1");
  let cost: f64 = s.conn.query_row(
    "SELECT COALESCE(SUM(cost),0) FROM task_nodes WHERE goal_id=?1",
    params![gid], |r| r.get(0)).unwrap_or(0.0);
  let score = session_score(done, failed, retries, total);
  // 基线：同目标上次评估优先，否则全量均分
  let baseline: Option<f64> = s.conn.query_row(
    "SELECT score FROM session_evals WHERE goal_id=?1 \
     ORDER BY created_at_ms DESC LIMIT 1",
    params![gid], |r| r.get(0)).ok()
    .or_else(|| s.conn.query_row(
      "SELECT AVG(score) FROM session_evals", [],
      |r| r.get::<_, Option<f64>>(0)).ok().flatten());
  let (verdict, delta) =
    regression_verdict(score, baseline, policy.regression_drop);
  let detail = format!(
    "整段会话：节点 {done}/{total} 完成、失败 {failed}、\
     重试 {retries}、成本 ${cost:.2}，得分 {score:.1}，\
     基线 {}，变化 {delta:+.1}，判定 {verdict}",
    baseline.map(|b| format!("{b:.1}"))
      .unwrap_or_else(|| "无".into()));
  s.conn.execute(
    "INSERT INTO session_evals VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
    params![uuid::Uuid::new_v4().to_string(), gid, title, score,
            baseline.unwrap_or(0.0), delta, verdict, detail,
            now_ms()],
  ).map_err(|e| e.to_string())?;
  if verdict == "regressed" {
    log_decision(s, "session_eval", "regressed",
      &format!("目标「{title}」全会话评估退化：{detail}"));
  }
  Ok(serde_json::json!({
    "score": score, "baseline": baseline, "delta": delta,
    "verdict": verdict,
    "note": format!("全会话评估「{title}」：{detail}") }))
}

#[tauri::command]
pub fn agentos_session_eval_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| session_eval_value(s, None))
}

#[tauri::command]
pub fn agentos_session_eval_set(
  app: AppHandle, policy: SessionEvalPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "session_eval_policy", &policy)?;
    session_eval_value(s, None)
  })
}

#[tauri::command]
pub fn agentos_session_eval_run(
  app: AppHandle, goal_id: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = session_eval_run(s, &goal_id)?;
    session_eval_value(s, Some(last))
  })
}

// ---------- §29-8 应用发布包（app package 形态） ----------
// agent+知识+房间（画布项目）打包为可安装应用清单：清单
// 登记/导出 JSON/校验完整性（引用是否存在），不真安装。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AppPackagePolicy {
  pub enabled: bool,
}
impl Default for AppPackagePolicy {
  fn default() -> Self { AppPackagePolicy { enabled: false } }
}

/// 清单完整性问题（纯逻辑）。
pub fn manifest_issues(
  version: &str, agent_found: bool, kb_docs: i64,
  collections_declared: usize, room_found: bool,
) -> Vec<String> {
  let mut issues = vec![];
  if version.trim().is_empty() {
    issues.push("缺版本号".into());
  }
  if !agent_found {
    issues.push("agent 引用不存在（技能/A2A 登记中查无）".into());
  }
  if collections_declared == 0 {
    issues.push("未声明知识库 collection".into());
  } else if kb_docs == 0 {
    issues.push("声明的 collection 在知识库中无文档".into());
  }
  if !room_found {
    issues.push("房间（画布项目）引用不存在".into());
  }
  issues
}

fn app_package_policy(s: &Store) -> AppPackagePolicy {
  setting_json(s, "app_package_policy")
}

fn app_package_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy = app_package_policy(s);
  let mut items = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT name,version,agent,collections,room,status \
       FROM app_packages ORDER BY updated_at_ms DESC LIMIT 20",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "name": r.get::<_, String>(0)?,
        "version": r.get::<_, String>(1)?,
        "agent": r.get::<_, String>(2)?,
        "collections": r.get::<_, String>(3)?,
        "room": r.get::<_, String>(4)?,
        "status": r.get::<_, String>(5)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  }
  Ok(serde_json::json!({
    "policy": policy, "items": items, "last": last,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "应用发布包已启用：{} 个应用清单登记（只登记/导出/校验，\
         不真安装）", items.len()),
      None => "应用发布包未启用".to_string(),
    },
  }))
}

fn app_package_manifest(
  name: &str, version: &str, agent: &str, collections: &str,
  room: &str,
) -> serde_json::Value {
  serde_json::json!({
    "kind": "agentos-app", "name": name, "version": version,
    "agent": agent, "knowledgeCollections": split_list(collections),
    "room": room, "exportedAtMs": now_ms(),
  })
}

fn app_package_manage(
  s: &Store, action: &str, name: &str, version: &str,
  agent: &str, collections: &str, room: &str,
) -> Result<serde_json::Value, String> {
  if name.trim().is_empty() {
    return Err("应用名不能为空".into());
  }
  match action {
    "register" => {
      let manifest = app_package_manifest(
        name, version, agent, collections, room);
      s.conn.execute(
        "INSERT INTO app_packages VALUES(?1,?2,?3,?4,?5,?6,\
         'registered',?7) ON CONFLICT(name) DO UPDATE SET \
         version=?2, agent=?3, collections=?4, room=?5, \
         manifest=?6, status='registered', updated_at_ms=?7",
        params![name, version, agent, collections, room,
                manifest.to_string(), now_ms()],
      ).map_err(|e| e.to_string())?;
      log_decision(s, "app_package", "register",
        &format!("登记应用清单 {name} v{version}（agent {agent}）"));
      Ok(serde_json::json!({ "manifest": manifest, "note": format!(
        "已登记应用发布包 {name} v{version}：agent {agent} + \
         知识 [{}] + 房间 {room}（清单登记，未安装）",
        collections) }))
    }
    "export" => {
      let manifest: Option<String> = s.conn.query_row(
        "SELECT manifest FROM app_packages WHERE name=?1",
        params![name], |r| r.get(0)).ok();
      match manifest {
        Some(m) => {
          let pretty = serde_json::from_str::<serde_json::Value>(&m)
            .map(|v| serde_json::to_string_pretty(&v)
              .unwrap_or(m.clone()))
            .unwrap_or(m);
          Ok(serde_json::json!({ "manifestJson": pretty,
            "note": format!("应用 {name} 清单导出 JSON：\n{pretty}") }))
        }
        None => Err(format!("应用 {name} 未登记")),
      }
    }
    "validate" => {
      let row: Option<(String, String, String, String)> =
        s.conn.query_row(
          "SELECT version,agent,collections,room FROM app_packages \
           WHERE name=?1", params![name],
          |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).ok();
      let Some((version, agent, collections, room)) = row else {
        return Err(format!("应用 {name} 未登记"));
      };
      let agent_found = s.conn.query_row(
        "SELECT (SELECT COUNT(*) FROM skills WHERE name=?1) + \
         (SELECT COUNT(*) FROM a2a_agents WHERE name=?1)",
        params![agent], |r| r.get::<_, i64>(0)).unwrap_or(0) > 0;
      let cols = split_list(&collections);
      let mut kb_docs = 0i64;
      for c in &cols {
        kb_docs += s.conn.query_row(
          "SELECT COUNT(*) FROM kb_docs WHERE collection=?1",
          params![c], |r| r.get::<_, i64>(0)).unwrap_or(0);
      }
      let room_found = s.conn.query_row(
        "SELECT COUNT(*) FROM canvas_projects \
         WHERE id=?1 OR title=?1",
        params![room], |r| r.get::<_, i64>(0)).unwrap_or(0) > 0;
      let issues = manifest_issues(
        &version, agent_found, kb_docs, cols.len(), room_found);
      let status = if issues.is_empty() { "valid" } else { "invalid" };
      s.conn.execute(
        "UPDATE app_packages SET status=?1, updated_at_ms=?2 \
         WHERE name=?3", params![status, now_ms(), name],
      ).map_err(|e| e.to_string())?;
      if !issues.is_empty() {
        log_decision(s, "app_package", "validate_failed",
          &format!("应用 {name} 清单不完整：{}", issues.join("；")));
      }
      Ok(serde_json::json!({
        "valid": issues.is_empty(), "issues": issues,
        "note": if issues.is_empty() {
          format!("应用 {name} 清单校验通过：agent/知识（{kb_docs} 文档）\
            /房间引用完整，可安装（本机只校验不真安装）")
        } else {
          format!("应用 {name} 清单校验不通过：{}", issues.join("；"))
        } }))
    }
    _ => Err("action 须为 register/export/validate".into()),
  }
}

#[tauri::command]
pub fn agentos_app_package_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| app_package_value(s, None))
}

#[tauri::command]
pub fn agentos_app_package_set(
  app: AppHandle, policy: AppPackagePolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "app_package_policy", &policy)?;
    app_package_value(s, None)
  })
}

#[tauri::command]
pub fn agentos_app_package_manage(
  app: AppHandle, action: String, name: String, version: String,
  agent: String, collections: String, room: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = app_package_manage(
      s, &action, &name, &version, &agent, &collections, &room)?;
    app_package_value(s, Some(last))
  })
}

// ---------- §29-9 护栏延迟指标（guardrail latency 形态） ----------
// 按护栏/provider 记录检查延迟样本与超时，聚合 p50/p95/
// 超时率；现有护栏日志无延迟字段，故以登记样本为准（明示），
// p95 超阈值告警留痕。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GuardLatencyPolicy {
  pub enabled: bool,
  pub timeout_ms: i64,
  pub warn_p95_ms: i64,
}
impl Default for GuardLatencyPolicy {
  fn default() -> Self {
    GuardLatencyPolicy { enabled: false, timeout_ms: 3000,
      warn_p95_ms: 1000 }
  }
}

/// 百分位（纯逻辑， nearest-rank）。
pub fn percentile(sorted: &[i64], pct: f64) -> i64 {
  if sorted.is_empty() { return 0; }
  let rank = ((pct / 100.0) * sorted.len() as f64).ceil() as usize;
  sorted[rank.saturating_sub(1).min(sorted.len() - 1)]
}

/// 延迟聚合（纯逻辑）：(p50, p95, 超时率%)。
pub fn latency_stats(
  samples: &[(i64, bool)], // (latency_ms, timed_out)
) -> (i64, i64, f64) {
  if samples.is_empty() { return (0, 0, 0.0); }
  let mut lat: Vec<i64> = samples.iter().map(|(l, _)| *l).collect();
  lat.sort_unstable();
  let timeouts = samples.iter().filter(|(_, t)| *t).count();
  (percentile(&lat, 50.0), percentile(&lat, 95.0),
   timeouts as f64 / samples.len() as f64 * 100.0)
}

fn guard_latency_policy(s: &Store) -> GuardLatencyPolicy {
  setting_json(s, "guardrail_latency_policy")
}

fn guard_latency_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy = guard_latency_policy(s);
  // 按护栏+provider 聚合（样本上限内全取）
  let mut groups: Vec<(String, String, Vec<(i64, bool)>)> = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT guardrail,provider,latency_ms,timed_out \
       FROM guardrail_latency_samples \
       ORDER BY created_at_ms DESC LIMIT 2000",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?,
          r.get::<_, i64>(2)?, r.get::<_, i64>(3)? != 0))
    }).map_err(|e| e.to_string())?;
    for row in rows {
      let (g, p, l, t) = row.map_err(|e| e.to_string())?;
      if let Some((_, _, v)) = groups.iter_mut()
        .find(|(gg, pp, _)| *gg == g && *pp == p)
      {
        v.push((l, t));
      } else {
        groups.push((g, p, vec![(l, t)]));
      }
    }
  }
  let items: Vec<serde_json::Value> = groups.iter().map(|(g, p, v)| {
    let (p50, p95, rate) = latency_stats(v);
    serde_json::json!({
      "guardrail": g, "provider": p, "samples": v.len(),
      "p50Ms": p50, "p95Ms": p95,
      "timeoutRatePercent": (rate * 10.0).round() / 10.0,
      "slow": policy.warn_p95_ms > 0 && p95 > policy.warn_p95_ms,
    })
  }).collect();
  let total: usize = groups.iter().map(|(_, _, v)| v.len()).sum();
  Ok(serde_json::json!({
    "policy": policy, "items": items, "last": last,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "护栏延迟指标已启用：{total} 个登记样本、{} 组护栏/provider\
         （现有日志无延迟字段，以登记样本聚合）", items.len()),
      None => "护栏延迟指标未启用".to_string(),
    },
  }))
}

fn guard_latency_manage(
  s: &Store, action: &str, guardrail: &str, provider: &str,
  latency_ms: i64, timed_out: bool,
) -> Result<serde_json::Value, String> {
  let policy = guard_latency_policy(s);
  match action {
    "record" => {
      if guardrail.trim().is_empty() {
        return Err("护栏名不能为空".into());
      }
      let timed_out = timed_out
        || (policy.timeout_ms > 0 && latency_ms > policy.timeout_ms);
      s.conn.execute(
        "INSERT INTO guardrail_latency_samples VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), guardrail,
                if provider.trim().is_empty() { "local" }
                else { provider.trim() },
                latency_ms.max(0), timed_out as i64, now_ms()],
      ).map_err(|e| e.to_string())?;
      // 该组 p95 超阈值告警
      let mut samples = vec![];
      {
        let mut stmt = s.conn.prepare(
          "SELECT latency_ms,timed_out FROM guardrail_latency_samples \
           WHERE guardrail=?1 AND provider=?2",
        ).map_err(|e| e.to_string())?;
        let rows = stmt.query_map(
          params![guardrail,
                  if provider.trim().is_empty() { "local" }
                  else { provider.trim() }],
          |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)? != 0)),
        ).map_err(|e| e.to_string())?;
        for row in rows { samples.push(row.map_err(|e| e.to_string())?); }
      }
      let (p50, p95, rate) = latency_stats(&samples);
      let slow = policy.warn_p95_ms > 0 && p95 > policy.warn_p95_ms;
      if slow || timed_out {
        log_decision(s, "guardrail_latency",
          if timed_out { "timeout" } else { "slow_p95" },
          &format!("护栏 {guardrail} 延迟 {latency_ms}ms，\
            p50 {p50}ms p95 {p95}ms 超时率 {rate:.1}%"));
      }
      Ok(serde_json::json!({
        "p50Ms": p50, "p95Ms": p95, "timeoutRatePercent": rate,
        "note": format!(
          "已记录护栏 {guardrail} 延迟样本 {latency_ms}ms{}；\
           该组 {} 样本 p50 {p50}ms / p95 {p95}ms / 超时率 {rate:.1}%{}",
          if timed_out { "（超时）" } else { "" }, samples.len(),
          if slow { "，⚠️ p95 超阈值" } else { "" }) }))
    }
    "aggregate" => {
      let v = guard_latency_value(s, None)?;
      let items = v["items"].as_array().cloned().unwrap_or_default();
      let lines: Vec<String> = items.iter().map(|i| format!(
        "{}（{}）：{} 样本 p50 {}ms p95 {}ms 超时率 {}%{}",
        i["guardrail"].as_str().unwrap_or(""),
        i["provider"].as_str().unwrap_or(""),
        i["samples"], i["p50Ms"], i["p95Ms"],
        i["timeoutRatePercent"],
        if i["slow"].as_bool().unwrap_or(false) { " ⚠️慢" }
        else { "" })).collect();
      Ok(serde_json::json!({ "groups": items.len(), "note":
        if lines.is_empty() {
          "暂无护栏延迟样本（先登记样本）".to_string()
        } else {
          format!("护栏延迟聚合：\n{}", lines.join("\n"))
        } }))
    }
    _ => Err("action 须为 record 或 aggregate".into()),
  }
}

#[tauri::command]
pub fn agentos_guardrail_latency_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| guard_latency_value(s, None))
}

#[tauri::command]
pub fn agentos_guardrail_latency_set(
  app: AppHandle, policy: GuardLatencyPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "guardrail_latency_policy", &policy)?;
    guard_latency_value(s, None)
  })
}

#[tauri::command]
pub fn agentos_guardrail_latency_manage(
  app: AppHandle, action: String, guardrail: String,
  provider: String, latency_ms: i64, timed_out: bool,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = guard_latency_manage(
      s, &action, &guardrail, &provider, latency_ms, timed_out)?;
    guard_latency_value(s, Some(last))
  })
}

// ---------- §29-10 语义治理政策（semantic policy 形态） ----------
// 按意图/上下文而非关键词的政策登记与命中解释：意图标签 +
// 上下文条件（key=value 或关键词）登记，对工具调用做意图
// 匹配判定并给出解释。无模型时用规则化意图标签匹配，
// 明示非真语义模型。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SemanticPolicyPolicy {
  pub enabled: bool,
}
impl Default for SemanticPolicyPolicy {
  fn default() -> Self { SemanticPolicyPolicy { enabled: false } }
}

/// 语义政策匹配（纯逻辑）：意图标签命中（相等或互为子串）+
/// 上下文条件全满足 + 工具模式匹配，返回解释行。
pub fn semantic_match(
  intent_tags: &[String], context_conds: &[String],
  tool_pattern: &str, intent: &str, context: &str, tool: &str,
) -> (bool, Vec<String>) {
  let mut reasons = vec![];
  let intent_hit = intent_tags.is_empty() || intent_tags.iter().any(|t| {
    let t = t.trim().to_lowercase();
    let i = intent.trim().to_lowercase();
    !t.is_empty() && (t == i || i.contains(&t) || t.contains(&i))
  });
  reasons.push(if intent_hit {
    format!("意图「{intent}」命中政策标签 [{}]",
      intent_tags.join(","))
  } else {
    format!("意图「{intent}」未命中政策标签 [{}]",
      intent_tags.join(","))
  });
  let ctx_lower = context.to_lowercase();
  let mut ctx_ok = true;
  for cond in context_conds {
    let c = cond.trim().to_lowercase();
    if c.is_empty() { continue; }
    let ok = ctx_lower.contains(&c);
    if !ok { ctx_ok = false; }
    reasons.push(format!("上下文条件「{cond}」{}",
      if ok { "满足" } else { "不满足" }));
  }
  let tool_ok = tool_matches(tool_pattern, tool);
  reasons.push(format!("工具 {tool} {}模式 {tool_pattern}",
    if tool_ok { "命中" } else { "未命中" }));
  (intent_hit && ctx_ok && tool_ok, reasons)
}

fn semantic_policy(s: &Store) -> SemanticPolicyPolicy {
  setting_json(s, "semantic_policy_policy")
}

fn semantic_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy = semantic_policy(s);
  let mut items = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT name,intent_tags,context_conds,tool_pattern,effect,hits \
       FROM semantic_policies ORDER BY updated_at_ms DESC LIMIT 20",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "name": r.get::<_, String>(0)?,
        "intentTags": r.get::<_, String>(1)?,
        "contextConds": r.get::<_, String>(2)?,
        "toolPattern": r.get::<_, String>(3)?,
        "effect": r.get::<_, String>(4)?,
        "hits": r.get::<_, i64>(5)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  }
  Ok(serde_json::json!({
    "policy": policy, "items": items, "last": last,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "语义治理政策已启用：{} 条意图/上下文政策\
         （规则化意图标签匹配，非真语义模型）", items.len()),
      None => "语义治理政策未启用".to_string(),
    },
  }))
}

fn semantic_manage(
  s: &Store, action: &str, name: &str, intent_tags: &str,
  context_conds: &str, tool_pattern: &str, effect: &str,
  intent: &str, context: &str, tool: &str,
) -> Result<serde_json::Value, String> {
  match action {
    "register" => {
      if name.trim().is_empty() {
        return Err("政策名不能为空".into());
      }
      let effect = match effect {
        "allow" | "review" => effect, _ => "deny",
      };
      s.conn.execute(
        "INSERT INTO semantic_policies VALUES(?1,?2,?3,?4,?5,0,?6) \
         ON CONFLICT(name) DO UPDATE SET intent_tags=?2, \
         context_conds=?3, tool_pattern=?4, effect=?5, \
         updated_at_ms=?6",
        params![name, intent_tags, context_conds, tool_pattern,
                effect, now_ms()],
      ).map_err(|e| e.to_string())?;
      log_decision(s, "semantic_policy", "register",
        &format!("登记语义政策 {name}（意图 [{intent_tags}]，{effect}）"));
      Ok(serde_json::json!({ "note": format!(
        "已登记语义治理政策 {name}：意图标签 [{intent_tags}] + \
         上下文 [{context_conds}] + 工具 {tool_pattern} → {effect}\
         （规则化标签匹配，非真语义模型）") }))
    }
    "check" => {
      let mut policies = vec![];
      {
        let mut stmt = s.conn.prepare(
          "SELECT name,intent_tags,context_conds,tool_pattern,effect \
           FROM semantic_policies",
        ).map_err(|e| e.to_string())?;
        let rows = stmt.query_map([], |r| {
          Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?,
              r.get::<_, String>(2)?, r.get::<_, String>(3)?,
              r.get::<_, String>(4)?))
        }).map_err(|e| e.to_string())?;
        for row in rows { policies.push(row.map_err(|e| e.to_string())?); }
      }
      let mut hits = vec![];
      for (pname, tags, conds, pattern, effect) in &policies {
        if !name.trim().is_empty() && pname != name.trim() {
          continue;
        }
        let (matched, reasons) = semantic_match(
          &split_list(tags), &split_list(conds), pattern,
          intent, context, tool);
        if matched {
          s.conn.execute(
            "UPDATE semantic_policies SET hits=hits+1 WHERE name=?1",
            params![pname]).map_err(|e| e.to_string())?;
          log_decision(s, "semantic_policy", "hit",
            &format!("政策 {pname}（{effect}）命中工具 {tool}：{}",
              reasons.join("；")));
          hits.push(format!("政策 {pname} → {effect}：{}",
            reasons.join("；")));
        }
      }
      Ok(serde_json::json!({
        "matched": hits.len(),
        "note": if hits.is_empty() {
          format!("语义政策判定：工具 {tool}（意图「{intent}」）\
            未命中任何政策，放行（规则化标签匹配，非真语义模型）")
        } else {
          format!("语义政策命中 {} 条：\n{}", hits.len(),
            hits.join("\n"))
        } }))
    }
    _ => Err("action 须为 register 或 check".into()),
  }
}

#[tauri::command]
pub fn agentos_semantic_policy_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| semantic_value(s, None))
}

#[tauri::command]
pub fn agentos_semantic_policy_set(
  app: AppHandle, policy: SemanticPolicyPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "semantic_policy_policy", &policy)?;
    semantic_value(s, None)
  })
}

#[tauri::command]
pub fn agentos_semantic_policy_manage(
  app: AppHandle, action: String, name: String,
  intent_tags: String, context_conds: String,
  tool_pattern: String, effect: String, intent: String,
  context: String, tool: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = semantic_manage(s, &action, &name, &intent_tags,
      &context_conds, &tool_pattern, &effect, &intent, &context,
      &tool)?;
    semantic_value(s, Some(last))
  })
}

// ---------- §30-1 护栏四效果（guardrail effects 形态） ----------
// redactInput/redactOutput 脱敏、suppressOutput 整段扣留、
// interruptOutput 流式中断：登记效果+敏感词，对输入/输出
// 文本实际执行变换并留痕（阶段不匹配不执行）。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GuardEffectPolicy {
  pub enabled: bool,
}
impl Default for GuardEffectPolicy {
  fn default() -> Self { GuardEffectPolicy { enabled: false } }
}

/// 效果对应阶段（纯逻辑）。
pub fn effect_phase(effect: &str) -> &'static str {
  match effect {
    "redactInput" => "input",
    "redactOutput" | "suppressOutput" | "interruptOutput" => "output",
    _ => "",
  }
}

/// 执行护栏效果（纯逻辑）：返回 (变换后文本, 是否生效, 解释)。
pub fn apply_effect(
  effect: &str, phase: &str, text: &str, keywords: &[String],
) -> (String, bool, String) {
  if effect_phase(effect).is_empty() {
    return (text.into(), false,
      format!("未知效果 {effect}，不执行"));
  }
  if effect_phase(effect) != phase {
    return (text.into(), false, format!(
      "效果 {effect} 作用于 {} 阶段，与当前 {phase} 不匹配，不执行",
      effect_phase(effect)));
  }
  let hit: Vec<&String> = keywords.iter()
    .filter(|k| !k.trim().is_empty() && text.contains(k.trim()))
    .collect();
  if hit.is_empty() {
    return (text.into(), false, "未命中敏感词，不变换".into());
  }
  match effect {
    "redactInput" | "redactOutput" => {
      let mut out = text.to_string();
      for k in &hit {
        out = out.replace(k.trim(), "[REDACTED]");
      }
      (out, true, format!("脱敏 {} 处敏感词 [{}]",
        hit.len(),
        hit.iter().map(|k| k.trim()).collect::<Vec<_>>().join(",")))
    }
    "suppressOutput" => (
      "[输出已被护栏整段扣留]".into(), true,
      format!("命中敏感词 [{}]，整段扣留不下发",
        hit.iter().map(|k| k.trim()).collect::<Vec<_>>().join(","))),
    "interruptOutput" => {
      let pos = hit.iter()
        .filter_map(|k| text.find(k.trim())).min().unwrap_or(0);
      (format!("{}[流式输出已被护栏中断]", &text[..pos]), true,
        format!("命中敏感词 [{}]，在命中处中断流式输出",
          hit.iter().map(|k| k.trim()).collect::<Vec<_>>().join(",")))
    }
    _ => (text.into(), false, "未执行".into()),
  }
}

fn guard_effect_policy(s: &Store) -> GuardEffectPolicy {
  setting_json(s, "guardrail_effect_policy")
}

fn guard_effect_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy = guard_effect_policy(s);
  let mut items = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT name,effect,keywords,applies FROM guardrail_effects \
       ORDER BY updated_at_ms DESC LIMIT 20",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "name": r.get::<_, String>(0)?,
        "effect": r.get::<_, String>(1)?,
        "keywords": r.get::<_, String>(2)?,
        "applies": r.get::<_, i64>(3)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  }
  Ok(serde_json::json!({
    "policy": policy, "items": items, "last": last,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "护栏四效果已启用：{} 个效果登记\
         （redactInput/redactOutput/suppressOutput/interruptOutput）",
        items.len()),
      None => "护栏四效果未启用".to_string(),
    },
  }))
}

fn guard_effect_manage(
  s: &Store, action: &str, name: &str, effect: &str,
  keywords: &str, phase: &str, text: &str,
) -> Result<serde_json::Value, String> {
  if name.trim().is_empty() {
    return Err("护栏名不能为空".into());
  }
  match action {
    "register" => {
      if effect_phase(effect).is_empty() {
        return Err("effect 须为 redactInput/redactOutput/\
          suppressOutput/interruptOutput".into());
      }
      s.conn.execute(
        "INSERT INTO guardrail_effects VALUES(?1,?2,?3,0,?4) \
         ON CONFLICT(name) DO UPDATE SET effect=?2, keywords=?3, \
         updated_at_ms=?4",
        params![name, effect, keywords, now_ms()],
      ).map_err(|e| e.to_string())?;
      log_decision(s, "guardrail_effect", "register",
        &format!("护栏 {name} 效果登记为 {effect}"));
      Ok(serde_json::json!({ "note": format!(
        "已登记护栏 {name} 效果 {effect}（{} 阶段，敏感词 [{keywords}]）",
        effect_phase(effect)) }))
    }
    "apply" => {
      let row: Option<(String, String)> = s.conn.query_row(
        "SELECT effect,keywords FROM guardrail_effects WHERE name=?1",
        params![name], |r| Ok((r.get(0)?, r.get(1)?))).ok();
      let Some((effect, keywords)) = row else {
        return Err(format!("护栏 {name} 未登记效果"));
      };
      let phase = if phase == "input" { "input" } else { "output" };
      let (out, applied, explain) = apply_effect(
        &effect, phase, text, &split_list(&keywords));
      if applied {
        s.conn.execute(
          "UPDATE guardrail_effects SET applies=applies+1 \
           WHERE name=?1", params![name],
        ).map_err(|e| e.to_string())?;
        log_decision(s, "guardrail_effect", "applied",
          &format!("护栏 {name} {effect} 生效：{explain}"));
      }
      Ok(serde_json::json!({
        "applied": applied, "output": out,
        "note": format!("护栏 {name} {effect} 执行（{phase}）：\
          {explain}\n变换后：{out}") }))
    }
    _ => Err("action 须为 register 或 apply".into()),
  }
}

#[tauri::command]
pub fn agentos_guardrail_effect_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| guard_effect_value(s, None))
}

#[tauri::command]
pub fn agentos_guardrail_effect_set(
  app: AppHandle, policy: GuardEffectPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "guardrail_effect_policy", &policy)?;
    guard_effect_value(s, None)
  })
}

#[tauri::command]
pub fn agentos_guardrail_effect_manage(
  app: AppHandle, action: String, name: String, effect: String,
  keywords: String, phase: String, text: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = guard_effect_manage(
      s, &action, &name, &effect, &keywords, &phase, &text)?;
    guard_effect_value(s, Some(last))
  })
}

// ---------- §30-2 用户意图一致性检查（intent check 形态） ----------
// 工具调用前双检之一：登记用户声明意图标签，调用时比对
// 实际意图标签，超出声明范围即不一致（warn 只记/block 判拒），
// 判定理由入审计日志。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct IntentCheckPolicy {
  pub enabled: bool,
  pub mode: String, // warn|block
}
impl Default for IntentCheckPolicy {
  fn default() -> Self {
    IntentCheckPolicy { enabled: false, mode: "warn".into() }
  }
}

/// 意图一致性（纯逻辑）：实际意图须全部落在声明标签内
/// （相等或声明为实际子串）；返回 (一致, 越界标签)。
pub fn intent_consistent(
  declared: &[String], actual: &[String],
) -> (bool, Vec<String>) {
  let extra: Vec<String> = actual.iter().filter(|a| {
    let a = a.trim().to_lowercase();
    !a.is_empty() && !declared.iter().any(|d| {
      let d = d.trim().to_lowercase();
      !d.is_empty() && (d == a || a.contains(&d) || d.contains(&a))
    })
  }).cloned().collect();
  (extra.is_empty(), extra)
}

fn intent_check_policy(s: &Store) -> IntentCheckPolicy {
  setting_json(s, "intent_consistency_policy")
}

fn intent_check_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy = intent_check_policy(s);
  let mut items = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT scope,declared_tags,checks,mismatches \
       FROM intent_declarations ORDER BY updated_at_ms DESC LIMIT 20",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "scope": r.get::<_, String>(0)?,
        "declaredTags": r.get::<_, String>(1)?,
        "checks": r.get::<_, i64>(2)?,
        "mismatches": r.get::<_, i64>(3)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  }
  Ok(serde_json::json!({
    "policy": policy, "items": items, "last": last,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "用户意图一致性检查已启用（{} 模式）：{} 个声明登记",
        policy.mode, items.len()),
      None => "用户意图一致性检查未启用".to_string(),
    },
  }))
}

fn intent_check_manage(
  s: &Store, action: &str, scope: &str, declared_tags: &str,
  actual_tags: &str, tool: &str,
) -> Result<serde_json::Value, String> {
  if scope.trim().is_empty() {
    return Err("作用域（目标/会话）不能为空".into());
  }
  match action {
    "declare" => {
      s.conn.execute(
        "INSERT INTO intent_declarations VALUES(?1,?2,0,0,?3) \
         ON CONFLICT(scope) DO UPDATE SET declared_tags=?2, \
         updated_at_ms=?3",
        params![scope, declared_tags, now_ms()],
      ).map_err(|e| e.to_string())?;
      log_decision(s, "intent_consistency", "declare",
        &format!("{scope} 声明意图 [{declared_tags}]"));
      Ok(serde_json::json!({ "note": format!(
        "已登记 {scope} 用户声明意图 [{declared_tags}]") }))
    }
    "check" => {
      let policy = intent_check_policy(s);
      let declared: Option<String> = s.conn.query_row(
        "SELECT declared_tags FROM intent_declarations \
         WHERE scope=?1", params![scope], |r| r.get(0)).ok();
      let Some(declared) = declared else {
        return Err(format!("{scope} 未登记声明意图"));
      };
      let (consistent, extra) = intent_consistent(
        &split_list(&declared), &split_list(actual_tags));
      s.conn.execute(
        "UPDATE intent_declarations SET checks=checks+1, \
         mismatches=mismatches+?1 WHERE scope=?2",
        params![(!consistent) as i64, scope],
      ).map_err(|e| e.to_string())?;
      let verdict = if consistent { "allow" }
        else if policy.mode == "block" { "deny" } else { "warn" };
      let reason = if consistent {
        format!("实际意图 [{actual_tags}] 在声明 [{declared}] 内")
      } else {
        format!("实际意图越界标签 [{}] 不在声明 [{declared}] 内",
          extra.join(","))
      };
      log_decision(s, "intent_consistency", verdict,
        &format!("{scope} 工具 {tool} 意图判定 {verdict}：{reason}"));
      Ok(serde_json::json!({
        "consistent": consistent, "verdict": verdict,
        "extra": extra,
        "note": format!("意图一致性判定 {scope} 工具 {tool}：\
          {verdict}（{reason}）") }))
    }
    _ => Err("action 须为 declare 或 check".into()),
  }
}

#[tauri::command]
pub fn agentos_intent_consistency_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| intent_check_value(s, None))
}

#[tauri::command]
pub fn agentos_intent_consistency_set(
  app: AppHandle, policy: IntentCheckPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "intent_consistency_policy", &policy)?;
    intent_check_value(s, None)
  })
}

#[tauri::command]
pub fn agentos_intent_consistency_manage(
  app: AppHandle, action: String, scope: String,
  declared_tags: String, actual_tags: String, tool: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = intent_check_manage(
      s, &action, &scope, &declared_tags, &actual_tags, &tool)?;
    intent_check_value(s, Some(last))
  })
}

// ---------- §30-3 护栏检查成本预算（guardrail cost 形态） ----------
// 护栏检查成本纳入预算：登记每次检查成本，按会话（24h）/
// 月度（30d）聚合与预算对比，超 warn% 告警、超 100% 显形。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GuardCostPolicy {
  pub enabled: bool,
  pub session_budget_usd: f64,
  pub monthly_budget_usd: f64,
  pub warn_percent: f64,
}
impl Default for GuardCostPolicy {
  fn default() -> Self {
    GuardCostPolicy { enabled: false, session_budget_usd: 1.0,
      monthly_budget_usd: 20.0, warn_percent: 80.0 }
  }
}

/// 预算水位（纯逻辑）：(使用%, ok/warn/exceeded/unlimited)。
pub fn budget_level(
  spent: f64, budget: f64, warn_percent: f64,
) -> (f64, &'static str) {
  if budget <= 0.0 { return (0.0, "unlimited"); }
  let pct = spent / budget * 100.0;
  let level = if pct >= 100.0 { "exceeded" }
    else if pct >= warn_percent.max(0.0) { "warn" }
    else { "ok" };
  (pct, level)
}

fn guard_cost_policy(s: &Store) -> GuardCostPolicy {
  setting_json(s, "guardrail_cost_budget_policy")
}

fn guard_cost_sums(s: &Store) -> (f64, f64) {
  let now = now_ms();
  let sum = |since: i64| -> f64 {
    s.conn.query_row(
      "SELECT COALESCE(SUM(cost_usd),0) \
       FROM guardrail_cost_entries WHERE created_at_ms>=?1",
      params![since], |r| r.get(0)).unwrap_or(0.0)
  };
  (sum(now - 86_400_000), sum(now - 30 * 86_400_000))
}

fn guard_cost_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy = guard_cost_policy(s);
  let (session_spent, monthly_spent) = guard_cost_sums(s);
  let (session_pct, session_level) = budget_level(
    session_spent, policy.session_budget_usd, policy.warn_percent);
  let (monthly_pct, monthly_level) = budget_level(
    monthly_spent, policy.monthly_budget_usd, policy.warn_percent);
  let mut items = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT guardrail,COUNT(*),COALESCE(SUM(cost_usd),0) \
       FROM guardrail_cost_entries GROUP BY guardrail \
       ORDER BY SUM(cost_usd) DESC LIMIT 20",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "guardrail": r.get::<_, String>(0)?,
        "checks": r.get::<_, i64>(1)?,
        "costUsd": r.get::<_, f64>(2)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  }
  Ok(serde_json::json!({
    "policy": policy, "items": items,
    "sessionSpentUsd": session_spent, "sessionPercent": session_pct,
    "sessionLevel": session_level,
    "monthlySpentUsd": monthly_spent,
    "monthlyPercent": monthly_pct, "monthlyLevel": monthly_level,
    "last": last,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "护栏检查成本预算已启用：24h ${session_spent:.4}\
         （{session_pct:.0}%，{session_level}），30d \
         ${monthly_spent:.4}（{monthly_pct:.0}%，{monthly_level}）"),
      None => "护栏检查成本预算未启用".to_string(),
    },
  }))
}

fn guard_cost_manage(
  s: &Store, action: &str, guardrail: &str, cost_usd: f64,
) -> Result<serde_json::Value, String> {
  let policy = guard_cost_policy(s);
  match action {
    "record" => {
      if guardrail.trim().is_empty() {
        return Err("护栏名不能为空".into());
      }
      s.conn.execute(
        "INSERT INTO guardrail_cost_entries VALUES(?1,?2,?3,?4)",
        params![uuid::Uuid::new_v4().to_string(), guardrail,
                cost_usd.max(0.0), now_ms()],
      ).map_err(|e| e.to_string())?;
      let (session_spent, monthly_spent) = guard_cost_sums(s);
      let (sp, sl) = budget_level(session_spent,
        policy.session_budget_usd, policy.warn_percent);
      let (mp, ml) = budget_level(monthly_spent,
        policy.monthly_budget_usd, policy.warn_percent);
      if sl != "ok" || ml != "ok" {
        log_decision(s, "guardrail_cost_budget", sl,
          &format!("护栏成本 24h ${session_spent:.4}（{sp:.0}% {sl}），\
            30d ${monthly_spent:.4}（{mp:.0}% {ml}）"));
      }
      Ok(serde_json::json!({
        "sessionPercent": sp, "sessionLevel": sl,
        "monthlyPercent": mp, "monthlyLevel": ml,
        "note": format!(
          "已记录护栏 {guardrail} 检查成本 ${cost_usd:.4}；\
           24h 累计 ${session_spent:.4}（预算 {sp:.0}%，{sl}），\
           30d 累计 ${monthly_spent:.4}（预算 {mp:.0}%，{ml}）") }))
    }
    "scan" => {
      let v = guard_cost_value(s, None)?;
      Ok(serde_json::json!({
        "sessionLevel": v["sessionLevel"],
        "monthlyLevel": v["monthlyLevel"],
        "note": v["note"].clone() }))
    }
    _ => Err("action 须为 record 或 scan".into()),
  }
}

#[tauri::command]
pub fn agentos_guardrail_cost_budget_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| guard_cost_value(s, None))
}

#[tauri::command]
pub fn agentos_guardrail_cost_budget_set(
  app: AppHandle, policy: GuardCostPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "guardrail_cost_budget_policy", &policy)?;
    guard_cost_value(s, None)
  })
}

#[tauri::command]
pub fn agentos_guardrail_cost_budget_manage(
  app: AppHandle, action: String, guardrail: String,
  cost_usd: f64,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = guard_cost_manage(s, &action, &guardrail, cost_usd)?;
    guard_cost_value(s, Some(last))
  })
}

#[cfg(test)]
mod tests26 {
  use super::*;

  #[test]
  fn evalpoint_gaps_by_category() {
    let entries = vec![
      ("pii-in".into(), "pii".into(), "in_process".into()),
      ("pii-gate".into(), "pii".into(), "gate".into()),
    ];
    let gaps = evalpoint_gaps(&entries);
    assert_eq!(gaps.len(), 1);
    assert!(gaps[0].contains("gateway"));
    assert_eq!(normalize_eval_point("bogus"), "in_process");
    let s = Store::open_memory().unwrap();
    evalpoint_manage(&s, "register", "pii-in", "pii", "in_process")
      .unwrap();
    let scan = evalpoint_manage(&s, "scan", "", "", "").unwrap();
    assert_eq!(scan["gaps"], 2);
  }

  #[test]
  fn forget_verify_and_purge() {
    assert!(forget_verdict(0, 0, 0).0);
    assert!(!forget_verdict(0, 1, 0).0);
    let s = Store::open_memory().unwrap();
    s.conn.execute(
      "INSERT INTO memories VALUES('m1','global','偏好','内容','',?1)",
      params![now_ms()]).unwrap();
    s.conn.execute(
      "INSERT INTO kb_docs VALUES('d1','memory','记忆：偏好','内容',?1)",
      params![now_ms()]).unwrap();
    s.conn.execute(
      "INSERT INTO kb_chunks VALUES('c1','d1',0,'内容','{}')",
      []).unwrap();
    // 只验证：残留 → 不完整
    let v = forget_manage(&s, "verify", "m1", "").unwrap();
    assert_eq!(v["complete"], false);
    // 删除并验证：三处清零 → 完整
    let p = forget_manage(&s, "purge_verify", "m1", "偏好").unwrap();
    assert_eq!(p["complete"], true);
    assert_eq!(count(&s, "SELECT COUNT(*) FROM memories"), 0);
    assert_eq!(count(&s, "SELECT COUNT(*) FROM kb_chunks"), 0);
  }

  #[test]
  fn incident_close_bulk() {
    let (total, _) = closure_summary(2, 1, 1, 3);
    assert_eq!(total, 4);
    let s = Store::open_memory().unwrap();
    s.conn.execute(
      "INSERT INTO watchdog_alerts VALUES('w1','g1','stall','high',\
       '节点停滞','fp','open',?1)", params![now_ms()]).unwrap();
    s.conn.execute(
      "INSERT INTO watchdog_alerts VALUES('w2','g2','stall','low',\
       '其他','fp','open',?1)", params![now_ms()]).unwrap();
    s.conn.execute(
      "INSERT INTO node_traces VALUES('t1','goal','g1','n1','节点',\
       'agent','failed',?1,?1,10,'','',0,'boom')",
      params![now_ms()]).unwrap();
    let prev = incident_close_manage(&s, "preview", "g1", "")
      .unwrap();
    assert_eq!(prev["watchdogOpen"], 1);
    let closed = incident_close_manage(&s, "close", "g1", "")
      .unwrap();
    assert_eq!(closed["watchdogClosed"], 1);
    assert_eq!(count(&s,
      "SELECT COUNT(*) FROM watchdog_alerts WHERE status='closed'"),
      1);
    assert_eq!(count(&s, "SELECT COUNT(*) FROM incident_closures"),
      1);
  }

  #[test]
  fn session_eval_score_and_regression() {
    assert_eq!(session_score(4, 0, 0, 4), 100.0);
    assert!(session_score(2, 2, 1, 4) < 50.0);
    assert_eq!(session_score(0, 0, 0, 0), 0.0);
    assert_eq!(regression_verdict(70.0, Some(90.0), 10.0).0,
      "regressed");
    assert_eq!(regression_verdict(95.0, Some(90.0), 10.0).0,
      "stable");
    assert_eq!(regression_verdict(50.0, None, 10.0).0,
      "no_baseline");
    let s = Store::open_memory().unwrap();
    s.conn.execute(
      "INSERT INTO goals VALUES('g1','目标A','','peer','done',\
       10,1,?1)", params![now_ms()]).unwrap();
    s.conn.execute(
      "INSERT INTO task_nodes VALUES('n1','g1','a','agent','','',\
       '','[]','done',0,1,'ok',0.5)", []).unwrap();
    s.conn.execute(
      "INSERT INTO task_nodes VALUES('n2','g1','b','agent','','',\
       '','[]','failed',1,2,'',0)", []).unwrap();
    let r1 = session_eval_run(&s, "g1").unwrap();
    assert_eq!(r1["verdict"], "no_baseline");
    let r2 = session_eval_run(&s, "g1").unwrap();
    assert_eq!(r2["verdict"], "stable");
  }

  #[test]
  fn app_package_manifest_validate() {
    assert!(manifest_issues("1.0", true, 3, 1, true).is_empty());
    assert_eq!(manifest_issues("", false, 0, 0, false).len(), 4);
    let s = Store::open_memory().unwrap();
    s.conn.execute(
      "INSERT INTO skills VALUES('s1','研究员','d','body',1,1,?1,?1)",
      params![now_ms()]).unwrap();
    s.conn.execute(
      "INSERT INTO kb_docs VALUES('d1','research','文档','内容',?1)",
      params![now_ms()]).unwrap();
    s.conn.execute(
      "INSERT INTO canvas_projects VALUES('r1','研究室','peer',\
       10,0,'',?1,?1)", params![now_ms()]).unwrap();
    app_package_manage(&s, "register", "研究应用", "1.0", "研究员",
      "research", "研究室").unwrap();
    let v = app_package_manage(&s, "validate", "研究应用", "", "",
      "", "").unwrap();
    assert_eq!(v["valid"], true);
    let e = app_package_manage(&s, "export", "研究应用", "", "",
      "", "").unwrap();
    assert!(e["manifestJson"].as_str().unwrap()
      .contains("agentos-app"));
    app_package_manage(&s, "register", "坏包", "", "不存在",
      "nope", "无房间").unwrap();
    let bad = app_package_manage(&s, "validate", "坏包", "", "",
      "", "").unwrap();
    assert_eq!(bad["valid"], false);
  }

  #[test]
  fn guardrail_latency_percentiles() {
    let samples: Vec<(i64, bool)> = (1..=100)
      .map(|i| (i * 10, i > 95)).collect();
    let (p50, p95, rate) = latency_stats(&samples);
    assert_eq!(p50, 500);
    assert_eq!(p95, 950);
    assert!((rate - 5.0).abs() < 0.01);
    assert_eq!(latency_stats(&[]), (0, 0, 0.0));
    let s = Store::open_memory().unwrap();
    guard_latency_manage(&s, "record", "pii", "local", 120, false)
      .unwrap();
    let r = guard_latency_manage(&s, "record", "pii", "local",
      9999, false).unwrap();
    assert!(r["note"].as_str().unwrap().contains("超时"));
    let agg = guard_latency_manage(&s, "aggregate", "", "", 0, false)
      .unwrap();
    assert_eq!(agg["groups"], 1);
  }

  #[test]
  fn semantic_policy_intent_context_match() {
    let (ok, reasons) = semantic_match(
      &["外发数据".into()], &["channel=external".into()],
      "http_*", "外发数据", "channel=external; user=alice",
      "http_post");
    assert!(ok);
    assert_eq!(reasons.len(), 3);
    let (no, _) = semantic_match(
      &["外发数据".into()], &["channel=external".into()],
      "http_*", "查询", "channel=internal", "http_post");
    assert!(!no);
    let s = Store::open_memory().unwrap();
    semantic_manage(&s, "register", "外发管控", "外发数据",
      "channel=external", "http_*", "deny", "", "", "").unwrap();
    let hit = semantic_manage(&s, "check", "", "", "", "", "",
      "外发数据", "channel=external", "http_post").unwrap();
    assert_eq!(hit["matched"], 1);
    let miss = semantic_manage(&s, "check", "", "", "", "", "",
      "查询", "channel=internal", "http_get").unwrap();
    assert_eq!(miss["matched"], 0);
  }

  #[test]
  fn guardrail_four_effects() {
    let kw = vec!["secret".to_string()];
    let (out, applied, _) =
      apply_effect("redactOutput", "output", "key=secret end", &kw);
    assert!(applied && out.contains("[REDACTED]"));
    let (out, applied, _) =
      apply_effect("suppressOutput", "output", "secret", &kw);
    assert!(applied && out.contains("扣留"));
    let (out, applied, _) = apply_effect(
      "interruptOutput", "output", "hello secret world", &kw);
    assert!(applied && out.starts_with("hello ")
      && out.contains("中断"));
    // 阶段不匹配不执行
    let (_, applied, _) =
      apply_effect("redactInput", "output", "secret", &kw);
    assert!(!applied);
    let s = Store::open_memory().unwrap();
    guard_effect_manage(&s, "register", "g1", "redactInput",
      "secret", "", "").unwrap();
    let r = guard_effect_manage(&s, "apply", "g1", "", "",
      "input", "token secret").unwrap();
    assert_eq!(r["applied"], true);
  }

  #[test]
  fn intent_consistency_check() {
    let (ok, extra) = intent_consistent(
      &["查询".into(), "汇总".into()], &["查询".into()]);
    assert!(ok && extra.is_empty());
    let (no, extra) = intent_consistent(
      &["查询".into()], &["查询".into(), "删除".into()]);
    assert!(!no && extra == vec!["删除".to_string()]);
    let s = Store::open_memory().unwrap();
    intent_check_manage(&s, "declare", "goal-1", "查询,汇总",
      "", "").unwrap();
    let ok = intent_check_manage(&s, "check", "goal-1", "",
      "查询", "search").unwrap();
    assert_eq!(ok["verdict"], "allow");
    let bad = intent_check_manage(&s, "check", "goal-1", "",
      "删除", "file_delete").unwrap();
    assert_eq!(bad["consistent"], false);
  }

  #[test]
  fn guardrail_cost_budget_levels() {
    assert_eq!(budget_level(0.5, 1.0, 80.0).1, "ok");
    assert_eq!(budget_level(0.9, 1.0, 80.0).1, "warn");
    assert_eq!(budget_level(1.2, 1.0, 80.0).1, "exceeded");
    assert_eq!(budget_level(5.0, 0.0, 80.0).1, "unlimited");
    let s = Store::open_memory().unwrap();
    let r = guard_cost_manage(&s, "record", "pii", 0.25).unwrap();
    assert!(r["note"].as_str().unwrap().contains("24h"));
    let scan = guard_cost_manage(&s, "scan", "", 0.0).unwrap();
    assert!(scan["note"].as_str().unwrap().contains("护栏")
      || scan["note"].as_str().unwrap().contains("未启用"));
  }
}
