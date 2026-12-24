//! 第二十七轮（2026-12-24，§30 候选 4-10 七项）：评估
//! 部署门禁、四类活动护栏覆盖分维、hash-chain 审计链
//! 校验、等待与返工成本归因、不完整测量显形、拒绝消息
//! 模板登记、租户读隔离审计。只借功能形态（离线实验作
//! 部署门禁、四类活动覆盖、哈希链防篡改、等待/返工成本
//! 可见、不完整测量显形、拒绝消息可配置、租户读隔离），
//! 不复制外部代码；新命令同步 lib.rs/build.rs/
//! capabilities 三处。多为登记/扫描/审计台账；等待/返工
//! 为基于 node_traces 的估算（明示）；租户读隔离为登记
//! 判定+审计，不拦截上游真实读取路径（明示）。
use super::store::{now_ms, Store};
use super::with_store;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use sha2::Digest;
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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct EnabledPolicy {
  pub enabled: bool,
}
impl Default for EnabledPolicy {
  fn default() -> Self { EnabledPolicy { enabled: false } }
}

// ---------- §30-4 评估部署门禁（eval gate 形态） ----------
// 离线实验候选 vs 基线：分数增量与样本量双达标才放行
// 部署，未达标 block 并给出理由；判定留痕可查。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct EvalGatePolicy {
  pub enabled: bool,
  pub min_delta: f64,
  pub min_samples: i64,
}
impl Default for EvalGatePolicy {
  fn default() -> Self {
    EvalGatePolicy { enabled: false, min_delta: 0.0, min_samples: 30 }
  }
}

/// 门禁判定（纯逻辑）：返回 (verdict, reasons)。
pub fn eval_gate_verdict(
  baseline: f64, candidate: f64, samples: i64,
  min_delta: f64, min_samples: i64,
) -> (&'static str, Vec<String>) {
  let mut reasons = vec![];
  let delta = candidate - baseline;
  if delta < min_delta {
    reasons.push(format!(
      "分数增量 {delta:.2} 低于门槛 {min_delta:.2}（基线 {baseline:.2} → 候选 {candidate:.2}）"));
  }
  if samples < min_samples {
    reasons.push(format!(
      "样本量 {samples} 低于门槛 {min_samples}，结论不可靠"));
  }
  if reasons.is_empty() {
    ("deploy", vec![format!(
      "增量 {delta:.2}、样本 {samples} 双达标，放行部署")])
  } else {
    ("block", reasons)
  }
}

fn eval_gate_policy(s: &Store) -> EvalGatePolicy {
  setting_json(s, "eval_deploy_gate_policy")
}

fn eval_gate_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy = eval_gate_policy(s);
  let mut items = vec![];
  let mut stmt = s.conn.prepare(
    "SELECT name,candidate,baseline_score,candidate_score,samples,\
     verdict,reasons FROM eval_deploy_gates \
     ORDER BY updated_at_ms DESC LIMIT 40",
  ).map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| {
    Ok(serde_json::json!({
      "name": r.get::<_, String>(0)?,
      "candidate": r.get::<_, String>(1)?,
      "baselineScore": r.get::<_, f64>(2)?,
      "candidateScore": r.get::<_, f64>(3)?,
      "samples": r.get::<_, i64>(4)?,
      "verdict": r.get::<_, String>(5)?,
      "reasons": r.get::<_, String>(6)?,
    }))
  }).map_err(|e| e.to_string())?;
  for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  let blocked = items.iter()
    .filter(|i| i["verdict"] == "block").count();
  Ok(serde_json::json!({
    "policy": policy, "items": items, "blocked": blocked,
    "last": last,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "评估部署门禁已启用：{} 个实验登记，{} 个被拦截（增量门槛 {:.2}、样本门槛 {}）",
        items.len(), blocked, policy.min_delta, policy.min_samples),
      None => "评估部署门禁未启用".to_string(),
    },
  }))
}

fn eval_gate_manage(
  s: &Store, action: &str, name: &str, candidate: &str,
  baseline: f64, candidate_score: f64, samples: i64,
) -> Result<serde_json::Value, String> {
  match action {
    "register" | "evaluate" => {
      if name.trim().is_empty() {
        return Err("实验名不能为空".into());
      }
      let policy = eval_gate_policy(s);
      let (verdict, reasons) = eval_gate_verdict(
        baseline, candidate_score, samples,
        policy.min_delta, policy.min_samples);
      s.conn.execute(
        "INSERT INTO eval_deploy_gates VALUES(?1,?2,?3,?4,?5,?6,?7,?8) \
         ON CONFLICT(name) DO UPDATE SET candidate=?2, \
         baseline_score=?3, candidate_score=?4, samples=?5, \
         verdict=?6, reasons=?7, updated_at_ms=?8",
        params![name, candidate, baseline, candidate_score, samples,
                verdict, reasons.join("；"), now_ms()],
      ).map_err(|e| e.to_string())?;
      log_decision(s, "eval_deploy_gate", verdict,
        &format!("实验 {name} 候选 {candidate}：{}", reasons.join("；")));
      Ok(serde_json::json!({
        "verdict": verdict, "reasons": reasons,
        "note": format!("实验 {name} 门禁判定 {}：{}",
          if verdict == "deploy" { "放行部署" } else { "拦截部署" },
          reasons.join("；")),
      }))
    }
    "scan" => {
      let blocked = count(s,
        "SELECT COUNT(*) FROM eval_deploy_gates WHERE verdict='block'");
      let total = count(s, "SELECT COUNT(*) FROM eval_deploy_gates");
      Ok(serde_json::json!({
        "blocked": blocked, "total": total,
        "note": format!("部署门禁扫描：{total} 个实验，{blocked} 个被拦截未达标"),
      }))
    }
    _ => Err("action 须为 register 或 scan".into()),
  }
}

#[tauri::command]
pub fn agentos_eval_deploy_gate_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| eval_gate_value(s, None))
}

#[tauri::command]
pub fn agentos_eval_deploy_gate_set(
  app: AppHandle, policy: EvalGatePolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "eval_deploy_gate_policy", &policy)?;
    eval_gate_value(s, None)
  })
}

#[tauri::command]
pub fn agentos_eval_deploy_gate_manage(
  app: AppHandle, action: String, name: String,
  candidate: String, baseline_score: f64,
  candidate_score: f64, samples: i64,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = eval_gate_manage(
      s, &action, &name, &candidate,
      baseline_score, candidate_score, samples)?;
    eval_gate_value(s, Some(last))
  })
}

// ---------- §30-5 四类活动护栏覆盖分维 ----------
// 消息/回复/工具调用/工具结果四类活动分别登记护栏覆盖，
// 按类别×活动查缺口（如工具结果无人查，注入可经结果回流）。

pub const ACTIVITIES: [&str; 4] =
  ["message", "reply", "tool_call", "tool_result"];

pub fn normalize_activity(raw: &str) -> &'static str {
  match raw.trim() {
    "reply" => "reply",
    "tool_call" => "tool_call",
    "tool_result" => "tool_result",
    _ => "message",
  }
}

/// 覆盖缺口（纯逻辑）：按类别查四类活动是否都有护栏。
pub fn activity_gaps(
  entries: &[(String, String, String)], // (name, category, activity)
) -> Vec<String> {
  let mut cats: Vec<String> = vec![];
  for (_, c, _) in entries {
    if !cats.contains(c) { cats.push(c.clone()); }
  }
  let mut gaps = vec![];
  for cat in &cats {
    for act in ACTIVITIES {
      let covered = entries.iter().any(|(_, c, a)|
        c == cat && normalize_activity(a) == act);
      if !covered {
        gaps.push(format!("类别 {cat} 在活动 {act} 无护栏覆盖（缺口）"));
      }
    }
  }
  gaps
}

fn activity_entries(
  s: &Store,
) -> Result<Vec<(String, String, String)>, String> {
  let mut out = vec![];
  let mut stmt = s.conn.prepare(
    "SELECT name,category,activity FROM activity_coverages \
     ORDER BY updated_at_ms DESC LIMIT 80",
  ).map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| {
    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?,
        r.get::<_, String>(2)?))
  }).map_err(|e| e.to_string())?;
  for row in rows { out.push(row.map_err(|e| e.to_string())?); }
  Ok(out)
}

fn activity_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy: EnabledPolicy =
    setting_json(s, "activity_coverage_policy");
  let entries = activity_entries(s)?;
  let gaps = activity_gaps(&entries);
  let items: Vec<serde_json::Value> = entries.iter().map(|(n, c, a)|
    serde_json::json!({ "name": n, "category": c, "activity": a })
  ).collect();
  Ok(serde_json::json!({
    "policy": policy, "items": items, "gaps": gaps, "last": last,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "四类活动护栏覆盖已启用：{} 条覆盖登记，缺口 {} 个{}",
        items.len(), gaps.len(),
        if gaps.is_empty() { String::new() }
        else { format!("：{}", gaps.join("；")) }),
      None => "四类活动护栏覆盖未启用".to_string(),
    },
  }))
}

fn activity_manage(
  s: &Store, action: &str, name: &str, category: &str,
  activity: &str,
) -> Result<serde_json::Value, String> {
  match action {
    "register" => {
      if name.trim().is_empty() {
        return Err("护栏名不能为空".into());
      }
      let activity = normalize_activity(activity);
      let category = if category.trim().is_empty() {
        "general"
      } else { category.trim() };
      s.conn.execute(
        "INSERT INTO activity_coverages VALUES(?1,?2,?3,?4) \
         ON CONFLICT(name,activity) DO UPDATE SET category=?2, \
         updated_at_ms=?4",
        params![name, category, activity, now_ms()],
      ).map_err(|e| e.to_string())?;
      log_decision(s, "activity_coverage", "register",
        &format!("护栏 {name}（{category}）覆盖活动 {activity}"));
      Ok(serde_json::json!({ "note": format!(
        "已登记护栏 {name}（类别 {category}）覆盖活动 {activity}") }))
    }
    "scan" => {
      let entries = activity_entries(s)?;
      let gaps = activity_gaps(&entries);
      if !gaps.is_empty() {
        log_decision(s, "activity_coverage", "gaps", &gaps.join("；"));
      }
      Ok(serde_json::json!({ "gaps": gaps.len(), "note": format!(
        "四类活动覆盖扫描：{} 条登记，缺口 {} 个{}",
        entries.len(), gaps.len(),
        if gaps.is_empty() { "，四类活动全覆盖".to_string() }
        else { format!("：\n{}", gaps.join("\n")) }) }))
    }
    _ => Err("action 须为 register 或 scan".into()),
  }
}

#[tauri::command]
pub fn agentos_activity_coverage_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| activity_value(s, None))
}

#[tauri::command]
pub fn agentos_activity_coverage_set(
  app: AppHandle, policy: EnabledPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "activity_coverage_policy", &policy)?;
    activity_value(s, None)
  })
}

#[tauri::command]
pub fn agentos_activity_coverage_manage(
  app: AppHandle, action: String, name: String,
  category: String, activity: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = activity_manage(s, &action, &name, &category, &activity)?;
    activity_value(s, Some(last))
  })
}

// ---------- §30-6 hash-chain 审计链校验 ----------
// 审计条目逐条哈希链接（hash = sha256(prev|seq|payload|ts)），
// 任一条被篡改/删除，后续链校验即断裂显形。

pub const GENESIS_HASH: &str = "genesis";

/// 链哈希（纯逻辑）。
pub fn chain_hash(
  prev: &str, seq: i64, payload: &str, ts: i64,
) -> String {
  let material = format!("{prev}|{seq}|{payload}|{ts}");
  sha2::Sha256::digest(material.as_bytes())
    .iter().map(|b| format!("{b:02x}")).collect()
}

/// 链校验（纯逻辑）：条目须按 seq 升序，返回断裂 seq 列表。
pub fn chain_broken(
  entries: &[(i64, String, String, String, i64)],
  // (seq, payload, prev_hash, hash, ts)
) -> Vec<i64> {
  let mut broken = vec![];
  let mut prev = GENESIS_HASH.to_string();
  let mut expect_seq = 1i64;
  for (seq, payload, prev_hash, hash, ts) in entries {
    let ok = *seq == expect_seq
      && *prev_hash == prev
      && *hash == chain_hash(prev_hash, *seq, payload, *ts);
    if !ok { broken.push(*seq); }
    prev = hash.clone();
    expect_seq = seq + 1;
  }
  broken
}

fn chain_entries(
  s: &Store,
) -> Result<Vec<(i64, String, String, String, i64)>, String> {
  let mut out = vec![];
  let mut stmt = s.conn.prepare(
    "SELECT seq,payload,prev_hash,hash,created_at_ms \
     FROM audit_hash_chain ORDER BY seq",
  ).map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| {
    Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?,
        r.get::<_, String>(2)?, r.get::<_, String>(3)?,
        r.get::<_, i64>(4)?))
  }).map_err(|e| e.to_string())?;
  for row in rows { out.push(row.map_err(|e| e.to_string())?); }
  Ok(out)
}

fn chain_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy: EnabledPolicy = setting_json(s, "audit_hash_chain_policy");
  let entries = chain_entries(s)?;
  let broken = chain_broken(&entries);
  let items: Vec<serde_json::Value> = entries.iter().rev().take(20)
    .map(|(seq, payload, _, hash, ts)| serde_json::json!({
      "seq": seq, "payload": payload,
      "hash": &hash[..hash.len().min(12)], "createdAtMs": ts,
    })).collect();
  Ok(serde_json::json!({
    "policy": policy, "items": items,
    "total": entries.len(), "broken": broken, "last": last,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "hash-chain 审计链已启用：{} 条，{}",
        entries.len(),
        if broken.is_empty() { "链完整未篡改".to_string() }
        else { format!("断裂于 seq {:?}", broken) }),
      None => "hash-chain 审计链未启用".to_string(),
    },
  }))
}

fn chain_manage(
  s: &Store, action: &str, payload: &str,
) -> Result<serde_json::Value, String> {
  match action {
    "append" => {
      if payload.trim().is_empty() {
        return Err("审计内容不能为空".into());
      }
      let (seq, prev): (i64, String) = s.conn.query_row(
        "SELECT COALESCE(MAX(seq),0)+1, COALESCE(\
         (SELECT hash FROM audit_hash_chain ORDER BY seq DESC LIMIT 1),\
         ?1) FROM audit_hash_chain",
        params![GENESIS_HASH], |r| Ok((r.get(0)?, r.get(1)?)),
      ).map_err(|e| e.to_string())?;
      let ts = now_ms();
      let hash = chain_hash(&prev, seq, payload, ts);
      s.conn.execute(
        "INSERT INTO audit_hash_chain VALUES(?1,?2,?3,?4,?5)",
        params![seq, payload, prev, hash, ts],
      ).map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "seq": seq, "hash": &hash[..12],
        "note": format!("审计条目已入链 seq={seq} hash={}…", &hash[..12]),
      }))
    }
    "seal_guard_log" => {
      // 把最近一条护栏决策日志封入链（防事后改日志）
      let detail: Option<String> = s.conn.query_row(
        "SELECT tool||'/'||action||': '||detail FROM tool_guard_log \
         ORDER BY created_at_ms DESC LIMIT 1",
        [], |r| r.get(0),
      ).ok();
      match detail {
        Some(d) => chain_manage(s, "append", &d),
        None => Err("暂无护栏决策日志可封链".into()),
      }
    }
    "verify" => {
      let entries = chain_entries(s)?;
      let broken = chain_broken(&entries);
      if !broken.is_empty() {
        log_decision(s, "audit_hash_chain", "tamper_detected",
          &format!("审计链断裂 seq {:?}", broken));
      }
      Ok(serde_json::json!({
        "total": entries.len(), "broken": broken,
        "note": if broken.is_empty() {
          format!("审计链校验通过：{} 条完整未篡改", entries.len())
        } else {
          format!("⚠️ 审计链断裂：seq {:?} 被篡改/删除/乱序", broken)
        },
      }))
    }
    _ => Err("action 须为 append/seal_guard_log/verify".into()),
  }
}

#[tauri::command]
pub fn agentos_audit_hash_chain_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| chain_value(s, None))
}

#[tauri::command]
pub fn agentos_audit_hash_chain_set(
  app: AppHandle, policy: EnabledPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "audit_hash_chain_policy", &policy)?;
    chain_value(s, None)
  })
}

#[tauri::command]
pub fn agentos_audit_hash_chain_manage(
  app: AppHandle, action: String, payload: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = chain_manage(s, &action, &payload)?;
    chain_value(s, Some(last))
  })
}

// ---------- §30-7 等待与返工成本归因 ----------
// 基于 node_traces 按目标归因：总跨度-节点耗时=等待估算，
// 重试占比耗时=返工估算；均为估算并明示，非精确计费。

/// 归因估算（纯逻辑）：返回 (wait_ms, rework_ms)。
pub fn wait_rework_estimate(
  span_ms: i64, busy_ms: i64, rework_ms: i64,
) -> (i64, i64) {
  ((span_ms - busy_ms).max(0), rework_ms.max(0))
}

/// 单节点返工估算（纯逻辑）：重试 r 次约 r/(r+1) 耗时属返工。
pub fn node_rework_ms(duration_ms: i64, retries: i64) -> i64 {
  if retries <= 0 || duration_ms <= 0 { return 0; }
  duration_ms * retries / (retries + 1)
}

fn wait_rework_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy: EnabledPolicy = setting_json(s, "wait_rework_policy");
  let mut items = vec![];
  let mut stmt = s.conn.prepare(
    "SELECT goal_id,goal_title,wait_ms,rework_ms,total_ms,retries,\
     failed FROM wait_rework_scans ORDER BY created_at_ms DESC LIMIT 30",
  ).map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| {
    Ok(serde_json::json!({
      "goalId": r.get::<_, String>(0)?,
      "goalTitle": r.get::<_, String>(1)?,
      "waitMs": r.get::<_, i64>(2)?,
      "reworkMs": r.get::<_, i64>(3)?,
      "totalMs": r.get::<_, i64>(4)?,
      "retries": r.get::<_, i64>(5)?,
      "failed": r.get::<_, i64>(6)?,
    }))
  }).map_err(|e| e.to_string())?;
  for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  Ok(serde_json::json!({
    "policy": policy, "items": items, "last": last,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "等待与返工归因已启用：最近 {} 次扫描（估算口径）", items.len()),
      None => "等待与返工成本归因未启用".to_string(),
    },
  }))
}

fn wait_rework_manage(
  s: &Store, action: &str, goal_id: &str,
) -> Result<serde_json::Value, String> {
  match action {
    "scan" => {
      // 按目标聚合 traces（goal_id 为空扫全部目标取前 20）
      let mut stmt = s.conn.prepare(
        "SELECT owner_id, MIN(started_at_ms), MAX(finished_at_ms), \
         COALESCE(SUM(duration_ms),0), COALESCE(SUM(retries),0), \
         SUM(CASE WHEN status='failed' THEN 1 ELSE 0 END), \
         COALESCE(SUM(duration_ms*retries/(retries+1)),0) \
         FROM node_traces WHERE scope='goal' \
         AND (?1='' OR owner_id=?1) GROUP BY owner_id \
         ORDER BY MAX(finished_at_ms) DESC LIMIT 20",
      ).map_err(|e| e.to_string())?;
      let rows = stmt.query_map(params![goal_id], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?,
            r.get::<_, i64>(2)?, r.get::<_, i64>(3)?,
            r.get::<_, i64>(4)?, r.get::<_, i64>(5)?,
            r.get::<_, i64>(6)?))
      }).map_err(|e| e.to_string())?;
      let mut scanned = vec![];
      for row in rows {
        let (gid, t0, t1, busy, retries, failed, rework_raw) =
          row.map_err(|e| e.to_string())?;
        let span = (t1 - t0).max(0);
        let (wait, rework) =
          wait_rework_estimate(span, busy, rework_raw);
        let title: String = s.conn.query_row(
          "SELECT title FROM goals WHERE id=?1", params![gid],
          |r| r.get(0)).unwrap_or_else(|_| gid.clone());
        s.conn.execute(
          "INSERT INTO wait_rework_scans VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
          params![uuid::Uuid::new_v4().to_string(), gid, title,
                  wait, rework, span, retries, failed,
                  "估算：等待=跨度-节点耗时，返工=重试占比耗时",
                  now_ms()],
        ).map_err(|e| e.to_string())?;
        scanned.push(format!(
          "{title}：总跨度 {:.1}s，等待估算 {:.1}s，返工估算 {:.1}s，重试 {retries}，失败 {failed}",
          span as f64 / 1000.0, wait as f64 / 1000.0,
          rework as f64 / 1000.0));
      }
      if scanned.is_empty() {
        return Ok(serde_json::json!({
          "scanned": 0,
          "note": "暂无目标运行记录（node_traces 为空），派发运行后可归因",
        }));
      }
      log_decision(s, "wait_rework", "scan", &scanned.join("；"));
      Ok(serde_json::json!({
        "scanned": scanned.len(),
        "note": format!("等待/返工归因（估算）：\n{}", scanned.join("\n")),
      }))
    }
    _ => Err("action 须为 scan".into()),
  }
}

#[tauri::command]
pub fn agentos_wait_rework_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| wait_rework_value(s, None))
}

#[tauri::command]
pub fn agentos_wait_rework_set(
  app: AppHandle, policy: EnabledPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "wait_rework_policy", &policy)?;
    wait_rework_value(s, None)
  })
}

#[tauri::command]
pub fn agentos_wait_rework_manage(
  app: AppHandle, action: String, goal_id: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = wait_rework_manage(s, &action, &goal_id)?;
    wait_rework_value(s, Some(last))
  })
}

// ---------- §30-8 不完整测量显形 ----------
// 评估/测量计划登记期望样本与必填字段，实际样本不足或
// 字段缺失即显形，避免拿残缺数据下结论。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct MeasurementPolicy {
  pub enabled: bool,
  pub min_percent: f64,
}
impl Default for MeasurementPolicy {
  fn default() -> Self {
    MeasurementPolicy { enabled: false, min_percent: 90.0 }
  }
}

/// 完整度判定（纯逻辑）：返回 (percent, complete, issues)。
pub fn completeness(
  expected: i64, actual: i64, missing: &[String], min_percent: f64,
) -> (f64, bool, Vec<String>) {
  let mut issues = vec![];
  let percent = if expected > 0 {
    (actual as f64 / expected as f64 * 100.0).min(100.0)
  } else {
    issues.push("未登记期望样本量，无法判断完整度".to_string());
    0.0
  };
  if expected > 0 && percent < min_percent {
    issues.push(format!(
      "样本完整度 {percent:.0}%（{actual}/{expected}）低于门槛 {min_percent:.0}%"));
  }
  if !missing.is_empty() {
    issues.push(format!("缺失字段：{}", missing.join("、")));
  }
  (percent, issues.is_empty(), issues)
}

fn measurement_policy(s: &Store) -> MeasurementPolicy {
  setting_json(s, "measurement_completeness_policy")
}

fn measurement_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy = measurement_policy(s);
  let mut items = vec![];
  let mut stmt = s.conn.prepare(
    "SELECT name,expected,actual,missing_fields FROM measurement_plans \
     ORDER BY updated_at_ms DESC LIMIT 40",
  ).map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| {
    Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?,
        r.get::<_, i64>(2)?, r.get::<_, String>(3)?))
  }).map_err(|e| e.to_string())?;
  let mut incomplete = 0;
  for row in rows {
    let (name, expected, actual, missing_raw) =
      row.map_err(|e| e.to_string())?;
    let missing = split_list(&missing_raw);
    let (percent, complete, issues) =
      completeness(expected, actual, &missing, policy.min_percent);
    if !complete { incomplete += 1; }
    items.push(serde_json::json!({
      "name": name, "expected": expected, "actual": actual,
      "percent": percent, "complete": complete, "issues": issues,
    }));
  }
  Ok(serde_json::json!({
    "policy": policy, "items": items, "incomplete": incomplete,
    "last": last,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "不完整测量显形已启用：{} 个测量计划，{} 个不完整（门槛 {:.0}%）",
        items.len(), incomplete, policy.min_percent),
      None => "不完整测量显形未启用".to_string(),
    },
  }))
}

fn measurement_manage(
  s: &Store, action: &str, name: &str, expected: i64,
  actual: i64, missing_fields: &str,
) -> Result<serde_json::Value, String> {
  match action {
    "register" => {
      if name.trim().is_empty() {
        return Err("测量计划名不能为空".into());
      }
      s.conn.execute(
        "INSERT INTO measurement_plans VALUES(?1,?2,?3,?4,?5) \
         ON CONFLICT(name) DO UPDATE SET expected=?2, actual=?3, \
         missing_fields=?4, updated_at_ms=?5",
        params![name, expected, actual, missing_fields, now_ms()],
      ).map_err(|e| e.to_string())?;
      let policy = measurement_policy(s);
      let (percent, complete, issues) = completeness(
        expected, actual, &split_list(missing_fields),
        policy.min_percent);
      if !complete {
        log_decision(s, "measurement", "incomplete",
          &format!("{name}：{}", issues.join("；")));
      }
      Ok(serde_json::json!({
        "percent": percent, "complete": complete,
        "note": if complete {
          format!("测量 {name} 完整（{actual}/{expected}，{percent:.0}%）")
        } else {
          format!("⚠️ 测量 {name} 不完整：{}", issues.join("；"))
        },
      }))
    }
    "scan" => {
      let v = measurement_value(s, None)?;
      Ok(serde_json::json!({
        "incomplete": v["incomplete"],
        "note": format!("不完整测量扫描：{} 个计划中 {} 个不完整，结论引用前请补齐",
          v["items"].as_array().map(|a| a.len()).unwrap_or(0),
          v["incomplete"]),
      }))
    }
    _ => Err("action 须为 register 或 scan".into()),
  }
}

#[tauri::command]
pub fn agentos_measurement_completeness_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| measurement_value(s, None))
}

#[tauri::command]
pub fn agentos_measurement_completeness_set(
  app: AppHandle, policy: MeasurementPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "measurement_completeness_policy", &policy)?;
    measurement_value(s, None)
  })
}

#[tauri::command]
pub fn agentos_measurement_completeness_manage(
  app: AppHandle, action: String, name: String,
  expected: i64, actual: i64, missing_fields: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = measurement_manage(
      s, &action, &name, expected, actual, &missing_fields)?;
    measurement_value(s, Some(last))
  })
}

// ---------- §30-9 拒绝消息模板登记 ----------
// 护栏拒绝消息可配置模板，占位符 {guardrail}/{reason}/
// {tool}/{policy} 渲染；未提供值的占位符显形不静默吞掉。

/// 模板渲染（纯逻辑）：返回 (rendered, missing_vars)。
pub fn render_refusal(
  body: &str, vars: &[(&str, &str)],
) -> (String, Vec<String>) {
  let mut out = body.to_string();
  for (k, v) in vars {
    if !v.is_empty() {
      out = out.replace(&format!("{{{k}}}"), v);
    }
  }
  let mut missing = vec![];
  let mut rest = out.as_str();
  while let Some(start) = rest.find('{') {
    if let Some(end) = rest[start..].find('}') {
      let var = &rest[start + 1..start + end];
      if !var.is_empty() && !missing.contains(&var.to_string()) {
        missing.push(var.to_string());
      }
      rest = &rest[start + end + 1..];
    } else { break; }
  }
  (out, missing)
}

fn refusal_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy: EnabledPolicy = setting_json(s, "refusal_template_policy");
  let mut items = vec![];
  let mut stmt = s.conn.prepare(
    "SELECT name,body,renders FROM refusal_templates \
     ORDER BY updated_at_ms DESC LIMIT 40",
  ).map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| {
    Ok(serde_json::json!({
      "name": r.get::<_, String>(0)?,
      "body": r.get::<_, String>(1)?,
      "renders": r.get::<_, i64>(2)?,
    }))
  }).map_err(|e| e.to_string())?;
  for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  Ok(serde_json::json!({
    "policy": policy, "items": items, "last": last,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "拒绝消息模板已启用：{} 个模板登记", items.len()),
      None => "拒绝消息模板未启用".to_string(),
    },
  }))
}

fn refusal_manage(
  s: &Store, action: &str, name: &str, body: &str,
  guardrail: &str, reason: &str, tool: &str, policy_name: &str,
) -> Result<serde_json::Value, String> {
  match action {
    "register" => {
      if name.trim().is_empty() || body.trim().is_empty() {
        return Err("模板名与内容不能为空".into());
      }
      s.conn.execute(
        "INSERT INTO refusal_templates VALUES(?1,?2,0,?3) \
         ON CONFLICT(name) DO UPDATE SET body=?2, updated_at_ms=?3",
        params![name, body, now_ms()],
      ).map_err(|e| e.to_string())?;
      log_decision(s, "refusal_template", "register",
        &format!("拒绝模板 {name} 已登记"));
      Ok(serde_json::json!({ "note": format!(
        "已登记拒绝消息模板 {name}（占位符 {{guardrail}}/{{reason}}/{{tool}}/{{policy}}）") }))
    }
    "render" => {
      let stored: Option<String> = s.conn.query_row(
        "SELECT body FROM refusal_templates WHERE name=?1",
        params![name], |r| r.get(0)).ok();
      let template = match stored {
        Some(b) => b,
        None if !body.trim().is_empty() => body.to_string(),
        None => return Err(format!("模板 {name} 未登记")),
      };
      let (rendered, missing) = render_refusal(&template, &[
        ("guardrail", guardrail), ("reason", reason),
        ("tool", tool), ("policy", policy_name),
      ]);
      let _ = s.conn.execute(
        "UPDATE refusal_templates SET renders=renders+1 WHERE name=?1",
        params![name]);
      log_decision(s, "refusal_template", "render",
        &format!("模板 {name} 渲染：{rendered}"));
      Ok(serde_json::json!({
        "rendered": rendered, "missingVars": missing,
        "note": format!("拒绝消息：{rendered}{}",
          if missing.is_empty() { String::new() }
          else { format!("\n⚠️ 未提供值的占位符：{}", missing.join("、")) }),
      }))
    }
    _ => Err("action 须为 register 或 render".into()),
  }
}

#[tauri::command]
pub fn agentos_refusal_template_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| refusal_value(s, None))
}

#[tauri::command]
pub fn agentos_refusal_template_set(
  app: AppHandle, policy: EnabledPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "refusal_template_policy", &policy)?;
    refusal_value(s, None)
  })
}

#[tauri::command]
pub fn agentos_refusal_template_manage(
  app: AppHandle, action: String, name: String, body: String,
  guardrail: String, reason: String, tool: String,
  policy_name: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = refusal_manage(
      s, &action, &name, &body, &guardrail, &reason, &tool,
      &policy_name)?;
    refusal_value(s, Some(last))
  })
}

// ---------- §30-10 租户读隔离审计 ----------
// 登记租户可读作用域，读尝试判定：同租户或有作用域授权
// 放行，跨租户无授权拒绝并审计。登记判定层，不拦截上游
// 真实读取路径（明示）。

/// 读判定（纯逻辑）：返回 (verdict, reason)。
pub fn tenant_read_verdict(
  tenant: &str, owner: &str, resource: &str, grants: &[String],
) -> (&'static str, String) {
  if tenant.trim().is_empty() {
    return ("deny", "未声明租户身份，拒绝".into());
  }
  if tenant == owner {
    return ("allow", "同租户资源，放行".into());
  }
  for g in grants {
    let g = g.trim();
    if g == "*" || resource == g
      || resource.starts_with(&format!("{g}/"))
      || resource.starts_with(&format!("{g}:"))
    {
      return ("allow", format!("作用域授权 {g} 覆盖 {resource}，放行"));
    }
  }
  ("deny", format!(
    "跨租户读：{tenant} 无权读 {owner} 的 {resource}，拒绝"))
}

fn tenant_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy: EnabledPolicy = setting_json(s, "tenant_read_audit_policy");
  let mut grants = vec![];
  let mut stmt = s.conn.prepare(
    "SELECT tenant,scope FROM tenant_read_grants \
     ORDER BY updated_at_ms DESC LIMIT 40",
  ).map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| {
    Ok(serde_json::json!({
      "tenant": r.get::<_, String>(0)?,
      "scope": r.get::<_, String>(1)?,
    }))
  }).map_err(|e| e.to_string())?;
  for row in rows { grants.push(row.map_err(|e| e.to_string())?); }
  let mut attempts = vec![];
  let mut stmt = s.conn.prepare(
    "SELECT tenant,resource,owner,verdict FROM tenant_read_attempts \
     ORDER BY created_at_ms DESC LIMIT 20",
  ).map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| {
    Ok(serde_json::json!({
      "tenant": r.get::<_, String>(0)?,
      "resource": r.get::<_, String>(1)?,
      "owner": r.get::<_, String>(2)?,
      "verdict": r.get::<_, String>(3)?,
    }))
  }).map_err(|e| e.to_string())?;
  for row in rows { attempts.push(row.map_err(|e| e.to_string())?); }
  let denied = count(s,
    "SELECT COUNT(*) FROM tenant_read_attempts WHERE verdict='deny'");
  Ok(serde_json::json!({
    "policy": policy, "items": grants, "attempts": attempts,
    "denied": denied, "last": last,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "租户读隔离审计已启用：{} 条授权，累计拒绝跨租户读 {} 次",
        grants.len(), denied),
      None => "租户读隔离审计未启用".to_string(),
    },
  }))
}

fn tenant_manage(
  s: &Store, action: &str, tenant: &str, scope: &str,
  resource: &str, owner: &str,
) -> Result<serde_json::Value, String> {
  match action {
    "grant" => {
      if tenant.trim().is_empty() || scope.trim().is_empty() {
        return Err("租户与作用域不能为空".into());
      }
      s.conn.execute(
        "INSERT INTO tenant_read_grants VALUES(?1,?2,?3) \
         ON CONFLICT(tenant,scope) DO UPDATE SET updated_at_ms=?3",
        params![tenant, scope, now_ms()],
      ).map_err(|e| e.to_string())?;
      log_decision(s, "tenant_read", "grant",
        &format!("租户 {tenant} 获读作用域 {scope}"));
      Ok(serde_json::json!({ "note": format!(
        "已登记租户 {tenant} 可读作用域 {scope}") }))
    }
    "check" => {
      let mut grants = vec![];
      let mut stmt = s.conn.prepare(
        "SELECT scope FROM tenant_read_grants WHERE tenant=?1",
      ).map_err(|e| e.to_string())?;
      let rows = stmt.query_map(params![tenant], |r| {
        r.get::<_, String>(0)
      }).map_err(|e| e.to_string())?;
      for row in rows { grants.push(row.map_err(|e| e.to_string())?); }
      let (verdict, reason) =
        tenant_read_verdict(tenant, owner, resource, &grants);
      s.conn.execute(
        "INSERT INTO tenant_read_attempts VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), tenant, resource,
                owner, verdict, now_ms()],
      ).map_err(|e| e.to_string())?;
      log_decision(s, "tenant_read", verdict, &reason);
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("租户读判定 {}：{reason}",
          if verdict == "allow" { "放行" } else { "拒绝" }),
      }))
    }
    "scan" => {
      let denied = count(s,
        "SELECT COUNT(*) FROM tenant_read_attempts WHERE verdict='deny'");
      let total = count(s, "SELECT COUNT(*) FROM tenant_read_attempts");
      Ok(serde_json::json!({
        "denied": denied, "total": total,
        "note": format!("租户读审计扫描：{total} 次读尝试，{denied} 次跨租户拒绝"),
      }))
    }
    _ => Err("action 须为 grant/check/scan".into()),
  }
}

#[tauri::command]
pub fn agentos_tenant_read_audit_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| tenant_value(s, None))
}

#[tauri::command]
pub fn agentos_tenant_read_audit_set(
  app: AppHandle, policy: EnabledPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "tenant_read_audit_policy", &policy)?;
    tenant_value(s, None)
  })
}

#[tauri::command]
pub fn agentos_tenant_read_audit_manage(
  app: AppHandle, action: String, tenant: String,
  scope: String, resource: String, owner: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = tenant_manage(
      s, &action, &tenant, &scope, &resource, &owner)?;
    tenant_value(s, Some(last))
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn eval_gate_blocks_and_deploys() {
    assert_eq!(eval_gate_verdict(80.0, 85.0, 100, 0.0, 30).0,
      "deploy");
    let (v, reasons) = eval_gate_verdict(80.0, 79.0, 10, 0.0, 30);
    assert_eq!(v, "block");
    assert_eq!(reasons.len(), 2);
    let s = Store::open_memory().unwrap();
    let r = eval_gate_manage(&s, "register", "exp1", "v2",
      80.0, 85.0, 100).unwrap();
    assert_eq!(r["verdict"], "deploy");
    eval_gate_manage(&s, "register", "exp2", "v3",
      80.0, 70.0, 100).unwrap();
    let scan = eval_gate_manage(&s, "scan", "", "", 0.0, 0.0, 0)
      .unwrap();
    assert_eq!(scan["blocked"], 1);
  }

  #[test]
  fn activity_coverage_gaps() {
    let entries = vec![
      ("pii".into(), "pii".into(), "message".into()),
      ("pii".into(), "pii".into(), "reply".into()),
    ];
    let gaps = activity_gaps(&entries);
    assert_eq!(gaps.len(), 2);
    assert!(gaps.iter().any(|g| g.contains("tool_result")));
    assert_eq!(normalize_activity("bogus"), "message");
    let s = Store::open_memory().unwrap();
    for act in ACTIVITIES {
      activity_manage(&s, "register", "pii", "pii", act).unwrap();
    }
    let scan = activity_manage(&s, "scan", "", "", "").unwrap();
    assert_eq!(scan["gaps"], 0);
  }

  #[test]
  fn audit_hash_chain_tamper() {
    let s = Store::open_memory().unwrap();
    chain_manage(&s, "append", "部署 v1").unwrap();
    chain_manage(&s, "append", "放行工具 http_get").unwrap();
    let ok = chain_manage(&s, "verify", "").unwrap();
    assert_eq!(ok["broken"].as_array().unwrap().len(), 0);
    // 篡改第一条内容 → 链断裂
    s.conn.execute(
      "UPDATE audit_hash_chain SET payload='改过' WHERE seq=1", [])
      .unwrap();
    let bad = chain_manage(&s, "verify", "").unwrap();
    assert_eq!(bad["broken"][0], 1);
    // 删除一条 → seq 不连续断裂
    let s2 = Store::open_memory().unwrap();
    chain_manage(&s2, "append", "a").unwrap();
    chain_manage(&s2, "append", "b").unwrap();
    chain_manage(&s2, "append", "c").unwrap();
    s2.conn.execute("DELETE FROM audit_hash_chain WHERE seq=2", [])
      .unwrap();
    let bad2 = chain_manage(&s2, "verify", "").unwrap();
    assert!(!bad2["broken"].as_array().unwrap().is_empty());
  }

  #[test]
  fn wait_rework_attribution() {
    assert_eq!(wait_rework_estimate(10000, 6000, 1000), (4000, 1000));
    assert_eq!(wait_rework_estimate(5000, 6000, 0), (0, 0));
    assert_eq!(node_rework_ms(900, 2), 600);
    assert_eq!(node_rework_ms(900, 0), 0);
    let s = Store::open_memory().unwrap();
    s.conn.execute(
      "INSERT INTO goals VALUES('g1','目标A','','peer','done',\
       10,1,?1)", params![now_ms()]).unwrap();
    s.conn.execute(
      "INSERT INTO node_traces VALUES('t1','goal','g1','n1','节点',\
       'agent','done',1000,4000,3000,'','',1,'')", []).unwrap();
    s.conn.execute(
      "INSERT INTO node_traces VALUES('t2','goal','g1','n2','节点2',\
       'agent','failed',6000,8000,2000,'','',0,'boom')", []).unwrap();
    let r = wait_rework_manage(&s, "scan", "g1").unwrap();
    assert_eq!(r["scanned"], 1);
    // 跨度 7000，忙碌 5000 → 等待 2000；返工 3000*1/2=1500
    let (wait, rework): (i64, i64) = s.conn.query_row(
      "SELECT wait_ms,rework_ms FROM wait_rework_scans", [],
      |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    assert_eq!((wait, rework), (2000, 1500));
  }

  #[test]
  fn measurement_completeness_flags() {
    let (pct, complete, _) = completeness(100, 95, &[], 90.0);
    assert!(complete && pct == 95.0);
    let (_, complete, issues) =
      completeness(100, 50, &["成本".into()], 90.0);
    assert!(!complete && issues.len() == 2);
    let s = Store::open_memory().unwrap();
    let r = measurement_manage(&s, "register", "回归集", 100, 40,
      "延迟,成本").unwrap();
    assert_eq!(r["complete"], false);
    measurement_manage(&s, "register", "全量集", 100, 100, "")
      .unwrap();
    let scan = measurement_manage(&s, "scan", "", 0, 0, "").unwrap();
    assert_eq!(scan["incomplete"], 1);
  }

  #[test]
  fn refusal_template_render() {
    let (out, missing) = render_refusal(
      "已被 {guardrail} 拒绝：{reason}（工具 {tool}）",
      &[("guardrail", "pii"), ("reason", "含敏感信息"),
        ("tool", "")]);
    assert!(out.contains("pii") && out.contains("含敏感信息"));
    assert_eq!(missing, vec!["tool".to_string()]);
    let s = Store::open_memory().unwrap();
    refusal_manage(&s, "register", "默认拒绝",
      "请求被 {guardrail} 拦截：{reason}", "", "", "", "").unwrap();
    let r = refusal_manage(&s, "render", "默认拒绝", "",
      "pii", "含手机号", "http_post", "").unwrap();
    assert!(r["rendered"].as_str().unwrap().contains("含手机号"));
    assert!(refusal_manage(&s, "render", "不存在", "", "", "", "", "")
      .is_err());
  }

  #[test]
  fn tenant_read_isolation() {
    assert_eq!(tenant_read_verdict("a", "a", "kb/x", &[]).0, "allow");
    assert_eq!(tenant_read_verdict("a", "b", "kb/x", &[]).0, "deny");
    assert_eq!(tenant_read_verdict(
      "a", "b", "kb/shared/doc", &["kb/shared".into()]).0, "allow");
    assert_eq!(tenant_read_verdict("", "b", "kb/x", &[]).0, "deny");
    let s = Store::open_memory().unwrap();
    tenant_manage(&s, "grant", "team-a", "kb/shared", "", "").unwrap();
    let ok = tenant_manage(&s, "check", "team-a", "",
      "kb/shared/doc1", "team-b").unwrap();
    assert_eq!(ok["verdict"], "allow");
    let no = tenant_manage(&s, "check", "team-a", "",
      "kb/private/doc2", "team-b").unwrap();
    assert_eq!(no["verdict"], "deny");
    let scan = tenant_manage(&s, "scan", "", "", "", "").unwrap();
    assert_eq!(scan["denied"], 1);
  }
}
