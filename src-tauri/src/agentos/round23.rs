//! 第二十三轮（2026-12-24，§26 候选 4-10 七项全做）：
//! agent 异常行为检测、政策版本可解释、自定义模型上线
//! 校验、接力式上下文清仓、输出水印合规登记、子 agent
//! 线程跟进、生产反馈改进闭环。只借功能形态（异常基线
//! 偏离告警、政策版本哈希与变更者追溯、自定义模型四项
//! 上线校验、接力分腿强制清上下文与最佳解延迟同步、
//! AI 生成标识/水印合规登记、子 agent 线程持续跟进、
//! 生产反馈自动生成改进事项并追踪复测），不复制外部
//! 代码；新命令同步 lib.rs/build.rs/capabilities 三处。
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

// ---------- 1. agent 异常行为检测（anomaly detection 形态） ----------
// 监控无限循环（同名节点反复出现/重试堆积）、行为漂移
// （失败率显著高于基线）、注入尝试（injection_scans 命中）
// 与事件突发，组合评分达阈值生成告警（同指纹一小时去重）。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AnomalyPolicy {
  pub enabled: bool,
  pub loop_threshold: i64,   // 同名节点数达此值视为疑似循环
  pub burst_threshold: i64,  // 一小时内事件数达此值视为突发
  pub alert_threshold: i64,  // 组合分达此值告警
}
impl Default for AnomalyPolicy {
  fn default() -> Self {
    AnomalyPolicy { enabled: false, loop_threshold: 5,
      burst_threshold: 100, alert_threshold: 60 }
  }
}

/// 异常组合评分（纯逻辑）：循环/漂移/注入/突发四信号。
pub fn anomaly_score(
  policy: &AnomalyPolicy, max_same_title: i64, total_nodes: i64,
  failed_nodes: i64, injection_hits: i64, burst_events: i64,
) -> (i64, Vec<&'static str>) {
  let mut score = 0i64;
  let mut flags = vec![];
  if max_same_title >= policy.loop_threshold.max(2) {
    score += 40;
    flags.push("loop");
  }
  if total_nodes >= 4 {
    let rate = failed_nodes as f64 / total_nodes as f64;
    if rate >= 0.5 {
      score += 30;
      flags.push("drift");
    } else if rate >= 0.3 {
      score += 15;
      flags.push("drift_watch");
    }
  }
  if injection_hits > 0 {
    score += (injection_hits * 15).min(45);
    flags.push("injection");
  }
  if burst_events >= policy.burst_threshold.max(1) {
    score += 25;
    flags.push("burst");
  }
  (score.min(100), flags)
}

fn anomaly_policy(s: &Store) -> AnomalyPolicy {
  setting_json(s, "anomaly_detect_policy")
}

fn anomaly_scan(s: &Store) -> Result<serde_json::Value, String> {
  let policy = anomaly_policy(s);
  let hour_ago = now_ms() - 3_600_000;
  let mut goals: Vec<(String, String)> = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT id,title FROM goals ORDER BY created_at_ms DESC LIMIT 50",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    }).map_err(|e| e.to_string())?;
    for row in rows { goals.push(row.map_err(|e| e.to_string())?); }
  }
  let mut scanned = 0i64;
  let mut alerted = 0i64;
  for (goal_id, title) in &goals {
    let total: i64 = s.conn.query_row(
      "SELECT COUNT(*) FROM task_nodes WHERE goal_id=?1",
      params![goal_id], |r| r.get(0)).unwrap_or(0);
    if total == 0 { continue; }
    scanned += 1;
    let failed: i64 = s.conn.query_row(
      "SELECT COUNT(*) FROM task_nodes WHERE goal_id=?1 \
       AND status='failed'", params![goal_id], |r| r.get(0))
      .unwrap_or(0);
    let max_same: i64 = s.conn.query_row(
      "SELECT COALESCE(MAX(c),0) FROM (SELECT COUNT(*) AS c \
       FROM task_nodes WHERE goal_id=?1 GROUP BY title)",
      params![goal_id], |r| r.get(0)).unwrap_or(0);
    let retries: i64 = s.conn.query_row(
      "SELECT COALESCE(SUM(retries),0) FROM task_nodes \
       WHERE goal_id=?1", params![goal_id], |r| r.get(0))
      .unwrap_or(0);
    let injection: i64 = s.conn.query_row(
      "SELECT COUNT(*) FROM injection_scans WHERE goal_id=?1 \
       AND score>0", params![goal_id], |r| r.get(0)).unwrap_or(0);
    let burst: i64 = s.conn.query_row(
      "SELECT COUNT(*) FROM events WHERE goal_id=?1 \
       AND created_at_ms>=?2", params![goal_id, hour_ago],
      |r| r.get(0)).unwrap_or(0);
    let (score, flags) = anomaly_score(
      &policy, max_same + retries / 3, total, failed, injection,
      burst);
    if score >= policy.alert_threshold && !flags.is_empty() {
      let fingerprint = format!("{goal_id}:{}", flags.join("+"));
      let dup: i64 = s.conn.query_row(
        "SELECT COUNT(*) FROM anomaly_alerts WHERE fingerprint=?1 \
         AND created_at_ms>=?2", params![fingerprint, hour_ago],
        |r| r.get(0)).unwrap_or(0);
      if dup == 0 {
        s.conn.execute(
          "INSERT INTO anomaly_alerts VALUES(?1,?2,?3,?4,?5,?6,?7)",
          params![uuid::Uuid::new_v4().to_string(), goal_id,
                  flags.join("+"), score,
                  format!("目标「{title}」异常分 {score}：同名节点 \
                    {max_same}、失败 {failed}/{total}、注入命中 \
                    {injection}、近一小时事件 {burst}"),
                  fingerprint, now_ms()],
        ).map_err(|e| e.to_string())?;
        alerted += 1;
        log_decision(s, "anomaly_detect", "anomaly_alert",
          &format!("目标「{title}」异常分 {score}（{}）",
                   flags.join("+")));
      }
    }
  }
  Ok(serde_json::json!({ "scanned": scanned, "alerted": alerted }))
}

fn anomaly_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy = anomaly_policy(s);
  let mut items = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT goal_id,kind,score,detail,created_at_ms \
       FROM anomaly_alerts ORDER BY created_at_ms DESC LIMIT 20",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "goalId": r.get::<_, String>(0)?,
        "kind": r.get::<_, String>(1)?,
        "score": r.get::<_, i64>(2)?,
        "detail": r.get::<_, String>(3)?,
        "createdAtMs": r.get::<_, i64>(4)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  }
  Ok(serde_json::json!({
    "policy": policy, "items": items, "last": last,
    "note": match &last {
      Some(v) => format!(
        "异常扫描完成：检查 {} 个目标，新增告警 {} 条",
        v["scanned"], v["alerted"]),
      None if policy.enabled => format!(
        "异常检测已启用：循环阈值 {}、突发阈值 {}、告警分 {}，\
         当前 {} 条告警", policy.loop_threshold,
        policy.burst_threshold, policy.alert_threshold, items.len()),
      None => "agent 异常行为检测未启用".to_string(),
    },
  }))
}

#[tauri::command]
pub fn agentos_anomaly_detect_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| anomaly_value(s, None))
}

#[tauri::command]
pub fn agentos_anomaly_detect_set(
  app: AppHandle, policy: AnomalyPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "anomaly_detect_policy", &policy)?;
    anomaly_value(s, None)
  })
}

#[tauri::command]
pub fn agentos_anomaly_detect_scan(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = anomaly_scan(s)?;
    anomaly_value(s, Some(last))
  })
}

// ---------- 2. 政策版本可解释（policy versioning 形态） ----------
// 护栏政策每次快照记录版本哈希+变更者（人/agent）+说明，
// 当前设置与最近快照不一致即显形「未登记变更」，护栏
// 决策结果可追溯到当时政策版本。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PolicyVersionPolicy {
  pub enabled: bool,
}
impl Default for PolicyVersionPolicy {
  fn default() -> Self { PolicyVersionPolicy { enabled: false } }
}

/// 纳入版本追溯的政策键（与护栏全覆盖登记一致并扩展）。
const POLICY_KEYS: &[(&str, &str)] = &[
  ("tool_guard_policy", "工具参数护栏"),
  ("semantic_intent_policy", "语义意图护栏"),
  ("stateful_guard_policy", "有状态护栏"),
  ("file_content_guard_policy", "文件内容护栏"),
  ("output_guard_policy", "工具输出护栏"),
  ("guardrail_budget_policy", "护栏成本预算"),
  ("time_window_policy", "时间窗政策"),
  ("gateway_budget_policy", "网关美元预算硬停"),
  ("cost_alert_policy", "成本美元告警"),
  ("tool_allowlist_policy", "工具允许清单"),
  ("anomaly_detect_policy", "异常行为检测"),
  ("watermark_policy", "输出水印合规"),
];

/// 政策快照哈希（纯逻辑）：键值归一化排序后 SHA-256，
/// 格式微调（空白/键序）不算新版本。
pub fn policy_hash(snapshot: &BTreeMap<String, String>) -> String {
  let mut canonical = String::new();
  for (k, v) in snapshot {
    let normalized = serde_json::from_str::<serde_json::Value>(v)
      .map(|j| j.to_string()).unwrap_or_else(|_| v.trim().to_string());
    canonical.push_str(&format!("{k}={normalized}\n"));
  }
  super::round5::sha256_hex(&canonical)
}

/// 变更者归一化（纯逻辑）：只认 human/agent，其余记 human。
pub fn normalize_changed_by(raw: &str) -> &'static str {
  if raw.trim().eq_ignore_ascii_case("agent") { "agent" } else { "human" }
}

fn current_snapshot(s: &Store) -> BTreeMap<String, String> {
  POLICY_KEYS.iter().map(|(key, _)| {
    (key.to_string(),
     super::extra::setting_get(s, key).unwrap_or_else(|| "{}".into()))
  }).collect()
}

fn policy_version_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy: PolicyVersionPolicy =
    setting_json(s, "policy_version_policy");
  let snapshot = current_snapshot(s);
  let current_hash = policy_hash(&snapshot);
  let mut items = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT version_hash,changed_by,change_note,created_at_ms \
       FROM policy_versions ORDER BY created_at_ms DESC LIMIT 20",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "versionHash": r.get::<_, String>(0)?,
        "changedBy": r.get::<_, String>(1)?,
        "changeNote": r.get::<_, String>(2)?,
        "createdAtMs": r.get::<_, i64>(3)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  }
  let latest_hash = items.first()
    .and_then(|i| i["versionHash"].as_str()).unwrap_or("");
  let drifted = !latest_hash.is_empty() && latest_hash != current_hash;
  let keys: Vec<serde_json::Value> = POLICY_KEYS.iter()
    .map(|(key, label)| serde_json::json!({
      "key": key, "label": label,
      "configured": snapshot.get(*key)
        .map(|v| v != "{}").unwrap_or(false),
    })).collect();
  Ok(serde_json::json!({
    "policy": policy, "items": items, "keys": keys,
    "currentHash": current_hash, "drifted": drifted, "last": last,
    "note": match &last {
      Some(v) => format!(
        "政策版本已登记：哈希 {}…，变更者 {}",
        v["versionHash"].as_str().unwrap_or("")
          .chars().take(12).collect::<String>(), v["changedBy"]),
      None if drifted =>
        "⚠ 当前政策与最近登记版本不一致（存在未登记变更），\
         建议立即快照登记变更者与说明".to_string(),
      None if items.is_empty() =>
        "尚无政策版本登记：快照一次后，护栏决策即可追溯到\
         当时政策版本与变更者".to_string(),
      None => format!(
        "政策版本可解释：当前哈希 {}… 与最近登记一致，共 {} 个版本",
        current_hash.chars().take(12).collect::<String>(),
        items.len()),
    },
  }))
}

#[tauri::command]
pub fn agentos_policy_version_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| policy_version_value(s, None))
}

#[tauri::command]
pub fn agentos_policy_version_set(
  app: AppHandle, policy: PolicyVersionPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "policy_version_policy", &policy)?;
    policy_version_value(s, None)
  })
}

#[tauri::command]
pub fn agentos_policy_version_snapshot(
  app: AppHandle, changed_by: String, change_note: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let snapshot = current_snapshot(s);
    let hash = policy_hash(&snapshot);
    let by = normalize_changed_by(&changed_by);
    s.conn.execute(
      "INSERT INTO policy_versions VALUES(?1,?2,?3,?4,?5,?6)",
      params![uuid::Uuid::new_v4().to_string(), hash, by,
              change_note,
              serde_json::to_string(&snapshot).unwrap(), now_ms()],
    ).map_err(|e| e.to_string())?;
    log_decision(s, "policy_version", "policy_snapshot",
      &format!("政策版本登记 {}…（变更者 {by}）",
               hash.chars().take(12).collect::<String>()));
    let last = serde_json::json!({
      "versionHash": hash, "changedBy": by });
    policy_version_value(s, Some(last))
  })
}

// ---------- 3. 自定义模型上线校验（model validation 形态） ----------
// 自定义模型进路由池前四项校验：连接/流式/工具调用/
// 结构化输出。本进程不直连自定义模型端点（账号走平台
// 登录），校验结果由桌面探针或人工实测后登记；未全过
// 不进路由池（in_pool=0），缺项显形。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ModelValidationPolicy {
  pub enabled: bool,
  pub require_all: bool, // true=四项全过才进池
}
impl Default for ModelValidationPolicy {
  fn default() -> Self {
    ModelValidationPolicy { enabled: false, require_all: true }
  }
}

pub const MODEL_CHECKS: &[&str] =
  &["connection", "streaming", "tool_call", "structured_output"];

/// 校验判定（纯逻辑）：返回 (是否进池, 缺失项)。
pub fn validation_verdict(
  require_all: bool, checks: &BTreeMap<String, bool>,
) -> (bool, Vec<&'static str>) {
  let missing: Vec<&'static str> = MODEL_CHECKS.iter()
    .filter(|c| !checks.get(**c).copied().unwrap_or(false))
    .copied().collect();
  let passed = if require_all {
    missing.is_empty()
  } else {
    checks.get("connection").copied().unwrap_or(false)
      && missing.len() <= 1
  };
  (passed, missing)
}

fn model_validation_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy: ModelValidationPolicy =
    setting_json(s, "model_validation_policy");
  let mut items = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT model_name,provider,checks,passed,in_pool,created_at_ms \
       FROM model_validations ORDER BY created_at_ms DESC LIMIT 20",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "modelName": r.get::<_, String>(0)?,
        "provider": r.get::<_, String>(1)?,
        "checks": r.get::<_, String>(2)?,
        "passed": r.get::<_, i64>(3)? != 0,
        "inPool": r.get::<_, i64>(4)? != 0,
        "createdAtMs": r.get::<_, i64>(5)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  }
  let in_pool = items.iter()
    .filter(|i| i["inPool"].as_bool().unwrap_or(false)).count();
  Ok(serde_json::json!({
    "policy": policy, "items": items, "last": last,
    "note": match &last {
      Some(v) if v["inPool"].as_bool().unwrap_or(false) => format!(
        "模型 {} 校验通过，已进入路由池", v["modelName"]),
      Some(v) => format!(
        "模型 {} 未过校验（缺：{}），不进路由池",
        v["modelName"],
        v["missing"].as_array().map(|a| a.iter()
          .filter_map(|x| x.as_str()).collect::<Vec<_>>().join("、"))
          .unwrap_or_default()),
      None if policy.enabled => format!(
        "模型上线校验已启用（{}）：{} 个模型在路由池",
        if policy.require_all { "四项全过才进池" }
        else { "连接必过、至多缺一项" }, in_pool),
      None => "自定义模型上线校验未启用".to_string(),
    },
  }))
}

#[tauri::command]
pub fn agentos_model_validation_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| model_validation_value(s, None))
}

#[tauri::command]
pub fn agentos_model_validation_set(
  app: AppHandle, policy: ModelValidationPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "model_validation_policy", &policy)?;
    model_validation_value(s, None)
  })
}

#[tauri::command]
pub fn agentos_model_validation_register(
  app: AppHandle, model_name: String, provider: String,
  connection: bool, streaming: bool, tool_call: bool,
  structured_output: bool,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    if model_name.trim().is_empty() {
      return Err("模型名称不能为空".into());
    }
    let policy: ModelValidationPolicy =
      setting_json(s, "model_validation_policy");
    let checks: BTreeMap<String, bool> = [
      ("connection".to_string(), connection),
      ("streaming".to_string(), streaming),
      ("tool_call".to_string(), tool_call),
      ("structured_output".to_string(), structured_output),
    ].into_iter().collect();
    let (passed, missing) =
      validation_verdict(policy.require_all, &checks);
    s.conn.execute(
      "INSERT INTO model_validations VALUES(?1,?2,?3,?4,?5,?6,?7)",
      params![uuid::Uuid::new_v4().to_string(), model_name.trim(),
              provider.trim(),
              serde_json::to_string(&checks).unwrap(),
              passed as i64, passed as i64, now_ms()],
    ).map_err(|e| e.to_string())?;
    log_decision(s, "model_validation",
      if passed { "model_admitted" } else { "model_rejected" },
      &format!("模型 {model_name} 校验{}（缺：{}）",
               if passed { "通过进池" } else { "未过" },
               missing.join("、")));
    let last = serde_json::json!({
      "modelName": model_name, "inPool": passed,
      "missing": missing });
    model_validation_value(s, Some(last))
  })
}

// ---------- 4. 接力式上下文清仓（relay / forced reset 形态） ----------
// 分腿执行：每腿结束强制清上下文，下一腿只带「当前最佳
// 解摘要」而非全部历史；最佳解延迟同步——只有本腿分数
// 超过历史最佳才更新最佳，避免早期同步埋没高潜力路径。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RelayPolicy {
  pub enabled: bool,
  pub max_legs: i64,
}
impl Default for RelayPolicy {
  fn default() -> Self {
    RelayPolicy { enabled: false, max_legs: 5 }
  }
}

/// 接力决策（纯逻辑）：本腿分数超历史最佳才同步为新最佳。
pub fn relay_decision(prev_best: f64, leg_score: f64) -> &'static str {
  if leg_score > prev_best { "sync_best" } else { "hold_best" }
}

fn relay_value(
  s: &Store, goal_id: &str, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy: RelayPolicy = setting_json(s, "relay_context_policy");
  let mut items = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT goal_id,leg,summary,score,is_best,status,created_at_ms \
       FROM relay_legs WHERE (?1='' OR goal_id=?1) \
       ORDER BY created_at_ms DESC LIMIT 20",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map(params![goal_id], |r| {
      Ok(serde_json::json!({
        "goalId": r.get::<_, String>(0)?,
        "leg": r.get::<_, i64>(1)?,
        "summary": r.get::<_, String>(2)?,
        "score": r.get::<_, f64>(3)?,
        "isBest": r.get::<_, i64>(4)? != 0,
        "status": r.get::<_, String>(5)?,
        "createdAtMs": r.get::<_, i64>(6)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  }
  let best = items.iter()
    .find(|i| i["isBest"].as_bool().unwrap_or(false));
  Ok(serde_json::json!({
    "policy": policy, "items": items, "last": last,
    "note": match &last {
      Some(v) => format!(
        "第 {} 腿完成（分数 {}）：{}；上下文已清仓，下一腿只带\
         最佳解摘要", v["leg"], v["score"],
        if v["decision"] == "sync_best" {
          "本腿刷新最佳，已延迟同步"
        } else { "未超历史最佳，保持原最佳" }),
      None if policy.enabled => match best {
        Some(b) => format!(
          "接力清仓已启用（最多 {} 腿）：当前最佳第 {} 腿（分数 {}）",
          policy.max_legs, b["leg"], b["score"]),
        None => format!(
          "接力清仓已启用（最多 {} 腿）：尚无接力腿，提交第一腿\
           摘要与分数开始", policy.max_legs),
      },
      None => "接力式上下文清仓未启用".to_string(),
    },
  }))
}

#[tauri::command]
pub fn agentos_relay_context_get(
  app: AppHandle, goal_id: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| relay_value(s, &goal_id, None))
}

#[tauri::command]
pub fn agentos_relay_context_set(
  app: AppHandle, policy: RelayPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "relay_context_policy", &policy)?;
    relay_value(s, "", None)
  })
}

#[tauri::command]
pub fn agentos_relay_context_advance(
  app: AppHandle, goal_id: String, summary: String, score: f64,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    if goal_id.trim().is_empty() || summary.trim().is_empty() {
      return Err("接力需要目标与本腿摘要（清仓后只带摘要）".into());
    }
    let policy: RelayPolicy = setting_json(s, "relay_context_policy");
    let leg: i64 = s.conn.query_row(
      "SELECT COALESCE(MAX(leg),0)+1 FROM relay_legs WHERE goal_id=?1",
      params![goal_id], |r| r.get(0)).unwrap_or(1);
    if policy.max_legs > 0 && leg > policy.max_legs {
      return Err(format!(
        "已达接力上限 {} 腿，请收敛到最佳解或调高上限",
        policy.max_legs));
    }
    let prev_best: f64 = s.conn.query_row(
      "SELECT COALESCE(MAX(score),-1) FROM relay_legs \
       WHERE goal_id=?1", params![goal_id], |r| r.get(0))
      .unwrap_or(-1.0);
    let decision = relay_decision(prev_best, score);
    if decision == "sync_best" {
      let _ = s.conn.execute(
        "UPDATE relay_legs SET is_best=0 WHERE goal_id=?1",
        params![goal_id]);
    }
    s.conn.execute(
      "INSERT INTO relay_legs VALUES(?1,?2,?3,?4,?5,?6,'done',?7)",
      params![uuid::Uuid::new_v4().to_string(), goal_id, leg,
              summary.chars().take(1000).collect::<String>(), score,
              (decision == "sync_best") as i64, now_ms()],
    ).map_err(|e| e.to_string())?;
    let _ = s.append_event(&goal_id, "relay_leg_done",
      &format!("第 {leg} 腿完成，分数 {score}，{decision}；\
                上下文清仓，下一腿只带最佳解摘要"));
    let last = serde_json::json!({
      "leg": leg, "score": score, "decision": decision });
    relay_value(s, &goal_id, Some(last))
  })
}

// ---------- 5. 输出水印合规登记（watermark compliance 形态） ----------
// 产物登记 AI 生成标识与 provider 水印支持；EU 驻留模式
// 下只允许支持输出水印的模型产物合规，未登记产物计数
// 显形（AI Act 透明度义务形态）。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct WatermarkPolicy {
  pub enabled: bool,
  pub eu_residency: bool, // true=只用水印模型才合规
}
impl Default for WatermarkPolicy {
  fn default() -> Self {
    WatermarkPolicy { enabled: false, eu_residency: false }
  }
}

/// 水印合规判定（纯逻辑）：EU 驻留要求 provider 支持水印；
/// 非 EU 只要求已登记 AI 生成标识（label 非空）。
pub fn watermark_compliant(
  eu_residency: bool, watermark_supported: bool, label: &str,
) -> bool {
  if label.trim().is_empty() {
    return false;
  }
  !eu_residency || watermark_supported
}

fn watermark_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy: WatermarkPolicy = setting_json(s, "watermark_policy");
  let mut items = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT artifact_id,provider,watermark_supported,label,region,\
       compliant,created_at_ms FROM watermark_registry \
       ORDER BY created_at_ms DESC LIMIT 20",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "artifactId": r.get::<_, String>(0)?,
        "provider": r.get::<_, String>(1)?,
        "watermarkSupported": r.get::<_, i64>(2)? != 0,
        "label": r.get::<_, String>(3)?,
        "region": r.get::<_, String>(4)?,
        "compliant": r.get::<_, i64>(5)? != 0,
        "createdAtMs": r.get::<_, i64>(6)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  }
  let total_artifacts = count(s, "SELECT COUNT(*) FROM artifacts");
  let registered: i64 = s.conn.query_row(
    "SELECT COUNT(DISTINCT artifact_id) FROM watermark_registry \
     WHERE artifact_id<>''", [], |r| r.get(0)).unwrap_or(0);
  let unregistered = (total_artifacts - registered).max(0);
  let non_compliant = items.iter()
    .filter(|i| !i["compliant"].as_bool().unwrap_or(false)).count();
  Ok(serde_json::json!({
    "policy": policy, "items": items, "last": last,
    "unregisteredArtifacts": unregistered,
    "note": match &last {
      Some(v) if v["compliant"].as_bool().unwrap_or(false) =>
        "产物水印登记完成：合规（AI 生成标识已登记）".to_string(),
      Some(_) =>
        "⚠ 产物登记不合规：EU 驻留要求 provider 支持输出水印，\
         或缺少 AI 生成标识".to_string(),
      None if policy.enabled => format!(
        "水印合规登记已启用（{}）：已登记 {} 条、其中不合规 {} 条，\
         尚有 {} 件产物未登记",
        if policy.eu_residency { "EU 驻留" } else { "标准" },
        items.len(), non_compliant, unregistered),
      None => "输出水印合规登记未启用".to_string(),
    },
  }))
}

#[tauri::command]
pub fn agentos_watermark_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| watermark_value(s, None))
}

#[tauri::command]
pub fn agentos_watermark_set(
  app: AppHandle, policy: WatermarkPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "watermark_policy", &policy)?;
    watermark_value(s, None)
  })
}

#[tauri::command]
pub fn agentos_watermark_register(
  app: AppHandle, artifact_id: String, provider: String,
  watermark_supported: bool, label: String, region: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    if provider.trim().is_empty() {
      return Err("provider 不能为空".into());
    }
    let policy: WatermarkPolicy = setting_json(s, "watermark_policy");
    let eu = policy.eu_residency
      || region.trim().eq_ignore_ascii_case("eu");
    let compliant =
      watermark_compliant(eu, watermark_supported, &label);
    s.conn.execute(
      "INSERT INTO watermark_registry VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
      params![uuid::Uuid::new_v4().to_string(), artifact_id.trim(),
              provider.trim(), watermark_supported as i64,
              label.trim(), region.trim(), compliant as i64, now_ms()],
    ).map_err(|e| e.to_string())?;
    if !compliant {
      log_decision(s, "watermark", "watermark_noncompliant",
        &format!("provider {provider} 产物水印登记不合规\
                  （EU={eu}，水印支持={watermark_supported}）"));
    }
    let last = serde_json::json!({ "compliant": compliant });
    watermark_value(s, Some(last))
  })
}

// ---------- 6. 子 agent 线程跟进（subagent threads 形态） ----------
// 区别于一次性 spawn：派生子任务建线程台账，可持续跟进
// （followup 追问）、回报（report）、关闭（close）；
// 已关闭线程不可再跟进，状态机校验。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SubagentThreadPolicy {
  pub enabled: bool,
  pub stale_hours: i64, // 超过未回报视为停滞
}
impl Default for SubagentThreadPolicy {
  fn default() -> Self {
    SubagentThreadPolicy { enabled: false, stale_hours: 24 }
  }
}

/// 线程状态机（纯逻辑）：open→(followup/report)→open，
/// open→close→closed；closed 任何动作非法。
pub fn thread_transition(
  status: &str, action: &str,
) -> Result<&'static str, String> {
  match (status, action) {
    ("open", "followup") | ("open", "report") => Ok("open"),
    ("open", "close") => Ok("closed"),
    ("closed", _) => Err("线程已关闭，不能再跟进/回报".into()),
    _ => Err(format!("未知线程动作 {action}")),
  }
}

/// 线程是否停滞（纯逻辑）。
pub fn thread_stale(
  status: &str, updated_at_ms: i64, now: i64, stale_hours: i64,
) -> bool {
  status == "open" && stale_hours > 0
    && now - updated_at_ms > stale_hours * 3_600_000
}

fn subagent_thread_value(
  s: &Store, goal_id: &str, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy: SubagentThreadPolicy =
    setting_json(s, "subagent_thread_policy");
  let now = now_ms();
  let mut items = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT id,goal_id,title,assignee,status,followups,last_report,\
       updated_at_ms FROM subagent_threads \
       WHERE (?1='' OR goal_id=?1) \
       ORDER BY updated_at_ms DESC LIMIT 20",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map(params![goal_id], |r| {
      Ok(serde_json::json!({
        "id": r.get::<_, String>(0)?,
        "goalId": r.get::<_, String>(1)?,
        "title": r.get::<_, String>(2)?,
        "assignee": r.get::<_, String>(3)?,
        "status": r.get::<_, String>(4)?,
        "followups": r.get::<_, i64>(5)?,
        "lastReport": r.get::<_, String>(6)?,
        "updatedAtMs": r.get::<_, i64>(7)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows {
      let mut item = row.map_err(|e| e.to_string())?;
      item["stale"] = serde_json::json!(thread_stale(
        item["status"].as_str().unwrap_or(""),
        item["updatedAtMs"].as_i64().unwrap_or(0), now,
        policy.stale_hours));
      items.push(item);
    }
  }
  let open = items.iter()
    .filter(|i| i["status"] == "open").count();
  let stale = items.iter()
    .filter(|i| i["stale"].as_bool().unwrap_or(false)).count();
  Ok(serde_json::json!({
    "policy": policy, "items": items, "last": last,
    "note": match &last {
      Some(v) => format!(
        "子 agent 线程{}：{}（状态 {}）", v["actionLabel"],
        v["title"], v["status"]),
      None if policy.enabled => format!(
        "子 agent 线程跟进已启用：{} 条进行中{}",
        open,
        if stale > 0 {
          format!("，⚠ {stale} 条超过 {} 小时未回报（停滞）",
                  policy.stale_hours)
        } else { String::new() }),
      None => "子 agent 线程跟进未启用".to_string(),
    },
  }))
}

#[tauri::command]
pub fn agentos_subagent_thread_get(
  app: AppHandle, goal_id: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| subagent_thread_value(s, &goal_id, None))
}

#[tauri::command]
pub fn agentos_subagent_thread_set(
  app: AppHandle, policy: SubagentThreadPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "subagent_thread_policy", &policy)?;
    subagent_thread_value(s, "", None)
  })
}

#[tauri::command]
pub fn agentos_subagent_thread_manage(
  app: AppHandle, thread_id: String, goal_id: String,
  title: String, assignee: String, action: String, report: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let now = now_ms();
    let last = if thread_id.trim().is_empty() {
      // 新建线程（派生子任务）
      if title.trim().is_empty() {
        return Err("子 agent 线程标题不能为空".into());
      }
      let id = uuid::Uuid::new_v4().to_string();
      s.conn.execute(
        "INSERT INTO subagent_threads VALUES\
         (?1,?2,?3,?4,'open',0,'',?5,?5)",
        params![id, goal_id, title.trim(), assignee.trim(), now],
      ).map_err(|e| e.to_string())?;
      serde_json::json!({ "id": id, "title": title,
        "status": "open", "actionLabel": "已创建" })
    } else {
      let (cur_status, cur_title): (String, String) = s.conn
        .query_row(
          "SELECT status,title FROM subagent_threads WHERE id=?1",
          params![thread_id.trim()],
          |r| Ok((r.get(0)?, r.get(1)?)),
        ).map_err(|_| "子 agent 线程不存在".to_string())?;
      let next = thread_transition(&cur_status, action.trim())?;
      s.conn.execute(
        "UPDATE subagent_threads SET status=?1, \
         followups=followups+?2, \
         last_report=CASE WHEN ?3='' THEN last_report ELSE ?3 END, \
         updated_at_ms=?4 WHERE id=?5",
        params![next,
                if action.trim() == "followup" { 1 } else { 0 },
                report.trim(), now, thread_id.trim()],
      ).map_err(|e| e.to_string())?;
      serde_json::json!({ "id": thread_id, "title": cur_title,
        "status": next,
        "actionLabel": match action.trim() {
          "followup" => "已跟进追问",
          "report" => "已记录回报",
          _ => "已关闭",
        } })
    };
    subagent_thread_value(s, &goal_id, Some(last))
  })
}

// ---------- 7. 生产反馈改进闭环（feedback loop 形态） ----------
// 线上失败节点与护栏拦截自动聚合成改进事项（同源去重），
// 追踪到提示/政策变更（change_ref）与复测结果，
// 状态机 open→changed→retested→closed，未复测不关闭。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FeedbackLoopPolicy {
  pub enabled: bool,
  pub min_occurrences: i64, // 同类失败达此次数才生成事项
}
impl Default for FeedbackLoopPolicy {
  fn default() -> Self {
    FeedbackLoopPolicy { enabled: false, min_occurrences: 2 }
  }
}

/// 改进事项优先级（纯逻辑）：次数越多、护栏类越高。
pub fn improvement_priority(source: &str, occurrences: i64) -> i64 {
  let base = if source == "guardrail" { 30 } else { 10 };
  (base + occurrences * 10).min(100)
}

/// 闭环状态机（纯逻辑）。
pub fn feedback_transition(
  status: &str, next: &str,
) -> Result<&'static str, String> {
  match (status, next) {
    ("open", "changed") => Ok("changed"),
    ("changed", "retested") => Ok("retested"),
    ("retested", "closed") => Ok("closed"),
    ("open", "closed") =>
      Err("改进事项未记录变更与复测，不能直接关闭".into()),
    _ => Err(format!("状态 {status} 不能转到 {next}")),
  }
}

fn feedback_generate(s: &Store) -> Result<serde_json::Value, String> {
  let policy: FeedbackLoopPolicy =
    setting_json(s, "feedback_loop_policy");
  let min = policy.min_occurrences.max(1);
  let mut created = 0i64;
  // 失败节点按标题聚合
  let mut failures: Vec<(String, i64)> = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT title,COUNT(*) FROM task_nodes WHERE status='failed' \
       GROUP BY title HAVING COUNT(*)>=?1",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map(params![min], |r| {
      Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
    }).map_err(|e| e.to_string())?;
    for row in rows { failures.push(row.map_err(|e| e.to_string())?); }
  }
  // 护栏拦截按工具聚合
  let mut guard_hits: Vec<(String, i64)> = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT tool,COUNT(*) FROM tool_guard_log \
       WHERE action LIKE '%block%' OR action LIKE '%denied%' \
       GROUP BY tool HAVING COUNT(*)>=?1",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map(params![min], |r| {
      Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
    }).map_err(|e| e.to_string())?;
    for row in rows {
      guard_hits.push(row.map_err(|e| e.to_string())?);
    }
  }
  for (source, title, occ) in failures.iter()
    .map(|(t, c)| ("failure", format!("节点反复失败：{t}"), *c))
    .chain(guard_hits.iter().map(|(t, c)| {
      ("guardrail", format!("护栏反复拦截：{t}"), *c)
    }))
  {
    let dup: i64 = s.conn.query_row(
      "SELECT COUNT(*) FROM improvement_items \
       WHERE source=?1 AND title=?2 AND status<>'closed'",
      params![source, title], |r| r.get(0)).unwrap_or(0);
    if dup == 0 {
      s.conn.execute(
        "INSERT INTO improvement_items VALUES\
         (?1,?2,?3,?4,?5,'open','','',?6,?6)",
        params![uuid::Uuid::new_v4().to_string(), source, title,
                format!("生产反馈聚合：同类出现 {occ} 次，\
                         需定位提示/政策并复测"),
                improvement_priority(source, occ), now_ms()],
      ).map_err(|e| e.to_string())?;
      created += 1;
    }
  }
  Ok(serde_json::json!({ "created": created,
    "failureGroups": failures.len(),
    "guardrailGroups": guard_hits.len() }))
}

fn feedback_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy: FeedbackLoopPolicy =
    setting_json(s, "feedback_loop_policy");
  let mut items = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT id,source,title,detail,priority,status,change_ref,\
       retest_result,updated_at_ms FROM improvement_items \
       ORDER BY priority DESC, updated_at_ms DESC LIMIT 20",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "id": r.get::<_, String>(0)?,
        "source": r.get::<_, String>(1)?,
        "title": r.get::<_, String>(2)?,
        "detail": r.get::<_, String>(3)?,
        "priority": r.get::<_, i64>(4)?,
        "status": r.get::<_, String>(5)?,
        "changeRef": r.get::<_, String>(6)?,
        "retestResult": r.get::<_, String>(7)?,
        "updatedAtMs": r.get::<_, i64>(8)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  }
  let open = items.iter()
    .filter(|i| i["status"] != "closed").count();
  Ok(serde_json::json!({
    "policy": policy, "items": items, "last": last,
    "note": match &last {
      Some(v) if v.get("created").is_some() => format!(
        "生产反馈聚合完成：失败组 {}、护栏组 {}，新增改进事项 {} 条",
        v["failureGroups"], v["guardrailGroups"], v["created"]),
      Some(v) => format!(
        "改进事项已更新为 {}（变更/复测已记录）", v["status"]),
      None if policy.enabled => format!(
        "生产反馈闭环已启用：同类出现 ≥{} 次生成事项，{} 条未关闭",
        policy.min_occurrences, open),
      None => "生产反馈改进闭环未启用".to_string(),
    },
  }))
}

#[tauri::command]
pub fn agentos_feedback_loop_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| feedback_value(s, None))
}

#[tauri::command]
pub fn agentos_feedback_loop_set(
  app: AppHandle, policy: FeedbackLoopPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "feedback_loop_policy", &policy)?;
    feedback_value(s, None)
  })
}

/// item_id 为空=从生产反馈生成事项；非空=推进闭环状态
/// （changed 需 change_ref，retested 需 retest_result）。
#[tauri::command]
pub fn agentos_feedback_loop_run(
  app: AppHandle, item_id: String, next_status: String,
  change_ref: String, retest_result: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    if item_id.trim().is_empty() {
      let last = feedback_generate(s)?;
      return feedback_value(s, Some(last));
    }
    let cur: String = s.conn.query_row(
      "SELECT status FROM improvement_items WHERE id=?1",
      params![item_id.trim()], |r| r.get(0),
    ).map_err(|_| "改进事项不存在".to_string())?;
    let next = feedback_transition(&cur, next_status.trim())?;
    if next == "changed" && change_ref.trim().is_empty() {
      return Err("记录变更需填写提示/政策变更引用".into());
    }
    if next == "retested" && retest_result.trim().is_empty() {
      return Err("复测需填写复测结果".into());
    }
    s.conn.execute(
      "UPDATE improvement_items SET status=?1, \
       change_ref=CASE WHEN ?2='' THEN change_ref ELSE ?2 END, \
       retest_result=CASE WHEN ?3='' THEN retest_result ELSE ?3 END, \
       updated_at_ms=?4 WHERE id=?5",
      params![next, change_ref.trim(), retest_result.trim(),
              now_ms(), item_id.trim()],
    ).map_err(|e| e.to_string())?;
    feedback_value(s, Some(serde_json::json!({ "status": next })))
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn anomaly_score_signals() {
    let p = AnomalyPolicy::default();
    // 循环+漂移+注入叠加达告警
    let (score, flags) = anomaly_score(&p, 6, 10, 6, 2, 0);
    assert!(score >= p.alert_threshold);
    assert!(flags.contains(&"loop") && flags.contains(&"drift"));
    assert!(flags.contains(&"injection"));
    // 正常运行不告警
    let (score, flags) = anomaly_score(&p, 1, 10, 0, 0, 5);
    assert_eq!(score, 0);
    assert!(flags.is_empty());
    // 突发单独不达阈值
    assert!(anomaly_score(&p, 1, 10, 0, 0, 500).0
      < p.alert_threshold);
    // 扫描：构造循环+失败目标生成告警且去重
    let s = Store::open_memory().unwrap();
    s.conn.execute(
      "INSERT INTO goals VALUES('g1','循环目标','','','running',\
       0,0,?1)", params![now_ms()]).unwrap();
    for i in 0..6 {
      s.conn.execute(
        "INSERT INTO task_nodes VALUES(?1,'g1','重试节点','agent',\
         '','','','[]','failed',2,3,'',0)",
        params![format!("n{i}")]).unwrap();
    }
    setting_json_set(&s, "anomaly_detect_policy", &AnomalyPolicy {
      enabled: true, ..Default::default() }).unwrap();
    let last = anomaly_scan(&s).unwrap();
    assert_eq!(last["alerted"], 1);
    let last = anomaly_scan(&s).unwrap();
    assert_eq!(last["alerted"], 0); // 一小时内同指纹去重
  }

  #[test]
  fn policy_version_hash_and_drift() {
    let mut a = BTreeMap::new();
    a.insert("k1".to_string(), "{\"enabled\":true}".to_string());
    let mut b = BTreeMap::new();
    // 格式微调（空格）不算新版本
    b.insert("k1".to_string(), "{ \"enabled\" : true }".to_string());
    assert_eq!(policy_hash(&a), policy_hash(&b));
    b.insert("k1".to_string(), "{\"enabled\":false}".to_string());
    assert_ne!(policy_hash(&a), policy_hash(&b));
    assert_eq!(normalize_changed_by("Agent"), "agent");
    assert_eq!(normalize_changed_by("mary"), "human");
    let s = Store::open_memory().unwrap();
    let v = policy_version_value(&s, None).unwrap();
    assert_eq!(v["drifted"], false);
    let snap = current_snapshot(&s);
    s.conn.execute(
      "INSERT INTO policy_versions VALUES('p1',?1,'human','初版',\
       '{}',?2)", params![policy_hash(&snap), now_ms()]).unwrap();
    // 改政策后显形未登记变更
    super::super::extra::setting_set(&s, "tool_guard_policy",
      "{\"enabled\":true}").unwrap();
    let v = policy_version_value(&s, None).unwrap();
    assert_eq!(v["drifted"], true);
  }

  #[test]
  fn model_validation_gate() {
    let mut checks: BTreeMap<String, bool> = MODEL_CHECKS.iter()
      .map(|c| (c.to_string(), true)).collect();
    assert!(validation_verdict(true, &checks).0);
    checks.insert("tool_call".into(), false);
    let (passed, missing) = validation_verdict(true, &checks);
    assert!(!passed);
    assert_eq!(missing, vec!["tool_call"]);
    // 宽松模式：连接过、缺一项可进池；连接不过不进池
    assert!(validation_verdict(false, &checks).0);
    checks.insert("connection".into(), false);
    assert!(!validation_verdict(false, &checks).0);
  }

  #[test]
  fn relay_best_delayed_sync() {
    assert_eq!(relay_decision(-1.0, 0.5), "sync_best");
    assert_eq!(relay_decision(0.8, 0.6), "hold_best");
    assert_eq!(relay_decision(0.8, 0.9), "sync_best");
    let s = Store::open_memory().unwrap();
    for (leg, score, best) in [(1, 0.8, 1), (2, 0.6, 0)] {
      s.conn.execute(
        "INSERT INTO relay_legs VALUES(?1,'g1',?2,'摘要',?3,?4,\
         'done',?5)",
        params![format!("r{leg}"), leg, score, best, now_ms()])
        .unwrap();
    }
    let v = relay_value(&s, "g1", None).unwrap();
    let items = v["items"].as_array().unwrap();
    assert_eq!(items.iter()
      .filter(|i| i["isBest"] == true).count(), 1);
  }

  #[test]
  fn watermark_eu_rule() {
    assert!(watermark_compliant(true, true, "AI 生成"));
    assert!(!watermark_compliant(true, false, "AI 生成"));
    assert!(watermark_compliant(false, false, "AI 生成"));
    assert!(!watermark_compliant(false, true, "  "));
    let s = Store::open_memory().unwrap();
    s.conn.execute(
      "INSERT INTO artifacts(id,goal_id,node_id,name,content,\
       created_at_ms) VALUES('a1','g1','','产物','正文',?1)",
      params![now_ms()]).unwrap();
    let v = watermark_value(&s, None).unwrap();
    assert_eq!(v["unregisteredArtifacts"], 1);
  }

  #[test]
  fn subagent_thread_state_machine() {
    assert_eq!(thread_transition("open", "followup").unwrap(), "open");
    assert_eq!(thread_transition("open", "close").unwrap(), "closed");
    assert!(thread_transition("closed", "report").is_err());
    assert!(thread_transition("open", "bogus").is_err());
    assert!(thread_stale("open", 0, 25 * 3_600_000, 24));
    assert!(!thread_stale("closed", 0, 25 * 3_600_000, 24));
    assert!(!thread_stale("open", 0, 3_600_000, 24));
  }

  #[test]
  fn feedback_loop_generate_and_close() {
    assert_eq!(improvement_priority("guardrail", 2), 50);
    assert!(feedback_transition("open", "closed").is_err());
    assert_eq!(feedback_transition("open", "changed").unwrap(),
      "changed");
    assert_eq!(feedback_transition("retested", "closed").unwrap(),
      "closed");
    let s = Store::open_memory().unwrap();
    for i in 0..3 {
      s.conn.execute(
        "INSERT INTO task_nodes VALUES(?1,'g1','脆弱节点','agent',\
         '','','','[]','failed',0,1,'',0)",
        params![format!("n{i}")]).unwrap();
    }
    setting_json_set(&s, "feedback_loop_policy", &FeedbackLoopPolicy {
      enabled: true, min_occurrences: 2 }).unwrap();
    let last = feedback_generate(&s).unwrap();
    assert_eq!(last["created"], 1);
    // 同源未关闭事项不重复生成
    let last = feedback_generate(&s).unwrap();
    assert_eq!(last["created"], 0);
    let v = feedback_value(&s, None).unwrap();
    assert_eq!(v["items"][0]["status"], "open");
  }
}

// ---------- §27-1. 结果盲评（outcome evaluator 形态） ----------
// 独立评估者只看产物不看对话：按验收标准逐项检查产物
// 内容（必备要素/禁用要素），不达标给出待修项并记录
// 修订轮次（1-10 轮上限），避免评估被对话过程带偏。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct OutcomeEvalPolicy {
  pub enabled: bool,
  pub max_rounds: i64,
}
impl Default for OutcomeEvalPolicy {
  fn default() -> Self {
    OutcomeEvalPolicy { enabled: false, max_rounds: 3 }
  }
}

/// 盲评判定（纯逻辑）：required 每项须在产物中出现，
/// forbidden 任一出现即不达标；返回 (达标, 待修项)。
pub fn outcome_verdict(
  content: &str, required: &[String], forbidden: &[String],
) -> (bool, Vec<String>) {
  let lower = content.to_lowercase();
  let mut fixes = vec![];
  for r in required {
    if !r.trim().is_empty() && !lower.contains(&r.trim().to_lowercase()) {
      fixes.push(format!("缺少必备要素：{}", r.trim()));
    }
  }
  for f in forbidden {
    if !f.trim().is_empty() && lower.contains(&f.trim().to_lowercase()) {
      fixes.push(format!("含禁用要素：{}", f.trim()));
    }
  }
  (fixes.is_empty(), fixes)
}

fn split_list(raw: &str) -> Vec<String> {
  raw.split(|c| c == ',' || c == '，' || c == '\n')
    .map(|s| s.trim().to_string())
    .filter(|s| !s.is_empty()).collect()
}

fn outcome_eval_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy: OutcomeEvalPolicy =
    setting_json(s, "outcome_eval_policy");
  let mut items = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT artifact_id,criteria,passed,fixes,round,created_at_ms \
       FROM outcome_evals ORDER BY created_at_ms DESC LIMIT 20",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "artifactId": r.get::<_, String>(0)?,
        "criteria": r.get::<_, String>(1)?,
        "passed": r.get::<_, i64>(2)? != 0,
        "fixes": r.get::<_, String>(3)?,
        "round": r.get::<_, i64>(4)?,
        "createdAtMs": r.get::<_, i64>(5)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  }
  Ok(serde_json::json!({
    "policy": policy, "items": items, "last": last,
    "note": match &last {
      Some(v) if v["passed"].as_bool().unwrap_or(false) => format!(
        "盲评达标（第 {} 轮）：产物满足全部验收标准", v["round"]),
      Some(v) => format!(
        "盲评未达标（第 {} 轮）：{}",
        v["round"],
        v["fixes"].as_array().map(|a| a.iter()
          .filter_map(|x| x.as_str()).collect::<Vec<_>>().join("；"))
          .unwrap_or_default()),
      None if policy.enabled => format!(
        "结果盲评已启用（最多 {} 轮修订）：评估只看产物不看对话",
        policy.max_rounds),
      None => "结果盲评未启用".to_string(),
    },
  }))
}

#[tauri::command]
pub fn agentos_outcome_eval_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| outcome_eval_value(s, None))
}

#[tauri::command]
pub fn agentos_outcome_eval_set(
  app: AppHandle, policy: OutcomeEvalPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "outcome_eval_policy", &policy)?;
    outcome_eval_value(s, None)
  })
}

#[tauri::command]
pub fn agentos_outcome_eval_run(
  app: AppHandle, artifact_id: String, content: String,
  required: String, forbidden: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    // 内容优先用传入文本，否则按 artifact_id 读产物（只读产物）
    let body = if !content.trim().is_empty() {
      content.clone()
    } else {
      s.conn.query_row(
        "SELECT content FROM artifacts WHERE id=?1",
        params![artifact_id.trim()], |r| r.get::<_, String>(0),
      ).map_err(|_| "产物不存在且未提供内容".to_string())?
    };
    let policy: OutcomeEvalPolicy =
      setting_json(s, "outcome_eval_policy");
    let round: i64 = s.conn.query_row(
      "SELECT COUNT(*)+1 FROM outcome_evals WHERE artifact_id=?1",
      params![artifact_id.trim()], |r| r.get(0)).unwrap_or(1);
    if policy.max_rounds > 0 && round > policy.max_rounds {
      return Err(format!(
        "已达盲评修订上限 {} 轮，请人工介入或调高上限",
        policy.max_rounds));
    }
    let (passed, fixes) = outcome_verdict(
      &body, &split_list(&required), &split_list(&forbidden));
    s.conn.execute(
      "INSERT INTO outcome_evals VALUES(?1,?2,?3,?4,?5,?6,?7)",
      params![uuid::Uuid::new_v4().to_string(), artifact_id.trim(),
              format!("必备[{required}] 禁用[{forbidden}]"),
              passed as i64, fixes.join("；"), round, now_ms()],
    ).map_err(|e| e.to_string())?;
    let last = serde_json::json!({
      "passed": passed, "fixes": fixes, "round": round });
    outcome_eval_value(s, Some(last))
  })
}

// ---------- §27-2. 模型下线迁移提醒（model deprecation 形态） ----------
// 登记模型下线日期与替代模型，扫描仍在用的节点/账号池
// provider，临近下线窗口内显形待迁移清单，避免下线日
// 突然不可用。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ModelDeprecationPolicy {
  pub enabled: bool,
  pub warn_days: i64,
}
impl Default for ModelDeprecationPolicy {
  fn default() -> Self {
    ModelDeprecationPolicy { enabled: false, warn_days: 30 }
  }
}

/// 下线紧迫度（纯逻辑）：已下线/窗口内/安全。
pub fn deprecation_urgency(
  retire_at_ms: i64, now: i64, warn_days: i64,
) -> &'static str {
  if retire_at_ms <= now {
    "retired"
  } else if retire_at_ms - now <= warn_days.max(0) * 86_400_000 {
    "warn"
  } else {
    "ok"
  }
}

fn model_deprecation_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy: ModelDeprecationPolicy =
    setting_json(s, "model_deprecation_policy");
  let now = now_ms();
  let mut items = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT model_name,provider,replacement,retire_at_ms,\
       created_at_ms FROM model_deprecations \
       ORDER BY retire_at_ms ASC LIMIT 20",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "modelName": r.get::<_, String>(0)?,
        "provider": r.get::<_, String>(1)?,
        "replacement": r.get::<_, String>(2)?,
        "retireAtMs": r.get::<_, i64>(3)?,
        "createdAtMs": r.get::<_, i64>(4)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows {
      let mut item = row.map_err(|e| e.to_string())?;
      let provider = item["provider"].as_str().unwrap_or("")
        .to_string();
      let in_use: i64 = s.conn.query_row(
        "SELECT (SELECT COUNT(*) FROM task_nodes \
          WHERE provider_id=?1 AND status IN ('pending','running')) \
         + (SELECT COUNT(*) FROM account_pool \
          WHERE provider_id=?1 AND enabled=1)",
        params![provider], |r| r.get(0)).unwrap_or(0);
      item["inUse"] = serde_json::json!(in_use);
      item["urgency"] = serde_json::json!(deprecation_urgency(
        item["retireAtMs"].as_i64().unwrap_or(0), now,
        policy.warn_days));
      items.push(item);
    }
  }
  let urgent = items.iter().filter(|i| {
    i["urgency"] != "ok"
      && i["inUse"].as_i64().unwrap_or(0) > 0
  }).count();
  Ok(serde_json::json!({
    "policy": policy, "items": items, "last": last,
    "note": match &last {
      Some(v) => format!(
        "下线登记完成：{} 将于窗口内下线，替代 {}，当前仍在用 {} 处",
        v["modelName"], v["replacement"], v["inUse"]),
      None if urgent > 0 => format!(
        "⚠ {urgent} 个临近/已下线模型仍在用，请尽快迁移到替代模型"),
      None if policy.enabled => format!(
        "模型下线提醒已启用（提前 {} 天预警）：登记 {} 个模型",
        policy.warn_days, items.len()),
      None => "模型下线迁移提醒未启用".to_string(),
    },
  }))
}

#[tauri::command]
pub fn agentos_model_deprecation_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| model_deprecation_value(s, None))
}

#[tauri::command]
pub fn agentos_model_deprecation_set(
  app: AppHandle, policy: ModelDeprecationPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "model_deprecation_policy", &policy)?;
    model_deprecation_value(s, None)
  })
}

#[tauri::command]
pub fn agentos_model_deprecation_register(
  app: AppHandle, model_name: String, provider: String,
  replacement: String, retire_in_days: i64,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    if model_name.trim().is_empty() || replacement.trim().is_empty() {
      return Err("模型与替代模型不能为空".into());
    }
    let retire_at = now_ms() + retire_in_days.max(0) * 86_400_000;
    s.conn.execute(
      "INSERT INTO model_deprecations VALUES(?1,?2,?3,?4,?5,?6)",
      params![uuid::Uuid::new_v4().to_string(), model_name.trim(),
              provider.trim(), replacement.trim(), retire_at,
              now_ms()],
    ).map_err(|e| e.to_string())?;
    let in_use: i64 = s.conn.query_row(
      "SELECT COUNT(*) FROM account_pool WHERE provider_id=?1 \
       AND enabled=1", params![provider.trim()], |r| r.get(0))
      .unwrap_or(0);
    log_decision(s, "model_deprecation", "deprecation_registered",
      &format!("模型 {model_name} 下线登记，替代 {replacement}"));
    let last = serde_json::json!({
      "modelName": model_name, "replacement": replacement,
      "inUse": in_use });
    model_deprecation_value(s, Some(last))
  })
}

// ---------- §27-3. 团队等待与返工成本看板（team wait/revision 形态） ----------
// 多 agent 团队的隐性成本显形：节点等待（创建到开始的
// 间隔以事件近似）、返工（重试次数与重试节点成本占比），
// 按目标汇总并给出瓶颈提示。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TeamWaitPolicy {
  pub enabled: bool,
  pub revision_warn_percent: i64,
}
impl Default for TeamWaitPolicy {
  fn default() -> Self {
    TeamWaitPolicy { enabled: false, revision_warn_percent: 30 }
  }
}

/// 返工成本占比（纯逻辑）0-100。
pub fn revision_percent(revision_cost: f64, total_cost: f64) -> i64 {
  if total_cost <= 0.0 {
    return 0;
  }
  ((revision_cost / total_cost * 100.0).round() as i64).clamp(0, 100)
}

fn team_wait_scan(s: &Store) -> Result<serde_json::Value, String> {
  let mut goals: Vec<(String, String)> = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT id,title FROM goals ORDER BY created_at_ms DESC LIMIT 20",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    }).map_err(|e| e.to_string())?;
    for row in rows { goals.push(row.map_err(|e| e.to_string())?); }
  }
  let mut reports = vec![];
  for (goal_id, title) in &goals {
    let (nodes, retries, total_cost, revision_cost):
      (i64, i64, f64, f64) = s.conn.query_row(
      "SELECT COUNT(*), COALESCE(SUM(retries),0), \
       COALESCE(SUM(cost),0), \
       COALESCE(SUM(CASE WHEN retries>0 THEN cost ELSE 0 END),0) \
       FROM task_nodes WHERE goal_id=?1",
      params![goal_id],
      |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    ).unwrap_or((0, 0, 0.0, 0.0));
    if nodes == 0 { continue; }
    // 等待近似：目标事件首尾跨度 - 节点轨迹时长合计
    let span: i64 = s.conn.query_row(
      "SELECT COALESCE(MAX(created_at_ms)-MIN(created_at_ms),0) \
       FROM events WHERE goal_id=?1", params![goal_id],
      |r| r.get(0)).unwrap_or(0);
    let work: i64 = s.conn.query_row(
      "SELECT COALESCE(SUM(duration_ms),0) FROM node_traces \
       WHERE owner_id=?1", params![goal_id], |r| r.get(0))
      .unwrap_or(0);
    let wait_ms = (span - work).max(0);
    let pct = revision_percent(revision_cost, total_cost);
    s.conn.execute(
      "INSERT INTO team_wait_reports VALUES(?1,?2,?3,?4,?5,?6,?7)",
      params![uuid::Uuid::new_v4().to_string(), goal_id, wait_ms,
              work, retries, pct, now_ms()],
    ).map_err(|e| e.to_string())?;
    reports.push(serde_json::json!({
      "goalId": goal_id, "title": title, "nodes": nodes,
      "waitMs": wait_ms, "workMs": work, "retries": retries,
      "revisionPercent": pct,
    }));
  }
  Ok(serde_json::json!({ "reports": reports }))
}

fn team_wait_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy: TeamWaitPolicy = setting_json(s, "team_wait_policy");
  let mut items = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT goal_id,wait_ms,work_ms,retries,revision_percent,\
       created_at_ms FROM team_wait_reports \
       ORDER BY created_at_ms DESC LIMIT 20",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "goalId": r.get::<_, String>(0)?,
        "waitMs": r.get::<_, i64>(1)?,
        "workMs": r.get::<_, i64>(2)?,
        "retries": r.get::<_, i64>(3)?,
        "revisionPercent": r.get::<_, i64>(4)?,
        "createdAtMs": r.get::<_, i64>(5)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  }
  let worst = items.iter()
    .map(|i| i["revisionPercent"].as_i64().unwrap_or(0))
    .max().unwrap_or(0);
  Ok(serde_json::json!({
    "policy": policy, "items": items, "last": last,
    "note": match &last {
      Some(v) => format!(
        "等待/返工扫描完成：{} 个目标，最高返工成本占比 {}%",
        v["reports"].as_array().map(|a| a.len()).unwrap_or(0),
        worst),
      None if worst >= policy.revision_warn_percent
        && !items.is_empty() => format!(
        "⚠ 返工成本占比最高 {worst}%（阈值 {}%），检查重试节点\
         的提示/依赖", policy.revision_warn_percent),
      None if policy.enabled =>
        "团队等待与返工成本看板已启用：扫描后按目标显形等待\
         时长与返工占比".to_string(),
      None => "团队等待与返工成本看板未启用".to_string(),
    },
  }))
}

#[tauri::command]
pub fn agentos_team_wait_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| team_wait_value(s, None))
}

#[tauri::command]
pub fn agentos_team_wait_set(
  app: AppHandle, policy: TeamWaitPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "team_wait_policy", &policy)?;
    team_wait_value(s, None)
  })
}

#[tauri::command]
pub fn agentos_team_wait_scan(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = team_wait_scan(s)?;
    team_wait_value(s, Some(last))
  })
}

#[cfg(test)]
mod tests27 {
  use super::*;

  #[test]
  fn outcome_blind_verdict() {
    let req = split_list("结论，数据来源");
    let forb = split_list("TODO, 待补充");
    assert!(outcome_verdict("结论：可行。数据来源：日志", &req,
      &forb).0);
    let (passed, fixes) = outcome_verdict("结论 TODO", &req, &forb);
    assert!(!passed);
    assert_eq!(fixes.len(), 2); // 缺数据来源 + 含 TODO
  }

  #[test]
  fn deprecation_urgency_windows() {
    let day = 86_400_000i64;
    assert_eq!(deprecation_urgency(0, day, 30), "retired");
    assert_eq!(deprecation_urgency(10 * day, 0, 30), "warn");
    assert_eq!(deprecation_urgency(90 * day, 0, 30), "ok");
  }

  #[test]
  fn team_wait_revision_share() {
    assert_eq!(revision_percent(30.0, 100.0), 30);
    assert_eq!(revision_percent(5.0, 0.0), 0);
    let s = Store::open_memory().unwrap();
    s.conn.execute(
      "INSERT INTO goals VALUES('g1','团队目标','','','running',\
       0,0,?1)", params![now_ms()]).unwrap();
    s.conn.execute(
      "INSERT INTO task_nodes VALUES('n1','g1','节点','agent',\
       '','','','[]','done',2,3,'',10.0)", []).unwrap();
    s.conn.execute(
      "INSERT INTO task_nodes VALUES('n2','g1','节点2','agent',\
       '','','','[]','done',0,1,'',10.0)", []).unwrap();
    let last = team_wait_scan(&s).unwrap();
    assert_eq!(last["reports"][0]["revisionPercent"], 50);
    assert_eq!(last["reports"][0]["retries"], 2);
  }
}
