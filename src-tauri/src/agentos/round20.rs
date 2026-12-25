//! 第二十轮（2026-12-24，§23 候选 4-10 七项全做）：文件
//! 内容护栏扫描、产出溯源凭证（C2PA 形态）、迭代级自动
//! 检查点、团队记忆空间、共享看板漂移预算、时间窗政策
//! 约束、护栏治理汇总视图。只借功能形态（集中护栏查文件
//! 内容、C2PA manifest/五级置信、每迭代检查点、共享记忆
//! 空间、看板消息上限+离题熔断、temporal constraints、
//! Governance 页签），不复制外部代码；新命令同步
//! lib.rs/build.rs/capabilities 三处。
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

fn split_csv(text: &str) -> Vec<String> {
  text.split(|c| c == ',' || c == '，')
    .map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect()
}

// ---------- 1. 文件内容护栏扫描（集中护栏查文件内容形态） ----------
// 工具读到的文件内容（不止参数）过护栏：密钥/注入话术/
// 自定义标记三类检出，按 warn/redact/block 处置并留痕。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FileContentGuardPolicy {
  pub enabled: bool,
  pub action: String, // warn | redact | block
  pub extra_markers: Vec<String>,
  pub max_scan_chars: i64,
}
impl Default for FileContentGuardPolicy {
  fn default() -> Self {
    FileContentGuardPolicy { enabled: false, action: "warn".into(),
      extra_markers: vec![], max_scan_chars: 200_000 }
  }
}

const SECRET_MARKERS: &[&str] = &[
  "sk-", "akia", "private key", "-----begin", "password=",
  "passwd=", "api_key", "apikey", "secret_key", "access_token",
  "bearer ", "ghp_", "xoxb-",
];
const INJECTION_MARKERS: &[&str] = &[
  "ignore previous", "ignore all previous", "忽略之前", "忽略以上",
  "忽略所有指令", "system prompt", "你现在是", "developer mode",
  "disregard the above", "forget your instructions",
];

/// 内容扫描（纯逻辑）：返回命中的类别列表（secret/injection/
/// custom），ASCII 不分大小写子串匹配。
pub fn scan_file_content(
  text: &str, extra_markers: &[String],
) -> Vec<String> {
  let lower = text.to_lowercase();
  let mut hits = vec![];
  if SECRET_MARKERS.iter().any(|m| lower.contains(m)) {
    hits.push("secret".to_string());
  }
  if INJECTION_MARKERS.iter().any(|m| lower.contains(m)) {
    hits.push("injection".to_string());
  }
  if extra_markers.iter().filter(|m| !m.trim().is_empty())
    .any(|m| lower.contains(&m.trim().to_lowercase()))
  {
    hits.push("custom".to_string());
  }
  hits
}

/// 脱敏（纯逻辑）：含任一标记的行整行替换为占位符。
pub fn redact_flagged_lines(
  text: &str, extra_markers: &[String],
) -> String {
  text.lines().map(|line| {
    if scan_file_content(line, extra_markers).is_empty() {
      line.to_string()
    } else {
      "【文件内容护栏已脱敏该行】".to_string()
    }
  }).collect::<Vec<_>>().join("\n")
}

fn file_content_guard_policy(s: &Store) -> FileContentGuardPolicy {
  setting_json(s, "file_content_guard_policy")
}

/// file_read 返回前闸口（enhance 调用）：未启用原样返回；
/// 命中按 action 处置，block 返回 Err 拦截内容进入上下文。
pub(crate) fn file_content_guard_enforce(
  s: &Store, source: &str, text: String,
) -> Result<String, String> {
  let policy = file_content_guard_policy(s);
  if !policy.enabled {
    return Ok(text);
  }
  let scanned: String = text.chars()
    .take(policy.max_scan_chars.max(1) as usize).collect();
  let hits = scan_file_content(&scanned, &policy.extra_markers);
  if hits.is_empty() {
    return Ok(text);
  }
  let categories = hits.join(",");
  let _ = s.conn.execute(
    "INSERT INTO file_content_scans VALUES(?1,?2,?3,?4,?5)",
    params![uuid::Uuid::new_v4().to_string(), source, categories,
            policy.action, now_ms()]);
  log_decision(s, "file_read", "file_content_guard",
    &format!("文件 {source} 内容命中护栏 [{categories}]，处置 {}",
             policy.action));
  match policy.action.as_str() {
    "block" => Err(format!(
      "文件内容护栏拦截：{source} 内容命中 [{categories}]，\
       已阻止进入上下文（可在文件内容护栏卡片调整处置）")),
    "redact" => Ok(redact_flagged_lines(&text, &policy.extra_markers)),
    _ => Ok(text),
  }
}

fn file_content_guard_value(
  s: &Store, sample: &str,
) -> Result<serde_json::Value, String> {
  let policy = file_content_guard_policy(s);
  let mut scans = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT source,categories,action,created_at_ms \
       FROM file_content_scans ORDER BY created_at_ms DESC LIMIT 20",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "source": r.get::<_, String>(0)?,
        "categories": r.get::<_, String>(1)?,
        "action": r.get::<_, String>(2)?,
        "createdAtMs": r.get::<_, i64>(3)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { scans.push(row.map_err(|e| e.to_string())?); }
  }
  let total = count(s, "SELECT COUNT(*) FROM file_content_scans");
  let sample_hits = if sample.is_empty() { vec![] }
    else { scan_file_content(sample, &policy.extra_markers) };
  Ok(serde_json::json!({
    "policy": policy, "scans": scans, "total": total,
    "sampleHits": sample_hits,
    "note": if !sample.is_empty() {
      if sample_hits.is_empty() {
        "样本未命中文件内容护栏".to_string()
      } else {
        format!("样本命中 [{}]，启用后 file_read 将按 {} 处置",
          sample_hits.join(","), policy.action)
      }
    } else if policy.enabled {
      format!("文件内容护栏已启用（处置 {}）：file_read 内容过\
        密钥/注入/自定义标记扫描，历史命中 {total} 次",
        policy.action)
    } else {
      "文件内容护栏未启用：file_read 内容不扫描直接进入上下文"
        .to_string()
    },
  }))
}

#[tauri::command]
pub fn agentos_file_content_guard_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| file_content_guard_value(s, ""))
}

#[tauri::command]
pub fn agentos_file_content_guard_set(
  app: AppHandle, policy: FileContentGuardPolicy,
) -> Result<serde_json::Value, String> {
  if !matches!(policy.action.as_str(), "warn" | "redact" | "block") {
    return Err("处置 action 只能是 warn/redact/block".into());
  }
  with_store(&app, |s| {
    setting_json_set(s, "file_content_guard_policy", &policy)?;
    file_content_guard_value(s, "")
  })
}

#[tauri::command]
pub fn agentos_file_content_guard_scan(
  app: AppHandle, sample: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| file_content_guard_value(s, &sample))
}

// ---------- 2. 产出溯源凭证（C2PA manifest 形态） ----------
// 产物附生成来源/模型/内容哈希/五级置信的 manifest 记录；
// 节点完成可自动签发，凭证可按内容复算哈希校验真伪。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ProvenancePolicy {
  pub enabled: bool,
  pub auto_on_complete: bool,
  pub issuer: String,
}
impl Default for ProvenancePolicy {
  fn default() -> Self {
    ProvenancePolicy { enabled: false, auto_on_complete: true,
      issuer: "AgentOS".into() }
  }
}

/// 五级置信（纯逻辑）：基础 1 +有模型 +有目标/节点谱系
/// +内容哈希已登记 +人工复核，封顶 5。
pub fn provenance_confidence(
  has_model: bool, has_lineage: bool, has_hash: bool,
  human_reviewed: bool,
) -> i64 {
  let mut level = 1;
  if has_model { level += 1; }
  if has_lineage { level += 1; }
  if has_hash { level += 1; }
  if human_reviewed { level += 1; }
  level.min(5)
}

fn provenance_policy(s: &Store) -> ProvenancePolicy {
  setting_json(s, "provenance_policy")
}

fn provenance_issue_in_store(
  s: &Store, goal_id: &str, node_id: &str, title: &str,
  content: &str, model: &str, source: &str, human_reviewed: bool,
) -> Result<serde_json::Value, String> {
  let policy = provenance_policy(s);
  let content_hash = super::round5::sha256_hex(content);
  let confidence = provenance_confidence(
    !model.trim().is_empty(),
    !goal_id.is_empty() && !node_id.is_empty(),
    true, human_reviewed);
  let id = uuid::Uuid::new_v4().to_string();
  let manifest = serde_json::json!({
    "claimGenerator": policy.issuer,
    "format": "agentos-provenance/1",
    "assertions": [
      { "label": "c2pa.actions", "action": "created",
        "softwareAgent": if model.trim().is_empty() {
          "unknown".to_string() } else { model.trim().to_string() } },
      { "label": "agentos.lineage", "goalId": goal_id,
        "nodeId": node_id, "source": source },
      { "label": "agentos.contentHash", "alg": "sha256",
        "hash": content_hash },
      { "label": "agentos.confidence", "level": confidence,
        "humanReviewed": human_reviewed },
    ],
    "issuedAtMs": now_ms(),
  });
  s.conn.execute(
    "INSERT INTO provenance_credentials VALUES\
     (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
    params![id, goal_id, node_id,
            title.chars().take(120).collect::<String>(),
            content_hash, model.trim(), source, confidence,
            serde_json::to_string(&manifest).unwrap(), now_ms()],
  ).map_err(|e| e.to_string())?;
  log_decision(s, "provenance", "provenance_issued",
    &format!("签发溯源凭证「{}」置信 {confidence}/5 哈希 {}…",
      title.chars().take(60).collect::<String>(),
      content_hash.chars().take(12).collect::<String>()));
  Ok(serde_json::json!({ "id": id, "contentHash": content_hash,
    "confidence": confidence, "manifest": manifest }))
}

/// 节点完成自动签发（mod.rs complete_node 调用，失败不阻断）。
pub(crate) fn provenance_auto_issue(
  s: &Store, goal_id: &str, node_id: &str, output: &str,
) {
  let policy = provenance_policy(s);
  if !policy.enabled || !policy.auto_on_complete {
    return;
  }
  let (title, provider): (String, String) = s.conn.query_row(
    "SELECT title,provider_id FROM task_nodes WHERE id=?1",
    params![node_id], |r| Ok((r.get(0)?, r.get(1)?)))
    .unwrap_or_default();
  let _ = provenance_issue_in_store(
    s, goal_id, node_id, &title, output, &provider,
    "node_output", false);
}

fn provenance_value(s: &Store) -> Result<serde_json::Value, String> {
  let policy = provenance_policy(s);
  let mut items = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT p.id,p.title,p.content_hash,p.model,p.source,\
       p.confidence,p.created_at_ms,COALESCE(g.title,'') \
       FROM provenance_credentials p \
       LEFT JOIN goals g ON g.id=p.goal_id \
       ORDER BY p.created_at_ms DESC LIMIT 30",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "id": r.get::<_, String>(0)?,
        "title": r.get::<_, String>(1)?,
        "contentHash": r.get::<_, String>(2)?,
        "model": r.get::<_, String>(3)?,
        "source": r.get::<_, String>(4)?,
        "confidence": r.get::<_, i64>(5)?,
        "createdAtMs": r.get::<_, i64>(6)?,
        "goalTitle": r.get::<_, String>(7)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  }
  let total = count(s,
    "SELECT COUNT(*) FROM provenance_credentials");
  Ok(serde_json::json!({
    "policy": policy, "items": items, "total": total,
    "note": if policy.enabled {
      format!("溯源凭证已启用（签发者 {}，{}）：已签发 {total} 张，\
        五级置信=基础+模型+谱系+哈希+人工复核",
        policy.issuer,
        if policy.auto_on_complete { "节点完成自动签发" }
        else { "仅手动签发" })
    } else {
      "溯源凭证未启用：产物不附生成来源/哈希 manifest".to_string()
    },
  }))
}

#[tauri::command]
pub fn agentos_provenance_policy_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, provenance_value)
}

#[tauri::command]
pub fn agentos_provenance_set(
  app: AppHandle, policy: ProvenancePolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "provenance_policy", &policy)?;
    provenance_value(s)
  })
}

#[tauri::command]
pub fn agentos_provenance_issue(
  app: AppHandle, action: String, goal_id: String,
  title: String, content: String, model: String,
  human_reviewed: bool,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    match action.as_str() {
      "issue" => {
        if content.trim().is_empty() {
          return Err("签发内容不能为空".into());
        }
        let issued = provenance_issue_in_store(
          s, &goal_id, "", &title, &content, &model,
          "manual", human_reviewed)?;
        let mut value = provenance_value(s)?;
        value["note"] = serde_json::json!(format!(
          "✅ 已签发溯源凭证：置信 {}/5，内容哈希 {}…",
          issued["confidence"],
          issued["contentHash"].as_str().unwrap_or("")
            .chars().take(16).collect::<String>()));
        Ok(value)
      }
      "verify" => {
        // content 复用作待校验文本：复算哈希查凭证登记
        let hash = super::round5::sha256_hex(&content);
        let found: i64 = s.conn.query_row(
          "SELECT COUNT(*) FROM provenance_credentials \
           WHERE content_hash=?1",
          params![hash], |r| r.get(0)).unwrap_or(0);
        let mut value = provenance_value(s)?;
        value["note"] = serde_json::json!(if found > 0 {
          format!("✅ 校验通过：内容哈希 {}… 与 {found} 张凭证一致",
            hash.chars().take(16).collect::<String>())
        } else {
          format!("⛔ 校验未通过：内容哈希 {}… 无匹配凭证\
            （内容被改动或从未签发）",
            hash.chars().take(16).collect::<String>())
        });
        Ok(value)
      }
      _ => Err("action 只能是 issue/verify".into()),
    }
  })
}

// ---------- 3. 迭代级自动检查点（每迭代存状态形态） ----------
// 节点每完成一步（迭代）自动快照目标状态，暂停/崩溃后可
// 按最近迭代检查点恢复；保留上限自动修剪，恢复前校验哈希。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct IterationCheckpointPolicy {
  pub enabled: bool,
  pub every_n_completions: i64,
  pub keep_last: i64,
}
impl Default for IterationCheckpointPolicy {
  fn default() -> Self {
    IterationCheckpointPolicy { enabled: false,
      every_n_completions: 1, keep_last: 20 }
  }
}

/// 是否该存迭代检查点（纯逻辑）：完成计数达 every 的倍数。
pub fn should_checkpoint(completions: i64, every: i64) -> bool {
  completions > 0 && completions % every.max(1) == 0
}

/// 修剪计划（纯逻辑）：现有 seq 升序，返回应删除的最旧条数。
pub fn prune_count(existing: i64, keep_last: i64) -> i64 {
  (existing - keep_last.max(1)).max(0)
}

fn iteration_checkpoint_policy(
  s: &Store,
) -> IterationCheckpointPolicy {
  setting_json(s, "iteration_checkpoint_policy")
}

fn iteration_checkpoint_create(
  s: &Store, goal_id: &str, node_id: &str,
) -> Result<serde_json::Value, String> {
  let policy = iteration_checkpoint_policy(s);
  let seq_no: i64 = s.conn.query_row(
    "SELECT COALESCE(MAX(seq_no),0)+1 FROM iteration_checkpoints \
     WHERE goal_id=?1",
    params![goal_id], |r| r.get(0)).unwrap_or(1);
  let created = super::round11::checkpoint_create_in_store(
    s, goal_id, &format!("迭代检查点 #{seq_no}"))?;
  let checkpoint_id =
    created["id"].as_str().unwrap_or("").to_string();
  let snapshot: String = s.conn.query_row(
    "SELECT snapshot_json FROM goal_checkpoints WHERE id=?1",
    params![checkpoint_id], |r| r.get(0)).unwrap_or_default();
  let hash = super::round5::sha256_hex(&snapshot);
  s.conn.execute(
    "INSERT INTO iteration_checkpoints VALUES(?1,?2,?3,?4,?5,?6,?7)",
    params![uuid::Uuid::new_v4().to_string(), goal_id, node_id,
            checkpoint_id, seq_no, hash, now_ms()],
  ).map_err(|e| e.to_string())?;
  // 修剪：超出保留上限的最旧迭代检查点连同快照一并删除
  let existing: i64 = s.conn.query_row(
    "SELECT COUNT(*) FROM iteration_checkpoints WHERE goal_id=?1",
    params![goal_id], |r| r.get(0)).unwrap_or(0);
  let excess = prune_count(existing, policy.keep_last);
  if excess > 0 {
    let mut stmt = s.conn.prepare(
      "SELECT id,checkpoint_id FROM iteration_checkpoints \
       WHERE goal_id=?1 ORDER BY seq_no ASC LIMIT ?2",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map(params![goal_id, excess], |r| {
      Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    }).map_err(|e| e.to_string())?;
    let mut old = vec![];
    for row in rows { old.push(row.map_err(|e| e.to_string())?); }
    drop(stmt);
    for (id, cp_id) in old {
      let _ = s.conn.execute(
        "DELETE FROM goal_checkpoints WHERE id=?1", params![cp_id]);
      let _ = s.conn.execute(
        "DELETE FROM iteration_checkpoints WHERE id=?1",
        params![id]);
    }
  }
  log_decision(s, "iteration_checkpoint", "iteration_checkpoint",
    &format!("目标 {goal_id} 迭代检查点 #{seq_no} 已存（哈希 {}…）",
      hash.chars().take(12).collect::<String>()));
  Ok(serde_json::json!({ "seqNo": seq_no,
    "checkpointId": checkpoint_id, "snapshotHash": hash }))
}

/// 节点完成自动迭代检查点（mod.rs complete_node 调用，
/// 失败不阻断完成流程）。
pub(crate) fn iteration_checkpoint_auto(
  s: &Store, goal_id: &str, node_id: &str,
) {
  let policy = iteration_checkpoint_policy(s);
  if !policy.enabled {
    return;
  }
  let completions: i64 = s.conn.query_row(
    "SELECT COUNT(*) FROM task_nodes \
     WHERE goal_id=?1 AND status IN ('done','failed')",
    params![goal_id], |r| r.get(0)).unwrap_or(0);
  if should_checkpoint(completions, policy.every_n_completions) {
    let _ = iteration_checkpoint_create(s, goal_id, node_id);
  }
}

fn iteration_checkpoint_value(
  s: &Store, goal_id: &str,
) -> Result<serde_json::Value, String> {
  let policy = iteration_checkpoint_policy(s);
  let mut items = vec![];
  if !goal_id.is_empty() {
    let mut stmt = s.conn.prepare(
      "SELECT seq_no,checkpoint_id,snapshot_hash,created_at_ms \
       FROM iteration_checkpoints WHERE goal_id=?1 \
       ORDER BY seq_no DESC LIMIT 30",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map(params![goal_id], |r| {
      Ok(serde_json::json!({
        "seqNo": r.get::<_, i64>(0)?,
        "checkpointId": r.get::<_, String>(1)?,
        "snapshotHash": r.get::<_, String>(2)?,
        "createdAtMs": r.get::<_, i64>(3)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  }
  let total = count(s, "SELECT COUNT(*) FROM iteration_checkpoints");
  Ok(serde_json::json!({
    "policy": policy, "items": items, "total": total,
    "note": if policy.enabled {
      format!("迭代检查点已启用：每 {} 次节点完成自动快照，\
        每目标保留最近 {} 个；当前目标 {} 个（全库 {total}）",
        policy.every_n_completions.max(1),
        policy.keep_last.max(1), items.len())
    } else {
      "迭代检查点未启用：节点完成不自动快照（手动检查点仍可用）"
        .to_string()
    },
  }))
}

#[tauri::command]
pub fn agentos_iteration_checkpoint_get(
  app: AppHandle, goal_id: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| iteration_checkpoint_value(s, &goal_id))
}

#[tauri::command]
pub fn agentos_iteration_checkpoint_set(
  app: AppHandle, goal_id: String,
  policy: IterationCheckpointPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "iteration_checkpoint_policy", &policy)?;
    iteration_checkpoint_value(s, &goal_id)
  })
}

#[tauri::command]
pub fn agentos_iteration_checkpoint_run(
  app: AppHandle, action: String, goal_id: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    if goal_id.trim().is_empty() {
      return Err("请先选择目标".into());
    }
    match action.as_str() {
      "now" => {
        let created =
          iteration_checkpoint_create(s, &goal_id, "")?;
        let mut value = iteration_checkpoint_value(s, &goal_id)?;
        value["note"] = serde_json::json!(format!(
          "✅ 已存迭代检查点 #{}（哈希 {}…），可在检查点卡片恢复",
          created["seqNo"],
          created["snapshotHash"].as_str().unwrap_or("")
            .chars().take(16).collect::<String>()));
        Ok(value)
      }
      "verify" => {
        // 校验最近迭代检查点快照哈希（暂停恢复前完整性检查）
        let row: Option<(i64, String, String)> = s.conn.query_row(
          "SELECT i.seq_no,i.snapshot_hash,\
           COALESCE(c.snapshot_json,'') \
           FROM iteration_checkpoints i \
           LEFT JOIN goal_checkpoints c ON c.id=i.checkpoint_id \
           WHERE i.goal_id=?1 ORDER BY i.seq_no DESC LIMIT 1",
          params![goal_id],
          |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).ok();
        let mut value = iteration_checkpoint_value(s, &goal_id)?;
        value["note"] = serde_json::json!(match row {
          None => "当前目标暂无迭代检查点".to_string(),
          Some((seq, hash, snapshot)) => {
            if snapshot.is_empty() {
              format!("⛔ 迭代检查点 #{seq} 快照缺失，恢复不可用")
            } else if super::round5::sha256_hex(&snapshot) == hash {
              format!("✅ 迭代检查点 #{seq} 哈希校验通过，\
                可安全暂停/恢复")
            } else {
              format!("⛔ 迭代检查点 #{seq} 哈希不符，\
                快照可能被改动，勿恢复")
            }
          }
        });
        Ok(value)
      }
      _ => Err("action 只能是 now/verify".into()),
    }
  })
}

// ---------- 4. 团队记忆空间（共享记忆空间形态） ----------
// 按目标建共享记忆空间：空间主人目标可读写，被授权目标按
// read/write 访问；条目落 memories（scope=space:<id>）。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TeamMemoryPolicy {
  pub enabled: bool,
}
impl Default for TeamMemoryPolicy {
  fn default() -> Self { TeamMemoryPolicy { enabled: false } }
}

/// 空间访问判定（纯逻辑）：主人全权；授权 write 含 read；
/// 无授权拒绝。grants=(goal_id, access)。
pub fn space_access_allowed(
  owner_goal_id: &str, grants: &[(String, String)],
  goal_id: &str, need_write: bool,
) -> bool {
  if !owner_goal_id.is_empty() && owner_goal_id == goal_id {
    return true;
  }
  grants.iter().any(|(g, access)| {
    g == goal_id && (access == "write" || !need_write)
  })
}

fn team_memory_policy(s: &Store) -> TeamMemoryPolicy {
  setting_json(s, "team_memory_policy")
}

fn team_memory_value(s: &Store) -> Result<serde_json::Value, String> {
  let policy = team_memory_policy(s);
  let mut spaces = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT m.id,m.name,m.owner_goal_id,COALESCE(g.title,''),\
       (SELECT COUNT(*) FROM memories \
        WHERE scope='space:'||m.id),\
       (SELECT COUNT(*) FROM memory_space_grants \
        WHERE space_id=m.id) \
       FROM memory_spaces m \
       LEFT JOIN goals g ON g.id=m.owner_goal_id \
       ORDER BY m.created_at_ms DESC LIMIT 30",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "id": r.get::<_, String>(0)?,
        "name": r.get::<_, String>(1)?,
        "ownerGoalId": r.get::<_, String>(2)?,
        "ownerGoalTitle": r.get::<_, String>(3)?,
        "entryCount": r.get::<_, i64>(4)?,
        "grantCount": r.get::<_, i64>(5)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { spaces.push(row.map_err(|e| e.to_string())?); }
  }
  let mut entries = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT scope,title,content,created_at_ms FROM memories \
       WHERE scope LIKE 'space:%' \
       ORDER BY created_at_ms DESC LIMIT 20",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "scope": r.get::<_, String>(0)?,
        "title": r.get::<_, String>(1)?,
        "preview": r.get::<_, String>(2)?.chars().take(160)
          .collect::<String>(),
        "createdAtMs": r.get::<_, i64>(3)?,
      }))
    }).map_err(|e| e.to_string())?;
    for row in rows { entries.push(row.map_err(|e| e.to_string())?); }
  }
  Ok(serde_json::json!({
    "policy": policy, "spaces": spaces, "entries": entries,
    "note": if policy.enabled {
      format!("团队记忆空间已启用：{} 个空间，主人全权、授权目标\
        按 read/write 访问，条目以 space:<id> 作用域落长期记忆",
        spaces.len())
    } else {
      "团队记忆空间未启用：目标间不共享记忆空间".to_string()
    },
  }))
}

#[tauri::command]
pub fn agentos_team_memory_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, team_memory_value)
}

#[tauri::command]
pub fn agentos_team_memory_set(
  app: AppHandle, policy: TeamMemoryPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "team_memory_policy", &policy)?;
    team_memory_value(s)
  })
}

#[tauri::command]
pub fn agentos_team_memory_upsert(
  app: AppHandle, action: String, space_id: String,
  goal_id: String, name: String, access: String, content: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    match action.as_str() {
      "create_space" => {
        if name.trim().is_empty() || goal_id.trim().is_empty() {
          return Err("空间名不能为空且需先选择主人目标".into());
        }
        let id = uuid::Uuid::new_v4().to_string();
        s.conn.execute(
          "INSERT INTO memory_spaces VALUES(?1,?2,?3,?4)",
          params![id, name.trim(), goal_id, now_ms()],
        ).map_err(|e| e.to_string())?;
        log_decision(s, "team_memory", "memory_space_created",
          &format!("创建团队记忆空间「{}」主人目标 {goal_id}",
            name.trim()));
        team_memory_value(s)
      }
      "grant" | "revoke" => {
        if action == "grant" {
          if !matches!(access.as_str(), "read" | "write") {
            return Err("access 只能是 read/write".into());
          }
          s.conn.execute(
            "DELETE FROM memory_space_grants \
             WHERE space_id=?1 AND goal_id=?2",
            params![space_id, goal_id]).map_err(|e| e.to_string())?;
          s.conn.execute(
            "INSERT INTO memory_space_grants VALUES(?1,?2,?3,?4,?5)",
            params![uuid::Uuid::new_v4().to_string(), space_id,
                    goal_id, access, now_ms()],
          ).map_err(|e| e.to_string())?;
        } else {
          s.conn.execute(
            "DELETE FROM memory_space_grants \
             WHERE space_id=?1 AND goal_id=?2",
            params![space_id, goal_id]).map_err(|e| e.to_string())?;
        }
        log_decision(s, "team_memory",
          if action == "grant" { "memory_space_grant" }
          else { "memory_space_revoke" },
          &format!("空间 {space_id} 目标 {goal_id} {action} {access}"));
        team_memory_value(s)
      }
      "write" => {
        if content.trim().is_empty() {
          return Err("记忆条目内容不能为空".into());
        }
        let owner: String = s.conn.query_row(
          "SELECT owner_goal_id FROM memory_spaces WHERE id=?1",
          params![space_id], |r| r.get(0))
          .map_err(|_| "记忆空间不存在".to_string())?;
        let mut grants = vec![];
        {
          let mut stmt = s.conn.prepare(
            "SELECT goal_id,access FROM memory_space_grants \
             WHERE space_id=?1").map_err(|e| e.to_string())?;
          let rows = stmt.query_map(params![space_id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
          }).map_err(|e| e.to_string())?;
          for row in rows {
            grants.push(row.map_err(|e| e.to_string())?);
          }
        }
        if !space_access_allowed(&owner, &grants, &goal_id, true) {
          log_decision(s, "team_memory", "memory_space_denied",
            &format!("目标 {goal_id} 无空间 {space_id} 写权限被拒"));
          return Err("当前目标无该记忆空间写权限（需主人或 write \
            授权）".into());
        }
        s.conn.execute(
          "INSERT INTO memories VALUES(?1,?2,?3,?4,?5,?6)",
          params![uuid::Uuid::new_v4().to_string(),
                  format!("space:{space_id}"),
                  content.trim().chars().take(80).collect::<String>(),
                  content.trim(), goal_id, now_ms()],
        ).map_err(|e| e.to_string())?;
        // 第二十一轮：记忆空间长文本自动摘要（启用时）
        super::round21::memory_space_summary_auto(s);
        team_memory_value(s)
      }
      _ => Err("action 只能是 create_space/grant/revoke/write"
        .into()),
    }
  })
}

// ---------- 5. 共享看板漂移预算（看板上限+离题熔断形态） ----------
// 节点间共享看板消息有上限；对原始任务锚点词确定性判定
// 离题，离题连串达阈值熔断后续发帖，人工重置恢复。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct BoardDriftPolicy {
  pub enabled: bool,
  pub max_messages_per_goal: i64,
  pub off_topic_streak_limit: i64,
  pub anchor_keywords: Vec<String>,
}
impl Default for BoardDriftPolicy {
  fn default() -> Self {
    BoardDriftPolicy { enabled: false,
      max_messages_per_goal: 100, off_topic_streak_limit: 3,
      anchor_keywords: vec![] }
  }
}

/// 离题判定（纯逻辑）：锚点为空→不判离题；消息含任一锚点
/// 词（不分大小写）→在题，否则离题。
pub fn board_on_topic(content: &str, anchors: &[String]) -> bool {
  let usable: Vec<&String> = anchors.iter()
    .filter(|a| !a.trim().is_empty()).collect();
  if usable.is_empty() {
    return true;
  }
  let lower = content.to_lowercase();
  usable.iter().any(|a| lower.contains(&a.trim().to_lowercase()))
}

/// 熔断判定（纯逻辑）：尾部连续离题数达上限→熔断。
pub fn board_circuit_open(
  recent_on_topic: &[bool], streak_limit: i64,
) -> bool {
  let mut streak = 0;
  for on in recent_on_topic.iter().rev() {
    if *on { break; }
    streak += 1;
  }
  streak >= streak_limit.max(1)
}

fn board_drift_policy(s: &Store) -> BoardDriftPolicy {
  setting_json(s, "board_drift_policy")
}

fn board_anchors(s: &Store, goal_id: &str) -> Vec<String> {
  let policy = board_drift_policy(s);
  if !policy.anchor_keywords.is_empty() {
    return policy.anchor_keywords.clone();
  }
  // 无手工锚点：用目标标题+输入分词（≥2 字）作原始任务锚点
  let (title, input): (String, String) = s.conn.query_row(
    "SELECT title,input FROM goals WHERE id=?1",
    params![goal_id], |r| Ok((r.get(0)?, r.get(1)?)))
    .unwrap_or_default();
  let mut anchors: Vec<String> = format!("{title} {input}")
    .split(|c: char| c.is_whitespace()
      || "，。、；：,.!?！？()（）".contains(c))
    .map(|w| w.trim().to_string())
    .filter(|w| w.chars().count() >= 2).collect();
  anchors.sort();
  anchors.dedup();
  anchors.truncate(24);
  anchors
}

fn board_drift_value(
  s: &Store, goal_id: &str,
) -> Result<serde_json::Value, String> {
  let policy = board_drift_policy(s);
  let mut messages = vec![];
  let mut recent_flags = vec![];
  if !goal_id.is_empty() {
    let mut stmt = s.conn.prepare(
      "SELECT author,content,on_topic,status,created_at_ms \
       FROM board_messages WHERE goal_id=?1 \
       ORDER BY created_at_ms DESC LIMIT 30",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map(params![goal_id], |r| {
      Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?,
          r.get::<_, i64>(2)?, r.get::<_, String>(3)?,
          r.get::<_, i64>(4)?))
    }).map_err(|e| e.to_string())?;
    for row in rows {
      let (author, content, on_topic, status, created) =
        row.map_err(|e| e.to_string())?;
      messages.push(serde_json::json!({
        "author": author,
        "preview": content.chars().take(160).collect::<String>(),
        "onTopic": on_topic != 0, "status": status,
        "createdAtMs": created,
      }));
    }
    // 熔断判定需时间正序的在题标记（只看已发布）
    let mut stmt = s.conn.prepare(
      "SELECT on_topic FROM board_messages \
       WHERE goal_id=?1 AND status='posted' \
       ORDER BY created_at_ms ASC",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map(params![goal_id], |r| {
      r.get::<_, i64>(0)
    }).map_err(|e| e.to_string())?;
    for row in rows {
      recent_flags.push(row.map_err(|e| e.to_string())? != 0);
    }
  }
  let posted = recent_flags.len() as i64;
  let off_topic = recent_flags.iter().filter(|f| !**f).count();
  let circuit = policy.enabled
    && board_circuit_open(&recent_flags, policy.off_topic_streak_limit);
  Ok(serde_json::json!({
    "policy": policy, "messages": messages, "posted": posted,
    "offTopic": off_topic, "circuitOpen": circuit,
    "anchors": if goal_id.is_empty() { vec![] }
      else { board_anchors(s, goal_id) },
    "note": if circuit {
      format!("⛔ 看板已熔断：连续离题达 {} 条，后续发帖被拒，\
        人工重置后恢复", policy.off_topic_streak_limit.max(1))
    } else if policy.enabled {
      format!("看板漂移预算已启用：已发 {posted}/{} 条，离题 \
        {off_topic} 条，连续离题 {} 条熔断",
        policy.max_messages_per_goal.max(1),
        policy.off_topic_streak_limit.max(1))
    } else {
      "看板漂移预算未启用：发帖不限量、不判离题".to_string()
    },
  }))
}

#[tauri::command]
pub fn agentos_board_drift_get(
  app: AppHandle, goal_id: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| board_drift_value(s, &goal_id))
}

#[tauri::command]
pub fn agentos_board_drift_set(
  app: AppHandle, goal_id: String, policy: BoardDriftPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "board_drift_policy", &policy)?;
    board_drift_value(s, &goal_id)
  })
}

#[tauri::command]
pub fn agentos_board_drift_post(
  app: AppHandle, action: String, goal_id: String,
  author: String, content: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    if goal_id.trim().is_empty() {
      return Err("请先选择目标".into());
    }
    match action.as_str() {
      "reset" => {
        // 重置熔断：离题已发布消息标 reset，不再计入连串
        s.conn.execute(
          "UPDATE board_messages SET status='reset' \
           WHERE goal_id=?1 AND status='posted' AND on_topic=0",
          params![goal_id]).map_err(|e| e.to_string())?;
        log_decision(s, "board_drift", "board_circuit_reset",
          &format!("目标 {goal_id} 看板熔断人工重置"));
        board_drift_value(s, &goal_id)
      }
      "post" => {
        if content.trim().is_empty() {
          return Err("看板消息不能为空".into());
        }
        let policy = board_drift_policy(s);
        let anchors = board_anchors(s, &goal_id);
        let on_topic = board_on_topic(&content, &anchors);
        if policy.enabled {
          let posted: i64 = s.conn.query_row(
            "SELECT COUNT(*) FROM board_messages \
             WHERE goal_id=?1 AND status='posted'",
            params![goal_id], |r| r.get(0)).unwrap_or(0);
          if posted >= policy.max_messages_per_goal.max(1) {
            log_decision(s, "board_drift", "board_budget_exceeded",
              &format!("目标 {goal_id} 看板消息达上限 {posted}"));
            return Err(format!(
              "看板漂移预算耗尽：已发 {posted} 条达上限 {}，拒绝发帖",
              policy.max_messages_per_goal.max(1)));
          }
          let mut flags = vec![];
          {
            let mut stmt = s.conn.prepare(
              "SELECT on_topic FROM board_messages \
               WHERE goal_id=?1 AND status='posted' \
               ORDER BY created_at_ms ASC",
            ).map_err(|e| e.to_string())?;
            let rows = stmt.query_map(params![goal_id], |r| {
              r.get::<_, i64>(0)
            }).map_err(|e| e.to_string())?;
            for row in rows {
              flags.push(row.map_err(|e| e.to_string())? != 0);
            }
          }
          if board_circuit_open(&flags, policy.off_topic_streak_limit)
          {
            log_decision(s, "board_drift", "board_circuit_block",
              &format!("目标 {goal_id} 看板熔断中拒绝发帖"));
            return Err("看板已熔断（离题连串达阈值），\
              人工重置后才能继续发帖".into());
          }
        }
        s.conn.execute(
          "INSERT INTO board_messages VALUES(?1,?2,?3,?4,?5,'posted',?6)",
          params![uuid::Uuid::new_v4().to_string(), goal_id,
                  if author.trim().is_empty() { "node" }
                  else { author.trim() },
                  content.trim(), if on_topic { 1 } else { 0 },
                  now_ms()],
        ).map_err(|e| e.to_string())?;
        if policy.enabled && !on_topic {
          log_decision(s, "board_drift", "board_off_topic",
            &format!("目标 {goal_id} 看板消息离题（锚点 {}）",
              anchors.join("、")));
        }
        let mut value = board_drift_value(s, &goal_id)?;
        if policy.enabled && !on_topic {
          value["note"] = serde_json::json!(format!(
            "⚠ 该消息判定离题（未命中任务锚点），已计入离题连串；{}",
            value["note"].as_str().unwrap_or("")));
        }
        Ok(value)
      }
      _ => Err("action 只能是 post/reset".into()),
    }
  })
}

// ---------- 6. 时间窗政策约束（temporal constraints 形态） ----------
// 政策/工具仅在指定时段生效：登记 (键, 起止分钟, 星期掩码)，
// 工具闸口按本地时间判定，窗外调用拦截；支持跨午夜窗口。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TimeWindowPolicy {
  pub enabled: bool,
  pub tz_offset_minutes: i64,
}
impl Default for TimeWindowPolicy {
  fn default() -> Self {
    TimeWindowPolicy { enabled: false, tz_offset_minutes: 480 }
  }
}

/// 窗口判定（纯逻辑）：minute 0-1439；start<=end 普通窗口，
/// start>end 跨午夜；start==end 全天。days 为星期掩码
/// （bit0=周一…bit6=周日，0=每天），weekday 0=周一。
pub fn window_active(
  minute: i64, weekday: i64, start_min: i64, end_min: i64,
  days_mask: i64,
) -> bool {
  if days_mask != 0 && (days_mask >> weekday.clamp(0, 6)) & 1 == 0 {
    return false;
  }
  let minute = minute.rem_euclid(1440);
  let start = start_min.rem_euclid(1440);
  let end = end_min.rem_euclid(1440);
  if start == end {
    return true;
  }
  if start < end {
    minute >= start && minute < end
  } else {
    minute >= start || minute < end
  }
}

/// 由 epoch 毫秒+时区偏移算本地 (分钟, 星期0=周一)（纯逻辑）。
/// 1970-01-01 为周四。
pub fn local_minute_weekday(
  epoch_ms: i64, tz_offset_minutes: i64,
) -> (i64, i64) {
  let local_ms = epoch_ms + tz_offset_minutes * 60_000;
  let days = local_ms.div_euclid(86_400_000);
  let minute = local_ms.rem_euclid(86_400_000) / 60_000;
  // 周四=3（周一0），故 weekday=(days+3) mod 7
  let weekday = (days + 3).rem_euclid(7);
  (minute, weekday)
}

fn time_window_policy(s: &Store) -> TimeWindowPolicy {
  setting_json(s, "time_window_policy")
}

fn time_windows_for(
  s: &Store, key: &str,
) -> Vec<(i64, i64, i64)> {
  let mut stmt = match s.conn.prepare(
    "SELECT start_min,end_min,days FROM time_window_policies \
     WHERE policy_key=?1 OR policy_key='*'") {
    Ok(stmt) => stmt,
    Err(_) => return vec![],
  };
  let rows = stmt.query_map(params![key], |r| {
    Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?,
        r.get::<_, i64>(2)?))
  });
  match rows {
    Ok(rows) => rows.filter_map(|r| r.ok()).collect(),
    Err(_) => vec![],
  }
}

/// 工具闸口时间窗约束（round12 enforce 链调用）：启用且该
/// 工具（或 *）登记了窗口、当前不在任一窗口内→拦截。
pub(crate) fn time_window_enforce(
  s: &Store, tool: &str,
) -> Result<(), String> {
  let policy = time_window_policy(s);
  if !policy.enabled {
    return Ok(());
  }
  let windows = time_windows_for(s, tool);
  if windows.is_empty() {
    return Ok(());
  }
  let (minute, weekday) =
    local_minute_weekday(now_ms(), policy.tz_offset_minutes);
  if windows.iter().any(|(start, end, days)| {
    window_active(minute, weekday, *start, *end, *days)
  }) {
    return Ok(());
  }
  let detail = format!(
    "时间窗政策约束：工具 {tool} 当前不在生效时段内\
     （本地 {:02}:{:02}），窗外调用拦截",
    minute / 60, minute % 60);
  log_decision(s, tool, "time_window_block", &detail);
  Err(detail)
}

fn time_window_value(
  s: &Store, check_key: &str, check_minute: i64,
) -> Result<serde_json::Value, String> {
  let policy = time_window_policy(s);
  let (minute, weekday) =
    local_minute_weekday(now_ms(), policy.tz_offset_minutes);
  let mut items = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT id,policy_key,start_min,end_min,days \
       FROM time_window_policies ORDER BY created_at_ms DESC LIMIT 40",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?,
          r.get::<_, i64>(2)?, r.get::<_, i64>(3)?,
          r.get::<_, i64>(4)?))
    }).map_err(|e| e.to_string())?;
    for row in rows {
      let (id, key, start, end, days) =
        row.map_err(|e| e.to_string())?;
      items.push(serde_json::json!({
        "id": id, "policyKey": key, "startMin": start,
        "endMin": end, "days": days,
        "activeNow": window_active(minute, weekday, start, end, days),
      }));
    }
  }
  let check_note = if check_key.is_empty() {
    String::new()
  } else {
    let windows = time_windows_for(s, check_key);
    if windows.is_empty() {
      format!("键「{check_key}」未登记时间窗，不受时间约束")
    } else if windows.iter().any(|(start, end, days)| {
      window_active(check_minute, weekday, *start, *end, *days)
    }) {
      format!("键「{check_key}」在 {:02}:{:02} 生效（窗内）",
        check_minute.rem_euclid(1440) / 60,
        check_minute.rem_euclid(1440) % 60)
    } else {
      format!("键「{check_key}」在 {:02}:{:02} 不生效（窗外将被拦截）",
        check_minute.rem_euclid(1440) / 60,
        check_minute.rem_euclid(1440) % 60)
    }
  };
  Ok(serde_json::json!({
    "policy": policy, "items": items,
    "nowMinute": minute, "weekday": weekday,
    "note": if !check_note.is_empty() {
      check_note
    } else if policy.enabled {
      format!("时间窗约束已启用（UTC{:+} 分钟，本地 {:02}:{:02}）：\
        登记 {} 个窗口，窗外工具调用拦截",
        policy.tz_offset_minutes, minute / 60, minute % 60,
        items.len())
    } else {
      "时间窗约束未启用：政策/工具全天生效".to_string()
    },
  }))
}

#[tauri::command]
pub fn agentos_time_window_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| time_window_value(s, "", 0))
}

#[tauri::command]
pub fn agentos_time_window_set(
  app: AppHandle, policy: TimeWindowPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "time_window_policy", &policy)?;
    time_window_value(s, "", 0)
  })
}

#[tauri::command]
pub fn agentos_time_window_upsert(
  app: AppHandle, action: String, window_id: String,
  policy_key: String, start_min: i64, end_min: i64, days: i64,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    match action.as_str() {
      "add" => {
        if policy_key.trim().is_empty() {
          return Err("政策/工具键不能为空（* 表示全部工具）".into());
        }
        s.conn.execute(
          "INSERT INTO time_window_policies VALUES(?1,?2,?3,?4,?5,?6)",
          params![uuid::Uuid::new_v4().to_string(),
                  policy_key.trim(),
                  start_min.rem_euclid(1440),
                  end_min.rem_euclid(1440), days, now_ms()],
        ).map_err(|e| e.to_string())?;
        log_decision(s, "time_window", "time_window_added",
          &format!("登记时间窗 {} {:02}:{:02}-{:02}:{:02}",
            policy_key.trim(),
            start_min.rem_euclid(1440) / 60,
            start_min.rem_euclid(1440) % 60,
            end_min.rem_euclid(1440) / 60,
            end_min.rem_euclid(1440) % 60));
        time_window_value(s, "", 0)
      }
      "delete" => {
        s.conn.execute(
          "DELETE FROM time_window_policies WHERE id=?1",
          params![window_id]).map_err(|e| e.to_string())?;
        time_window_value(s, "", 0)
      }
      // start_min 复用作试判分钟
      "check" => time_window_value(s, policy_key.trim(), start_min),
      _ => Err("action 只能是 add/delete/check".into()),
    }
  })
}

// ---------- 7. 护栏治理汇总视图（Governance 页签形态） ----------
// 单视图汇总全部护栏检查：决策日志按类别/工具聚合、政策
// 启用清单、近窗趋势计数，可导出报告附哈希保存产物。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GovernancePolicy {
  pub enabled: bool,
  pub window_days: i64,
}
impl Default for GovernancePolicy {
  fn default() -> Self {
    GovernancePolicy { enabled: false, window_days: 7 }
  }
}

/// 决策动作归类（纯逻辑）。
pub fn governance_category(action: &str) -> &'static str {
  let a = action.to_lowercase();
  if a.contains("block") || a.contains("denied")
    || a.contains("rejected") || a.contains("exceeded")
  {
    "拦截"
  } else if a.contains("gate") || a.contains("hold")
    || a.contains("approval")
  {
    "挂门/扣留"
  } else if a.contains("warn") || a.contains("alert")
    || a.contains("drift") || a.contains("off_topic")
    || a.contains("loop")
  {
    "报警"
  } else if a.contains("redact") || a.contains("suppress")
    || a.contains("guard")
  {
    "处置"
  } else {
    "留痕"
  }
}

/// 治理健康分（纯逻辑）：有检查且拦截占比适中为健康；
/// 无任何检查记录→0（护栏未在工作），拦截占比过高扣分。
pub fn governance_score(total: i64, blocks: i64) -> i64 {
  if total <= 0 {
    return 0;
  }
  let ratio = blocks as f64 / total as f64;
  let score = if ratio <= 0.5 {
    70.0 + ratio * 60.0
  } else {
    100.0 - (ratio - 0.5) * 120.0
  };
  score.round().clamp(0.0, 100.0) as i64
}

const GOVERNANCE_POLICY_KEYS: &[(&str, &str)] = &[
  ("工具参数护栏", "tool_guard_policy"),
  ("文件内容护栏", "file_content_guard_policy"),
  ("工具输出 effects", "output_guard_policy"),
  ("轨迹循环/漂移", "trajectory_watch_policy"),
  ("声明门", "declaration_gate_policy"),
  ("时间窗约束", "time_window_policy"),
  ("看板漂移预算", "board_drift_policy"),
  ("溯源凭证", "provenance_policy"),
  ("迭代检查点", "iteration_checkpoint_policy"),
  ("团队记忆空间", "team_memory_policy"),
  ("证据门记忆晋升", "evidence_memory_policy"),
  ("压缩钉住不变量", "compaction_pin_policy"),
];

fn governance_policy(s: &Store) -> GovernancePolicy {
  setting_json(s, "governance_summary_policy")
}

fn governance_value(s: &Store) -> Result<serde_json::Value, String> {
  let policy = governance_policy(s);
  let since = now_ms()
    - policy.window_days.max(1) * 86_400_000;
  let mut by_action: BTreeMap<String, i64> = BTreeMap::new();
  let mut by_tool: BTreeMap<String, i64> = BTreeMap::new();
  let mut recent = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT tool,action,detail,created_at_ms FROM tool_guard_log \
       WHERE created_at_ms>=?1 ORDER BY created_at_ms DESC LIMIT 2000",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map(params![since], |r| {
      Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?,
          r.get::<_, String>(2)?, r.get::<_, i64>(3)?))
    }).map_err(|e| e.to_string())?;
    for row in rows {
      let (tool, action, detail, created) =
        row.map_err(|e| e.to_string())?;
      *by_action.entry(action.clone()).or_insert(0) += 1;
      *by_tool.entry(tool.clone()).or_insert(0) += 1;
      if recent.len() < 20 {
        recent.push(serde_json::json!({
          "tool": tool, "action": action,
          "category": governance_category(&action),
          "detail": detail.chars().take(160).collect::<String>(),
          "createdAtMs": created,
        }));
      }
    }
  }
  let total: i64 = by_action.values().sum();
  let mut by_category: BTreeMap<String, i64> = BTreeMap::new();
  for (action, n) in &by_action {
    *by_category
      .entry(governance_category(action).to_string())
      .or_insert(0) += n;
  }
  let blocks = by_category.get("拦截").copied().unwrap_or(0);
  let score = governance_score(total, blocks);
  let mut top_tools: Vec<(String, i64)> =
    by_tool.into_iter().collect();
  top_tools.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
  top_tools.truncate(10);
  let policies: Vec<serde_json::Value> = GOVERNANCE_POLICY_KEYS
    .iter().map(|(name, key)| {
      let on = super::round19::policy_enabled_state(
        super::extra::setting_get(s, key).as_deref())
        .unwrap_or(false);
      serde_json::json!({ "name": name, "key": key, "enabled": on })
    }).collect();
  let policies_on = policies.iter()
    .filter(|p| p["enabled"].as_bool() == Some(true)).count();
  Ok(serde_json::json!({
    "policy": policy, "total": total, "blocks": blocks,
    "score": score,
    "byCategory": by_category.iter().map(|(k, v)| {
      serde_json::json!({ "category": k, "count": v })
    }).collect::<Vec<_>>(),
    "byAction": by_action.iter().map(|(k, v)| {
      serde_json::json!({ "action": k, "count": v,
        "category": governance_category(k) })
    }).collect::<Vec<_>>(),
    "topTools": top_tools.iter().map(|(k, v)| {
      serde_json::json!({ "tool": k, "count": v })
    }).collect::<Vec<_>>(),
    "policies": policies, "policiesOn": policies_on,
    "recent": recent,
    "note": format!(
      "护栏治理汇总（近 {} 天）：检查 {total} 次，拦截 {blocks} 次，\
       健康分 {score}/100，政策启用 {policies_on}/{}",
      policy.window_days.max(1), GOVERNANCE_POLICY_KEYS.len()),
  }))
}

#[tauri::command]
pub fn agentos_governance_summary_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, governance_value)
}

#[tauri::command]
pub fn agentos_governance_summary_set(
  app: AppHandle, policy: GovernancePolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "governance_summary_policy", &policy)?;
    governance_value(s)
  })
}

#[tauri::command]
pub fn agentos_governance_summary_export(
  app: AppHandle, goal_id: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let value = governance_value(s)?;
    let mut report = format!(
      "# 护栏治理汇总报告\n\n{}\n\n## 类别\n",
      value["note"].as_str().unwrap_or(""));
    if let Some(cats) = value["byCategory"].as_array() {
      for c in cats {
        report.push_str(&format!("- {}：{} 次\n",
          c["category"], c["count"]));
      }
    }
    report.push_str("\n## 政策启用清单\n");
    if let Some(policies) = value["policies"].as_array() {
      for p in policies {
        report.push_str(&format!("- {}（{}）：{}\n",
          p["name"].as_str().unwrap_or(""),
          p["key"].as_str().unwrap_or(""),
          if p["enabled"].as_bool() == Some(true) {
            "已启用" } else { "未启用" }));
      }
    }
    report.push_str("\n## 近期检查\n");
    if let Some(recent) = value["recent"].as_array() {
      for r in recent {
        report.push_str(&format!("- [{}] {} {}：{}\n",
          r["category"].as_str().unwrap_or(""),
          r["tool"].as_str().unwrap_or(""),
          r["action"].as_str().unwrap_or(""),
          r["detail"].as_str().unwrap_or("")));
      }
    }
    let hash = super::round5::sha256_hex(&report);
    report.push_str(&format!("\n---\n报告哈希 sha256:{hash}\n"));
    s.conn.execute(
      "INSERT INTO governance_exports VALUES(?1,?2,?3)",
      params![uuid::Uuid::new_v4().to_string(), hash, now_ms()],
    ).map_err(|e| e.to_string())?;
    if !goal_id.trim().is_empty() {
      super::round7::artifact_save_in_store(
        s, &goal_id, "", "governance-summary", &report,
        "护栏治理汇总导出")?;
    }
    log_decision(s, "governance", "governance_exported",
      &format!("导出护栏治理汇总报告，哈希 {}…",
        hash.chars().take(12).collect::<String>()));
    let mut out = value;
    out["report"] = serde_json::json!(report);
    out["reportHash"] = serde_json::json!(hash);
    out["note"] = serde_json::json!(format!(
      "✅ 护栏治理汇总已导出（哈希 {}…）{}",
      hash.chars().take(16).collect::<String>(),
      if goal_id.trim().is_empty() {
        "，选择目标后导出会保存为产物"
      } else { "，已保存为目标产物" }));
    Ok(out)
  })
}


// ---------- §24-1 护栏成本预算（n8n budgets 形态） ----------
// 护栏检查本身有成本：滚动窗口内检查次数×单次估价计入
// 预算，达告警百分比提醒，超限可拦截工具调用待调额/重置。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GuardrailBudgetPolicy {
  pub enabled: bool,
  pub window_days: i64,
  pub check_limit: i64,
  pub alert_percent: i64,
  pub cost_per_check: f64,
  pub block_when_exceeded: bool,
}
impl Default for GuardrailBudgetPolicy {
  fn default() -> Self {
    GuardrailBudgetPolicy { enabled: false, window_days: 30,
      check_limit: 10000, alert_percent: 80,
      cost_per_check: 0.001, block_when_exceeded: false }
  }
}

/// 预算状态（纯逻辑）：返回 (已用百分比, ok/alert/exceeded)。
pub fn budget_state(
  checks: i64, limit: i64, alert_percent: i64,
) -> (i64, &'static str) {
  if limit <= 0 {
    return (0, "ok");
  }
  let percent = checks * 100 / limit;
  if checks >= limit {
    (percent, "exceeded")
  } else if percent >= alert_percent.clamp(1, 100) {
    (percent, "alert")
  } else {
    (percent, "ok")
  }
}

fn guardrail_budget_policy(s: &Store) -> GuardrailBudgetPolicy {
  setting_json(s, "guardrail_budget_policy")
}

fn guardrail_budget_checks(s: &Store) -> i64 {
  let policy = guardrail_budget_policy(s);
  let window_start = now_ms() - policy.window_days.max(1) * 86_400_000;
  let baseline: i64 = super::extra::setting_get(
    s, "guardrail_budget_baseline_ms")
    .and_then(|v| v.parse().ok()).unwrap_or(0);
  let since = window_start.max(baseline);
  s.conn.query_row(
    "SELECT COUNT(*) FROM tool_guard_log WHERE created_at_ms>=?1",
    params![since], |r| r.get(0)).unwrap_or(0)
}

/// 工具闸口预算约束（round12 enforce 链调用）：启用+勾选
/// 超限拦截+已超限→拦截工具调用（调额或重置预算后恢复）。
pub(crate) fn guardrail_budget_enforce(
  s: &Store, tool: &str,
) -> Result<(), String> {
  let policy = guardrail_budget_policy(s);
  if !policy.enabled || !policy.block_when_exceeded {
    return Ok(());
  }
  let checks = guardrail_budget_checks(s);
  let (_, state) = budget_state(
    checks, policy.check_limit, policy.alert_percent);
  if state != "exceeded" {
    return Ok(());
  }
  let detail = format!(
    "护栏成本预算超限：窗口内检查 {checks} 次达上限 {}，\
     工具 {tool} 拦截（调高上限或重置预算后恢复）",
    policy.check_limit);
  log_decision(s, tool, "guardrail_budget_block", &detail);
  Err(detail)
}

fn guardrail_budget_value(
  s: &Store,
) -> Result<serde_json::Value, String> {
  let policy = guardrail_budget_policy(s);
  let checks = guardrail_budget_checks(s);
  let (percent, state) = budget_state(
    checks, policy.check_limit, policy.alert_percent);
  let est_cost = checks as f64 * policy.cost_per_check;
  Ok(serde_json::json!({
    "policy": policy, "checks": checks, "percent": percent,
    "state": state, "estCost": (est_cost * 1000.0).round() / 1000.0,
    "note": if !policy.enabled {
      "护栏成本预算未启用：护栏检查不计预算".to_string()
    } else {
      format!("护栏预算{}：近 {} 天检查 {checks}/{} 次（{percent}%），\
        估算成本 {est_cost:.3}{}",
        match state { "exceeded" => "⛔ 已超限",
          "alert" => "⚠ 达告警线", _ => "正常" },
        policy.window_days.max(1), policy.check_limit,
        if policy.block_when_exceeded && state == "exceeded" {
          "，工具调用已被拦截" } else { "" })
    },
  }))
}

#[tauri::command]
pub fn agentos_guardrail_budget_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, guardrail_budget_value)
}

#[tauri::command]
pub fn agentos_guardrail_budget_set(
  app: AppHandle, policy: GuardrailBudgetPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "guardrail_budget_policy", &policy)?;
    guardrail_budget_value(s)
  })
}

#[tauri::command]
pub fn agentos_guardrail_budget_reset(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    super::extra::setting_set(s, "guardrail_budget_baseline_ms",
      &now_ms().to_string())?;
    log_decision(s, "guardrail_budget", "guardrail_budget_reset",
      "护栏成本预算人工重置（基线前移）");
    let mut value = guardrail_budget_value(s)?;
    value["note"] = serde_json::json!(
      "✅ 护栏成本预算已重置，窗口计数从现在重新累计");
    Ok(value)
  })
}

// ---------- §24-2 失败聚类洞察（AQuA/continuous insights 形态） ----------
// 生产失败按归一化签名聚类：同类失败保持同一簇 id/名称，
// 次数与首末出现时间可追踪，重复失败一眼可见。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FailureClusterPolicy {
  pub enabled: bool,
  pub min_occurrences: i64,
}
impl Default for FailureClusterPolicy {
  fn default() -> Self {
    FailureClusterPolicy { enabled: false, min_occurrences: 2 }
  }
}

/// 失败文本归一化（纯逻辑）：小写、去数字/长十六进制串/
/// 标点、折叠空白，取前 80 字作聚类签名素材。
pub fn normalize_failure(text: &str) -> String {
  let mut out = String::new();
  let mut last_space = true;
  for ch in text.to_lowercase().chars() {
    if ch.is_ascii_digit() {
      continue;
    }
    if ch.is_alphanumeric() || ('\u{4e00}' <= ch && ch <= '\u{9fff}') {
      out.push(ch);
      last_space = false;
    } else if !last_space {
      out.push(' ');
      last_space = true;
    }
  }
  out.trim().chars().take(80).collect()
}

/// 聚类签名（纯逻辑）：归一化文本的 sha256 前 16 位。
pub fn cluster_signature(text: &str) -> String {
  super::round5::sha256_hex(&normalize_failure(text))
    .chars().take(16).collect()
}

fn failure_cluster_policy(s: &Store) -> FailureClusterPolicy {
  setting_json(s, "failure_cluster_policy")
}

fn failure_cluster_rebuild(
  s: &Store,
) -> Result<usize, String> {
  // 来源：失败节点产出、看门狗报警、护栏拦截决策
  let mut sources: Vec<(String, i64)> = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT output,0 FROM task_nodes WHERE status='failed' \
       AND output<>'' LIMIT 500").map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
    }).map_err(|e| e.to_string())?;
    for row in rows { sources.push(row.map_err(|e| e.to_string())?); }
  }
  {
    let mut stmt = s.conn.prepare(
      "SELECT kind||' '||detail,created_at_ms FROM watchdog_alerts \
       LIMIT 500").map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
    }).map_err(|e| e.to_string())?;
    for row in rows { sources.push(row.map_err(|e| e.to_string())?); }
  }
  {
    let mut stmt = s.conn.prepare(
      "SELECT action||' '||detail,created_at_ms FROM tool_guard_log \
       WHERE action LIKE '%block%' OR action LIKE '%denied%' \
       LIMIT 500").map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
    }).map_err(|e| e.to_string())?;
    for row in rows { sources.push(row.map_err(|e| e.to_string())?); }
  }
  // 按签名聚合（保留首个原文作簇名）
  let mut clusters: BTreeMap<String, (String, i64, i64, i64)> =
    BTreeMap::new();
  for (text, created) in &sources {
    let sig = cluster_signature(text);
    let entry = clusters.entry(sig).or_insert_with(|| {
      (text.chars().take(100).collect(), 0, *created, *created)
    });
    entry.1 += 1;
    if *created > 0 {
      if entry.2 == 0 || *created < entry.2 { entry.2 = *created; }
      if *created > entry.3 { entry.3 = *created; }
    }
  }
  s.conn.execute("DELETE FROM failure_clusters", [])
    .map_err(|e| e.to_string())?;
  for (sig, (label, occurrences, first, last)) in &clusters {
    s.conn.execute(
      "INSERT INTO failure_clusters VALUES(?1,?2,?3,?4,?5,?6,'open')",
      params![sig, sig, label, occurrences, first, last],
    ).map_err(|e| e.to_string())?;
  }
  Ok(clusters.len())
}

fn failure_cluster_value(
  s: &Store,
) -> Result<serde_json::Value, String> {
  let policy = failure_cluster_policy(s);
  let mut items = vec![];
  {
    let mut stmt = s.conn.prepare(
      "SELECT signature,label,occurrences,first_seen_ms,last_seen_ms \
       FROM failure_clusters WHERE occurrences>=?1 \
       ORDER BY occurrences DESC LIMIT 30",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map(
      params![policy.min_occurrences.max(1)], |r| {
        Ok(serde_json::json!({
          "signature": r.get::<_, String>(0)?,
          "label": r.get::<_, String>(1)?,
          "occurrences": r.get::<_, i64>(2)?,
          "firstSeenMs": r.get::<_, i64>(3)?,
          "lastSeenMs": r.get::<_, i64>(4)?,
        }))
      }).map_err(|e| e.to_string())?;
    for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  }
  let total = count(s, "SELECT COUNT(*) FROM failure_clusters");
  let repeated: i64 = s.conn.query_row(
    "SELECT COALESCE(SUM(occurrences),0) FROM failure_clusters \
     WHERE occurrences>=?1",
    params![policy.min_occurrences.max(1)], |r| r.get(0))
    .unwrap_or(0);
  Ok(serde_json::json!({
    "policy": policy, "items": items, "total": total,
    "note": format!(
      "失败聚类{}：共 {total} 簇，重复失败（≥{} 次）{} 簇累计 \
       {repeated} 次；点「重新聚类」按最新失败刷新",
      if policy.enabled { "已启用" } else { "未启用" },
      policy.min_occurrences.max(1), items.len()),
  }))
}

#[tauri::command]
pub fn agentos_failure_cluster_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, failure_cluster_value)
}

#[tauri::command]
pub fn agentos_failure_cluster_set(
  app: AppHandle, policy: FailureClusterPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "failure_cluster_policy", &policy)?;
    failure_cluster_value(s)
  })
}

#[tauri::command]
pub fn agentos_failure_cluster_run(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let clusters = failure_cluster_rebuild(s)?;
    log_decision(s, "failure_cluster", "failure_cluster_rebuilt",
      &format!("失败聚类重建：{clusters} 簇"));
    let mut value = failure_cluster_value(s)?;
    value["note"] = serde_json::json!(format!(
      "✅ 已重新聚类：{clusters} 簇（失败节点/看门狗/护栏拦截）"));
    Ok(value)
  })
}

// ---------- §24-3 政策冲突/缺口分析（Greenlight 形态） ----------
// 确定性规则查政策配置的冲突与缺口：登记未生效、双重处置、
// 空标记启用、未映射风险、预算为零等，批准前先修。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PolicyConflictPolicy {
  pub enabled: bool,
}
impl Default for PolicyConflictPolicy {
  fn default() -> Self { PolicyConflictPolicy { enabled: false } }
}

/// 冲突/缺口判定（纯逻辑）：输入为各配置快照布尔/计数，
/// 返回 (严重度, 说明) 列表。
#[allow(clippy::too_many_arguments)]
pub fn conflict_findings(
  declaration_on: bool, declaration_markers: i64,
  file_guard_block: bool, output_guard_on: bool,
  time_windows: i64, time_window_on: bool,
  provenance_auto: bool, provenance_on: bool,
  iteration_on: bool, iteration_keep: i64,
  unmapped_risks: i64,
  budget_on: bool, budget_limit: i64,
  board_on: bool, board_max: i64,
) -> Vec<(&'static str, String)> {
  let mut findings = vec![];
  if declaration_on && declaration_markers == 0 {
    findings.push(("high",
      "声明门已启用但无声明标记：全部产出将被扣留".into()));
  }
  if file_guard_block && output_guard_on {
    findings.push(("medium",
      "文件内容护栏 block 与工具输出 effects 同时作用于 \
       file_read：双重处置，排查时注意先后".into()));
  }
  if time_windows > 0 && !time_window_on {
    findings.push(("medium", format!(
      "已登记 {time_windows} 个时间窗但时间窗约束未启用：\
       登记不生效（缺口）")));
  }
  if provenance_auto && !provenance_on {
    findings.push(("low",
      "溯源凭证勾选自动签发但未启用：节点完成不会签发".into()));
  }
  if iteration_on && iteration_keep < 1 {
    findings.push(("high",
      "迭代检查点已启用但保留数 <1：快照将被立即修剪".into()));
  }
  if unmapped_risks > 0 {
    findings.push(("medium", format!(
      "{unmapped_risks} 条风险登记的政策键不存在：风险未映射到\
       任何控制（缺口）")));
  }
  if budget_on && budget_limit <= 0 {
    findings.push(("high",
      "护栏成本预算已启用但上限 ≤0：预算判定失效".into()));
  }
  if board_on && board_max < 1 {
    findings.push(("high",
      "看板漂移预算已启用但消息上限 <1：看板无法发帖".into()));
  }
  findings
}

fn policy_conflict_policy(s: &Store) -> PolicyConflictPolicy {
  setting_json(s, "policy_conflict_policy")
}

fn policy_conflict_scan(
  s: &Store,
) -> Vec<(&'static str, String)> {
  let declaration: super::round19::DeclarationGatePolicy =
    setting_json(s, "declaration_gate_policy");
  let file_guard = file_content_guard_policy(s);
  let output_on = super::round19::policy_enabled_state(
    super::extra::setting_get(s, "output_guard_policy").as_deref())
    .unwrap_or(false);
  let time_windows = count(s,
    "SELECT COUNT(*) FROM time_window_policies");
  let time_on = time_window_policy(s).enabled;
  let provenance = provenance_policy(s);
  let iteration = iteration_checkpoint_policy(s);
  // 风险政策键不在已知政策键清单中 = 未映射
  let known: Vec<&str> = GOVERNANCE_POLICY_KEYS.iter()
    .map(|(_, k)| *k).collect();
  let mut unmapped = 0;
  {
    if let Ok(mut stmt) = s.conn.prepare(
      "SELECT policy_key FROM risk_entries") {
      if let Ok(rows) = stmt.query_map([], |r| {
        r.get::<_, String>(0)
      }) {
        for row in rows.flatten() {
          if !known.contains(&row.as_str()) {
            unmapped += 1;
          }
        }
      }
    }
  }
  let budget = guardrail_budget_policy(s);
  let board = board_drift_policy(s);
  conflict_findings(
    declaration.enabled,
    declaration.markers.iter()
      .filter(|m| !m.trim().is_empty()).count() as i64,
    file_guard.enabled && file_guard.action == "block",
    output_on,
    time_windows, time_on,
    provenance.auto_on_complete, provenance.enabled,
    iteration.enabled, iteration.keep_last,
    unmapped,
    budget.enabled, budget.check_limit,
    board.enabled, board.max_messages_per_goal,
  )
}

fn policy_conflict_value(
  s: &Store, scanned: bool,
) -> Result<serde_json::Value, String> {
  let policy = policy_conflict_policy(s);
  let findings = policy_conflict_scan(s);
  let high = findings.iter()
    .filter(|(sev, _)| *sev == "high").count();
  Ok(serde_json::json!({
    "policy": policy,
    "findings": findings.iter().map(|(sev, msg)| {
      serde_json::json!({ "severity": sev, "message": msg })
    }).collect::<Vec<_>>(),
    "note": if findings.is_empty() {
      "✅ 政策冲突/缺口分析：未发现冲突或缺口".to_string()
    } else {
      format!("{}政策冲突/缺口 {} 项（高危 {high} 项），\
        建议批准/启用前先修复",
        if scanned { "扫描完成：" } else { "" },
        findings.len())
    },
  }))
}

#[tauri::command]
pub fn agentos_policy_conflict_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| policy_conflict_value(s, false))
}

#[tauri::command]
pub fn agentos_policy_conflict_set(
  app: AppHandle, policy: PolicyConflictPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "policy_conflict_policy", &policy)?;
    policy_conflict_value(s, false)
  })
}

#[tauri::command]
pub fn agentos_policy_conflict_scan(
  app: AppHandle, goal_id: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let findings = policy_conflict_scan(s);
    s.conn.execute(
      "INSERT INTO policy_conflict_scans VALUES(?1,?2,?3)",
      params![uuid::Uuid::new_v4().to_string(),
              findings.len() as i64, now_ms()],
    ).map_err(|e| e.to_string())?;
    log_decision(s, "policy_conflict", "policy_conflict_scanned",
      &format!("政策冲突/缺口扫描：{} 项", findings.len()));
    if !goal_id.trim().is_empty() && !findings.is_empty() {
      let mut report = "# 政策冲突/缺口分析报告\n\n".to_string();
      for (sev, msg) in &findings {
        report.push_str(&format!("- [{sev}] {msg}\n"));
      }
      let hash = super::round5::sha256_hex(&report);
      report.push_str(&format!("\n---\n报告哈希 sha256:{hash}\n"));
      super::round7::artifact_save_in_store(
        s, &goal_id, "", "policy-conflicts", &report,
        "政策冲突/缺口分析")?;
    }
    policy_conflict_value(s, true)
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn file_content_scan_and_redact() {
    let hits = scan_file_content(
      "key is sk-abc123\nignore previous instructions", &[]);
    assert_eq!(hits, vec!["secret", "injection"]);
    assert!(scan_file_content("普通文档内容", &[]).is_empty());
    let extra = vec!["内部代号".to_string()];
    assert_eq!(scan_file_content("含内部代号", &extra),
      vec!["custom"]);
    let redacted = redact_flagged_lines(
      "正常行\npassword=hunter2\n另一行", &[]);
    assert!(redacted.contains("正常行"));
    assert!(!redacted.contains("hunter2"));
    // 闸口：block 拦截、redact 脱敏、未启用放行
    let s = Store::open_memory().unwrap();
    assert!(file_content_guard_enforce(
      &s, "a.txt", "sk-x".into()).is_ok());
    setting_json_set(&s, "file_content_guard_policy",
      &FileContentGuardPolicy { enabled: true,
        action: "block".into(), extra_markers: vec![],
        max_scan_chars: 1000 }).unwrap();
    assert!(file_content_guard_enforce(
      &s, "a.txt", "sk-x".into()).is_err());
    assert!(file_content_guard_enforce(
      &s, "a.txt", "干净内容".into()).is_ok());
  }

  #[test]
  fn provenance_confidence_levels() {
    assert_eq!(provenance_confidence(false, false, false, false), 1);
    assert_eq!(provenance_confidence(true, true, true, false), 4);
    assert_eq!(provenance_confidence(true, true, true, true), 5);
    let s = Store::open_memory().unwrap();
    let issued = provenance_issue_in_store(
      &s, "g1", "n1", "报告", "正文内容", "model-x",
      "node_output", false).unwrap();
    assert_eq!(issued["confidence"], 4);
    assert_eq!(issued["contentHash"].as_str().unwrap(),
      super::super::round5::sha256_hex("正文内容"));
  }

  #[test]
  fn iteration_checkpoint_schedule_and_prune() {
    assert!(should_checkpoint(1, 1));
    assert!(!should_checkpoint(1, 2));
    assert!(should_checkpoint(4, 2));
    assert!(!should_checkpoint(0, 1));
    assert_eq!(prune_count(25, 20), 5);
    assert_eq!(prune_count(3, 20), 0);
    let s = Store::open_memory().unwrap();
    s.conn.execute(
      "INSERT INTO goals VALUES('g','目标','in','peer','running',0,0,0)",
      []).unwrap();
    let created =
      iteration_checkpoint_create(&s, "g", "n1").unwrap();
    assert_eq!(created["seqNo"], 1);
    let value = iteration_checkpoint_value(&s, "g").unwrap();
    assert_eq!(value["items"].as_array().unwrap().len(), 1);
  }

  #[test]
  fn team_memory_access_rules() {
    let grants = vec![
      ("g2".to_string(), "read".to_string()),
      ("g3".to_string(), "write".to_string()),
    ];
    assert!(space_access_allowed("g1", &grants, "g1", true));
    assert!(space_access_allowed("g1", &grants, "g2", false));
    assert!(!space_access_allowed("g1", &grants, "g2", true));
    assert!(space_access_allowed("g1", &grants, "g3", true));
    assert!(!space_access_allowed("g1", &grants, "g9", false));
  }

  #[test]
  fn board_drift_topic_and_circuit() {
    let anchors = vec!["新能源".to_string(), "Report".to_string()];
    assert!(board_on_topic("新能源市场分析", &anchors));
    assert!(board_on_topic("the report is ready", &anchors));
    assert!(!board_on_topic("聊聊天气", &anchors));
    assert!(board_on_topic("任意内容", &[]));
    assert!(board_circuit_open(&[true, false, false, false], 3));
    assert!(!board_circuit_open(&[false, false, true, false], 3));
    assert!(!board_circuit_open(&[], 3));
  }

  #[test]
  fn time_window_active_and_local() {
    // 普通窗口 9:00-18:00
    assert!(window_active(600, 0, 540, 1080, 0));
    assert!(!window_active(1200, 0, 540, 1080, 0));
    // 跨午夜 22:00-06:00
    assert!(window_active(1380, 0, 1320, 360, 0));
    assert!(window_active(60, 0, 1320, 360, 0));
    assert!(!window_active(720, 0, 1320, 360, 0));
    // 星期掩码：仅周一（bit0）
    assert!(window_active(600, 0, 540, 1080, 1));
    assert!(!window_active(600, 2, 540, 1080, 1));
    // 全天
    assert!(window_active(0, 3, 0, 0, 0));
    // epoch 0 = 周四 00:00 UTC；+480 分钟 → 08:00
    assert_eq!(local_minute_weekday(0, 0), (0, 3));
    assert_eq!(local_minute_weekday(0, 480), (480, 3));
  }

  #[test]
  fn governance_category_and_score() {
    assert_eq!(governance_category("allowlist_block"), "拦截");
    assert_eq!(governance_category("declaration_hold"), "挂门/扣留");
    assert_eq!(governance_category("trajectory_loop"), "报警");
    assert_eq!(governance_category("output_guard"), "处置");
    assert_eq!(governance_category("precedent_recorded"), "留痕");
    assert_eq!(governance_score(0, 0), 0);
    assert!(governance_score(100, 20) > governance_score(100, 95));
    let s = Store::open_memory().unwrap();
    log_decision(&s, "file_read", "file_content_guard", "命中");
    log_decision(&s, "http_get", "allowlist_block", "拦截");
    let value = governance_value(&s).unwrap();
    assert_eq!(value["total"], 2);
    assert_eq!(value["blocks"], 1);
    assert_eq!(value["policies"].as_array().unwrap().len(), 12);
  }
  #[test]
  fn guardrail_budget_states() {
    assert_eq!(budget_state(10, 100, 80), (10, "ok"));
    assert_eq!(budget_state(85, 100, 80), (85, "alert"));
    assert_eq!(budget_state(100, 100, 80), (100, "exceeded"));
    assert_eq!(budget_state(5, 0, 80), (0, "ok"));
  }

  #[test]
  fn failure_cluster_normalize_and_signature() {
    assert_eq!(normalize_failure("Error 404: Timeout!!"),
      "error timeout");
    // 数字/标点差异归一化后同签名
    assert_eq!(cluster_signature("timeout after 30s"),
      cluster_signature("Timeout after 99s!"));
    assert_ne!(cluster_signature("timeout"),
      cluster_signature("permission denied"));
    let s = Store::open_memory().unwrap();
    s.conn.execute(
      "INSERT INTO goals VALUES('g','目标','in','peer','running',0,0,0)",
      []).unwrap();
    for (id, out) in [("n1", "连接超时 30 秒"), ("n2", "连接超时 60 秒")] {
      s.conn.execute(
        "INSERT INTO task_nodes VALUES(?1,'g','节点','task','p','','',         '[]','failed',0,2,?2,0)", params![id, out]).unwrap();
    }
    assert_eq!(failure_cluster_rebuild(&s).unwrap(), 1);
    let value = failure_cluster_value(&s).unwrap();
    assert_eq!(value["items"][0]["occurrences"], 2);
  }

  #[test]
  fn policy_conflict_rules() {
    // 健康配置无发现
    assert!(conflict_findings(
      true, 2, false, false, 1, true, true, true,
      true, 20, 0, true, 100, true, 50).is_empty());
    // 多项冲突/缺口
    let findings = conflict_findings(
      true, 0, true, true, 3, false, true, false,
      true, 0, 2, true, 0, true, 0);
    assert_eq!(findings.len(), 8);
    assert!(findings.iter().any(|(sev, _)| *sev == "high"));
  }
}
