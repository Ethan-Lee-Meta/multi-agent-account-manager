//! 第二十八轮（2026-12-24，§31 候选 1-3 三项）：无主/
//! 闲置 agent 行动中心、动态风险分级、轨迹结局标签评估。
//! 只借功能形态（闲置/无主集中处置、实时风险等级、整轨迹
//! 结局标注），不复制外部代码；新命令同步 lib.rs/
//! build.rs/capabilities 三处。登记/扫描台账。
use super::round27::EnabledPolicy;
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

// ---------- §31-1 无主/闲置 agent 行动中心 ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ActionCenterPolicy {
  pub enabled: bool,
  pub idle_days: i64,
}
impl Default for ActionCenterPolicy {
  fn default() -> Self {
    ActionCenterPolicy { enabled: false, idle_days: 30 }
  }
}

/// 处置分类（纯逻辑）：ownerless / idle / active。
pub fn agent_attention(
  owner: &str, last_active_ms: i64, now: i64, idle_days: i64,
) -> &'static str {
  if owner.trim().is_empty() { return "ownerless"; }
  let idle_ms = idle_days.max(1) * 86_400_000;
  if last_active_ms <= 0 || now - last_active_ms > idle_ms {
    "idle"
  } else {
    "active"
  }
}

fn action_center_policy(s: &Store) -> ActionCenterPolicy {
  setting_json(s, "agent_action_center_policy")
}

fn action_center_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy = action_center_policy(s);
  let now = now_ms();
  let mut items = vec![];
  let (mut ownerless, mut idle) = (0, 0);
  let mut stmt = s.conn.prepare(
    "SELECT name,owner,last_active_ms FROM agent_registry_entries \
     ORDER BY updated_at_ms DESC LIMIT 60",
  ).map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| {
    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?,
        r.get::<_, i64>(2)?))
  }).map_err(|e| e.to_string())?;
  for row in rows {
    let (name, owner, last_active) = row.map_err(|e| e.to_string())?;
    let attention =
      agent_attention(&owner, last_active, now, policy.idle_days);
    match attention {
      "ownerless" => ownerless += 1,
      "idle" => idle += 1,
      _ => {}
    }
    items.push(serde_json::json!({
      "name": name, "owner": owner,
      "lastActiveMs": last_active, "attention": attention,
    }));
  }
  Ok(serde_json::json!({
    "policy": policy, "items": items,
    "ownerless": ownerless, "idle": idle, "last": last,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "行动中心已启用：{} 个 agent 登记，无主 {}、闲置（>{}天）{}，待处置",
        items.len(), ownerless, policy.idle_days, idle),
      None => "无主/闲置 agent 行动中心未启用".to_string(),
    },
  }))
}

fn action_center_manage(
  s: &Store, action: &str, name: &str, owner: &str,
  last_active_days_ago: i64,
) -> Result<serde_json::Value, String> {
  match action {
    "register" => {
      if name.trim().is_empty() {
        return Err("agent 名不能为空".into());
      }
      let last_active = if last_active_days_ago < 0 {
        0
      } else {
        now_ms() - last_active_days_ago * 86_400_000
      };
      s.conn.execute(
        "INSERT INTO agent_registry_entries VALUES(?1,?2,?3,?4) \
         ON CONFLICT(name) DO UPDATE SET owner=?2, \
         last_active_ms=?3, updated_at_ms=?4",
        params![name, owner, last_active, now_ms()],
      ).map_err(|e| e.to_string())?;
      let policy = action_center_policy(s);
      let attention = agent_attention(
        owner, last_active, now_ms(), policy.idle_days);
      log_decision(s, "agent_action_center", attention,
        &format!("agent {name} 属主 {owner} 分类 {attention}"));
      Ok(serde_json::json!({
        "attention": attention,
        "note": format!("已登记 agent {name}（属主 {}），处置分类 {}",
          if owner.is_empty() { "无" } else { owner }, attention),
      }))
    }
    "touch" => {
      let n = s.conn.execute(
        "UPDATE agent_registry_entries SET last_active_ms=?1, \
         updated_at_ms=?1 WHERE name=?2",
        params![now_ms(), name],
      ).map_err(|e| e.to_string())?;
      if n == 0 { return Err(format!("agent {name} 未登记")); }
      Ok(serde_json::json!({ "note": format!(
        "agent {name} 已标记活跃") }))
    }
    "scan" => {
      let v = action_center_value(s, None)?;
      Ok(serde_json::json!({
        "ownerless": v["ownerless"], "idle": v["idle"],
        "note": format!("行动中心扫描：无主 {} 个、闲置 {} 个，建议指派属主或下线",
          v["ownerless"], v["idle"]),
      }))
    }
    _ => Err("action 须为 register/touch/scan".into()),
  }
}

#[tauri::command]
pub fn agentos_agent_action_center_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| action_center_value(s, None))
}

#[tauri::command]
pub fn agentos_agent_action_center_set(
  app: AppHandle, policy: ActionCenterPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "agent_action_center_policy", &policy)?;
    action_center_value(s, None)
  })
}

#[tauri::command]
pub fn agentos_agent_action_center_manage(
  app: AppHandle, action: String, name: String, owner: String,
  last_active_days_ago: i64,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = action_center_manage(
      s, &action, &name, &owner, last_active_days_ago)?;
    action_center_value(s, Some(last))
  })
}

// ---------- §31-2 动态风险分级 ----------
// 按失败/拒绝/异常因子计分映射实时风险等级，口径统一可共享。

/// 风险计分与分级（纯逻辑）：返回 (score, level)。
pub fn risk_level(
  failures: i64, denials: i64, anomalies: i64, ownerless: bool,
) -> (i64, &'static str) {
  let score = failures.max(0) * 5 + denials.max(0) * 10
    + anomalies.max(0) * 15 + if ownerless { 20 } else { 0 };
  let level = if score >= 80 {
    "critical"
  } else if score >= 50 {
    "high"
  } else if score >= 20 {
    "medium"
  } else {
    "low"
  };
  (score, level)
}

fn risk_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy: EnabledPolicy = setting_json(s, "dynamic_risk_policy");
  let mut items = vec![];
  let mut stmt = s.conn.prepare(
    "SELECT agent,failures,denials,anomalies,ownerless,score,level \
     FROM agent_risk_levels ORDER BY score DESC LIMIT 40",
  ).map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| {
    Ok(serde_json::json!({
      "agent": r.get::<_, String>(0)?,
      "failures": r.get::<_, i64>(1)?,
      "denials": r.get::<_, i64>(2)?,
      "anomalies": r.get::<_, i64>(3)?,
      "ownerless": r.get::<_, i64>(4)? != 0,
      "score": r.get::<_, i64>(5)?,
      "level": r.get::<_, String>(6)?,
    }))
  }).map_err(|e| e.to_string())?;
  for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  let high = items.iter()
    .filter(|i| i["level"] == "high" || i["level"] == "critical")
    .count();
  Ok(serde_json::json!({
    "policy": policy, "items": items, "highRisk": high,
    "last": last,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "动态风险分级已启用：{} 个 agent 评级，高/危 {} 个",
        items.len(), high),
      None => "动态风险分级未启用".to_string(),
    },
  }))
}

fn risk_manage(
  s: &Store, action: &str, agent: &str, failures: i64,
  denials: i64, anomalies: i64, ownerless: bool,
) -> Result<serde_json::Value, String> {
  match action {
    "assess" => {
      if agent.trim().is_empty() {
        return Err("agent 名不能为空".into());
      }
      let (score, level) =
        risk_level(failures, denials, anomalies, ownerless);
      s.conn.execute(
        "INSERT INTO agent_risk_levels VALUES(?1,?2,?3,?4,?5,?6,?7,?8) \
         ON CONFLICT(agent) DO UPDATE SET failures=?2, denials=?3, \
         anomalies=?4, ownerless=?5, score=?6, level=?7, \
         updated_at_ms=?8",
        params![agent, failures, denials, anomalies,
                ownerless as i64, score, level, now_ms()],
      ).map_err(|e| e.to_string())?;
      log_decision(s, "dynamic_risk", level,
        &format!("agent {agent} 风险分 {score} 等级 {level}"));
      Ok(serde_json::json!({
        "score": score, "level": level,
        "note": format!(
          "agent {agent} 动态风险：{score} 分，等级 {level}（失败 {failures}×5 + 拒绝 {denials}×10 + 异常 {anomalies}×15{}）",
          if ownerless { " + 无主 20" } else { "" }),
      }))
    }
    "scan" => {
      let v = risk_value(s, None)?;
      Ok(serde_json::json!({
        "highRisk": v["highRisk"],
        "note": format!("风险扫描：{} 个 agent 中高/危 {} 个，建议优先处置",
          v["items"].as_array().map(|a| a.len()).unwrap_or(0),
          v["highRisk"]),
      }))
    }
    _ => Err("action 须为 assess 或 scan".into()),
  }
}

#[tauri::command]
pub fn agentos_dynamic_risk_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| risk_value(s, None))
}

#[tauri::command]
pub fn agentos_dynamic_risk_set(
  app: AppHandle, policy: EnabledPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "dynamic_risk_policy", &policy)?;
    risk_value(s, None)
  })
}

#[tauri::command]
pub fn agentos_dynamic_risk_manage(
  app: AppHandle, action: String, agent: String,
  failures: i64, denials: i64, anomalies: i64, ownerless: bool,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = risk_manage(
      s, &action, &agent, failures, denials, anomalies, ownerless)?;
    risk_value(s, Some(last))
  })
}

// ---------- §31-4 轨迹结局标签评估 ----------
// 整轨迹结局标注 answered/escalated/refused/failed 与
// 分布统计；可按目标状态自动标注（done→answered 等）。

pub const OUTCOMES: [&str; 4] =
  ["answered", "escalated", "refused", "failed"];

pub fn normalize_outcome(raw: &str) -> &'static str {
  match raw.trim() {
    "escalated" => "escalated",
    "refused" => "refused",
    "failed" => "failed",
    _ => "answered",
  }
}

/// 目标状态→结局映射（纯逻辑）。
pub fn outcome_for_status(status: &str) -> Option<&'static str> {
  match status {
    "done" | "completed" => Some("answered"),
    "failed" | "error" => Some("failed"),
    "escalated" => Some("escalated"),
    "refused" | "rejected" => Some("refused"),
    _ => None,
  }
}

/// 结局分布与答复率（纯逻辑）：返回 (counts, answered_rate%)。
pub fn outcome_distribution(
  labels: &[String],
) -> ([i64; 4], f64) {
  let mut counts = [0i64; 4];
  for l in labels {
    let idx = OUTCOMES.iter()
      .position(|o| *o == normalize_outcome(l)).unwrap_or(0);
    counts[idx] += 1;
  }
  let total: i64 = counts.iter().sum();
  let rate = if total > 0 {
    counts[0] as f64 / total as f64 * 100.0
  } else { 0.0 };
  (counts, rate)
}

fn trace_outcome_value(
  s: &Store, last: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
  let policy: EnabledPolicy =
    setting_json(s, "trace_outcome_policy");
  let mut items = vec![];
  let mut labels = vec![];
  let mut stmt = s.conn.prepare(
    "SELECT trace_ref,outcome,score,note FROM trace_outcomes \
     ORDER BY updated_at_ms DESC LIMIT 60",
  ).map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| {
    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?,
        r.get::<_, f64>(2)?, r.get::<_, String>(3)?))
  }).map_err(|e| e.to_string())?;
  for row in rows {
    let (trace_ref, outcome, score, note) =
      row.map_err(|e| e.to_string())?;
    labels.push(outcome.clone());
    items.push(serde_json::json!({
      "traceRef": trace_ref, "outcome": outcome,
      "score": score, "note": note,
    }));
  }
  let (counts, rate) = outcome_distribution(&labels);
  Ok(serde_json::json!({
    "policy": policy, "items": items,
    "answered": counts[0], "escalated": counts[1],
    "refused": counts[2], "failed": counts[3],
    "answeredRate": rate, "last": last,
    "note": match &last {
      Some(v) => v["note"].as_str().unwrap_or("").to_string(),
      None if policy.enabled => format!(
        "轨迹结局标签已启用：{} 条标注，answered {} / escalated {} / refused {} / failed {}，答复率 {:.0}%",
        items.len(), counts[0], counts[1], counts[2], counts[3], rate),
      None => "轨迹结局标签评估未启用".to_string(),
    },
  }))
}

fn trace_outcome_manage(
  s: &Store, action: &str, trace_ref: &str, outcome: &str,
  score: f64, note: &str,
) -> Result<serde_json::Value, String> {
  match action {
    "label" => {
      if trace_ref.trim().is_empty() {
        return Err("轨迹引用不能为空".into());
      }
      let outcome = normalize_outcome(outcome);
      s.conn.execute(
        "INSERT INTO trace_outcomes VALUES(?1,?2,?3,?4,?5) \
         ON CONFLICT(trace_ref) DO UPDATE SET outcome=?2, \
         score=?3, note=?4, updated_at_ms=?5",
        params![trace_ref, outcome, score, note, now_ms()],
      ).map_err(|e| e.to_string())?;
      log_decision(s, "trace_outcome", outcome,
        &format!("轨迹 {trace_ref} 结局标注 {outcome}"));
      Ok(serde_json::json!({
        "outcome": outcome,
        "note": format!("轨迹 {trace_ref} 已标注结局 {outcome}"),
      }))
    }
    "auto_label" => {
      // 按目标终态自动标注未标注目标
      let mut stmt = s.conn.prepare(
        "SELECT id,title,status FROM goals \
         WHERE status IN ('done','completed','failed','error',\
         'escalated','refused','rejected') \
         ORDER BY created_at_ms DESC LIMIT 50",
      ).map_err(|e| e.to_string())?;
      let rows = stmt.query_map([], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?,
            r.get::<_, String>(2)?))
      }).map_err(|e| e.to_string())?;
      let mut labeled = 0;
      for row in rows {
        let (id, title, status) = row.map_err(|e| e.to_string())?;
        if let Some(outcome) = outcome_for_status(&status) {
          let n = s.conn.execute(
            "INSERT OR IGNORE INTO trace_outcomes VALUES(?1,?2,0,?3,?4)",
            params![id, outcome,
                    format!("自动标注：{title}（{status}）"), now_ms()],
          ).map_err(|e| e.to_string())?;
          labeled += n;
        }
      }
      log_decision(s, "trace_outcome", "auto_label",
        &format!("自动标注 {labeled} 条"));
      Ok(serde_json::json!({
        "labeled": labeled,
        "note": format!("按目标终态自动标注 {labeled} 条轨迹结局"),
      }))
    }
    "scan" => {
      let v = trace_outcome_value(s, None)?;
      Ok(serde_json::json!({
        "answeredRate": v["answeredRate"],
        "note": format!(
          "结局分布：answered {} / escalated {} / refused {} / failed {}，答复率 {:.0}%",
          v["answered"], v["escalated"], v["refused"], v["failed"],
          v["answeredRate"].as_f64().unwrap_or(0.0)),
      }))
    }
    _ => Err("action 须为 label/auto_label/scan".into()),
  }
}

#[tauri::command]
pub fn agentos_trace_outcome_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| trace_outcome_value(s, None))
}

#[tauri::command]
pub fn agentos_trace_outcome_set(
  app: AppHandle, policy: EnabledPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "trace_outcome_policy", &policy)?;
    trace_outcome_value(s, None)
  })
}

#[tauri::command]
pub fn agentos_trace_outcome_manage(
  app: AppHandle, action: String, trace_ref: String,
  outcome: String, score: f64, note: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = trace_outcome_manage(
      s, &action, &trace_ref, &outcome, score, &note)?;
    trace_outcome_value(s, Some(last))
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn action_center_ownerless_idle() {
    let now = 100 * 86_400_000i64;
    assert_eq!(agent_attention("", now, now, 30), "ownerless");
    assert_eq!(agent_attention("mary", now - 40 * 86_400_000, now, 30),
      "idle");
    assert_eq!(agent_attention("mary", now - 86_400_000, now, 30),
      "active");
    let s = Store::open_memory().unwrap();
    action_center_manage(&s, "register", "bot-a", "", 1).unwrap();
    action_center_manage(&s, "register", "bot-b", "mary", 60).unwrap();
    action_center_manage(&s, "register", "bot-c", "mary", 1).unwrap();
    let scan = action_center_manage(&s, "scan", "", "", 0).unwrap();
    assert_eq!(scan["ownerless"], 1);
    assert_eq!(scan["idle"], 1);
    action_center_manage(&s, "touch", "bot-b", "", 0).unwrap();
    let scan2 = action_center_manage(&s, "scan", "", "", 0).unwrap();
    assert_eq!(scan2["idle"], 0);
  }

  #[test]
  fn dynamic_risk_levels() {
    assert_eq!(risk_level(0, 0, 0, false), (0, "low"));
    assert_eq!(risk_level(2, 1, 0, false).1, "medium");
    assert_eq!(risk_level(0, 2, 2, false).1, "high");
    assert_eq!(risk_level(4, 3, 2, true).1, "critical");
    let s = Store::open_memory().unwrap();
    let r = risk_manage(&s, "assess", "bot-a", 4, 3, 2, true).unwrap();
    assert_eq!(r["level"], "critical");
    risk_manage(&s, "assess", "bot-b", 0, 0, 0, false).unwrap();
    let scan = risk_manage(&s, "scan", "", 0, 0, 0, false).unwrap();
    assert_eq!(scan["highRisk"], 1);
  }

  #[test]
  fn trace_outcome_labels() {
    assert_eq!(normalize_outcome("bogus"), "answered");
    assert_eq!(outcome_for_status("done"), Some("answered"));
    assert_eq!(outcome_for_status("running"), None);
    let labels: Vec<String> = ["answered","answered","failed","refused"]
      .iter().map(|s| s.to_string()).collect();
    let (counts, rate) = outcome_distribution(&labels);
    assert_eq!(counts, [2, 0, 1, 1]);
    assert_eq!(rate, 50.0);
    let s = Store::open_memory().unwrap();
    s.conn.execute(
      "INSERT INTO goals VALUES('g1','目标A','','peer','done',       10,1,?1)", params![now_ms()]).unwrap();
    s.conn.execute(
      "INSERT INTO goals VALUES('g2','目标B','','peer','failed',       10,1,?1)", params![now_ms()]).unwrap();
    let r = trace_outcome_manage(&s, "auto_label", "", "", 0.0, "")
      .unwrap();
    assert_eq!(r["labeled"], 2);
    trace_outcome_manage(&s, "label", "g2", "escalated", 0.5, "转人工")
      .unwrap();
    let scan = trace_outcome_manage(&s, "scan", "", "", 0.0, "")
      .unwrap();
    assert_eq!(scan["answeredRate"], 50.0);
  }
}
