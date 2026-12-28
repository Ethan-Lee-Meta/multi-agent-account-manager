//! 第十轮（2026-12-24，§13 候选 4-10 全做）：Magentic 双账本、
//! Group Chat 编排模板、Rubric 自评迭代、Spec anchor 规格锚点、
//! 决策谓词 Guardrail+置信路由、Information-flow 标签、Todo 规划
//! 清单；另把第九轮耐久审批门接上派发闸口（dispatch gate）。
//! 只借功能形态（Microsoft Agent Framework Magentic/Group Chat、
//! LangChain Rubric/TodoList、CrewAI decision predicate/confidence
//! route、长程 agent spec anchor、MAF information-flow 标签），
//! 不复制外部代码；新命令同步 lib.rs/build.rs/capabilities 三处。
use super::round5::sha256_hex;
use super::round9::{apply_pii_strategy, approval_gate_create_in_store,
  approval_gate_sweep_in_store, plan_hash, scan_pii, PII_TYPES};
#[cfg(test)]
use super::round9::approval_gate_decide_in_store;
use super::store::{now_ms, Store};
use super::with_store;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use tauri::AppHandle;

fn goal_exists(s: &Store, goal_id: &str) -> Result<(), String> {
  let n: i64 = s.conn.query_row(
    "SELECT COUNT(*) FROM goals WHERE id=?1", params![goal_id], |r| r.get(0),
  ).map_err(|e| e.to_string())?;
  if n == 0 { return Err("目标不存在（先选择目标）".into()); }
  Ok(())
}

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

// ---------- 1. Magentic 双账本（task/progress ledger） ----------
// task ledger：事实/计划/猜测（指挥官维护）；progress ledger：每轮
// 完成判定、停滞计数、下一发言者。stalls 达上限触发 replan
// （resets+1、停滞清零），resets 达上限或 rounds 达上限终止；
// plan review 人工签核走第九轮审批门（计划哈希绑定）。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct MagenticPolicy {
  pub enabled: bool,
  pub max_rounds: i64,
  pub max_stalls: i64,
  pub max_resets: i64,
}
impl Default for MagenticPolicy {
  fn default() -> Self {
    MagenticPolicy { enabled: false, max_rounds: 20, max_stalls: 3,
      max_resets: 2 }
  }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct TaskLedger {
  pub facts: String,
  pub plan: String,
  pub guesses: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProgressEntry {
  pub round: i64,
  pub speaker: String,
  pub summary: String,
  pub progress_made: bool,
  pub satisfied: bool,
  pub action: String, // continue|replan|complete|terminate
  pub created_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct MagenticState {
  pub policy: MagenticPolicy,
  pub task_ledger: TaskLedger,
  pub rounds: i64,
  pub stalls: i64,
  pub resets: i64,
  /// idle|running|needs_replan|complete|terminated
  pub status: String,
  /// draft|pending_review|approved|rejected
  pub plan_status: String,
  pub plan_gate_id: String,
  pub next_speaker: String,
  pub history: Vec<ProgressEntry>,
}

fn magentic_in_store(s: &Store, goal_id: &str) -> MagenticState {
  let mut st: MagenticState = setting_json(s, &format!("magentic:{goal_id}"));
  if st.status.is_empty() { st.status = "idle".into(); }
  if st.plan_status.is_empty() { st.plan_status = "draft".into(); }
  st
}

/// progress ledger 状态机（纯逻辑）：返回 (action, rounds, stalls,
/// resets, status)。satisfied 优先完成；无进展累计 stall，达上限
/// replan（resets 达上限则终止）；rounds 达上限终止。
pub fn magentic_step(
  policy: &MagenticPolicy, rounds: i64, stalls: i64, resets: i64,
  progress_made: bool, satisfied: bool,
) -> (String, i64, i64, i64, String) {
  let rounds = rounds + 1;
  if satisfied {
    return ("complete".into(), rounds, 0, resets, "complete".into());
  }
  let stalls = if progress_made { 0 } else { stalls + 1 };
  if stalls >= policy.max_stalls.max(1) {
    if resets >= policy.max_resets {
      return ("terminate".into(), rounds, stalls, resets,
        "terminated".into());
    }
    return ("replan".into(), rounds, 0, resets + 1,
      "needs_replan".into());
  }
  if rounds >= policy.max_rounds.max(1) {
    return ("terminate".into(), rounds, stalls, resets,
      "terminated".into());
  }
  ("continue".into(), rounds, stalls, resets, "running".into())
}

/// 派发注入文本：启用时把双账本摘要前缀注入每轮 prompt。
pub fn magentic_context(s: &Store, goal_id: &str) -> String {
  let st = magentic_in_store(s, goal_id);
  if !st.policy.enabled { return String::new(); }
  format!(
    "【Magentic 双账本】状态 {} · 第 {} 轮 · 停滞 {}/{} · replan {}/{}\n\
     事实：{}\n计划：{}\n猜测：{}\n",
    st.status, st.rounds, st.stalls, st.policy.max_stalls,
    st.resets, st.policy.max_resets,
    st.task_ledger.facts, st.task_ledger.plan, st.task_ledger.guesses)
}

#[tauri::command]
pub fn agentos_magentic_get(
  app: AppHandle, goal_id: String,
) -> Result<MagenticState, String> {
  with_store(&app, |s| Ok(magentic_in_store(s, &goal_id)))
}

#[tauri::command]
pub fn agentos_magentic_policy_set(
  app: AppHandle, goal_id: String, policy: MagenticPolicy, reset: bool,
) -> Result<MagenticState, String> {
  if !(1..=200).contains(&policy.max_rounds)
    || !(1..=20).contains(&policy.max_stalls)
    || !(0..=20).contains(&policy.max_resets) {
    return Err("上限范围：maxRounds 1-200、maxStalls 1-20、maxResets 0-20"
      .into());
  }
  with_store(&app, |s| {
    goal_exists(s, &goal_id)?;
    let mut st = magentic_in_store(s, &goal_id);
    st.policy = policy;
    if reset {
      st.rounds = 0; st.stalls = 0; st.resets = 0;
      st.status = "idle".into(); st.history.clear();
      st.next_speaker.clear();
    }
    setting_json_set(s, &format!("magentic:{goal_id}"), &st)?;
    s.append_event(&goal_id, "goal.magentic_policy", &format!(
      "enabled={} rounds<={} stalls<={} resets<={} reset={reset}",
      st.policy.enabled, st.policy.max_rounds, st.policy.max_stalls,
      st.policy.max_resets))?;
    Ok(st)
  })
}

#[tauri::command]
pub fn agentos_magentic_task_ledger_set(
  app: AppHandle, goal_id: String, ledger: TaskLedger,
) -> Result<MagenticState, String> {
  with_store(&app, |s| {
    goal_exists(s, &goal_id)?;
    let mut st = magentic_in_store(s, &goal_id);
    // 已签核计划被改动 → 回到 draft，须重新 plan review
    if st.plan_status == "approved" && ledger.plan != st.task_ledger.plan {
      st.plan_status = "draft".into();
      st.plan_gate_id.clear();
    }
    st.task_ledger = ledger;
    setting_json_set(s, &format!("magentic:{goal_id}"), &st)?;
    s.append_event(&goal_id, "goal.magentic_ledger",
      "task ledger 已更新（事实/计划/猜测）")?;
    Ok(st)
  })
}

/// 记录一轮 progress：完成判定 + 停滞检测，replan/终止自动判定。
#[tauri::command]
pub fn agentos_magentic_record(
  app: AppHandle, goal_id: String, speaker: String, summary: String,
  progress_made: bool, satisfied: bool, next_speaker: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    goal_exists(s, &goal_id)?;
    let mut st = magentic_in_store(s, &goal_id);
    if matches!(st.status.as_str(), "complete" | "terminated") {
      return Err(format!(
        "Magentic 已终态（{}），先在策略里重置计数再继续", st.status));
    }
    let (action, rounds, stalls, resets, status) = magentic_step(
      &st.policy, st.rounds, st.stalls, st.resets,
      progress_made, satisfied);
    st.rounds = rounds; st.stalls = stalls; st.resets = resets;
    st.status = status;
    st.next_speaker = next_speaker;
    st.history.push(ProgressEntry {
      round: rounds, speaker: speaker.clone(), summary,
      progress_made, satisfied, action: action.clone(),
      created_at_ms: now_ms(),
    });
    if st.history.len() > 100 {
      st.history.drain(..st.history.len() - 100);
    }
    setting_json_set(s, &format!("magentic:{goal_id}"), &st)?;
    s.append_event(&goal_id, "goal.magentic_progress", &format!(
      "第 {rounds} 轮 {speaker} progress={progress_made} \
       satisfied={satisfied} → {action}（stall {stalls} reset {resets}）"))?;
    Ok(serde_json::json!({
      "action": action, "state": st,
      "note": match action.as_str() {
        "replan" => "停滞达上限：指挥官须修订 task ledger 计划后继续",
        "terminate" => "已达上限终止（stalls/resets 或 rounds）",
        "complete" => "progress ledger 判定任务完成",
        _ => "继续下一轮",
      },
    }))
  })
}

/// plan review 人工签核：submit 创建审批门（绑定计划哈希）；
/// approve 须审批门已批准；reject 回到 needs_replan。
#[tauri::command]
pub fn agentos_magentic_plan_review(
  app: AppHandle, goal_id: String, action: String,
) -> Result<MagenticState, String> {
  with_store(&app, |s| {
    goal_exists(s, &goal_id)?;
    let mut st = magentic_in_store(s, &goal_id);
    match action.as_str() {
      "submit" => {
        if st.task_ledger.plan.trim().is_empty() {
          return Err("task ledger 计划为空，先填计划再送签核".into());
        }
        let gate = approval_gate_create_in_store(
          s, &goal_id, "Magentic 计划签核", &st.task_ledger.plan,
          1440, "", now_ms())?;
        st.plan_gate_id = gate.id;
        st.plan_status = "pending_review".into();
      }
      "approve" => {
        if st.plan_status != "pending_review" || st.plan_gate_id.is_empty() {
          return Err("无待签核计划（先 submit 送签核）".into());
        }
        let _ = approval_gate_sweep_in_store(s, now_ms());
        let (status, hash): (String, String) = s.conn.query_row(
          "SELECT status,plan_hash FROM approval_gates WHERE id=?1",
          params![st.plan_gate_id], |r| Ok((r.get(0)?, r.get(1)?)))
          .map_err(|_| "签核审批门不存在".to_string())?;
        if status != "approved" {
          return Err(format!(
            "审批门尚未批准（当前 {status}），先在耐久审批门卡片批准"));
        }
        if hash != plan_hash(&st.task_ledger.plan) {
          st.plan_status = "draft".into();
          st.plan_gate_id.clear();
          setting_json_set(s, &format!("magentic:{goal_id}"), &st)?;
          return Err("计划已变更，旧签核失效，请重新 submit".into());
        }
        st.plan_status = "approved".into();
        if st.status == "needs_replan" { st.status = "running".into(); }
      }
      "reject" => {
        st.plan_status = "rejected".into();
        st.status = "needs_replan".into();
        st.plan_gate_id.clear();
      }
      other => return Err(format!(
        "action 只能是 submit/approve/reject，收到 {other}")),
    }
    setting_json_set(s, &format!("magentic:{goal_id}"), &st)?;
    s.append_event(&goal_id, "goal.magentic_plan_review", &format!(
      "{action} → planStatus={}", st.plan_status))?;
    Ok(st)
  })
}

// ---------- 2. Group Chat 编排模板 ----------
// 模板 groupchat（mod.rs builtin_templates）：主持人开场→成员轮流
// 发言→主持人汇总，链式依赖使共享会话历史经上游产出注入；
// orchestrator/轮询/@提及选发言者，max_rounds 硬上限。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GroupChatPolicy {
  pub enabled: bool,
  /// round_robin|orchestrator|mention
  pub mode: String,
  pub max_rounds: i64,
  /// 成员，格式「名称」或「名称:专长关键词1,关键词2」
  pub members: Vec<String>,
  pub termination_keyword: String,
}
impl Default for GroupChatPolicy {
  fn default() -> Self {
    GroupChatPolicy { enabled: false, mode: "round_robin".into(),
      max_rounds: 12, members: vec![], termination_keyword: "【讨论结束】".into() }
  }
}

fn groupchat_in_store(s: &Store, goal_id: &str) -> GroupChatPolicy {
  setting_json(s, &format!("groupchat:{goal_id}"))
}

fn member_name(member: &str) -> &str {
  member.split([':', '：']).next().unwrap_or(member).trim()
}

/// 选下一发言者（纯逻辑）：返回 (action speak|terminate, speaker, reason)。
pub fn pick_next_speaker(
  policy: &GroupChatPolicy, last_speaker: &str, last_text: &str, round: i64,
) -> (String, String, String) {
  if round >= policy.max_rounds.max(1) {
    return ("terminate".into(), String::new(),
      format!("已达 max_rounds 硬上限 {}", policy.max_rounds));
  }
  if !policy.termination_keyword.trim().is_empty()
    && last_text.contains(policy.termination_keyword.trim()) {
    return ("terminate".into(), String::new(),
      "命中终止关键词".into());
  }
  let names: Vec<&str> = policy.members.iter()
    .map(|m| member_name(m)).filter(|n| !n.is_empty()).collect();
  if names.is_empty() {
    return ("terminate".into(), String::new(), "未配置成员".into());
  }
  let round_robin = |names: &[&str]| -> String {
    match names.iter().position(|n| *n == last_speaker) {
      Some(i) => names[(i + 1) % names.len()].to_string(),
      None => names[0].to_string(),
    }
  };
  match policy.mode.as_str() {
    "mention" => {
      for name in &names {
        if last_text.contains(&format!("@{name}")) {
          return ("speak".into(), name.to_string(),
            format!("@提及 {name}"));
        }
      }
      ("speak".into(), round_robin(&names), "无提及，轮询兜底".into())
    }
    "orchestrator" => {
      // 按成员专长关键词与上一条发言的匹配度选（排除刚发言者）
      let mut best: Option<(&str, i64)> = None;
      for member in &policy.members {
        let name = member_name(member);
        if name.is_empty() || name == last_speaker { continue; }
        let keywords = member.split([':', '：']).nth(1).unwrap_or("");
        let score = keywords.split([',', '，', '/', '、'])
          .map(|k| k.trim()).filter(|k| k.chars().count() >= 2)
          .filter(|k| last_text.contains(k)).count() as i64;
        if score > 0 && best.map(|(_, b)| score > b).unwrap_or(true) {
          best = Some((name, score));
        }
      }
      match best {
        Some((name, score)) => ("speak".into(), name.to_string(),
          format!("orchestrator 按专长匹配选 {name}（命中 {score} 个关键词）")),
        None => ("speak".into(), round_robin(&names),
          "orchestrator 无专长命中，轮询兜底".into()),
      }
    }
    _ => ("speak".into(), round_robin(&names), "轮询下一位".into()),
  }
}

#[tauri::command]
pub fn agentos_groupchat_policy_get(
  app: AppHandle, goal_id: String,
) -> Result<GroupChatPolicy, String> {
  with_store(&app, |s| Ok(groupchat_in_store(s, &goal_id)))
}

#[tauri::command]
pub fn agentos_groupchat_policy_set(
  app: AppHandle, goal_id: String, policy: GroupChatPolicy,
) -> Result<GroupChatPolicy, String> {
  if !matches!(policy.mode.as_str(),
    "round_robin" | "orchestrator" | "mention") {
    return Err(format!(
      "mode 只能是 round_robin/orchestrator/mention，收到 {}", policy.mode));
  }
  if !(1..=100).contains(&policy.max_rounds) {
    return Err("maxRounds 需在 1-100 之间".into());
  }
  if policy.enabled && policy.members.iter()
    .filter(|m| !member_name(m).is_empty()).count() < 2 {
    return Err("Group Chat 至少需要 2 名成员".into());
  }
  with_store(&app, |s| {
    goal_exists(s, &goal_id)?;
    setting_json_set(s, &format!("groupchat:{goal_id}"), &policy)?;
    s.append_event(&goal_id, "goal.groupchat_policy", &format!(
      "enabled={} mode={} maxRounds={} members={}",
      policy.enabled, policy.mode, policy.max_rounds,
      policy.members.len()))?;
    Ok(policy)
  })
}

#[tauri::command]
pub fn agentos_groupchat_next_speaker(
  app: AppHandle, goal_id: String, last_speaker: String,
  last_text: String, round: i64,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let policy = groupchat_in_store(s, &goal_id);
    let (action, speaker, reason) =
      pick_next_speaker(&policy, &last_speaker, &last_text, round);
    Ok(serde_json::json!({
      "action": action, "speaker": speaker, "reason": reason,
      "round": round, "maxRounds": policy.max_rounds,
    }))
  })
}

/// 共享会话历史：目标已完成节点按创建序拼成 transcript。
#[tauri::command]
pub fn agentos_groupchat_transcript(
  app: AppHandle, goal_id: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let nodes = super::load_nodes(s, &goal_id)?;
    let policy = groupchat_in_store(s, &goal_id);
    let mut text = String::new();
    let mut rounds = 0i64;
    for n in &nodes {
      if n.status == "done" && !n.output.trim().is_empty() {
        rounds += 1;
        text.push_str(&format!("【{}】\n{}\n\n", n.title, n.output));
      }
    }
    Ok(serde_json::json!({
      "transcript": text, "roundsUsed": rounds,
      "maxRounds": policy.max_rounds,
      "exhausted": rounds >= policy.max_rounds.max(1),
    }))
  })
}

// ---------- 3. Rubric 自评迭代 ----------
// 评分量规（维度+权重+及格线）：确定性评分（关键词覆盖+长度），
// 文本含 {"scores":{"维度":分}} 时采用账号自评分；未达标带反馈
// 自动返工（节点回 pending、反馈追加进 prompt），上限轮次熔断。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RubricDimension {
  pub name: String,
  pub weight: f64,
  pub keywords: Vec<String>,
  pub min_len: i64,
}
impl Default for RubricDimension {
  fn default() -> Self {
    RubricDimension { name: String::new(), weight: 1.0,
      keywords: vec![], min_len: 0 }
  }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RubricPolicy {
  pub enabled: bool,
  pub pass_line: f64,
  pub max_iterations: i64,
  pub dimensions: Vec<RubricDimension>,
}
impl Default for RubricPolicy {
  fn default() -> Self {
    RubricPolicy { enabled: false, pass_line: 70.0, max_iterations: 3,
      dimensions: vec![
        RubricDimension { name: "完整性".into(), weight: 1.0,
          keywords: vec!["结论".into(), "依据".into()], min_len: 200 },
        RubricDimension { name: "可执行性".into(), weight: 1.0,
          keywords: vec!["步骤".into(), "风险".into()], min_len: 0 },
      ] }
  }
}

fn rubric_in_store(s: &Store, goal_id: &str) -> RubricPolicy {
  setting_json(s, &format!("rubric:{goal_id}"))
}

/// 量规评分（纯逻辑）：返回 (加权总分 0-100, 每维明细, 返工反馈)。
pub fn rubric_score(
  policy: &RubricPolicy, text: &str,
) -> (f64, Vec<serde_json::Value>, String) {
  // 账号自评分优先：{"scores":{"完整性":80,...}}
  let account_scores: Option<serde_json::Map<String, serde_json::Value>> =
    text.find('{').and_then(|start| {
      let end = text.rfind('}')?;
      serde_json::from_str::<serde_json::Value>(&text[start..=end]).ok()
    }).and_then(|v| v["scores"].as_object().cloned());
  let chars = text.chars().count() as f64;
  let mut weighted = 0.0;
  let mut weight_sum = 0.0;
  let mut details = vec![];
  let mut feedback = String::new();
  for dim in &policy.dimensions {
    let weight = if dim.weight > 0.0 { dim.weight } else { 1.0 };
    let (score, missing): (f64, Vec<String>) =
      match account_scores.as_ref()
        .and_then(|m| m.get(&dim.name)).and_then(|v| v.as_f64()) {
        Some(v) => (v.clamp(0.0, 100.0), vec![]),
        None => {
          let missing: Vec<String> = dim.keywords.iter()
            .filter(|k| !text.contains(k.as_str())).cloned().collect();
          let kw_score = if dim.keywords.is_empty() { 70.0 } else {
            70.0 * (dim.keywords.len() - missing.len()) as f64
              / dim.keywords.len() as f64
          };
          let len_score = if dim.min_len > 0 {
            30.0 * (chars / dim.min_len as f64).min(1.0)
          } else { 30.0 };
          (kw_score + len_score, missing)
        }
      };
    weighted += score * weight;
    weight_sum += weight;
    if score < policy.pass_line {
      feedback.push_str(&format!("- 维度「{}」{:.0} 分（及格线 {:.0}）",
        dim.name, score, policy.pass_line));
      if !missing.is_empty() {
        feedback.push_str(&format!("：缺关键词 {}", missing.join("、")));
      }
      if dim.min_len > 0 && chars < dim.min_len as f64 {
        feedback.push_str(&format!(
          "；长度 {} 字不足 {} 字", chars as i64, dim.min_len));
      }
      feedback.push('\n');
    }
    details.push(serde_json::json!({
      "name": dim.name, "weight": weight,
      "score": (score * 10.0).round() / 10.0, "missing": missing,
    }));
  }
  let total = if weight_sum > 0.0 { weighted / weight_sum } else { 0.0 };
  ((total * 10.0).round() / 10.0, details, feedback)
}

#[tauri::command]
pub fn agentos_rubric_get(
  app: AppHandle, goal_id: String,
) -> Result<RubricPolicy, String> {
  with_store(&app, |s| Ok(rubric_in_store(s, &goal_id)))
}

#[tauri::command]
pub fn agentos_rubric_set(
  app: AppHandle, goal_id: String, policy: RubricPolicy,
) -> Result<RubricPolicy, String> {
  if !(0.0..=100.0).contains(&policy.pass_line)
    || !(1..=10).contains(&policy.max_iterations) {
    return Err("passLine 需 0-100、maxIterations 需 1-10".into());
  }
  if policy.dimensions.is_empty()
    || policy.dimensions.iter().any(|d| d.name.trim().is_empty()) {
    return Err("量规至少一个维度且名称不能为空".into());
  }
  with_store(&app, |s| {
    goal_exists(s, &goal_id)?;
    setting_json_set(s, &format!("rubric:{goal_id}"), &policy)?;
    s.append_event(&goal_id, "goal.rubric_policy", &format!(
      "enabled={} passLine={} maxIterations={} dimensions={}",
      policy.enabled, policy.pass_line, policy.max_iterations,
      policy.dimensions.len()))?;
    Ok(policy)
  })
}

/// 评分并路由：pass / rework（带反馈，节点回 pending）/
/// circuit_break（达迭代上限熔断，节点标 failed）。
#[tauri::command]
pub fn agentos_rubric_evaluate(
  app: AppHandle, goal_id: String, node_id: String, text: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    goal_exists(s, &goal_id)?;
    let policy = rubric_in_store(s, &goal_id);
    let (total, details, feedback) = rubric_score(&policy, &text);
    let prior: i64 = s.conn.query_row(
      "SELECT COUNT(*) FROM rubric_evals WHERE goal_id=?1 AND node_id=?2",
      params![goal_id, node_id], |r| r.get(0)).unwrap_or(0);
    let iteration = prior + 1;
    let action = if total >= policy.pass_line { "pass" }
      else if iteration > policy.max_iterations { "circuit_break" }
      else { "rework" };
    s.conn.execute(
      "INSERT INTO rubric_evals VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
      params![uuid::Uuid::new_v4().to_string(), goal_id, node_id,
              iteration, total, action,
              serde_json::to_string(&details).unwrap(), now_ms()],
    ).map_err(|e| e.to_string())?;
    if !node_id.is_empty() && action == "rework" {
      s.conn.execute(
        "UPDATE task_nodes SET status='pending', retries=retries+1, \
         prompt=prompt || ?1 WHERE id=?2",
        params![format!(
          "\n\n【Rubric 返工反馈 第 {iteration} 轮，总分 {total:.0}/\
           及格线 {:.0}】\n{feedback}请针对以上维度修订后重新输出完整结果。",
          policy.pass_line), node_id],
      ).map_err(|e| e.to_string())?;
    }
    if !node_id.is_empty() && action == "circuit_break" {
      s.conn.execute(
        "UPDATE task_nodes SET status='failed' WHERE id=?1",
        params![node_id]).map_err(|e| e.to_string())?;
    }
    s.append_event(&goal_id, "goal.rubric_eval", &format!(
      "第 {iteration} 轮总分 {total:.0}（及格线 {:.0}）→ {action}",
      policy.pass_line))?;
    Ok(serde_json::json!({
      "total": total, "passLine": policy.pass_line,
      "iteration": iteration, "maxIterations": policy.max_iterations,
      "action": action, "dimensions": details, "feedback": feedback,
      "enabled": policy.enabled,
    }))
  })
}

#[tauri::command]
pub fn agentos_rubric_history(
  app: AppHandle, goal_id: String,
) -> Result<Vec<serde_json::Value>, String> {
  with_store(&app, |s| {
    let mut stmt = s.conn.prepare(
      "SELECT node_id,iteration,total,action,created_at_ms \
       FROM rubric_evals WHERE goal_id=?1 ORDER BY created_at_ms DESC \
       LIMIT 50").map_err(|e| e.to_string())?;
    let rows = stmt.query_map(params![goal_id], |r| {
      Ok(serde_json::json!({
        "nodeId": r.get::<_, String>(0)?,
        "iteration": r.get::<_, i64>(1)?,
        "total": r.get::<_, f64>(2)?,
        "action": r.get::<_, String>(3)?,
        "createdAtMs": r.get::<_, i64>(4)?,
      }))
    }).map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
  })
}

// ---------- 4. Spec anchor 规格锚点 ----------
// 目标级不可变规格/约束每轮派发重注入防漂移（dispatch_plan 前缀）；
// 变更需审批门（绑定新规格哈希，批准后 apply 才生效）。

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct SpecAnchor {
  pub enabled: bool,
  pub text: String,
  pub hash: String,
  pub version: i64,
  pub require_approval: bool,
  pub pending_text: String,
  pub pending_gate_id: String,
}

fn spec_anchor_in_store(s: &Store, goal_id: &str) -> SpecAnchor {
  setting_json(s, &format!("spec_anchor:{goal_id}"))
}

/// 派发注入文本（启用且有规格时）。
pub fn spec_anchor_context(s: &Store, goal_id: &str) -> String {
  let anchor = spec_anchor_in_store(s, goal_id);
  if !anchor.enabled || anchor.text.trim().is_empty() {
    return String::new();
  }
  format!("【规格锚点 v{}（不可变约束，每轮重注入防漂移；与任务冲突时以锚点为准）】\n{}\n",
    anchor.version, anchor.text)
}

#[tauri::command]
pub fn agentos_spec_anchor_get(
  app: AppHandle, goal_id: String,
) -> Result<SpecAnchor, String> {
  with_store(&app, |s| Ok(spec_anchor_in_store(s, &goal_id)))
}

#[tauri::command]
pub fn agentos_spec_anchor_set(
  app: AppHandle, goal_id: String, text: String, enabled: bool,
  require_approval: bool,
) -> Result<SpecAnchor, String> {
  with_store(&app, |s| {
    goal_exists(s, &goal_id)?;
    let mut anchor = spec_anchor_in_store(s, &goal_id);
    anchor.enabled = enabled;
    anchor.require_approval = require_approval;
    let text = text.trim().to_string();
    if text == anchor.text {
      // 仅改开关
    } else if anchor.text.is_empty() || !require_approval {
      anchor.text = text;
      anchor.hash = sha256_hex(&anchor.text);
      anchor.version += 1;
      anchor.pending_text.clear();
      anchor.pending_gate_id.clear();
    } else {
      // 变更走审批门：批准前旧锚点继续生效
      let gate = approval_gate_create_in_store(
        s, &goal_id, "规格锚点变更", &text, 1440, "", now_ms())?;
      anchor.pending_text = text;
      anchor.pending_gate_id = gate.id;
    }
    setting_json_set(s, &format!("spec_anchor:{goal_id}"), &anchor)?;
    s.append_event(&goal_id, "goal.spec_anchor", &format!(
      "enabled={} version={} pending={}",
      anchor.enabled, anchor.version,
      !anchor.pending_gate_id.is_empty()))?;
    Ok(anchor)
  })
}

/// 应用已批准的锚点变更（审批门批准且哈希匹配待应用规格）。
#[tauri::command]
pub fn agentos_spec_anchor_apply(
  app: AppHandle, goal_id: String,
) -> Result<SpecAnchor, String> {
  with_store(&app, |s| {
    goal_exists(s, &goal_id)?;
    let mut anchor = spec_anchor_in_store(s, &goal_id);
    if anchor.pending_gate_id.is_empty() {
      return Err("无待应用的锚点变更".into());
    }
    let _ = approval_gate_sweep_in_store(s, now_ms());
    let (status, hash): (String, String) = s.conn.query_row(
      "SELECT status,plan_hash FROM approval_gates WHERE id=?1",
      params![anchor.pending_gate_id], |r| Ok((r.get(0)?, r.get(1)?)))
      .map_err(|_| "锚点变更审批门不存在".to_string())?;
    if status != "approved" {
      if matches!(status.as_str(), "rejected" | "expired") {
        anchor.pending_text.clear();
        anchor.pending_gate_id.clear();
        setting_json_set(s, &format!("spec_anchor:{goal_id}"), &anchor)?;
      }
      return Err(format!(
        "锚点变更审批未批准（当前 {status}），旧锚点继续生效"));
    }
    if hash != plan_hash(&anchor.pending_text) {
      return Err("待应用规格与批准哈希不一致，拒绝应用".into());
    }
    anchor.text = anchor.pending_text.clone();
    anchor.hash = sha256_hex(&anchor.text);
    anchor.version += 1;
    anchor.pending_text.clear();
    anchor.pending_gate_id.clear();
    setting_json_set(s, &format!("spec_anchor:{goal_id}"), &anchor)?;
    s.append_event(&goal_id, "goal.spec_anchor_applied", &format!(
      "规格锚点已更新到 v{}", anchor.version))?;
    Ok(anchor)
  })
}

// ---------- 5. 决策谓词 Guardrail + 置信路由 ----------
// 节点产出按谓词（必含/禁用词、最小长度、JSON 契约）与置信度
// 自动路由：pass 通过 / rework 带原因返工 / escalate 升级人工
// （创建审批门+节点 awaiting_approval），低置信不硬闯。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DecisionPolicy {
  pub enabled: bool,
  pub required_keywords: Vec<String>,
  pub forbidden_keywords: Vec<String>,
  pub min_len: i64,
  pub need_json: bool,
  pub confidence_field: String,
  pub pass_confidence: f64,
  pub escalate_confidence: f64,
}
impl Default for DecisionPolicy {
  fn default() -> Self {
    DecisionPolicy { enabled: false, required_keywords: vec![],
      forbidden_keywords: vec![], min_len: 0, need_json: false,
      confidence_field: "confidence".into(),
      pass_confidence: 0.7, escalate_confidence: 0.4 }
  }
}

fn decision_in_store(s: &Store, goal_id: &str) -> DecisionPolicy {
  setting_json(s, &format!("decision_policy:{goal_id}"))
}

/// 从产出提取置信度（纯逻辑）：JSON 字段 / confidence: 0.8 /
/// 置信度：80% 三种写法；无则 None。
pub fn extract_confidence(text: &str, field: &str) -> Option<f64> {
  if let Some(start) = text.find('{') {
    if let Some(end) = text.rfind('}') {
      if let Ok(v) = serde_json::from_str::<serde_json::Value>(
        &text[start..=end]) {
        for key in [field, "confidence", "置信度"] {
          if let Some(n) = v[key].as_f64() {
            return Some(if n > 1.0 { n / 100.0 } else { n }
              .clamp(0.0, 1.0));
          }
        }
      }
    }
  }
  for marker in ["confidence", "置信度"] {
    if let Some(pos) = text.to_lowercase().find(marker) {
      let rest = &text[pos + marker.len()..];
      let num: String = rest.chars().skip_while(|c| {
        matches!(c, ':' | '：' | '=' | ' ' | '"')
      }).take_while(|c| c.is_ascii_digit() || *c == '.' || *c == '%')
        .collect();
      if let Ok(n) = num.trim_end_matches('%').parse::<f64>() {
        return Some(if num.ends_with('%') || n > 1.0 { n / 100.0 }
          else { n }.clamp(0.0, 1.0));
      }
    }
  }
  None
}

/// 谓词+置信路由（纯逻辑）：返回 (route, confidence, reasons)。
pub fn decision_route(
  policy: &DecisionPolicy, text: &str,
) -> (String, Option<f64>, Vec<String>) {
  let mut reasons: Vec<String> = vec![];
  for kw in &policy.required_keywords {
    if !kw.trim().is_empty() && !text.contains(kw.trim()) {
      reasons.push(format!("缺必含词「{}」", kw.trim()));
    }
  }
  for kw in &policy.forbidden_keywords {
    if !kw.trim().is_empty() && text.contains(kw.trim()) {
      reasons.push(format!("含禁用词「{}」", kw.trim()));
    }
  }
  if policy.min_len > 0 && (text.chars().count() as i64) < policy.min_len {
    reasons.push(format!("长度 {} 字不足 {} 字",
      text.chars().count(), policy.min_len));
  }
  if policy.need_json {
    let ok = text.find('{').and_then(|start| {
      text.rfind('}').map(|end| (start, end))
    }).map(|(start, end)| {
      serde_json::from_str::<serde_json::Value>(&text[start..=end]).is_ok()
    }).unwrap_or(false);
    if !ok { reasons.push("产出不是合法 JSON（结构化契约）".into()); }
  }
  let confidence = extract_confidence(text, &policy.confidence_field);
  let route = match confidence {
    Some(c) if c < policy.escalate_confidence => {
      reasons.push(format!(
        "置信度 {c:.2} 低于升级线 {:.2}", policy.escalate_confidence));
      "escalate"
    }
    Some(c) if c < policy.pass_confidence => {
      reasons.push(format!(
        "置信度 {c:.2} 低于通过线 {:.2}", policy.pass_confidence));
      "rework"
    }
    _ if !reasons.is_empty() => "rework",
    _ => "pass",
  };
  if confidence.is_none() {
    reasons.push("产出未提供置信度（仅按谓词路由）".into());
  }
  (route.into(), confidence, reasons)
}

#[tauri::command]
pub fn agentos_decision_policy_get(
  app: AppHandle, goal_id: String,
) -> Result<DecisionPolicy, String> {
  with_store(&app, |s| Ok(decision_in_store(s, &goal_id)))
}

#[tauri::command]
pub fn agentos_decision_policy_set(
  app: AppHandle, goal_id: String, policy: DecisionPolicy,
) -> Result<DecisionPolicy, String> {
  if !(0.0..=1.0).contains(&policy.pass_confidence)
    || !(0.0..=1.0).contains(&policy.escalate_confidence)
    || policy.escalate_confidence > policy.pass_confidence {
    return Err("置信线需 0-1 且升级线 ≤ 通过线".into());
  }
  with_store(&app, |s| {
    goal_exists(s, &goal_id)?;
    setting_json_set(s, &format!("decision_policy:{goal_id}"), &policy)?;
    s.append_event(&goal_id, "goal.decision_policy", &format!(
      "enabled={} pass>={} escalate<{}",
      policy.enabled, policy.pass_confidence,
      policy.escalate_confidence))?;
    Ok(policy)
  })
}

/// 路由判定；escalate 时创建审批门并把节点挂 awaiting_approval。
#[tauri::command]
pub fn agentos_decision_route(
  app: AppHandle, goal_id: String, node_id: String, text: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let policy = decision_in_store(s, &goal_id);
    if !policy.enabled {
      return Ok(serde_json::json!({
        "route": "pass", "confidence": null,
        "reasons": ["决策路由未启用"], "gateId": "", "enabled": false,
      }));
    }
    let (route, confidence, reasons) = decision_route(&policy, &text);
    let mut gate_id = String::new();
    if route == "escalate" && !goal_id.is_empty() {
      let excerpt: String = text.chars().take(500).collect();
      let gate = approval_gate_create_in_store(
        s, &goal_id, "低置信产出升级人工",
        &format!("路由原因：{}\n产出摘录：{excerpt}", reasons.join("；")),
        1440, "", now_ms())?;
      gate_id = gate.id;
      if !node_id.is_empty() {
        s.conn.execute(
          "UPDATE task_nodes SET status='awaiting_approval' WHERE id=?1",
          params![node_id]).map_err(|e| e.to_string())?;
      }
    }
    if !goal_id.is_empty() {
      let _ = s.append_event(&goal_id, "goal.decision_route", &format!(
        "→ {route}（{}）", reasons.join("；")));
    }
    Ok(serde_json::json!({
      "route": route, "confidence": confidence, "reasons": reasons,
      "gateId": gate_id, "enabled": true,
    }))
  })
}

// ---------- 6. Information-flow 标签 ----------
// 工具/MCP/账号结果打来源与敏感等级标签（public<internal<
// confidential<secret）；下游派发按标签策略决定放行/脱敏/拦截，
// 与第九轮 PII 中间件联动（自动定级与 redact 复用其扫描）。

pub const SENSITIVITY_LEVELS: [&str; 4] =
  ["public", "internal", "confidential", "secret"];

pub fn sensitivity_rank(level: &str) -> i64 {
  SENSITIVITY_LEVELS.iter().position(|l| *l == level)
    .map(|i| i as i64).unwrap_or(0)
}

/// 自动定级（纯逻辑）：api_key→secret；其他 PII→confidential；
/// 内部标记→internal；否则 public。declared 为下限（取较高者）。
pub fn classify_sensitivity(text: &str, declared: &str) -> String {
  let types: Vec<String> =
    PII_TYPES.iter().map(|t| t.to_string()).collect();
  let matches = scan_pii(text, &types);
  let auto = if matches.iter().any(|m| m.kind == "api_key") {
    "secret"
  } else if !matches.is_empty() {
    "confidential"
  } else if ["内部", "internal", "保密", "confidential"]
    .iter().any(|k| text.to_lowercase().contains(k)) {
    "internal"
  } else {
    "public"
  };
  if sensitivity_rank(declared) > sensitivity_rank(auto) {
    declared.to_string()
  } else {
    auto.to_string()
  }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FlowPolicy {
  pub enabled: bool,
  /// 下游允许的最高敏感等级
  pub max_sensitivity: String,
  /// redact|block|warn
  pub action: String,
}
impl Default for FlowPolicy {
  fn default() -> Self {
    FlowPolicy { enabled: false, max_sensitivity: "internal".into(),
      action: "redact".into() }
  }
}

fn flow_policy_in_store(s: &Store, goal_id: &str) -> FlowPolicy {
  setting_json(s, &format!("flow_policy:{goal_id}"))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FlowLabel {
  pub id: String,
  pub goal_id: String,
  pub source: String,
  pub origin: String, // tool|mcp|account|user
  pub sensitivity: String,
  pub preview: String,
  pub created_at_ms: i64,
}

#[tauri::command]
pub fn agentos_flow_label_tag(
  app: AppHandle, goal_id: String, source: String, origin: String,
  text: String, declared: String,
) -> Result<FlowLabel, String> {
  if !matches!(origin.as_str(), "tool" | "mcp" | "account" | "user") {
    return Err(format!(
      "origin 只能是 tool/mcp/account/user，收到 {origin}"));
  }
  if !declared.is_empty() && !SENSITIVITY_LEVELS.contains(&declared.as_str()) {
    return Err(format!("declared 只能是 {}",
      SENSITIVITY_LEVELS.join("/")));
  }
  with_store(&app, |s| {
    let sensitivity = classify_sensitivity(&text, &declared);
    // 预览只存脱敏后前 80 字，不落原文敏感内容
    let types: Vec<String> =
      PII_TYPES.iter().map(|t| t.to_string()).collect();
    let preview: String = apply_pii_strategy(&text, "redact", &types)
      .map(|r| r.output).unwrap_or_default()
      .chars().take(80).collect();
    let label = FlowLabel {
      id: uuid::Uuid::new_v4().to_string(), goal_id: goal_id.clone(),
      source, origin, sensitivity, preview, created_at_ms: now_ms(),
    };
    s.conn.execute(
      "INSERT INTO flow_labels VALUES(?1,?2,?3,?4,?5,?6,?7)",
      params![label.id, label.goal_id, label.source, label.origin,
              label.sensitivity, label.preview, label.created_at_ms],
    ).map_err(|e| e.to_string())?;
    if !goal_id.is_empty() {
      let _ = s.append_event(&goal_id, "goal.flow_label", &format!(
        "{}（{}）→ {}", label.source, label.origin, label.sensitivity));
    }
    Ok(label)
  })
}

#[tauri::command]
pub fn agentos_flow_label_list(
  app: AppHandle, goal_id: String,
) -> Result<Vec<FlowLabel>, String> {
  with_store(&app, |s| {
    let mut stmt = s.conn.prepare(
      "SELECT id,goal_id,source,origin,sensitivity,preview,created_at_ms \
       FROM flow_labels WHERE (?1='' OR goal_id=?1) \
       ORDER BY created_at_ms DESC LIMIT 50").map_err(|e| e.to_string())?;
    let rows = stmt.query_map(params![goal_id], |r| {
      Ok(FlowLabel {
        id: r.get(0)?, goal_id: r.get(1)?, source: r.get(2)?,
        origin: r.get(3)?, sensitivity: r.get(4)?, preview: r.get(5)?,
        created_at_ms: r.get(6)?,
      })
    }).map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
  })
}

#[tauri::command]
pub fn agentos_flow_policy_get(
  app: AppHandle, goal_id: String,
) -> Result<FlowPolicy, String> {
  with_store(&app, |s| Ok(flow_policy_in_store(s, &goal_id)))
}

#[tauri::command]
pub fn agentos_flow_policy_set(
  app: AppHandle, goal_id: String, policy: FlowPolicy,
) -> Result<FlowPolicy, String> {
  if !SENSITIVITY_LEVELS.contains(&policy.max_sensitivity.as_str()) {
    return Err(format!("maxSensitivity 只能是 {}",
      SENSITIVITY_LEVELS.join("/")));
  }
  if !matches!(policy.action.as_str(), "redact" | "block" | "warn") {
    return Err(format!(
      "action 只能是 redact/block/warn，收到 {}", policy.action));
  }
  with_store(&app, |s| {
    goal_exists(s, &goal_id)?;
    setting_json_set(s, &format!("flow_policy:{goal_id}"), &policy)?;
    s.append_event(&goal_id, "goal.flow_policy", &format!(
      "enabled={} max={} action={}",
      policy.enabled, policy.max_sensitivity, policy.action))?;
    Ok(policy)
  })
}

/// 下游检查：超等级按策略 redact（PII 脱敏后放行）/block/warn。
#[tauri::command]
pub fn agentos_flow_check(
  app: AppHandle, goal_id: String, text: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let policy = flow_policy_in_store(s, &goal_id);
    let sensitivity = classify_sensitivity(&text, "");
    if !policy.enabled
      || sensitivity_rank(&sensitivity)
        <= sensitivity_rank(&policy.max_sensitivity) {
      return Ok(serde_json::json!({
        "decision": "allow", "sensitivity": sensitivity,
        "output": text, "enabled": policy.enabled,
        "note": if policy.enabled { "等级在允许范围内" }
          else { "information-flow 策略未启用" },
      }));
    }
    match policy.action.as_str() {
      "block" => Ok(serde_json::json!({
        "decision": "block", "sensitivity": sensitivity, "output": "",
        "enabled": true,
        "note": format!("敏感等级 {sensitivity} 超过下游上限 {}，拦截",
          policy.max_sensitivity),
      })),
      "warn" => Ok(serde_json::json!({
        "decision": "warn", "sensitivity": sensitivity, "output": text,
        "enabled": true,
        "note": format!("敏感等级 {sensitivity} 超过下游上限 {}（仅警告放行）",
          policy.max_sensitivity),
      })),
      _ => {
        let types: Vec<String> =
          PII_TYPES.iter().map(|t| t.to_string()).collect();
        let redacted = apply_pii_strategy(&text, "redact", &types)?;
        Ok(serde_json::json!({
          "decision": "redact", "sensitivity": sensitivity,
          "output": redacted.output, "enabled": true,
          "note": format!("敏感等级 {sensitivity} 超上限，已脱敏 {} 处后放行",
            redacted.total),
        }))
      }
    }
  })
}

// ---------- 7. Todo 规划清单 ----------
// 指挥官计划落为可勾选 todo；节点完成自动勾选（list 时同步
// node 关联项），进度百分比与停滞提醒（超时无完成项）。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TodoItem {
  pub id: String,
  pub goal_id: String,
  pub title: String,
  pub status: String, // pending|done
  pub node_id: String,
  pub created_at_ms: i64,
  pub done_at_ms: i64,
}

fn load_todos(s: &Store, goal_id: &str) -> Result<Vec<TodoItem>, String> {
  let mut stmt = s.conn.prepare(
    "SELECT id,goal_id,title,status,node_id,created_at_ms,done_at_ms \
     FROM todos WHERE goal_id=?1 ORDER BY created_at_ms, rowid")
    .map_err(|e| e.to_string())?;
  let rows = stmt.query_map(params![goal_id], |r| {
    Ok(TodoItem {
      id: r.get(0)?, goal_id: r.get(1)?, title: r.get(2)?,
      status: r.get(3)?, node_id: r.get(4)?,
      created_at_ms: r.get(5)?, done_at_ms: r.get(6)?,
    })
  }).map_err(|e| e.to_string())?;
  rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
}

/// 节点关联 todo 与节点状态同步（节点 done/skipped→勾选）。
fn sync_todos_with_nodes(s: &Store, goal_id: &str) -> Result<(), String> {
  let nodes = super::load_nodes(s, goal_id)?;
  for todo in load_todos(s, goal_id)? {
    if todo.node_id.is_empty() { continue; }
    if let Some(node) = nodes.iter().find(|n| n.id == todo.node_id) {
      let done = matches!(node.status.as_str(),
        "done" | "compensated" | "skipped");
      let want = if done { "done" } else { "pending" };
      if todo.status != want {
        s.conn.execute(
          "UPDATE todos SET status=?1, done_at_ms=?2 WHERE id=?3",
          params![want, if done { now_ms() } else { 0 }, todo.id],
        ).map_err(|e| e.to_string())?;
      }
    }
  }
  Ok(())
}

/// 进度与停滞判定（纯逻辑）：有待办且距最近完成（或最早创建）
/// 超过 stall_ms → stalled。
pub fn todo_progress(
  items: &[TodoItem], now: i64, stall_ms: i64,
) -> (i64, i64, f64, bool) {
  let total = items.len() as i64;
  let done = items.iter().filter(|t| t.status == "done").count() as i64;
  let percent = if total > 0 {
    (done as f64 * 1000.0 / total as f64).round() / 10.0
  } else { 0.0 };
  let last_activity = items.iter()
    .map(|t| t.done_at_ms.max(t.created_at_ms)).max().unwrap_or(now);
  let stalled = total > done && now - last_activity > stall_ms;
  (total, done, percent, stalled)
}

fn todo_list_value(s: &Store, goal_id: &str)
  -> Result<serde_json::Value, String> {
  sync_todos_with_nodes(s, goal_id)?;
  let items = load_todos(s, goal_id)?;
  let (total, done, percent, stalled) =
    todo_progress(&items, now_ms(), 30 * 60_000);
  Ok(serde_json::json!({
    "items": items, "total": total, "done": done, "percent": percent,
    "stalled": stalled,
    "stallNote": if stalled {
      "超过 30 分钟无 todo 完成，疑似停滞（检查派发/审批/账号池）"
    } else { "" },
  }))
}

#[tauri::command]
pub fn agentos_todo_list(
  app: AppHandle, goal_id: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| todo_list_value(s, &goal_id))
}

/// 批量添加：每行一条，自动剥离 "- [ ]"、"- "、编号前缀。
#[tauri::command]
pub fn agentos_todo_add(
  app: AppHandle, goal_id: String, text: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    goal_exists(s, &goal_id)?;
    let mut added = 0i64;
    for line in text.lines() {
      let mut title = line.trim();
      for prefix in ["- [ ]", "- [x]", "- [X]", "- ", "* ", "• "] {
        if let Some(rest) = title.strip_prefix(prefix) {
          title = rest.trim();
          break;
        }
      }
      // 编号前缀 "1. " / "1、"
      let digits: usize = title.chars()
        .take_while(|c| c.is_ascii_digit()).count();
      if digits > 0 {
        let rest = &title[digits..];
        if rest.starts_with(['.', '、', ')', '）']) {
          title = rest[rest.chars().next().unwrap().len_utf8()..].trim();
        }
      }
      if title.is_empty() { continue; }
      s.conn.execute(
        "INSERT INTO todos VALUES(?1,?2,?3,'pending','',?4,0)",
        params![uuid::Uuid::new_v4().to_string(), goal_id, title,
                now_ms()],
      ).map_err(|e| e.to_string())?;
      added += 1;
    }
    if added == 0 {
      return Err("没有可添加的 todo（每行一条）".into());
    }
    s.append_event(&goal_id, "goal.todo_add",
      &format!("新增 {added} 条 todo"))?;
    todo_list_value(s, &goal_id)
  })
}

#[tauri::command]
pub fn agentos_todo_toggle(
  app: AppHandle, id: String, done: bool,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let goal_id: String = s.conn.query_row(
      "SELECT goal_id FROM todos WHERE id=?1", params![id], |r| r.get(0))
      .map_err(|_| "todo 不存在".to_string())?;
    s.conn.execute(
      "UPDATE todos SET status=?1, done_at_ms=?2 WHERE id=?3",
      params![if done { "done" } else { "pending" },
              if done { now_ms() } else { 0 }, id],
    ).map_err(|e| e.to_string())?;
    todo_list_value(s, &goal_id)
  })
}

/// 从任务图生成 todo（每节点一条，已关联的不重复建），并同步勾选。
#[tauri::command]
pub fn agentos_todo_sync_nodes(
  app: AppHandle, goal_id: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    goal_exists(s, &goal_id)?;
    let existing: Vec<String> = load_todos(s, &goal_id)?.iter()
      .map(|t| t.node_id.clone()).collect();
    let mut added = 0i64;
    for node in super::load_nodes(s, &goal_id)? {
      if existing.contains(&node.id) { continue; }
      s.conn.execute(
        "INSERT INTO todos VALUES(?1,?2,?3,'pending',?4,?5,0)",
        params![uuid::Uuid::new_v4().to_string(), goal_id, node.title,
                node.id, now_ms()],
      ).map_err(|e| e.to_string())?;
      added += 1;
    }
    s.append_event(&goal_id, "goal.todo_sync",
      &format!("从任务图同步 todo，新增 {added} 条"))?;
    todo_list_value(s, &goal_id)
  })
}

// ---------- 8. 耐久审批门接派发闸口（第九轮遗留） ----------
// 启用后，指定 kind 的节点派发前须有已批准且计划哈希匹配的审批门
// （计划文本=节点标题+原始 prompt，稳定不变）；无批准则自动创建
// 待审批门并把节点退回 pending，批准后重新派发即放行。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DispatchGatePolicy {
  pub enabled: bool,
  pub kinds: Vec<String>,
  pub ttl_minutes: i64,
}
impl Default for DispatchGatePolicy {
  fn default() -> Self {
    DispatchGatePolicy { enabled: false,
      kinds: vec!["task".into()], ttl_minutes: 1440 }
  }
}

fn dispatch_gate_in_store(s: &Store, goal_id: &str)
  -> DispatchGatePolicy {
  setting_json(s, &format!("dispatch_gate:{goal_id}"))
}

#[tauri::command]
pub fn agentos_dispatch_gate_get(
  app: AppHandle, goal_id: String,
) -> Result<DispatchGatePolicy, String> {
  with_store(&app, |s| Ok(dispatch_gate_in_store(s, &goal_id)))
}

#[tauri::command]
pub fn agentos_dispatch_gate_set(
  app: AppHandle, goal_id: String, policy: DispatchGatePolicy,
) -> Result<DispatchGatePolicy, String> {
  if !(1..=43_200).contains(&policy.ttl_minutes) {
    return Err("审批有效期需在 1 分钟到 30 天之间".into());
  }
  with_store(&app, |s| {
    goal_exists(s, &goal_id)?;
    setting_json_set(s, &format!("dispatch_gate:{goal_id}"), &policy)?;
    s.append_event(&goal_id, "goal.dispatch_gate", &format!(
      "enabled={} kinds={} ttl={}min",
      policy.enabled, policy.kinds.join("/"), policy.ttl_minutes))?;
    Ok(policy)
  })
}

/// 派发闸口检查：allowed=false 时节点已退回 pending 并附 gateId。
#[tauri::command]
pub fn agentos_dispatch_gate_check(
  app: AppHandle, goal_id: String, node_id: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let policy = dispatch_gate_in_store(s, &goal_id);
    if !policy.enabled {
      return Ok(serde_json::json!({
        "allowed": true, "gateId": "", "status": "disabled",
        "note": "派发闸口未启用",
      }));
    }
    let (title, kind, prompt): (String, String, String) = s.conn
      .query_row(
        "SELECT title,kind,prompt FROM task_nodes WHERE id=?1",
        params![node_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
      .map_err(|_| "节点不存在".to_string())?;
    if !policy.kinds.iter().any(|k| k == &kind) {
      return Ok(serde_json::json!({
        "allowed": true, "gateId": "", "status": "kind_exempt",
        "note": format!("节点类型 {kind} 不在闸口范围内"),
      }));
    }
    let _ = approval_gate_sweep_in_store(s, now_ms());
    let plan_text = format!("派发节点「{title}」\n{prompt}");
    let hash = plan_hash(&plan_text);
    let existing: Option<(String, String)> = s.conn.query_row(
      "SELECT id,status FROM approval_gates \
       WHERE goal_id=?1 AND plan_hash=?2 \
       ORDER BY created_at_ms DESC LIMIT 1",
      params![goal_id, hash], |r| Ok((r.get(0)?, r.get(1)?))).ok();
    if let Some((gate_id, status)) = &existing {
      if status == "approved" {
        return Ok(serde_json::json!({
          "allowed": true, "gateId": gate_id, "status": "approved",
          "note": "已有批准且计划哈希匹配，放行派发",
        }));
      }
      if matches!(status.as_str(), "pending" | "escalated") {
        s.conn.execute(
          "UPDATE task_nodes SET status='pending' WHERE id=?1",
          params![node_id]).map_err(|e| e.to_string())?;
        return Ok(serde_json::json!({
          "allowed": false, "gateId": gate_id, "status": status,
          "note": "等待审批门批准（节点已退回 pending，批准后重新派发）",
        }));
      }
    }
    // 无批准/已拒绝/已过期 → 新建待审批门并拦截本次派发
    let gate = approval_gate_create_in_store(
      s, &goal_id, &format!("派发审批：{title}"), &plan_text,
      policy.ttl_minutes, "", now_ms())?;
    s.conn.execute(
      "UPDATE task_nodes SET status='pending' WHERE id=?1",
      params![node_id]).map_err(|e| e.to_string())?;
    s.append_event(&goal_id, "goal.dispatch_gated", &format!(
      "节点「{title}」被派发闸口拦截，待审批门 {}", &gate.id[..8]))?;
    Ok(serde_json::json!({
      "allowed": false, "gateId": gate.id, "status": "pending",
      "note": "已创建审批门，批准后重新派发（计划哈希绑定节点 prompt）",
    }))
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  fn goal(s: &Store) {
    s.conn.execute(
      "INSERT INTO goals VALUES('g','目标','in','peer','planned',0,0,0)",
      []).unwrap();
  }

  #[test]
  fn magentic_stall_replan_and_termination() {
    let policy = MagenticPolicy { enabled: true, max_rounds: 20,
      max_stalls: 2, max_resets: 1 };
    // 有进展清零 stall
    let (a, r, st, rs, status) =
      magentic_step(&policy, 0, 1, 0, true, false);
    assert_eq!((a.as_str(), r, st, rs, status.as_str()),
      ("continue", 1, 0, 0, "running"));
    // 连续无进展达 max_stalls → replan
    let (_, _, st, _, _) = magentic_step(&policy, 1, 0, 0, false, false);
    let (a, _, st, rs, status) =
      magentic_step(&policy, 2, st, 0, false, false);
    assert_eq!((a.as_str(), st, rs, status.as_str()),
      ("replan", 0, 1, "needs_replan"));
    // resets 用尽再停滞 → terminate
    let (_, _, st, _, _) = magentic_step(&policy, 3, 0, 1, false, false);
    let (a, _, _, _, status) =
      magentic_step(&policy, 4, st, 1, false, false);
    assert_eq!((a.as_str(), status.as_str()), ("terminate", "terminated"));
    // satisfied 优先完成；rounds 上限终止
    assert_eq!(magentic_step(&policy, 5, 1, 1, false, true).0, "complete");
    let p2 = MagenticPolicy { max_rounds: 3, ..policy.clone() };
    assert_eq!(magentic_step(&p2, 2, 0, 0, true, false).0, "terminate");
  }

  #[test]
  fn groupchat_speaker_selection_and_caps() {
    let policy = GroupChatPolicy { enabled: true,
      mode: "orchestrator".into(), max_rounds: 3,
      members: vec!["主持人".into(), "数据派:数据,统计".into(),
        "产品派:用户,体验".into()],
      termination_keyword: "【讨论结束】".into() };
    // 专长匹配选人（排除刚发言者）
    let (a, sp, _) = pick_next_speaker(
      &policy, "主持人", "需要更多数据和统计支撑", 1);
    assert_eq!((a.as_str(), sp.as_str()), ("speak", "数据派"));
    // max_rounds 硬上限
    assert_eq!(pick_next_speaker(&policy, "数据派", "继续", 3).0,
      "terminate");
    // 终止关键词
    assert_eq!(pick_next_speaker(
      &policy, "数据派", "结论已定【讨论结束】", 1).0, "terminate");
    // mention 与 round_robin
    let mention = GroupChatPolicy { mode: "mention".into(),
      ..policy.clone() };
    assert_eq!(pick_next_speaker(
      &mention, "主持人", "@产品派 你怎么看", 1).1, "产品派");
    let rr = GroupChatPolicy { mode: "round_robin".into(),
      ..policy.clone() };
    assert_eq!(pick_next_speaker(&rr, "数据派", "", 1).1, "产品派");
    assert_eq!(pick_next_speaker(&rr, "产品派", "", 1).1, "主持人");
  }

  #[test]
  fn rubric_scoring_feedback_and_account_scores() {
    let policy = RubricPolicy::default(); // 及格线 70
    let good = format!("结论明确，依据充分。步骤清晰，风险可控。{}",
      "补充说明。".repeat(60));
    let (total, _, feedback) = rubric_score(&policy, &good);
    assert!(total >= 70.0 && feedback.is_empty(), "{total} {feedback}");
    let (total, details, feedback) = rubric_score(&policy, "太短了");
    assert!(total < 70.0);
    assert!(feedback.contains("完整性") && feedback.contains("缺关键词"));
    assert_eq!(details.len(), 2);
    // 账号自评分覆盖确定性评分
    let (total, _, _) = rubric_score(&policy,
      "{\"scores\":{\"完整性\":90,\"可执行性\":80}}");
    assert_eq!(total, 85.0);
  }

  #[test]
  fn decision_predicate_and_confidence_routing() {
    let policy = DecisionPolicy { enabled: true,
      required_keywords: vec!["结论".into()],
      forbidden_keywords: vec!["大概".into()],
      ..Default::default() };
    assert_eq!(decision_route(&policy,
      "结论：可行。confidence: 0.9").0, "pass");
    assert_eq!(decision_route(&policy,
      "结论：可行。置信度：55%").0, "rework");
    let (route, conf, reasons) = decision_route(&policy,
      "结论：大概可行，置信度 0.2");
    assert_eq!(route, "escalate");
    assert_eq!(conf, Some(0.2));
    assert!(reasons.iter().any(|r| r.contains("禁用词")));
    // 谓词失败但置信高 → rework；无置信度仅按谓词
    assert_eq!(decision_route(&policy, "没有关键词 confidence 0.99").0,
      "rework");
    let (route, conf, _) = decision_route(&policy, "结论：可行");
    assert_eq!((route.as_str(), conf), ("pass", None));
    assert_eq!(extract_confidence(
      "{\"confidence\": 85}", "confidence"), Some(0.85));
  }

  #[test]
  fn flow_classification_and_todo_progress() {
    assert_eq!(classify_sensitivity(
      "key sk-abcdefghijklmnopqrstuvwxyz012345", ""), "secret");
    assert_eq!(classify_sensitivity("联系 13812345678", ""),
      "confidential");
    assert_eq!(classify_sensitivity("内部讨论稿", ""), "internal");
    assert_eq!(classify_sensitivity("公开新闻", ""), "public");
    // declared 为下限
    assert_eq!(classify_sensitivity("公开新闻", "confidential"),
      "confidential");
    let mk = |status: &str, created: i64, done: i64| TodoItem {
      id: "x".into(), goal_id: "g".into(), title: "t".into(),
      status: status.into(), node_id: String::new(),
      created_at_ms: created, done_at_ms: done,
    };
    let items = vec![mk("done", 0, 100), mk("pending", 0, 0)];
    let (total, done, percent, stalled) =
      todo_progress(&items, 100 + 31 * 60_000, 30 * 60_000);
    assert_eq!((total, done, percent, stalled), (2, 1, 50.0, true));
    assert!(!todo_progress(&items, 1000, 30 * 60_000).3);
  }

  #[test]
  fn spec_anchor_and_dispatch_gate_approval_flow() {
    let s = Store::open_memory().unwrap();
    goal(&s);
    // 锚点首设直接生效；变更需审批
    let mut anchor = SpecAnchor::default();
    anchor.text = "只用中文输出".into();
    anchor.version = 1;
    anchor.enabled = true;
    setting_json_set(&s, "spec_anchor:g", &anchor).unwrap();
    assert!(spec_anchor_context(&s, "g").contains("只用中文输出"));
    // 派发闸口：无批准拦截并建门，批准后放行（走内部函数等价路径）
    s.conn.execute(
      "INSERT INTO task_nodes VALUES('n1','g','删数据','task',\
       '删除表 X','','','[]','running',0,2,'',0)", []).unwrap();
    let policy = DispatchGatePolicy { enabled: true,
      kinds: vec!["task".into()], ttl_minutes: 60 };
    setting_json_set(&s, "dispatch_gate:g", &policy).unwrap();
    let plan = "派发节点「删数据」\n删除表 X";
    assert_eq!(s.conn.query_row(
      "SELECT COUNT(*) FROM approval_gates WHERE plan_hash=?1",
      params![plan_hash(plan)], |r| r.get::<_, i64>(0)).unwrap(), 0);
    let gate = approval_gate_create_in_store(
      &s, "g", "派发审批：删数据", plan, 60, "", 0).unwrap();
    approval_gate_decide_in_store(
      &s, &gate.id, "approve", "mary", plan, 1000).unwrap();
    let (status, hash): (String, String) = s.conn.query_row(
      "SELECT status,plan_hash FROM approval_gates WHERE id=?1",
      params![gate.id], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    assert_eq!(status, "approved");
    assert_eq!(hash, plan_hash(plan));
  }
}
