//! 第七轮（2026-12-24）：节点 timeout 双策略+补偿、人工反馈 outcome
//! 路由、状态作用域前缀、Artifacts 版本化、OpenTelemetry 导出。
//! 设计见 docs/能力增强设计.md §12 候选 5-9。只借功能形态
//! （LangGraph 1.2 / CrewAI Flows / Google ADK / OTLP），不复制外部
//! 代码；新命令同步 lib.rs/build.rs/capabilities 三处。
use super::enhance::NodeTrace;
use super::round5::{redact_text, sha256_hex};
use super::store::{now_ms, Store};
use super::with_store;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use tauri::AppHandle;

// ---------- 1. 节点 timeout 双策略 + error_handler 补偿 ----------
// 借鉴 LangGraph 1.2 形态：run_timeout 硬上限（总时长）与 idle_timeout
// （流式无进展停滞）分开判定；超时后按策略 fail（整节点失败）/
// skip（带部分产物跳过，下游照常）/ compensate（Saga 补偿：生成补偿
// 节点接管下游依赖，原节点标记 compensated，整图不失败）。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimeoutPolicy {
  /// 总时长上限秒，0 = 不限（仍受派发策略 timeoutSecs 约束）。
  pub run_timeout_secs: i64,
  /// 无进展上限秒（回复内容不再增长），0 = 不限。
  pub idle_timeout_secs: i64,
  /// fail | skip | compensate
  pub on_timeout: String,
  /// 补偿节点 prompt 模板，支持 {{node}}/{{reason}}/{{partial}}。
  pub compensation_prompt: String,
}

impl Default for TimeoutPolicy {
  fn default() -> Self {
    TimeoutPolicy {
      run_timeout_secs: 0,
      idle_timeout_secs: 0,
      on_timeout: "fail".into(),
      compensation_prompt: String::new(),
    }
  }
}

pub fn normalize_timeout_policy(p: &TimeoutPolicy) -> Result<TimeoutPolicy, String> {
  if !(0..=86_400).contains(&p.run_timeout_secs)
    || !(0..=86_400).contains(&p.idle_timeout_secs)
  {
    return Err("超时秒数需在 0-86400 之间（0=不限）".into());
  }
  if !matches!(p.on_timeout.as_str(), "fail" | "skip" | "compensate") {
    return Err(format!(
      "onTimeout 只能是 fail/skip/compensate，收到 {}", p.on_timeout));
  }
  if p.compensation_prompt.chars().count() > 4_000 {
    return Err("补偿 prompt 超过 4000 字上限".into());
  }
  Ok(p.clone())
}

/// 双策略判定（纯逻辑）：先 run 硬上限，再 idle 停滞。
#[cfg(test)]
pub fn classify_timeout(
  elapsed_secs: i64, idle_secs: i64, policy: &TimeoutPolicy,
) -> Option<&'static str> {
  if policy.run_timeout_secs > 0 && elapsed_secs >= policy.run_timeout_secs {
    return Some("run");
  }
  if policy.idle_timeout_secs > 0 && idle_secs >= policy.idle_timeout_secs {
    return Some("idle");
  }
  None
}

fn timeout_policy_in_store(s: &Store, goal_id: &str) -> TimeoutPolicy {
  super::extra::setting_get(s, &format!("node_timeout_policy:{goal_id}"))
    .and_then(|v| serde_json::from_str(&v).ok())
    .unwrap_or_default()
}

#[tauri::command]
pub fn agentos_timeout_policy_get(
  app: AppHandle, goal_id: String,
) -> Result<TimeoutPolicy, String> {
  with_store(&app, |s| Ok(timeout_policy_in_store(s, &goal_id)))
}

#[tauri::command]
pub fn agentos_timeout_policy_set(
  app: AppHandle, goal_id: String, policy: TimeoutPolicy,
) -> Result<TimeoutPolicy, String> {
  let policy = normalize_timeout_policy(&policy)?;
  with_store(&app, |s| {
    let exists: i64 = s.conn.query_row(
      "SELECT COUNT(*) FROM goals WHERE id=?1", params![goal_id], |r| r.get(0),
    ).map_err(|e| e.to_string())?;
    if exists == 0 {
      return Err("目标不存在（先选择目标）".into());
    }
    super::extra::setting_set(s, &format!("node_timeout_policy:{goal_id}"),
      &serde_json::to_string(&policy).unwrap())?;
    s.append_event(&goal_id, "goal.timeout_policy", &format!(
      "run={}s idle={}s onTimeout={}",
      policy.run_timeout_secs, policy.idle_timeout_secs, policy.on_timeout))?;
    Ok(policy)
  })
}

pub fn compensation_prompt_for(
  policy: &TimeoutPolicy, node_title: &str, reason: &str, partial: &str,
) -> String {
  let reason_zh = if reason == "idle" { "流式停滞超时" } else { "总时长超时" };
  if policy.compensation_prompt.trim().is_empty() {
    format!(
      "补偿任务：上游节点「{node_title}」{reason_zh}未完成。请基于已有部分产物\
       补齐该节点应交付的结果，结构完整、可直接供下游使用。\n\n部分产物：\n{}",
      if partial.trim().is_empty() { "（无）" } else { partial })
  } else {
    policy.compensation_prompt
      .replace("{{node}}", node_title)
      .replace("{{reason}}", reason_zh)
      .replace("{{partial}}", partial)
  }
}

/// 超时上报处理（前端 waitReply 判定 run/idle 后调用，也可手动上报）。
/// 返回 {action, nodeId, compensationNodeId?}。
pub fn node_timeout_report_in_store(
  s: &Store, node_id: &str, reason: &str, partial_output: &str,
) -> Result<serde_json::Value, String> {
  if reason != "run" && reason != "idle" {
    return Err(format!("超时原因只能是 run/idle，收到 {reason}"));
  }
  let (goal_id, title, kind, depends_on, provider_id, account_uuid):
    (String, String, String, String, String, String) = s.conn.query_row(
      "SELECT goal_id,title,kind,depends_on,provider_id,account_uuid
       FROM task_nodes WHERE id=?1", params![node_id],
      |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
    ).map_err(|_| "节点不存在".to_string())?;
  let policy = timeout_policy_in_store(s, &goal_id);
  let reason_zh = if reason == "idle" { "流式停滞超时" } else { "总时长超时" };
  let started = now_ms();
  let trace = |status: &str, output: &str| {
    let _ = super::enhance::trace_insert(s, "goal", &goal_id, node_id, &title,
      &kind, status, started, now_ms(), "", output, 0,
      &format!("{reason_zh}（{reason}）"));
  };
  match policy.on_timeout.as_str() {
    "skip" => {
      let output = if partial_output.trim().is_empty() {
        format!("（{reason_zh}，按策略跳过）")
      } else {
        partial_output.to_string()
      };
      s.conn.execute(
        "UPDATE task_nodes SET status='skipped', output=?1 WHERE id=?2",
        params![output, node_id]).map_err(|e| e.to_string())?;
      artifact_save_in_store(s, &goal_id, node_id, "output", &output,
        &format!("{reason_zh}跳过"))?;
      s.append_event(&goal_id, "node.timeout_skipped",
        &format!("{title}：{reason_zh}"))?;
      trace("skipped", &output);
      Ok(serde_json::json!({"action": "skip", "nodeId": node_id,
                            "reason": reason}))
    }
    "compensate" => {
      let comp_id = uuid::Uuid::new_v4().to_string();
      let prompt = compensation_prompt_for(&policy, &title, reason, partial_output);
      s.conn.execute(
        "INSERT INTO task_nodes VALUES(?1,?2,?3,'task',?4,?5,?6,?7,'pending',0,2,'',0)",
        params![comp_id, goal_id, format!("补偿：{title}"), prompt,
                provider_id, account_uuid, depends_on],
      ).map_err(|e| e.to_string())?;
      // 下游依赖改接补偿节点（Saga：失败走补偿分支而非整图失败）
      let nodes = super::load_nodes(s, &goal_id)?;
      for n in &nodes {
        if n.id != node_id && n.depends_on.iter().any(|d| d == node_id) {
          let mut deps: Vec<String> = n.depends_on.iter()
            .map(|d| if d == node_id { comp_id.clone() } else { d.clone() })
            .collect();
          deps.sort();
          deps.dedup();
          s.conn.execute(
            "UPDATE task_nodes SET depends_on=?1 WHERE id=?2",
            params![serde_json::to_string(&deps).unwrap(), n.id],
          ).map_err(|e| e.to_string())?;
        }
      }
      let note = format!("（{reason_zh}，已由补偿节点接管）");
      s.conn.execute(
        "UPDATE task_nodes SET status='compensated', output=?1 WHERE id=?2",
        params![if partial_output.trim().is_empty() { note.clone() }
                else { format!("{partial_output}\n{note}") }, node_id],
      ).map_err(|e| e.to_string())?;
      s.append_event(&goal_id, "node.compensated",
        &format!("{title}：{reason_zh} → 补偿节点"))?;
      trace("compensated", partial_output);
      Ok(serde_json::json!({"action": "compensate", "nodeId": node_id,
                            "compensationNodeId": comp_id, "reason": reason}))
    }
    _ => {
      let output = if partial_output.trim().is_empty() {
        format!("（{reason_zh}，按策略失败）")
      } else {
        partial_output.to_string()
      };
      s.conn.execute(
        "UPDATE task_nodes SET status='failed', output=?1 WHERE id=?2",
        params![output, node_id]).map_err(|e| e.to_string())?;
      s.append_event(&goal_id, "node.timeout_failed",
        &format!("{title}：{reason_zh}"))?;
      trace("failed", &output);
      Ok(serde_json::json!({"action": "fail", "nodeId": node_id,
                            "reason": reason}))
    }
  }
}

#[tauri::command]
pub fn agentos_node_timeout_report(
  app: AppHandle, node_id: String, reason: String, partial_output: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    node_timeout_report_in_store(s, &node_id, &reason, &partial_output)
  })
}

// ---------- 2. 人工反馈 outcome 路由 + 教训学习 ----------
// 借鉴 CrewAI @human_feedback 形态：自由文本反馈归一为
// approve/reject/revise 路由（确定性关键词打分，可显式指定 outcome
// 覆盖）；learn 时把教训蒸馏进长期记忆（scope=feedback）预审后续产物。

const APPROVE_WORDS: &[&str] = &[
  "批准", "同意", "可以发布", "可以上线", "没问题", "满意", "很好",
  "approve", "approved", "lgtm", "ship it",
];
const REJECT_WORDS: &[&str] = &[
  "不通过", "未通过", "没通过", "拒绝", "驳回", "否决", "放弃", "取消这个",
  "不要了", "reject", "rejected",
];
const REVISE_WORDS: &[&str] = &[
  "修改", "调整", "重写", "补充", "改进", "优化", "完善", "不够", "缺少",
  "换个", "再改", "revise", "needs work",
];

fn count_word(text: &str, word: &str) -> usize {
  text.matches(word).count()
}

/// 「通过」单独计数，排除不通过/未通过/没通过（已计入 reject）。
fn count_pass(text: &str) -> usize {
  let total = count_word(text, "通过");
  let neg = count_word(text, "不通过") + count_word(text, "未通过")
    + count_word(text, "没通过");
  total.saturating_sub(neg)
}

/// 反馈归一（纯逻辑）：返回 (outcome, confidence 0-1)。
/// 无命中时默认 revise（带反馈返工是最安全路由），confidence=0。
pub fn classify_feedback(text: &str) -> (String, f64) {
  let lower = text.to_lowercase();
  let approve = APPROVE_WORDS.iter().map(|w| count_word(&lower, w)).sum::<usize>()
    + count_pass(&lower) + count_word(&lower, "ok");
  let reject = REJECT_WORDS.iter().map(|w| count_word(&lower, w)).sum::<usize>();
  let revise = REVISE_WORDS.iter().map(|w| count_word(&lower, w)).sum::<usize>();
  let total = approve + reject + revise;
  if total == 0 {
    return ("revise".into(), 0.0);
  }
  // 平局优先级：reject > revise > approve（保守路由）
  let (outcome, top) = if reject >= revise && reject >= approve {
    ("reject", reject)
  } else if revise >= approve {
    ("revise", revise)
  } else {
    ("approve", approve)
  };
  (outcome.into(), top as f64 / total as f64)
}

/// 教训蒸馏（纯逻辑）：取首句（上限 120 字）加 outcome 前缀。
pub fn distill_lesson(text: &str, outcome: &str) -> String {
  let t = text.trim();
  let first = t.split(['。', '.', '！', '!', '？', '?', '\n'])
    .next().unwrap_or("").trim();
  let sentence: String = if first.is_empty() { t } else { first }
    .chars().take(120).collect();
  format!("[{outcome}] {sentence}")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HumanFeedback {
  pub id: String,
  pub goal_id: String,
  pub node_id: String,
  pub node_title: String,
  pub text: String,
  pub outcome: String,
  pub lesson: String,
  pub created_at_ms: i64,
}

#[allow(clippy::too_many_arguments)]
pub fn feedback_submit_in_store(
  s: &Store, goal_id: &str, node_id: &str, text: &str,
  outcome_override: &str, learn: bool,
) -> Result<serde_json::Value, String> {
  if text.trim().is_empty() {
    return Err("反馈内容不能为空".into());
  }
  if text.chars().count() > 4_000 {
    return Err("反馈超过 4000 字上限".into());
  }
  let (outcome, confidence) = if outcome_override.trim().is_empty() {
    classify_feedback(text)
  } else if matches!(outcome_override, "approve" | "reject" | "revise") {
    (outcome_override.to_string(), 1.0)
  } else {
    return Err(format!(
      "outcome 只能是 approve/reject/revise 或留空自动归一，收到 {outcome_override}"));
  };
  let mut node_title = String::new();
  let mut action = "recorded";
  if !node_id.is_empty() {
    let (node_goal, title, prompt, output): (String, String, String, String) =
      s.conn.query_row(
        "SELECT goal_id,title,prompt,output FROM task_nodes WHERE id=?1",
        params![node_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
      ).map_err(|_| "节点不存在".to_string())?;
    if node_goal != goal_id {
      return Err("节点不属于该目标".into());
    }
    node_title = title;
    match outcome.as_str() {
      "approve" => {
        s.conn.execute(
          "UPDATE task_nodes SET status='done',
             output=CASE WHEN TRIM(output)='' THEN ?1 ELSE output END
           WHERE id=?2",
          params![format!("（人工反馈批准）{text}"), node_id],
        ).map_err(|e| e.to_string())?;
        action = "node_done";
      }
      "reject" => {
        s.conn.execute(
          "UPDATE task_nodes SET status='failed' WHERE id=?1",
          params![node_id]).map_err(|e| e.to_string())?;
        action = "node_failed";
      }
      _ => {
        // revise：回 pending 返工，修订要求追加进 prompt 随重派发带上
        let marker = format!("【人工反馈修订要求】{}", text.trim());
        let new_prompt = if prompt.contains(&marker) {
          prompt.clone()
        } else {
          format!("{prompt}\n\n{marker}")
        };
        s.conn.execute(
          "UPDATE task_nodes SET status='pending', retries=retries+1,
             prompt=?1 WHERE id=?2",
          params![new_prompt, node_id]).map_err(|e| e.to_string())?;
        let _ = output;
        action = "node_rework";
      }
    }
    s.append_event(goal_id, &format!("node.feedback_{outcome}"),
      &format!("{node_title}：{}", text.chars().take(200).collect::<String>()))?;
  }
  let lesson = if learn { distill_lesson(text, &outcome) } else { String::new() };
  let mut memory_id = String::new();
  if learn {
    let m = super::enhance::memory_insert(s, "feedback",
      &format!("反馈教训：{}", if node_title.is_empty() { "目标级" } else { &node_title }),
      &lesson, goal_id)?;
    memory_id = m.id;
  }
  let id = uuid::Uuid::new_v4().to_string();
  s.conn.execute(
    "INSERT INTO human_feedback VALUES(?1,?2,?3,?4,?5,?6,?7)",
    params![id, goal_id, node_id, text, outcome, lesson, now_ms()],
  ).map_err(|e| e.to_string())?;
  Ok(serde_json::json!({
    "id": id, "outcome": outcome, "confidence": confidence,
    "action": action, "lesson": lesson, "memoryId": memory_id,
  }))
}

#[tauri::command]
pub fn agentos_feedback_submit(
  app: AppHandle, goal_id: String, node_id: String, text: String,
  outcome: String, learn: bool,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    feedback_submit_in_store(s, &goal_id, &node_id, &text, &outcome, learn)
  })
}

#[tauri::command]
pub fn agentos_feedback_list(
  app: AppHandle, goal_id: String,
) -> Result<Vec<HumanFeedback>, String> {
  with_store(&app, |s| {
    let mut stmt = s.conn.prepare(
      "SELECT f.id,f.goal_id,f.node_id,COALESCE(n.title,''),f.text,f.outcome,
              f.lesson,f.created_at_ms
       FROM human_feedback f LEFT JOIN task_nodes n ON n.id=f.node_id
       WHERE f.goal_id=?1 ORDER BY f.created_at_ms DESC LIMIT 50",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map(params![goal_id], |r| Ok(HumanFeedback {
      id: r.get(0)?, goal_id: r.get(1)?, node_id: r.get(2)?,
      node_title: r.get(3)?, text: r.get(4)?, outcome: r.get(5)?,
      lesson: r.get(6)?, created_at_ms: r.get(7)?,
    })).map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
  })
}

// ---------- 3. 状态作用域前缀 ----------
// 借鉴 Google ADK session state 前缀形态：无前缀=会话（本目标
// goal_vars）、user:=跨目标用户级、app:=全应用、temp:=单次运行临时
// （可一键清空）。派发 prompt 变量替换合并四层，优先级
// temp > session > user > app；{{name}} 与 {{user:name}} 均可引用。

pub fn parse_scoped_key(key: &str) -> Result<(String, String), String> {
  let key = key.trim();
  let (scope, name) = match key.split_once(':') {
    Some((prefix, rest)) => match prefix {
      "user" | "app" | "temp" => (prefix.to_string(), rest.trim().to_string()),
      "session" => ("session".to_string(), rest.trim().to_string()),
      other => return Err(format!(
        "未知作用域前缀 {other}:（支持 user:/app:/temp:/session: 或无前缀）")),
    },
    None => ("session".to_string(), key.to_string()),
  };
  if name.is_empty() || name.chars().count() > 64
    || name.chars().any(|c| c.is_whitespace() || c == '{' || c == '}' || c == ':')
  {
    return Err(format!("变量名无效：{name}（1-64 字，无空格/花括号/冒号）"));
  }
  Ok((scope, name))
}

fn scoped_storage_key(scope: &str, goal_id: &str) -> String {
  match scope {
    "session" => format!("goal_vars:{goal_id}"),
    "temp" => format!("scoped_vars:temp:{goal_id}"),
    "user" => "scoped_vars:user".into(),
    _ => "scoped_vars:app".into(),
  }
}

fn load_var_map(s: &Store, storage_key: &str) -> HashMap<String, String> {
  super::extra::setting_get(s, storage_key)
    .and_then(|v| serde_json::from_str(&v).ok())
    .unwrap_or_default()
}

fn save_var_map(
  s: &Store, storage_key: &str, map: &HashMap<String, String>,
) -> Result<(), String> {
  super::extra::setting_set(s, storage_key,
    &serde_json::to_string(map).unwrap())
}

/// 写入作用域变量（value 为空 = 删除）。返回 (scope, name)。
pub fn scoped_var_set_in_store(
  s: &Store, goal_id: &str, key: &str, value: &str,
) -> Result<(String, String), String> {
  let (scope, name) = parse_scoped_key(key)?;
  if (scope == "session" || scope == "temp") && goal_id.is_empty() {
    return Err(format!("{scope}: 作用域需要先选择目标"));
  }
  if value.chars().count() > 20_000 {
    return Err("变量值超过 20000 字上限".into());
  }
  let storage = scoped_storage_key(&scope, goal_id);
  let mut map = load_var_map(s, &storage);
  if value.is_empty() {
    map.remove(&name);
  } else {
    if !map.contains_key(&name) && map.len() >= 100 {
      return Err(format!("{scope} 作用域变量超过 100 上限"));
    }
    map.insert(name.clone(), value.to_string());
  }
  save_var_map(s, &storage, &map)?;
  Ok((scope, name))
}

/// 读取：显式前缀只查该层；无前缀按 temp>session>user>app 回退链。
pub fn scoped_var_get_in_store(
  s: &Store, goal_id: &str, key: &str,
) -> Result<Option<String>, String> {
  let (scope, name) = parse_scoped_key(key)?;
  let explicit = key.trim().contains(':');
  let layers: Vec<&str> = if explicit {
    vec![scope.as_str()]
  } else {
    vec!["temp", "session", "user", "app"]
  };
  for layer in layers {
    if let Some(v) = load_var_map(s, &scoped_storage_key(layer, goal_id))
      .get(&name)
    {
      return Ok(Some(v.clone()));
    }
  }
  Ok(None)
}

/// 派发合并视图：低优先级先写、高优先级覆盖；同时保留带前缀键。
pub fn merged_vars(s: &Store, goal_id: &str) -> HashMap<String, String> {
  let mut out = HashMap::new();
  for scope in ["app", "user", "session", "temp"] {
    for (name, value) in load_var_map(s, &scoped_storage_key(scope, goal_id)) {
      if scope != "session" {
        out.insert(format!("{scope}:{name}"), value.clone());
      }
      out.insert(name, value);
    }
  }
  out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopedVar {
  pub key: String,
  pub scope: String,
  pub name: String,
  pub value: String,
  /// 被更高优先级层同名变量遮蔽（{{name}} 实际取到的不是它）。
  pub shadowed: bool,
}

pub fn scoped_vars_list_in_store(
  s: &Store, goal_id: &str,
) -> Vec<ScopedVar> {
  let order = ["temp", "session", "user", "app"];
  let maps: Vec<(&str, HashMap<String, String>)> = order.iter()
    .map(|scope| (*scope, load_var_map(s, &scoped_storage_key(scope, goal_id))))
    .collect();
  let mut out = vec![];
  for (i, (scope, map)) in maps.iter().enumerate() {
    let mut names: Vec<&String> = map.keys().collect();
    names.sort();
    for name in names {
      let shadowed = maps[..i].iter().any(|(_, m)| m.contains_key(name));
      out.push(ScopedVar {
        key: if *scope == "session" { name.clone() }
             else { format!("{scope}:{name}") },
        scope: scope.to_string(),
        name: name.clone(),
        value: map[name].clone(),
        shadowed,
      });
    }
  }
  out
}

#[tauri::command]
pub fn agentos_scoped_var_set(
  app: AppHandle, goal_id: String, key: String, value: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let (scope, name) = scoped_var_set_in_store(s, &goal_id, &key, &value)?;
    Ok(serde_json::json!({"scope": scope, "name": name,
                          "deleted": value.is_empty()}))
  })
}

#[tauri::command]
pub fn agentos_scoped_var_get(
  app: AppHandle, goal_id: String, key: String,
) -> Result<Option<String>, String> {
  with_store(&app, |s| scoped_var_get_in_store(s, &goal_id, &key))
}

#[tauri::command]
pub fn agentos_scoped_vars_list(
  app: AppHandle, goal_id: String,
) -> Result<Vec<ScopedVar>, String> {
  with_store(&app, |s| Ok(scoped_vars_list_in_store(s, &goal_id)))
}

/// 清空本目标 temp: 临时变量（单次运行结束语义），返回删除条数。
#[tauri::command]
pub fn agentos_scoped_vars_clear_temp(
  app: AppHandle, goal_id: String,
) -> Result<usize, String> {
  with_store(&app, |s| {
    let storage = scoped_storage_key("temp", &goal_id);
    let count = load_var_map(s, &storage).len();
    s.conn.execute(
      "DELETE FROM agentos_settings WHERE key=?1", params![storage],
    ).map_err(|e| e.to_string())?;
    Ok(count)
  })
}

// ---------- 4. Artifacts 版本化 ----------
// 借鉴 Google ADK Artifacts 形态：同一 (目标,节点,名称) 产物多版本
// 保存而非覆盖，可列版本、对比 diff、回滚（回滚生成新版本，不删历史）。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactVersion {
  pub id: String,
  pub goal_id: String,
  pub node_id: String,
  pub node_title: String,
  pub name: String,
  pub version: i64,
  pub content: String,
  pub note: String,
  pub chars: usize,
  pub created_at_ms: i64,
}

pub fn artifact_save_in_store(
  s: &Store, goal_id: &str, node_id: &str, name: &str,
  content: &str, note: &str,
) -> Result<ArtifactVersion, String> {
  let name = if name.trim().is_empty() { "output" } else { name.trim() };
  if name.chars().count() > 64 {
    return Err("产物名称超过 64 字上限".into());
  }
  if content.chars().count() > 200_000 {
    return Err("产物内容超过 200000 字上限".into());
  }
  let version: i64 = s.conn.query_row(
    "SELECT COALESCE(MAX(version),0)+1 FROM artifacts
     WHERE goal_id=?1 AND node_id=?2 AND name=?3",
    params![goal_id, node_id, name], |r| r.get(0),
  ).map_err(|e| e.to_string())?;
  let id = uuid::Uuid::new_v4().to_string();
  let created = now_ms();
  s.conn.execute(
    "INSERT INTO artifacts(id,goal_id,node_id,name,content,created_at_ms,version,note)
     VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
    params![id, goal_id, node_id, name, content, created, version, note],
  ).map_err(|e| e.to_string())?;
  let node_title: String = s.conn.query_row(
    "SELECT title FROM task_nodes WHERE id=?1", params![node_id], |r| r.get(0),
  ).unwrap_or_default();
  Ok(ArtifactVersion {
    id, goal_id: goal_id.into(), node_id: node_id.into(), node_title,
    name: name.into(), version, content: content.into(), note: note.into(),
    chars: content.chars().count(), created_at_ms: created,
  })
}

fn load_artifacts(
  s: &Store, goal_id: &str, node_id: Option<&str>, name: Option<&str>,
) -> Result<Vec<ArtifactVersion>, String> {
  let mut stmt = s.conn.prepare(
    "SELECT a.id,a.goal_id,a.node_id,COALESCE(n.title,''),a.name,a.version,
            a.content,a.note,a.created_at_ms
     FROM artifacts a LEFT JOIN task_nodes n ON n.id=a.node_id
     WHERE a.goal_id=?1 AND (?2 IS NULL OR a.node_id=?2)
       AND (?3 IS NULL OR a.name=?3)
     ORDER BY a.node_id,a.name,a.version DESC,a.created_at_ms DESC LIMIT 500",
  ).map_err(|e| e.to_string())?;
  let rows = stmt.query_map(params![goal_id, node_id, name], |r| {
    let content: String = r.get(6)?;
    Ok(ArtifactVersion {
      id: r.get(0)?, goal_id: r.get(1)?, node_id: r.get(2)?,
      node_title: r.get(3)?, name: r.get(4)?, version: r.get(5)?,
      chars: content.chars().count(), content, note: r.get(7)?,
      created_at_ms: r.get(8)?,
    })
  }).map_err(|e| e.to_string())?;
  rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn agentos_artifact_save(
  app: AppHandle, goal_id: String, node_id: String, name: String,
  content: String, note: String,
) -> Result<ArtifactVersion, String> {
  with_store(&app, |s| {
    artifact_save_in_store(s, &goal_id, &node_id, &name, &content, &note)
  })
}

/// 每组 (节点,名称) 最新版 + 版本总数。
#[tauri::command]
pub fn agentos_artifact_list(
  app: AppHandle, goal_id: String,
) -> Result<Vec<serde_json::Value>, String> {
  with_store(&app, |s| {
    let all = load_artifacts(s, &goal_id, None, None)?;
    let mut seen: HashMap<(String, String), usize> = HashMap::new();
    let mut out = vec![];
    for a in &all {
      let key = (a.node_id.clone(), a.name.clone());
      let count = seen.entry(key).or_insert(0);
      *count += 1;
      if *count == 1 {
        out.push(serde_json::json!({
          "nodeId": a.node_id, "nodeTitle": a.node_title, "name": a.name,
          "latestVersion": a.version, "note": a.note, "chars": a.chars,
          "preview": a.content.chars().take(200).collect::<String>(),
          "createdAtMs": a.created_at_ms, "versions": 0,
        }));
      }
    }
    for item in &mut out {
      let key = (item["nodeId"].as_str().unwrap_or("").to_string(),
                 item["name"].as_str().unwrap_or("").to_string());
      item["versions"] = serde_json::json!(seen.get(&key).copied().unwrap_or(0));
    }
    Ok(out)
  })
}

#[tauri::command]
pub fn agentos_artifact_versions(
  app: AppHandle, goal_id: String, node_id: String, name: String,
) -> Result<Vec<ArtifactVersion>, String> {
  with_store(&app, |s| load_artifacts(s, &goal_id, Some(&node_id), Some(&name)))
}

/// 回滚 = 以旧版内容生成新版本（历史不删）；name=output 时同步节点产物。
#[tauri::command]
pub fn agentos_artifact_rollback(
  app: AppHandle, goal_id: String, node_id: String, name: String,
  version: i64,
) -> Result<ArtifactVersion, String> {
  with_store(&app, |s| {
    let content: String = s.conn.query_row(
      "SELECT content FROM artifacts
       WHERE goal_id=?1 AND node_id=?2 AND name=?3 AND version=?4",
      params![goal_id, node_id, name, version], |r| r.get(0),
    ).map_err(|_| format!("产物 {name} v{version} 不存在"))?;
    let saved = artifact_save_in_store(s, &goal_id, &node_id, &name, &content,
      &format!("回滚自 v{version}"))?;
    if name == "output" && !node_id.is_empty() {
      s.conn.execute(
        "UPDATE task_nodes SET output=?1 WHERE id=?2",
        params![content, node_id]).map_err(|e| e.to_string())?;
    }
    s.append_event(&goal_id, "artifact.rollback",
      &format!("{name} v{version} → v{}", saved.version))?;
    Ok(saved)
  })
}

/// 行级 diff 摘要（纯逻辑，多重集计数，不做 LCS）。
pub fn diff_summary(old: &str, new: &str) -> serde_json::Value {
  let mut old_counts: HashMap<&str, usize> = HashMap::new();
  for line in old.lines() {
    *old_counts.entry(line).or_insert(0) += 1;
  }
  let mut added: Vec<String> = vec![];
  for line in new.lines() {
    match old_counts.get_mut(line) {
      Some(n) if *n > 0 => *n -= 1,
      _ => added.push(line.to_string()),
    }
  }
  let mut new_counts: HashMap<&str, usize> = HashMap::new();
  for line in new.lines() {
    *new_counts.entry(line).or_insert(0) += 1;
  }
  let mut removed: Vec<String> = vec![];
  for line in old.lines() {
    match new_counts.get_mut(line) {
      Some(n) if *n > 0 => *n -= 1,
      _ => removed.push(line.to_string()),
    }
  }
  serde_json::json!({
    "added": added.len(), "removed": removed.len(),
    "addedLines": added.iter().take(10).cloned().collect::<Vec<_>>(),
    "removedLines": removed.iter().take(10).cloned().collect::<Vec<_>>(),
    "fromChars": old.chars().count(), "toChars": new.chars().count(),
  })
}

#[tauri::command]
pub fn agentos_artifact_diff(
  app: AppHandle, goal_id: String, node_id: String, name: String,
  from_version: i64, to_version: i64,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let get = |v: i64| -> Result<String, String> {
      s.conn.query_row(
        "SELECT content FROM artifacts
         WHERE goal_id=?1 AND node_id=?2 AND name=?3 AND version=?4",
        params![goal_id, node_id, name, v], |r| r.get(0),
      ).map_err(|_| format!("产物 {name} v{v} 不存在"))
    };
    let mut out = diff_summary(&get(from_version)?, &get(to_version)?);
    out["fromVersion"] = serde_json::json!(from_version);
    out["toVersion"] = serde_json::json!(to_version);
    Ok(out)
  })
}

// ---------- 5. OpenTelemetry trace 导出 ----------
// 借鉴 Dify/Langfuse OTel 导出形态：node_traces → OTLP JSON
// （resourceSpans/scopeSpans/spans，traceId 32hex、spanId 16hex、
// 时间 unix nano 字符串、status code 1=OK/2=Error），根 span 为
// 目标/画布、子 span 为节点；内容脱敏。可复制 JSON 或 POST 到
// OTLP HTTP 端点（/v1/traces，鉴权只走 credential: 引用）。

fn kv_str(key: &str, value: &str) -> serde_json::Value {
  serde_json::json!({"key": key, "value": {"stringValue": value}})
}
fn kv_int(key: &str, value: i64) -> serde_json::Value {
  serde_json::json!({"key": key, "value": {"intValue": value.to_string()}})
}

pub fn otel_trace_id(owner_id: &str) -> String {
  sha256_hex(&format!("agentos-trace:{owner_id}"))[..32].to_string()
}
fn otel_span_id(seed: &str) -> String {
  sha256_hex(&format!("agentos-span:{seed}"))[..16].to_string()
}

/// traces → OTLP JSON（纯逻辑）。
pub fn traces_to_otlp(
  scope: &str, owner_id: &str, title: &str, status: &str,
  traces: &[NodeTrace],
) -> serde_json::Value {
  let trace_id = otel_trace_id(owner_id);
  let root_id = otel_span_id(&format!("root:{owner_id}"));
  let mut sorted: Vec<&NodeTrace> = traces.iter().collect();
  sorted.sort_by_key(|t| t.started_at_ms);
  let start_ms = sorted.first().map(|t| t.started_at_ms).unwrap_or(0);
  let end_ms = sorted.iter()
    .map(|t| if t.finished_at_ms > 0 { t.finished_at_ms }
             else { t.started_at_ms + t.duration_ms })
    .max().unwrap_or(start_ms);
  let nano = |ms: i64| (ms.max(0) as i128 * 1_000_000).to_string();
  let mut spans = vec![serde_json::json!({
    "traceId": trace_id, "spanId": root_id,
    "name": format!("agentos.{scope} {}", redact_text(title)),
    "kind": 1,
    "startTimeUnixNano": nano(start_ms), "endTimeUnixNano": nano(end_ms),
    "attributes": [
      kv_str("agentos.scope", scope),
      kv_str("agentos.status", status),
      kv_int("agentos.node_count", sorted.len() as i64),
    ],
    "status": if status == "failed" {
      serde_json::json!({"code": 2, "message": "run failed"})
    } else {
      serde_json::json!({"code": 1})
    },
  })];
  for t in &sorted {
    let finished = if t.finished_at_ms > 0 { t.finished_at_ms }
                   else { t.started_at_ms + t.duration_ms };
    let failed = t.status == "failed";
    let mut span = serde_json::json!({
      "traceId": trace_id,
      "spanId": otel_span_id(&format!("{}:{}", owner_id, t.id)),
      "parentSpanId": root_id,
      "name": redact_text(if t.node_title.is_empty() { &t.kind }
                           else { &t.node_title }),
      "kind": 1,
      "startTimeUnixNano": nano(t.started_at_ms),
      "endTimeUnixNano": nano(finished.max(t.started_at_ms)),
      "attributes": [
        kv_str("agentos.node.kind", &t.kind),
        kv_str("agentos.node.status", &t.status),
        kv_int("agentos.node.retries", t.retries),
        kv_int("agentos.node.duration_ms", t.duration_ms),
        kv_str("agentos.input_summary",
               &redact_text(&t.input_summary.chars().take(300).collect::<String>())),
        kv_str("agentos.output_summary",
               &redact_text(&t.output_summary.chars().take(300).collect::<String>())),
      ],
      "status": if failed {
        serde_json::json!({"code": 2,
                           "message": redact_text(&t.error)})
      } else {
        serde_json::json!({"code": 1})
      },
    });
    if failed && !t.error.is_empty() {
      span["events"] = serde_json::json!([{
        "name": "exception",
        "timeUnixNano": nano(finished.max(t.started_at_ms)),
        "attributes": [kv_str("exception.message", &redact_text(&t.error))],
      }]);
    }
    spans.push(span);
  }
  serde_json::json!({
    "resourceSpans": [{
      "resource": {"attributes": [
        kv_str("service.name", "AgentOS"),
        kv_str("telemetry.sdk.name", "agentos-export"),
        kv_str("telemetry.sdk.language", "rust"),
      ]},
      "scopeSpans": [{
        "scope": {"name": "agentos.round7", "version": "1"},
        "spans": spans,
      }],
    }],
  })
}

fn load_otel_payload(
  s: &Store, scope: &str, owner_id: &str,
) -> Result<serde_json::Value, String> {
  let (title, status): (String, String) = match scope {
    "goal" => s.conn.query_row(
      "SELECT title,status FROM goals WHERE id=?1", params![owner_id],
      |r| Ok((r.get(0)?, r.get(1)?)),
    ).map_err(|_| "目标不存在（先选择目标）".to_string())?,
    "canvas" => {
      let title: String = s.conn.query_row(
        "SELECT title FROM canvas_projects WHERE id=?1", params![owner_id],
        |r| r.get(0),
      ).map_err(|_| "画布不存在".to_string())?;
      let status: String = s.conn.query_row(
        "SELECT status FROM canvas_runs WHERE project_id=?1
         ORDER BY started_at_ms DESC LIMIT 1", params![owner_id], |r| r.get(0),
      ).unwrap_or_else(|_| "planned".into());
      (title, status)
    }
    other => return Err(format!("scope 只能是 goal/canvas，收到 {other}")),
  };
  let mut stmt = s.conn.prepare(
    "SELECT id,scope,owner_id,node_id,node_title,kind,status,started_at_ms,
     finished_at_ms,duration_ms,input_summary,output_summary,retries,error
     FROM node_traces WHERE scope=?1 AND owner_id=?2
     ORDER BY started_at_ms LIMIT 500",
  ).map_err(|e| e.to_string())?;
  let mut traces: Vec<NodeTrace> = stmt.query_map(params![scope, owner_id], |r| {
    Ok(NodeTrace {
      id: r.get(0)?, scope: r.get(1)?, owner_id: r.get(2)?,
      node_id: r.get(3)?, node_title: r.get(4)?, kind: r.get(5)?,
      status: r.get(6)?, started_at_ms: r.get(7)?,
      finished_at_ms: r.get(8)?, duration_ms: r.get(9)?,
      input_summary: r.get(10)?, output_summary: r.get(11)?,
      retries: r.get(12)?, error: r.get(13)?, source: "recorded".into(),
    })
  }).map_err(|e| e.to_string())?
    .collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?;
  if scope == "goal" && traces.is_empty() {
    let events = s.list_events(owner_id, 0)?;
    traces = super::enhance::traces_from_events(owner_id, &events);
  }
  Ok(traces_to_otlp(scope, owner_id, &title, &status, &traces))
}

/// OTLP JSON 导出：{traceId, spanCount, payload}。
#[tauri::command]
pub fn agentos_otel_export(
  app: AppHandle, scope: String, owner_id: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let payload = load_otel_payload(s, &scope, &owner_id)?;
    let span_count = payload["resourceSpans"][0]["scopeSpans"][0]["spans"]
      .as_array().map(|a| a.len()).unwrap_or(0);
    Ok(serde_json::json!({
      "traceId": otel_trace_id(&owner_id),
      "spanCount": span_count,
      "payload": payload,
    }))
  })
}

/// OTLP HTTP 端点归一（纯逻辑）：base 自动补 /v1/traces。
pub fn otlp_endpoint_url(endpoint: &str) -> Result<String, String> {
  let e = endpoint.trim().trim_end_matches('/');
  if !(e.starts_with("http://") || e.starts_with("https://")) {
    return Err("OTLP 端点需以 http:// 或 https:// 开头".into());
  }
  if e.ends_with("/v1/traces") {
    Ok(e.to_string())
  } else {
    Ok(format!("{e}/v1/traces"))
  }
}

/// POST OTLP JSON 到外部观测平台（Langfuse/Phoenix/Collector 等），
/// 鉴权只走 credential: 引用，记 tool_audit。
#[tauri::command]
pub async fn agentos_otel_push(
  app: AppHandle, scope: String, owner_id: String,
  endpoint: String, credential_ref: String,
) -> Result<serde_json::Value, String> {
  let url = otlp_endpoint_url(&endpoint)?;
  let payload = with_store(&app, |s| load_otel_payload(s, &scope, &owner_id))?;
  let span_count = payload["resourceSpans"][0]["scopeSpans"][0]["spans"]
    .as_array().map(|a| a.len()).unwrap_or(0);
  let bearer = super::round5::resolve_credential_ref(&app, &credential_ref)?;
  let client = reqwest::Client::builder()
    .timeout(std::time::Duration::from_secs(30))
    .build().map_err(|e| e.to_string())?;
  let mut req = client.post(&url).json(&payload);
  if let Some(token) = &bearer {
    req = req.bearer_auth(token);
  }
  let result = req.send().await;
  let (ok, detail) = match result {
    Ok(resp) => {
      let status = resp.status();
      let body = resp.text().await.unwrap_or_default();
      (status.is_success(),
       format!("HTTP {status} {}", body.chars().take(200).collect::<String>()))
    }
    Err(e) => (false, e.to_string()),
  };
  let _ = with_store(&app, |s| {
    s.conn.execute(
      "INSERT INTO tool_audit VALUES(?1,?2,?3,?4,?5)",
      params![uuid::Uuid::new_v4().to_string(), "otel_push",
              format!("{url} spans={span_count} {detail}")
                .chars().take(500).collect::<String>(),
              ok as i64, now_ms()],
    ).map_err(|e| e.to_string())?;
    Ok(())
  });
  if ok {
    Ok(serde_json::json!({"ok": true, "endpoint": url,
                          "spanCount": span_count, "detail": detail}))
  } else {
    Err(format!("OTLP 推送失败：{detail}"))
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn seed_goal(s: &Store) -> (String, String, String) {
    // goal + 节点 a → b（b 依赖 a）
    s.conn.execute(
      "INSERT INTO goals VALUES('g1','目标','输入','peer','running',0,0,1)",
      []).unwrap();
    s.conn.execute(
      "INSERT INTO task_nodes VALUES('a','g1','分析','task','做分析','','','[]','running',0,2,'',0)",
      []).unwrap();
    s.conn.execute(
      "INSERT INTO task_nodes VALUES('b','g1','报告','task','写报告','','','[\"a\"]','pending',0,2,'',0)",
      []).unwrap();
    ("g1".into(), "a".into(), "b".into())
  }

  fn set_policy(s: &Store, on_timeout: &str) {
    let p = TimeoutPolicy { run_timeout_secs: 60, idle_timeout_secs: 30,
      on_timeout: on_timeout.into(), compensation_prompt: String::new() };
    super::super::extra::setting_set(s, "node_timeout_policy:g1",
      &serde_json::to_string(&p).unwrap()).unwrap();
  }

  #[test]
  fn timeout_dual_strategy_classify() {
    let p = TimeoutPolicy { run_timeout_secs: 60, idle_timeout_secs: 30,
      on_timeout: "compensate".into(), compensation_prompt: String::new() };
    assert_eq!(classify_timeout(59, 29, &p), None);
    assert_eq!(classify_timeout(59, 30, &p), Some("idle"));
    assert_eq!(classify_timeout(60, 0, &p), Some("run"));
    assert_eq!(classify_timeout(999, 999, &TimeoutPolicy::default()), None);
    assert!(normalize_timeout_policy(&TimeoutPolicy {
      on_timeout: "retry".into(), ..Default::default() }).is_err());
    assert!(compensation_prompt_for(&p, "分析", "idle", "半成品")
      .contains("流式停滞超时"));
  }

  #[test]
  fn timeout_compensate_rewires_downstream() {
    let s = Store::open_memory().unwrap();
    seed_goal(&s);
    set_policy(&s, "compensate");
    let out = node_timeout_report_in_store(&s, "a", "idle", "部分结论").unwrap();
    assert_eq!(out["action"], "compensate");
    let comp = out["compensationNodeId"].as_str().unwrap().to_string();
    let nodes = super::super::load_nodes(&s, "g1").unwrap();
    let a = nodes.iter().find(|n| n.id == "a").unwrap();
    assert_eq!(a.status, "compensated");
    let b = nodes.iter().find(|n| n.id == "b").unwrap();
    assert_eq!(b.depends_on, vec![comp.clone()]);
    // 补偿节点完成 → b ready；compensated 依赖也视为满足
    s.conn.execute("UPDATE task_nodes SET status='done' WHERE id=?1",
      params![comp]).unwrap();
    let nodes = super::super::load_nodes(&s, "g1").unwrap();
    assert_eq!(super::super::ready_node_ids(&nodes).unwrap(),
               vec!["b".to_string()]);
    // skip / fail 策略
    set_policy(&s, "skip");
    let out = node_timeout_report_in_store(&s, "b", "run", "").unwrap();
    assert_eq!(out["action"], "skip");
    let nodes = super::super::load_nodes(&s, "g1").unwrap();
    assert_eq!(nodes.iter().find(|n| n.id == "b").unwrap().status, "skipped");
    assert!(node_timeout_report_in_store(&s, "b", "bogus", "").is_err());
  }

  #[test]
  fn feedback_classify_and_route() {
    assert_eq!(classify_feedback("很好，通过，可以发布").0, "approve");
    assert_eq!(classify_feedback("不通过，数据有问题").0, "reject");
    assert_eq!(classify_feedback("请补充数据并调整结构").0, "revise");
    let (outcome, conf) = classify_feedback("嗯");
    assert_eq!(outcome, "revise");
    assert_eq!(conf, 0.0);
    assert!(distill_lesson("数据太旧。需要更新到今年", "revise")
      .starts_with("[revise] 数据太旧"));

    let s = Store::open_memory().unwrap();
    seed_goal(&s);
    // revise 返工 + 教训学习
    let out = feedback_submit_in_store(&s, "g1", "a",
      "请补充最新数据，结构也要调整", "", true).unwrap();
    assert_eq!(out["outcome"], "revise");
    assert_eq!(out["action"], "node_rework");
    assert!(!out["memoryId"].as_str().unwrap().is_empty());
    let nodes = super::super::load_nodes(&s, "g1").unwrap();
    let a = nodes.iter().find(|n| n.id == "a").unwrap();
    assert_eq!(a.status, "pending");
    assert_eq!(a.retries, 1);
    assert!(a.prompt.contains("【人工反馈修订要求】"));
    let mem: i64 = s.conn.query_row(
      "SELECT COUNT(*) FROM memories WHERE scope='feedback'", [], |r| r.get(0))
      .unwrap();
    assert_eq!(mem, 1);
    // 显式 approve 覆盖文本归一
    let out = feedback_submit_in_store(&s, "g1", "a", "随便", "approve", false)
      .unwrap();
    assert_eq!(out["action"], "node_done");
    assert!(feedback_submit_in_store(&s, "g1", "a", "x", "maybe", false).is_err());
    assert!(feedback_submit_in_store(&s, "g1", "", "  ", "", false).is_err());
  }

  #[test]
  fn scoped_vars_precedence_and_temp() {
    let s = Store::open_memory().unwrap();
    seed_goal(&s);
    assert_eq!(parse_scoped_key("user:风格").unwrap(),
               ("user".into(), "风格".into()));
    assert_eq!(parse_scoped_key("topic").unwrap(),
               ("session".into(), "topic".into()));
    assert!(parse_scoped_key("global:x").is_err());
    assert!(parse_scoped_key("user:").is_err());
    scoped_var_set_in_store(&s, "g1", "app:风格", "正式").unwrap();
    scoped_var_set_in_store(&s, "g1", "user:风格", "口语").unwrap();
    scoped_var_set_in_store(&s, "g1", "风格", "学术").unwrap();
    scoped_var_set_in_store(&s, "g1", "temp:风格", "临时").unwrap();
    // 无前缀回退链 temp 最高；显式前缀只查该层
    assert_eq!(scoped_var_get_in_store(&s, "g1", "风格").unwrap().unwrap(),
               "临时");
    assert_eq!(scoped_var_get_in_store(&s, "g1", "user:风格").unwrap().unwrap(),
               "口语");
    // 跨目标：user/app 可见，session/temp 不可见
    assert_eq!(scoped_var_get_in_store(&s, "g2", "风格").unwrap().unwrap(),
               "口语");
    let merged = merged_vars(&s, "g1");
    assert_eq!(merged["风格"], "临时");
    assert_eq!(merged["app:风格"], "正式");
    let list = scoped_vars_list_in_store(&s, "g1");
    assert_eq!(list.len(), 4);
    assert!(list.iter().find(|v| v.scope == "app").unwrap().shadowed);
    assert!(!list.iter().find(|v| v.scope == "temp").unwrap().shadowed);
    // 删除与 temp 清空
    scoped_var_set_in_store(&s, "g1", "temp:风格", "").unwrap();
    assert_eq!(scoped_var_get_in_store(&s, "g1", "风格").unwrap().unwrap(),
               "学术");
  }

  #[test]
  fn artifact_versions_rollback_diff() {
    let s = Store::open_memory().unwrap();
    seed_goal(&s);
    let v1 = artifact_save_in_store(&s, "g1", "a", "output",
      "结论一\n数据A", "首版").unwrap();
    let v2 = artifact_save_in_store(&s, "g1", "a", "output",
      "结论二\n数据A\n数据B", "修订").unwrap();
    assert_eq!((v1.version, v2.version), (1, 2));
    let versions = load_artifacts(&s, "g1", Some("a"), Some("output")).unwrap();
    assert_eq!(versions.len(), 2);
    assert_eq!(versions[0].version, 2);
    let d = diff_summary(&v1.content, &v2.content);
    assert_eq!(d["added"], 2);
    assert_eq!(d["removed"], 1);
    // 回滚生成 v3 且同步节点 output
    let content: String = s.conn.query_row(
      "SELECT content FROM artifacts WHERE goal_id='g1' AND node_id='a'
       AND name='output' AND version=1", [], |r| r.get(0)).unwrap();
    let v3 = artifact_save_in_store(&s, "g1", "a", "output", &content,
      "回滚自 v1").unwrap();
    assert_eq!(v3.version, 3);
    assert_eq!(v3.content, v1.content);
  }

  #[test]
  fn otlp_export_structure_and_redact() {
    let trace = NodeTrace {
      id: "t1".into(), scope: "goal".into(), owner_id: "g1".into(),
      node_id: "a".into(), node_title: "分析".into(), kind: "task".into(),
      status: "failed".into(), started_at_ms: 1_000, finished_at_ms: 2_500,
      duration_ms: 1_500, input_summary: "key sk-1234567890abcdef".into(),
      output_summary: String::new(), retries: 1, error: "超时".into(),
      source: "recorded".into(),
    };
    let payload = traces_to_otlp("goal", "g1", "目标", "failed", &[trace]);
    let spans = payload["resourceSpans"][0]["scopeSpans"][0]["spans"]
      .as_array().unwrap();
    assert_eq!(spans.len(), 2);
    assert_eq!(spans[0]["traceId"].as_str().unwrap().len(), 32);
    assert_eq!(spans[1]["spanId"].as_str().unwrap().len(), 16);
    assert_eq!(spans[1]["parentSpanId"], spans[0]["spanId"]);
    assert_eq!(spans[1]["startTimeUnixNano"], "1000000000");
    assert_eq!(spans[1]["status"]["code"], 2);
    assert_eq!(spans[1]["events"][0]["name"], "exception");
    let text = payload.to_string();
    assert!(!text.contains("sk-1234567890abcdef"));
    assert_eq!(otlp_endpoint_url("http://localhost:4318").unwrap(),
               "http://localhost:4318/v1/traces");
    assert_eq!(otlp_endpoint_url("https://x.example/v1/traces/").unwrap(),
               "https://x.example/v1/traces");
    assert!(otlp_endpoint_url("ftp://x").is_err());
  }
}
