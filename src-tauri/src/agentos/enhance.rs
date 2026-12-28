//! 能力增强（2026-12-24）：账号池故障转移、指挥官拆解、长期记忆、
//! 沙箱工具、运行报告、画布版本、定时/触发日志。设计见 docs/能力增强设计.md。
use super::store::{now_ms, Goal, Store, TaskNode};
use super::{cosine, load_nodes, ready_node_ids, term_freq, with_store};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use tauri::{AppHandle, Manager};

// ---------- 1. 账号池 ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PoolAccount {
  pub id: String,
  pub provider_id: String,
  pub account_uuid: String,
  pub label: String,
  pub enabled: bool,
  pub fail_count: i64,
  pub cooldown_until_ms: i64,
  pub last_ok_ms: i64,
  pub last_fail_ms: i64,
  pub note: String,
}

/// 纯逻辑选号：跳过禁用/冷却/排除；last_ok 最旧优先（轮询均衡），
/// 从未成功（0）最优先。
#[cfg(test)]
pub fn pick_account<'a>(
  pool: &'a [PoolAccount],
  now: i64,
  exclude: &HashSet<String>,
) -> Option<&'a PoolAccount> {
  pool
    .iter()
    .filter(|a| a.enabled && a.cooldown_until_ms <= now && !exclude.contains(&a.id)
      && !is_ineligible_note(&a.note))
    .min_by_key(|a| a.last_ok_ms)
}

/// 协议派发资格失败（Ineligible user 等）：不是临时故障，短冷却后
/// 自动换账号又会切回来重蹈覆辙（模板 v5 重跑实测）。标记后长冷却，
/// 前端候选过滤按 note 标记排除，直到用户在账号池手动开关清除标记；
/// 只影响协议派发候选，网页模式不受影响，不绕过风控。
pub fn is_ineligible_note(note: &str) -> bool {
  let n = note.to_ascii_lowercase();
  n.contains("ineligible") || note.contains("不符合资格") || note.contains("无资格")
}

/// 失败冷却分钟数：2^fail 封顶 30。
pub fn cooldown_minutes(fail_count: i64) -> i64 {
  let f = fail_count.clamp(1, 5);
  (1i64 << f).min(30)
}

fn load_pool(s: &Store) -> Result<Vec<PoolAccount>, String> {
  let mut stmt = s.conn.prepare(
    "SELECT id,provider_id,account_uuid,label,enabled,fail_count,cooldown_until_ms,last_ok_ms,last_fail_ms,note FROM account_pool ORDER BY provider_id,label",
  ).map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| {
    Ok(PoolAccount {
      id: r.get(0)?, provider_id: r.get(1)?, account_uuid: r.get(2)?,
      label: r.get(3)?, enabled: r.get::<_, i64>(4)? != 0, fail_count: r.get(5)?,
      cooldown_until_ms: r.get(6)?, last_ok_ms: r.get(7)?, last_fail_ms: r.get(8)?,
      note: r.get(9)?,
    })
  }).map_err(|e| e.to_string())?;
  rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn agentos_pool_list(app: AppHandle) -> Result<Vec<PoolAccount>, String> {
  with_store(&app, load_pool)
}

#[tauri::command]
pub fn agentos_pool_add(
  app: AppHandle,
  provider_id: String,
  account_uuid: String,
  label: String,
) -> Result<PoolAccount, String> {
  if provider_id.trim().is_empty() || account_uuid.trim().is_empty() {
    return Err("providerId 与账号 uuid 不能为空".into());
  }
  with_store(&app, |s| {
    let acc = PoolAccount {
      id: uuid::Uuid::new_v4().to_string(),
      provider_id,
      account_uuid,
      label,
      enabled: true,
      fail_count: 0,
      cooldown_until_ms: 0,
      last_ok_ms: 0,
      last_fail_ms: 0,
      note: String::new(),
    };
    s.conn.execute(
      "INSERT INTO account_pool VALUES(?1,?2,?3,?4,1,0,0,0,0,'')",
      params![acc.id, acc.provider_id, acc.account_uuid, acc.label],
    ).map_err(|e| e.to_string())?;
    Ok(acc)
  })
}

#[tauri::command]
pub fn agentos_pool_remove(app: AppHandle, id: String) -> Result<(), String> {
  with_store(&app, |s| {
    s.conn.execute("DELETE FROM account_pool WHERE id=?1", params![id])
      .map_err(|e| e.to_string())?;
    Ok(())
  })
}

#[tauri::command]
pub fn agentos_pool_toggle(app: AppHandle, id: String, enabled: bool) -> Result<(), String> {
  with_store(&app, |s| {
    s.conn.execute(
      "UPDATE account_pool SET enabled=?1, cooldown_until_ms=0, fail_count=0 WHERE id=?2",
      params![enabled as i64, id],
    ).map_err(|e| e.to_string())?;
    Ok(())
  })
}

/// 前端每次派发尝试后上报：成功清零并记 last_ok；失败累加并指数冷却。
#[tauri::command]
pub fn agentos_pool_report(app: AppHandle, id: String, ok: bool, note: String) -> Result<(), String> {
  with_store(&app, |s| {
    let now = now_ms();
    if ok {
      s.conn.execute(
        "UPDATE account_pool SET fail_count=0, cooldown_until_ms=0, last_ok_ms=?1, note='' WHERE id=?2",
        params![now, id],
      ).map_err(|e| e.to_string())?;
    } else {
      let fails: i64 = s.conn.query_row(
        "SELECT fail_count FROM account_pool WHERE id=?1", params![id], |r| r.get(0),
      ).unwrap_or(0) + 1;
      // 资格失败长冷却 7 天 + note 标记（前端据此排除候选，手动开关可清除）
      let until = if is_ineligible_note(&note) {
        now + 7 * 24 * 60 * 60_000
      } else {
        now + cooldown_minutes(fails) * 60_000
      };
      s.conn.execute(
        "UPDATE account_pool SET fail_count=?1, cooldown_until_ms=?2, last_fail_ms=?3, note=?4 WHERE id=?5",
        params![fails, until, now, note.chars().take(300).collect::<String>(), id],
      ).map_err(|e| e.to_string())?;
    }
    Ok(())
  })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DispatchPolicy {
  pub timeout_secs: i64,
  pub max_concurrency: i64,
  pub max_attempts: i64, // 0 = 池大小
}

impl Default for DispatchPolicy {
  fn default() -> Self {
    Self { timeout_secs: 360, max_concurrency: 3, max_attempts: 0 }
  }
}

fn get_setting(s: &Store, key: &str) -> Option<String> {
  s.conn.query_row(
    "SELECT value FROM agentos_settings WHERE key=?1", params![key], |r| r.get(0),
  ).ok()
}

fn set_setting(s: &Store, key: &str, value: &str) -> Result<(), String> {
  s.conn.execute(
    "INSERT INTO agentos_settings VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=?2",
    params![key, value],
  ).map_err(|e| e.to_string())?;
  Ok(())
}

#[tauri::command]
pub fn agentos_dispatch_policy_get(app: AppHandle) -> Result<DispatchPolicy, String> {
  with_store(&app, |s| {
    Ok(get_setting(s, "dispatch_policy")
      .and_then(|v| serde_json::from_str(&v).ok())
      .unwrap_or_default())
  })
}

#[tauri::command]
pub fn agentos_dispatch_policy_set(app: AppHandle, policy: DispatchPolicy) -> Result<(), String> {
  let p = DispatchPolicy {
    timeout_secs: policy.timeout_secs.clamp(30, 3600),
    max_concurrency: policy.max_concurrency.clamp(1, 16),
    max_attempts: policy.max_attempts.clamp(0, 32),
  };
  with_store(&app, |s| {
    set_setting(s, "dispatch_policy", &serde_json::to_string(&p).unwrap())
  })
}

// ---------- 2. 指挥官拆解 ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanNode {
  pub key: String,
  pub title: String,
  #[serde(default = "default_kind")]
  pub kind: String,
  pub prompt: String,
  #[serde(default, alias = "depends_on")]
  pub depends_on: Vec<String>,
}
fn default_kind() -> String { "task".into() }

pub fn plan_prompt(title: &str, input: &str) -> String {
  format!(
    "你是任务规划指挥官。把下面目标拆解为 3-12 个可执行子任务，输出且只输出一个 JSON 数组，不要任何解释文字。\n\
     每项格式：{{\"key\":\"英文短标识\",\"title\":\"标题\",\"kind\":\"task 或 verify\",\"prompt\":\"给执行者的完整指令\",\"depends_on\":[\"前置key\"]}}\n\
     要求：key 唯一；depends_on 只能引用已定义的 key；无环；最后一步用 verify 独立评审。\n\n目标：{title}\n详情：{input}"
  )
}

#[tauri::command]
pub fn agentos_plan_prompt(title: String, input: String) -> String {
  plan_prompt(&title, &input)
}

/// 从账号回复中提取计划：容忍代码围栏与前后闲话，严格校验引用与环。
pub fn parse_plan(text: &str) -> Result<Vec<PlanNode>, String> {
  let start = text.find('[').ok_or("计划中未找到 JSON 数组")?;
  let end = text.rfind(']').ok_or("计划 JSON 不完整")?;
  if end <= start {
    return Err("计划 JSON 不完整".into());
  }
  let nodes: Vec<PlanNode> = serde_json::from_str(&text[start..=end])
    .map_err(|e| format!("计划 JSON 解析失败: {e}"))?;
  if nodes.is_empty() || nodes.len() > 30 {
    return Err(format!("计划节点数须在 1..30，实际 {}", nodes.len()));
  }
  let keys: HashSet<&str> = nodes.iter().map(|n| n.key.as_str()).collect();
  if keys.len() != nodes.len() {
    return Err("计划 key 重复".into());
  }
  for n in &nodes {
    if n.key.trim().is_empty() || n.title.trim().is_empty() || n.prompt.trim().is_empty() {
      return Err("计划节点 key/title/prompt 不能为空".into());
    }
    if n.kind != "task" && n.kind != "verify" {
      return Err(format!("计划节点 kind 仅支持 task/verify: {}", n.kind));
    }
    for d in &n.depends_on {
      if !keys.contains(d.as_str()) {
        return Err(format!("计划引用了不存在的 key: {d}"));
      }
      if d == &n.key {
        return Err("计划节点不能依赖自己".into());
      }
    }
  }
  // 环检测复用 ready_node_ids
  let probe: Vec<TaskNode> = nodes.iter().map(|n| TaskNode {
    id: n.key.clone(), goal_id: "plan".into(), title: n.title.clone(),
    kind: n.kind.clone(), prompt: n.prompt.clone(), provider_id: String::new(),
    account_uuid: String::new(), depends_on: n.depends_on.clone(),
    status: "pending".into(), retries: 0, max_retries: 2, output: String::new(), cost: 0.0,
  }).collect();
  ready_node_ids(&probe)?;
  Ok(nodes)
}

#[tauri::command]
pub fn agentos_create_goal_from_plan(
  app: AppHandle,
  title: String,
  input: String,
  plan_text: String,
  budget_limit: f64,
) -> Result<Goal, String> {
  let plan = parse_plan(&plan_text)?;
  with_store(&app, |s| {
    let goal = Goal {
      id: uuid::Uuid::new_v4().to_string(),
      title,
      input: input.clone(),
      template: "commander".into(),
      status: "planned".into(),
      budget_limit,
      budget_spent: 0.0,
      created_at_ms: now_ms(),
    };
    s.conn.execute(
      "INSERT INTO goals VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
      params![goal.id, goal.title, goal.input, goal.template, goal.status,
              goal.budget_limit, goal.budget_spent, goal.created_at_ms],
    ).map_err(|e| e.to_string())?;
    // 首节点前插入人工确认计划的审批节点
    let approve_id = uuid::Uuid::new_v4().to_string();
    let plan_summary = plan.iter()
      .map(|n| format!("- {}（{}）依赖 {:?}", n.title, n.kind, n.depends_on))
      .collect::<Vec<_>>().join("\n");
    s.conn.execute(
      "INSERT INTO task_nodes VALUES(?1,?2,'确认指挥官计划','approval',?3,'','','[]','pending',0,2,'',0)",
      params![approve_id, goal.id, format!("请确认以下任务拆解后批准执行：\n{plan_summary}")],
    ).map_err(|e| e.to_string())?;
    let ids: HashMap<String, String> = plan.iter()
      .map(|n| (n.key.clone(), uuid::Uuid::new_v4().to_string())).collect();
    for n in &plan {
      let mut deps: Vec<String> = n.depends_on.iter()
        .filter_map(|d| ids.get(d).cloned()).collect();
      if deps.is_empty() {
        deps.push(approve_id.clone());
      }
      s.conn.execute(
        "INSERT INTO task_nodes VALUES(?1,?2,?3,?4,?5,'','',?6,'pending',0,2,'',0)",
        params![ids[&n.key], goal.id, n.title, n.kind,
                format!("{}\n\n目标：{}", n.prompt, input),
                serde_json::to_string(&deps).unwrap()],
      ).map_err(|e| e.to_string())?;
    }
    s.append_event(&goal.id, "goal.created_from_plan", &plan_summary)?;
    Ok(goal)
  })
}

// ---------- 3. 长期记忆 ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Memory {
  pub id: String,
  pub scope: String,
  pub title: String,
  pub content: String,
  pub source_goal_id: String,
  pub created_at_ms: i64,
}

pub(crate) fn memory_insert(s: &Store, scope: &str, title: &str, content: &str, goal_id: &str)
  -> Result<Memory, String> {
  let m = Memory {
    id: uuid::Uuid::new_v4().to_string(),
    scope: if scope.is_empty() { "global".into() } else { scope.into() },
    title: title.into(),
    content: content.into(),
    source_goal_id: goal_id.into(),
    created_at_ms: now_ms(),
  };
  s.conn.execute(
    "INSERT INTO memories VALUES(?1,?2,?3,?4,?5,?6)",
    params![m.id, m.scope, m.title, m.content, m.source_goal_id, m.created_at_ms],
  ).map_err(|e| e.to_string())?;
  // §16 记忆投毒防护：写入路径扫描，命中自动隔离（不注入上下文）
  super::round12::memory_guard_on_write(s, &m.id, &m.title, &m.content);
  // 第十六轮：记忆写入溯源检疫（未验证来源隔离）
  super::round16::memory_provenance_on_write(
    s, &m.id, &m.scope, &m.content, &m.source_goal_id);
  // 第十七轮：记忆认识标签（自产出 hypothesis/注入话术 noise）
  super::round17::memory_epistemic_on_write(
    s, &m.id, &m.content, &m.source_goal_id);
  // 同步进知识库 collection=memory，与 RAG 打通
  let doc_id = uuid::Uuid::new_v4().to_string();
  s.conn.execute(
    "INSERT INTO kb_docs VALUES(?1,'memory',?2,?3,?4)",
    params![doc_id, format!("记忆：{}", m.title), m.content, m.created_at_ms],
  ).map_err(|e| e.to_string())?;
  for (i, chunk) in super::chunk_text(&m.content, 800).iter().enumerate() {
    let terms = serde_json::to_string(&term_freq(chunk)).unwrap();
    s.conn.execute(
      "INSERT INTO kb_chunks VALUES(?1,?2,?3,?4,?5)",
      params![uuid::Uuid::new_v4().to_string(), doc_id, i as i64, chunk, terms],
    ).map_err(|e| e.to_string())?;
  }
  Ok(m)
}

#[tauri::command]
pub fn agentos_memory_add(
  app: AppHandle, scope: String, title: String, content: String,
) -> Result<Memory, String> {
  if title.trim().is_empty() || content.trim().is_empty() {
    return Err("记忆标题与内容不能为空".into());
  }
  with_store(&app, |s| memory_insert(s, &scope, &title, &content, ""))
}

fn load_memories(s: &Store) -> Result<Vec<Memory>, String> {
  let mut stmt = s.conn.prepare(
    "SELECT id,scope,title,content,source_goal_id,created_at_ms FROM memories ORDER BY created_at_ms DESC",
  ).map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| {
    Ok(Memory {
      id: r.get(0)?, scope: r.get(1)?, title: r.get(2)?, content: r.get(3)?,
      source_goal_id: r.get(4)?, created_at_ms: r.get(5)?,
    })
  }).map_err(|e| e.to_string())?;
  rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn agentos_memory_list(app: AppHandle) -> Result<Vec<Memory>, String> {
  with_store(&app, load_memories)
}

#[tauri::command]
pub fn agentos_memory_delete(app: AppHandle, id: String) -> Result<(), String> {
  with_store(&app, |s| {
    s.conn.execute("DELETE FROM memories WHERE id=?1", params![id])
      .map_err(|e| e.to_string())?;
    Ok(())
  })
}

pub fn rank_memories(memories: &[Memory], query: &str, top_k: usize) -> Vec<(Memory, f64)> {
  let q = term_freq(query);
  let now = now_ms();
  let mut scored: Vec<(Memory, f64)> = memories.iter()
    .map(|m| {
      // 新近度加权（借鉴 CrewAI 分层记忆）：30 天半衰期，最高 +20%
      let age_days = ((now - m.created_at_ms).max(0) as f64) / 86_400_000.0;
      let recency = 1.0 + 0.2 * 0.5f64.powf(age_days / 30.0);
      (m.clone(), cosine(&q, &term_freq(&format!("{} {}", m.title, m.content))) * recency)
    })
    .filter(|(_, s)| *s > 0.0)
    .collect();
  scored.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
  scored.truncate(top_k.max(1));
  scored
}

#[tauri::command]
pub fn agentos_memory_search(
  app: AppHandle, query: String, top_k: usize,
) -> Result<Vec<Memory>, String> {
  with_store(&app, |s| {
    // 第十二轮：归档记忆（巩固合并/衰减）不再参与检索
    let archived = super::round12::memory_archived_ids(s);
    let active: Vec<Memory> = load_memories(s)?.into_iter()
      .filter(|m| !archived.contains(&m.id)).collect();
    Ok(rank_memories(&active, &query, top_k).into_iter().map(|(m, _)| m).collect())
  })
}

pub fn format_memory_context(hits: &[(Memory, f64)]) -> String {
  if hits.is_empty() {
    return String::new();
  }
  let mut out = String::from("【长期记忆参考】\n");
  for (i, (m, _)) in hits.iter().enumerate() {
    out.push_str(&format!("[记忆{}] {}：{}\n", i + 1, m.title,
      m.content.chars().take(500).collect::<String>()));
  }
  out
}

#[tauri::command]
pub fn agentos_memory_context(
  app: AppHandle, query: String, top_k: usize,
) -> Result<String, String> {
  with_store(&app, |s| {
    // 第十三轮：未验证记忆自动过期 sweep（启用时，取上下文前）
    let _ = super::round13::memory_expiry_sweep_in_store(s);
    // 第十二轮：归档记忆不注入上下文；命中记忆 touch 计频（强度加成）
    let archived = super::round12::memory_archived_ids(s);
    let active: Vec<Memory> = load_memories(s)?.into_iter()
      .filter(|m| !archived.contains(&m.id))
      // 第十五轮：记忆按主体隔离（启用时通用上下文只注入共享记忆）
      .filter(|m| super::round15::memory_visible_in_generic_context(
        s, &m.scope))
      // 第十六轮：检疫隔离/拒绝记忆不注入
      .filter(|m| super::round16::memory_not_quarantined(s, &m.id))
      // 第十七轮：noise 认识标签记忆不注入
      .filter(|m| super::round17::memory_not_noise(s, &m.id))
      .collect();
    let hits = rank_memories(&active, &query, top_k);
    for (m, _) in &hits {
      super::round12::memory_touch_in_store(s, &m.id);
    }
    Ok(format_memory_context(&hits))
  })
}

/// 从已完成节点产出沉淀：每节点取首个非空段落（截断 300 字）。
pub fn distill_content(nodes: &[TaskNode]) -> String {
  nodes.iter()
    .filter(|n| n.status == "done" && !n.output.trim().is_empty())
    .map(|n| {
      let first = n.output.split("\n\n").next().unwrap_or("").trim();
      format!("【{}】{}", n.title, first.chars().take(300).collect::<String>())
    })
    .collect::<Vec<_>>()
    .join("\n")
}

#[tauri::command]
pub fn agentos_memory_distill(app: AppHandle, goal_id: String) -> Result<Memory, String> {
  with_store(&app, |s| {
    let title: String = s.conn.query_row(
      "SELECT title FROM goals WHERE id=?1", params![goal_id], |r| r.get(0),
    ).map_err(|_| "goal 不存在".to_string())?;
    let content = distill_content(&load_nodes(s, &goal_id)?);
    if content.trim().is_empty() {
      return Err("该目标暂无已完成节点产出，无法沉淀记忆".into());
    }
    memory_insert(s, "global", &format!("目标结论：{title}"), &content, &goal_id)
  })
}

// ---------- 4. 沙箱工具 ----------

pub fn resolve_in_sandbox(sandbox: &std::path::Path, rel: &str)
  -> Result<std::path::PathBuf, String> {
  if rel.trim().is_empty() {
    return Err("路径不能为空".into());
  }
  let p = std::path::Path::new(rel);
  if p.is_absolute() {
    return Err("只允许沙箱内相对路径".into());
  }
  let mut out = sandbox.to_path_buf();
  for comp in p.components() {
    match comp {
      std::path::Component::Normal(c) => out.push(c),
      std::path::Component::CurDir => {}
      _ => return Err("路径穿越被拦截".into()),
    }
  }
  if !out.starts_with(sandbox) {
    return Err("路径穿越被拦截".into());
  }
  Ok(out)
}

fn sandbox_dir(app: &AppHandle, s: &Store) -> Result<std::path::PathBuf, String> {
  if let Some(d) = get_setting(s, "sandbox_dir") {
    if !d.trim().is_empty() {
      return Ok(std::path::PathBuf::from(d));
    }
  }
  let dir = app.path().app_data_dir().map_err(|e| e.to_string())?
    .join("agentos-sandbox");
  Ok(dir)
}

pub(crate) fn audit(s: &Store, tool: &str, args: &str, ok: bool) {
  let _ = s.conn.execute(
    "INSERT INTO tool_audit VALUES(?1,?2,?3,?4,?5)",
    params![uuid::Uuid::new_v4().to_string(), tool,
            args.chars().take(300).collect::<String>(), ok as i64, now_ms()],
  );
}

#[tauri::command]
pub fn agentos_tool_sandbox_get(app: AppHandle) -> Result<String, String> {
  with_store(&app, |s| Ok(sandbox_dir(&app, s)?.to_string_lossy().into_owned()))
}

#[tauri::command]
pub fn agentos_tool_sandbox_set(app: AppHandle, dir: String) -> Result<(), String> {
  if dir.trim().is_empty() {
    return Err("沙箱目录不能为空".into());
  }
  std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
  with_store(&app, |s| set_setting(s, "sandbox_dir", &dir))
}

#[tauri::command]
pub fn agentos_tool_file_list(app: AppHandle, rel: String) -> Result<Vec<String>, String> {
  with_store(&app, |s| {
    let base = sandbox_dir(&app, s)?;
    std::fs::create_dir_all(&base).map_err(|e| e.to_string())?;
    let dir = if rel.trim().is_empty() { base.clone() } else { resolve_in_sandbox(&base, &rel)? };
    // 第十二轮：工具参数护栏 + 全路径允许清单
    super::round12::enforce_tool_call(s, "file_list", &rel,
      Some(&dir.to_string_lossy()), None)?;
    let mut names = vec![];
    for e in std::fs::read_dir(&dir).map_err(|e| e.to_string())? {
      let e = e.map_err(|e| e.to_string())?;
      let kind = if e.path().is_dir() { "/" } else { "" };
      names.push(format!("{}{}", e.file_name().to_string_lossy(), kind));
    }
    names.sort();
    audit(s, "file_list", &rel, true);
    Ok(names)
  })
}

#[tauri::command]
pub fn agentos_tool_file_read(app: AppHandle, rel: String) -> Result<String, String> {
  with_store(&app, |s| {
    let base = sandbox_dir(&app, s)?;
    let path = resolve_in_sandbox(&base, &rel)?;
    super::round12::enforce_tool_call(s, "file_read", &rel,
      Some(&path.to_string_lossy()), None)?;
    let text = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
    audit(s, "file_read", &rel, true);
    // §22 工具输出 effects（启用时 redact/suppress/interrupt）
    let guarded = super::round18::output_guard_enforce(s, "file_read",
      text.chars().take(200_000).collect());
    // 第二十轮文件内容护栏：内容过密钥/注入扫描（启用时）
    let guarded =
      super::round20::file_content_guard_enforce(s, &rel, guarded)?;
    // 第二十二轮工具结果暂存：大输出存产物只回预览（启用时）
    Ok(super::round22::stash_if_large(s, "file_read", guarded))
  })
}

/// 写文件必须 approved=true（前端审批确认后传入），否则拒绝并记审计。
#[tauri::command]
pub fn agentos_tool_file_write(
  app: AppHandle, rel: String, content: String, approved: bool,
) -> Result<String, String> {
  with_store(&app, |s| {
    if !approved {
      audit(s, "file_write", &rel, false);
      return Err("工具写文件需人工批准（approved=true）".into());
    }
    let base = sandbox_dir(&app, s)?;
    let path = resolve_in_sandbox(&base, &rel)?;
    super::round12::enforce_tool_call(s, "file_write",
      &format!("{rel}\n{}", content.chars().take(20000).collect::<String>()),
      Some(&path.to_string_lossy()), None)?;
    if let Some(parent) = path.parent() {
      std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    std::fs::write(&path, &content).map_err(|e| e.to_string())?;
    audit(s, "file_write", &rel, true);
    Ok(path.to_string_lossy().into_owned())
  })
}

#[tauri::command]
pub async fn agentos_tool_http_get(app: AppHandle, url: String) -> Result<String, String> {
  if !(url.starts_with("http://") || url.starts_with("https://")) {
    return Err("只允许 http/https URL".into());
  }
  // 第十二轮：工具参数护栏 + 域名允许清单（请求发出前）
  with_store(&app, |s| {
    super::round12::enforce_tool_call(s, "http_get", &url, None, Some(&url))
  })?;
  let client = reqwest::Client::builder()
    .timeout(std::time::Duration::from_secs(30))
    .build().map_err(|e| e.to_string())?;
  let resp = client.get(&url).send().await
    .map_err(|e| format!("HTTP 请求失败: {e}"))?;
  if !resp.status().is_success() {
    let _ = with_store(&app, |s| { audit(s, "http_get", &url, false); Ok(()) });
    return Err(format!("HTTP {}", resp.status().as_u16()));
  }
  let text = resp.text().await.map_err(|e| e.to_string())?;
  let truncated: String = text.chars().take(200_000).collect();
  // §22 工具输出 effects（启用时 redact/suppress/interrupt）
  with_store(&app, |s| {
    audit(s, "http_get", &url, true);
    Ok(super::round18::output_guard_enforce(s, "http_get", truncated))
  })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolAudit {
  pub tool: String,
  pub args: String,
  pub ok: bool,
  pub created_at_ms: i64,
}

#[tauri::command]
pub fn agentos_tool_audit_list(app: AppHandle, limit: i64) -> Result<Vec<ToolAudit>, String> {
  with_store(&app, |s| {
    let mut stmt = s.conn.prepare(
      "SELECT tool,args,ok,created_at_ms FROM tool_audit ORDER BY created_at_ms DESC LIMIT ?1",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map(params![limit.clamp(1, 500)], |r| {
      Ok(ToolAudit {
        tool: r.get(0)?, args: r.get(1)?, ok: r.get::<_, i64>(2)? != 0,
        created_at_ms: r.get(3)?,
      })
    }).map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
  })
}

// ---------- 5. 运行报告 ----------

pub fn build_report(goal: &Goal, nodes: &[TaskNode], events: &[super::store::Event]) -> String {
  let done = nodes.iter().filter(|n| n.status == "done").count();
  let failed = nodes.iter().filter(|n| n.status == "failed").count();
  let cost: f64 = nodes.iter().map(|n| n.cost).sum();
  let rate = if nodes.is_empty() { 0.0 } else { done as f64 / nodes.len() as f64 * 100.0 };
  let budget_pct = if goal.budget_limit > 0.0 {
    goal.budget_spent / goal.budget_limit * 100.0
  } else { 0.0 };
  let duration_min = match (events.first(), events.last()) {
    (Some(a), Some(b)) => (b.created_at_ms - a.created_at_ms) as f64 / 60_000.0,
    _ => 0.0,
  };
  let mut out = format!(
    "# 运行报告：{}\n\n- 模板：{} · 状态：{}\n- 节点：{} 个，完成 {}，失败 {}，完成率 {:.0}%\n\
     - 成本：{:.2}（预算 {:.2}/{:.2}，使用率 {:.0}%）\n- 事件：{} 条，跨度 {:.1} 分钟\n\n## 节点明细\n\n\
     | 节点 | 类型 | 状态 | 重试 | 成本 | 产出摘要 |\n|---|---|---|---|---|---|\n",
    goal.title, goal.template, goal.status, nodes.len(), done, failed, rate,
    cost, goal.budget_spent, goal.budget_limit, budget_pct, events.len(), duration_min);
  for n in nodes {
    let summary: String = n.output.replace('|', "｜").replace('\n', " ")
      .chars().take(80).collect();
    out.push_str(&format!("| {} | {} | {} | {} | {:.2} | {} |\n",
      n.title, n.kind, n.status, n.retries, n.cost, summary));
  }
  out.push_str("\n## 事件时间线\n\n");
  for e in events {
    out.push_str(&format!("- #{} {} {}\n", e.seq, e.kind,
      e.payload.replace('\n', " ").chars().take(120).collect::<String>()));
  }
  out
}

#[tauri::command]
pub fn agentos_goal_report(app: AppHandle, goal_id: String) -> Result<String, String> {
  with_store(&app, |s| {
    let goal = s.conn.query_row(
      "SELECT id,title,input,template,status,budget_limit,budget_spent,created_at_ms FROM goals WHERE id=?1",
      params![goal_id],
      |r| Ok(Goal {
        id: r.get(0)?, title: r.get(1)?, input: r.get(2)?, template: r.get(3)?,
        status: r.get(4)?, budget_limit: r.get(5)?, budget_spent: r.get(6)?,
        created_at_ms: r.get(7)?,
      }),
    ).map_err(|_| "goal 不存在".to_string())?;
    let report = build_report(&goal, &load_nodes(s, &goal_id)?, &s.list_events(&goal_id, 0)?);
    // 报告尾部内嵌脱敏溯源块（节点链/模板/账号类型，不含账号标识）。
    let prov = super::round5::goal_provenance(s, &goal_id)?;
    Ok(format!("{report}{}", super::round5::provenance_markdown(&prov)))
  })
}

#[tauri::command]
pub fn agentos_overview(app: AppHandle) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let count = |sql: &str| -> i64 {
      s.conn.query_row(sql, [], |r| r.get(0)).unwrap_or(0)
    };
    let cost: f64 = s.conn.query_row(
      "SELECT COALESCE(SUM(cost),0) FROM task_nodes", [], |r| r.get(0)).unwrap_or(0.0);
    let nodes = count("SELECT COUNT(*) FROM task_nodes");
    let done = count("SELECT COUNT(*) FROM task_nodes WHERE status='done'");
    Ok(serde_json::json!({
      "goals": count("SELECT COUNT(*) FROM goals"),
      "goalsDone": count("SELECT COUNT(*) FROM goals WHERE status='done'"),
      "goalsRunning": count("SELECT COUNT(*) FROM goals WHERE status IN ('running','planned')"),
      "nodes": nodes, "nodesDone": done,
      "nodeSuccessRate": if nodes > 0 { done as f64 / nodes as f64 } else { 0.0 },
      "totalCost": cost,
      "memories": count("SELECT COUNT(*) FROM memories"),
      "kbDocs": count("SELECT COUNT(*) FROM kb_docs"),
      "canvasProjects": count("SELECT COUNT(*) FROM canvas_projects"),
      "poolAccounts": count("SELECT COUNT(*) FROM account_pool WHERE enabled=1"),
      "poolCooling": count(&format!(
        "SELECT COUNT(*) FROM account_pool WHERE cooldown_until_ms>{}", now_ms())),
      "triggerFailures": count("SELECT COUNT(*) FROM trigger_logs WHERE ok=0"),
    }))
  })
}

// ---------- 6. 画布版本历史 ----------

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CanvasSnapshot {
  pub id: String,
  pub project_id: String,
  pub label: String,
  pub created_at_ms: i64,
}

fn graph_json(s: &Store, project_id: &str) -> Result<String, String> {
  let nodes = super::canvas::load_nodes(s, project_id)?;
  let edges = super::canvas::load_edges(s, project_id)?;
  Ok(serde_json::json!({"nodes": nodes, "edges": edges}).to_string())
}

fn snapshot_insert(s: &Store, project_id: &str, label: &str) -> Result<CanvasSnapshot, String> {
  let snap = CanvasSnapshot {
    id: uuid::Uuid::new_v4().to_string(),
    project_id: project_id.into(),
    label: if label.trim().is_empty() { "手动快照".into() } else { label.into() },
    created_at_ms: now_ms(),
  };
  s.conn.execute(
    "INSERT INTO canvas_snapshots VALUES(?1,?2,?3,?4,?5)",
    params![snap.id, snap.project_id, snap.label, graph_json(s, project_id)?, snap.created_at_ms],
  ).map_err(|e| e.to_string())?;
  Ok(snap)
}

#[tauri::command]
pub fn agentos_canvas_snapshot_save(
  app: AppHandle, project_id: String, label: String,
) -> Result<CanvasSnapshot, String> {
  with_store(&app, |s| snapshot_insert(s, &project_id, &label))
}

#[tauri::command]
pub fn agentos_canvas_snapshot_list(
  app: AppHandle, project_id: String,
) -> Result<Vec<CanvasSnapshot>, String> {
  with_store(&app, |s| {
    let mut stmt = s.conn.prepare(
      "SELECT id,project_id,label,created_at_ms FROM canvas_snapshots WHERE project_id=?1 ORDER BY created_at_ms DESC",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map(params![project_id], |r| {
      Ok(CanvasSnapshot { id: r.get(0)?, project_id: r.get(1)?, label: r.get(2)?, created_at_ms: r.get(3)? })
    }).map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
  })
}

/// 恢复快照：先自动备份当前图，再整体替换节点/连线（状态重置 pending）。
#[tauri::command]
pub fn agentos_canvas_snapshot_restore(app: AppHandle, snapshot_id: String) -> Result<(), String> {
  with_store(&app, |s| {
    let (project_id, graph): (String, String) = s.conn.query_row(
      "SELECT project_id,graph_json FROM canvas_snapshots WHERE id=?1",
      params![snapshot_id], |r| Ok((r.get(0)?, r.get(1)?)),
    ).map_err(|_| "快照不存在".to_string())?;
    snapshot_insert(s, &project_id, "恢复前自动备份")?;
    let v: serde_json::Value = serde_json::from_str(&graph).map_err(|e| e.to_string())?;
    let nodes: Vec<super::canvas::CanvasNode> =
      serde_json::from_value(v["nodes"].clone()).unwrap_or_default();
    let edges: Vec<super::canvas::CanvasEdge> =
      serde_json::from_value(v["edges"].clone()).unwrap_or_default();
    s.conn.execute("DELETE FROM canvas_edges WHERE project_id=?1", params![project_id])
      .map_err(|e| e.to_string())?;
    s.conn.execute("DELETE FROM canvas_nodes WHERE project_id=?1", params![project_id])
      .map_err(|e| e.to_string())?;
    for n in &nodes {
      s.conn.execute(
        "INSERT INTO canvas_nodes VALUES(?1,?2,?3,?4,?5,?6,?7,'pending',?8,?9,?10,?11,?12,0,?13,0,?14)",
        params![n.id, project_id, n.kind, n.title, n.prompt, n.x, n.y, n.output,
                serde_json::to_string(&n.candidates).unwrap(), n.selected,
                n.provider_id, n.account_uuid, n.max_retries, n.config],
      ).map_err(|e| e.to_string())?;
    }
    for e in &edges {
      s.conn.execute(
        "INSERT INTO canvas_edges VALUES(?1,?2,?3,?4)",
        params![e.id, project_id, e.from_id, e.to_id],
      ).map_err(|e| e.to_string())?;
    }
    Ok(())
  })
}

#[tauri::command]
pub fn agentos_canvas_snapshot_delete(app: AppHandle, snapshot_id: String) -> Result<(), String> {
  with_store(&app, |s| {
    s.conn.execute("DELETE FROM canvas_snapshots WHERE id=?1", params![snapshot_id])
      .map_err(|e| e.to_string())?;
    Ok(())
  })
}

/// 分组过滤纯逻辑：config JSON 的 group 字段匹配（空 group = 全部）。
#[cfg(test)]
pub fn node_group(config: &str) -> String {
  serde_json::from_str::<serde_json::Value>(config)
    .ok()
    .and_then(|v| v["group"].as_str().map(|s| s.to_string()))
    .unwrap_or_default()
}

// ---------- 7. 定时管理 / 触发日志 ----------

#[tauri::command]
pub fn agentos_schedule_list(app: AppHandle) -> Result<Vec<super::Schedule>, String> {
  with_store(&app, |s| {
    let mut stmt = s.conn.prepare(
      "SELECT id,name,cron,template,input,enabled,next_run_ms,missed_policy,
              overlap_policy,parallel_limit,backfill FROM schedules ORDER BY next_run_ms",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(super::Schedule {
        id: r.get(0)?, name: r.get(1)?, cron: r.get(2)?, template: r.get(3)?,
        input: r.get(4)?, enabled: r.get::<_, i64>(5)? != 0,
        next_run_ms: r.get(6)?, missed_policy: r.get(7)?,
        overlap_policy: r.get::<_, Option<String>>(8)?.unwrap_or_else(|| "skip".into()),
        parallel_limit: r.get::<_, Option<i64>>(9)?.unwrap_or(1),
        backfill: r.get::<_, Option<i64>>(10)?.unwrap_or(0) != 0,
      })
    }).map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
  })
}

#[tauri::command]
pub fn agentos_schedule_delete(app: AppHandle, id: String) -> Result<(), String> {
  with_store(&app, |s| {
    s.conn.execute("DELETE FROM schedules WHERE id=?1", params![id])
      .map_err(|e| e.to_string())?;
    Ok(())
  })
}

#[tauri::command]
pub fn agentos_schedule_toggle(app: AppHandle, id: String, enabled: bool) -> Result<(), String> {
  with_store(&app, |s| {
    s.conn.execute(
      "UPDATE schedules SET enabled=?1 WHERE id=?2", params![enabled as i64, id],
    ).map_err(|e| e.to_string())?;
    Ok(())
  })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TriggerLog {
  pub source: String,
  pub detail: String,
  pub ok: bool,
  pub created_at_ms: i64,
}

#[tauri::command]
pub fn agentos_trigger_log_add(
  app: AppHandle, source: String, detail: String, ok: bool,
) -> Result<(), String> {
  #[cfg(not(test))]
  if !ok {
    use tauri::Emitter;
    let _ = app.emit("agentos-failure",
      serde_json::json!({"title": "AgentOS 触发失败",
        "detail": format!("{source}: {detail}")}));
  }
  with_store(&app, |s| {
    s.conn.execute(
      "INSERT INTO trigger_logs VALUES(?1,?2,?3,?4,?5)",
      params![uuid::Uuid::new_v4().to_string(), source,
              detail.chars().take(500).collect::<String>(), ok as i64, now_ms()],
    ).map_err(|e| e.to_string())?;
    Ok(())
  })
}

#[tauri::command]
pub fn agentos_trigger_log_list(app: AppHandle, limit: i64) -> Result<Vec<TriggerLog>, String> {
  with_store(&app, |s| {
    let mut stmt = s.conn.prepare(
      "SELECT source,detail,ok,created_at_ms FROM trigger_logs ORDER BY created_at_ms DESC LIMIT ?1",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map(params![limit.clamp(1, 500)], |r| {
      Ok(TriggerLog {
        source: r.get(0)?, detail: r.get(1)?, ok: r.get::<_, i64>(2)? != 0,
        created_at_ms: r.get(3)?,
      })
    }).map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  fn acc(id: &str, enabled: bool, cooldown: i64, last_ok: i64) -> PoolAccount {
    PoolAccount {
      id: id.into(), provider_id: "p".into(), account_uuid: id.into(),
      label: id.into(), enabled, fail_count: 0, cooldown_until_ms: cooldown,
      last_ok_ms: last_ok, last_fail_ms: 0, note: String::new(),
    }
  }

  #[test]
  fn pool_pick_skips_cooldown_disabled_excluded_and_rotates() {
    let pool = vec![
      acc("a", true, 0, 100), acc("b", true, 0, 50),
      acc("c", false, 0, 0), acc("d", true, 9999, 0),
    ];
    let none = HashSet::new();
    assert_eq!(pick_account(&pool, 1000, &none).unwrap().id, "b");
    let excl: HashSet<String> = ["b".to_string()].into_iter().collect();
    assert_eq!(pick_account(&pool, 1000, &excl).unwrap().id, "a");
    assert_eq!(cooldown_minutes(1), 2);
    assert_eq!(cooldown_minutes(10), 30);
    // Ineligible 标记账号不进候选（冷却过期也不切回）
    let mut ineligible = acc("e", true, 0, 0);
    ineligible.note = "account_error:Ineligible user".into();
    let pool2 = vec![ineligible, acc("f", true, 0, 100)];
    assert_eq!(pick_account(&pool2, 1000, &none).unwrap().id, "f");
    assert!(is_ineligible_note("Ineligible user"));
    assert!(!is_ineligible_note("media_incomplete"));
  }

  #[test]
  fn plan_parse_tolerates_fence_and_validates() {
    let text = "好的，计划如下：\n```json\n[{\"key\":\"a\",\"title\":\"调研\",\"prompt\":\"查资料\"},\
      {\"key\":\"b\",\"title\":\"评审\",\"kind\":\"verify\",\"prompt\":\"评审\",\"depends_on\":[\"a\"]}]\n```\n以上。";
    let plan = parse_plan(text).unwrap();
    assert_eq!(plan.len(), 2);
    assert_eq!(plan[0].kind, "task");
    assert!(parse_plan("[{\"key\":\"a\",\"title\":\"x\",\"prompt\":\"y\",\"depends_on\":[\"zzz\"]}]").is_err());
    assert!(parse_plan("[{\"key\":\"a\",\"title\":\"x\",\"prompt\":\"y\",\"depends_on\":[\"b\"]},\
      {\"key\":\"b\",\"title\":\"x\",\"prompt\":\"y\",\"depends_on\":[\"a\"]}]").is_err());
    assert!(parse_plan("没有计划").is_err());
  }

  #[test]
  fn memory_rank_distill_context() {
    let m = |title: &str, content: &str| Memory {
      id: title.into(), scope: "global".into(), title: title.into(),
      content: content.into(), source_goal_id: String::new(), created_at_ms: 0,
    };
    let mems = vec![m("新能源结论", "新能源汽车行业机会在充电桩"),
                    m("天气", "今天晴朗适合散步")];
    let hits = rank_memories(&mems, "新能源 行业", 5);
    assert_eq!(hits[0].0.title, "新能源结论");
    assert!(format_memory_context(&hits).contains("[记忆1]"));
    let node = TaskNode {
      id: "n".into(), goal_id: "g".into(), title: "分析".into(), kind: "task".into(),
      prompt: String::new(), provider_id: String::new(), account_uuid: String::new(),
      depends_on: vec![], status: "done".into(), retries: 0, max_retries: 2,
      output: "结论先行。\n\n细节略".into(), cost: 0.0,
    };
    assert_eq!(distill_content(&[node]), "【分析】结论先行。");
  }

  #[test]
  fn sandbox_traversal_blocked() {
    let base = std::path::Path::new("/tmp/sandbox");
    assert!(resolve_in_sandbox(base, "a/b.txt").is_ok());
    assert!(resolve_in_sandbox(base, "../etc/passwd").is_err());
    assert!(resolve_in_sandbox(base, "/etc/passwd").is_err());
    assert!(resolve_in_sandbox(base, "a/../../x").is_err());
  }

  #[test]
  fn report_contains_stats() {
    let goal = Goal {
      id: "g".into(), title: "测试目标".into(), input: String::new(),
      template: "peer".into(), status: "done".into(),
      budget_limit: 10.0, budget_spent: 5.0, created_at_ms: 0,
    };
    let node = TaskNode {
      id: "n".into(), goal_id: "g".into(), title: "节点1".into(), kind: "task".into(),
      prompt: String::new(), provider_id: String::new(), account_uuid: String::new(),
      depends_on: vec![], status: "done".into(), retries: 1, max_retries: 2,
      output: "产出内容".into(), cost: 5.0,
    };
    let report = build_report(&goal, &[node], &[]);
    assert!(report.contains("完成率 100%"));
    assert!(report.contains("使用率 50%"));
    assert!(report.contains("节点1"));
  }

  #[test]
  fn store_enhance_tables_roundtrip() {
    let s = Store::open_memory().unwrap();
    // 记忆 + KB 同步
    let m = memory_insert(&s, "global", "标题", "内容新能源", "g1").unwrap();
    assert_eq!(load_memories(&s).unwrap().len(), 1);
    let kb: i64 = s.conn.query_row(
      "SELECT COUNT(*) FROM kb_docs WHERE collection='memory'", [], |r| r.get(0)).unwrap();
    assert_eq!(kb, 1);
    s.conn.execute("DELETE FROM memories WHERE id=?1", params![m.id]).unwrap();
    // 触发日志 / 审计 / 快照表存在
    s.conn.execute(
      "INSERT INTO trigger_logs VALUES('1','webhook','x',0,0)", []).unwrap();
    s.conn.execute(
      "INSERT INTO tool_audit VALUES('1','file_write','a.txt',0,0)", []).unwrap();
    assert_eq!(node_group("{\"group\":\"镜头组\"}"), "镜头组");
    assert_eq!(node_group("{}"), "");
  }
}

// ---------- 8. 失败系统通知设置 + 笔记本工具辅助 ----------
// 笔记本本体经上游 SessionManager 存储层 API 访问（lib.rs 命令），
// 此处只放可单测的纯逻辑与设置/审计，避免耦合 accounts.json 格式。

/// 通知开关：settings notify_enabled，默认开（无记录视为开）。
pub fn notify_enabled_value(raw: Option<&str>) -> bool {
  !matches!(raw, Some("0") | Some("false") | Some("off"))
}

#[tauri::command]
pub fn agentos_notify_settings_get(app: AppHandle) -> Result<bool, String> {
  with_store(&app, |s| Ok(notify_enabled_value(get_setting(s, "notify_enabled").as_deref())))
}

#[tauri::command]
pub fn agentos_notify_settings_set(app: AppHandle, enabled: bool) -> Result<(), String> {
  with_store(&app, |s| set_setting(s, "notify_enabled", if enabled { "1" } else { "0" }))
}

/// 供 lib.rs 通知命令读取开关（同一 store）。
pub fn notify_is_enabled(app: &AppHandle) -> bool {
  with_store(app, |s| Ok(notify_enabled_value(get_setting(s, "notify_enabled").as_deref())))
    .unwrap_or(true)
}

/// 供 lib.rs 笔记本/通知命令写 tool_audit。
pub fn audit_tool(app: &AppHandle, tool: &str, args: &str, ok: bool) {
  let _ = with_store(app, |s| { audit(s, tool, args, ok); Ok(()) });
}

/// 笔记保存前校验（与沙箱写一致：写需 approved）。
pub fn validate_note_save(title: &str, content: &str, approved: bool) -> Result<(), String> {
  if !approved {
    return Err("保存到笔记本需人工批准（approved=true）".into());
  }
  if title.trim().is_empty() && content.trim().is_empty() {
    return Err("笔记标题和正文不能同时为空".into());
  }
  if content.chars().count() > 50_000 {
    return Err("笔记正文超过 50000 字上限".into());
  }
  Ok(())
}

/// 通知文案截断（系统通知不宜过长）。
pub fn notify_body(detail: &str) -> String {
  let clean = detail.replace('\n', " ");
  let mut out: String = clean.chars().take(180).collect();
  if clean.chars().count() > 180 { out.push('…'); }
  out
}

#[cfg(test)]
mod round3_tests {
  use super::*;

  #[test]
  fn notify_default_on_and_toggle() {
    assert!(notify_enabled_value(None));
    assert!(notify_enabled_value(Some("1")));
    assert!(!notify_enabled_value(Some("0")));
    assert!(!notify_enabled_value(Some("false")));
    let s = Store::open_memory().unwrap();
    assert!(notify_enabled_value(get_setting(&s, "notify_enabled").as_deref()));
    set_setting(&s, "notify_enabled", "0").unwrap();
    assert!(!notify_enabled_value(get_setting(&s, "notify_enabled").as_deref()));
  }

  #[test]
  fn note_save_requires_approval() {
    assert!(validate_note_save("t", "c", false).is_err());
    assert!(validate_note_save("t", "c", true).is_ok());
    assert!(validate_note_save("", "  ", true).is_err());
    assert!(validate_note_save("t", &"x".repeat(50_001), true).is_err());
    assert!(notify_body(&"长".repeat(300)).chars().count() <= 181);
  }
}

// ---------- 11. Checkpoint 重跑 / Guardrails / 成本统计 ----------
// 借鉴 LangGraph checkpoint time-travel、CrewAI guardrails（功能形态）。

/// 下游闭包纯逻辑：node 及其全部传递下游。
pub fn downstream_closure(nodes: &[TaskNode], start: &str) -> Vec<String> {
  let mut out = vec![start.to_string()];
  let mut i = 0;
  while i < out.len() {
    let cur = out[i].clone();
    for n in nodes {
      if n.depends_on.contains(&cur) && !out.contains(&n.id) {
        out.push(n.id.clone());
      }
    }
    i += 1;
  }
  out
}

/// 从指定节点重跑：该节点与下游重置 pending，上游 done 保留（checkpoint）。
#[tauri::command]
pub fn agentos_rerun_from_node(
  app: AppHandle, goal_id: String, node_id: String,
) -> Result<usize, String> {
  with_store(&app, |s| {
    let nodes = load_nodes(s, &goal_id)?;
    if !nodes.iter().any(|n| n.id == node_id) {
      return Err("节点不存在".into());
    }
    let ids = downstream_closure(&nodes, &node_id);
    for id in &ids {
      s.conn.execute(
        "UPDATE task_nodes SET status='pending', retries=0 WHERE id=?1",
        params![id]).map_err(|e| e.to_string())?;
    }
    s.conn.execute("UPDATE goals SET status='planned' WHERE id=?1", params![goal_id])
      .map_err(|e| e.to_string())?;
    s.append_event(&goal_id, "goal.rerun_from_node",
      &format!("从节点 {node_id} 重跑 {} 个节点", ids.len()))?;
    Ok(ids.len())
  })
}

/// Guardrail 纯逻辑：必需关键词（逗号分隔）+ 最小长度 + 可选 JSON 要求。
/// 返回 Err(反馈) 供失败带反馈重试。
pub fn guardrail_check(output: &str, required: &str, min_len: usize, need_json: bool)
  -> Result<(), String> {
  if output.chars().count() < min_len {
    return Err(format!("产出过短（{} < {min_len} 字），请扩充", output.chars().count()));
  }
  let missing: Vec<&str> = required.split(|c| c == ',' || c == '，')
    .map(|k| k.trim()).filter(|k| !k.is_empty() && !output.contains(k)).collect();
  if !missing.is_empty() {
    return Err(format!("产出缺少必需内容：{}", missing.join("、")));
  }
  if need_json {
    let start = output.find(['{', '[']);
    let ok = start.map(|i| {
      serde_json::from_str::<serde_json::Value>(&output[i..]).is_ok()
    }).unwrap_or(false);
    if !ok {
      return Err("产出不是合法 JSON（结构化输出契约）".into());
    }
  }
  Ok(())
}

#[tauri::command]
pub fn agentos_guardrail_check(
  output: String, required: String, min_len: usize, need_json: bool,
) -> Result<bool, String> {
  guardrail_check(&output, &required, min_len, need_json)?;
  Ok(true)
}

/// 成本统计：按模板与目标汇总，供前端条形图。
#[tauri::command]
pub fn agentos_cost_stats(app: AppHandle) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let mut stmt = s.conn.prepare(
      "SELECT template, COUNT(*), COALESCE(SUM(budget_spent),0) FROM goals GROUP BY template",
    ).map_err(|e| e.to_string())?;
    let by_template: Vec<serde_json::Value> = stmt.query_map([], |r| {
      Ok(serde_json::json!({"template": r.get::<_, String>(0)?,
        "goals": r.get::<_, i64>(1)?, "cost": r.get::<_, f64>(2)?}))
    }).map_err(|e| e.to_string())?
      .collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?;
    let mut stmt = s.conn.prepare(
      "SELECT title, budget_spent, budget_limit, status FROM goals ORDER BY budget_spent DESC LIMIT 20",
    ).map_err(|e| e.to_string())?;
    let top_goals: Vec<serde_json::Value> = stmt.query_map([], |r| {
      Ok(serde_json::json!({"title": r.get::<_, String>(0)?,
        "cost": r.get::<_, f64>(1)?, "budget": r.get::<_, f64>(2)?,
        "status": r.get::<_, String>(3)?}))
    }).map_err(|e| e.to_string())?
      .collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?;
    Ok(serde_json::json!({"byTemplate": by_template, "topGoals": top_goals}))
  })
}

#[cfg(test)]
mod round4_tests {
  use super::*;

  fn tn(id: &str, deps: &[&str]) -> TaskNode {
    TaskNode { id: id.into(), goal_id: "g".into(), title: id.into(), kind: "task".into(),
      prompt: String::new(), provider_id: String::new(), account_uuid: String::new(),
      depends_on: deps.iter().map(|d| d.to_string()).collect(), status: "done".into(),
      retries: 0, max_retries: 2, output: String::new(), cost: 0.0 }
  }

  #[test]
  fn rerun_closure_and_guardrail() {
    let nodes = vec![tn("a", &[]), tn("b", &["a"]), tn("c", &["b"]), tn("d", &["a"])];
    assert_eq!(downstream_closure(&nodes, "b"), vec!["b", "c"]);
    assert_eq!(downstream_closure(&nodes, "a").len(), 4);
    assert!(guardrail_check("结论：机会在充电桩", "结论,充电桩", 5, false).is_ok());
    assert!(guardrail_check("太短", "", 10, false).is_err());
    assert!(guardrail_check("没有关键词", "结论", 0, false).is_err());
    assert!(guardrail_check("{\"a\":1}", "", 0, true).is_ok());
    assert!(guardrail_check("不是json", "", 0, true).is_err());
  }
}

/// 评测打分纯逻辑：关键词覆盖 60 分 + 长度适中 20 分 + 结构（分段/列表）20 分。
pub fn eval_score(output: &str, required: &str) -> f64 {
  let keys: Vec<&str> = required.split(|c| c == ',' || c == '，')
    .map(|k| k.trim()).filter(|k| !k.is_empty()).collect();
  let coverage = if keys.is_empty() { 60.0 } else {
    keys.iter().filter(|k| output.contains(**k)).count() as f64 / keys.len() as f64 * 60.0
  };
  let len = output.chars().count();
  let length_score = if (100..=3000).contains(&len) { 20.0 }
    else if len >= 30 { 12.0 } else if len > 0 { 5.0 } else { 0.0 };
  let structure = (if output.contains("\n\n") { 10.0 } else { 0.0 })
    + (if output.lines().any(|l| {
        let t = l.trim_start();
        t.starts_with('-') || t.starts_with('*') || t.starts_with('#')
      }) { 10.0 } else { 0.0 });
  (coverage + length_score + structure).min(100.0)
}

#[tauri::command]
pub fn agentos_eval_outputs(outputs: Vec<String>, required: String) -> Vec<f64> {
  outputs.iter().map(|o| eval_score(o, &required)).collect()
}

#[cfg(test)]
mod eval_tests {
  use super::*;
  #[test]
  fn eval_scoring_ranks_better_output() {
    let good = format!("结论：新能源机会明确。\n\n- 充电桩\n- 储能\n{}", "详细分析。".repeat(30));
    let bad = "还行";
    assert!(eval_score(&good, "结论,充电桩") > eval_score(bad, "结论,充电桩"));
    assert!(eval_score(&good, "结论,充电桩") >= 90.0);
    assert_eq!(eval_score("", ""), 60.0); // 无关键词要求时覆盖满分，其余 0
  }
}

// ---------- 目标级共享上下文变量（借鉴 AG2 ContextVariables 形态） ----------
#[tauri::command]
pub fn agentos_goal_vars_get(
  app: AppHandle, goal_id: String,
) -> Result<std::collections::HashMap<String, String>, String> {
  with_store(&app, |s| {
    Ok(s.conn.query_row(
      "SELECT value FROM agentos_settings WHERE key=?1",
      params![format!("goal_vars:{goal_id}")], |r| r.get::<_, String>(0),
    ).ok()
      .and_then(|v| serde_json::from_str(&v).ok())
      .unwrap_or_default())
  })
}

#[tauri::command]
pub fn agentos_goal_vars_set(
  app: AppHandle, goal_id: String,
  vars: std::collections::HashMap<String, String>,
) -> Result<(), String> {
  if vars.len() > 100 {
    return Err("变量数量超过 100 上限".into());
  }
  with_store(&app, |s| {
    s.conn.execute(
      "INSERT INTO agentos_settings VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=?2",
      params![format!("goal_vars:{goal_id}"), serde_json::to_string(&vars).unwrap()])
      .map_err(|e| e.to_string())?;
    Ok(())
  })
}

/// 记忆命名空间检索：scope 非空时只查该命名空间（借鉴 LangGraph Store）。
#[tauri::command]
pub fn agentos_memory_search_scoped(
  app: AppHandle, query: String, top_k: usize, scope: String,
) -> Result<Vec<Memory>, String> {
  with_store(&app, |s| {
    let all = load_memories(s)?;
    let filtered: Vec<Memory> = if scope.trim().is_empty() {
      all
    } else {
      all.into_iter().filter(|m| m.scope == scope).collect()
    };
    Ok(rank_memories(&filtered, &query, top_k).into_iter().map(|(m, _)| m).collect())
  })
}

// ---------- 工具注册表（借鉴 Dify/Coze 插件形态，声明式清单） ----------
#[tauri::command]
pub fn agentos_tool_registry() -> Vec<serde_json::Value> {
  [
    ("sandbox_list", "列沙箱文件", false), ("sandbox_read", "读沙箱文件", false),
    ("sandbox_write", "写沙箱文件（需审批）", true), ("http_get", "HTTP GET 抓取", false),
    ("note_list", "列笔记本笔记", false), ("note_read", "读笔记本笔记", false),
    ("note_save", "追加保存为新笔记（需审批）", true),
    ("kb_search", "知识库检索", false), ("memory_search", "长期记忆检索", false),
  ].iter().map(|(name, desc, needs_approval)| serde_json::json!({
    "name": name, "description": desc, "needsApproval": needs_approval,
  })).collect()
}

// ---------- 评测历史（借鉴 CrewAI Test 形态：多次运行留档对比） ----------
#[tauri::command]
pub fn agentos_eval_save(
  app: AppHandle, prompt: String, required: String, results: String,
) -> Result<String, String> {
  let _: serde_json::Value = serde_json::from_str(&results)
    .map_err(|e| format!("results 不是合法 JSON: {e}"))?;
  let id = uuid::Uuid::new_v4().to_string();
  with_store(&app, |s| {
    s.conn.execute("INSERT INTO eval_runs VALUES(?1,?2,?3,?4,?5)",
      params![id, prompt, required, results, now_ms()]).map_err(|e| e.to_string())?;
    Ok(id.clone())
  })
}

#[tauri::command]
pub fn agentos_eval_history(app: AppHandle) -> Result<Vec<serde_json::Value>, String> {
  with_store(&app, |s| {
    let mut stmt = s.conn.prepare(
      "SELECT prompt,required,results,created_at_ms FROM eval_runs ORDER BY created_at_ms DESC LIMIT 20",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(serde_json::json!({"prompt": r.get::<_, String>(0)?,
        "required": r.get::<_, String>(1)?, "results": r.get::<_, String>(2)?,
        "createdAtMs": r.get::<_, i64>(3)?}))
    }).map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
  })
}

/// 统一事件流导出（借鉴 LangGraph 多模式流式/AG2 类型化事件形态）：
/// 目标事件账本导出为 JSON Lines，供外部工具消费/回放。
#[tauri::command]
pub fn agentos_events_export(app: AppHandle, goal_id: String) -> Result<String, String> {
  with_store(&app, |s| {
    let events = s.list_events(&goal_id, 0)?;
    Ok(events.iter().map(|e| serde_json::json!({
      "seq": e.seq, "kind": e.kind, "payload": e.payload,
      "createdAtMs": e.created_at_ms,
    }).to_string()).collect::<Vec<_>>().join("\n"))
  })
}

/// 参数扫描展开纯逻辑（借鉴 ComfyUI 批量参数网格形态）：
/// 模板含 {{value}}，values 逐行；上限 20。
pub fn sweep_expand(template: &str, values: &str) -> Vec<String> {
  values.lines().map(|v| v.trim()).filter(|v| !v.is_empty()).take(20)
    .map(|v| template.replace("{{value}}", v)).collect()
}

#[tauri::command]
pub fn agentos_sweep_expand(template: String, values: String) -> Vec<String> {
  sweep_expand(&template, &values)
}

#[cfg(test)]
mod sweep_tests {
  use super::*;
  #[test]
  fn sweep_expands_values() {
    assert_eq!(sweep_expand("分析{{value}}市场", "新能源\n储能\n"),
               vec!["分析新能源市场", "分析储能市场"]);
    assert_eq!(sweep_expand("x", &(0..30).map(|i| i.to_string())
      .collect::<Vec<_>>().join("\n")).len(), 20);
  }
}

// ---------- 节点级 Traces（借鉴 Dify/Langflow 节点级 trace 形态） ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeTrace {
  pub id: String,
  pub scope: String, // goal|canvas
  pub owner_id: String,
  pub node_id: String,
  pub node_title: String,
  pub kind: String,
  pub status: String, // done|failed|paused|running
  pub started_at_ms: i64,
  pub finished_at_ms: i64,
  pub duration_ms: i64,
  pub input_summary: String,
  pub output_summary: String,
  pub retries: i64,
  pub error: String,
  pub source: String, // recorded|event（事件账本补齐）
}

pub fn summarize_text(text: &str, max: usize) -> String {
  let t = text.trim();
  if t.chars().count() <= max { t.to_string() }
  else { format!("{}…", t.chars().take(max).collect::<String>()) }
}

#[allow(clippy::too_many_arguments)]
pub fn trace_insert(
  s: &Store, scope: &str, owner_id: &str, node_id: &str, node_title: &str,
  kind: &str, status: &str, started_at_ms: i64, finished_at_ms: i64,
  input: &str, output: &str, retries: i64, error: &str,
) -> Result<String, String> {
  let id = uuid::Uuid::new_v4().to_string();
  let finished = if finished_at_ms > 0 { finished_at_ms } else { now_ms() };
  s.conn.execute(
    "INSERT INTO node_traces VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
    params![id, scope, owner_id, node_id, node_title, kind, status,
            started_at_ms, finished, (finished - started_at_ms).max(0),
            summarize_text(input, 300), summarize_text(output, 300),
            retries, summarize_text(error, 300)])
    .map_err(|e| e.to_string())?;
  Ok(id)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub fn agentos_trace_record(
  app: AppHandle, scope: String, owner_id: String, node_id: String,
  node_title: String, kind: String, status: String, started_at_ms: i64,
  input_summary: String, output_summary: String, retries: i64, error: String,
) -> Result<String, String> {
  if scope != "goal" && scope != "canvas" {
    return Err(format!("trace scope 只能是 goal/canvas，收到 {scope}"));
  }
  with_store(&app, |s| trace_insert(s, &scope, &owner_id, &node_id,
    &node_title, &kind, &status, started_at_ms, now_ms(),
    &input_summary, &output_summary, retries, &error))
}

/// 事件账本补齐：把 goal 事件 node.started→node.done/failed/rework
/// 配对成 trace（老运行无 node_traces 记录时也能看时间线）。纯逻辑。
pub fn traces_from_events(
  goal_id: &str, events: &[super::store::Event],
) -> Vec<NodeTrace> {
  let mut out = vec![];
  let mut open: Vec<(String, i64)> = vec![]; // (title, started)
  for e in events {
    match e.kind.as_str() {
      "node.started" => open.push((e.payload.clone(), e.created_at_ms)),
      "node.done" | "node.failed" | "node.rework" => {
        let (title, started) = if open.is_empty() {
          (String::new(), e.created_at_ms)
        } else { open.remove(0) };
        out.push(NodeTrace {
          id: format!("event-{}", e.seq), scope: "goal".into(),
          owner_id: goal_id.into(), node_id: String::new(),
          node_title: title, kind: String::new(),
          status: match e.kind.as_str() {
            "node.done" => "done", "node.rework" => "paused",
            _ => "failed",
          }.into(),
          started_at_ms: started, finished_at_ms: e.created_at_ms,
          duration_ms: (e.created_at_ms - started).max(0),
          input_summary: String::new(),
          output_summary: summarize_text(&e.payload, 300),
          retries: 0, error: String::new(), source: "event".into(),
        });
      }
      _ => {}
    }
  }
  for (title, started) in open {
    out.push(NodeTrace {
      id: format!("event-open-{started}"), scope: "goal".into(),
      owner_id: goal_id.into(), node_id: String::new(), node_title: title,
      kind: String::new(), status: "running".into(),
      started_at_ms: started, finished_at_ms: 0, duration_ms: 0,
      input_summary: String::new(), output_summary: String::new(),
      retries: 0, error: String::new(), source: "event".into(),
    });
  }
  out
}

#[tauri::command]
pub fn agentos_traces_list(
  app: AppHandle, scope: String, owner_id: String, limit: i64,
) -> Result<Vec<NodeTrace>, String> {
  with_store(&app, |s| {
    let mut stmt = s.conn.prepare(
      "SELECT id,scope,owner_id,node_id,node_title,kind,status,started_at_ms,
       finished_at_ms,duration_ms,input_summary,output_summary,retries,error
       FROM node_traces WHERE scope=?1 AND owner_id=?2
       ORDER BY started_at_ms DESC LIMIT ?3").map_err(|e| e.to_string())?;
    let rows = stmt.query_map(
      params![scope, owner_id, limit.clamp(1, 500)], |r| {
        Ok(NodeTrace {
          id: r.get(0)?, scope: r.get(1)?, owner_id: r.get(2)?,
          node_id: r.get(3)?, node_title: r.get(4)?, kind: r.get(5)?,
          status: r.get(6)?, started_at_ms: r.get(7)?,
          finished_at_ms: r.get(8)?, duration_ms: r.get(9)?,
          input_summary: r.get(10)?, output_summary: r.get(11)?,
          retries: r.get(12)?, error: r.get(13)?, source: "recorded".into(),
        })
      }).map_err(|e| e.to_string())?;
    let mut traces: Vec<NodeTrace> =
      rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?;
    traces.reverse(); // 时间线正序
    if scope == "goal" {
      // 事件账本补齐：只补记录表未覆盖的早期事件（按完成时间去重粗判）
      let events = s.list_events(&owner_id, 0)?;
      let earliest = traces.first().map(|t| t.started_at_ms);
      for t in traces_from_events(&owner_id, &events) {
        if earliest.map(|e| t.finished_at_ms < e).unwrap_or(true) {
          traces.push(t);
        }
      }
      traces.sort_by_key(|t| t.started_at_ms);
    }
    Ok(traces)
  })
}

#[tauri::command]
pub fn agentos_traces_clear(
  app: AppHandle, scope: String, owner_id: String,
) -> Result<usize, String> {
  with_store(&app, |s| {
    s.conn.execute("DELETE FROM node_traces WHERE scope=?1 AND owner_id=?2",
      params![scope, owner_id]).map_err(|e| e.to_string())
  })
}

// ---------- App Mode 参数面板（借鉴 ComfyUI App Mode / Langflow Tweaks 形态） ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppParam {
  pub name: String,
  pub label: String,
  pub param_type: String, // text|number|bool|select
  pub required: bool,
  pub default_value: String,
  pub options: Vec<String>,
  pub source: String, // expose|var|prompt
}

/// 收集暴露参数：节点 config.expose 显式声明优先，其次变量总线已有
/// 变量，再次 prompt/config 中 {{变量}} 引用（排除 input/value 占位）。
/// 纯逻辑可测。
pub fn collect_app_params(
  texts: &[String], vars: &HashMap<String, String>, expose_jsons: &[String],
) -> Vec<AppParam> {
  let mut out: Vec<AppParam> = vec![];
  let mut seen: HashSet<String> = HashSet::new();
  for raw in expose_jsons {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(raw) else { continue };
    let Some(list) = v["expose"].as_array() else { continue };
    for item in list {
      let name = item["name"].as_str().unwrap_or("").trim();
      if name.is_empty() || !seen.insert(name.to_string()) { continue; }
      out.push(AppParam {
        name: name.into(),
        label: item["label"].as_str().unwrap_or(name).into(),
        param_type: item["type"].as_str().unwrap_or("text").into(),
        required: item["required"].as_bool().unwrap_or(false),
        default_value: item["default"].as_str().map(|s| s.to_string())
          .or_else(|| vars.get(name).cloned()).unwrap_or_default(),
        options: item["options"].as_array().map(|a| a.iter()
          .filter_map(|o| o.as_str().map(|s| s.to_string())).collect())
          .unwrap_or_default(),
        source: "expose".into(),
      });
    }
  }
  let mut var_names: Vec<&String> = vars.keys().collect();
  var_names.sort();
  for name in var_names {
    if seen.insert(name.clone()) {
      let val = &vars[name];
      out.push(AppParam {
        name: name.clone(), label: name.clone(),
        param_type: if val.parse::<f64>().is_ok() && !val.trim().is_empty() {
          "number"
        } else if val == "true" || val == "false" { "bool" } else { "text" }
          .into(),
        required: false, default_value: val.clone(), options: vec![],
        source: "var".into(),
      });
    }
  }
  for text in texts {
    let mut rest = text.as_str();
    while let Some(a) = rest.find("{{") {
      let Some(b) = rest[a..].find("}}") else { break };
      let name = rest[a + 2..a + b].trim();
      if !name.is_empty() && name != "input" && name != "value"
        && seen.insert(name.to_string()) {
        out.push(AppParam {
          name: name.into(), label: name.into(), param_type: "text".into(),
          required: true, default_value: String::new(), options: vec![],
          source: "prompt".into(),
        });
      }
      rest = &rest[a + b + 2..];
    }
  }
  out
}

fn app_params_for(s: &Store, scope: &str, owner_id: &str)
  -> Result<Vec<AppParam>, String> {
  let (texts, vars, exposes) = match scope {
    "canvas" => {
      let nodes = super::canvas::load_nodes(s, owner_id)?;
      (nodes.iter().map(|n| n.prompt.clone()).collect::<Vec<_>>(),
       super::canvas::load_vars(s, owner_id),
       nodes.iter().map(|n| n.config.clone()).collect::<Vec<_>>())
    }
    "goal" => {
      let nodes = load_nodes(s, owner_id)?;
      let vars: HashMap<String, String> = s.conn.query_row(
        "SELECT value FROM agentos_settings WHERE key=?1",
        params![format!("goal_vars:{owner_id}")], |r| r.get::<_, String>(0))
        .ok().and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default();
      (nodes.iter().map(|n| n.prompt.clone()).collect::<Vec<_>>(), vars, vec![])
    }
    other => return Err(format!("App Mode scope 只能是 goal/canvas，收到 {other}")),
  };
  Ok(collect_app_params(&texts, &vars, &exposes))
}

#[tauri::command]
pub fn agentos_app_params(
  app: AppHandle, scope: String, owner_id: String,
) -> Result<Vec<AppParam>, String> {
  with_store(&app, |s| app_params_for(s, &scope, &owner_id))
}

/// 校验并把 App Mode 表单值写入变量总线（canvas_vars/goal_vars）。
/// 必填为空、number/bool/select 非法明确报错，不写入半成品。
pub fn validate_app_values(
  params_def: &[AppParam], values: &HashMap<String, String>,
) -> Result<HashMap<String, String>, String> {
  let mut out = HashMap::new();
  for def in params_def {
    let val = values.get(&def.name).cloned()
      .unwrap_or_else(|| def.default_value.clone());
    let val = val.trim().to_string();
    if def.required && val.is_empty() {
      return Err(format!("参数「{}」必填", def.label));
    }
    if val.is_empty() { continue; }
    match def.param_type.as_str() {
      "number" if val.parse::<f64>().is_err() =>
        return Err(format!("参数「{}」需为数字，收到「{val}」", def.label)),
      "bool" if !matches!(val.as_str(), "true" | "false") =>
        return Err(format!("参数「{}」需为 true/false", def.label)),
      "select" if !def.options.is_empty() && !def.options.contains(&val) =>
        return Err(format!("参数「{}」只能选 {}", def.label, def.options.join("/"))),
      _ => {}
    }
    out.insert(def.name.clone(), val);
  }
  Ok(out)
}

#[tauri::command]
pub fn agentos_app_apply(
  app: AppHandle, scope: String, owner_id: String,
  values: HashMap<String, String>,
) -> Result<HashMap<String, String>, String> {
  with_store(&app, |s| {
    let defs = app_params_for(s, &scope, &owner_id)?;
    let applied = validate_app_values(&defs, &values)?;
    let key = match scope.as_str() {
      "canvas" => format!("canvas_vars:{owner_id}"),
      "goal" => format!("goal_vars:{owner_id}"),
      other => return Err(format!("App Mode scope 只能是 goal/canvas，收到 {other}")),
    };
    let mut vars: HashMap<String, String> = s.conn.query_row(
      "SELECT value FROM agentos_settings WHERE key=?1",
      params![key], |r| r.get::<_, String>(0))
      .ok().and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default();
    vars.extend(applied.clone());
    s.conn.execute(
      "INSERT INTO agentos_settings VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=?2",
      params![key, serde_json::to_string(&vars).unwrap()])
      .map_err(|e| e.to_string())?;
    Ok(applied)
  })
}

#[cfg(test)]
mod trace_app_tests {
  use super::*;

  #[test]
  fn traces_record_list_and_event_backfill() {
    let s = Store::open_memory().unwrap();
    trace_insert(&s, "canvas", "p1", "n1", "分类", "classify", "done",
      1000, 1600, "输入文本", "{\"category\":\"售后\"}", 1, "").unwrap();
    let (dur, retries): (i64, i64) = s.conn.query_row(
      "SELECT duration_ms,retries FROM node_traces WHERE owner_id='p1'",
      [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    assert_eq!((dur, retries), (600, 1));
    let ev = |seq: i64, kind: &str, payload: &str, at: i64| super::super::store::Event {
      goal_id: "g1".into(), seq, kind: kind.into(),
      payload: payload.into(), created_at_ms: at,
    };
    let traces = traces_from_events("g1", &[
      ev(1, "node.started", "计划", 100), ev(2, "node.done", "计划完成", 400),
      ev(3, "node.started", "执行", 500),
    ]);
    assert_eq!(traces.len(), 2);
    assert_eq!(traces[0].node_title, "计划");
    assert_eq!(traces[0].duration_ms, 300);
    assert_eq!(traces[0].source, "event");
    assert_eq!(traces[1].status, "running");
  }

  #[test]
  fn app_params_collect_and_validate() {
    let vars: HashMap<String, String> =
      [("count".into(), "3".into())].into_iter().collect();
    let defs = collect_app_params(
      &["分析{{topic}}，共{{count}}篇，{{input}}".into()], &vars,
      &[r#"{"expose":[{"name":"style","label":"风格","type":"select",
          "options":["正式","活泼"],"default":"正式","required":true}]}"#.into()]);
    let names: Vec<&str> = defs.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(names, vec!["style", "count", "topic"]);
    assert_eq!(defs[1].param_type, "number");
    assert!(defs[2].required);
    let ok: HashMap<String, String> =
      [("topic".into(), "新能源".into())].into_iter().collect();
    let applied = validate_app_values(&defs, &ok).unwrap();
    assert_eq!(applied["style"], "正式");
    assert_eq!(applied["topic"], "新能源");
    assert!(validate_app_values(&defs, &HashMap::new()).is_err());
    let bad: HashMap<String, String> = [("topic".into(), "x".into()),
      ("style".into(), "随意".into())].into_iter().collect();
    assert!(validate_app_values(&defs, &bad).is_err());
  }
}
