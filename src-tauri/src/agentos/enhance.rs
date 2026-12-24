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
pub fn pick_account<'a>(
  pool: &'a [PoolAccount],
  now: i64,
  exclude: &HashSet<String>,
) -> Option<&'a PoolAccount> {
  pool
    .iter()
    .filter(|a| a.enabled && a.cooldown_until_ms <= now && !exclude.contains(&a.id))
    .min_by_key(|a| a.last_ok_ms)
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
      let until = now + cooldown_minutes(fails) * 60_000;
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

fn memory_insert(s: &Store, scope: &str, title: &str, content: &str, goal_id: &str)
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
  let mut scored: Vec<(Memory, f64)> = memories.iter()
    .map(|m| (m.clone(), cosine(&q, &term_freq(&format!("{} {}", m.title, m.content)))))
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
    Ok(rank_memories(&load_memories(s)?, &query, top_k).into_iter().map(|(m, _)| m).collect())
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
    Ok(format_memory_context(&rank_memories(&load_memories(s)?, &query, top_k)))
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

fn audit(s: &Store, tool: &str, args: &str, ok: bool) {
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
    let text = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
    audit(s, "file_read", &rel, true);
    Ok(text.chars().take(200_000).collect())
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
  let _ = with_store(&app, |s| { audit(s, "http_get", &url, true); Ok(()) });
  Ok(text.chars().take(200_000).collect())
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
    Ok(build_report(&goal, &load_nodes(s, &goal_id)?, &s.list_events(&goal_id, 0)?))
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
      "SELECT id,name,cron,template,input,enabled,next_run_ms,missed_policy FROM schedules ORDER BY next_run_ms",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(super::Schedule {
        id: r.get(0)?, name: r.get(1)?, cron: r.get(2)?, template: r.get(3)?,
        input: r.get(4)?, enabled: r.get::<_, i64>(5)? != 0,
        next_run_ms: r.get(6)?, missed_policy: r.get(7)?,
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
