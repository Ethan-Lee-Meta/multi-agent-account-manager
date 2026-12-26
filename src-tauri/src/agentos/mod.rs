//! AgentOS 编排层（阶段0-4）：任务图、事件账本、预算/审批/验证/模板、
//! 知识库、定时触发。只新增模块，不改 protocol_* 登录实现。
pub mod canvas;
pub mod enhance;
pub mod extra;
pub mod round5;
pub mod round6;
pub mod round7;
pub mod round8;
pub mod round9;
pub mod round10;
pub mod round11;
pub mod round12;
pub mod round13;
pub mod round14;
pub mod round15;
pub mod round16;
pub mod round17;
pub mod round18;
pub mod round19;
pub mod round20;
pub mod round21;
pub mod round22;
pub mod round23;
pub mod round24;
pub mod round25;
pub mod board;
pub mod desk;
pub mod omp;
pub mod research;
pub mod patterns;
pub mod governance;
pub mod automation;
pub mod store;

use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, OnceLock};
use store::{now_ms, Event, Goal, Store, TaskNode};
use tauri::{AppHandle, Manager};

static STORE: OnceLock<Mutex<Option<Store>>> = OnceLock::new();

pub(crate) fn with_store<T>(app: &AppHandle, f: impl FnOnce(&Store) -> Result<T, String>) -> Result<T, String> {
  let cell = STORE.get_or_init(|| Mutex::new(None));
  let mut guard = cell.lock().map_err(|_| "agentos store lock poisoned".to_string())?;
  if guard.is_none() {
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    *guard = Some(Store::open(&dir.join("agentos.db"))?);
  }
  f(guard.as_ref().unwrap())
}

// ---------- 纯逻辑（可单测） ----------

/// 依赖全部完成且自身 pending 的节点 = ready；检测环。
pub fn ready_node_ids(nodes: &[TaskNode]) -> Result<Vec<String>, String> {
  let by_id: HashMap<&str, &TaskNode> = nodes.iter().map(|n| (n.id.as_str(), n)).collect();
  // 环检测（DFS）
  fn visit<'a>(
    id: &'a str,
    by_id: &HashMap<&'a str, &'a TaskNode>,
    state: &mut HashMap<&'a str, u8>,
  ) -> Result<(), String> {
    match state.get(id) {
      Some(1) => return Err(format!("任务图存在环: {id}")),
      Some(2) => return Ok(()),
      _ => {}
    }
    state.insert(id, 1);
    if let Some(n) = by_id.get(id) {
      for dep in &n.depends_on {
        visit(dep, by_id, state)?;
      }
    }
    state.insert(id, 2);
    Ok(())
  }
  let mut state = HashMap::new();
  for n in nodes {
    visit(&n.id, &by_id, &mut state)?;
  }
  Ok(nodes
    .iter()
    .filter(|n| n.status == "pending")
    .filter(|n| {
      n.depends_on.iter().all(|d| {
        by_id.get(d.as_str())
          .map(|x| matches!(x.status.as_str(), "done" | "compensated" | "skipped"))
          .unwrap_or(false)
      })
    })
    .map(|n| n.id.clone())
    .collect())
}

pub fn budget_exceeded(goal: &Goal) -> bool {
  goal.budget_limit > 0.0 && goal.budget_spent >= goal.budget_limit
}

/// 极简 cron：支持 "分 时 日 月 周"，字段为 * 或数字或 */n。
/// 返回 from_ms 之后下一次触发（分钟粒度，UTC+8 本地语义由调用方偏移处理，
/// 这里按 UTC 计算并在文档中注明）。
pub fn next_cron_ms(expr: &str, from_ms: i64) -> Result<i64, String> {
  let fields: Vec<&str> = expr.split_whitespace().collect();
  if fields.len() != 5 {
    return Err("cron 需 5 个字段: 分 时 日 月 周".into());
  }
  let parse = |f: &str, max: i64| -> Result<HashSet<i64>, String> {
    if f == "*" {
      return Ok((0..=max).collect());
    }
    if let Some(step) = f.strip_prefix("*/") {
      let step: i64 = step.parse().map_err(|_| "cron 步长无效".to_string())?;
      if step <= 0 {
        return Err("cron 步长无效".into());
      }
      return Ok((0..=max).step_by(step as usize).collect());
    }
    f.split(',')
      .map(|p| p.parse::<i64>().map_err(|_| "cron 字段无效".to_string()))
      .collect()
  };
  let mins = parse(fields[0], 59)?;
  let hours = parse(fields[1], 23)?;
  let doms = parse(fields[2], 31)?;
  let months = parse(fields[3], 12)?;
  let dows = parse(fields[4], 6)?;
  // 从下一分钟起逐分钟找，最多找 366 天
  let mut t = (from_ms / 60_000 + 1) * 60_000;
  for _ in 0..(366 * 24 * 60) {
    let days = t.div_euclid(86_400_000);
    let tod = t.rem_euclid(86_400_000);
    let (hour, min) = (tod / 3_600_000, (tod % 3_600_000) / 60_000);
    // civil from days (Howard Hinnant 算法)
    let z = days + 719_468;
    let _era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let dom = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let dow = (days + 4).rem_euclid(7); // 1970-01-01 周四
    if mins.contains(&min)
      && hours.contains(&hour)
      && doms.contains(&dom)
      && months.contains(&month)
      && dows.contains(&dow)
    {
      return Ok(t);
    }
    t += 60_000;
  }
  Err("cron 一年内无触发点".into())
}

/// 知识库切分与词频余弦检索（无外部嵌入依赖的基线实现；
/// 后续可替换为 embedding 向量，接口不变）。
pub fn chunk_text(text: &str, size: usize) -> Vec<String> {
  let chars: Vec<char> = text.chars().collect();
  if chars.is_empty() {
    return vec![];
  }
  chars
    .chunks(size.max(50))
    .map(|c| c.iter().collect::<String>())
    .filter(|s| !s.trim().is_empty())
    .collect()
}

pub fn term_freq(text: &str) -> HashMap<String, f64> {
  let mut map = HashMap::new();
  let lower = text.to_lowercase();
  let mut cur = String::new();
  let mut flush = |cur: &mut String, map: &mut HashMap<String, f64>| {
    if cur.len() >= 2 {
      *map.entry(cur.clone()).or_insert(0.0) += 1.0;
    }
    cur.clear();
  };
  for ch in lower.chars() {
    if ('\u{4e00}'..='\u{9fff}').contains(&ch) {
      flush(&mut cur, &mut map);
      *map.entry(ch.to_string()).or_insert(0.0) += 1.0;
    } else if ch.is_alphanumeric() {
      cur.push(ch);
    } else {
      flush(&mut cur, &mut map);
    }
  }
  flush(&mut cur, &mut map);
  map
}

pub fn cosine(a: &HashMap<String, f64>, b: &HashMap<String, f64>) -> f64 {
  let dot: f64 = a.iter().filter_map(|(k, v)| b.get(k).map(|w| v * w)).sum();
  let na: f64 = a.values().map(|v| v * v).sum::<f64>().sqrt();
  let nb: f64 = b.values().map(|v| v * v).sum::<f64>().sqrt();
  if na == 0.0 || nb == 0.0 {
    0.0
  } else {
    dot / (na * nb)
  }
}

// ---------- 模板 ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TemplateNode {
  pub key: String,
  pub title: String,
  pub kind: String,
  pub prompt: String,
  pub depends_on: Vec<String>,
}

pub fn builtin_templates() -> Vec<(String, Vec<TemplateNode>)> {
  let n = |key: &str, title: &str, kind: &str, prompt: &str, deps: &[&str]| TemplateNode {
    key: key.into(),
    title: title.into(),
    kind: kind.into(),
    prompt: prompt.into(),
    depends_on: deps.iter().map(|s| s.to_string()).collect(),
  };
  vec![
    (
      "peer".into(),
      vec![
        n("plan", "计划", "task", "为目标制定分析计划，列出关键问题与证据需求。", &[]),
        n("execute", "执行分析", "task", "按计划收集证据并完成分析，标注来源。", &["plan"]),
        n("express", "表达", "task", "把分析写成结构化报告，结论先行。", &["execute"]),
        n("review", "评审", "verify", "独立评审报告：证据是否支撑结论，有无遗漏。", &["express"]),
      ],
    ),
    (
      "doe".into(),
      vec![
        n("mine", "数据挖掘", "task", "围绕目标挖掘数据与事实，区分事实与推测。", &[]),
        n("opinion", "观点注入", "task", "注入领域专家观点与反方意见。", &["mine"]),
        n("express", "表达", "task", "综合成结论与建议。", &["opinion"]),
      ],
    ),
    (
      "sop".into(),
      vec![
        n("pm", "产品经理", "task", "写需求与验收标准。", &[]),
        n("arch", "架构师", "task", "基于需求做技术设计。", &["pm"]),
        n("dev", "开发", "task", "按设计实现。", &["arch"]),
        n("qa", "评审", "verify", "按验收标准评审实现。", &["dev"]),
      ],
    ),
    (
      "debate".into(),
      vec![
        n("pro", "正方论证", "task", "为目标主张做最强论证，给出证据。", &[]),
        n("con", "反方论证", "task", "为目标主张的反面做最强论证，给出证据与风险。", &[]),
        n("judge", "裁判裁决", "verify", "比较正反论证，裁决哪方证据更强并给出最终建议。", &["pro", "con"]),
      ],
    ),
    (
      "vote".into(),
      vec![
        n("plan_a", "方案A", "task", "独立给出方案A：做法、成本、风险。", &[]),
        n("plan_b", "方案B", "task", "独立给出方案B（与常规思路不同）：做法、成本、风险。", &[]),
        n("plan_c", "方案C", "task", "独立给出方案C（低成本优先）：做法、成本、风险。", &[]),
        n("vote", "投票汇总", "task", "对三个方案按可行性/成本/风险打分投票，选出胜出方案并说明理由。", &["plan_a", "plan_b", "plan_c"]),
      ],
    ),
    (
      "score".into(),
      vec![
        n("cand_a", "候选1", "task", "独立完成任务，产出候选1。", &[]),
        n("cand_b", "候选2", "task", "独立完成任务，产出候选2（换一种风格/结构）。", &[]),
        n("cand_c", "候选3", "task", "独立完成任务，产出候选3（简洁版）。", &[]),
        n("judge", "评审打分选优", "verify", "按准确性/完整性/可读性给三个候选打分，选出最优并说明。", &["cand_a", "cand_b", "cand_c"]),
      ],
    ),
    (
      "intake".into(),
      vec![
        n("classify", "问题分类", "classify",
          "{\"categories\":[{\"name\":\"咨询\",\"keywords\":[\"怎么\",\"如何\",\"请问\"]},{\"name\":\"投诉\",\"keywords\":[\"投诉\",\"退款\",\"故障\"]},{\"name\":\"商机\",\"keywords\":[\"采购\",\"报价\",\"合作\"]}],\"defaultCategory\":\"其他\",\"outputVar\":\"category\"}",
          &[]),
        n("extract", "参数提取", "extract",
          "{\"fields\":[{\"name\":\"主题\",\"required\":false},{\"name\":\"期限\",\"required\":false}],\"outputVar\":\"params\"}",
          &["classify"]),
        n("handle", "按类别处理", "task",
          "按类别「{{category}}」处理该问题，给出答复或下一步动作。提取参数：{{params}}",
          &["extract"]),
        n("review", "评审", "verify", "评审处理是否对症、是否遗漏关键信息。", &["handle"]),
      ],
    ),
    (
      "groupchat".into(),
      vec![
        n("host_open", "主持人开场", "task", "你是主持人：提出议题、发言规则与收尾标准，点名第一位成员发言。", &[]),
        n("member_a", "成员A发言", "task", "你是成员A：基于共享会话历史发表观点，给出证据，并@下一位成员。", &["host_open"]),
        n("member_b", "成员B发言", "task", "你是成员B：回应上一位成员，补充或反驳并给出证据，并@下一位成员。", &["member_a"]),
        n("member_c", "成员C发言", "task", "你是成员C：从不同角度补充，指出分歧与待验证点。", &["member_b"]),
        n("host_close", "主持人汇总", "verify", "你是主持人：汇总共识与分歧，给出结论；讨论充分时以【讨论结束】收尾。", &["member_c"]),
      ],
    ),
    (
      "ppt".into(),
      vec![
        n("outline", "大纲", "task", "生成 PPT 大纲，每页一个论点。", &[]),
        n("approve", "确认大纲", "approval", "人工确认大纲后继续。", &["outline"]),
        n("research", "并行调研", "task", "为每页补充证据与数据。", &["approve"]),
        n("slides", "逐页生成", "task", "逐页生成标题、正文与配图说明。", &["research"]),
        n("check", "检查", "verify", "检查逻辑、数据一致性与错别字。", &["slides"]),
      ],
    ),
  ]
}

// ---------- 命令 ----------

#[tauri::command]
pub fn agentos_health(app: AppHandle) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let goals: i64 = s
      .conn
      .query_row("SELECT COUNT(*) FROM goals", [], |r| r.get(0))
      .map_err(|e| e.to_string())?;
    Ok(serde_json::json!({"ok": true, "goals": goals, "version": "stage0-4"}))
  })
}

#[tauri::command]
pub fn agentos_create_goal(
  app: AppHandle,
  title: String,
  input: String,
  template: String,
  budget_limit: f64,
) -> Result<Goal, String> {
  with_store(&app, |s| {
    let tnodes = builtin_templates().into_iter()
      .find(|(k, _)| *k == template)
      .map(|(_, n)| n).unwrap_or_default();
    create_goal_in_store(s, title, input, template, budget_limit, &tnodes)
  })
}

/// 目标+任务图创建（内置模板与阶段 3 模式模板共用同一路径）。
pub(crate) fn create_goal_in_store(
  s: &Store, title: String, input: String, template: String,
  budget_limit: f64, tnodes: &[TemplateNode],
) -> Result<Goal, String> {
    let goal = Goal {
      id: uuid::Uuid::new_v4().to_string(),
      title,
      input,
      template: template.clone(),
      status: "planned".into(),
      budget_limit,
      budget_spent: 0.0,
      created_at_ms: now_ms(),
    };
    s.conn
      .execute(
        "INSERT INTO goals VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
        params![goal.id, goal.title, goal.input, goal.template, goal.status,
                goal.budget_limit, goal.budget_spent, goal.created_at_ms],
      )
      .map_err(|e| e.to_string())?;
    // 模板展开为任务图
    {
      let ids: HashMap<String, String> = tnodes
        .iter()
        .map(|t| (t.key.clone(), uuid::Uuid::new_v4().to_string()))
        .collect();
      for t in tnodes {
        let deps: Vec<String> = t.depends_on.iter().filter_map(|d| ids.get(d).cloned()).collect();
        s.conn
          .execute(
            "INSERT INTO task_nodes VALUES(?1,?2,?3,?4,?5,'','',?6,'pending',0,2,'',0)",
            params![ids[&t.key], goal.id, t.title, t.kind,
                    format!("{}\n\n目标：{}", t.prompt, goal.input),
                    serde_json::to_string(&deps).unwrap()],
          )
          .map_err(|e| e.to_string())?;
      }
    }
    s.append_event(&goal.id, "goal.created", &goal.title)?;
    Ok(goal)
}

pub(crate) fn load_nodes(s: &Store, goal_id: &str) -> Result<Vec<TaskNode>, String> {
  let mut stmt = s
    .conn
    .prepare("SELECT id,goal_id,title,kind,prompt,provider_id,account_uuid,depends_on,status,retries,max_retries,output,cost FROM task_nodes WHERE goal_id=?1")
    .map_err(|e| e.to_string())?;
  let rows = stmt
    .query_map(params![goal_id], |r| {
      let deps: String = r.get(7)?;
      Ok(TaskNode {
        id: r.get(0)?,
        goal_id: r.get(1)?,
        title: r.get(2)?,
        kind: r.get(3)?,
        prompt: r.get(4)?,
        provider_id: r.get(5)?,
        account_uuid: r.get(6)?,
        depends_on: serde_json::from_str(&deps).unwrap_or_default(),
        status: r.get(8)?,
        retries: r.get(9)?,
        max_retries: r.get(10)?,
        output: r.get(11)?,
        cost: r.get(12)?,
      })
    })
    .map_err(|e| e.to_string())?;
  rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn agentos_list_goals(app: AppHandle) -> Result<Vec<Goal>, String> {
  with_store(&app, |s| {
    let mut stmt = s
      .conn
      .prepare("SELECT id,title,input,template,status,budget_limit,budget_spent,created_at_ms FROM goals ORDER BY created_at_ms DESC")
      .map_err(|e| e.to_string())?;
    let rows = stmt
      .query_map([], |r| {
        Ok(Goal {
          id: r.get(0)?,
          title: r.get(1)?,
          input: r.get(2)?,
          template: r.get(3)?,
          status: r.get(4)?,
          budget_limit: r.get(5)?,
          budget_spent: r.get(6)?,
          created_at_ms: r.get(7)?,
        })
      })
      .map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
  })
}

#[tauri::command]
pub fn agentos_list_nodes(app: AppHandle, goal_id: String) -> Result<Vec<TaskNode>, String> {
  with_store(&app, |s| load_nodes(s, &goal_id))
}

#[tauri::command]
pub fn agentos_list_events(
  app: AppHandle,
  goal_id: String,
  after_seq: i64,
) -> Result<Vec<Event>, String> {
  with_store(&app, |s| s.list_events(&goal_id, after_seq))
}

#[tauri::command]
pub fn agentos_assign_node(
  app: AppHandle,
  node_id: String,
  provider_id: String,
  account_uuid: String,
) -> Result<(), String> {
  with_store(&app, |s| {
    s.conn
      .execute(
        "UPDATE task_nodes SET provider_id=?1, account_uuid=?2 WHERE id=?3",
        params![provider_id, account_uuid, node_id],
      )
      .map_err(|e| e.to_string())?;
    Ok(())
  })
}

/// 推进调度：预算熔断检查 → ready 节点中审批类挂起、其余标 running 并返回待派发清单。
/// 真正派发由前端/执行器调用既有单聊通道后回填 agentos_complete_node。
#[tauri::command]
pub fn agentos_advance(app: AppHandle, goal_id: String) -> Result<Vec<TaskNode>, String> {
  with_store(&app, |s| {
    let goal = agentos_list_goals_inner(s)?
      .into_iter()
      .find(|g| g.id == goal_id)
      .ok_or("goal 不存在")?;
    if budget_exceeded(&goal) {
      s.conn
        .execute("UPDATE goals SET status='paused' WHERE id=?1", params![goal_id])
        .map_err(|e| e.to_string())?;
      s.append_event(&goal_id, "goal.budget_paused", "预算熔断")?;
      return Ok(vec![]);
    }
    let nodes = load_nodes(s, &goal_id)?;
    let ready = ready_node_ids(&nodes)?;
    // 阶段4 预算硬门禁：本批预计超上限则暂停待确认，不派发（Rust 裁决）
    let batch = ready.iter()
      .filter(|id| nodes.iter().any(|n| &n.id == *id && n.kind != "approval"))
      .count() as i64;
    if batch > 0 && !governance::budget_gate_in_store(s, &goal_id, batch)? {
      return Ok(vec![]);
    }
    let mut dispatch = vec![];
    for id in ready {
      let node = nodes.iter().find(|n| n.id == id).unwrap().clone();
      if node.kind == "approval" {
        s.conn
          .execute(
            "UPDATE task_nodes SET status='awaiting_approval' WHERE id=?1",
            params![id],
          )
          .map_err(|e| e.to_string())?;
        s.append_event(&goal_id, "node.awaiting_approval", &node.title)?;
      } else {
        s.conn
          .execute("UPDATE task_nodes SET status='running' WHERE id=?1", params![id])
          .map_err(|e| e.to_string())?;
        s.append_event(&goal_id, "node.started", &node.title)?;
        // Watchdog 启动时间存 settings（不加列，避免破坏位置 INSERT）
        let _ = s.conn.execute(
          "INSERT INTO agentos_settings VALUES(?1,?2)
           ON CONFLICT(key) DO UPDATE SET value=?2",
          params![format!("node_started:{id}"), store::now_ms().to_string()],
        );
        dispatch.push(node);
      }
    }
    if dispatch.is_empty() {
      let all_done = load_nodes(s, &goal_id)?.iter()
        .all(|n| matches!(n.status.as_str(), "done" | "compensated" | "skipped"));
      if all_done {
        s.conn
          .execute("UPDATE goals SET status='done' WHERE id=?1", params![goal_id])
          .map_err(|e| e.to_string())?;
        s.append_event(&goal_id, "goal.done", "")?;
      }
    }
    Ok(dispatch)
  })
}

fn agentos_list_goals_inner(s: &Store) -> Result<Vec<Goal>, String> {
  let mut stmt = s
    .conn
    .prepare("SELECT id,title,input,template,status,budget_limit,budget_spent,created_at_ms FROM goals")
    .map_err(|e| e.to_string())?;
  let rows = stmt
    .query_map([], |r| {
      Ok(Goal {
        id: r.get(0)?, title: r.get(1)?, input: r.get(2)?, template: r.get(3)?,
        status: r.get(4)?, budget_limit: r.get(5)?, budget_spent: r.get(6)?,
        created_at_ms: r.get(7)?,
      })
    })
    .map_err(|e| e.to_string())?;
  rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn agentos_complete_node(
  app: AppHandle,
  node_id: String,
  output: String,
  cost: f64,
  passed: bool,
) -> Result<String, String> {
  with_store(&app, |s| {
    let (goal_id, kind, retries, max_retries): (String, String, i64, i64) = s
      .conn
      .query_row(
        "SELECT goal_id,kind,retries,max_retries FROM task_nodes WHERE id=?1",
        params![node_id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
      )
      .map_err(|e| e.to_string())?;
    if kind == "verify" && !passed && retries < max_retries {
      // 验证不通过：本节点与上游依赖节点返工
      s.conn
        .execute(
          "UPDATE task_nodes SET status='pending', retries=retries+1 WHERE id=?1",
          params![node_id],
        )
        .map_err(|e| e.to_string())?;
      s.append_event(&goal_id, "node.rework", &output)?;
      return Ok("rework".into());
    }
    // 第十九轮响应前置声明门：通过但缺声明标记→扣留待补声明
    if passed && round19::declaration_gate_hold(
      s, &goal_id, &node_id, &output, cost)?
    {
      return Ok("declaration_hold".into());
    }
    let status = if passed { "done" } else { "failed" };
    s.conn
      .execute(
        "UPDATE task_nodes SET status=?1, output=?2, cost=?3 WHERE id=?4",
        params![status, output, cost, node_id],
      )
      .map_err(|e| e.to_string())?;
    s.conn
      .execute(
        "UPDATE goals SET budget_spent=budget_spent+?1 WHERE id=?2",
        params![cost, goal_id],
      )
      .map_err(|e| e.to_string())?;
    // 产物版本化：同节点 output 每次完成生成新版本（不覆盖历史）
    round7::artifact_save_in_store(s, &goal_id, &node_id, "output", &output,
      if passed { "节点完成" } else { "节点失败产物" })?;
    s.append_event(&goal_id, &format!("node.{status}"), &output)?;
    // 第二十轮：溯源凭证自动签发 + 迭代级自动检查点（启用时）
    if passed {
      round20::provenance_auto_issue(s, &goal_id, &node_id, &output);
    }
    round20::iteration_checkpoint_auto(s, &goal_id, &node_id);
    // 第十四轮 Transcript 通道：节点完成登记 assistant 消息（启用时）
    let _ = round14::transcript_append_in_store(
      s, &goal_id, &node_id, "assistant", &output);
    Ok(status.into())
  })
}

#[tauri::command]
pub fn agentos_approve_node(app: AppHandle, node_id: String, approved: bool) -> Result<(), String> {
  with_store(&app, |s| {
    let goal_id: String = s
      .conn
      .query_row("SELECT goal_id FROM task_nodes WHERE id=?1", params![node_id], |r| r.get(0))
      .map_err(|e| e.to_string())?;
    let status = if approved { "done" } else { "failed" };
    s.conn
      .execute("UPDATE task_nodes SET status=?1 WHERE id=?2", params![status, node_id])
      .map_err(|e| e.to_string())?;
    s.append_event(&goal_id, &format!("node.{status}"), "approval")?;
    Ok(())
  })
}

/// v4 多 take 选定回写引擎：选定候选（图/视频）写入审批节点 output，
/// 下游派发时经上游产出注入（如图生视频用选定关键帧）；同时记事件审计。
/// 只写选定引用，不改变审批状态（仍需人工确认通过，安全默认值不变）。
#[tauri::command]
pub fn agentos_select_take(
  app: AppHandle, node_id: String, media_url: String,
) -> Result<(), String> {
  if media_url.trim().is_empty() {
    return Err("选定候选不能为空".into());
  }
  with_store(&app, |s| {
    let goal_id: String = s
      .conn
      .query_row("SELECT goal_id FROM task_nodes WHERE id=?1",
        params![node_id], |r| r.get(0))
      .map_err(|_| "节点不存在".to_string())?;
    s.conn
      .execute(
        "UPDATE task_nodes SET output=?1 WHERE id=?2",
        params![format!("【选定候选】{}", media_url.trim()), node_id],
      )
      .map_err(|e| e.to_string())?;
    s.append_event(&goal_id, "node.take_selected", media_url.trim())?;
    Ok(())
  })
}

/// 失败节点显式重试：failed/rejected 节点回 pending 等待重新派发，
/// 下游未完成节点不受影响；已完成节点拒绝（防误重跑）。记事件审计。
#[tauri::command]
pub fn agentos_retry_node(app: AppHandle, node_id: String) -> Result<(), String> {
  with_store(&app, |s| {
    let (goal_id, status): (String, String) = s
      .conn
      .query_row("SELECT goal_id,status FROM task_nodes WHERE id=?1",
        params![node_id], |r| Ok((r.get(0)?, r.get(1)?)))
      .map_err(|_| "节点不存在".to_string())?;
    if !["failed", "rejected"].contains(&status.as_str()) {
      return Err(format!("节点状态 {status} 不可重试（仅失败节点可重试）"));
    }
    s.conn
      .execute("UPDATE task_nodes SET status='pending' WHERE id=?1", params![node_id])
      .map_err(|e| e.to_string())?;
    s.append_event(&goal_id, "node.retry_requested", &node_id)?;
    Ok(())
  })
}

#[tauri::command]
pub fn agentos_templates() -> Vec<String> {
  builtin_templates().into_iter().map(|(k, _)| k).collect()
}

// ---------- 知识库 ----------

#[tauri::command]
pub fn agentos_kb_add(
  app: AppHandle,
  collection: String,
  name: String,
  content: String,
) -> Result<usize, String> {
  with_store(&app, |s| {
    let doc_id = uuid::Uuid::new_v4().to_string();
    s.conn
      .execute(
        "INSERT INTO kb_docs VALUES(?1,?2,?3,?4,?5)",
        params![doc_id, collection, name, content, now_ms()],
      )
      .map_err(|e| e.to_string())?;
    let chunks = chunk_text(&content, 800);
    for (i, chunk) in chunks.iter().enumerate() {
      let terms = serde_json::to_string(&term_freq(chunk)).unwrap();
      s.conn
        .execute(
          "INSERT INTO kb_chunks VALUES(?1,?2,?3,?4,?5)",
          params![uuid::Uuid::new_v4().to_string(), doc_id, i as i64, chunk, terms],
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(chunks.len())
  })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KbHit {
  pub doc_name: String,
  pub text: String,
  pub score: f64,
}

#[tauri::command]
pub fn agentos_kb_search(
  app: AppHandle,
  collection: String,
  query: String,
  top_k: usize,
) -> Result<Vec<KbHit>, String> {
  with_store(&app, |s| {
    let q = term_freq(&query);
    let mut stmt = s
      .conn
      .prepare(
        "SELECT d.name, c.text, c.terms FROM kb_chunks c JOIN kb_docs d ON d.id=c.doc_id
         WHERE (?1='' OR d.collection=?1)",
      )
      .map_err(|e| e.to_string())?;
    let rows = stmt
      .query_map(params![collection], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?))
      })
      .map_err(|e| e.to_string())?;
    let mut hits: Vec<KbHit> = vec![];
    for row in rows {
      let (name, text, terms) = row.map_err(|e| e.to_string())?;
      let tf: HashMap<String, f64> = serde_json::from_str(&terms).unwrap_or_default();
      let score = cosine(&q, &tf);
      if score > 0.0 {
        hits.push(KbHit { doc_name: name, text, score });
      }
    }
    hits.sort_by(|a, b| b.score.partial_cmp(&a.score).unwrap_or(std::cmp::Ordering::Equal));
    hits.truncate(top_k.max(1));
    Ok(hits)
  })
}

// ---------- 定时 ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Schedule {
  pub id: String,
  pub name: String,
  pub cron: String,
  pub template: String,
  pub input: String,
  pub enabled: bool,
  pub next_run_ms: i64,
  pub missed_policy: String,
  #[serde(default = "default_overlap")]
  pub overlap_policy: String, // skip|queue|parallel
  #[serde(default = "default_parallel")]
  pub parallel_limit: i64,
  #[serde(default)]
  pub backfill: bool,
}

fn default_overlap() -> String { "skip".into() }
fn default_parallel() -> i64 { 1 }

#[tauri::command]
pub fn agentos_schedule_add(
  app: AppHandle,
  name: String,
  cron: String,
  template: String,
  input: String,
  missed_policy: String,
  overlap_policy: String,
  parallel_limit: i64,
  backfill: bool,
) -> Result<Schedule, String> {
  let next = next_cron_ms(&cron, now_ms())?;
  let overlap_policy = round5::normalize_overlap(&overlap_policy)?;
  with_store(&app, |s| {
    let sch = Schedule {
      id: uuid::Uuid::new_v4().to_string(),
      name,
      cron,
      template,
      input,
      enabled: true,
      next_run_ms: next,
      missed_policy: if backfill { "backfill".into() } else { missed_policy },
      overlap_policy,
      parallel_limit: parallel_limit.clamp(1, 20),
      backfill,
    };
    s.conn
      .execute(
        "INSERT INTO schedules(id,name,cron,template,input,enabled,last_run_ms,
           next_run_ms,missed_policy,overlap_policy,parallel_limit,backfill)
         VALUES(?1,?2,?3,?4,?5,1,0,?6,?7,?8,?9,?10)",
        params![sch.id, sch.name, sch.cron, sch.template, sch.input,
                sch.next_run_ms, sch.missed_policy, sch.overlap_policy,
                sch.parallel_limit, sch.backfill as i64],
      )
      .map_err(|e| e.to_string())?;
    Ok(sch)
  })
}

/// due 轮询：按重叠策略/backfill 处理到期定时并创建 Goal，
/// 决策记 trigger_logs、运行记 schedule_runs。返回本次启动的定时。
#[tauri::command]
pub fn agentos_schedule_due(app: AppHandle) -> Result<Vec<Schedule>, String> {
  with_store(&app, |s| round5::schedule_due_in_store(s, now_ms()))
}

#[tauri::command]
pub fn agentos_stats(app: AppHandle, goal_id: String) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let nodes = load_nodes(s, &goal_id)?;
    let events = s.list_events(&goal_id, 0)?;
    let done = nodes.iter().filter(|n| n.status == "done").count();
    let cost: f64 = nodes.iter().map(|n| n.cost).sum();
    Ok(serde_json::json!({
      "nodes": nodes.len(), "done": done, "events": events.len(), "cost": cost
    }))
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  fn node(id: &str, status: &str, deps: &[&str]) -> TaskNode {
    TaskNode {
      id: id.into(), goal_id: "g".into(), title: id.into(), kind: "task".into(),
      prompt: "".into(), provider_id: "".into(), account_uuid: "".into(),
      depends_on: deps.iter().map(|s| s.to_string()).collect(),
      status: status.into(), retries: 0, max_retries: 2, output: "".into(), cost: 0.0,
    }
  }

  #[test]
  fn ready_respects_dependencies() {
    let nodes = vec![node("a", "done", &[]), node("b", "pending", &["a"]), node("c", "pending", &["b"])];
    assert_eq!(ready_node_ids(&nodes).unwrap(), vec!["b".to_string()]);
  }

  #[test]
  fn cycle_detected() {
    let nodes = vec![node("a", "pending", &["b"]), node("b", "pending", &["a"])];
    assert!(ready_node_ids(&nodes).is_err());
  }

  #[test]
  fn cron_next_daily() {
    // 2026-12-23T00:00:00Z
    let from = 1_767_225_600_000i64;
    let next = next_cron_ms("0 9 * * *", from).unwrap();
    assert_eq!(next, from + 9 * 3_600_000);
    assert!(next_cron_ms("bad", from).is_err());
  }

  #[test]
  fn kb_cosine_ranks_relevant_first() {
    let q = term_freq("新能源 行业 机会");
    let a = term_freq("新能源汽车行业机会与风险分析");
    let b = term_freq("今天天气晴朗适合散步");
    assert!(cosine(&q, &a) > cosine(&q, &b));
  }

  #[test]
  fn store_event_ledger_sequences() {
    let s = Store::open_memory().unwrap();
    s.append_event("g1", "goal.created", "").unwrap();
    let ev = s.append_event("g1", "node.started", "").unwrap();
    assert_eq!(ev.seq, 2);
    assert_eq!(s.list_events("g1", 1).unwrap().len(), 1);
  }

  #[test]
  fn templates_expandable() {
    let t = builtin_templates();
    assert_eq!(t.len(), 9);
    assert!(t.iter().any(|(k, _)| k == "peer"));
    assert!(t.iter().any(|(k, _)| k == "intake"));
  }
}
