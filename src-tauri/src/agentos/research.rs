//! 研究报告闭环 + 总控首页（设计 v2 阶段0）：
//! - 首页概览（最近目标 / 运行中 / 待审批 / 运行节点 / 安全开关）
//! - 安全默认值（自动批准 / 自动换号，默认都关，存 agentos_settings）
//! - 指挥官拆解预览（复用 enhance::parse_plan，只回 task 标题）
//! - 研究目标创建：确认子题清单(approval) → 子题并行 task → 交叉评审
//!   → 撰写研究报告 → 验收核对(verify)；验收标准存 goal_vars criteria。
//! - 验收判定：按节点状态与产出中的引用标记如实判定 pass/fail/unverified，
//!   节点未完成一律 unverified，不假装通过。
use super::enhance::parse_plan;
use super::store::{now_ms, Goal, Store, TaskNode};
use super::{load_nodes, with_store};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use tauri::AppHandle;

// ---------- 安全默认值 ----------

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SafetyDefaults {
  #[serde(default)]
  pub auto_approve: bool,
  #[serde(default)]
  pub auto_switch: bool,
}

impl Default for SafetyDefaults {
  fn default() -> Self {
    // secure-by-default：自动批准与自动换号默认都关
    Self { auto_approve: false, auto_switch: false }
  }
}

pub(crate) fn safety_get_in_store(s: &Store) -> SafetyDefaults {
  s.conn
    .query_row(
      "SELECT value FROM agentos_settings WHERE key='safety_defaults'",
      [],
      |r| r.get::<_, String>(0),
    )
    .ok()
    .and_then(|v| serde_json::from_str(&v).ok())
    .unwrap_or_default()
}

pub(crate) fn safety_set_in_store(
  s: &Store,
  safety: SafetyDefaults,
) -> Result<SafetyDefaults, String> {
  s.conn
    .execute(
      "INSERT INTO agentos_settings VALUES('safety_defaults',?1)
       ON CONFLICT(key) DO UPDATE SET value=?1",
      params![serde_json::to_string(&safety).unwrap()],
    )
    .map_err(|e| e.to_string())?;
  Ok(safety)
}

#[tauri::command]
pub fn agentos_safety_get(app: AppHandle) -> Result<SafetyDefaults, String> {
  with_store(&app, |s| Ok(safety_get_in_store(s)))
}

#[tauri::command]
pub fn agentos_safety_set(
  app: AppHandle,
  auto_approve: bool,
  auto_switch: bool,
) -> Result<SafetyDefaults, String> {
  with_store(&app, |s| {
    safety_set_in_store(s, SafetyDefaults { auto_approve, auto_switch })
  })
}

// ---------- 总控首页概览 ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingApproval {
  pub goal_id: String,
  pub goal_title: String,
  pub node_id: String,
  pub title: String,
  /// 目标模板（commerce_video/research/...），前端按类型展示。
  pub template: String,
  /// 待确认内容全文：上游节点产出拼接；无上游产出时为审批节点
  /// 自身 prompt（如子题清单）。审批卡不得盲批（Build #17 实测）。
  pub content: String,
  /// 上游产出中的链接（选图确认的候选图/视频在此），无则为空数组，
  /// 前端须明说无候选图，不得假装有图。
  pub media_urls: Vec<String>,
}

/// 从文本提取 http(s) 链接与 cache: 本地媒体引用（纯逻辑，去重保序）。
/// Muse 生图落盘 media_cache 后节点产出以 cache:<file> 引用（Build18）。
pub fn extract_urls(text: &str) -> Vec<String> {
  let mut out: Vec<String> = Vec::new();
  for tok in text.split(|c: char| c.is_whitespace()
    || "()[]<>\"'，。；、".contains(c)) {
    let t = tok.trim_end_matches(['.', ',', ';', ':', '!', '?']);
    if ((t.starts_with("https://") || t.starts_with("http://"))
      || (t.starts_with("cache:") && t.len() > 10
        && t[6..].chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))))
      && t.len() > 10 && !out.iter().any(|x| x == t) {
      out.push(t.to_string());
    }
  }
  out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunningNode {
  pub goal_id: String,
  pub goal_title: String,
  pub node_id: String,
  pub title: String,
  pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HomeOverview {
  pub goals: Vec<Goal>,
  pub running_goals: i64,
  pub pending_approvals: Vec<PendingApproval>,
  pub running_nodes: Vec<RunningNode>,
  pub safety: SafetyDefaults,
}

fn goal_from_row(r: &rusqlite::Row) -> rusqlite::Result<Goal> {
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
}

pub(crate) fn home_overview_in_store(s: &Store) -> Result<HomeOverview, String> {
  // 最近 20 个目标
  let goals: Vec<Goal> = {
    let mut stmt = s
      .conn
      .prepare(
        "SELECT id,title,input,template,status,budget_limit,budget_spent,created_at_ms
         FROM goals ORDER BY created_at_ms DESC, rowid DESC LIMIT 20",
      )
      .map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], goal_from_row).map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?
  };
  // 运行中目标：状态 running，或已有 running/awaiting_approval 节点
  // （后端推进只改节点状态、goal 多停留在 planned，只看 goal 状态会恒为 0）
  let running_goals: i64 = s
    .conn
    .query_row(
      "SELECT COUNT(*) FROM goals g WHERE g.status='running' OR EXISTS(
         SELECT 1 FROM task_nodes n WHERE n.goal_id=g.id
         AND n.status IN ('running','awaiting_approval'))",
      [],
      |r| r.get(0),
    )
    .map_err(|e| e.to_string())?;
  // 待审批：awaiting_approval 的审批节点，加上依赖已全部满足、
  // 只差推进到审批箱的 pending 审批节点（依赖未满足的不算待审批）
  let node_status: HashMap<String, String> = {
    let mut stmt = s
      .conn
      .prepare("SELECT id,status FROM task_nodes")
      .map_err(|e| e.to_string())?;
    let rows = stmt
      .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
      .map_err(|e| e.to_string())?;
    rows.collect::<Result<HashMap<_, _>, _>>().map_err(|e| e.to_string())?
  };
  let pending_approvals: Vec<PendingApproval> = {
    let mut stmt = s
      .conn
      .prepare(
        "SELECT n.goal_id,g.title,n.id,n.title,n.status,n.depends_on,
                g.template,n.prompt
         FROM task_nodes n JOIN goals g ON g.id=n.goal_id
         WHERE n.kind='approval' AND n.status IN ('awaiting_approval','pending')
         ORDER BY g.created_at_ms DESC, n.rowid ASC",
      )
      .map_err(|e| e.to_string())?;
    let rows = stmt
      .query_map([], |r| {
        Ok((
          r.get::<_, String>(0)?,
          r.get::<_, String>(1)?,
          r.get::<_, String>(2)?,
          r.get::<_, String>(3)?,
          r.get::<_, String>(4)?,
          r.get::<_, String>(5)?,
          r.get::<_, String>(6)?,
          r.get::<_, String>(7)?,
        ))
      })
      .map_err(|e| e.to_string())?;
    let mut out = vec![];
    for row in rows {
      let (goal_id, goal_title, node_id, title, status, deps_json,
           template, prompt) = row.map_err(|e| e.to_string())?;
      let actionable = status == "awaiting_approval" || {
        let deps: Vec<String> = serde_json::from_str(&deps_json).unwrap_or_default();
        deps.iter().all(|d| {
          node_status
            .get(d)
            .map(|st| matches!(st.as_str(), "done" | "compensated" | "skipped"))
            .unwrap_or(false)
        })
      };
      if actionable {
        // 待确认内容：上游产出全文（选品/剧本/选图确认门看得到内容再批）
        let deps: Vec<String> =
          serde_json::from_str(&deps_json).unwrap_or_default();
        let mut parts: Vec<String> = vec![];
        for dep in &deps {
          if let Ok((dep_title, output)) = s.conn.query_row(
            "SELECT title,output FROM task_nodes WHERE id=?1",
            params![dep],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))) {
            if output.trim().is_empty() {
              parts.push(format!("【{dep_title}】（上游尚无产出）"));
            } else {
              parts.push(format!("【{dep_title}】\n{output}"));
            }
          }
        }
        let content = if parts.is_empty() { prompt } else { parts.join("\n\n") };
        let media_urls = extract_urls(&content);
        out.push(PendingApproval {
          goal_id, goal_title, node_id, title, template, content, media_urls,
        });
      }
    }
    out
  };
  let running_nodes: Vec<RunningNode> = {
    let mut stmt = s
      .conn
      .prepare(
        "SELECT n.goal_id,g.title,n.id,n.title,n.status
         FROM task_nodes n JOIN goals g ON g.id=n.goal_id
         WHERE n.status='running'
         ORDER BY g.created_at_ms DESC, n.rowid ASC",
      )
      .map_err(|e| e.to_string())?;
    let rows = stmt
      .query_map([], |r| {
        Ok(RunningNode {
          goal_id: r.get(0)?,
          goal_title: r.get(1)?,
          node_id: r.get(2)?,
          title: r.get(3)?,
          status: r.get(4)?,
        })
      })
      .map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?
  };
  Ok(HomeOverview {
    goals,
    running_goals,
    pending_approvals,
    running_nodes,
    safety: safety_get_in_store(s),
  })
}

#[tauri::command]
pub fn agentos_home_overview(app: AppHandle) -> Result<HomeOverview, String> {
  with_store(&app, home_overview_in_store)
}

// ---------- 指挥官拆解预览 ----------

/// 解析指挥官计划文本，返回 kind=task 的节点标题（拆解预览，不落库）。
pub fn plan_task_titles(text: &str) -> Result<Vec<String>, String> {
  Ok(parse_plan(text)?
    .into_iter()
    .filter(|n| n.kind == "task")
    .map(|n| n.title)
    .collect())
}

#[tauri::command]
pub fn agentos_plan_parse(text: String) -> Result<Vec<String>, String> {
  plan_task_titles(&text)
}

// ---------- 研究目标创建 ----------

pub const RESEARCH_CRITERIA: [&str; 4] = [
  "每个子题有结论与引用",
  "交叉评审完成",
  "报告含引用编号与来源清单",
  "未证实项已标注",
];

#[derive(Debug, Clone, PartialEq)]
pub struct ResearchNodeSpec {
  pub key: String,
  pub title: String,
  pub kind: String,
  pub prompt: String,
  pub depends_on: Vec<String>, // key 引用
}

/// 子题校验：1-12 个、每项非空（去首尾空白后）。
pub fn normalize_subtopics(subtopics: &[String]) -> Result<Vec<String>, String> {
  if subtopics.is_empty() || subtopics.len() > 12 {
    return Err(format!("子题数量须在 1..12，实际 {}", subtopics.len()));
  }
  let mut out = Vec::with_capacity(subtopics.len());
  for (i, t) in subtopics.iter().enumerate() {
    let t = t.trim();
    if t.is_empty() {
      return Err(format!("第 {} 个子题不能为空", i + 1));
    }
    out.push(t.to_string());
  }
  Ok(out)
}

/// 研究节点图（纯逻辑）：approval → 子题 task（并行，互不依赖）
/// → 交叉评审（依赖全部子题）→ 撰写研究报告（依赖评审）
/// → 验收核对 verify（依赖报告）。
#[cfg(test)]
pub fn build_research_nodes(topic: &str, subtopics: &[String]) -> Vec<ResearchNodeSpec> {
  build_research_nodes_advisor(topic, subtopics, false)
}

/// advisor=true 时在报告后、验收前加 Advisor 冷启动金鱼审查节点：
/// 只读报告产物挑引用/逻辑缺口，不共享研究过程（阶段4，默认关）。
pub fn build_research_nodes_advisor(
  topic: &str,
  subtopics: &[String],
  advisor: bool,
) -> Vec<ResearchNodeSpec> {
  let topic = topic.trim();
  let sub_list = subtopics
    .iter()
    .enumerate()
    .map(|(i, t)| format!("{}. {t}", i + 1))
    .collect::<Vec<_>>()
    .join("\n");
  let mut nodes = vec![ResearchNodeSpec {
    key: "approval".into(),
    title: "确认子题清单".into(),
    kind: "approval".into(),
    prompt: format!(
      "请确认以下研究子题清单后批准执行（批准后各子题并行调研）：\n\
       研究主题：{topic}\n子题清单：\n{sub_list}"
    ),
    depends_on: vec![],
  }];
  let mut sub_keys = vec![];
  for (i, sub) in subtopics.iter().enumerate() {
    let key = format!("sub_{}", i + 1);
    sub_keys.push(key.clone());
    nodes.push(ResearchNodeSpec {
      key,
      title: sub.clone(),
      kind: "task".into(),
      prompt: format!(
        "你是研究员，负责一个子题的调研。\n研究主题：{topic}\n你的子题：{sub}\n\n\
         要求：\n\
         1. 围绕该子题检索资料（优先一手/权威来源），只回蒸馏后的结论，不要回原始全文。\n\
         2. 每条结论后标注引用编号 [1][2]…，并在末尾附「来源清单」，逐条给出链接或出处（标题+发布方+日期，能给链接必须给链接）。\n\
         3. 无法证实、来源互相矛盾或证据不足的说法，单独列入「不确定项」并说明缺什么证据，不要写成确定结论。\n\
         4. 区分事实与推测；数字类结论必须带来源与口径。"
      ),
      depends_on: vec!["approval".into()],
    });
  }
  nodes.push(ResearchNodeSpec {
    key: "review".into(),
    title: "交叉评审".into(),
    kind: "task".into(),
    prompt: format!(
      "你是交叉评审员。研究主题：{topic}\n子题清单：\n{sub_list}\n\n\
       基于各子题的调研产出（见上游结果）逐项核对：\n\
       1. 每条结论的引用是否真实支撑该结论（链接/出处与说法是否对得上），无引用或引用不支撑的逐条指出。\n\
       2. 指出子题之间的矛盾、重复与口径不一致。\n\
       3. 汇总全部未证实项：哪些说法证据不足、缺什么证据、建议如何补证。\n\
       输出评审结论清单，不要重写报告。"
    ),
    depends_on: sub_keys,
  });
  nodes.push(ResearchNodeSpec {
    key: "report".into(),
    title: "撰写研究报告".into(),
    kind: "task".into(),
    prompt: format!(
      "你是报告撰写者。研究主题：{topic}\n子题清单：\n{sub_list}\n\n\
       基于各子题调研产出与交叉评审结论撰写研究报告：\n\
       1. 结论先行，按子题分节；正文关键结论带引用编号 [1][2]…。\n\
       2. 文末附「来源清单」，编号与正文引用一一对应，逐条给链接或出处。\n\
       3. 交叉评审指出的矛盾与未证实项必须在报告中单独标注（「未证实项」一节），不得写成确定结论；没有未证实项时也要明确写明。\n\
       4. 不得引入上游产出之外的无来源说法。"
    ),
    depends_on: vec!["review".into()],
  });
  if advisor {
    nodes.push(ResearchNodeSpec {
      key: "advisor".into(),
      title: "Advisor 冷启动审查".into(),
      kind: "task".into(),
      prompt: format!(
        "你是 Advisor 冷启动审查员（金鱼审查）。研究主题：{topic}\n\
         你没有参与前面的调研，只允许依据上游的研究报告产物本身审查，不要假设研究过程：\n\
         1. 逐条核对报告结论的引用编号与来源清单是否对应、引用是否真支撑结论。\n\
         2. 挑逻辑跳跃、口径不一致、把推测写成事实之处。\n\
         3. 只输出问题清单与严重程度，不要重写报告，不要补充无来源说法。"
      ),
      depends_on: vec!["report".into()],
    });
  }
  nodes.push(ResearchNodeSpec {
    key: "verify".into(),
    title: "验收核对".into(),
    kind: "verify".into(),
    prompt: format!(
      "你是验收核对员。研究主题：{topic}\n按以下验收标准逐项核对研究报告与上游产出，\
       每项给出通过/不通过与证据位置；不通过的明确指出缺什么，不要放宽标准：\n{}",
      RESEARCH_CRITERIA
        .iter()
        .enumerate()
        .map(|(i, c)| format!("{}. {c}", i + 1))
        .collect::<Vec<_>>()
        .join("\n")
    ),
    depends_on: vec!["report".into()],
  });
  nodes
}

pub(crate) fn create_research_in_store(
  s: &Store,
  title: String,
  topic: String,
  subtopics: Vec<String>,
  budget_limit: f64,
) -> Result<Goal, String> {
  let subtopics = normalize_subtopics(&subtopics)?;
  let topic = topic.trim().to_string();
  if topic.is_empty() {
    return Err("研究主题不能为空".into());
  }
  if !budget_limit.is_finite() || budget_limit < 0.0 {
    return Err("预算上限不能为负数".into());
  }
  let title = if title.trim().is_empty() { topic.clone() } else { title.trim().to_string() };
  let goal = Goal {
    id: uuid::Uuid::new_v4().to_string(),
    title,
    input: topic.clone(),
    template: "research".into(),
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
  let advisor = super::governance::policy_get_in_store(s).advisor_enabled;
  let specs = build_research_nodes_advisor(&topic, &subtopics, advisor);
  let ids: HashMap<String, String> = specs
    .iter()
    .map(|n| (n.key.clone(), uuid::Uuid::new_v4().to_string()))
    .collect();
  for spec in &specs {
    let deps: Vec<String> =
      spec.depends_on.iter().filter_map(|d| ids.get(d).cloned()).collect();
    s.conn
      .execute(
        "INSERT INTO task_nodes VALUES(?1,?2,?3,?4,?5,'','',?6,'pending',0,2,'',0)",
        params![ids[&spec.key], goal.id, spec.title, spec.kind, spec.prompt,
                serde_json::to_string(&deps).unwrap()],
      )
      .map_err(|e| e.to_string())?;
  }
  // 验收标准与节点角色映射存 goal_vars 约定键（与 agentos_goal_vars_* 同表同格式）
  let mut vars: HashMap<String, String> = s
    .conn
    .query_row(
      "SELECT value FROM agentos_settings WHERE key=?1",
      params![format!("goal_vars:{}", goal.id)],
      |r| r.get::<_, String>(0),
    )
    .ok()
    .and_then(|v| serde_json::from_str(&v).ok())
    .unwrap_or_default();
  vars.insert(
    "criteria".into(),
    serde_json::to_string(&RESEARCH_CRITERIA).unwrap(),
  );
  vars.insert("subtopics".into(), serde_json::to_string(&subtopics).unwrap());
  vars.insert(
    "research_nodes".into(),
    serde_json::json!({
      "approval": ids["approval"],
      "subtopics": subtopics.iter().enumerate()
        .map(|(i, _)| ids[&format!("sub_{}", i + 1)].clone()).collect::<Vec<_>>(),
      "review": ids["review"],
      "report": ids["report"],
      "verify": ids["verify"],
    })
    .to_string(),
  );
  s.conn
    .execute(
      "INSERT INTO agentos_settings VALUES(?1,?2)
       ON CONFLICT(key) DO UPDATE SET value=?2",
      params![format!("goal_vars:{}", goal.id), serde_json::to_string(&vars).unwrap()],
    )
    .map_err(|e| e.to_string())?;
  s.append_event(&goal.id, "goal.created", &goal.title)?;
  s.append_event(
    &goal.id,
    "research.created",
    &serde_json::json!({"topic": topic, "subtopics": subtopics}).to_string(),
  )?;
  Ok(goal)
}

#[tauri::command]
pub fn agentos_research_create(
  app: AppHandle,
  title: String,
  topic: String,
  subtopics: Vec<String>,
  budget_limit: f64,
) -> Result<Goal, String> {
  with_store(&app, |s| create_research_in_store(s, title, topic, subtopics, budget_limit))
}

// ---------- 验收判定 ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AcceptanceRow {
  pub criterion: String,
  pub evidence: String,
  pub status: String, // pass|fail|unverified
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResearchAcceptance {
  pub goal_id: String,
  /// 目标模板：验收标准按模板区分（带货不用研究报告子题/引用标准）。
  pub template: String,
  pub rows: Vec<AcceptanceRow>,
}

/// 引用标记：[数字] 编号引用，或 http(s) 链接。
pub fn has_citation(text: &str) -> bool {
  if text.contains("http://") || text.contains("https://") {
    return true;
  }
  let chars: Vec<char> = text.chars().collect();
  chars.windows(3).any(|w| w[0] == '[' && w[1].is_ascii_digit() && w[2] == ']')
    || chars.windows(4).any(|w| {
      w[0] == '[' && w[1].is_ascii_digit() && w[2].is_ascii_digit() && w[3] == ']'
    })
}

fn has_source_list(text: &str) -> bool {
  ["来源清单", "来源列表", "参考文献", "引用来源", "资料来源"]
    .iter()
    .any(|k| text.contains(k))
}

fn has_unverified_marker(text: &str) -> bool {
  ["未证实", "不确定项", "待验证", "无法证实", "未核实", "证据不足"]
    .iter()
    .any(|k| text.contains(k))
}

fn row(criterion: &str, status: &str, evidence: String) -> AcceptanceRow {
  AcceptanceRow { criterion: criterion.into(), evidence, status: status.into() }
}

fn unfinished(nodes: &[&TaskNode]) -> Vec<String> {
  nodes
    .iter()
    .filter(|n| n.status != "done")
    .map(|n| format!("「{}」{}", n.title, n.status))
    .collect()
}

/// 验收判定（纯逻辑）。节点未完成 → unverified 并说明缺什么；
/// 节点完成但产出缺引用/标注 → fail；证据齐全才 pass。
pub fn acceptance_rows(
  criteria: &[String],
  subtopics: &[TaskNode],
  review: Option<&TaskNode>,
  report: Option<&TaskNode>,
) -> Vec<AcceptanceRow> {
  criteria
    .iter()
    .map(|c| {
      if c.contains("子题") {
        if subtopics.is_empty() {
          return row(c, "unverified", "缺证据：未找到子题节点".into());
        }
        let pending = unfinished(&subtopics.iter().collect::<Vec<_>>());
        if !pending.is_empty() {
          return row(
            c,
            "unverified",
            format!("子题节点未全部完成（{}），结论与引用尚不可核", pending.join("、")),
          );
        }
        let lacking: Vec<String> = subtopics
          .iter()
          .filter(|n| n.output.trim().is_empty() || !has_citation(&n.output))
          .map(|n| {
            if n.output.trim().is_empty() {
              format!("「{}」无产出", n.title)
            } else {
              format!("「{}」产出无引用标记（[数字] 或链接）", n.title)
            }
          })
          .collect();
        if lacking.is_empty() {
          row(
            c,
            "pass",
            format!("{} 个子题节点均已完成且产出含引用标记", subtopics.len()),
          )
        } else {
          row(c, "fail", lacking.join("；"))
        }
      } else if c.contains("交叉评审") {
        match review {
          None => row(c, "unverified", "缺证据：未找到交叉评审节点".into()),
          Some(n) if n.status != "done" => row(
            c,
            "unverified",
            format!("交叉评审节点未完成（{}），评审结论尚不可核", n.status),
          ),
          Some(n) if n.output.trim().is_empty() => {
            row(c, "fail", "交叉评审节点已完成但无评审产出".into())
          }
          Some(_) => row(c, "pass", "交叉评审节点已完成且有评审产出".into()),
        }
      } else if c.contains("报告") || c.contains("引用编号") || c.contains("来源清单") {
        match report {
          None => row(c, "unverified", "缺证据：未找到研究报告节点".into()),
          Some(n) if n.status != "done" => row(
            c,
            "unverified",
            format!("研究报告节点未完成（{}），报告尚不可核", n.status),
          ),
          Some(n) => {
            let mut missing = vec![];
            if !has_citation(&n.output) {
              missing.push("无引用标记（[数字] 或链接）");
            }
            if !has_source_list(&n.output) {
              missing.push("无来源清单");
            }
            if missing.is_empty() {
              row(c, "pass", "报告产出含引用标记与来源清单".into())
            } else {
              row(c, "fail", format!("报告已完成但{}", missing.join("、")))
            }
          }
        }
      } else if c.contains("未证实") {
        let mut pending = vec![];
        match review {
          None => pending.push("缺交叉评审节点".to_string()),
          Some(n) if n.status != "done" => {
            pending.push(format!("交叉评审未完成（{}）", n.status))
          }
          _ => {}
        }
        match report {
          None => pending.push("缺研究报告节点".to_string()),
          Some(n) if n.status != "done" => {
            pending.push(format!("研究报告未完成（{}）", n.status))
          }
          _ => {}
        }
        if !pending.is_empty() {
          return row(
            c,
            "unverified",
            format!("{}，未证实项标注尚不可核", pending.join("；")),
          );
        }
        let marked = [review, report]
          .into_iter()
          .flatten()
          .any(|n| has_unverified_marker(&n.output));
        if marked {
          row(c, "pass", "评审/报告产出中已标注未证实（或不确定）项".into())
        } else {
          row(
            c,
            "fail",
            "评审与报告均已完成，但未见未证实项标注（若无未证实项应明确写明）".into(),
          )
        }
      } else {
        row(c, "unverified", "无自动判定规则，需人工核对".into())
      }
    })
    .collect()
}

fn is_image_url(u: &str) -> bool {
  let lower = u.to_lowercase();
  [".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp"]
    .iter().any(|e| lower.contains(e))
    || lower.contains("/image") || lower.contains("image/")
}
fn is_video_url(u: &str) -> bool {
  let lower = u.to_lowercase();
  [".mp4", ".mov", ".webm", ".m3u8"].iter().any(|e| lower.contains(e))
    || lower.contains("/video") || lower.contains("video/")
}

/// 带货验收（纯逻辑）：确认门/真实图片/真实视频/成片检查/发布文案/
/// 参数编造人工核对。无媒体链接一律 fail/unverified，不假装完成。
pub fn commerce_acceptance_rows(nodes: &[TaskNode]) -> Vec<AcceptanceRow> {
  let find = |keys: &[&str]| nodes.iter().find(|n|
    keys.iter().any(|k| n.title.contains(k) || n.kind == *k));
  let mut rows = vec![];
  // 三确认门
  let gates: Vec<&TaskNode> =
    nodes.iter().filter(|n| n.kind == "approval").collect();
  if gates.is_empty() {
    rows.push(row("选品/剧本/选图三确认门已确认", "unverified",
      "未找到确认门节点".into()));
  } else {
    let pending = unfinished(&gates);
    if pending.is_empty() {
      rows.push(row("选品/剧本/选图三确认门已确认", "pass",
        format!("{} 个确认门均已确认", gates.len())));
    } else {
      rows.push(row("选品/剧本/选图三确认门已确认", "unverified",
        format!("确认门未全部确认（{}）", pending.join("、"))));
    }
  }
  // 关键帧真实图片
  match find(&["关键帧出图", "media_image"]) {
    None => rows.push(row("关键帧出图产出真实图片", "unverified",
      "未找到关键帧出图节点".into())),
    Some(n) if n.status != "done" => rows.push(row(
      "关键帧出图产出真实图片", "unverified",
      format!("关键帧节点未完成（{}），尚无图片可核", n.status))),
    Some(n) => {
      let imgs: Vec<String> = extract_urls(&n.output).into_iter()
        .filter(|u| is_image_url(u)).collect();
      if imgs.is_empty() {
        rows.push(row("关键帧出图产出真实图片", "fail",
          "关键帧节点已完成但产出无图片链接/附件（只有文字不算出图）".into()));
      } else {
        rows.push(row("关键帧出图产出真实图片", "pass",
          format!("产出含 {} 个图片链接", imgs.len())));
      }
    }
  }
  // 图生视频真实视频
  match find(&["图生视频", "media_video"]) {
    None => rows.push(row("图生视频产出真实视频", "unverified",
      "未找到图生视频节点".into())),
    Some(n) if n.status != "done" => rows.push(row(
      "图生视频产出真实视频", "unverified",
      format!("图生视频节点未完成（{}），尚无视频可核", n.status))),
    Some(n) => {
      let vids: Vec<String> = extract_urls(&n.output).into_iter()
        .filter(|u| is_video_url(u)).collect();
      if vids.is_empty() {
        rows.push(row("图生视频产出真实视频", "fail",
          "图生视频节点已完成但产出无视频链接/附件（只有文字不算出视频）".into()));
      } else {
        rows.push(row("图生视频产出真实视频", "pass",
          format!("产出含 {} 个视频链接", vids.len())));
      }
    }
  }
  // 成片检查 + 发布文案
  for (label, keys) in [("成片检查完成", &["成片检查"][..]),
                        ("发布文案完成", &["发布文案"][..])] {
    match find(keys) {
      None => rows.push(row(label, "unverified",
        format!("未找到「{label}」节点"))),
      Some(n) if n.status != "done" => rows.push(row(label, "unverified",
        format!("节点未完成（{}）", n.status))),
      Some(n) if n.output.trim().is_empty() => rows.push(row(label, "fail",
        "节点已完成但无产出".into())),
      Some(_) => rows.push(row(label, "pass", "节点已完成且有产出".into())),
    }
  }
  // 参数编造：无法自动判定，如实标未验证待人工核对
  let marked = nodes.iter().any(|n| n.output.contains("待确认"));
  rows.push(row("未给产品参数未编造（待确认标注）", "unverified",
    if marked {
      "产出中已见「待确认」标注；仍需人工核对有无编造参数".into()
    } else {
      "产出未见「待确认」标注；需人工核对参数是否均为已给信息".into()
    }));
  rows
}

/// 通用验收（非研究/非带货）：全部节点完成 + 验证节点结论，
/// 不套用研究报告子题/引用标准。
pub fn generic_acceptance_rows(nodes: &[TaskNode]) -> Vec<AcceptanceRow> {
  let mut rows = vec![];
  if nodes.is_empty() {
    return vec![row("全部节点完成", "unverified", "目标无节点".into())];
  }
  let pending = unfinished(&nodes.iter().collect::<Vec<_>>());
  if pending.is_empty() {
    rows.push(row("全部节点完成", "pass",
      format!("{} 个节点均已完成", nodes.len())));
  } else {
    rows.push(row("全部节点完成", "unverified",
      format!("未完成节点：{}", pending.join("、"))));
  }
  let verifies: Vec<&TaskNode> =
    nodes.iter().filter(|n| n.kind == "verify").collect();
  if verifies.is_empty() {
    rows.push(row("验证节点结论", "unverified",
      "该模板无验证节点，需人工验收".into()));
  } else {
    let vpending = unfinished(&verifies);
    if !vpending.is_empty() {
      rows.push(row("验证节点结论", "unverified",
        format!("验证节点未完成（{}）", vpending.join("、"))));
    } else if verifies.iter().any(|n| n.output.trim().is_empty()) {
      rows.push(row("验证节点结论", "fail", "验证节点已完成但无产出".into()));
    } else {
      rows.push(row("验证节点结论", "pass", "验证节点已完成且有产出".into()));
    }
  }
  rows
}

pub(crate) fn acceptance_in_store(
  s: &Store,
  goal_id: &str,
) -> Result<ResearchAcceptance, String> {
  let template: String = s.conn.query_row(
    "SELECT template FROM goals WHERE id=?1", params![goal_id],
    |r| r.get(0)).map_err(|_| "goal 不存在".to_string())?;
  let nodes = load_nodes(s, goal_id)?;
  // 验收按模板区分：带货/通用不套研究报告标准（Build #17 实测误用）
  if template == "commerce_video" {
    return Ok(ResearchAcceptance {
      goal_id: goal_id.into(), template,
      rows: commerce_acceptance_rows(&nodes),
    });
  }
  if template != "research" {
    return Ok(ResearchAcceptance {
      goal_id: goal_id.into(), template,
      rows: generic_acceptance_rows(&nodes),
    });
  }
  let vars: HashMap<String, String> = s
    .conn
    .query_row(
      "SELECT value FROM agentos_settings WHERE key=?1",
      params![format!("goal_vars:{goal_id}")],
      |r| r.get::<_, String>(0),
    )
    .ok()
    .and_then(|v| serde_json::from_str(&v).ok())
    .unwrap_or_default();
  let criteria: Vec<String> = vars
    .get("criteria")
    .and_then(|v| serde_json::from_str(v).ok())
    .filter(|v: &Vec<String>| !v.is_empty())
    .unwrap_or_else(|| RESEARCH_CRITERIA.iter().map(|c| c.to_string()).collect());
  // 优先按创建时存的角色映射认节点；没有映射时按标题/类型兜底
  let roles: Option<serde_json::Value> =
    vars.get("research_nodes").and_then(|v| serde_json::from_str(v).ok());
  let by_id: HashMap<&str, &TaskNode> =
    nodes.iter().map(|n| (n.id.as_str(), n)).collect();
  let pick = |key: &str| -> Option<TaskNode> {
    roles
      .as_ref()
      .and_then(|r| r.get(key))
      .and_then(|v| v.as_str())
      .and_then(|id| by_id.get(id).map(|n| (*n).clone()))
  };
  let subtopics: Vec<TaskNode> = match roles
    .as_ref()
    .and_then(|r| r.get("subtopics"))
    .and_then(|v| v.as_array())
  {
    Some(ids) => ids
      .iter()
      .filter_map(|v| v.as_str())
      .filter_map(|id| by_id.get(id).map(|n| (*n).clone()))
      .collect(),
    None => nodes
      .iter()
      .filter(|n| {
        n.kind == "task" && n.title != "交叉评审" && n.title != "撰写研究报告"
      })
      .cloned()
      .collect(),
  };
  let review = pick("review")
    .or_else(|| nodes.iter().find(|n| n.title == "交叉评审").cloned());
  let report = pick("report")
    .or_else(|| nodes.iter().find(|n| n.title == "撰写研究报告").cloned());
  Ok(ResearchAcceptance {
    goal_id: goal_id.into(),
    template,
    rows: acceptance_rows(&criteria, &subtopics, review.as_ref(), report.as_ref()),
  })
}

#[tauri::command]
pub fn agentos_research_acceptance(
  app: AppHandle,
  goal_id: String,
) -> Result<ResearchAcceptance, String> {
  with_store(&app, |s| acceptance_in_store(s, &goal_id))
}

#[cfg(test)]
mod tests {
  use super::*;

  fn node(title: &str, kind: &str, status: &str, output: &str) -> TaskNode {
    TaskNode {
      id: title.into(),
      goal_id: "g".into(),
      title: title.into(),
      kind: kind.into(),
      prompt: "".into(),
      provider_id: "".into(),
      account_uuid: "".into(),
      depends_on: vec![],
      status: status.into(),
      retries: 0,
      max_retries: 2,
      output: output.into(),
      cost: 0.0,
    }
  }

  #[test]
  fn research_graph_shape_and_prompts() {
    let subs = vec!["市场规模".to_string(), "竞争格局".to_string(), "政策风险".to_string()];
    let nodes = build_research_nodes("新能源行业", &subs);
    assert_eq!(nodes.len(), 7); // approval + 3 子题 + review + report + verify
    assert_eq!(nodes[0].title, "确认子题清单");
    assert_eq!(nodes[0].kind, "approval");
    for sub in &nodes[1..4] {
      assert_eq!(sub.kind, "task");
      assert_eq!(sub.depends_on, vec!["approval".to_string()]); // 并行互不依赖
      assert!(sub.prompt.contains("蒸馏"));
      assert!(sub.prompt.contains("来源清单"));
      assert!(sub.prompt.contains("不确定项"));
    }
    let review = &nodes[4];
    assert_eq!(review.title, "交叉评审");
    assert_eq!(review.depends_on, vec!["sub_1", "sub_2", "sub_3"]);
    assert!(review.prompt.contains("矛盾") && review.prompt.contains("未证实"));
    let report = &nodes[5];
    assert_eq!(report.title, "撰写研究报告");
    assert_eq!(report.depends_on, vec!["review".to_string()]);
    assert!(report.prompt.contains("引用编号") && report.prompt.contains("来源清单"));
    let verify = &nodes[6];
    assert_eq!(verify.title, "验收核对");
    assert_eq!(verify.kind, "verify");
    assert_eq!(verify.depends_on, vec!["report".to_string()]);
  }

  #[test]
  fn subtopics_validation() {
    assert!(normalize_subtopics(&[]).is_err());
    assert!(normalize_subtopics(&vec!["x".to_string(); 13]).is_err());
    assert!(normalize_subtopics(&["ok".into(), "  ".into()]).is_err());
    assert_eq!(
      normalize_subtopics(&[" a ".into(), "b".into()]).unwrap(),
      vec!["a".to_string(), "b".to_string()]
    );
  }

  #[test]
  fn plan_parse_returns_task_titles_only() {
    let text = "好的，计划如下：\n```json\n[\
      {\"key\":\"a\",\"title\":\"调研\",\"kind\":\"task\",\"prompt\":\"p\",\"depends_on\":[]},\
      {\"key\":\"b\",\"title\":\"撰写\",\"kind\":\"task\",\"prompt\":\"p\",\"depends_on\":[\"a\"]},\
      {\"key\":\"c\",\"title\":\"评审\",\"kind\":\"verify\",\"prompt\":\"p\",\"depends_on\":[\"b\"]}]\n```";
    assert_eq!(plan_task_titles(text).unwrap(), vec!["调研", "撰写"]);
    assert!(plan_task_titles("没有计划").is_err());
  }

  #[test]
  fn safety_defaults_off_and_roundtrip() {
    let s = Store::open_memory().unwrap();
    assert_eq!(safety_get_in_store(&s), SafetyDefaults::default());
    assert!(!safety_get_in_store(&s).auto_approve);
    assert!(!safety_get_in_store(&s).auto_switch);
    let set = safety_set_in_store(
      &s,
      SafetyDefaults { auto_approve: true, auto_switch: false },
    )
    .unwrap();
    assert!(set.auto_approve && !set.auto_switch);
    assert_eq!(safety_get_in_store(&s), set);
    // JSON 形状为 camelCase
    let json = serde_json::to_string(&set).unwrap();
    assert!(json.contains("\"autoApprove\":true"), "{json}");
    assert!(json.contains("\"autoSwitch\":false"), "{json}");
  }

  #[test]
  fn research_create_persists_goal_nodes_vars_events() {
    let s = Store::open_memory().unwrap();
    let goal = create_research_in_store(
      &s,
      "新能源研究报告".into(),
      "新能源行业机会".into(),
      vec!["市场规模".into(), "政策风险".into()],
      100.0,
    )
    .unwrap();
    assert_eq!(goal.template, "research");
    assert_eq!(goal.status, "planned");
    assert_eq!(goal.input, "新能源行业机会");
    let nodes = load_nodes(&s, &goal.id).unwrap();
    assert_eq!(nodes.len(), 6);
    let approval = nodes.iter().find(|n| n.kind == "approval").unwrap();
    assert!(approval.depends_on.is_empty());
    let subs: Vec<_> = nodes
      .iter()
      .filter(|n| n.title == "市场规模" || n.title == "政策风险")
      .collect();
    assert_eq!(subs.len(), 2);
    assert!(subs.iter().all(|n| n.depends_on == vec![approval.id.clone()]));
    let review = nodes.iter().find(|n| n.title == "交叉评审").unwrap();
    assert_eq!(review.depends_on.len(), 2);
    let report = nodes.iter().find(|n| n.title == "撰写研究报告").unwrap();
    assert_eq!(report.depends_on, vec![review.id.clone()]);
    let verify = nodes.iter().find(|n| n.kind == "verify").unwrap();
    assert_eq!(verify.depends_on, vec![report.id.clone()]);
    // goal_vars criteria
    let raw: String = s
      .conn
      .query_row(
        "SELECT value FROM agentos_settings WHERE key=?1",
        params![format!("goal_vars:{}", goal.id)],
        |r| r.get(0),
      )
      .unwrap();
    let vars: HashMap<String, String> = serde_json::from_str(&raw).unwrap();
    let criteria: Vec<String> = serde_json::from_str(&vars["criteria"]).unwrap();
    assert_eq!(criteria.len(), 4);
    assert!(criteria.iter().any(|c| c.contains("未证实")));
    // events
    let events = s.list_events(&goal.id, 0).unwrap();
    assert!(events.iter().any(|e| e.kind == "goal.created"));
    assert!(events.iter().any(|e| e.kind == "research.created"));
    // 刚创建：验收全部 unverified，不假装通过
    let acc = acceptance_in_store(&s, &goal.id).unwrap();
    assert_eq!(acc.goal_id, goal.id);
    assert_eq!(acc.rows.len(), 4);
    assert!(acc.rows.iter().all(|r| r.status == "unverified"), "{:?}", acc.rows);
    // 校验失败不落库
    assert!(create_research_in_store(&s, "t".into(), "主题".into(), vec![], 0.0).is_err());
    assert!(acceptance_in_store(&s, "不存在").is_err());
  }

  #[test]
  fn acceptance_pass_fail_unverified() {
    let criteria: Vec<String> =
      RESEARCH_CRITERIA.iter().map(|c| c.to_string()).collect();
    // 全通过
    let subs = vec![
      node("子题一", "task", "done", "结论A[1]\n来源清单：https://example.com/a"),
      node("子题二", "task", "done", "结论B，来源 https://example.com/b"),
    ];
    let review = node("交叉评审", "task", "done", "引用核对无误；未证实项：X 缺一手数据");
    let report = node(
      "撰写研究报告",
      "task",
      "done",
      "结论[1][2]\n未证实项：X\n来源清单\n[1] https://example.com/a",
    );
    let rows = acceptance_rows(&criteria, &subs, Some(&review), Some(&report));
    assert!(rows.iter().all(|r| r.status == "pass"), "{rows:?}");
    // 完成但缺证据 → fail
    let subs_bad = vec![node("子题一", "task", "done", "结论没有引用")];
    let report_bad = node("撰写研究报告", "task", "done", "报告正文无引用无清单");
    let review_bad = node("交叉评审", "task", "done", "都挺好");
    let rows = acceptance_rows(&criteria, &subs_bad, Some(&review_bad), Some(&report_bad));
    assert_eq!(rows[0].status, "fail");
    assert_eq!(rows[1].status, "pass");
    assert_eq!(rows[2].status, "fail");
    assert_eq!(rows[3].status, "fail");
    // 未完成 → unverified（不是 fail 更不是 pass）
    let subs_pending = vec![node("子题一", "task", "running", "")];
    let rows = acceptance_rows(&criteria, &subs_pending, None, None);
    assert!(rows.iter().all(|r| r.status == "unverified"), "{rows:?}");
    assert!(rows[0].evidence.contains("running"));
    // 引用标记识别
    assert!(has_citation("见[12]"));
    assert!(has_citation("见 https://x.example"));
    assert!(!has_citation("见[附录]与[图一]"));
  }

  #[test]
  fn commerce_acceptance_not_research_criteria() {
    // 只有文字的关键帧/视频节点不得通过（Build #17 实测假装完成）
    let nodes = vec![
      node("选品确认", "approval", "done", ""),
      node("剧本确认", "approval", "done", ""),
      node("选图确认", "approval", "done", ""),
      node("素材/关键帧出图", "media_image", "done", "已生成关键帧描述文字"),
      node("图生视频", "media_video", "done", "视频脚本文字"),
      node("成片检查", "verify", "done", "逐项通过"),
      node("发布文案", "task", "done", "标题与标签"),
    ];
    let rows = commerce_acceptance_rows(&nodes);
    assert!(rows.iter().all(|r| !r.criterion.contains("子题")
      && !r.criterion.contains("引用")), "{rows:?}");
    assert_eq!(rows[0].status, "pass");
    assert_eq!(rows[1].status, "fail"); // 无图片链接
    assert_eq!(rows[2].status, "fail"); // 无视频链接
    assert_eq!(rows[5].status, "unverified"); // 编造核对人工
    // 真实媒体链接则通过
    let nodes2 = vec![
      node("素材/关键帧出图", "media_image", "done",
           "候选 https://cdn.example.com/a/1.png https://cdn.example.com/a/2.jpg"),
      node("图生视频", "media_video", "done",
           "成片 https://cdn.example.com/v/1.mp4"),
    ];
    let rows2 = commerce_acceptance_rows(&nodes2);
    assert_eq!(rows2[1].status, "pass");
    assert!(rows2[1].evidence.contains("2 个图片"));
    assert_eq!(rows2[2].status, "pass");
    // 通用验收不套研究标准
    let grows = generic_acceptance_rows(&nodes2);
    assert!(grows.iter().all(|r| !r.criterion.contains("子题")));
  }

  #[test]
  fn pending_approval_carries_upstream_content_and_media() {
    let s = Store::open_memory().unwrap();
    s.conn.execute(
      "INSERT INTO goals VALUES('g1','带货目标','商品','commerce_video',
       'planned',10,0,1)", []).unwrap();
    s.conn.execute(
      "INSERT INTO task_nodes VALUES('n1','g1','素材/关键帧出图','media_image',
       'p','','','[]','done',0,2,'候选图 https://cdn.example.com/1.png',1)",
      []).unwrap();
    s.conn.execute(
      "INSERT INTO task_nodes VALUES('n2','g1','选图确认','approval',
       '确认选图','','','[\"n1\"]','awaiting_approval',0,2,'',0)",
      []).unwrap();
    let home = home_overview_in_store(&s).unwrap();
    assert_eq!(home.pending_approvals.len(), 1);
    let pa = &home.pending_approvals[0];
    assert_eq!(pa.template, "commerce_video");
    assert!(pa.content.contains("候选图"), "{}", pa.content);
    assert_eq!(pa.media_urls, vec!["https://cdn.example.com/1.png"]);
    assert_eq!(extract_urls("a https://x.example/1.png, b https://x.example/1.png").len(), 1);
    assert_eq!(extract_urls("图 cache:abc123.png 与 cache:abc123.png"),
      vec!["cache:abc123.png"]);
  }

  #[test]
  fn home_overview_aggregates() {
    let s = Store::open_memory().unwrap();
    let goal = create_research_in_store(
      &s,
      "研究报告".into(),
      "主题".into(),
      vec!["子题一".into(), "子题二".into()],
      0.0,
    )
    .unwrap();
    // approval 尚 pending 且无依赖 → 应出现在待审批；一个子题置 running
    s.conn
      .execute(
        "UPDATE task_nodes SET status='running' WHERE goal_id=?1 AND title='子题一'",
        params![goal.id],
      )
      .unwrap();
    // 依赖未满足的 pending 审批不应出现在待审批：另建 goal + 审批节点依赖未完成节点
    let other = create_research_in_store(
      &s,
      "另一个".into(),
      "主题二".into(),
      vec!["子题".into()],
      0.0,
    )
    .unwrap();
    s.conn
      .execute(
        "UPDATE task_nodes SET status='done' WHERE goal_id=?1 AND kind='approval'",
        params![other.id],
      )
      .unwrap();
    let home = home_overview_in_store(&s).unwrap();
    assert_eq!(home.goals.len(), 2);
    assert_eq!(home.running_goals, 1);
    assert_eq!(home.pending_approvals.len(), 1);
    assert_eq!(home.pending_approvals[0].goal_id, goal.id);
    assert_eq!(home.pending_approvals[0].title, "确认子题清单");
    assert_eq!(home.running_nodes.len(), 1);
    assert_eq!(home.running_nodes[0].title, "子题一");
    assert_eq!(home.running_nodes[0].status, "running");
    assert!(!home.safety.auto_approve && !home.safety.auto_switch);
    // goals 上限 20
    for i in 0..25 {
      s.conn
        .execute(
          "INSERT INTO goals VALUES(?1,?2,'','','planned',0,0,?3)",
          params![format!("g{i}"), format!("目标{i}"), 1_000 + i],
        )
        .unwrap();
    }
    assert_eq!(home_overview_in_store(&s).unwrap().goals.len(), 20);
  }
}
