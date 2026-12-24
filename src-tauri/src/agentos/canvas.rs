//! 创作工作台（重建）：无限画布节点 DAG。
//! 原版为 Pro 闭源模块，此为开源重建：项目/节点/连线持久化到 agentos.db，
//! 执行复用「目标」的账号派发与预算机制，产物入素材库。
use super::store::{now_ms, Store};
use super::with_store;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use tauri::AppHandle;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CanvasProject {
  pub id: String,
  pub title: String,
  pub template: String,
  pub budget_limit: f64,
  pub budget_spent: f64,
  pub viewport: String, // JSON {x,y,scale}
  pub created_at_ms: i64,
  pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CanvasNode {
  pub id: String,
  pub project_id: String,
  pub kind: String, // text|ai_image|ai_video|export|confirm
  pub title: String,
  pub prompt: String,
  pub x: f64,
  pub y: f64,
  pub status: String, // pending|ready|running|awaiting_confirm|done|failed
  pub output: String,
  pub candidates: Vec<String>,
  pub selected: i64,
  pub provider_id: String,
  pub account_uuid: String,
  pub retries: i64,
  pub max_retries: i64,
  pub cost: f64,
  pub config: String, // JSON，如 {"candidateCount":4}
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CanvasEdge {
  pub id: String,
  pub project_id: String,
  pub from_id: String,
  pub to_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CanvasGraph {
  pub project: CanvasProject,
  pub nodes: Vec<CanvasNode>,
  pub edges: Vec<CanvasEdge>,
}

pub const NODE_KINDS: [&str; 5] = ["text", "ai_image", "ai_video", "export", "confirm"];

/// 模板：(key, [(kind,title,prompt,x,y)], [(from_idx,to_idx)])
pub fn canvas_templates() -> Vec<(&'static str, Vec<(&'static str, &'static str, &'static str, f64, f64)>, Vec<(usize, usize)>)> {
  vec![
    ("blank", vec![], vec![]),
    (
      "short_film",
      vec![
        ("text", "脚本扩写", "把一句话创意扩写成短片脚本：场景、台词、镜头语言。", 0.0, 0.0),
        ("text", "分镜提示词", "把脚本拆成分镜，为每个镜头写出图提示词。", 280.0, 0.0),
        ("ai_image", "并发候选出图", "按分镜提示词并发出图，生成多个候选。", 560.0, 0.0),
        ("confirm", "并排选图确认", "并排比较候选图，选定后继续。", 840.0, 0.0),
        ("ai_video", "图生视频合成", "用选定图片生成视频片段并合成。", 1120.0, 0.0),
        ("export", "导出成片", "汇总成片与素材，导出。", 1400.0, 0.0),
      ],
      vec![(0, 1), (1, 2), (2, 3), (3, 4), (4, 5)],
    ),
    (
      "vertical_30s",
      vec![
        ("text", "30s 竖屏脚本", "写 30 秒竖屏（9:16）多镜头脚本，标注每镜头时长。", 0.0, 0.0),
        ("ai_image", "镜头1 出图", "竖屏构图，镜头1 候选图。", 300.0, -180.0),
        ("ai_image", "镜头2 出图", "竖屏构图，镜头2 候选图。", 300.0, 0.0),
        ("ai_image", "镜头3 出图", "竖屏构图，镜头3 候选图。", 300.0, 180.0),
        ("confirm", "选图确认", "逐镜头选定候选图。", 600.0, 0.0),
        ("ai_video", "多镜头图生视频", "各镜头图生视频并按时长拼接为 30s。", 880.0, 0.0),
        ("export", "导出竖屏成片", "导出 9:16 成片。", 1160.0, 0.0),
      ],
      vec![(0, 1), (0, 2), (0, 3), (1, 4), (2, 4), (3, 4), (4, 5), (5, 6)],
    ),
  ]
}

/// 环检测：加入 from->to 后是否成环（含自环）。
pub fn would_cycle(edges: &[CanvasEdge], from: &str, to: &str) -> bool {
  if from == to {
    return true;
  }
  let mut adj: HashMap<&str, Vec<&str>> = HashMap::new();
  for e in edges {
    adj.entry(e.from_id.as_str()).or_default().push(e.to_id.as_str());
  }
  adj.entry(from).or_default().push(to);
  // 从 to 出发能否回到 from
  let mut stack = vec![to];
  let mut seen: HashSet<&str> = HashSet::new();
  while let Some(cur) = stack.pop() {
    if cur == from {
      return true;
    }
    if seen.insert(cur) {
      if let Some(next) = adj.get(cur) {
        stack.extend(next.iter().copied());
      }
    }
  }
  false
}

fn load_project(s: &Store, id: &str) -> Result<CanvasProject, String> {
  s.conn
    .query_row(
      "SELECT id,title,template,budget_limit,budget_spent,viewport,created_at_ms,updated_at_ms FROM canvas_projects WHERE id=?1",
      params![id],
      |r| {
        Ok(CanvasProject {
          id: r.get(0)?, title: r.get(1)?, template: r.get(2)?,
          budget_limit: r.get(3)?, budget_spent: r.get(4)?, viewport: r.get(5)?,
          created_at_ms: r.get(6)?, updated_at_ms: r.get(7)?,
        })
      },
    )
    .map_err(|e| format!("画布项目不存在: {e}"))
}

pub fn load_nodes(s: &Store, project_id: &str) -> Result<Vec<CanvasNode>, String> {
  let mut stmt = s.conn.prepare(
    "SELECT id,project_id,kind,title,prompt,x,y,status,output,candidates,selected,provider_id,account_uuid,retries,max_retries,cost,config FROM canvas_nodes WHERE project_id=?1",
  ).map_err(|e| e.to_string())?;
  let rows = stmt.query_map(params![project_id], |r| {
    let cands: String = r.get(9)?;
    Ok(CanvasNode {
      id: r.get(0)?, project_id: r.get(1)?, kind: r.get(2)?, title: r.get(3)?,
      prompt: r.get(4)?, x: r.get(5)?, y: r.get(6)?, status: r.get(7)?,
      output: r.get(8)?,
      candidates: serde_json::from_str(&cands).unwrap_or_default(),
      selected: r.get(10)?, provider_id: r.get(11)?, account_uuid: r.get(12)?,
      retries: r.get(13)?, max_retries: r.get(14)?, cost: r.get(15)?, config: r.get(16)?,
    })
  }).map_err(|e| e.to_string())?;
  rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
}

pub fn load_edges(s: &Store, project_id: &str) -> Result<Vec<CanvasEdge>, String> {
  let mut stmt = s.conn.prepare(
    "SELECT id,project_id,from_id,to_id FROM canvas_edges WHERE project_id=?1",
  ).map_err(|e| e.to_string())?;
  let rows = stmt.query_map(params![project_id], |r| {
    Ok(CanvasEdge { id: r.get(0)?, project_id: r.get(1)?, from_id: r.get(2)?, to_id: r.get(3)? })
  }).map_err(|e| e.to_string())?;
  rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
}

fn touch(s: &Store, project_id: &str) -> Result<(), String> {
  s.conn.execute("UPDATE canvas_projects SET updated_at_ms=?1 WHERE id=?2",
    params![now_ms(), project_id]).map_err(|e| e.to_string())?;
  Ok(())
}

#[tauri::command]
pub fn agentos_canvas_templates() -> Vec<String> {
  canvas_templates().into_iter().map(|(k, _, _)| k.to_string()).collect()
}

#[tauri::command]
pub fn agentos_canvas_create(
  app: AppHandle, title: String, template: String, budget_limit: f64,
) -> Result<CanvasGraph, String> {
  with_store(&app, |s| {
    let now = now_ms();
    let project = CanvasProject {
      id: uuid::Uuid::new_v4().to_string(),
      title: if title.trim().is_empty() { "未命名创作".into() } else { title },
      template: template.clone(), budget_limit, budget_spent: 0.0,
      viewport: "{\"x\":0,\"y\":0,\"scale\":1}".into(),
      created_at_ms: now, updated_at_ms: now,
    };
    s.conn.execute("INSERT INTO canvas_projects VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
      params![project.id, project.title, project.template, project.budget_limit,
              project.budget_spent, project.viewport, now, now])
      .map_err(|e| e.to_string())?;
    if let Some((_, tnodes, tedges)) = canvas_templates().into_iter().find(|(k, _, _)| *k == template) {
      let ids: Vec<String> = tnodes.iter().map(|_| uuid::Uuid::new_v4().to_string()).collect();
      for (i, (kind, t, prompt, x, y)) in tnodes.iter().enumerate() {
        s.conn.execute(
          "INSERT INTO canvas_nodes VALUES(?1,?2,?3,?4,?5,?6,?7,'pending','','[]',-1,'','',0,2,0,'{}')",
          params![ids[i], project.id, kind, t, prompt, x, y]).map_err(|e| e.to_string())?;
      }
      for (a, b) in tedges {
        s.conn.execute("INSERT INTO canvas_edges VALUES(?1,?2,?3,?4)",
          params![uuid::Uuid::new_v4().to_string(), project.id, ids[a], ids[b]])
          .map_err(|e| e.to_string())?;
      }
    }
    Ok(CanvasGraph {
      nodes: load_nodes(s, &project.id)?,
      edges: load_edges(s, &project.id)?,
      project,
    })
  })
}

#[tauri::command]
pub fn agentos_canvas_list(app: AppHandle) -> Result<Vec<CanvasProject>, String> {
  with_store(&app, |s| {
    let mut stmt = s.conn.prepare(
      "SELECT id,title,template,budget_limit,budget_spent,viewport,created_at_ms,updated_at_ms FROM canvas_projects ORDER BY updated_at_ms DESC",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(CanvasProject {
        id: r.get(0)?, title: r.get(1)?, template: r.get(2)?,
        budget_limit: r.get(3)?, budget_spent: r.get(4)?, viewport: r.get(5)?,
        created_at_ms: r.get(6)?, updated_at_ms: r.get(7)?,
      })
    }).map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
  })
}

#[tauri::command]
pub fn agentos_canvas_get(app: AppHandle, project_id: String) -> Result<CanvasGraph, String> {
  with_store(&app, |s| {
    Ok(CanvasGraph {
      project: load_project(s, &project_id)?,
      nodes: load_nodes(s, &project_id)?,
      edges: load_edges(s, &project_id)?,
    })
  })
}

#[tauri::command]
pub fn agentos_canvas_delete(app: AppHandle, project_id: String) -> Result<(), String> {
  with_store(&app, |s| {
    for table in ["canvas_nodes", "canvas_edges", "canvas_runs", "canvas_materials"] {
      s.conn.execute(&format!("DELETE FROM {table} WHERE project_id=?1"), params![project_id])
        .map_err(|e| e.to_string())?;
    }
    s.conn.execute("DELETE FROM canvas_projects WHERE id=?1", params![project_id])
      .map_err(|e| e.to_string())?;
    Ok(())
  })
}

#[tauri::command]
pub fn agentos_canvas_save_viewport(
  app: AppHandle, project_id: String, viewport: String, title: String, budget_limit: f64,
) -> Result<(), String> {
  with_store(&app, |s| {
    s.conn.execute(
      "UPDATE canvas_projects SET viewport=?1, title=?2, budget_limit=?3, updated_at_ms=?4 WHERE id=?5",
      params![viewport, title, budget_limit, now_ms(), project_id]).map_err(|e| e.to_string())?;
    Ok(())
  })
}

#[tauri::command]
pub fn agentos_canvas_upsert_node(app: AppHandle, node: CanvasNode) -> Result<CanvasNode, String> {
  if !NODE_KINDS.contains(&node.kind.as_str()) {
    return Err(format!("未知节点类型: {}（支持 {}）", node.kind, NODE_KINDS.join("/")));
  }
  with_store(&app, |s| {
    let mut node = node;
    if node.id.is_empty() {
      node.id = uuid::Uuid::new_v4().to_string();
    }
    s.conn.execute(
      "INSERT INTO canvas_nodes VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)
       ON CONFLICT(id) DO UPDATE SET kind=?3,title=?4,prompt=?5,x=?6,y=?7,status=?8,
       output=?9,candidates=?10,selected=?11,provider_id=?12,account_uuid=?13,
       retries=?14,max_retries=?15,cost=?16,config=?17",
      params![node.id, node.project_id, node.kind, node.title, node.prompt, node.x, node.y,
              node.status, node.output, serde_json::to_string(&node.candidates).unwrap(),
              node.selected, node.provider_id, node.account_uuid, node.retries,
              node.max_retries, node.cost, node.config])
      .map_err(|e| e.to_string())?;
    touch(s, &node.project_id)?;
    Ok(node)
  })
}

#[tauri::command]
pub fn agentos_canvas_delete_node(app: AppHandle, node_id: String) -> Result<(), String> {
  with_store(&app, |s| {
    s.conn.execute("DELETE FROM canvas_edges WHERE from_id=?1 OR to_id=?1", params![node_id])
      .map_err(|e| e.to_string())?;
    s.conn.execute("DELETE FROM canvas_nodes WHERE id=?1", params![node_id])
      .map_err(|e| e.to_string())?;
    Ok(())
  })
}

#[tauri::command]
pub fn agentos_canvas_add_edge(
  app: AppHandle, project_id: String, from_id: String, to_id: String,
) -> Result<CanvasEdge, String> {
  with_store(&app, |s| {
    let edges = load_edges(s, &project_id)?;
    if edges.iter().any(|e| e.from_id == from_id && e.to_id == to_id) {
      return Err("连线已存在".into());
    }
    if would_cycle(&edges, &from_id, &to_id) {
      return Err("连线会形成环，画布必须是 DAG".into());
    }
    let edge = CanvasEdge {
      id: uuid::Uuid::new_v4().to_string(), project_id: project_id.clone(), from_id, to_id,
    };
    s.conn.execute("INSERT INTO canvas_edges VALUES(?1,?2,?3,?4)",
      params![edge.id, edge.project_id, edge.from_id, edge.to_id]).map_err(|e| e.to_string())?;
    touch(s, &project_id)?;
    Ok(edge)
  })
}

#[tauri::command]
pub fn agentos_canvas_delete_edge(app: AppHandle, edge_id: String) -> Result<(), String> {
  with_store(&app, |s| {
    s.conn.execute("DELETE FROM canvas_edges WHERE id=?1", params![edge_id])
      .map_err(|e| e.to_string())?;
    Ok(())
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  fn edge(from: &str, to: &str) -> CanvasEdge {
    CanvasEdge { id: format!("{from}-{to}"), project_id: "p".into(),
      from_id: from.into(), to_id: to.into() }
  }

  #[test]
  fn canvas_cycle_detection() {
    let edges = vec![edge("a", "b"), edge("b", "c")];
    assert!(would_cycle(&edges, "c", "a"));
    assert!(would_cycle(&edges, "a", "a"));
    assert!(!would_cycle(&edges, "a", "c"));
  }

  #[test]
  fn canvas_templates_are_dags() {
    for (key, nodes, edges) in canvas_templates() {
      let es: Vec<CanvasEdge> = edges.iter()
        .map(|(a, b)| edge(&a.to_string(), &b.to_string())).collect();
      for (a, b) in &edges {
        assert!(*a < nodes.len() && *b < nodes.len(), "{key} edge out of range");
        let rest: Vec<CanvasEdge> = es.iter()
          .filter(|e| !(e.from_id == a.to_string() && e.to_id == b.to_string()))
          .cloned().collect();
        assert!(!would_cycle(&rest, &a.to_string(), &b.to_string()), "{key} has cycle");
      }
      for (kind, _, _, _, _) in &nodes {
        assert!(NODE_KINDS.contains(kind), "{key} bad kind {kind}");
      }
    }
  }

  #[test]
  fn canvas_project_persistence_roundtrip() {
    let s = Store::open_memory().unwrap();
    s.conn.execute("INSERT INTO canvas_projects VALUES('p1','短片','short_film',10,0,'{}',1,1)", [])
      .unwrap();
    s.conn.execute(
      "INSERT INTO canvas_nodes VALUES('n1','p1','text','脚本','扩写',0,0,'pending','','[]',-1,'','',0,2,0,'{}')",
      []).unwrap();
    let nodes = load_nodes(&s, "p1").unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].kind, "text");
    assert_eq!(load_project(&s, "p1").unwrap().title, "短片");
  }
}

// ---------- 阶段B：执行引擎 ----------
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CanvasRunItem {
  pub node: CanvasNode,
  pub prompt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CanvasRun {
  pub id: String,
  pub project_id: String,
  pub status: String, // running|paused|done|failed
  pub started_at_ms: i64,
  pub finished_at_ms: i64,
  pub note: String,
}

/// 拓扑就绪节点：pending 且全部上游 done；prompt 注入上游产物。
pub fn ready_canvas_items(nodes: &[CanvasNode], edges: &[CanvasEdge]) -> Vec<CanvasRunItem> {
  let by_id: HashMap<&str, &CanvasNode> = nodes.iter().map(|n| (n.id.as_str(), n)).collect();
  nodes
    .iter()
    .filter(|n| n.status == "pending" || n.status == "ready")
    .filter(|n| {
      edges.iter().filter(|e| e.to_id == n.id)
        .all(|e| by_id.get(e.from_id.as_str()).map(|u| u.status == "done").unwrap_or(false))
    })
    .map(|n| {
      let upstream: Vec<String> = edges.iter().filter(|e| e.to_id == n.id)
        .filter_map(|e| by_id.get(e.from_id.as_str()))
        .map(|u| format!("【{}】{}", u.title,
          if u.selected >= 0 && (u.selected as usize) < u.candidates.len() {
            u.candidates[u.selected as usize].clone()
          } else { u.output.clone() }))
        .collect();
      let prompt = if upstream.is_empty() {
        n.prompt.clone()
      } else {
        format!("{}\n\n上游产物：\n{}", n.prompt, upstream.join("\n"))
      };
      CanvasRunItem { node: n.clone(), prompt }
    })
    .collect()
}

pub fn canvas_budget_exceeded(p: &CanvasProject) -> bool {
  p.budget_limit > 0.0 && p.budget_spent >= p.budget_limit
}

#[tauri::command]
pub fn agentos_canvas_run_start(app: AppHandle, project_id: String) -> Result<CanvasRun, String> {
  with_store(&app, |s| {
    let project = load_project(s, &project_id)?;
    if canvas_budget_exceeded(&project) {
      return Err(format!("预算已达上限（{}/{}），请调高预算后续跑",
        project.budget_spent, project.budget_limit));
    }
    // 断点恢复：上次 running 的节点（进程中断）重置为 pending
    s.conn.execute(
      "UPDATE canvas_nodes SET status='pending' WHERE project_id=?1 AND status='running'",
      params![project_id]).map_err(|e| e.to_string())?;
    let run = CanvasRun {
      id: uuid::Uuid::new_v4().to_string(), project_id,
      status: "running".into(), started_at_ms: now_ms(), finished_at_ms: 0, note: String::new(),
    };
    s.conn.execute("INSERT INTO canvas_runs VALUES(?1,?2,?3,?4,?5,?6)",
      params![run.id, run.project_id, run.status, run.started_at_ms, run.finished_at_ms, run.note])
      .map_err(|e| e.to_string())?;
    Ok(run)
  })
}

#[tauri::command]
pub fn agentos_canvas_run_plan(app: AppHandle, project_id: String) -> Result<Vec<CanvasRunItem>, String> {
  with_store(&app, |s| {
    let project = load_project(s, &project_id)?;
    if canvas_budget_exceeded(&project) {
      return Err("预算已达上限，画布暂停（复用目标预算机制）".into());
    }
    let nodes = load_nodes(s, &project_id)?;
    let edges = load_edges(s, &project_id)?;
    let items = ready_canvas_items(&nodes, &edges);
    for item in &items {
      if item.node.kind != "confirm" {
        s.conn.execute("UPDATE canvas_nodes SET status='running' WHERE id=?1",
          params![item.node.id]).map_err(|e| e.to_string())?;
      }
    }
    Ok(items)
  })
}

#[tauri::command]
pub fn agentos_canvas_complete_node(
  app: AppHandle, node_id: String, output: String, candidates: Vec<String>, cost: f64,
) -> Result<(), String> {
  with_store(&app, |s| {
    let selected = if candidates.is_empty() { -1 } else { 0 };
    s.conn.execute(
      "UPDATE canvas_nodes SET status='done', output=?1, candidates=?2, selected=?3, cost=cost+?4 WHERE id=?5",
      params![output, serde_json::to_string(&candidates).unwrap(), selected, cost, node_id])
      .map_err(|e| e.to_string())?;
    // 预算记账 + 素材入库
    let (project_id, kind, title): (String, String, String) = s.conn.query_row(
      "SELECT project_id,kind,title FROM canvas_nodes WHERE id=?1", params![node_id],
      |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map_err(|e| e.to_string())?;
    s.conn.execute("UPDATE canvas_projects SET budget_spent=budget_spent+?1, updated_at_ms=?2 WHERE id=?3",
      params![cost, now_ms(), project_id]).map_err(|e| e.to_string())?;
    let materials: Vec<String> = if candidates.is_empty() { vec![output] } else { candidates };
    for (i, content) in materials.iter().enumerate() {
      if content.trim().is_empty() { continue; }
      s.conn.execute("INSERT INTO canvas_materials VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![uuid::Uuid::new_v4().to_string(), project_id, node_id, kind,
                format!("{title} #{}", i + 1), content, now_ms()])
        .map_err(|e| e.to_string())?;
    }
    Ok(())
  })
}

#[tauri::command]
pub fn agentos_canvas_fail_node(app: AppHandle, node_id: String, error: String) -> Result<String, String> {
  with_store(&app, |s| {
    s.conn.execute(
      "UPDATE canvas_nodes SET retries=retries+1, output=?1 WHERE id=?2",
      params![format!("失败：{error}"), node_id]).map_err(|e| e.to_string())?;
    let (retries, max_retries): (i64, i64) = s.conn.query_row(
      "SELECT retries,max_retries FROM canvas_nodes WHERE id=?1", params![node_id],
      |r| Ok((r.get(0)?, r.get(1)?))).map_err(|e| e.to_string())?;
    // 节点级重试：未超上限自动回 pending 等待续跑，超限标记 failed
    let status = if retries <= max_retries { "pending" } else { "failed" };
    s.conn.execute("UPDATE canvas_nodes SET status=?1 WHERE id=?2", params![status, node_id])
      .map_err(|e| e.to_string())?;
    Ok(status.into())
  })
}

#[tauri::command]
pub fn agentos_canvas_retry_node(app: AppHandle, node_id: String) -> Result<(), String> {
  with_store(&app, |s| {
    s.conn.execute("UPDATE canvas_nodes SET status='pending', retries=0 WHERE id=?1",
      params![node_id]).map_err(|e| e.to_string())?;
    Ok(())
  })
}

#[tauri::command]
pub fn agentos_canvas_node_status(
  app: AppHandle, node_id: String, status: String, output: String,
) -> Result<(), String> {
  with_store(&app, |s| {
    s.conn.execute("UPDATE canvas_nodes SET status=?1, output=?2 WHERE id=?3",
      params![status, output, node_id]).map_err(|e| e.to_string())?;
    Ok(())
  })
}

/// 选图确认：confirm 节点确认后 done，下游继续（断点恢复）。
#[tauri::command]
pub fn agentos_canvas_confirm_node(app: AppHandle, node_id: String) -> Result<(), String> {
  with_store(&app, |s| {
    // 汇总上游选定产物作为确认输出
    let (project_id,): (String,) = s.conn.query_row(
      "SELECT project_id FROM canvas_nodes WHERE id=?1", params![node_id],
      |r| Ok((r.get(0)?,))).map_err(|e| e.to_string())?;
    let nodes = load_nodes(s, &project_id)?;
    let edges = load_edges(s, &project_id)?;
    let by_id: HashMap<&str, &CanvasNode> = nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let picked: Vec<String> = edges.iter().filter(|e| e.to_id == node_id)
      .filter_map(|e| by_id.get(e.from_id.as_str()))
      .map(|u| if u.selected >= 0 && (u.selected as usize) < u.candidates.len() {
        u.candidates[u.selected as usize].clone()
      } else { u.output.clone() })
      .collect();
    s.conn.execute("UPDATE canvas_nodes SET status='done', output=?1 WHERE id=?2",
      params![picked.join("\n"), node_id]).map_err(|e| e.to_string())?;
    Ok(())
  })
}

#[tauri::command]
pub fn agentos_canvas_run_finish(app: AppHandle, project_id: String, note: String) -> Result<(), String> {
  with_store(&app, |s| {
    let nodes = load_nodes(s, &project_id)?;
    let status = if nodes.iter().any(|n| n.status == "awaiting_confirm") {
      "paused"
    } else if nodes.iter().any(|n| n.status == "failed") {
      "failed"
    } else if nodes.iter().all(|n| n.status == "done") && !nodes.is_empty() {
      "done"
    } else {
      "paused"
    };
    s.conn.execute(
      "UPDATE canvas_runs SET status=?1, finished_at_ms=?2, note=?3
       WHERE id=(SELECT id FROM canvas_runs WHERE project_id=?4 ORDER BY started_at_ms DESC LIMIT 1)",
      params![status, now_ms(), note, project_id]).map_err(|e| e.to_string())?;
    Ok(())
  })
}

#[tauri::command]
pub fn agentos_canvas_runs(app: AppHandle, project_id: String) -> Result<Vec<CanvasRun>, String> {
  with_store(&app, |s| {
    let mut stmt = s.conn.prepare(
      "SELECT id,project_id,status,started_at_ms,finished_at_ms,note FROM canvas_runs WHERE project_id=?1 ORDER BY started_at_ms DESC LIMIT 50",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map(params![project_id], |r| {
      Ok(CanvasRun { id: r.get(0)?, project_id: r.get(1)?, status: r.get(2)?,
        started_at_ms: r.get(3)?, finished_at_ms: r.get(4)?, note: r.get(5)? })
    }).map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
  })
}

#[cfg(test)]
mod run_tests {
  use super::*;

  fn node(id: &str, status: &str) -> CanvasNode {
    CanvasNode { id: id.into(), project_id: "p".into(), kind: "text".into(),
      title: id.into(), prompt: format!("做{id}"), x: 0.0, y: 0.0, status: status.into(),
      output: String::new(), candidates: vec![], selected: -1, provider_id: String::new(),
      account_uuid: String::new(), retries: 0, max_retries: 2, cost: 0.0, config: "{}".into() }
  }

  #[test]
  fn canvas_ready_respects_topology_and_injects_upstream() {
    let mut a = node("a", "done"); a.output = "脚本内容".into();
    let nodes = vec![a, node("b", "pending"), node("c", "pending")];
    let edges = vec![
      CanvasEdge { id: "1".into(), project_id: "p".into(), from_id: "a".into(), to_id: "b".into() },
      CanvasEdge { id: "2".into(), project_id: "p".into(), from_id: "b".into(), to_id: "c".into() },
    ];
    let items = ready_canvas_items(&nodes, &edges);
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].node.id, "b");
    assert!(items[0].prompt.contains("脚本内容"));
  }

  #[test]
  fn canvas_budget_gate() {
    let mut p = CanvasProject { id: "p".into(), title: "t".into(), template: "blank".into(),
      budget_limit: 10.0, budget_spent: 10.0, viewport: "{}".into(),
      created_at_ms: 0, updated_at_ms: 0 };
    assert!(canvas_budget_exceeded(&p));
    p.budget_limit = 0.0;
    assert!(!canvas_budget_exceeded(&p));
  }
}

// ---------- 阶段C：与「目标」打通 + 素材库 ----------
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CanvasMaterial {
  pub id: String,
  pub project_id: String,
  pub node_id: String,
  pub kind: String,
  pub name: String,
  pub content: String,
  pub created_at_ms: i64,
}

#[tauri::command]
pub fn agentos_canvas_materials(app: AppHandle, project_id: String) -> Result<Vec<CanvasMaterial>, String> {
  with_store(&app, |s| {
    let mut stmt = s.conn.prepare(
      "SELECT id,project_id,node_id,kind,name,content,created_at_ms FROM canvas_materials
       WHERE (?1='' OR project_id=?1) ORDER BY created_at_ms DESC LIMIT 200",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map(params![project_id], |r| {
      Ok(CanvasMaterial { id: r.get(0)?, project_id: r.get(1)?, node_id: r.get(2)?,
        kind: r.get(3)?, name: r.get(4)?, content: r.get(5)?, created_at_ms: r.get(6)? })
    }).map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
  })
}

/// 画布一键转为 Goal 任务图：节点->TaskNode，连线->depends_on，
/// confirm->approval，其余->task；预算沿用项目预算。
#[tauri::command]
pub fn agentos_canvas_to_goal(app: AppHandle, project_id: String) -> Result<super::store::Goal, String> {
  with_store(&app, |s| {
    let project = load_project(s, &project_id)?;
    let nodes = load_nodes(s, &project_id)?;
    let edges = load_edges(s, &project_id)?;
    if nodes.is_empty() {
      return Err("画布为空，先添加节点再转目标".into());
    }
    let goal = super::store::Goal {
      id: uuid::Uuid::new_v4().to_string(),
      title: format!("画布：{}", project.title),
      input: project.title.clone(),
      template: "canvas".into(),
      status: "planned".into(),
      budget_limit: project.budget_limit,
      budget_spent: project.budget_spent,
      created_at_ms: now_ms(),
    };
    s.conn.execute("INSERT INTO goals VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
      params![goal.id, goal.title, goal.input, goal.template, goal.status,
              goal.budget_limit, goal.budget_spent, goal.created_at_ms])
      .map_err(|e| e.to_string())?;
    let ids: HashMap<String, String> = nodes.iter()
      .map(|n| (n.id.clone(), uuid::Uuid::new_v4().to_string())).collect();
    for n in &nodes {
      let deps: Vec<String> = edges.iter().filter(|e| e.to_id == n.id)
        .filter_map(|e| ids.get(&e.from_id).cloned()).collect();
      let kind = if n.kind == "confirm" { "approval" } else { "task" };
      let status = if n.status == "done" { "done" } else { "pending" };
      s.conn.execute(
        "INSERT INTO task_nodes VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,0,?10,?11,?12)",
        params![ids[&n.id], goal.id, n.title, kind,
                format!("[{}] {}", n.kind, n.prompt), n.provider_id, n.account_uuid,
                serde_json::to_string(&deps).unwrap(), status, n.max_retries, n.output, n.cost])
        .map_err(|e| e.to_string())?;
    }
    s.append_event(&goal.id, "goal.from_canvas", &project_id)?;
    Ok(goal)
  })
}

/// 目标任务图在画布中可视化：按拓扑深度分层布局生成画布项目。
#[tauri::command]
pub fn agentos_canvas_from_goal(app: AppHandle, goal_id: String) -> Result<CanvasGraph, String> {
  with_store(&app, |s| {
    let (title, budget_limit, budget_spent): (String, f64, f64) = s.conn.query_row(
      "SELECT title,budget_limit,budget_spent FROM goals WHERE id=?1", params![goal_id],
      |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
      .map_err(|e| format!("目标不存在: {e}"))?;
    let tnodes = super::load_nodes(s, &goal_id)?;
    // 拓扑深度
    let by_id: HashMap<&str, &super::store::TaskNode> =
      tnodes.iter().map(|n| (n.id.as_str(), n)).collect();
    fn depth(id: &str, by_id: &HashMap<&str, &super::store::TaskNode>, seen: &mut HashSet<String>) -> usize {
      if !seen.insert(id.to_string()) { return 0; }
      match by_id.get(id) {
        Some(n) if !n.depends_on.is_empty() => {
          1 + n.depends_on.iter().map(|d| depth(d, by_id, seen)).max().unwrap_or(0)
        }
        _ => 0,
      }
    }
    let now = now_ms();
    let project = CanvasProject {
      id: uuid::Uuid::new_v4().to_string(),
      title: format!("目标图：{title}"), template: "from_goal".into(),
      budget_limit, budget_spent, viewport: "{\"x\":40,\"y\":40,\"scale\":0.8}".into(),
      created_at_ms: now, updated_at_ms: now,
    };
    s.conn.execute("INSERT INTO canvas_projects VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
      params![project.id, project.title, project.template, budget_limit, budget_spent,
              project.viewport, now, now]).map_err(|e| e.to_string())?;
    let mut layer_count: HashMap<usize, usize> = HashMap::new();
    let ids: HashMap<String, String> = tnodes.iter()
      .map(|n| (n.id.clone(), uuid::Uuid::new_v4().to_string())).collect();
    for n in &tnodes {
      let d = depth(&n.id, &by_id, &mut HashSet::new());
      let row = *layer_count.entry(d).or_insert(0);
      layer_count.insert(d, row + 1);
      let kind = if n.kind == "approval" { "confirm" } else { "text" };
      let status = if n.status == "done" { "done" } else { "pending" };
      s.conn.execute(
        "INSERT INTO canvas_nodes VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,'[]',-1,?10,?11,0,?12,?13,'{}')",
        params![ids[&n.id], project.id, kind, n.title, n.prompt,
                d as f64 * 300.0, row as f64 * 200.0, status, n.output,
                n.provider_id, n.account_uuid, n.max_retries, n.cost])
        .map_err(|e| e.to_string())?;
      for dep in &n.depends_on {
        if let Some(from) = ids.get(dep) {
          s.conn.execute("INSERT INTO canvas_edges VALUES(?1,?2,?3,?4)",
            params![uuid::Uuid::new_v4().to_string(), project.id, from, ids[&n.id]])
            .map_err(|e| e.to_string())?;
        }
      }
    }
    Ok(CanvasGraph {
      nodes: load_nodes(s, &project.id)?,
      edges: load_edges(s, &project.id)?,
      project,
    })
  })
}

#[cfg(test)]
mod convert_tests {
  use super::*;

  #[test]
  fn canvas_materials_and_convert_schema_present() {
    let s = Store::open_memory().unwrap();
    // 表存在且可写（迁移完整性）
    s.conn.execute("INSERT INTO canvas_materials VALUES('m1','p','n','ai_image','图','http://x/y.png',1)", [])
      .unwrap();
    s.conn.execute("INSERT INTO canvas_runs VALUES('r1','p','done',1,2,'')", []).unwrap();
    let count: i64 = s.conn.query_row("SELECT COUNT(*) FROM canvas_materials", [], |r| r.get(0)).unwrap();
    assert_eq!(count, 1);
  }
}
