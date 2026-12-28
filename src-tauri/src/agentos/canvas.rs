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
  #[serde(default = "default_version")]
  pub version: i64,
}
fn default_version() -> i64 { 1 }

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CanvasNode {
  pub id: String,
  pub project_id: String,
  pub kind: String, // text|ai_image|ai_video|export|confirm|subcanvas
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

pub const NODE_KINDS: [&str; 18] = ["text", "material_input", "ai_write", "group", "ai_image", "ai_video", "export", "confirm", "subcanvas", "condition", "loop", "fanout", "transform", "http", "aggregate", "classify", "extract", "mcp_tool"];

/// 模板：(key, [(kind,title,prompt,x,y)], [(from_idx,to_idx)])
pub fn canvas_templates() -> Vec<(&'static str, Vec<(&'static str, &'static str, &'static str, f64, f64)>, Vec<(usize, usize)>)> {
  vec![
    ("blank", vec![], vec![]),
    (
      "short_film",
      vec![
        ("text", "创意设定", "一句话创意：主体、场景、氛围。", 0.0, 0.0),
        ("ai_write", "分镜脚本扩写", "根据输入创意扩写为电影级视觉画面描述（构图、光影、镜头景别与动作细节，输出中文与英文绘图提示词）。", 280.0, 0.0),
        ("ai_image", "概念关键帧生图", "参考上游脚本生成高质量画面，并发候选。", 560.0, 0.0),
        ("confirm", "筛选关键帧", "并排对比候选图并确认采用版本后放行下游。", 840.0, 0.0),
        ("ai_video", "图生视频合成", "用选定图片生成视频片段并合成。", 1120.0, 0.0),
        ("export", "导出成片", "汇总成片与素材，导出。", 1400.0, 0.0),
      ],
      vec![(0, 1), (1, 2), (2, 3), (3, 4), (4, 5)],
    ),
    (
      "commerce_video",
      vec![
        ("text", "商品信息输入", "填写商品：名称、价格、规格、目标人群、主卖点（最多 3 个）、不能说的话（合规红线）。运行前请把本节点内容改成真实商品信息；未填的参数下游不得编造，标注「待确认」。", 0.0, 0.0),
        ("ai_write", "选品卖点提炼", "基于商品信息做选品卖点提炼：核心痛点、卖点排序（只留 3 个且可画面演示）、竞品对比、价格锚点与合规红线。禁止编造未给产品参数（容量/功率/时长/接口/价格/功效等），未知标注「待确认」。文案能力池路由。", 280.0, 0.0),
        ("ai_write", "选题/带货剧本", "策划选题并写 30-45 秒竖屏带货剧本：0-3 秒钩子抓痛点→场景演示卖点→对比/证据→价格锚点→行动号召（点购物车）。标注每句时长、画面与分镜出图提示词。禁止编造未给产品参数，未知标注「待确认」。文案能力池路由。", 560.0, 0.0),
        ("ai_image", "关键帧出图", "按剧本分镜生成竖屏 9:16 关键帧候选图：真实生活场景、商品清晰可辨不变形、卖点演示动作明确。生图能力池路由，每镜头多候选。", 840.0, 0.0),
        ("confirm", "选图确认", "并排对比候选关键帧，人工选定采用版本后才放行图生视频，避免浪费视频额度。", 1120.0, 0.0),
        ("ai_video", "图生视频", "用选定关键帧图生竖屏带货视频：镜头运动匹配口播节奏、商品始终清晰、钩子在前 3 秒。视频能力池路由。", 1400.0, 0.0),
        ("export", "导出成品", "导出带货成片，并附发布文案要点：标题（痛点+卖点）、话题标签、行动号召与购物车挂载提醒。", 1680.0, 0.0),
      ],
      vec![(0, 1), (1, 2), (2, 3), (3, 4), (4, 5), (5, 6)],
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
      "SELECT id,title,template,budget_limit,budget_spent,viewport,created_at_ms,updated_at_ms,COALESCE(version,1) FROM canvas_projects WHERE id=?1",
      params![id],
      |r| {
        Ok(CanvasProject {
          id: r.get(0)?, title: r.get(1)?, template: r.get(2)?,
          budget_limit: r.get(3)?, budget_spent: r.get(4)?, viewport: r.get(5)?,
          created_at_ms: r.get(6)?, updated_at_ms: r.get(7)?, version: r.get(8)?,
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
      created_at_ms: now, updated_at_ms: now, version: 1,
    };
    s.conn.execute("INSERT INTO canvas_projects(id,title,template,budget_limit,budget_spent,viewport,created_at_ms,updated_at_ms,version) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,1)",
      params![project.id, project.title, project.template, project.budget_limit,
              project.budget_spent, project.viewport, now, now])
      .map_err(|e| e.to_string())?;
    if let Some((_, tnodes, tedges)) = canvas_templates().into_iter().find(|(k, _, _)| *k == template) {
      let ids: Vec<String> = tnodes.iter().map(|_| uuid::Uuid::new_v4().to_string()).collect();
      for (i, (kind, t, prompt, x, y)) in tnodes.iter().enumerate() {
        // 节点契约默认（能力池路由文案/生图/视频、自动审批默认关）；
        // 带货/竖屏模板出图与视频默认 9:16、候选 4 张。
        let mut config = normalize_contract(kind, "{}")?;
        if matches!(template.as_str(), "commerce_video" | "vertical_30s")
          && matches!(*kind, "ai_image" | "ai_video") {
          let mut v: serde_json::Value =
            serde_json::from_str(&config).unwrap_or_default();
          v["aspectRatio"] = serde_json::json!("9:16");
          v["candidateCount"] = serde_json::json!(4);
          config = v.to_string();
        }
        s.conn.execute(
          "INSERT INTO canvas_nodes VALUES(?1,?2,?3,?4,?5,?6,?7,'pending','','[]',-1,'','',0,2,0,?8)",
          params![ids[i], project.id, kind, t, prompt, x, y, config]).map_err(|e| e.to_string())?;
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
      "SELECT id,title,template,budget_limit,budget_spent,viewport,created_at_ms,updated_at_ms,COALESCE(version,1) FROM canvas_projects ORDER BY updated_at_ms DESC",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(CanvasProject {
        id: r.get(0)?, title: r.get(1)?, template: r.get(2)?,
        budget_limit: r.get(3)?, budget_spent: r.get(4)?, viewport: r.get(5)?,
        created_at_ms: r.get(6)?, updated_at_ms: r.get(7)?, version: r.get(8)?,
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
    if node.kind == "subcanvas" {
      validate_subcanvas_node(s, &node)?;
    }
    let mut node = node;
    node.config = normalize_contract(&node.kind, &node.config)?;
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
    let nodes = load_nodes(s, &project_id)?;
    let from_kind = nodes.iter().find(|n| n.id == from_id).map(|n| n.kind.clone())
      .ok_or("连线源节点不存在")?;
    let to_kind = nodes.iter().find(|n| n.id == to_id).map(|n| n.kind.clone())
      .ok_or("连线目标节点不存在")?;
    validate_ports(&from_kind, &to_kind)?;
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
  fn commerce_video_canvas_chain_ports_and_contract() {
    let (key, nodes, edges) = canvas_templates().into_iter()
      .find(|(k, _, _)| *k == "commerce_video").unwrap();
    assert_eq!(key, "commerce_video");
    let kinds: Vec<&str> = nodes.iter().map(|n| n.0).collect();
    assert_eq!(kinds, ["text", "ai_write", "ai_write", "ai_image",
                        "confirm", "ai_video", "export"]);
    assert_eq!(edges.len(), 6);
    for (a, b) in &edges {
      validate_ports(nodes[*a].0, nodes[*b].0).unwrap();
    }
    // 提示词预填带货要素
    let all: String = nodes.iter().map(|n| n.2).collect::<Vec<_>>().join(" ");
    for kw in ["卖点", "钩子", "痛点", "行动号召", "能力池"] {
      assert!(all.contains(kw), "带货模板缺 {kw}");
    }
    // 契约能力路由：文案/生图/视频，自动审批默认关
    for (kind, cap) in [("ai_write", "copy"), ("ai_image", "image"),
                        ("ai_video", "video")] {
      let cfg: serde_json::Value =
        serde_json::from_str(&normalize_contract(kind, "{}").unwrap()).unwrap();
      assert_eq!(cfg["contract"]["modelRoute"]["capability"], cap);
      assert_eq!(cfg["autoApprove"], false);
    }
    // 全部模板连线端口合法
    for (k, ns, es) in canvas_templates() {
      for (a, b) in &es {
        validate_ports(ns[*a].0, ns[*b].0)
          .unwrap_or_else(|e| panic!("{k} 端口不合法: {e}"));
      }
    }
  }

  #[test]
  fn canvas_project_persistence_roundtrip() {
    let s = Store::open_memory().unwrap();
    s.conn.execute("INSERT INTO canvas_projects(id,title,template,budget_limit,budget_spent,viewport,created_at_ms,updated_at_ms,version) VALUES('p1','短片','short_film',10,0,'{}',1,1,1)", [])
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
    // 条件分支：when 不匹配的下游标 skipped（视为完成不阻塞）
    for _ in 0..10 {
      let nodes = load_nodes(s, &project_id)?;
      let edges = load_edges(s, &project_id)?;
      let skip = nodes_to_skip(&nodes, &edges);
      if skip.is_empty() { break; }
      for id in skip {
        s.conn.execute(
          "UPDATE canvas_nodes SET status='done', output='skipped（分支未命中）' WHERE id=?1",
          params![id]).map_err(|e| e.to_string())?;
      }
    }
    // Pin/Bypass/Mute（借鉴 n8n Pin Data、ComfyUI Bypass/Mute、Langflow Freeze 形态）
    for _ in 0..10 {
      let nodes = load_nodes(s, &project_id)?;
      let edges = load_edges(s, &project_id)?;
      let mut changed = false;
      for n in nodes.iter().filter(|n| n.status == "pending") {
        let cfg: serde_json::Value = serde_json::from_str(&n.config).unwrap_or_default();
        let upstream_done = edges.iter().filter(|e| e.to_id == n.id)
          .all(|e| nodes.iter().any(|u| u.id == e.from_id && u.status == "done"));
        if !upstream_done { continue; }
        let upstream_text = edges.iter().filter(|e| e.to_id == n.id)
          .filter_map(|e| nodes.iter().find(|u| u.id == e.from_id))
          .map(|u| u.output.clone()).collect::<Vec<_>>().join("\n\n");
        let action = if cfg["muted"].as_bool() == Some(true) {
          Some("skipped（已静音）".to_string())
        } else if cfg["pinned"].as_bool() == Some(true) && !n.output.trim().is_empty() {
          Some(n.output.clone()) // Pin/Freeze：复用固定输出，不重复调用账号
        } else if cfg["bypass"].as_bool() == Some(true) {
          Some(upstream_text) // Bypass：上游直通
        } else { None };
        if let Some(out) = action {
          s.conn.execute(
            "UPDATE canvas_nodes SET status='done', output=?1 WHERE id=?2",
            params![out, n.id]).map_err(|e| e.to_string())?;
          changed = true;
        }
      }
      if !changed { break; }
    }
    let nodes = load_nodes(s, &project_id)?;
    let edges = load_edges(s, &project_id)?;
    let vars = load_vars(s, &project_id);
    let mut items = ready_canvas_items(&nodes, &edges);
    for item in &mut items {
      item.prompt = substitute_vars(&item.prompt, &vars);
    }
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
      insert_material(s, &project_id, &node_id, &kind,
        &format!("{title} #{}", i + 1), content)?;
    }
    Ok(())
  })
}

/// 节点失败落账：错误写进 output 供界面展示，但保留上次产出与
/// prompt/config/候选（可理解、可重试，不丢已填内容）。
pub fn fail_node_in_store(s: &Store, node_id: &str, error: &str)
  -> Result<String, String> {
    let old_output: String = s.conn.query_row(
      "SELECT output FROM canvas_nodes WHERE id=?1", params![node_id],
      |r| r.get(0)).unwrap_or_default();
    let output = if old_output.trim().is_empty()
      || old_output.starts_with("失败：") {
      format!("失败：{error}")
    } else {
      format!("失败：{error}\n（上次产出保留，可重试）\n{old_output}")
    };
    s.conn.execute(
      "UPDATE canvas_nodes SET retries=retries+1, output=?1 WHERE id=?2",
      params![output, node_id]).map_err(|e| e.to_string())?;
    let (retries, max_retries): (i64, i64) = s.conn.query_row(
      "SELECT retries,max_retries FROM canvas_nodes WHERE id=?1", params![node_id],
      |r| Ok((r.get(0)?, r.get(1)?))).map_err(|e| e.to_string())?;
    // 节点级重试：未超上限自动回 pending 等待续跑，超限标记 failed
    let status = if retries <= max_retries { "pending" } else { "failed" };
    s.conn.execute("UPDATE canvas_nodes SET status=?1 WHERE id=?2", params![status, node_id])
      .map_err(|e| e.to_string())?;
    Ok(status.into())
}

#[tauri::command]
pub fn agentos_canvas_fail_node(app: AppHandle, node_id: String, error: String) -> Result<String, String> {
  with_store(&app, |s| fail_node_in_store(s, &node_id, &error))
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
      created_at_ms: 0, updated_at_ms: 0, version: 1 };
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
  #[serde(default)]
  pub hash: String,
}

#[tauri::command]
pub fn agentos_canvas_materials(app: AppHandle, project_id: String) -> Result<Vec<CanvasMaterial>, String> {
  with_store(&app, |s| {
    let mut stmt = s.conn.prepare(
      "SELECT id,project_id,node_id,kind,name,content,created_at_ms,COALESCE(hash,'') FROM canvas_materials
       WHERE (?1='' OR project_id=?1) ORDER BY created_at_ms DESC LIMIT 200",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map(params![project_id], |r| {
      Ok(CanvasMaterial { id: r.get(0)?, project_id: r.get(1)?, node_id: r.get(2)?,
        kind: r.get(3)?, name: r.get(4)?, content: r.get(5)?, created_at_ms: r.get(6)?, hash: r.get(7)? })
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
      let kind = match n.kind.as_str() {
        "confirm" => "approval", "classify" => "classify",
        "extract" => "extract",
        "ai_image" => "media_image", "ai_video" => "media_video",
        _ => "task",
      };
      let status = if n.status == "done" { "done" } else { "pending" };
      s.conn.execute(
        "INSERT INTO task_nodes VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,0,?10,?11,?12)",
        params![ids[&n.id], goal.id, n.title, kind,
                if matches!(n.kind.as_str(), "classify" | "extract") {
                  if n.config.trim().is_empty() || n.config.trim() == "{}" {
                    n.prompt.clone()
                  } else { n.config.clone() }
                } else { format!("[{}] {}", n.kind, n.prompt) },
                n.provider_id, n.account_uuid,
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
      created_at_ms: now, updated_at_ms: now, version: 1,
    };
    s.conn.execute("INSERT INTO canvas_projects(id,title,template,budget_limit,budget_spent,viewport,created_at_ms,updated_at_ms,version) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,1)",
      params![project.id, project.title, project.template, budget_limit, budget_spent,
              project.viewport, now, now]).map_err(|e| e.to_string())?;
    let mut layer_count: HashMap<usize, usize> = HashMap::new();
    let ids: HashMap<String, String> = tnodes.iter()
      .map(|n| (n.id.clone(), uuid::Uuid::new_v4().to_string())).collect();
    for n in &tnodes {
      let d = depth(&n.id, &by_id, &mut HashSet::new());
      let row = *layer_count.entry(d).or_insert(0);
      layer_count.insert(d, row + 1);
      let kind = match n.kind.as_str() {
        "approval" => "confirm", "classify" => "classify",
        "extract" => "extract",
        "media_image" => "ai_image", "media_video" => "ai_video",
        _ => "text",
      };
      let status = if n.status == "done" { "done" } else { "pending" };
      s.conn.execute(
        "INSERT INTO canvas_nodes VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,'[]',-1,?10,?11,0,?12,?13,?14)",
        params![ids[&n.id], project.id, kind, n.title,
                if matches!(n.kind.as_str(), "classify" | "extract") {
                  String::new()
                } else { n.prompt.clone() },
                d as f64 * 300.0, row as f64 * 200.0, status, n.output,
                n.provider_id, n.account_uuid, n.max_retries, n.cost,
                if matches!(n.kind.as_str(), "classify" | "extract")
                  && serde_json::from_str::<serde_json::Value>(&n.prompt).is_ok() {
                  n.prompt.clone()
                } else { "{}".to_string() }])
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
    s.conn.execute("INSERT INTO canvas_materials(id,project_id,node_id,kind,name,content,created_at_ms,hash) VALUES('m1','p','n','ai_image','图','http://x/y.png',1,'')", [])
      .unwrap();
    s.conn.execute("INSERT INTO canvas_runs VALUES('r1','p','done',1,2,'')", []).unwrap();
    let count: i64 = s.conn.query_row("SELECT COUNT(*) FROM canvas_materials", [], |r| r.get(0)).unwrap();
    assert_eq!(count, 1);
  }
}

// ---------- 子画布 ----------
pub const SUBCANVAS_MAX_DEPTH: usize = 5;

/// 子画布节点 config 中的子项目 id。
pub fn subcanvas_ref(config: &str) -> Option<String> {
  serde_json::from_str::<serde_json::Value>(config).ok()
    .and_then(|v| v["subProjectId"].as_str().map(|s| s.trim().to_string()))
    .filter(|s| !s.is_empty())
}

/// 从 root 出发沿 subcanvas 引用 DFS：返回引用链（含 root）；
/// 环（项目直接/间接引用自己）、深度超限、引用不存在项目均报错。
pub fn subcanvas_chain(s: &Store, root: &str) -> Result<Vec<String>, String> {
  fn dfs(s: &Store, cur: &str, depth: usize, stack: &mut Vec<String>,
         out: &mut Vec<String>) -> Result<(), String> {
    if depth > SUBCANVAS_MAX_DEPTH {
      return Err(format!("子画布嵌套超过 {SUBCANVAS_MAX_DEPTH} 层"));
    }
    if stack.iter().any(|p| p == cur) {
      return Err(format!("子画布引用成环：{} -> {cur}", stack.join(" -> ")));
    }
    load_project(s, cur).map_err(|_| format!("子画布项目不存在: {cur}"))?;
    stack.push(cur.to_string());
    if !out.iter().any(|p| p == cur) { out.push(cur.to_string()); }
    for n in load_nodes(s, cur)? {
      if n.kind == "subcanvas" {
        let sub = subcanvas_ref(&n.config)
          .ok_or_else(|| format!("子画布节点「{}」未选择子项目", n.title))?;
        dfs(s, &sub, depth + 1, stack, out)?;
      }
    }
    stack.pop();
    Ok(())
  }
  let mut out = vec![];
  dfs(s, root, 0, &mut vec![], &mut out)?;
  Ok(out)
}

fn validate_subcanvas_node(s: &Store, node: &CanvasNode) -> Result<(), String> {
  let sub = subcanvas_ref(&node.config)
    .ok_or("子画布节点需在 config.subProjectId 指定子项目")?;
  if sub == node.project_id {
    return Err("子画布不能引用自己所在的项目".into());
  }
  // 假设加入后从父项目校验整链（环/深度/存在性）
  // 先校验子链本身，再查子链是否回指父项目
  let chain = subcanvas_chain(s, &sub)?;
  if chain.iter().any(|p| p == &node.project_id) {
    return Err("子画布引用成环：子项目（间接）引用了父项目".into());
  }
  if chain.len() > SUBCANVAS_MAX_DEPTH {
    return Err(format!("子画布嵌套超过 {SUBCANVAS_MAX_DEPTH} 层"));
  }
  Ok(())
}

#[tauri::command]
pub fn agentos_canvas_validate_subcanvas(
  app: AppHandle, project_id: String,
) -> Result<Vec<String>, String> {
  with_store(&app, |s| subcanvas_chain(s, &project_id))
}

/// 重置项目全部节点为 pending（手动重跑子画布/画布用）。
#[tauri::command]
pub fn agentos_canvas_reset_project(app: AppHandle, project_id: String) -> Result<(), String> {
  with_store(&app, |s| {
    s.conn.execute(
      "UPDATE canvas_nodes SET status='pending', retries=0 WHERE project_id=?1",
      params![project_id]).map_err(|e| e.to_string())?;
    touch(s, &project_id)
  })
}

/// 子画布产物汇总纯逻辑：优先 export 节点产出，否则全部 done 节点产出拼接。
#[cfg(test)]
pub fn summarize_subcanvas(nodes: &[CanvasNode]) -> String {
  let exports: Vec<&CanvasNode> = nodes.iter()
    .filter(|n| n.kind == "export" && n.status == "done" && !n.output.trim().is_empty())
    .collect();
  let picked: Vec<&CanvasNode> = if exports.is_empty() {
    nodes.iter().filter(|n| n.status == "done" && !n.output.trim().is_empty()).collect()
  } else { exports };
  picked.iter().map(|n| format!("【{}】{}", n.title, n.output))
    .collect::<Vec<_>>().join("\n")
}

#[cfg(test)]
mod subcanvas_tests {
  use super::*;

  fn proj(s: &Store, id: &str) {
    s.conn.execute(
      "INSERT INTO canvas_projects(id,title,template,budget_limit,budget_spent,viewport,created_at_ms,updated_at_ms,version) VALUES(?1,?1,'blank',0,0,'{}',1,1,1)", params![id]).unwrap();
  }
  fn sub_node(s: &Store, id: &str, project: &str, sub: &str) {
    s.conn.execute(
      "INSERT INTO canvas_nodes VALUES(?1,?2,'subcanvas','子','',0,0,'pending','','[]',-1,'','',0,2,0,?3)",
      params![id, project, format!("{{\"subProjectId\":\"{sub}\"}}")]).unwrap();
  }

  #[test]
  fn subcanvas_chain_cycle_depth_missing() {
    let s = Store::open_memory().unwrap();
    for p in ["a", "b", "c"] { proj(&s, p); }
    sub_node(&s, "n1", "a", "b");
    sub_node(&s, "n2", "b", "c");
    assert_eq!(subcanvas_chain(&s, "a").unwrap(), vec!["a", "b", "c"]);
    // 环：c -> a
    sub_node(&s, "n3", "c", "a");
    assert!(subcanvas_chain(&s, "a").unwrap_err().contains("环"));
    // 缺失项目
    let s2 = Store::open_memory().unwrap();
    proj(&s2, "a");
    sub_node(&s2, "n1", "a", "ghost");
    assert!(subcanvas_chain(&s2, "a").is_err());
    // 深度超限：链 7 层
    let s3 = Store::open_memory().unwrap();
    for i in 0..7 { proj(&s3, &format!("p{i}")); }
    for i in 0..6 { sub_node(&s3, &format!("n{i}"), &format!("p{i}"), &format!("p{}", i + 1)); }
    assert!(subcanvas_chain(&s3, "p0").unwrap_err().contains("层"));
    assert_eq!(subcanvas_ref("{\"subProjectId\":\" x \"}").unwrap(), "x");
    assert!(subcanvas_ref("{}").is_none());
  }

  #[test]
  fn subcanvas_summary_prefers_export() {
    let mk = |kind: &str, out: &str| CanvasNode {
      id: kind.into(), project_id: "p".into(), kind: kind.into(), title: kind.into(),
      prompt: String::new(), x: 0.0, y: 0.0, status: "done".into(), output: out.into(),
      candidates: vec![], selected: -1, provider_id: String::new(),
      account_uuid: String::new(), retries: 0, max_retries: 2, cost: 0.0, config: "{}".into(),
    };
    let nodes = vec![mk("text", "中间"), mk("export", "成片")];
    assert_eq!(summarize_subcanvas(&nodes), "【export】成片");
    assert!(summarize_subcanvas(&nodes[..1]).contains("中间"));
  }
}

// ---------- 条件分支 / 循环 / 变量（借鉴 Dify/n8n 节点形态） ----------

/// 条件求值纯逻辑：config {condType: contains|not_contains|regex|len_gt|always,
/// condExpr: "..."}，对上游产物文本求值。
pub fn eval_condition(config: &str, input: &str) -> bool {
  let v: serde_json::Value = serde_json::from_str(config).unwrap_or_default();
  let ty = v["condType"].as_str().unwrap_or("contains");
  let expr = v["condExpr"].as_str().unwrap_or("");
  match ty {
    "always" => true,
    "not_contains" => !input.contains(expr),
    "len_gt" => input.chars().count() > expr.parse::<usize>().unwrap_or(0),
    "regex" => regex_lite_match(expr, input),
    _ => input.contains(expr),
  }
}

/// 轻量正则子集：支持 . * + ? [] ^ $ 与字面量（避免引入 regex 依赖进 stub）。
/// 复杂模式回退为子串匹配，明确不假装完整正则。
pub fn regex_lite_match(pattern: &str, text: &str) -> bool {
  // 仅处理常见形态：^...$ 锚点 + .* 通配；其余按子串
  let anchored_start = pattern.starts_with('^');
  let anchored_end = pattern.ends_with('$') && !pattern.ends_with("\\$");
  let core = pattern.trim_start_matches('^').trim_end_matches('$');
  if !core.contains(".*") {
    return if anchored_start && anchored_end { text == core }
      else if anchored_start { text.starts_with(core) }
      else if anchored_end { text.ends_with(core) }
      else { text.contains(core) };
  }
  let parts: Vec<&str> = core.split(".*").collect();
  let mut pos = 0usize;
  for (i, part) in parts.iter().enumerate() {
    if part.is_empty() { continue; }
    match text[pos..].find(part) {
      Some(idx) => {
        if i == 0 && anchored_start && idx != 0 { return false; }
        pos += idx + part.len();
      }
      None => return false,
    }
  }
  if anchored_end {
    if let Some(last) = parts.iter().rev().find(|p| !p.is_empty()) {
      return text.ends_with(last);
    }
  }
  true
}

/// 节点分支条件 config.when："true"/"false"/空（无条件）。
pub fn node_when(config: &str) -> String {
  serde_json::from_str::<serde_json::Value>(config).ok()
    .and_then(|v| v["when"].as_str().map(|s| s.to_string()))
    .unwrap_or_default()
}

/// 变量替换：{{name}} -> variables[name]，未定义保留原样并在返回中可查。
pub fn substitute_vars(text: &str, vars: &std::collections::HashMap<String, String>) -> String {
  let mut out = text.to_string();
  for (k, v) in vars {
    out = out.replace(&format!("{{{{{k}}}}}"), v);
  }
  out
}

pub fn load_vars(s: &Store, project_id: &str)
  -> std::collections::HashMap<String, String> {
  let raw: Option<String> = s.conn.query_row(
    "SELECT value FROM agentos_settings WHERE key=?1",
    params![format!("canvas_vars:{project_id}")], |r| r.get(0)).ok();
  raw.and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default()
}

#[tauri::command]
pub fn agentos_canvas_vars_get(
  app: AppHandle, project_id: String,
) -> Result<std::collections::HashMap<String, String>, String> {
  with_store(&app, |s| Ok(load_vars(s, &project_id)))
}

#[tauri::command]
pub fn agentos_canvas_vars_set(
  app: AppHandle, project_id: String,
  vars: std::collections::HashMap<String, String>,
) -> Result<(), String> {
  if vars.len() > 100 {
    return Err("变量数量上限 100".into());
  }
  with_store(&app, |s| {
    s.conn.execute(
      "INSERT INTO agentos_settings VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=?2",
      params![format!("canvas_vars:{project_id}"),
              serde_json::to_string(&vars).unwrap()])
      .map_err(|e| e.to_string())?;
    Ok(())
  })
}

/// 条件节点完成后，下游 when 不匹配的 pending 节点标 skipped（视为完成，
/// 不阻塞其下游）；run_plan 前调用，返回被跳过数量。纯逻辑部分可测：
/// 给定节点/边，算出应跳过的节点 id。
pub fn nodes_to_skip(nodes: &[CanvasNode], edges: &[CanvasEdge]) -> Vec<String> {
  let by_id: HashMap<&str, &CanvasNode> = nodes.iter().map(|n| (n.id.as_str(), n)).collect();
  nodes.iter()
    .filter(|n| n.status == "pending" || n.status == "ready")
    .filter(|n| {
      let when = node_when(&n.config);
      if when.is_empty() { return false; }
      // 任一上游是已完成条件节点且分支不匹配 -> 跳过
      edges.iter().filter(|e| e.to_id == n.id)
        .filter_map(|e| by_id.get(e.from_id.as_str()))
        .any(|u| u.status == "done" && (
          (u.kind == "condition" && u.output.trim() != when)
          || (u.kind == "classify" && classify_category(&u.output) != when)))
    })
    .map(|n| n.id.clone())
    .collect()
}

#[cfg(test)]
mod cond_tests {
  use super::*;

  #[test]
  fn condition_eval_and_regex_lite() {
    assert!(eval_condition("{\"condType\":\"contains\",\"condExpr\":\"通过\"}", "评审通过"));
    assert!(!eval_condition("{\"condType\":\"not_contains\",\"condExpr\":\"失败\"}", "失败了"));
    assert!(eval_condition("{\"condType\":\"len_gt\",\"condExpr\":\"3\"}", "一二三四"));
    assert!(eval_condition("{\"condType\":\"always\"}", ""));
    assert!(regex_lite_match("^报告.*完成$", "报告已完成"));
    assert!(!regex_lite_match("^报告.*完成$", "xx报告完成"));
    assert!(regex_lite_match("a.*b.*c", "a1b2c"));
    assert!(!regex_lite_match("a.*b.*c", "acb"));
  }

  #[test]
  fn vars_substitute_and_skip_branch() {
    let vars: std::collections::HashMap<String, String> =
      [("topic".into(), "新能源".into())].into_iter().collect();
    assert_eq!(substitute_vars("分析{{topic}}与{{unknown}}", &vars),
               "分析新能源与{{unknown}}");
    let mk = |id: &str, kind: &str, status: &str, out: &str, cfg: &str| CanvasNode {
      id: id.into(), project_id: "p".into(), kind: kind.into(), title: id.into(),
      prompt: String::new(), x: 0.0, y: 0.0, status: status.into(), output: out.into(),
      candidates: vec![], selected: -1, provider_id: String::new(),
      account_uuid: String::new(), retries: 0, max_retries: 2, cost: 0.0, config: cfg.into(),
    };
    let nodes = vec![
      mk("c", "condition", "done", "true", "{}"),
      mk("a", "text", "pending", "", "{\"when\":\"true\"}"),
      mk("b", "text", "pending", "", "{\"when\":\"false\"}"),
      mk("d", "text", "pending", "", "{}"),
    ];
    let edges = vec![
      CanvasEdge { id: "1".into(), project_id: "p".into(), from_id: "c".into(), to_id: "a".into() },
      CanvasEdge { id: "2".into(), project_id: "p".into(), from_id: "c".into(), to_id: "b".into() },
      CanvasEdge { id: "3".into(), project_id: "p".into(), from_id: "c".into(), to_id: "d".into() },
    ];
    assert_eq!(nodes_to_skip(&nodes, &edges), vec!["b".to_string()]);
  }
}

/// 条件节点求值并完成：output 写 "true"/"false"，下游 when 据此分支。
#[tauri::command]
pub fn agentos_canvas_eval_condition(app: AppHandle, node_id: String) -> Result<bool, String> {
  with_store(&app, |s| {
    let (project_id, config): (String, String) = s.conn.query_row(
      "SELECT project_id,config FROM canvas_nodes WHERE id=?1", params![node_id],
      |r| Ok((r.get(0)?, r.get(1)?))).map_err(|e| e.to_string())?;
    let nodes = load_nodes(s, &project_id)?;
    let edges = load_edges(s, &project_id)?;
    let by_id: HashMap<&str, &CanvasNode> = nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let input: Vec<String> = edges.iter().filter(|e| e.to_id == node_id)
      .filter_map(|e| by_id.get(e.from_id.as_str()))
      .map(|u| u.output.clone()).collect();
    let result = eval_condition(&config, &input.join("\n"));
    s.conn.execute(
      "UPDATE canvas_nodes SET status='done', output=?1 WHERE id=?2",
      params![result.to_string(), node_id]).map_err(|e| e.to_string())?;
    Ok(result)
  })
}

// ---------- 模板导入导出（本地分享，借鉴 Dify/ComfyUI 工作流 JSON） ----------
#[tauri::command]
pub fn agentos_canvas_export(app: AppHandle, project_id: String) -> Result<String, String> {
  with_store(&app, |s| {
    let project = load_project(s, &project_id)?;
    // 导出脱敏：节点去账号标识、config/vars 过敏感键与路径脱敏，内嵌溯源块。
    let nodes: Vec<serde_json::Value> = load_nodes(s, &project_id)?.iter().map(|n| {
      let mut v = serde_json::to_value(n).unwrap_or_default();
      if let Some(obj) = v.as_object_mut() {
        obj.insert("accountUuid".into(), serde_json::json!(""));
        let cfg: serde_json::Value = serde_json::from_str(&n.config).unwrap_or_default();
        obj.insert("config".into(),
          serde_json::json!(super::round5::sanitize_value(&cfg).to_string()));
      }
      super::round5::sanitize_value(&v)
    }).collect();
    Ok(serde_json::json!({
      "agentosCanvas": 1, "title": project.title, "template": project.template,
      "budgetLimit": project.budget_limit,
      "nodes": nodes, "edges": load_edges(s, &project_id)?,
      "vars": super::round5::sanitize_value(
        &serde_json::to_value(load_vars(s, &project_id)).unwrap_or_default()),
      "provenance": super::round5::canvas_provenance(s, &project_id)?,
    }).to_string())
  })
}

/// 导入画布 JSON：新项目新节点 id 重映射；子画布引用指向不存在项目时清空待重选。
pub fn import_canvas(s: &Store, json_text: &str) -> Result<CanvasGraph, String> {
  let v: serde_json::Value = serde_json::from_str(json_text)
    .map_err(|e| format!("画布 JSON 解析失败: {e}"))?;
  if v["agentosCanvas"].as_i64() != Some(1) {
    return Err("不是 AgentOS 画布导出文件（缺 agentosCanvas:1）".into());
  }
  let nodes_in: Vec<CanvasNode> = serde_json::from_value(v["nodes"].clone())
    .map_err(|e| format!("节点解析失败: {e}"))?;
  let edges_in: Vec<CanvasEdge> = serde_json::from_value(v["edges"].clone()).unwrap_or_default();
  if nodes_in.len() > 500 {
    return Err("节点数量超过 500 上限".into());
  }
  for n in &nodes_in {
    if !NODE_KINDS.contains(&n.kind.as_str()) {
      return Err(format!("未知节点类型: {}", n.kind));
    }
  }
  let now = now_ms();
  let project = CanvasProject {
    id: uuid::Uuid::new_v4().to_string(),
    title: format!("{}（导入）", v["title"].as_str().unwrap_or("未命名创作")),
    template: "imported".into(),
    budget_limit: v["budgetLimit"].as_f64().unwrap_or(0.0),
    budget_spent: 0.0, viewport: "{\"x\":40,\"y\":40,\"scale\":0.8}".into(),
    created_at_ms: now, updated_at_ms: now, version: 1,
  };
  s.conn.execute("INSERT INTO canvas_projects(id,title,template,budget_limit,budget_spent,viewport,created_at_ms,updated_at_ms,version) VALUES(?1,?2,?3,?4,0,?5,?6,?6,1)",
    params![project.id, project.title, project.template, project.budget_limit,
            project.viewport, now]).map_err(|e| e.to_string())?;
  let ids: HashMap<String, String> = nodes_in.iter()
    .map(|n| (n.id.clone(), uuid::Uuid::new_v4().to_string())).collect();
  for n in &nodes_in {
    let mut config = n.config.clone();
    if n.kind == "subcanvas" {
      if let Some(sub) = subcanvas_ref(&config) {
        if load_project(s, &sub).is_err() {
          config = "{}".into(); // 引用失效，待用户重选，不假装可用
        }
      }
    }
    s.conn.execute(
      "INSERT INTO canvas_nodes VALUES(?1,?2,?3,?4,?5,?6,?7,'pending','','[]',-1,?8,?9,0,?10,0,?11)",
      params![ids[&n.id], project.id, n.kind, n.title, n.prompt, n.x, n.y,
              n.provider_id, n.account_uuid, n.max_retries, config])
      .map_err(|e| e.to_string())?;
  }
  for e in &edges_in {
    if let (Some(from), Some(to)) = (ids.get(&e.from_id), ids.get(&e.to_id)) {
      s.conn.execute("INSERT INTO canvas_edges VALUES(?1,?2,?3,?4)",
        params![uuid::Uuid::new_v4().to_string(), project.id, from, to])
        .map_err(|e| e.to_string())?;
    }
  }
  if let Ok(vars) = serde_json::from_value::<HashMap<String, String>>(v["vars"].clone()) {
    s.conn.execute(
      "INSERT INTO agentos_settings VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=?2",
      params![format!("canvas_vars:{}", project.id),
              serde_json::to_string(&vars).unwrap()]).map_err(|e| e.to_string())?;
  }
  Ok(CanvasGraph {
    nodes: load_nodes(s, &project.id)?,
    edges: load_edges(s, &project.id)?,
    project,
  })
}

#[tauri::command]
pub fn agentos_canvas_import(app: AppHandle, json_text: String) -> Result<CanvasGraph, String> {
  with_store(&app, |s| import_canvas(s, &json_text))
}

#[cfg(test)]
mod import_tests {
  use super::*;

  #[test]
  fn canvas_import_remaps_and_validates() {
    let s = Store::open_memory().unwrap();
    let json = r#"{"agentosCanvas":1,"title":"短片","budgetLimit":5,
      "nodes":[{"id":"a","projectId":"old","kind":"text","title":"脚本","prompt":"写",
        "x":0,"y":0,"status":"done","output":"旧","candidates":[],"selected":-1,
        "providerId":"","accountUuid":"","retries":0,"maxRetries":2,"cost":0,"config":"{}"},
       {"id":"b","projectId":"old","kind":"export","title":"导出","prompt":"",
        "x":300,"y":0,"status":"done","output":"","candidates":[],"selected":-1,
        "providerId":"","accountUuid":"","retries":0,"maxRetries":2,"cost":0,"config":"{}"}],
      "edges":[{"id":"e1","projectId":"old","fromId":"a","toId":"b"}],
      "vars":{"topic":"新能源"}}"#;
    let g = import_canvas(&s, json).unwrap();
    assert_eq!(g.nodes.len(), 2);
    assert!(g.nodes.iter().all(|n| n.status == "pending" && n.id != "a"));
    assert_eq!(g.edges.len(), 1);
    assert_eq!(load_vars(&s, &g.project.id)["topic"], "新能源");
    assert!(import_canvas(&s, "{}").is_err());
    assert!(import_canvas(&s, "not json").is_err());
  }
}

/// 动态扇出拆分纯逻辑：config.items 数组优先，否则按上游产物逐行拆分；
/// 上限 20 路，空项过滤。
pub fn fanout_items(config: &str, upstream: &str) -> Vec<String> {
  let v: serde_json::Value = serde_json::from_str(config).unwrap_or_default();
  let from_cfg: Vec<String> = v["items"].as_array()
    .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
      .filter(|s| !s.is_empty()).collect())
    .unwrap_or_default();
  let items = if from_cfg.is_empty() {
    upstream.lines().map(|l| l.trim().trim_start_matches(['-', '*', ' ']).to_string())
      .filter(|l| !l.is_empty()).collect::<Vec<_>>()
  } else { from_cfg };
  items.into_iter().take(20).collect()
}

#[tauri::command]
pub fn agentos_canvas_fanout_items(config: String, upstream: String) -> Vec<String> {
  fanout_items(&config, &upstream)
}

#[cfg(test)]
mod fanout_tests {
  use super::*;
  #[test]
  fn fanout_split_config_and_lines() {
    assert_eq!(fanout_items("{\"items\":[\"a\",\" b \",\"\"]}", ""),
               vec!["a", "b"]);
    assert_eq!(fanout_items("{}", "- 第一\n- 第二\n\n第三"),
               vec!["第一", "第二", "第三"]);
    assert_eq!(fanout_items("{}", &(0..30).map(|i| i.to_string())
      .collect::<Vec<_>>().join("\n")).len(), 20);
  }
}

/// 分组折叠为子画布（借鉴 ComfyUI Subgraph 形态，独立实现）：
/// config.group 相同的节点复制为新项目，原位置留一个 subcanvas 节点，
/// 外部入边/出边改接到该节点，组内边随迁。
pub fn group_to_subcanvas(s: &Store, project_id: &str, group: &str)
  -> Result<CanvasGraph, String> {
  if group.trim().is_empty() {
    return Err("分组名不能为空".into());
  }
  let nodes = load_nodes(s, project_id)?;
  let edges = load_edges(s, project_id)?;
  let in_group: Vec<&CanvasNode> = nodes.iter().filter(|n| {
    serde_json::from_str::<serde_json::Value>(&n.config)
      .map(|v| v["group"].as_str() == Some(group)).unwrap_or(false)
  }).collect();
  if in_group.is_empty() {
    return Err(format!("分组「{group}」没有节点"));
  }
  let now = now_ms();
  let sub = CanvasProject {
    id: uuid::Uuid::new_v4().to_string(),
    title: format!("子画布·{group}"), template: "subgraph".into(),
    budget_limit: 0.0, budget_spent: 0.0,
    viewport: "{\"x\":40,\"y\":40,\"scale\":0.8}".into(),
    created_at_ms: now, updated_at_ms: now, version: 1,
  };
  s.conn.execute("INSERT INTO canvas_projects(id,title,template,budget_limit,budget_spent,viewport,created_at_ms,updated_at_ms,version) VALUES(?1,?2,?3,0,0,?4,?5,?5,1)",
    params![sub.id, sub.title, sub.template, sub.viewport, now])
    .map_err(|e| e.to_string())?;
  let ids: HashMap<String, String> = in_group.iter()
    .map(|n| (n.id.clone(), uuid::Uuid::new_v4().to_string())).collect();
  for n in &in_group {
    s.conn.execute(
      "INSERT INTO canvas_nodes VALUES(?1,?2,?3,?4,?5,?6,?7,'pending','','[]',-1,?8,?9,0,?10,0,?11)",
      params![ids[&n.id], sub.id, n.kind, n.title, n.prompt, n.x, n.y,
              n.provider_id, n.account_uuid, n.max_retries, n.config])
      .map_err(|e| e.to_string())?;
  }
  for e in &edges {
    if let (Some(f), Some(t)) = (ids.get(&e.from_id), ids.get(&e.to_id)) {
      s.conn.execute("INSERT INTO canvas_edges VALUES(?1,?2,?3,?4)",
        params![uuid::Uuid::new_v4().to_string(), sub.id, f, t])
        .map_err(|e| e.to_string())?;
    }
  }
  let (cx, cy) = (in_group.iter().map(|n| n.x).sum::<f64>() / in_group.len() as f64,
                  in_group.iter().map(|n| n.y).sum::<f64>() / in_group.len() as f64);
  let holder_id = uuid::Uuid::new_v4().to_string();
  s.conn.execute(
    "INSERT INTO canvas_nodes VALUES(?1,?2,'subcanvas',?3,'',?4,?5,'pending','','[]',-1,'','',0,2,0,?6)",
    params![holder_id, project_id, format!("子画布·{group}"), cx, cy,
            serde_json::json!({"subProjectId": sub.id}).to_string()])
    .map_err(|e| e.to_string())?;
  for e in &edges {
    let from_in = ids.contains_key(&e.from_id);
    let to_in = ids.contains_key(&e.to_id);
    if from_in == to_in { continue; }
    let (from, to) = if from_in {
      (holder_id.clone(), e.to_id.clone())
    } else {
      (e.from_id.clone(), holder_id.clone())
    };
    s.conn.execute("INSERT INTO canvas_edges VALUES(?1,?2,?3,?4)",
      params![uuid::Uuid::new_v4().to_string(), project_id, from, to])
      .map_err(|e| e.to_string())?;
  }
  for n in &in_group {
    s.conn.execute("DELETE FROM canvas_nodes WHERE id=?1", params![n.id])
      .map_err(|e| e.to_string())?;
  }
  s.conn.execute(
    "DELETE FROM canvas_edges WHERE project_id=?1 AND (from_id NOT IN      (SELECT id FROM canvas_nodes WHERE project_id=?1) OR to_id NOT IN      (SELECT id FROM canvas_nodes WHERE project_id=?1))",
    params![project_id]).map_err(|e| e.to_string())?;
  Ok(CanvasGraph {
    project: load_project(s, project_id)?,
    nodes: load_nodes(s, project_id)?,
    edges: load_edges(s, project_id)?,
  })
}

#[tauri::command]
pub fn agentos_canvas_group_to_subcanvas(
  app: AppHandle, project_id: String, group: String,
) -> Result<CanvasGraph, String> {
  with_store(&app, |s| group_to_subcanvas(s, &project_id, &group))
}

#[cfg(test)]
mod subgraph_tests {
  use super::*;
  #[test]
  fn group_collapses_to_subcanvas_with_rewired_edges() {
    let s = Store::open_memory().unwrap();
    s.conn.execute("INSERT INTO canvas_projects(id,title,template,budget_limit,budget_spent,viewport,created_at_ms,updated_at_ms,version) VALUES('p','P','t',0,0,'{}',0,0,1)", [])
      .unwrap();
    let mk = |id: &str, group: &str| {
      s.conn.execute(
        "INSERT INTO canvas_nodes VALUES(?1,'p','text',?1,'',0,0,'pending','','[]',-1,'','',0,2,0,?2)",
        params![id, serde_json::json!({"group": group}).to_string()]).unwrap();
    };
    mk("a", ""); mk("b", "g1"); mk("c", "g1"); mk("d", "");
    for (id, f, t) in [("e1", "a", "b"), ("e2", "b", "c"), ("e3", "c", "d")] {
      s.conn.execute("INSERT INTO canvas_edges VALUES(?1,'p',?2,?3)",
        params![id, f, t]).unwrap();
    }
    let g = group_to_subcanvas(&s, "p", "g1").unwrap();
    assert_eq!(g.nodes.len(), 3); // a, holder, d
    let holder = g.nodes.iter().find(|n| n.kind == "subcanvas").unwrap();
    assert_eq!(g.edges.len(), 2);
    assert!(g.edges.iter().any(|e| e.from_id == "a" && e.to_id == holder.id));
    assert!(g.edges.iter().any(|e| e.from_id == holder.id && e.to_id == "d"));
    let sub_id = subcanvas_ref(&holder.config).unwrap();
    assert_eq!(load_nodes(&s, &sub_id).unwrap().len(), 2);
    assert_eq!(load_edges(&s, &sub_id).unwrap().len(), 1);
    assert!(group_to_subcanvas(&s, "p", "nope").is_err());
  }
}

// ---------- 确定性节点：模板转换 / 聚合（借鉴 Dify 模板转换、n8n Aggregate 形态） ----------
pub fn apply_transform(template: &str, input: &str, vars: &std::collections::HashMap<String, String>) -> String {
  let mut out = template.replace("{{input}}", input);
  out = substitute_vars(&out, vars);
  if template.trim().is_empty() { input.to_string() } else { out }
}

pub fn aggregate_outputs(outputs: &[String], mode: &str) -> String {
  match mode {
    "json_array" => serde_json::to_string(outputs).unwrap_or_else(|_| "[]".into()),
    "numbered" => outputs.iter().enumerate()
      .map(|(i, o)| format!("{}. {}", i + 1, o)).collect::<Vec<_>>().join("\n\n"),
    "first_nonempty" => outputs.iter().find(|o| !o.trim().is_empty())
      .cloned().unwrap_or_default(),
    _ => outputs.join("\n\n"),
  }
}

fn upstream_outputs(s: &Store, node_id: &str) -> Result<(CanvasNode, Vec<String>), String> {
  let (project_id,): (String,) = s.conn.query_row(
    "SELECT project_id FROM canvas_nodes WHERE id=?1", params![node_id],
    |r| Ok((r.get(0)?,))).map_err(|_| "节点不存在".to_string())?;
  let nodes = load_nodes(s, &project_id)?;
  let edges = load_edges(s, &project_id)?;
  let node = nodes.iter().find(|n| n.id == node_id).cloned()
    .ok_or("节点不存在")?;
  let outputs = edges.iter().filter(|e| e.to_id == node_id)
    .filter_map(|e| nodes.iter().find(|u| u.id == e.from_id))
    .map(|u| u.output.clone()).collect();
  Ok((node, outputs))
}

/// transform/aggregate/classify/extract 节点后端求值（不调用账号，
/// 确定性执行；classify 的 account 模式由前端派发后走 classify_reply）。
/// 结果按 config.outputVar 写回变量总线，extract/json_merge 的标量字段
/// 同时逐个写为同名变量，供下游 {{字段}} 引用。
#[tauri::command]
pub fn agentos_canvas_eval_deterministic(app: AppHandle, node_id: String) -> Result<String, String> {
  with_store(&app, |s| {
    let (node, outputs) = upstream_outputs(s, &node_id)?;
    let cfg: serde_json::Value = serde_json::from_str(&node.config).unwrap_or_default();
    let mut vars = load_vars(s, &node.project_id);
    let input = if outputs.iter().all(|o| o.trim().is_empty()) {
      substitute_vars(&node.prompt, &vars)
    } else { outputs.join("\n\n") };
    let out = match node.kind.as_str() {
      "transform" => apply_transform(&node.prompt, &outputs.join("\n\n"), &vars),
      "aggregate" => {
        let nodes = load_nodes(s, &node.project_id)?;
        let edges = load_edges(s, &node.project_id)?;
        let mut labeled: Vec<(String, String)> = edges.iter()
          .filter(|e| e.to_id == node_id)
          .filter_map(|e| nodes.iter().find(|u| u.id == e.from_id))
          .map(|u| (u.title.clone(), u.output.clone())).collect();
        if let Some(srcs) = cfg["sources"].as_array() {
          for src in srcs.iter().filter_map(|v| v.as_str()) {
            match vars.get(src) {
              Some(v) => labeled.push((src.to_string(), v.clone())),
              None => return Err(format!(
                "聚合来源变量 {{{{{src}}}}} 未定义（变量总线中不存在）")),
            }
          }
        }
        aggregate_vars(&labeled,
          cfg["aggregateMode"].as_str().unwrap_or("join"),
          cfg["conflict"].as_str().unwrap_or("last"),
          cfg["separator"].as_str().unwrap_or("\n\n"))?
      }
      "classify" => {
        if cfg["mode"].as_str() == Some("account") {
          return Err("classify 节点为 account 模式，需前端派发已登录账号（无账号不假装分类）".into());
        }
        classify_text(&node.config, &input)?.to_string()
      }
      "extract" => extract_params(&node.config, &input)?.to_string(),
      other => return Err(format!("节点类型 {other} 不是确定性节点")),
    };
    // 写回变量总线
    let default_var = match node.kind.as_str() {
      "classify" => "category", "extract" => "params",
      "aggregate" => "merged", _ => "",
    };
    let out_var = cfg["outputVar"].as_str().unwrap_or(default_var);
    if !out_var.is_empty() {
      if node.kind == "classify" {
        vars.insert(out_var.to_string(), classify_category(&out));
      } else {
        vars.insert(out_var.to_string(), out.clone());
      }
      if let Ok(v) = serde_json::from_str::<serde_json::Value>(&out) {
        if let Some(obj) = v.as_object() {
          for (k, val) in obj {
            if val.is_string() || val.is_number() || val.is_boolean() {
              vars.insert(k.clone(), match val {
                serde_json::Value::String(t) => t.clone(),
                other => other.to_string(),
              });
            }
          }
        }
      }
      s.conn.execute(
        "INSERT INTO agentos_settings VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=?2",
        params![format!("canvas_vars:{}", node.project_id),
                serde_json::to_string(&vars).unwrap()])
        .map_err(|e| e.to_string())?;
    }
    s.conn.execute("UPDATE canvas_nodes SET status='done', output=?1 WHERE id=?2",
      params![out, node_id]).map_err(|e| e.to_string())?;
    Ok(out)
  })
}

/// 局部执行：重置某节点及其全部下游（借鉴 ComfyUI 局部执行/n8n 单步重跑形态），
/// 上游 done 保留（指纹缓存等价语义：未变上游不重跑）。
#[tauri::command]
pub fn agentos_canvas_reset_downstream(
  app: AppHandle, project_id: String, node_id: String,
) -> Result<usize, String> {
  with_store(&app, |s| {
    let nodes = load_nodes(s, &project_id)?;
    let edges = load_edges(s, &project_id)?;
    if !nodes.iter().any(|n| n.id == node_id) {
      return Err("节点不存在".into());
    }
    let mut ids = vec![node_id];
    let mut i = 0;
    while i < ids.len() {
      let cur = ids[i].clone();
      for e in &edges {
        if e.from_id == cur && !ids.contains(&e.to_id) {
          ids.push(e.to_id.clone());
        }
      }
      i += 1;
    }
    for id in &ids {
      // Pin 节点不重置，保留固定输出
      let pinned = nodes.iter().find(|n| &n.id == id)
        .map(|n| serde_json::from_str::<serde_json::Value>(&n.config)
          .map(|v| v["pinned"].as_bool() == Some(true)).unwrap_or(false))
        .unwrap_or(false);
      if !pinned {
        s.conn.execute(
          "UPDATE canvas_nodes SET status='pending', retries=0 WHERE id=?1",
          params![id]).map_err(|e| e.to_string())?;
      }
    }
    Ok(ids.len())
  })
}

#[cfg(test)]
mod deterministic_tests {
  use super::*;
  #[test]
  fn transform_and_aggregate() {
    let vars = std::collections::HashMap::from([("topic".to_string(), "新能源".to_string())]);
    assert_eq!(apply_transform("主题{{topic}}：{{input}}", "结论", &vars),
               "主题新能源：结论");
    assert_eq!(apply_transform("", "原文", &vars), "原文");
    let outs = vec!["a".to_string(), "b".to_string()];
    assert_eq!(aggregate_outputs(&outs, "numbered"), "1. a\n\n2. b");
    assert_eq!(aggregate_outputs(&outs, "json_array"), "[\"a\",\"b\"]");
    assert_eq!(aggregate_outputs(&["".into(), "x".into()], "first_nonempty"), "x");
  }
}

// ---------- 问题分类 / 参数提取（借鉴 Dify 问题分类与参数提取形态） ----------

/// classify config: {"categories":[{"name":"售后","keywords":["退款"],
/// "weight":1}],"defaultCategory":"其他","mode":"rule|account",
/// "outputVar":"category"}。规则模式确定性打分：命中关键词计 weight，
/// 置信 = 最高分/总分（无命中 0 且落 defaultCategory）。
pub fn classify_text(config: &str, input: &str) -> Result<serde_json::Value, String> {
  let cfg: serde_json::Value = serde_json::from_str(config)
    .map_err(|e| format!("classify config 不是合法 JSON: {e}"))?;
  let cats = cfg["categories"].as_array()
    .filter(|a| !a.is_empty())
    .ok_or("classify 节点未配置 categories（至少一个类别）")?;
  let mut scores = serde_json::Map::new();
  let mut matched = serde_json::Map::new();
  let (mut best, mut best_score, mut total) = (String::new(), 0.0f64, 0.0f64);
  let mut tie = false;
  for c in cats {
    let name = c["name"].as_str().unwrap_or("").trim();
    if name.is_empty() { return Err("classify 类别缺少 name".into()); }
    let weight = c["weight"].as_f64().unwrap_or(1.0);
    let hits: Vec<String> = c["keywords"].as_array().map(|ks| ks.iter()
      .filter_map(|k| k.as_str()).filter(|k| !k.is_empty() && input.contains(k))
      .map(|k| k.to_string()).collect()).unwrap_or_default();
    let score = hits.len() as f64 * weight;
    total += score;
    if score > best_score { best = name.into(); best_score = score; tie = false; }
    else if score == best_score && score > 0.0 { tie = true; }
    scores.insert(name.into(), serde_json::json!(score));
    matched.insert(name.into(), serde_json::json!(hits));
  }
  let default_cat = cfg["defaultCategory"].as_str().unwrap_or("其他");
  let (category, confidence, explanation) = if best_score <= 0.0 {
    (default_cat.to_string(), 0.0,
     format!("未命中任何类别关键词，落默认类别「{default_cat}」"))
  } else {
    (best.clone(), best_score / total,
     format!("命中「{best}」关键词 {}，得分 {best_score}/{total}{}",
       matched[&best].to_string(), if tie { "（与其它类别并列，取靠前者）" } else { "" }))
  };
  Ok(serde_json::json!({"category": category, "confidence": confidence,
    "scores": scores, "matched": matched, "explanation": explanation,
    "mode": "rule"}))
}

pub fn classify_category(output: &str) -> String {
  serde_json::from_str::<serde_json::Value>(output).ok()
    .and_then(|v| v["category"].as_str().map(|s| s.to_string()))
    .unwrap_or_else(|| output.trim().to_string())
}

/// account 模式：校验账号回复确实选了预设类别之一，否则明确报错。
pub fn classify_reply(config: &str, reply: &str) -> Result<serde_json::Value, String> {
  let cfg: serde_json::Value = serde_json::from_str(config)
    .map_err(|e| format!("classify config 不是合法 JSON: {e}"))?;
  let cats = cfg["categories"].as_array()
    .filter(|a| !a.is_empty()).ok_or("classify 节点未配置 categories")?;
  let names: Vec<&str> = cats.iter()
    .filter_map(|c| c["name"].as_str()).collect();
  // 优先 JSON {"category":"..."}，其次回复中出现的类别名（最早出现者）
  let picked = serde_json::from_str::<serde_json::Value>(
      reply.trim().trim_start_matches("```json").trim_start_matches("```")
        .trim_end_matches("```").trim()).ok()
    .and_then(|v| v["category"].as_str().map(|s| s.to_string()))
    .filter(|c| names.contains(&c.as_str()))
    .or_else(|| names.iter()
      .filter_map(|n| reply.find(n).map(|i| (i, n.to_string())))
      .min_by_key(|(i, _)| *i).map(|(_, n)| n));
  match picked {
    Some(category) => Ok(serde_json::json!({"category": category,
      "confidence": 1.0, "scores": {}, "matched": {},
      "explanation": "账号派发分类，回复已校验为预设类别", "mode": "account"})),
    None => Err(format!(
      "账号回复未选出预设类别（{}），不假装分类。回复摘要：{}",
      names.join("/"), reply.chars().take(120).collect::<String>())),
  }
}

#[tauri::command]
pub fn agentos_classify_text(config: String, input: String)
  -> Result<String, String> {
  Ok(classify_text(&config, &input)?.to_string())
}

#[tauri::command]
pub fn agentos_classify_reply(config: String, reply: String)
  -> Result<String, String> {
  Ok(classify_reply(&config, &reply)?.to_string())
}

/// 轻量捕获：pattern 形如 `城市[:：]\s*(.+)` / `金额([0-9.]+)元`。
/// 只支持一个捕获组与字面量前后缀（[:：] 等字符类按任一字符处理），
/// 复杂正则不假装支持——无捕获组时回退键值模式。
pub fn capture_lite(pattern: &str, text: &str) -> Option<String> {
  let open = pattern.find('(')?;
  let close = pattern[open..].find(')').map(|i| open + i)?;
  let group = &pattern[open + 1..close];
  let prefix = &pattern[..open];
  let suffix = &pattern[close + 1..];
  // 前缀候选：展开首个字符类、去掉 \s* 等转义记号，取字面量核心
  let mut cores: Vec<String> = vec![String::new()];
  let mut chars = prefix.chars().peekable();
  while let Some(c) = chars.next() {
    match c {
      '[' => {
        let cls: String = chars.by_ref().take_while(|&x| x != ']').collect();
        cores = cores.iter().flat_map(|base| cls.chars()
          .map(|x| format!("{base}{x}")).collect::<Vec<_>>()).collect();
      }
      '\\' => { let _ = chars.next(); }
      '*' | '+' | '?' => {}
      _ => for base in cores.iter_mut() { base.push(c); },
    }
    if cores.len() > 16 { break; }
  }
  for core in cores.iter().filter(|c| !c.trim().is_empty()) {
    if let Some(pos) = text.find(core.as_str()) {
      let rest = text[pos + core.len()..].trim_start_matches(
        |c: char| c.is_whitespace() || c == ':' || c == '：' || c == '=');
      let end = if !suffix.is_empty() {
        rest.find(suffix).unwrap_or(rest.len())
      } else {
        rest.find('\n').unwrap_or(rest.len())
      };
      let mut val = rest[..end].trim().trim_end_matches(['，', ',', '。', ';', '；'])
        .to_string();
      if group.contains("0-9") || group.contains("\\d") {
        val = val.chars().skip_while(|c| !(c.is_ascii_digit() || *c == '-'))
          .take_while(|c| c.is_ascii_digit() || *c == '.').collect();
      }
      if !val.is_empty() { return Some(val); }
    }
  }
  None
}

fn kv_lookup(text: &str, keys: &[String]) -> Option<String> {
  for key in keys {
    for sep in [":", "：", "=", "是"] {
      if let Some(pos) = text.find(&format!("{key}{sep}")) {
        let rest = &text[pos + key.len() + sep.len()..];
        let end = rest.find(['\n', '，', ',', '。', ';', '；'])
          .unwrap_or(rest.len());
        let val = rest[..end].trim().trim_matches(['"', '“', '”', '\'']);
        if !val.is_empty() { return Some(val.to_string()); }
      }
    }
  }
  None
}

/// extract config: {"fields":[{"name":"city","type":"string|number|bool",
/// "required":true,"pattern":"城市[:：]\\s*(.+)","aliases":["城市"],
/// "default":""}],"outputVar":"params"}。提取顺序：输入中 JSON 对象 →
/// pattern 捕获 → 键值（name/aliases + :/：/=/是）。必填缺失或类型
/// 转换失败明确报错并列出字段。
pub fn extract_params(config: &str, input: &str) -> Result<serde_json::Value, String> {
  let cfg: serde_json::Value = serde_json::from_str(config)
    .map_err(|e| format!("extract config 不是合法 JSON: {e}"))?;
  let fields = cfg["fields"].as_array()
    .filter(|a| !a.is_empty())
    .ok_or("extract 节点未配置 fields（至少一个字段）")?;
  // 输入内嵌 JSON（容忍围栏/前后闲话，取首个 {...}）
  let embedded: Option<serde_json::Value> = input.find('{').and_then(|a| {
    input.rfind('}').and_then(|b| serde_json::from_str(&input[a..=b]).ok())
  });
  let mut out = serde_json::Map::new();
  let mut missing: Vec<String> = vec![];
  for f in fields {
    let name = f["name"].as_str().unwrap_or("").trim();
    if name.is_empty() { return Err("extract 字段缺少 name".into()); }
    let ty = f["type"].as_str().unwrap_or("string");
    let required = f["required"].as_bool().unwrap_or(false);
    let mut keys = vec![name.to_string()];
    if let Some(al) = f["aliases"].as_array() {
      keys.extend(al.iter().filter_map(|a| a.as_str().map(|s| s.to_string())));
    }
    let raw: Option<serde_json::Value> = embedded.as_ref()
      .and_then(|v| keys.iter().find_map(|k| v.get(k).cloned()))
      .filter(|v| !v.is_null())
      .or_else(|| f["pattern"].as_str()
        .and_then(|pat| capture_lite(pat, input))
        .map(serde_json::Value::String))
      .or_else(|| kv_lookup(input, &keys).map(serde_json::Value::String))
      .or_else(|| f.get("default").cloned().filter(|v| !v.is_null()));
    let Some(raw) = raw else {
      if required { missing.push(name.to_string()); }
      continue;
    };
    let coerced = match ty {
      "number" => match &raw {
        serde_json::Value::Number(n) => Ok(serde_json::json!(n)),
        serde_json::Value::String(t) => t.trim().trim_matches([',', '，'])
          .parse::<f64>().map(|n| serde_json::json!(n))
          .map_err(|_| format!("字段「{name}」值「{t}」不是数字")),
        other => Err(format!("字段「{name}」值 {other} 不是数字")),
      },
      "bool" => match &raw {
        serde_json::Value::Bool(b) => Ok(serde_json::json!(b)),
        serde_json::Value::String(t) => match t.trim() {
          "true" | "是" | "yes" | "1" => Ok(serde_json::json!(true)),
          "false" | "否" | "no" | "0" => Ok(serde_json::json!(false)),
          _ => Err(format!("字段「{name}」值「{t}」不是布尔")),
        },
        other => Err(format!("字段「{name}」值 {other} 不是布尔")),
      },
      _ => Ok(match &raw {
        serde_json::Value::String(t) => serde_json::json!(t.trim()),
        other => serde_json::json!(other.to_string()),
      }),
    }?;
    out.insert(name.to_string(), coerced);
  }
  if !missing.is_empty() {
    return Err(format!("参数提取缺少必填字段：{}（输入中未找到，不假装补齐）",
      missing.join("、")));
  }
  Ok(serde_json::Value::Object(out))
}

#[tauri::command]
pub fn agentos_extract_params(config: String, input: String)
  -> Result<String, String> {
  Ok(extract_params(&config, &input)?.to_string())
}

// ---------- 变量聚合（借鉴 Dify 变量聚合形态） ----------

/// 多上游/变量按策略合并。mode: first_nonempty|concat|list|json_merge|
/// join|numbered|json_array；json_merge 冲突策略 conflict:
/// first|last|error|concat（数组拼接、标量以 separator 连接）。
pub fn aggregate_vars(
  values: &[(String, String)], mode: &str, conflict: &str, separator: &str,
) -> Result<String, String> {
  let texts: Vec<String> = values.iter().map(|(_, v)| v.clone()).collect();
  match mode {
    "first_nonempty" => Ok(texts.iter().find(|t| !t.trim().is_empty())
      .cloned().unwrap_or_default()),
    "concat" | "join" => Ok(texts.iter().filter(|t| !t.trim().is_empty())
      .cloned().collect::<Vec<_>>().join(separator)),
    "list" | "json_array" => Ok(serde_json::to_string(
      &texts.iter().filter(|t| !t.trim().is_empty()).collect::<Vec<_>>())
      .unwrap_or_else(|_| "[]".into())),
    "numbered" => Ok(aggregate_outputs(&texts, "numbered")),
    "json_merge" => {
      let mut merged = serde_json::Map::new();
      for (label, text) in values {
        if text.trim().is_empty() { continue; }
        let v: serde_json::Value = serde_json::from_str(text.trim())
          .map_err(|_| format!("聚合来源「{label}」不是合法 JSON，json_merge 无法合并"))?;
        let obj = v.as_object()
          .ok_or_else(|| format!("聚合来源「{label}」不是 JSON 对象"))?;
        for (k, val) in obj {
          match merged.get(k) {
            None => { merged.insert(k.clone(), val.clone()); }
            Some(existing) => match conflict {
              "first" => {}
              "error" => return Err(format!(
                "变量聚合键冲突：「{k}」（来源「{label}」，冲突策略 error）")),
              "concat" => {
                let joined = match (existing, val) {
                  (serde_json::Value::Array(a), serde_json::Value::Array(b)) => {
                    let mut all = a.clone(); all.extend(b.iter().cloned());
                    serde_json::Value::Array(all)
                  }
                  _ => serde_json::json!(format!("{}{}{}",
                    existing.as_str().map(|s| s.to_string())
                      .unwrap_or_else(|| existing.to_string()),
                    separator,
                    val.as_str().map(|s| s.to_string())
                      .unwrap_or_else(|| val.to_string()))),
                };
                merged.insert(k.clone(), joined);
              }
              _ => { merged.insert(k.clone(), val.clone()); } // last
            },
          }
        }
      }
      Ok(serde_json::Value::Object(merged).to_string())
    }
    other => Err(format!(
      "未知聚合方式 {other}（first_nonempty/concat/list/json_merge/join/numbered/json_array）")),
  }
}

#[cfg(test)]
mod classify_extract_tests {
  use super::*;
  const CLS: &str = r#"{"categories":[
    {"name":"售后","keywords":["退款","故障"],"weight":2},
    {"name":"商机","keywords":["采购","报价"]}],"defaultCategory":"其他"}"#;

  #[test]
  fn classify_rules_confidence_and_default() {
    let v = classify_text(CLS, "设备故障想退款").unwrap();
    assert_eq!(v["category"], "售后");
    assert_eq!(v["confidence"], 1.0);
    let v2 = classify_text(CLS, "想采购，顺便问故障").unwrap();
    assert_eq!(v2["category"], "售后"); // 故障 weight2 > 采购 weight1
    assert!((v2["confidence"].as_f64().unwrap() - 2.0 / 3.0).abs() < 1e-9);
    let v3 = classify_text(CLS, "你好").unwrap();
    assert_eq!(v3["category"], "其他");
    assert_eq!(v3["confidence"], 0.0);
    assert!(classify_text("{}", "x").is_err());
    assert_eq!(classify_category(&v.to_string()), "售后");
  }

  #[test]
  fn classify_reply_validates_category() {
    assert_eq!(classify_reply(CLS, "{\"category\":\"商机\"}").unwrap()["category"], "商机");
    assert_eq!(classify_reply(CLS, "我认为是售后问题").unwrap()["category"], "售后");
    assert!(classify_reply(CLS, "无法判断").is_err());
  }

  #[test]
  fn extract_kv_pattern_json_and_required() {
    let cfg = r#"{"fields":[
      {"name":"city","required":true,"aliases":["城市"]},
      {"name":"amount","type":"number","required":true,"pattern":"金额([0-9.]+)元"},
      {"name":"urgent","type":"bool","aliases":["加急"],"default":false}]}"#;
    let v = extract_params(cfg, "城市：上海，金额1200.5元").unwrap();
    assert_eq!(v["city"], "上海");
    assert_eq!(v["amount"], 1200.5);
    assert_eq!(v["urgent"], false);
    let v2 = extract_params(cfg, "结果 {\"city\":\"北京\",\"amount\":88,\"urgent\":true}").unwrap();
    assert_eq!(v2["city"], "北京");
    assert_eq!(v2["urgent"], true);
    let err = extract_params(cfg, "城市：上海").unwrap_err();
    assert!(err.contains("amount"), "{err}");
    assert!(extract_params(cfg, "城市：上海，金额abc元").is_err());
  }

  #[test]
  fn aggregate_strategies_and_conflicts() {
    let vals = vec![("a".into(), "".into()), ("b".into(), "x".into()),
                    ("c".into(), "y".into())];
    assert_eq!(aggregate_vars(&vals, "first_nonempty", "last", "\n").unwrap(), "x");
    assert_eq!(aggregate_vars(&vals, "concat", "last", "|").unwrap(), "x|y");
    assert_eq!(aggregate_vars(&vals, "list", "last", "\n").unwrap(), "[\"x\",\"y\"]");
    let jsons = vec![("a".into(), "{\"k\":\"1\",\"n\":1}".into()),
                     ("b".into(), "{\"k\":\"2\",\"m\":2}".into())];
    let last: serde_json::Value = serde_json::from_str(
      &aggregate_vars(&jsons, "json_merge", "last", "|").unwrap()).unwrap();
    assert_eq!(last["k"], "2"); assert_eq!(last["n"], 1); assert_eq!(last["m"], 2);
    let first: serde_json::Value = serde_json::from_str(
      &aggregate_vars(&jsons, "json_merge", "first", "|").unwrap()).unwrap();
    assert_eq!(first["k"], "1");
    let cat: serde_json::Value = serde_json::from_str(
      &aggregate_vars(&jsons, "json_merge", "concat", "|").unwrap()).unwrap();
    assert_eq!(cat["k"], "1|2");
    assert!(aggregate_vars(&jsons, "json_merge", "error", "|").is_err());
    assert!(aggregate_vars(&vals, "json_merge", "last", "\n").is_err());
    assert!(aggregate_vars(&vals, "nope", "last", "\n").is_err());
  }

  #[test]
  fn classify_branch_skip() {
    let mk = |id: &str, kind: &str, status: &str, out: &str, cfg: &str| CanvasNode {
      id: id.into(), project_id: "p".into(), kind: kind.into(), title: id.into(),
      prompt: String::new(), x: 0.0, y: 0.0, status: status.into(), output: out.into(),
      candidates: vec![], selected: -1, provider_id: String::new(),
      account_uuid: String::new(), retries: 0, max_retries: 2, cost: 0.0, config: cfg.into(),
    };
    let nodes = vec![
      mk("c", "classify", "done", "{\"category\":\"售后\"}", "{}"),
      mk("a", "text", "pending", "", "{\"when\":\"售后\"}"),
      mk("b", "text", "pending", "", "{\"when\":\"商机\"}"),
    ];
    let edges = vec![
      CanvasEdge { id: "1".into(), project_id: "p".into(), from_id: "c".into(), to_id: "a".into() },
      CanvasEdge { id: "2".into(), project_id: "p".into(), from_id: "c".into(), to_id: "b".into() },
    ];
    assert_eq!(nodes_to_skip(&nodes, &edges), vec!["b".to_string()]);
  }
}

// ---------- 阶段1：原版创作工作台对齐（契约/端口/能力池/素材/任务中心） ----------
use sha2::{Digest, Sha256};

pub fn material_hash(content: &str) -> String {
  format!("{:x}", Sha256::digest(content.as_bytes()))
}

/// 素材入库：同项目同 SHA-256 去重，返回是否新插入。
pub fn insert_material(s: &Store, project_id: &str, node_id: &str, kind: &str,
                       name: &str, content: &str) -> Result<bool, String> {
  let hash = material_hash(content);
  let exists: i64 = s.conn.query_row(
    "SELECT COUNT(*) FROM canvas_materials WHERE project_id=?1 AND hash=?2",
    params![project_id, hash], |r| r.get(0)).map_err(|e| e.to_string())?;
  if exists > 0 { return Ok(false); }
  s.conn.execute(
    "INSERT INTO canvas_materials(id,project_id,node_id,kind,name,content,created_at_ms,hash)
     VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
    params![uuid::Uuid::new_v4().to_string(), project_id, node_id, kind, name,
            content, now_ms(), hash]).map_err(|e| e.to_string())?;
  Ok(true)
}

/// 节点输出端口类型（原版：文本/文案/图片/选中图/视频）。
pub fn out_port(kind: &str) -> &'static str {
  match kind {
    "text" | "material_input" => "text",
    "ai_write" => "copy",
    "ai_image" => "image",
    "confirm" => "selected_image",
    "ai_video" => "video",
    "group" => "none",
    _ => "any",
  }
}
/// 节点可接受的输入端口类型。
pub fn in_ports(kind: &str) -> &'static [&'static str] {
  match kind {
    "text" | "material_input" | "group" => &[],
    "ai_write" => &["text", "copy", "any"],
    "ai_image" => &["text", "copy", "image", "selected_image", "any"],
    "confirm" => &["image", "any"],
    "ai_video" => &["selected_image", "image", "text", "copy", "any"],
    "export" => &["text", "copy", "image", "selected_image", "video", "any"],
    _ => &["text", "copy", "image", "selected_image", "video", "any"],
  }
}
pub fn validate_ports(from_kind: &str, to_kind: &str) -> Result<(), String> {
  let out = out_port(from_kind);
  if out == "none" {
    return Err("分组框不参与连线执行".into());
  }
  if in_ports(to_kind).is_empty() {
    return Err(format!("「{to_kind}」是输入节点，不能作为连线目标"));
  }
  if !in_ports(to_kind).contains(&out) {
    return Err(format!("端口类型不匹配：{from_kind} 输出 {out}，{to_kind} 不接受"));
  }
  Ok(())
}

/// 节点=任务契约（学习结论）：验收/上下文包/技能集/模型路由/Token 预算/
/// 证据引用/门禁结果为一等字段；安全默认关（自动审批/自动切号）在 Rust 侧强制。
pub fn normalize_contract(kind: &str, config: &str) -> Result<String, String> {
  let mut v: serde_json::Value = if config.trim().is_empty() {
    serde_json::json!({})
  } else {
    serde_json::from_str(config).map_err(|e| format!("节点 config 不是合法 JSON: {e}"))?
  };
  if !v.is_object() { return Err("节点 config 必须是 JSON 对象".into()); }
  let obj = v.as_object_mut().unwrap();
  let capability = match kind {
    "ai_image" => "image", "ai_video" => "video",
    "confirm" => "review", _ => "copy",
  };
  obj.entry("contract").or_insert_with(|| serde_json::json!({
    "acceptance": "", "contextPack": "", "skills": [],
    "modelRoute": { "capability": capability, "poolId": "", "strategy": "priority" },
    "tokenBudget": 0, "evidence": [], "gate": { "status": "pending", "note": "" }
  }));
  // 安全默认值：未显式设置时默认关；显式 true 保留（用户主动开启）
  obj.entry("autoApprove").or_insert(serde_json::json!(false));
  obj.entry("autoSwitchAccount").or_insert(serde_json::json!(false));
  if kind == "ai_image" || kind == "ai_video" {
    obj.entry("candidateCount").or_insert(serde_json::json!(2));
    obj.entry("aspectRatio").or_insert(serde_json::json!("16:9"));
  }
  Ok(v.to_string())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CanvasPoolMember {
  pub provider_id: String,
  pub account_uuid: String,
  pub label: String,
  pub priority: i64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CanvasPool {
  pub id: String,
  pub name: String,
  pub capability: String, // copy|image|video|review
  pub strategy: String,   // priority|load
  pub members: Vec<CanvasPoolMember>,
}

fn load_pools(s: &Store) -> Result<Vec<CanvasPool>, String> {
  let mut stmt = s.conn.prepare(
    "SELECT id,name,capability,strategy FROM canvas_pools ORDER BY created_at_ms")
    .map_err(|e| e.to_string())?;
  let pools = stmt.query_map([], |r| Ok(CanvasPool {
    id: r.get(0)?, name: r.get(1)?, capability: r.get(2)?, strategy: r.get(3)?,
    members: vec![],
  })).map_err(|e| e.to_string())?
    .collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?;
  let mut out = vec![];
  for mut pool in pools {
    let mut ms = s.conn.prepare(
      "SELECT provider_id,account_uuid,label,priority FROM canvas_pool_members
       WHERE pool_id=?1 ORDER BY priority, label").map_err(|e| e.to_string())?;
    pool.members = ms.query_map(params![pool.id], |r| Ok(CanvasPoolMember {
      provider_id: r.get(0)?, account_uuid: r.get(1)?, label: r.get(2)?, priority: r.get(3)?,
    })).map_err(|e| e.to_string())?
      .collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?;
    out.push(pool);
  }
  Ok(out)
}

#[tauri::command]
pub fn agentos_canvas_pool_list(app: AppHandle) -> Result<Vec<CanvasPool>, String> {
  with_store(&app, load_pools)
}

#[tauri::command]
pub fn agentos_canvas_pool_save(app: AppHandle, pool: CanvasPool) -> Result<CanvasPool, String> {
  if !["copy", "image", "video", "review"].contains(&pool.capability.as_str()) {
    return Err("能力池 capability 必须是 copy/image/video/review".into());
  }
  with_store(&app, |s| {
    let id = if pool.id.is_empty() { uuid::Uuid::new_v4().to_string() } else { pool.id.clone() };
    s.conn.execute(
      "INSERT INTO canvas_pools(id,name,capability,strategy,created_at_ms) VALUES(?1,?2,?3,?4,?5)
       ON CONFLICT(id) DO UPDATE SET name=?2,capability=?3,strategy=?4",
      params![id, pool.name, pool.capability,
              if pool.strategy == "load" { "load" } else { "priority" }, now_ms()])
      .map_err(|e| e.to_string())?;
    s.conn.execute("DELETE FROM canvas_pool_members WHERE pool_id=?1", params![id])
      .map_err(|e| e.to_string())?;
    for m in &pool.members {
      s.conn.execute(
        "INSERT OR REPLACE INTO canvas_pool_members(pool_id,provider_id,account_uuid,label,priority)
         VALUES(?1,?2,?3,?4,?5)",
        params![id, m.provider_id, m.account_uuid, m.label, m.priority])
        .map_err(|e| e.to_string())?;
    }
    load_pools(s)?.into_iter().find(|p| p.id == id).ok_or_else(|| "能力池保存失败".into())
  })
}

#[tauri::command]
pub fn agentos_canvas_pool_delete(app: AppHandle, pool_id: String) -> Result<(), String> {
  with_store(&app, |s| {
    s.conn.execute("DELETE FROM canvas_pool_members WHERE pool_id=?1", params![pool_id])
      .map_err(|e| e.to_string())?;
    s.conn.execute("DELETE FROM canvas_pools WHERE id=?1", params![pool_id])
      .map_err(|e| e.to_string())?;
    Ok(())
  })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PoolCandidate {
  pub provider_id: String,
  pub account_uuid: String,
  pub label: String,
  pub online: bool,
  pub quota_used_percent: f64, // -1 未知
  pub running: i64,
}

/// 能力池路由（Rust 确定性裁决）：绑池按池成员优先级/负载选在线且配额未满者；
/// 未绑池自动选在线账号（配额占用最低、负载最低）。无可用返回 Err 明示。
pub fn route_account(pool: Option<&CanvasPool>, candidates: &[PoolCandidate])
  -> Result<PoolCandidate, String> {
  let usable = |c: &PoolCandidate| c.online
    && !c.provider_id.trim().is_empty() && !c.account_uuid.trim().is_empty()
    && c.quota_used_percent < 100.0;
  if let Some(pool) = pool {
    let mut members: Vec<(&CanvasPoolMember, &PoolCandidate)> = pool.members.iter()
      .filter_map(|m| candidates.iter()
        .find(|c| c.provider_id == m.provider_id && c.account_uuid == m.account_uuid)
        .filter(|c| usable(c)).map(|c| (m, c)))
      .collect();
    if pool.strategy == "load" {
      members.sort_by_key(|(m, c)| (c.running, m.priority));
    } else {
      members.sort_by_key(|(m, c)| (m.priority, c.running));
    }
    return members.first().map(|(_, c)| (*c).clone())
      .ok_or_else(|| format!("能力池「{}」无在线且配额未满的账号", pool.name));
  }
  let mut online: Vec<&PoolCandidate> = candidates.iter().filter(|c| usable(c)).collect();
  // 配额未知（-1）排在已知配额之后，不能因 -1 最小被优先选中
  let quota_key = |c: &PoolCandidate| if c.quota_used_percent < 0.0 {
    f64::MAX } else { c.quota_used_percent };
  online.sort_by(|a, b| a.running.cmp(&b.running)
    .then(quota_key(a).partial_cmp(&quota_key(b))
      .unwrap_or(std::cmp::Ordering::Equal)));
  online.first().map(|c| (*c).clone())
    .ok_or_else(|| "无在线且配额未满的执行账号，请先登录账号".into())
}

#[tauri::command]
pub fn agentos_canvas_pool_route(
  app: AppHandle, capability: String, pool_id: String,
  candidates: Vec<PoolCandidate>,
) -> Result<PoolCandidate, String> {
  with_store(&app, |s| {
    let pools = load_pools(s)?;
    let pool = if !pool_id.is_empty() {
      pools.iter().find(|p| p.id == pool_id)
    } else {
      pools.iter().find(|p| p.capability == capability)
    };
    route_account(pool, &candidates)
  })
}

#[tauri::command]
pub fn agentos_canvas_material_import(
  app: AppHandle, project_id: String, kind: String, name: String, content: String,
) -> Result<bool, String> {
  if content.trim().is_empty() { return Err("素材内容为空".into()); }
  with_store(&app, |s| insert_material(s, &project_id, "", &kind, &name, &content))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CanvasTaskItem {
  pub project_id: String,
  pub project_title: String,
  pub node_id: String,
  pub node_title: String,
  pub kind: String,
  pub status: String, // running|awaiting_approval|awaiting_pick|awaiting_verify|download_failed|failed|done
  pub detail: String,
  pub updated_at_ms: i64,
}

/// 任务中心状态映射（原版分类）：节点状态+产物完整性确定性判定。
pub fn task_status(node: &CanvasNode) -> &'static str {
  match node.status.as_str() {
    "running" => "running",
    "awaiting_confirm" => if node.kind == "confirm" { "awaiting_pick" } else { "awaiting_approval" },
    "failed" => if node.output.contains("下载") || node.output.contains("链接") {
      "download_failed"
    } else { "failed" },
    "done" => if (node.kind == "ai_image" || node.kind == "ai_video")
      && node.candidates.is_empty() && node.output.trim().is_empty() {
      "awaiting_verify"
    } else { "done" },
    _ => "running",
  }
}

#[tauri::command]
pub fn agentos_canvas_task_center(
  app: AppHandle, filter: String,
) -> Result<Vec<CanvasTaskItem>, String> {
  with_store(&app, |s| {
    let mut stmt = s.conn.prepare(
      "SELECT n.project_id,p.title,n.id,n.title,n.kind,n.status,n.output,p.updated_at_ms
       FROM canvas_nodes n JOIN canvas_projects p ON p.id=n.project_id
       WHERE n.status IN ('running','awaiting_confirm','failed','done')
       ORDER BY p.updated_at_ms DESC LIMIT 300").map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      let node = CanvasNode {
        id: r.get(2)?, project_id: r.get(0)?, kind: r.get(4)?, title: r.get(3)?,
        prompt: String::new(), x: 0.0, y: 0.0, status: r.get(5)?, output: r.get(6)?,
        candidates: vec![], selected: -1, provider_id: String::new(),
        account_uuid: String::new(), retries: 0, max_retries: 0, cost: 0.0,
        config: "{}".into(),
      };
      Ok((node, r.get::<_, String>(1)?, r.get::<_, i64>(7)?))
    }).map_err(|e| e.to_string())?;
    let mut out = vec![];
    for row in rows {
      let (node, ptitle, updated) = row.map_err(|e| e.to_string())?;
      let status = task_status(&node);
      if !filter.is_empty() && filter != "all" && filter != status { continue; }
      out.push(CanvasTaskItem {
        project_id: node.project_id, project_title: ptitle, node_id: node.id,
        node_title: node.title, kind: node.kind, status: status.into(),
        detail: node.output.chars().take(160).collect(), updated_at_ms: updated,
      });
    }
    Ok(out)
  })
}

/// 保存并递增项目版本号（原版「已保存 v3」）。
#[tauri::command]
pub fn agentos_canvas_save_version(app: AppHandle, project_id: String) -> Result<i64, String> {
  with_store(&app, |s| {
    s.conn.execute(
      "UPDATE canvas_projects SET version=COALESCE(version,1)+1, updated_at_ms=?1 WHERE id=?2",
      params![now_ms(), project_id]).map_err(|e| e.to_string())?;
    Ok(load_project(s, &project_id)?.version)
  })
}

/// 重置单节点（运行当前节点/重做一版）；include_downstream=true 时连下游一起重置（从此向后运行）。
#[tauri::command]
pub fn agentos_canvas_reset_node(
  app: AppHandle, node_id: String, include_downstream: bool,
) -> Result<i64, String> {
  with_store(&app, |s| {
    let (project_id,): (String,) = s.conn.query_row(
      "SELECT project_id FROM canvas_nodes WHERE id=?1", params![node_id],
      |r| Ok((r.get(0)?,))).map_err(|e| e.to_string())?;
    let edges = load_edges(s, &project_id)?;
    let mut targets = vec![node_id.clone()];
    if include_downstream {
      let mut i = 0;
      while i < targets.len() {
        let cur = targets[i].clone();
        for e in edges.iter().filter(|e| e.from_id == cur) {
          if !targets.contains(&e.to_id) { targets.push(e.to_id.clone()); }
        }
        i += 1;
      }
    }
    for id in &targets {
      s.conn.execute(
        "UPDATE canvas_nodes SET status='pending', retries=0 WHERE id=?1",
        params![id]).map_err(|e| e.to_string())?;
    }
    touch(s, &project_id)?;
    Ok(targets.len() as i64)
  })
}

#[cfg(test)]
mod stage1_tests {
  use super::*;

  #[test]
  fn ports_and_contract_defaults() {
    assert!(validate_ports("text", "ai_write").is_ok());
    assert!(validate_ports("ai_image", "confirm").is_ok());
    assert!(validate_ports("confirm", "ai_video").is_ok());
    assert!(validate_ports("ai_video", "ai_write").is_err());
    assert!(validate_ports("group", "ai_write").is_err());
    assert!(validate_ports("ai_write", "text").is_err());
    let cfg: serde_json::Value =
      serde_json::from_str(&normalize_contract("ai_image", "{}").unwrap()).unwrap();
    assert_eq!(cfg["autoApprove"], false);
    assert_eq!(cfg["autoSwitchAccount"], false);
    assert_eq!(cfg["contract"]["modelRoute"]["capability"], "image");
    assert_eq!(cfg["aspectRatio"], "16:9");
    let cfg2: serde_json::Value = serde_json::from_str(
      &normalize_contract("ai_write", "{\"autoApprove\":true}").unwrap()).unwrap();
    assert_eq!(cfg2["autoApprove"], true); // 用户显式开启保留
    assert!(normalize_contract("text", "not-json").is_err());
  }

  #[test]
  fn material_dedupe_and_pool_routing() {
    let s = Store::open_memory().unwrap();
    assert!(insert_material(&s, "p", "n", "ai_image", "图", "http://x/1.png").unwrap());
    assert!(!insert_material(&s, "p", "n", "ai_image", "图副本", "http://x/1.png").unwrap());
    assert_eq!(material_hash("abc").len(), 64);
    let cand = |uuid: &str, online: bool, quota: f64, running: i64| PoolCandidate {
      provider_id: "muse".into(), account_uuid: uuid.into(), label: uuid.into(),
      online, quota_used_percent: quota, running,
    };
    let pool = CanvasPool { id: "pool1".into(), name: "生图池".into(),
      capability: "image".into(), strategy: "priority".into(),
      members: vec![
        CanvasPoolMember { provider_id: "muse".into(), account_uuid: "a".into(),
          label: "a".into(), priority: 1 },
        CanvasPoolMember { provider_id: "muse".into(), account_uuid: "b".into(),
          label: "b".into(), priority: 2 },
      ] };
    let cands = vec![cand("a", false, 0.0, 0), cand("b", true, 50.0, 1), cand("c", true, 0.0, 0)];
    assert_eq!(route_account(Some(&pool), &cands).unwrap().account_uuid, "b");
    assert_eq!(route_account(None, &cands).unwrap().account_uuid, "c");
    assert!(route_account(None, &[cand("a", true, 100.0, 0)]).is_err());
  }

  #[test]
  fn route_unknown_quota_last_and_empty_provider_unusable() {
    let cand = |pid: &str, uuid: &str, quota: f64| PoolCandidate {
      provider_id: pid.into(), account_uuid: uuid.into(),
      label: uuid.into(), online: true, quota_used_percent: quota,
      running: 0,
    };
    // 配额未知(-1)不优先于已知低配额；空 provider 的幻影在线账号不可用
    let cands = vec![cand("doubao", "unknown", -1.0),
                     cand("", "ghost", 0.0),
                     cand("doubao", "known", 10.0)];
    assert_eq!(route_account(None, &cands).unwrap().account_uuid, "known");
    assert!(route_account(None, &[cand("", "ghost", 0.0)]).is_err());
  }

  #[test]
  fn fail_node_preserves_previous_output_and_prompt() {
    let s = Store::open_memory().unwrap();
    s.conn.execute(
      "INSERT INTO canvas_nodes VALUES('n1','p1','ai_image','关键帧','出图提示词',0,0,'running','上次候选图','[\"https://x/1.png\"]',0,'','',0,2,0,'{}')",
      []).unwrap();
    let status = fail_node_in_store(&s, "n1", "等待账号回复超时").unwrap();
    assert_eq!(status, "pending"); // 未超重试上限，可重试续跑
    let nodes = load_nodes(&s, "p1").unwrap();
    assert!(nodes[0].output.contains("等待账号回复超时"));
    assert!(nodes[0].output.contains("上次候选图"), "{}", nodes[0].output);
    assert_eq!(nodes[0].prompt, "出图提示词");
    assert_eq!(nodes[0].candidates.len(), 1);
  }

  #[test]
  fn task_status_mapping() {
    let mk = |kind: &str, status: &str, output: &str| CanvasNode {
      id: "n".into(), project_id: "p".into(), kind: kind.into(), title: "t".into(),
      prompt: String::new(), x: 0.0, y: 0.0, status: status.into(),
      output: output.into(), candidates: vec![], selected: -1,
      provider_id: String::new(), account_uuid: String::new(), retries: 0,
      max_retries: 2, cost: 0.0, config: "{}".into(),
    };
    assert_eq!(task_status(&mk("confirm", "awaiting_confirm", "")), "awaiting_pick");
    assert_eq!(task_status(&mk("ai_image", "done", "")), "awaiting_verify");
    assert_eq!(task_status(&mk("ai_image", "failed", "失败：无链接")), "download_failed");
    assert_eq!(task_status(&mk("text", "done", "ok")), "done");
  }
}
