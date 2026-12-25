//! 项目工作空间（Board）：借鉴 YouMind AI 工作空间的功能形态
//! （https://youmind.com/zh-TW/ai-workspace，用户指定来源；只借形态，
//! 不复制代码/文案）。与已有目标/画布/知识库/素材库并置：资料与作品
//! 同置保留原始链接、成果可编辑+版本找回、成员权限、导出、分组/收藏/
//! 封存、三视图、整项目上下文包、项目技能共享、资料重抓/翻译任务、
//! 分享链接、笔记转文件、移动复制、排序。本地单机实现：成员为登记与
//! 权限判定，分享链接为本地令牌，不做云端协作（边界明示）。
use super::store::{now_ms, Store};
use super::with_store;
use rusqlite::params;
use tauri::{AppHandle, Manager};

pub fn ensure_tables(s: &Store) -> Result<(), String> {
  s.conn.execute_batch(
    "CREATE TABLE IF NOT EXISTS boards(
       id TEXT PRIMARY KEY, title TEXT, favorite INTEGER DEFAULT 0,
       archived INTEGER DEFAULT 0, share_token TEXT,
       created_at_ms INTEGER, updated_at_ms INTEGER);
     CREATE TABLE IF NOT EXISTS board_items(
       id TEXT PRIMARY KEY, board_id TEXT, kind TEXT, title TEXT,
       url TEXT, content TEXT, grp TEXT, favorite INTEGER DEFAULT 0,
       archived INTEGER DEFAULT 0, sort_key REAL DEFAULT 0,
       created_at_ms INTEGER, updated_at_ms INTEGER);
     CREATE TABLE IF NOT EXISTS board_versions(
       id TEXT PRIMARY KEY, item_id TEXT, title TEXT, content TEXT,
       origin TEXT, created_at_ms INTEGER);
     CREATE TABLE IF NOT EXISTS board_members(
       id TEXT PRIMARY KEY, board_id TEXT, email TEXT, role TEXT,
       created_at_ms INTEGER);
     CREATE TABLE IF NOT EXISTS board_skills(
       id TEXT PRIMARY KEY, board_id TEXT, skill TEXT,
       created_at_ms INTEGER);",
  ).map_err(|e| e.to_string())
}

fn rows(s: &Store, sql: &str, p: &[&dyn rusqlite::ToSql])
  -> Result<Vec<serde_json::Value>, String> {
  let mut stmt = s.conn.prepare(sql).map_err(|e| e.to_string())?;
  let cols: Vec<String> = stmt.column_names().iter()
    .map(|c| c.to_string()).collect();
  let mapped = stmt.query_map(p, |r| {
    let mut obj = serde_json::Map::new();
    for (i, col) in cols.iter().enumerate() {
      let v: rusqlite::types::Value = r.get(i)?;
      obj.insert(col.clone(), match v {
        rusqlite::types::Value::Null => serde_json::Value::Null,
        rusqlite::types::Value::Integer(n) => n.into(),
        rusqlite::types::Value::Real(f) => serde_json::json!(f),
        rusqlite::types::Value::Text(t) => t.into(),
        rusqlite::types::Value::Blob(b) =>
          format!("<{} bytes>", b.len()).into(),
      });
    }
    Ok(serde_json::Value::Object(obj))
  }).map_err(|e| e.to_string())?;
  mapped.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
}

fn snapshot(s: &Store, item_id: &str, origin: &str) -> Result<(), String> {
  let cur = rows(s, "SELECT title, content FROM board_items WHERE id=?1",
    &[&item_id])?;
  if let Some(it) = cur.first() {
    s.conn.execute(
      "INSERT INTO board_versions VALUES(?1,?2,?3,?4,?5,?6)",
      params![uuid::Uuid::new_v4().to_string(), item_id,
        it["title"].as_str().unwrap_or(""),
        it["content"].as_str().unwrap_or(""), origin, now_ms()],
    ).map_err(|e| e.to_string())?;
  }
  Ok(())
}

fn touch_board(s: &Store, board_id: &str) {
  let _ = s.conn.execute(
    "UPDATE boards SET updated_at_ms=?1 WHERE id=?2",
    params![now_ms(), board_id]);
}

#[tauri::command]
pub fn agentos_board_create(app: AppHandle, title: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    ensure_tables(s)?;
    if title.trim().is_empty() { return Err("项目名不能为空".into()); }
    let id = uuid::Uuid::new_v4().to_string();
    s.conn.execute(
      "INSERT INTO boards VALUES(?1,?2,0,0,'',?3,?3)",
      params![id, title.trim(), now_ms()]).map_err(|e| e.to_string())?;
    Ok(serde_json::json!({ "id": id,
      "note": format!("项目「{}」已创建（独立工作空间）", title.trim()) }))
  })
}

/// view: active|archived|favorite|invited|all；sort: updated|created|name
#[tauri::command]
pub fn agentos_board_list(app: AppHandle, view: String, sort: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    ensure_tables(s)?;
    let cond = match view.as_str() {
      "archived" => "b.archived=1",
      "favorite" => "b.favorite=1 AND b.archived=0",
      "invited" => "EXISTS(SELECT 1 FROM board_members m WHERE m.board_id=b.id)",
      "all" => "1=1",
      _ => "b.archived=0",
    };
    let order = match sort.as_str() {
      "created" => "b.created_at_ms DESC",
      "name" => "b.title ASC",
      _ => "b.favorite DESC, b.updated_at_ms DESC",
    };
    let items = rows(s, &format!(
      "SELECT b.*, (SELECT COUNT(*) FROM board_items i WHERE i.board_id=b.id AND i.archived=0) AS item_count, \
       (SELECT COUNT(*) FROM board_members m WHERE m.board_id=b.id) AS member_count \
       FROM boards b WHERE {cond} ORDER BY {order} LIMIT 100"), &[])?;
    Ok(serde_json::json!({ "items": items, "view": view,
      "note": format!("项目 {} 个（视图 {view}）", items.len()) }))
  })
}

/// action: rename|favorite|archive|delete
#[tauri::command]
pub fn agentos_board_manage(app: AppHandle, action: String,
  board_id: String, value: String) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    ensure_tables(s)?;
    let note = match action.as_str() {
      "rename" => {
        s.conn.execute("UPDATE boards SET title=?1, updated_at_ms=?2 WHERE id=?3",
          params![value.trim(), now_ms(), board_id]).map_err(|e| e.to_string())?;
        "项目已改名".to_string()
      }
      "favorite" => {
        s.conn.execute("UPDATE boards SET favorite=1-favorite WHERE id=?1",
          params![board_id]).map_err(|e| e.to_string())?;
        "收藏状态已切换（收藏项目排前面）".to_string()
      }
      "archive" => {
        s.conn.execute("UPDATE boards SET archived=1-archived WHERE id=?1",
          params![board_id]).map_err(|e| e.to_string())?;
        "封存状态已切换".to_string()
      }
      "delete" => {
        for t in ["board_items", "board_members", "board_skills"] {
          s.conn.execute(&format!("DELETE FROM {t} WHERE board_id=?1"),
            params![board_id]).map_err(|e| e.to_string())?;
        }
        s.conn.execute("DELETE FROM boards WHERE id=?1",
          params![board_id]).map_err(|e| e.to_string())?;
        "项目已删除".to_string()
      }
      _ => return Err("action 须为 rename/favorite/archive/delete".into()),
    };
    Ok(serde_json::json!({ "note": note }))
  })
}

/// kind: source（资料，保留原始链接）| work（作品）| note（笔记）
#[tauri::command]
pub fn agentos_board_item_add(app: AppHandle, board_id: String,
  kind: String, title: String, url: String, content: String, grp: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    ensure_tables(s)?;
    if !matches!(kind.as_str(), "source" | "work" | "note") {
      return Err("kind 须为 source/work/note".into());
    }
    if title.trim().is_empty() { return Err("标题不能为空".into()); }
    let id = uuid::Uuid::new_v4().to_string();
    s.conn.execute(
      "INSERT INTO board_items VALUES(?1,?2,?3,?4,?5,?6,?7,0,0,?8,?8,?8)",
      params![id, board_id, kind, title.trim(), url.trim(), content,
        grp.trim(), now_ms()]).map_err(|e| e.to_string())?;
    snapshot(s, &id, "created")?;
    touch_board(s, &board_id);
    Ok(serde_json::json!({ "id": id,
      "note": format!("已加入项目：{}（{}）", title.trim(), kind) }))
  })
}

/// sort: updated|created|name|manual
#[tauri::command]
pub fn agentos_board_items(app: AppHandle, board_id: String, sort: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    ensure_tables(s)?;
    let order = match sort.as_str() {
      "created" => "created_at_ms DESC",
      "name" => "title ASC",
      "manual" => "sort_key ASC, created_at_ms ASC",
      _ => "favorite DESC, updated_at_ms DESC",
    };
    let items = rows(s, &format!(
      "SELECT * FROM board_items WHERE board_id=?1 AND archived=0 \
       ORDER BY grp ASC, {order} LIMIT 200"), &[&board_id])?;
    let members = rows(s,
      "SELECT * FROM board_members WHERE board_id=?1", &[&board_id])?;
    let skills = rows(s,
      "SELECT * FROM board_skills WHERE board_id=?1", &[&board_id])?;
    Ok(serde_json::json!({ "items": items, "members": members,
      "skills": skills,
      "note": format!("项目条目 {} 个（资料与作品同置）", items.len()) }))
  })
}

/// action: update（存版本）| favorite | archive | move | copy |
/// convert_note（笔记转文件）| regroup
#[tauri::command]
pub fn agentos_board_item_manage(app: AppHandle, action: String,
  item_id: String, title: String, content: String, grp: String,
  target_board: String) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    ensure_tables(s)?;
    let cur = rows(s, "SELECT * FROM board_items WHERE id=?1", &[&item_id])?;
    let it = cur.first().ok_or("条目不存在")?.clone();
    let note = match action.as_str() {
      "update" => {
        snapshot(s, &item_id, "before_edit")?;
        s.conn.execute(
          "UPDATE board_items SET title=?1, content=?2, updated_at_ms=?3 WHERE id=?4",
          params![if title.trim().is_empty() {
              it["title"].as_str().unwrap_or("") } else { title.trim() },
            content, now_ms(), item_id]).map_err(|e| e.to_string())?;
        snapshot(s, &item_id, "edited")?;
        "成果已更新，旧版本可找回".to_string()
      }
      "favorite" => {
        s.conn.execute("UPDATE board_items SET favorite=1-favorite WHERE id=?1",
          params![item_id]).map_err(|e| e.to_string())?;
        "条目收藏状态已切换".to_string()
      }
      "archive" => {
        s.conn.execute("UPDATE board_items SET archived=1-archived WHERE id=?1",
          params![item_id]).map_err(|e| e.to_string())?;
        "条目封存状态已切换".to_string()
      }
      "regroup" => {
        s.conn.execute("UPDATE board_items SET grp=?1 WHERE id=?2",
          params![grp.trim(), item_id]).map_err(|e| e.to_string())?;
        format!("已移到分组「{}」", grp.trim())
      }
      "move" => {
        if target_board.trim().is_empty() {
          return Err("目标项目不能为空".into());
        }
        s.conn.execute("UPDATE board_items SET board_id=?1 WHERE id=?2",
          params![target_board.trim(), item_id]).map_err(|e| e.to_string())?;
        "条目已移动到目标项目".to_string()
      }
      "copy" => {
        let dest = if target_board.trim().is_empty() {
          it["board_id"].as_str().unwrap_or("").to_string()
        } else { target_board.trim().to_string() };
        let nid = uuid::Uuid::new_v4().to_string();
        s.conn.execute(
          "INSERT INTO board_items VALUES(?1,?2,?3,?4,?5,?6,?7,0,0,?8,?8,?8)",
          params![nid, dest, it["kind"].as_str().unwrap_or("note"),
            format!("{}（副本）", it["title"].as_str().unwrap_or("")),
            it["url"].as_str().unwrap_or(""),
            it["content"].as_str().unwrap_or(""),
            it["grp"].as_str().unwrap_or(""), now_ms()],
        ).map_err(|e| e.to_string())?;
        snapshot(s, &nid, "copied")?;
        "条目已复制".to_string()
      }
      "convert_note" => {
        if it["kind"].as_str() != Some("note") {
          return Err("只有笔记可转文件".into());
        }
        snapshot(s, &item_id, "before_convert")?;
        s.conn.execute(
          "UPDATE board_items SET kind='work', updated_at_ms=?1 WHERE id=?2",
          params![now_ms(), item_id]).map_err(|e| e.to_string())?;
        "笔记已转为可编辑文件（作品）".to_string()
      }
      _ => return Err("action 不支持".into()),
    };
    if let Some(b) = it["board_id"].as_str() { touch_board(s, b); }
    Ok(serde_json::json!({ "note": note }))
  })
}

#[tauri::command]
pub fn agentos_board_versions(app: AppHandle, item_id: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    ensure_tables(s)?;
    let items = rows(s,
      "SELECT id, item_id, title, origin, created_at_ms, \
       substr(content,1,200) AS preview FROM board_versions \
       WHERE item_id=?1 ORDER BY created_at_ms DESC LIMIT 50",
      &[&item_id])?;
    Ok(serde_json::json!({ "items": items,
      "note": format!("历史版本 {} 个（保存/自动/编辑均可找回）", items.len()) }))
  })
}

#[tauri::command]
pub fn agentos_board_version_restore(app: AppHandle, version_id: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    ensure_tables(s)?;
    let v = rows(s, "SELECT * FROM board_versions WHERE id=?1",
      &[&version_id])?;
    let v = v.first().ok_or("版本不存在")?.clone();
    let item_id = v["item_id"].as_str().unwrap_or("").to_string();
    snapshot(s, &item_id, "before_restore")?;
    s.conn.execute(
      "UPDATE board_items SET title=?1, content=?2, updated_at_ms=?3 WHERE id=?4",
      params![v["title"].as_str().unwrap_or(""),
        v["content"].as_str().unwrap_or(""), now_ms(), item_id],
    ).map_err(|e| e.to_string())?;
    Ok(serde_json::json!({ "note": "已找回该版本（恢复前版本亦已保存）" }))
  })
}

/// role: admin（管理）| editor（编辑）| viewer（查看）
/// 本地登记与权限判定；真实云端邀请需外部服务（边界明示）。
#[tauri::command]
pub fn agentos_board_member_manage(app: AppHandle, action: String,
  board_id: String, email: String, role: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    ensure_tables(s)?;
    let note = match action.as_str() {
      "invite" => {
        if !email.contains('@') { return Err("邮箱格式不正确".into()); }
        if !matches!(role.as_str(), "admin" | "editor" | "viewer") {
          return Err("role 须为 admin/editor/viewer".into());
        }
        let cnt = rows(s,
          "SELECT COUNT(*) AS n FROM board_members WHERE board_id=?1",
          &[&board_id])?;
        if cnt[0]["n"].as_i64().unwrap_or(0) >= 50 {
          return Err("成员上限 50 人".into());
        }
        s.conn.execute(
          "INSERT INTO board_members VALUES(?1,?2,?3,?4,?5)",
          params![uuid::Uuid::new_v4().to_string(), board_id,
            email.trim(), role, now_ms()]).map_err(|e| e.to_string())?;
        format!("已登记邀请 {}（{}）；本地登记，云端发送需外部服务",
          email.trim(), role)
      }
      "remove" => {
        s.conn.execute(
          "DELETE FROM board_members WHERE board_id=?1 AND email=?2",
          params![board_id, email.trim()]).map_err(|e| e.to_string())?;
        "成员已移除".to_string()
      }
      "check" => {
        let m = rows(s,
          "SELECT role FROM board_members WHERE board_id=?1 AND email=?2",
          &[&board_id, &email.trim()])?;
        match m.first() {
          Some(r) => format!("{} 权限：{}", email.trim(),
            r["role"].as_str().unwrap_or("")),
          None => format!("{} 不是项目成员", email.trim()),
        }
      }
      _ => return Err("action 须为 invite/remove/check".into()),
    };
    let members = rows(s,
      "SELECT * FROM board_members WHERE board_id=?1", &[&board_id])?;
    Ok(serde_json::json!({ "members": members, "note": note }))
  })
}

/// format: markdown | word（HTML 文档）| pdf（打印就绪 HTML）|
/// text | image_card（SVG 图文卡）
#[tauri::command]
pub fn agentos_board_export(app: AppHandle, board_id: String,
  format: String) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    ensure_tables(s)?;
    let b = rows(s, "SELECT title FROM boards WHERE id=?1", &[&board_id])?;
    let title = b.first().map(|x| x["title"].as_str().unwrap_or("项目")
      .to_string()).unwrap_or_else(|| "项目".into());
    let items = rows(s,
      "SELECT * FROM board_items WHERE board_id=?1 AND archived=0 \
       ORDER BY grp ASC, updated_at_ms DESC", &[&board_id])?;
    let mut md = format!("# {title}\n");
    for it in &items {
      md += &format!("\n## {}（{}）\n", it["title"].as_str().unwrap_or(""),
        it["kind"].as_str().unwrap_or(""));
      let url = it["url"].as_str().unwrap_or("");
      if !url.is_empty() { md += &format!("\n原始链接：{url}\n"); }
      md += &format!("\n{}\n", it["content"].as_str().unwrap_or(""));
    }
    let esc = |t: &str| t.replace('&', "&amp;").replace('<', "&lt;");
    let (body, ext, note) = match format.as_str() {
      "markdown" => (md.clone(), "md", "Markdown 导出（原文件仍留项目）"),
      "text" => (md.replace('#', ""), "txt", "纯文本导出"),
      "word" => (format!("<html><head><meta charset=utf-8></head><body><pre>{}</pre></body></html>", esc(&md)),
        "doc", "Word 文档导出（HTML 兼容格式）"),
      "pdf" => (format!("<html><head><meta charset=utf-8><style>@media print{{body{{font-family:sans-serif}}}}</style></head><body><pre>{}</pre><script>print()</script></body></html>", esc(&md)),
        "html", "PDF 导出：打开后打印另存 PDF（本地无 PDF 引擎，边界明示）"),
      "image_card" => {
        let first = items.first()
          .map(|i| i["title"].as_str().unwrap_or("").to_string())
          .unwrap_or_default();
        (format!("<svg xmlns='http://www.w3.org/2000/svg' width='1200' height='630'><rect width='1200' height='630' fill='#0f2a3d'/><text x='60' y='180' fill='#fff' font-size='56'>{}</text><text x='60' y='280' fill='#9fd8e8' font-size='36'>{}</text></svg>",
          esc(&title), esc(&first)), "svg", "图片卡导出（SVG）")
      }
      _ => return Err("format 须为 markdown/word/pdf/text/image_card".into()),
    };
    Ok(serde_json::json!({ "body": body, "ext": ext,
      "filename": format!("{title}.{ext}"), "note": note }))
  })
}

/// 整个项目带进对话作上下文：拼装资料+作品+引用链接。
#[tauri::command]
pub fn agentos_board_context(app: AppHandle, board_id: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    ensure_tables(s)?;
    let items = rows(s,
      "SELECT * FROM board_items WHERE board_id=?1 AND archived=0 \
       ORDER BY favorite DESC, updated_at_ms DESC LIMIT 50", &[&board_id])?;
    let mut ctx = String::from("【项目上下文】以下资料与作品来自同一项目，回答时引用原始链接核对。\n");
    let mut cites = Vec::new();
    for it in &items {
      ctx += &format!("\n--- {}（{}）---\n{}",
        it["title"].as_str().unwrap_or(""),
        it["kind"].as_str().unwrap_or(""),
        it["content"].as_str().unwrap_or("").chars().take(4000)
          .collect::<String>());
      let url = it["url"].as_str().unwrap_or("");
      if !url.is_empty() {
        ctx += &format!("\n[来源] {url}");
        cites.push(url.to_string());
      }
    }
    let skills = rows(s,
      "SELECT skill FROM board_skills WHERE board_id=?1", &[&board_id])?;
    if !skills.is_empty() {
      ctx += &format!("\n【项目技能】{}",
        skills.iter().filter_map(|x| x["skill"].as_str())
          .collect::<Vec<_>>().join("、"));
    }
    Ok(serde_json::json!({ "context": ctx, "citations": cites,
      "note": format!("项目上下文已拼装：{} 条目、{} 个原始链接引用",
        items.len(), cites.len()) }))
  })
}

#[tauri::command]
pub fn agentos_board_skill_manage(app: AppHandle, action: String,
  board_id: String, skill: String) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    ensure_tables(s)?;
    let note = match action.as_str() {
      "share" => {
        if skill.trim().is_empty() { return Err("技能名不能为空".into()); }
        s.conn.execute("INSERT INTO board_skills VALUES(?1,?2,?3,?4)",
          params![uuid::Uuid::new_v4().to_string(), board_id,
            skill.trim(), now_ms()]).map_err(|e| e.to_string())?;
        format!("技能「{}」已分享到项目，成员可直接使用", skill.trim())
      }
      "remove" => {
        s.conn.execute(
          "DELETE FROM board_skills WHERE board_id=?1 AND skill=?2",
          params![board_id, skill.trim()]).map_err(|e| e.to_string())?;
        "项目技能已移除".to_string()
      }
      _ => return Err("action 须为 share/remove".into()),
    };
    let skills = rows(s,
      "SELECT * FROM board_skills WHERE board_id=?1", &[&board_id])?;
    Ok(serde_json::json!({ "skills": skills, "note": note }))
  })
}

/// 资料更新重抓：重新抓取已保存网页最新内容，旧版存版本。
#[tauri::command]
pub async fn agentos_board_source_refresh(app: AppHandle, item_id: String)
  -> Result<serde_json::Value, String> {
  let url = with_store(&app, |s| {
    ensure_tables(s)?;
    let it = rows(s, "SELECT url FROM board_items WHERE id=?1",
      &[&item_id])?;
    let u = it.first().and_then(|x| x["url"].as_str())
      .unwrap_or("").to_string();
    if u.is_empty() { return Err("该条目无原始链接".into()); }
    snapshot(s, &item_id, "before_refresh")?;
    Ok(u)
  })?;
  let client = reqwest::Client::builder()
    .timeout(std::time::Duration::from_secs(30))
    .build().map_err(|e| e.to_string())?;
  let text = client.get(&url).send().await
    .map_err(|e| format!("重抓失败：{e}"))?
    .text().await.map_err(|e| e.to_string())?;
  let plain = strip_tags(&text);
  let plain: String = plain.chars().take(50000).collect();
  with_store(&app, |s| {
    s.conn.execute(
      "UPDATE board_items SET content=?1, updated_at_ms=?2 WHERE id=?3",
      params![plain, now_ms(), item_id]).map_err(|e| e.to_string())?;
    snapshot(s, &item_id, "refreshed")?;
    Ok(serde_json::json!({
      "note": format!("资料已重抓更新（{} 字，旧版可找回）",
        plain.chars().count()) }))
  })
}

fn strip_tags(html: &str) -> String {
  let mut out = String::new();
  let mut in_tag = false;
  for c in html.chars() {
    match c {
      '<' => in_tag = true,
      '>' => { in_tag = false; out.push('\n'); }
      _ if !in_tag => out.push(c),
      _ => {}
    }
  }
  out.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// 资料翻译：生成翻译任务条目（提示词+原文），派发到账号后回填；
/// 不假装已翻译（边界明示）。
#[tauri::command]
pub fn agentos_board_translate(app: AppHandle, item_id: String,
  lang: String) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    ensure_tables(s)?;
    let it = rows(s, "SELECT * FROM board_items WHERE id=?1", &[&item_id])?;
    let it = it.first().ok_or("条目不存在")?.clone();
    let nid = uuid::Uuid::new_v4().to_string();
    let prompt = format!(
      "请把以下资料翻译成{}阅读，保留原始链接引用：{}\n\n{}",
      if lang.trim().is_empty() { "中文" } else { lang.trim() },
      it["url"].as_str().unwrap_or(""),
      it["content"].as_str().unwrap_or(""));
    s.conn.execute(
      "INSERT INTO board_items VALUES(?1,?2,'work',?3,?4,?5,?6,0,0,?7,?7,?7)",
      params![nid, it["board_id"].as_str().unwrap_or(""),
        format!("{}（翻译任务）", it["title"].as_str().unwrap_or("")),
        it["url"].as_str().unwrap_or(""), prompt,
        it["grp"].as_str().unwrap_or(""), now_ms()],
    ).map_err(|e| e.to_string())?;
    Ok(serde_json::json!({ "id": nid,
      "note": "翻译任务已建（提示词+原文），派发到已登录账号后回填译文" }))
  })
}

/// 分享任务链接：本地令牌，拿到链接可查看从提示词到成果的项目快照；
/// 云端公开分享需外部服务（边界明示）。
#[tauri::command]
pub fn agentos_board_share(app: AppHandle, board_id: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    ensure_tables(s)?;
    let token = uuid::Uuid::new_v4().to_string().replace('-', "");
    s.conn.execute("UPDATE boards SET share_token=?1 WHERE id=?2",
      params![token, board_id]).map_err(|e| e.to_string())?;
    Ok(serde_json::json!({
      "link": format!("agentos://board/{board_id}?token={token}"),
      "note": "分享链接已生成（本地令牌；云端公开查看需外部服务）" }))
  })
}

#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn board_closed_loop() {
    let s = Store::open_memory().unwrap();
    ensure_tables(&s).unwrap();
    let bid = uuid::Uuid::new_v4().to_string();
    s.conn.execute("INSERT INTO boards VALUES(?1,'项目',0,0,'',1,1)",
      params![bid]).unwrap();
    let iid = uuid::Uuid::new_v4().to_string();
    s.conn.execute(
      "INSERT INTO board_items VALUES(?1,?2,'source','资料','https://example.com','原文','分组',0,0,1,1,1)",
      params![iid, bid]).unwrap();
    snapshot(&s, &iid, "created").unwrap();
    let v = rows(&s, "SELECT * FROM board_versions WHERE item_id=?1",
      &[&iid]).unwrap();
    assert_eq!(v.len(), 1);
    assert_eq!(strip_tags("<p>你好</p> 世界"), "你好 世界");
  }
}
