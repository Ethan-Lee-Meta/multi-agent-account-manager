//! 第二轮剩余项：embedding 双通道、文档入库、Webhook/触发、
//! 存储加密（可选）、派发计划（知识库引用+上游产出注入）。
use super::store::{now_ms, Store};
use super::{builtin_templates, chunk_text, term_freq, with_store, KbHit};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use tauri::{AppHandle, Manager};

// ---------- 设置 ----------

pub fn setting_get(s: &Store, key: &str) -> Option<String> {
  s.conn
    .query_row("SELECT value FROM agentos_settings WHERE key=?1", params![key], |r| {
      r.get::<_, String>(0)
    })
    .ok()
}

pub fn setting_set(s: &Store, key: &str, value: &str) -> Result<(), String> {
  s.conn
    .execute(
      "INSERT INTO agentos_settings VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=?2",
      params![key, value],
    )
    .map_err(|e| e.to_string())?;
  Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct EmbeddingConfig {
  /// api = OpenAI 兼容 embedding 接口；local = 本地模型（Ollama 等同协议）；
  /// off = 词频回退。api/local 区别仅在默认地址与界面文案，协议一致。
  pub provider: String,
  pub base_url: String,
  pub api_key: String,
  pub model: String,
}

fn embedding_config(s: &Store) -> EmbeddingConfig {
  setting_get(s, "embedding")
    .and_then(|v| serde_json::from_str(&v).ok())
    .unwrap_or_default()
}

#[tauri::command]
pub fn agentos_embedding_get(app: AppHandle) -> Result<EmbeddingConfig, String> {
  with_store(&app, |s| {
    let mut cfg = embedding_config(s);
    if !cfg.api_key.is_empty() {
      cfg.api_key = "********".into(); // 永不回传明文
    }
    Ok(cfg)
  })
}

#[tauri::command]
pub fn agentos_embedding_set(app: AppHandle, config: EmbeddingConfig) -> Result<(), String> {
  with_store(&app, |s| {
    let mut cfg = config;
    if cfg.api_key == "********" {
      cfg.api_key = embedding_config(s).api_key; // 掩码表示不修改
    }
    setting_set(s, "embedding", &serde_json::to_string(&cfg).unwrap())
  })
}

pub fn cosine_vec(a: &[f64], b: &[f64]) -> f64 {
  if a.len() != b.len() || a.is_empty() {
    return 0.0;
  }
  let dot: f64 = a.iter().zip(b).map(|(x, y)| x * y).sum();
  let na: f64 = a.iter().map(|x| x * x).sum::<f64>().sqrt();
  let nb: f64 = b.iter().map(|x| x * x).sum::<f64>().sqrt();
  if na == 0.0 || nb == 0.0 { 0.0 } else { dot / (na * nb) }
}

async fn embed_texts(cfg: &EmbeddingConfig, texts: &[String]) -> Result<Vec<Vec<f64>>, String> {
  if cfg.provider == "off" || cfg.provider.is_empty() || cfg.base_url.is_empty() {
    return Err("embedding 未配置".into());
  }
  let url = format!("{}/embeddings", cfg.base_url.trim_end_matches('/'));
  let client = reqwest::Client::builder()
    .timeout(std::time::Duration::from_secs(60))
    .build()
    .map_err(|e| e.to_string())?;
  let mut req = client.post(&url).json(&serde_json::json!({
    "model": cfg.model, "input": texts
  }));
  if !cfg.api_key.is_empty() {
    req = req.bearer_auth(&cfg.api_key);
  }
  let resp = req.send().await.map_err(|e| format!("embedding 请求失败: {e}"))?;
  if !resp.status().is_success() {
    return Err(format!("embedding HTTP {}", resp.status().as_u16()));
  }
  let v: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
  let data = v["data"].as_array().ok_or("embedding 响应无 data")?;
  let mut out = vec![vec![]; texts.len()];
  for item in data {
    let idx = item["index"].as_u64().unwrap_or(0) as usize;
    let vec: Vec<f64> = item["embedding"]
      .as_array()
      .ok_or("embedding 响应无向量")?
      .iter()
      .filter_map(|x| x.as_f64())
      .collect();
    if idx < out.len() {
      out[idx] = vec;
    }
  }
  Ok(out)
}

/// 为全部知识库 chunk 重建向量索引（分批调用 embedding 接口）。
#[tauri::command]
pub async fn agentos_kb_reindex(app: AppHandle) -> Result<usize, String> {
  let (cfg, chunks) = with_store(&app, |s| {
    let cfg = embedding_config(s);
    let mut stmt = s
      .conn
      .prepare("SELECT id, text FROM kb_chunks")
      .map_err(|e| e.to_string())?;
    let rows = stmt
      .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
      .map_err(|e| e.to_string())?;
    let chunks: Vec<(String, String)> =
      rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?;
    Ok((cfg, chunks))
  })?;
  let mut done = 0usize;
  for batch in chunks.chunks(32) {
    let texts: Vec<String> = batch.iter().map(|(_, t)| t.clone()).collect();
    let vectors = embed_texts(&cfg, &texts).await?;
    with_store(&app, |s| {
      for ((chunk_id, _), vec) in batch.iter().zip(&vectors) {
        if vec.is_empty() {
          continue;
        }
        s.conn
          .execute(
            "INSERT INTO kb_vectors VALUES(?1,?2,?3)
             ON CONFLICT(chunk_id) DO UPDATE SET model=?2, vector=?3",
            params![chunk_id, cfg.model, serde_json::to_string(vec).unwrap()],
          )
          .map_err(|e| e.to_string())?;
      }
      Ok(())
    })?;
    done += batch.len();
  }
  Ok(done)
}

/// 语义检索：有向量且 embedding 可用走向量余弦，否则词频回退。
#[tauri::command]
pub async fn agentos_kb_search_smart(
  app: AppHandle,
  collection: String,
  query: String,
  top_k: usize,
) -> Result<Vec<KbHit>, String> {
  let cfg = with_store(&app, |s| Ok(embedding_config(s)))?;
  if cfg.provider != "off" && !cfg.provider.is_empty() {
    if let Ok(mut qv) = embed_texts(&cfg, &[query.clone()]).await {
      if let Some(qvec) = qv.pop().filter(|v| !v.is_empty()) {
        let hits = with_store(&app, |s| {
          let mut stmt = s.conn.prepare(
            "SELECT d.name, c.text, v.vector FROM kb_chunks c
             JOIN kb_docs d ON d.id=c.doc_id JOIN kb_vectors v ON v.chunk_id=c.id
             WHERE (?1='' OR d.collection=?1)",
          ).map_err(|e| e.to_string())?;
          let rows = stmt.query_map(params![collection], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?))
          }).map_err(|e| e.to_string())?;
          let mut hits = vec![];
          for row in rows {
            let (name, text, vector) = row.map_err(|e| e.to_string())?;
            let vec: Vec<f64> = serde_json::from_str(&vector).unwrap_or_default();
            let score = cosine_vec(&qvec, &vec);
            if score > 0.0 {
              hits.push(KbHit { doc_name: name, text, score });
            }
          }
          Ok(hits)
        })?;
        if !hits.is_empty() {
          let mut hits = hits;
          hits.sort_by(|a, b| b.score.partial_cmp(&a.score).unwrap_or(std::cmp::Ordering::Equal));
          hits.truncate(top_k.max(1));
          return Ok(hits);
        }
      }
    }
  }
  super::agentos_kb_search(app, collection, query, top_k)
}

/// 生成可注入聊天/节点 prompt 的引用文本（带出处）。
pub fn format_kb_context(hits: &[KbHit]) -> String {
  if hits.is_empty() {
    return String::new();
  }
  let mut out = String::from("\n\n【知识库引用】\n");
  for (i, h) in hits.iter().enumerate() {
    out.push_str(&format!("[{}] 《{}》{}\n", i + 1, h.doc_name, h.text.trim()));
  }
  out.push_str("回答时请标注引用编号。");
  out
}

#[tauri::command]
pub async fn agentos_kb_context(
  app: AppHandle,
  collection: String,
  query: String,
  top_k: usize,
) -> Result<String, String> {
  let hits = agentos_kb_search_smart(app, collection, query, top_k).await?;
  Ok(format_kb_context(&hits))
}

// ---------- 文档入库 ----------

pub fn strip_html(html: &str) -> String {
  let mut out = String::with_capacity(html.len());
  let mut in_tag = false;
  let lower = html.to_lowercase();
  let mut skip_until: Option<&str> = None;
  let mut i = 0;
  let bytes = html.as_bytes();
  while i < bytes.len() {
    if let Some(end) = skip_until {
      if lower[i..].starts_with(end) {
        skip_until = None;
        in_tag = true;
      } else {
        i += 1;
        continue;
      }
    }
    match bytes[i] as char {
      '<' => {
        if lower[i..].starts_with("<script") {
          skip_until = Some("</script>");
        } else if lower[i..].starts_with("<style") {
          skip_until = Some("</style>");
        }
        in_tag = true;
        i += 1;
      }
      '>' => {
        in_tag = false;
        out.push('\n');
        i += 1;
      }
      _ => {
        if !in_tag {
          // 按 char 推进，避免切碎 UTF-8
          let ch_len = html[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
          out.push_str(&html[i..i + ch_len]);
          i += ch_len;
        } else {
          i += 1;
        }
      }
    }
  }
  out.lines()
    .map(|l| l.trim())
    .filter(|l| !l.is_empty())
    .collect::<Vec<_>>()
    .join("\n")
}

fn kb_insert(s: &Store, collection: &str, name: &str, content: &str) -> Result<usize, String> {
  let doc_id = uuid::Uuid::new_v4().to_string();
  s.conn
    .execute(
      "INSERT INTO kb_docs VALUES(?1,?2,?3,?4,?5)",
      params![doc_id, collection, name, content, now_ms()],
    )
    .map_err(|e| e.to_string())?;
  let chunks = chunk_text(content, 800);
  for (i, chunk) in chunks.iter().enumerate() {
    s.conn
      .execute(
        "INSERT INTO kb_chunks VALUES(?1,?2,?3,?4,?5)",
        params![
          uuid::Uuid::new_v4().to_string(),
          doc_id,
          i as i64,
          chunk,
          serde_json::to_string(&term_freq(chunk)).unwrap()
        ],
      )
      .map_err(|e| e.to_string())?;
  }
  Ok(chunks.len())
}

/// 从本地文件导入：txt/md/csv/json 直接读，pdf/docx/xlsx 等走 doc_extract。
#[tauri::command]
pub fn agentos_kb_import_file(
  app: AppHandle,
  collection: String,
  path: String,
) -> Result<usize, String> {
  let p = Path::new(&path);
  let name = p
    .file_name()
    .map(|n| n.to_string_lossy().to_string())
    .unwrap_or_else(|| path.clone());
  let ext = p.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
  let content = if ["txt", "md", "markdown", "csv", "json", "log"].contains(&ext.as_str()) {
    std::fs::read_to_string(p).map_err(|e| format!("读取文件失败: {e}"))?
  } else {
    let bytes = std::fs::read(p).map_err(|e| format!("读取文件失败: {e}"))?;
    let att = crate::protocol_client::DirectUploadAttachment {
      name: name.clone(),
      mime_type: String::new(),
      data_base64: B64.encode(&bytes),
      size: bytes.len(),
      local_path: Some(path.clone()),
      extracted_text: None,
    };
    crate::doc_extract::extract_attachment_text(&att)
      .ok_or_else(|| format!("无法提取该文件文本（.{ext}），支持 pdf/docx/xlsx/txt/md 等"))?
  };
  if content.trim().is_empty() {
    return Err("文件无可提取文本".into());
  }
  with_store(&app, |s| kb_insert(s, &collection, &name, &content))
}

/// 从网页 URL 导入（抓取后去标签；只允许 http/https）。
#[tauri::command]
pub async fn agentos_kb_import_url(
  app: AppHandle,
  collection: String,
  url: String,
) -> Result<usize, String> {
  if !(url.starts_with("https://") || url.starts_with("http://")) {
    return Err("只支持 http/https URL".into());
  }
  let client = reqwest::Client::builder()
    .timeout(std::time::Duration::from_secs(30))
    .build()
    .map_err(|e| e.to_string())?;
  let resp = client.get(&url).send().await.map_err(|e| format!("抓取失败: {e}"))?;
  if !resp.status().is_success() {
    return Err(format!("抓取 HTTP {}", resp.status().as_u16()));
  }
  let html = resp.text().await.map_err(|e| e.to_string())?;
  let text = strip_html(&html);
  if text.trim().is_empty() {
    return Err("网页无可提取文本".into());
  }
  with_store(&app, |s| kb_insert(s, &collection, &url, &text))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KbDocInfo {
  pub id: String,
  pub collection: String,
  pub name: String,
  pub chunks: i64,
  pub created_at_ms: i64,
}

#[tauri::command]
pub fn agentos_kb_list(app: AppHandle) -> Result<Vec<KbDocInfo>, String> {
  with_store(&app, |s| {
    let mut stmt = s.conn.prepare(
      "SELECT d.id,d.collection,d.name,COUNT(c.id),d.created_at_ms
       FROM kb_docs d LEFT JOIN kb_chunks c ON c.doc_id=d.id
       GROUP BY d.id ORDER BY d.created_at_ms DESC",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
      Ok(KbDocInfo {
        id: r.get(0)?, collection: r.get(1)?, name: r.get(2)?,
        chunks: r.get(3)?, created_at_ms: r.get(4)?,
      })
    }).map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
  })
}

// ---------- 派发计划 ----------

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DispatchItem {
  pub node_id: String,
  pub title: String,
  pub kind: String,
  pub provider_id: String,
  pub account_uuid: String,
  /// 已注入上游产出与知识库引用的完整 prompt，前端直接发给单聊通道。
  pub prompt: String,
}

/// advance + 组装派发 prompt（上游 output + 知识库引用）。
#[tauri::command]
pub async fn agentos_dispatch_plan(
  app: AppHandle,
  goal_id: String,
  use_kb: bool,
) -> Result<Vec<DispatchItem>, String> {
  let dispatched = super::agentos_advance(app.clone(), goal_id.clone())?;
  let mut items = vec![];
  for node in dispatched {
    let upstream = with_store(&app, |s| {
      let all = super::load_nodes(s, &goal_id)?;
      let mut text = String::new();
      for dep_id in &node.depends_on {
        if let Some(dep) = all.iter().find(|n| &n.id == dep_id) {
          if !dep.output.trim().is_empty() {
            text.push_str(&format!("\n\n【上游「{}」产出】\n{}", dep.title, dep.output));
          }
        }
      }
      Ok(text)
    })?;
    let kb = if use_kb {
      agentos_kb_context(app.clone(), String::new(), node.prompt.clone(), 3)
        .await
        .unwrap_or_default()
    } else {
      String::new()
    };
    items.push(DispatchItem {
      node_id: node.id,
      title: node.title,
      kind: node.kind,
      provider_id: node.provider_id,
      account_uuid: node.account_uuid,
      prompt: format!("{}{}{}", node.prompt, upstream, kb),
    });
  }
  Ok(items)
}

// ---------- Webhook / 触发 / 续跑 ----------

static WEBHOOK_RUNNING: AtomicBool = AtomicBool::new(false);

pub fn create_goal_in_store(
  s: &Store,
  title: &str,
  input: &str,
  template: &str,
  budget_limit: f64,
) -> Result<String, String> {
  let goal_id = uuid::Uuid::new_v4().to_string();
  s.conn
    .execute(
      "INSERT INTO goals VALUES(?1,?2,?3,?4,'planned',?5,0,?6)",
      params![goal_id, title, input, template, budget_limit, now_ms()],
    )
    .map_err(|e| e.to_string())?;
  if let Some((_, tnodes)) = builtin_templates().into_iter().find(|(k, _)| k == template) {
    let ids: HashMap<String, String> = tnodes
      .iter()
      .map(|t| (t.key.clone(), uuid::Uuid::new_v4().to_string()))
      .collect();
    for t in &tnodes {
      let deps: Vec<String> = t.depends_on.iter().filter_map(|d| ids.get(d).cloned()).collect();
      s.conn
        .execute(
          "INSERT INTO task_nodes VALUES(?1,?2,?3,?4,?5,'','',?6,'pending',0,2,'',0)",
          params![
            ids[&t.key], goal_id, t.title, t.kind,
            format!("{}\n\n目标：{}", t.prompt, input),
            serde_json::to_string(&deps).unwrap()
          ],
        )
        .map_err(|e| e.to_string())?;
    }
  }
  s.append_event(&goal_id, "goal.created", title)?;
  Ok(goal_id)
}

pub fn parse_webhook_goal(body: &str) -> Result<(String, String, String, f64), String> {
  let v: serde_json::Value = serde_json::from_str(body).map_err(|_| "请求体需 JSON")?;
  let title = v["title"].as_str().filter(|s| !s.trim().is_empty()).ok_or("缺 title")?;
  let input = v["input"].as_str().unwrap_or(title);
  let template = v["template"].as_str().unwrap_or("peer");
  let budget = v["budgetLimit"].as_f64().unwrap_or(0.0);
  Ok((title.into(), input.into(), template.into(), budget))
}

#[tauri::command]
pub fn agentos_webhook_config(
  app: AppHandle,
  port: u16,
  token: String,
) -> Result<(), String> {
  with_store(&app, |s| {
    setting_set(s, "webhook_port", &port.to_string())?;
    setting_set(s, "webhook_token", &token)
  })
}

/// 启动本地 Webhook：POST /goal（Header X-AgentOS-Token 或 ?token=），
/// GET /health。仅绑 127.0.0.1。
#[tauri::command]
pub async fn agentos_webhook_start(app: AppHandle) -> Result<String, String> {
  if WEBHOOK_RUNNING.swap(true, Ordering::SeqCst) {
    return Ok("already-running".into());
  }
  let (port, token, db_path) = with_store(&app, |s| {
    let port: u16 = setting_get(s, "webhook_port")
      .and_then(|v| v.parse().ok())
      .unwrap_or(18787);
    let token = setting_get(s, "webhook_token").unwrap_or_default();
    Ok((port, token, PathBuf::new()))
  })
  .and_then(|(port, token, _)| {
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    Ok((port, token, dir.join("agentos.db")))
  })?;
  if token.is_empty() {
    WEBHOOK_RUNNING.store(false, Ordering::SeqCst);
    return Err("请先设置 Webhook token".into());
  }
  let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
    .await
    .map_err(|e| {
      WEBHOOK_RUNNING.store(false, Ordering::SeqCst);
      format!("Webhook 端口绑定失败: {e}")
    })?;
  tauri::async_runtime::spawn(async move {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    while WEBHOOK_RUNNING.load(Ordering::SeqCst) {
      let Ok((mut sock, _)) = listener.accept().await else { continue };
      let token = token.clone();
      let db_path = db_path.clone();
      tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        let n = sock.read(&mut buf).await.unwrap_or(0);
        let req = String::from_utf8_lossy(&buf[..n]).to_string();
        let (status, body) = handle_webhook(&req, &token, &db_path);
        let resp = format!(
          "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
          body.len()
        );
        let _ = sock.write_all(resp.as_bytes()).await;
      });
    }
  });
  Ok(format!("listening 127.0.0.1:{port}"))
}

pub fn handle_webhook(req: &str, token: &str, db_path: &Path) -> (u16, String) {
  let mut lines = req.lines();
  let first = lines.next().unwrap_or("");
  let authed = req
    .lines()
    .any(|l| l.to_lowercase().starts_with("x-agentos-token:") && l.contains(token))
    || first.contains(&format!("token={token}"));
  if first.starts_with("GET /health") {
    return (200, "{\"ok\":true}".into());
  }
  if !authed {
    return (401, "{\"error\":\"unauthorized\"}".into());
  }
  if first.starts_with("POST /goal") {
    let body = req.split("\r\n\r\n").nth(1).unwrap_or("");
    return match parse_webhook_goal(body).and_then(|(title, input, template, budget)| {
      let s = Store::open(db_path)?;
      create_goal_in_store(&s, &title, &input, &template, budget)
    }) {
      Ok(id) => (201, format!("{{\"goalId\":\"{id}\"}}")),
      Err(e) => (400, format!("{{\"error\":\"{}\"}}", e.replace('"', "'"))),
    };
  }
  (404, "{\"error\":\"not found\"}".into())
}

#[tauri::command]
pub fn agentos_webhook_stop() -> Result<(), String> {
  WEBHOOK_RUNNING.store(false, Ordering::SeqCst);
  Ok(())
}

/// 微信/QQ 等消息关键词触发：文本含配置关键词时创建 Goal。
/// 由 im_channel 收到消息后调用（前端或后端桥接均可）。
#[tauri::command]
pub fn agentos_trigger_config(
  app: AppHandle,
  keyword: String,
  template: String,
) -> Result<(), String> {
  with_store(&app, |s| {
    setting_set(s, "trigger_keyword", &keyword)?;
    setting_set(s, "trigger_template", &template)
  })
}

pub fn trigger_match(text: &str, keyword: &str) -> Option<String> {
  if keyword.is_empty() {
    return None;
  }
  let idx = text.find(keyword)?;
  let rest = text[idx + keyword.len()..].trim().trim_start_matches([':', '：', ' ']);
  if rest.is_empty() {
    None
  } else {
    Some(rest.to_string())
  }
}

#[tauri::command]
pub fn agentos_trigger_match(app: AppHandle, text: String) -> Result<Option<String>, String> {
  with_store(&app, |s| {
    let keyword = setting_get(s, "trigger_keyword").unwrap_or_default();
    let template = setting_get(s, "trigger_template").unwrap_or_else(|| "peer".into());
    match trigger_match(&text, &keyword) {
      Some(input) => {
        let title: String = input.chars().take(40).collect();
        Ok(Some(create_goal_in_store(s, &title, &input, &template, 0.0)?))
      }
      None => Ok(None),
    }
  })
}

/// 额度重置/追加预算后，恢复被熔断暂停的 Goal。
#[tauri::command]
pub fn agentos_resume_paused(app: AppHandle, budget_topup: f64) -> Result<usize, String> {
  with_store(&app, |s| {
    let n = s
      .conn
      .execute(
        "UPDATE goals SET budget_limit=budget_limit+?1, status='planned'
         WHERE status='paused'",
        params![budget_topup],
      )
      .map_err(|e| e.to_string())?;
    Ok(n)
  })
}

// ---------- 存储加密（可选，默认关） ----------

const ENC_MAGIC: &str = "AGENTOS-ENC1";

pub fn derive_key(passphrase: &str, salt: &[u8]) -> [u8; 32] {
  let mut key = [0u8; 32];
  pbkdf2::pbkdf2_hmac::<sha2::Sha256>(passphrase.as_bytes(), salt, 210_000, &mut key);
  key
}

pub fn encrypt_bytes(plain: &[u8], passphrase: &str) -> Result<String, String> {
  if passphrase.len() < 8 {
    return Err("口令至少 8 位".into());
  }
  let mut salt = [0u8; 16];
  let mut nonce_bytes = [0u8; 12];
  use aes_gcm::aead::rand_core::RngCore;
  aes_gcm::aead::OsRng.fill_bytes(&mut salt);
  aes_gcm::aead::OsRng.fill_bytes(&mut nonce_bytes);
  let key = derive_key(passphrase, &salt);
  let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| e.to_string())?;
  let ct = cipher
    .encrypt(Nonce::from_slice(&nonce_bytes), plain)
    .map_err(|_| "加密失败")?;
  Ok(serde_json::json!({
    "magic": ENC_MAGIC, "kdf": "pbkdf2-sha256-210k", "cipher": "aes-256-gcm",
    "salt": B64.encode(salt), "nonce": B64.encode(nonce_bytes),
    "ciphertext": B64.encode(ct),
  })
  .to_string())
}

pub fn decrypt_bytes(envelope: &str, passphrase: &str) -> Result<Vec<u8>, String> {
  let v: serde_json::Value = serde_json::from_str(envelope).map_err(|_| "加密文件格式无效")?;
  if v["magic"].as_str() != Some(ENC_MAGIC) {
    return Err("不是 AgentOS 加密文件".into());
  }
  let salt = B64.decode(v["salt"].as_str().unwrap_or("")).map_err(|_| "salt 损坏")?;
  let nonce = B64.decode(v["nonce"].as_str().unwrap_or("")).map_err(|_| "nonce 损坏")?;
  let ct = B64
    .decode(v["ciphertext"].as_str().unwrap_or(""))
    .map_err(|_| "密文损坏")?;
  let key = derive_key(passphrase, &salt);
  let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| e.to_string())?;
  cipher
    .decrypt(Nonce::from_slice(&nonce), ct.as_ref())
    .map_err(|_| "解密失败：口令错误或文件损坏".to_string())
}

/// 生成加密备份（不改原文件）：<path>.agentos-enc，并立即验证可解密。
#[tauri::command]
pub fn agentos_encrypt_backup(path: String, passphrase: String) -> Result<String, String> {
  let plain = std::fs::read(&path).map_err(|e| format!("读取失败: {e}"))?;
  let envelope = encrypt_bytes(&plain, &passphrase)?;
  // 迁移安全：写前验证往返一致
  if decrypt_bytes(&envelope, &passphrase)? != plain {
    return Err("加密往返验证失败，未写入".into());
  }
  let out = format!("{path}.agentos-enc");
  std::fs::write(&out, envelope).map_err(|e| format!("写入失败: {e}"))?;
  Ok(out)
}

/// 从加密备份恢复到目标路径（先解密验证，再原子替换，保留 .bak）。
#[tauri::command]
pub fn agentos_decrypt_restore(
  enc_path: String,
  target_path: String,
  passphrase: String,
) -> Result<(), String> {
  let envelope = std::fs::read_to_string(&enc_path).map_err(|e| format!("读取失败: {e}"))?;
  let plain = decrypt_bytes(&envelope, &passphrase)?;
  let target = Path::new(&target_path);
  if target.exists() {
    std::fs::copy(target, format!("{target_path}.bak"))
      .map_err(|e| format!("备份原文件失败: {e}"))?;
  }
  let tmp = format!("{target_path}.tmp-agentos");
  std::fs::write(&tmp, &plain).map_err(|e| format!("写入失败: {e}"))?;
  std::fs::rename(&tmp, target).map_err(|e| format!("替换失败: {e}"))?;
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn cosine_vec_works() {
    assert!((cosine_vec(&[1.0, 0.0], &[1.0, 0.0]) - 1.0).abs() < 1e-9);
    assert_eq!(cosine_vec(&[1.0], &[1.0, 2.0]), 0.0);
  }

  #[test]
  fn strip_html_removes_tags_and_scripts() {
    let text = strip_html("<html><script>evil()</script><p>你好<b>世界</b></p></html>");
    assert!(text.contains("你好"));
    assert!(!text.contains("evil"));
  }

  #[test]
  fn webhook_auth_and_parse() {
    let dir = std::env::temp_dir().join(format!("agentos-test-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("agentos.db");
    let req = "POST /goal HTTP/1.1\r\nX-AgentOS-Token: secret\r\n\r\n{\"title\":\"测试目标\",\"template\":\"peer\"}";
    let (status, body) = handle_webhook(req, "secret", &db);
    assert_eq!(status, 201, "{body}");
    let (status, _) = handle_webhook(req, "wrong", &db);
    assert_eq!(status, 401);
    let _ = std::fs::remove_dir_all(&dir);
  }

  #[test]
  fn trigger_keyword_extracts_input() {
    assert_eq!(
      trigger_match("请 #目标 分析新能源", "#目标"),
      Some("分析新能源".to_string())
    );
    assert_eq!(trigger_match("普通聊天", "#目标"), None);
  }

  #[test]
  fn encryption_roundtrip_and_wrong_passphrase() {
    let plain = "accounts 明文内容".as_bytes();
    let env = encrypt_bytes(plain, "correct horse").unwrap();
    assert_eq!(decrypt_bytes(&env, "correct horse").unwrap(), plain);
    assert!(decrypt_bytes(&env, "wrong passphrase").is_err());
    assert!(encrypt_bytes(plain, "short").is_err());
  }

  #[test]
  fn kb_context_has_citations() {
    let hits = vec![KbHit { doc_name: "报告.pdf".into(), text: "结论".into(), score: 0.9 }];
    let ctx = format_kb_context(&hits);
    assert!(ctx.contains("[1]") && ctx.contains("报告.pdf"));
  }
}
