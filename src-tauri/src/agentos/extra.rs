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
  let mut cfg: EmbeddingConfig = setting_get(s, "embedding")
    .and_then(|v| serde_json::from_str(&v).ok())
    .unwrap_or_default();
  // api_key 可能是 credential:<name> 引用：解锁时解密，未解锁保留引用
  // 由 embed_texts 明确报错，不把引用当 key 发出。
  if cfg.api_key.starts_with("credential:") {
    if let Ok(plain) = super::round5::resolve_secret_value(s, &cfg.api_key) {
      cfg.api_key = plain;
    }
  }
  cfg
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
      // 掩码表示不修改：保留库中原值（可能是 credential: 引用）
      cfg.api_key = setting_get(s, "embedding")
        .and_then(|v| serde_json::from_str::<EmbeddingConfig>(&v).ok())
        .map(|c| c.api_key).unwrap_or_default();
    } else if !cfg.api_key.is_empty() && !cfg.api_key.starts_with("credential:") {
      if super::round5::vault_unlocked() {
        cfg.api_key = super::round5::credential_store_in(
          s, "embedding_api_key", "embedding", &cfg.api_key)?;
      } else if super::round5::vault_initialized(s) {
        return Err("凭据库已启用但未解锁：先解锁再保存 embedding key（不落明文）".into());
      }
      // 凭据库未初始化：兼容旧明文，界面提示一键迁移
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
  if cfg.api_key.starts_with("credential:") {
    return Err("embedding key 在凭据库中，先解锁凭据库再用".into());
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
  /// classify/extract 节点的 config JSON（account 模式校验回复用）。
  pub config: String,
  /// 真实媒体生成节点：""=文本 / "image" / "video"。前端据此走媒体
  /// 回填校验（回复无图片/视频链接或附件时节点明确失败，不假装完成）。
  pub media_kind: String,
  /// 期望媒体数量（关键帧=镜头数×2候选；视频=镜头段数+1拼接成片）。
  /// 0=无法从分镜推断，前端只查至少 1 个。不足判失败可重试，不假装完成
  /// （Build #25 关键帧 4/16、镜头7/8未生成却画布100%）。
  pub expected_media_count: usize,
  pub shot_count: usize,
  /// 目标模板 key 与当前版本：媒体逐镜头幂等键的组成部分
  /// （目标+节点+镜头+模板版本），模板升版后旧镜头状态不再复用。
  pub template_key: String,
  pub template_version: i64,
}

/// 从分镜/剧本产出推断镜头数：取「镜头N/第N镜」最大值或「N镜/N个镜头」。
pub fn parse_shot_count(text: &str) -> usize {
  let chars: Vec<char> = text.chars().collect();
  let num_after = |i: usize| -> Option<usize> {
    let mut j = i;
    while j < chars.len() && (chars[j] == ' ' || chars[j] == '第') { j += 1; }
    let mut n = 0usize; let mut any = false;
    while j < chars.len() && chars[j].is_ascii_digit() {
      n = n * 10 + chars[j] as usize - '0' as usize; any = true; j += 1;
    }
    if any && (1..=30).contains(&n) { Some(n) } else { None }
  };
  // 中文数字镜头表述（八个镜头/共八镜/镜头八）：解析不到会让
  // expected=0、数量门失效放行（v11 关键帧 4 张判完成嫌疑）。
  let cn = |c: char| -> Option<usize> {
    match c {
      '一' => Some(1), '二' | '两' => Some(2), '三' => Some(3),
      '四' => Some(4), '五' => Some(5), '六' => Some(6),
      '七' => Some(7), '八' => Some(8), '九' => Some(9),
      '十' => Some(10), _ => None,
    }
  };
  let mut best = 0usize;
  for i in 0..chars.len() {
    if chars[i] == '镜' && i + 1 < chars.len() && chars[i + 1] == '头' {
      if let Some(n) = num_after(i + 2) { best = best.max(n); }
      // 镜头1-8 / 镜头1~8 范围取上限
      let mut j = i + 2;
      while j < chars.len() && chars[j] == ' ' { j += 1; }
      let mut a = 0usize; let mut any_a = false;
      while j < chars.len() && chars[j].is_ascii_digit() {
        a = a * 10 + chars[j] as usize - '0' as usize; any_a = true; j += 1;
      }
      if any_a && j < chars.len() && ['-', '~', '～', '—'].contains(&chars[j]) {
        if let Some(b) = num_after(j + 1) { best = best.max(b); }
      }
      if i + 2 < chars.len() {
        if let Some(n) = cn(chars[i + 2]) { best = best.max(n); }
      }
    }
    if let Some(n) = cn(chars[i]) {
      let rest: String = chars[i + 1..chars.len().min(i + 4)].iter().collect();
      if rest.starts_with('镜') || rest.starts_with("个镜头") {
        best = best.max(n);
      }
    }
    // N镜 / N个镜头（总数表述）
    if chars[i].is_ascii_digit() {
      let mut j = i; let mut n = 0usize;
      while j < chars.len() && chars[j].is_ascii_digit() {
        n = n * 10 + chars[j] as usize - '0' as usize; j += 1;
      }
      let rest: String = chars[j..chars.len().min(j + 3)].iter().collect();
      if (rest.starts_with('镜') || rest.starts_with("个镜头"))
        && (1..=30).contains(&n) { best = best.max(n); }
    }
  }
  best
}

/// shot_range 覆盖镜头数："1-6"→6、"3"→1、"1,3,5"→3；无法解析→0。
pub fn shot_range_count(range: &str) -> usize {
  let r = range.trim();
  if let Some((a, b)) = r.split_once('-') {
    if let (Ok(a), Ok(b)) = (a.trim().parse::<usize>(), b.trim().parse::<usize>()) {
      if b >= a && a >= 1 { return b - a + 1; }
    }
    return 0;
  }
  r.split([',', '，', '、', ' ']).filter(|x| x.trim().parse::<usize>().is_ok()).count()
}

pub fn expected_media_count(media_kind: &str, shot_count: usize, range_count: usize) -> usize {
  match media_kind {
    "image" if shot_count > 0 => shot_count * 2,
    // 每镜头一段 + 1 条拼接成片（必需产物）
    "video" if range_count > 0 => range_count + 1,
    "video" if shot_count > 0 => shot_count + 1,
    _ => 0,
  }
}

/// 节点是否真实媒体生成（纯逻辑）：新模板 kind=media_image/media_video；
/// 旧带货目标（Build #17 前创建，kind=task）按模板+标题识别，同样走媒体路径。
pub fn media_kind_for(template: &str, kind: &str, title: &str) -> &'static str {
  match kind {
    "media_image" => "image",
    "media_video" => "video",
    _ if template == "commerce_video"
      && (title.contains("关键帧出图") || title.contains("素材/关键帧")) => "image",
    _ if template == "commerce_video" && title.contains("图生视频") => "video",
    _ => "",
  }
}

// ---------- 媒体逐镜头状态 + 幂等键（确定性流水线续跑） ----------
// 带货出图/视频逐批补发时，每镜头完成即落账（镜头号→已回填媒体引用/
// 候选数/完成标记），中断、失败重试、换账号续跑先做 recovery pass：
// 已完成镜头跳过、只补缺失，不再重复生成浪费预算。复用既有
// idempotency_keys 表逐镜头一行，不新建存储：scope=media-shot:目标:节点，
// 幂等键由 round9::idempotency_key 确定性派生，动作串含模板 key+版本+
// 媒体类型+镜头号（镜头 0=视频拼接成片）；模板升版后键变化，旧状态
// 不再命中、按新模板重跑。result_text 存 JSON {shot,refs,done,updatedAtMs}。
// 完成判定：图每镜头 ≥2 候选、视频每镜头 ≥1 段、拼接 ≥1 条；
// 数量门（expected_media_count）仍由前端在节点完成前把关，不因落账放宽。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MediaShotEntry {
  pub shot: usize,
  pub refs: Vec<String>,
  pub candidate_count: usize,
  pub done: bool,
  /// 该镜头幂等键（目标+节点+镜头+模板版本确定性派生）。
  pub key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MediaShotState {
  pub shots: Vec<MediaShotEntry>,
  pub done_shots: Vec<usize>,
  pub missing_shots: Vec<usize>,
  pub splice_done: bool,
  pub total_refs: usize,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MediaShotRecord {
  pub shot: usize,
  pub refs: Vec<String>,
}

fn media_shot_scope(goal_id: &str, node_id: &str) -> String {
  format!("media-shot:{goal_id}:{node_id}")
}

pub fn media_shot_key(goal_id: &str, node_id: &str, template_key: &str,
                      template_version: i64, media_kind: &str,
                      shot: usize) -> String {
  super::round9::idempotency_key(
    &media_shot_scope(goal_id, node_id),
    &format!("tpl={template_key}@{template_version};kind={media_kind};shot={shot}"))
}

fn media_shot_quota(media_kind: &str) -> usize {
  if media_kind == "image" { 2 } else { 1 }
}

fn validate_media_shot_args(goal_id: &str, node_id: &str,
                            media_kind: &str, shot_count: usize)
  -> Result<(), String> {
  if goal_id.trim().is_empty() || node_id.trim().is_empty() {
    return Err("媒体镜头状态需要目标与节点 id".into());
  }
  if !matches!(media_kind, "image" | "video") {
    return Err(format!("mediaKind 只能是 image/video，收到 {media_kind}"));
  }
  if shot_count == 0 || shot_count > 30 {
    return Err(format!("shotCount 需在 1..=30，收到 {shot_count}"));
  }
  Ok(())
}

/// recovery pass：读逐镜头状态。只认当前模板版本幂等键命中的行；
/// 未落账镜头计入 missing_shots，续跑只补这些。
pub fn media_shots_state_in_store(
  s: &Store, goal_id: &str, node_id: &str, template_key: &str,
  template_version: i64, media_kind: &str, shot_count: usize,
) -> Result<MediaShotState, String> {
  validate_media_shot_args(goal_id, node_id, media_kind, shot_count)?;
  let quota = media_shot_quota(media_kind);
  let mut shots = Vec::new();
  let mut done_shots = Vec::new();
  let mut missing_shots = Vec::new();
  let mut total_refs = 0usize;
  let mut splice_done = false;
  // 视频多查镜头 0（拼接成片）；图无拼接。
  let first = if media_kind == "video" { 0 } else { 1 };
  for shot in first..=shot_count {
    let key = media_shot_key(goal_id, node_id, template_key,
                             template_version, media_kind, shot);
    let refs: Vec<String> = s.conn.query_row(
      "SELECT result_text FROM idempotency_keys WHERE key=?1",
      params![key], |r| r.get::<_, String>(0)).ok()
      .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
      .and_then(|v| v["refs"].as_array().map(|a| a.iter()
        .filter_map(|x| x.as_str().map(|x| x.to_string())).collect()))
      .unwrap_or_default();
    let done = refs.len() >= quota;
    total_refs += refs.len();
    if shot == 0 {
      splice_done = done;
    } else if done {
      done_shots.push(shot);
    } else {
      missing_shots.push(shot);
    }
    if !refs.is_empty() || shot == 0 {
      shots.push(MediaShotEntry {
        shot, candidate_count: refs.len(), refs, done, key,
      });
    }
  }
  Ok(MediaShotState { shots, done_shots, missing_shots, splice_done,
                      total_refs })
}

/// 落账一批镜头产物：按幂等键 upsert 合并引用（去重、只增不减，
/// 已完成镜头不会被后续重复派发覆盖或降级），返回合并后全状态。
pub fn media_shots_record_in_store(
  s: &Store, goal_id: &str, node_id: &str, template_key: &str,
  template_version: i64, media_kind: &str, shot_count: usize,
  records: &[MediaShotRecord],
) -> Result<MediaShotState, String> {
  validate_media_shot_args(goal_id, node_id, media_kind, shot_count)?;
  let quota = media_shot_quota(media_kind);
  for rec in records {
    if rec.shot > shot_count || (rec.shot == 0 && media_kind != "video") {
      return Err(format!("镜头号 {} 超出范围（共 {shot_count} 镜头）", rec.shot));
    }
    if rec.refs.len() > 16 {
      return Err(format!("镜头 {} 单次落账引用过多（{}）", rec.shot, rec.refs.len()));
    }
    let key = media_shot_key(goal_id, node_id, template_key,
                             template_version, media_kind, rec.shot);
    let mut refs: Vec<String> = s.conn.query_row(
      "SELECT result_text FROM idempotency_keys WHERE key=?1",
      params![key], |r| r.get::<_, String>(0)).ok()
      .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
      .and_then(|v| v["refs"].as_array().map(|a| a.iter()
        .filter_map(|x| x.as_str().map(|x| x.to_string())).collect()))
      .unwrap_or_default();
    for r in &rec.refs {
      let r = r.trim();
      if r.is_empty() || r.len() > 2048 { continue; }
      if !refs.iter().any(|x| x == r) && refs.len() < 8 {
        refs.push(r.to_string());
      }
    }
    if refs.is_empty() { continue; }
    let payload = serde_json::json!({
      "shot": rec.shot, "refs": refs, "done": refs.len() >= quota,
      "updatedAtMs": now_ms(),
    }).to_string();
    s.conn.execute(
      "INSERT INTO idempotency_keys VALUES(?1,?2,?3,?4) \
       ON CONFLICT(key) DO UPDATE SET result_text=?3",
      params![key, media_shot_scope(goal_id, node_id), payload, now_ms()],
    ).map_err(|e| e.to_string())?;
  }
  media_shots_state_in_store(s, goal_id, node_id, template_key,
                             template_version, media_kind, shot_count)
}

#[tauri::command]
pub fn agentos_media_shots_get(
  app: AppHandle, goal_id: String, node_id: String, template_key: String,
  template_version: i64, media_kind: String, shot_count: usize,
) -> Result<MediaShotState, String> {
  with_store(&app, |s| media_shots_state_in_store(
    s, &goal_id, &node_id, &template_key, template_version,
    &media_kind, shot_count))
}

#[tauri::command]
pub fn agentos_media_shots_record(
  app: AppHandle, goal_id: String, node_id: String, template_key: String,
  template_version: i64, media_kind: String, shot_count: usize,
  records: Vec<MediaShotRecord>,
) -> Result<MediaShotState, String> {
  with_store(&app, |s| media_shots_record_in_store(
    s, &goal_id, &node_id, &template_key, template_version,
    &media_kind, shot_count, &records))
}

/// advance + 组装派发 prompt（上游 output + 知识库引用）。
#[tauri::command]
pub async fn agentos_dispatch_plan(
  app: AppHandle,
  goal_id: String,
  use_kb: bool,
) -> Result<Vec<DispatchItem>, String> {
  // §18 紧急停止：派发计划直接拒绝
  with_store(&app, |s| super::round14::kill_switch_enforce(s))?;
  // 第十六轮：错误预算耗尽冻结新派发（启用时）
  with_store(&app, |s| {
    super::round16::error_budget_freeze_enforce(s)
  })?;
  let dispatched = super::agentos_advance(app.clone(), goal_id.clone())?;
  let goal_template: String = with_store(&app, |s| {
    Ok(s.conn.query_row("SELECT template FROM goals WHERE id=?1",
      params![goal_id], |r| r.get::<_, String>(0)).unwrap_or_default())
  })?;
  let mut items = vec![];
  for node in dispatched {
    // classify/extract 目标节点：规则模式后端确定性求值（不派账号），
    // 结果写目标变量总线 + trace；classify account 模式才派发账号。
    let cfg: serde_json::Value =
      serde_json::from_str(&node.prompt).unwrap_or_default();
    let account_classify = node.kind == "classify"
      && cfg["mode"].as_str() == Some("account");
    if (node.kind == "classify" || node.kind == "extract") && !account_classify {
      let started = super::store::now_ms();
      let result = with_store(&app, |s| {
        let all = super::load_nodes(s, &goal_id)?;
        let goal_input: String = s.conn.query_row(
          "SELECT input FROM goals WHERE id=?1", params![goal_id],
          |r| r.get(0)).unwrap_or_default();
        let mut input = goal_input;
        for dep_id in &node.depends_on {
          if let Some(dep) = all.iter().find(|n| &n.id == dep_id) {
            if !dep.output.trim().is_empty() {
              input.push_str(&format!("\n{}", dep.output));
            }
          }
        }
        let out = if node.kind == "classify" {
          super::canvas::classify_text(&node.prompt, &input)?.to_string()
        } else {
          super::canvas::extract_params(&node.prompt, &input)?.to_string()
        };
        // 写回目标变量总线
        let mut vars: std::collections::HashMap<String, String> = s.conn
          .query_row("SELECT value FROM agentos_settings WHERE key=?1",
            params![format!("goal_vars:{goal_id}")], |r| r.get::<_, String>(0))
          .ok().and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default();
        let default_var = if node.kind == "classify" { "category" } else { "params" };
        let out_var = cfg["outputVar"].as_str().unwrap_or(default_var);
        let out_value = if node.kind == "classify" {
          super::canvas::classify_category(&out)
        } else {
          out.clone()
        };
        // outputVar 带作用域前缀（user:/app:/temp:）时写对应层
        if out_var.contains(':') {
          super::round7::scoped_var_set_in_store(s, &goal_id, out_var, &out_value)?;
        } else {
          vars.insert(out_var.into(), out_value);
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
          params![format!("goal_vars:{goal_id}"),
                  serde_json::to_string(&vars).unwrap()])
          .map_err(|e| e.to_string())?;
        s.conn.execute(
          "UPDATE task_nodes SET status='done', output=?1 WHERE id=?2",
          params![out, node.id]).map_err(|e| e.to_string())?;
        s.append_event(&goal_id, "node.done", &out)?;
        super::enhance::trace_insert(s, "goal", &goal_id, &node.id,
          &node.title, &node.kind, "done", started,
          super::store::now_ms(), &input, &out, node.retries, "")?;
        Ok::<(), String>(())
      });
      if let Err(e) = result {
        let _ = with_store(&app, |s| {
          s.conn.execute(
            "UPDATE task_nodes SET status='failed', output=?1 WHERE id=?2",
            params![e, node.id]).map_err(|x| x.to_string())?;
          s.append_event(&goal_id, "node.failed", &e)?;
          super::enhance::trace_insert(s, "goal", &goal_id, &node.id,
            &node.title, &node.kind, "failed", started,
            super::store::now_ms(), "", "", node.retries, &e)?;
          Ok::<(), String>(())
        });
        return Err(format!("节点「{}」确定性求值失败：{e}", node.title));
      }
      continue;
    }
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
    let node_config = if matches!(node.kind.as_str(), "classify" | "extract") {
      node.prompt.clone()
    } else { String::new() };
    let node_prompt = if account_classify {
      let cats: Vec<String> = cfg["categories"].as_array().map(|a| a.iter()
        .filter_map(|c| c["name"].as_str().map(|s| s.to_string())).collect())
        .unwrap_or_default();
      format!("请把下面的问题分到以下类别之一，只输出 JSON {{\"category\":\"类别名\"}}。类别：{}",
        cats.join("/"))
    } else { node.prompt.clone() };
    // 第十四轮 Transcript 通道：派发登记 user 消息（启用时）
    let _ = with_store(&app, |s| {
      super::round14::transcript_append_in_store(
        s, &goal_id, &node.id, "user", &node_prompt).map(|_| ())
    });
    let media_kind = media_kind_for(&goal_template, &node.kind, &node.title);
    // 镜头数：优先分镜/剧本节点产出，其次全部节点产出
    let shot_count = with_store(&app, |s| {
      let all = super::load_nodes(s, &goal_id)?;
      let mut best = 0usize;
      for n in &all {
        if n.title.contains("分镜") || n.title.contains("剧本") {
          best = best.max(parse_shot_count(&n.output));
        }
      }
      if best == 0 {
        for n in &all { best = best.max(parse_shot_count(&n.output)); }
      }
      Ok(best)
    }).unwrap_or(0);
    let vars_for_range = with_store(&app, |s| {
      Ok(super::round7::merged_vars(s, &goal_id))
    }).unwrap_or_default();
    let range_count = vars_for_range.get("shot_range")
      .map(|v| shot_range_count(v)).unwrap_or(0);
    let expected_count = expected_media_count(media_kind, shot_count, range_count);
    let template_version = with_store(&app, |s| {
      Ok(super::patterns::template_version(s, &goal_template))
    }).unwrap_or(0);
    items.push(DispatchItem {
      expected_media_count: expected_count,
      shot_count,
      template_key: goal_template.clone(),
      template_version,
      media_kind: media_kind.to_string(),
      node_id: node.id,
      title: node.title,
      kind: node.kind,
      provider_id: node.provider_id,
      account_uuid: node.account_uuid,
      config: node_config,
      prompt: {
        // 状态作用域合并：temp>session>user>app，{{user:x}} 亦可引用
        let vars = with_store(&app, |s| {
          Ok(super::round7::merged_vars(s, &goal_id))
        }).unwrap_or_default();
        // 第十轮：规格锚点每轮重注入防漂移 + Magentic 双账本摘要
        let anchors = with_store(&app, |s| {
          Ok(format!("{}{}",
            super::round10::spec_anchor_context(s, &goal_id),
            super::round10::magentic_context(s, &goal_id)))
        }).unwrap_or_default();
        // 镜头范围变量 shot_range（目标变量，可改，如 "1-6"/"3"）；
        // 未设置默认覆盖分镜全部镜头（Build #25 固定1-6漏镜头7/8）。
        let shot_range = vars.get("shot_range").map(|v| v.trim().to_string())
          .filter(|v| !v.is_empty())
          .unwrap_or_else(|| if shot_count > 0 {
            format!("1-{shot_count}")
          } else { "全部分镜镜头（按分镜表实际镜头数）".into() });
        let video_instruction = format!(
          "\n\n【媒体生成·逐镜头】本次生成镜头范围：镜头 {shot_range}。\
           请按分镜表逐镜头生成视频（不要只给提示词或分镜文字）：\
           范围内每个镜头各生成一段，逐段标注「镜头N」并给出视频链接或以视频附件返回；\
           必须另给 1 条按顺序拼接的完整成片（拼接成片为必需产物，不得以分段代替；确实无法拼接须明确说明原因，该节点将被判未完成）。\
           上游选定关键帧（如镜头 7 候选）只作商品外观/画风锚点参考，\
           不得只复用该镜头、不得跳过范围内镜头；每段商品清晰、竖屏 9:16、\
           镜头运动与口播节奏匹配。每段时长不得短于对应口播句时长+0.5 秒尾帧，\
           禁止硬剪截断尾音；每段必须带逐句字幕（烧录或字幕轨，与剧本原文一致\
           并与口播对齐），无字幕视为未完成；商品部件颜色（盖/身/logo/配件）\
           全程与资产锁一致，不得中途变色。缺某镜头关键帧时按分镜提示词补生成该镜头画面再动起来，并注明。产出视频数量须为范围内镜头段数+1条拼接成片，数量不足将被判失败重试。");
        let media_instruction = match media_kind {
          "image" => format!("\n\n【媒体生成】请直接生成图片（不要只给提示词或文字描述），\
                      生成后给出图片链接或以图片附件返回；覆盖分镜全部{}镜头、每镜头至少 2 张候选，\
                      共至少 {} 张，逐张标注镜头号；数量不足将被判失败重试。\
                      商品部件颜色/材质逐项与资产锁一致，任一部件变色即废图重出。",
                      if shot_count > 0 { shot_count.to_string() } else { " ".into() },
                      if expected_count > 0 { expected_count.to_string() } else { "镜头数×2".into() }),
          "video" => video_instruction,
          _ => String::new(),
        };
        let commerce_constraint = if goal_template == "commerce_video" {
          format!("\n\n{}", super::patterns::COMMERCE_NO_FABRICATION)
        } else { String::new() };
        // v4 商品资产实体锁：商品信息（目标 input）自动挂每个下游节点，
        // 保选品→剧本→出图→视频全程商品/卖点/合规一致，不靠对话记忆。
        let asset_lock = if goal_template == "commerce_video" {
          let input: String = with_store(&app, |s| {
            Ok(s.conn.query_row("SELECT input FROM goals WHERE id=?1",
              params![goal_id], |r| r.get::<_, String>(0)).unwrap_or_default())
          }).unwrap_or_default();
          if input.trim().is_empty() { String::new() } else {
            format!("\n\n【商品资产锁·全程一致】\n{}\n以上商品信息为唯一事实源：外观/卖点/价格/合规红线每步保持一致，未知标待确认不得编造。商品部件颜色/材质（盖、身、logo、配件）逐项锁定，出图与视频每镜复用同一清单，任一部件变色即废图/废段重做。以 @Product 句柄指代该商品：每镜头提示词自包含重述包装/颜色/logo 位置/手持方式，相邻镜头按 continuity_ledger 衔接；一镜头一运镜、≤2 动作、状态变化切镜。", input.trim())
          }
        } else { String::new() };
        super::canvas::substitute_vars(
          &format!("{}{}{}{}{}{}{}", anchors, node_prompt, upstream, kb,
                   media_instruction, commerce_constraint, asset_lock), &vars)
      },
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
    // token 优先入凭据库，普通配置只留 credential: 引用
    let stored = if super::round5::vault_unlocked() {
      super::round5::credential_store_in(s, "webhook_token", "webhook", &token)?
    } else if super::round5::vault_initialized(s) {
      return Err("凭据库已启用但未解锁：先解锁再保存 webhook token（不落明文）".into());
    } else {
      token.clone()
    };
    setting_set(s, "webhook_token", &stored)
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
    let raw_token = setting_get(s, "webhook_token").unwrap_or_default();
    let token = super::round5::resolve_secret_value(s, &raw_token)
      .map_err(|_| "webhook token 在凭据库中，先解锁凭据库再启动监听".to_string())?;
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
  let app_hook = app.clone();
  tauri::async_runtime::spawn(async move {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    while WEBHOOK_RUNNING.load(Ordering::SeqCst) {
      let Ok((mut sock, _)) = listener.accept().await else { continue };
      let token = token.clone();
      let db_path = db_path.clone();
      let app_hook = app_hook.clone();
      #[cfg(test)]
      let _ = &app_hook; // test 构建不 emit 事件，避免 unused 警告
      tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        let n = sock.read(&mut buf).await.unwrap_or(0);
        let req = String::from_utf8_lossy(&buf[..n]).to_string();
        let (status, body) = handle_webhook(&req, &token, &db_path);
        if status >= 400 {
          // 触发失败：记 trigger_logs 并发事件，前端收到后弹系统通知
          if let Ok(s) = Store::open(&db_path) {
            let _ = s.conn.execute(
              "INSERT INTO trigger_logs VALUES(?1,'webhook',?2,0,?3)",
              params![uuid::Uuid::new_v4().to_string(),
                      format!("HTTP {status}: {body}").chars().take(500).collect::<String>(),
                      now_ms()]);
          }
          #[cfg(not(test))]
          {
            use tauri::Emitter;
            let _ = app_hook.emit("agentos-failure",
              serde_json::json!({"title": "AgentOS 触发失败",
                "detail": format!("Webhook HTTP {status}: {body}")}));
          }
        }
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
  // MCP 出站端点：开关+发布 token 哈希校验在 round5 内完成
  if first.starts_with("POST /mcp") {
    let presented = req.lines()
      .find(|l| l.to_lowercase().starts_with("x-agentos-token:"))
      .map(|l| l.split(':').nth(1).unwrap_or("").trim().to_string())
      .or_else(|| first.split("token=").nth(1)
        .map(|v| v.split(|c| c == ' ' || c == '&').next().unwrap_or("").to_string()))
      .unwrap_or_default();
    let body = req.split("\r\n\r\n").nth(1).unwrap_or("");
    return match Store::open(db_path) {
      Ok(s) => super::round5::handle_mcp_rpc(&s, body, &presented),
      Err(e) => (500, format!("{{\"error\":\"{}\"}}", e.replace('"', "'"))),
    };
  }
  // A2A 出站端点：Agent Card 公开发现（发布开关控制），RPC 自带 token 校验
  if first.starts_with("GET /.well-known/agent-card.json")
    || first.starts_with("GET /.well-known/agent.json")
  {
    return match Store::open(db_path) {
      Ok(s) => super::round6::handle_a2a_card(&s),
      Err(e) => (500, format!("{{\"error\":\"{}\"}}", e.replace('"', "'"))),
    };
  }
  if first.starts_with("POST /a2a") {
    let presented = req.lines()
      .find(|l| l.to_lowercase().starts_with("authorization:"))
      .map(|l| l.split(':').nth(1).unwrap_or("").trim()
        .trim_start_matches("Bearer ").trim_start_matches("bearer ")
        .to_string())
      .or_else(|| req.lines()
        .find(|l| l.to_lowercase().starts_with("x-agentos-token:"))
        .map(|l| l.split(':').nth(1).unwrap_or("").trim().to_string()))
      .unwrap_or_default();
    let body = req.split("\r\n\r\n").nth(1).unwrap_or("");
    return match Store::open(db_path) {
      Ok(s) => super::round6::handle_a2a_rpc(&s, body, &presented),
      Err(e) => (500, format!("{{\"error\":\"{}\"}}", e.replace('"', "'"))),
    };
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
  // API 服务化（借鉴 Dify/n8n 把工作流发布为 API）：只读查询端点
  if first.starts_with("GET /goals") {
    return match Store::open(db_path).and_then(|s| {
      let mut stmt = s.conn.prepare(
        "SELECT id,title,template,status,budget_limit,budget_spent FROM goals ORDER BY created_at_ms DESC LIMIT 100",
      ).map_err(|e| e.to_string())?;
      let rows = stmt.query_map([], |r| {
        Ok(serde_json::json!({"id": r.get::<_, String>(0)?, "title": r.get::<_, String>(1)?,
          "template": r.get::<_, String>(2)?, "status": r.get::<_, String>(3)?,
          "budgetLimit": r.get::<_, f64>(4)?, "budgetSpent": r.get::<_, f64>(5)?}))
      }).map_err(|e| e.to_string())?;
      rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
    }) {
      Ok(goals) => (200, serde_json::json!({"goals": goals}).to_string()),
      Err(e) => (500, format!("{{\"error\":\"{}\"}}", e.replace('"', "'"))),
    };
  }
  if first.starts_with("GET /goal") {
    let id = first.split("id=").nth(1)
      .map(|v| v.split(|c| c == ' ' || c == '&').next().unwrap_or(""))
      .unwrap_or("");
    if id.is_empty() {
      return (400, "{\"error\":\"missing id\"}".into());
    }
    return match Store::open(db_path).and_then(|s| {
      let goal = s.conn.query_row(
        "SELECT id,title,template,status FROM goals WHERE id=?1", params![id],
        |r| Ok(serde_json::json!({"id": r.get::<_, String>(0)?,
          "title": r.get::<_, String>(1)?, "template": r.get::<_, String>(2)?,
          "status": r.get::<_, String>(3)?})),
      ).map_err(|_| "goal not found".to_string())?;
      let mut stmt = s.conn.prepare(
        "SELECT title,kind,status,output FROM task_nodes WHERE goal_id=?1",
      ).map_err(|e| e.to_string())?;
      let nodes: Vec<serde_json::Value> = stmt.query_map(params![id], |r| {
        Ok(serde_json::json!({"title": r.get::<_, String>(0)?, "kind": r.get::<_, String>(1)?,
          "status": r.get::<_, String>(2)?,
          "output": r.get::<_, String>(3)?.chars().take(2000).collect::<String>()}))
      }).map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?;
      Ok(serde_json::json!({"goal": goal, "nodes": nodes}).to_string())
    }) {
      Ok(body) => (200, body),
      Err(e) => (404, format!("{{\"error\":\"{}\"}}", e.replace('"', "'"))),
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
  fn media_kind_for_new_and_legacy_commerce_nodes() {
    assert_eq!(media_kind_for("commerce_video", "media_image", "素材/关键帧出图"), "image");
    assert_eq!(media_kind_for("commerce_video", "media_video", "图生视频"), "video");
    // 旧目标 kind=task 按标题识别
    assert_eq!(media_kind_for("commerce_video", "task", "素材/关键帧出图"), "image");
    assert_eq!(media_kind_for("commerce_video", "task", "图生视频"), "video");
    assert_eq!(media_kind_for("commerce_video", "task", "带货剧本"), "");
    assert_eq!(media_kind_for("research", "task", "图生视频"), "");
    assert_eq!(media_kind_for("peer", "task", "执行分析"), "");
  }

  #[test]
  fn shot_count_and_expected_media() {
    assert_eq!(parse_shot_count("分镜45秒8镜 镜头1 镜头8"), 8);
    assert_eq!(parse_shot_count("共6个镜头"), 6);
    assert_eq!(parse_shot_count("无镜头信息"), 0);
    assert_eq!(parse_shot_count("8镜头框架，镜头2-6口播待确认"), 8);
    assert_eq!(parse_shot_count("共八个镜头"), 8);
    assert_eq!(parse_shot_count("镜头1-8 逐镜生成"), 8);
    assert_eq!(shot_range_count("1-6"), 6);
    assert_eq!(shot_range_count("3"), 1);
    assert_eq!(expected_media_count("image", 8, 0), 16);
    assert_eq!(expected_media_count("video", 8, 0), 9);
    assert_eq!(expected_media_count("video", 8, 6), 7);
    assert_eq!(expected_media_count("", 8, 0), 0);
  }

  #[test]
  fn media_shots_idempotent_resume_state() {
    let dir = std::env::temp_dir()
      .join(format!("agentos-test-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let s = Store::open(&dir.join("agentos.db")).unwrap();
    let rec = |shot: usize, refs: &[&str]| MediaShotRecord {
      shot, refs: refs.iter().map(|r| r.to_string()).collect(),
    };
    // 首轮只回镜头 1 两候选 + 镜头 2 一候选（部分完成不算完成）
    let st = media_shots_record_in_store(&s, "g1", "n1", "commerce_video",
      6, "image", 4, &[rec(1, &["cache:a.png", "cache:b.png"]),
                        rec(2, &["cache:c.png"])]).unwrap();
    assert_eq!(st.done_shots, vec![1]);
    assert_eq!(st.missing_shots, vec![2, 3, 4]);
    assert_eq!(st.total_refs, 3);
    // recovery pass：同键读回，重复落账同引用不重复计数（幂等）
    let st = media_shots_record_in_store(&s, "g1", "n1", "commerce_video",
      6, "image", 4, &[rec(1, &["cache:a.png", "cache:b.png"]),
                        rec(2, &["cache:d.png"])]).unwrap();
    assert_eq!(st.done_shots, vec![1, 2]);
    assert_eq!(st.total_refs, 4);
    assert_eq!(st.shots.iter().find(|x| x.shot == 1).unwrap()
      .candidate_count, 2);
    // 模板升版键变化：旧状态不命中，全部镜头待补
    let st = media_shots_state_in_store(&s, "g1", "n1", "commerce_video",
      7, "image", 4).unwrap();
    assert_eq!(st.missing_shots, vec![1, 2, 3, 4]);
    assert_eq!(st.total_refs, 0);
    // 幂等键确定性：同参同键，镜头/版本不同键不同
    assert_eq!(media_shot_key("g1", "n1", "commerce_video", 6, "image", 1),
               media_shot_key("g1", "n1", "commerce_video", 6, "image", 1));
    assert_ne!(media_shot_key("g1", "n1", "commerce_video", 6, "image", 1),
               media_shot_key("g1", "n1", "commerce_video", 6, "image", 2));
    // 视频：镜头 0=拼接成片，单独跟踪
    let st = media_shots_record_in_store(&s, "g1", "n2", "commerce_video",
      6, "video", 2, &[rec(1, &["cache:1.mp4"]), rec(2, &["cache:2.mp4"])]).unwrap();
    assert_eq!(st.done_shots, vec![1, 2]);
    assert!(!st.splice_done);
    let st = media_shots_record_in_store(&s, "g1", "n2", "commerce_video",
      6, "video", 2, &[rec(0, &["cache:full.mp4"])]).unwrap();
    assert!(st.splice_done);
    assert_eq!(st.total_refs, 3);
    // 越界镜头/图拼接明确报错，不静默落账
    assert!(media_shots_record_in_store(&s, "g1", "n1", "commerce_video",
      6, "image", 4, &[rec(5, &["cache:x.png"])]).is_err());
    assert!(media_shots_record_in_store(&s, "g1", "n1", "commerce_video",
      6, "image", 4, &[rec(0, &["cache:x.png"])]).is_err());
    let _ = std::fs::remove_dir_all(&dir);
  }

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
    let (status, body) = handle_webhook(
      "GET /goals HTTP/1.1\r\nX-AgentOS-Token: secret", "secret", &db);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("测试"));
    let (status, _) = handle_webhook(
      "GET /goal?id=nope HTTP/1.1\r\nX-AgentOS-Token: secret", "secret", &db);
    assert_eq!(status, 404);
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
