//! 编码智能体形态：借鉴 can1357/oh-my-pi（MIT，用户指定来源；
//! https://github.com/can1357/oh-my-pi，只借功能形态不复制代码）。
//! 结合已有派发/工具/记忆/审查落地：代码执行内核回调工具、LSP 接入
//! 每次写入、真实调试器 DAP 会话登记、流式规则中断注入重试、一等
//! 子智能体隔离 worktree+类型化结果+Agent Hub、advisor 第二模型每轮
//! 审查、collab 链接协作、web_search 到 read 结构化 markdown、代码
//! 审查 P0-P3 裁决、hashline 内容哈希编辑、GitHub 即文件系统 URI、
//! agent 自策展记忆 retain/learn/recall、ACP 编辑器驱动、兼容
//! AGENTS.md/skills/MCP、原子提交拆分。本地实现：真实 LSP/DAP 进程、
//! 内核执行、浏览器与编辑器连接由桌面壳/外部工具承担（边界明示），
//! 本模块做登记、校验、拼装与判定，不假装已执行。
use super::store::{now_ms, Store};
use super::with_store;
use rusqlite::params;
use sha2::{Digest, Sha256};
use tauri::{AppHandle, Manager};

pub fn ensure_tables(s: &Store) -> Result<(), String> {
  s.conn.execute_batch(
    "CREATE TABLE IF NOT EXISTS omp_kernels(
       id TEXT PRIMARY KEY, lang TEXT, status TEXT, cells INTEGER,
       created_at_ms INTEGER);
     CREATE TABLE IF NOT EXISTS omp_callbacks(
       id TEXT PRIMARY KEY, kernel_id TEXT, tool TEXT, args TEXT,
       status TEXT, result TEXT, created_at_ms INTEGER);
     CREATE TABLE IF NOT EXISTS omp_lsp(
       id TEXT PRIMARY KEY, file TEXT, diagnostics TEXT, errors INTEGER,
       created_at_ms INTEGER);
     CREATE TABLE IF NOT EXISTS omp_dap(
       id TEXT PRIMARY KEY, adapter TEXT, target TEXT, breakpoints TEXT,
       status TEXT, log TEXT, created_at_ms INTEGER);
     CREATE TABLE IF NOT EXISTS omp_rules(
       id TEXT PRIMARY KEY, pattern TEXT, inject TEXT, hits INTEGER,
       created_at_ms INTEGER);
     CREATE TABLE IF NOT EXISTS omp_subagents(
       id TEXT PRIMARY KEY, role TEXT, task TEXT, worktree TEXT,
       schema_keys TEXT, status TEXT, result TEXT, created_at_ms INTEGER);
     CREATE TABLE IF NOT EXISTS omp_advisor(
       id TEXT PRIMARY KEY, turn TEXT, verdict TEXT, note TEXT,
       created_at_ms INTEGER);
     CREATE TABLE IF NOT EXISTS omp_collab(
       id TEXT PRIMARY KEY, token TEXT, mode TEXT, status TEXT,
       created_at_ms INTEGER);
     CREATE TABLE IF NOT EXISTS omp_reviews(
       id TEXT PRIMARY KEY, target TEXT, findings TEXT, verdict TEXT,
       created_at_ms INTEGER);
     CREATE TABLE IF NOT EXISTS omp_memory(
       id TEXT PRIMARY KEY, kind TEXT, text TEXT, tags TEXT,
       created_at_ms INTEGER);
     CREATE TABLE IF NOT EXISTS omp_acp(
       id TEXT PRIMARY KEY, editor TEXT, status TEXT, compat TEXT,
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

fn hash8(text: &str) -> String {
  let mut h = Sha256::new();
  h.update(text.as_bytes());
  format!("{:x}", h.finalize())[..8].to_string()
}

/// 代码执行内核：登记持久内核会话；内核回调工具请求入队待宿主执行。
#[tauri::command]
pub fn agentos_omp_kernel_manage(app: AppHandle, action: String,
  lang: String, kernel_id: String, tool: String, args: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    ensure_tables(s)?;
    match action.as_str() {
      "start" => {
        if !matches!(lang.as_str(), "python" | "bun" | "node") {
          return Err("lang 须为 python/bun/node".into());
        }
        let id = uuid::Uuid::new_v4().to_string();
        s.conn.execute("INSERT INTO omp_kernels VALUES(?1,?2,'ready',0,?3)",
          params![id, lang, now_ms()]).map_err(|e| e.to_string())?;
        Ok(serde_json::json!({ "id": id,
          "note": format!("{lang} 内核已登记（真实进程由桌面壳启动），回调工具请求用 callback 入队") }))
      }
      "callback" => {
        if tool.trim().is_empty() { return Err("tool 不能为空".into()); }
        let id = uuid::Uuid::new_v4().to_string();
        s.conn.execute(
          "INSERT INTO omp_callbacks VALUES(?1,?2,?3,?4,'pending','',?5)",
          params![id, kernel_id, tool.trim(), args, now_ms()])
          .map_err(|e| e.to_string())?;
        s.conn.execute(
          "UPDATE omp_kernels SET cells=cells+1 WHERE id=?1",
          params![kernel_id]).map_err(|e| e.to_string())?;
        Ok(serde_json::json!({ "id": id,
          "note": format!("内核回调工具 {} 已入队，宿主执行后 resolve 回填", tool.trim()) }))
      }
      "resolve" => {
        let n = s.conn.execute(
          "UPDATE omp_callbacks SET status='done', result=?2 WHERE id=?1",
          params![kernel_id, args]).map_err(|e| e.to_string())?;
        Ok(serde_json::json!({ "updated": n,
          "note": if n > 0 { "回调结果已回填内核" } else { "未找到回调请求" } }))
      }
      "list" => Ok(serde_json::json!({
        "kernels": rows(s, "SELECT * FROM omp_kernels ORDER BY created_at_ms DESC LIMIT 20", &[])?,
        "callbacks": rows(s, "SELECT * FROM omp_callbacks ORDER BY created_at_ms DESC LIMIT 20", &[])?,
        "note": "内核与回调队列" })),
      _ => Err("action 须为 start/callback/resolve/list".into()),
    }
  })
}

/// LSP 接入每次写入：写入后登记诊断，重命名计划校验引用更新清单。
#[tauri::command]
pub fn agentos_omp_lsp_manage(app: AppHandle, action: String,
  file: String, diagnostics: String, errors: i64)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    ensure_tables(s)?;
    match action.as_str() {
      "write_check" => {
        if file.trim().is_empty() { return Err("file 不能为空".into()); }
        let id = uuid::Uuid::new_v4().to_string();
        s.conn.execute("INSERT INTO omp_lsp VALUES(?1,?2,?3,?4,?5)",
          params![id, file.trim(), diagnostics, errors.max(0), now_ms()])
          .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({ "id": id, "errors": errors.max(0),
          "note": if errors > 0 {
            format!("写入 {} 后 LSP 诊断 {} 个错误，先修复再继续", file.trim(), errors)
          } else { format!("写入 {} 后 LSP 诊断干净", file.trim()) } }))
      }
      "rename_plan" => Ok(serde_json::json!({
        "plan": format!("重命名 {}：经 workspace/willRenameFiles 更新 re-export/barrel/alias 引用，清单：{}", file.trim(), diagnostics),
        "note": "重命名计划已拼装，真实 LSP 由桌面壳执行" })),
      "list" => Ok(serde_json::json!({
        "items": rows(s, "SELECT * FROM omp_lsp ORDER BY created_at_ms DESC LIMIT 20", &[])?,
        "note": "LSP 写入诊断记录" })),
      _ => Err("action 须为 write_check/rename_plan/list".into()),
    }
  })
}

/// 真实调试器 DAP：会话/断点登记与步进日志。
#[tauri::command]
pub fn agentos_omp_dap_manage(app: AppHandle, action: String,
  adapter: String, target: String, breakpoints: String, session_id: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    ensure_tables(s)?;
    match action.as_str() {
      "launch" => {
        if !matches!(adapter.as_str(), "lldb" | "dlv" | "debugpy" | "gdb") {
          return Err("adapter 须为 lldb/dlv/debugpy/gdb".into());
        }
        let id = uuid::Uuid::new_v4().to_string();
        s.conn.execute(
          "INSERT INTO omp_dap VALUES(?1,?2,?3,?4,'registered','',?5)",
          params![id, adapter, target, breakpoints, now_ms()])
          .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({ "id": id,
          "note": format!("DAP 会话已登记（{adapter} → {target}），真实调试器由桌面壳 attach") }))
      }
      "step" => {
        let n = s.conn.execute(
          "UPDATE omp_dap SET log=log||?2||char(10) WHERE id=?1",
          params![session_id, breakpoints]).map_err(|e| e.to_string())?;
        Ok(serde_json::json!({ "updated": n, "note": "步进/帧变量已记入会话日志" }))
      }
      "list" => Ok(serde_json::json!({
        "items": rows(s, "SELECT * FROM omp_dap ORDER BY created_at_ms DESC LIMIT 20", &[])?,
        "note": "DAP 会话" })),
      _ => Err("action 须为 launch/step/list".into()),
    }
  })
}

/// 流式规则：命中模式即中断、注入规则、从同点重试（时间旅行）。
#[tauri::command]
pub fn agentos_omp_stream_rule_manage(app: AppHandle, action: String,
  pattern: String, inject: String, text: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    ensure_tables(s)?;
    match action.as_str() {
      "add" => {
        if pattern.trim().is_empty() || inject.trim().is_empty() {
          return Err("pattern/inject 不能为空".into());
        }
        let id = uuid::Uuid::new_v4().to_string();
        s.conn.execute("INSERT INTO omp_rules VALUES(?1,?2,?3,0,?4)",
          params![id, pattern.trim(), inject.trim(), now_ms()])
          .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({ "id": id, "note": "流式规则已登记（压缩后仍保留）" }))
      }
      "test" => {
        let rules = rows(s, "SELECT * FROM omp_rules", &[])?;
        for r in &rules {
          let pat = r["pattern"].as_str().unwrap_or("");
          if !pat.is_empty() && text.contains(pat) {
            s.conn.execute("UPDATE omp_rules SET hits=hits+1 WHERE id=?1",
              params![r["id"].as_str().unwrap_or("")])
              .map_err(|e| e.to_string())?;
            return Ok(serde_json::json!({ "hit": true, "pattern": pat,
              "retry_prompt": format!("【流式规则中断】输出命中「{pat}」，已中断。注入规则：{}。请从中断点按规则重试，不要重复已输出内容。", r["inject"].as_str().unwrap_or("")),
              "note": "命中规则：中断+注入+同点重试" }));
          }
        }
        Ok(serde_json::json!({ "hit": false, "note": "未命中流式规则，继续流式输出" }))
      }
      "list" => Ok(serde_json::json!({
        "items": rows(s, "SELECT * FROM omp_rules ORDER BY created_at_ms DESC LIMIT 20", &[])?,
        "note": "流式规则" })),
      _ => Err("action 须为 add/test/list".into()),
    }
  })
}

/// 一等子智能体：隔离 worktree 计划 + 类型化结果校验 + Agent Hub。
#[tauri::command]
pub fn agentos_omp_subagent_manage(app: AppHandle, action: String,
  role: String, task: String, schema_keys: String, sub_id: String,
  result: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    ensure_tables(s)?;
    match action.as_str() {
      "spawn" => {
        if role.trim().is_empty() || task.trim().is_empty() {
          return Err("role/task 不能为空".into());
        }
        let id = uuid::Uuid::new_v4().to_string();
        let worktree = format!("agentos/{}-{}", role.trim(), &id[..8]);
        s.conn.execute(
          "INSERT INTO omp_subagents VALUES(?1,?2,?3,?4,?5,'running','',?6)",
          params![id, role.trim(), task.trim(), worktree, schema_keys, now_ms()])
          .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({ "id": id, "worktree": worktree,
          "prompt": format!("你是子智能体（{}），在隔离 worktree {} 中工作。任务：{}。结果必须返回 JSON，含键：{}。", role.trim(), worktree, task.trim(), schema_keys),
          "note": "子智能体已登记，Agent Hub 可看/停" }))
      }
      "submit" => {
        let sub = rows(s, "SELECT * FROM omp_subagents WHERE id=?1",
          &[&sub_id])?;
        let Some(sub) = sub.first() else {
          return Err("子智能体不存在".into());
        };
        let keys: Vec<&str> = sub["schema_keys"].as_str().unwrap_or("")
          .split(',').map(|k| k.trim()).filter(|k| !k.is_empty()).collect();
        let parsed: serde_json::Value = serde_json::from_str(&result)
          .map_err(|_| "结果须为 JSON（类型化结果）".to_string())?;
        let missing: Vec<&&str> = keys.iter()
          .filter(|k| parsed.get(**k).is_none()).collect();
        if !missing.is_empty() {
          return Err(format!("类型化结果缺键：{missing:?}"));
        }
        s.conn.execute(
          "UPDATE omp_subagents SET status='done', result=?2 WHERE id=?1",
          params![sub_id, result]).map_err(|e| e.to_string())?;
        Ok(serde_json::json!({ "note": "类型化结果校验通过，已回填" }))
      }
      "stop" => {
        let n = s.conn.execute(
          "UPDATE omp_subagents SET status='stopped' WHERE id=?1",
          params![sub_id]).map_err(|e| e.to_string())?;
        Ok(serde_json::json!({ "updated": n, "note": "子智能体已停" }))
      }
      "hub" => Ok(serde_json::json!({
        "items": rows(s, "SELECT id,role,task,worktree,status FROM omp_subagents ORDER BY created_at_ms DESC LIMIT 30", &[])?,
        "note": "Agent Hub" })),
      _ => Err("action 须为 spawn/submit/stop/hub".into()),
    }
  })
}

/// advisor 第二模型每轮审查：拼装审查 prompt 并登记裁决。
#[tauri::command]
pub fn agentos_omp_advisor_manage(app: AppHandle, action: String,
  turn: String, verdict: String, note: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    ensure_tables(s)?;
    match action.as_str() {
      "prompt" => Ok(serde_json::json!({
        "prompt": format!("你是 advisor 第二模型，审查主智能体本轮输出，只报问题不重做：\n{turn}\n按 正确性/遗漏/风险 三项给 verdict(pass|warn|block) 与一句理由。"),
        "note": "advisor 审查 prompt 已拼装，派发给第二账号后 record 登记" })),
      "record" => {
        if !matches!(verdict.as_str(), "pass" | "warn" | "block") {
          return Err("verdict 须为 pass/warn/block".into());
        }
        let id = uuid::Uuid::new_v4().to_string();
        s.conn.execute("INSERT INTO omp_advisor VALUES(?1,?2,?3,?4,?5)",
          params![id, turn, verdict, note, now_ms()])
          .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({ "id": id,
          "note": format!("advisor 裁决 {verdict} 已登记") }))
      }
      "list" => Ok(serde_json::json!({
        "items": rows(s, "SELECT * FROM omp_advisor ORDER BY created_at_ms DESC LIMIT 20", &[])?,
        "note": "advisor 审查记录" })),
      _ => Err("action 须为 prompt/record/list".into()),
    }
  })
}

/// collab 链接协作：全控/只读令牌，本地登记可撤销。
#[tauri::command]
pub fn agentos_omp_collab_manage(app: AppHandle, action: String,
  mode: String, token: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    ensure_tables(s)?;
    match action.as_str() {
      "create" => {
        if !matches!(mode.as_str(), "full" | "view") {
          return Err("mode 须为 full/view".into());
        }
        let id = uuid::Uuid::new_v4().to_string();
        let tok = hash8(&format!("{id}{}", now_ms()))
          + &hash8(&id);
        s.conn.execute("INSERT INTO omp_collab VALUES(?1,?2,?3,'active',?4)",
          params![id, tok, mode, now_ms()]).map_err(|e| e.to_string())?;
        Ok(serde_json::json!({ "token": tok,
          "link": format!("agentos-collab://{tok}?mode={mode}"),
          "note": "协作链接已生成（本地令牌，端到端中继需外部服务）" }))
      }
      "revoke" => {
        let n = s.conn.execute(
          "UPDATE omp_collab SET status='revoked' WHERE token=?1",
          params![token]).map_err(|e| e.to_string())?;
        Ok(serde_json::json!({ "updated": n, "note": "协作链接已撤销" }))
      }
      "list" => Ok(serde_json::json!({
        "items": rows(s, "SELECT mode,status,created_at_ms FROM omp_collab ORDER BY created_at_ms DESC LIMIT 20", &[])?,
        "note": "协作链接（令牌不回显）" })),
      _ => Err("action 须为 create/revoke/list".into()),
    }
  })
}

/// web_search 到 read：把抓取内容转结构化 markdown（去标签/保标题链接）。
pub fn html_to_markdown(html: &str) -> String {
  let mut out = String::new();
  let mut rest = html;
  while let Some(start) = rest.find('<') {
    out.push_str(&rest[..start]);
    let Some(end) = rest[start..].find('>') else { break };
    let tag = rest[start + 1..start + end].trim().to_lowercase();
    let name = tag.split_whitespace().next().unwrap_or("")
      .trim_start_matches('/');
    match name {
      "h1" if !tag.starts_with('/') => out.push_str("\n# "),
      "h2" if !tag.starts_with('/') => out.push_str("\n## "),
      "h3" if !tag.starts_with('/') => out.push_str("\n### "),
      "p" | "br" | "li" | "tr" => out.push('\n'),
      "script" | "style" if !tag.starts_with('/') => {
        if let Some(close) = rest[start + end..]
          .find(&format!("</{name}>")) {
          rest = &rest[start + end + close + name.len() + 3..];
          continue;
        }
      }
      _ => {}
    }
    rest = &rest[start + end + 1..];
  }
  out.push_str(rest);
  out.lines().map(|l| l.trim()).filter(|l| !l.is_empty())
    .collect::<Vec<_>>().join("\n")
}

#[tauri::command]
pub fn agentos_omp_web_read(app: AppHandle, query: String, url: String,
  content: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    ensure_tables(s)?;
    if content.trim().is_empty() {
      return Ok(serde_json::json!({
        "search_prompt": format!("web_search: {query}"),
        "note": "先搜索得链接，再把页面内容贴回 read 转结构化 markdown" }));
    }
    let md = html_to_markdown(&content);
    Ok(serde_json::json!({
      "markdown": format!("# 来源\n{url}\n\n{md}"),
      "note": format!("已转结构化 markdown（{} 字）", md.chars().count()) }))
  })
}

/// 代码审查 P0-P3 裁决：登记发现并计算 verdict。
pub fn review_verdict(findings: &str) -> &'static str {
  if findings.contains("P0") { "block" }
  else if findings.contains("P1") { "changes_requested" }
  else if findings.contains("P2") { "approve_with_comments" }
  else { "approve" }
}

#[tauri::command]
pub fn agentos_omp_review_manage(app: AppHandle, action: String,
  target: String, findings: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    ensure_tables(s)?;
    match action.as_str() {
      "prompt" => Ok(serde_json::json!({
        "prompt": format!("审查 {target}，发现按 P0(阻断)/P1(须改)/P2(建议)/P3( nit )分级，每条给文件:行与理由，最后给 verdict。"),
        "note": "审查 prompt 已拼装" })),
      "record" => {
        let verdict = review_verdict(&findings);
        let id = uuid::Uuid::new_v4().to_string();
        s.conn.execute("INSERT INTO omp_reviews VALUES(?1,?2,?3,?4,?5)",
          params![id, target, findings, verdict, now_ms()])
          .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({ "id": id, "verdict": verdict,
          "note": format!("审查裁决 {verdict}") }))
      }
      "list" => Ok(serde_json::json!({
        "items": rows(s, "SELECT target,verdict,created_at_ms FROM omp_reviews ORDER BY created_at_ms DESC LIMIT 20", &[])?,
        "note": "审查记录" })),
      _ => Err("action 须为 prompt/record/list".into()),
    }
  })
}

/// hashline 内容哈希编辑：给每行哈希锚点，锚点过期拒绝编辑。
#[tauri::command]
pub fn agentos_omp_hashline(app: AppHandle, action: String,
  content: String, anchor: String, replacement: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    ensure_tables(s)?;
    match action.as_str() {
      "annotate" => {
        let lines: Vec<String> = content.lines().enumerate()
          .map(|(i, l)| format!("{}:{}|{}", i + 1, hash8(l), l)).collect();
        Ok(serde_json::json!({ "annotated": lines.join("\n"),
          "note": "hashline 锚点已生成，编辑时引用 行号:哈希" }))
      }
      "edit" => {
        let (ln, hash) = anchor.split_once(':')
          .ok_or("anchor 须为 行号:哈希")?;
        let ln: usize = ln.parse().map_err(|_| "行号无效")?;
        let mut lines: Vec<&str> = content.lines().collect();
        let Some(line) = lines.get(ln.wrapping_sub(1)) else {
          return Err("行号越界".into());
        };
        if hash8(line) != hash {
          return Err("锚点过期：内容已变，拒绝编辑防损坏".into());
        }
        lines[ln - 1] = &replacement;
        Ok(serde_json::json!({ "content": lines.join("\n"),
          "note": format!("第 {ln} 行已按哈希锚点编辑") }))
      }
      _ => Err("action 须为 annotate/edit".into()),
    }
  })
}

/// GitHub 即文件系统：pr:// issue:// agent:// skill:// URI 解析。
#[tauri::command]
pub fn agentos_omp_ghfs(app: AppHandle, uri: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    ensure_tables(s)?;
    let (scheme, rest) = uri.split_once("://")
      .ok_or("URI 须为 scheme://path")?;
    let plan = match scheme {
      "pr" => format!("读取 PR {rest}：拉取 diff/评论/检查状态，作为文件内容注入上下文"),
      "issue" => format!("读取 Issue {rest}：拉取正文/评论/标签"),
      "agent" => format!("读取子智能体 {rest} 的类型化结果（Agent Hub）"),
      "skill" => format!("读取技能 {rest} 的 SKILL.md（渐进披露）"),
      "conflict" => format!("读取冲突 {rest} 的三方内容待裁决"),
      _ => return Err("scheme 须为 pr/issue/agent/skill/conflict".into()),
    };
    Ok(serde_json::json!({ "scheme": scheme, "plan": plan,
      "note": "URI 已解析，真实拉取经 GitHub 连接器/本地登记" }))
  })
}

/// agent 自策展记忆：retain/learn/recall。
#[tauri::command]
pub fn agentos_omp_memory_manage(app: AppHandle, action: String,
  text: String, tags: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    ensure_tables(s)?;
    match action.as_str() {
      "retain" | "learn" => {
        if text.trim().is_empty() { return Err("text 不能为空".into()); }
        let id = uuid::Uuid::new_v4().to_string();
        s.conn.execute("INSERT INTO omp_memory VALUES(?1,?2,?3,?4,?5)",
          params![id, action, text.trim(), tags, now_ms()])
          .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({ "id": id,
          "note": if action == "retain" { "已 retain 记忆" } else { "已 learn 教训" } }))
      }
      "recall" => {
        let items = rows(s,
          "SELECT kind,text,tags FROM omp_memory \
           WHERE text LIKE ?1 OR tags LIKE ?1 \
           ORDER BY created_at_ms DESC LIMIT 20",
          &[&format!("%{}%", text.trim())])?;
        Ok(serde_json::json!({ "items": items,
          "note": format!("recall 命中 {} 条", items.len()) }))
      }
      _ => Err("action 须为 retain/learn/recall".into()),
    }
  })
}

/// ACP 编辑器驱动 + 兼容 AGENTS.md/skills/MCP 清单核查。
#[tauri::command]
pub fn agentos_omp_acp_manage(app: AppHandle, action: String,
  editor: String, compat: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    ensure_tables(s)?;
    match action.as_str() {
      "connect" => {
        let id = uuid::Uuid::new_v4().to_string();
        s.conn.execute(
          "INSERT INTO omp_acp VALUES(?1,?2,'registered',?3,?4)",
          params![id, editor, compat, now_ms()])
          .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({ "id": id,
          "note": format!("ACP 会话已登记（{editor}），真实编辑器连接由桌面壳承担") }))
      }
      "compat_check" => {
        let want = ["AGENTS.md", "skills", "MCP"];
        let missing: Vec<&&str> = want.iter()
          .filter(|w| !compat.contains(**w)).collect();
        Ok(serde_json::json!({ "missing": missing,
          "note": if missing.is_empty() {
            "兼容清单齐全：AGENTS.md/skills/MCP".to_string()
          } else { format!("兼容缺项：{missing:?}") } }))
      }
      "list" => Ok(serde_json::json!({
        "items": rows(s, "SELECT * FROM omp_acp ORDER BY created_at_ms DESC LIMIT 20", &[])?,
        "note": "ACP 会话" })),
      _ => Err("action 须为 connect/compat_check/list".into()),
    }
  })
}

/// 原子提交拆分：按目录分组文件，建议依赖序提交与校验消息。
#[tauri::command]
pub fn agentos_omp_commit_plan(app: AppHandle, files: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    ensure_tables(s)?;
    let mut groups: std::collections::BTreeMap<String, Vec<String>> =
      Default::default();
    for f in files.lines().map(|l| l.trim()).filter(|l| !l.is_empty()) {
      let dir = f.rsplit_once('/').map(|(d, _)| d).unwrap_or(".");
      groups.entry(dir.to_string()).or_default().push(f.to_string());
    }
    let plan: Vec<String> = groups.iter().enumerate()
      .map(|(i, (d, fs))| format!("提交{} [{}] {} 个文件: {}",
        i + 1, d, fs.len(), fs.join(", "))).collect();
    Ok(serde_json::json!({ "plan": plan,
      "note": format!("拆为 {} 个原子提交，消息须含类型与范围并校验", plan.len()) }))
  })
}

#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn omp_html_and_review() {
    let md = html_to_markdown(
      "<h1>Title</h1><p>Hello <b>world</b></p><script>x()</script>");
    assert!(md.contains("# Title") && md.contains("Hello world"));
    assert!(!md.contains("x()"));
    assert_eq!(review_verdict("P0 crash"), "block");
    assert_eq!(review_verdict("P2 nit"), "approve_with_comments");
    assert_eq!(review_verdict("clean"), "approve");
    assert_eq!(hash8("abc").len(), 8);
  }
}
