//! 第九轮（2026-12-24，§13 调研后挑选）：PII 中间件、工具搜索/延迟
//! 发现、耐久审批门+幂等键。只借功能形态（LangChain PIIMiddleware /
//! ToolSearchMiddleware、Temporal/Trigger.dev 耐久审批与幂等），
//! 不复制外部代码；新命令同步 lib.rs/build.rs/capabilities 三处。
use super::round5::sha256_hex;
use super::store::{now_ms, Store};
use super::with_store;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use tauri::AppHandle;

fn goal_exists(s: &Store, goal_id: &str) -> Result<(), String> {
  let n: i64 = s.conn.query_row(
    "SELECT COUNT(*) FROM goals WHERE id=?1", params![goal_id], |r| r.get(0),
  ).map_err(|e| e.to_string())?;
  if n == 0 { return Err("目标不存在（先选择目标）".into()); }
  Ok(())
}

// ---------- 1. PII 中间件（LangChain PIIMiddleware 形态） ----------
// 输入（派发 prompt）/输出（账号回复落库前）两段检测，策略
// redact/mask/hash/block；类型 email/phone/credit_card/ip/mac/
// api_key/cn_id。检测为确定性扫描（银行卡 Luhn、身份证校验位），
// 不依赖外部模型；命中样本只回掩码，不回原文。

pub const PII_TYPES: [&str; 7] = ["email", "phone", "credit_card", "ip",
  "mac", "api_key", "cn_id"];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PiiPolicy {
  pub enabled: bool,
  /// redact|mask|hash|block
  pub strategy: String,
  pub types: Vec<String>,
  pub apply_input: bool,
  pub apply_output: bool,
}

impl Default for PiiPolicy {
  fn default() -> Self {
    PiiPolicy {
      enabled: false, strategy: "redact".into(),
      types: PII_TYPES.iter().map(|t| t.to_string()).collect(),
      apply_input: true, apply_output: true,
    }
  }
}

pub fn normalize_pii_policy(p: &PiiPolicy) -> Result<PiiPolicy, String> {
  if !matches!(p.strategy.as_str(), "redact" | "mask" | "hash" | "block") {
    return Err(format!(
      "PII strategy 只能是 redact/mask/hash/block，收到 {}", p.strategy));
  }
  for t in &p.types {
    if !PII_TYPES.contains(&t.as_str()) {
      return Err(format!("未知 PII 类型 {t}（可选 {}）", PII_TYPES.join("/")));
    }
  }
  Ok(p.clone())
}

fn pii_policy_in_store(s: &Store, goal_id: &str) -> PiiPolicy {
  super::extra::setting_get(s, &format!("pii_policy:{goal_id}"))
    .and_then(|v| serde_json::from_str(&v).ok())
    .unwrap_or_default()
}

#[derive(Debug, Clone)]
pub struct PiiMatch {
  pub kind: String,
  pub start: usize, // char index
  pub end: usize,
  pub text: String,
}

fn luhn_ok(digits: &str) -> bool {
  let mut sum = 0u32;
  for (i, c) in digits.chars().rev().enumerate() {
    let mut d = c.to_digit(10).unwrap_or(0);
    if i % 2 == 1 {
      d *= 2;
      if d > 9 { d -= 9; }
    }
    sum += d;
  }
  !digits.is_empty() && sum % 10 == 0
}

fn cn_id_ok(text: &str) -> bool {
  let chars: Vec<char> = text.chars().collect();
  if chars.len() != 18 || !chars[..17].iter().all(|c| c.is_ascii_digit()) {
    return false;
  }
  const W: [u32; 17] = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
  const CODES: [char; 11] = ['1', '0', 'X', '9', '8', '7', '6', '5', '4', '3', '2'];
  let sum: u32 = chars[..17].iter().zip(W)
    .map(|(c, w)| c.to_digit(10).unwrap() * w).sum();
  chars[17].to_ascii_uppercase() == CODES[(sum % 11) as usize]
}

/// 扫描全部 PII 命中（纯逻辑，char 下标，重叠取最长）。
pub fn scan_pii(text: &str, types: &[String]) -> Vec<PiiMatch> {
  let chars: Vec<char> = text.chars().collect();
  let n = chars.len();
  let want = |t: &str| types.iter().any(|x| x == t);
  let mut found: Vec<PiiMatch> = vec![];
  let push = |found: &mut Vec<PiiMatch>, kind: &str, start: usize, end: usize| {
    found.push(PiiMatch {
      kind: kind.into(), start, end,
      text: chars[start..end].iter().collect(),
    });
  };
  let is_word = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+' | '%');
  for i in 0..n {
    // email
    if want("email") && chars[i] == '@' && i > 0 {
      let mut start = i;
      while start > 0 && is_word(chars[start - 1]) { start -= 1; }
      let mut end = i + 1;
      while end < n && (chars[end].is_ascii_alphanumeric()
        || matches!(chars[end], '.' | '-')) { end += 1; }
      let domain: String = chars[i + 1..end].iter().collect();
      if start < i && domain.contains('.')
        && !domain.starts_with('.') && !domain.ends_with('.') {
        push(&mut found, "email", start, end);
      }
    }
    // api_key: sk-... 长串
    if want("api_key") && i + 3 < n
      && chars[i] == 's' && chars[i + 1] == 'k' && chars[i + 2] == '-' {
      let mut end = i + 3;
      while end < n && (chars[end].is_ascii_alphanumeric()
        || matches!(chars[end], '-' | '_')) { end += 1; }
      if end - i >= 20 { push(&mut found, "api_key", i, end); }
    }
    // 数字串类：phone / credit_card / cn_id / ip
    if chars[i].is_ascii_digit()
      && (i == 0 || !chars[i - 1].is_ascii_digit()) {
      let mut end = i;
      while end < n && chars[end].is_ascii_digit() { end += 1; }
      let digits: String = chars[i..end].iter().collect();
      if want("cn_id") && digits.len() == 17 && end < n
        && (chars[end].is_ascii_digit() || chars[end] == 'X' || chars[end] == 'x') {
        let cand: String = chars[i..end + 1].iter().collect();
        if cn_id_ok(&cand) { push(&mut found, "cn_id", i, end + 1); }
      }
      if want("phone") && digits.len() == 11 && digits.starts_with('1')
        && digits.chars().nth(1).map(|c| ('3'..='9').contains(&c)).unwrap_or(false) {
        push(&mut found, "phone", i, end);
      }
      if want("credit_card") && (13..=19).contains(&digits.len())
        && luhn_ok(&digits) {
        push(&mut found, "credit_card", i, end);
      }
      if want("ip") {
        // 四段点分十进制
        let mut parts = vec![digits.clone()];
        let mut pos = end;
        while parts.len() < 4 && pos < n && chars[pos] == '.' {
          let mut e2 = pos + 1;
          while e2 < n && chars[e2].is_ascii_digit() { e2 += 1; }
          if e2 == pos + 1 { break; }
          parts.push(chars[pos + 1..e2].iter().collect());
          pos = e2;
        }
        if parts.len() == 4
          && parts.iter().all(|p| p.parse::<u32>().map(|v| v <= 255).unwrap_or(false)) {
          push(&mut found, "ip", i, pos);
        }
      }
    }
    // mac: xx:xx:xx:xx:xx:xx
    if want("mac") && i + 17 <= n && chars[i].is_ascii_hexdigit() {
      let seg: String = chars[i..i + 17].iter().collect();
      let parts: Vec<&str> = seg.split(':').collect();
      if parts.len() == 6
        && parts.iter().all(|p| p.len() == 2
          && p.chars().all(|c| c.is_ascii_hexdigit())) {
        push(&mut found, "mac", i, i + 17);
      }
    }
  }
  // 重叠消解：按起点排序，同起点取最长，后续与已选重叠的丢弃。
  found.sort_by(|a, b| a.start.cmp(&b.start)
    .then((b.end - b.start).cmp(&(a.end - a.start))));
  let mut kept: Vec<PiiMatch> = vec![];
  for m in found {
    if kept.last().map(|k: &PiiMatch| m.start < k.end).unwrap_or(false) {
      continue;
    }
    kept.push(m);
  }
  kept
}

fn mask_pii(kind: &str, text: &str) -> String {
  let chars: Vec<char> = text.chars().collect();
  if kind == "email" {
    if let Some((user, domain)) = text.split_once('@') {
      let first = user.chars().next().unwrap_or('*');
      return format!("{first}***@{domain}");
    }
  }
  if chars.len() <= 4 { return "****".into(); }
  let tail: String = chars[chars.len() - 4..].iter().collect();
  format!("****{tail}")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PiiResult {
  pub output: String,
  pub findings: Vec<serde_json::Value>,
  pub total: i64,
}

/// 按策略处理文本（纯逻辑）；block 命中即报错（不回原文）。
pub fn apply_pii_strategy(
  text: &str, strategy: &str, types: &[String],
) -> Result<PiiResult, String> {
  let matches = scan_pii(text, types);
  let mut by_kind: Vec<(String, i64, Vec<String>)> = vec![];
  for m in &matches {
    if let Some(entry) = by_kind.iter_mut().find(|(k, _, _)| *k == m.kind) {
      entry.1 += 1;
      if entry.2.len() < 3 { entry.2.push(mask_pii(&m.kind, &m.text)); }
    } else {
      by_kind.push((m.kind.clone(), 1, vec![mask_pii(&m.kind, &m.text)]));
    }
  }
  let findings: Vec<serde_json::Value> = by_kind.iter().map(|(k, c, samples)| {
    serde_json::json!({ "type": k, "count": c, "samples": samples })
  }).collect();
  if strategy == "block" && !matches.is_empty() {
    let kinds: Vec<String> = by_kind.iter()
      .map(|(k, c, _)| format!("{k}×{c}")).collect();
    return Err(format!(
      "PII 中间件拦截（block）：检出 {}，请先脱敏再派发/落库",
      kinds.join("、")));
  }
  let chars: Vec<char> = text.chars().collect();
  let mut out = String::new();
  let mut pos = 0usize;
  for m in &matches {
    out.extend(&chars[pos..m.start]);
    out.push_str(&match strategy {
      "mask" => mask_pii(&m.kind, &m.text),
      "hash" => format!("<{}_hash:{}>", m.kind,
        &sha256_hex(&m.text)[..8]),
      _ => format!("[REDACTED_{}]", m.kind.to_uppercase()),
    });
    pos = m.end;
  }
  out.extend(&chars[pos..]);
  Ok(PiiResult {
    output: out, findings, total: matches.len() as i64,
  })
}

#[tauri::command]
pub fn agentos_pii_policy_get(
  app: AppHandle, goal_id: String,
) -> Result<PiiPolicy, String> {
  with_store(&app, |s| Ok(pii_policy_in_store(s, &goal_id)))
}

#[tauri::command]
pub fn agentos_pii_policy_set(
  app: AppHandle, goal_id: String, policy: PiiPolicy,
) -> Result<PiiPolicy, String> {
  let policy = normalize_pii_policy(&policy)?;
  with_store(&app, |s| {
    goal_exists(s, &goal_id)?;
    super::extra::setting_set(s, &format!("pii_policy:{goal_id}"),
      &serde_json::to_string(&policy).unwrap())?;
    s.append_event(&goal_id, "goal.pii_policy", &format!(
      "enabled={} strategy={} input={} output={}",
      policy.enabled, policy.strategy, policy.apply_input, policy.apply_output))?;
    Ok(policy)
  })
}

#[tauri::command]
pub fn agentos_pii_scan(
  text: String, strategy: String,
) -> Result<PiiResult, String> {
  let types: Vec<String> = PII_TYPES.iter().map(|t| t.to_string()).collect();
  if !matches!(strategy.as_str(), "redact" | "mask" | "hash" | "block") {
    return Err(format!("strategy 只能是 redact/mask/hash/block，收到 {strategy}"));
  }
  apply_pii_strategy(&text, &strategy, &types)
}

/// 派发管线调用：按目标策略处理 input/output 段；未启用或该段关闭时原样返回。
#[tauri::command]
pub fn agentos_pii_apply(
  app: AppHandle, goal_id: String, stage: String, text: String,
) -> Result<PiiResult, String> {
  with_store(&app, |s| {
    let policy = pii_policy_in_store(s, &goal_id);
    let active = policy.enabled && match stage.as_str() {
      "input" => policy.apply_input,
      "output" => policy.apply_output,
      other => return Err(format!("stage 只能是 input/output，收到 {other}")),
    };
    if !active {
      return Ok(PiiResult { output: text, findings: vec![], total: 0 });
    }
    let result = apply_pii_strategy(&text, &policy.strategy, &policy.types)?;
    if result.total > 0 {
      s.append_event(&goal_id, "goal.pii_applied", &format!(
        "stage={stage} strategy={} 命中 {} 处",
        policy.strategy, result.total))?;
    }
    Ok(result)
  })
}

// ---------- 2. 工具搜索 / 延迟发现（ToolSearchMiddleware 形态） ----------
// 工具目录 = 内置沙箱工具 + 已登记 MCP server 工具 + Skills；按任务
// 描述检索只把选中工具的说明注入上下文（{{tool_context}}），其余
// 延迟发现，避免全量 schema 占 prompt。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolCatalogEntry {
  pub id: String, // builtin:<name> | mcp:<serverId>:<tool> | skill:<name>
  pub name: String,
  pub description: String,
  pub source: String,
  pub needs_approval: bool,
  pub score: i64,
}

pub fn tool_catalog_in_store(s: &Store) -> Result<Vec<ToolCatalogEntry>, String> {
  let mut out: Vec<ToolCatalogEntry> = vec![];
  for tool in super::enhance::agentos_tool_registry() {
    let name = tool["name"].as_str().unwrap_or("").to_string();
    out.push(ToolCatalogEntry {
      id: format!("builtin:{name}"),
      description: tool["description"].as_str().unwrap_or("").to_string(),
      needs_approval: tool["needsApproval"].as_bool().unwrap_or(false),
      source: "builtin".into(), name, score: 0,
    });
  }
  for srv in super::round5::load_mcp_servers(s)? {
    if !srv.enabled { continue; }
    for tool in &srv.tools {
      let name = tool["name"].as_str().unwrap_or("").to_string();
      if name.is_empty() { continue; }
      out.push(ToolCatalogEntry {
        id: format!("mcp:{}:{name}", srv.id),
        description: tool["description"].as_str().unwrap_or("").to_string(),
        needs_approval: false,
        source: format!("mcp:{}", srv.name), name, score: 0,
      });
    }
  }
  if let Ok(mut stmt) = s.conn.prepare(
    "SELECT name,description FROM skills WHERE enabled=1 ORDER BY name") {
    if let Ok(rows) = stmt.query_map([], |r| {
      Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    }) {
      for row in rows.flatten() {
        out.push(ToolCatalogEntry {
          id: format!("skill:{}", row.0),
          description: row.1, needs_approval: false,
          source: "skill".into(), name: row.0, score: 0,
        });
      }
    }
  }
  Ok(out)
}

/// 工具检索打分（纯逻辑）：名称命中权重最高，描述次之，分词逐个计分。
pub fn tool_search_score(query: &str, name: &str, description: &str) -> i64 {
  let q = query.trim().to_lowercase();
  if q.is_empty() { return 0; }
  let name_l = name.to_lowercase();
  let desc_l = description.to_lowercase();
  let mut score = 0i64;
  if name_l.contains(&q) { score += 10; }
  if desc_l.contains(&q) { score += 5; }
  for token in q.split(|c: char| c.is_whitespace() || matches!(c, ',' | '，' | '/' | '、')) {
    if token.chars().count() < 2 { continue; }
    if name_l.contains(token) { score += 4; }
    if desc_l.contains(token) { score += 2; }
  }
  // CJK 二元组：中文无空格分词，「写文件」靠「文件」二元组命中描述。
  let qchars: Vec<char> = q.chars().filter(|c| !c.is_whitespace()).collect();
  for pair in qchars.windows(2) {
    let bigram: String = pair.iter().collect();
    if name_l.contains(&bigram) { score += 2; }
    if desc_l.contains(&bigram) { score += 1; }
  }
  score
}

#[tauri::command]
pub fn agentos_tool_catalog(
  app: AppHandle,
) -> Result<Vec<ToolCatalogEntry>, String> {
  with_store(&app, |s| tool_catalog_in_store(s))
}

#[tauri::command]
pub fn agentos_tool_search(
  app: AppHandle, query: String, limit: i64,
) -> Result<Vec<ToolCatalogEntry>, String> {
  if query.trim().is_empty() {
    return Err("工具搜索词不能为空（填任务描述或关键词）".into());
  }
  with_store(&app, |s| {
    let mut hits: Vec<ToolCatalogEntry> = tool_catalog_in_store(s)?
      .into_iter()
      .map(|mut e| {
        e.score = tool_search_score(&query, &e.name, &e.description);
        e
      })
      .filter(|e| e.score > 0)
      .collect();
    hits.sort_by(|a, b| b.score.cmp(&a.score).then(a.name.cmp(&b.name)));
    hits.truncate(limit.clamp(1, 50) as usize);
    Ok(hits)
  })
}

#[tauri::command]
pub fn agentos_tool_deferred_get(
  app: AppHandle, goal_id: String,
) -> Result<Vec<String>, String> {
  with_store(&app, |s| {
    Ok(super::extra::setting_get(s, &format!("tool_deferred:{goal_id}"))
      .and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default())
  })
}

/// 保存选中工具并生成 {{tool_context}}（只注入选中工具说明，其余延迟）。
#[tauri::command]
pub fn agentos_tool_deferred_set(
  app: AppHandle, goal_id: String, tool_ids: Vec<String>,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    goal_exists(s, &goal_id)?;
    let catalog = tool_catalog_in_store(s)?;
    let mut selected: Vec<&ToolCatalogEntry> = vec![];
    for id in &tool_ids {
      match catalog.iter().find(|e| &e.id == id) {
        Some(e) => selected.push(e),
        None => return Err(format!("工具 {id} 不在目录中（先搜索确认）")),
      }
    }
    super::extra::setting_set(s, &format!("tool_deferred:{goal_id}"),
      &serde_json::to_string(&tool_ids).unwrap())?;
    let mut context = String::from(
      "【可用工具（延迟发现：仅以下工具已加载说明，其余需要时再搜索）】\n");
    for e in &selected {
      context.push_str(&format!("- {}（{}）{}：{}\n",
        e.name, e.source,
        if e.needs_approval { "【需审批】" } else { "" },
        e.description));
    }
    let mut vars: std::collections::HashMap<String, String> =
      super::extra::setting_get(s, &format!("goal_vars:{goal_id}"))
        .and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default();
    vars.insert("tool_context".into(), context.clone());
    super::extra::setting_set(s, &format!("goal_vars:{goal_id}"),
      &serde_json::to_string(&vars).unwrap())?;
    s.append_event(&goal_id, "goal.tool_deferred", &format!(
      "选中 {} / 目录 {} 个工具", selected.len(), catalog.len()))?;
    Ok(serde_json::json!({
      "selected": selected.len(), "catalogTotal": catalog.len(),
      "context": context,
    }))
  })
}

// ---------- 3. 耐久审批门 + 幂等键（durable approval 形态） ----------
// 审批绑定具体计划哈希：计划变了旧批准失效、必须重新申请；超时
// 绝不自动批准（sweep 标 expired），临近过期先 escalated 升级提醒。
// 幂等键由作用域+动作内容确定性派生，重试复用同一键、去重存储
// 保证副作用只执行一次。

pub fn plan_hash(plan_text: &str) -> String {
  sha256_hex(plan_text.trim())
}

pub fn idempotency_key(scope: &str, action: &str) -> String {
  format!("{}:{}", scope.trim(),
    &sha256_hex(action.trim())[..32])
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalGate {
  pub id: String,
  pub goal_id: String,
  pub title: String,
  pub plan_text: String,
  pub plan_hash: String,
  pub status: String, // pending|escalated|approved|rejected|expired
  pub escalate_to: String,
  pub expires_at_ms: i64,
  pub decided_by: String,
  pub created_at_ms: i64,
}

fn load_gates(s: &Store, goal_id: &str) -> Result<Vec<ApprovalGate>, String> {
  let mut stmt = s.conn.prepare(
    "SELECT id,goal_id,title,plan_text,plan_hash,status,escalate_to,\
     expires_at_ms,decided_by,created_at_ms FROM approval_gates \
     WHERE (?1='' OR goal_id=?1) ORDER BY created_at_ms DESC LIMIT 50",
  ).map_err(|e| e.to_string())?;
  let rows = stmt.query_map(params![goal_id], |r| {
    Ok(ApprovalGate {
      id: r.get(0)?, goal_id: r.get(1)?, title: r.get(2)?,
      plan_text: r.get(3)?, plan_hash: r.get(4)?, status: r.get(5)?,
      escalate_to: r.get(6)?, expires_at_ms: r.get(7)?,
      decided_by: r.get(8)?, created_at_ms: r.get(9)?,
    })
  }).map_err(|e| e.to_string())?;
  rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
}

pub fn approval_gate_create_in_store(
  s: &Store, goal_id: &str, title: &str, plan_text: &str,
  ttl_minutes: i64, escalate_to: &str, now: i64,
) -> Result<ApprovalGate, String> {
  if title.trim().is_empty() || plan_text.trim().is_empty() {
    return Err("审批标题与计划内容不能为空".into());
  }
  if !(1..=43_200).contains(&ttl_minutes) {
    return Err("审批有效期需在 1 分钟到 30 天之间".into());
  }
  let id = uuid::Uuid::new_v4().to_string();
  let expires = now + ttl_minutes * 60_000;
  s.conn.execute(
    "INSERT INTO approval_gates VALUES(?1,?2,?3,?4,?5,'pending',?6,?7,'',?8)",
    params![id, goal_id, title.trim(), plan_text, plan_hash(plan_text),
            escalate_to.trim(), expires, now],
  ).map_err(|e| e.to_string())?;
  if !goal_id.is_empty() {
    let _ = s.append_event(goal_id, "goal.approval_gate", &format!(
      "「{}」待审批（计划哈希 {}…，{} 分钟内有效）",
      title.trim(), &plan_hash(plan_text)[..8], ttl_minutes));
  }
  load_gates(s, goal_id)?.into_iter().find(|g| g.id == id)
    .ok_or_else(|| "审批门创建后读取失败".to_string())
}

pub fn approval_gate_decide_in_store(
  s: &Store, id: &str, decision: &str, decided_by: &str,
  current_plan_text: &str, now: i64,
) -> Result<ApprovalGate, String> {
  if !matches!(decision, "approve" | "reject") {
    return Err(format!("decision 只能是 approve/reject，收到 {decision}"));
  }
  let gate = load_gates(s, "")?.into_iter().find(|g| g.id == id)
    .ok_or_else(|| "审批门不存在".to_string())?;
  if !matches!(gate.status.as_str(), "pending" | "escalated") {
    return Err(format!("该审批已终态（{}），不能重复决定", gate.status));
  }
  if now > gate.expires_at_ms {
    s.conn.execute(
      "UPDATE approval_gates SET status='expired' WHERE id=?1",
      params![id]).map_err(|e| e.to_string())?;
    return Err("审批已超时过期（超时不自动批准），请重新申请".into());
  }
  if !current_plan_text.trim().is_empty()
    && plan_hash(current_plan_text) != gate.plan_hash {
    return Err(
      "计划内容已变更，旧审批绑定的是原计划哈希；请按新计划重新申请审批".into());
  }
  let status = if decision == "approve" { "approved" } else { "rejected" };
  s.conn.execute(
    "UPDATE approval_gates SET status=?1, decided_by=?2 WHERE id=?3",
    params![status, decided_by.trim(), id],
  ).map_err(|e| e.to_string())?;
  // 第十五轮：决策时刻打点（审批疲劳/信任校准统计）
  let _ = s.conn.execute(
    "INSERT INTO approval_decisions VALUES(?1,?2) \
     ON CONFLICT(gate_id) DO UPDATE SET decided_at_ms=?2",
    params![id, now]);
  if !gate.goal_id.is_empty() {
    let _ = s.append_event(&gate.goal_id, "goal.approval_decided", &format!(
      "「{}」{}（{}）", gate.title, status, decided_by.trim()));
  }
  load_gates(s, "")?.into_iter().find(|g| g.id == id)
    .ok_or_else(|| "审批门读取失败".to_string())
}

/// 扫描超时/升级（纯状态机）：过期→expired（绝不批准）；
/// 剩余时间不足总时长 1/4 且有升级对象→escalated（仍可决定）。
pub fn approval_gate_sweep_in_store(
  s: &Store, now: i64,
) -> Result<serde_json::Value, String> {
  let mut expired = 0i64;
  let mut escalated = 0i64;
  for gate in load_gates(s, "")? {
    if !matches!(gate.status.as_str(), "pending" | "escalated") { continue; }
    if now > gate.expires_at_ms {
      s.conn.execute(
        "UPDATE approval_gates SET status='expired' WHERE id=?1",
        params![gate.id]).map_err(|e| e.to_string())?;
      expired += 1;
    } else if gate.status == "pending" && !gate.escalate_to.is_empty() {
      let total = gate.expires_at_ms - gate.created_at_ms;
      if gate.expires_at_ms - now <= total / 4 {
        s.conn.execute(
          "UPDATE approval_gates SET status='escalated' WHERE id=?1",
          params![gate.id]).map_err(|e| e.to_string())?;
        escalated += 1;
      }
    }
  }
  Ok(serde_json::json!({ "expired": expired, "escalated": escalated }))
}

#[tauri::command]
pub fn agentos_approval_gate_create(
  app: AppHandle, goal_id: String, title: String, plan_text: String,
  ttl_minutes: i64, escalate_to: String,
) -> Result<ApprovalGate, String> {
  with_store(&app, |s| {
    if !goal_id.is_empty() { goal_exists(s, &goal_id)?; }
    approval_gate_create_in_store(
      s, &goal_id, &title, &plan_text, ttl_minutes, &escalate_to, now_ms())
  })
}

#[tauri::command]
pub fn agentos_approval_gate_list(
  app: AppHandle, goal_id: String,
) -> Result<Vec<ApprovalGate>, String> {
  with_store(&app, |s| load_gates(s, &goal_id))
}

#[tauri::command]
pub fn agentos_approval_gate_decide(
  app: AppHandle, id: String, decision: String,
  decided_by: String, current_plan_text: String,
) -> Result<ApprovalGate, String> {
  with_store(&app, |s| approval_gate_decide_in_store(
    s, &id, &decision, &decided_by, &current_plan_text, now_ms()))
}

#[tauri::command]
pub fn agentos_approval_gate_sweep(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| approval_gate_sweep_in_store(s, now_ms()))
}

/// 认领幂等键：首次 claimed=true 可执行；重复返回既有结果、不得重执行。
#[tauri::command]
pub fn agentos_idempotency_claim(
  app: AppHandle, scope: String, action: String,
) -> Result<serde_json::Value, String> {
  if scope.trim().is_empty() || action.trim().is_empty() {
    return Err("幂等作用域与动作内容不能为空".into());
  }
  let key = idempotency_key(&scope, &action);
  with_store(&app, |s| {
    let existing: Option<String> = s.conn.query_row(
      "SELECT result_text FROM idempotency_keys WHERE key=?1",
      params![key], |r| r.get(0)).ok();
    if let Some(result) = existing {
      return Ok(serde_json::json!({
        "key": key, "claimed": false, "result": result,
        "note": "该动作已执行过（同幂等键），返回既有结果，不重复执行",
      }));
    }
    s.conn.execute(
      "INSERT INTO idempotency_keys VALUES(?1,?2,'',?3)",
      params![key, scope.trim(), now_ms()],
    ).map_err(|e| e.to_string())?;
    Ok(serde_json::json!({ "key": key, "claimed": true, "result": "" }))
  })
}

#[tauri::command]
pub fn agentos_idempotency_complete(
  app: AppHandle, key: String, result_text: String,
) -> Result<(), String> {
  with_store(&app, |s| {
    let n = s.conn.execute(
      "UPDATE idempotency_keys SET result_text=?1 WHERE key=?2",
      params![result_text, key],
    ).map_err(|e| e.to_string())?;
    if n == 0 {
      return Err("幂等键不存在（先 claim 再 complete）".into());
    }
    Ok(())
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn pii_scan_strategies_and_block() {
    let types: Vec<String> = PII_TYPES.iter().map(|t| t.to_string()).collect();
    // 银行卡 4242... Luhn 合法；手机号；邮箱；IP；MAC；sk- key
    let text = "联系 zhang.san@example.com 或 13812345678，卡 4242424242424242，\
                服务器 192.168.1.10，MAC 00:1A:2B:3C:4D:5E，\
                key sk-abcdefghijklmnopqrstuvwxyz012345";
    let matches = scan_pii(text, &types);
    let kinds: Vec<&str> = matches.iter().map(|m| m.kind.as_str()).collect();
    for k in ["email", "phone", "credit_card", "ip", "mac", "api_key"] {
      assert!(kinds.contains(&k), "缺 {k}: {kinds:?}");
    }
    let redacted = apply_pii_strategy(text, "redact", &types).unwrap();
    assert!(redacted.output.contains("[REDACTED_EMAIL]"));
    assert!(!redacted.output.contains("13812345678"));
    assert!(!redacted.output.contains("4242424242424242"));
    // 样本只回掩码
    assert!(redacted.findings.iter().all(|f| {
      !f["samples"].to_string().contains("zhang.san@example.com")
    }));
    let masked = apply_pii_strategy(text, "mask", &types).unwrap();
    assert!(masked.output.contains("z***@example.com"));
    assert!(masked.output.contains("****5678"));
    let hashed = apply_pii_strategy(text, "hash", &types).unwrap();
    assert!(hashed.output.contains("<email_hash:"));
    // 同值 hash 确定性一致
    let hashed2 = apply_pii_strategy(text, "hash", &types).unwrap();
    assert_eq!(hashed.output, hashed2.output);
    // block 报错且不回原文
    let err = apply_pii_strategy(text, "block", &types).unwrap_err();
    assert!(err.contains("拦截") && !err.contains("13812345678"));
    // 无 PII 原样；非法卡号（Luhn 不过）不误报
    assert_eq!(apply_pii_strategy("普通文本 1234567890123", "redact", &types)
      .unwrap().total, 0);
    // 身份证校验位：11010519491231002X 为经典合法示例
    assert!(cn_id_ok("11010519491231002X"));
    assert!(!cn_id_ok("110105194912310021"));
    assert!(normalize_pii_policy(&PiiPolicy {
      strategy: "bogus".into(), ..Default::default() }).is_err());
  }

  #[test]
  fn tool_search_ranks_and_catalog_builds() {
    let s = Store::open_memory().unwrap();
    let catalog = tool_catalog_in_store(&s).unwrap();
    assert!(catalog.iter().any(|e| e.id == "builtin:sandbox_write"
      && e.needs_approval));
    assert!(tool_search_score("写文件", "sandbox_write", "写沙箱文件（需审批）")
      > tool_search_score("写文件", "kb_search", "知识库检索"));
    assert_eq!(tool_search_score("", "x", "y"), 0);
    // MCP 工具入目录
    s.conn.execute(
      "INSERT INTO mcp_servers VALUES('s1','搜索服务','http://x',?1,'',1,0)",
      params![r#"[{"name":"web_search","description":"联网搜索网页"}]"#],
    ).unwrap();
    let catalog = tool_catalog_in_store(&s).unwrap();
    assert!(catalog.iter().any(|e| e.id == "mcp:s1:web_search"
      && e.source == "mcp:搜索服务"));
  }

  #[test]
  fn approval_gate_hash_binding_expiry_and_escalation() {
    let s = Store::open_memory().unwrap();
    s.conn.execute(
      "INSERT INTO goals VALUES('g','目标','in','peer','done',0,0,0)", [])
      .unwrap();
    let gate = approval_gate_create_in_store(
      &s, "g", "删除生产数据", "计划：删除表 X 共 100 行", 60, "负责人", 0)
      .unwrap();
    assert_eq!(gate.status, "pending");
    // 计划变更 → 旧批准失效
    assert!(approval_gate_decide_in_store(
      &s, &gate.id, "approve", "mary", "计划：删除表 X 共 9999 行", 1000)
      .is_err());
    // 原计划批准成功；重复决定拒绝
    let decided = approval_gate_decide_in_store(
      &s, &gate.id, "approve", "mary", "计划：删除表 X 共 100 行", 2000)
      .unwrap();
    assert_eq!(decided.status, "approved");
    assert!(approval_gate_decide_in_store(
      &s, &gate.id, "reject", "mary", "", 3000).is_err());
    // 超时不批准：sweep 标 expired，之后决定报错
    let g2 = approval_gate_create_in_store(
      &s, "g", "发邮件", "计划：群发通知", 10, "", 0).unwrap();
    let swept = approval_gate_sweep_in_store(&s, 11 * 60_000).unwrap();
    assert_eq!(swept["expired"], 1);
    assert!(approval_gate_decide_in_store(
      &s, &g2.id, "approve", "mary", "", 11 * 60_000).is_err());
    // 临近过期升级（剩余 <1/4），升级后仍可决定
    let g3 = approval_gate_create_in_store(
      &s, "g", "退款", "计划：退款 29 元", 60, "财务负责人", 0).unwrap();
    let swept = approval_gate_sweep_in_store(&s, 50 * 60_000).unwrap();
    assert_eq!(swept["escalated"], 1);
    let decided = approval_gate_decide_in_store(
      &s, &g3.id, "reject", "财务负责人", "", 51 * 60_000).unwrap();
    assert_eq!(decided.status, "rejected");
    // 幂等键确定性：同动作同键，异动作异键
    assert_eq!(idempotency_key("refund", "订单42 退款29"),
               idempotency_key("refund", "订单42 退款29"));
    assert_ne!(idempotency_key("refund", "订单42 退款29"),
               idempotency_key("refund", "订单43 退款29"));
  }
}
