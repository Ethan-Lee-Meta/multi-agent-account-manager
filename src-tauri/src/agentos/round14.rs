//! 第十四轮（2026-12-24，§17 候选 4-10 七项全做）：委托链授权
//! 收窄记录、每 agent 身份登记册、不可逆动作分级、分层采样在线
//! 评测、输入漂移监测、Transcript 通道、JIT 凭据轮换提醒。只借
//! 功能形态（OWASP GenAI agent 七模式：独立身份/JIT 凭据/委托逐跳
//! 收窄 A_child⊆A_parent∩A_task/不可逆动作人工确认；在线评测分层
//! 采样与输入漂移 PSI；LangGraph TranscriptChannel 稳定 id+版本），
//! 不复制外部代码；新命令同步 lib.rs/build.rs/capabilities 三处。
use super::round5::sha256_hex;
use super::round9::{approval_gate_create_in_store, plan_hash};
use super::round13::population_stability_index;
use super::store::{now_ms, Store};
use super::with_store;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use tauri::{AppHandle, Manager};

fn setting_json<T: serde::de::DeserializeOwned + Default>(
  s: &Store, key: &str,
) -> T {
  super::extra::setting_get(s, key)
    .and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default()
}

fn setting_json_set<T: Serialize>(
  s: &Store, key: &str, value: &T,
) -> Result<(), String> {
  super::extra::setting_set(s, key, &serde_json::to_string(value).unwrap())
}

fn round2(x: f64) -> f64 { (x * 100.0).round() / 100.0 }

fn log_decision(s: &Store, tool: &str, action: &str, detail: &str) {
  let _ = s.conn.execute(
    "INSERT INTO tool_guard_log VALUES(?1,?2,?3,?4,?5)",
    params![uuid::Uuid::new_v4().to_string(), tool, action,
            detail.chars().take(500).collect::<String>(), now_ms()]);
}

fn csv_list(v: &[String]) -> Vec<String> {
  v.iter().map(|x| x.trim().to_lowercase())
    .filter(|x| !x.is_empty()).collect()
}

// ---------- 1. 委托链授权收窄（OWASP 模式 5） ----------
// 父 agent 委托子 agent 时登记作用域：子权限必须 ⊆ 父作用域 ∩
// 任务作用域，逐跳只能收窄不可放宽。作用域形如 tool:file_read /
// data:kb / net:example.com；父作用域以 * 结尾为前缀通配，
// 或子作用域以「父:」开头视为被父覆盖（如父 tool:file 覆盖
// 子 tool:file:read）。越界项被剔除并留痕；blockOnViolation 时
// 整条委托拒绝登记为 active。工具执行闸口（round12
// enforce_tool_call）按最近一条 active 委托的 tool: 作用域拦截。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DelegationPolicy {
  pub enabled: bool,
  pub block_on_violation: bool,
  pub ttl_hours: i64,
}
impl Default for DelegationPolicy {
  fn default() -> Self {
    DelegationPolicy { enabled: false, block_on_violation: false,
      ttl_hours: 24 }
  }
}

/// 单个作用域是否被清单覆盖（纯逻辑）。
pub fn scope_covered(scopes: &[String], want: &str) -> bool {
  let want = want.trim().to_lowercase();
  scopes.iter().any(|raw| {
    let scope = raw.trim().to_lowercase();
    if scope.is_empty() { return false; }
    if scope == "*" { return true; }
    if let Some(prefix) = scope.strip_suffix('*') {
      return want.starts_with(prefix);
    }
    want == scope || want.starts_with(&format!("{scope}:"))
  })
}

/// 委托收窄（纯逻辑）：返回 (granted, violations)。
/// granted = 请求中同时被父与任务作用域覆盖的项（去重保序）。
pub fn delegation_narrow(
  parent: &[String], task: &[String], requested: &[String],
) -> (Vec<String>, Vec<String>) {
  let mut granted = vec![];
  let mut violations = vec![];
  let mut seen = HashSet::new();
  for raw in requested {
    let scope = raw.trim().to_lowercase();
    if scope.is_empty() || !seen.insert(scope.clone()) { continue; }
    if scope_covered(parent, &scope) && scope_covered(task, &scope) {
      granted.push(scope);
    } else {
      violations.push(scope);
    }
  }
  (granted, violations)
}

fn delegation_policy(s: &Store) -> DelegationPolicy {
  setting_json(s, "delegation_policy")
}

fn delegation_value(s: &Store) -> Result<serde_json::Value, String> {
  let mut stmt = s.conn.prepare(
    "SELECT id,goal_id,parent_agent,child_agent,granted_scopes,\
     requested_scopes,status,detail,created_at_ms \
     FROM delegation_records ORDER BY created_at_ms DESC LIMIT 30",
  ).map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| {
    Ok(serde_json::json!({
      "id": r.get::<_, String>(0)?, "goalId": r.get::<_, String>(1)?,
      "parentAgent": r.get::<_, String>(2)?,
      "childAgent": r.get::<_, String>(3)?,
      "grantedScopes": serde_json::from_str::<serde_json::Value>(
        &r.get::<_, String>(4)?).unwrap_or_default(),
      "requestedScopes": serde_json::from_str::<serde_json::Value>(
        &r.get::<_, String>(5)?).unwrap_or_default(),
      "status": r.get::<_, String>(6)?,
      "detail": r.get::<_, String>(7)?,
      "createdAtMs": r.get::<_, i64>(8)?,
    }))
  }).map_err(|e| e.to_string())?;
  let items: Vec<_> = rows.collect::<Result<Vec<_>, _>>()
    .map_err(|e| e.to_string())?;
  let violations = items.iter()
    .filter(|i| i["status"] == "violation").count();
  Ok(serde_json::json!({
    "policy": delegation_policy(s), "items": items,
    "violations": violations,
    "note": format!("委托记录 {} 条（越界 {} 条）；子权限 ⊆ 父∩任务，\
      越界项剔除留痕", items.len(), violations),
  }))
}

#[tauri::command]
pub fn agentos_delegation_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, delegation_value)
}

#[tauri::command]
pub fn agentos_delegation_set(
  app: AppHandle, policy: DelegationPolicy,
) -> Result<serde_json::Value, String> {
  let mut policy = policy;
  policy.ttl_hours = policy.ttl_hours.clamp(1, 720);
  with_store(&app, |s| {
    setting_json_set(s, "delegation_policy", &policy)?;
    delegation_value(s)
  })
}

/// 登记一条委托：计算收窄结果并落账。返回 granted/violations。
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub fn agentos_delegation_record(
  app: AppHandle, goal_id: String, parent_agent: String,
  child_agent: String, parent_scopes: Vec<String>,
  task_scopes: Vec<String>, requested_scopes: Vec<String>,
) -> Result<serde_json::Value, String> {
  if parent_agent.trim().is_empty() || child_agent.trim().is_empty() {
    return Err("父/子 agent 名不能为空".into());
  }
  with_store(&app, |s| {
    let policy = delegation_policy(s);
    let parent = csv_list(&parent_scopes);
    let task = csv_list(&task_scopes);
    let requested = csv_list(&requested_scopes);
    let (granted, violations) =
      delegation_narrow(&parent, &task, &requested);
    let blocked = policy.block_on_violation && !violations.is_empty();
    let status = if blocked { "violation" }
      else if violations.is_empty() { "active" } else { "narrowed" };
    let detail = if violations.is_empty() {
      format!("委托收窄通过：授予 {} 项作用域", granted.len())
    } else {
      format!("越界作用域已剔除：{}（子权限不得宽于父∩任务）{}",
        violations.join("、"),
        if blocked { "；策略为整条拒绝，未生效" } else { "" })
    };
    s.conn.execute(
      "INSERT INTO delegation_records VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
      params![uuid::Uuid::new_v4().to_string(), goal_id,
        parent_agent.trim(), child_agent.trim(),
        serde_json::to_string(&parent).unwrap(),
        serde_json::to_string(&task).unwrap(),
        serde_json::to_string(&requested).unwrap(),
        serde_json::to_string(&granted).unwrap(),
        status, detail, now_ms()]).map_err(|e| e.to_string())?;
    log_decision(s, "delegation",
      if violations.is_empty() { "allow" } else { "deny" },
      &format!("{parent_agent}→{child_agent}：{detail}"));
    if !goal_id.is_empty() {
      let _ = s.append_event(&goal_id, "goal.delegation",
        &format!("{parent_agent} 委托 {child_agent}：{detail}"));
    }
    let mut value = delegation_value(s)?;
    value["grantedScopes"] = serde_json::json!(granted);
    value["violations"] = serde_json::json!(violations);
    value["note"] = serde_json::json!(detail);
    Ok(value)
  })
}

/// 查询子 agent 当前是否持有某作用域（最近一条生效委托）。
#[tauri::command]
pub fn agentos_delegation_check(
  app: AppHandle, child_agent: String, scope: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let policy = delegation_policy(s);
    let since = now_ms() - policy.ttl_hours * 3_600_000;
    let granted_json: Option<String> = s.conn.query_row(
      "SELECT granted_scopes FROM delegation_records \
       WHERE child_agent=?1 AND status IN ('active','narrowed') \
       AND created_at_ms>=?2 ORDER BY created_at_ms DESC LIMIT 1",
      params![child_agent.trim(), since], |r| r.get(0)).ok();
    let granted: Vec<String> = granted_json
      .and_then(|j| serde_json::from_str(&j).ok()).unwrap_or_default();
    let allowed = scope_covered(&granted, &scope);
    Ok(serde_json::json!({
      "childAgent": child_agent, "scope": scope, "allowed": allowed,
      "grantedScopes": granted,
      "note": if allowed {
        format!("「{child_agent}」持有作用域 {scope}")
      } else {
        format!("「{child_agent}」无作用域 {scope}（无生效委托或已被收窄剔除）")
      },
    }))
  })
}

/// 工具闸口：启用后按最近一条生效委托的 tool: 作用域拦截。
/// 无 tool: 作用域的委托不限制工具（只登记数据/网络作用域时）。
pub(crate) fn delegation_tool_enforce(
  s: &Store, tool: &str,
) -> Result<(), String> {
  let policy = delegation_policy(s);
  if !policy.enabled { return Ok(()); }
  let since = now_ms() - policy.ttl_hours * 3_600_000;
  let granted_json: Option<String> = s.conn.query_row(
    "SELECT granted_scopes FROM delegation_records \
     WHERE status IN ('active','narrowed') AND created_at_ms>=?1 \
     ORDER BY created_at_ms DESC LIMIT 1",
    params![since], |r| r.get(0)).ok();
  let Some(json) = granted_json else { return Ok(()) };
  let granted: Vec<String> =
    serde_json::from_str(&json).unwrap_or_default();
  let tool_scopes: Vec<String> = granted.iter()
    .filter_map(|g| g.strip_prefix("tool:").map(|t| t.to_string()))
    .collect();
  if tool_scopes.is_empty() { return Ok(()); }
  if scope_covered(&tool_scopes, &tool.to_lowercase()) {
    return Ok(());
  }
  let detail = format!(
    "委托链授权收窄拦截：工具「{tool}」不在当前委托授予的 \
     tool 作用域（{}）内", tool_scopes.join("、"));
  log_decision(s, tool, "delegation_block", &detail);
  Err(detail)
}

// ---------- 2. 每 agent 身份登记册（OWASP 模式 1） ----------
// 账号池 / A2A 远程 agent / MCP server / 手工登记组件统一清单：
// 各自可达工具、凭据引用、负责人、到期。同步从三张组件表自动
// 登记（保留人工填的负责人/到期/备注）；审计查过期、无负责人、
// 悬空凭据引用、同名冲突、组件已删的陈旧登记（身份漂移）。

pub(crate) fn identity_id(kind: &str, name: &str) -> String {
  format!("idn-{}", &sha256_hex(&format!("{kind}:{name}"))[..16])
}

/// 身份审计纯逻辑：输入 (kind,name,owner,credential_ref,
/// expires_at_ms,source,component_exists) 与现存凭据名集合。
pub fn identity_audit_findings(
  rows: &[(String, String, String, String, i64, String, bool)],
  credential_names: &HashSet<String>, now: i64,
) -> Vec<String> {
  let mut findings = vec![];
  let mut name_kinds: HashMap<String, Vec<String>> = HashMap::new();
  for (kind, name, owner, cred, expires, source, exists) in rows {
    name_kinds.entry(name.to_lowercase()).or_default()
      .push(kind.clone());
    if *expires > 0 && *expires < now {
      findings.push(format!("「{name}」（{kind}）身份已过期"));
    } else if *expires > 0 && *expires < now + 7 * 86_400_000 {
      findings.push(format!("「{name}」（{kind}）身份 7 天内到期"));
    }
    if owner.trim().is_empty() {
      findings.push(format!("「{name}」（{kind}）无负责人"));
    }
    if let Some(cred_name) = cred.strip_prefix("credential:") {
      if !credential_names.contains(cred_name) {
        findings.push(format!(
          "「{name}」（{kind}）凭据引用 {cred} 悬空（凭据库无此条目）"));
      }
    }
    if source == "sync" && !exists {
      findings.push(format!(
        "「{name}」（{kind}）组件已不存在，登记陈旧（身份漂移）"));
    }
  }
  for (name, kinds) in name_kinds {
    let uniq: HashSet<&String> = kinds.iter().collect();
    if uniq.len() > 1 {
      findings.push(format!(
        "同名身份「{name}」跨 {} 类组件，审计易混淆", uniq.len()));
    }
  }
  findings.sort();
  findings
}

pub(crate) fn identity_components(
  s: &Store,
) -> Result<Vec<(String, String, String, String)>, String> {
  // (kind, name, tools_json, credential_ref)
  let mut out = vec![];
  let mut stmt = s.conn.prepare(
    "SELECT label, provider_id, account_uuid FROM account_pool",
  ).map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| {
    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?,
        r.get::<_, String>(2)?))
  }).map_err(|e| e.to_string())?;
  for row in rows {
    let (label, provider, uuid) = row.map_err(|e| e.to_string())?;
    let name = if label.trim().is_empty() {
      format!("{provider}:{uuid}") } else { label };
    out.push(("account".into(), name,
      serde_json::json!([format!("dispatch:{provider}")]).to_string(),
      String::new()));
  }
  let mut stmt = s.conn.prepare(
    "SELECT name, url, credential_ref FROM a2a_agents",
  ).map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| {
    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?,
        r.get::<_, String>(2)?))
  }).map_err(|e| e.to_string())?;
  for row in rows {
    let (name, url, cred) = row.map_err(|e| e.to_string())?;
    out.push(("a2a".into(), name,
      serde_json::json!([format!("a2a:{url}")]).to_string(), cred));
  }
  let mut stmt = s.conn.prepare(
    "SELECT name, tools_json, credential_ref FROM mcp_servers",
  ).map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| {
    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?,
        r.get::<_, String>(2)?))
  }).map_err(|e| e.to_string())?;
  for row in rows {
    let (name, tools_json, cred) = row.map_err(|e| e.to_string())?;
    let tools: Vec<String> =
      serde_json::from_str::<serde_json::Value>(&tools_json)
        .ok().and_then(|v| v.as_array().cloned()).unwrap_or_default()
        .iter().filter_map(|t| {
          t["name"].as_str().map(|n| format!("mcp:{name}:{n}"))
        }).collect();
    out.push(("mcp".into(), name,
      serde_json::to_string(&tools).unwrap(), cred));
  }
  Ok(out)
}

fn identity_value(s: &Store) -> Result<serde_json::Value, String> {
  let components = identity_components(s)?;
  let comp_keys: HashSet<String> = components.iter()
    .map(|(k, n, _, _)| identity_id(k, n)).collect();
  let cred_names: HashSet<String> = {
    let mut stmt = s.conn.prepare("SELECT name FROM credentials")
      .map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(0))
      .map_err(|e| e.to_string())?;
    rows.collect::<Result<HashSet<_>, _>>()
      .map_err(|e| e.to_string())?
  };
  let mut stmt = s.conn.prepare(
    "SELECT id,kind,name,owner,tools,credential_ref,expires_at_ms,\
     note,source,updated_at_ms FROM agent_identities \
     ORDER BY kind, name LIMIT 100",
  ).map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| {
    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?,
        r.get::<_, String>(2)?, r.get::<_, String>(3)?,
        r.get::<_, String>(4)?, r.get::<_, String>(5)?,
        r.get::<_, i64>(6)?, r.get::<_, String>(7)?,
        r.get::<_, String>(8)?, r.get::<_, i64>(9)?))
  }).map_err(|e| e.to_string())?;
  let mut items = vec![];
  let mut audit_rows = vec![];
  for row in rows {
    let (id, kind, name, owner, tools, cred, expires, note, source,
         updated) = row.map_err(|e| e.to_string())?;
    let exists = comp_keys.contains(&id);
    audit_rows.push((kind.clone(), name.clone(), owner.clone(),
      cred.clone(), expires, source.clone(), exists));
    items.push(serde_json::json!({
      "id": id, "kind": kind, "name": name, "owner": owner,
      "tools": serde_json::from_str::<serde_json::Value>(&tools)
        .unwrap_or_default(),
      "credentialRef": cred, "expiresAtMs": expires, "note": note,
      "source": source, "componentExists": exists,
      "updatedAtMs": updated,
    }));
  }
  let findings =
    identity_audit_findings(&audit_rows, &cred_names, now_ms());
  let unregistered = components.iter()
    .filter(|(k, n, _, _)| {
      !items.iter().any(|i| i["id"] == identity_id(k, n))
    }).count();
  Ok(serde_json::json!({
    "items": items, "findings": findings,
    "unregistered": unregistered,
    "note": format!("身份登记 {} 个，未登记组件 {} 个，审计发现 {} 项",
      items.len(), unregistered, findings.len()),
  }))
}

#[tauri::command]
pub fn agentos_identity_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, identity_value)
}

/// 从账号池/A2A/MCP 组件表同步登记（保留负责人/到期/备注）。
#[tauri::command]
pub fn agentos_identity_sync(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let components = identity_components(s)?;
    let now = now_ms();
    for (kind, name, tools, cred) in &components {
      s.conn.execute(
        "INSERT INTO agent_identities VALUES(?1,?2,?3,'',?4,?5,0,'','sync',?6,?6) \
         ON CONFLICT(id) DO UPDATE SET tools=?4, credential_ref=?5, \
         source='sync', updated_at_ms=?6",
        params![identity_id(kind, name), kind, name, tools, cred, now],
      ).map_err(|e| e.to_string())?;
    }
    let mut value = identity_value(s)?;
    value["note"] = serde_json::json!(format!(
      "已同步 {} 个组件身份（账号池/A2A/MCP）；{}",
      components.len(), value["note"].as_str().unwrap_or("")));
    Ok(value)
  })
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub fn agentos_identity_upsert(
  app: AppHandle, kind: String, name: String, owner: String,
  tools: Vec<String>, credential_ref: String, expires_at_ms: i64,
  note: String,
) -> Result<serde_json::Value, String> {
  if kind.trim().is_empty() || name.trim().is_empty() {
    return Err("身份 kind 与名称不能为空".into());
  }
  with_store(&app, |s| {
    let now = now_ms();
    s.conn.execute(
      "INSERT INTO agent_identities VALUES(?1,?2,?3,?4,?5,?6,?7,?8,'manual',?9,?9) \
       ON CONFLICT(id) DO UPDATE SET owner=?4, \
       tools=CASE WHEN ?5='[]' THEN tools ELSE ?5 END, \
       credential_ref=CASE WHEN ?6='' THEN credential_ref ELSE ?6 END, \
       expires_at_ms=?7, note=?8, updated_at_ms=?9",
      params![identity_id(kind.trim(), name.trim()), kind.trim(),
        name.trim(), owner.trim(),
        serde_json::to_string(&csv_list(&tools)).unwrap(),
        credential_ref.trim(), expires_at_ms, note.trim(), now],
    ).map_err(|e| e.to_string())?;
    identity_value(s)
  })
}

#[tauri::command]
pub fn agentos_identity_delete(
  app: AppHandle, id: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    s.conn.execute("DELETE FROM agent_identities WHERE id=?1",
      params![id]).map_err(|e| e.to_string())?;
    identity_value(s)
  })
}

// ---------- 3. 不可逆动作分级（OWASP 模式 6） ----------
// 工具动作分 autonomous（可自主）/ confirmation（不可逆，强制
// 人工确认）/ prohibited（禁止）三级。内置词表识别删除/发送/
// 支付/转账类；自定义规则（pattern 子串→tier）优先。confirmation
// 在工具闸口挂耐久审批门（计划哈希绑定 tool+args），批准后重新
// 发起同一调用放行一次（批准被消费）；prohibited 直接拦截。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ActionTierRule {
  pub pattern: String,
  pub tier: String, // autonomous|confirmation|prohibited
}
impl Default for ActionTierRule {
  fn default() -> Self {
    ActionTierRule { pattern: String::new(),
      tier: "confirmation".into() }
  }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ActionTierPolicy {
  pub enabled: bool,
  pub rules: Vec<ActionTierRule>,
  pub confirmation_keywords: Vec<String>,
  pub prohibited_keywords: Vec<String>,
}
impl Default for ActionTierPolicy {
  fn default() -> Self {
    ActionTierPolicy {
      enabled: false, rules: vec![],
      confirmation_keywords: [
        "delete", "remove", "drop", "send", "publish", "post",
        "pay", "payment", "transfer", "purchase", "order",
        "删除", "发送", "发布", "支付", "转账", "购买", "下单",
        "清空", "注销",
      ].iter().map(|s| s.to_string()).collect(),
      prohibited_keywords: vec![],
    }
  }
}

/// 动作分级（纯逻辑）：自定义规则 > prohibited 词 > confirmation
/// 词 > autonomous。返回 (tier, reason)。
pub fn classify_action(
  policy: &ActionTierPolicy, tool: &str, args: &str,
) -> (String, String) {
  let hay = format!("{} {}", tool.to_lowercase(), args.to_lowercase());
  for rule in &policy.rules {
    let pat = rule.pattern.trim().to_lowercase();
    if !pat.is_empty() && hay.contains(&pat)
      && matches!(rule.tier.as_str(),
        "autonomous" | "confirmation" | "prohibited")
    {
      return (rule.tier.clone(),
        format!("命中自定义规则「{}」→ {}", rule.pattern, rule.tier));
    }
  }
  for kw in &policy.prohibited_keywords {
    let kw = kw.trim().to_lowercase();
    if !kw.is_empty() && hay.contains(&kw) {
      return ("prohibited".into(),
        format!("命中禁止词「{kw}」"));
    }
  }
  for kw in &policy.confirmation_keywords {
    let kw = kw.trim().to_lowercase();
    if !kw.is_empty() && hay.contains(&kw) {
      return ("confirmation".into(),
        format!("不可逆动作词「{kw}」，强制人工确认"));
    }
  }
  ("autonomous".into(), "可逆/只读类动作，可自主执行".into())
}

fn action_tier_policy(s: &Store) -> ActionTierPolicy {
  setting_json(s, "action_tier_policy")
}

fn action_tier_value(s: &Store) -> Result<serde_json::Value, String> {
  let mut stmt = s.conn.prepare(
    "SELECT tool, action, detail, created_at_ms FROM tool_guard_log \
     WHERE action LIKE 'action_tier%' \
     ORDER BY created_at_ms DESC LIMIT 20",
  ).map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| {
    Ok(serde_json::json!({
      "tool": r.get::<_, String>(0)?,
      "action": r.get::<_, String>(1)?,
      "detail": r.get::<_, String>(2)?,
      "createdAtMs": r.get::<_, i64>(3)?,
    }))
  }).map_err(|e| e.to_string())?;
  let recent: Vec<_> = rows.collect::<Result<Vec<_>, _>>()
    .map_err(|e| e.to_string())?;
  Ok(serde_json::json!({
    "policy": action_tier_policy(s), "recent": recent,
    "note": "autonomous 自主 / confirmation 不可逆强制人工确认\
      （审批门批准后重发同一调用放行一次）/ prohibited 禁止",
  }))
}

#[tauri::command]
pub fn agentos_action_tier_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, action_tier_value)
}

#[tauri::command]
pub fn agentos_action_tier_set(
  app: AppHandle, policy: ActionTierPolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "action_tier_policy", &policy)?;
    action_tier_value(s)
  })
}

#[tauri::command]
pub fn agentos_action_tier_check(
  app: AppHandle, tool: String, args: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let policy = action_tier_policy(s);
    let (tier, reason) = classify_action(&policy, &tool, &args);
    Ok(serde_json::json!({
      "tool": tool, "tier": tier, "reason": reason,
      "enabled": policy.enabled,
      "note": format!("动作分级 {tier}：{reason}{}",
        if policy.enabled { "" } else { "（策略未启用，仅试算）" }),
    }))
  })
}

/// 工具闸口分级执法（round12 enforce_tool_call 调用）。
pub(crate) fn action_tier_enforce(
  s: &Store, tool: &str, args: &str,
) -> Result<(), String> {
  let policy = action_tier_policy(s);
  if !policy.enabled { return Ok(()); }
  let (tier, reason) = classify_action(&policy, tool, args);
  match tier.as_str() {
    "prohibited" => {
      let detail = format!("不可逆动作分级禁止：{tool}（{reason}）");
      log_decision(s, tool, "action_tier_block", &detail);
      Err(detail)
    }
    "confirmation" => {
      let plan_text = format!("action_tier:{tool}\nargs={}",
        args.chars().take(1000).collect::<String>());
      let hash = plan_hash(&plan_text);
      // 已批准且哈希匹配的审批门：放行一次并消费
      let approved: Option<String> = s.conn.query_row(
        "SELECT id FROM approval_gates WHERE plan_hash=?1 \
         AND status='approved' ORDER BY created_at_ms DESC LIMIT 1",
        params![hash], |r| r.get(0)).ok();
      if let Some(gate_id) = approved {
        let _ = s.conn.execute(
          "UPDATE approval_gates SET status='consumed' WHERE id=?1",
          params![gate_id]);
        log_decision(s, tool, "action_tier_allow",
          &format!("{tool} 人工确认后放行（{reason}，批准已消费）"));
        return Ok(());
      }
      let goal_id: Option<String> = s.conn.query_row(
        "SELECT id FROM goals ORDER BY created_at_ms DESC LIMIT 1",
        [], |r| r.get(0)).ok();
      match goal_id {
        Some(gid) => {
          // 同哈希 pending 门不重复建
          let pending: Option<String> = s.conn.query_row(
            "SELECT id FROM approval_gates WHERE plan_hash=?1 \
             AND status IN ('pending','escalated') LIMIT 1",
            params![hash], |r| r.get(0)).ok();
          let gate_id = match pending {
            Some(id) => id,
            None => approval_gate_create_in_store(s, &gid,
              &format!("不可逆动作确认：{tool}"), &plan_text,
              60, "", now_ms())?.id,
          };
          let detail = format!(
            "不可逆动作「{tool}」需人工确认（{reason}），已挂审批门 \
             {}…，批准后重新发起同一调用", &gate_id[..8.min(gate_id.len())]);
          log_decision(s, tool, "action_tier_gate", &detail);
          Err(detail)
        }
        None => {
          let detail = format!(
            "不可逆动作「{tool}」需人工确认（{reason}），且无目标可挂\
             审批门，本次拦截");
          log_decision(s, tool, "action_tier_block", &detail);
          Err(detail)
        }
      }
    }
    _ => Ok(()),
  }
}

// ---------- 4. 分层采样在线评测 ----------
// 在线评测 Tier2 分层采样：失败/高风险/长轨迹全采（100%），
// 常规低率采样；近期失败率升高或复核积压时常规采样率自适应
// 上调（漂移信号）。目标哈希稳定分桶，同一目标判定可复现。
// 派发结束自动 run（前端钩子），采样命中落账供 judge/复核。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct StratifiedPolicy {
  pub enabled: bool,
  pub base_rate_percent: f64,
  pub long_trajectory_nodes: i64,
  pub risk_keywords: Vec<String>,
  pub adaptive: bool,
}
impl Default for StratifiedPolicy {
  fn default() -> Self {
    StratifiedPolicy {
      enabled: false, base_rate_percent: 10.0,
      long_trajectory_nodes: 8,
      risk_keywords: ["支付", "删除", "发送", "pay", "delete",
        "send", "transfer"].iter().map(|s| s.to_string()).collect(),
      adaptive: true,
    }
  }
}

/// 分层判定（纯逻辑）：返回 (stratum, rate_percent, reason)。
/// adaptive_multiplier>1 时常规层采样率上调（封顶 100）。
pub fn stratified_decide(
  policy: &StratifiedPolicy, goal_failed: bool, risk_hit: bool,
  node_count: i64, adaptive_multiplier: f64,
) -> (String, f64, String) {
  if goal_failed {
    return ("failure".into(), 100.0, "目标失败，全采".into());
  }
  if risk_hit {
    return ("high_risk".into(), 100.0, "命中高风险词，全采".into());
  }
  if node_count >= policy.long_trajectory_nodes.max(1) {
    return ("long_trajectory".into(), 100.0,
      format!("长轨迹（{node_count} 节点），全采"));
  }
  let rate = (policy.base_rate_percent
    * adaptive_multiplier.max(1.0)).clamp(0.0, 100.0);
  ("routine".into(), round2(rate),
    format!("常规层采样率 {rate}%{}", if adaptive_multiplier > 1.0 {
      format!("（自适应上调 ×{}）", round2(adaptive_multiplier))
    } else { String::new() }))
}

/// 稳定分桶（纯逻辑）：目标 id 哈希 → 0-99。
pub fn sample_bucket(goal_id: &str) -> i64 {
  let hash = sha256_hex(goal_id);
  i64::from_str_radix(&hash[..8], 16).unwrap_or(0).rem_euclid(100)
}

fn stratified_policy(s: &Store) -> StratifiedPolicy {
  setting_json(s, "stratified_policy")
}

/// 自适应倍率：近 20 个终态目标失败率 + 复核积压。
fn adaptive_multiplier(s: &Store, policy: &StratifiedPolicy) -> f64 {
  if !policy.adaptive { return 1.0; }
  let (total, failed): (i64, i64) = s.conn.query_row(
    "SELECT COUNT(*), COALESCE(SUM(status='failed'),0) FROM \
     (SELECT status FROM goals WHERE status IN ('done','failed') \
      ORDER BY created_at_ms DESC LIMIT 20)",
    [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap_or((0, 0));
  let pending_review: i64 = s.conn.query_row(
    "SELECT COUNT(*) FROM review_queue WHERE status='pending'",
    [], |r| r.get(0)).unwrap_or(0);
  let mut mult: f64 = 1.0;
  if total >= 5 {
    let fail_rate = failed as f64 / total as f64;
    if fail_rate >= 0.3 { mult = 3.0; }
    else if fail_rate >= 0.15 { mult = 2.0; }
  }
  if pending_review >= 5 { mult = mult.max(2.0); }
  mult
}

fn stratified_value(s: &Store) -> Result<serde_json::Value, String> {
  let policy = stratified_policy(s);
  let mut stmt = s.conn.prepare(
    "SELECT goal_id,stratum,rate_percent,bucket,sampled,reason,\
     created_at_ms FROM stratified_samples \
     ORDER BY created_at_ms DESC LIMIT 30",
  ).map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| {
    Ok(serde_json::json!({
      "goalId": r.get::<_, String>(0)?,
      "stratum": r.get::<_, String>(1)?,
      "ratePercent": r.get::<_, f64>(2)?,
      "bucket": r.get::<_, i64>(3)?,
      "sampled": r.get::<_, i64>(4)? != 0,
      "reason": r.get::<_, String>(5)?,
      "createdAtMs": r.get::<_, i64>(6)?,
    }))
  }).map_err(|e| e.to_string())?;
  let items: Vec<_> = rows.collect::<Result<Vec<_>, _>>()
    .map_err(|e| e.to_string())?;
  let sampled = items.iter().filter(|i| i["sampled"] == true).count();
  Ok(serde_json::json!({
    "policy": policy, "items": items,
    "adaptiveMultiplier": adaptive_multiplier(s, &policy),
    "note": format!("分层采样记录 {} 条，命中 {} 条；失败/高风险/\
      长轨迹全采，常规 {}%（自适应 ×{}）",
      items.len(), sampled, policy.base_rate_percent,
      round2(adaptive_multiplier(s, &policy))),
  }))
}

#[tauri::command]
pub fn agentos_stratified_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, stratified_value)
}

#[tauri::command]
pub fn agentos_stratified_set(
  app: AppHandle, policy: StratifiedPolicy,
) -> Result<serde_json::Value, String> {
  let mut policy = policy;
  policy.base_rate_percent = policy.base_rate_percent.clamp(0.0, 100.0);
  policy.long_trajectory_nodes = policy.long_trajectory_nodes.clamp(2, 200);
  with_store(&app, |s| {
    setting_json_set(s, "stratified_policy", &policy)?;
    stratified_value(s)
  })
}

/// 对一个目标做分层采样判定并落账（同日同目标不重复）。
pub fn stratified_run_in_store(
  s: &Store, goal_id: &str,
) -> Result<serde_json::Value, String> {
  let policy = stratified_policy(s);
  let (title, input, status): (String, String, String) = s.conn
    .query_row("SELECT title,input,status FROM goals WHERE id=?1",
      params![goal_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
    .map_err(|_| "目标不存在（先选择目标）".to_string())?;
  let node_count: i64 = s.conn.query_row(
    "SELECT COUNT(*) FROM task_nodes WHERE goal_id=?1",
    params![goal_id], |r| r.get(0)).unwrap_or(0);
  let failed_nodes: i64 = s.conn.query_row(
    "SELECT COUNT(*) FROM task_nodes WHERE goal_id=?1 \
     AND status='failed'", params![goal_id], |r| r.get(0))
    .unwrap_or(0);
  let hay = format!("{title} {input}").to_lowercase();
  let risk_hit = policy.risk_keywords.iter().any(|kw| {
    let kw = kw.trim().to_lowercase();
    !kw.is_empty() && hay.contains(&kw)
  });
  let mult = adaptive_multiplier(s, &policy);
  let (stratum, rate, reason) = stratified_decide(&policy,
    status == "failed" || failed_nodes > 0, risk_hit, node_count, mult);
  let bucket = sample_bucket(goal_id);
  let sampled = (bucket as f64) < rate;
  if policy.enabled {
    let day_start = now_ms() - now_ms().rem_euclid(86_400_000);
    let exists: i64 = s.conn.query_row(
      "SELECT COUNT(*) FROM stratified_samples WHERE goal_id=?1 \
       AND created_at_ms>=?2", params![goal_id, day_start],
      |r| r.get(0)).unwrap_or(0);
    if exists == 0 {
      s.conn.execute(
        "INSERT INTO stratified_samples VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
        params![uuid::Uuid::new_v4().to_string(), goal_id, stratum,
          rate, bucket, sampled as i64, reason, now_ms()],
      ).map_err(|e| e.to_string())?;
      if sampled {
        let _ = s.append_event(goal_id, "goal.stratified_sample",
          &format!("分层采样命中（{stratum}，{reason}），纳入在线评测"));
      }
    }
  }
  Ok(serde_json::json!({
    "goalId": goal_id, "stratum": stratum, "ratePercent": rate,
    "bucket": bucket, "sampled": sampled, "reason": reason,
    "enabled": policy.enabled,
    "note": format!("分层采样{}：{stratum} 层，采样率 {rate}%，\
      分桶 {bucket}（{reason}）{}",
      if sampled { "命中" } else { "未命中" },
      if policy.enabled { "" } else { "（策略未启用，仅试算不落账）" }),
  }))
}

#[tauri::command]
pub fn agentos_stratified_run(
  app: AppHandle, goal_id: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let mut value = stratified_run_in_store(s, &goal_id)?;
    let state = stratified_value(s)?;
    value["items"] = state["items"].clone();
    value["policy"] = state["policy"].clone();
    Ok(value)
  })
}

// ---------- 5. 输入漂移监测 ----------
// 目标输入（标题+input）意图/关键词分布 vs 基线 PSI；新意图簇
// （基线没有、近期占比显著的词）提示评测集未覆盖，并算评测集
// 条目对近期高频词的覆盖率。与行为漂移（§17-3）互补：那是
// 输出侧行为，这是输入侧需求分布。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct InputDriftPolicy {
  pub enabled: bool,
  pub warn_psi: f64,
  pub alert_psi: f64,
  pub new_term_min_share_percent: f64,
}
impl Default for InputDriftPolicy {
  fn default() -> Self {
    InputDriftPolicy { enabled: false, warn_psi: 0.1,
      alert_psi: 0.25, new_term_min_share_percent: 3.0 }
  }
}

/// 输入分词（纯逻辑）：拉丁词（≥3）+ CJK 二元组。
pub fn input_terms(text: &str) -> Vec<String> {
  let mut terms = vec![];
  let mut word = String::new();
  let mut cjk: Vec<char> = vec![];
  let flush_word = |word: &mut String, terms: &mut Vec<String>| {
    if word.chars().count() >= 3 { terms.push(word.clone()); }
    word.clear();
  };
  let flush_cjk = |cjk: &mut Vec<char>, terms: &mut Vec<String>| {
    for pair in cjk.windows(2) {
      terms.push(pair.iter().collect());
    }
    cjk.clear();
  };
  for ch in text.chars() {
    if ch.is_ascii_alphanumeric() || ch == '_' {
      flush_cjk(&mut cjk, &mut terms);
      word.push(ch.to_ascii_lowercase());
    } else if ('\u{4e00}'..='\u{9fff}').contains(&ch) {
      flush_word(&mut word, &mut terms);
      cjk.push(ch);
    } else {
      flush_word(&mut word, &mut terms);
      flush_cjk(&mut cjk, &mut terms);
    }
  }
  flush_word(&mut word, &mut terms);
  flush_cjk(&mut cjk, &mut terms);
  terms
}

pub fn term_distribution(texts: &[String]) -> HashMap<String, i64> {
  let mut dist = HashMap::new();
  for text in texts {
    for term in input_terms(text) {
      *dist.entry(term).or_insert(0) += 1;
    }
  }
  dist
}

/// 新意图词（纯逻辑）：基线缺席且近期占比达阈值的词，按频次降序。
pub fn new_intent_terms(
  baseline: &HashMap<String, i64>, current: &HashMap<String, i64>,
  min_share_percent: f64,
) -> Vec<(String, i64, f64)> {
  let total: i64 = current.values().sum();
  if total == 0 { return vec![]; }
  let mut out: Vec<(String, i64, f64)> = current.iter()
    .filter(|(term, count)| {
      !baseline.contains_key(*term)
        && (**count as f64) * 100.0 / total as f64
          >= min_share_percent
    })
    .map(|(term, count)| (term.clone(), *count,
      round2(*count as f64 * 100.0 / total as f64)))
    .collect();
  out.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
  out.truncate(15);
  out
}

fn input_drift_policy(s: &Store) -> InputDriftPolicy {
  setting_json(s, "input_drift_policy")
}

fn goal_texts(
  s: &Store, since_ms: i64, until_ms: i64,
) -> Result<Vec<String>, String> {
  let mut stmt = s.conn.prepare(
    "SELECT title || ' ' || input FROM goals \
     WHERE created_at_ms>=?1 AND created_at_ms<?2",
  ).map_err(|e| e.to_string())?;
  let rows = stmt.query_map(params![since_ms, until_ms],
    |r| r.get::<_, String>(0)).map_err(|e| e.to_string())?;
  rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
}

fn input_drift_value(s: &Store) -> Result<serde_json::Value, String> {
  let policy = input_drift_policy(s);
  let baseline: Option<(String, String, i64)> = s.conn.query_row(
    "SELECT label, distribution_json, created_at_ms \
     FROM input_drift_baselines ORDER BY created_at_ms DESC LIMIT 1",
    [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).ok();
  let now = now_ms();
  let (base_dist, cur_texts, base_label) = match &baseline {
    Some((label, json, at)) => {
      let dist: HashMap<String, i64> =
        serde_json::from_str(json).unwrap_or_default();
      (dist, goal_texts(s, *at, now + 1)?, label.clone())
    }
    None => {
      let mid: i64 = s.conn.query_row(
        "SELECT COALESCE((MIN(created_at_ms)+MAX(created_at_ms))/2,0) \
         FROM goals", [], |r| r.get(0)).unwrap_or(0);
      (term_distribution(&goal_texts(s, 0, mid.max(1))?),
       goal_texts(s, mid, now + 1)?,
       "（无基线，时间中点分半预览）".into())
    }
  };
  let cur_dist = term_distribution(&cur_texts);
  let psi = population_stability_index(&base_dist, &cur_dist);
  let verdict = if psi >= policy.alert_psi { "显著漂移" }
    else if psi >= policy.warn_psi { "关注" } else { "稳定" };
  let new_terms = new_intent_terms(&base_dist, &cur_dist,
    policy.new_term_min_share_percent);
  // 评测集覆盖：近期高频词（前 30）被 eval_items 输入覆盖比例
  let mut top: Vec<(&String, &i64)> = cur_dist.iter().collect();
  top.sort_by(|a, b| b.1.cmp(a.1));
  top.truncate(30);
  let eval_texts: Vec<String> = {
    let mut stmt = s.conn.prepare("SELECT input FROM eval_items")
      .map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(0))
      .map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?
  };
  let eval_terms: HashSet<String> =
    term_distribution(&eval_texts).keys().cloned().collect();
  let covered = top.iter()
    .filter(|(term, _)| eval_terms.contains(*term)).count();
  let coverage = if top.is_empty() { 0.0 }
    else { round2(covered as f64 * 100.0 / top.len() as f64) };
  Ok(serde_json::json!({
    "policy": policy, "baselineLabel": base_label,
    "hasBaseline": baseline.is_some(), "psi": psi,
    "verdict": verdict,
    "currentGoals": cur_texts.len(),
    "newTerms": new_terms.iter().map(|(term, count, share)| {
      serde_json::json!({ "term": term, "count": count,
        "sharePercent": share })
    }).collect::<Vec<_>>(),
    "evalCoveragePercent": coverage,
    "note": format!("输入漂移{verdict}：PSI {psi}（基线「{base_label}」），\
      新意图词 {} 个，评测集覆盖近期高频词 {coverage}%{}",
      new_terms.len(),
      if new_terms.is_empty() { String::new() } else {
        "；新意图可能未被评测集覆盖，建议补评测条目".into()
      }),
  }))
}

#[tauri::command]
pub fn agentos_input_drift_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, input_drift_value)
}

#[tauri::command]
pub fn agentos_input_drift_set(
  app: AppHandle, policy: InputDriftPolicy,
) -> Result<serde_json::Value, String> {
  let mut policy = policy;
  policy.warn_psi = policy.warn_psi.clamp(0.0, 2.0);
  policy.alert_psi = policy.alert_psi.clamp(policy.warn_psi, 5.0);
  policy.new_term_min_share_percent =
    policy.new_term_min_share_percent.clamp(0.1, 50.0);
  with_store(&app, |s| {
    setting_json_set(s, "input_drift_policy", &policy)?;
    input_drift_value(s)
  })
}

#[tauri::command]
pub fn agentos_input_drift_snapshot(
  app: AppHandle, label: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let texts = goal_texts(s, 0, now_ms() + 1)?;
    if texts.is_empty() {
      return Err("尚无目标输入，无法建输入漂移基线".into());
    }
    let dist = term_distribution(&texts);
    let label = if label.trim().is_empty() {
      format!("输入基线 {}", now_ms()) } else { label };
    s.conn.execute(
      "INSERT INTO input_drift_baselines VALUES(?1,?2,?3,?4)",
      params![uuid::Uuid::new_v4().to_string(), label,
        serde_json::to_string(&dist).unwrap(), now_ms()],
    ).map_err(|e| e.to_string())?;
    let mut value = input_drift_value(s)?;
    value["note"] = serde_json::json!(format!(
      "已建输入漂移基线「{label}」（{} 个目标、{} 个词），\
       之后新目标输入与之算 PSI", texts.len(), dist.len()));
    Ok(value)
  })
}

// ---------- 6. Transcript 通道 ----------
// 节点消息带稳定 id（goal+node+role 哈希派生）与版本：重派同一
// 节点内容变化时版本 +1（旧内容哈希链留痕），seq 保持首次顺序；
// 每条带 content_hash 与 prev_hash 哈希链，导出/重放时可对账
// 验链（篡改/缺失可检出）。启用后派发计划自动登记 user 消息、
// 节点完成自动登记 assistant 消息（extra/mod 钩子）。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TranscriptPolicy {
  pub enabled: bool,
  pub max_content_chars: i64,
}
impl Default for TranscriptPolicy {
  fn default() -> Self {
    TranscriptPolicy { enabled: false, max_content_chars: 20000 }
  }
}

/// 稳定消息 id（纯逻辑）：同 goal+node+role 恒同 id。
pub fn transcript_message_id(
  goal_id: &str, node_id: &str, role: &str,
) -> String {
  format!("msg-{}", &sha256_hex(
    &format!("{goal_id}|{node_id}|{role}"))[..16])
}

pub fn transcript_content_hash(content: &str) -> String {
  sha256_hex(content)[..16].to_string()
}

/// 哈希链校验（纯逻辑）：按 seq 顺序 prev_hash 须等于上一条
/// content_hash（首条 prev 为空），seq 须连续递增。
pub fn transcript_chain_valid(
  rows: &[(i64, String, String)], // (seq, content_hash, prev_hash)
) -> (bool, Vec<String>) {
  let mut problems = vec![];
  let mut prev_hash = String::new();
  let mut prev_seq = 0i64;
  for (seq, hash, prev) in rows {
    if *seq != prev_seq + 1 {
      problems.push(format!("seq 跳变 {prev_seq}→{seq}（消息缺失？）"));
    }
    if *prev != prev_hash {
      problems.push(format!(
        "seq {seq} prev_hash 与上一条不一致（内容被改或顺序错乱）"));
    }
    prev_hash = hash.clone();
    prev_seq = *seq;
  }
  (problems.is_empty(), problems)
}

fn transcript_policy(s: &Store) -> TranscriptPolicy {
  setting_json(s, "transcript_policy")
}

/// 登记一条 transcript 消息（启用时；同 id 内容变化版本 +1，
/// 并更新其后消息的 prev_hash 链）。返回是否登记。
pub fn transcript_append_in_store(
  s: &Store, goal_id: &str, node_id: &str, role: &str,
  content: &str,
) -> Result<bool, String> {
  let policy = transcript_policy(s);
  if !policy.enabled || goal_id.is_empty()
    || content.trim().is_empty()
  {
    return Ok(false);
  }
  let content: String = content.chars()
    .take(policy.max_content_chars.max(100) as usize).collect();
  let id = if node_id.is_empty() {
    format!("msg-{}", &uuid::Uuid::new_v4().to_string()[..16])
  } else {
    transcript_message_id(goal_id, node_id, role)
  };
  let hash = transcript_content_hash(&content);
  let now = now_ms();
  let existing: Option<(i64, i64, String)> = s.conn.query_row(
    "SELECT seq, version, content_hash FROM transcript_messages \
     WHERE id=?1", params![id],
    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).ok();
  match existing {
    Some((_, _, old_hash)) if old_hash == hash => Ok(false),
    Some((seq, version, _)) => {
      s.conn.execute(
        "UPDATE transcript_messages SET version=?1, content=?2, \
         content_hash=?3, updated_at_ms=?4 WHERE id=?5",
        params![version + 1, content, hash, now, id],
      ).map_err(|e| e.to_string())?;
      // 修复后续消息 prev_hash 链
      let next_id: Option<String> = s.conn.query_row(
        "SELECT id FROM transcript_messages WHERE goal_id=?1 \
         AND seq=?2", params![goal_id, seq + 1], |r| r.get(0)).ok();
      if let Some(next_id) = next_id {
        s.conn.execute(
          "UPDATE transcript_messages SET prev_hash=?1 WHERE id=?2",
          params![hash, next_id]).map_err(|e| e.to_string())?;
      }
      Ok(true)
    }
    None => {
      let (seq, prev_hash): (i64, String) = s.conn.query_row(
        "SELECT COALESCE(MAX(seq),0)+1, COALESCE((SELECT content_hash \
         FROM transcript_messages WHERE goal_id=?1 \
         ORDER BY seq DESC LIMIT 1),'') FROM transcript_messages \
         WHERE goal_id=?1", params![goal_id],
        |r| Ok((r.get(0)?, r.get(1)?))).unwrap_or((1, String::new()));
      s.conn.execute(
        "INSERT INTO transcript_messages VALUES(?1,?2,?3,?4,?5,1,?6,?7,?8,?9,?9)",
        params![id, goal_id, node_id, role, seq, content, hash,
          prev_hash, now]).map_err(|e| e.to_string())?;
      Ok(true)
    }
  }
}

fn transcript_value(
  s: &Store, goal_id: &str,
) -> Result<serde_json::Value, String> {
  let mut stmt = s.conn.prepare(
    "SELECT id,node_id,role,seq,version,content,content_hash,\
     prev_hash,updated_at_ms FROM transcript_messages \
     WHERE goal_id=?1 ORDER BY seq LIMIT 200",
  ).map_err(|e| e.to_string())?;
  let rows = stmt.query_map(params![goal_id], |r| {
    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?,
        r.get::<_, String>(2)?, r.get::<_, i64>(3)?,
        r.get::<_, i64>(4)?, r.get::<_, String>(5)?,
        r.get::<_, String>(6)?, r.get::<_, String>(7)?,
        r.get::<_, i64>(8)?))
  }).map_err(|e| e.to_string())?;
  let mut items = vec![];
  let mut chain = vec![];
  for row in rows {
    let (id, node_id, role, seq, version, content, hash, prev,
         updated) = row.map_err(|e| e.to_string())?;
    chain.push((seq, hash.clone(), prev.clone()));
    items.push(serde_json::json!({
      "id": id, "nodeId": node_id, "role": role, "seq": seq,
      "version": version,
      "contentPreview": content.chars().take(300).collect::<String>(),
      "contentHash": hash, "prevHash": prev,
      "updatedAtMs": updated,
    }));
  }
  let (valid, problems) = transcript_chain_valid(&chain);
  Ok(serde_json::json!({
    "policy": transcript_policy(s), "goalId": goal_id,
    "items": items, "chainValid": valid, "problems": problems,
    "note": format!("Transcript {} 条消息，哈希链{}",
      items.len(),
      if valid { "完整可对账".into() }
      else { format!("异常：{}", problems.join("；")) }),
  }))
}

#[tauri::command]
pub fn agentos_transcript_get(
  app: AppHandle, goal_id: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| transcript_value(s, &goal_id))
}

#[tauri::command]
pub fn agentos_transcript_set(
  app: AppHandle, policy: TranscriptPolicy,
) -> Result<serde_json::Value, String> {
  let mut policy = policy;
  policy.max_content_chars = policy.max_content_chars.clamp(100, 200000);
  with_store(&app, |s| {
    setting_json_set(s, "transcript_policy", &policy)?;
    Ok(serde_json::json!({
      "policy": policy,
      "note": format!("Transcript 通道已{}（派发计划登记 user、\
        节点完成登记 assistant，稳定 id+版本+哈希链）",
        if policy.enabled { "启用" } else { "停用" }),
    }))
  })
}

#[tauri::command]
pub fn agentos_transcript_append(
  app: AppHandle, goal_id: String, node_id: String, role: String,
  content: String,
) -> Result<serde_json::Value, String> {
  if !matches!(role.as_str(), "user" | "assistant" | "system" | "tool") {
    return Err("role 需 user/assistant/system/tool".into());
  }
  with_store(&app, |s| {
    // 手工追加不受 enabled 限制：临时启用语义由调用方负责，
    // 这里直接登记（policy 只管自动钩子）
    let policy = transcript_policy(s);
    if !policy.enabled {
      setting_json_set(s, "transcript_policy",
        &TranscriptPolicy { enabled: true, ..policy })?;
    }
    let added = transcript_append_in_store(
      s, &goal_id, &node_id, &role, &content)?;
    let mut value = transcript_value(s, &goal_id)?;
    value["note"] = serde_json::json!(format!(
      "{}；{}", if added { "已登记消息" } else { "内容未变化，未新增版本" },
      value["note"].as_str().unwrap_or("")));
    Ok(value)
  })
}

/// 导出 transcript 为 Markdown（重放对账用，含 id/版本/哈希）。
#[tauri::command]
pub fn agentos_transcript_export(
  app: AppHandle, goal_id: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let mut stmt = s.conn.prepare(
      "SELECT id,role,seq,version,content,content_hash \
       FROM transcript_messages WHERE goal_id=?1 ORDER BY seq",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map(params![goal_id], |r| {
      Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?,
          r.get::<_, i64>(2)?, r.get::<_, i64>(3)?,
          r.get::<_, String>(4)?, r.get::<_, String>(5)?))
    }).map_err(|e| e.to_string())?;
    let mut md = format!("# Transcript {goal_id}\n\n");
    let mut count = 0;
    for row in rows {
      let (id, role, seq, version, content, hash) =
        row.map_err(|e| e.to_string())?;
      count += 1;
      md.push_str(&format!(
        "## #{seq} {role}（{id} v{version} hash {hash}）\n\n{content}\n\n"));
    }
    Ok(serde_json::json!({
      "goalId": goal_id, "count": count, "markdown": md,
      "note": format!("已导出 {count} 条 transcript 消息（Markdown，\
        含稳定 id/版本/哈希可对账）"),
    }))
  })
}

// ---------- 7. JIT 凭据轮换提醒（OWASP 模式 2） ----------
// 凭据库条目年龄跟踪：超过轮换周期（默认 24h，可按条目覆盖）
// 提醒轮换；长期未用建议回收。resolve_secret_value 每次解密
// 自动记 last_used（round5 钩子）。只提醒不自动改凭据——轮换
// 需在上游服务换新值后回凭据库更新（updated_at 刷新即清零）。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CredRotationPolicy {
  pub enabled: bool,
  pub default_rotate_hours: i64,
  pub unused_days: i64,
  pub warn_ahead_hours: i64,
}
impl Default for CredRotationPolicy {
  fn default() -> Self {
    CredRotationPolicy { enabled: false, default_rotate_hours: 24,
      unused_days: 30, warn_ahead_hours: 4 }
  }
}

/// 轮换判定（纯逻辑）：返回 (status, detail)。
/// status: ok|due_soon|overdue|snoozed|unused
pub fn credential_rotation_status(
  policy: &CredRotationPolicy, updated_at_ms: i64,
  last_used_ms: i64, rotate_hours: i64, snoozed_until_ms: i64,
  now: i64,
) -> (String, String) {
  let period = if rotate_hours > 0 { rotate_hours }
    else { policy.default_rotate_hours }.max(1);
  let age_hours = (now - updated_at_ms).max(0) / 3_600_000;
  if snoozed_until_ms > now {
    return ("snoozed".into(), format!(
      "已延后提醒（年龄 {age_hours}h / 周期 {period}h）"));
  }
  if last_used_ms > 0
    && now - last_used_ms > policy.unused_days.max(1) * 86_400_000
  {
    return ("unused".into(), format!(
      "超过 {} 天未使用，建议回收删除", policy.unused_days));
  }
  if age_hours >= period {
    return ("overdue".into(), format!(
      "已 {age_hours}h 未轮换（周期 {period}h），请在上游换新后更新凭据库"));
  }
  if age_hours >= period - policy.warn_ahead_hours.max(0) {
    return ("due_soon".into(), format!(
      "将在 {}h 内到期轮换（年龄 {age_hours}h / 周期 {period}h）",
      period - age_hours));
  }
  ("ok".into(), format!("年龄 {age_hours}h / 周期 {period}h"))
}

/// 凭据使用打点（round5 resolve_secret_value 调用，失败不阻断）。
pub fn credential_touch(s: &Store, name: &str) {
  let _ = s.conn.execute(
    "INSERT INTO credential_meta VALUES(?1,?2,0,'','',0) \
     ON CONFLICT(name) DO UPDATE SET last_used_ms=?2",
    params![name, now_ms()]);
}

fn cred_rotation_policy(s: &Store) -> CredRotationPolicy {
  setting_json(s, "cred_rotation_policy")
}

fn cred_rotation_value(s: &Store) -> Result<serde_json::Value, String> {
  let policy = cred_rotation_policy(s);
  let now = now_ms();
  let mut stmt = s.conn.prepare(
    "SELECT c.name, c.kind, c.created_at_ms, c.updated_at_ms, \
     COALESCE(m.last_used_ms,0), COALESCE(m.rotate_hours,0), \
     COALESCE(m.owner,''), COALESCE(m.note,''), \
     COALESCE(m.snoozed_until_ms,0) FROM credentials c \
     LEFT JOIN credential_meta m ON m.name=c.name \
     ORDER BY c.name LIMIT 100",
  ).map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| {
    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?,
        r.get::<_, i64>(2)?, r.get::<_, i64>(3)?,
        r.get::<_, i64>(4)?, r.get::<_, i64>(5)?,
        r.get::<_, String>(6)?, r.get::<_, String>(7)?,
        r.get::<_, i64>(8)?))
  }).map_err(|e| e.to_string())?;
  let mut items = vec![];
  let mut overdue = 0;
  let mut unused = 0;
  for row in rows {
    let (name, kind, created, updated, last_used, rotate_hours,
         owner, note, snoozed) = row.map_err(|e| e.to_string())?;
    let (status, detail) = credential_rotation_status(
      &policy, updated, last_used, rotate_hours, snoozed, now);
    if status == "overdue" { overdue += 1; }
    if status == "unused" { unused += 1; }
    items.push(serde_json::json!({
      "name": name, "kind": kind, "createdAtMs": created,
      "updatedAtMs": updated, "lastUsedMs": last_used,
      "rotateHours": rotate_hours, "owner": owner, "note": note,
      "status": status, "detail": detail,
    }));
  }
  Ok(serde_json::json!({
    "policy": policy, "items": items,
    "overdue": overdue, "unused": unused,
    "note": format!("凭据 {} 条，超期未轮换 {} 条，长期未用 {} 条\
      （默认周期 {}h；只提醒，轮换后更新凭据库即清零）",
      items.len(), overdue, unused, policy.default_rotate_hours),
  }))
}

#[tauri::command]
pub fn agentos_cred_rotation_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, cred_rotation_value)
}

#[tauri::command]
pub fn agentos_cred_rotation_set(
  app: AppHandle, policy: CredRotationPolicy,
) -> Result<serde_json::Value, String> {
  let mut policy = policy;
  policy.default_rotate_hours =
    policy.default_rotate_hours.clamp(1, 24 * 365);
  policy.unused_days = policy.unused_days.clamp(1, 3650);
  policy.warn_ahead_hours = policy.warn_ahead_hours.clamp(0, 24 * 30);
  with_store(&app, |s| {
    setting_json_set(s, "cred_rotation_policy", &policy)?;
    cred_rotation_value(s)
  })
}

#[tauri::command]
pub fn agentos_cred_rotation_update(
  app: AppHandle, name: String, rotate_hours: i64, owner: String,
  note: String, snooze_hours: i64,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let exists: i64 = s.conn.query_row(
      "SELECT COUNT(*) FROM credentials WHERE name=?1",
      params![name], |r| r.get(0)).unwrap_or(0);
    if exists == 0 {
      return Err(format!("凭据不存在: {name}"));
    }
    let snoozed = if snooze_hours > 0 {
      now_ms() + snooze_hours * 3_600_000 } else { 0 };
    s.conn.execute(
      "INSERT INTO credential_meta VALUES(?1,0,?2,?3,?4,?5) \
       ON CONFLICT(name) DO UPDATE SET rotate_hours=?2, owner=?3, \
       note=?4, snoozed_until_ms=?5",
      params![name, rotate_hours.max(0), owner.trim(), note.trim(),
        snoozed]).map_err(|e| e.to_string())?;
    cred_rotation_value(s)
  })
}

#[cfg(test)]
mod round14_tests {
  use super::*;

  #[test]
  fn delegation_narrow_intersection() {
    let parent: Vec<String> = ["tool:file*", "data:kb", "net:*"]
      .iter().map(|s| s.to_string()).collect();
    let task: Vec<String> = ["tool:file_read", "data:kb:read",
      "net:example.com"].iter().map(|s| s.to_string()).collect();
    let requested: Vec<String> = ["tool:file_read", "tool:shell",
      "data:kb:read", "net:example.com", "data:secret"]
      .iter().map(|s| s.to_string()).collect();
    let (granted, violations) =
      delegation_narrow(&parent, &task, &requested);
    assert_eq!(granted,
      vec!["tool:file_read", "data:kb:read", "net:example.com"]);
    assert_eq!(violations, vec!["tool:shell", "data:secret"]);
    assert!(scope_covered(&["*".into()], "anything"));
    assert!(!scope_covered(&["tool:file".into()], "tool:filex"));
  }

  #[test]
  fn delegation_tool_enforce_blocks_outside_scope() {
    let s = Store::open_memory().unwrap();
    setting_json_set(&s, "delegation_policy",
      &DelegationPolicy { enabled: true, ..Default::default() })
      .unwrap();
    s.conn.execute(
      "INSERT INTO delegation_records VALUES('d1','','p','c','[]','[]',\
       '[]','[\"tool:file_read\"]','active','',?1)",
      params![now_ms()]).unwrap();
    assert!(delegation_tool_enforce(&s, "file_read").is_ok());
    assert!(delegation_tool_enforce(&s, "shell_exec").is_err());
  }

  #[test]
  fn identity_audit_findings_cover_drift() {
    let now = 1_000_000_000_000i64;
    let rows = vec![
      ("mcp".into(), "docs".into(), "".into(),
       "credential:missing".into(), now - 1000, "sync".into(), false),
      ("a2a".into(), "docs".into(), "mary".into(), "".into(),
       now + 3 * 86_400_000, "sync".into(), true),
      ("account".into(), "acc1".into(), "mary".into(),
       "credential:ok".into(), 0, "sync".into(), true),
    ];
    let creds: HashSet<String> = ["ok".into()].into_iter().collect();
    let findings = identity_audit_findings(&rows, &creds, now);
    assert!(findings.iter().any(|f| f.contains("已过期")), "{findings:?}");
    assert!(findings.iter().any(|f| f.contains("无负责人")));
    assert!(findings.iter().any(|f| f.contains("悬空")));
    assert!(findings.iter().any(|f| f.contains("陈旧")));
    assert!(findings.iter().any(|f| f.contains("同名")));
    assert!(findings.iter().any(|f| f.contains("7 天内到期")));
  }

  #[test]
  fn action_tier_classify_and_gate_consume() {
    let mut policy = ActionTierPolicy::default();
    assert_eq!(classify_action(&policy, "file_read", "{}").0,
      "autonomous");
    assert_eq!(classify_action(&policy, "file_delete", "{}").0,
      "confirmation");
    assert_eq!(classify_action(&policy, "http_post",
      "{\"action\":\"发送通知\"}").0, "confirmation");
    policy.prohibited_keywords = vec!["rm -rf".into()];
    assert_eq!(classify_action(&policy, "shell",
      "rm -rf /").0, "prohibited");
    policy.rules = vec![ActionTierRule {
      pattern: "file_delete".into(), tier: "autonomous".into() }];
    assert_eq!(classify_action(&policy, "file_delete", "{}").0,
      "autonomous", "自定义规则优先");
    // 闸口：confirmation 挂门，批准后放行一次并消费
    let s = Store::open_memory().unwrap();
    s.conn.execute(
      "INSERT INTO goals VALUES('g1','t','in','peer','running',0,0,0)",
      []).unwrap();
    policy.rules = vec![];
    policy.enabled = true;
    setting_json_set(&s, "action_tier_policy", &policy).unwrap();
    assert!(action_tier_enforce(&s, "file_delete", "{}").is_err());
    // 重复发起不重复建门
    assert!(action_tier_enforce(&s, "file_delete", "{}").is_err());
    let gates: i64 = s.conn.query_row(
      "SELECT COUNT(*) FROM approval_gates", [], |r| r.get(0))
      .unwrap();
    assert_eq!(gates, 1);
    s.conn.execute(
      "UPDATE approval_gates SET status='approved'", []).unwrap();
    assert!(action_tier_enforce(&s, "file_delete", "{}").is_ok());
    // 批准已消费，再次发起重新挂门
    assert!(action_tier_enforce(&s, "file_delete", "{}").is_err());
    assert!(action_tier_enforce(&s, "file_read", "{}").is_ok());
  }

  #[test]
  fn stratified_strata_and_bucket() {
    let policy = StratifiedPolicy::default();
    assert_eq!(stratified_decide(&policy, true, false, 1, 1.0).1,
      100.0);
    assert_eq!(stratified_decide(&policy, false, true, 1, 1.0).0,
      "high_risk");
    assert_eq!(stratified_decide(&policy, false, false, 20, 1.0).0,
      "long_trajectory");
    let (_, rate, _) = stratified_decide(&policy, false, false, 1, 3.0);
    assert_eq!(rate, 30.0, "自适应上调");
    assert_eq!(sample_bucket("g1"), sample_bucket("g1"));
    assert!((0..100).contains(&sample_bucket("g1")));
    // 落账 + 同日去重
    let s = Store::open_memory().unwrap();
    s.conn.execute(
      "INSERT INTO goals VALUES('g1','普通目标','写周报','peer',\
       'done',0,0,0)", []).unwrap();
    setting_json_set(&s, "stratified_policy",
      &StratifiedPolicy { enabled: true,
        base_rate_percent: 100.0, ..Default::default() }).unwrap();
    let v = stratified_run_in_store(&s, "g1").unwrap();
    assert_eq!(v["sampled"], true);
    let _ = stratified_run_in_store(&s, "g1").unwrap();
    let n: i64 = s.conn.query_row(
      "SELECT COUNT(*) FROM stratified_samples", [], |r| r.get(0))
      .unwrap();
    assert_eq!(n, 1);
  }

  #[test]
  fn input_terms_and_new_intent() {
    let terms = input_terms("Write weekly report 写周报总结 report");
    assert!(terms.contains(&"report".to_string()));
    assert!(terms.contains(&"周报".to_string()));
    let base = term_distribution(&["写周报".into()]);
    let cur = term_distribution(
      &["做视频剪辑".into(), "视频剪辑发布".into()]);
    let new = new_intent_terms(&base, &cur, 3.0);
    assert!(new.iter().any(|(t, _, _)| t == "视频"), "{new:?}");
    assert!(new_intent_terms(&cur, &cur, 3.0).is_empty());
  }

  #[test]
  fn transcript_stable_id_version_and_chain() {
    let s = Store::open_memory().unwrap();
    setting_json_set(&s, "transcript_policy",
      &TranscriptPolicy { enabled: true, ..Default::default() })
      .unwrap();
    assert_eq!(transcript_message_id("g", "n", "user"),
      transcript_message_id("g", "n", "user"));
    assert!(transcript_append_in_store(&s, "g1", "n1", "user",
      "问题一").unwrap());
    assert!(transcript_append_in_store(&s, "g1", "n1", "assistant",
      "回答一").unwrap());
    // 同内容不新增版本
    assert!(!transcript_append_in_store(&s, "g1", "n1", "assistant",
      "回答一").unwrap());
    // 重派内容变化：版本 +1，seq 不变，链仍完整
    assert!(transcript_append_in_store(&s, "g1", "n1", "user",
      "问题一（改）").unwrap());
    let value = transcript_value(&s, "g1").unwrap();
    assert_eq!(value["items"].as_array().unwrap().len(), 2);
    assert_eq!(value["items"][0]["version"], 2);
    assert_eq!(value["chainValid"], true, "{}", value["note"]);
    // 篡改 prev_hash 检出
    let (valid, problems) = transcript_chain_valid(&[
      (1, "aaa".into(), "".into()),
      (2, "bbb".into(), "xxx".into()),
    ]);
    assert!(!valid && !problems.is_empty());
  }

  #[test]
  fn credential_rotation_statuses() {
    let policy = CredRotationPolicy::default();
    let now = 1_000_000_000_000i64;
    let hour = 3_600_000i64;
    assert_eq!(credential_rotation_status(
      &policy, now - hour, now, 0, 0, now).0, "ok");
    assert_eq!(credential_rotation_status(
      &policy, now - 21 * hour, now, 0, 0, now).0, "due_soon");
    assert_eq!(credential_rotation_status(
      &policy, now - 25 * hour, now, 0, 0, now).0, "overdue");
    assert_eq!(credential_rotation_status(
      &policy, now - 25 * hour, now, 0, now + hour, now).0,
      "snoozed");
    assert_eq!(credential_rotation_status(
      &policy, now - hour, now - 40 * 86_400_000, 0, 0, now).0,
      "unused");
    // 按条目周期覆盖
    assert_eq!(credential_rotation_status(
      &policy, now - 25 * hour, now, 720, 0, now).0, "ok");
    // touch 打点
    let s = Store::open_memory().unwrap();
    credential_touch(&s, "k1");
    let used: i64 = s.conn.query_row(
      "SELECT last_used_ms FROM credential_meta WHERE name='k1'",
      [], |r| r.get(0)).unwrap();
    assert!(used > 0);
  }
}

// ---------- §18-1 发布门（eval-as-release-gate） ----------
// prompt/策略/模型变更晋升前质量门：基线快照（评测集通过率、
// 轨迹均分、目标成功率）vs 当前，任一指标回归超容忍（默认
// 通过率跌 >3 个百分点）即 block，须人工 sign-off（审批门）
// 才能放行。持续评测七模式之 release gate 形态。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ReleaseGatePolicy {
  pub enabled: bool,
  pub max_pass_rate_drop_percent: f64,
  pub max_trajectory_drop: f64,
  pub max_success_drop_percent: f64,
}
impl Default for ReleaseGatePolicy {
  fn default() -> Self {
    ReleaseGatePolicy { enabled: false,
      max_pass_rate_drop_percent: 3.0, max_trajectory_drop: 5.0,
      max_success_drop_percent: 5.0 }
  }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct ReleaseMetrics {
  pub eval_pass_rate: f64,
  pub eval_runs: i64,
  pub trajectory_avg: f64,
  pub trajectory_samples: i64,
  pub success_rate: f64,
  pub terminal_goals: i64,
}

/// 发布门判定（纯逻辑）：返回 (pass, reasons)。无样本的指标跳过。
pub fn release_gate_verdict(
  policy: &ReleaseGatePolicy, baseline: &ReleaseMetrics,
  current: &ReleaseMetrics,
) -> (bool, Vec<String>) {
  let mut reasons = vec![];
  if baseline.eval_runs > 0 && current.eval_runs > 0 {
    let drop = baseline.eval_pass_rate - current.eval_pass_rate;
    if drop > policy.max_pass_rate_drop_percent {
      reasons.push(format!(
        "评测通过率回归 {drop:.1} 个百分点（{}%→{}%，容忍 {}）",
        round2(baseline.eval_pass_rate),
        round2(current.eval_pass_rate),
        policy.max_pass_rate_drop_percent));
    }
  }
  if baseline.trajectory_samples > 0 && current.trajectory_samples > 0 {
    let drop = baseline.trajectory_avg - current.trajectory_avg;
    if drop > policy.max_trajectory_drop {
      reasons.push(format!(
        "轨迹均分回归 {drop:.1}（{}→{}，容忍 {}）",
        round2(baseline.trajectory_avg),
        round2(current.trajectory_avg),
        policy.max_trajectory_drop));
    }
  }
  if baseline.terminal_goals >= 5 && current.terminal_goals >= 5 {
    let drop = baseline.success_rate - current.success_rate;
    if drop > policy.max_success_drop_percent {
      reasons.push(format!(
        "目标成功率回归 {drop:.1} 个百分点（{}%→{}%，容忍 {}）",
        round2(baseline.success_rate), round2(current.success_rate),
        policy.max_success_drop_percent));
    }
  }
  (reasons.is_empty(), reasons)
}

fn release_metrics(s: &Store, since_ms: i64) -> ReleaseMetrics {
  let (eval_pass_rate, eval_runs): (f64, i64) = s.conn.query_row(
    "SELECT COALESCE(AVG(pass_rate),0), COUNT(*) \
     FROM eval_dataset_runs WHERE created_at_ms>=?1",
    params![since_ms], |r| Ok((r.get(0)?, r.get(1)?)))
    .unwrap_or((0.0, 0));
  let (trajectory_avg, trajectory_samples): (f64, i64) = s.conn
    .query_row(
      "SELECT COALESCE(AVG(score),0), COUNT(*) FROM trajectory_scores \
       WHERE created_at_ms>=?1",
      params![since_ms], |r| Ok((r.get(0)?, r.get(1)?)))
    .unwrap_or((0.0, 0));
  let (terminal_goals, done): (i64, i64) = s.conn.query_row(
    "SELECT COUNT(*), COALESCE(SUM(status='done'),0) FROM goals \
     WHERE status IN ('done','failed') AND created_at_ms>=?1",
    params![since_ms], |r| Ok((r.get(0)?, r.get(1)?)))
    .unwrap_or((0, 0));
  ReleaseMetrics {
    eval_pass_rate: round2(eval_pass_rate * 100.0), eval_runs,
    trajectory_avg: round2(trajectory_avg), trajectory_samples,
    success_rate: if terminal_goals > 0 {
      round2(done as f64 * 100.0 / terminal_goals as f64)
    } else { 0.0 },
    terminal_goals,
  }
}

fn release_gate_policy(s: &Store) -> ReleaseGatePolicy {
  setting_json(s, "release_gate_policy")
}

fn release_gate_value(s: &Store) -> Result<serde_json::Value, String> {
  let policy = release_gate_policy(s);
  let baseline: Option<(String, ReleaseMetrics, i64)> =
    super::extra::setting_get(s, "release_gate_baseline")
      .and_then(|v| serde_json::from_str::<serde_json::Value>(&v).ok())
      .map(|v| (
        v["label"].as_str().unwrap_or("").to_string(),
        serde_json::from_value(v["metrics"].clone())
          .unwrap_or_default(),
        v["atMs"].as_i64().unwrap_or(0)));
  let current = release_metrics(s, baseline.as_ref()
    .map(|(_, _, at)| *at).unwrap_or(0));
  let (pass, reasons) = match &baseline {
    Some((_, base, _)) => release_gate_verdict(&policy, base, &current),
    None => (true, vec![]),
  };
  Ok(serde_json::json!({
    "policy": policy,
    "baselineLabel": baseline.as_ref().map(|(l, _, _)| l.clone()),
    "baseline": baseline.as_ref().map(|(_, m, _)| m.clone()),
    "current": current, "pass": pass, "reasons": reasons,
    "note": match &baseline {
      None => "尚无发布基线：变更前先快照，变更后跑评测再检查发布门"
        .to_string(),
      Some((label, _, _)) if pass => format!(
        "发布门通过（基线「{label}」）：无指标回归超容忍"),
      Some((label, _, _)) => format!(
        "发布门拦截（基线「{label}」）：{}", reasons.join("；")),
    },
  }))
}

#[tauri::command]
pub fn agentos_release_gate_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, release_gate_value)
}

#[tauri::command]
pub fn agentos_release_gate_set(
  app: AppHandle, policy: ReleaseGatePolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "release_gate_policy", &policy)?;
    release_gate_value(s)
  })
}

#[tauri::command]
pub fn agentos_release_gate_snapshot(
  app: AppHandle, label: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let metrics = release_metrics(s, 0);
    if metrics.eval_runs == 0 && metrics.trajectory_samples == 0
      && metrics.terminal_goals == 0
    {
      return Err("尚无评测/轨迹/终态目标数据，无法建发布基线".into());
    }
    let label = if label.trim().is_empty() {
      format!("发布基线 {}", now_ms()) } else { label };
    setting_json_set(s, "release_gate_baseline",
      &serde_json::json!({ "label": label, "metrics": metrics,
        "atMs": now_ms() }))?;
    let mut value = release_gate_value(s)?;
    value["note"] = serde_json::json!(format!(
      "已建发布基线「{label}」；变更后新数据与之比，回归超容忍拦截"));
    Ok(value)
  })
}

/// 发布门检查：不通过且启用时挂 sign-off 审批门。
#[tauri::command]
pub fn agentos_release_gate_check(
  app: AppHandle, change_label: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let mut value = release_gate_value(s)?;
    let policy = release_gate_policy(s);
    if policy.enabled && value["pass"] == false {
      let goal_id: Option<String> = s.conn.query_row(
        "SELECT id FROM goals ORDER BY created_at_ms DESC LIMIT 1",
        [], |r| r.get(0)).ok();
      if let Some(gid) = goal_id {
        let gate = approval_gate_create_in_store(s, &gid,
          &format!("发布门 sign-off：{change_label}"),
          &format!("release_gate:{change_label}\n{}",
            value["note"].as_str().unwrap_or("")),
          1440, "", now_ms())?;
        value["gateId"] = serde_json::json!(gate.id);
        value["note"] = serde_json::json!(format!(
          "{}；已挂 sign-off 审批门 {}…，人工批准后方可晋升",
          value["note"].as_str().unwrap_or(""), &gate.id[..8]));
      }
      log_decision(s, "release_gate", "deny",
        value["note"].as_str().unwrap_or(""));
    }
    Ok(value)
  })
}

// ---------- §18-2 工具速率限制（ASI02 工具滥用） ----------
// 每工具滑动窗口调用上限（tool_audit 计数），防失控循环刷爆
// 外部服务/账号配额。规则 pattern 前缀→窗口上限，默认规则兜底。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ToolRateRule {
  pub pattern: String,
  pub max_calls: i64,
  pub window_minutes: i64,
}
impl Default for ToolRateRule {
  fn default() -> Self {
    ToolRateRule { pattern: String::new(), max_calls: 60,
      window_minutes: 10 }
  }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ToolRatePolicy {
  pub enabled: bool,
  pub rules: Vec<ToolRateRule>,
  pub default_max_calls: i64,
  pub default_window_minutes: i64,
}
impl Default for ToolRatePolicy {
  fn default() -> Self {
    ToolRatePolicy { enabled: false, rules: vec![],
      default_max_calls: 120, default_window_minutes: 10 }
  }
}

/// 匹配工具的限速规则（纯逻辑）：最长 pattern 前缀优先。
pub fn tool_rate_rule_for<'a>(
  policy: &'a ToolRatePolicy, tool: &str,
) -> (i64, i64, String) {
  let tool_lower = tool.to_lowercase();
  let mut best: Option<&ToolRateRule> = None;
  for rule in &policy.rules {
    let pat = rule.pattern.trim().to_lowercase();
    if !pat.is_empty() && tool_lower.starts_with(&pat)
      && best.map(|b| pat.len() > b.pattern.trim().len())
        .unwrap_or(true)
    {
      best = Some(rule);
    }
  }
  match best {
    Some(rule) => (rule.max_calls.max(1),
      rule.window_minutes.max(1), rule.pattern.clone()),
    None => (policy.default_max_calls.max(1),
      policy.default_window_minutes.max(1), "（默认）".into()),
  }
}

fn tool_rate_policy(s: &Store) -> ToolRatePolicy {
  setting_json(s, "tool_rate_policy")
}

fn tool_rate_value(s: &Store) -> Result<serde_json::Value, String> {
  let policy = tool_rate_policy(s);
  let since = now_ms() - policy.default_window_minutes.max(1) * 60_000;
  let mut stmt = s.conn.prepare(
    "SELECT tool, COUNT(*) FROM tool_audit WHERE created_at_ms>=?1 \
     GROUP BY tool ORDER BY COUNT(*) DESC LIMIT 20",
  ).map_err(|e| e.to_string())?;
  let rows = stmt.query_map(params![since], |r| {
    Ok(serde_json::json!({
      "tool": r.get::<_, String>(0)?,
      "callsInWindow": r.get::<_, i64>(1)?,
    }))
  }).map_err(|e| e.to_string())?;
  let usage: Vec<_> = rows.collect::<Result<Vec<_>, _>>()
    .map_err(|e| e.to_string())?;
  Ok(serde_json::json!({
    "policy": policy, "usage": usage,
    "note": format!("默认限速 {} 次/{} 分钟（规则 {} 条）；\
      超限工具调用在闸口拦截", policy.default_max_calls,
      policy.default_window_minutes, policy.rules.len()),
  }))
}

#[tauri::command]
pub fn agentos_tool_rate_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, tool_rate_value)
}

#[tauri::command]
pub fn agentos_tool_rate_set(
  app: AppHandle, policy: ToolRatePolicy,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    setting_json_set(s, "tool_rate_policy", &policy)?;
    tool_rate_value(s)
  })
}

pub(crate) fn tool_rate_enforce(
  s: &Store, tool: &str,
) -> Result<(), String> {
  let policy = tool_rate_policy(s);
  if !policy.enabled { return Ok(()); }
  let (max_calls, window_minutes, pattern) =
    tool_rate_rule_for(&policy, tool);
  let since = now_ms() - window_minutes * 60_000;
  let calls: i64 = s.conn.query_row(
    "SELECT COUNT(*) FROM tool_audit WHERE tool=?1 \
     AND created_at_ms>=?2", params![tool, since], |r| r.get(0))
    .unwrap_or(0);
  if calls >= max_calls {
    let detail = format!(
      "工具速率限制：{tool} 近 {window_minutes} 分钟已调用 {calls} 次\
       （规则 {pattern} 上限 {max_calls}），本次拦截防失控刷爆");
    log_decision(s, tool, "tool_rate_block", &detail);
    return Err(detail);
  }
  Ok(())
}

// ---------- §18-3 紧急停止 kill switch（ASI10 失控 agent） ----------
// 全局急停：启用后派发计划直接拒绝、工具闸口全拦，带原因与
// 自动过期；恢复须人工解除。失控/被劫持时的可靠停止机制。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct KillSwitchPolicy {
  pub active: bool,
  pub reason: String,
  pub activated_at_ms: i64,
  pub expires_at_ms: i64,
}
impl Default for KillSwitchPolicy {
  fn default() -> Self {
    KillSwitchPolicy { active: false, reason: String::new(),
      activated_at_ms: 0, expires_at_ms: 0 }
  }
}

/// 急停是否生效（纯逻辑）：active 且未过期。
pub fn kill_switch_engaged(
  policy: &KillSwitchPolicy, now: i64,
) -> bool {
  policy.active
    && (policy.expires_at_ms == 0 || policy.expires_at_ms > now)
}

fn kill_switch_policy(s: &Store) -> KillSwitchPolicy {
  setting_json(s, "kill_switch_policy")
}

fn kill_switch_value(s: &Store) -> Result<serde_json::Value, String> {
  let policy = kill_switch_policy(s);
  let engaged = kill_switch_engaged(&policy, now_ms());
  Ok(serde_json::json!({
    "policy": policy, "engaged": engaged,
    "note": if engaged {
      format!("⛔ 紧急停止生效中：{}（派发与工具调用全拦，人工解除后恢复）",
        policy.reason)
    } else if policy.active {
      "紧急停止已自动过期，派发与工具恢复；可重新启用".into()
    } else {
      "紧急停止未启用；失控/疑似劫持时一键全停派发与工具".into()
    },
  }))
}

#[tauri::command]
pub fn agentos_kill_switch_get(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, kill_switch_value)
}

#[tauri::command]
pub fn agentos_kill_switch_set(
  app: AppHandle, active: bool, reason: String, ttl_minutes: i64,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let now = now_ms();
    let policy = KillSwitchPolicy {
      active,
      reason: if reason.trim().is_empty() {
        "人工紧急停止".into() } else { reason.trim().into() },
      activated_at_ms: if active { now } else { 0 },
      expires_at_ms: if active && ttl_minutes > 0 {
        now + ttl_minutes * 60_000 } else { 0 },
    };
    setting_json_set(s, "kill_switch_policy", &policy)?;
    log_decision(s, "kill_switch",
      if active { "deny" } else { "allow" },
      &format!("紧急停止{}：{}", if active { "启用" } else { "解除" },
        policy.reason));
    kill_switch_value(s)
  })
}

pub(crate) fn kill_switch_enforce(s: &Store) -> Result<(), String> {
  let policy = kill_switch_policy(s);
  if kill_switch_engaged(&policy, now_ms()) {
    return Err(format!(
      "⛔ 紧急停止生效中：{}（在紧急停止卡片解除后恢复）",
      policy.reason));
  }
  Ok(())
}

#[cfg(test)]
mod round18_tests {
  use super::*;

  #[test]
  fn release_gate_regression_blocks() {
    let policy = ReleaseGatePolicy::default();
    let base = ReleaseMetrics {
      eval_pass_rate: 90.0, eval_runs: 3, trajectory_avg: 80.0,
      trajectory_samples: 10, success_rate: 85.0,
      terminal_goals: 20 };
    let ok = ReleaseMetrics { eval_pass_rate: 88.0, ..base.clone() };
    assert!(release_gate_verdict(&policy, &base, &ok).0);
    let bad = ReleaseMetrics { eval_pass_rate: 80.0, ..base.clone() };
    let (pass, reasons) = release_gate_verdict(&policy, &base, &bad);
    assert!(!pass && reasons[0].contains("评测通过率"));
    // 无样本跳过
    let empty = ReleaseMetrics::default();
    assert!(release_gate_verdict(&policy, &base, &empty).0);
  }

  #[test]
  fn tool_rate_longest_prefix_and_enforce() {
    let policy = ToolRatePolicy {
      enabled: true,
      rules: vec![
        ToolRateRule { pattern: "mcp:".into(), max_calls: 5,
          window_minutes: 10 },
        ToolRateRule { pattern: "mcp:docs:".into(), max_calls: 2,
          window_minutes: 10 },
      ],
      ..Default::default() };
    assert_eq!(tool_rate_rule_for(&policy, "mcp:docs:search").0, 2);
    assert_eq!(tool_rate_rule_for(&policy, "mcp:other:x").0, 5);
    assert_eq!(tool_rate_rule_for(&policy, "file_read").0, 120);
    let s = Store::open_memory().unwrap();
    setting_json_set(&s, "tool_rate_policy", &policy).unwrap();
    for i in 0..2 {
      s.conn.execute(
        "INSERT INTO tool_audit VALUES(?1,'mcp:docs:search','{}',1,?2)",
        params![format!("a{i}"), now_ms()]).unwrap();
    }
    assert!(tool_rate_enforce(&s, "mcp:docs:search").is_err());
    assert!(tool_rate_enforce(&s, "file_read").is_ok());
  }

  #[test]
  fn kill_switch_engaged_and_expiry() {
    let now = 1_000_000i64;
    let mut policy = KillSwitchPolicy { active: true,
      reason: "失控".into(), activated_at_ms: now,
      expires_at_ms: 0 };
    assert!(kill_switch_engaged(&policy, now));
    policy.expires_at_ms = now - 1;
    assert!(!kill_switch_engaged(&policy, now));
    let s = Store::open_memory().unwrap();
    setting_json_set(&s, "kill_switch_policy",
      &KillSwitchPolicy { active: true, reason: "测试急停".into(),
        activated_at_ms: now_ms(), expires_at_ms: 0 }).unwrap();
    assert!(kill_switch_enforce(&s).is_err());
    setting_json_set(&s, "kill_switch_policy",
      &KillSwitchPolicy::default()).unwrap();
    assert!(kill_switch_enforce(&s).is_ok());
  }
}
