//! 第53轮（2026-12-24，§55 十项）：出口默认拒绝、工具目的地绑定、数据分级流向、隔离通道审核、通配域名禁用、协议方法绑定、元数据地址封堵、载荷上限、图片代理防泄、金丝雀植入。
//! 只借功能形态，不复制外部代码；新命令同步三处 ACL。
//! 登记/判定台账，边界在卡片与文档明示。
use super::round27::EnabledPolicy;
use super::store::{now_ms, Store};
use super::with_store;
use rusqlite::params;
use serde::Serialize;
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

fn pf(raw: &str, d: f64) -> f64 { raw.trim().parse().unwrap_or(d) }
fn pi(raw: &str, d: i64) -> i64 { raw.trim().parse().unwrap_or(d) }
fn pb(raw: &str) -> bool {
  matches!(raw.trim().to_lowercase().as_str(), "yes" | "true" | "1" | "是")
}

macro_rules! policy_cmds {
  ($get:ident, $set:ident, $key:expr, $value:ident) => {
    #[tauri::command]
    pub fn $get(app: AppHandle) -> Result<serde_json::Value, String> {
      with_store(&app, |s| $value(s, None))
    }
    #[tauri::command]
    pub fn $set(
      app: AppHandle, policy: EnabledPolicy,
    ) -> Result<serde_json::Value, String> {
      with_store(&app, |s| {
        setting_json_set(s, $key, &policy)?;
        $value(s, None)
      })
    }
  };
}

fn rows_json(s: &Store, sql: &str)
  -> Result<Vec<serde_json::Value>, String> {
  let mut stmt = s.conn.prepare(sql).map_err(|e| e.to_string())?;
  let cols: Vec<String> = stmt.column_names().iter()
    .map(|c| c.to_string()).collect();
  let rows = stmt.query_map([], |r| {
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
  rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
}

fn generic_value(s: &Store, last: Option<serde_json::Value>,
  policy_key: &str, sql: &str, label: &str, off: &str)
  -> Result<serde_json::Value, String> {
  let policy: EnabledPolicy = setting_json(s, policy_key);
  let items = rows_json(s, sql)?;
  let total = items.len();
  let note = match &last {
    Some(v) => v["note"].as_str().unwrap_or("").to_string(),
    None if policy.enabled =>
      format!("{label}已启用：{total} 条记录"),
    None => off.to_string(),
  };
  Ok(serde_json::json!({
    "policy": policy, "items": items, "last": last, "note": note,
  }))
}

macro_rules! value_fn {
  ($name:ident, $key:expr, $sql:expr, $label:expr, $off:expr) => {
    fn $name(s: &Store, last: Option<serde_json::Value>)
      -> Result<serde_json::Value, String> {
      generic_value(s, last, $key, $sql, $label, $off)
    }
  };
}





// ---------- §55-1 出口默认拒绝 ----------
/// 出口默认拒绝判定（纯逻辑）。
pub fn egressdeny_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "egress_open" }
  else if rate < 0.98 { "egress_partial_deny" }
  else { "egress_default_denied" }
}
value_fn!(egressdeny_value, "egressdeny_policy",
  "SELECT agent, destinations, default_denied,verdict \
   FROM egress_default_denies ORDER BY created_at_ms DESC LIMIT 40",
  "出口默认拒绝", "出口默认拒绝未启用");
fn egressdeny_manage(s: &Store, action: &str, agent: &str, destinations: &str, default_denied: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(destinations, 0).max(0);
      let b = pi(default_denied, 0).max(0);
      let verdict = egressdeny_verdict(a, b);
      s.conn.execute(
        "INSERT INTO egress_default_denies VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("出口默认拒绝 {} → {}", agent,
          match verdict {
            "egress_open" => "⛔ 出口敞开",
            "egress_partial_deny" => "⚠️ 部分默认拒绝",
            "egress_default_denied" => "✅ 默认拒绝",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM egress_default_denies")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("egress_default_denied")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("出口默认拒绝扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_egress_default_deny_get, agentos_egress_default_deny_set, "egressdeny_policy", egressdeny_value);

#[tauri::command]
pub fn agentos_egress_default_deny_manage(app: AppHandle, action: String,
  agent: String, destinations: String, default_denied: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = egressdeny_manage(s, &action, &agent, &destinations, &default_denied)?;
    egressdeny_value(s, Some(last))
  })
}


// ---------- §55-2 工具目的地绑定 ----------
/// 工具目的地绑定判定（纯逻辑）。
pub fn toolbound_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "global_list_only" }
  else if rate < 0.95 { "tool_binding_partial" }
  else { "tool_bound_all" }
}
value_fn!(toolbound_value, "toolbound_policy",
  "SELECT agent, tools, dest_bound,verdict \
   FROM tool_destination_bindings ORDER BY created_at_ms DESC LIMIT 40",
  "工具目的地绑定", "工具目的地绑定未启用");
fn toolbound_manage(s: &Store, action: &str, agent: &str, tools: &str, dest_bound: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tools, 0).max(0);
      let b = pi(dest_bound, 0).max(0);
      let verdict = toolbound_verdict(a, b);
      s.conn.execute(
        "INSERT INTO tool_destination_bindings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("工具目的地绑定 {} → {}", agent,
          match verdict {
            "global_list_only" => "⛔ 仅全局清单",
            "tool_binding_partial" => "⚠️ 绑定不全",
            "tool_bound_all" => "✅ 按工具绑定",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM tool_destination_bindings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("tool_bound_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("工具目的地绑定扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_tool_destination_binding_get, agentos_tool_destination_binding_set, "toolbound_policy", toolbound_value);

#[tauri::command]
pub fn agentos_tool_destination_binding_manage(app: AppHandle, action: String,
  agent: String, tools: String, dest_bound: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = toolbound_manage(s, &action, &agent, &tools, &dest_bound)?;
    toolbound_value(s, Some(last))
  })
}


// ---------- §55-3 数据分级流向 ----------
/// 数据分级流向判定（纯逻辑）。
pub fn dataclass_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "class_unruled" }
  else if rate < 0.95 { "class_partial" }
  else { "class_ruled_all" }
}
value_fn!(dataclass_value, "dataclass_policy",
  "SELECT agent, flows, class_ruled,verdict \
   FROM data_class_flows ORDER BY created_at_ms DESC LIMIT 40",
  "数据分级流向", "数据分级流向未启用");
fn dataclass_manage(s: &Store, action: &str, agent: &str, flows: &str, class_ruled: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(flows, 0).max(0);
      let b = pi(class_ruled, 0).max(0);
      let verdict = dataclass_verdict(a, b);
      s.conn.execute(
        "INSERT INTO data_class_flows VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("数据分级流向 {} → {}", agent,
          match verdict {
            "class_unruled" => "⛔ 分级无规则",
            "class_partial" => "⚠️ 分级不全",
            "class_ruled_all" => "✅ 分级受控",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM data_class_flows")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("class_ruled_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("数据分级流向扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_data_class_flow_get, agentos_data_class_flow_set, "dataclass_policy", dataclass_value);

#[tauri::command]
pub fn agentos_data_class_flow_manage(app: AppHandle, action: String,
  agent: String, flows: String, class_ruled: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = dataclass_manage(s, &action, &agent, &flows, &class_ruled)?;
    dataclass_value(s, Some(last))
  })
}


// ---------- §55-4 隔离通道审核 ----------
/// 隔离通道审核判定（纯逻辑）。
pub fn quarantine_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.6 { "binary_allow_deny" }
  else if rate < 0.9 { "quarantine_partial" }
  else { "quarantine_lane_all" }
}
value_fn!(quarantine_value, "quarantine_policy",
  "SELECT agent, outbound, quarantined,verdict \
   FROM egress_quarantine_lanes ORDER BY created_at_ms DESC LIMIT 40",
  "隔离通道审核", "隔离通道审核未启用");
fn quarantine_manage(s: &Store, action: &str, agent: &str, outbound: &str, quarantined: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(outbound, 0).max(0);
      let b = pi(quarantined, 0).max(0);
      let verdict = quarantine_verdict(a, b);
      s.conn.execute(
        "INSERT INTO egress_quarantine_lanes VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("隔离通道审核 {} → {}", agent,
          match verdict {
            "binary_allow_deny" => "⛔ 只有放行拒绝",
            "quarantine_partial" => "⚠️ 隔离不全",
            "quarantine_lane_all" => "✅ 隔离通道",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM egress_quarantine_lanes")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("quarantine_lane_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("隔离通道审核扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_egress_quarantine_lane_get, agentos_egress_quarantine_lane_set, "quarantine_policy", quarantine_value);

#[tauri::command]
pub fn agentos_egress_quarantine_lane_manage(app: AppHandle, action: String,
  agent: String, outbound: String, quarantined: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = quarantine_manage(s, &action, &agent, &outbound, &quarantined)?;
    quarantine_value(s, Some(last))
  })
}


// ---------- §55-5 通配域名禁用 ----------
/// 通配域名禁用判定（纯逻辑）。
pub fn wildcardban_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "wildcard_swallow" }
  else if rate < 0.98 { "wildcard_partial" }
  else { "exact_destination_all" }
}
value_fn!(wildcardban_value, "wildcardban_policy",
  "SELECT agent, allowlists, exact_only,verdict \
   FROM wildcard_domain_bans ORDER BY created_at_ms DESC LIMIT 40",
  "通配域名禁用", "通配域名禁用未启用");
fn wildcardban_manage(s: &Store, action: &str, agent: &str, allowlists: &str, exact_only: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(allowlists, 0).max(0);
      let b = pi(exact_only, 0).max(0);
      let verdict = wildcardban_verdict(a, b);
      s.conn.execute(
        "INSERT INTO wildcard_domain_bans VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("通配域名禁用 {} → {}", agent,
          match verdict {
            "wildcard_swallow" => "⛔ 通配吞域",
            "wildcard_partial" => "⚠️ 仍有通配",
            "exact_destination_all" => "✅ 精确目的地",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM wildcard_domain_bans")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("exact_destination_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("通配域名禁用扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_wildcard_domain_ban_get, agentos_wildcard_domain_ban_set, "wildcardban_policy", wildcardban_value);

#[tauri::command]
pub fn agentos_wildcard_domain_ban_manage(app: AppHandle, action: String,
  agent: String, allowlists: String, exact_only: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = wildcardban_manage(s, &action, &agent, &allowlists, &exact_only)?;
    wildcardban_value(s, Some(last))
  })
}


// ---------- §55-6 协议方法绑定 ----------
/// 协议方法绑定判定（纯逻辑）。
pub fn schemebind_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "scheme_blind" }
  else if rate < 0.95 { "method_partial" }
  else { "method_bound_all" }
}
value_fn!(schemebind_value, "schemebind_policy",
  "SELECT agent, entries, method_bound,verdict \
   FROM scheme_method_bindings ORDER BY created_at_ms DESC LIMIT 40",
  "协议方法绑定", "协议方法绑定未启用");
fn schemebind_manage(s: &Store, action: &str, agent: &str, entries: &str, method_bound: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(entries, 0).max(0);
      let b = pi(method_bound, 0).max(0);
      let verdict = schemebind_verdict(a, b);
      s.conn.execute(
        "INSERT INTO scheme_method_bindings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("协议方法绑定 {} → {}", agent,
          match verdict {
            "scheme_blind" => "⛔ 协议盲批",
            "method_partial" => "⚠️ 方法绑定不全",
            "method_bound_all" => "✅ 方法已绑定",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM scheme_method_bindings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("method_bound_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("协议方法绑定扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_scheme_method_binding_get, agentos_scheme_method_binding_set, "schemebind_policy", schemebind_value);

#[tauri::command]
pub fn agentos_scheme_method_binding_manage(app: AppHandle, action: String,
  agent: String, entries: String, method_bound: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = schemebind_manage(s, &action, &agent, &entries, &method_bound)?;
    schemebind_value(s, Some(last))
  })
}


// ---------- §55-7 元数据地址封堵 ----------
/// 元数据地址封堵判定（纯逻辑）。
pub fn metadatablock_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "metadata_reachable" }
  else if rate < 0.98 { "metadata_partial" }
  else { "metadata_blocked_all" }
}
value_fn!(metadatablock_value, "metadatablock_policy",
  "SELECT agent, routes, metadata_blocked,verdict \
   FROM metadata_address_blocks ORDER BY created_at_ms DESC LIMIT 40",
  "元数据地址封堵", "元数据地址封堵未启用");
fn metadatablock_manage(s: &Store, action: &str, agent: &str, routes: &str, metadata_blocked: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(routes, 0).max(0);
      let b = pi(metadata_blocked, 0).max(0);
      let verdict = metadatablock_verdict(a, b);
      s.conn.execute(
        "INSERT INTO metadata_address_blocks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("元数据地址封堵 {} → {}", agent,
          match verdict {
            "metadata_reachable" => "⛔ 元数据可达",
            "metadata_partial" => "⚠️ 封堵不全",
            "metadata_blocked_all" => "✅ 元数据封堵",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM metadata_address_blocks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("metadata_blocked_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("元数据地址封堵扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_metadata_address_block_get, agentos_metadata_address_block_set, "metadatablock_policy", metadatablock_value);

#[tauri::command]
pub fn agentos_metadata_address_block_manage(app: AppHandle, action: String,
  agent: String, routes: String, metadata_blocked: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = metadatablock_manage(s, &action, &agent, &routes, &metadata_blocked)?;
    metadatablock_value(s, Some(last))
  })
}


// ---------- §55-8 载荷上限 ----------
/// 载荷上限判定（纯逻辑）。
pub fn payloadcap_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "payload_unbounded" }
  else if rate < 0.95 { "payload_partial" }
  else { "payload_capped_all" }
}
value_fn!(payloadcap_value, "payloadcap_policy",
  "SELECT agent, destinations, body_capped,verdict \
   FROM egress_payload_caps ORDER BY created_at_ms DESC LIMIT 40",
  "载荷上限", "载荷上限未启用");
fn payloadcap_manage(s: &Store, action: &str, agent: &str, destinations: &str, body_capped: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(destinations, 0).max(0);
      let b = pi(body_capped, 0).max(0);
      let verdict = payloadcap_verdict(a, b);
      s.conn.execute(
        "INSERT INTO egress_payload_caps VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("载荷上限 {} → {}", agent,
          match verdict {
            "payload_unbounded" => "⛔ 载荷无界",
            "payload_partial" => "⚠️ 限载不全",
            "payload_capped_all" => "✅ 载荷已限",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM egress_payload_caps")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("payload_capped_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("载荷上限扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_egress_payload_cap_get, agentos_egress_payload_cap_set, "payloadcap_policy", payloadcap_value);

#[tauri::command]
pub fn agentos_egress_payload_cap_manage(app: AppHandle, action: String,
  agent: String, destinations: String, body_capped: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = payloadcap_manage(s, &action, &agent, &destinations, &body_capped)?;
    payloadcap_value(s, Some(last))
  })
}


// ---------- §55-9 图片代理防泄 ----------
/// 图片代理防泄判定（纯逻辑）。
pub fn imageproxy_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.7 { "image_direct_leak" }
  else if rate < 0.95 { "image_partial" }
  else { "image_proxied_all" }
}
value_fn!(imageproxy_value, "imageproxy_policy",
  "SELECT agent, channels, proxied,verdict \
   FROM image_proxy_exfils ORDER BY created_at_ms DESC LIMIT 40",
  "图片代理防泄", "图片代理防泄未启用");
fn imageproxy_manage(s: &Store, action: &str, agent: &str, channels: &str, proxied: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(channels, 0).max(0);
      let b = pi(proxied, 0).max(0);
      let verdict = imageproxy_verdict(a, b);
      s.conn.execute(
        "INSERT INTO image_proxy_exfils VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("图片代理防泄 {} → {}", agent,
          match verdict {
            "image_direct_leak" => "⛔ 图片直连外泄",
            "image_partial" => "⚠️ 代理不全",
            "image_proxied_all" => "✅ 图片已代理",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM image_proxy_exfils")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("image_proxied_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("图片代理防泄扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_image_proxy_exfil_get, agentos_image_proxy_exfil_set, "imageproxy_policy", imageproxy_value);

#[tauri::command]
pub fn agentos_image_proxy_exfil_manage(app: AppHandle, action: String,
  agent: String, channels: String, proxied: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = imageproxy_manage(s, &action, &agent, &channels, &proxied)?;
    imageproxy_value(s, Some(last))
  })
}


// ---------- §55-10 金丝雀植入 ----------
/// 金丝雀植入判定（纯逻辑）。
pub fn canaryplant_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.6 { "failure_silent" }
  else if rate < 0.9 { "canary_partial" }
  else { "canary_planted_all" }
}
value_fn!(canaryplant_value, "canaryplant_policy",
  "SELECT agent, lists, canaried,verdict \
   FROM egress_canary_plants ORDER BY created_at_ms DESC LIMIT 40",
  "金丝雀植入", "金丝雀植入未启用");
fn canaryplant_manage(s: &Store, action: &str, agent: &str, lists: &str, canaried: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(lists, 0).max(0);
      let b = pi(canaried, 0).max(0);
      let verdict = canaryplant_verdict(a, b);
      s.conn.execute(
        "INSERT INTO egress_canary_plants VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("金丝雀植入 {} → {}", agent,
          match verdict {
            "failure_silent" => "⛔ 失效无声",
            "canary_partial" => "⚠️ 金丝雀不全",
            "canary_planted_all" => "✅ 金丝雀已植",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM egress_canary_plants")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("canary_planted_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("金丝雀植入扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_egress_canary_plant_get, agentos_egress_canary_plant_set, "canaryplant_policy", canaryplant_value);

#[tauri::command]
pub fn agentos_egress_canary_plant_manage(app: AppHandle, action: String,
  agent: String, lists: String, canaried: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = canaryplant_manage(s, &action, &agent, &lists, &canaried)?;
    canaryplant_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn egressdeny_round53() {
    assert_eq!(egressdeny_verdict(20, 14), "egress_open");
    assert_eq!(egressdeny_verdict(20, 20), "egress_default_denied");
    let s = Store::open_memory().unwrap();
    let r = egressdeny_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "egress_open");
    let scan = egressdeny_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn toolbound_round53() {
    assert_eq!(toolbound_verdict(20, 12), "global_list_only");
    assert_eq!(toolbound_verdict(20, 20), "tool_bound_all");
    let s = Store::open_memory().unwrap();
    let r = toolbound_manage(&s, "audit", "x", "20", "12").unwrap();
    assert_eq!(r["verdict"], "global_list_only");
    let scan = toolbound_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn dataclass_round53() {
    assert_eq!(dataclass_verdict(20, 12), "class_unruled");
    assert_eq!(dataclass_verdict(20, 20), "class_ruled_all");
    let s = Store::open_memory().unwrap();
    let r = dataclass_manage(&s, "audit", "x", "20", "12").unwrap();
    assert_eq!(r["verdict"], "class_unruled");
    let scan = dataclass_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn quarantine_round53() {
    assert_eq!(quarantine_verdict(20, 10), "binary_allow_deny");
    assert_eq!(quarantine_verdict(20, 20), "quarantine_lane_all");
    let s = Store::open_memory().unwrap();
    let r = quarantine_manage(&s, "audit", "x", "20", "10").unwrap();
    assert_eq!(r["verdict"], "binary_allow_deny");
    let scan = quarantine_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn wildcardban_round53() {
    assert_eq!(wildcardban_verdict(20, 14), "wildcard_swallow");
    assert_eq!(wildcardban_verdict(20, 20), "exact_destination_all");
    let s = Store::open_memory().unwrap();
    let r = wildcardban_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "wildcard_swallow");
    let scan = wildcardban_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn schemebind_round53() {
    assert_eq!(schemebind_verdict(20, 12), "scheme_blind");
    assert_eq!(schemebind_verdict(20, 20), "method_bound_all");
    let s = Store::open_memory().unwrap();
    let r = schemebind_manage(&s, "audit", "x", "20", "12").unwrap();
    assert_eq!(r["verdict"], "scheme_blind");
    let scan = schemebind_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn metadatablock_round53() {
    assert_eq!(metadatablock_verdict(20, 14), "metadata_reachable");
    assert_eq!(metadatablock_verdict(20, 20), "metadata_blocked_all");
    let s = Store::open_memory().unwrap();
    let r = metadatablock_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "metadata_reachable");
    let scan = metadatablock_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn payloadcap_round53() {
    assert_eq!(payloadcap_verdict(20, 12), "payload_unbounded");
    assert_eq!(payloadcap_verdict(20, 20), "payload_capped_all");
    let s = Store::open_memory().unwrap();
    let r = payloadcap_manage(&s, "audit", "x", "20", "12").unwrap();
    assert_eq!(r["verdict"], "payload_unbounded");
    let scan = payloadcap_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn imageproxy_round53() {
    assert_eq!(imageproxy_verdict(20, 12), "image_direct_leak");
    assert_eq!(imageproxy_verdict(20, 20), "image_proxied_all");
    let s = Store::open_memory().unwrap();
    let r = imageproxy_manage(&s, "audit", "x", "20", "12").unwrap();
    assert_eq!(r["verdict"], "image_direct_leak");
    let scan = imageproxy_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn canaryplant_round53() {
    assert_eq!(canaryplant_verdict(20, 10), "failure_silent");
    assert_eq!(canaryplant_verdict(20, 20), "canary_planted_all");
    let s = Store::open_memory().unwrap();
    let r = canaryplant_manage(&s, "audit", "x", "20", "10").unwrap();
    assert_eq!(r["verdict"], "failure_silent");
    let scan = canaryplant_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
