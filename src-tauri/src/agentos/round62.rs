//! 第62轮（2026-12-24，§64 十项）：模型清单完整、数据集血缘、许可证冲突、基座模型溯源、权重访问策略、工具链清单、组件哈希、推理供应商登记、清单新鲜度、来源证明。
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


// ---------- §64-1 模型清单完整 ----------
/// 模型清单完整判定（纯逻辑）。
pub fn aibommodel_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "undocumented_model" }
  else if rate < 0.98 { "inventory_partial" }
  else { "inventory_complete" }
}
value_fn!(aibommodel_value, "aibommodel_policy",
  "SELECT agent, models, documented,verdict \
   FROM ai_bom_model_inventories ORDER BY created_at_ms DESC LIMIT 40",
  "模型清单完整", "模型清单完整未启用");
fn aibommodel_manage(s: &Store, action: &str, agent: &str, models: &str, documented: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(models, 0).max(0);
      let b = pi(documented, 0).max(0);
      let verdict = aibommodel_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ai_bom_model_inventories VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("模型清单完整 {} → {}", agent,
          match verdict {
            "undocumented_model" => "⛔ 有模型未登记",
            "inventory_partial" => "⚠️ 清单不全",
            "inventory_complete" => "✅ 清单完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ai_bom_model_inventories")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("inventory_complete")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("模型清单完整扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_aibom_model_inventory_get, agentos_aibom_model_inventory_set, "aibommodel_policy", aibommodel_value);

#[tauri::command]
pub fn agentos_aibom_model_inventory_manage(app: AppHandle, action: String,
  agent: String, models: String, documented: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = aibommodel_manage(s, &action, &agent, &models, &documented)?;
    aibommodel_value(s, Some(last))
  })
}


// ---------- §64-2 数据集血缘 ----------
/// 数据集血缘判定（纯逻辑）。
pub fn aibomdata_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "untraced_dataset" }
  else if rate < 0.98 { "lineage_partial" }
  else { "lineage_complete" }
}
value_fn!(aibomdata_value, "aibomdata_policy",
  "SELECT agent, datasets, traced,verdict \
   FROM ai_bom_dataset_lineages ORDER BY created_at_ms DESC LIMIT 40",
  "数据集血缘", "数据集血缘未启用");
fn aibomdata_manage(s: &Store, action: &str, agent: &str, datasets: &str, traced: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(datasets, 0).max(0);
      let b = pi(traced, 0).max(0);
      let verdict = aibomdata_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ai_bom_dataset_lineages VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("数据集血缘 {} → {}", agent,
          match verdict {
            "untraced_dataset" => "⛔ 数据集无血缘",
            "lineage_partial" => "⚠️ 血缘不全",
            "lineage_complete" => "✅ 血缘完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ai_bom_dataset_lineages")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("lineage_complete")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("数据集血缘扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_aibom_dataset_lineage_get, agentos_aibom_dataset_lineage_set, "aibomdata_policy", aibomdata_value);

#[tauri::command]
pub fn agentos_aibom_dataset_lineage_manage(app: AppHandle, action: String,
  agent: String, datasets: String, traced: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = aibomdata_manage(s, &action, &agent, &datasets, &traced)?;
    aibomdata_value(s, Some(last))
  })
}


// ---------- §64-3 许可证冲突 ----------
/// 许可证冲突判定（纯逻辑）。
pub fn aibomlicense_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "license_conflict" }
  else if rate < 0.98 { "license_partial" }
  else { "license_cleared" }
}
value_fn!(aibomlicense_value, "aibomlicense_policy",
  "SELECT agent, components, cleared,verdict \
   FROM ai_bom_license_conflicts ORDER BY created_at_ms DESC LIMIT 40",
  "许可证冲突", "许可证冲突未启用");
fn aibomlicense_manage(s: &Store, action: &str, agent: &str, components: &str, cleared: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(components, 0).max(0);
      let b = pi(cleared, 0).max(0);
      let verdict = aibomlicense_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ai_bom_license_conflicts VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("许可证冲突 {} → {}", agent,
          match verdict {
            "license_conflict" => "⛔ 存在冲突",
            "license_partial" => "⚠️ 核查不全",
            "license_cleared" => "✅ 全部兼容",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ai_bom_license_conflicts")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("license_cleared")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("许可证冲突扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_aibom_license_conflict_get, agentos_aibom_license_conflict_set, "aibomlicense_policy", aibomlicense_value);

#[tauri::command]
pub fn agentos_aibom_license_conflict_manage(app: AppHandle, action: String,
  agent: String, components: String, cleared: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = aibomlicense_manage(s, &action, &agent, &components, &cleared)?;
    aibomlicense_value(s, Some(last))
  })
}


// ---------- §64-4 基座模型溯源 ----------
/// 基座模型溯源判定（纯逻辑）。
pub fn aibomlineage_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "undeclared_base" }
  else if rate < 0.98 { "base_partial" }
  else { "base_declared_all" }
}
value_fn!(aibomlineage_value, "aibomlineage_policy",
  "SELECT agent, models, declared,verdict \
   FROM ai_bom_base_lineages ORDER BY created_at_ms DESC LIMIT 40",
  "基座模型溯源", "基座模型溯源未启用");
fn aibomlineage_manage(s: &Store, action: &str, agent: &str, models: &str, declared: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(models, 0).max(0);
      let b = pi(declared, 0).max(0);
      let verdict = aibomlineage_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ai_bom_base_lineages VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("基座模型溯源 {} → {}", agent,
          match verdict {
            "undeclared_base" => "⛔ 基座未声明",
            "base_partial" => "⚠️ 声明不全",
            "base_declared_all" => "✅ 全声明",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ai_bom_base_lineages")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("base_declared_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("基座模型溯源扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_aibom_base_lineage_get, agentos_aibom_base_lineage_set, "aibomlineage_policy", aibomlineage_value);

#[tauri::command]
pub fn agentos_aibom_base_lineage_manage(app: AppHandle, action: String,
  agent: String, models: String, declared: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = aibomlineage_manage(s, &action, &agent, &models, &declared)?;
    aibomlineage_value(s, Some(last))
  })
}


// ---------- §64-5 权重访问策略 ----------
/// 权重访问策略判定（纯逻辑）。
pub fn aibomweight_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "weight_policy_missing" }
  else if rate < 0.98 { "weight_partial" }
  else { "weight_policy_bound" }
}
value_fn!(aibomweight_value, "aibomweight_policy",
  "SELECT agent, models, policy_bound,verdict \
   FROM ai_bom_weight_accesses ORDER BY created_at_ms DESC LIMIT 40",
  "权重访问策略", "权重访问策略未启用");
fn aibomweight_manage(s: &Store, action: &str, agent: &str, models: &str, policy_bound: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(models, 0).max(0);
      let b = pi(policy_bound, 0).max(0);
      let verdict = aibomweight_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ai_bom_weight_accesses VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("权重访问策略 {} → {}", agent,
          match verdict {
            "weight_policy_missing" => "⛔ 策略缺失",
            "weight_partial" => "⚠️ 绑定不全",
            "weight_policy_bound" => "✅ 全绑定",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ai_bom_weight_accesses")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("weight_policy_bound")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("权重访问策略扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_aibom_weight_access_get, agentos_aibom_weight_access_set, "aibomweight_policy", aibomweight_value);

#[tauri::command]
pub fn agentos_aibom_weight_access_manage(app: AppHandle, action: String,
  agent: String, models: String, policy_bound: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = aibomweight_manage(s, &action, &agent, &models, &policy_bound)?;
    aibomweight_value(s, Some(last))
  })
}


// ---------- §64-6 工具链清单 ----------
/// 工具链清单判定（纯逻辑）。
pub fn aibomtool_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "tool_off_inventory" }
  else if rate < 0.98 { "tool_partial" }
  else { "tool_inventoried_all" }
}
value_fn!(aibomtool_value, "aibomtool_policy",
  "SELECT agent, tools, inventoried,verdict \
   FROM ai_bom_tool_chains ORDER BY created_at_ms DESC LIMIT 40",
  "工具链清单", "工具链清单未启用");
fn aibomtool_manage(s: &Store, action: &str, agent: &str, tools: &str, inventoried: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tools, 0).max(0);
      let b = pi(inventoried, 0).max(0);
      let verdict = aibomtool_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ai_bom_tool_chains VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("工具链清单 {} → {}", agent,
          match verdict {
            "tool_off_inventory" => "⛔ 工具未入册",
            "tool_partial" => "⚠️ 入册不全",
            "tool_inventoried_all" => "✅ 全入册",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ai_bom_tool_chains")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("tool_inventoried_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("工具链清单扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_aibom_tool_chain_get, agentos_aibom_tool_chain_set, "aibomtool_policy", aibomtool_value);

#[tauri::command]
pub fn agentos_aibom_tool_chain_manage(app: AppHandle, action: String,
  agent: String, tools: String, inventoried: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = aibomtool_manage(s, &action, &agent, &tools, &inventoried)?;
    aibomtool_value(s, Some(last))
  })
}


// ---------- §64-7 组件哈希 ----------
/// 组件哈希判定（纯逻辑）。
pub fn aibomhash_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "unhashed_component" }
  else if rate < 0.98 { "hash_partial" }
  else { "hashed_all" }
}
value_fn!(aibomhash_value, "aibomhash_policy",
  "SELECT agent, components, hashed,verdict \
   FROM ai_bom_component_hashes ORDER BY created_at_ms DESC LIMIT 40",
  "组件哈希", "组件哈希未启用");
fn aibomhash_manage(s: &Store, action: &str, agent: &str, components: &str, hashed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(components, 0).max(0);
      let b = pi(hashed, 0).max(0);
      let verdict = aibomhash_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ai_bom_component_hashes VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("组件哈希 {} → {}", agent,
          match verdict {
            "unhashed_component" => "⛔ 组件无哈希",
            "hash_partial" => "⚠️ 哈希不全",
            "hashed_all" => "✅ 全哈希",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ai_bom_component_hashes")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("hashed_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("组件哈希扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_aibom_component_hash_get, agentos_aibom_component_hash_set, "aibomhash_policy", aibomhash_value);

#[tauri::command]
pub fn agentos_aibom_component_hash_manage(app: AppHandle, action: String,
  agent: String, components: String, hashed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = aibomhash_manage(s, &action, &agent, &components, &hashed)?;
    aibomhash_value(s, Some(last))
  })
}


// ---------- §64-8 推理供应商登记 ----------
/// 推理供应商登记判定（纯逻辑）。
pub fn aibomprovider_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "unregistered_provider" }
  else if rate < 0.98 { "provider_partial" }
  else { "provider_registered_all" }
}
value_fn!(aibomprovider_value, "aibomprovider_policy",
  "SELECT agent, providers, registered,verdict \
   FROM ai_bom_provider_registries ORDER BY created_at_ms DESC LIMIT 40",
  "推理供应商登记", "推理供应商登记未启用");
fn aibomprovider_manage(s: &Store, action: &str, agent: &str, providers: &str, registered: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(providers, 0).max(0);
      let b = pi(registered, 0).max(0);
      let verdict = aibomprovider_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ai_bom_provider_registries VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("推理供应商登记 {} → {}", agent,
          match verdict {
            "unregistered_provider" => "⛔ 供应商未登记",
            "provider_partial" => "⚠️ 登记不全",
            "provider_registered_all" => "✅ 全登记",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ai_bom_provider_registries")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("provider_registered_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("推理供应商登记扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_aibom_provider_registry_get, agentos_aibom_provider_registry_set, "aibomprovider_policy", aibomprovider_value);

#[tauri::command]
pub fn agentos_aibom_provider_registry_manage(app: AppHandle, action: String,
  agent: String, providers: String, registered: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = aibomprovider_manage(s, &action, &agent, &providers, &registered)?;
    aibomprovider_value(s, Some(last))
  })
}


// ---------- §64-9 清单新鲜度 ----------
/// 清单新鲜度判定（纯逻辑）。
pub fn aibomfresh_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "stale_inventory" }
  else if rate < 0.98 { "freshness_partial" }
  else { "inventory_current" }
}
value_fn!(aibomfresh_value, "aibomfresh_policy",
  "SELECT agent, components, current,verdict \
   FROM ai_bom_freshnesses ORDER BY created_at_ms DESC LIMIT 40",
  "清单新鲜度", "清单新鲜度未启用");
fn aibomfresh_manage(s: &Store, action: &str, agent: &str, components: &str, current: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(components, 0).max(0);
      let b = pi(current, 0).max(0);
      let verdict = aibomfresh_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ai_bom_freshnesses VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("清单新鲜度 {} → {}", agent,
          match verdict {
            "stale_inventory" => "⛔ 清单过期",
            "freshness_partial" => "⚠️ 部分过期",
            "inventory_current" => "✅ 清单现行",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ai_bom_freshnesses")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("inventory_current")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("清单新鲜度扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_aibom_freshness_get, agentos_aibom_freshness_set, "aibomfresh_policy", aibomfresh_value);

#[tauri::command]
pub fn agentos_aibom_freshness_manage(app: AppHandle, action: String,
  agent: String, components: String, current: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = aibomfresh_manage(s, &action, &agent, &components, &current)?;
    aibomfresh_value(s, Some(last))
  })
}


// ---------- §64-10 来源证明 ----------
/// 来源证明判定（纯逻辑）。
pub fn aibomattest_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.8 { "unattested_component" }
  else if rate < 0.98 { "attest_partial" }
  else { "attested_all" }
}
value_fn!(aibomattest_value, "aibomattest_policy",
  "SELECT agent, components, attested,verdict \
   FROM ai_bom_attestations ORDER BY created_at_ms DESC LIMIT 40",
  "来源证明", "来源证明未启用");
fn aibomattest_manage(s: &Store, action: &str, agent: &str, components: &str, attested: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(components, 0).max(0);
      let b = pi(attested, 0).max(0);
      let verdict = aibomattest_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ai_bom_attestations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("来源证明 {} → {}", agent,
          match verdict {
            "unattested_component" => "⛔ 无来源证明",
            "attest_partial" => "⚠️ 证明不全",
            "attested_all" => "✅ 全证明",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ai_bom_attestations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("attested_all")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("来源证明扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_aibom_attestation_get, agentos_aibom_attestation_set, "aibomattest_policy", aibomattest_value);

#[tauri::command]
pub fn agentos_aibom_attestation_manage(app: AppHandle, action: String,
  agent: String, components: String, attested: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = aibomattest_manage(s, &action, &agent, &components, &attested)?;
    aibomattest_value(s, Some(last))
  })
}



#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn aibommodel_round62() {
    assert_eq!(aibommodel_verdict(20, 14), "undocumented_model");
    assert_eq!(aibommodel_verdict(20, 20), "inventory_complete");
    let s = Store::open_memory().unwrap();
    let r = aibommodel_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "undocumented_model");
    let scan = aibommodel_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn aibomdata_round62() {
    assert_eq!(aibomdata_verdict(20, 14), "untraced_dataset");
    assert_eq!(aibomdata_verdict(20, 20), "lineage_complete");
    let s = Store::open_memory().unwrap();
    let r = aibomdata_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "untraced_dataset");
    let scan = aibomdata_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn aibomlicense_round62() {
    assert_eq!(aibomlicense_verdict(20, 16), "license_conflict");
    assert_eq!(aibomlicense_verdict(20, 20), "license_cleared");
    let s = Store::open_memory().unwrap();
    let r = aibomlicense_manage(&s, "audit", "x", "20", "16").unwrap();
    assert_eq!(r["verdict"], "license_conflict");
    let scan = aibomlicense_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn aibomlineage_round62() {
    assert_eq!(aibomlineage_verdict(20, 14), "undeclared_base");
    assert_eq!(aibomlineage_verdict(20, 20), "base_declared_all");
    let s = Store::open_memory().unwrap();
    let r = aibomlineage_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "undeclared_base");
    let scan = aibomlineage_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn aibomweight_round62() {
    assert_eq!(aibomweight_verdict(20, 14), "weight_policy_missing");
    assert_eq!(aibomweight_verdict(20, 20), "weight_policy_bound");
    let s = Store::open_memory().unwrap();
    let r = aibomweight_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "weight_policy_missing");
    let scan = aibomweight_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn aibomtool_round62() {
    assert_eq!(aibomtool_verdict(20, 16), "tool_off_inventory");
    assert_eq!(aibomtool_verdict(20, 20), "tool_inventoried_all");
    let s = Store::open_memory().unwrap();
    let r = aibomtool_manage(&s, "audit", "x", "20", "16").unwrap();
    assert_eq!(r["verdict"], "tool_off_inventory");
    let scan = aibomtool_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn aibomhash_round62() {
    assert_eq!(aibomhash_verdict(20, 16), "unhashed_component");
    assert_eq!(aibomhash_verdict(20, 20), "hashed_all");
    let s = Store::open_memory().unwrap();
    let r = aibomhash_manage(&s, "audit", "x", "20", "16").unwrap();
    assert_eq!(r["verdict"], "unhashed_component");
    let scan = aibomhash_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn aibomprovider_round62() {
    assert_eq!(aibomprovider_verdict(20, 14), "unregistered_provider");
    assert_eq!(aibomprovider_verdict(20, 20), "provider_registered_all");
    let s = Store::open_memory().unwrap();
    let r = aibomprovider_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "unregistered_provider");
    let scan = aibomprovider_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn aibomfresh_round62() {
    assert_eq!(aibomfresh_verdict(20, 14), "stale_inventory");
    assert_eq!(aibomfresh_verdict(20, 20), "inventory_current");
    let s = Store::open_memory().unwrap();
    let r = aibomfresh_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "stale_inventory");
    let scan = aibomfresh_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn aibomattest_round62() {
    assert_eq!(aibomattest_verdict(20, 14), "unattested_component");
    assert_eq!(aibomattest_verdict(20, 20), "attested_all");
    let s = Store::open_memory().unwrap();
    let r = aibomattest_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "unattested_component");
    let scan = aibomattest_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
