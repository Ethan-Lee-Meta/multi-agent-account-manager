//! 第112轮（2026-12-24，§114 十项）：结果成本、循环二次成本、缓存前缀布局、缓存盈亏平衡、难度路由、预算账本上限、输出长度封顶、上下文编辑、失败升级一次、工具面修剪。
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


// ---------- §114-1 结果成本 ----------
/// 结果成本判定（纯逻辑）。
pub fn ce_outcomeprice_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ce_outcomeprice_value, "ce_outcomeprice_policy",
  "SELECT agent, runs, priced,verdict \
   FROM ce_cost_per_outcomes ORDER BY created_at_ms DESC LIMIT 40",
  "结果成本", "结果成本未启用");
fn ce_outcomeprice_manage(s: &Store, action: &str, agent: &str, runs: &str, priced: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(runs, 0).max(0);
      let b = pi(priced, 0).max(0);
      let verdict = ce_outcomeprice_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ce_cost_per_outcomes VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("结果成本 {} → {}", agent,
          match verdict {
            "bad" => "只看每令牌单价",
            "mid" => "计价覆盖不全",
            "good" => "结果成本完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ce_cost_per_outcomes")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("结果成本扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ce_cost_per_outcome_get, agentos_ce_cost_per_outcome_set, "ce_outcomeprice_policy", ce_outcomeprice_value);

#[tauri::command]
pub fn agentos_ce_cost_per_outcome_manage(app: AppHandle, action: String,
  agent: String, runs: String, priced: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ce_outcomeprice_manage(s, &action, &agent, &runs, &priced)?;
    ce_outcomeprice_value(s, Some(last))
  })
}


// ---------- §114-2 循环二次成本 ----------
/// 循环二次成本判定（纯逻辑）。
pub fn ce_loopquadratic_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ce_loopquadratic_value, "ce_loopquadratic_policy",
  "SELECT agent, runs, controlled,verdict \
   FROM ce_loop_cost_quadratics ORDER BY created_at_ms DESC LIMIT 40",
  "循环二次成本", "循环二次成本未启用");
fn ce_loopquadratic_manage(s: &Store, action: &str, agent: &str, runs: &str, controlled: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(runs, 0).max(0);
      let b = pi(controlled, 0).max(0);
      let verdict = ce_loopquadratic_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ce_loop_cost_quadratics VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("循环二次成本 {} → {}", agent,
          match verdict {
            "bad" => "步数越多重发越贵",
            "mid" => "受控覆盖不全",
            "good" => "循环成本完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ce_loop_cost_quadratics")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("循环二次成本扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ce_loop_cost_quadratic_get, agentos_ce_loop_cost_quadratic_set, "ce_loopquadratic_policy", ce_loopquadratic_value);

#[tauri::command]
pub fn agentos_ce_loop_cost_quadratic_manage(app: AppHandle, action: String,
  agent: String, runs: String, controlled: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ce_loopquadratic_manage(s, &action, &agent, &runs, &controlled)?;
    ce_loopquadratic_value(s, Some(last))
  })
}


// ---------- §114-3 缓存前缀布局 ----------
/// 缓存前缀布局判定（纯逻辑）。
pub fn ce_prefixlayout_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ce_prefixlayout_value, "ce_prefixlayout_policy",
  "SELECT agent, prompts, laid,verdict \
   FROM ce_cache_prefix_layouts ORDER BY created_at_ms DESC LIMIT 40",
  "缓存前缀布局", "缓存前缀布局未启用");
fn ce_prefixlayout_manage(s: &Store, action: &str, agent: &str, prompts: &str, laid: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(prompts, 0).max(0);
      let b = pi(laid, 0).max(0);
      let verdict = ce_prefixlayout_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ce_cache_prefix_layouts VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("缓存前缀布局 {} → {}", agent,
          match verdict {
            "bad" => "时间戳置顶毁缓存",
            "mid" => "布局覆盖不全",
            "good" => "前缀布局完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ce_cache_prefix_layouts")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("缓存前缀布局扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ce_cache_prefix_layout_get, agentos_ce_cache_prefix_layout_set, "ce_prefixlayout_policy", ce_prefixlayout_value);

#[tauri::command]
pub fn agentos_ce_cache_prefix_layout_manage(app: AppHandle, action: String,
  agent: String, prompts: String, laid: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ce_prefixlayout_manage(s, &action, &agent, &prompts, &laid)?;
    ce_prefixlayout_value(s, Some(last))
  })
}


// ---------- §114-4 缓存盈亏平衡 ----------
/// 缓存盈亏平衡判定（纯逻辑）。
pub fn ce_cachebreakeven_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ce_cachebreakeven_value, "ce_cachebreakeven_policy",
  "SELECT agent, prefixes, checked,verdict \
   FROM ce_cache_breakeven_checks ORDER BY created_at_ms DESC LIMIT 40",
  "缓存盈亏平衡", "缓存盈亏平衡未启用");
fn ce_cachebreakeven_manage(s: &Store, action: &str, agent: &str, prefixes: &str, checked: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(prefixes, 0).max(0);
      let b = pi(checked, 0).max(0);
      let verdict = ce_cachebreakeven_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ce_cache_breakeven_checks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("缓存盈亏平衡 {} → {}", agent,
          match verdict {
            "bad" => "低命中缓存反更贵",
            "mid" => "核验覆盖不全",
            "good" => "盈亏核验完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ce_cache_breakeven_checks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("缓存盈亏平衡扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ce_cache_breakeven_check_get, agentos_ce_cache_breakeven_check_set, "ce_cachebreakeven_policy", ce_cachebreakeven_value);

#[tauri::command]
pub fn agentos_ce_cache_breakeven_check_manage(app: AppHandle, action: String,
  agent: String, prefixes: String, checked: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ce_cachebreakeven_manage(s, &action, &agent, &prefixes, &checked)?;
    ce_cachebreakeven_value(s, Some(last))
  })
}


// ---------- §114-5 难度路由 ----------
/// 难度路由判定（纯逻辑）。
pub fn ce_difficultyroute_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ce_difficultyroute_value, "ce_difficultyroute_policy",
  "SELECT agent, requests, routed,verdict \
   FROM ce_difficulty_routings ORDER BY created_at_ms DESC LIMIT 40",
  "难度路由", "难度路由未启用");
fn ce_difficultyroute_manage(s: &Store, action: &str, agent: &str, requests: &str, routed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(requests, 0).max(0);
      let b = pi(routed, 0).max(0);
      let verdict = ce_difficultyroute_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ce_difficulty_routings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("难度路由 {} → {}", agent,
          match verdict {
            "bad" => "全量走旗舰模型",
            "mid" => "路由覆盖不全",
            "good" => "难度路由完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ce_difficulty_routings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("难度路由扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ce_difficulty_routing_get, agentos_ce_difficulty_routing_set, "ce_difficultyroute_policy", ce_difficultyroute_value);

#[tauri::command]
pub fn agentos_ce_difficulty_routing_manage(app: AppHandle, action: String,
  agent: String, requests: String, routed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ce_difficultyroute_manage(s, &action, &agent, &requests, &routed)?;
    ce_difficultyroute_value(s, Some(last))
  })
}


// ---------- §114-6 预算账本上限 ----------
/// 预算账本上限判定（纯逻辑）。
pub fn ce_budgetledger_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ce_budgetledger_value, "ce_budgetledger_policy",
  "SELECT agent, calls, ledgered,verdict \
   FROM ce_budget_ledger_ceilings ORDER BY created_at_ms DESC LIMIT 40",
  "预算账本上限", "预算账本上限未启用");
fn ce_budgetledger_manage(s: &Store, action: &str, agent: &str, calls: &str, ledgered: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(calls, 0).max(0);
      let b = pi(ledgered, 0).max(0);
      let verdict = ce_budgetledger_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ce_budget_ledger_ceilings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("预算账本上限 {} → {}", agent,
          match verdict {
            "bad" => "失控循环刷爆额度",
            "mid" => "入账覆盖不全",
            "good" => "预算账本完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ce_budget_ledger_ceilings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("预算账本上限扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ce_budget_ledger_ceiling_get, agentos_ce_budget_ledger_ceiling_set, "ce_budgetledger_policy", ce_budgetledger_value);

#[tauri::command]
pub fn agentos_ce_budget_ledger_ceiling_manage(app: AppHandle, action: String,
  agent: String, calls: String, ledgered: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ce_budgetledger_manage(s, &action, &agent, &calls, &ledgered)?;
    ce_budgetledger_value(s, Some(last))
  })
}


// ---------- §114-7 输出长度封顶 ----------
/// 输出长度封顶判定（纯逻辑）。
pub fn ce_outputcap_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ce_outputcap_value, "ce_outputcap_policy",
  "SELECT agent, steps, capped,verdict \
   FROM ce_output_length_caps ORDER BY created_at_ms DESC LIMIT 40",
  "输出长度封顶", "输出长度封顶未启用");
fn ce_outputcap_manage(s: &Store, action: &str, agent: &str, steps: &str, capped: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(steps, 0).max(0);
      let b = pi(capped, 0).max(0);
      let verdict = ce_outputcap_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ce_output_length_caps VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("输出长度封顶 {} → {}", agent,
          match verdict {
            "bad" => "输出贵数倍却不封顶",
            "mid" => "封顶覆盖不全",
            "good" => "输出封顶完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ce_output_length_caps")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("输出长度封顶扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ce_output_length_cap_get, agentos_ce_output_length_cap_set, "ce_outputcap_policy", ce_outputcap_value);

#[tauri::command]
pub fn agentos_ce_output_length_cap_manage(app: AppHandle, action: String,
  agent: String, steps: String, capped: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ce_outputcap_manage(s, &action, &agent, &steps, &capped)?;
    ce_outputcap_value(s, Some(last))
  })
}


// ---------- §114-8 上下文编辑 ----------
/// 上下文编辑判定（纯逻辑）。
pub fn ce_contextedit_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ce_contextedit_value, "ce_contextedit_policy",
  "SELECT agent, turns, edited,verdict \
   FROM ce_context_editings ORDER BY created_at_ms DESC LIMIT 40",
  "上下文编辑", "上下文编辑未启用");
fn ce_contextedit_manage(s: &Store, action: &str, agent: &str, turns: &str, edited: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(turns, 0).max(0);
      let b = pi(edited, 0).max(0);
      let verdict = ce_contextedit_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ce_context_editings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("上下文编辑 {} → {}", agent,
          match verdict {
            "bad" => "历史无限膨胀",
            "mid" => "编辑覆盖不全",
            "good" => "上下文编辑完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ce_context_editings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("上下文编辑扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ce_context_editing_get, agentos_ce_context_editing_set, "ce_contextedit_policy", ce_contextedit_value);

#[tauri::command]
pub fn agentos_ce_context_editing_manage(app: AppHandle, action: String,
  agent: String, turns: String, edited: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ce_contextedit_manage(s, &action, &agent, &turns, &edited)?;
    ce_contextedit_value(s, Some(last))
  })
}


// ---------- §114-9 失败升级一次 ----------
/// 失败升级一次判定（纯逻辑）。
pub fn ce_escalationonce_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ce_escalationonce_value, "ce_escalationonce_policy",
  "SELECT agent, failures, escalated,verdict \
   FROM ce_failure_escalation_onces ORDER BY created_at_ms DESC LIMIT 40",
  "失败升级一次", "失败升级一次未启用");
fn ce_escalationonce_manage(s: &Store, action: &str, agent: &str, failures: &str, escalated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(failures, 0).max(0);
      let b = pi(escalated, 0).max(0);
      let verdict = ce_escalationonce_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ce_failure_escalation_onces VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("失败升级一次 {} → {}", agent,
          match verdict {
            "bad" => "重试叠加成本失控",
            "mid" => "升级覆盖不全",
            "good" => "升级一次完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ce_failure_escalation_onces")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("失败升级一次扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ce_failure_escalation_once_get, agentos_ce_failure_escalation_once_set, "ce_escalationonce_policy", ce_escalationonce_value);

#[tauri::command]
pub fn agentos_ce_failure_escalation_once_manage(app: AppHandle, action: String,
  agent: String, failures: String, escalated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ce_escalationonce_manage(s, &action, &agent, &failures, &escalated)?;
    ce_escalationonce_value(s, Some(last))
  })
}


// ---------- §114-10 工具面修剪 ----------
/// 工具面修剪判定（纯逻辑）。
pub fn ce_toolprune_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(ce_toolprune_value, "ce_toolprune_policy",
  "SELECT agent, tools, pruned,verdict \
   FROM ce_tool_surface_prunings ORDER BY created_at_ms DESC LIMIT 40",
  "工具面修剪", "工具面修剪未启用");
fn ce_toolprune_manage(s: &Store, action: &str, agent: &str, tools: &str, pruned: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tools, 0).max(0);
      let b = pi(pruned, 0).max(0);
      let verdict = ce_toolprune_verdict(a, b);
      s.conn.execute(
        "INSERT INTO ce_tool_surface_prunings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("工具面修剪 {} → {}", agent,
          match verdict {
            "bad" => "工具越多越贵越错",
            "mid" => "修剪覆盖不全",
            "good" => "工具修剪完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM ce_tool_surface_prunings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("工具面修剪扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_ce_tool_surface_pruning_get, agentos_ce_tool_surface_pruning_set, "ce_toolprune_policy", ce_toolprune_value);

#[tauri::command]
pub fn agentos_ce_tool_surface_pruning_manage(app: AppHandle, action: String,
  agent: String, tools: String, pruned: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ce_toolprune_manage(s, &action, &agent, &tools, &pruned)?;
    ce_toolprune_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn ce_outcomeprice_round112() {
    assert_eq!(ce_outcomeprice_verdict(20, 14), "bad");
    assert_eq!(ce_outcomeprice_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ce_outcomeprice_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ce_outcomeprice_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ce_loopquadratic_round112() {
    assert_eq!(ce_loopquadratic_verdict(20, 14), "bad");
    assert_eq!(ce_loopquadratic_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ce_loopquadratic_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ce_loopquadratic_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ce_prefixlayout_round112() {
    assert_eq!(ce_prefixlayout_verdict(20, 14), "bad");
    assert_eq!(ce_prefixlayout_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ce_prefixlayout_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ce_prefixlayout_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ce_cachebreakeven_round112() {
    assert_eq!(ce_cachebreakeven_verdict(20, 14), "bad");
    assert_eq!(ce_cachebreakeven_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ce_cachebreakeven_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ce_cachebreakeven_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ce_difficultyroute_round112() {
    assert_eq!(ce_difficultyroute_verdict(20, 14), "bad");
    assert_eq!(ce_difficultyroute_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ce_difficultyroute_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ce_difficultyroute_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ce_budgetledger_round112() {
    assert_eq!(ce_budgetledger_verdict(20, 14), "bad");
    assert_eq!(ce_budgetledger_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ce_budgetledger_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ce_budgetledger_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ce_outputcap_round112() {
    assert_eq!(ce_outputcap_verdict(20, 14), "bad");
    assert_eq!(ce_outputcap_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ce_outputcap_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ce_outputcap_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ce_contextedit_round112() {
    assert_eq!(ce_contextedit_verdict(20, 14), "bad");
    assert_eq!(ce_contextedit_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ce_contextedit_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ce_contextedit_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ce_escalationonce_round112() {
    assert_eq!(ce_escalationonce_verdict(20, 14), "bad");
    assert_eq!(ce_escalationonce_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ce_escalationonce_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ce_escalationonce_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn ce_toolprune_round112() {
    assert_eq!(ce_toolprune_verdict(20, 14), "bad");
    assert_eq!(ce_toolprune_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = ce_toolprune_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = ce_toolprune_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
