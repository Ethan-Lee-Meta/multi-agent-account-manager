//! 第91轮（2026-12-24，§93 十项）：序贯拍卖分配、出价收缩、不完全竞争、无政府代价、时序信用分配、期望值出价、串谋检出、预算可行、市场厚度、结算完整性。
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


// ---------- §93-1 序贯拍卖分配 ----------
/// 序贯拍卖分配判定（纯逻辑）。
pub fn mkt_seqauction_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mkt_seqauction_value, "mkt_seqauction_policy",
  "SELECT agent, steps, allocated,verdict \
   FROM mkt_sequential_auctions ORDER BY created_at_ms DESC LIMIT 40",
  "序贯拍卖分配", "序贯拍卖分配未启用");
fn mkt_seqauction_manage(s: &Store, action: &str, agent: &str, steps: &str, allocated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(steps, 0).max(0);
      let b = pi(allocated, 0).max(0);
      let verdict = mkt_seqauction_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mkt_sequential_auctions VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("序贯拍卖分配 {} → {}", agent,
          match verdict {
            "bad" => "中央编排单点瓶颈",
            "mid" => "拍卖分配不全",
            "good" => "序贯拍卖完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mkt_sequential_auctions")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("序贯拍卖分配扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mkt_sequential_auction_get, agentos_mkt_sequential_auction_set, "mkt_seqauction_policy", mkt_seqauction_value);

#[tauri::command]
pub fn agentos_mkt_sequential_auction_manage(app: AppHandle, action: String,
  agent: String, steps: String, allocated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mkt_seqauction_manage(s, &action, &agent, &steps, &allocated)?;
    mkt_seqauction_value(s, Some(last))
  })
}


// ---------- §93-2 出价收缩 ----------
/// 出价收缩判定（纯逻辑）。
pub fn mkt_bidshade_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mkt_bidshade_value, "mkt_bidshade_policy",
  "SELECT agent, bids, profitable,verdict \
   FROM mkt_bid_shadings ORDER BY created_at_ms DESC LIMIT 40",
  "出价收缩", "出价收缩未启用");
fn mkt_bidshade_manage(s: &Store, action: &str, agent: &str, bids: &str, profitable: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(bids, 0).max(0);
      let b = pi(profitable, 0).max(0);
      let verdict = mkt_bidshade_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mkt_bid_shadings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("出价收缩 {} → {}", agent,
          match verdict {
            "bad" => "真值出价无利润",
            "mid" => "利润保持不全",
            "good" => "出价收缩完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mkt_bid_shadings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("出价收缩扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mkt_bid_shading_get, agentos_mkt_bid_shading_set, "mkt_bidshade_policy", mkt_bidshade_value);

#[tauri::command]
pub fn agentos_mkt_bid_shading_manage(app: AppHandle, action: String,
  agent: String, bids: String, profitable: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mkt_bidshade_manage(s, &action, &agent, &bids, &profitable)?;
    mkt_bidshade_value(s, Some(last))
  })
}


// ---------- §93-3 不完全竞争 ----------
/// 不完全竞争判定（纯逻辑）。
pub fn mkt_competition_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mkt_competition_value, "mkt_competition_policy",
  "SELECT agent, markets, sustained,verdict \
   FROM mkt_imperfect_competitions ORDER BY created_at_ms DESC LIMIT 40",
  "不完全竞争", "不完全竞争未启用");
fn mkt_competition_manage(s: &Store, action: &str, agent: &str, markets: &str, sustained: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(markets, 0).max(0);
      let b = pi(sustained, 0).max(0);
      let verdict = mkt_competition_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mkt_imperfect_competitions VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("不完全竞争 {} → {}", agent,
          match verdict {
            "bad" => "无竞争市场坍塌",
            "mid" => "竞争维持不全",
            "good" => "不完全竞争完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mkt_imperfect_competitions")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("不完全竞争扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mkt_imperfect_competition_get, agentos_mkt_imperfect_competition_set, "mkt_competition_policy", mkt_competition_value);

#[tauri::command]
pub fn agentos_mkt_imperfect_competition_manage(app: AppHandle, action: String,
  agent: String, markets: String, sustained: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mkt_competition_manage(s, &action, &agent, &markets, &sustained)?;
    mkt_competition_value(s, Some(last))
  })
}


// ---------- §93-4 无政府代价 ----------
/// 无政府代价判定（纯逻辑）。
pub fn mkt_anarchy_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mkt_anarchy_value, "mkt_anarchy_policy",
  "SELECT agent, auctions, efficient,verdict \
   FROM mkt_price_of_anarchies ORDER BY created_at_ms DESC LIMIT 40",
  "无政府代价", "无政府代价未启用");
fn mkt_anarchy_manage(s: &Store, action: &str, agent: &str, auctions: &str, efficient: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(auctions, 0).max(0);
      let b = pi(efficient, 0).max(0);
      let verdict = mkt_anarchy_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mkt_price_of_anarchies VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("无政府代价 {} → {}", agent,
          match verdict {
            "bad" => "自私出价损福利",
            "mid" => "福利效率偏低",
            "good" => "市场效率完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mkt_price_of_anarchies")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("无政府代价扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mkt_price_of_anarchy_get, agentos_mkt_price_of_anarchy_set, "mkt_anarchy_policy", mkt_anarchy_value);

#[tauri::command]
pub fn agentos_mkt_price_of_anarchy_manage(app: AppHandle, action: String,
  agent: String, auctions: String, efficient: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mkt_anarchy_manage(s, &action, &agent, &auctions, &efficient)?;
    mkt_anarchy_value(s, Some(last))
  })
}


// ---------- §93-5 时序信用分配 ----------
/// 时序信用分配判定（纯逻辑）。
pub fn mkt_creditassign_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mkt_creditassign_value, "mkt_creditassign_policy",
  "SELECT agent, trajectories, credited,verdict \
   FROM mkt_credit_assignments ORDER BY created_at_ms DESC LIMIT 40",
  "时序信用分配", "时序信用分配未启用");
fn mkt_creditassign_manage(s: &Store, action: &str, agent: &str, trajectories: &str, credited: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(trajectories, 0).max(0);
      let b = pi(credited, 0).max(0);
      let verdict = mkt_creditassign_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mkt_credit_assignments VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("时序信用分配 {} → {}", agent,
          match verdict {
            "bad" => "信用归属不清",
            "mid" => "信用分配不全",
            "good" => "信用分配完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mkt_credit_assignments")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("时序信用分配扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mkt_credit_assignment_get, agentos_mkt_credit_assignment_set, "mkt_creditassign_policy", mkt_creditassign_value);

#[tauri::command]
pub fn agentos_mkt_credit_assignment_manage(app: AppHandle, action: String,
  agent: String, trajectories: String, credited: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mkt_creditassign_manage(s, &action, &agent, &trajectories, &credited)?;
    mkt_creditassign_value(s, Some(last))
  })
}


// ---------- §93-6 期望值出价 ----------
/// 期望值出价判定（纯逻辑）。
pub fn mkt_expectedvalue_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mkt_expectedvalue_value, "mkt_expectedvalue_policy",
  "SELECT agent, bids, calibrated,verdict \
   FROM mkt_expected_value_bids ORDER BY created_at_ms DESC LIMIT 40",
  "期望值出价", "期望值出价未启用");
fn mkt_expectedvalue_manage(s: &Store, action: &str, agent: &str, bids: &str, calibrated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(bids, 0).max(0);
      let b = pi(calibrated, 0).max(0);
      let verdict = mkt_expectedvalue_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mkt_expected_value_bids VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("期望值出价 {} → {}", agent,
          match verdict {
            "bad" => "出价与价值脱节",
            "mid" => "期望校准不全",
            "good" => "期望值出价完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mkt_expected_value_bids")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("期望值出价扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mkt_expected_value_bid_get, agentos_mkt_expected_value_bid_set, "mkt_expectedvalue_policy", mkt_expectedvalue_value);

#[tauri::command]
pub fn agentos_mkt_expected_value_bid_manage(app: AppHandle, action: String,
  agent: String, bids: String, calibrated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mkt_expectedvalue_manage(s, &action, &agent, &bids, &calibrated)?;
    mkt_expectedvalue_value(s, Some(last))
  })
}


// ---------- §93-7 串谋检出 ----------
/// 串谋检出判定（纯逻辑）。
pub fn mkt_collusion_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mkt_collusion_value, "mkt_collusion_policy",
  "SELECT agent, markets, clean,verdict \
   FROM mkt_collusion_detections ORDER BY created_at_ms DESC LIMIT 40",
  "串谋检出", "串谋检出未启用");
fn mkt_collusion_manage(s: &Store, action: &str, agent: &str, markets: &str, clean: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(markets, 0).max(0);
      let b = pi(clean, 0).max(0);
      let verdict = mkt_collusion_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mkt_collusion_detections VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("串谋检出 {} → {}", agent,
          match verdict {
            "bad" => "串谋抬价未检",
            "mid" => "串谋检出不全",
            "good" => "串谋检出完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mkt_collusion_detections")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("串谋检出扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mkt_collusion_detection_get, agentos_mkt_collusion_detection_set, "mkt_collusion_policy", mkt_collusion_value);

#[tauri::command]
pub fn agentos_mkt_collusion_detection_manage(app: AppHandle, action: String,
  agent: String, markets: String, clean: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mkt_collusion_manage(s, &action, &agent, &markets, &clean)?;
    mkt_collusion_value(s, Some(last))
  })
}


// ---------- §93-8 预算可行 ----------
/// 预算可行判定（纯逻辑）。
pub fn mkt_budgetfeasible_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mkt_budgetfeasible_value, "mkt_budgetfeasible_policy",
  "SELECT agent, auctions, feasible,verdict \
   FROM mkt_budget_feasibilities ORDER BY created_at_ms DESC LIMIT 40",
  "预算可行", "预算可行未启用");
fn mkt_budgetfeasible_manage(s: &Store, action: &str, agent: &str, auctions: &str, feasible: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(auctions, 0).max(0);
      let b = pi(feasible, 0).max(0);
      let verdict = mkt_budgetfeasible_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mkt_budget_feasibilities VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("预算可行 {} → {}", agent,
          match verdict {
            "bad" => "支付超预算",
            "mid" => "预算可行不全",
            "good" => "预算可行完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mkt_budget_feasibilities")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("预算可行扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mkt_budget_feasibility_get, agentos_mkt_budget_feasibility_set, "mkt_budgetfeasible_policy", mkt_budgetfeasible_value);

#[tauri::command]
pub fn agentos_mkt_budget_feasibility_manage(app: AppHandle, action: String,
  agent: String, auctions: String, feasible: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mkt_budgetfeasible_manage(s, &action, &agent, &auctions, &feasible)?;
    mkt_budgetfeasible_value(s, Some(last))
  })
}


// ---------- §93-9 市场厚度 ----------
/// 市场厚度判定（纯逻辑）。
pub fn mkt_thickness_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mkt_thickness_value, "mkt_thickness_policy",
  "SELECT agent, tasks, thick,verdict \
   FROM mkt_market_thicknesses ORDER BY created_at_ms DESC LIMIT 40",
  "市场厚度", "市场厚度未启用");
fn mkt_thickness_manage(s: &Store, action: &str, agent: &str, tasks: &str, thick: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tasks, 0).max(0);
      let b = pi(thick, 0).max(0);
      let verdict = mkt_thickness_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mkt_market_thicknesses VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("市场厚度 {} → {}", agent,
          match verdict {
            "bad" => "独家垄断定价",
            "mid" => "市场厚度不足",
            "good" => "市场厚度完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mkt_market_thicknesses")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("市场厚度扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mkt_market_thickness_get, agentos_mkt_market_thickness_set, "mkt_thickness_policy", mkt_thickness_value);

#[tauri::command]
pub fn agentos_mkt_market_thickness_manage(app: AppHandle, action: String,
  agent: String, tasks: String, thick: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mkt_thickness_manage(s, &action, &agent, &tasks, &thick)?;
    mkt_thickness_value(s, Some(last))
  })
}


// ---------- §93-10 结算完整性 ----------
/// 结算完整性判定（纯逻辑）。
pub fn mkt_settlement_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(mkt_settlement_value, "mkt_settlement_policy",
  "SELECT agent, settlements, consistent,verdict \
   FROM mkt_settlement_integrities ORDER BY created_at_ms DESC LIMIT 40",
  "结算完整性", "结算完整性未启用");
fn mkt_settlement_manage(s: &Store, action: &str, agent: &str, settlements: &str, consistent: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(settlements, 0).max(0);
      let b = pi(consistent, 0).max(0);
      let verdict = mkt_settlement_verdict(a, b);
      s.conn.execute(
        "INSERT INTO mkt_settlement_integrities VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("结算完整性 {} → {}", agent,
          match verdict {
            "bad" => "结算日志不一致",
            "mid" => "结算核对不全",
            "good" => "结算完整性完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM mkt_settlement_integrities")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("结算完整性扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_mkt_settlement_integrity_get, agentos_mkt_settlement_integrity_set, "mkt_settlement_policy", mkt_settlement_value);

#[tauri::command]
pub fn agentos_mkt_settlement_integrity_manage(app: AppHandle, action: String,
  agent: String, settlements: String, consistent: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = mkt_settlement_manage(s, &action, &agent, &settlements, &consistent)?;
    mkt_settlement_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn mkt_seqauction_round91() {
    assert_eq!(mkt_seqauction_verdict(20, 14), "bad");
    assert_eq!(mkt_seqauction_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mkt_seqauction_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mkt_seqauction_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mkt_bidshade_round91() {
    assert_eq!(mkt_bidshade_verdict(20, 14), "bad");
    assert_eq!(mkt_bidshade_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mkt_bidshade_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mkt_bidshade_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mkt_competition_round91() {
    assert_eq!(mkt_competition_verdict(20, 14), "bad");
    assert_eq!(mkt_competition_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mkt_competition_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mkt_competition_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mkt_anarchy_round91() {
    assert_eq!(mkt_anarchy_verdict(20, 14), "bad");
    assert_eq!(mkt_anarchy_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mkt_anarchy_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mkt_anarchy_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mkt_creditassign_round91() {
    assert_eq!(mkt_creditassign_verdict(20, 14), "bad");
    assert_eq!(mkt_creditassign_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mkt_creditassign_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mkt_creditassign_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mkt_expectedvalue_round91() {
    assert_eq!(mkt_expectedvalue_verdict(20, 14), "bad");
    assert_eq!(mkt_expectedvalue_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mkt_expectedvalue_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mkt_expectedvalue_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mkt_collusion_round91() {
    assert_eq!(mkt_collusion_verdict(20, 14), "bad");
    assert_eq!(mkt_collusion_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mkt_collusion_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mkt_collusion_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mkt_budgetfeasible_round91() {
    assert_eq!(mkt_budgetfeasible_verdict(20, 14), "bad");
    assert_eq!(mkt_budgetfeasible_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mkt_budgetfeasible_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mkt_budgetfeasible_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mkt_thickness_round91() {
    assert_eq!(mkt_thickness_verdict(20, 14), "bad");
    assert_eq!(mkt_thickness_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mkt_thickness_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mkt_thickness_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn mkt_settlement_round91() {
    assert_eq!(mkt_settlement_verdict(20, 14), "bad");
    assert_eq!(mkt_settlement_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = mkt_settlement_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = mkt_settlement_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
