//! 第三十八轮（2026-12-24，§40 十项）：二选一能力预算、同伴声明验证、恰好一次协调、结果回连轨迹、检索快照完整、告警集精简、切片质量下限、行为包整体发布、尾部采样保留、复合步数成功率。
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

// ---------- §40-1 二选一能力预算 ----------
/// 二选一能力预算判定（纯逻辑）。
pub fn ruleoftwo_verdict(reads_untrusted: bool, touches_sensitive: bool, can_act: bool) -> &'static str {
  let n = reads_untrusted as i64 + touches_sensitive as i64 + can_act as i64;
  if n >= 3 { "rule_of_two_breached" }
  else if n == 2 { "capability_at_limit" }
  else { "capability_bounded" }
}
value_fn!(ruleoftwo_value, "ruleoftwo_policy",
  "SELECT agent, reads_untrusted AS readsUntrusted, touches_sensitive AS touchesSensitive, can_act AS canAct,verdict \
   FROM rule_of_twos ORDER BY created_at_ms DESC LIMIT 40",
  "二选一能力预算", "二选一能力预算未启用");
fn ruleoftwo_manage(s: &Store, action: &str, agent: &str, reads_untrusted: &str, touches_sensitive: &str, can_act: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
            let reads_untrusted = pb(reads_untrusted);
      let touches_sensitive = pb(touches_sensitive);
      let can_act = pb(can_act);
      let verdict = ruleoftwo_verdict(reads_untrusted, touches_sensitive, can_act);
      s.conn.execute(
        "INSERT INTO rule_of_twos VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![uuid::Uuid::new_v4().to_string(), agent, reads_untrusted as i64, touches_sensitive as i64, can_act as i64, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("二选一能力预算 {} → {}", agent,
          match verdict {
            "rule_of_two_breached" => "⛔ 三项齐全：逐动作人工批准或去掉一项能力",
            "capability_at_limit" => "⚠️ 已达二选一上限",
            "capability_bounded" => "✅ 能力有界",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM rule_of_twos")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("capability_bounded")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("二选一能力预算扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_rule_of_two_get, agentos_rule_of_two_set, "ruleoftwo_policy", ruleoftwo_value);

#[tauri::command]
pub fn agentos_rule_of_two_manage(app: AppHandle, action: String,
  agent: String, reads_untrusted: String, touches_sensitive: String, can_act: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ruleoftwo_manage(s, &action,
      &agent, &reads_untrusted, &touches_sensitive, &can_act)?;
    ruleoftwo_value(s, Some(last))
  })
}

// ---------- §40-2 同伴声明验证 ----------
/// 同伴声明验证判定（纯逻辑）。
pub fn peerverify_verdict(peer_claims: i64, verified: i64) -> &'static str {
  let rate = if peer_claims > 0 { verified as f64 / peer_claims as f64 } else { 1.0 };
  if rate < 0.5 { "peer_claims_unchecked" }
  else if rate < 0.9 { "peer_verify_partial" }
  else { "claims_checked" }
}
value_fn!(peerverify_value, "peerverify_policy",
  "SELECT team, peer_claims AS peerClaims, verified,verdict \
   FROM peer_verifies ORDER BY created_at_ms DESC LIMIT 40",
  "同伴声明验证", "同伴声明验证未启用");
fn peerverify_manage(s: &Store, action: &str, team: &str, peer_claims: &str, verified: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if team.trim().is_empty() {
        return Err("团队不能为空".into());
      }
            let peer_claims = pi(peer_claims, 0).max(0);
      let verified = pi(verified, 0).max(0);
      let verdict = peerverify_verdict(peer_claims, verified);
      s.conn.execute(
        "INSERT INTO peer_verifies VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), team, peer_claims, verified, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("同伴声明验证 {} → {}", team,
          match verdict {
            "peer_claims_unchecked" => "⛔ 同伴声明无人核：协议层强制验证",
            "peer_verify_partial" => "⚠️ 验证不全",
            "claims_checked" => "✅ 声明已核",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM peer_verifies")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("claims_checked")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("同伴声明验证扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_peer_verify_get, agentos_peer_verify_set, "peerverify_policy", peerverify_value);

#[tauri::command]
pub fn agentos_peer_verify_manage(app: AppHandle, action: String,
  team: String, peer_claims: String, verified: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = peerverify_manage(s, &action,
      &team, &peer_claims, &verified)?;
    peerverify_value(s, Some(last))
  })
}

// ---------- §40-3 恰好一次协调 ----------
/// 恰好一次协调判定（纯逻辑）。
pub fn exactlyonce_verdict(requests: i64, done_once: i64) -> &'static str {
  let rate = if requests > 0 { done_once as f64 / requests as f64 } else { 1.0 };
  if rate < 0.8 { "duplicate_execution" }
  else if rate < 0.97 { "coordination_shaky" }
  else { "exactly_once_ok" }
}
value_fn!(exactlyonce_value, "exactlyonce_policy",
  "SELECT channel, requests, done_once AS doneOnce,verdict \
   FROM exactly_onces ORDER BY created_at_ms DESC LIMIT 40",
  "恰好一次协调", "恰好一次协调未启用");
fn exactlyonce_manage(s: &Store, action: &str, channel: &str, requests: &str, done_once: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if channel.trim().is_empty() {
        return Err("频道不能为空".into());
      }
            let requests = pi(requests, 0).max(0);
      let done_once = pi(done_once, 0).max(0);
      let verdict = exactlyonce_verdict(requests, done_once);
      s.conn.execute(
        "INSERT INTO exactly_onces VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), channel, requests, done_once, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("恰好一次协调 {} → {}", channel,
          match verdict {
            "duplicate_execution" => "⛔ 重复执行：指定负责人+先认领再动手",
            "coordination_shaky" => "⚠️ 协调不稳",
            "exactly_once_ok" => "✅ 恰好一次",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM exactly_onces")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("exactly_once_ok")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("恰好一次协调扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_exactly_once_get, agentos_exactly_once_set, "exactlyonce_policy", exactlyonce_value);

#[tauri::command]
pub fn agentos_exactly_once_manage(app: AppHandle, action: String,
  channel: String, requests: String, done_once: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = exactlyonce_manage(s, &action,
      &channel, &requests, &done_once)?;
    exactlyonce_value(s, Some(last))
  })
}

// ---------- §40-4 结果回连轨迹 ----------
/// 结果回连轨迹判定（纯逻辑）。
pub fn outcomejoin_verdict(runs: i64, joined: i64) -> &'static str {
  let rate = if runs > 0 { joined as f64 / runs as f64 } else { 1.0 };
  if rate < 0.7 { "outcome_blind" }
  else if rate < 0.95 { "outcome_partial" }
  else { "outcomes_joined" }
}
value_fn!(outcomejoin_value, "outcomejoin_policy",
  "SELECT workflow, runs, joined,verdict \
   FROM outcome_joins ORDER BY created_at_ms DESC LIMIT 40",
  "结果回连轨迹", "结果回连轨迹未启用");
fn outcomejoin_manage(s: &Store, action: &str, workflow: &str, runs: &str, joined: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if workflow.trim().is_empty() {
        return Err("工作流不能为空".into());
      }
            let runs = pi(runs, 0).max(0);
      let joined = pi(joined, 0).max(0);
      let verdict = outcomejoin_verdict(runs, joined);
      s.conn.execute(
        "INSERT INTO outcome_joins VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), workflow, runs, joined, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("结果回连轨迹 {} → {}", workflow,
          match verdict {
            "outcome_blind" => "⛔ 结果盲区：业务结局回连轨迹再报成功率",
            "outcome_partial" => "⚠️ 回连不全",
            "outcomes_joined" => "✅ 结果已回连",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM outcome_joins")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("outcomes_joined")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("结果回连轨迹扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_outcome_join_get, agentos_outcome_join_set, "outcomejoin_policy", outcomejoin_value);

#[tauri::command]
pub fn agentos_outcome_join_manage(app: AppHandle, action: String,
  workflow: String, runs: String, joined: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = outcomejoin_manage(s, &action,
      &workflow, &runs, &joined)?;
    outcomejoin_value(s, Some(last))
  })
}

// ---------- §40-5 检索快照完整 ----------
/// 检索快照完整判定（纯逻辑）。
pub fn retrievalsnap_verdict(answers: i64, with_snapshot: i64) -> &'static str {
  let rate = if answers > 0 { with_snapshot as f64 / answers as f64 } else { 1.0 };
  if rate < 0.8 { "snapshot_missing" }
  else if rate < 0.98 { "snapshot_partial" }
  else { "snapshots_complete" }
}
value_fn!(retrievalsnap_value, "retrievalsnap_policy",
  "SELECT app AS appName, answers, with_snapshot AS withSnapshot,verdict \
   FROM retrieval_snapshots ORDER BY created_at_ms DESC LIMIT 40",
  "检索快照完整", "检索快照完整未启用");
fn retrievalsnap_manage(s: &Store, action: &str, app_name: &str, answers: &str, with_snapshot: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if app_name.trim().is_empty() {
        return Err("应用不能为空".into());
      }
            let answers = pi(answers, 0).max(0);
      let with_snapshot = pi(with_snapshot, 0).max(0);
      let verdict = retrievalsnap_verdict(answers, with_snapshot);
      s.conn.execute(
        "INSERT INTO retrieval_snapshots VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), app_name, answers, with_snapshot, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("检索快照完整 {} → {}", app_name,
          match verdict {
            "snapshot_missing" => "⛔ 快照缺失：检索文档与版本随答留存",
            "snapshot_partial" => "⚠️ 快照不全",
            "snapshots_complete" => "✅ 快照完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM retrieval_snapshots")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("snapshots_complete")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("检索快照完整扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_retrieval_snapshot_get, agentos_retrieval_snapshot_set, "retrievalsnap_policy", retrievalsnap_value);

#[tauri::command]
pub fn agentos_retrieval_snapshot_manage(app: AppHandle, action: String,
  app_name: String, answers: String, with_snapshot: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = retrievalsnap_manage(s, &action,
      &app_name, &answers, &with_snapshot)?;
    retrievalsnap_value(s, Some(last))
  })
}

// ---------- §40-6 告警集精简 ----------
/// 告警集精简判定（纯逻辑）。
pub fn alertset_verdict(alerts: i64, actionable: i64) -> &'static str {
  let rate = if alerts > 0 { actionable as f64 / alerts as f64 } else { 1.0 };
  if alerts > 20 && rate < 0.5 { "alert_noise" }
  else if rate < 0.8 { "alerts_diluted" }
  else { "alerts_actionable" }
}
value_fn!(alertset_value, "alertset_policy",
  "SELECT service, alerts, actionable,verdict \
   FROM alert_sets ORDER BY created_at_ms DESC LIMIT 40",
  "告警集精简", "告警集精简未启用");
fn alertset_manage(s: &Store, action: &str, service: &str, alerts: &str, actionable: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if service.trim().is_empty() {
        return Err("服务不能为空".into());
      }
            let alerts = pi(alerts, 0).max(0);
      let actionable = pi(actionable, 0).max(0);
      let verdict = alertset_verdict(alerts, actionable);
      s.conn.execute(
        "INSERT INTO alert_sets VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), service, alerts, actionable, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("告警集精简 {} → {}", service,
          match verdict {
            "alert_noise" => "⛔ 告警噪声：砍到少数会响的数字",
            "alerts_diluted" => "⚠️ 告警稀释",
            "alerts_actionable" => "✅ 告警可行动",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM alert_sets")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("alerts_actionable")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("告警集精简扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_alert_set_get, agentos_alert_set_set, "alertset_policy", alertset_value);

#[tauri::command]
pub fn agentos_alert_set_manage(app: AppHandle, action: String,
  service: String, alerts: String, actionable: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = alertset_manage(s, &action,
      &service, &alerts, &actionable)?;
    alertset_value(s, Some(last))
  })
}

// ---------- §40-7 切片质量下限 ----------
/// 切片质量下限判定（纯逻辑）。
pub fn slicefloor_verdict(overall: f64, worst_slice: f64) -> &'static str {
  if worst_slice < 0.8 { "slice_below_floor" }
  else if overall - worst_slice >= 0.1 { "slice_gap_hidden" }
  else { "slices_above_floor" }
}
value_fn!(slicefloor_value, "slicefloor_policy",
  "SELECT app AS appName, overall, worst_slice AS worstSlice,verdict \
   FROM slice_floors ORDER BY created_at_ms DESC LIMIT 40",
  "切片质量下限", "切片质量下限未启用");
fn slicefloor_manage(s: &Store, action: &str, app_name: &str, overall: &str, worst_slice: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if app_name.trim().is_empty() {
        return Err("应用不能为空".into());
      }
            let overall = pf(overall, 0.0);
      let worst_slice = pf(worst_slice, 0.0);
      let verdict = slicefloor_verdict(overall, worst_slice);
      s.conn.execute(
        "INSERT INTO slice_floors VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), app_name, overall, worst_slice, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("切片质量下限 {} → {}", app_name,
          match verdict {
            "slice_below_floor" => "⛔ 切片破下限：整体好看也拦发布",
            "slice_gap_hidden" => "⚠️ 切片差距被掩盖",
            "slices_above_floor" => "✅ 切片守下限",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM slice_floors")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("slices_above_floor")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("切片质量下限扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_slice_floor_get, agentos_slice_floor_set, "slicefloor_policy", slicefloor_value);

#[tauri::command]
pub fn agentos_slice_floor_manage(app: AppHandle, action: String,
  app_name: String, overall: String, worst_slice: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = slicefloor_manage(s, &action,
      &app_name, &overall, &worst_slice)?;
    slicefloor_value(s, Some(last))
  })
}

// ---------- §40-8 行为包整体发布 ----------
/// 行为包整体发布判定（纯逻辑）。
pub fn behaviorbundle_verdict(components: i64, pinned: i64) -> &'static str {
  if pinned < components { "bundle_unpinned" }
  else { "bundle_pinned" }
}
value_fn!(behaviorbundle_value, "behaviorbundle_policy",
  "SELECT release, components, pinned,verdict \
   FROM behavior_bundles ORDER BY created_at_ms DESC LIMIT 40",
  "行为包整体发布", "行为包整体发布未启用");
fn behaviorbundle_manage(s: &Store, action: &str, release: &str, components: &str, pinned: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if release.trim().is_empty() {
        return Err("发布不能为空".into());
      }
            let components = pi(components, 0).max(0);
      let pinned = pi(pinned, 0).max(0);
      let verdict = behaviorbundle_verdict(components, pinned);
      s.conn.execute(
        "INSERT INTO behavior_bundles VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), release, components, pinned, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("行为包整体发布 {} → {}", release,
          match verdict {
            "bundle_unpinned" => "⛔ 行为包未全钉：整包影子+金丝雀再发布",
            "bundle_pinned" => "✅ 行为包已钉",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM behavior_bundles")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("bundle_pinned")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("行为包整体发布扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_behavior_bundle_get, agentos_behavior_bundle_set, "behaviorbundle_policy", behaviorbundle_value);

#[tauri::command]
pub fn agentos_behavior_bundle_manage(app: AppHandle, action: String,
  release: String, components: String, pinned: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = behaviorbundle_manage(s, &action,
      &release, &components, &pinned)?;
    behaviorbundle_value(s, Some(last))
  })
}

// ---------- §40-9 尾部采样保留 ----------
/// 尾部采样保留判定（纯逻辑）。
pub fn tailsampling_verdict(interesting: i64, kept: i64) -> &'static str {
  let rate = if interesting > 0 { kept as f64 / interesting as f64 } else { 1.0 };
  if rate < 0.9 { "incidents_sampled_away" }
  else if rate < 1.0 { "sampling_leaky" }
  else { "sampling_keeps_incidents" }
}
value_fn!(tailsampling_value, "tailsampling_policy",
  "SELECT service, interesting, kept,verdict \
   FROM tail_samplings ORDER BY created_at_ms DESC LIMIT 40",
  "尾部采样保留", "尾部采样保留未启用");
fn tailsampling_manage(s: &Store, action: &str, service: &str, interesting: &str, kept: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if service.trim().is_empty() {
        return Err("服务不能为空".into());
      }
            let interesting = pi(interesting, 0).max(0);
      let kept = pi(kept, 0).max(0);
      let verdict = tailsampling_verdict(interesting, kept);
      s.conn.execute(
        "INSERT INTO tail_samplings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), service, interesting, kept, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("尾部采样保留 {} → {}", service,
          match verdict {
            "incidents_sampled_away" => "⛔ 事故样本被采掉：改尾部采样",
            "sampling_leaky" => "⚠️ 采样有漏",
            "sampling_keeps_incidents" => "✅ 异常全留",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM tail_samplings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("sampling_keeps_incidents")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("尾部采样保留扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_tail_sampling_get, agentos_tail_sampling_set, "tailsampling_policy", tailsampling_value);

#[tauri::command]
pub fn agentos_tail_sampling_manage(app: AppHandle, action: String,
  service: String, interesting: String, kept: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = tailsampling_manage(s, &action,
      &service, &interesting, &kept)?;
    tailsampling_value(s, Some(last))
  })
}

// ---------- §40-10 复合步数成功率 ----------
/// 复合步数成功率判定（纯逻辑）。
pub fn compoundstep_verdict(steps: i64, per_step: f64) -> &'static str {
  let chain = per_step.clamp(0.0, 1.0).powi(steps.clamp(0, 1000) as i32);
  if chain < 0.5 { "chain_unreliable" }
  else if chain < 0.8 { "chain_fragile" }
  else { "chain_reliable" }
}
value_fn!(compoundstep_value, "compoundstep_policy",
  "SELECT workflow, steps, per_step AS perStep,verdict \
   FROM compound_steps ORDER BY created_at_ms DESC LIMIT 40",
  "复合步数成功率", "复合步数成功率未启用");
fn compoundstep_manage(s: &Store, action: &str, workflow: &str, steps: &str, per_step: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "assess" => {
      if workflow.trim().is_empty() {
        return Err("工作流不能为空".into());
      }
            let steps = pi(steps, 0).max(0);
      let per_step = pf(per_step, 0.0);
      let verdict = compoundstep_verdict(steps, per_step);
      s.conn.execute(
        "INSERT INTO compound_steps VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), workflow, steps, per_step, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("复合步数成功率 {} → {}", workflow,
          match verdict {
            "chain_unreliable" => "⛔ 整链不可靠：减步+检查点+验中间态",
            "chain_fragile" => "⚠️ 整链脆弱",
            "chain_reliable" => "✅ 整链可靠",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM compound_steps")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("chain_reliable")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("复合步数成功率扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 assess 或 scan".into()),
  }
}

policy_cmds!(agentos_compound_step_get, agentos_compound_step_set, "compoundstep_policy", compoundstep_value);

#[tauri::command]
pub fn agentos_compound_step_manage(app: AppHandle, action: String,
  workflow: String, steps: String, per_step: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = compoundstep_manage(s, &action,
      &workflow, &steps, &per_step)?;
    compoundstep_value(s, Some(last))
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn ruleoftwo_round38() {
    assert_eq!(ruleoftwo_verdict(true, true, true), "rule_of_two_breached");
    assert_eq!(ruleoftwo_verdict(true, false, false), "capability_bounded");
    let s = Store::open_memory().unwrap();
    let r = ruleoftwo_manage(&s, "audit", "inbox-agent", "yes", "yes", "yes").unwrap();
    assert_eq!(r["verdict"], "rule_of_two_breached");
    let scan = ruleoftwo_manage(&s, "scan", "", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn peerverify_round38() {
    assert_eq!(peerverify_verdict(100, 0), "peer_claims_unchecked");
    assert_eq!(peerverify_verdict(100, 95), "claims_checked");
    let s = Store::open_memory().unwrap();
    let r = peerverify_manage(&s, "audit", "team-a", "100", "0").unwrap();
    assert_eq!(r["verdict"], "peer_claims_unchecked");
    let scan = peerverify_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn exactlyonce_round38() {
    assert_eq!(exactlyonce_verdict(100, 20), "duplicate_execution");
    assert_eq!(exactlyonce_verdict(100, 99), "exactly_once_ok");
    let s = Store::open_memory().unwrap();
    let r = exactlyonce_manage(&s, "audit", "ops", "100", "20").unwrap();
    assert_eq!(r["verdict"], "duplicate_execution");
    let scan = exactlyonce_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn outcomejoin_round38() {
    assert_eq!(outcomejoin_verdict(100, 40), "outcome_blind");
    assert_eq!(outcomejoin_verdict(100, 99), "outcomes_joined");
    let s = Store::open_memory().unwrap();
    let r = outcomejoin_manage(&s, "audit", "support", "100", "40").unwrap();
    assert_eq!(r["verdict"], "outcome_blind");
    let scan = outcomejoin_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn retrievalsnap_round38() {
    assert_eq!(retrievalsnap_verdict(100, 50), "snapshot_missing");
    assert_eq!(retrievalsnap_verdict(100, 100), "snapshots_complete");
    let s = Store::open_memory().unwrap();
    let r = retrievalsnap_manage(&s, "audit", "kb-app", "100", "50").unwrap();
    assert_eq!(r["verdict"], "snapshot_missing");
    let scan = retrievalsnap_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn alertset_round38() {
    assert_eq!(alertset_verdict(40, 10), "alert_noise");
    assert_eq!(alertset_verdict(6, 6), "alerts_actionable");
    let s = Store::open_memory().unwrap();
    let r = alertset_manage(&s, "audit", "svc", "40", "10").unwrap();
    assert_eq!(r["verdict"], "alert_noise");
    let scan = alertset_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn slicefloor_round38() {
    assert_eq!(slicefloor_verdict(0.95, 0.7), "slice_below_floor");
    assert_eq!(slicefloor_verdict(0.92, 0.9), "slices_above_floor");
    let s = Store::open_memory().unwrap();
    let r = slicefloor_manage(&s, "audit", "hr-app", "0.95", "0.7").unwrap();
    assert_eq!(r["verdict"], "slice_below_floor");
    let scan = slicefloor_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn behaviorbundle_round38() {
    assert_eq!(behaviorbundle_verdict(7, 5), "bundle_unpinned");
    assert_eq!(behaviorbundle_verdict(7, 7), "bundle_pinned");
    let s = Store::open_memory().unwrap();
    let r = behaviorbundle_manage(&s, "audit", "v2.1", "7", "5").unwrap();
    assert_eq!(r["verdict"], "bundle_unpinned");
    let scan = behaviorbundle_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn tailsampling_round38() {
    assert_eq!(tailsampling_verdict(100, 50), "incidents_sampled_away");
    assert_eq!(tailsampling_verdict(100, 100), "sampling_keeps_incidents");
    let s = Store::open_memory().unwrap();
    let r = tailsampling_manage(&s, "audit", "svc", "100", "50").unwrap();
    assert_eq!(r["verdict"], "incidents_sampled_away");
    let scan = tailsampling_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn compoundstep_round38() {
    assert_eq!(compoundstep_verdict(20, 0.95), "chain_unreliable");
    assert_eq!(compoundstep_verdict(5, 0.99), "chain_reliable");
    let s = Store::open_memory().unwrap();
    let r = compoundstep_manage(&s, "assess", "long-task", "20", "0.95").unwrap();
    assert_eq!(r["verdict"], "chain_unreliable");
    let scan = compoundstep_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
