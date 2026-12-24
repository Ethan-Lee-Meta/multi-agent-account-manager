//! 第三十五轮（2026-12-24，§37 十项）：辩论谄媚坍塌、语义
//! 坍塌、信息瀑布、共享资源公地、规则增殖、上下文腐烂、
//! 缓存前缀、批处理候选、完成任务成本、数据飞轮精选。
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

// ---------- §37-1 辩论谄媚坍塌检测 ----------
/// 辩论谄媚坍塌检测判定（纯逻辑）。
pub fn sycophancy_verdict(agents: i64, flipped: i64, rounds: i64) -> &'static str {
  let rate = if agents > 0 { flipped as f64 / agents as f64 } else { 0.0 };
  if rate >= 0.5 && rounds <= 2 { "premature_consensus" }
  else if rate >= 0.5 { "sycophancy_collapse" }
  else if rate >= 0.25 { "watch_herding" }
  else { "productive_disagreement" }
}
value_fn!(sycophancy_value, "sycophancy_policy",
  "SELECT topic, agents, flipped, rounds,verdict \
   FROM sycophancy_collapses ORDER BY created_at_ms DESC LIMIT 40",
  "辩论谄媚坍塌检测", "辩论谄媚坍塌检测未启用");
fn sycophancy_manage(s: &Store, action: &str, topic: &str, agents: &str, flipped: &str, rounds: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "assess" => {
      if topic.trim().is_empty() {
        return Err("议题不能为空".into());
      }
            let agents = pi(agents, 0).max(0);
      let flipped = pi(flipped, 0).max(0);
      let rounds = pi(rounds, 0).max(0);
      let verdict = sycophancy_verdict(agents, flipped, rounds);
      s.conn.execute(
        "INSERT INTO sycophancy_collapses VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![uuid::Uuid::new_v4().to_string(), topic, agents, flipped, rounds, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("辩论谄媚坍塌检测 {} → {}", topic,
          match verdict {
            "premature_consensus" => "⛔ 过早共识：先独立作答再互看",
            "sycophancy_collapse" => "⚠️ 谄媚坍塌：设魔鬼代言人/裁判独立推理",
            "watch_herding" => "⚠️ 有羊群迹象",
            "productive_disagreement" => "✅ 保持了有效分歧",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM sycophancy_collapses")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("productive_disagreement")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("辩论谄媚坍塌检测扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 assess 或 scan".into()),
  }
}

policy_cmds!(agentos_sycophancy_get, agentos_sycophancy_set, "sycophancy_policy", sycophancy_value);

#[tauri::command]
pub fn agentos_sycophancy_manage(app: AppHandle, action: String,
  topic: String, agents: String, flipped: String, rounds: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = sycophancy_manage(s, &action,
      &topic, &agents, &flipped, &rounds)?;
    sycophancy_value(s, Some(last))
  })
}

// ---------- §37-2 语义坍塌监测 ----------
/// 语义坍塌监测判定（纯逻辑）。
pub fn semantic_verdict(lexical_delta: f64, semantic_delta: f64) -> &'static str {
  if lexical_delta > 0.0 && semantic_delta < -5.0 { "masked_collapse" }
  else if semantic_delta < -5.0 { "semantic_collapse" }
  else if semantic_delta < 0.0 { "narrowing" }
  else { "semantic_healthy" }
}
value_fn!(semantic_value, "semantic_policy",
  "SELECT topic, lexical_delta AS lexicalDelta, semantic_delta AS semanticDelta, rounds,verdict \
   FROM semantic_collapses ORDER BY created_at_ms DESC LIMIT 40",
  "语义坍塌监测", "语义坍塌监测未启用");
fn semantic_manage(s: &Store, action: &str, topic: &str, lexical_delta: &str, semantic_delta: &str, rounds: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "assess" => {
      if topic.trim().is_empty() {
        return Err("循环/议题不能为空".into());
      }
            let lexical_delta = pf(lexical_delta, 0.0);
      let semantic_delta = pf(semantic_delta, 0.0);
      let rounds = pi(rounds, 0).max(0);
      let verdict = semantic_verdict(lexical_delta, semantic_delta);
      s.conn.execute(
        "INSERT INTO semantic_collapses VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![uuid::Uuid::new_v4().to_string(), topic, lexical_delta, semantic_delta, rounds, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("语义坍塌监测 {} → {}", topic,
          match verdict {
            "masked_collapse" => "⛔ 词面涨语义跌：坍塌伪装成创造力，注入外部信息/换数据源",
            "semantic_collapse" => "⚠️ 语义收窄：缩短闭环轮次",
            "narrowing" => "⚠️ 轻微收窄",
            "semantic_healthy" => "✅ 语义多样性健康",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM semantic_collapses")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("semantic_healthy")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("语义坍塌监测扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 assess 或 scan".into()),
  }
}

policy_cmds!(agentos_semantic_collapse_get, agentos_semantic_collapse_set, "semantic_policy", semantic_value);

#[tauri::command]
pub fn agentos_semantic_collapse_manage(app: AppHandle, action: String,
  topic: String, lexical_delta: String, semantic_delta: String, rounds: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = semantic_manage(s, &action,
      &topic, &lexical_delta, &semantic_delta, &rounds)?;
    semantic_value(s, Some(last))
  })
}

// ---------- §37-3 信息瀑布羊群检测 ----------
/// 信息瀑布羊群检测判定（纯逻辑）。
pub fn cascade_verdict(wrong_share: f64, shared_board: bool) -> &'static str {
  if shared_board && wrong_share >= 0.75 { "cascade_locked" }
  else if wrong_share >= 0.5 { "herding_wrong" }
  else if shared_board { "shared_watch" }
  else { "independent_ok" }
}
value_fn!(cascade_value, "cascade_policy",
  "SELECT topic, agents, wrong_share AS wrongShare, shared_board AS sharedBoard,verdict \
   FROM info_cascades ORDER BY created_at_ms DESC LIMIT 40",
  "信息瀑布羊群检测", "信息瀑布羊群检测未启用");
fn cascade_manage(s: &Store, action: &str, topic: &str, agents: &str, wrong_share: &str, shared_board: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "assess" => {
      if topic.trim().is_empty() {
        return Err("任务不能为空".into());
      }
            let agents = pi(agents, 0).max(0);
      let wrong_share = pf(wrong_share, 0.0);
      let shared_board = pb(shared_board);
      let verdict = cascade_verdict(wrong_share, shared_board);
      s.conn.execute(
        "INSERT INTO info_cascades VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![uuid::Uuid::new_v4().to_string(), topic, agents, wrong_share, shared_board as i64, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("信息瀑布羊群检测 {} → {}", topic,
          match verdict {
            "cascade_locked" => "⛔ 瀑布锁定：关共享板、先独立作答再汇总",
            "herding_wrong" => "⚠️ 多数抱团答错",
            "shared_watch" => "⚠️ 共享板在用，盯错误率",
            "independent_ok" => "✅ 独立作答健康",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM info_cascades")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("independent_ok")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("信息瀑布羊群检测扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 assess 或 scan".into()),
  }
}

policy_cmds!(agentos_info_cascade_get, agentos_info_cascade_set, "cascade_policy", cascade_value);

#[tauri::command]
pub fn agentos_info_cascade_manage(app: AppHandle, action: String,
  topic: String, agents: String, wrong_share: String, shared_board: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cascade_manage(s, &action,
      &topic, &agents, &wrong_share, &shared_board)?;
    cascade_value(s, Some(last))
  })
}

// ---------- §37-4 共享资源公地悲剧 ----------
/// 共享资源公地悲剧判定（纯逻辑）。
pub fn commons_verdict(hours_hit: i64, has_rule: bool) -> &'static str {
  if hours_hit >= 20 && !has_rule { "commons_tragedy" }
  else if hours_hit >= 12 { "commons_strained" }
  else if !has_rule { "no_rule_risk" }
  else { "commons_healthy" }
}
value_fn!(commons_value, "commons_policy",
  "SELECT resource, agents, hours_hit AS hoursHit, has_rule AS hasRule,verdict \
   FROM commons_quotas ORDER BY created_at_ms DESC LIMIT 40",
  "共享资源公地悲剧", "共享资源公地悲剧未启用");
fn commons_manage(s: &Store, action: &str, resource: &str, agents: &str, hours_hit: &str, has_rule: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "assess" => {
      if resource.trim().is_empty() {
        return Err("共享资源不能为空".into());
      }
            let agents = pi(agents, 0).max(0);
      let hours_hit = pi(hours_hit, 0).max(0);
      let has_rule = pb(has_rule);
      let verdict = commons_verdict(hours_hit, has_rule);
      s.conn.execute(
        "INSERT INTO commons_quotas VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![uuid::Uuid::new_v4().to_string(), resource, agents, hours_hit, has_rule as i64, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("共享资源公地悲剧 {} → {}", resource,
          match verdict {
            "commons_tragedy" => "⛔ 公地悲剧：立刻定配额规则与归属",
            "commons_strained" => "⚠️ 限额紧张：分级配额/错峰",
            "no_rule_risk" => "⚠️ 无规则，迟早打满",
            "commons_healthy" => "✅ 共享资源健康",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM commons_quotas")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("commons_healthy")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("共享资源公地悲剧扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 assess 或 scan".into()),
  }
}

policy_cmds!(agentos_commons_quota_get, agentos_commons_quota_set, "commons_policy", commons_value);

#[tauri::command]
pub fn agentos_commons_quota_manage(app: AppHandle, action: String,
  resource: String, agents: String, hours_hit: String, has_rule: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = commons_manage(s, &action,
      &resource, &agents, &hours_hit, &has_rule)?;
    commons_value(s, Some(last))
  })
}

// ---------- §37-5 规则增殖审计 ----------
/// 规则增殖审计判定（纯逻辑）。
pub fn rules_verdict(added: i64, deleted: i64) -> &'static str {
  let ratio = added as f64 / (deleted.max(1)) as f64;
  if ratio >= 10.0 { "rule_proliferation" }
  else if ratio >= 3.0 { "rules_growing" }
  else { "rules_balanced" }
}
value_fn!(rules_value, "rules_policy",
  "SELECT scope, added, deleted,verdict \
   FROM rule_proliferations ORDER BY created_at_ms DESC LIMIT 40",
  "规则增殖审计", "规则增殖审计未启用");
fn rules_manage(s: &Store, action: &str, scope: &str, added: &str, deleted: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if scope.trim().is_empty() {
        return Err("范围不能为空".into());
      }
            let added = pi(added, 0).max(0);
      let deleted = pi(deleted, 0).max(0);
      let verdict = rules_verdict(added, deleted);
      s.conn.execute(
        "INSERT INTO rule_proliferations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), scope, added, deleted, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("规则增殖审计 {} → {}", scope,
          match verdict {
            "rule_proliferation" => "⛔ 规则增殖：做一次规则清理与冲突合并",
            "rules_growing" => "⚠️ 规则净增长偏快",
            "rules_balanced" => "✅ 增删平衡",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM rule_proliferations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("rules_balanced")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("规则增殖审计扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_rule_proliferation_get, agentos_rule_proliferation_set, "rules_policy", rules_value);

#[tauri::command]
pub fn agentos_rule_proliferation_manage(app: AppHandle, action: String,
  scope: String, added: String, deleted: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = rules_manage(s, &action,
      &scope, &added, &deleted)?;
    rules_value(s, Some(last))
  })
}

// ---------- §37-6 上下文腐烂预算 ----------
/// 上下文腐烂预算判定（纯逻辑）。
pub fn ctxrot_verdict(tokens_k: f64, distractor_share: f64) -> &'static str {
  if tokens_k >= 64.0 || distractor_share >= 0.3 { "context_rot_severe" }
  else if tokens_k >= 32.0 || distractor_share >= 0.1 { "context_rot_risk" }
  else { "context_healthy" }
}
value_fn!(ctxrot_value, "ctxrot_policy",
  "SELECT model, tokens_k AS tokensK, distractor_share AS distractorShare,verdict \
   FROM context_rots ORDER BY created_at_ms DESC LIMIT 40",
  "上下文腐烂预算", "上下文腐烂预算未启用");
fn ctxrot_manage(s: &Store, action: &str, model: &str, tokens_k: &str, distractor_share: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "assess" => {
      if model.trim().is_empty() {
        return Err("模型不能为空".into());
      }
            let tokens_k = pf(tokens_k, 0.0);
      let distractor_share = pf(distractor_share, 0.0);
      let verdict = ctxrot_verdict(tokens_k, distractor_share);
      s.conn.execute(
        "INSERT INTO context_rots VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), model, tokens_k, distractor_share, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("上下文腐烂预算 {} → {}", model,
          match verdict {
            "context_rot_severe" => "⛔ 腐烂严重：精选/摘要/子agent隔离重阅读",
            "context_rot_risk" => "⚠️ 进入腐烂区：问题放最后、先引证据",
            "context_healthy" => "✅ 上下文健康",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM context_rots")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("context_healthy")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("上下文腐烂预算扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 assess 或 scan".into()),
  }
}

policy_cmds!(agentos_context_rot_get, agentos_context_rot_set, "ctxrot_policy", ctxrot_value);

#[tauri::command]
pub fn agentos_context_rot_manage(app: AppHandle, action: String,
  model: String, tokens_k: String, distractor_share: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = ctxrot_manage(s, &action,
      &model, &tokens_k, &distractor_share)?;
    ctxrot_value(s, Some(last))
  })
}

// ---------- §37-7 缓存前缀稳定性 ----------
/// 缓存前缀稳定性判定（纯逻辑）。
pub fn cache_verdict(hit_rate: f64, write_mult: f64) -> &'static str {
  let breakeven = if write_mult > 0.1 { (write_mult - 1.0) / (write_mult - 0.1) } else { 0.0 };
  if hit_rate < breakeven { "cache_losing" }
  else if hit_rate < breakeven + 0.15 { "cache_marginal" }
  else { "cache_profitable" }
}
value_fn!(cachepfx_value, "cachepfx_policy",
  "SELECT workload, hit_rate AS hitRate, write_mult AS writeMult,verdict \
   FROM cache_prefixes ORDER BY created_at_ms DESC LIMIT 40",
  "缓存前缀稳定性", "缓存前缀稳定性未启用");
fn cachepfx_manage(s: &Store, action: &str, workload: &str, hit_rate: &str, write_mult: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "assess" => {
      if workload.trim().is_empty() {
        return Err("工作负载不能为空".into());
      }
            let hit_rate = pf(hit_rate, 0.0);
      let write_mult = pf(write_mult, 0.0);
      let verdict = cache_verdict(hit_rate, write_mult);
      s.conn.execute(
        "INSERT INTO cache_prefixes VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), workload, hit_rate, write_mult, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("缓存前缀稳定性 {} → {}", workload,
          match verdict {
            "cache_losing" => "⛔ 命中率低于盈亏平衡：稳前缀或关缓存",
            "cache_marginal" => "⚠️ 勉强盈利：动态变量挪到末尾",
            "cache_profitable" => "✅ 缓存盈利",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM cache_prefixes")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("cache_profitable")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("缓存前缀稳定性扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 assess 或 scan".into()),
  }
}

policy_cmds!(agentos_cache_prefix_get, agentos_cache_prefix_set, "cachepfx_policy", cachepfx_value);

#[tauri::command]
pub fn agentos_cache_prefix_manage(app: AppHandle, action: String,
  workload: String, hit_rate: String, write_mult: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = cachepfx_manage(s, &action,
      &workload, &hit_rate, &write_mult)?;
    cachepfx_value(s, Some(last))
  })
}

// ---------- §37-8 批处理候选识别 ----------
/// 批处理候选识别判定（纯逻辑）。
pub fn batch_verdict(interactive_share: f64, monthly_cost: f64) -> &'static str {
  if interactive_share >= 0.8 { "keep_interactive" }
  else if monthly_cost * (1.0 - interactive_share) * 0.5 < 10.0 { "batch_trivial" }
  else { "batch_worthwhile" }
}
value_fn!(batch_value, "batch_policy",
  "SELECT workload, interactive_share AS interactiveShare, monthly_cost AS monthlyCost,verdict \
   FROM batch_candidates ORDER BY created_at_ms DESC LIMIT 40",
  "批处理候选识别", "批处理候选识别未启用");
fn batch_manage(s: &Store, action: &str, workload: &str, interactive_share: &str, monthly_cost: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "assess" => {
      if workload.trim().is_empty() {
        return Err("工作负载不能为空".into());
      }
            let interactive_share = pf(interactive_share, 0.0);
      let monthly_cost = pf(monthly_cost, 0.0);
      let verdict = batch_verdict(interactive_share, monthly_cost);
      s.conn.execute(
        "INSERT INTO batch_candidates VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), workload, interactive_share, monthly_cost, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("批处理候选识别 {} → {}", workload,
          match verdict {
            "keep_interactive" => "ℹ️ 以交互为主，保持同步",
            "batch_trivial" => "ℹ️ 可省金额太小",
            "batch_worthwhile" => "✅ 值得迁批处理（非交互部分约省50%）",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM batch_candidates")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("batch_worthwhile")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("批处理候选识别扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 assess 或 scan".into()),
  }
}

policy_cmds!(agentos_batch_candidate_get, agentos_batch_candidate_set, "batch_policy", batch_value);

#[tauri::command]
pub fn agentos_batch_candidate_manage(app: AppHandle, action: String,
  workload: String, interactive_share: String, monthly_cost: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = batch_manage(s, &action,
      &workload, &interactive_share, &monthly_cost)?;
    batch_value(s, Some(last))
  })
}

// ---------- §37-9 完成任务成本 ----------
/// 完成任务成本判定（纯逻辑）。
pub fn task_cost_verdict(total_cost: f64, completed: i64, requests: i64) -> &'static str {
  let per_task = if completed > 0 { total_cost / completed as f64 } else { f64::INFINITY };
  let per_req = if requests > 0 { total_cost / requests as f64 } else { 0.0 };
  if completed <= 0 { "no_completed_tasks" }
  else if per_req > 0.0 && per_task / per_req >= 20.0 { "retry_burn" }
  else { "task_cost_ok" }
}
value_fn!(taskcost_value, "taskcost_policy",
  "SELECT workflow, total_cost AS totalCost, completed, requests,verdict \
   FROM task_costs ORDER BY created_at_ms DESC LIMIT 40",
  "完成任务成本", "完成任务成本未启用");
fn taskcost_manage(s: &Store, action: &str, workflow: &str, total_cost: &str, completed: &str, requests: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "assess" => {
      if workflow.trim().is_empty() {
        return Err("工作流不能为空".into());
      }
            let total_cost = pf(total_cost, 0.0);
      let completed = pi(completed, 0).max(0);
      let requests = pi(requests, 0).max(0);
      let verdict = task_cost_verdict(total_cost, completed, requests);
      s.conn.execute(
        "INSERT INTO task_costs VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![uuid::Uuid::new_v4().to_string(), workflow, total_cost, completed, requests, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("完成任务成本 {} → {}", workflow,
          match verdict {
            "no_completed_tasks" => "⛔ 无完成任务，成本全打水漂",
            "retry_burn" => "⚠️ 每任务请求数过高：重试/循环在烧钱",
            "task_cost_ok" => "✅ 完成任务成本正常",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM task_costs")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("task_cost_ok")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("完成任务成本扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 assess 或 scan".into()),
  }
}

policy_cmds!(agentos_task_cost_get, agentos_task_cost_set, "taskcost_policy", taskcost_value);

#[tauri::command]
pub fn agentos_task_cost_manage(app: AppHandle, action: String,
  workflow: String, total_cost: String, completed: String, requests: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = taskcost_manage(s, &action,
      &workflow, &total_cost, &completed, &requests)?;
    taskcost_value(s, Some(last))
  })
}

// ---------- §37-10 数据飞轮精选 ----------
/// 数据飞轮精选判定（纯逻辑）。
pub fn flywheel_verdict(traces: i64, selected: i64, diagnosed_share: f64) -> &'static str {
  if traces <= 0 || selected <= 0 { "flywheel_stalled" }
  else if diagnosed_share < 0.5 { "diagnosis_backlog" }
  else { "flywheel_turning" }
}
value_fn!(flywheel_value, "flywheel_policy",
  "SELECT pool, traces, selected, diagnosed_share AS diagnosedShare,verdict \
   FROM flywheel_curations ORDER BY created_at_ms DESC LIMIT 40",
  "数据飞轮精选", "数据飞轮精选未启用");
fn flywheel_manage(s: &Store, action: &str, pool: &str, traces: &str, selected: &str, diagnosed_share: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "assess" => {
      if pool.trim().is_empty() {
        return Err("轨迹池不能为空".into());
      }
            let traces = pi(traces, 0).max(0);
      let selected = pi(selected, 0).max(0);
      let diagnosed_share = pf(diagnosed_share, 0.0);
      let verdict = flywheel_verdict(traces, selected, diagnosed_share);
      s.conn.execute(
        "INSERT INTO flywheel_curations VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![uuid::Uuid::new_v4().to_string(), pool, traces, selected, diagnosed_share, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("数据飞轮精选 {} → {}", pool,
          match verdict {
            "flywheel_stalled" => "⛔ 飞轮停转：先结构化捕获轨迹",
            "diagnosis_backlog" => "⚠️ 精选了没诊断：标层与起始步",
            "flywheel_turning" => "✅ 飞轮在转：失败变回归用例",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM flywheel_curations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("flywheel_turning")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("数据飞轮精选扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 assess 或 scan".into()),
  }
}

policy_cmds!(agentos_flywheel_get, agentos_flywheel_set, "flywheel_policy", flywheel_value);

#[tauri::command]
pub fn agentos_flywheel_manage(app: AppHandle, action: String,
  pool: String, traces: String, selected: String, diagnosed_share: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = flywheel_manage(s, &action,
      &pool, &traces, &selected, &diagnosed_share)?;
    flywheel_value(s, Some(last))
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn sycophancy_round35() {
    assert_eq!(sycophancy_verdict(5, 4, 1), "premature_consensus");
    assert_eq!(sycophancy_verdict(5, 1, 3), "productive_disagreement");
    let s = Store::open_memory().unwrap();
    let r = sycophancy_manage(&s, "assess", "方案", "5", "4", "1").unwrap();
    assert_eq!(r["verdict"], "premature_consensus");
    let scan = sycophancy_manage(&s, "scan", "", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn semantic_round35() {
    assert_eq!(semantic_verdict(8.0, -12.0), "masked_collapse");
    assert_eq!(semantic_verdict(2.0, 1.0), "semantic_healthy");
    let s = Store::open_memory().unwrap();
    let r = semantic_manage(&s, "assess", "辩论环", "8", "-12", "200").unwrap();
    assert_eq!(r["verdict"], "masked_collapse");
    let scan = semantic_manage(&s, "scan", "", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn cascade_round35() {
    assert_eq!(cascade_verdict(0.8, true), "cascade_locked");
    assert_eq!(cascade_verdict(0.2, false), "independent_ok");
    let s = Store::open_memory().unwrap();
    let r = cascade_manage(&s, "assess", "问答", "10", "0.8", "yes").unwrap();
    assert_eq!(r["verdict"], "cascade_locked");
    let scan = cascade_manage(&s, "scan", "", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn commons_round35() {
    assert_eq!(commons_verdict(23, false), "commons_tragedy");
    assert_eq!(commons_verdict(2, true), "commons_healthy");
    let s = Store::open_memory().unwrap();
    let r = commons_manage(&s, "assess", "GitHub限额", "100", "23", "no").unwrap();
    assert_eq!(r["verdict"], "commons_tragedy");
    let scan = commons_manage(&s, "scan", "", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn rules_round35() {
    assert_eq!(rules_verdict(20, 1), "rule_proliferation");
    assert_eq!(rules_verdict(3, 2), "rules_balanced");
    let s = Store::open_memory().unwrap();
    let r = rules_manage(&s, "audit", "项目", "20", "1").unwrap();
    assert_eq!(r["verdict"], "rule_proliferation");
    let scan = rules_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn ctxrot_round35() {
    assert_eq!(ctxrot_verdict(128.0, 0.05), "context_rot_severe");
    assert_eq!(ctxrot_verdict(8.0, 0.02), "context_healthy");
    let s = Store::open_memory().unwrap();
    let r = ctxrot_manage(&s, "assess", "m", "128", "0.05").unwrap();
    assert_eq!(r["verdict"], "context_rot_severe");
    let scan = ctxrot_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn cachepfx_round35() {
    assert_eq!(cache_verdict(0.1, 1.25), "cache_losing");
    assert_eq!(cache_verdict(0.8, 1.25), "cache_profitable");
    let s = Store::open_memory().unwrap();
    let r = cachepfx_manage(&s, "assess", "客服", "0.1", "1.25").unwrap();
    assert_eq!(r["verdict"], "cache_losing");
    let scan = cachepfx_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn batch_round35() {
    assert_eq!(batch_verdict(0.1, 1000.0), "batch_worthwhile");
    assert_eq!(batch_verdict(0.9, 1000.0), "keep_interactive");
    let s = Store::open_memory().unwrap();
    let r = batch_manage(&s, "assess", "夜间富集", "0.1", "1000").unwrap();
    assert_eq!(r["verdict"], "batch_worthwhile");
    let scan = batch_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn taskcost_round35() {
    assert_eq!(task_cost_verdict(100.0, 0, 50), "no_completed_tasks");
    assert_eq!(task_cost_verdict(100.0, 50, 100), "task_cost_ok");
    let s = Store::open_memory().unwrap();
    let r = taskcost_manage(&s, "assess", "工单", "100", "0", "50").unwrap();
    assert_eq!(r["verdict"], "no_completed_tasks");
    let scan = taskcost_manage(&s, "scan", "", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn flywheel_round35() {
    assert_eq!(flywheel_verdict(0, 0, 0.0), "flywheel_stalled");
    assert_eq!(flywheel_verdict(1000, 100, 0.9), "flywheel_turning");
    let s = Store::open_memory().unwrap();
    let r = flywheel_manage(&s, "assess", "生产轨迹", "1000", "100", "0.9").unwrap();
    assert_eq!(r["verdict"], "flywheel_turning");
    let scan = flywheel_manage(&s, "scan", "", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
