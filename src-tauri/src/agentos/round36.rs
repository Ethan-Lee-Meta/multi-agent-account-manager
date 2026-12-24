//! 第三十六轮（2026-12-24，§38 十项）：审批橡皮章、监督容量、信任校准、去技能化、合成配比、数据累积、RAG分块、混合检索、死寂延迟、P95膨胀。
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

// ---------- §38-1 审批橡皮章检测 ----------
/// 审批橡皮章检测判定（纯逻辑）。
pub fn rubber_verdict(approve_rate: f64, prompts_per_session: i64) -> &'static str {
  if approve_rate >= 0.95 && prompts_per_session >= 50 { "rubber_stamp" }
  else if approve_rate >= 0.9 { "approval_fatigue" }
  else { "approval_meaningful" }
}
value_fn!(rubber_value, "rubber_policy",
  "SELECT flow, approve_rate AS approveRate, prompts_per_session AS promptsPerSession,verdict \
   FROM rubber_stamps ORDER BY created_at_ms DESC LIMIT 40",
  "审批橡皮章检测", "审批橡皮章检测未启用");
fn rubber_manage(s: &Store, action: &str, flow: &str, approve_rate: &str, prompts_per_session: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "assess" => {
      if flow.trim().is_empty() {
        return Err("审批流不能为空".into());
      }
            let approve_rate = pf(approve_rate, 0.0);
      let prompts_per_session = pi(prompts_per_session, 0).max(0);
      let verdict = rubber_verdict(approve_rate, prompts_per_session);
      s.conn.execute(
        "INSERT INTO rubber_stamps VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), flow, approve_rate, prompts_per_session, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("审批橡皮章检测 {} → {}", flow,
          match verdict {
            "rubber_stamp" => "⛔ 橡皮章：改自动分类器默认把关，人只看高风险",
            "approval_fatigue" => "⚠️ 审批疲劳：合并同类提示",
            "approval_meaningful" => "✅ 审批仍有区分度",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM rubber_stamps")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("approval_meaningful")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("审批橡皮章检测扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 assess 或 scan".into()),
  }
}

policy_cmds!(agentos_rubber_stamp_get, agentos_rubber_stamp_set, "rubber_policy", rubber_value);

#[tauri::command]
pub fn agentos_rubber_stamp_manage(app: AppHandle, action: String,
  flow: String, approve_rate: String, prompts_per_session: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = rubber_manage(s, &action,
      &flow, &approve_rate, &prompts_per_session)?;
    rubber_value(s, Some(last))
  })
}

// ---------- §38-2 监督容量倒U ----------
/// 监督容量倒U判定（纯逻辑）。
pub fn oversight_verdict(escalation_rate: f64, catch_rate: f64) -> &'static str {
  if escalation_rate >= 0.8 && catch_rate < 0.3 { "oversight_flooded" }
  else if escalation_rate < 0.05 { "oversight_thin" }
  else { "oversight_balanced" }
}
value_fn!(oversight_value, "oversight_policy",
  "SELECT flow, escalation_rate AS escalationRate, catch_rate AS catchRate,verdict \
   FROM oversight_capacities ORDER BY created_at_ms DESC LIMIT 40",
  "监督容量倒U", "监督容量倒U未启用");
fn oversight_manage(s: &Store, action: &str, flow: &str, escalation_rate: &str, catch_rate: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "assess" => {
      if flow.trim().is_empty() {
        return Err("监督流不能为空".into());
      }
            let escalation_rate = pf(escalation_rate, 0.0);
      let catch_rate = pf(catch_rate, 0.0);
      let verdict = oversight_verdict(escalation_rate, catch_rate);
      s.conn.execute(
        "INSERT INTO oversight_capacities VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), flow, escalation_rate, catch_rate, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("监督容量倒U {} → {}", flow,
          match verdict {
            "oversight_flooded" => "⛔ 升级洪水淹没监督者：降升级率保拦截率",
            "oversight_thin" => "⚠️ 升级太少：高风险漏放",
            "oversight_balanced" => "✅ 监督容量平衡",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM oversight_capacities")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("oversight_balanced")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("监督容量倒U扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 assess 或 scan".into()),
  }
}

policy_cmds!(agentos_oversight_capacity_get, agentos_oversight_capacity_set, "oversight_policy", oversight_value);

#[tauri::command]
pub fn agentos_oversight_capacity_manage(app: AppHandle, action: String,
  flow: String, escalation_rate: String, catch_rate: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = oversight_manage(s, &action,
      &flow, &escalation_rate, &catch_rate)?;
    oversight_value(s, Some(last))
  })
}

// ---------- §38-3 信任校准 ----------
/// 信任校准判定（纯逻辑）。
pub fn trust_verdict(accuracy: f64, reliance: f64) -> &'static str {
  let gap = reliance - accuracy;
  if gap > 0.2 { "over_trust" }
  else if gap < -0.2 { "under_trust" }
  else { "trust_calibrated" }
}
value_fn!(trustcal_value, "trustcal_policy",
  "SELECT system, accuracy, reliance,verdict \
   FROM trust_calibrations ORDER BY created_at_ms DESC LIMIT 40",
  "信任校准", "信任校准未启用");
fn trustcal_manage(s: &Store, action: &str, system: &str, accuracy: &str, reliance: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "assess" => {
      if system.trim().is_empty() {
        return Err("系统不能为空".into());
      }
            let accuracy = pf(accuracy, 0.0);
      let reliance = pf(reliance, 0.0);
      let verdict = trust_verdict(accuracy, reliance);
      s.conn.execute(
        "INSERT INTO trust_calibrations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), system, accuracy, reliance, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("信任校准 {} → {}", system,
          match verdict {
            "over_trust" => "⚠️ 过度信任：显形不确定性与失败案例",
            "under_trust" => "⚠️ 过度不信任：正确结果被丢弃",
            "trust_calibrated" => "✅ 信任与表现对齐",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM trust_calibrations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("trust_calibrated")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("信任校准扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 assess 或 scan".into()),
  }
}

policy_cmds!(agentos_trust_calibration_get, agentos_trust_calibration_set, "trustcal_policy", trustcal_value);

#[tauri::command]
pub fn agentos_trust_calibration_manage(app: AppHandle, action: String,
  system: String, accuracy: String, reliance: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = trustcal_manage(s, &action,
      &system, &accuracy, &reliance)?;
    trustcal_value(s, Some(last))
  })
}

// ---------- §38-4 监督者去技能化 ----------
/// 监督者去技能化判定（纯逻辑）。
pub fn deskill_verdict(months_supervising: i64, practice_share: f64) -> &'static str {
  if months_supervising >= 6 && practice_share < 0.1 { "deskilled" }
  else if practice_share < 0.2 { "skill_fading" }
  else { "skill_maintained" }
}
value_fn!(deskill_value, "deskill_policy",
  "SELECT role, months_supervising AS monthsSupervising, practice_share AS practiceShare,verdict \
   FROM deskillings ORDER BY created_at_ms DESC LIMIT 40",
  "监督者去技能化", "监督者去技能化未启用");
fn deskill_manage(s: &Store, action: &str, role: &str, months_supervising: &str, practice_share: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "assess" => {
      if role.trim().is_empty() {
        return Err("角色不能为空".into());
      }
            let months_supervising = pi(months_supervising, 0).max(0);
      let practice_share = pf(practice_share, 0.0);
      let verdict = deskill_verdict(months_supervising, practice_share);
      s.conn.execute(
        "INSERT INTO deskillings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), role, months_supervising, practice_share, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("监督者去技能化 {} → {}", role,
          match verdict {
            "deskilled" => "⛔ 已去技能化：安排定期实操与金丝雀题",
            "skill_fading" => "⚠️ 技能衰减中",
            "skill_maintained" => "✅ 技能保持",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM deskillings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("skill_maintained")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("监督者去技能化扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 assess 或 scan".into()),
  }
}

policy_cmds!(agentos_deskilling_get, agentos_deskilling_set, "deskill_policy", deskill_value);

#[tauri::command]
pub fn agentos_deskilling_manage(app: AppHandle, action: String,
  role: String, months_supervising: String, practice_share: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = deskill_manage(s, &action,
      &role, &months_supervising, &practice_share)?;
    deskill_value(s, Some(last))
  })
}

// ---------- §38-5 合成数据配比 ----------
/// 合成数据配比判定（纯逻辑）。
pub fn synmix_verdict(real_share: f64, has_verifier: bool) -> &'static str {
  if real_share < 0.34 && !has_verifier { "collapse_risk" }
  else if real_share < 0.5 { "mix_risky" }
  else { "mix_safe" }
}
value_fn!(synmix_value, "synmix_policy",
  "SELECT dataset, real_share AS realShare, has_verifier AS hasVerifier,verdict \
   FROM synthetic_mixes ORDER BY created_at_ms DESC LIMIT 40",
  "合成数据配比", "合成数据配比未启用");
fn synmix_manage(s: &Store, action: &str, dataset: &str, real_share: &str, has_verifier: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "assess" => {
      if dataset.trim().is_empty() {
        return Err("数据集不能为空".into());
      }
            let real_share = pf(real_share, 0.0);
      let has_verifier = pb(has_verifier);
      let verdict = synmix_verdict(real_share, has_verifier);
      s.conn.execute(
        "INSERT INTO synthetic_mixes VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), dataset, real_share, has_verifier as i64, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("合成数据配比 {} → {}", dataset,
          match verdict {
            "collapse_risk" => "⛔ 坍塌风险：补真实数据+验证器过滤",
            "mix_risky" => "⚠️ 真实占比偏低",
            "mix_safe" => "✅ 配比安全",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM synthetic_mixes")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("mix_safe")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("合成数据配比扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 assess 或 scan".into()),
  }
}

policy_cmds!(agentos_synthetic_mix_get, agentos_synthetic_mix_set, "synmix_policy", synmix_value);

#[tauri::command]
pub fn agentos_synthetic_mix_manage(app: AppHandle, action: String,
  dataset: String, real_share: String, has_verifier: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = synmix_manage(s, &action,
      &dataset, &real_share, &has_verifier)?;
    synmix_value(s, Some(last))
  })
}

// ---------- §38-6 数据累积策略 ----------
/// 数据累积策略判定（纯逻辑）。
pub fn accum_verdict(generations: i64, keeps_real: bool) -> &'static str {
  if !keeps_real && generations >= 2 { "replacement_collapse" }
  else if !keeps_real { "replacement_risk" }
  else { "accumulating" }
}
value_fn!(accum_value, "accum_policy",
  "SELECT dataset, generations, keeps_real AS keepsReal,verdict \
   FROM data_accumulations ORDER BY created_at_ms DESC LIMIT 40",
  "数据累积策略", "数据累积策略未启用");
fn accum_manage(s: &Store, action: &str, dataset: &str, generations: &str, keeps_real: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "assess" => {
      if dataset.trim().is_empty() {
        return Err("数据集不能为空".into());
      }
            let generations = pi(generations, 0).max(0);
      let keeps_real = pb(keeps_real);
      let verdict = accum_verdict(generations, keeps_real);
      s.conn.execute(
        "INSERT INTO data_accumulations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), dataset, generations, keeps_real as i64, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("数据累积策略 {} → {}", dataset,
          match verdict {
            "replacement_collapse" => "⛔ 替换式迭代：恢复原始真实数据并累积",
            "replacement_risk" => "⚠️ 替换策略有风险",
            "accumulating" => "✅ 累积策略防坍塌",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM data_accumulations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("accumulating")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("数据累积策略扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 assess 或 scan".into()),
  }
}

policy_cmds!(agentos_data_accumulation_get, agentos_data_accumulation_set, "accum_policy", accum_value);

#[tauri::command]
pub fn agentos_data_accumulation_manage(app: AppHandle, action: String,
  dataset: String, generations: String, keeps_real: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = accum_manage(s, &action,
      &dataset, &generations, &keeps_real)?;
    accum_value(s, Some(last))
  })
}

// ---------- §38-7 RAG分块质量 ----------
/// RAG分块质量判定（纯逻辑）。
pub fn chunk_verdict(structure_split: bool, boilerplate_share: f64) -> &'static str {
  if !structure_split && boilerplate_share >= 0.2 { "chunking_broken" }
  else if !structure_split || boilerplate_share >= 0.1 { "chunking_weak" }
  else { "chunking_healthy" }
}
value_fn!(chunkq_value, "chunkq_policy",
  "SELECT corpus, structure_split AS structureSplit, boilerplate_share AS boilerplateShare,verdict \
   FROM chunk_qualities ORDER BY created_at_ms DESC LIMIT 40",
  "RAG分块质量", "RAG分块质量未启用");
fn chunkq_manage(s: &Store, action: &str, corpus: &str, structure_split: &str, boilerplate_share: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if corpus.trim().is_empty() {
        return Err("语料库不能为空".into());
      }
            let structure_split = pb(structure_split);
      let boilerplate_share = pf(boilerplate_share, 0.0);
      let verdict = chunk_verdict(structure_split, boilerplate_share);
      s.conn.execute(
        "INSERT INTO chunk_qualities VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), corpus, structure_split as i64, boilerplate_share, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("RAG分块质量 {} → {}", corpus,
          match verdict {
            "chunking_broken" => "⛔ 分块在杀质量：按标题/表格结构切+去样板",
            "chunking_weak" => "⚠️ 分块偏弱",
            "chunking_healthy" => "✅ 分块健康",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM chunk_qualities")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("chunking_healthy")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("RAG分块质量扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_chunk_quality_get, agentos_chunk_quality_set, "chunkq_policy", chunkq_value);

#[tauri::command]
pub fn agentos_chunk_quality_manage(app: AppHandle, action: String,
  corpus: String, structure_split: String, boilerplate_share: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = chunkq_manage(s, &action,
      &corpus, &structure_split, &boilerplate_share)?;
    chunkq_value(s, Some(last))
  })
}

// ---------- §38-8 混合检索覆盖 ----------
/// 混合检索覆盖判定（纯逻辑）。
pub fn hybrid_verdict(has_bm25: bool, has_rerank: bool, recall: f64) -> &'static str {
  if !has_bm25 && !has_rerank { "vector_only" }
  else if !has_bm25 || !has_rerank { "hybrid_partial" }
  else if recall < 0.8 { "hybrid_low_recall" }
  else { "hybrid_complete" }
}
value_fn!(hybrid_value, "hybrid_policy",
  "SELECT corpus, has_bm25 AS hasBm25, has_rerank AS hasRerank, recall,verdict \
   FROM hybrid_retrievals ORDER BY created_at_ms DESC LIMIT 40",
  "混合检索覆盖", "混合检索覆盖未启用");
fn hybrid_manage(s: &Store, action: &str, corpus: &str, has_bm25: &str, has_rerank: &str, recall: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if corpus.trim().is_empty() {
        return Err("语料库不能为空".into());
      }
            let has_bm25 = pb(has_bm25);
      let has_rerank = pb(has_rerank);
      let recall = pf(recall, 0.0);
      let verdict = hybrid_verdict(has_bm25, has_rerank, recall);
      s.conn.execute(
        "INSERT INTO hybrid_retrievals VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![uuid::Uuid::new_v4().to_string(), corpus, has_bm25 as i64, has_rerank as i64, recall, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("混合检索覆盖 {} → {}", corpus,
          match verdict {
            "vector_only" => "⛔ 纯向量：精确词必漏，加BM25与重排",
            "hybrid_partial" => "⚠️ 混合不全",
            "hybrid_low_recall" => "⚠️ 召回偏低：查分块与top-k",
            "hybrid_complete" => "✅ 混合检索完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM hybrid_retrievals")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("hybrid_complete")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("混合检索覆盖扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_hybrid_retrieval_get, agentos_hybrid_retrieval_set, "hybrid_policy", hybrid_value);

#[tauri::command]
pub fn agentos_hybrid_retrieval_manage(app: AppHandle, action: String,
  corpus: String, has_bm25: String, has_rerank: String, recall: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = hybrid_manage(s, &action,
      &corpus, &has_bm25, &has_rerank, &recall)?;
    hybrid_value(s, Some(last))
  })
}

// ---------- §38-9 死寂延迟检测 ----------
/// 死寂延迟检测判定（纯逻辑）。
pub fn deadair_verdict(first_visible_s: f64, total_s: f64) -> &'static str {
  if total_s > 0.0 && first_visible_s / total_s >= 0.9 && total_s >= 2.0 { "dead_air" }
  else if first_visible_s >= 1.0 { "slow_first_paint" }
  else { "perceived_alive" }
}
value_fn!(deadair_value, "deadair_policy",
  "SELECT surface, first_visible_s AS firstVisibleS, total_s AS totalS,verdict \
   FROM dead_airs ORDER BY created_at_ms DESC LIMIT 40",
  "死寂延迟检测", "死寂延迟检测未启用");
fn deadair_manage(s: &Store, action: &str, surface: &str, first_visible_s: &str, total_s: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "assess" => {
      if surface.trim().is_empty() {
        return Err("界面/功能不能为空".into());
      }
            let first_visible_s = pf(first_visible_s, 0.0);
      let total_s = pf(total_s, 0.0);
      let verdict = deadair_verdict(first_visible_s, total_s);
      s.conn.execute(
        "INSERT INTO dead_airs VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), surface, first_visible_s, total_s, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("死寂延迟检测 {} → {}", surface,
          match verdict {
            "dead_air" => "⛔ 死寂：流式输出+工具状态事件",
            "slow_first_paint" => "⚠️ 首屏慢：先给进展",
            "perceived_alive" => "✅ 感知活着",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM dead_airs")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("perceived_alive")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("死寂延迟检测扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 assess 或 scan".into()),
  }
}

policy_cmds!(agentos_dead_air_get, agentos_dead_air_set, "deadair_policy", deadair_value);

#[tauri::command]
pub fn agentos_dead_air_manage(app: AppHandle, action: String,
  surface: String, first_visible_s: String, total_s: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = deadair_manage(s, &action,
      &surface, &first_visible_s, &total_s)?;
    deadair_value(s, Some(last))
  })
}

// ---------- §38-10 P95延迟膨胀 ----------
/// P95延迟膨胀判定（纯逻辑）。
pub fn p95_verdict(p50_s: f64, p95_s: f64) -> &'static str {
  let ratio = if p50_s > 0.0 { p95_s / p50_s } else { 0.0 };
  if ratio >= 3.0 { "tail_exploding" }
  else if ratio >= 2.0 { "tail_heavy" }
  else { "p95_controlled" }
}
value_fn!(p95lat_value, "p95lat_policy",
  "SELECT surface, p50_s AS p50S, p95_s AS p95S,verdict \
   FROM p95_latencies ORDER BY created_at_ms DESC LIMIT 40",
  "P95延迟膨胀", "P95延迟膨胀未启用");
fn p95lat_manage(s: &Store, action: &str, surface: &str, p50_s: &str, p95_s: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "assess" => {
      if surface.trim().is_empty() {
        return Err("界面/功能不能为空".into());
      }
            let p50_s = pf(p50_s, 0.0);
      let p95_s = pf(p95_s, 0.0);
      let verdict = p95_verdict(p50_s, p95_s);
      s.conn.execute(
        "INSERT INTO p95_latencies VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), surface, p50_s, p95_s, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("P95延迟膨胀 {} → {}", surface,
          match verdict {
            "tail_exploding" => "⛔ 长尾爆炸：查串行轮次与排队",
            "tail_heavy" => "⚠️ 长尾偏重",
            "p95_controlled" => "✅ P95受控",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM p95_latencies")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("p95_controlled")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("P95延迟膨胀扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 assess 或 scan".into()),
  }
}

policy_cmds!(agentos_p95_latency_get, agentos_p95_latency_set, "p95lat_policy", p95lat_value);

#[tauri::command]
pub fn agentos_p95_latency_manage(app: AppHandle, action: String,
  surface: String, p50_s: String, p95_s: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = p95lat_manage(s, &action,
      &surface, &p50_s, &p95_s)?;
    p95lat_value(s, Some(last))
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn rubber_round36() {
    assert_eq!(rubber_verdict(0.97, 60), "rubber_stamp");
    assert_eq!(rubber_verdict(0.7, 5), "approval_meaningful");
    let s = Store::open_memory().unwrap();
    let r = rubber_manage(&s, "assess", "权限", "0.97", "60").unwrap();
    assert_eq!(r["verdict"], "rubber_stamp");
    let scan = rubber_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn oversight_round36() {
    assert_eq!(oversight_verdict(0.9, 0.1), "oversight_flooded");
    assert_eq!(oversight_verdict(0.3, 0.8), "oversight_balanced");
    let s = Store::open_memory().unwrap();
    let r = oversight_manage(&s, "assess", "守卫", "0.9", "0.1").unwrap();
    assert_eq!(r["verdict"], "oversight_flooded");
    let scan = oversight_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn trustcal_round36() {
    assert_eq!(trust_verdict(0.6, 0.95), "over_trust");
    assert_eq!(trust_verdict(0.9, 0.85), "trust_calibrated");
    let s = Store::open_memory().unwrap();
    let r = trustcal_manage(&s, "assess", "助手", "0.6", "0.95").unwrap();
    assert_eq!(r["verdict"], "over_trust");
    let scan = trustcal_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn deskill_round36() {
    assert_eq!(deskill_verdict(12, 0.02), "deskilled");
    assert_eq!(deskill_verdict(3, 0.5), "skill_maintained");
    let s = Store::open_memory().unwrap();
    let r = deskill_manage(&s, "assess", "审核员", "12", "0.02").unwrap();
    assert_eq!(r["verdict"], "deskilled");
    let scan = deskill_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn synmix_round36() {
    assert_eq!(synmix_verdict(0.1, false), "collapse_risk");
    assert_eq!(synmix_verdict(0.7, true), "mix_safe");
    let s = Store::open_memory().unwrap();
    let r = synmix_manage(&s, "assess", "微调集", "0.1", "no").unwrap();
    assert_eq!(r["verdict"], "collapse_risk");
    let scan = synmix_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn accum_round36() {
    assert_eq!(accum_verdict(3, false), "replacement_collapse");
    assert_eq!(accum_verdict(3, true), "accumulating");
    let s = Store::open_memory().unwrap();
    let r = accum_manage(&s, "assess", "语料", "3", "no").unwrap();
    assert_eq!(r["verdict"], "replacement_collapse");
    let scan = accum_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn chunkq_round36() {
    assert_eq!(chunk_verdict(false, 0.3), "chunking_broken");
    assert_eq!(chunk_verdict(true, 0.02), "chunking_healthy");
    let s = Store::open_memory().unwrap();
    let r = chunkq_manage(&s, "audit", "知识库", "no", "0.3").unwrap();
    assert_eq!(r["verdict"], "chunking_broken");
    let scan = chunkq_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn hybrid_round36() {
    assert_eq!(hybrid_verdict(false, false, 0.6), "vector_only");
    assert_eq!(hybrid_verdict(true, true, 0.9), "hybrid_complete");
    let s = Store::open_memory().unwrap();
    let r = hybrid_manage(&s, "audit", "知识库", "no", "no", "0.6").unwrap();
    assert_eq!(r["verdict"], "vector_only");
    let scan = hybrid_manage(&s, "scan", "", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn deadair_round36() {
    assert_eq!(deadair_verdict(4.2, 4.2), "dead_air");
    assert_eq!(deadair_verdict(0.3, 4.2), "perceived_alive");
    let s = Store::open_memory().unwrap();
    let r = deadair_manage(&s, "assess", "副驾", "4.2", "4.2").unwrap();
    assert_eq!(r["verdict"], "dead_air");
    let scan = deadair_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }

  #[test]
  fn p95lat_round36() {
    assert_eq!(p95_verdict(1.5, 5.0), "tail_exploding");
    assert_eq!(p95_verdict(1.5, 2.5), "p95_controlled");
    let s = Store::open_memory().unwrap();
    let r = p95lat_manage(&s, "assess", "副驾", "1.5", "5.0").unwrap();
    assert_eq!(r["verdict"], "tail_exploding");
    let scan = p95lat_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
