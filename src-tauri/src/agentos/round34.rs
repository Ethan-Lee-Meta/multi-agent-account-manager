//! 第三十四轮（2026-12-24，§36 十项）：评分器审计、噪声
//! 地板、harness 配对、污染探针、种子敏感、标注 kappa、
//! 试点重叠、分歧裁决、judge 重叠、未知选项防猜测。
//! 只借功能形态，不复制外部代码；新命令同步三处 ACL。
//! 登记/判定台账，边界在卡片与文档明示。
use super::round27::{split_list, EnabledPolicy};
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

fn log_decision(s: &Store, tool: &str, action: &str, detail: &str) {
  let _ = s.conn.execute(
    "INSERT INTO tool_guard_log VALUES(?1,?2,?3,?4,?5)",
    params![uuid::Uuid::new_v4().to_string(), tool, action,
            detail.chars().take(500).collect::<String>(), now_ms()]);
}

fn pf(raw: &str, d: f64) -> f64 { raw.trim().parse().unwrap_or(d) }
fn pi(raw: &str, d: i64) -> i64 { raw.trim().parse().unwrap_or(d) }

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

fn note_of(last: &Option<serde_json::Value>, enabled: bool,
           on: String, off: &str) -> String {
  match last {
    Some(v) => v["note"].as_str().unwrap_or("").to_string(),
    None if enabled => on,
    None => off.to_string(),
  }
}

/// 通用行查询转 JSON（列名转驼峰由 SQL 别名负责）。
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
  Ok(serde_json::json!({
    "policy": policy, "items": items, "last": last,
    "note": note_of(&last, policy.enabled,
      format!("{label}已启用：{total} 条记录"), off),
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


// ---------- §36-1 评分器审计 ----------

/// 评分器误杀判定（纯逻辑）。
pub fn grader_verdict(false_reject_rate: f64) -> &'static str {
  if false_reject_rate > 0.2 { "grader_broken" }
  else if false_reject_rate > 0.05 { "overspecified" }
  else { "grader_ok" }
}

value_fn!(grader_value, "grader_audit_policy",
  "SELECT suite,checked,false_rejects AS falseRejects,rate,verdict \
   FROM grader_audits ORDER BY created_at_ms DESC LIMIT 40",
  "评分器审计", "评分器审计未启用");

fn grader_manage(s: &Store, action: &str, suite: &str,
  checked: &str, false_rejects: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if suite.trim().is_empty() {
        return Err("套件名不能为空".into());
      }
      let (checked, rejects) =
        (pi(checked, 0).max(0), pi(false_rejects, 0).max(0));
      if checked <= 0 {
        return Err("抽查数须大于 0".into());
      }
      let rate = rejects as f64 / checked as f64;
      let verdict = grader_verdict(rate);
      s.conn.execute(
        "INSERT INTO grader_audits VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![uuid::Uuid::new_v4().to_string(), suite, checked,
          rejects, rate, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "rate": rate, "verdict": verdict,
        "note": format!("套件 {suite} 评分器抽查 {checked}、误杀有效工作 {rejects}（{:.0}%）→ {}",
          rate * 100.0, match verdict {
            "grader_broken" => "⛔ 先修评分器再看榜单",
            "overspecified" => "⚠️ 测试过严，放宽等价实现",
            _ => "✅ 评分器可信" }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM grader_audits")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("grader_ok")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("评分器扫描：问题套件 {bad} 个") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_grader_audit_get, agentos_grader_audit_set,
  "grader_audit_policy", grader_value);

#[tauri::command]
pub fn agentos_grader_audit_manage(app: AppHandle,
  action: String, suite: String, checked: String,
  false_rejects: String) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = grader_manage(s, &action, &suite, &checked,
      &false_rejects)?;
    grader_value(s, Some(last))
  })
}

// ---------- §36-2 噪声地板判定 ----------

/// 差值 vs 噪声（纯逻辑，百分点）。
pub fn noise_verdict(delta_pp: f64, noise_pp: f64) -> &'static str {
  if delta_pp.abs() <= noise_pp.abs() { "within_noise" }
  else if delta_pp.abs() < 3.0 { "tiny_gap" }
  else { "real_signal" }
}

value_fn!(noise_value, "noise_floor_policy",
  "SELECT suite,delta_pp AS deltaPp,noise_pp AS noisePp,verdict \
   FROM noise_floors ORDER BY created_at_ms DESC LIMIT 40",
  "噪声地板判定", "噪声地板判定未启用");

fn noise_manage(s: &Store, action: &str, suite: &str,
  delta_pp: &str, noise_pp: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "assess" => {
      if suite.trim().is_empty() {
        return Err("套件名不能为空".into());
      }
      let (delta, noise) = (pf(delta_pp, 0.0), pf(noise_pp, 0.0));
      let verdict = noise_verdict(delta, noise);
      s.conn.execute(
        "INSERT INTO noise_floors VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), suite, delta,
          noise, verdict, now_ms()]).map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("套件 {suite} 差值 {delta:+.1}pp、噪声地板 ±{noise:.1}pp → {}",
          match verdict {
            "within_noise" => "⚠️ 在噪声内，差值是假设不是结果",
            "tiny_gap" => "⚠️ 差距 <3pp，很少有意义",
            _ => "✅ 超出噪声的真实信号" }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM noise_floors")?;
      let within = items.iter().filter(|i|
        i["verdict"].as_str() == Some("within_noise")).count();
      Ok(serde_json::json!({ "withinNoise": within,
        "note": format!("噪声扫描：噪声内差值 {within} 个") }))
    }
    _ => Err("action 须为 assess 或 scan".into()),
  }
}

policy_cmds!(agentos_noise_floor_get, agentos_noise_floor_set,
  "noise_floor_policy", noise_value);

#[tauri::command]
pub fn agentos_noise_floor_manage(app: AppHandle,
  action: String, suite: String, delta_pp: String,
  noise_pp: String) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = noise_manage(s, &action, &suite, &delta_pp,
      &noise_pp)?;
    noise_value(s, Some(last))
  })
}

// ---------- §36-3 harness 变更配对 ----------

/// harness 效应（纯逻辑，百分点）。
pub fn harness_effect(score_a: f64, score_b: f64) -> &'static str {
  let d = (score_b - score_a).abs();
  if d >= 5.0 { "harness_dominates" }
  else if d >= 3.0 { "harness_matters" }
  else { "harness_negligible" }
}

value_fn!(harness_value, "harness_pair_policy",
  "SELECT model,harness_a AS harnessA,harness_b AS harnessB,\
   score_a AS scoreA,score_b AS scoreB,verdict \
   FROM harness_pairs ORDER BY created_at_ms DESC LIMIT 40",
  "harness 变更配对", "harness 变更配对未启用");

fn harness_manage(s: &Store, action: &str, model: &str,
  harness_a: &str, harness_b: &str, score_a: &str, score_b: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "pair" => {
      if model.trim().is_empty() {
        return Err("模型名不能为空（须固定模型配对）".into());
      }
      let (a, b) = (pf(score_a, 0.0), pf(score_b, 0.0));
      let verdict = harness_effect(a, b);
      s.conn.execute(
        "INSERT INTO harness_pairs VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
        params![uuid::Uuid::new_v4().to_string(), model, harness_a,
          harness_b, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict, "delta": b - a,
        "note": format!("模型 {model} 固定，harness {harness_a} {a:.0} → {harness_b} {b:.0}（{:+.1}pp）→ {}",
          b - a, match verdict {
            "harness_dominates" =>
              "⛔ 你测的是包装不是模型，harness 变更等同模型变更",
            "harness_matters" => "⚠️ harness 效应不可忽略",
            _ => "✅ harness 影响小" }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM harness_pairs")?;
      let dom = items.iter().filter(|i|
        i["verdict"].as_str() == Some("harness_dominates")).count();
      Ok(serde_json::json!({ "dominates": dom,
        "note": format!("harness 扫描：主导效应 {dom} 组") }))
    }
    _ => Err("action 须为 pair 或 scan".into()),
  }
}

policy_cmds!(agentos_harness_pair_get, agentos_harness_pair_set,
  "harness_pair_policy", harness_value);

#[tauri::command]
pub fn agentos_harness_pair_manage(app: AppHandle,
  action: String, model: String, harness_a: String,
  harness_b: String, score_a: String, score_b: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = harness_manage(s, &action, &model, &harness_a,
      &harness_b, &score_a, &score_b)?;
    harness_value(s, Some(last))
  })
}

// ---------- §36-4 基准污染探针 ----------

/// 污染判定（纯逻辑）。
pub fn contamination_verdict(hit_rate: f64, canary: bool)
  -> &'static str {
  if hit_rate >= 0.5 { "memorized" }
  else if hit_rate > 0.0 {
    if canary { "canary_breached" } else { "leaked" }
  } else { "clean" }
}

value_fn!(contamination_value, "contamination_policy",
  "SELECT suite,probes,hits,canary,verdict \
   FROM contamination_probes ORDER BY created_at_ms DESC LIMIT 40",
  "基准污染探针", "基准污染探针未启用");

fn contamination_manage(s: &Store, action: &str, suite: &str,
  probes: &str, hits: &str, canary: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "probe" => {
      if suite.trim().is_empty() {
        return Err("套件名不能为空".into());
      }
      let (probes, hits) =
        (pi(probes, 0).max(0), pi(hits, 0).max(0));
      if probes <= 0 {
        return Err("探针数须大于 0".into());
      }
      let canary = matches!(canary.trim(),
        "true" | "yes" | "1" | "是");
      let rate = hits as f64 / probes as f64;
      let verdict = contamination_verdict(rate, canary);
      s.conn.execute(
        "INSERT INTO contamination_probes VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![uuid::Uuid::new_v4().to_string(), suite, probes,
          hits, canary as i64, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      if verdict != "clean" {
        log_decision(s, "contamination", verdict, &format!(
          "套件 {suite} 逐字复现 {hits}/{probes}"));
      }
      Ok(serde_json::json!({
        "verdict": verdict, "hitRate": rate,
        "note": format!("套件 {suite} 盲探针逐字命中 {hits}/{probes}（{:.0}%）→ {}",
          rate * 100.0, match verdict {
            "memorized" => "⛔ 已记忆基准，分数无效",
            "canary_breached" => "⛔ canary 守卫被突破",
            "leaked" => "⚠️ 存在泄漏",
            _ => "✅ 未检出记忆" }),
      }))
    }
    "scan" => {
      let items = rows_json(s,
        "SELECT verdict FROM contamination_probes")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("clean")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("污染扫描：问题套件 {bad} 个") }))
    }
    _ => Err("action 须为 probe 或 scan".into()),
  }
}

policy_cmds!(agentos_contamination_get, agentos_contamination_set,
  "contamination_policy", contamination_value);

#[tauri::command]
pub fn agentos_contamination_manage(app: AppHandle,
  action: String, suite: String, probes: String,
  hits: String, canary: String) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = contamination_manage(s, &action, &suite, &probes,
      &hits, &canary)?;
    contamination_value(s, Some(last))
  })
}

// ---------- §36-5 种子敏感扫描 ----------

/// 种子翻转判定（纯逻辑）。
pub fn seed_verdict(flip_rate: f64) -> &'static str {
  if flip_rate > 0.1 { "seed_fragile" }
  else if flip_rate > 0.03 { "seed_sensitive" }
  else { "seed_stable" }
}

value_fn!(seed_value, "seed_scan_policy",
  "SELECT suite,seeds,flips,total,rate,verdict FROM seed_scans \
   ORDER BY created_at_ms DESC LIMIT 40",
  "种子敏感扫描", "种子敏感扫描未启用");

fn seed_manage(s: &Store, action: &str, suite: &str,
  seeds: &str, flips: &str, total: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "scan_seeds" => {
      if suite.trim().is_empty() {
        return Err("套件名不能为空".into());
      }
      let (seeds, flips, total) = (pi(seeds, 0).max(0),
        pi(flips, 0).max(0), pi(total, 0).max(0));
      if total <= 0 || seeds < 2 {
        return Err("须至少 2 个种子且裁决总数大于 0".into());
      }
      let rate = flips as f64 / total as f64;
      let verdict = seed_verdict(rate);
      s.conn.execute(
        "INSERT INTO seed_scans VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
        params![uuid::Uuid::new_v4().to_string(), suite, seeds,
          flips, total, rate, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "rate": rate, "verdict": verdict,
        "note": format!("套件 {suite} {seeds} 种子下裁决翻转 {flips}/{total}（{:.0}%）→ {verdict}",
          rate * 100.0),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM seed_scans")?;
      let fragile = items.iter().filter(|i|
        i["verdict"].as_str() == Some("seed_fragile")).count();
      Ok(serde_json::json!({ "fragile": fragile,
        "note": format!("种子扫描：脆弱套件 {fragile} 个") }))
    }
    _ => Err("action 须为 scan_seeds 或 scan".into()),
  }
}

policy_cmds!(agentos_seed_scan_get, agentos_seed_scan_set,
  "seed_scan_policy", seed_value);

#[tauri::command]
pub fn agentos_seed_scan_manage(app: AppHandle,
  action: String, suite: String, seeds: String,
  flips: String, total: String) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = seed_manage(s, &action, &suite, &seeds, &flips,
      &total)?;
    seed_value(s, Some(last))
  })
}

// ---------- §36-6 标注一致性 kappa ----------

/// kappa 分级（纯逻辑）。
pub fn kappa_verdict(kappa: f64) -> &'static str {
  if kappa < 0.4 { "rubric_broken" }
  else if kappa < 0.6 { "moderate_fix_rubric" }
  else if kappa < 0.8 { "substantial_usable" }
  else { "almost_perfect" }
}

value_fn!(kappa_value, "kappa_policy",
  "SELECT task,kappa,raters,verdict FROM kappa_records \
   ORDER BY created_at_ms DESC LIMIT 40",
  "标注一致性", "标注一致性未启用");

fn kappa_manage(s: &Store, action: &str, task: &str,
  kappa: &str, raters: &str) -> Result<serde_json::Value, String> {
  match action {
    "record" => {
      if task.trim().is_empty() {
        return Err("标注任务不能为空".into());
      }
      let (kappa, raters) = (pf(kappa, 0.0), pi(raters, 0).max(0));
      let verdict = kappa_verdict(kappa);
      s.conn.execute(
        "INSERT INTO kappa_records VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), task, kappa,
          raters, verdict, now_ms()]).map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("任务 {task} kappa {kappa:.2}（{raters} 名标注者）→ {}",
          match verdict {
            "rubric_broken" => "⛔ 量规坏了，勿用这些标签",
            "moderate_fix_rubric" =>
              "⚠️ 修主要分歧类别后重新试点",
            "substantial_usable" => "✅ 多数产品 eval 可用",
            _ => "✅ 接近完美" }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM kappa_records")?;
      let broken = items.iter().filter(|i|
        i["verdict"].as_str() == Some("rubric_broken")).count();
      Ok(serde_json::json!({ "broken": broken,
        "note": format!("一致性扫描：量规损坏 {broken} 个") }))
    }
    _ => Err("action 须为 record 或 scan".into()),
  }
}

policy_cmds!(agentos_kappa_get, agentos_kappa_set,
  "kappa_policy", kappa_value);

#[tauri::command]
pub fn agentos_kappa_manage(app: AppHandle,
  action: String, task: String, kappa: String, raters: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = kappa_manage(s, &action, &task, &kappa, &raters)?;
    kappa_value(s, Some(last))
  })
}

// ---------- §36-7 标注试点重叠 ----------

/// 试点门槛（纯逻辑）。
pub fn pilot_verdict(pilot_items: i64, annotators: i64)
  -> &'static str {
  if annotators < 2 { "need_two_independent" }
  else if pilot_items < 50 { "pilot_too_small" }
  else { "ready_to_scale" }
}

value_fn!(pilot_value, "pilot_overlap_policy",
  "SELECT task,pilot_items AS pilotItems,annotators,verdict \
   FROM pilot_overlaps ORDER BY created_at_ms DESC LIMIT 40",
  "标注试点重叠", "标注试点重叠未启用");

fn pilot_manage(s: &Store, action: &str, task: &str,
  pilot_items: &str, annotators: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "assess" => {
      if task.trim().is_empty() {
        return Err("标注任务不能为空".into());
      }
      let (items, annotators) =
        (pi(pilot_items, 0).max(0), pi(annotators, 0).max(0));
      let verdict = pilot_verdict(items, annotators);
      s.conn.execute(
        "INSERT INTO pilot_overlaps VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), task, items,
          annotators, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("任务 {task} 试点 {items} 条×{annotators} 人独立标注 → {}",
          match verdict {
            "ready_to_scale" => "✅ 先算一致性再放大标注",
            "need_two_independent" =>
              "⛔ 至少两人独立标同一批才能测一致性",
            _ => "⚠️ 试点建议 50–100 条" }),
      }))
    }
    "scan" => {
      let items = rows_json(s,
        "SELECT verdict FROM pilot_overlaps")?;
      let ready = items.iter().filter(|i|
        i["verdict"].as_str() == Some("ready_to_scale")).count();
      Ok(serde_json::json!({ "ready": ready,
        "note": format!("试点扫描：可放大 {ready} 个") }))
    }
    _ => Err("action 须为 assess 或 scan".into()),
  }
}

policy_cmds!(agentos_pilot_overlap_get, agentos_pilot_overlap_set,
  "pilot_overlap_policy", pilot_value);

#[tauri::command]
pub fn agentos_pilot_overlap_manage(app: AppHandle,
  action: String, task: String, pilot_items: String,
  annotators: String) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = pilot_manage(s, &action, &task, &pilot_items,
      &annotators)?;
    pilot_value(s, Some(last))
  })
}

// ---------- §36-8 分歧裁决台账 ----------

value_fn!(adjudication_value, "adjudication_policy",
  "SELECT task,category,rule,locked_version AS lockedVersion \
   FROM adjudications ORDER BY created_at_ms DESC LIMIT 40",
  "分歧裁决台账", "分歧裁决台账未启用");

fn adjudication_manage(s: &Store, action: &str, task: &str,
  category: &str, rule: &str, locked_version: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "adjudicate" => {
      if task.trim().is_empty() || rule.trim().is_empty() {
        return Err("任务与裁决规则不能为空".into());
      }
      let category = match category.trim() {
        "rubric_unclear" => "rubric_unclear",
        "reviewer_error" => "reviewer_error",
        "genuinely_ambiguous" => "genuinely_ambiguous",
        _ => "unclassified" };
      if locked_version.trim().is_empty() {
        return Err("裁决后须锁定标签版本再使用".into());
      }
      s.conn.execute(
        "INSERT INTO adjudications VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), task, category,
          rule, locked_version, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "category": category,
        "note": format!("任务 {task} 分歧（{category}）裁决：{rule}；标签锁定 {locked_version}{}",
          if category == "rubric_unclear" {
            "（同步修订量规）" } else { "" }),
      }))
    }
    "scan" => {
      let items = rows_json(s,
        "SELECT category FROM adjudications")?;
      let unclear = items.iter().filter(|i|
        i["category"].as_str() == Some("rubric_unclear")).count();
      Ok(serde_json::json!({ "rubricUnclear": unclear,
        "note": format!("裁决扫描：量规不清 {unclear} 起") }))
    }
    _ => Err("action 须为 adjudicate 或 scan".into()),
  }
}

policy_cmds!(agentos_adjudication_get, agentos_adjudication_set,
  "adjudication_policy", adjudication_value);

#[tauri::command]
pub fn agentos_adjudication_manage(app: AppHandle,
  action: String, task: String, category: String,
  rule: String, locked_version: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = adjudication_manage(s, &action, &task, &category,
      &rule, &locked_version)?;
    adjudication_value(s, Some(last))
  })
}

// ---------- §36-9 judge 重叠设计 ----------

/// judge 重叠判定（纯逻辑）。
pub fn judge_overlap_verdict(overlap_rate: f64, reviewers: i64,
  stratified: bool) -> &'static str {
  if overlap_rate < 0.1 { "sparse_overlap_trap" }
  else if overlap_rate < 0.25 || reviewers < 3 {
    "underpowered"
  } else if stratified { "stratified_shared_overlap" }
  else { "adequate_overlap" }
}

value_fn!(judge_value, "judge_overlap_policy",
  "SELECT judge,overlap_rate AS overlapRate,reviewers,stratified,\
   verdict FROM judge_overlaps ORDER BY created_at_ms DESC LIMIT 40",
  "judge 重叠设计", "judge 重叠设计未启用");

fn judge_manage(s: &Store, action: &str, judge: &str,
  overlap_rate: &str, reviewers: &str, stratified: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "assess" => {
      if judge.trim().is_empty() {
        return Err("judge 名不能为空".into());
      }
      let (rate, reviewers) =
        (pf(overlap_rate, 0.0), pi(reviewers, 0).max(0));
      let stratified = matches!(stratified.trim(),
        "true" | "yes" | "1" | "是");
      let verdict = judge_overlap_verdict(rate, reviewers,
        stratified);
      s.conn.execute(
        "INSERT INTO judge_overlaps VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![uuid::Uuid::new_v4().to_string(), judge, rate,
          reviewers, stratified as i64, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("judge {judge} 重叠率 {:.0}%×{reviewers} 名评审{} → {}",
          rate * 100.0,
          if stratified { "（分层共享）" } else { "" },
          match verdict {
            "sparse_overlap_trap" =>
              "⛔ 稀疏重叠陷阱：部署决策错误率约 25%",
            "underpowered" =>
              "⚠️ 建议 3–5 名评审重叠至少 25% 同一批",
            "stratified_shared_overlap" =>
              "✅ 分层共享重叠，偏差最小",
            _ => "✅ 重叠充分" }),
      }))
    }
    "scan" => {
      let items = rows_json(s,
        "SELECT verdict FROM judge_overlaps")?;
      let trap = items.iter().filter(|i|
        i["verdict"].as_str() == Some("sparse_overlap_trap"))
        .count();
      Ok(serde_json::json!({ "trap": trap,
        "note": format!("judge 扫描：稀疏重叠陷阱 {trap} 个") }))
    }
    _ => Err("action 须为 assess 或 scan".into()),
  }
}

policy_cmds!(agentos_judge_overlap_get, agentos_judge_overlap_set,
  "judge_overlap_policy", judge_value);

#[tauri::command]
pub fn agentos_judge_overlap_manage(app: AppHandle,
  action: String, judge: String, overlap_rate: String,
  reviewers: String, stratified: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = judge_manage(s, &action, &judge, &overlap_rate,
      &reviewers, &stratified)?;
    judge_value(s, Some(last))
  })
}

// ---------- §36-10 未知选项防猜测 ----------

/// 防猜测判定（纯逻辑）。
pub fn unknown_option_verdict(has_unknown: bool,
  error_labeled: bool, guess_rate: f64) -> &'static str {
  if !has_unknown && guess_rate > 0.5 { "agents_guessing" }
  else if !error_labeled { "silent_blank_risk" }
  else if has_unknown { "unknown_option_ok" }
  else { "monitor" }
}

value_fn!(unknown_value, "unknown_option_policy",
  "SELECT form,has_unknown AS hasUnknown,error_labeled \
   AS errorLabeled,guess_rate AS guessRate,verdict \
   FROM unknown_options ORDER BY created_at_ms DESC LIMIT 40",
  "未知选项防猜测", "未知选项防猜测未启用");

fn unknown_manage(s: &Store, action: &str, form: &str,
  has_unknown: &str, error_labeled: &str, guess_rate: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "assess" => {
      if form.trim().is_empty() {
        return Err("表单/工具名不能为空".into());
      }
      let yes = |v: &str| matches!(v.trim(),
        "true" | "yes" | "1" | "是");
      let (has_unknown, error_labeled, rate) =
        (yes(has_unknown), yes(error_labeled),
         pf(guess_rate, 0.0));
      let verdict = unknown_option_verdict(has_unknown,
        error_labeled, rate);
      s.conn.execute(
        "INSERT INTO unknown_options VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![uuid::Uuid::new_v4().to_string(), form,
          has_unknown as i64, error_labeled as i64, rate, verdict,
          now_ms()]).map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("{form}：UNKNOWN 选项 {}、错误显式标签 {}、猜测率 {:.0}% → {}",
          if has_unknown { "有" } else { "无" },
          if error_labeled { "有" } else { "无" },
          rate * 100.0, match verdict {
            "agents_guessing" =>
              "⛔ agent 在猜无法知道的字段，加 UNKNOWN 选项",
            "silent_blank_risk" =>
              "⚠️ 失败须显式 Error 标签，静默空白最差",
            "unknown_option_ok" => "✅ 可诚实说不知道",
            _ => "👀 继续监测猜测率" }),
      }))
    }
    "scan" => {
      let items = rows_json(s,
        "SELECT verdict FROM unknown_options")?;
      let guessing = items.iter().filter(|i|
        i["verdict"].as_str() == Some("agents_guessing")).count();
      Ok(serde_json::json!({ "guessing": guessing,
        "note": format!("防猜扫描：猜测中 {guessing} 处") }))
    }
    _ => Err("action 须为 assess 或 scan".into()),
  }
}

policy_cmds!(agentos_unknown_option_get,
  agentos_unknown_option_set, "unknown_option_policy",
  unknown_value);

#[tauri::command]
pub fn agentos_unknown_option_manage(app: AppHandle,
  action: String, form: String, has_unknown: String,
  error_labeled: String, guess_rate: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = unknown_manage(s, &action, &form, &has_unknown,
      &error_labeled, &guess_rate)?;
    unknown_value(s, Some(last))
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn grader_false_rejects() {
    assert_eq!(grader_verdict(0.35), "grader_broken");
    assert_eq!(grader_verdict(0.1), "overspecified");
    assert_eq!(grader_verdict(0.01), "grader_ok");
    let s = Store::open_memory().unwrap();
    let r = grader_manage(&s, "audit", "swe", "100", "35")
      .unwrap();
    assert_eq!(r["verdict"], "grader_broken");
  }

  #[test]
  fn noise_floor_hypothesis() {
    assert_eq!(noise_verdict(2.0, 6.0), "within_noise");
    assert_eq!(noise_verdict(2.5, 1.0), "tiny_gap");
    assert_eq!(noise_verdict(8.0, 2.0), "real_signal");
    let s = Store::open_memory().unwrap();
    let r = noise_manage(&s, "assess", "bench", "2", "6")
      .unwrap();
    assert_eq!(r["verdict"], "within_noise");
  }

  #[test]
  fn harness_flip_effect() {
    assert_eq!(harness_effect(22.0, 42.0), "harness_dominates");
    assert_eq!(harness_effect(40.0, 41.0), "harness_negligible");
    let s = Store::open_memory().unwrap();
    let r = harness_manage(&s, "pair", "glm", "codex", "other",
      "22", "42").unwrap();
    assert_eq!(r["delta"], 20.0);
  }

  #[test]
  fn contamination_memorized() {
    assert_eq!(contamination_verdict(1.0, false), "memorized");
    assert_eq!(contamination_verdict(0.1, true),
      "canary_breached");
    assert_eq!(contamination_verdict(0.0, false), "clean");
    let s = Store::open_memory().unwrap();
    let r = contamination_manage(&s, "probe", "aime", "3", "3",
      "no").unwrap();
    assert_eq!(r["verdict"], "memorized");
  }

  #[test]
  fn seed_flip_fragility() {
    assert_eq!(seed_verdict(0.17), "seed_fragile");
    assert_eq!(seed_verdict(0.01), "seed_stable");
    let s = Store::open_memory().unwrap();
    assert!(seed_manage(&s, "scan_seeds", "x", "1", "0", "10")
      .is_err());
    let r = seed_manage(&s, "scan_seeds", "dojo", "4", "17",
      "100").unwrap();
    assert_eq!(r["verdict"], "seed_fragile");
  }

  #[test]
  fn kappa_levels() {
    assert_eq!(kappa_verdict(0.38), "rubric_broken");
    assert_eq!(kappa_verdict(0.5), "moderate_fix_rubric");
    assert_eq!(kappa_verdict(0.7), "substantial_usable");
    let s = Store::open_memory().unwrap();
    let r = kappa_manage(&s, "record", "grounded", "0.38", "2")
      .unwrap();
    assert_eq!(r["verdict"], "rubric_broken");
  }

  #[test]
  fn pilot_overlap_gate() {
    assert_eq!(pilot_verdict(80, 1), "need_two_independent");
    assert_eq!(pilot_verdict(20, 2), "pilot_too_small");
    assert_eq!(pilot_verdict(80, 2), "ready_to_scale");
    let s = Store::open_memory().unwrap();
    let r = pilot_manage(&s, "assess", "labels", "80", "2")
      .unwrap();
    assert_eq!(r["verdict"], "ready_to_scale");
  }

  #[test]
  fn adjudication_locks_version() {
    let s = Store::open_memory().unwrap();
    assert!(adjudication_manage(&s, "adjudicate", "t",
      "rubric_unclear", "以定义为准", "").is_err());
    adjudication_manage(&s, "adjudicate", "t", "rubric_unclear",
      "以定义为准", "v3").unwrap();
    let scan = adjudication_manage(&s, "scan", "", "", "", "")
      .unwrap();
    assert_eq!(scan["rubricUnclear"], 1);
  }

  #[test]
  fn judge_sparse_overlap() {
    assert_eq!(judge_overlap_verdict(0.05, 5, false),
      "sparse_overlap_trap");
    assert_eq!(judge_overlap_verdict(0.25, 3, true),
      "stratified_shared_overlap");
    assert_eq!(judge_overlap_verdict(0.15, 5, false),
      "underpowered");
    let s = Store::open_memory().unwrap();
    let r = judge_manage(&s, "assess", "judge-a", "0.05", "5",
      "no").unwrap();
    assert_eq!(r["verdict"], "sparse_overlap_trap");
  }

  #[test]
  fn unknown_option_stops_guessing() {
    assert_eq!(unknown_option_verdict(false, true, 0.95),
      "agents_guessing");
    assert_eq!(unknown_option_verdict(true, false, 0.1),
      "silent_blank_risk");
    assert_eq!(unknown_option_verdict(true, true, 0.1),
      "unknown_option_ok");
    let s = Store::open_memory().unwrap();
    let r = unknown_manage(&s, "assess", "booking-form", "no",
      "yes", "0.95").unwrap();
    assert_eq!(r["verdict"], "agents_guessing");
  }
}
