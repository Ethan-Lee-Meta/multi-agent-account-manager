//! 第三十一轮（2026-12-24，§33 十项）：技能策展、渐进
//! 披露预算、可移植上下文、导入预览门、双层记忆、架构
//! 记忆漂移、污点传播、裁决 ERROR 处置、沙箱逐次审批、
//! 任务队列预算。只借功能形态，不复制外部代码；新命令
//! 同步 lib.rs/build.rs/capabilities 三处。均为登记/判定
//! 台账：不拦截上游真实派发，边界在卡片与文档明示。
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

// ---------- §33-1 技能策展 ----------
// 使用/闲置跟踪：陈旧与归档候选显形。

/// 策展状态（纯逻辑）。
pub fn curator_status(uses: i64, idle_days: i64) -> &'static str {
  if uses <= 0 || idle_days > 90 { "archive_candidate" }
  else if idle_days > 30 { "stale" }
  else { "active" }
}

fn curator_value(s: &Store, last: Option<serde_json::Value>)
  -> Result<serde_json::Value, String> {
  let policy: EnabledPolicy =
    setting_json(s, "skill_curator_policy");
  let mut items = vec![];
  let (mut stale, mut archive) = (0, 0);
  let mut stmt = s.conn.prepare(
    "SELECT name,uses,idle_days,status FROM skill_curation \
     ORDER BY idle_days DESC LIMIT 40").map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| Ok(serde_json::json!({
    "name": r.get::<_, String>(0)?, "uses": r.get::<_, i64>(1)?,
    "idleDays": r.get::<_, i64>(2)?,
    "status": r.get::<_, String>(3)?,
  }))).map_err(|e| e.to_string())?;
  for row in rows {
    let v = row.map_err(|e| e.to_string())?;
    match v["status"].as_str() {
      Some("stale") => stale += 1,
      Some("archive_candidate") => archive += 1,
      _ => {}
    }
    items.push(v);
  }
  let total = items.len();
  Ok(serde_json::json!({
    "policy": policy, "items": items, "stale": stale,
    "archiveCandidates": archive, "last": last,
    "note": note_of(&last, policy.enabled, format!(
      "技能策展已启用：{total} 个技能，陈旧 {stale}、归档候选 {archive}"),
      "技能策展未启用"),
  }))
}

fn curator_manage(s: &Store, action: &str, name: &str,
  uses: &str, idle_days: &str) -> Result<serde_json::Value, String> {
  match action {
    "track" => {
      if name.trim().is_empty() {
        return Err("技能名不能为空".into());
      }
      let (uses, idle) =
        (pi(uses, 0).max(0), pi(idle_days, 0).max(0));
      let status = curator_status(uses, idle);
      s.conn.execute(
        "INSERT INTO skill_curation VALUES(?1,?2,?3,?4,?5) \
         ON CONFLICT(name) DO UPDATE SET uses=?2, idle_days=?3, \
         status=?4, updated_at_ms=?5",
        params![name, uses, idle, status, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "status": status,
        "note": format!("技能 {name}：使用 {uses} 次、闲置 {idle} 天 → {status}{}",
          if status == "archive_candidate" {
            "（建议归档，保留可恢复）" } else { "" }),
      }))
    }
    "scan" => {
      let v = curator_value(s, None)?;
      Ok(serde_json::json!({
        "archiveCandidates": v["archiveCandidates"],
        "note": format!("策展扫描：陈旧 {}、归档候选 {}",
          v["stale"], v["archiveCandidates"]),
      }))
    }
    _ => Err("action 须为 track 或 scan".into()),
  }
}

policy_cmds!(agentos_skill_curator_get, agentos_skill_curator_set,
  "skill_curator_policy", curator_value);

#[tauri::command]
pub fn agentos_skill_curator_manage(app: AppHandle,
  action: String, name: String, uses: String, idle_days: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = curator_manage(s, &action, &name, &uses, &idle_days)?;
    curator_value(s, Some(last))
  })
}

// ---------- §33-2 技能渐进披露预算 ----------
// 常驻短描述、相关时加载全文：上下文节省估算。

/// 渐进披露节省字符（纯逻辑）：常驻全文 vs 描述+按需加载。
pub fn disclosure_saved(desc_chars: i64, full_chars: i64,
                        sessions: i64, loads: i64) -> i64 {
  let always = full_chars.max(0) * sessions.max(0);
  let progressive = desc_chars.max(0) * sessions.max(0)
    + full_chars.max(0) * loads.max(0);
  (always - progressive).max(0)
}

fn disclosure_value(s: &Store, last: Option<serde_json::Value>)
  -> Result<serde_json::Value, String> {
  let policy: EnabledPolicy =
    setting_json(s, "skill_disclosure_policy");
  let mut items = vec![];
  let mut total_saved = 0i64;
  let mut stmt = s.conn.prepare(
    "SELECT name,desc_chars,full_chars,sessions,loads,saved_chars \
     FROM skill_disclosure ORDER BY saved_chars DESC LIMIT 40")
    .map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| Ok(serde_json::json!({
    "name": r.get::<_, String>(0)?,
    "descChars": r.get::<_, i64>(1)?,
    "fullChars": r.get::<_, i64>(2)?,
    "sessions": r.get::<_, i64>(3)?,
    "loads": r.get::<_, i64>(4)?,
    "savedChars": r.get::<_, i64>(5)?,
  }))).map_err(|e| e.to_string())?;
  for row in rows {
    let v = row.map_err(|e| e.to_string())?;
    total_saved += v["savedChars"].as_i64().unwrap_or(0);
    items.push(v);
  }
  let total = items.len();
  Ok(serde_json::json!({
    "policy": policy, "items": items, "totalSaved": total_saved,
    "last": last,
    "note": note_of(&last, policy.enabled, format!(
      "渐进披露已启用：{total} 个技能，估算节省上下文 {total_saved} 字符"),
      "技能渐进披露预算未启用"),
  }))
}

fn disclosure_manage(s: &Store, action: &str, name: &str,
  desc_chars: &str, full_chars: &str, sessions: &str, loads: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "measure" => {
      if name.trim().is_empty() {
        return Err("技能名不能为空".into());
      }
      let (desc, full, sess, loads) = (pi(desc_chars, 0).max(0),
        pi(full_chars, 0).max(0), pi(sessions, 0).max(0),
        pi(loads, 0).max(0));
      if full > 0 && desc >= full {
        return Err("常驻描述应短于全文，否则渐进披露无意义".into());
      }
      let saved = disclosure_saved(desc, full, sess, loads);
      s.conn.execute(
        "INSERT INTO skill_disclosure VALUES(?1,?2,?3,?4,?5,?6,?7) \
         ON CONFLICT(name) DO UPDATE SET desc_chars=?2, \
         full_chars=?3, sessions=?4, loads=?5, saved_chars=?6, \
         updated_at_ms=?7",
        params![name, desc, full, sess, loads, saved, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "savedChars": saved,
        "note": format!("技能 {name}：描述 {desc} 字常驻、全文 {full} 字按需加载 {loads}/{sess} 会话，估算节省 {saved} 字符"),
      }))
    }
    "scan" => {
      let v = disclosure_value(s, None)?;
      Ok(serde_json::json!({
        "totalSaved": v["totalSaved"],
        "note": format!("披露扫描：估算共节省 {} 字符", v["totalSaved"]),
      }))
    }
    _ => Err("action 须为 measure 或 scan".into()),
  }
}

policy_cmds!(agentos_skill_disclosure_get,
  agentos_skill_disclosure_set, "skill_disclosure_policy",
  disclosure_value);

#[tauri::command]
pub fn agentos_skill_disclosure_manage(app: AppHandle,
  action: String, name: String, desc_chars: String,
  full_chars: String, sessions: String, loads: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = disclosure_manage(s, &action, &name, &desc_chars,
      &full_chars, &sessions, &loads)?;
    disclosure_value(s, Some(last))
  })
}

// ---------- §33-3 可移植上下文清单 ----------
// 技能/插件/指令可迁移；记忆/历史含私有拦截。

/// 可移植判定（纯逻辑）。
pub fn portable_verdict(kind: &str, contains_private: bool)
  -> &'static str {
  match kind.trim() {
    "skill" | "plugin" | "instruction" | "agents_md" =>
      if contains_private { "blocked_private" } else { "portable" },
    "memory" | "history" | "personalization" => "keep_private",
    _ => "unknown_kind",
  }
}

fn portable_value(s: &Store, last: Option<serde_json::Value>)
  -> Result<serde_json::Value, String> {
  let policy: EnabledPolicy =
    setting_json(s, "portable_context_policy");
  let mut items = vec![];
  let (mut portable, mut blocked) = (0, 0);
  let mut stmt = s.conn.prepare(
    "SELECT name,kind,contains_private,verdict \
     FROM portable_context ORDER BY updated_at_ms DESC LIMIT 40")
    .map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| Ok(serde_json::json!({
    "name": r.get::<_, String>(0)?, "kind": r.get::<_, String>(1)?,
    "containsPrivate": r.get::<_, i64>(2)? != 0,
    "verdict": r.get::<_, String>(3)?,
  }))).map_err(|e| e.to_string())?;
  for row in rows {
    let v = row.map_err(|e| e.to_string())?;
    match v["verdict"].as_str() {
      Some("portable") => portable += 1,
      Some("blocked_private") => blocked += 1,
      _ => {}
    }
    items.push(v);
  }
  let total = items.len();
  Ok(serde_json::json!({
    "policy": policy, "items": items, "portable": portable,
    "blocked": blocked, "last": last,
    "note": note_of(&last, policy.enabled, format!(
      "可移植上下文已启用：{total} 项，可迁移 {portable}、含私有被拦 {blocked}"),
      "可移植上下文清单未启用"),
  }))
}

fn portable_manage(s: &Store, action: &str, name: &str,
  kind: &str, contains_private: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "register" => {
      if name.trim().is_empty() || kind.trim().is_empty() {
        return Err("名称与类型不能为空".into());
      }
      let priv_flag = matches!(contains_private.trim(),
        "true" | "yes" | "1" | "是");
      let verdict = portable_verdict(kind, priv_flag);
      s.conn.execute(
        "INSERT INTO portable_context VALUES(?1,?2,?3,?4,?5) \
         ON CONFLICT(name) DO UPDATE SET kind=?2, \
         contains_private=?3, verdict=?4, updated_at_ms=?5",
        params![name, kind, priv_flag as i64, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      if verdict == "blocked_private" {
        log_decision(s, "portable_context", verdict, &format!(
          "{name}（{kind}）含私有内容，迁移前须剥离"));
      }
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("{name}（{kind}）：{}", match verdict {
          "portable" => "✅ 可跨产品迁移（技能/插件/指令标准形态）",
          "blocked_private" => "⛔ 含私有内容，剥离后才可迁移",
          "keep_private" => "🔒 记忆/历史/个性化，合理保持私有不迁移",
          _ => "⚠️ 未知类型，先分类再迁移" }),
      }))
    }
    "scan" => {
      let v = portable_value(s, None)?;
      Ok(serde_json::json!({
        "blocked": v["blocked"],
        "note": format!("可移植扫描：可迁移 {}、被拦 {}",
          v["portable"], v["blocked"]),
      }))
    }
    _ => Err("action 须为 register 或 scan".into()),
  }
}

policy_cmds!(agentos_portable_context_get,
  agentos_portable_context_set, "portable_context_policy",
  portable_value);

#[tauri::command]
pub fn agentos_portable_context_manage(app: AppHandle,
  action: String, name: String, kind: String,
  contains_private: String) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = portable_manage(s, &action, &name, &kind,
      &contains_private)?;
    portable_value(s, Some(last))
  })
}

// ---------- §33-4 导入预览门 ----------
// 导入前预览条目与冲突，未预览/有冲突不自动保存。

/// 导入判定（纯逻辑）。
pub fn import_decision(previewed: bool, conflicts: i64)
  -> &'static str {
  if !previewed { "need_preview" }
  else if conflicts > 0 { "resolve_conflicts" }
  else { "ready" }
}

fn import_value(s: &Store, last: Option<serde_json::Value>)
  -> Result<serde_json::Value, String> {
  let policy: EnabledPolicy =
    setting_json(s, "import_preview_policy");
  let mut items = vec![];
  let mut ready = 0;
  let mut stmt = s.conn.prepare(
    "SELECT source,items,conflicts,previewed,decision \
     FROM import_previews ORDER BY created_at_ms DESC LIMIT 40")
    .map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| Ok(serde_json::json!({
    "source": r.get::<_, String>(0)?, "items": r.get::<_, i64>(1)?,
    "conflicts": r.get::<_, i64>(2)?,
    "previewed": r.get::<_, i64>(3)? != 0,
    "decision": r.get::<_, String>(4)?,
  }))).map_err(|e| e.to_string())?;
  for row in rows {
    let v = row.map_err(|e| e.to_string())?;
    if v["decision"].as_str() == Some("ready") { ready += 1; }
    items.push(v);
  }
  let total = items.len();
  Ok(serde_json::json!({
    "policy": policy, "items": items, "ready": ready, "last": last,
    "note": note_of(&last, policy.enabled, format!(
      "导入预览门已启用：{total} 次导入评估，可保存 {ready}"),
      "导入预览门未启用"),
  }))
}

fn import_manage(s: &Store, action: &str, source: &str,
  items: &str, conflicts: &str, previewed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "assess" => {
      if source.trim().is_empty() {
        return Err("导入来源不能为空".into());
      }
      let (items, conflicts) =
        (pi(items, 0).max(0), pi(conflicts, 0).max(0));
      let previewed = matches!(previewed.trim(),
        "true" | "yes" | "1" | "是");
      let decision = import_decision(previewed, conflicts);
      s.conn.execute(
        "INSERT INTO import_previews VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![uuid::Uuid::new_v4().to_string(), source, items,
          conflicts, previewed as i64, decision, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "decision": decision,
        "note": format!("导入 {source}（{items} 条、冲突 {conflicts}）：{}",
          match decision {
            "ready" => "✅ 已预览且无冲突，可保存",
            "resolve_conflicts" => "⚠️ 先逐条解决冲突再保存",
            _ => "⛔ 未预览，不自动保存（先看将导入什么）" }),
      }))
    }
    "scan" => {
      let v = import_value(s, None)?;
      Ok(serde_json::json!({
        "ready": v["ready"],
        "note": format!("导入扫描：可保存 {}", v["ready"]),
      }))
    }
    _ => Err("action 须为 assess 或 scan".into()),
  }
}

policy_cmds!(agentos_import_preview_get,
  agentos_import_preview_set, "import_preview_policy",
  import_value);

#[tauri::command]
pub fn agentos_import_preview_manage(app: AppHandle,
  action: String, source: String, items: String,
  conflicts: String, previewed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = import_manage(s, &action, &source, &items,
      &conflicts, &previewed)?;
    import_value(s, Some(last))
  })
}

// ---------- §33-5 双层记忆分工 ----------
// 程序性（技能/复盘）vs 机构真相（定义/词条），冲突显形。

/// 主张冲突（纯逻辑）：同主题两层主张规范化后不同。
pub fn claims_conflict(a: &str, b: &str) -> bool {
  let norm = |x: &str| x.trim().to_lowercase()
    .split_whitespace().collect::<Vec<_>>().join(" ");
  !norm(a).is_empty() && !norm(b).is_empty() && norm(a) != norm(b)
}

fn layers_value(s: &Store, last: Option<serde_json::Value>)
  -> Result<serde_json::Value, String> {
  let policy: EnabledPolicy =
    setting_json(s, "memory_layers_policy");
  let mut items = vec![];
  let mut stmt = s.conn.prepare(
    "SELECT layer,topic,claim FROM memory_layers \
     ORDER BY created_at_ms DESC LIMIT 60").map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| Ok(serde_json::json!({
    "layer": r.get::<_, String>(0)?,
    "topic": r.get::<_, String>(1)?,
    "claim": r.get::<_, String>(2)?,
  }))).map_err(|e| e.to_string())?;
  for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  // 同主题跨层冲突计数
  let mut conflicts = 0;
  let topics: Vec<String> = {
    let mut v: Vec<String> = items.iter()
      .filter_map(|i| i["topic"].as_str().map(String::from))
      .collect();
    v.sort(); v.dedup(); v
  };
  for topic in &topics {
    let proc_claim = items.iter().find(|i|
      i["topic"].as_str() == Some(topic)
        && i["layer"].as_str() == Some("procedural"))
      .and_then(|i| i["claim"].as_str()).unwrap_or("");
    let inst_claim = items.iter().find(|i|
      i["topic"].as_str() == Some(topic)
        && i["layer"].as_str() == Some("institutional"))
      .and_then(|i| i["claim"].as_str()).unwrap_or("");
    if claims_conflict(proc_claim, inst_claim) { conflicts += 1; }
  }
  let total = items.len();
  Ok(serde_json::json!({
    "policy": policy, "items": items, "conflicts": conflicts,
    "last": last,
    "note": note_of(&last, policy.enabled, format!(
      "双层记忆已启用：{total} 条主张，跨层冲突主题 {conflicts}"),
      "双层记忆分工未启用"),
  }))
}

fn layers_manage(s: &Store, action: &str, layer: &str,
  topic: &str, claim: &str) -> Result<serde_json::Value, String> {
  match action {
    "record" => {
      if topic.trim().is_empty() || claim.trim().is_empty() {
        return Err("主题与主张不能为空".into());
      }
      let layer = match layer.trim() {
        "institutional" => "institutional", _ => "procedural" };
      s.conn.execute(
        "INSERT INTO memory_layers VALUES(?1,?2,?3,?4,?5)",
        params![uuid::Uuid::new_v4().to_string(), layer, topic,
          claim, now_ms()]).map_err(|e| e.to_string())?;
      let other_layer = if layer == "procedural" {
        "institutional" } else { "procedural" };
      let other: String = s.conn.query_row(
        "SELECT claim FROM memory_layers WHERE topic=?1 \
         AND layer=?2 ORDER BY created_at_ms DESC LIMIT 1",
        params![topic, other_layer], |r| r.get(0))
        .unwrap_or_default();
      let conflict = claims_conflict(claim, &other);
      if conflict {
        log_decision(s, "memory_layers", "conflict", &format!(
          "主题 {topic} 两层主张冲突：{claim} vs {other}"));
      }
      Ok(serde_json::json!({
        "conflict": conflict,
        "note": format!("已记{layer}层主张「{topic}」{}",
          if conflict {
            " ⚠️ 与另一层主张冲突，以机构真相为准并更新技能" }
          else { "" }),
      }))
    }
    "scan" => {
      let v = layers_value(s, None)?;
      Ok(serde_json::json!({
        "conflicts": v["conflicts"],
        "note": format!("双层扫描：冲突主题 {}", v["conflicts"]),
      }))
    }
    _ => Err("action 须为 record 或 scan".into()),
  }
}

policy_cmds!(agentos_memory_layers_get, agentos_memory_layers_set,
  "memory_layers_policy", layers_value);

#[tauri::command]
pub fn agentos_memory_layers_manage(app: AppHandle,
  action: String, layer: String, topic: String, claim: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = layers_manage(s, &action, &layer, &topic, &claim)?;
    layers_value(s, Some(last))
  })
}

// ---------- §33-6 架构记忆漂移 ----------
// 主张证据等级/来源登记，漂移标记显形。

/// 证据等级序（纯逻辑）：source > inferred > asserted。
pub fn evidence_rank(level: &str) -> i64 {
  match level.trim() {
    "source" => 3, "inferred" => 2, "asserted" => 1, _ => 0 }
}

fn arch_value(s: &Store, last: Option<serde_json::Value>)
  -> Result<serde_json::Value, String> {
  let policy: EnabledPolicy =
    setting_json(s, "arch_memory_policy");
  let mut items = vec![];
  let (mut drifted, mut weak) = (0, 0);
  let mut stmt = s.conn.prepare(
    "SELECT claim,evidence_level,source_ref,drift \
     FROM arch_memory ORDER BY created_at_ms DESC LIMIT 40")
    .map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| Ok(serde_json::json!({
    "claim": r.get::<_, String>(0)?,
    "evidenceLevel": r.get::<_, String>(1)?,
    "sourceRef": r.get::<_, String>(2)?,
    "drift": r.get::<_, String>(3)?,
  }))).map_err(|e| e.to_string())?;
  for row in rows {
    let v = row.map_err(|e| e.to_string())?;
    if v["drift"].as_str() == Some("drifted") { drifted += 1; }
    if evidence_rank(v["evidenceLevel"].as_str().unwrap_or("")) < 2 {
      weak += 1;
    }
    items.push(v);
  }
  let total = items.len();
  Ok(serde_json::json!({
    "policy": policy, "items": items, "drifted": drifted,
    "weakEvidence": weak, "last": last,
    "note": note_of(&last, policy.enabled, format!(
      "架构记忆已启用：{total} 条主张，漂移 {drifted}、弱证据 {weak}"),
      "架构记忆漂移未启用"),
  }))
}

fn arch_manage(s: &Store, action: &str, claim: &str,
  evidence_level: &str, source_ref: &str, drift: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "record" => {
      if claim.trim().is_empty() {
        return Err("主张不能为空".into());
      }
      let level = match evidence_level.trim() {
        "source" => "source", "inferred" => "inferred",
        _ => "asserted" };
      if level == "source" && source_ref.trim().is_empty() {
        return Err("source 级证据必须给来源引用".into());
      }
      let drift = if drift.trim() == "drifted" {
        "drifted" } else { "current" };
      s.conn.execute(
        "INSERT INTO arch_memory VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), claim, level,
          source_ref, drift, now_ms()]).map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "drift": drift,
        "note": format!("架构主张已记（证据 {level}{}）{}",
          if source_ref.trim().is_empty() { String::new() }
          else { format!(" · {source_ref}") },
          if drift == "drifted" {
            " ⚠️ 与代码/文档已漂移，更新快照" } else { "" }),
      }))
    }
    "scan" => {
      let v = arch_value(s, None)?;
      Ok(serde_json::json!({
        "drifted": v["drifted"],
        "note": format!("架构扫描：漂移 {}、弱证据 {}",
          v["drifted"], v["weakEvidence"]),
      }))
    }
    _ => Err("action 须为 record 或 scan".into()),
  }
}

policy_cmds!(agentos_arch_memory_get, agentos_arch_memory_set,
  "arch_memory_policy", arch_value);

#[tauri::command]
pub fn agentos_arch_memory_manage(app: AppHandle,
  action: String, claim: String, evidence_level: String,
  source_ref: String, drift: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = arch_manage(s, &action, &claim, &evidence_level,
      &source_ref, &drift)?;
    arch_value(s, Some(last))
  })
}

// ---------- §33-7 污点跨轮传播 ----------
// 数据污点标签与汇点裁决：凭据外发 deny。

/// 污点裁决（纯逻辑）。
pub fn taint_verdict(taint: &str, sink: &str) -> &'static str {
  match (taint.trim(), sink.trim()) {
    ("credential", "external") | ("credential", "network") =>
      "deny",
    ("credential", _) => "ask",
    ("untrusted", "exec") | ("untrusted", "external") => "ask",
    ("untrusted", _) => "allow_tracked",
    _ => "allow",
  }
}

fn taint_value(s: &Store, last: Option<serde_json::Value>)
  -> Result<serde_json::Value, String> {
  let policy: EnabledPolicy =
    setting_json(s, "taint_flow_policy");
  let mut items = vec![];
  let (mut deny, mut ask) = (0, 0);
  let mut stmt = s.conn.prepare(
    "SELECT data_ref,origin,taint,sink,verdict FROM taint_flows \
     ORDER BY created_at_ms DESC LIMIT 40").map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| Ok(serde_json::json!({
    "dataRef": r.get::<_, String>(0)?,
    "origin": r.get::<_, String>(1)?,
    "taint": r.get::<_, String>(2)?,
    "sink": r.get::<_, String>(3)?,
    "verdict": r.get::<_, String>(4)?,
  }))).map_err(|e| e.to_string())?;
  for row in rows {
    let v = row.map_err(|e| e.to_string())?;
    match v["verdict"].as_str() {
      Some("deny") => deny += 1,
      Some("ask") => ask += 1,
      _ => {}
    }
    items.push(v);
  }
  let total = items.len();
  Ok(serde_json::json!({
    "policy": policy, "items": items, "deny": deny, "ask": ask,
    "last": last,
    "note": note_of(&last, policy.enabled, format!(
      "污点追踪已启用：{total} 条数据流，deny {deny}、ask {ask}（跨轮不因压缩丢失）"),
      "污点跨轮传播未启用"),
  }))
}

fn taint_manage(s: &Store, action: &str, data_ref: &str,
  origin: &str, taint: &str, sink: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "flow" => {
      if data_ref.trim().is_empty() {
        return Err("数据引用不能为空".into());
      }
      let taint = match taint.trim() {
        "credential" => "credential",
        "untrusted" => "untrusted", _ => "clean" };
      let sink = match sink.trim() {
        "external" => "external", "network" => "network",
        "exec" => "exec", "file" => "file", _ => "internal" };
      let verdict = taint_verdict(taint, sink);
      s.conn.execute(
        "INSERT INTO taint_flows VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![uuid::Uuid::new_v4().to_string(), data_ref, origin,
          taint, sink, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      if verdict == "deny" || verdict == "ask" {
        log_decision(s, "taint_flow", verdict, &format!(
          "{data_ref}（{taint}，源 {origin}）→ {sink}"));
      }
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("数据 {data_ref}（污点 {taint}）→ {sink}：{}",
          match verdict {
            "deny" => "⛔ deny（凭据不得外发，哪怕经无害文件转手）",
            "ask" => "✋ ask（暂停待人工批准）",
            "allow_tracked" => "✅ allow（继续追踪谱系）",
            _ => "✅ allow" }),
      }))
    }
    "scan" => {
      let v = taint_value(s, None)?;
      Ok(serde_json::json!({
        "deny": v["deny"],
        "note": format!("污点扫描：deny {}、ask {}",
          v["deny"], v["ask"]),
      }))
    }
    _ => Err("action 须为 flow 或 scan".into()),
  }
}

policy_cmds!(agentos_taint_flow_get, agentos_taint_flow_set,
  "taint_flow_policy", taint_value);

#[tauri::command]
pub fn agentos_taint_flow_manage(app: AppHandle,
  action: String, data_ref: String, origin: String,
  taint: String, sink: String) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = taint_manage(s, &action, &data_ref, &origin,
      &taint, &sink)?;
    taint_value(s, Some(last))
  })
}

// ---------- §33-8 裁决 ERROR 处置 ----------
// 原始动作/资源标注；ERROR 失败关闭为 ASK。

/// 含 ERROR 的严格者胜（纯逻辑）：deny>ask>error→ask>allow。
pub fn combine_verdicts(verdicts: &[&str]) -> &'static str {
  if verdicts.iter().any(|v| v.trim() == "deny") { "deny" }
  else if verdicts.iter().any(|v|
    matches!(v.trim(), "ask" | "error")) { "ask" }
  else { "allow" }
}

fn verdict_value(s: &Store, last: Option<serde_json::Value>)
  -> Result<serde_json::Value, String> {
  let policy: EnabledPolicy =
    setting_json(s, "verdict_error_policy");
  let mut items = vec![];
  let mut errors = 0;
  let mut stmt = s.conn.prepare(
    "SELECT tool,primitive,resource_label,tiers,final_verdict \
     FROM verdict_annotations \
     ORDER BY created_at_ms DESC LIMIT 40").map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| Ok(serde_json::json!({
    "tool": r.get::<_, String>(0)?,
    "primitive": r.get::<_, String>(1)?,
    "resourceLabel": r.get::<_, String>(2)?,
    "tiers": r.get::<_, String>(3)?,
    "finalVerdict": r.get::<_, String>(4)?,
  }))).map_err(|e| e.to_string())?;
  for row in rows {
    let v = row.map_err(|e| e.to_string())?;
    if v["tiers"].as_str().unwrap_or("").contains("error") {
      errors += 1;
    }
    items.push(v);
  }
  let total = items.len();
  Ok(serde_json::json!({
    "policy": policy, "items": items, "errors": errors,
    "last": last,
    "note": note_of(&last, policy.enabled, format!(
      "裁决标注已启用：{total} 次标注，含 ERROR {errors}（失败关闭为 ASK）"),
      "裁决 ERROR 处置未启用"),
  }))
}

fn verdict_manage(s: &Store, action: &str, tool: &str,
  primitive: &str, resource_label: &str, tiers: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "annotate" => {
      if tool.trim().is_empty() {
        return Err("工具名不能为空".into());
      }
      let tier_list = split_list(tiers);
      if tier_list.is_empty() {
        return Err("各层裁决不能为空（allow/ask/deny/error）".into());
      }
      let refs: Vec<&str> =
        tier_list.iter().map(|x| x.as_str()).collect();
      let fin = combine_verdicts(&refs);
      let had_error = refs.iter().any(|v| *v == "error");
      s.conn.execute(
        "INSERT INTO verdict_annotations VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![uuid::Uuid::new_v4().to_string(), tool, primitive,
          resource_label, tier_list.join(","), fin, now_ms()])
        .map_err(|e| e.to_string())?;
      if fin != "allow" {
        log_decision(s, "verdict_error", fin, &format!(
          "工具 {tool}（{primitive}/{resource_label}）各层 {} → {fin}",
          tier_list.join(",")));
      }
      Ok(serde_json::json!({
        "finalVerdict": fin, "hadError": had_error,
        "note": format!("工具 {tool} 标注 {primitive}/{resource_label}，各层 {} → {fin}{}",
          tier_list.join("/"),
          if had_error && fin == "ask" {
            "（ERROR 失败关闭为 ASK，不放行）" } else { "" }),
      }))
    }
    "scan" => {
      let v = verdict_value(s, None)?;
      Ok(serde_json::json!({
        "errors": v["errors"],
        "note": format!("裁决扫描：含 ERROR {} 次", v["errors"]),
      }))
    }
    _ => Err("action 须为 annotate 或 scan".into()),
  }
}

policy_cmds!(agentos_verdict_error_get, agentos_verdict_error_set,
  "verdict_error_policy", verdict_value);

#[tauri::command]
pub fn agentos_verdict_error_manage(app: AppHandle,
  action: String, tool: String, primitive: String,
  resource_label: String, tiers: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = verdict_manage(s, &action, &tool, &primitive,
      &resource_label, &tiers)?;
    verdict_value(s, Some(last))
  })
}

// ---------- §33-9 沙箱代码逐次审批台账 ----------
// 每次批准只覆盖一次调用；忽略请求不运行；留证据。

/// 逐次审批是否可运行（纯逻辑）。
pub fn approval_may_run(decision: &str, per_call: bool) -> bool {
  decision.trim() == "approved" && per_call
}

fn approval_value(s: &Store, last: Option<serde_json::Value>)
  -> Result<serde_json::Value, String> {
  let policy: EnabledPolicy =
    setting_json(s, "code_approval_policy");
  let mut items = vec![];
  let (mut ran, mut blocked) = (0, 0);
  let mut stmt = s.conn.prepare(
    "SELECT supervisor,code_summary,approver,decision,per_call,ran \
     FROM code_approvals ORDER BY created_at_ms DESC LIMIT 40")
    .map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| Ok(serde_json::json!({
    "supervisor": r.get::<_, String>(0)?,
    "codeSummary": r.get::<_, String>(1)?,
    "approver": r.get::<_, String>(2)?,
    "decision": r.get::<_, String>(3)?,
    "perCall": r.get::<_, i64>(4)? != 0,
    "ran": r.get::<_, i64>(5)? != 0,
  }))).map_err(|e| e.to_string())?;
  for row in rows {
    let v = row.map_err(|e| e.to_string())?;
    if v["ran"].as_bool() == Some(true) { ran += 1; }
    else { blocked += 1; }
    items.push(v);
  }
  let total = items.len();
  Ok(serde_json::json!({
    "policy": policy, "items": items, "ran": ran,
    "blocked": blocked, "last": last,
    "note": note_of(&last, policy.enabled, format!(
      "逐次审批已启用：{total} 条审批记录，已运行 {ran}、未运行 {blocked}"),
      "沙箱代码逐次审批台账未启用"),
  }))
}

fn approval_manage(s: &Store, action: &str, supervisor: &str,
  code_summary: &str, approver: &str, decision: &str,
  per_call: &str) -> Result<serde_json::Value, String> {
  match action {
    "record" => {
      if code_summary.trim().is_empty() {
        return Err("代码摘要不能为空（审查者须先看到代码与参数）".into());
      }
      let decision = match decision.trim() {
        "approved" => "approved", "rejected" => "rejected",
        _ => "ignored" };
      let per_call = !matches!(per_call.trim(),
        "false" | "no" | "0" | "否");
      let ran = approval_may_run(decision, per_call);
      s.conn.execute(
        "INSERT INTO code_approvals VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
        params![uuid::Uuid::new_v4().to_string(), supervisor,
          code_summary.chars().take(300).collect::<String>(),
          approver, decision, per_call as i64, ran as i64, now_ms()])
        .map_err(|e| e.to_string())?;
      log_decision(s, "code_approval", decision, &format!(
        "{supervisor} 代码审批 {decision}（逐次 {per_call}，运行 {ran}）"));
      Ok(serde_json::json!({
        "ran": ran,
        "note": format!("审批记录：{decision}{} → {}",
          if per_call { "（仅覆盖本次调用）" } else { "（非逐次，不合规）" },
          if ran { "可运行" }
          else if decision == "ignored" {
            "未运行（忽略请求≠批准，轮询≠审批）" }
          else { "未运行" }),
      }))
    }
    "scan" => {
      let v = approval_value(s, None)?;
      Ok(serde_json::json!({
        "blocked": v["blocked"],
        "note": format!("审批扫描：已运行 {}、未运行 {}",
          v["ran"], v["blocked"]),
      }))
    }
    _ => Err("action 须为 record 或 scan".into()),
  }
}

policy_cmds!(agentos_code_approval_get, agentos_code_approval_set,
  "code_approval_policy", approval_value);

#[tauri::command]
pub fn agentos_code_approval_manage(app: AppHandle,
  action: String, supervisor: String, code_summary: String,
  approver: String, decision: String, per_call: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = approval_manage(s, &action, &supervisor,
      &code_summary, &approver, &decision, &per_call)?;
    approval_value(s, Some(last))
  })
}

// ---------- §33-10 任务队列预算 ----------
// 优先级/token/迭代预算，超限停止显形。

/// 任务预算状态（纯逻辑）。
pub fn job_budget_status(used_tokens: i64, budget_tokens: i64,
  iterations: i64, max_iterations: i64) -> &'static str {
  if budget_tokens > 0 && used_tokens >= budget_tokens {
    "token_exceeded"
  } else if max_iterations > 0 && iterations >= max_iterations {
    "iteration_exceeded"
  } else if budget_tokens > 0
    && used_tokens as f64 >= budget_tokens as f64 * 0.8 {
    "near_limit"
  } else { "within_budget" }
}

fn job_value(s: &Store, last: Option<serde_json::Value>)
  -> Result<serde_json::Value, String> {
  let policy: EnabledPolicy =
    setting_json(s, "job_queue_policy");
  let mut items = vec![];
  let mut exceeded = 0;
  let mut stmt = s.conn.prepare(
    "SELECT title,priority,budget_tokens,used_tokens,iterations,\
     max_iterations,status FROM job_queue \
     ORDER BY priority DESC, created_at_ms DESC LIMIT 40")
    .map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| Ok(serde_json::json!({
    "title": r.get::<_, String>(0)?,
    "priority": r.get::<_, i64>(1)?,
    "budgetTokens": r.get::<_, i64>(2)?,
    "usedTokens": r.get::<_, i64>(3)?,
    "iterations": r.get::<_, i64>(4)?,
    "maxIterations": r.get::<_, i64>(5)?,
    "status": r.get::<_, String>(6)?,
  }))).map_err(|e| e.to_string())?;
  for row in rows {
    let v = row.map_err(|e| e.to_string())?;
    if v["status"].as_str().unwrap_or("").contains("exceeded") {
      exceeded += 1;
    }
    items.push(v);
  }
  let total = items.len();
  Ok(serde_json::json!({
    "policy": policy, "items": items, "exceeded": exceeded,
    "last": last,
    "note": note_of(&last, policy.enabled, format!(
      "任务队列已启用：{total} 个任务（按优先级），预算超限 {exceeded}"),
      "任务队列预算未启用"),
  }))
}

fn job_manage(s: &Store, action: &str, title: &str,
  priority: &str, budget_tokens: &str, used_tokens: &str,
  iterations: &str, max_iterations: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "enqueue" => {
      if title.trim().is_empty() {
        return Err("任务标题不能为空".into());
      }
      let (priority, budget, used, iter, max_iter) =
        (pi(priority, 0), pi(budget_tokens, 0).max(0),
         pi(used_tokens, 0).max(0), pi(iterations, 0).max(0),
         pi(max_iterations, 0).max(0));
      let status = job_budget_status(used, budget, iter, max_iter);
      s.conn.execute(
        "INSERT INTO job_queue VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
        params![uuid::Uuid::new_v4().to_string(), title, priority,
          budget, used, iter, max_iter, status, now_ms()])
        .map_err(|e| e.to_string())?;
      if status.contains("exceeded") {
        log_decision(s, "job_queue", status, &format!(
          "任务 {title} 预算超限停止（token {used}/{budget}，迭代 {iter}/{max_iter}）"));
      }
      Ok(serde_json::json!({
        "status": status,
        "note": format!("任务「{title}」优先级 {priority}，token {used}/{budget}、迭代 {iter}/{max_iter} → {status}{}",
          if status.contains("exceeded") {
            "（停止迭代，交人工审查）" } else { "" }),
      }))
    }
    "scan" => {
      let v = job_value(s, None)?;
      Ok(serde_json::json!({
        "exceeded": v["exceeded"],
        "note": format!("队列扫描：预算超限 {}", v["exceeded"]),
      }))
    }
    _ => Err("action 须为 enqueue 或 scan".into()),
  }
}

policy_cmds!(agentos_job_queue_get, agentos_job_queue_set,
  "job_queue_policy", job_value);

#[tauri::command]
pub fn agentos_job_queue_manage(app: AppHandle,
  action: String, title: String, priority: String,
  budget_tokens: String, used_tokens: String,
  iterations: String, max_iterations: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = job_manage(s, &action, &title, &priority,
      &budget_tokens, &used_tokens, &iterations, &max_iterations)?;
    job_value(s, Some(last))
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn curator_archive_candidates() {
    assert_eq!(curator_status(0, 5), "archive_candidate");
    assert_eq!(curator_status(10, 100), "archive_candidate");
    assert_eq!(curator_status(10, 40), "stale");
    assert_eq!(curator_status(10, 5), "active");
    let s = Store::open_memory().unwrap();
    curator_manage(&s, "track", "old-skill", "0", "120").unwrap();
    curator_manage(&s, "track", "hot-skill", "50", "1").unwrap();
    let scan = curator_manage(&s, "scan", "", "", "").unwrap();
    assert_eq!(scan["archiveCandidates"], 1);
  }

  #[test]
  fn disclosure_saving_estimate() {
    assert_eq!(disclosure_saved(100, 2000, 10, 2), 15000);
    assert_eq!(disclosure_saved(100, 2000, 10, 10), 0);
    let s = Store::open_memory().unwrap();
    let r = disclosure_manage(&s, "measure", "ppt", "100",
      "2000", "10", "2").unwrap();
    assert_eq!(r["savedChars"], 15000);
    assert!(disclosure_manage(&s, "measure", "bad", "2000",
      "100", "1", "1").is_err());
  }

  #[test]
  fn portable_private_boundary() {
    assert_eq!(portable_verdict("skill", false), "portable");
    assert_eq!(portable_verdict("skill", true), "blocked_private");
    assert_eq!(portable_verdict("memory", false), "keep_private");
    let s = Store::open_memory().unwrap();
    portable_manage(&s, "register", "report-skill", "skill",
      "no").unwrap();
    let r = portable_manage(&s, "register", "prefs", "skill",
      "yes").unwrap();
    assert_eq!(r["verdict"], "blocked_private");
    let scan = portable_manage(&s, "scan", "", "", "")
      .unwrap();
    assert_eq!(scan["blocked"], 1);
  }

  #[test]
  fn import_preview_gate() {
    assert_eq!(import_decision(false, 0), "need_preview");
    assert_eq!(import_decision(true, 2), "resolve_conflicts");
    assert_eq!(import_decision(true, 0), "ready");
    let s = Store::open_memory().unwrap();
    let r = import_manage(&s, "assess", "notes.zip", "20", "0",
      "no").unwrap();
    assert_eq!(r["decision"], "need_preview");
    import_manage(&s, "assess", "notes.zip", "20", "0", "yes")
      .unwrap();
    let scan = import_manage(&s, "scan", "", "", "", "")
      .unwrap();
    assert_eq!(scan["ready"], 1);
  }

  #[test]
  fn memory_layer_conflicts() {
    assert!(claims_conflict("收入 = 含税", "收入 = 不含税"));
    assert!(!claims_conflict("收入 = 含税", "收入  =  含税"));
    let s = Store::open_memory().unwrap();
    layers_manage(&s, "record", "institutional", "收入定义",
      "收入 = 不含税").unwrap();
    let r = layers_manage(&s, "record", "procedural", "收入定义",
      "收入 = 含税").unwrap();
    assert_eq!(r["conflict"], true);
    let scan = layers_manage(&s, "scan", "", "", "").unwrap();
    assert_eq!(scan["conflicts"], 1);
  }

  #[test]
  fn arch_memory_evidence_drift() {
    assert!(evidence_rank("source") > evidence_rank("asserted"));
    let s = Store::open_memory().unwrap();
    assert!(arch_manage(&s, "record", "用 SQLite", "source",
      "", "current").is_err());
    arch_manage(&s, "record", "用 SQLite", "source",
      "store.rs", "drifted").unwrap();
    let scan = arch_manage(&s, "scan", "", "", "", "").unwrap();
    assert_eq!(scan["drifted"], 1);
  }

  #[test]
  fn taint_credential_exfil_denied() {
    assert_eq!(taint_verdict("credential", "external"), "deny");
    assert_eq!(taint_verdict("credential", "file"), "ask");
    assert_eq!(taint_verdict("untrusted", "exec"), "ask");
    assert_eq!(taint_verdict("clean", "external"), "allow");
    let s = Store::open_memory().unwrap();
    let r = taint_manage(&s, "flow", "summary.txt", ".env",
      "credential", "external").unwrap();
    assert_eq!(r["verdict"], "deny");
    let scan = taint_manage(&s, "scan", "", "", "", "").unwrap();
    assert_eq!(scan["deny"], 1);
  }

  #[test]
  fn verdict_error_fails_closed() {
    assert_eq!(combine_verdicts(&["allow", "error"]), "ask");
    assert_eq!(combine_verdicts(&["error", "deny"]), "deny");
    assert_eq!(combine_verdicts(&["allow", "allow"]), "allow");
    let s = Store::open_memory().unwrap();
    let r = verdict_manage(&s, "annotate", "curl", "write_network",
      "external_url", "allow,error").unwrap();
    assert_eq!(r["finalVerdict"], "ask");
    assert_eq!(r["hadError"], true);
  }

  #[test]
  fn code_approval_per_call_only() {
    assert!(approval_may_run("approved", true));
    assert!(!approval_may_run("approved", false));
    assert!(!approval_may_run("ignored", true));
    let s = Store::open_memory().unwrap();
    let r = approval_manage(&s, "record", "sup", "print(1)",
      "mary", "ignored", "yes").unwrap();
    assert_eq!(r["ran"], false);
    approval_manage(&s, "record", "sup", "print(2)", "mary",
      "approved", "yes").unwrap();
    let scan = approval_manage(&s, "scan", "", "", "", "", "")
      .unwrap();
    assert_eq!(scan["blocked"], 1);
  }

  #[test]
  fn job_queue_budget_stop() {
    assert_eq!(job_budget_status(100, 100, 1, 5),
      "token_exceeded");
    assert_eq!(job_budget_status(10, 100, 5, 5),
      "iteration_exceeded");
    assert_eq!(job_budget_status(85, 100, 1, 5), "near_limit");
    assert_eq!(job_budget_status(10, 100, 1, 5),
      "within_budget");
    let s = Store::open_memory().unwrap();
    let r = job_manage(&s, "enqueue", "修 bug", "5", "1000",
      "1000", "2", "5").unwrap();
    assert_eq!(r["status"], "token_exceeded");
    let scan = job_manage(&s, "scan", "", "", "", "", "", "")
      .unwrap();
    assert_eq!(scan["exceeded"], 1);
  }
}
