//! 阶段5：自动化触发统一层 / 知识回写 / 迷你速问 / 成本报表与回放。
//! 裁决全在 Rust（Harness）：触发器默认关、逐个开启；建目标只建 planned
//! （不自动派发、不绕审批），派发动作回前端走既有 dispatchAll 主循环
//! （含审批闸口/预算门禁）。触发器用自有表而非 schedules：schedules 只有
//! cron+模板语义（无文件/目标完成/预算上限/动作类型，且添加即启用），
//! 这里复用 next_cron_ms 计算与前端每分钟轮询（与 schedule_due 一致），
//! 应用未运行时不触发（cron 错过后重开只补触发一次）。
use super::extra::create_goal_in_store;
use super::store::{now_ms, Store};
use super::{chunk_text, next_cron_ms, term_freq, with_store};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use tauri::AppHandle;

pub fn ensure_tables(s: &Store) -> Result<(), String> {
  s.conn.execute_batch(
    "CREATE TABLE IF NOT EXISTS automation_triggers(
       id TEXT PRIMARY KEY, name TEXT, kind TEXT, condition TEXT,
       action TEXT, action_title TEXT, action_input TEXT, template TEXT,
       budget_limit REAL, budget_cap REAL, target_goal_id TEXT,
       cooldown_secs INTEGER, enabled INTEGER DEFAULT 0,
       next_run_ms INTEGER DEFAULT 0, last_key TEXT DEFAULT '',
       last_fired_ms INTEGER DEFAULT 0, last_result TEXT DEFAULT '',
       created_at_ms INTEGER);
     CREATE TABLE IF NOT EXISTS kb_writebacks(
       id TEXT PRIMARY KEY, goal_id TEXT, artifact_id TEXT, title TEXT,
       content TEXT, citation TEXT, status TEXT DEFAULT 'pending',
       kb_doc_id TEXT DEFAULT '', memory_id TEXT DEFAULT '',
       created_at_ms INTEGER, decided_at_ms INTEGER DEFAULT 0,
       UNIQUE(goal_id, artifact_id));",
  ).map_err(|e| e.to_string())
}

fn trigger_log(s: &Store, detail: &str, ok: bool) {
  let _ = s.conn.execute(
    "INSERT INTO trigger_logs VALUES(?1,'automation',?2,?3,?4)",
    params![uuid::Uuid::new_v4().to_string(),
            detail.chars().take(500).collect::<String>(), ok as i64, now_ms()]);
}

// ---------- 触发器对象 ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Trigger {
  pub id: String,
  pub name: String,
  pub kind: String,      // cron | file | goal_done
  pub condition: String, // cron 表达式 | 文件路径 | 来源目标 id（空=任一目标完成）
  pub action: String,    // create_goal | dispatch_goal
  pub action_title: String,
  pub action_input: String,
  pub template: String,
  pub budget_limit: f64, // 建目标预算（估算调用次数口径）
  pub budget_cap: f64,   // 触发器预算上限，0=不限；动作预算超限拒绝
  pub target_goal_id: String,
  pub cooldown_secs: i64,
  pub enabled: bool,
  pub next_run_ms: i64,
  pub last_fired_ms: i64,
  pub last_result: String,
}

impl Default for Trigger {
  fn default() -> Self {
    Self {
      id: String::new(), name: String::new(), kind: "cron".into(),
      condition: String::new(), action: "create_goal".into(),
      action_title: String::new(), action_input: String::new(),
      template: "peer".into(), budget_limit: 10.0, budget_cap: 0.0,
      target_goal_id: String::new(), cooldown_secs: 300,
      enabled: false, next_run_ms: 0, last_fired_ms: 0,
      last_result: String::new(),
    }
  }
}

fn load_triggers(s: &Store) -> Result<Vec<Trigger>, String> {
  ensure_tables(s)?;
  let mut stmt = s.conn.prepare(
    "SELECT id,name,kind,condition,action,action_title,action_input,template,
            budget_limit,budget_cap,target_goal_id,cooldown_secs,enabled,
            next_run_ms,last_fired_ms,last_result
     FROM automation_triggers ORDER BY created_at_ms").map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| Ok(Trigger {
    id: r.get(0)?, name: r.get(1)?, kind: r.get(2)?, condition: r.get(3)?,
    action: r.get(4)?, action_title: r.get(5)?, action_input: r.get(6)?,
    template: r.get(7)?, budget_limit: r.get(8)?, budget_cap: r.get(9)?,
    target_goal_id: r.get(10)?, cooldown_secs: r.get(11)?,
    enabled: r.get::<_, i64>(12)? != 0, next_run_ms: r.get(13)?,
    last_fired_ms: r.get(14)?, last_result: r.get(15)?,
  })).map_err(|e| e.to_string())?;
  rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
}

fn validate_trigger(t: &Trigger) -> Result<(), String> {
  if t.name.trim().is_empty() { return Err("触发器名称不能为空".into()); }
  match t.kind.as_str() {
    "cron" => { next_cron_ms(&t.condition, now_ms())?; }
    "file" => if t.condition.trim().is_empty() {
      return Err("文件触发需填写文件路径".into());
    },
    "goal_done" => {}
    _ => return Err("触发类型需 cron/file/goal_done".into()),
  }
  match t.action.as_str() {
    "create_goal" => if t.action_title.trim().is_empty() {
      return Err("建目标动作需填写目标标题".into());
    },
    "dispatch_goal" => if t.target_goal_id.trim().is_empty() {
      return Err("派发动作需选择已有目标".into());
    },
    _ => return Err("动作需 create_goal/dispatch_goal".into()),
  }
  if t.budget_limit < 0.0 || t.budget_cap < 0.0 {
    return Err("预算不能为负".into());
  }
  Ok(())
}

/// 文件指纹：内容 SHA-256（大文件只读前 4MB 并拼长度，防轮询卡顿）。
pub fn file_fingerprint(path: &str) -> Result<String, String> {
  use std::io::Read;
  let mut f = std::fs::File::open(path)
    .map_err(|e| format!("文件不可读（{path}）：{e}"))?;
  let len = f.metadata().map(|m| m.len()).unwrap_or(0);
  let mut buf = vec![0u8; (len.min(4 * 1024 * 1024)) as usize];
  f.read_exact(&mut buf).map_err(|e| e.to_string())?;
  Ok(format!("{}:{}", len,
    super::round5::sha256_hex(&String::from_utf8_lossy(&buf))))
}

#[tauri::command]
pub fn agentos_auto_trigger_list(app: AppHandle) -> Result<Vec<Trigger>, String> {
  with_store(&app, load_triggers)
}

/// 新建/更新触发器。新建默认关（enabled 忽略入参、恒 0），须在列表逐个开启。
#[tauri::command]
pub fn agentos_auto_trigger_save(
  app: AppHandle, trigger: Trigger,
) -> Result<Trigger, String> {
  validate_trigger(&trigger)?;
  with_store(&app, |s| {
    ensure_tables(s)?;
    let mut t = trigger;
    t.cooldown_secs = t.cooldown_secs.clamp(0, 86_400);
    if t.id.is_empty() {
      t.id = uuid::Uuid::new_v4().to_string();
      t.enabled = false; // 默认关，安全默认
      s.conn.execute(
        "INSERT INTO automation_triggers(id,name,kind,condition,action,
           action_title,action_input,template,budget_limit,budget_cap,
           target_goal_id,cooldown_secs,enabled,created_at_ms)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,0,?13)",
        params![t.id, t.name, t.kind, t.condition, t.action, t.action_title,
                t.action_input, t.template, t.budget_limit, t.budget_cap,
                t.target_goal_id, t.cooldown_secs, now_ms()],
      ).map_err(|e| e.to_string())?;
    } else {
      // 更新保留 enabled/状态字段；cron 条件变更时重算下次
      let next = if t.kind == "cron" {
        next_cron_ms(&t.condition, now_ms())?
      } else { 0 };
      let n = s.conn.execute(
        "UPDATE automation_triggers SET name=?2,kind=?3,condition=?4,action=?5,
           action_title=?6,action_input=?7,template=?8,budget_limit=?9,
           budget_cap=?10,target_goal_id=?11,cooldown_secs=?12,
           next_run_ms=CASE WHEN ?3='cron' THEN ?13 ELSE next_run_ms END,
           last_key=CASE WHEN ?3='file' THEN '' ELSE last_key END
         WHERE id=?1",
        params![t.id, t.name, t.kind, t.condition, t.action, t.action_title,
                t.action_input, t.template, t.budget_limit, t.budget_cap,
                t.target_goal_id, t.cooldown_secs, next],
      ).map_err(|e| e.to_string())?;
      if n == 0 { return Err("触发器不存在".into()); }
    }
    load_triggers(s)?.into_iter().find(|x| x.id == t.id)
      .ok_or_else(|| "保存后读取失败".to_string())
  })
}

#[tauri::command]
pub fn agentos_auto_trigger_toggle(
  app: AppHandle, id: String, enabled: bool,
) -> Result<Trigger, String> {
  with_store(&app, |s| {
    ensure_tables(s)?;
    let t = load_triggers(s)?.into_iter().find(|x| x.id == id)
      .ok_or_else(|| "触发器不存在".to_string())?;
    // 开启时建基线：cron 从下个触发点起、file 以当前指纹为基线（不立即触发）、
    // goal_done 以当前已完成目标为已见（不补触发历史）
    let (next, key) = if enabled {
      match t.kind.as_str() {
        "cron" => (next_cron_ms(&t.condition, now_ms())?, String::new()),
        "file" => (0, file_fingerprint(&t.condition).unwrap_or_default()),
        _ => {
          let seen: Vec<String> = {
            let mut stmt = s.conn.prepare(
              "SELECT id FROM goals WHERE status='done'").map_err(|e| e.to_string())?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))
              .map_err(|e| e.to_string())?;
            rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?
          };
          (0, serde_json::to_string(&seen).unwrap())
        }
      }
    } else { (t.next_run_ms, String::new()) };
    s.conn.execute(
      "UPDATE automation_triggers SET enabled=?2,next_run_ms=?3,last_key=?4
       WHERE id=?1",
      params![id, enabled as i64, next, key],
    ).map_err(|e| e.to_string())?;
    trigger_log(s, &format!("触发器「{}」{}", t.name,
      if enabled { "已开启" } else { "已关闭" }), true);
    load_triggers(s)?.into_iter().find(|x| x.id == id)
      .ok_or_else(|| "触发器不存在".to_string())
  })
}

#[tauri::command]
pub fn agentos_auto_trigger_delete(app: AppHandle, id: String) -> Result<(), String> {
  with_store(&app, |s| {
    ensure_tables(s)?;
    s.conn.execute("DELETE FROM automation_triggers WHERE id=?1", params![id])
      .map_err(|e| e.to_string())?;
    Ok(())
  })
}

// ---------- 触发扫描（前端每分钟轮询，与 schedule_due 一致） ----------

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FiredAction {
  pub trigger_id: String,
  pub trigger_name: String,
  pub action: String,
  pub goal_id: String, // create_goal=新建目标；dispatch_goal=待派发目标
  pub detail: String,
  pub ok: bool,
}

/// 预算门禁裁决：动作预算超触发器上限（cap>0）或派发目标已超自身预算 → 拒绝。
pub fn budget_reject_reason(
  action: &str, budget_limit: f64, budget_cap: f64,
  target_spent: f64, target_limit: f64,
) -> Option<String> {
  if budget_cap > 0.0 && action == "create_goal" && budget_limit > budget_cap {
    return Some(format!(
      "预算门禁拒绝：建目标预算 {budget_limit} 超触发器上限 {budget_cap}"));
  }
  if action == "dispatch_goal" && target_limit > 0.0 && target_spent >= target_limit {
    return Some(format!(
      "预算门禁拒绝：目标已消耗 {target_spent} 达上限 {target_limit}"));
  }
  None
}

fn fire_one(s: &Store, t: &Trigger, reason: &str) -> FiredAction {
  let (mut t_spent, mut t_limit) = (0.0, 0.0);
  if t.action == "dispatch_goal" {
    if let Ok((sp, li)) = s.conn.query_row(
      "SELECT budget_spent,budget_limit FROM goals WHERE id=?1",
      params![t.target_goal_id], |r| Ok((r.get::<_, f64>(0)?, r.get::<_, f64>(1)?))) {
      t_spent = sp; t_limit = li;
    }
  }
  if let Some(reject) = budget_reject_reason(
    &t.action, t.budget_limit, t.budget_cap, t_spent, t_limit) {
    trigger_log(s, &format!("触发器「{}」{reason}，{reject}", t.name), false);
    if !t.target_goal_id.is_empty() {
      let _ = s.append_event(&t.target_goal_id, "automation.rejected",
        &format!("触发器「{}」：{reject}", t.name));
    }
    return FiredAction {
      trigger_id: t.id.clone(), trigger_name: t.name.clone(),
      action: t.action.clone(), goal_id: String::new(),
      detail: reject, ok: false,
    };
  }
  match t.action.as_str() {
    "dispatch_goal" => {
      let exists: i64 = s.conn.query_row(
        "SELECT COUNT(*) FROM goals WHERE id=?1", params![t.target_goal_id],
        |r| r.get(0)).unwrap_or(0);
      if exists == 0 {
        let detail = "派发目标不存在，已跳过".to_string();
        trigger_log(s, &format!("触发器「{}」{reason}，{detail}", t.name), false);
        return FiredAction {
          trigger_id: t.id.clone(), trigger_name: t.name.clone(),
          action: t.action.clone(), goal_id: String::new(), detail, ok: false,
        };
      }
      let _ = s.append_event(&t.target_goal_id, "automation.dispatch",
        &format!("触发器「{}」{reason}，请求派发（走既有派发路径，审批不绕过）", t.name));
      trigger_log(s, &format!("触发器「{}」{reason}，请求派发目标", t.name), true);
      FiredAction {
        trigger_id: t.id.clone(), trigger_name: t.name.clone(),
        action: t.action.clone(), goal_id: t.target_goal_id.clone(),
        detail: format!("{reason}，待前端派发"), ok: true,
      }
    }
    _ => {
      let input = if t.action_input.trim().is_empty() {
        t.action_title.clone()
      } else { t.action_input.clone() };
      match create_goal_in_store(s, &t.action_title, &input, &t.template, t.budget_limit) {
        Ok(goal_id) => {
          let _ = s.append_event(&goal_id, "automation.created",
            &format!("触发器「{}」{reason}，已建目标（planned，待派发；预算 {}）",
                     t.name, t.budget_limit));
          trigger_log(s, &format!("触发器「{}」{reason}，已建目标「{}」",
                                  t.name, t.action_title), true);
          FiredAction {
            trigger_id: t.id.clone(), trigger_name: t.name.clone(),
            action: t.action.clone(), goal_id,
            detail: format!("{reason}，已建目标（planned）"), ok: true,
          }
        }
        Err(e) => {
          trigger_log(s, &format!("触发器「{}」建目标失败：{e}", t.name), false);
          FiredAction {
            trigger_id: t.id.clone(), trigger_name: t.name.clone(),
            action: t.action.clone(), goal_id: String::new(),
            detail: format!("建目标失败：{e}"), ok: false,
          }
        }
      }
    }
  }
}

pub(crate) fn scan_in_store(s: &Store, now: i64) -> Result<Vec<FiredAction>, String> {
  ensure_tables(s)?;
  let triggers = load_triggers(s)?;
  let mut fired = vec![];
  for t in triggers.iter().filter(|t| t.enabled) {
    // 冷却期防重复
    if t.last_fired_ms > 0 && now - t.last_fired_ms < t.cooldown_secs * 1000 {
      continue;
    }
    let last_key: String = s.conn.query_row(
      "SELECT last_key FROM automation_triggers WHERE id=?1",
      params![t.id], |r| r.get(0)).unwrap_or_default();
    let hit: Option<(String, String, i64)> = match t.kind.as_str() {
      "cron" => {
        if t.next_run_ms > 0 && now >= t.next_run_ms {
          let key = format!("cron:{}", t.next_run_ms / 60_000);
          if key != last_key {
            let next = next_cron_ms(&t.condition, now).unwrap_or(0);
            Some((key, format!("定时到期（计划 {}）", t.next_run_ms), next))
          } else { None }
        } else { None }
      }
      "file" => match file_fingerprint(&t.condition) {
        Ok(fp) if !last_key.is_empty() && fp != last_key =>
          Some((fp, format!("文件变化（{}）", t.condition), 0)),
        Ok(fp) if last_key.is_empty() => {
          // 无基线（更新条件后）：只建基线不触发
          let _ = s.conn.execute(
            "UPDATE automation_triggers SET last_key=?2 WHERE id=?1",
            params![t.id, fp]);
          None
        }
        Ok(_) => None,
        Err(e) => {
          trigger_log(s, &format!("触发器「{}」文件检测失败：{e}", t.name), false);
          None
        }
      },
      "goal_done" => {
        let seen: Vec<String> = serde_json::from_str(&last_key).unwrap_or_default();
        let done_ids: Vec<String> = {
          let sql = if t.condition.trim().is_empty() {
            "SELECT id FROM goals WHERE status='done' ORDER BY created_at_ms"
          } else {
            "SELECT id FROM goals WHERE status='done' AND id=?1"
          };
          let mut stmt = s.conn.prepare(sql).map_err(|e| e.to_string())?;
          if t.condition.trim().is_empty() {
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))
              .map_err(|e| e.to_string())?;
            rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?
          } else {
            let rows = stmt.query_map(params![t.condition],
              |r| r.get::<_, String>(0)).map_err(|e| e.to_string())?;
            rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?
          }
        };
        let fresh: Vec<&String> = done_ids.iter()
          .filter(|id| !seen.contains(id)).collect();
        if fresh.is_empty() { None } else {
          // 一次扫描只触发一次，全部新完成目标记入已见（防重复）
          let mut all = seen.clone();
          all.extend(done_ids.iter().cloned());
          all.sort(); all.dedup();
          if all.len() > 500 { all.drain(..all.len() - 500); }
          Some((serde_json::to_string(&all).unwrap(),
                format!("目标完成（{} 个新完成）", fresh.len()), 0))
        }
      }
      _ => None,
    };
    if let Some((key, reason, next)) = hit {
      let action = fire_one(s, t, &reason);
      s.conn.execute(
        "UPDATE automation_triggers SET last_key=?2,last_fired_ms=?3,
           last_result=?4,next_run_ms=CASE WHEN ?5>0 THEN ?5 ELSE next_run_ms END
         WHERE id=?1",
        params![t.id, key, now,
                format!("{} {}", if action.ok { "✓" } else { "✗" }, action.detail),
                next],
      ).map_err(|e| e.to_string())?;
      fired.push(action);
    }
  }
  // 知识回写：新完成目标自动生成「待回写」（不自动写知识库，待用户确认）
  let _ = generate_writebacks_for_done(s);
  Ok(fired)
}

/// 轮询入口：前端每分钟调（与 schedule_due 同节奏）。应用未运行时不触发。
#[tauri::command]
pub fn agentos_auto_scan(app: AppHandle) -> Result<Vec<FiredAction>, String> {
  with_store(&app, |s| scan_in_store(s, now_ms()))
}

// ---------- 知识回写流水线 ----------

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Writeback {
  pub id: String,
  pub goal_id: String,
  pub goal_title: String,
  pub artifact_id: String,
  pub title: String,
  pub preview: String,
  pub citation: String,
  pub status: String, // pending | approved | rejected
  pub created_at_ms: i64,
}

/// 为单个目标生成待回写：优先产物（每节点/名取最新版），无产物取已完成
/// 节点产出。已生成过（同 goal+artifact）不重复。返回新建条数。
pub(crate) fn generate_writebacks_in_store(
  s: &Store, goal_id: &str,
) -> Result<i64, String> {
  ensure_tables(s)?;
  let goal_title: String = s.conn.query_row(
    "SELECT title FROM goals WHERE id=?1", params![goal_id], |r| r.get(0))
    .map_err(|_| "目标不存在".to_string())?;
  let mut items: Vec<(String, String, String)> = vec![]; // artifact_id,title,content
  {
    let mut stmt = s.conn.prepare(
      "SELECT a.id,a.name,a.content FROM artifacts a
       WHERE a.goal_id=?1 AND a.version=(
         SELECT MAX(version) FROM artifacts WHERE goal_id=a.goal_id
           AND node_id=a.node_id AND name=a.name)
       ORDER BY a.created_at_ms").map_err(|e| e.to_string())?;
    let rows = stmt.query_map(params![goal_id], |r| Ok((
      r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?,
    ))).map_err(|e| e.to_string())?;
    for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  }
  if items.is_empty() {
    let mut stmt = s.conn.prepare(
      "SELECT id,title,output FROM task_nodes
       WHERE goal_id=?1 AND status='done' AND TRIM(output)<>''
       ORDER BY rowid").map_err(|e| e.to_string())?;
    let rows = stmt.query_map(params![goal_id], |r| Ok((
      format!("node:{}", r.get::<_, String>(0)?),
      r.get::<_, String>(1)?, r.get::<_, String>(2)?,
    ))).map_err(|e| e.to_string())?;
    for row in rows { items.push(row.map_err(|e| e.to_string())?); }
  }
  let mut created = 0;
  for (artifact_id, title, content) in items {
    if content.trim().is_empty() { continue; }
    let citation = format!(
      "来源：目标「{goal_title}」（{goal_id}）· 产物 {artifact_id}");
    let n = s.conn.execute(
      "INSERT OR IGNORE INTO kb_writebacks
         (id,goal_id,artifact_id,title,content,citation,status,created_at_ms)
       VALUES(?1,?2,?3,?4,?5,?6,'pending',?7)",
      params![uuid::Uuid::new_v4().to_string(), goal_id, artifact_id,
              title, content, citation, now_ms()],
    ).map_err(|e| e.to_string())?;
    created += n as i64;
  }
  if created > 0 {
    let _ = s.append_event(goal_id, "writeback.pending",
      &format!("生成 {created} 条待回写（待用户确认后才写入知识库/项目记忆）"));
  }
  Ok(created)
}

fn generate_writebacks_for_done(s: &Store) -> Result<i64, String> {
  ensure_tables(s)?;
  let done: Vec<String> = {
    let mut stmt = s.conn.prepare(
      "SELECT id FROM goals WHERE status='done'").map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(0))
      .map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?
  };
  let mut total = 0;
  for gid in done { total += generate_writebacks_in_store(s, &gid).unwrap_or(0); }
  Ok(total)
}

#[tauri::command]
pub fn agentos_writeback_generate(
  app: AppHandle, goal_id: String,
) -> Result<i64, String> {
  with_store(&app, |s| generate_writebacks_in_store(s, &goal_id))
}

#[tauri::command]
pub fn agentos_writeback_list(app: AppHandle) -> Result<Vec<Writeback>, String> {
  with_store(&app, |s| {
    ensure_tables(s)?;
    let mut stmt = s.conn.prepare(
      "SELECT w.id,w.goal_id,COALESCE(g.title,''),w.artifact_id,w.title,
              SUBSTR(w.content,1,240),w.citation,w.status,w.created_at_ms
       FROM kb_writebacks w LEFT JOIN goals g ON g.id=w.goal_id
       ORDER BY CASE w.status WHEN 'pending' THEN 0 ELSE 1 END,
                w.created_at_ms DESC LIMIT 100").map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| Ok(Writeback {
      id: r.get(0)?, goal_id: r.get(1)?, goal_title: r.get(2)?,
      artifact_id: r.get(3)?, title: r.get(4)?, preview: r.get(5)?,
      citation: r.get(6)?, status: r.get(7)?, created_at_ms: r.get(8)?,
    })).map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
  })
}

/// 确认/拒绝回写。确认才写 kb_docs（collection=writeback，带来源引用）
/// + 项目记忆（memories，scope=goal:<id>，source_goal_id 溯源）；拒绝不写。
/// 已决定的条目不可重复决定（门禁）。
pub(crate) fn writeback_decide_in_store(
  s: &Store, id: &str, approved: bool,
) -> Result<String, String> {
  ensure_tables(s)?;
  let (goal_id, title, content, citation, status): (String, String, String, String, String) =
    s.conn.query_row(
      "SELECT goal_id,title,content,citation,status FROM kb_writebacks WHERE id=?1",
      params![id],
      |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
    ).map_err(|_| "待回写条目不存在".to_string())?;
  if status != "pending" {
    return Err(format!("该条目已{}，不可重复决定",
      if status == "approved" { "确认回写" } else { "拒绝" }));
  }
  if !approved {
    s.conn.execute(
      "UPDATE kb_writebacks SET status='rejected',decided_at_ms=?2 WHERE id=?1",
      params![id, now_ms()]).map_err(|e| e.to_string())?;
    let _ = s.append_event(&goal_id, "writeback.rejected",
      &format!("用户拒绝回写「{title}」，未写入知识库"));
    return Ok("已拒绝，未写入知识库".into());
  }
  let full = format!("{content}\n\n---\n{citation}");
  let doc_id = uuid::Uuid::new_v4().to_string();
  s.conn.execute(
    "INSERT INTO kb_docs VALUES(?1,'writeback',?2,?3,?4)",
    params![doc_id, title, full, now_ms()],
  ).map_err(|e| e.to_string())?;
  for (i, chunk) in chunk_text(&full, 800).iter().enumerate() {
    s.conn.execute(
      "INSERT INTO kb_chunks VALUES(?1,?2,?3,?4,?5)",
      params![uuid::Uuid::new_v4().to_string(), doc_id, i as i64, chunk,
              serde_json::to_string(&term_freq(chunk)).unwrap()],
    ).map_err(|e| e.to_string())?;
  }
  let mem = super::enhance::memory_insert(
    s, &format!("goal:{goal_id}"), &title,
    &format!("{}\n\n{citation}", content.chars().take(2000).collect::<String>()),
    &goal_id)?;
  s.conn.execute(
    "UPDATE kb_writebacks SET status='approved',kb_doc_id=?2,memory_id=?3,
       decided_at_ms=?4 WHERE id=?1",
    params![id, doc_id, mem.id, now_ms()],
  ).map_err(|e| e.to_string())?;
  let _ = s.append_event(&goal_id, "writeback.approved",
    &format!("用户确认回写「{title}」→ 知识库 writeback + 项目记忆（{citation}）"));
  Ok("已回写知识库 + 项目记忆（带来源引用）".into())
}

#[tauri::command]
pub fn agentos_writeback_decide(
  app: AppHandle, id: String, approved: bool,
) -> Result<String, String> {
  with_store(&app, |s| writeback_decide_in_store(s, &id, approved))
}

// ---------- 成本报表与回放 ----------

fn civil_from_days(z: i64) -> (i64, i64, i64) {
  let z = z + 719_468;
  let era = z.div_euclid(146_097);
  let doe = z.rem_euclid(146_097);
  let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
  let y = yoe + era * 400;
  let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  let mp = (5 * doy + 2) / 153;
  let d = doy - (153 * mp + 2) / 5 + 1;
  let m = if mp < 10 { mp + 3 } else { mp - 9 };
  (if m <= 2 { y + 1 } else { y }, m, d)
}

pub fn day_label(ms: i64, tz_offset_minutes: i64) -> String {
  let local = ms + tz_offset_minutes * 60_000;
  let (y, m, d) = civil_from_days(local.div_euclid(86_400_000));
  format!("{y:04}-{m:02}-{d:02}")
}

/// 成本报表：按目标（budget_spent，估算调用次数口径）/账号（节点 cost）/
/// 日·周（token_usage.cost）。全部真实账本数据，无数据返回空数组不编造；
/// 估算口径在 note 明示。tz_offset_minutes 由前端传本地时区偏移。
pub(crate) fn cost_report_in_store(
  s: &Store, tz_offset_minutes: i64,
) -> Result<serde_json::Value, String> {
  let query = |sql: &str| -> Result<Vec<serde_json::Value>, String> {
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
          rusqlite::types::Value::Blob(_) => "".into(),
        });
      }
      Ok(serde_json::Value::Object(obj))
    }).map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
  };
  let by_goal = query(
    "SELECT g.id AS goalId, g.title, g.status,
            g.budget_spent AS spent, g.budget_limit AS budgetLimit,
            (SELECT COUNT(*) FROM task_nodes n WHERE n.goal_id=g.id) AS nodes,
            (SELECT COUNT(*) FROM task_nodes n WHERE n.goal_id=g.id
               AND n.status='done') AS doneNodes,
            COALESCE((SELECT SUM(cost) FROM token_usage u
                      WHERE u.goal_id=g.id),0) AS tokenCost
     FROM goals g ORDER BY g.budget_spent DESC LIMIT 50")?;
  let by_account = query(
    "SELECT CASE WHEN provider_id='' THEN '未分配' ELSE provider_id END AS providerId,
            CASE WHEN account_uuid='' THEN '-' ELSE account_uuid END AS accountUuid,
            COUNT(*) AS nodes,
            SUM(CASE WHEN status='done' THEN 1 ELSE 0 END) AS doneNodes,
            COALESCE(SUM(cost),0) AS cost
     FROM task_nodes GROUP BY provider_id,account_uuid
     ORDER BY cost DESC LIMIT 50")?;
  // 日/周：token_usage 真实时间戳分桶（本地时区）
  let usage: Vec<(i64, f64)> = {
    let mut stmt = s.conn.prepare(
      "SELECT created_at_ms,cost FROM token_usage ORDER BY created_at_ms")
      .map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, f64>(1)?)))
      .map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?
  };
  let mut by_day: Vec<(String, f64, i64)> = vec![];
  let mut by_week: Vec<(String, f64, i64)> = vec![];
  for (ms, cost) in &usage {
    let day = day_label(*ms, tz_offset_minutes);
    match by_day.iter_mut().find(|(d, _, _)| *d == day) {
      Some(e) => { e.1 += cost; e.2 += 1; }
      None => by_day.push((day, *cost, 1)),
    }
    // 周桶：本地日期往前对齐到周一（1970-01-01 周四，days+3 mod7）
    let local_days = (ms + tz_offset_minutes * 60_000).div_euclid(86_400_000);
    let monday = local_days - (local_days + 3).rem_euclid(7);
    let (y, m, d) = civil_from_days(monday);
    let week = format!("{y:04}-{m:02}-{d:02} 周");
    match by_week.iter_mut().find(|(w, _, _)| *w == week) {
      Some(e) => { e.1 += cost; e.2 += 1; }
      None => by_week.push((week, *cost, 1)),
    }
  }
  by_day.sort_by(|a, b| b.0.cmp(&a.0)); by_day.truncate(14);
  by_week.sort_by(|a, b| b.0.cmp(&a.0)); by_week.truncate(8);
  Ok(serde_json::json!({
    "byGoal": by_goal,
    "byAccount": by_account,
    "byDay": by_day.iter().map(|(d, c, n)|
      serde_json::json!({"day": d, "cost": c, "calls": n})).collect::<Vec<_>>(),
    "byWeek": by_week.iter().map(|(w, c, n)|
      serde_json::json!({"week": w, "cost": c, "calls": n})).collect::<Vec<_>>(),
    "note": "估算口径：目标 spent≈账号调用次数（回填计数），账号/日周 cost 为节点与 token 用量账本记录值；无记录时为空，不编造",
  }))
}

#[tauri::command]
pub fn agentos_cost_report(
  app: AppHandle, tz_offset_minutes: i64,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| cost_report_in_store(s, tz_offset_minutes))
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReplayStep {
  pub seq: i64,
  pub kind: String,
  pub payload: String,
  pub created_at_ms: i64,
  pub goal_status: String, // 由事件推导的目标状态
  pub started: i64,
  pub done: i64,
  pub failed: i64,
}

/// 回放：events 时间序（seq）逐步重演，累计节点开始/完成/失败与目标状态。
pub(crate) fn replay_in_store(
  s: &Store, goal_id: &str,
) -> Result<Vec<ReplayStep>, String> {
  let events = s.list_events(goal_id, 0)?;
  let mut steps = vec![];
  let (mut status, mut started, mut done, mut failed) =
    ("planned".to_string(), 0i64, 0i64, 0i64);
  for ev in events {
    match ev.kind.as_str() {
      "goal.created" | "automation.created" => status = "planned".into(),
      "node.started" => { started += 1; status = "running".into(); }
      "node.done" => done += 1,
      "node.failed" | "node.timeout_failed" => failed += 1,
      "goal.budget_paused" => status = "paused".into(),
      "goal.done" => status = "done".into(),
      "goal.failed" => status = "failed".into(),
      "goal.cancelled" => status = "cancelled".into(),
      _ => {}
    }
    steps.push(ReplayStep {
      seq: ev.seq, kind: ev.kind, payload: ev.payload,
      created_at_ms: ev.created_at_ms, goal_status: status.clone(),
      started, done, failed,
    });
  }
  // seq 升序即时间序（账本单调），排序稳定保证回放顺序
  steps.sort_by_key(|x| x.seq);
  Ok(steps)
}

#[tauri::command]
pub fn agentos_replay_timeline(
  app: AppHandle, goal_id: String,
) -> Result<Vec<ReplayStep>, String> {
  with_store(&app, |s| replay_in_store(s, &goal_id))
}

// ---------- 迷你速问（全局快捷键唤起主窗浮层） ----------
// global-shortcut 插件已装（主窗呼出 Alt+Space、急停 Ctrl+Shift+Esc 在用）。
// 速问默认关、用户开启后注册独立快捷键（默认 CommandOrControl+Shift+Space，
// 可改）：按下 → 唤起主窗 + emit agentos-quick-ask，前端浮层快速建目标/
// 派发。边界：非独立迷你窗（独立窗需新 webview+权限面），是主窗浮层；
// 应用未运行时全局快捷键不生效。主窗快捷键设置会 unregister_all，
// 前端轮询调 quick_get 时若已开启但未注册会自动补注册。

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct QuickSettings {
  pub enabled: bool,
  pub shortcut: String,
  pub registered: bool,
  pub note: String,
}

impl Default for QuickSettings {
  fn default() -> Self {
    Self {
      enabled: false,
      shortcut: "CommandOrControl+Shift+Space".into(),
      registered: false,
      note: "默认关；开启后全局快捷键唤起主窗速问浮层（应用未运行时不生效）".into(),
    }
  }
}

fn quick_load(s: &Store) -> QuickSettings {
  s.conn.query_row(
    "SELECT value FROM agentos_settings WHERE key='quick_ask'", [],
    |r| r.get::<_, String>(0)).ok()
    .and_then(|v| serde_json::from_str(&v).ok())
    .unwrap_or_default()
}

#[cfg(desktop)]
fn quick_register(app: &AppHandle, shortcut: &str) -> Result<bool, String> {
  use tauri::{Emitter, Manager};
  use tauri_plugin_global_shortcut::{GlobalShortcutExt, ShortcutState};
  let gs = app.global_shortcut();
  if gs.is_registered(shortcut) { return Ok(true); }
  gs.on_shortcut(shortcut, |app_cb, _hotkey, event| {
    if event.state == ShortcutState::Pressed {
      if let Some(win) = app_cb.get_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
      }
      let _ = app_cb.emit("agentos-quick-ask", ());
    }
  }).map_err(|e| format!("速问快捷键注册失败（格式无效或被占用）：{e}"))?;
  Ok(true)
}

#[cfg(not(desktop))]
fn quick_register(_app: &AppHandle, _shortcut: &str) -> Result<bool, String> {
  Err("移动端无全局快捷键，请用主窗内浮层按钮".into())
}

#[cfg(desktop)]
fn quick_unregister(app: &AppHandle, shortcut: &str) {
  use tauri_plugin_global_shortcut::GlobalShortcutExt;
  let _ = app.global_shortcut().unregister(shortcut);
}

#[cfg(not(desktop))]
fn quick_unregister(_app: &AppHandle, _shortcut: &str) {}

#[tauri::command]
pub fn agentos_quick_get(app: AppHandle) -> Result<QuickSettings, String> {
  let mut q = with_store(&app, |s| Ok(quick_load(s)))?;
  if q.enabled {
    // 补注册（主窗快捷键变更 unregister_all 后恢复）
    q.registered = quick_register(&app, &q.shortcut).unwrap_or(false);
  }
  Ok(q)
}

#[tauri::command]
pub fn agentos_quick_set(
  app: AppHandle, enabled: bool, shortcut: String,
) -> Result<QuickSettings, String> {
  let shortcut = if shortcut.trim().is_empty() {
    "CommandOrControl+Shift+Space".to_string()
  } else { shortcut.trim().to_string() };
  let old = with_store(&app, |s| Ok(quick_load(s)))?;
  if old.enabled && old.shortcut != shortcut {
    quick_unregister(&app, &old.shortcut);
  }
  let registered = if enabled {
    quick_register(&app, &shortcut)?
  } else {
    quick_unregister(&app, &shortcut);
    false
  };
  let q = QuickSettings { enabled, shortcut, registered, ..Default::default() };
  with_store(&app, |s| {
    s.conn.execute(
      "INSERT INTO agentos_settings VALUES('quick_ask',?1)
       ON CONFLICT(key) DO UPDATE SET value=?1",
      params![serde_json::to_string(&q).unwrap()],
    ).map_err(|e| e.to_string())?;
    Ok(())
  })?;
  Ok(q)
}

/// 快速建目标进总控（planned）；前端可随即走既有 dispatchGoal 派发。
#[tauri::command]
pub fn agentos_quick_ask(
  app: AppHandle, title: String, budget_limit: f64,
) -> Result<serde_json::Value, String> {
  if title.trim().is_empty() { return Err("速问内容不能为空".into()); }
  let budget = if budget_limit > 0.0 { budget_limit } else { 10.0 };
  with_store(&app, |s| {
    let goal_id = create_goal_in_store(s, title.trim(), title.trim(), "peer", budget)?;
    let _ = s.append_event(&goal_id, "quick.created",
      "迷你速问快速建目标（planned，待派发）");
    Ok(serde_json::json!({"goalId": goal_id, "title": title.trim()}))
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  fn seed_goal(s: &Store, id: &str, status: &str, spent: f64, limit: f64) {
    s.conn.execute(
      "INSERT INTO goals VALUES(?1,'目标','in','peer',?2,?3,?4,0)",
      params![id, status, limit, spent]).unwrap();
  }

  fn mk_trigger(s: &Store, kind: &str, condition: &str, enabled: bool) -> Trigger {
    ensure_tables(s).unwrap();
    let t = Trigger {
      id: uuid::Uuid::new_v4().to_string(), name: "测试触发".into(),
      kind: kind.into(), condition: condition.into(),
      action_title: "自动目标".into(), budget_limit: 5.0,
      cooldown_secs: 0, enabled, ..Default::default()
    };
    s.conn.execute(
      "INSERT INTO automation_triggers(id,name,kind,condition,action,
         action_title,action_input,template,budget_limit,budget_cap,
         target_goal_id,cooldown_secs,enabled,next_run_ms,created_at_ms)
       VALUES(?1,?2,?3,?4,'create_goal','自动目标','','peer',5,0,'',0,?5,?6,0)",
      params![t.id, t.name, t.kind, t.condition, enabled as i64,
              if kind == "cron" { 1_000 } else { 0 }],
    ).unwrap();
    t
  }

  #[test]
  fn trigger_default_off_and_cron_dedup() {
    let s = Store::open_memory().unwrap();
    // 默认关：到期也不触发
    mk_trigger(&s, "cron", "* * * * *", false);
    assert!(scan_in_store(&s, 120_000).unwrap().is_empty());
    // 开启后到期触发一次；同分钟重复扫描不重复（next 已推进+幂等键）
    let t = mk_trigger(&s, "cron", "* * * * *", true);
    let fired = scan_in_store(&s, 120_000).unwrap();
    assert_eq!(fired.len(), 1);
    assert!(fired[0].ok && !fired[0].goal_id.is_empty());
    assert!(scan_in_store(&s, 120_000).unwrap().is_empty());
    let logs: i64 = s.conn.query_row(
      "SELECT COUNT(*) FROM trigger_logs WHERE source='automation'",
      [], |r| r.get(0)).unwrap();
    assert!(logs >= 1);
    let ev: i64 = s.conn.query_row(
      "SELECT COUNT(*) FROM events WHERE kind='automation.created'",
      [], |r| r.get(0)).unwrap();
    assert_eq!(ev, 1);
    let _ = t;
  }

  #[test]
  fn trigger_budget_reject_and_goal_done_once() {
    // 纯裁决：超上限拒绝
    assert!(budget_reject_reason("create_goal", 20.0, 10.0, 0.0, 0.0).is_some());
    assert!(budget_reject_reason("create_goal", 5.0, 10.0, 0.0, 0.0).is_none());
    assert!(budget_reject_reason("dispatch_goal", 0.0, 0.0, 10.0, 10.0).is_some());
    let s = Store::open_memory().unwrap();
    seed_goal(&s, "g1", "done", 0.0, 0.0);
    let t = mk_trigger(&s, "goal_done", "g1", true);
    // 预算超限：动作预算 5 > 上限改 1 → 拒绝且留日志、不建目标
    s.conn.execute(
      "UPDATE automation_triggers SET budget_cap=1 WHERE id=?1",
      params![t.id]).unwrap();
    let fired = scan_in_store(&s, 1_000).unwrap();
    assert_eq!(fired.len(), 1);
    assert!(!fired[0].ok && fired[0].detail.contains("预算门禁"));
    let goals: i64 = s.conn.query_row(
      "SELECT COUNT(*) FROM goals", [], |r| r.get(0)).unwrap();
    assert_eq!(goals, 1);
    // 已见去重：再次扫描不重复触发
    assert!(scan_in_store(&s, 2_000).unwrap().is_empty());
  }

  #[test]
  fn trigger_file_change_baseline_then_fire() {
    let s = Store::open_memory().unwrap();
    let path = std::env::temp_dir().join(format!(
      "agentos-auto-test-{}.txt", uuid::Uuid::new_v4()));
    std::fs::write(&path, "v1").unwrap();
    let p = path.to_string_lossy().to_string();
    let t = mk_trigger(&s, "file", &p, true);
    // 无基线：首扫只建基线不触发
    assert!(scan_in_store(&s, 1_000).unwrap().is_empty());
    // 未变化不重复
    assert!(scan_in_store(&s, 2_000).unwrap().is_empty());
    std::fs::write(&path, "v2 changed").unwrap();
    let fired = scan_in_store(&s, 3_000).unwrap();
    assert_eq!(fired.len(), 1);
    assert!(fired[0].ok);
    // hash 未再变不重复
    assert!(scan_in_store(&s, 4_000).unwrap().is_empty());
    let _ = std::fs::remove_file(&path);
    let _ = t;
  }

  #[test]
  fn writeback_requires_confirmation() {
    let s = Store::open_memory().unwrap();
    seed_goal(&s, "g1", "done", 3.0, 10.0);
    s.conn.execute(
      "INSERT INTO artifacts(id,goal_id,node_id,name,content,created_at_ms,version,note)
       VALUES('a1','g1','n1','研究报告','结论：机会明确',0,1,'')", []).unwrap();
    assert_eq!(generate_writebacks_in_store(&s, "g1").unwrap(), 1);
    // 重复生成去重；未确认前知识库为空
    assert_eq!(generate_writebacks_in_store(&s, "g1").unwrap(), 0);
    let kb: i64 = s.conn.query_row(
      "SELECT COUNT(*) FROM kb_docs WHERE collection='writeback'",
      [], |r| r.get(0)).unwrap();
    assert_eq!(kb, 0);
    let id: String = s.conn.query_row(
      "SELECT id FROM kb_writebacks", [], |r| r.get(0)).unwrap();
    let msg = writeback_decide_in_store(&s, &id, true).unwrap();
    assert!(msg.contains("已回写"));
    let (kb, mem): (i64, i64) = (
      s.conn.query_row("SELECT COUNT(*) FROM kb_docs WHERE collection='writeback'",
        [], |r| r.get(0)).unwrap(),
      s.conn.query_row("SELECT COUNT(*) FROM memories WHERE scope='goal:g1'",
        [], |r| r.get(0)).unwrap(),
    );
    assert_eq!((kb, mem), (1, 1));
    // 带来源引用；已决定不可重复
    let content: String = s.conn.query_row(
      "SELECT content FROM kb_docs WHERE collection='writeback'",
      [], |r| r.get(0)).unwrap();
    assert!(content.contains("来源：目标"));
    assert!(writeback_decide_in_store(&s, &id, true).is_err());
    // 拒绝路径不写
    s.conn.execute(
      "INSERT INTO artifacts(id,goal_id,node_id,name,content,created_at_ms,version,note)
       VALUES('a2','g1','n2','附录','附录内容',0,1,'')", []).unwrap();
    assert_eq!(generate_writebacks_in_store(&s, "g1").unwrap(), 1);
    let id2: String = s.conn.query_row(
      "SELECT id FROM kb_writebacks WHERE status='pending'",
      [], |r| r.get(0)).unwrap();
    writeback_decide_in_store(&s, &id2, false).unwrap();
    let kb2: i64 = s.conn.query_row(
      "SELECT COUNT(*) FROM kb_docs WHERE collection='writeback'",
      [], |r| r.get(0)).unwrap();
    assert_eq!(kb2, 1);
  }

  #[test]
  fn cost_report_aggregates_and_empty() {
    let s = Store::open_memory().unwrap();
    let empty = cost_report_in_store(&s, 480).unwrap();
    assert!(empty["byGoal"].as_array().unwrap().is_empty());
    assert!(empty["byDay"].as_array().unwrap().is_empty());
    seed_goal(&s, "g1", "done", 4.0, 10.0);
    s.conn.execute(
      "INSERT INTO task_nodes VALUES('n1','g1','t','task','','doubao','acc1','[]','done',0,2,'',1.5)",
      []).unwrap();
    // 2026-01-01T02:00:00Z = 北京时间 10:00（UTC+8）
    let ms = 1_767_225_600_000i64 + 2 * 3_600_000;
    s.conn.execute(
      "INSERT INTO token_usage VALUES('u1','g1','n1',10,20,2.5,0,?1)",
      params![ms]).unwrap();
    assert_eq!(day_label(ms, 480), "2026-01-01");
    let r = cost_report_in_store(&s, 480).unwrap();
    assert_eq!(r["byGoal"][0]["spent"].as_f64().unwrap(), 4.0);
    assert_eq!(r["byAccount"][0]["providerId"], "doubao");
    assert_eq!(r["byDay"][0]["cost"].as_f64().unwrap(), 2.5);
    assert_eq!(r["byWeek"].as_array().unwrap().len(), 1);
    assert!(r["note"].as_str().unwrap().contains("估算"));
  }

  #[test]
  fn replay_sorted_with_derived_state() {
    let s = Store::open_memory().unwrap();
    seed_goal(&s, "g1", "done", 0.0, 0.0);
    s.append_event("g1", "goal.created", "目标").unwrap();
    s.append_event("g1", "node.started", "子题").unwrap();
    s.append_event("g1", "node.done", "子题").unwrap();
    s.append_event("g1", "node.failed", "另一子题").unwrap();
    s.append_event("g1", "goal.done", "").unwrap();
    let steps = replay_in_store(&s, "g1").unwrap();
    assert_eq!(steps.len(), 5);
    assert!(steps.windows(2).all(|w| w[0].seq < w[1].seq));
    assert_eq!(steps[1].goal_status, "running");
    assert_eq!((steps[4].done, steps[4].failed), (1, 1));
    assert_eq!(steps[4].goal_status, "done");
    assert!(replay_in_store(&s, "none").unwrap().is_empty());
  }

  #[test]
  fn quick_defaults_off() {
    let q = QuickSettings::default();
    assert!(!q.enabled && !q.registered);
    assert_eq!(q.shortcut, "CommandOrControl+Shift+Space");
    let s = Store::open_memory().unwrap();
    assert!(!quick_load(&s).enabled);
  }
}
