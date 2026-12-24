//! 第三十三轮（2026-12-24，§35 十项）：语音轮次延迟、
//! 打断处理、轮次判定、静默防幻觉、触发收件箱、缺席
//! 告警、安静通知、主动简报、后台接管、安全重试分类。
//! 只借功能形态，不复制外部代码；新命令同步三处 ACL。
//! 登记/判定台账，不拦截上游真实派发，边界已明示。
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


// ---------- §35-1 语音轮次延迟预算 ----------

/// 语音延迟评级（纯逻辑）。
pub fn voice_latency_grade(total_ms: i64) -> &'static str {
  if total_ms < 500 { "human_like" }
  else if total_ms <= 800 { "good" }
  else if total_ms <= 1000 { "natural" }
  else if total_ms <= 2000 { "laggy" }
  else { "broken" }
}

value_fn!(voice_value, "voice_latency_policy",
  "SELECT turn_ref AS turnRef,turn_ms AS turnMs,stt_ms AS sttMs,\
   llm_ms AS llmMs,tts_ms AS ttsMs,transport_ms AS transportMs,\
   total_ms AS totalMs,grade FROM voice_turns \
   ORDER BY created_at_ms DESC LIMIT 40",
  "语音轮次延迟", "语音轮次延迟未启用");

fn voice_manage(s: &Store, action: &str, turn_ref: &str,
  turn_ms: &str, stt_ms: &str, llm_ms: &str, tts_ms: &str,
  transport_ms: &str) -> Result<serde_json::Value, String> {
  match action {
    "record" => {
      if turn_ref.trim().is_empty() {
        return Err("轮次引用不能为空".into());
      }
      let parts = [pi(turn_ms, 0).max(0), pi(stt_ms, 0).max(0),
        pi(llm_ms, 0).max(0), pi(tts_ms, 0).max(0),
        pi(transport_ms, 0).max(0)];
      let total: i64 = parts.iter().sum();
      let grade = voice_latency_grade(total);
      s.conn.execute(
        "INSERT INTO voice_turns VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
        params![uuid::Uuid::new_v4().to_string(), turn_ref,
          parts[0], parts[1], parts[2], parts[3], parts[4],
          total, grade, now_ms()]).map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "totalMs": total, "grade": grade,
        "note": format!("轮次 {turn_ref} 总延迟 {total}ms（轮次判定 {} + STT {} + LLM首token {} + TTS首音频 {} + 传输 {}）→ {grade}",
          parts[0], parts[1], parts[2], parts[3], parts[4]),
      }))
    }
    "scan" => {
      let items = rows_json(s,
        "SELECT grade FROM voice_turns")?;
      let bad = items.iter().filter(|i| matches!(
        i["grade"].as_str(), Some("laggy") | Some("broken")))
        .count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("语音扫描：迟滞/损坏轮次 {bad} 个") }))
    }
    _ => Err("action 须为 record 或 scan".into()),
  }
}

policy_cmds!(agentos_voice_latency_get, agentos_voice_latency_set,
  "voice_latency_policy", voice_value);

#[tauri::command]
pub fn agentos_voice_latency_manage(app: AppHandle,
  action: String, turn_ref: String, turn_ms: String,
  stt_ms: String, llm_ms: String, tts_ms: String,
  transport_ms: String) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = voice_manage(s, &action, &turn_ref, &turn_ms,
      &stt_ms, &llm_ms, &tts_ms, &transport_ms)?;
    voice_value(s, Some(last))
  })
}

// ---------- §35-2 打断处理 ----------

/// 打断处置判定（纯逻辑）。
pub fn interruption_verdict(stopped_playback: bool,
  truncated_to_heard: bool) -> &'static str {
  match (stopped_playback, truncated_to_heard) {
    (true, true) => "clean_interrupt",
    (true, false) => "history_polluted",
    (false, _) => "talked_over_user",
  }
}

value_fn!(interrupt_value, "interruption_policy",
  "SELECT turn_ref AS turnRef,stopped,truncated,verdict \
   FROM interruptions ORDER BY created_at_ms DESC LIMIT 40",
  "打断处理", "打断处理未启用");

fn interrupt_manage(s: &Store, action: &str, turn_ref: &str,
  stopped: &str, truncated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "record" => {
      if turn_ref.trim().is_empty() {
        return Err("轮次引用不能为空".into());
      }
      let yes = |v: &str| matches!(v.trim(),
        "true" | "yes" | "1" | "是");
      let (stopped, truncated) = (yes(stopped), yes(truncated));
      let verdict = interruption_verdict(stopped, truncated);
      s.conn.execute(
        "INSERT INTO interruptions VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), turn_ref,
          stopped as i64, truncated as i64, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("打断 {turn_ref}：{}", match verdict {
          "clean_interrupt" =>
            "✅ 已停播且历史截断到用户已听部分",
          "history_polluted" =>
            "⚠️ 已停播但历史含未听内容，后续会答非所问",
          _ => "⛔ 未停播，盖过用户说话" }),
      }))
    }
    "scan" => {
      let items = rows_json(s,
        "SELECT verdict FROM interruptions")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("clean_interrupt")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("打断扫描：处置不良 {bad} 次") }))
    }
    _ => Err("action 须为 record 或 scan".into()),
  }
}

policy_cmds!(agentos_interruption_get, agentos_interruption_set,
  "interruption_policy", interrupt_value);

#[tauri::command]
pub fn agentos_interruption_manage(app: AppHandle,
  action: String, turn_ref: String, stopped: String,
  truncated: String) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = interrupt_manage(s, &action, &turn_ref, &stopped,
      &truncated)?;
    interrupt_value(s, Some(last))
  })
}

// ---------- §35-3 轮次判定权衡 ----------

/// 轮次判定评估（纯逻辑）：误切率与阈值。
pub fn turn_detection_verdict(silence_ms: i64,
  false_cutoff_rate: f64) -> &'static str {
  if false_cutoff_rate > 0.1 { "cuts_user_off" }
  else if silence_ms > 800 { "always_late" }
  else if silence_ms < 200 { "too_eager" }
  else { "balanced" }
}

value_fn!(turndet_value, "turn_detection_policy",
  "SELECT name,silence_ms AS silenceMs,false_cutoff_rate \
   AS falseCutoffRate,verdict FROM turn_detection \
   ORDER BY updated_at_ms DESC LIMIT 40",
  "轮次判定权衡", "轮次判定权衡未启用");

fn turndet_manage(s: &Store, action: &str, name: &str,
  silence_ms: &str, false_cutoff_rate: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "assess" => {
      if name.trim().is_empty() {
        return Err("配置名不能为空".into());
      }
      let (silence, rate) =
        (pi(silence_ms, 500).max(0), pf(false_cutoff_rate, 0.0));
      let verdict = turn_detection_verdict(silence, rate);
      s.conn.execute(
        "INSERT INTO turn_detection VALUES(?1,?2,?3,?4,?5) \
         ON CONFLICT(name) DO UPDATE SET silence_ms=?2, \
         false_cutoff_rate=?3, verdict=?4, updated_at_ms=?5",
        params![name, silence, rate, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("轮次判定 {name}：静默阈值 {silence}ms、误切率 {:.0}% → {verdict}{}",
          rate * 100.0,
          if verdict == "balanced" { "" }
          else { "（考虑轮次检测模型替代纯静默计时）" }),
      }))
    }
    "scan" => {
      let items = rows_json(s,
        "SELECT verdict FROM turn_detection")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("balanced")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("轮次扫描：失衡配置 {bad} 个") }))
    }
    _ => Err("action 须为 assess 或 scan".into()),
  }
}

policy_cmds!(agentos_turn_detection_get,
  agentos_turn_detection_set, "turn_detection_policy",
  turndet_value);

#[tauri::command]
pub fn agentos_turn_detection_manage(app: AppHandle,
  action: String, name: String, silence_ms: String,
  false_cutoff_rate: String) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = turndet_manage(s, &action, &name, &silence_ms,
      &false_cutoff_rate)?;
    turndet_value(s, Some(last))
  })
}

// ---------- §35-4 静默防幻觉 ----------

/// 静默处置判定（纯逻辑）。
pub fn silence_verdict(silence_ms: i64, strategy: &str)
  -> &'static str {
  match strategy.trim() {
    "fabricate" => "hallucination_risk",
    "backchannel" | "filler" | "status_update" =>
      if silence_ms > 3000 { "needs_status" } else { "ok" },
    _ => if silence_ms > 2000 { "awkward_silence" } else { "ok" },
  }
}

value_fn!(silence_value, "silence_guard_policy",
  "SELECT turn_ref AS turnRef,silence_ms AS silenceMs,strategy,\
   verdict FROM silence_events \
   ORDER BY created_at_ms DESC LIMIT 40",
  "静默防幻觉", "静默防幻觉未启用");

fn silence_manage(s: &Store, action: &str, turn_ref: &str,
  silence_ms: &str, strategy: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "record" => {
      if turn_ref.trim().is_empty() {
        return Err("轮次引用不能为空".into());
      }
      let silence = pi(silence_ms, 0).max(0);
      let strategy = match strategy.trim() {
        "backchannel" => "backchannel", "filler" => "filler",
        "status_update" => "status_update",
        "fabricate" => "fabricate", _ => "wait" };
      let verdict = silence_verdict(silence, strategy);
      s.conn.execute(
        "INSERT INTO silence_events VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), turn_ref,
          silence, strategy, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      if verdict == "hallucination_risk" {
        log_decision(s, "silence_guard", verdict, &format!(
          "轮次 {turn_ref} 静默时编造填充"));
      }
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("静默 {silence}ms 策略 {strategy} → {}", match verdict {
          "hallucination_risk" => "⛔ 禁止静默时编造内容填充",
          "needs_status" => "⚠️ 长静默需播报状态而非附和",
          "awkward_silence" => "⚠️ 干等过久，用户会重复或抢话",
          _ => "✅ 处置得当" }),
      }))
    }
    "scan" => {
      let items = rows_json(s,
        "SELECT verdict FROM silence_events")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("ok")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("静默扫描：处置不良 {bad} 次") }))
    }
    _ => Err("action 须为 record 或 scan".into()),
  }
}

policy_cmds!(agentos_silence_guard_get, agentos_silence_guard_set,
  "silence_guard_policy", silence_value);

#[tauri::command]
pub fn agentos_silence_guard_manage(app: AppHandle,
  action: String, turn_ref: String, silence_ms: String,
  strategy: String) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = silence_manage(s, &action, &turn_ref, &silence_ms,
      &strategy)?;
    silence_value(s, Some(last))
  })
}

// ---------- §35-5 触发收件箱 ----------

value_fn!(inbox_value, "trigger_inbox_policy",
  "SELECT source,event_id AS eventId,kind,status \
   FROM trigger_inbox ORDER BY created_at_ms DESC LIMIT 40",
  "触发收件箱", "触发收件箱未启用");

fn inbox_manage(s: &Store, action: &str, source: &str,
  event_id: &str, kind: &str) -> Result<serde_json::Value, String> {
  match action {
    "receive" => {
      if source.trim().is_empty() || event_id.trim().is_empty() {
        return Err("来源与事件 id 不能为空（去重靠它）".into());
      }
      let kind = match kind.trim() {
        "clock" => "clock", "follow_up" => "follow_up",
        _ => "event" };
      let inserted = s.conn.execute(
        "INSERT OR IGNORE INTO trigger_inbox VALUES(?1,?2,?3,?4,?5)",
        params![source, event_id, kind, "pending", now_ms()])
        .map_err(|e| e.to_string())?;
      let deduped = inserted == 0;
      Ok(serde_json::json!({
        "deduped": deduped,
        "note": if deduped {
          format!("事件 {source}/{event_id} 重复到达，已去重不重复运行")
        } else {
          format!("事件 {source}/{event_id}（{kind}）入收件箱待批处理")
        },
      }))
    }
    "drain" => {
      let pending: i64 = s.conn.query_row(
        "SELECT COUNT(*) FROM trigger_inbox WHERE status='pending'",
        [], |r| r.get(0)).unwrap_or(0);
      s.conn.execute(
        "UPDATE trigger_inbox SET status='batched' \
         WHERE status='pending'", []).map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "batched": pending,
        "note": format!("已把 {pending} 个待处理事件批成一次运行（单 worker）"),
      }))
    }
    "scan" => {
      let items = rows_json(s,
        "SELECT status FROM trigger_inbox")?;
      let pending = items.iter()
        .filter(|i| i["status"].as_str() == Some("pending"))
        .count();
      Ok(serde_json::json!({ "pending": pending,
        "note": format!("收件箱扫描：待处理 {pending} 个") }))
    }
    _ => Err("action 须为 receive、drain 或 scan".into()),
  }
}

policy_cmds!(agentos_trigger_inbox_get, agentos_trigger_inbox_set,
  "trigger_inbox_policy", inbox_value);

#[tauri::command]
pub fn agentos_trigger_inbox_manage(app: AppHandle,
  action: String, source: String, event_id: String,
  kind: String) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = inbox_manage(s, &action, &source, &event_id, &kind)?;
    inbox_value(s, Some(last))
  })
}

// ---------- §35-6 缺席告警 ----------

/// 缺席判定（纯逻辑）：预期时刻+宽限已过且未运行。
pub fn absence_verdict(expected_ms: i64, grace_ms: i64,
  now: i64, ran: bool) -> &'static str {
  if ran { "ran" }
  else if now > expected_ms + grace_ms.max(0) { "missing_alert" }
  else { "waiting" }
}

value_fn!(absence_value, "absence_alert_policy",
  "SELECT name,expected_ms AS expectedMs,grace_ms AS graceMs,\
   ran,verdict FROM absence_checks \
   ORDER BY created_at_ms DESC LIMIT 40",
  "缺席告警", "缺席告警未启用");

fn absence_manage(s: &Store, action: &str, name: &str,
  expected_ms: &str, grace_ms: &str, ran: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "check" => {
      if name.trim().is_empty() {
        return Err("任务名不能为空".into());
      }
      let (expected, grace) =
        (pi(expected_ms, 0), pi(grace_ms, 0).max(0));
      let ran = matches!(ran.trim(),
        "true" | "yes" | "1" | "是");
      let verdict = absence_verdict(expected, grace, now_ms(), ran);
      s.conn.execute(
        "INSERT INTO absence_checks VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![uuid::Uuid::new_v4().to_string(), name, expected,
          grace, ran as i64, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      if verdict == "missing_alert" {
        log_decision(s, "absence_alert", verdict, &format!(
          "任务 {name} 预期运行缺席（静默停跑）"));
      }
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("任务 {name}：{}", match verdict {
          "ran" => "✅ 已运行",
          "missing_alert" =>
            "⛔ 预期运行缺席告警（不是失败，是根本没跑）",
          _ => "⏳ 宽限期内等待" }),
      }))
    }
    "scan" => {
      let items = rows_json(s,
        "SELECT verdict FROM absence_checks")?;
      let missing = items.iter().filter(|i|
        i["verdict"].as_str() == Some("missing_alert")).count();
      Ok(serde_json::json!({ "missing": missing,
        "note": format!("缺席扫描：缺席告警 {missing} 个") }))
    }
    _ => Err("action 须为 check 或 scan".into()),
  }
}

policy_cmds!(agentos_absence_alert_get, agentos_absence_alert_set,
  "absence_alert_policy", absence_value);

#[tauri::command]
pub fn agentos_absence_alert_manage(app: AppHandle,
  action: String, name: String, expected_ms: String,
  grace_ms: String, ran: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = absence_manage(s, &action, &name, &expected_ms,
      &grace_ms, &ran)?;
    absence_value(s, Some(last))
  })
}

// ---------- §35-7 安静通知策略 ----------

/// 通知判定（纯逻辑）：默认安静，紧急才即时发。
pub fn notify_decision(urgency: &str, quiet_default: bool)
  -> &'static str {
  match urgency.trim() {
    "urgent" => "send_now",
    "normal" => if quiet_default { "morning_summary" }
      else { "send_now" },
    _ => "silent_log_only",
  }
}

value_fn!(notify_value, "quiet_notify_policy",
  "SELECT topic,urgency,decision FROM notify_decisions \
   ORDER BY created_at_ms DESC LIMIT 40",
  "安静通知策略", "安静通知策略未启用");

fn notify_manage(s: &Store, action: &str, topic: &str,
  urgency: &str, quiet_default: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "decide" => {
      if topic.trim().is_empty() {
        return Err("通知主题不能为空".into());
      }
      let urgency = match urgency.trim() {
        "urgent" => "urgent", "normal" => "normal", _ => "low" };
      let quiet = !matches!(quiet_default.trim(),
        "false" | "no" | "0" | "否");
      let decision = notify_decision(urgency, quiet);
      s.conn.execute(
        "INSERT INTO notify_decisions VALUES(?1,?2,?3,?4,?5)",
        params![uuid::Uuid::new_v4().to_string(), topic, urgency,
          decision, now_ms()]).map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "decision": decision,
        "note": format!("通知「{topic}」（{urgency}）→ {}", match decision {
          "send_now" => "🔔 立即发送",
          "morning_summary" => "🌅 进晨间汇总，不打扰",
          _ => "🤫 只记日志保持安静" }),
      }))
    }
    "scan" => {
      let items = rows_json(s,
        "SELECT decision FROM notify_decisions")?;
      let sent = items.iter()
        .filter(|i| i["decision"].as_str() == Some("send_now"))
        .count();
      Ok(serde_json::json!({ "sentNow": sent,
        "note": format!("通知扫描：即时发送 {sent} 条") }))
    }
    _ => Err("action 须为 decide 或 scan".into()),
  }
}

policy_cmds!(agentos_quiet_notify_get, agentos_quiet_notify_set,
  "quiet_notify_policy", notify_value);

#[tauri::command]
pub fn agentos_quiet_notify_manage(app: AppHandle,
  action: String, topic: String, urgency: String,
  quiet_default: String) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = notify_manage(s, &action, &topic, &urgency,
      &quiet_default)?;
    notify_value(s, Some(last))
  })
}

// ---------- §35-8 主动简报扫描 ----------

/// 简报判定（纯逻辑）：无事保持安静。
pub fn briefing_verdict(priorities: i64, conflicts: i64,
  urgent: i64) -> &'static str {
  if urgent > 0 || conflicts > 0 { "brief_with_alerts" }
  else if priorities > 0 { "brief_normal" }
  else { "stay_quiet" }
}

value_fn!(briefing_value, "proactive_briefing_policy",
  "SELECT priorities,conflicts,urgent,verdict FROM briefings \
   ORDER BY created_at_ms DESC LIMIT 40",
  "主动简报扫描", "主动简报扫描未启用");

fn briefing_manage(s: &Store, action: &str, priorities: &str,
  conflicts: &str, urgent: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "scan_brief" => {
      let (p, c, u) = (pi(priorities, 0).max(0),
        pi(conflicts, 0).max(0), pi(urgent, 0).max(0));
      let verdict = briefing_verdict(p, c, u);
      s.conn.execute(
        "INSERT INTO briefings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), p, c, u,
          verdict, now_ms()]).map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("简报扫描：优先级 {p}、冲突 {c}、紧急 {u} → {}",
          match verdict {
            "brief_with_alerts" => "📋 发简报并突出冲突/紧急项",
            "brief_normal" => "📋 发常规晨间简报",
            _ => "🤫 无事，保持安静不刷存在感" }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM briefings")?;
      let quiet = items.iter()
        .filter(|i| i["verdict"].as_str() == Some("stay_quiet"))
        .count();
      Ok(serde_json::json!({ "quiet": quiet,
        "note": format!("简报扫描记录：保持安静 {quiet} 次") }))
    }
    _ => Err("action 须为 scan_brief 或 scan".into()),
  }
}

policy_cmds!(agentos_proactive_briefing_get,
  agentos_proactive_briefing_set, "proactive_briefing_policy",
  briefing_value);

#[tauri::command]
pub fn agentos_proactive_briefing_manage(app: AppHandle,
  action: String, priorities: String, conflicts: String,
  urgent: String) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = briefing_manage(s, &action, &priorities,
      &conflicts, &urgent)?;
    briefing_value(s, Some(last))
  })
}

// ---------- §35-9 后台任务接管 ----------

/// 接管/确认判定（纯逻辑）。
pub fn takeover_verdict(status: &str, critical_step: bool,
  confirmed: bool) -> &'static str {
  if critical_step && !confirmed { "need_confirmation" }
  else if status.trim() == "running" { "takeover_available" }
  else if status.trim() == "done" { "completed" }
  else { "queued" }
}

value_fn!(takeover_value, "background_takeover_policy",
  "SELECT task,status,progress,critical,confirmed,verdict \
   FROM background_tasks ORDER BY created_at_ms DESC LIMIT 40",
  "后台任务接管", "后台任务接管未启用");

fn takeover_manage(s: &Store, action: &str, task: &str,
  status: &str, progress: &str, critical: &str, confirmed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "record" => {
      if task.trim().is_empty() {
        return Err("任务名不能为空".into());
      }
      let status = match status.trim() {
        "running" => "running", "done" => "done", _ => "queued" };
      let yes = |v: &str| matches!(v.trim(),
        "true" | "yes" | "1" | "是");
      let (critical, confirmed) = (yes(critical), yes(confirmed));
      let verdict = takeover_verdict(status, critical, confirmed);
      s.conn.execute(
        "INSERT INTO background_tasks VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
        params![uuid::Uuid::new_v4().to_string(), task, status,
          pi(progress, 0).clamp(0, 100), critical as i64,
          confirmed as i64, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("后台任务「{task}」{status} {}% → {}",
          pi(progress, 0).clamp(0, 100), match verdict {
            "need_confirmation" =>
              "✋ 关键步（发送/购买）需显式确认才继续",
            "takeover_available" => "🖐️ 运行中，可随时接管",
            "completed" => "✅ 已完成",
            _ => "⏳ 排队中" }),
      }))
    }
    "scan" => {
      let items = rows_json(s,
        "SELECT verdict FROM background_tasks")?;
      let need = items.iter().filter(|i|
        i["verdict"].as_str() == Some("need_confirmation"))
        .count();
      Ok(serde_json::json!({ "needConfirmation": need,
        "note": format!("后台扫描：待确认关键步 {need} 个") }))
    }
    _ => Err("action 须为 record 或 scan".into()),
  }
}

policy_cmds!(agentos_background_takeover_get,
  agentos_background_takeover_set, "background_takeover_policy",
  takeover_value);

#[tauri::command]
pub fn agentos_background_takeover_manage(app: AppHandle,
  action: String, task: String, status: String,
  progress: String, critical: String, confirmed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = takeover_manage(s, &action, &task, &status,
      &progress, &critical, &confirmed)?;
    takeover_value(s, Some(last))
  })
}

// ---------- §35-10 安全重试分类 ----------

/// 重试判定（纯逻辑）。
pub fn retry_verdict(kind: &str, has_idempotency_key: bool)
  -> &'static str {
  match kind.trim() {
    "read" => "retry_freely",
    "idempotent_write" => "retry_safely",
    "write" if has_idempotency_key => "retry_with_key",
    "write" => "do_not_retry_blindly",
    _ => "classify_first",
  }
}

value_fn!(retry_value, "safe_retry_policy",
  "SELECT operation,kind,has_key AS hasKey,verdict \
   FROM retry_classifications \
   ORDER BY created_at_ms DESC LIMIT 40",
  "安全重试分类", "安全重试分类未启用");

fn retry_manage(s: &Store, action: &str, operation: &str,
  kind: &str, has_key: &str) -> Result<serde_json::Value, String> {
  match action {
    "classify" => {
      if operation.trim().is_empty() {
        return Err("操作名不能为空".into());
      }
      let kind = match kind.trim() {
        "read" => "read",
        "idempotent_write" => "idempotent_write",
        "write" => "write", _ => "unknown" };
      let has_key = matches!(has_key.trim(),
        "true" | "yes" | "1" | "是");
      let verdict = retry_verdict(kind, has_key);
      s.conn.execute(
        "INSERT INTO retry_classifications VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), operation, kind,
          has_key as i64, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      if verdict == "do_not_retry_blindly" {
        log_decision(s, "safe_retry", verdict, &format!(
          "操作 {operation} 非幂等写无幂等键"));
      }
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("操作 {operation}（{kind}）→ {}", match verdict {
          "retry_freely" => "✅ 读操作可自由重试",
          "retry_safely" => "✅ 幂等写可安全重试",
          "retry_with_key" => "✅ 带幂等键重试，服务端去重",
          "do_not_retry_blindly" =>
            "⛔ 非幂等写无键：盲重试会重复扣款/发送，先查状态",
          _ => "⚠️ 先分类再决定重试" }),
      }))
    }
    "scan" => {
      let items = rows_json(s,
        "SELECT verdict FROM retry_classifications")?;
      let risky = items.iter().filter(|i|
        i["verdict"].as_str() == Some("do_not_retry_blindly"))
        .count();
      Ok(serde_json::json!({ "risky": risky,
        "note": format!("重试扫描：不可盲重试 {risky} 个") }))
    }
    _ => Err("action 须为 classify 或 scan".into()),
  }
}

policy_cmds!(agentos_safe_retry_get, agentos_safe_retry_set,
  "safe_retry_policy", retry_value);

#[tauri::command]
pub fn agentos_safe_retry_manage(app: AppHandle,
  action: String, operation: String, kind: String,
  has_key: String) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = retry_manage(s, &action, &operation, &kind,
      &has_key)?;
    retry_value(s, Some(last))
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn voice_latency_grades() {
    assert_eq!(voice_latency_grade(400), "human_like");
    assert_eq!(voice_latency_grade(700), "good");
    assert_eq!(voice_latency_grade(2500), "broken");
    let s = Store::open_memory().unwrap();
    let r = voice_manage(&s, "record", "t1", "300", "100",
      "300", "150", "50").unwrap();
    assert_eq!(r["totalMs"], 900);
    assert_eq!(r["grade"], "natural");
  }

  #[test]
  fn interruption_cleanliness() {
    assert_eq!(interruption_verdict(true, true),
      "clean_interrupt");
    assert_eq!(interruption_verdict(true, false),
      "history_polluted");
    assert_eq!(interruption_verdict(false, true),
      "talked_over_user");
    let s = Store::open_memory().unwrap();
    interrupt_manage(&s, "record", "t1", "yes", "no").unwrap();
    let scan = interrupt_manage(&s, "scan", "", "", "").unwrap();
    assert_eq!(scan["bad"], 1);
  }

  #[test]
  fn turn_detection_balance() {
    assert_eq!(turn_detection_verdict(300, 0.02), "balanced");
    assert_eq!(turn_detection_verdict(300, 0.2), "cuts_user_off");
    assert_eq!(turn_detection_verdict(1000, 0.01), "always_late");
    let s = Store::open_memory().unwrap();
    let r = turndet_manage(&s, "assess", "default", "500",
      "0.15").unwrap();
    assert_eq!(r["verdict"], "cuts_user_off");
  }

  #[test]
  fn silence_no_fabrication() {
    assert_eq!(silence_verdict(500, "fabricate"),
      "hallucination_risk");
    assert_eq!(silence_verdict(5000, "backchannel"),
      "needs_status");
    assert_eq!(silence_verdict(1000, "filler"), "ok");
    let s = Store::open_memory().unwrap();
    silence_manage(&s, "record", "t1", "3000", "wait").unwrap();
    let scan = silence_manage(&s, "scan", "", "", "").unwrap();
    assert_eq!(scan["bad"], 1);
  }

  #[test]
  fn trigger_inbox_dedupe_batch() {
    let s = Store::open_memory().unwrap();
    let r = inbox_manage(&s, "receive", "github", "evt-1",
      "event").unwrap();
    assert_eq!(r["deduped"], false);
    let r = inbox_manage(&s, "receive", "github", "evt-1",
      "event").unwrap();
    assert_eq!(r["deduped"], true);
    inbox_manage(&s, "receive", "cron", "evt-2", "clock")
      .unwrap();
    let r = inbox_manage(&s, "drain", "", "", "").unwrap();
    assert_eq!(r["batched"], 2);
  }

  #[test]
  fn absence_missing_alert() {
    assert_eq!(absence_verdict(1000, 500, 2000, false),
      "missing_alert");
    assert_eq!(absence_verdict(1000, 500, 1200, false),
      "waiting");
    assert_eq!(absence_verdict(1000, 500, 2000, true), "ran");
    let s = Store::open_memory().unwrap();
    let r = absence_manage(&s, "check", "nightly", "1", "0",
      "no").unwrap();
    assert_eq!(r["verdict"], "missing_alert");
  }

  #[test]
  fn quiet_notify_default() {
    assert_eq!(notify_decision("urgent", true), "send_now");
    assert_eq!(notify_decision("normal", true),
      "morning_summary");
    assert_eq!(notify_decision("low", true), "silent_log_only");
    let s = Store::open_memory().unwrap();
    let r = notify_manage(&s, "decide", "周报好了", "normal",
      "yes").unwrap();
    assert_eq!(r["decision"], "morning_summary");
  }

  #[test]
  fn briefing_stays_quiet() {
    assert_eq!(briefing_verdict(0, 0, 0), "stay_quiet");
    assert_eq!(briefing_verdict(3, 1, 0), "brief_with_alerts");
    assert_eq!(briefing_verdict(2, 0, 0), "brief_normal");
    let s = Store::open_memory().unwrap();
    let r = briefing_manage(&s, "scan_brief", "0", "0", "0")
      .unwrap();
    assert_eq!(r["verdict"], "stay_quiet");
  }

  #[test]
  fn background_takeover_gate() {
    assert_eq!(takeover_verdict("running", true, false),
      "need_confirmation");
    assert_eq!(takeover_verdict("running", false, false),
      "takeover_available");
    let s = Store::open_memory().unwrap();
    let r = takeover_manage(&s, "record", "订票", "running",
      "80", "yes", "no").unwrap();
    assert_eq!(r["verdict"], "need_confirmation");
  }

  #[test]
  fn safe_retry_classification() {
    assert_eq!(retry_verdict("read", false), "retry_freely");
    assert_eq!(retry_verdict("write", true), "retry_with_key");
    assert_eq!(retry_verdict("write", false),
      "do_not_retry_blindly");
    let s = Store::open_memory().unwrap();
    let r = retry_manage(&s, "classify", "付款", "write", "no")
      .unwrap();
    assert_eq!(r["verdict"], "do_not_retry_blindly");
    let scan = retry_manage(&s, "scan", "", "", "").unwrap();
    assert_eq!(scan["risky"], 1);
  }
}
