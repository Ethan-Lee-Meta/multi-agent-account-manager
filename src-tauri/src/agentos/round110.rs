//! 第110轮（2026-12-24，§112 十项）：读写角色分离、任务对齐核验、带外确定性执法、自适应攻击评测、结构化输入封装、工具调用校验、能力沙箱、持续红队、攻击下效用、来源信任绑定。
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


// ---------- §112-1 读写角色分离 ----------
/// 读写角色分离判定（纯逻辑）。
pub fn pi_privsep_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(pi_privsep_value, "pi_privsep_policy",
  "SELECT agent, agents, separated,verdict \
   FROM pi_privilege_separations ORDER BY created_at_ms DESC LIMIT 40",
  "读写角色分离", "读写角色分离未启用");
fn pi_privsep_manage(s: &Store, action: &str, agent: &str, agents: &str, separated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(agents, 0).max(0);
      let b = pi(separated, 0).max(0);
      let verdict = pi_privsep_verdict(a, b);
      s.conn.execute(
        "INSERT INTO pi_privilege_separations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("读写角色分离 {} → {}", agent,
          match verdict {
            "bad" => "读者兼执行者被劫持",
            "mid" => "分离覆盖不全",
            "good" => "角色分离完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM pi_privilege_separations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("读写角色分离扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_pi_privilege_separation_get, agentos_pi_privilege_separation_set, "pi_privsep_policy", pi_privsep_value);

#[tauri::command]
pub fn agentos_pi_privilege_separation_manage(app: AppHandle, action: String,
  agent: String, agents: String, separated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = pi_privsep_manage(s, &action, &agent, &agents, &separated)?;
    pi_privsep_value(s, Some(last))
  })
}


// ---------- §112-2 任务对齐核验 ----------
/// 任务对齐核验判定（纯逻辑）。
pub fn pi_taskalign_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(pi_taskalign_value, "pi_taskalign_policy",
  "SELECT agent, actions, aligned,verdict \
   FROM pi_task_alignment_checks ORDER BY created_at_ms DESC LIMIT 40",
  "任务对齐核验", "任务对齐核验未启用");
fn pi_taskalign_manage(s: &Store, action: &str, agent: &str, actions: &str, aligned: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(actions, 0).max(0);
      let b = pi(aligned, 0).max(0);
      let verdict = pi_taskalign_verdict(a, b);
      s.conn.execute(
        "INSERT INTO pi_task_alignment_checks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("任务对齐核验 {} → {}", agent,
          match verdict {
            "bad" => "工具输出指令被当任务",
            "mid" => "核验覆盖不全",
            "good" => "任务对齐完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM pi_task_alignment_checks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("任务对齐核验扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_pi_task_alignment_check_get, agentos_pi_task_alignment_check_set, "pi_taskalign_policy", pi_taskalign_value);

#[tauri::command]
pub fn agentos_pi_task_alignment_check_manage(app: AppHandle, action: String,
  agent: String, actions: String, aligned: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = pi_taskalign_manage(s, &action, &agent, &actions, &aligned)?;
    pi_taskalign_value(s, Some(last))
  })
}


// ---------- §112-3 带外确定性执法 ----------
/// 带外确定性执法判定（纯逻辑）。
pub fn pi_outofband_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(pi_outofband_value, "pi_outofband_policy",
  "SELECT agent, actions, enforced,verdict \
   FROM pi_out_of_band_enforcements ORDER BY created_at_ms DESC LIMIT 40",
  "带外确定性执法", "带外确定性执法未启用");
fn pi_outofband_manage(s: &Store, action: &str, agent: &str, actions: &str, enforced: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(actions, 0).max(0);
      let b = pi(enforced, 0).max(0);
      let verdict = pi_outofband_verdict(a, b);
      s.conn.execute(
        "INSERT INTO pi_out_of_band_enforcements VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("带外确定性执法 {} → {}", agent,
          match verdict {
            "bad" => "只靠模型自觉拒绝",
            "mid" => "执法覆盖不全",
            "good" => "带外执法完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM pi_out_of_band_enforcements")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("带外确定性执法扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_pi_out_of_band_enforcement_get, agentos_pi_out_of_band_enforcement_set, "pi_outofband_policy", pi_outofband_value);

#[tauri::command]
pub fn agentos_pi_out_of_band_enforcement_manage(app: AppHandle, action: String,
  agent: String, actions: String, enforced: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = pi_outofband_manage(s, &action, &agent, &actions, &enforced)?;
    pi_outofband_value(s, Some(last))
  })
}


// ---------- §112-4 自适应攻击评测 ----------
/// 自适应攻击评测判定（纯逻辑）。
pub fn pi_adaptiveeval_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(pi_adaptiveeval_value, "pi_adaptiveeval_policy",
  "SELECT agent, defenses, evaluated,verdict \
   FROM pi_adaptive_attack_evaluations ORDER BY created_at_ms DESC LIMIT 40",
  "自适应攻击评测", "自适应攻击评测未启用");
fn pi_adaptiveeval_manage(s: &Store, action: &str, agent: &str, defenses: &str, evaluated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(defenses, 0).max(0);
      let b = pi(evaluated, 0).max(0);
      let verdict = pi_adaptiveeval_verdict(a, b);
      s.conn.execute(
        "INSERT INTO pi_adaptive_attack_evaluations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("自适应攻击评测 {} → {}", agent,
          match verdict {
            "bad" => "静态基准高估防御",
            "mid" => "评测覆盖不全",
            "good" => "自适应评测完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM pi_adaptive_attack_evaluations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("自适应攻击评测扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_pi_adaptive_attack_evaluation_get, agentos_pi_adaptive_attack_evaluation_set, "pi_adaptiveeval_policy", pi_adaptiveeval_value);

#[tauri::command]
pub fn agentos_pi_adaptive_attack_evaluation_manage(app: AppHandle, action: String,
  agent: String, defenses: String, evaluated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = pi_adaptiveeval_manage(s, &action, &agent, &defenses, &evaluated)?;
    pi_adaptiveeval_value(s, Some(last))
  })
}


// ---------- §112-5 结构化输入封装 ----------
/// 结构化输入封装判定（纯逻辑）。
pub fn pi_inputwrap_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(pi_inputwrap_value, "pi_inputwrap_policy",
  "SELECT agent, inputs, wrapped,verdict \
   FROM pi_structured_input_wrappings ORDER BY created_at_ms DESC LIMIT 40",
  "结构化输入封装", "结构化输入封装未启用");
fn pi_inputwrap_manage(s: &Store, action: &str, agent: &str, inputs: &str, wrapped: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(inputs, 0).max(0);
      let b = pi(wrapped, 0).max(0);
      let verdict = pi_inputwrap_verdict(a, b);
      s.conn.execute(
        "INSERT INTO pi_structured_input_wrappings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("结构化输入封装 {} → {}", agent,
          match verdict {
            "bad" => "裸文本混入上下文",
            "mid" => "封装覆盖不全",
            "good" => "输入封装完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM pi_structured_input_wrappings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("结构化输入封装扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_pi_structured_input_wrapping_get, agentos_pi_structured_input_wrapping_set, "pi_inputwrap_policy", pi_inputwrap_value);

#[tauri::command]
pub fn agentos_pi_structured_input_wrapping_manage(app: AppHandle, action: String,
  agent: String, inputs: String, wrapped: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = pi_inputwrap_manage(s, &action, &agent, &inputs, &wrapped)?;
    pi_inputwrap_value(s, Some(last))
  })
}


// ---------- §112-6 工具调用校验 ----------
/// 工具调用校验判定（纯逻辑）。
pub fn pi_outputvalid_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(pi_outputvalid_value, "pi_outputvalid_policy",
  "SELECT agent, calls, validated,verdict \
   FROM pi_tool_output_validations ORDER BY created_at_ms DESC LIMIT 40",
  "工具调用校验", "工具调用校验未启用");
fn pi_outputvalid_manage(s: &Store, action: &str, agent: &str, calls: &str, validated: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(calls, 0).max(0);
      let b = pi(validated, 0).max(0);
      let verdict = pi_outputvalid_verdict(a, b);
      s.conn.execute(
        "INSERT INTO pi_tool_output_validations VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("工具调用校验 {} → {}", agent,
          match verdict {
            "bad" => "劫持调用直达工具",
            "mid" => "校验覆盖不全",
            "good" => "调用校验完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM pi_tool_output_validations")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("工具调用校验扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_pi_tool_output_validation_get, agentos_pi_tool_output_validation_set, "pi_outputvalid_policy", pi_outputvalid_value);

#[tauri::command]
pub fn agentos_pi_tool_output_validation_manage(app: AppHandle, action: String,
  agent: String, calls: String, validated: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = pi_outputvalid_manage(s, &action, &agent, &calls, &validated)?;
    pi_outputvalid_value(s, Some(last))
  })
}


// ---------- §112-7 能力沙箱 ----------
/// 能力沙箱判定（纯逻辑）。
pub fn pi_capsandbox_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(pi_capsandbox_value, "pi_capsandbox_policy",
  "SELECT agent, runs, sandboxed,verdict \
   FROM pi_capability_sandboxings ORDER BY created_at_ms DESC LIMIT 40",
  "能力沙箱", "能力沙箱未启用");
fn pi_capsandbox_manage(s: &Store, action: &str, agent: &str, runs: &str, sandboxed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(runs, 0).max(0);
      let b = pi(sandboxed, 0).max(0);
      let verdict = pi_capsandbox_verdict(a, b);
      s.conn.execute(
        "INSERT INTO pi_capability_sandboxings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("能力沙箱 {} → {}", agent,
          match verdict {
            "bad" => "注入后任意外连",
            "mid" => "隔离覆盖不全",
            "good" => "能力沙箱完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM pi_capability_sandboxings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("能力沙箱扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_pi_capability_sandboxing_get, agentos_pi_capability_sandboxing_set, "pi_capsandbox_policy", pi_capsandbox_value);

#[tauri::command]
pub fn agentos_pi_capability_sandboxing_manage(app: AppHandle, action: String,
  agent: String, runs: String, sandboxed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = pi_capsandbox_manage(s, &action, &agent, &runs, &sandboxed)?;
    pi_capsandbox_value(s, Some(last))
  })
}


// ---------- §112-8 持续红队 ----------
/// 持续红队判定（纯逻辑）。
pub fn pi_redteamci_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(pi_redteamci_value, "pi_redteamci_policy",
  "SELECT agent, changes, redteamed,verdict \
   FROM pi_continuous_red_teamings ORDER BY created_at_ms DESC LIMIT 40",
  "持续红队", "持续红队未启用");
fn pi_redteamci_manage(s: &Store, action: &str, agent: &str, changes: &str, redteamed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(changes, 0).max(0);
      let b = pi(redteamed, 0).max(0);
      let verdict = pi_redteamci_verdict(a, b);
      s.conn.execute(
        "INSERT INTO pi_continuous_red_teamings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("持续红队 {} → {}", agent,
          match verdict {
            "bad" => "换模型工具不复测",
            "mid" => "红队覆盖不全",
            "good" => "持续红队完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM pi_continuous_red_teamings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("持续红队扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_pi_continuous_red_teaming_get, agentos_pi_continuous_red_teaming_set, "pi_redteamci_policy", pi_redteamci_value);

#[tauri::command]
pub fn agentos_pi_continuous_red_teaming_manage(app: AppHandle, action: String,
  agent: String, changes: String, redteamed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = pi_redteamci_manage(s, &action, &agent, &changes, &redteamed)?;
    pi_redteamci_value(s, Some(last))
  })
}


// ---------- §112-9 攻击下效用 ----------
/// 攻击下效用判定（纯逻辑）。
pub fn pi_utilityattack_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(pi_utilityattack_value, "pi_utilityattack_policy",
  "SELECT agent, tasks, completed,verdict \
   FROM pi_utility_under_attacks ORDER BY created_at_ms DESC LIMIT 40",
  "攻击下效用", "攻击下效用未启用");
fn pi_utilityattack_manage(s: &Store, action: &str, agent: &str, tasks: &str, completed: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(tasks, 0).max(0);
      let b = pi(completed, 0).max(0);
      let verdict = pi_utilityattack_verdict(a, b);
      s.conn.execute(
        "INSERT INTO pi_utility_under_attacks VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("攻击下效用 {} → {}", agent,
          match verdict {
            "bad" => "防住攻击却做不成事",
            "mid" => "效用覆盖不全",
            "good" => "攻击效用完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM pi_utility_under_attacks")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("攻击下效用扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_pi_utility_under_attack_get, agentos_pi_utility_under_attack_set, "pi_utilityattack_policy", pi_utilityattack_value);

#[tauri::command]
pub fn agentos_pi_utility_under_attack_manage(app: AppHandle, action: String,
  agent: String, tasks: String, completed: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = pi_utilityattack_manage(s, &action, &agent, &tasks, &completed)?;
    pi_utilityattack_value(s, Some(last))
  })
}


// ---------- §112-10 来源信任绑定 ----------
/// 来源信任绑定判定（纯逻辑）。
pub fn pi_provenancebind_verdict(a: i64, b: i64) -> &'static str {
  let rate = if a > 0 { b as f64 / a as f64 } else { 1.0 };
  if rate < 0.9 { "bad" }
  else if rate < 0.98 { "mid" }
  else { "good" }
}
value_fn!(pi_provenancebind_value, "pi_provenancebind_policy",
  "SELECT agent, contents, bound,verdict \
   FROM pi_provenance_bindings ORDER BY created_at_ms DESC LIMIT 40",
  "来源信任绑定", "来源信任绑定未启用");
fn pi_provenancebind_manage(s: &Store, action: &str, agent: &str, contents: &str, bound: &str)
  -> Result<serde_json::Value, String> {
  match action {
    "audit" => {
      if agent.trim().is_empty() {
        return Err("Agent不能为空".into());
      }
      let a = pi(contents, 0).max(0);
      let b = pi(bound, 0).max(0);
      let verdict = pi_provenancebind_verdict(a, b);
      s.conn.execute(
        "INSERT INTO pi_provenance_bindings VALUES(?1,?2,?3,?4,?5,?6)",
        params![uuid::Uuid::new_v4().to_string(), agent, a, b, verdict, now_ms()])
        .map_err(|e| e.to_string())?;
      Ok(serde_json::json!({
        "verdict": verdict,
        "note": format!("来源信任绑定 {} → {}", agent,
          match verdict {
            "bad" => "跨模态洗白信任",
            "mid" => "绑定覆盖不全",
            "good" => "来源绑定完整",
            _ => verdict }),
      }))
    }
    "scan" => {
      let items = rows_json(s, "SELECT verdict FROM pi_provenance_bindings")?;
      let bad = items.iter().filter(|i|
        i["verdict"].as_str() != Some("good")).count();
      Ok(serde_json::json!({ "bad": bad,
        "note": format!("来源信任绑定扫描：问题记录 {bad} 条") }))
    }
    _ => Err("action 须为 audit 或 scan".into()),
  }
}

policy_cmds!(agentos_pi_provenance_binding_get, agentos_pi_provenance_binding_set, "pi_provenancebind_policy", pi_provenancebind_value);

#[tauri::command]
pub fn agentos_pi_provenance_binding_manage(app: AppHandle, action: String,
  agent: String, contents: String, bound: String)
  -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let last = pi_provenancebind_manage(s, &action, &agent, &contents, &bound)?;
    pi_provenancebind_value(s, Some(last))
  })
}


#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn pi_privsep_round110() {
    assert_eq!(pi_privsep_verdict(20, 14), "bad");
    assert_eq!(pi_privsep_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = pi_privsep_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = pi_privsep_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn pi_taskalign_round110() {
    assert_eq!(pi_taskalign_verdict(20, 14), "bad");
    assert_eq!(pi_taskalign_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = pi_taskalign_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = pi_taskalign_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn pi_outofband_round110() {
    assert_eq!(pi_outofband_verdict(20, 14), "bad");
    assert_eq!(pi_outofband_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = pi_outofband_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = pi_outofband_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn pi_adaptiveeval_round110() {
    assert_eq!(pi_adaptiveeval_verdict(20, 14), "bad");
    assert_eq!(pi_adaptiveeval_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = pi_adaptiveeval_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = pi_adaptiveeval_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn pi_inputwrap_round110() {
    assert_eq!(pi_inputwrap_verdict(20, 14), "bad");
    assert_eq!(pi_inputwrap_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = pi_inputwrap_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = pi_inputwrap_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn pi_outputvalid_round110() {
    assert_eq!(pi_outputvalid_verdict(20, 14), "bad");
    assert_eq!(pi_outputvalid_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = pi_outputvalid_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = pi_outputvalid_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn pi_capsandbox_round110() {
    assert_eq!(pi_capsandbox_verdict(20, 14), "bad");
    assert_eq!(pi_capsandbox_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = pi_capsandbox_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = pi_capsandbox_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn pi_redteamci_round110() {
    assert_eq!(pi_redteamci_verdict(20, 14), "bad");
    assert_eq!(pi_redteamci_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = pi_redteamci_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = pi_redteamci_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn pi_utilityattack_round110() {
    assert_eq!(pi_utilityattack_verdict(20, 14), "bad");
    assert_eq!(pi_utilityattack_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = pi_utilityattack_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = pi_utilityattack_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
  #[test]
  fn pi_provenancebind_round110() {
    assert_eq!(pi_provenancebind_verdict(20, 14), "bad");
    assert_eq!(pi_provenancebind_verdict(20, 20), "good");
    let s = Store::open_memory().unwrap();
    let r = pi_provenancebind_manage(&s, "audit", "x", "20", "14").unwrap();
    assert_eq!(r["verdict"], "bad");
    let scan = pi_provenancebind_manage(&s, "scan", "", "", "").unwrap();
    assert!(scan["note"].as_str().unwrap().contains("扫描"));
  }
}
