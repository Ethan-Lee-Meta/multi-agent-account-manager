//! 阶段4 调度治理（设计 v2.1）：成本预估/预算硬门禁、账号调度治理、
//! Watchdog、审批批量、流式规则、Advisor 开关。裁决全在 Rust（Harness），
//! 危险能力默认关：自动切号沿用 safety_defaults（默认关），流式拦截默认关
//! （只提示），Advisor 默认关。复用既有预算/账号池/审批，不重写。
use crate::agentos::research::safety_get_in_store;
use super::store::{now_ms, Store};
use super::with_store;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use tauri::AppHandle;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GovPolicy {
  /// 节点运行超时（秒），Watchdog 判定无响应
  pub node_timeout_secs: i64,
  /// 重试上限封顶（与节点 max_retries 取小），防自动重试烧额度
  pub max_retries_cap: i64,
  /// 配额占用达到此百分比视为不可用（能力池/账号池路由）
  pub quota_threshold_percent: f64,
  /// 失败账号冷却分钟数（前端上报失败时参考）
  pub cooldown_minutes: i64,
  /// fallback 顺序：providerId:accountUuid 列表，靠前优先；空=按负载
  pub fallback_order: Vec<String>,
  /// 流式规则拦截开关（默认关=只提示不拦截）
  pub stream_block_enabled: bool,
  /// 流式敏感词（命中提示/拦截）
  pub stream_keywords: Vec<String>,
  /// Advisor 冷启动评审（默认关，开启后研究报告加金鱼审查节点）
  pub advisor_enabled: bool,
}

impl Default for GovPolicy {
  fn default() -> Self {
    Self {
      node_timeout_secs: 900,
      max_retries_cap: 2,
      quota_threshold_percent: 95.0,
      cooldown_minutes: 30,
      fallback_order: vec![],
      stream_block_enabled: false,
      stream_keywords: vec![],
      advisor_enabled: false,
    }
  }
}

pub(crate) fn policy_get_in_store(s: &Store) -> GovPolicy {
  s.conn
    .query_row(
      "SELECT value FROM agentos_settings WHERE key='gov_policy'",
      [],
      |r| r.get::<_, String>(0),
    )
    .ok()
    .and_then(|v| serde_json::from_str(&v).ok())
    .unwrap_or_default()
}

fn policy_sanitize(mut p: GovPolicy) -> GovPolicy {
  p.node_timeout_secs = p.node_timeout_secs.clamp(60, 86400);
  p.max_retries_cap = p.max_retries_cap.clamp(0, 10);
  p.quota_threshold_percent = p.quota_threshold_percent.clamp(50.0, 100.0);
  p.cooldown_minutes = p.cooldown_minutes.clamp(0, 1440);
  p.fallback_order.retain(|x| !x.trim().is_empty());
  p.stream_keywords.retain(|x| !x.trim().is_empty());
  p
}

#[tauri::command]
pub fn agentos_gov_policy_get(app: AppHandle) -> Result<GovPolicy, String> {
  with_store(&app, |s| Ok(policy_get_in_store(s)))
}

#[tauri::command]
pub fn agentos_gov_policy_set(app: AppHandle, policy: GovPolicy) -> Result<GovPolicy, String> {
  with_store(&app, |s| {
    let p = policy_sanitize(policy);
    s.conn
      .execute(
        "INSERT INTO agentos_settings VALUES('gov_policy',?1)
         ON CONFLICT(key) DO UPDATE SET value=?1",
        params![serde_json::to_string(&p).unwrap()],
      )
      .map_err(|e| e.to_string())?;
    Ok(p)
  })
}

// ---------- 成本预估与预算硬门禁 ----------

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BudgetEstimate {
  pub goal_id: String,
  pub budget_limit: f64,
  pub budget_spent: f64,
  /// 剩余未完成非审批节点数 ≈ 还需账号调用次数（估算）
  pub estimated_remaining_calls: i64,
  pub projected_total: f64,
  /// ok | warn（预计超限）| over（已超限）| unlimited
  pub verdict: String,
  pub estimated: bool,
  pub note: String,
}

pub fn estimate_verdict(limit: f64, spent: f64, remaining: i64) -> (&'static str, f64) {
  let projected = spent + remaining as f64;
  if limit <= 0.0 {
    ("unlimited", projected)
  } else if spent >= limit {
    ("over", projected)
  } else if projected > limit {
    ("warn", projected)
  } else {
    ("ok", projected)
  }
}

pub(crate) fn estimate_in_store(s: &Store, goal_id: &str) -> Result<BudgetEstimate, String> {
  let (limit, spent): (f64, f64) = s
    .conn
    .query_row(
      "SELECT budget_limit,budget_spent FROM goals WHERE id=?1",
      params![goal_id],
      |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .map_err(|_| "goal 不存在".to_string())?;
  let remaining: i64 = s
    .conn
    .query_row(
      "SELECT COUNT(*) FROM task_nodes WHERE goal_id=?1 AND kind!='approval'
       AND status IN ('pending','running','awaiting_attention')",
      params![goal_id],
      |r| r.get(0),
    )
    .map_err(|e| e.to_string())?;
  let (verdict, projected) = estimate_verdict(limit, spent, remaining);
  Ok(BudgetEstimate {
    goal_id: goal_id.into(),
    budget_limit: limit,
    budget_spent: spent,
    estimated_remaining_calls: remaining,
    projected_total: projected,
    verdict: verdict.into(),
    estimated: true,
    note: "估算：按剩余节点数≈账号调用次数，实际消耗以回填为准".into(),
  })
}

#[tauri::command]
pub fn agentos_gov_estimate(app: AppHandle, goal_id: String) -> Result<BudgetEstimate, String> {
  with_store(&app, |s| estimate_in_store(s, &goal_id))
}

/// 预算硬门禁（Rust 裁决，advance 派发前调用）：本批派发预计使
/// spent+batch 超过上限时暂停目标待用户确认，不派发。返回 true=放行。
pub(crate) fn budget_gate_in_store(
  s: &Store,
  goal_id: &str,
  batch_calls: i64,
) -> Result<bool, String> {
  let (limit, spent): (f64, f64) = s
    .conn
    .query_row(
      "SELECT budget_limit,budget_spent FROM goals WHERE id=?1",
      params![goal_id],
      |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .map_err(|e| e.to_string())?;
  if limit > 0.0 && spent + batch_calls as f64 > limit {
    s.conn
      .execute("UPDATE goals SET status='paused' WHERE id=?1", params![goal_id])
      .map_err(|e| e.to_string())?;
    s.append_event(
      goal_id,
      "goal.budget_paused",
      &format!(
        "预算硬门禁：已消耗 {spent} + 本批预计 {batch_calls} 次调用将超上限 {limit}，暂停待确认（调高预算后重新派发）"
      ),
    )?;
    return Ok(false);
  }
  Ok(true)
}

// ---------- Watchdog ----------

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WatchdogHit {
  pub goal_id: String,
  pub goal_title: String,
  pub node_id: String,
  pub title: String,
  pub running_secs: i64,
  pub retries: i64,
  pub retry_cap: i64,
  pub note: String,
}

/// 扫描 running 且超时的节点 → 标记 awaiting_attention（待处理）+ 事件。
/// 不自动重试（不烧额度）；重试上限 = min(节点 max_retries, 策略封顶)。
pub(crate) fn watchdog_scan_in_store(
  s: &Store,
  now: i64,
) -> Result<Vec<WatchdogHit>, String> {
  let policy = policy_get_in_store(s);
  let timeout_ms = policy.node_timeout_secs * 1000;
  let mut stmt = s
    .conn
    .prepare(
      "SELECT n.goal_id,g.title,n.id,n.title,CAST(st.value AS INTEGER),n.retries,n.max_retries
       FROM task_nodes n JOIN goals g ON g.id=n.goal_id
       JOIN agentos_settings st ON st.key='node_started:'||n.id
       WHERE n.status='running' AND ?1-CAST(st.value AS INTEGER)>?2",
    )
    .map_err(|e| e.to_string())?;
  let rows = stmt
    .query_map(params![now, timeout_ms], |r| {
      Ok((
        r.get::<_, String>(0)?,
        r.get::<_, String>(1)?,
        r.get::<_, String>(2)?,
        r.get::<_, String>(3)?,
        r.get::<_, i64>(4)?,
        r.get::<_, i64>(5)?,
        r.get::<_, i64>(6)?,
      ))
    })
    .map_err(|e| e.to_string())?;
  let mut hits = vec![];
  for row in rows {
    let (goal_id, goal_title, node_id, title, started, retries, max_retries) =
      row.map_err(|e| e.to_string())?;
    let cap = max_retries.min(policy.max_retries_cap);
    s.conn
      .execute(
        "UPDATE task_nodes SET status='awaiting_attention' WHERE id=?1 AND status='running'",
        params![node_id],
      )
      .map_err(|e| e.to_string())?;
    let running_secs = (now - started) / 1000;
    let note = if retries >= cap {
      format!("运行 {running_secs}s 超时无响应，已标记待处理；重试已达上限 {cap}，不自动重试")
    } else {
      format!("运行 {running_secs}s 超时无响应，已标记待处理；不自动重试（可手动重派，重试上限 {cap}）")
    };
    s.append_event(&goal_id, "watchdog.timeout", &format!("{title}：{note}"))?;
    hits.push(WatchdogHit {
      goal_id,
      goal_title,
      node_id,
      title,
      running_secs,
      retries,
      retry_cap: cap,
      note,
    });
  }
  Ok(hits)
}

#[tauri::command]
pub fn agentos_gov_watchdog_scan(app: AppHandle) -> Result<Vec<WatchdogHit>, String> {
  with_store(&app, |s| watchdog_scan_in_store(s, now_ms()))
}

// ---------- 审批批量 ----------

/// 批量批准/否决审批节点，逐项留痕（事件账本）。只处理 awaiting_approval
/// 的 approval 节点，其余跳过并计数，避免误批。
pub(crate) fn approve_batch_in_store(
  s: &Store,
  node_ids: &[String],
  approved: bool,
) -> Result<i64, String> {
  let mut done = 0;
  for node_id in node_ids {
    let row: Option<(String, String)> = s
      .conn
      .query_row(
        "SELECT goal_id,title FROM task_nodes
         WHERE id=?1 AND kind='approval' AND status='awaiting_approval'",
        params![node_id],
        |r| Ok((r.get(0)?, r.get(1)?)),
      )
      .ok();
    let Some((goal_id, title)) = row else { continue };
    let status = if approved { "done" } else { "failed" };
    s.conn
      .execute(
        "UPDATE task_nodes SET status=?1 WHERE id=?2",
        params![status, node_id],
      )
      .map_err(|e| e.to_string())?;
    s.append_event(
      &goal_id,
      if approved { "node.approved" } else { "node.rejected" },
      &format!("批量{}：{title}", if approved { "批准" } else { "否决" }),
    )?;
    done += 1;
  }
  Ok(done)
}

#[tauri::command]
pub fn agentos_gov_approve_batch(
  app: AppHandle,
  node_ids: Vec<String>,
  approved: bool,
) -> Result<i64, String> {
  with_store(&app, |s| approve_batch_in_store(s, &node_ids, approved))
}

// ---------- 接力切号裁决 ----------

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SwitchDecision {
  pub allowed: bool,
  pub note: String,
}

/// 切号裁决：自动切号默认关——关时不允许自动换号（失败即停，待用户处理）；
/// 用户开启后才放行，且每次切换留审计事件。
pub(crate) fn switch_decide_in_store(
  s: &Store,
  goal_id: &str,
  node_title: &str,
  from_account: &str,
  to_account: &str,
  reason: &str,
) -> Result<SwitchDecision, String> {
  let safety = safety_get_in_store(s);
  if !safety.auto_switch {
    let note = "自动切号未开启：账号失败后不自动换号，已停止待你处理（设置中开启后才自动接力）"
      .to_string();
    let _ = s.append_event(
      goal_id,
      "account.switch_blocked",
      &format!("{node_title}：{from_account} 失败（{reason}），{note}"),
    );
    return Ok(SwitchDecision { allowed: false, note });
  }
  s.append_event(
    goal_id,
    "account.switched",
    &format!("{node_title}：{from_account} → {to_account}（{reason}，自动切号已开启）"),
  )?;
  Ok(SwitchDecision {
    allowed: true,
    note: "自动切号已开启，已接力并留审计事件".into(),
  })
}

#[tauri::command]
pub fn agentos_gov_switch_decide(
  app: AppHandle,
  goal_id: String,
  node_title: String,
  from_account: String,
  to_account: String,
  reason: String,
) -> Result<SwitchDecision, String> {
  with_store(&app, |s| {
    switch_decide_in_store(s, &goal_id, &node_title, &from_account, &to_account, &reason)
  })
}

// ---------- 流式规则 ----------

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StreamCheck {
  /// allow | warn（只提示）| block（拦截，需用户开启）
  pub action: String,
  pub hits: Vec<String>,
  pub note: String,
}

pub fn stream_check(policy: &GovPolicy, text: &str) -> StreamCheck {
  let mut hits: Vec<String> = policy
    .stream_keywords
    .iter()
    .filter(|k| !k.trim().is_empty() && text.contains(k.trim()))
    .cloned()
    .collect();
  if text.trim().is_empty() {
    hits.push("空输出".into());
  }
  if hits.is_empty() {
    return StreamCheck {
      action: "allow".into(),
      hits,
      note: "流式规则无命中".into(),
    };
  }
  if policy.stream_block_enabled {
    StreamCheck {
      action: "block".into(),
      note: format!("流式规则拦截（已开启拦截）：命中 {}", hits.join("、")),
      hits,
    }
  } else {
    StreamCheck {
      action: "warn".into(),
      note: format!(
        "流式规则提示（未开启拦截，不阻断）：命中 {}",
        hits.join("、")
      ),
      hits,
    }
  }
}

#[tauri::command]
pub fn agentos_gov_stream_check(app: AppHandle, text: String) -> Result<StreamCheck, String> {
  with_store(&app, |s| Ok(stream_check(&policy_get_in_store(s), &text)))
}

#[cfg(test)]
mod tests {
  use super::*;

  fn seed_goal(s: &Store, limit: f64, spent: f64) {
    s.conn
      .execute(
        "INSERT INTO goals VALUES('g1','目标','in','research','running',?1,?2,0)",
        params![limit, spent],
      )
      .unwrap();
  }

  #[test]
  fn gov_defaults_safe() {
    let p = GovPolicy::default();
    assert!(!p.stream_block_enabled && !p.advisor_enabled);
    assert_eq!(p.max_retries_cap, 2);
    let s = Store::open_memory().unwrap();
    assert!(!safety_get_in_store(&s).auto_switch);
  }

  #[test]
  fn gov_budget_estimate_and_gate() {
    let s = Store::open_memory().unwrap();
    seed_goal(&s, 5.0, 4.0);
    for i in 0..3 {
      s.conn
        .execute(
          "INSERT INTO task_nodes(id,goal_id,title,kind,prompt,provider_id,account_uuid,depends_on,status,retries,max_retries,output,cost)
           VALUES(?1,'g1','t','task','','','','[]','pending',0,2,'',0)",
          params![format!("n{i}")],
        )
        .unwrap();
    }
    let est = estimate_in_store(&s, "g1").unwrap();
    assert_eq!(est.estimated_remaining_calls, 3);
    assert_eq!(est.verdict, "warn");
    assert!(est.estimated);
    // 本批 2 次：4+2>5 硬门禁暂停
    assert!(!budget_gate_in_store(&s, "g1", 2).unwrap());
    let status: String = s
      .conn
      .query_row("SELECT status FROM goals WHERE id='g1'", [], |r| r.get(0))
      .unwrap();
    assert_eq!(status, "paused");
    // 本批 1 次：4+1<=5 放行
    assert!(budget_gate_in_store(&s, "g1", 1).unwrap());
  }

  #[test]
  fn gov_watchdog_marks_attention_no_retry() {
    let s = Store::open_memory().unwrap();
    seed_goal(&s, 0.0, 0.0);
    s.conn
      .execute(
        "INSERT INTO task_nodes(id,goal_id,title,kind,prompt,provider_id,account_uuid,depends_on,status,retries,max_retries,output,cost)
         VALUES('n1','g1','子题','task','','','','[]','running',2,2,'',0)",
        [],
      )
      .unwrap();
    s.conn.execute(
      "INSERT INTO agentos_settings VALUES('node_started:n1','1000')", []).unwrap();
    let hits = watchdog_scan_in_store(&s, 1000 + 901_000).unwrap();
    assert_eq!(hits.len(), 1);
    assert!(hits[0].note.contains("不自动重试"));
    let status: String = s
      .conn
      .query_row("SELECT status FROM task_nodes WHERE id='n1'", [], |r| r.get(0))
      .unwrap();
    assert_eq!(status, "awaiting_attention");
    // 未超时不误报
    assert!(watchdog_scan_in_store(&s, 2000).unwrap().is_empty());
  }

  #[test]
  fn gov_approve_batch_and_switch_gate() {
    let s = Store::open_memory().unwrap();
    seed_goal(&s, 0.0, 0.0);
    for id in ["a1", "a2"] {
      s.conn
        .execute(
          "INSERT INTO task_nodes(id,goal_id,title,kind,prompt,provider_id,account_uuid,depends_on,status,retries,max_retries,output,cost)
           VALUES(?1,'g1','确认','approval','','','','[]','awaiting_approval',0,2,'',0)",
          params![id],
        )
        .unwrap();
    }
    assert_eq!(approve_batch_in_store(&s, &["a1".into(), "a2".into(), "x".into()], true).unwrap(), 2);
    // 自动切号默认关 → 拦截并留痕
    let d = switch_decide_in_store(&s, "g1", "子题", "acc1", "acc2", "限额").unwrap();
    assert!(!d.allowed);
    crate::agentos::research::safety_set_in_store(
      &s,
      crate::agentos::research::SafetyDefaults { auto_approve: false, auto_switch: true },
    )
    .unwrap();
    let d = switch_decide_in_store(&s, "g1", "子题", "acc1", "acc2", "限额").unwrap();
    assert!(d.allowed);
    let events: i64 = s
      .conn
      .query_row(
        "SELECT COUNT(*) FROM events WHERE goal_id='g1' AND kind IN ('node.approved','account.switch_blocked','account.switched')",
        [],
        |r| r.get(0),
      )
      .unwrap();
    assert_eq!(events, 4);
  }

  #[test]
  fn gov_stream_warn_default_block_opt_in() {
    let mut p = GovPolicy {
      stream_keywords: vec!["密钥".into()],
      ..Default::default()
    };
    assert_eq!(stream_check(&p, "含密钥内容").action, "warn");
    p.stream_block_enabled = true;
    assert_eq!(stream_check(&p, "含密钥内容").action, "block");
    assert_eq!(stream_check(&p, "正常").action, "allow");
  }
}
