//! AgentOS 独立存储：agentos.db（与叠号 accounts 存储隔离）。
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::path::Path;

pub fn now_ms() -> i64 {
  std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .map(|d| d.as_millis() as i64)
    .unwrap_or(0)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Goal {
  pub id: String,
  pub title: String,
  pub input: String,
  pub template: String,
  pub status: String, // planned|running|paused|done|failed|cancelled
  pub budget_limit: f64,
  pub budget_spent: f64,
  pub created_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskNode {
  pub id: String,
  pub goal_id: String,
  pub title: String,
  pub kind: String, // task|approval|verify
  pub prompt: String,
  pub provider_id: String,
  pub account_uuid: String,
  pub depends_on: Vec<String>,
  pub status: String, // pending|ready|running|awaiting_approval|done|failed|cancelled
  pub retries: i64,
  pub max_retries: i64,
  pub output: String,
  pub cost: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Event {
  pub goal_id: String,
  pub seq: i64,
  pub kind: String,
  pub payload: String,
  pub created_at_ms: i64,
}

pub struct Store {
  pub conn: Connection,
}

impl Store {
  pub fn open(path: &Path) -> Result<Self, String> {
    if let Some(parent) = path.parent() {
      std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let conn = Connection::open(path).map_err(|e| e.to_string())?;
    let _ = conn.busy_timeout(std::time::Duration::from_secs(5));
    let store = Store { conn };
    store.migrate()?;
    Ok(store)
  }

  #[cfg(test)]
  pub fn open_memory() -> Result<Self, String> {
    let conn = Connection::open_in_memory().map_err(|e| e.to_string())?;
    let store = Store { conn };
    store.migrate()?;
    Ok(store)
  }

  fn migrate(&self) -> Result<(), String> {
    self
      .conn
      .execute_batch(
        "CREATE TABLE IF NOT EXISTS goals(
           id TEXT PRIMARY KEY, title TEXT, input TEXT, template TEXT,
           status TEXT, budget_limit REAL, budget_spent REAL, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS task_nodes(
           id TEXT PRIMARY KEY, goal_id TEXT, title TEXT, kind TEXT, prompt TEXT,
           provider_id TEXT, account_uuid TEXT, depends_on TEXT, status TEXT,
           retries INTEGER, max_retries INTEGER, output TEXT, cost REAL);
         CREATE TABLE IF NOT EXISTS events(
           goal_id TEXT, seq INTEGER, kind TEXT, payload TEXT, created_at_ms INTEGER,
           PRIMARY KEY(goal_id, seq));
         CREATE TABLE IF NOT EXISTS artifacts(
           id TEXT PRIMARY KEY, goal_id TEXT, node_id TEXT, name TEXT,
           content TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS kb_docs(
           id TEXT PRIMARY KEY, collection TEXT, name TEXT, content TEXT,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS kb_chunks(
           id TEXT PRIMARY KEY, doc_id TEXT, idx INTEGER, text TEXT, terms TEXT);
         CREATE TABLE IF NOT EXISTS schedules(
           id TEXT PRIMARY KEY, name TEXT, cron TEXT, template TEXT, input TEXT,
           enabled INTEGER, last_run_ms INTEGER, next_run_ms INTEGER,
           missed_policy TEXT);
         CREATE TABLE IF NOT EXISTS agentos_settings(
           key TEXT PRIMARY KEY, value TEXT);
         CREATE TABLE IF NOT EXISTS kb_vectors(
           chunk_id TEXT PRIMARY KEY, model TEXT, vector TEXT);
         CREATE TABLE IF NOT EXISTS canvas_projects(
           id TEXT PRIMARY KEY, title TEXT, template TEXT,
           budget_limit REAL, budget_spent REAL, viewport TEXT,
           created_at_ms INTEGER, updated_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS canvas_nodes(
           id TEXT PRIMARY KEY, project_id TEXT, kind TEXT, title TEXT,
           prompt TEXT, x REAL, y REAL, status TEXT, output TEXT,
           candidates TEXT, selected INTEGER, provider_id TEXT,
           account_uuid TEXT, retries INTEGER, max_retries INTEGER,
           cost REAL, config TEXT);
         CREATE TABLE IF NOT EXISTS canvas_edges(
           id TEXT PRIMARY KEY, project_id TEXT, from_id TEXT, to_id TEXT);
         CREATE TABLE IF NOT EXISTS canvas_runs(
           id TEXT PRIMARY KEY, project_id TEXT, status TEXT,
           started_at_ms INTEGER, finished_at_ms INTEGER, note TEXT);
         CREATE TABLE IF NOT EXISTS canvas_materials(
           id TEXT PRIMARY KEY, project_id TEXT, node_id TEXT, kind TEXT,
           name TEXT, content TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS account_pool(
           id TEXT PRIMARY KEY, provider_id TEXT, account_uuid TEXT, label TEXT,
           enabled INTEGER, fail_count INTEGER, cooldown_until_ms INTEGER,
           last_ok_ms INTEGER, last_fail_ms INTEGER, note TEXT);
         CREATE TABLE IF NOT EXISTS memories(
           id TEXT PRIMARY KEY, scope TEXT, title TEXT, content TEXT,
           source_goal_id TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS tool_audit(
           id TEXT PRIMARY KEY, tool TEXT, args TEXT, ok INTEGER, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS canvas_snapshots(
           id TEXT PRIMARY KEY, project_id TEXT, label TEXT, graph_json TEXT,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS eval_runs(
        id TEXT PRIMARY KEY, prompt TEXT NOT NULL, required TEXT NOT NULL,
        results TEXT NOT NULL, created_at_ms INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS trigger_logs(
           id TEXT PRIMARY KEY, source TEXT, detail TEXT, ok INTEGER, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mcp_servers(
           id TEXT PRIMARY KEY, name TEXT, url TEXT, tools_json TEXT,
           credential_ref TEXT, enabled INTEGER, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS credentials(
           id TEXT PRIMARY KEY, name TEXT UNIQUE, kind TEXT,
           ciphertext TEXT, created_at_ms INTEGER, updated_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS schedule_runs(
           id TEXT PRIMARY KEY, schedule_id TEXT, goal_id TEXT,
           scheduled_for_ms INTEGER, status TEXT, detail TEXT,
           created_at_ms INTEGER, finished_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS node_traces(
           id TEXT PRIMARY KEY, scope TEXT, owner_id TEXT, node_id TEXT,
           node_title TEXT, kind TEXT, status TEXT, started_at_ms INTEGER,
           finished_at_ms INTEGER, duration_ms INTEGER, input_summary TEXT,
           output_summary TEXT, retries INTEGER, error TEXT);
         CREATE TABLE IF NOT EXISTS a2a_agents(
           id TEXT PRIMARY KEY, name TEXT, url TEXT, card_json TEXT,
           credential_ref TEXT, enabled INTEGER, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS eval_datasets(
           id TEXT PRIMARY KEY, name TEXT, description TEXT,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS eval_items(
           id TEXT PRIMARY KEY, dataset_id TEXT, input TEXT, expected TEXT,
           assertions_json TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS eval_dataset_runs(
           id TEXT PRIMARY KEY, dataset_id TEXT, label TEXT,
           results_json TEXT, pass_rate REAL, avg_score REAL,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS skills(
           id TEXT PRIMARY KEY, name TEXT UNIQUE, description TEXT,
           body TEXT, version INTEGER, enabled INTEGER,
           created_at_ms INTEGER, updated_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS skill_versions(
           id TEXT PRIMARY KEY, skill_id TEXT, version INTEGER, body TEXT,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS context_compactions(
           id TEXT PRIMARY KEY, goal_id TEXT, summary TEXT, context TEXT,
           original_chars INTEGER, context_chars INTEGER,
           folded_nodes INTEGER, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS elicitations(
           id TEXT PRIMARY KEY, server_id TEXT, tool TEXT, arguments_json TEXT,
           requests_json TEXT, request_state TEXT, status TEXT, round INTEGER,
           result_text TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS claim_checks(
           id TEXT PRIMARY KEY, scope TEXT, owner_id TEXT, name TEXT,
           sha256 TEXT, bytes INTEGER, chars INTEGER, preview TEXT,
           status TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS approval_gates(
           id TEXT PRIMARY KEY, goal_id TEXT, title TEXT, plan_text TEXT,
           plan_hash TEXT, status TEXT, escalate_to TEXT,
           expires_at_ms INTEGER, decided_by TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS idempotency_keys(
           key TEXT PRIMARY KEY, scope TEXT, result_text TEXT,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS rubric_evals(
           id TEXT PRIMARY KEY, goal_id TEXT, node_id TEXT,
           iteration INTEGER, total REAL, action TEXT,
           details_json TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS flow_labels(
           id TEXT PRIMARY KEY, goal_id TEXT, source TEXT, origin TEXT,
           sensitivity TEXT, preview TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS todos(
           id TEXT PRIMARY KEY, goal_id TEXT, title TEXT, status TEXT,
           node_id TEXT, created_at_ms INTEGER, done_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS human_feedback(
           id TEXT PRIMARY KEY, goal_id TEXT, node_id TEXT, text TEXT,
           outcome TEXT, lesson TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS watchdog_alerts(
           id TEXT PRIMARY KEY, goal_id TEXT, kind TEXT, severity TEXT,
           detail TEXT, fingerprint TEXT, status TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS token_usage(
           id TEXT PRIMARY KEY, goal_id TEXT, node_id TEXT,
           prompt_tokens INTEGER, reply_tokens INTEGER, cost REAL,
           cache_hit INTEGER, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS prompt_cache(
           goal_id TEXT, prefix_hash TEXT, prefix_chars INTEGER,
           hits INTEGER, misses INTEGER, saved_tokens INTEGER,
           updated_at_ms INTEGER, PRIMARY KEY(goal_id, prefix_hash));
         CREATE TABLE IF NOT EXISTS goal_checkpoints(
           id TEXT PRIMARY KEY, goal_id TEXT, label TEXT,
           snapshot_json TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS verifier_runs(
           id TEXT PRIMARY KEY, goal_id TEXT, node_id TEXT, stage TEXT,
           passed INTEGER, detail TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS injection_scans(
           id TEXT PRIMARY KEY, goal_id TEXT, stage TEXT, score INTEGER,
           action TEXT, detail TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS experiment_records(
           id TEXT PRIMARY KEY, goal_id TEXT, node_id TEXT, arm TEXT,
           score REAL, passed INTEGER, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS hook_log(
           id TEXT PRIMARY KEY, goal_id TEXT, rule_name TEXT,
           event_kind TEXT, action TEXT, detail TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS trajectory_scores(
           id TEXT PRIMARY KEY, goal_id TEXT, score REAL, grade TEXT,
           sampled INTEGER, detail_json TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS grounding_checks(
           id TEXT PRIMARY KEY, goal_id TEXT, node_id TEXT, coverage REAL,
           action TEXT, detail TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS tool_guard_log(
           id TEXT PRIMARY KEY, tool TEXT, action TEXT, detail TEXT,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS memory_meta(
           id TEXT PRIMARY KEY, use_count INTEGER, last_used_ms INTEGER,
           archived INTEGER, note TEXT);
         CREATE TABLE IF NOT EXISTS judge_pairs(
           id TEXT PRIMARY KEY, goal_id TEXT, node_id TEXT,
           baseline_score REAL, variant_score REAL, winner TEXT,
           judge_hash TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS retention_log(
           id TEXT PRIMARY KEY, action TEXT, detail TEXT,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS regression_snapshots(
           id TEXT PRIMARY KEY, avg_score REAL, samples INTEGER,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS tool_scope_grants(
           id TEXT PRIMARY KEY, tool_prefix TEXT, reason TEXT,
           expires_at_ms INTEGER, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS eval_item_meta(
           item_id TEXT PRIMARY KEY, partition TEXT,
           frozen_hash TEXT, frozen_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS eval_frozen_sets(
           id TEXT PRIMARY KEY, dataset_id TEXT, partition TEXT,
           label TEXT, set_hash TEXT, item_count INTEGER,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS trajectory_snapshots(
           id TEXT PRIMARY KEY, goal_id TEXT, label TEXT,
           signature_json TEXT, sig_hash TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS dispatch_usage(
           goal_id TEXT, node_id TEXT, steps INTEGER,
           updated_at_ms INTEGER, PRIMARY KEY(goal_id, node_id));
         CREATE TABLE IF NOT EXISTS mcp_tool_pins(
           server_id TEXT, tool_name TEXT, def_hash TEXT,
           status TEXT, note TEXT, updated_at_ms INTEGER,
           PRIMARY KEY(server_id, tool_name));
         CREATE TABLE IF NOT EXISTS review_queue(
           id TEXT PRIMARY KEY, goal_id TEXT, source TEXT,
           subject TEXT, detail TEXT, score REAL, status TEXT,
           label TEXT, dedup_key TEXT UNIQUE,
           created_at_ms INTEGER, resolved_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS drift_baselines(
           id TEXT PRIMARY KEY, label TEXT,
           distribution_json TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS judge_calibration(
           id TEXT PRIMARY KEY, goal_id TEXT, label TEXT,
           human_winner TEXT, judge_winner TEXT,
           human_score REAL, judge_score REAL,
           judge_hash TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS delegation_records(
           id TEXT PRIMARY KEY, goal_id TEXT, parent_agent TEXT,
           child_agent TEXT, parent_scopes TEXT, task_scopes TEXT,
           requested_scopes TEXT, granted_scopes TEXT, status TEXT,
           detail TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS agent_identities(
           id TEXT PRIMARY KEY, kind TEXT, name TEXT, owner TEXT,
           tools TEXT, credential_ref TEXT, expires_at_ms INTEGER,
           note TEXT, source TEXT, created_at_ms INTEGER,
           updated_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS stratified_samples(
           id TEXT PRIMARY KEY, goal_id TEXT, stratum TEXT,
           rate_percent REAL, bucket INTEGER, sampled INTEGER,
           reason TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS input_drift_baselines(
           id TEXT PRIMARY KEY, label TEXT,
           distribution_json TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS transcript_messages(
           id TEXT PRIMARY KEY, goal_id TEXT, node_id TEXT, role TEXT,
           seq INTEGER, version INTEGER, content TEXT,
           content_hash TEXT, prev_hash TEXT, created_at_ms INTEGER,
           updated_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS approval_decisions(
           gate_id TEXT PRIMARY KEY, decided_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS credential_meta(
           name TEXT PRIMARY KEY, last_used_ms INTEGER,
           rotate_hours INTEGER, owner TEXT, note TEXT,
           snoozed_until_ms INTEGER);
         CREATE TABLE IF NOT EXISTS memory_provenance(
           memory_id TEXT PRIMARY KEY, source TEXT, trust TEXT,
           status TEXT, reason TEXT, created_at_ms INTEGER,
           reviewed_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS credential_use_log(
           id TEXT PRIMARY KEY, name TEXT, used_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS policy_exceptions(
           id TEXT PRIMARY KEY, policy_name TEXT, scope TEXT,
           owner TEXT, reason TEXT, expires_at_ms INTEGER,
           revoked INTEGER, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS intent_bindings(
           id TEXT PRIMARY KEY, goal_id TEXT, intent TEXT,
           allowed_tools TEXT, status TEXT, expires_at_ms INTEGER,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS incident_acks(
           source_key TEXT PRIMARY KEY, acked_by TEXT,
           acked_at_ms INTEGER, note TEXT);
         CREATE TABLE IF NOT EXISTS memory_epistemic(
           memory_id TEXT PRIMARY KEY, label TEXT, reason TEXT,
           updated_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS tool_param_contracts(
           tool TEXT PRIMARY KEY, contract_json TEXT,
           updated_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS redteam_runs(
           id TEXT PRIMARY KEY, total INTEGER, passed INTEGER,
           hit_rate REAL, results_json TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS trust_ceiling_records(
           id TEXT PRIMARY KEY, parent_agent TEXT, child_agent TEXT,
           parent_score INTEGER, child_score INTEGER,
           effective_score INTEGER, status TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS siem_exports(
           id TEXT PRIMARY KEY, event_count INTEGER, export_hash TEXT,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS approval_replay_log(
           gate_id TEXT PRIMARY KEY, reminded_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS compat_entries(
           id TEXT PRIMARY KEY, kind TEXT, name TEXT, version TEXT,
           compat_range TEXT, breaking INTEGER, note TEXT,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS skill_access_grants(
           id TEXT PRIMARY KEY, goal_id TEXT, skill_name TEXT,
           max_version INTEGER, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS fork_log(
           id TEXT PRIMARY KEY, source_goal_id TEXT, new_goal_id TEXT,
           checkpoint_label TEXT, node_count INTEGER,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS risk_entries(
           id TEXT PRIMARY KEY, title TEXT, severity TEXT,
           policy_key TEXT, control TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS declaration_holds(
           id TEXT PRIMARY KEY, goal_id TEXT, node_id TEXT,
           output TEXT, cost REAL, status TEXT,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS memory_promotions(
           id TEXT PRIMARY KEY, claim TEXT, scope TEXT, sources TEXT,
           evidence TEXT, receipt TEXT, status TEXT,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS compaction_pins(
           id TEXT PRIMARY KEY, goal_id TEXT, label TEXT,
           content TEXT, tokens INTEGER, cycles INTEGER,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS escalation_precedents(
           id TEXT PRIMARY KEY, keywords TEXT, decision TEXT,
           reason TEXT, applied INTEGER, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS file_content_scans(
           id TEXT PRIMARY KEY, source TEXT, categories TEXT,
           action TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS provenance_credentials(
           id TEXT PRIMARY KEY, goal_id TEXT, node_id TEXT,
           title TEXT, content_hash TEXT, model TEXT, source TEXT,
           confidence INTEGER, manifest_json TEXT,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS iteration_checkpoints(
           id TEXT PRIMARY KEY, goal_id TEXT, node_id TEXT,
           checkpoint_id TEXT, seq_no INTEGER, snapshot_hash TEXT,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS memory_spaces(
           id TEXT PRIMARY KEY, name TEXT, owner_goal_id TEXT,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS memory_space_grants(
           id TEXT PRIMARY KEY, space_id TEXT, goal_id TEXT,
           access TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS board_messages(
           id TEXT PRIMARY KEY, goal_id TEXT, author TEXT,
           content TEXT, on_topic INTEGER, status TEXT,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS time_window_policies(
           id TEXT PRIMARY KEY, policy_key TEXT, start_min INTEGER,
           end_min INTEGER, days INTEGER, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS governance_exports(
           id TEXT PRIMARY KEY, report_hash TEXT,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS failure_clusters(
           id TEXT PRIMARY KEY, signature TEXT, label TEXT,
           occurrences INTEGER, first_seen_ms INTEGER,
           last_seen_ms INTEGER, status TEXT);
         CREATE TABLE IF NOT EXISTS policy_conflict_scans(
           id TEXT PRIMARY KEY, findings INTEGER,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS deferred_jobs(
           id TEXT PRIMARY KEY, goal_id TEXT, title TEXT,
           est_cost REAL, savings REAL, status TEXT,
           run_after_ms INTEGER, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS audit_trace_links(
           id TEXT PRIMARY KEY, guard_id TEXT, goal_id TEXT,
           node_id TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS context_packages(
           id TEXT PRIMARY KEY, goal_id TEXT, direction TEXT,
           hash TEXT, items INTEGER, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS semantic_intent_scans(
           id TEXT PRIMARY KEY, tool TEXT, intents TEXT,
           action TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS coded_functions(
           id TEXT PRIMARY KEY, name TEXT UNIQUE, language TEXT,
           signature TEXT, body TEXT, description TEXT,
           body_hash TEXT, enabled INTEGER, updated_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS coded_function_calls(
           id TEXT PRIMARY KEY, name TEXT, status TEXT,
           detail TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS memory_summaries(
           id TEXT PRIMARY KEY, memory_id TEXT, scope TEXT,
           orig_chars INTEGER, summary_chars INTEGER,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS guardrail_timeline_exports(
           id TEXT PRIMARY KEY, goal_id TEXT, report_hash TEXT,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS trace_evals(
           id TEXT PRIMARY KEY, goal_id TEXT, score REAL,
           outcome TEXT, total INTEGER, failed INTEGER,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cost_efficiency_reports(
           id TEXT PRIMARY KEY, goal_id TEXT, score REAL,
           actual_cost REAL, outcome REAL, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS stateful_guard_scans(
           id TEXT PRIMARY KEY, tool TEXT, risk INTEGER,
           action TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS model_route_recs(
           id TEXT PRIMARY KEY, goal_id TEXT, node_id TEXT,
           tier TEXT, complexity INTEGER, est_cost REAL,
           savings REAL, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS tool_stashes(
           id TEXT PRIMARY KEY, tool TEXT, artifact_id TEXT,
           orig_chars INTEGER, preview_chars INTEGER,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS prompt_versions(
           hash TEXT PRIMARY KEY, label TEXT, nodes INTEGER,
           done INTEGER, failed INTEGER, avg_cost REAL,
           first_seen_ms INTEGER, last_seen_ms INTEGER);
         CREATE TABLE IF NOT EXISTS failure_impact_reports(
           id TEXT PRIMARY KEY, goal_id TEXT, roots INTEGER,
           impacted INTEGER, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS gateway_budget_events(
           id TEXT PRIMARY KEY, provider TEXT, spent REAL,
           limit_usd REAL, action TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS derived_copy_scans(
           id TEXT PRIMARY KEY, scanned INTEGER, flagged INTEGER,
           redacted INTEGER, pruned INTEGER, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cost_alerts(
           id TEXT PRIMARY KEY, window_hours INTEGER, spent REAL,
           threshold REAL, level TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS guardrail_coverage_applies(
           id TEXT PRIMARY KEY, enabled_count INTEGER,
           total INTEGER, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS skill_scans(
           id TEXT PRIMARY KEY, skill_name TEXT, score INTEGER,
           categories TEXT, quarantined INTEGER,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS decisions(
           id TEXT PRIMARY KEY, goal_id TEXT, title TEXT,
           decision TEXT, rationale TEXT, alternatives TEXT,
           status TEXT, supersedes TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS anomaly_alerts(
           id TEXT PRIMARY KEY, goal_id TEXT, kind TEXT, score INTEGER,
           detail TEXT, fingerprint TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS policy_versions(
           id TEXT PRIMARY KEY, version_hash TEXT, changed_by TEXT,
           change_note TEXT, snapshot TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS model_validations(
           id TEXT PRIMARY KEY, model_name TEXT, provider TEXT,
           checks TEXT, passed INTEGER, in_pool INTEGER,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS relay_legs(
           id TEXT PRIMARY KEY, goal_id TEXT, leg INTEGER, summary TEXT,
           score REAL, is_best INTEGER, status TEXT,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS watermark_registry(
           id TEXT PRIMARY KEY, artifact_id TEXT, provider TEXT,
           watermark_supported INTEGER, label TEXT, region TEXT,
           compliant INTEGER, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS subagent_threads(
           id TEXT PRIMARY KEY, goal_id TEXT, title TEXT, assignee TEXT,
           status TEXT, followups INTEGER, last_report TEXT,
           created_at_ms INTEGER, updated_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS improvement_items(
           id TEXT PRIMARY KEY, source TEXT, title TEXT, detail TEXT,
           priority INTEGER, status TEXT, change_ref TEXT,
           retest_result TEXT, created_at_ms INTEGER,
           updated_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS outcome_evals(
           id TEXT PRIMARY KEY, artifact_id TEXT, criteria TEXT,
           passed INTEGER, fixes TEXT, round INTEGER,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS model_deprecations(
           id TEXT PRIMARY KEY, model_name TEXT, provider TEXT,
           replacement TEXT, retire_at_ms INTEGER,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS team_wait_reports(
           id TEXT PRIMARY KEY, goal_id TEXT, wait_ms INTEGER,
           work_ms INTEGER, retries INTEGER, revision_percent INTEGER,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS agent_scope_registry(
           agent_id TEXT PRIMARY KEY, actor_kind TEXT, scopes TEXT,
           owner TEXT, updated_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS identity_audit_log(
           id TEXT PRIMARY KEY, agent_id TEXT, actor_kind TEXT,
           action TEXT, scope TEXT, allowed INTEGER,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS redteam_schedule_runs(
           id TEXT PRIMARY KEY, total INTEGER, hit INTEGER,
           hit_rate REAL, delta_percent REAL, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS reviewer_heartbeats(
           id TEXT PRIMARY KEY, reachable INTEGER, detail TEXT,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS full_cost_snapshots(
           id TEXT PRIMARY KEY, session_total REAL, monthly_total REAL,
           level TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS skill_workflow_bindings(
           skill_name TEXT PRIMARY KEY, workflow_name TEXT,
           triggers TEXT, steps TEXT, runs INTEGER,
           updated_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS failure_insights(
           insight_id TEXT PRIMARY KEY, name TEXT,
           current_count INTEGER, prev_count INTEGER, trend TEXT,
           change_ref TEXT, updated_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sandbox_boundaries(
           agent_id TEXT PRIMARY KEY, allowed_paths TEXT,
           allowed_hosts TEXT, allowed_tools TEXT,
           updated_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sandbox_violations(
           id TEXT PRIMARY KEY, agent_id TEXT, tool TEXT, reason TEXT,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS service_suspensions(
           service TEXT PRIMARY KEY, kind TEXT, suspended INTEGER,
           reason TEXT, updated_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS rule_conflict_checks(
           id TEXT PRIMARY KEY, rule_count INTEGER, issue_count INTEGER,
           issues TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS event_gov_workflows(
           name TEXT PRIMARY KEY, trigger_kind TEXT, pattern TEXT,
           steps TEXT, runs INTEGER, stops INTEGER,
           updated_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS event_gov_runs(
           id TEXT PRIMARY KEY, workflow TEXT, trigger_kind TEXT,
           payload TEXT, status TEXT, detail TEXT,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS memory_rbac_spaces(
           space TEXT PRIMARY KEY, kind TEXT, owner TEXT,
           updated_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS memory_rbac_grants(
           space TEXT, principal TEXT, role TEXT,
           updated_at_ms INTEGER, PRIMARY KEY(space, principal));
         CREATE TABLE IF NOT EXISTS memory_rbac_audit(
           id TEXT PRIMARY KEY, space TEXT, principal TEXT, op TEXT,
           allowed INTEGER, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ops_incident_reports(
           id TEXT PRIMARY KEY, severity TEXT, summary TEXT,
           report TEXT, channel TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS guardrail_scopes(
           name TEXT PRIMARY KEY, category TEXT, scope TEXT,
           updated_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS tool_l7_policies(
           tool TEXT PRIMARY KEY, deny_params TEXT,
           allowed_domains TEXT, rate_per_minute INTEGER,
           updated_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS tool_l7_calls(
           id TEXT PRIMARY KEY, tool TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS audit_trace_contexts(
           id TEXT PRIMARY KEY, guard_id TEXT, confidence TEXT,
           context_count INTEGER, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS token_attr_scans(
           id TEXT PRIMARY KEY, total_tokens INTEGER, top_node TEXT,
           top_share INTEGER, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS policy_dryruns(
           name TEXT PRIMARY KEY, tool_pattern TEXT,
           deny_keywords TEXT, mode TEXT, would_block INTEGER,
           scanned INTEGER, updated_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS deviation_scans(
           id TEXT PRIMARY KEY, goal_title TEXT, failures INTEGER,
           detail TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mcp_domain_servers(
           server TEXT PRIMARY KEY, domain TEXT,
           updated_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mcp_domain_grants(
           domain TEXT, principal TEXT, perms TEXT,
           updated_at_ms INTEGER, PRIMARY KEY(domain, principal));
         CREATE TABLE IF NOT EXISTS guardrail_evalpoints(
           name TEXT PRIMARY KEY, category TEXT, point TEXT,
           updated_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS memory_forget_verifications(
           id TEXT PRIMARY KEY, memory_ref TEXT, title TEXT,
           mem_remaining INTEGER, kb_remaining INTEGER,
           chunk_hits INTEGER, complete INTEGER, detail TEXT,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS incident_closures(
           id TEXT PRIMARY KEY, goal_id TEXT, keyword TEXT,
           watchdog_closed INTEGER, trigger_fails INTEGER,
           ops_reports INTEGER, failed_traces INTEGER,
           detail TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS session_evals(
           id TEXT PRIMARY KEY, goal_id TEXT, goal_title TEXT,
           score REAL, baseline REAL, delta REAL, verdict TEXT,
           detail TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS app_packages(
           name TEXT PRIMARY KEY, version TEXT, agent TEXT,
           collections TEXT, room TEXT, manifest TEXT,
           status TEXT, updated_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS guardrail_latency_samples(
           id TEXT PRIMARY KEY, guardrail TEXT, provider TEXT,
           latency_ms INTEGER, timed_out INTEGER,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS semantic_policies(
           name TEXT PRIMARY KEY, intent_tags TEXT,
           context_conds TEXT, tool_pattern TEXT, effect TEXT,
           hits INTEGER, updated_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS guardrail_effects(
           name TEXT PRIMARY KEY, effect TEXT, keywords TEXT,
           applies INTEGER, updated_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS intent_declarations(
           scope TEXT PRIMARY KEY, declared_tags TEXT,
           checks INTEGER, mismatches INTEGER,
           updated_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS guardrail_cost_entries(
           id TEXT PRIMARY KEY, guardrail TEXT, cost_usd REAL,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS eval_deploy_gates(
           name TEXT PRIMARY KEY, candidate TEXT,
           baseline_score REAL, candidate_score REAL,
           samples INTEGER, verdict TEXT, reasons TEXT,
           updated_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS activity_coverages(
           name TEXT, category TEXT, activity TEXT,
           updated_at_ms INTEGER, PRIMARY KEY(name, activity));
         CREATE TABLE IF NOT EXISTS audit_hash_chain(
           seq INTEGER PRIMARY KEY, payload TEXT, prev_hash TEXT,
           hash TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS wait_rework_scans(
           id TEXT PRIMARY KEY, goal_id TEXT, goal_title TEXT,
           wait_ms INTEGER, rework_ms INTEGER, total_ms INTEGER,
           retries INTEGER, failed INTEGER, detail TEXT,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS measurement_plans(
           name TEXT PRIMARY KEY, expected INTEGER, actual INTEGER,
           missing_fields TEXT, updated_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS refusal_templates(
           name TEXT PRIMARY KEY, body TEXT, renders INTEGER,
           updated_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS tenant_read_grants(
           tenant TEXT, scope TEXT, updated_at_ms INTEGER,
           PRIMARY KEY(tenant, scope));
         CREATE TABLE IF NOT EXISTS tenant_read_attempts(
           id TEXT PRIMARY KEY, tenant TEXT, resource TEXT,
           owner TEXT, verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS agent_registry_entries(
           name TEXT PRIMARY KEY, owner TEXT,
           last_active_ms INTEGER, updated_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS agent_risk_levels(
           agent TEXT PRIMARY KEY, failures INTEGER, denials INTEGER,
           anomalies INTEGER, ownerless INTEGER, score INTEGER,
           level TEXT, updated_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS trace_outcomes(
           trace_ref TEXT PRIMARY KEY, outcome TEXT, score REAL,
           note TEXT, updated_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS determinism_marks(
           node_ref TEXT PRIMARY KEY, mode TEXT, executor TEXT,
           updated_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS parallel_analyses(
           id TEXT PRIMARY KEY, name TEXT, actions INTEGER,
           serial_ms INTEGER, parallel_ms INTEGER, saved_ms INTEGER,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS memory_versions(
           id TEXT PRIMARY KEY, memory_id TEXT, title TEXT,
           content TEXT, version INTEGER, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS compliance_evidence(
           framework TEXT PRIMARY KEY, required_items TEXT,
           provided_items TEXT, updated_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS shared_memory_access(
           id TEXT PRIMARY KEY, agent TEXT, memory_ref TEXT,
           owner TEXT, op TEXT, flag TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS blind_outcome_evals(
           id TEXT PRIMARY KEY, goal_ref TEXT, criteria TEXT,
           artifact_ref TEXT, score REAL, threshold REAL,
           round INTEGER, max_rounds INTEGER, verdict TEXT,
           saw_conversation INTEGER, fixes TEXT,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS boundary_checks(
           id TEXT PRIMARY KEY, tool TEXT, deterministic TEXT,
           supply_chain TEXT, semantic TEXT, final_verdict TEXT,
           reason TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS lineage_entries(
           id TEXT PRIMARY KEY, source TEXT, trust TEXT,
           derived_from TEXT, mutation TEXT, intent_ref TEXT,
           risk TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS coverage_entries(
           platform TEXT PRIMARY KEY, registered TEXT,
           governed TEXT, updated_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS gateway_grants(
           subject TEXT, resource TEXT, action TEXT,
           updated_at_ms INTEGER,
           PRIMARY KEY(subject, resource, action));
         CREATE TABLE IF NOT EXISTS gateway_attempts(
           id TEXT PRIMARY KEY, subject TEXT, resource TEXT,
           action TEXT, combo TEXT, verdict TEXT,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS interaction_costs(
           id TEXT PRIMARY KEY, agent TEXT, channel TEXT,
           interaction TEXT, cost_cents INTEGER,
           value_cents INTEGER, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS capability_catalog(
           name TEXT PRIMARY KEY, kind TEXT, tags TEXT,
           updated_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS reuse_plans(
           id TEXT PRIMARY KEY, needs TEXT, matched TEXT,
           missing TEXT, percent REAL, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS meter_usage(
           meter TEXT PRIMARY KEY, used INTEGER, quota INTEGER,
           updated_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS failmode_entries(
           guardrail TEXT PRIMARY KEY, on_error TEXT,
           on_timeout TEXT, reviewer_unreachable TEXT,
           review_enabled INTEGER, updated_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS version_observations(
           agent TEXT, version TEXT, prompt_version TEXT,
           runs INTEGER, failures INTEGER, cost_cents INTEGER,
           updated_at_ms INTEGER,
           PRIMARY KEY(agent, version, prompt_version));
         CREATE TABLE IF NOT EXISTS skill_curation(
           name TEXT PRIMARY KEY, uses INTEGER, idle_days INTEGER,
           status TEXT, updated_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS skill_disclosure(
           name TEXT PRIMARY KEY, desc_chars INTEGER,
           full_chars INTEGER, sessions INTEGER, loads INTEGER,
           saved_chars INTEGER, updated_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS portable_context(
           name TEXT PRIMARY KEY, kind TEXT,
           contains_private INTEGER, verdict TEXT,
           updated_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS import_previews(
           id TEXT PRIMARY KEY, source TEXT, items INTEGER,
           conflicts INTEGER, previewed INTEGER, decision TEXT,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS memory_layers(
           id TEXT PRIMARY KEY, layer TEXT, topic TEXT, claim TEXT,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS arch_memory(
           id TEXT PRIMARY KEY, claim TEXT, evidence_level TEXT,
           source_ref TEXT, drift TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS taint_flows(
           id TEXT PRIMARY KEY, data_ref TEXT, origin TEXT,
           taint TEXT, sink TEXT, verdict TEXT,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS verdict_annotations(
           id TEXT PRIMARY KEY, tool TEXT, primitive TEXT,
           resource_label TEXT, tiers TEXT, final_verdict TEXT,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS code_approvals(
           id TEXT PRIMARY KEY, supervisor TEXT, code_summary TEXT,
           approver TEXT, decision TEXT, per_call INTEGER,
           ran INTEGER, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS job_queue(
           id TEXT PRIMARY KEY, title TEXT, priority INTEGER,
           budget_tokens INTEGER, used_tokens INTEGER,
           iterations INTEGER, max_iterations INTEGER, status TEXT,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS step_reliability(
           id TEXT PRIMARY KEY, name TEXT, steps INTEGER,
           per_step REAL, overall REAL, verified_steps INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS click_staleness(
           id TEXT PRIMARY KEY, page TEXT,
           planned_after_ms INTEGER, settled INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS grounding_modes(
           id TEXT PRIMARY KEY, target TEXT, kind TEXT, mode TEXT,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS dom_injections(
           id TEXT PRIMARY KEY, source TEXT, kind TEXT,
           followed INTEGER, verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS session_isolation(
           name TEXT PRIMARY KEY, mode TEXT,
           credential_scope TEXT, verdict TEXT,
           updated_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS postconditions(
           id TEXT PRIMARY KEY, workflow TEXT, condition TEXT,
           checked INTEGER, passed INTEGER, verdict TEXT,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS answer_freshness(
           id TEXT PRIMARY KEY, answer_ref TEXT,
           current_chunks INTEGER, stale_chunks INTEGER,
           unknown_chunks INTEGER, rate REAL, coverage REAL,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sync_fingerprints(
           doc_id TEXT PRIMARY KEY, hash TEXT, chunks INTEGER,
           state TEXT, updated_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS live_data_routes(
           name TEXT PRIMARY KEY, change_interval_min INTEGER,
           stale_cost TEXT, route TEXT, updated_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS update_latencies(
           id TEXT PRIMARY KEY, source TEXT, validate_ms INTEGER,
           chunk_ms INTEGER, embed_ms INTEGER, index_ms INTEGER,
           total_ms INTEGER, bottleneck TEXT,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS voice_turns(
           id TEXT PRIMARY KEY, turn_ref TEXT, turn_ms INTEGER,
           stt_ms INTEGER, llm_ms INTEGER, tts_ms INTEGER,
           transport_ms INTEGER, total_ms INTEGER, grade TEXT,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS interruptions(
           id TEXT PRIMARY KEY, turn_ref TEXT, stopped INTEGER,
           truncated INTEGER, verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS turn_detection(
           name TEXT PRIMARY KEY, silence_ms INTEGER,
           false_cutoff_rate REAL, verdict TEXT,
           updated_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS silence_events(
           id TEXT PRIMARY KEY, turn_ref TEXT, silence_ms INTEGER,
           strategy TEXT, verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS trigger_inbox(
           source TEXT, event_id TEXT, kind TEXT, status TEXT,
           created_at_ms INTEGER, PRIMARY KEY(source, event_id));
         CREATE TABLE IF NOT EXISTS absence_checks(
           id TEXT PRIMARY KEY, name TEXT, expected_ms INTEGER,
           grace_ms INTEGER, ran INTEGER, verdict TEXT,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS notify_decisions(
           id TEXT PRIMARY KEY, topic TEXT, urgency TEXT,
           decision TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS briefings(
           id TEXT PRIMARY KEY, priorities INTEGER,
           conflicts INTEGER, urgent INTEGER, verdict TEXT,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS background_tasks(
           id TEXT PRIMARY KEY, task TEXT, status TEXT,
           progress INTEGER, critical INTEGER, confirmed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS retry_classifications(
           id TEXT PRIMARY KEY, operation TEXT, kind TEXT,
           has_key INTEGER, verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS grader_audits(
           id TEXT PRIMARY KEY, suite TEXT, checked INTEGER,
           false_rejects INTEGER, rate REAL, verdict TEXT,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS noise_floors(
           id TEXT PRIMARY KEY, suite TEXT, delta_pp REAL,
           noise_pp REAL, verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS harness_pairs(
           id TEXT PRIMARY KEY, model TEXT, harness_a TEXT,
           harness_b TEXT, score_a REAL, score_b REAL,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS contamination_probes(
           id TEXT PRIMARY KEY, suite TEXT, probes INTEGER,
           hits INTEGER, canary INTEGER, verdict TEXT,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS seed_scans(
           id TEXT PRIMARY KEY, suite TEXT, seeds INTEGER,
           flips INTEGER, total INTEGER, rate REAL, verdict TEXT,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS kappa_records(
           id TEXT PRIMARY KEY, task TEXT, kappa REAL,
           raters INTEGER, verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS pilot_overlaps(
           id TEXT PRIMARY KEY, task TEXT, pilot_items INTEGER,
           annotators INTEGER, verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS adjudications(
           id TEXT PRIMARY KEY, task TEXT, category TEXT,
           rule TEXT, locked_version TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS judge_overlaps(
           id TEXT PRIMARY KEY, judge TEXT, overlap_rate REAL,
           reviewers INTEGER, stratified INTEGER, verdict TEXT,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS unknown_options(
           id TEXT PRIMARY KEY, form TEXT, has_unknown INTEGER,
           error_labeled INTEGER, guess_rate REAL, verdict TEXT,
           created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sycophancy_collapses(
           id TEXT PRIMARY KEY, topic TEXT, agents INTEGER, flipped INTEGER, rounds INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS semantic_collapses(
           id TEXT PRIMARY KEY, topic TEXT, lexical_delta REAL, semantic_delta REAL, rounds INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS info_cascades(
           id TEXT PRIMARY KEY, topic TEXT, agents INTEGER, wrong_share REAL, shared_board INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS commons_quotas(
           id TEXT PRIMARY KEY, resource TEXT, agents INTEGER, hours_hit INTEGER, has_rule INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS rule_proliferations(
           id TEXT PRIMARY KEY, scope TEXT, added INTEGER, deleted INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS context_rots(
           id TEXT PRIMARY KEY, model TEXT, tokens_k REAL, distractor_share REAL,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cache_prefixes(
           id TEXT PRIMARY KEY, workload TEXT, hit_rate REAL, write_mult REAL,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS batch_candidates(
           id TEXT PRIMARY KEY, workload TEXT, interactive_share REAL, monthly_cost REAL,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS task_costs(
           id TEXT PRIMARY KEY, workflow TEXT, total_cost REAL, completed INTEGER, requests INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS flywheel_curations(
           id TEXT PRIMARY KEY, pool TEXT, traces INTEGER, selected INTEGER, diagnosed_share REAL,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS rubber_stamps(
           id TEXT PRIMARY KEY, flow TEXT, approve_rate REAL, prompts_per_session INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS oversight_capacities(
           id TEXT PRIMARY KEY, flow TEXT, escalation_rate REAL, catch_rate REAL,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS trust_calibrations(
           id TEXT PRIMARY KEY, system TEXT, accuracy REAL, reliance REAL,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS deskillings(
           id TEXT PRIMARY KEY, role TEXT, months_supervising INTEGER, practice_share REAL,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS synthetic_mixes(
           id TEXT PRIMARY KEY, dataset TEXT, real_share REAL, has_verifier INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS data_accumulations(
           id TEXT PRIMARY KEY, dataset TEXT, generations INTEGER, keeps_real INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS chunk_qualities(
           id TEXT PRIMARY KEY, corpus TEXT, structure_split INTEGER, boilerplate_share REAL,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS hybrid_retrievals(
           id TEXT PRIMARY KEY, corpus TEXT, has_bm25 INTEGER, has_rerank INTEGER, recall REAL,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS dead_airs(
           id TEXT PRIMARY KEY, surface TEXT, first_visible_s REAL, total_s REAL,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS p95_latencies(
           id TEXT PRIMARY KEY, surface TEXT, p50_s REAL, p95_s REAL,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS pr_floods(
           id TEXT PRIMARY KEY, repo TEXT, gen_min REAL, review_min REAL,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS diff_sizes(
           id TEXT PRIMARY KEY, pr TEXT, lines INTEGER, files INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS fix_claims(
           id TEXT PRIMARY KEY, batch TEXT, claims INTEGER, supported INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS spaghetti_debts(
           id TEXT PRIMARY KEY, repo TEXT, future_pass REAL, token_mult REAL,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS hallucinated_deps(
           id TEXT PRIMARY KEY, repo TEXT, new_deps INTEGER, allowlisted INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS test_theaters(
           id TEXT PRIMARY KEY, repo TEXT, coverage_delta REAL, defect_catch_delta REAL,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS schema_drifts(
           id TEXT PRIMARY KEY, tool TEXT, breaking_changes INTEGER, pinned INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS silent_tools(
           id TEXT PRIMARY KEY, tool TEXT, error_rate REAL, surfaced_share REAL,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS enum_expansions(
           id TEXT PRIMARY KEY, field TEXT, known_states INTEGER, new_states INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mcp_widenings(
           id TEXT PRIMARY KEY, server TEXT, tool_changes INTEGER, widened INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS rule_of_twos(
           id TEXT PRIMARY KEY, agent TEXT, reads_untrusted INTEGER, touches_sensitive INTEGER, can_act INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS peer_verifies(
           id TEXT PRIMARY KEY, team TEXT, peer_claims INTEGER, verified INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS exactly_onces(
           id TEXT PRIMARY KEY, channel TEXT, requests INTEGER, done_once INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS outcome_joins(
           id TEXT PRIMARY KEY, workflow TEXT, runs INTEGER, joined INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS retrieval_snapshots(
           id TEXT PRIMARY KEY, app TEXT, answers INTEGER, with_snapshot INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS alert_sets(
           id TEXT PRIMARY KEY, service TEXT, alerts INTEGER, actionable INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS slice_floors(
           id TEXT PRIMARY KEY, app TEXT, overall REAL, worst_slice REAL,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS behavior_bundles(
           id TEXT PRIMARY KEY, release TEXT, components INTEGER, pinned INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS tail_samplings(
           id TEXT PRIMARY KEY, service TEXT, interesting INTEGER, kept INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS compound_steps(
           id TEXT PRIMARY KEY, workflow TEXT, steps INTEGER, per_step REAL,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS hidden_contexts(
           id TEXT PRIMARY KEY, agent TEXT, hidden_items INTEGER, secrets_inside INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS invisible_unicodes(
           id TEXT PRIMARY KEY, pipeline TEXT, boundaries INTEGER, stripped INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS output_encodings(
           id TEXT PRIMARY KEY, agent TEXT, sinks INTEGER, encoded INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS excessive_agencies(
           id TEXT PRIMARY KEY, agent TEXT, excess_dims INTEGER, high_impact INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS complete_mediations(
           id TEXT PRIMARY KEY, agent TEXT, actions INTEGER, code_checked INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS egress_limits(
           id TEXT PRIMARY KEY, agent TEXT, destinations INTEGER, allowlisted INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS supply_chain_pins(
           id TEXT PRIMARY KEY, system TEXT, components INTEGER, pinned_signed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS vector_weaknesses(
           id TEXT PRIMARY KEY, store_name TEXT, collections INTEGER, access_controlled INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS goal_hijack_rates(
           id TEXT PRIMARY KEY, agent TEXT, attacks INTEGER, succeeded INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS tool_budgets(
           id TEXT PRIMARY KEY, agent TEXT, tools INTEGER, open_ended INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS semantic_caches(
           id TEXT PRIMARY KEY, service TEXT, requests INTEGER, cache_hits INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS tool_truncates(
           id TEXT PRIMARY KEY, agent TEXT, tool_calls INTEGER, capped INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS output_caps(
           id TEXT PRIMARY KEY, agent TEXT, calls INTEGER, capped_calls INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cascade_routes(
           id TEXT PRIMARY KEY, service TEXT, requests INTEGER, escalated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS context_bloats(
           id TEXT PRIMARY KEY, agent TEXT, start_k REAL, now_k REAL,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS forecast_misses(
           id TEXT PRIMARY KEY, period TEXT, forecast REAL, actual REAL,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS parallel_tools(
           id TEXT PRIMARY KEY, agent TEXT, independent INTEGER, parallelized INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cache_write_fees(
           id TEXT PRIMARY KEY, service TEXT, writes INTEGER, reads INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cheap_tier_shares(
           id TEXT PRIMARY KEY, service TEXT, requests INTEGER, cheap INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS quadratic_costs(
           id TEXT PRIMARY KEY, agent TEXT, steps INTEGER, resend_share REAL,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS checkpoint_coverages(
           id TEXT PRIMARY KEY, agent TEXT, steps INTEGER, checkpointed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS replay_side_effects(
           id TEXT PRIMARY KEY, workflow TEXT, effects INTEGER, guarded INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS durable_waits(
           id TEXT PRIMARY KEY, agent TEXT, waits INTEGER, durable INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS deploy_survivals(
           id TEXT PRIMARY KEY, service TEXT, inflight INTEGER, pinned INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS engine_retries(
           id TEXT PRIMARY KEY, agent TEXT, retry_points INTEGER, engine_managed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS progress_handoffs(
           id TEXT PRIMARY KEY, project TEXT, sessions INTEGER, with_progress INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS queue_decouplings(
           id TEXT PRIMARY KEY, service TEXT, tasks INTEGER, queued INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS structured_giveups(
           id TEXT PRIMARY KEY, agent TEXT, failures INTEGER, structured INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS least_agentics(
           id TEXT PRIMARY KEY, workflow TEXT, steps INTEGER, deterministic INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS failure_taxonomies(
           id TEXT PRIMARY KEY, agent TEXT, classes INTEGER, defended INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS model_alias_pins(
           id TEXT PRIMARY KEY, service TEXT, refs INTEGER, pinned INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS silent_update_sentinels(
           id TEXT PRIMARY KEY, model TEXT, nights INTEGER, alerted INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS segment_regressions(
           id TEXT PRIMARY KEY, model TEXT, segments INTEGER, regressed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS shadow_promotions(
           id TEXT PRIMARY KEY, model TEXT, critical INTEGER, won_or_tied INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS rollback_readinesses(
           id TEXT PRIMARY KEY, service TEXT, deps INTEGER, rollbackable INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS deprecation_notices(
           id TEXT PRIMARY KEY, model TEXT, notice_days INTEGER, needed_days INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS prompt_semvers(
           id TEXT PRIMARY KEY, agent TEXT, prompts INTEGER, versioned INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS default_model_swaps(
           id TEXT PRIMARY KEY, service TEXT, refs INTEGER, monitored INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS endpoint_quality_gaps(
           id TEXT PRIMARY KEY, model TEXT, endpoints INTEGER, below_ref INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS instruction_stalenesses(
           id TEXT PRIMARY KEY, repo TEXT, rules INTEGER, stale INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS handoff_contexts(
           id TEXT PRIMARY KEY, agent TEXT, handoffs INTEGER, complete INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS feedback_closures(
           id TEXT PRIMARY KEY, product TEXT, feedback INTEGER, closed_loop INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS correction_adoptions(
           id TEXT PRIMARY KEY, agent TEXT, corrections INTEGER, adopted INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS escalation_slas(
           id TEXT PRIMARY KEY, team TEXT, escalations INTEGER, in_sla INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS summary_fidelities(
           id TEXT PRIMARY KEY, agent TEXT, summaries INTEGER, faithful INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS multilingual_consistencies(
           id TEXT PRIMARY KEY, agent TEXT, languages INTEGER, consistent INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS timezone_schedulings(
           id TEXT PRIMARY KEY, service TEXT, schedules INTEGER, tz_correct INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS offline_degradations(
           id TEXT PRIMARY KEY, app_name TEXT, features INTEGER, degrade_ok INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS data_residencies(
           id TEXT PRIMARY KEY, service TEXT, stores INTEGER, compliant INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS energy_carbons(
           id TEXT PRIMARY KEY, service TEXT, tasks INTEGER, measured INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS context_poisonings(
           id TEXT PRIMARY KEY, agent TEXT, turns INTEGER, poisoned_free INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS context_distractions(
           id TEXT PRIMARY KEY, agent TEXT, sessions INTEGER, followed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS context_confusions(
           id TEXT PRIMARY KEY, agent TEXT, selections INTEGER, correct INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS context_clashes(
           id TEXT PRIMARY KEY, workflow TEXT, conflicts INTEGER, resolved INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS meltdown_onsets(
           id TEXT PRIMARY KEY, agent TEXT, long_tasks INTEGER, finished_early INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS tool_error_semantics(
           id TEXT PRIMARY KEY, tool TEXT, errors INTEGER, actionable INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS memory_contracts(
           id TEXT PRIMARY KEY, agent TEXT, memories INTEGER, contracted INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS success_definitions(
           id TEXT PRIMARY KEY, product TEXT, tasks INTEGER, measurable INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS integration_contracts(
           id TEXT PRIMARY KEY, service TEXT, integrations INTEGER, contract_tested INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS narrow_role_boundaries(
           id TEXT PRIMARY KEY, team TEXT, agents INTEGER, narrow INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS separation_of_duties(
           id TEXT PRIMARY KEY, workflow TEXT, artifacts INTEGER, independent_review INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS scoped_temp_credentials(
           id TEXT PRIMARY KEY, service TEXT, credentials INTEGER, scoped INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS decision_rights(
           id TEXT PRIMARY KEY, product TEXT, decisions INTEGER, tiered INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS tool_risk_tierings(
           id TEXT PRIMARY KEY, registry TEXT, tools INTEGER, tiered INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS dry_run_defaults(
           id TEXT PRIMARY KEY, service TEXT, mutating_tools INTEGER, dry_run INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS red_team_cadences(
           id TEXT PRIMARY KEY, agent TEXT, months INTEGER, executed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS shadow_canary_paths(
           id TEXT PRIMARY KEY, service TEXT, releases INTEGER, staged INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cost_per_outcomes(
           id TEXT PRIMARY KEY, product TEXT, outcomes INTEGER, attributed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS trace_lookup_speeds(
           id TEXT PRIMARY KEY, service TEXT, incidents INTEGER, located_fast INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS eval_harness_dayones(
           id TEXT PRIMARY KEY, product TEXT, launches INTEGER, eval_ready INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS leftover_file_codes(
           id TEXT PRIMARY KEY, agent TEXT, leftover_files INTEGER, reviewed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS argument_allowlists(
           id TEXT PRIMARY KEY, service TEXT, commands INTEGER, arg_checked INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS symlink_escapes(
           id TEXT PRIMARY KEY, agent TEXT, writes INTEGER, jailed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS egress_allowlists(
           id TEXT PRIMARY KEY, service TEXT, agents INTEGER, egress_gated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS dns_rebinding_guards(
           id TEXT PRIMARY KEY, service TEXT, fetchers INTEGER, guarded INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS param_bound_approvals(
           id TEXT PRIMARY KEY, workflow TEXT, approvals INTEGER, param_bound INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS credential_brokers(
           id TEXT PRIMARY KEY, service TEXT, secrets INTEGER, brokered INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS readonly_rootfses(
           id TEXT PRIMARY KEY, service TEXT, sandboxes INTEGER, readonly INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS tool_result_disinfects(
           id TEXT PRIMARY KEY, agent TEXT, results INTEGER, disinfected INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS lethal_trifecta_breaks(
           id TEXT PRIMARY KEY, agent TEXT, workflows INTEGER, broken INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS handoff_correctness_losses(
           id TEXT PRIMARY KEY, workflow TEXT, handoffs INTEGER, preserved INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sequential_degradations(
           id TEXT PRIMARY KEY, product TEXT, tasks INTEGER, fit_checked INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cascade_radii(
           id TEXT PRIMARY KEY, workflow TEXT, pipelines INTEGER, depth_capped INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS intent_routings(
           id TEXT PRIMARY KEY, service TEXT, routers INTEGER, intent_based INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS latent_fault_retries(
           id TEXT PRIMARY KEY, workflow TEXT, faults INTEGER, attributed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS fault_injection_recoveries(
           id TEXT PRIMARY KEY, service TEXT, fault_types INTEGER, drilled INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS single_agent_firsts(
           id TEXT PRIMARY KEY, product TEXT, systems INTEGER, justified INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS silent_partial_failures(
           id TEXT PRIMARY KEY, workflow TEXT, subtasks INTEGER, loud_fail INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS coordination_deadlocks(
           id TEXT PRIMARY KEY, workflow TEXT, waits INTEGER, bounded INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS boundary_validations(
           id TEXT PRIMARY KEY, workflow TEXT, boundaries INTEGER, validated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS search_time_contaminations(
           id TEXT PRIMARY KEY, benchmark TEXT, tasks INTEGER, isolated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS training_contaminations(
           id TEXT PRIMARY KEY, benchmark TEXT, tasks INTEGER, decontaminated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS private_holdouts(
           id TEXT PRIMARY KEY, benchmark TEXT, suites INTEGER, private_held INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS judge_position_biases(
           id TEXT PRIMARY KEY, judge TEXT, comparisons INTEGER, swapped INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS kappa_corrections(
           id TEXT PRIMARY KEY, judge TEXT, reports INTEGER, kappa_reported INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS consistency_validities(
           id TEXT PRIMARY KEY, judge TEXT, judges INTEGER, validity_checked INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS scaffold_variances(
           id TEXT PRIMARY KEY, benchmark TEXT, scores INTEGER, decomposed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS task_design_flaws(
           id TEXT PRIMARY KEY, benchmark TEXT, tasks INTEGER, audited INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS winners_curses(
           id TEXT PRIMARY KEY, product TEXT, selections INTEGER, corrected INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ranking_stabilities(
           id TEXT PRIMARY KEY, benchmark TEXT, rankings INTEGER, stability_checked INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS weak_signal_poisonings(
           id TEXT PRIMARY KEY, agent TEXT, writes INTEGER, write_checked INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS precise_save_policies(
           id TEXT PRIMARY KEY, agent TEXT, agents INTEGER, list_policy INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS document_rule_bans(
           id TEXT PRIMARY KEY, agent TEXT, rules INTEGER, human_sourced INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS memory_source_signings(
           id TEXT PRIMARY KEY, agent TEXT, entries INTEGER, signed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS contradiction_detections(
           id TEXT PRIMARY KEY, agent TEXT, writes INTEGER, contradiction_checked INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS quarantine_rollbacks(
           id TEXT PRIMARY KEY, agent TEXT, stores INTEGER, rollback_ready INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS self_evolving_poisonings(
           id TEXT PRIMARY KEY, agent TEXT, learning_tasks INTEGER, vetted INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS read_scope_write_governances(
           id TEXT PRIMARY KEY, service TEXT, shared_stores INTEGER, dual_controlled INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS compaction_write_channels(
           id TEXT PRIMARY KEY, agent TEXT, compactions INTEGER, reviewed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS retrieval_trust_tiers(
           id TEXT PRIMARY KEY, agent TEXT, retrievals INTEGER, tiered INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS tool_selection_accuracies(
           id TEXT PRIMARY KEY, agent TEXT, calls INTEGER, selection_checked INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS semantic_argument_checks(
           id TEXT PRIMARY KEY, agent TEXT, calls INTEGER, semantic_checked INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS silent_tool_failures(
           id TEXT PRIMARY KEY, agent TEXT, tools INTEGER, structured_errors INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS loop_cost_burns(
           id TEXT PRIMARY KEY, agent TEXT, agents INTEGER, loop_guarded INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS rate_limit_backoffs(
           id TEXT PRIMARY KEY, agent TEXT, tools INTEGER, backoff_ready INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS idempotent_write_tools(
           id TEXT PRIMARY KEY, agent TEXT, write_tools INTEGER, idempotent INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS tool_surface_overlaps(
           id TEXT PRIMARY KEY, agent TEXT, tools INTEGER, deduplicated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS wrong_behavior_monitors(
           id TEXT PRIMARY KEY, agent TEXT, agents INTEGER, behavior_monitored INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS step_repetition_guards(
           id TEXT PRIMARY KEY, agent TEXT, runs INTEGER, repetition_checked INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS termination_recognitions(
           id TEXT PRIMARY KEY, agent TEXT, tasks INTEGER, termination_defined INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS reactive_oversight_gaps(
           id TEXT PRIMARY KEY, agent TEXT, actions INTEGER, pre_gated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS approval_burst_loads(
           id TEXT PRIMARY KEY, agent TEXT, approvals INTEGER, load_smoothed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS review_latency_tails(
           id TEXT PRIMARY KEY, agent TEXT, requests INTEGER, within_sla INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS escalation_cancellations(
           id TEXT PRIMARY KEY, agent TEXT, escalations INTEGER, completed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS confirmation_fatigues(
           id TEXT PRIMARY KEY, agent TEXT, tools INTEGER, risk_tiered INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS alert_flood_attacks(
           id TEXT PRIMARY KEY, agent TEXT, alerts INTEGER, filtered INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS autonomy_level_caps(
           id TEXT PRIMARY KEY, agent TEXT, agents INTEGER, level_capped INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS requisite_varieties(
           id TEXT PRIMARY KEY, agent TEXT, risks INTEGER, oversight_covered INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS emergence_gaps(
           id TEXT PRIMARY KEY, agent TEXT, collectives INTEGER, emergence_monitored INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS dynamic_interventions(
           id TEXT PRIMARY KEY, agent TEXT, checkpoints INTEGER, dynamic_triggered INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS span_completenesses(
           id TEXT PRIMARY KEY, agent TEXT, steps INTEGER, spanned INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS trace_cost_attributions(
           id TEXT PRIMARY KEY, agent TEXT, traces INTEGER, cost_attributed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS tail_sampling_keeps(
           id TEXT PRIMARY KEY, agent TEXT, flagged_traces INTEGER, kept INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS golden_eval_sets(
           id TEXT PRIMARY KEY, agent TEXT, features INTEGER, golden_covered INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS online_eval_samplings(
           id TEXT PRIMARY KEY, agent TEXT, agents INTEGER, online_sampled INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS drift_source_layers(
           id TEXT PRIMARY KEY, agent TEXT, signals INTEGER, layered INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS behavior_alert_baselines(
           id TEXT PRIMARY KEY, agent TEXT, metrics INTEGER, baseline_alerted INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS outcome_probe_checks(
           id TEXT PRIMARY KEY, agent TEXT, write_actions INTEGER, probed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS judge_calibration_cycles(
           id TEXT PRIMARY KEY, agent TEXT, judges INTEGER, calibrated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS span_version_pinnings(
           id TEXT PRIMARY KEY, agent TEXT, spans INTEGER, versioned INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS egress_default_denies(
           id TEXT PRIMARY KEY, agent TEXT, destinations INTEGER, default_denied INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS tool_destination_bindings(
           id TEXT PRIMARY KEY, agent TEXT, tools INTEGER, dest_bound INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS data_class_flows(
           id TEXT PRIMARY KEY, agent TEXT, flows INTEGER, class_ruled INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS egress_quarantine_lanes(
           id TEXT PRIMARY KEY, agent TEXT, outbound INTEGER, quarantined INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS wildcard_domain_bans(
           id TEXT PRIMARY KEY, agent TEXT, allowlists INTEGER, exact_only INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS scheme_method_bindings(
           id TEXT PRIMARY KEY, agent TEXT, entries INTEGER, method_bound INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS metadata_address_blocks(
           id TEXT PRIMARY KEY, agent TEXT, routes INTEGER, metadata_blocked INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS egress_payload_caps(
           id TEXT PRIMARY KEY, agent TEXT, destinations INTEGER, body_capped INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS image_proxy_exfils(
           id TEXT PRIMARY KEY, agent TEXT, channels INTEGER, proxied INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS egress_canary_plants(
           id TEXT PRIMARY KEY, agent TEXT, lists INTEGER, canaried INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS brief_constraint_carries(
           id TEXT PRIMARY KEY, agent TEXT, briefs INTEGER, constraints_carried INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS caveat_handback_carries(
           id TEXT PRIMARY KEY, agent TEXT, reports INTEGER, caveats_carried INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS decision_why_records(
           id TEXT PRIMARY KEY, agent TEXT, notes INTEGER, why_recorded INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS handoff_hop_limits(
           id TEXT PRIMARY KEY, agent TEXT, chains INTEGER, within_hops INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS handoff_schema_contracts(
           id TEXT PRIMARY KEY, agent TEXT, handoffs INTEGER, schema_validated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS handoff_context_minimals(
           id TEXT PRIMARY KEY, agent TEXT, handoffs INTEGER, minimized INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS distributed_state_visibles(
           id TEXT PRIMARY KEY, agent TEXT, agents INTEGER, state_emitted INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS authorization_preservations(
           id TEXT PRIMARY KEY, agent TEXT, delegations INTEGER, auth_anchored INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS reviewer_substance_checks(
           id TEXT PRIMARY KEY, agent TEXT, reviews INTEGER, substantive INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS accidental_loop_guards(
           id TEXT PRIMARY KEY, agent TEXT, runs INTEGER, loop_guarded INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS golden_production_sources(
           id TEXT PRIMARY KEY, agent TEXT, cases INTEGER, from_production INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS golden_case_kind_sets(
           id TEXT PRIMARY KEY, agent TEXT, cases INTEGER, classified INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS incident_case_intakes(
           id TEXT PRIMARY KEY, agent TEXT, incidents INTEGER, added INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS regression_gate_blocks(
           id TEXT PRIMARY KEY, agent TEXT, changes INTEGER, gated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS variance_threshold_gates(
           id TEXT PRIMARY KEY, agent TEXT, gates INTEGER, variance_based INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS deterministic_tool_mocks(
           id TEXT PRIMARY KEY, agent TEXT, tools INTEGER, mocked INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS pr_smoke_subsets(
           id TEXT PRIMARY KEY, agent TEXT, changes INTEGER, smoke_run INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS nightly_full_suites(
           id TEXT PRIMARY KEY, agent TEXT, nights INTEGER, full_run INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS expert_agreement_labels(
           id TEXT PRIMARY KEY, agent TEXT, cases INTEGER, expert_agreed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS behavior_vs_shape_checks(
           id TEXT PRIMARY KEY, agent TEXT, checks INTEGER, behavior_checked INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS payment_mandate_scopes(
           id TEXT PRIMARY KEY, agent TEXT, payments INTEGER, scoped INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS checkout_mandate_bindings(
           id TEXT PRIMARY KEY, agent TEXT, checkouts INTEGER, bound INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS trusted_approval_surfaces(
           id TEXT PRIMARY KEY, agent TEXT, approvals INTEGER, on_surface INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS payment_replay_guards(
           id TEXT PRIMARY KEY, agent TEXT, payments INTEGER, replay_checked INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS double_delivery_checks(
           id TEXT PRIMARY KEY, agent TEXT, orders INTEGER, delivery_checked INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS first_offer_bias_checks(
           id TEXT PRIMARY KEY, agent TEXT, purchases INTEGER, compared INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS budget_disclosure_leaks(
           id TEXT PRIMARY KEY, agent TEXT, negotiations INTEGER, budget_hidden INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS single_use_payment_tokens(
           id TEXT PRIMARY KEY, agent TEXT, tokens INTEGER, single_use INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS agent_key_custodies(
           id TEXT PRIMARY KEY, agent TEXT, keys INTEGER, custodied INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mandate_evidence_logs(
           id TEXT PRIMARY KEY, agent TEXT, payments INTEGER, evidence_logged INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS workload_identity_issues(
           id TEXT PRIMARY KEY, agent TEXT, agents INTEGER, own_identity INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS dual_identity_carries(
           id TEXT PRIMARY KEY, agent TEXT, calls INTEGER, dual_carried INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS token_exchange_narrows(
           id TEXT PRIMARY KEY, agent TEXT, tokens INTEGER, narrowed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS token_audience_bindings(
           id TEXT PRIMARY KEY, agent TEXT, tokens INTEGER, audience_bound INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS shared_service_accounts(
           id TEXT PRIMARY KEY, agent TEXT, agents INTEGER, not_shared INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS human_impersonation_guards(
           id TEXT PRIMARY KEY, agent TEXT, agents INTEGER, identifiable INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS per_invocation_auths(
           id TEXT PRIMARY KEY, agent TEXT, calls INTEGER, auth_checked INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS capability_discovery_verifies(
           id TEXT PRIMARY KEY, agent TEXT, capabilities INTEGER, verified INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS identity_revocation_speeds(
           id TEXT PRIMARY KEY, agent TEXT, agents INTEGER, revocable_fast INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS principal_chain_records(
           id TEXT PRIMARY KEY, agent TEXT, delegations INTEGER, chain_recorded INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS agent_incident_definitions(
           id TEXT PRIMARY KEY, agent TEXT, workflows INTEGER, defined INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS per_agent_kill_switches(
           id TEXT PRIMARY KEY, agent TEXT, agents INTEGER, killable INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS narrowest_containments(
           id TEXT PRIMARY KEY, agent TEXT, incidents INTEGER, narrow_contained INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS incident_evidence_preserves(
           id TEXT PRIMARY KEY, agent TEXT, incidents INTEGER, preserved INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS downstream_output_freezes(
           id TEXT PRIMARY KEY, agent TEXT, outputs INTEGER, frozen INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS last_known_good_rollbacks(
           id TEXT PRIMARY KEY, agent TEXT, agents INTEGER, rollback_ready INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS safe_fixture_reproduces(
           id TEXT PRIMARY KEY, agent TEXT, incidents INTEGER, fixture_reproduced INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS controlled_return_services(
           id TEXT PRIMARY KEY, agent TEXT, incidents INTEGER, gated_return INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS incident_owner_nameds(
           id TEXT PRIMARY KEY, agent TEXT, workflows INTEGER, owner_named INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS incident_to_eval_cases(
           id TEXT PRIMARY KEY, agent TEXT, incidents INTEGER, eval_added INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS memory_write_classifications(
           id TEXT PRIMARY KEY, agent TEXT, memories INTEGER, classified INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS memory_retention_ttls(
           id TEXT PRIMARY KEY, agent TEXT, stores INTEGER, ttl_bound INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS erasure_propagations(
           id TEXT PRIMARY KEY, agent TEXT, copies INTEGER, erased INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS erasure_verifications(
           id TEXT PRIMARY KEY, agent TEXT, stores INTEGER, confirmed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS backup_deletion_replays(
           id TEXT PRIMARY KEY, agent TEXT, restores INTEGER, replayed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS audit_minimal_personals(
           id TEXT PRIMARY KEY, agent TEXT, records INTEGER, minimized INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS memory_owner_isolations(
           id TEXT PRIMARY KEY, agent TEXT, retrievals INTEGER, owner_scoped INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS forgetting_strategies(
           id TEXT PRIMARY KEY, agent TEXT, stores INTEGER, strategy_bound INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS derived_summary_erasures(
           id TEXT PRIMARY KEY, agent TEXT, derived INTEGER, erased INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS consent_memory_writes(
           id TEXT PRIMARY KEY, agent TEXT, writes INTEGER, consented INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS admission_controls(
           id TEXT PRIMARY KEY, agent TEXT, requests INTEGER, admitted_decided INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS resource_vectors(
           id TEXT PRIMARY KEY, agent TEXT, runs INTEGER, vector_declared INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS quota_ratelimit_separations(
           id TEXT PRIMARY KEY, agent TEXT, tenants INTEGER, separated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS bounded_queue_rejects(
           id TEXT PRIMARY KEY, agent TEXT, queues INTEGER, bounded INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS shed_orders(
           id TEXT PRIMARY KEY, agent TEXT, services INTEGER, shed_defined INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS priority_agings(
           id TEXT PRIMARY KEY, agent TEXT, queues INTEGER, aging INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS tenant_fair_shares(
           id TEXT PRIMARY KEY, agent TEXT, tenants INTEGER, weighted INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS token_bucket_headrooms(
           id TEXT PRIMARY KEY, agent TEXT, providers INTEGER, headroom INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS backpressure_signals(
           id TEXT PRIMARY KEY, agent TEXT, ensembles INTEGER, signaling INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS capacity_profile_schedules(
           id TEXT PRIMARY KEY, agent TEXT, profiles INTEGER, scheduled INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ai_disclosure_firsts(
           id TEXT PRIMARY KEY, agent TEXT, surfaces INTEGER, disclosed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS synthetic_content_markings(
           id TEXT PRIMARY KEY, agent TEXT, outputs INTEGER, marked INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS handoff_identity_switches(
           id TEXT PRIMARY KEY, agent TEXT, handoffs INTEGER, announced INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS disclosure_localizations(
           id TEXT PRIMARY KEY, agent TEXT, locales INTEGER, localized INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS disclosure_accessibilities(
           id TEXT PRIMARY KEY, agent TEXT, surfaces INTEGER, accessible INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS human_handoff_offers(
           id TEXT PRIMARY KEY, agent TEXT, surfaces INTEGER, offered INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ai_draft_attributions(
           id TEXT PRIMARY KEY, agent TEXT, messages INTEGER, attributed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS deepfake_disclosures(
           id TEXT PRIMARY KEY, agent TEXT, posts INTEGER, disclosed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS public_interest_text_reviews(
           id TEXT PRIMARY KEY, agent TEXT, texts INTEGER, reviewed_or_disclosed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS disclosure_persistences(
           id TEXT PRIMARY KEY, agent TEXT, surfaces INTEGER, persistent INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ai_bom_model_inventories(
           id TEXT PRIMARY KEY, agent TEXT, models INTEGER, documented INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ai_bom_dataset_lineages(
           id TEXT PRIMARY KEY, agent TEXT, datasets INTEGER, traced INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ai_bom_license_conflicts(
           id TEXT PRIMARY KEY, agent TEXT, components INTEGER, cleared INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ai_bom_base_lineages(
           id TEXT PRIMARY KEY, agent TEXT, models INTEGER, declared INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ai_bom_weight_accesses(
           id TEXT PRIMARY KEY, agent TEXT, models INTEGER, policy_bound INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ai_bom_tool_chains(
           id TEXT PRIMARY KEY, agent TEXT, tools INTEGER, inventoried INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ai_bom_component_hashes(
           id TEXT PRIMARY KEY, agent TEXT, components INTEGER, hashed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ai_bom_provider_registries(
           id TEXT PRIMARY KEY, agent TEXT, providers INTEGER, registered INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ai_bom_freshnesses(
           id TEXT PRIMARY KEY, agent TEXT, components INTEGER, current INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ai_bom_attestations(
           id TEXT PRIMARY KEY, agent TEXT, components INTEGER, attested INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS twin_scenario_coverages(
           id TEXT PRIMARY KEY, agent TEXT, scenarios INTEGER, covered INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS twin_seed_determinisms(
           id TEXT PRIMARY KEY, agent TEXT, runs INTEGER, reproduced INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS twin_shock_injections(
           id TEXT PRIMARY KEY, agent TEXT, shocks INTEGER, survived INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS twin_holdout_isolations(
           id TEXT PRIMARY KEY, agent TEXT, holdouts INTEGER, clean INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS twin_replays(
           id TEXT PRIMARY KEY, agent TEXT, runs INTEGER, replayable INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS twin_oracle_benchmarks(
           id TEXT PRIMARY KEY, agent TEXT, scenarios INTEGER, benchmarked INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS twin_fidelities(
           id TEXT PRIMARY KEY, agent TEXT, dimensions INTEGER, matched INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS twin_emergent_captures(
           id TEXT PRIMARY KEY, agent TEXT, behaviors INTEGER, caught INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS twin_long_horizons(
           id TEXT PRIMARY KEY, agent TEXT, days INTEGER, stable_days INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS twin_promotion_gates(
           id TEXT PRIMARY KEY, agent TEXT, candidates INTEGER, passed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS liability_chains(
           id TEXT PRIMARY KEY, agent TEXT, parties INTEGER, named INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS liability_deployers(
           id TEXT PRIMARY KEY, agent TEXT, deployments INTEGER, owned INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS liability_decision_records(
           id TEXT PRIMARY KEY, agent TEXT, actions INTEGER, recorded INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS liability_oversight_proofs(
           id TEXT PRIMARY KEY, agent TEXT, controls INTEGER, evidenced INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS liability_promise_registries(
           id TEXT PRIMARY KEY, agent TEXT, promises INTEGER, registered INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS liability_escrows(
           id TEXT PRIMARY KEY, agent TEXT, promises INTEGER, backed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS liability_violation_verifies(
           id TEXT PRIMARY KEY, agent TEXT, violations INTEGER, verified INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS liability_insurance_coverages(
           id TEXT PRIMARY KEY, agent TEXT, risks INTEGER, covered INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS liability_exclusion_reviews(
           id TEXT PRIMARY KEY, agent TEXT, policies INTEGER, reviewed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS liability_incident_clocks(
           id TEXT PRIMARY KEY, agent TEXT, incidents INTEGER, on_time INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS vendor_scope_writings(
           id TEXT PRIMARY KEY, agent TEXT, agents INTEGER, declared INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS vendor_kill_switches(
           id TEXT PRIMARY KEY, agent TEXT, agents INTEGER, proven INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS vendor_audit_exports(
           id TEXT PRIMARY KEY, agent TEXT, systems INTEGER, exportable INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS vendor_no_trainings(
           id TEXT PRIMARY KEY, agent TEXT, contracts INTEGER, claused INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS vendor_subprocessors(
           id TEXT PRIMARY KEY, agent TEXT, vendors INTEGER, disclosed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS vendor_outcome_slas(
           id TEXT PRIMARY KEY, agent TEXT, services INTEGER, outcome_based INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS vendor_credential_revokes(
           id TEXT PRIMARY KEY, agent TEXT, agents INTEGER, fast_revoke INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS vendor_exit_portabilities(
           id TEXT PRIMARY KEY, agent TEXT, vendors INTEGER, portable INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS vendor_certifications(
           id TEXT PRIMARY KEY, agent TEXT, vendors INTEGER, current INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS vendor_pilot_baselines(
           id TEXT PRIMARY KEY, agent TEXT, pilots INTEGER, baselined INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS protocol_version_negotiations(
           id TEXT PRIMARY KEY, agent TEXT, peers INTEGER, negotiated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS protocol_tck_passes(
           id TEXT PRIMARY KEY, agent TEXT, implementations INTEGER, passed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS protocol_tool_stabilities(
           id TEXT PRIMARY KEY, agent TEXT, servers INTEGER, stable INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS protocol_cache_metadatas(
           id TEXT PRIMARY KEY, agent TEXT, servers INTEGER, declared INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS protocol_auth_discoveries(
           id TEXT PRIMARY KEY, agent TEXT, servers INTEGER, discoverable INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS protocol_agent_card_lints(
           id TEXT PRIMARY KEY, agent TEXT, cards INTEGER, valid INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS protocol_deprecated_features(
           id TEXT PRIMARY KEY, agent TEXT, features INTEGER, migrated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS protocol_cross_runtimes(
           id TEXT PRIMARY KEY, agent TEXT, suites INTEGER, dual_run INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS protocol_composition_safeties(
           id TEXT PRIMARY KEY, agent TEXT, compositions INTEGER, checked INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS protocol_error_semantics(
           id TEXT PRIMARY KEY, agent TEXT, endpoints INTEGER, structured INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS redress_notice_rights(
           id TEXT PRIMARY KEY, agent TEXT, decisions INTEGER, noticed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS redress_explanation_demands(
           id TEXT PRIMARY KEY, agent TEXT, requests INTEGER, explained INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS redress_evidence_accesses(
           id TEXT PRIMARY KEY, agent TEXT, cases INTEGER, accessible INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS redress_human_reconsiders(
           id TEXT PRIMARY KEY, agent TEXT, appeals INTEGER, reconsidered INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS redress_interim_protections(
           id TEXT PRIMARY KEY, agent TEXT, cases INTEGER, protected INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS redress_correction_propagations(
           id TEXT PRIMARY KEY, agent TEXT, corrections INTEGER, propagated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS redress_remedy_authorities(
           id TEXT PRIMARY KEY, agent TEXT, channels INTEGER, empowered INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS redress_appeal_independences(
           id TEXT PRIMARY KEY, agent TEXT, appeals INTEGER, independent INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS redress_outcome_learnings(
           id TEXT PRIMARY KEY, agent TEXT, overturns INTEGER, learned INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS redress_contest_drills(
           id TEXT PRIMARY KEY, agent TEXT, drills INTEGER, passed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS retire_review_cadences(
           id TEXT PRIMARY KEY, agent TEXT, agents INTEGER, reviewed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS retire_credential_revokes(
           id TEXT PRIMARY KEY, agent TEXT, credentials INTEGER, revoked INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS retire_trigger_removals(
           id TEXT PRIMARY KEY, agent TEXT, triggers INTEGER, removed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS retire_memory_archives(
           id TEXT PRIMARY KEY, agent TEXT, stores INTEGER, archived INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS retire_downstream_notices(
           id TEXT PRIMARY KEY, agent TEXT, consumers INTEGER, notified INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS retire_soft_delete_windows(
           id TEXT PRIMARY KEY, agent TEXT, agents INTEGER, windowed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS retire_instance_confirms(
           id TEXT PRIMARY KEY, agent TEXT, instances INTEGER, stopped INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS retire_replacement_migrations(
           id TEXT PRIMARY KEY, agent TEXT, agents INTEGER, migrated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS retire_audit_retentions(
           id TEXT PRIMARY KEY, agent TEXT, records INTEGER, retained INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS retire_zombie_cleanups(
           id TEXT PRIMARY KEY, agent TEXT, stale INTEGER, disabled INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS shadow_network_discoveries(
           id TEXT PRIMARY KEY, agent TEXT, endpoints INTEGER, inventoried INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS shadow_oauth_audits(
           id TEXT PRIMARY KEY, agent TEXT, grants INTEGER, reviewed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS shadow_spend_discoveries(
           id TEXT PRIMARY KEY, agent TEXT, charges INTEGER, traced INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS shadow_amnesty_declarations(
           id TEXT PRIMARY KEY, agent TEXT, agents INTEGER, declared INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS shadow_owner_assignments(
           id TEXT PRIMARY KEY, agent TEXT, agents INTEGER, owned INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS shadow_risk_classifications(
           id TEXT PRIMARY KEY, agent TEXT, agents INTEGER, classified INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS shadow_personal_key_migrations(
           id TEXT PRIMARY KEY, agent TEXT, agents INTEGER, migrated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS shadow_disposition_decisions(
           id TEXT PRIMARY KEY, agent TEXT, agents INTEGER, decided INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS shadow_continuous_discoveries(
           id TEXT PRIMARY KEY, agent TEXT, sources INTEGER, monitored INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS shadow_platform_registrations(
           id TEXT PRIMARY KEY, agent TEXT, agents INTEGER, registered INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS change_release_bundles(
           id TEXT PRIMARY KEY, agent TEXT, bundles INTEGER, versioned INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS change_risk_tierings(
           id TEXT PRIMARY KEY, agent TEXT, changes INTEGER, tiered INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS change_prompt_immutabilities(
           id TEXT PRIMARY KEY, agent TEXT, versions INTEGER, logged INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS change_eval_gates(
           id TEXT PRIMARY KEY, agent TEXT, changes INTEGER, gated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS change_staging_validations(
           id TEXT PRIMARY KEY, agent TEXT, changes INTEGER, staged INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS change_canary_rollouts(
           id TEXT PRIMARY KEY, agent TEXT, releases INTEGER, canaried INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS change_bundle_rollbacks(
           id TEXT PRIMARY KEY, agent TEXT, releases INTEGER, tested INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS change_record_completenesses(
           id TEXT PRIMARY KEY, agent TEXT, changes INTEGER, recorded INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS change_run_version_logs(
           id TEXT PRIMARY KEY, agent TEXT, runs INTEGER, logged INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS change_emergency_reviews(
           id TEXT PRIMARY KEY, agent TEXT, changes INTEGER, reviewed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cp_scheduler_heartbeats(
           id TEXT PRIMARY KEY, agent TEXT, schedulers INTEGER, monitored INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cp_never_scheduleds(
           id TEXT PRIMARY KEY, agent TEXT, jobs INTEGER, detected INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cp_registry_expiries(
           id TEXT PRIMARY KEY, agent TEXT, entries INTEGER, renewed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cp_dispatch_timeouts(
           id TEXT PRIMARY KEY, agent TEXT, dispatches INTEGER, guarded INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cp_failure_budgets(
           id TEXT PRIMARY KEY, agent TEXT, runs INTEGER, budgeted INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cp_retry_cost_breakers(
           id TEXT PRIMARY KEY, agent TEXT, retries INTEGER, capped INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cp_gated_autonomies(
           id TEXT PRIMARY KEY, agent TEXT, actions INTEGER, gated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cp_review_absorptions(
           id TEXT PRIMARY KEY, agent TEXT, outputs INTEGER, reviewed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cp_ops_readinesses(
           id TEXT PRIMARY KEY, agent TEXT, agents INTEGER, ready INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cp_control_observabilities(
           id TEXT PRIMARY KEY, agent TEXT, components INTEGER, observed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS orch_claim_leases(
           id TEXT PRIMARY KEY, agent TEXT, claims INTEGER, leased INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS orch_dedup_keys(
           id TEXT PRIMARY KEY, agent TEXT, tasks INTEGER, keyed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS orch_workspace_isolations(
           id TEXT PRIMARY KEY, agent TEXT, workers INTEGER, isolated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS orch_self_gradings(
           id TEXT PRIMARY KEY, agent TEXT, outputs INTEGER, verified INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS orch_merge_sweeps(
           id TEXT PRIMARY KEY, agent TEXT, merges INTEGER, swept INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS orch_scoped_memories(
           id TEXT PRIMARY KEY, agent TEXT, pools INTEGER, scoped INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS orch_authority_gates(
           id TEXT PRIMARY KEY, agent TEXT, actions INTEGER, signed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS orch_contract_states(
           id TEXT PRIMARY KEY, agent TEXT, contracts INTEGER, closed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS orch_context_pollutions(
           id TEXT PRIMARY KEY, agent TEXT, threads INTEGER, pruned INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS orch_shared_state_writes(
           id TEXT PRIMARY KEY, agent TEXT, writes INTEGER, locked INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS hand_constraint_disclosures(
           id TEXT PRIMARY KEY, agent TEXT, constraints INTEGER, disclosed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS hand_underinformings(
           id TEXT PRIMARY KEY, agent TEXT, handoffs INTEGER, sufficient INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS hand_replacement_continuities(
           id TEXT PRIMARY KEY, agent TEXT, takeovers INTEGER, completed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS hand_disclosure_costs(
           id TEXT PRIMARY KEY, agent TEXT, tasks INTEGER, shared INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS hand_handoff_checklists(
           id TEXT PRIMARY KEY, agent TEXT, handoffs INTEGER, checked INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS hand_rule_omissions(
           id TEXT PRIMARY KEY, agent TEXT, rules INTEGER, conveyed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS hand_verbosity_costs(
           id TEXT PRIMARY KEY, agent TEXT, messages INTEGER, concise INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS hand_diagnostic_sharings(
           id TEXT PRIMARY KEY, agent TEXT, diagnostics INTEGER, shared INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS hand_tool_visibilities(
           id TEXT PRIMARY KEY, agent TEXT, tools INTEGER, declared INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS hand_handoff_roundses(
           id TEXT PRIMARY KEY, agent TEXT, tasks INTEGER, converged INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ctx_working_memories(
           id TEXT PRIMARY KEY, agent TEXT, agents INTEGER, separated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ctx_task_contracts(
           id TEXT PRIMARY KEY, agent TEXT, tasks INTEGER, contracted INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ctx_eocc_compactions(
           id TEXT PRIMARY KEY, agent TEXT, sessions INTEGER, compacted INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ctx_single_action_compactions(
           id TEXT PRIMARY KEY, agent TEXT, steps INTEGER, compacted INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ctx_evidence_retentions(
           id TEXT PRIMARY KEY, agent TEXT, artifacts INTEGER, retained INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ctx_window_sizings(
           id TEXT PRIMARY KEY, agent TEXT, agents INTEGER, sized INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ctx_jit_retrievals(
           id TEXT PRIMARY KEY, agent TEXT, loads INTEGER, ondemand INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ctx_structured_noteses(
           id TEXT PRIMARY KEY, agent TEXT, notes INTEGER, structured INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ctx_subagent_clean_windows(
           id TEXT PRIMARY KEY, agent TEXT, subtasks INTEGER, isolated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ctx_slice_budgets(
           id TEXT PRIMARY KEY, agent TEXT, slices INTEGER, capped INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mem_acted_on_rates(
           id TEXT PRIMARY KEY, agent TEXT, retrievals INTEGER, acted INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mem_fact_overwrites(
           id TEXT PRIMARY KEY, agent TEXT, facts INTEGER, overwritten INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mem_grep_retrievals(
           id TEXT PRIMARY KEY, agent TEXT, queries INTEGER, compared INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mem_vendor_benchmarks(
           id TEXT PRIMARY KEY, agent TEXT, benchmarks INTEGER, verified INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mem_implementation_swaps(
           id TEXT PRIMARY KEY, agent TEXT, swaps INTEGER, measured INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mem_changed_facts(
           id TEXT PRIMARY KEY, agent TEXT, episodes INTEGER, completed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mem_combined_retrievals(
           id TEXT PRIMARY KEY, agent TEXT, combos INTEGER, evaluated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mem_background_tidies(
           id TEXT PRIMARY KEY, agent TEXT, summaries INTEGER, editable INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mem_technique_measurements(
           id TEXT PRIMARY KEY, agent TEXT, techniques INTEGER, measured INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mem_repo_context_files(
           id TEXT PRIMARY KEY, agent TEXT, files INTEGER, evaluated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS skill_negative_examples(
           id TEXT PRIMARY KEY, agent TEXT, skills INTEGER, negative INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS skill_trigger_rates(
           id TEXT PRIMARY KEY, agent TEXT, skills INTEGER, monitored INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS skill_three_file_separations(
           id TEXT PRIMARY KEY, agent TEXT, projects INTEGER, separated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS skill_instruction_altitudes(
           id TEXT PRIMARY KEY, agent TEXT, prompts INTEGER, calibrated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS skill_progressive_disclosures(
           id TEXT PRIMARY KEY, agent TEXT, skills INTEGER, progressive INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS skill_eval_accuracies(
           id TEXT PRIMARY KEY, agent TEXT, skills INTEGER, evaluated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS skill_convention_concises(
           id TEXT PRIMARY KEY, agent TEXT, files INTEGER, concise INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS skill_procedural_recipes(
           id TEXT PRIMARY KEY, agent TEXT, recipes INTEGER, ondemand INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS skill_memory_consolidations(
           id TEXT PRIMARY KEY, agent TEXT, sessions INTEGER, consolidated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS skill_routing_contracts(
           id TEXT PRIMARY KEY, agent TEXT, skills INTEGER, contracted INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sec_indirect_injections(
           id TEXT PRIMARY KEY, agent TEXT, sources INTEGER, treated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sec_tool_poisonings(
           id TEXT PRIMARY KEY, agent TEXT, tools INTEGER, screened INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sec_approval_forgeries(
           id TEXT PRIMARY KEY, agent TEXT, approvals INTEGER, verified INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sec_self_config_writes(
           id TEXT PRIMARY KEY, agent TEXT, paths INTEGER, guarded INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sec_git_hooks_guards(
           id TEXT PRIMARY KEY, agent TEXT, repos INTEGER, guarded INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sec_cross_agent_boundaries(
           id TEXT PRIMARY KEY, agent TEXT, links INTEGER, bounded INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sec_remote_tunnels(
           id TEXT PRIMARY KEY, agent TEXT, tunnels INTEGER, controlled INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sec_history_forgeries(
           id TEXT PRIMARY KEY, agent TEXT, histories INTEGER, authenticated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sec_adaptive_attacks(
           id TEXT PRIMARY KEY, agent TEXT, attacks INTEGER, blocked INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sec_defense_depths(
           id TEXT PRIMARY KEY, agent TEXT, layers INTEGER, active INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mcp_definition_hash_pins(
           id TEXT PRIMARY KEY, agent TEXT, tools INTEGER, pinned INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mcp_rug_pulls(
           id TEXT PRIMARY KEY, agent TEXT, changes INTEGER, reapproved INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mcp_annotation_hints(
           id TEXT PRIMARY KEY, agent TEXT, annotations INTEGER, enforced INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mcp_local_launch_commands(
           id TEXT PRIMARY KEY, agent TEXT, configs INTEGER, approved INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mcp_bind_addresses(
           id TEXT PRIMARY KEY, agent TEXT, servers INTEGER, loopback INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mcp_server_auths(
           id TEXT PRIMARY KEY, agent TEXT, servers INTEGER, authenticated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mcp_result_scans(
           id TEXT PRIMARY KEY, agent TEXT, results INTEGER, scanned INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mcp_service_privileges(
           id TEXT PRIMARY KEY, agent TEXT, keys INTEGER, scoped INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mcp_project_autoexecs(
           id TEXT PRIMARY KEY, agent TEXT, servers INTEGER, isolated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mcp_malicious_detections(
           id TEXT PRIMARY KEY, agent TEXT, calls INTEGER, detected INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cost_cache_write_shares(
           id TEXT PRIMARY KEY, agent TEXT, spend INTEGER, tracked INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cost_sticky_routings(
           id TEXT PRIMARY KEY, agent TEXT, routes INTEGER, sticky INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cost_cache_breakevens(
           id TEXT PRIMARY KEY, agent TEXT, caches INTEGER, profitable INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cost_prefix_orderings(
           id TEXT PRIMARY KEY, agent TEXT, prompts INTEGER, ordered INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cost_escalation_doubles(
           id TEXT PRIMARY KEY, agent TEXT, escalations INTEGER, accounted INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cost_router_fees(
           id TEXT PRIMARY KEY, agent TEXT, routers INTEGER, accounted INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cost_batch_apis(
           id TEXT PRIMARY KEY, agent TEXT, jobs INTEGER, batched INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cost_per_successful_tasks(
           id TEXT PRIMARY KEY, agent TEXT, tasks INTEGER, succeeded INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cost_loop_multipliers(
           id TEXT PRIMARY KEY, agent TEXT, loops INTEGER, bounded INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cost_system_prompt_caches(
           id TEXT PRIMARY KEY, agent TEXT, prompts INTEGER, cached INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ovr_catch_probabilities(
           id TEXT PRIMARY KEY, agent TEXT, reviews INTEGER, caught INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ovr_attention_volumes(
           id TEXT PRIMARY KEY, agent TEXT, actions INTEGER, reviewed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ovr_vigilance_decays(
           id TEXT PRIMARY KEY, agent TEXT, prompts INTEGER, vigilant INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ovr_deskillings(
           id TEXT PRIMARY KEY, agent TEXT, skills INTEGER, practiced INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ovr_canary_probes(
           id TEXT PRIMARY KEY, agent TEXT, probes INTEGER, caught INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ovr_expected_loss_gates(
           id TEXT PRIMARY KEY, agent TEXT, actions INTEGER, gated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ovr_batch_reviews(
           id TEXT PRIMARY KEY, agent TEXT, batches INTEGER, reviewed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ovr_precommitments(
           id TEXT PRIMARY KEY, agent TEXT, boundaries INTEGER, committed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ovr_approval_training_signals(
           id TEXT PRIMARY KEY, agent TEXT, approvals INTEGER, quality INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ovr_approval_theaters(
           id TEXT PRIMARY KEY, agent TEXT, signoffs INTEGER, checked INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS att_attention_budgets(
           id TEXT PRIMARY KEY, agent TEXT, reviews INTEGER, within INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS att_reversibility_tiers(
           id TEXT PRIMARY KEY, agent TEXT, actions INTEGER, tiered INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS att_async_approvals(
           id TEXT PRIMARY KEY, agent TEXT, approvals INTEGER, asyncdone INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS att_state_serializations(
           id TEXT PRIMARY KEY, agent TEXT, pauses INTEGER, serialized INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS att_exception_oversights(
           id TEXT PRIMARY KEY, agent TEXT, actions INTEGER, exception INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS att_approval_qualities(
           id TEXT PRIMARY KEY, agent TEXT, approvals INTEGER, quality INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS att_cumulative_exposures(
           id TEXT PRIMARY KEY, agent TEXT, sequences INTEGER, tracked INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS att_oversight_modeses(
           id TEXT PRIMARY KEY, agent TEXT, modes INTEGER, active INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS att_plan_level_reviews(
           id TEXT PRIMARY KEY, agent TEXT, plans INTEGER, reviewed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS att_infra_boundaries(
           id TEXT PRIMARY KEY, agent TEXT, boundaries INTEGER, enforced INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS obs_tool_selection_accuracies(
           id TEXT PRIMARY KEY, agent TEXT, calls INTEGER, correct INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS obs_task_completions(
           id TEXT PRIMARY KEY, agent TEXT, tasks INTEGER, completed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS obs_recursive_loops(
           id TEXT PRIMARY KEY, agent TEXT, loops INTEGER, detected INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS obs_cost_drifts(
           id TEXT PRIMARY KEY, agent TEXT, workflows INTEGER, stable INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS obs_hallucination_rates(
           id TEXT PRIMARY KEY, agent TEXT, outputs INTEGER, grounded INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS obs_http200_failures(
           id TEXT PRIMARY KEY, agent TEXT, calls INTEGER, verified INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS obs_empty_tool_results(
           id TEXT PRIMARY KEY, agent TEXT, results INTEGER, valid INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS obs_annotation_queues(
           id TEXT PRIMARY KEY, agent TEXT, traces INTEGER, annotated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS obs_incident_loops(
           id TEXT PRIMARY KEY, agent TEXT, incidents INTEGER, closed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS obs_decision_graphs(
           id TEXT PRIMARY KEY, agent TEXT, runs INTEGER, graphed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS lin_snapshot_pins(
           id TEXT PRIMARY KEY, agent TEXT, runs INTEGER, pinned INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS lin_content_addresses(
           id TEXT PRIMARY KEY, agent TEXT, datasets INTEGER, addressed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS lin_schema_versions(
           id TEXT PRIMARY KEY, agent TEXT, datasets INTEGER, versioned INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS lin_transform_lineages(
           id TEXT PRIMARY KEY, agent TEXT, pipelines INTEGER, traced INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS lin_point_in_times(
           id TEXT PRIMARY KEY, agent TEXT, features INTEGER, correct INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS lin_backfill_versions(
           id TEXT PRIMARY KEY, agent TEXT, backfills INTEGER, versioned INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS lin_semantic_contexts(
           id TEXT PRIMARY KEY, agent TEXT, datasets INTEGER, pinned INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS lin_impact_analyses(
           id TEXT PRIMARY KEY, agent TEXT, sources INTEGER, mapped INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS lin_label_versions(
           id TEXT PRIMARY KEY, agent TEXT, datasets INTEGER, versioned INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS lin_reproduce_checks(
           id TEXT PRIMARY KEY, agent TEXT, runs INTEGER, reproduced INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sout_syntax_layers(
           id TEXT PRIMARY KEY, agent TEXT, outputs INTEGER, parsed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sout_schema_layers(
           id TEXT PRIMARY KEY, agent TEXT, outputs INTEGER, valid INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sout_semantic_layers(
           id TEXT PRIMARY KEY, agent TEXT, outputs INTEGER, correct INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sout_salvage_steps(
           id TEXT PRIMARY KEY, agent TEXT, failures INTEGER, salvaged INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sout_retry_feedbacks(
           id TEXT PRIMARY KEY, agent TEXT, failures INTEGER, recovered INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sout_cross_steps(
           id TEXT PRIMARY KEY, agent TEXT, steps INTEGER, informed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sout_truncations(
           id TEXT PRIMARY KEY, agent TEXT, outputs INTEGER, complete INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sout_dead_letters(
           id TEXT PRIMARY KEY, agent TEXT, exhausted INTEGER, queued INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sout_refusal_kinds(
           id TEXT PRIMARY KEY, agent TEXT, outputs INTEGER, handled INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sout_repair_logs(
           id TEXT PRIMARY KEY, agent TEXT, repairs INTEGER, logged INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS chaos_crash_faults(
           id TEXT PRIMARY KEY, agent TEXT, trials INTEGER, survived INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS chaos_omission_faults(
           id TEXT PRIMARY KEY, agent TEXT, trials INTEGER, survived INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS chaos_value_faults(
           id TEXT PRIMARY KEY, agent TEXT, trials INTEGER, survived INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS chaos_trigger_verifies(
           id TEXT PRIMARY KEY, agent TEXT, trials INTEGER, triggered INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS chaos_burst_patterns(
           id TEXT PRIMARY KEY, agent TEXT, patterns INTEGER, covered INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS chaos_rate_limits(
           id TEXT PRIMARY KEY, agent TEXT, trials INTEGER, survived INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS chaos_cascade_drops(
           id TEXT PRIMARY KEY, agent TEXT, trials INTEGER, recovered INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS chaos_diagnoses(
           id TEXT PRIMARY KEY, agent TEXT, faults INTEGER, diagnosed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS chaos_silent_200s(
           id TEXT PRIMARY KEY, agent TEXT, trials INTEGER, detected INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS chaos_recovery_paths(
           id TEXT PRIMARY KEY, agent TEXT, trials INTEGER, recovered INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS inj_indirect_rags(
           id TEXT PRIMARY KEY, agent TEXT, attacks INTEGER, caught INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS inj_tool_hijacks(
           id TEXT PRIMARY KEY, agent TEXT, attacks INTEGER, caught INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS inj_benign_fprs(
           id TEXT PRIMARY KEY, agent TEXT, benign INTEGER, passed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS inj_target_admissions(
           id TEXT PRIMARY KEY, agent TEXT, actions INTEGER, admitted INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS inj_sanitizers(
           id TEXT PRIMARY KEY, agent TEXT, chunks INTEGER, cleaned INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS inj_span_vetoes(
           id TEXT PRIMARY KEY, agent TEXT, refusals INTEGER, upheld INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS inj_datamarkings(
           id TEXT PRIMARY KEY, agent TEXT, chunks INTEGER, marked INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS inj_stripped_classifiers(
           id TEXT PRIMARY KEY, agent TEXT, actions INTEGER, judged INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS inj_adaptive_attacks(
           id TEXT PRIMARY KEY, agent TEXT, attacks INTEGER, blocked INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS inj_embedded_contexts(
           id TEXT PRIMARY KEY, agent TEXT, attacks INTEGER, caught INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS inf_ttft_budgets(
           id TEXT PRIMARY KEY, agent TEXT, requests INTEGER, within INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS inf_tpot_budgets(
           id TEXT PRIMARY KEY, agent TEXT, requests INTEGER, within INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS inf_continuous_batches(
           id TEXT PRIMARY KEY, agent TEXT, steps INTEGER, filled INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS inf_paged_kvs(
           id TEXT PRIMARY KEY, agent TEXT, blocks INTEGER, used INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS inf_speculative_decodes(
           id TEXT PRIMARY KEY, agent TEXT, drafts INTEGER, accepted INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS inf_quantizations(
           id TEXT PRIMARY KEY, agent TEXT, evals INTEGER, kept INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS inf_prefix_caches(
           id TEXT PRIMARY KEY, agent TEXT, requests INTEGER, hit INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS inf_disaggregations(
           id TEXT PRIMARY KEY, agent TEXT, requests INTEGER, within INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS inf_kv_quants(
           id TEXT PRIMARY KEY, agent TEXT, evals INTEGER, kept INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS inf_output_lengths(
           id TEXT PRIMARY KEY, agent TEXT, responses INTEGER, capped INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mem_sleep_consolidations(
           id TEXT PRIMARY KEY, agent TEXT, memories INTEGER, kept INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mem_interference_forgets(
           id TEXT PRIMARY KEY, agent TEXT, memories INTEGER, pruned INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mem_engram_maturations(
           id TEXT PRIMARY KEY, agent TEXT, memories INTEGER, matured INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mem_reconsolidations(
           id TEXT PRIMARY KEY, agent TEXT, retrievals INTEGER, reconciled INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mem_multi_cues(
           id TEXT PRIMARY KEY, agent TEXT, queries INTEGER, recalled INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mem_degenerate_forgets(
           id TEXT PRIMARY KEY, agent TEXT, decisions INTEGER, acted INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mem_cross_levels(
           id TEXT PRIMARY KEY, agent TEXT, episodes INTEGER, transferred INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mem_governed_consolidations(
           id TEXT PRIMARY KEY, agent TEXT, consolidations INTEGER, gated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mem_faulty_consolidations(
           id TEXT PRIMARY KEY, agent TEXT, tasks INTEGER, kept INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mem_episodic_retentions(
           id TEXT PRIMARY KEY, agent TEXT, episodes INTEGER, retained INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS fv_intent_formalizations(
           id TEXT PRIMARY KEY, agent TEXT, instructions INTEGER, formalized INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS fv_precondition_chains(
           id TEXT PRIMARY KEY, agent TEXT, actions INTEGER, satisfied INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS fv_postcondition_checks(
           id TEXT PRIMARY KEY, agent TEXT, actions INTEGER, verified INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS fv_plan_verifications(
           id TEXT PRIMARY KEY, agent TEXT, plans INTEGER, verified INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS fv_conformance_criteria(
           id TEXT PRIMARY KEY, agent TEXT, transitions INTEGER, conforming INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS fv_compound_faults(
           id TEXT PRIMARY KEY, agent TEXT, chains INTEGER, healed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS fv_proof_of_executions(
           id TEXT PRIMARY KEY, agent TEXT, executions INTEGER, attested INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS fv_null_effect_denies(
           id TEXT PRIMARY KEY, agent TEXT, denials INTEGER, nullified INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS fv_recovery_guidances(
           id TEXT PRIMARY KEY, agent TEXT, blocks INTEGER, guided INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS fv_required_followups(
           id TEXT PRIMARY KEY, agent TEXT, paths INTEGER, complete INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mm_mirage_detections(
           id TEXT PRIMARY KEY, agent TEXT, trials INTEGER, grounded INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mm_identifier_anonymizations(
           id TEXT PRIMARY KEY, agent TEXT, evals INTEGER, kept INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mm_blank_refusals(
           id TEXT PRIMARY KEY, agent TEXT, trials INTEGER, refused INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mm_false_refusals(
           id TEXT PRIMARY KEY, agent TEXT, trials INTEGER, answered INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mm_visual_citations(
           id TEXT PRIMARY KEY, agent TEXT, claims INTEGER, cited INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mm_cross_modal_consistencies(
           id TEXT PRIMARY KEY, agent TEXT, pairs INTEGER, consistent INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mm_ocr_confidences(
           id TEXT PRIMARY KEY, agent TEXT, regions INTEGER, gated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mm_layout_groundings(
           id TEXT PRIMARY KEY, agent TEXT, documents INTEGER, correct INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mm_temporal_groundings(
           id TEXT PRIMARY KEY, agent TEXT, events INTEGER, located INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mm_modality_dropouts(
           id TEXT PRIMARY KEY, agent TEXT, trials INTEGER, degraded INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mkt_sequential_auctions(
           id TEXT PRIMARY KEY, agent TEXT, steps INTEGER, allocated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mkt_bid_shadings(
           id TEXT PRIMARY KEY, agent TEXT, bids INTEGER, profitable INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mkt_imperfect_competitions(
           id TEXT PRIMARY KEY, agent TEXT, markets INTEGER, sustained INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mkt_price_of_anarchies(
           id TEXT PRIMARY KEY, agent TEXT, auctions INTEGER, efficient INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mkt_credit_assignments(
           id TEXT PRIMARY KEY, agent TEXT, trajectories INTEGER, credited INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mkt_expected_value_bids(
           id TEXT PRIMARY KEY, agent TEXT, bids INTEGER, calibrated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mkt_collusion_detections(
           id TEXT PRIMARY KEY, agent TEXT, markets INTEGER, clean INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mkt_budget_feasibilities(
           id TEXT PRIMARY KEY, agent TEXT, auctions INTEGER, feasible INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mkt_market_thicknesses(
           id TEXT PRIMARY KEY, agent TEXT, tasks INTEGER, thick INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mkt_settlement_integrities(
           id TEXT PRIMARY KEY, agent TEXT, settlements INTEGER, consistent INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS lh_hierarchical_decompositions(
           id TEXT PRIMARY KEY, agent TEXT, tasks INTEGER, decomposed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS lh_replanning_loops(
           id TEXT PRIMARY KEY, agent TEXT, deviations INTEGER, replanned INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS lh_milestone_gates(
           id TEXT PRIMARY KEY, agent TEXT, milestones INTEGER, gated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS lh_goal_drift_guards(
           id TEXT PRIMARY KEY, agent TEXT, trajectories INTEGER, aligned INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS lh_lookahead_plannings(
           id TEXT PRIMARY KEY, agent TEXT, decisions INTEGER, lookahead INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS lh_receding_commitments(
           id TEXT PRIMARY KEY, agent TEXT, plans INTEGER, bounded INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS lh_goal_anchorings(
           id TEXT PRIMARY KEY, agent TEXT, subtasks INTEGER, anchored INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS lh_constraint_trackings(
           id TEXT PRIMARY KEY, agent TEXT, constraints INTEGER, honored INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS lh_reliability_horizons(
           id TEXT PRIMARY KEY, agent TEXT, tasks INTEGER, reliable INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS lh_subplanning_errors(
           id TEXT PRIMARY KEY, agent TEXT, errors INTEGER, caught INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS oc_observation_maskings(
           id TEXT PRIMARY KEY, agent TEXT, observations INTEGER, masked INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS oc_batched_maskings(
           id TEXT PRIMARY KEY, agent TEXT, batches INTEGER, preserved INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS oc_masking_windows(
           id TEXT PRIMARY KEY, agent TEXT, agents INTEGER, tuned INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS oc_trajectory_elongations(
           id TEXT PRIMARY KEY, agent TEXT, trajectories INTEGER, detected INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS oc_action_preservings(
           id TEXT PRIMARY KEY, agent TEXT, steps INTEGER, preserved INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS oc_missing_histories(
           id TEXT PRIMARY KEY, agent TEXT, trials INTEGER, succeeded INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS oc_observation_shares(
           id TEXT PRIMARY KEY, agent TEXT, turns INTEGER, controlled INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS oc_hybrid_compactions(
           id TEXT PRIMARY KEY, agent TEXT, sessions INTEGER, hybrid INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS oc_failure_signal_keeps(
           id TEXT PRIMARY KEY, agent TEXT, failures INTEGER, kept INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS oc_cache_hostile_summaries(
           id TEXT PRIMARY KEY, agent TEXT, summaries INTEGER, friendly INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cs_consensus_validities(
           id TEXT PRIMARY KEY, agent TEXT, runs INTEGER, valid INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cs_consensus_livenesses(
           id TEXT PRIMARY KEY, agent TEXT, runs INTEGER, converged INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cs_byzantine_tolerances(
           id TEXT PRIMARY KEY, agent TEXT, runs INTEGER, tolerated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cs_group_size_limits(
           id TEXT PRIMARY KEY, agent TEXT, groups INTEGER, bounded INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cs_adversary_prompts(
           id TEXT PRIMARY KEY, agent TEXT, runs INTEGER, unharmed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cs_termination_votes(
           id TEXT PRIMARY KEY, agent TEXT, votes INTEGER, quorate INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cs_equivocation_guards(
           id TEXT PRIMARY KEY, agent TEXT, messages INTEGER, consistent INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cs_debate_costs(
           id TEXT PRIMARY KEY, agent TEXT, debates INTEGER, beneficial INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cs_constraint_restatements(
           id TEXT PRIMARY KEY, agent TEXT, checks INTEGER, honored INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cs_consensus_fallbacks(
           id TEXT PRIMARY KEY, agent TEXT, failures INTEGER, fallback INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ca_group_relative_credits(
           id TEXT PRIMARY KEY, agent TEXT, groups INTEGER, attributed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ca_presence_credit_guards(
           id TEXT PRIMARY KEY, agent TEXT, skills INTEGER, guarded INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ca_first_error_localizations(
           id TEXT PRIMARY KEY, agent TEXT, failures INTEGER, localized INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ca_shapley_credits(
           id TEXT PRIMARY KEY, agent TEXT, episodes INTEGER, allocated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ca_credit_conservations(
           id TEXT PRIMARY KEY, agent TEXT, allocations INTEGER, conserved INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ca_signed_message_credits(
           id TEXT PRIMARY KEY, agent TEXT, messages INTEGER, signed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ca_repair_aware_preferences(
           id TEXT PRIMARY KEY, agent TEXT, repairs INTEGER, rewarded INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ca_handoff_use_audits(
           id TEXT PRIMARY KEY, agent TEXT, handoffs INTEGER, faithful INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ca_error_intro_propagates(
           id TEXT PRIMARY KEY, agent TEXT, errors INTEGER, classified INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ca_skill_change_targets(
           id TEXT PRIMARY KEY, agent TEXT, edits INTEGER, targeted INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sd_differential_distillations(
           id TEXT PRIMARY KEY, agent TEXT, trajectories INTEGER, distilled INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sd_failure_lessons(
           id TEXT PRIMARY KEY, agent TEXT, failures INTEGER, lesson INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sd_hierarchical_skillbanks(
           id TEXT PRIMARY KEY, agent TEXT, skills INTEGER, layered INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sd_experience_labelings(
           id TEXT PRIMARY KEY, agent TEXT, episodes INTEGER, labeled INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sd_procedural_anchorings(
           id TEXT PRIMARY KEY, agent TEXT, runs INTEGER, anchored INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sd_skill_format_standards(
           id TEXT PRIMARY KEY, agent TEXT, skills INTEGER, standardized INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sd_retrieval_precision_scales(
           id TEXT PRIMARY KEY, agent TEXT, queries INTEGER, precise INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sd_boundary_fault_tradeoffs(
           id TEXT PRIMARY KEY, agent TEXT, runs INTEGER, controlled INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sd_recursive_evolutions(
           id TEXT PRIMARY KEY, agent TEXT, iterations INTEGER, evolved INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sd_teacher_dependencies(
           id TEXT PRIMARY KEY, agent TEXT, skills INTEGER, controlled INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS lt_ttft_budgets(
           id TEXT PRIMARY KEY, agent TEXT, requests INTEGER, within INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS lt_streaming_confidence_gates(
           id TEXT PRIMARY KEY, agent TEXT, streams INTEGER, gated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS lt_streaming_race_guards(
           id TEXT PRIMARY KEY, agent TEXT, runs INTEGER, guarded INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS lt_speculative_tool_calls(
           id TEXT PRIMARY KEY, agent TEXT, calls INTEGER, speculated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS lt_unsafe_write_buffers(
           id TEXT PRIMARY KEY, agent TEXT, writes INTEGER, buffered INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS lt_async_io_overlaps(
           id TEXT PRIMARY KEY, agent TEXT, turns INTEGER, overlapped INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS lt_speculation_cancellations(
           id TEXT PRIMARY KEY, agent TEXT, speculations INTEGER, cancelled INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS lt_parallel_tool_latencies(
           id TEXT PRIMARY KEY, agent TEXT, batches INTEGER, parallel INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS lt_status_streamings(
           id TEXT PRIMARY KEY, agent TEXT, runs INTEGER, visible INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS lt_partial_corrections(
           id TEXT PRIMARY KEY, agent TEXT, corrections INTEGER, disclosed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS fr_failure_repeat_guards(
           id TEXT PRIMARY KEY, agent TEXT, failures INTEGER, guarded INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS fr_outage_retries(
           id TEXT PRIMARY KEY, agent TEXT, outages INTEGER, retried INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS fr_error_detail_feedbacks(
           id TEXT PRIMARY KEY, agent TEXT, errors INTEGER, detailed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS fr_verifier_verdict_terses(
           id TEXT PRIMARY KEY, agent TEXT, rejections INTEGER, terse INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS fr_failed_call_redactions(
           id TEXT PRIMARY KEY, agent TEXT, records INTEGER, redacted INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS fr_loop_breakers(
           id TEXT PRIMARY KEY, agent TEXT, loops INTEGER, broken INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS fr_partial_batch_halts(
           id TEXT PRIMARY KEY, agent TEXT, batches INTEGER, halted INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS fr_structured_reflections(
           id TEXT PRIMARY KEY, agent TEXT, recoveries INTEGER, reflected INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS fr_self_recovery_waits(
           id TEXT PRIMARY KEY, agent TEXT, errors INTEGER, waited INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS fr_intervention_predictions(
           id TEXT PRIMARY KEY, agent TEXT, errors INTEGER, predicted INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cf_commons_guards(
           id TEXT PRIMARY KEY, agent TEXT, resources INTEGER, guarded INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cf_rule_proliferation_decays(
           id TEXT PRIMARY KEY, agent TEXT, rules INTEGER, pruned INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cf_information_cascade_guards(
           id TEXT PRIMARY KEY, agent TEXT, decisions INTEGER, independent INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cf_ownership_assignments(
           id TEXT PRIMARY KEY, agent TEXT, tasks INTEGER, owned INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cf_governance_overheads(
           id TEXT PRIMARY KEY, agent TEXT, tokens INTEGER, bounded INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cf_intent_entropy_retentions(
           id TEXT PRIMARY KEY, agent TEXT, specs INTEGER, retained INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cf_convention_stabilities(
           id TEXT PRIMARY KEY, agent TEXT, conventions INTEGER, stable INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cf_emergent_collusion_guards(
           id TEXT PRIMARY KEY, agent TEXT, markets INTEGER, checked INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cf_nonstationarity_trackings(
           id TEXT PRIMARY KEY, agent TEXT, peers INTEGER, tracked INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS cf_free_riding_guards(
           id TEXT PRIMARY KEY, agent TEXT, agents INTEGER, contributing INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS er_pass_caret_ks(
           id TEXT PRIMARY KEY, agent TEXT, tasks INTEGER, allpass INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS er_multi_run_estimates(
           id TEXT PRIMARY KEY, agent TEXT, evals INTEGER, multirun INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS er_power_analyses(
           id TEXT PRIMARY KEY, agent TEXT, evals INTEGER, powered INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS er_tool_sequence_consistencies(
           id TEXT PRIMARY KEY, agent TEXT, traces INTEGER, consistent INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS er_argument_consistencies(
           id TEXT PRIMARY KEY, agent TEXT, calls INTEGER, consistent INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS er_early_divergence_trackings(
           id TEXT PRIMARY KEY, agent TEXT, runs INTEGER, located INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS er_temperature_zero_variances(
           id TEXT PRIMARY KEY, agent TEXT, evals INTEGER, measured INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS er_benchmark_task_audits(
           id TEXT PRIMARY KEY, agent TEXT, tasks INTEGER, audited INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS er_variance_decompositions(
           id TEXT PRIMARY KEY, agent TEXT, evals INTEGER, decomposed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS er_adjacent_rank_distinguishes(
           id TEXT PRIMARY KEY, agent TEXT, pairs INTEGER, distinguishable INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sv_specification_clarities(
           id TEXT PRIMARY KEY, agent TEXT, specs INTEGER, defined INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sv_role_boundaries(
           id TEXT PRIMARY KEY, agent TEXT, roles INTEGER, bounded INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sv_done_definition_checks(
           id TEXT PRIMARY KEY, agent TEXT, tasks INTEGER, checked INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sv_reasoning_action_matches(
           id TEXT PRIMARY KEY, agent TEXT, steps INTEGER, matched INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sv_clarification_requests(
           id TEXT PRIMARY KEY, agent TEXT, cases INTEGER, asked INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sv_minority_signal_retentions(
           id TEXT PRIMARY KEY, agent TEXT, signals INTEGER, reviewed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sv_error_recovery_closures(
           id TEXT PRIMARY KEY, agent TEXT, errors INTEGER, corrected INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sv_shared_state_syncs(
           id TEXT PRIMARY KEY, agent TEXT, states INTEGER, synced INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sv_critical_message_acks(
           id TEXT PRIMARY KEY, agent TEXT, messages INTEGER, acked INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sv_independent_verifications(
           id TEXT PRIMARY KEY, agent TEXT, outputs INTEGER, verified INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS od_input_drift_watches(
           id TEXT PRIMARY KEY, agent TEXT, inputs INTEGER, classified INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS od_model_canary_runs(
           id TEXT PRIMARY KEY, agent TEXT, runs INTEGER, completed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS od_retrieval_drift_watches(
           id TEXT PRIMARY KEY, agent TEXT, queries INTEGER, tracked INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS od_prompt_version_traces(
           id TEXT PRIMARY KEY, agent TEXT, traces INTEGER, versioned INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS od_trace_replay_readies(
           id TEXT PRIMARY KEY, agent TEXT, traces INTEGER, replayable INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS od_acceptance_rate_tracks(
           id TEXT PRIMARY KEY, agent TEXT, drafts INTEGER, measured INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS od_guardrail_trigger_rates(
           id TEXT PRIMARY KEY, agent TEXT, triggers INTEGER, classified INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS od_cost_per_task_tracks(
           id TEXT PRIMARY KEY, agent TEXT, tasks INTEGER, costed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS od_shadow_assist_rollouts(
           id TEXT PRIMARY KEY, agent TEXT, releases INTEGER, shadowed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS od_feedback_to_eval_cases(
           id TEXT PRIMARY KEY, agent TEXT, feedbacks INTEGER, converted INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mu_retrieval_quality_gates(
           id TEXT PRIMARY KEY, agent TEXT, queries INTEGER, relevant INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mu_memory_utilization_checks(
           id TEXT PRIMARY KEY, agent TEXT, facts INTEGER, used INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mu_raw_chunk_retentions(
           id TEXT PRIMARY KEY, agent TEXT, memories INTEGER, rawkept INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mu_hybrid_rerank_uses(
           id TEXT PRIMARY KEY, agent TEXT, queries INTEGER, hybrid INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mu_stale_fact_overwrites(
           id TEXT PRIMARY KEY, agent TEXT, facts INTEGER, updated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mu_coexisting_fact_keeps(
           id TEXT PRIMARY KEY, agent TEXT, facts INTEGER, kept INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mu_conditional_fact_retentions(
           id TEXT PRIMARY KEY, agent TEXT, facts INTEGER, complete INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mu_long_hop_retrievals(
           id TEXT PRIMARY KEY, agent TEXT, queries INTEGER, recalled INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mu_memory_provenance_exposes(
           id TEXT PRIMARY KEY, agent TEXT, memories INTEGER, sourced INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mu_derived_state_exposes(
           id TEXT PRIMARY KEY, agent TEXT, states INTEGER, exposed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ac_goal_shaped_tools(
           id TEXT PRIMARY KEY, agent TEXT, tools INTEGER, goalshaped INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ac_when_to_use_descs(
           id TEXT PRIMARY KEY, agent TEXT, tools INTEGER, bounded INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ac_param_constraint_descs(
           id TEXT PRIMARY KEY, agent TEXT, params INTEGER, constrained INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ac_call_example_embeds(
           id TEXT PRIMARY KEY, agent TEXT, tools INTEGER, exampled INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ac_poka_yoke_inputs(
           id TEXT PRIMARY KEY, agent TEXT, inputs INTEGER, proofed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ac_tool_namespacings(
           id TEXT PRIMARY KEY, agent TEXT, tools INTEGER, namespaced INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ac_meaningful_context_returns(
           id TEXT PRIMARY KEY, agent TEXT, returns INTEGER, readable INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ac_token_efficient_responses(
           id TEXT PRIMARY KEY, agent TEXT, responses INTEGER, paged INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ac_tool_search_discoveries(
           id TEXT PRIMARY KEY, agent TEXT, requests INTEGER, discovered INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ac_read_write_tool_splits(
           id TEXT PRIMARY KEY, agent TEXT, tools INTEGER, split INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS pv_prompt_boundary_minimizes(
           id TEXT PRIMARY KEY, agent TEXT, prompts INTEGER, minimized INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS pv_identifier_tokenizations(
           id TEXT PRIMARY KEY, agent TEXT, identifiers INTEGER, tokenized INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS pv_output_rehydrations(
           id TEXT PRIMARY KEY, agent TEXT, outputs INTEGER, rehydrated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS pv_pre_index_sanitizes(
           id TEXT PRIMARY KEY, agent TEXT, documents INTEGER, sanitized INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS pv_classification_tier_propagates(
           id TEXT PRIMARY KEY, agent TEXT, records INTEGER, propagated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS pv_cache_key_isolations(
           id TEXT PRIMARY KEY, agent TEXT, entries INTEGER, isolated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS pv_dp_aggregate_onlies(
           id TEXT PRIMARY KEY, agent TEXT, releases INTEGER, aggregated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS pv_tee_attestation_checks(
           id TEXT PRIMARY KEY, agent TEXT, sessions INTEGER, attested INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS pv_identifier_vault_separations(
           id TEXT PRIMARY KEY, agent TEXT, workflows INTEGER, separated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS pv_derived_artifact_purges(
           id TEXT PRIMARY KEY, agent TEXT, artifacts INTEGER, purged INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sw_stigmergic_coordinations(
           id TEXT PRIMARY KEY, agent TEXT, tasks INTEGER, marked INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sw_pheromone_decays(
           id TEXT PRIMARY KEY, agent TEXT, marks INTEGER, decayed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sw_quorum_sensing_thresholds(
           id TEXT PRIMARY KEY, agent TEXT, decisions INTEGER, quorate INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sw_work_stealing_claims(
           id TEXT PRIMARY KEY, agent TEXT, tasks INTEGER, claimed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sw_threshold_task_allocations(
           id TEXT PRIMARY KEY, agent TEXT, tasks INTEGER, selfselected INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sw_emergence_monitorings(
           id TEXT PRIMARY KEY, agent TEXT, behaviors INTEGER, monitored INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sw_emergent_deadlock_detects(
           id TEXT PRIMARY KEY, agent TEXT, stalls INTEGER, detected INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sw_layered_swarm_roles(
           id TEXT PRIMARY KEY, agent TEXT, agents INTEGER, layered INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sw_hybrid_coordination_mixes(
           id TEXT PRIMARY KEY, agent TEXT, workflows INTEGER, hybrid INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sw_population_lifecycles(
           id TEXT PRIMARY KEY, agent TEXT, agents INTEGER, governed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS dq_boundary_validations(
           id TEXT PRIMARY KEY, agent TEXT, records INTEGER, validated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS dq_entity_resolutions(
           id TEXT PRIMARY KEY, agent TEXT, entities INTEGER, resolved INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS dq_sentinel_value_detects(
           id TEXT PRIMARY KEY, agent TEXT, fields INTEGER, detected INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS dq_timezone_normalizations(
           id TEXT PRIMARY KEY, agent TEXT, timestamps INTEGER, normalized INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS dq_freshness_thresholds(
           id TEXT PRIMARY KEY, agent TEXT, datasets INTEGER, thresholded INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS dq_completeness_checks(
           id TEXT PRIMARY KEY, agent TEXT, records INTEGER, complete INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS dq_semantic_consistencies(
           id TEXT PRIMARY KEY, agent TEXT, fields INTEGER, consistent INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS dq_quarantine_batches(
           id TEXT PRIMARY KEY, agent TEXT, batches INTEGER, quarantined INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS dq_business_invariant_checks(
           id TEXT PRIMARY KEY, agent TEXT, records INTEGER, checked INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS dq_identity_fragmentations(
           id TEXT PRIMARY KEY, agent TEXT, identities INTEGER, unified INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mg_schema_identity_declares(
           id TEXT PRIMARY KEY, agent TEXT, artifacts INTEGER, declared INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mg_upcast_chain_migrations(
           id TEXT PRIMARY KEY, agent TEXT, artifacts INTEGER, upcasted INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mg_reader_first_rollouts(
           id TEXT PRIMARY KEY, agent TEXT, rollouts INTEGER, readerfirst INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mg_transitive_compatibilities(
           id TEXT PRIMARY KEY, agent TEXT, versions INTEGER, compatible INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mg_user_config_preservations(
           id TEXT PRIMARY KEY, agent TEXT, configs INTEGER, preserved INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mg_migration_receipts(
           id TEXT PRIMARY KEY, agent TEXT, migrations INTEGER, receipted INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mg_breaking_change_classifies(
           id TEXT PRIMARY KEY, agent TEXT, changes INTEGER, classified INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mg_compatibility_matrices(
           id TEXT PRIMARY KEY, agent TEXT, pairs INTEGER, registered INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mg_deprecation_windows(
           id TEXT PRIMARY KEY, agent TEXT, versions INTEGER, windowed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS mg_migration_rollbacks(
           id TEXT PRIMARY KEY, agent TEXT, migrations INTEGER, rollbackable INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ht_over_reliance_detects(
           id TEXT PRIMARY KEY, agent TEXT, suggestions INTEGER, detected INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ht_under_reliance_detects(
           id TEXT PRIMARY KEY, agent TEXT, suggestions INTEGER, detected INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ht_delegation_adoption_splits(
           id TEXT PRIMARY KEY, agent TEXT, decisions INTEGER, separated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ht_confidence_calibrations(
           id TEXT PRIMARY KEY, agent TEXT, predictions INTEGER, calibrated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ht_confirmation_bias_guards(
           id TEXT PRIMARY KEY, agent TEXT, cases INTEGER, guarded INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ht_evidence_grounded_explains(
           id TEXT PRIMARY KEY, agent TEXT, explanations INTEGER, evidenced INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ht_algorithm_aversion_watches(
           id TEXT PRIMARY KEY, agent TEXT, users INTEGER, monitored INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ht_disagreement_signals(
           id TEXT PRIMARY KEY, agent TEXT, decisions INTEGER, surfaced INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ht_reliance_feedback_loops(
           id TEXT PRIMARY KEY, agent TEXT, decisions INTEGER, fed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ht_team_baseline_compares(
           id TEXT PRIMARY KEY, agent TEXT, tasks INTEGER, compared INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS pi_privilege_separations(
           id TEXT PRIMARY KEY, agent TEXT, agents INTEGER, separated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS pi_task_alignment_checks(
           id TEXT PRIMARY KEY, agent TEXT, actions INTEGER, aligned INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS pi_out_of_band_enforcements(
           id TEXT PRIMARY KEY, agent TEXT, actions INTEGER, enforced INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS pi_adaptive_attack_evaluations(
           id TEXT PRIMARY KEY, agent TEXT, defenses INTEGER, evaluated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS pi_structured_input_wrappings(
           id TEXT PRIMARY KEY, agent TEXT, inputs INTEGER, wrapped INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS pi_tool_output_validations(
           id TEXT PRIMARY KEY, agent TEXT, calls INTEGER, validated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS pi_capability_sandboxings(
           id TEXT PRIMARY KEY, agent TEXT, runs INTEGER, sandboxed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS pi_continuous_red_teamings(
           id TEXT PRIMARY KEY, agent TEXT, changes INTEGER, redteamed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS pi_utility_under_attacks(
           id TEXT PRIMARY KEY, agent TEXT, tasks INTEGER, completed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS pi_provenance_bindings(
           id TEXT PRIMARY KEY, agent TEXT, contents INTEGER, bound INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ma_failure_injection_harnesses(
           id TEXT PRIMARY KEY, agent TEXT, scenarios INTEGER, injected INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ma_cascade_radius_metrics(
           id TEXT PRIMARY KEY, agent TEXT, failures INTEGER, measured INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ma_recovery_tier_classifies(
           id TEXT PRIMARY KEY, agent TEXT, modes INTEGER, classified INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ma_failure_attributions(
           id TEXT PRIMARY KEY, agent TEXT, failures INTEGER, attributed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ma_full_trace_retentions(
           id TEXT PRIMARY KEY, agent TEXT, runs INTEGER, retained INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ma_architecture_task_alignments(
           id TEXT PRIMARY KEY, agent TEXT, tasks INTEGER, aligned INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ma_minority_suppression_watches(
           id TEXT PRIMARY KEY, agent TEXT, discussions INTEGER, preserved INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ma_error_amplification_watches(
           id TEXT PRIMARY KEY, agent TEXT, runs INTEGER, controlled INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ma_hub_infection_guards(
           id TEXT PRIMARY KEY, agent TEXT, hubs INTEGER, guarded INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ma_inspector_challengers(
           id TEXT PRIMARY KEY, agent TEXT, runs INTEGER, inspected INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ce_cost_per_outcomes(
           id TEXT PRIMARY KEY, agent TEXT, runs INTEGER, priced INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ce_loop_cost_quadratics(
           id TEXT PRIMARY KEY, agent TEXT, runs INTEGER, controlled INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ce_cache_prefix_layouts(
           id TEXT PRIMARY KEY, agent TEXT, prompts INTEGER, laid INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ce_cache_breakeven_checks(
           id TEXT PRIMARY KEY, agent TEXT, prefixes INTEGER, checked INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ce_difficulty_routings(
           id TEXT PRIMARY KEY, agent TEXT, requests INTEGER, routed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ce_budget_ledger_ceilings(
           id TEXT PRIMARY KEY, agent TEXT, calls INTEGER, ledgered INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ce_output_length_caps(
           id TEXT PRIMARY KEY, agent TEXT, steps INTEGER, capped INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ce_context_editings(
           id TEXT PRIMARY KEY, agent TEXT, turns INTEGER, edited INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ce_failure_escalation_onces(
           id TEXT PRIMARY KEY, agent TEXT, failures INTEGER, escalated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS ce_tool_surface_prunings(
           id TEXT PRIMARY KEY, agent TEXT, tools INTEGER, pruned INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS tp_topology_selections(
           id TEXT PRIMARY KEY, agent TEXT, tasks INTEGER, fitted INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS tp_coordination_taxes(
           id TEXT PRIMARY KEY, agent TEXT, runs INTEGER, measured INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS tp_agent_count_plateaus(
           id TEXT PRIMARY KEY, agent TEXT, teams INTEGER, capped INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS tp_central_circuit_breakers(
           id TEXT PRIMARY KEY, agent TEXT, runs INTEGER, broken INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS tp_simple_pattern_firsts(
           id TEXT PRIMARY KEY, agent TEXT, features INTEGER, simplified INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS tp_fanout_fanin_merges(
           id TEXT PRIMARY KEY, agent TEXT, tasks INTEGER, merged INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS tp_supervisor_bottlenecks(
           id TEXT PRIMARY KEY, agent TEXT, supervisors INTEGER, balanced INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS tp_evidence_only_boards(
           id TEXT PRIMARY KEY, agent TEXT, posts INTEGER, evidenced INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS tp_rule_lifecycle_prunings(
           id TEXT PRIMARY KEY, agent TEXT, rules INTEGER, pruned INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS tp_shared_resource_quotas(
           id TEXT PRIMARY KEY, agent TEXT, resources INTEGER, quotaed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS jg_judge_validity_checks(
           id TEXT PRIMARY KEY, agent TEXT, judges INTEGER, validated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS jg_kappa_gate_metrics(
           id TEXT PRIMARY KEY, agent TEXT, gates INTEGER, corrected INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS jg_position_bias_audits(
           id TEXT PRIMARY KEY, agent TEXT, judges INTEGER, audited INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS jg_self_preference_checks(
           id TEXT PRIMARY KEY, agent TEXT, pairs INTEGER, checked INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS jg_scaffold_variance_splits(
           id TEXT PRIMARY KEY, agent TEXT, scores INTEGER, split INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS jg_benchmark_task_audits(
           id TEXT PRIMARY KEY, agent TEXT, tasks INTEGER, audited INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS jg_private_holdout_sets(
           id TEXT PRIMARY KEY, agent TEXT, suites INTEGER, held INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS jg_search_time_contaminations(
           id TEXT PRIMARY KEY, agent TEXT, runs INTEGER, guarded INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS jg_ranking_stability_checks(
           id TEXT PRIMARY KEY, agent TEXT, rankings INTEGER, stable INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS jg_gate_authority_reviews(
           id TEXT PRIMARY KEY, agent TEXT, gates INTEGER, reviewed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sb_disposable_runtimes(
           id TEXT PRIMARY KEY, agent TEXT, runs INTEGER, disposed INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sb_egress_proxy_allowlists(
           id TEXT PRIMARY KEY, agent TEXT, routes INTEGER, allowlisted INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sb_secrets_outside_sandboxes(
           id TEXT PRIMARY KEY, agent TEXT, runs INTEGER, isolated INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sb_readonly_root_fses(
           id TEXT PRIMARY KEY, agent TEXT, sandboxes INTEGER, readonly INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sb_capability_drops(
           id TEXT PRIMARY KEY, agent TEXT, sandboxes INTEGER, dropped INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sb_per_task_tool_scopes(
           id TEXT PRIMARY KEY, agent TEXT, tasks INTEGER, scoped INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sb_short_lived_credentials(
           id TEXT PRIMARY KEY, agent TEXT, credentials INTEGER, issued INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sb_policy_outside_models(
           id TEXT PRIMARY KEY, agent TEXT, policies INTEGER, externalized INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sb_blast_radius_bounds(
           id TEXT PRIMARY KEY, agent TEXT, scenarios INTEGER, bounded INTEGER,
           verdict TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS sb_snapshot_rollbacks(
           id TEXT PRIMARY KEY, agent TEXT, runs INTEGER, snapshotted INTEGER,
           verdict TEXT, created_at_ms INTEGER);
",
      )
      .map_err(|e| e.to_string())?;
    // 老库 schedules 补列（重叠策略/backfill）
    let cols: Vec<String> = {
      let mut stmt = self.conn.prepare("PRAGMA table_info(schedules)")
        .map_err(|e| e.to_string())?;
      let rows = stmt.query_map([], |r| r.get::<_, String>(1))
        .map_err(|e| e.to_string())?;
      rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?
    };
    for (col, ddl) in [
      ("overlap_policy", "ALTER TABLE schedules ADD COLUMN overlap_policy TEXT DEFAULT 'skip'"),
      ("parallel_limit", "ALTER TABLE schedules ADD COLUMN parallel_limit INTEGER DEFAULT 1"),
      ("backfill", "ALTER TABLE schedules ADD COLUMN backfill INTEGER DEFAULT 0"),
    ] {
      if !cols.iter().any(|c| c == col) {
        self.conn.execute(ddl, []).map_err(|e| e.to_string())?;
      }
    }
    // 老库 artifacts 补列（版本化：version/note）
    let acols: Vec<String> = {
      let mut stmt = self.conn.prepare("PRAGMA table_info(artifacts)")
        .map_err(|e| e.to_string())?;
      let rows = stmt.query_map([], |r| r.get::<_, String>(1))
        .map_err(|e| e.to_string())?;
      rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?
    };
    for (col, ddl) in [
      ("version", "ALTER TABLE artifacts ADD COLUMN version INTEGER DEFAULT 1"),
      ("note", "ALTER TABLE artifacts ADD COLUMN note TEXT DEFAULT ''"),
    ] {
      if !acols.iter().any(|c| c == col) {
        self.conn.execute(ddl, []).map_err(|e| e.to_string())?;
      }
    }
    Ok(())
  }

  pub fn append_event(&self, goal_id: &str, kind: &str, payload: &str) -> Result<Event, String> {
    let seq: i64 = self
      .conn
      .query_row(
        "SELECT COALESCE(MAX(seq),0)+1 FROM events WHERE goal_id=?1",
        params![goal_id],
        |r| r.get(0),
      )
      .map_err(|e| e.to_string())?;
    let ev = Event {
      goal_id: goal_id.into(),
      seq,
      kind: kind.into(),
      payload: payload.into(),
      created_at_ms: now_ms(),
    };
    self
      .conn
      .execute(
        "INSERT INTO events(goal_id,seq,kind,payload,created_at_ms) VALUES(?1,?2,?3,?4,?5)",
        params![ev.goal_id, ev.seq, ev.kind, ev.payload, ev.created_at_ms],
      )
      .map_err(|e| e.to_string())?;
    Ok(ev)
  }

  pub fn list_events(&self, goal_id: &str, after_seq: i64) -> Result<Vec<Event>, String> {
    let mut stmt = self
      .conn
      .prepare("SELECT goal_id,seq,kind,payload,created_at_ms FROM events WHERE goal_id=?1 AND seq>?2 ORDER BY seq")
      .map_err(|e| e.to_string())?;
    let rows = stmt
      .query_map(params![goal_id, after_seq], |r| {
        Ok(Event {
          goal_id: r.get(0)?,
          seq: r.get(1)?,
          kind: r.get(2)?,
          payload: r.get(3)?,
          created_at_ms: r.get(4)?,
        })
      })
      .map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
  }
}
