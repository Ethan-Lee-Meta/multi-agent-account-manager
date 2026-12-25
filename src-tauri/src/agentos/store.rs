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
           created_at_ms INTEGER, updated_at_ms INTEGER, version INTEGER DEFAULT 1);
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
           name TEXT, content TEXT, created_at_ms INTEGER, hash TEXT DEFAULT '');
         CREATE TABLE IF NOT EXISTS canvas_pools(
           id TEXT PRIMARY KEY, name TEXT, capability TEXT,
           strategy TEXT, created_at_ms INTEGER);
         CREATE TABLE IF NOT EXISTS canvas_pool_members(
           pool_id TEXT, provider_id TEXT, account_uuid TEXT, label TEXT,
           priority INTEGER, PRIMARY KEY(pool_id, provider_id, account_uuid));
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
    // 阶段1：画布项目版本号 / 素材 SHA-256 去重列（老库补列）
    for (table, col, ddl) in [
      ("canvas_projects", "version", "ALTER TABLE canvas_projects ADD COLUMN version INTEGER DEFAULT 1"),
      ("canvas_materials", "hash", "ALTER TABLE canvas_materials ADD COLUMN hash TEXT DEFAULT ''"),
    ] {
      let tcols: Vec<String> = {
        let mut stmt = self.conn.prepare(&format!("PRAGMA table_info({table})"))
          .map_err(|e| e.to_string())?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(1))
          .map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?
      };
      if !tcols.iter().any(|c| c == col) {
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
