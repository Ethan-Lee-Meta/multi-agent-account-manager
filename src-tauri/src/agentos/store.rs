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
         CREATE TABLE IF NOT EXISTS trigger_logs(
           id TEXT PRIMARY KEY, source TEXT, detail TEXT, ok INTEGER, created_at_ms INTEGER);",
      )
      .map_err(|e| e.to_string())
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
