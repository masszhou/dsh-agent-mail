-- v2 on-disk mailbox ABI. Changes below are strictly additive.
CREATE TABLE IF NOT EXISTS jobs(
  id TEXT PRIMARY KEY, source TEXT, task_key TEXT, request TEXT, previous TEXT,
  state TEXT, code TEXT, actor TEXT, seq INTEGER DEFAULT 0, updated TEXT,
  notified INTEGER DEFAULT 0, result TEXT);
CREATE TABLE IF NOT EXISTS deliveries(
  id TEXT PRIMARY KEY, digest TEXT, job TEXT);
CREATE TABLE IF NOT EXISTS events(
  job TEXT, seq INTEGER, state TEXT, code TEXT, stamp TEXT, PRIMARY KEY(job,seq));
CREATE TABLE IF NOT EXISTS codex_usage(job TEXT PRIMARY KEY, facts TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS job_progress(
  job TEXT PRIMARY KEY, settings TEXT NOT NULL, stages TEXT DEFAULT '[]', steps INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS cancel(job TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS rejected(id TEXT PRIMARY KEY, code TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS execution(job TEXT PRIMARY KEY, mode TEXT NOT NULL, check_exit INTEGER);
CREATE INDEX IF NOT EXISTS jobs_by_key ON jobs(task_key);
CREATE INDEX IF NOT EXISTS jobs_by_state ON jobs(state);
CREATE INDEX IF NOT EXISTS deliveries_by_job ON deliveries(job);
CREATE INDEX IF NOT EXISTS events_by_state_stamp ON events(state,stamp);
CREATE TABLE IF NOT EXISTS agent_runs(
  job TEXT PRIMARY KEY, grant_id TEXT NOT NULL, parent TEXT UNIQUE, depth INTEGER NOT NULL,
  intent TEXT NOT NULL, snapshot TEXT, calls INTEGER DEFAULT 0, trace TEXT, artifact TEXT);
CREATE TABLE IF NOT EXISTS agent_checks(
  job TEXT NOT NULL, seq INTEGER NOT NULL, action TEXT NOT NULL, program_digest TEXT NOT NULL,
  exit INTEGER NOT NULL, output_digest TEXT NOT NULL, verified INTEGER NOT NULL, PRIMARY KEY(job,seq));
CREATE TABLE IF NOT EXISTS agent_questions(job TEXT PRIMARY KEY, summary TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS source_pins(job TEXT PRIMARY KEY, revision TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS test_windows(
  id TEXT PRIMARY KEY, target TEXT NOT NULL, grant_id TEXT NOT NULL, revision TEXT NOT NULL,
  origin TEXT NOT NULL, minutes INTEGER NOT NULL, max_minutes INTEGER NOT NULL,
  state TEXT NOT NULL, latest TEXT NOT NULL, expires_at TEXT, hard_end TEXT, proof TEXT,
  cleanup_due INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS window_releases(
  root TEXT PRIMARY KEY, latest TEXT UNIQUE NOT NULL, grant_id TEXT NOT NULL, revision TEXT NOT NULL,
  target TEXT NOT NULL, review TEXT NOT NULL, stamp TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS window_access(
  root TEXT PRIMARY KEY, grant_id TEXT NOT NULL, elevated INTEGER NOT NULL CHECK(elevated IN (0,1)));
CREATE TABLE IF NOT EXISTS window_recovery_access(
  job TEXT PRIMARY KEY, root TEXT NOT NULL, grant_id TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS window_recovery_pins(
  job TEXT PRIMARY KEY, digest TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS window_turns(
  job TEXT PRIMARY KEY, root TEXT NOT NULL, action TEXT NOT NULL, parent TEXT,
  old_state TEXT, launched INTEGER DEFAULT 0, proposed TEXT, evidence TEXT);
CREATE TABLE IF NOT EXISTS plan_runs(
  plan TEXT PRIMARY KEY, origin TEXT NOT NULL UNIQUE, continuation TEXT UNIQUE);
CREATE TABLE IF NOT EXISTS promotions(
  job TEXT PRIMARY KEY, destination TEXT NOT NULL, pins TEXT NOT NULL, summary TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS resolutions(
  job TEXT PRIMARY KEY, seq INTEGER NOT NULL, consumed INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS product_decisions(
  job TEXT PRIMARY KEY, seq INTEGER NOT NULL, choice TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS trace_frames(
  job TEXT NOT NULL, seq INTEGER NOT NULL, frame TEXT NOT NULL, digest TEXT NOT NULL,
  PRIMARY KEY(job,seq));
CREATE TABLE IF NOT EXISTS mailbox_identity(id TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS work_items(
  id TEXT PRIMARY KEY,goal TEXT NOT NULL,target TEXT NOT NULL,owner TEXT NOT NULL,status TEXT NOT NULL,
  spent INTEGER NOT NULL DEFAULT 0,budget INTEGER NOT NULL DEFAULT 7200,updated TEXT NOT NULL,
  latest TEXT NOT NULL,started INTEGER,epoch INTEGER NOT NULL DEFAULT 1,criteria TEXT NOT NULL,
  recovery TEXT NOT NULL DEFAULT 'none', CHECK(budget>0 AND spent>=0));
CREATE TABLE IF NOT EXISTS work_jobs(
  job TEXT PRIMARY KEY,work_id TEXT NOT NULL REFERENCES work_items(id),parent TEXT,kind TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS jobs_by_work ON work_jobs(work_id);
CREATE TABLE IF NOT EXISTS work_log(
  seq INTEGER PRIMARY KEY AUTOINCREMENT, work_id TEXT NOT NULL,job TEXT NOT NULL,
  kind TEXT NOT NULL,stamp TEXT NOT NULL,detail TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS log_by_work ON work_log(work_id,seq);
CREATE TABLE IF NOT EXISTS work_control(
  id TEXT PRIMARY KEY,digest TEXT NOT NULL,response TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS work_answers(
  question TEXT PRIMARY KEY,answer TEXT UNIQUE NOT NULL);
CREATE TABLE IF NOT EXISTS host_messages(
  id TEXT PRIMARY KEY,work_id TEXT NOT NULL,job TEXT UNIQUE NOT NULL,recipient TEXT NOT NULL,
  question TEXT NOT NULL,reply TEXT,issued TEXT NOT NULL,settled TEXT);
CREATE TABLE IF NOT EXISTS timer_approvals(
  job TEXT NOT NULL,seq INTEGER NOT NULL,increment INTEGER NOT NULL,PRIMARY KEY(job,seq));
CREATE TABLE IF NOT EXISTS snapshot_modes(job TEXT PRIMARY KEY, manifest TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS phase_faults(job TEXT NOT NULL,seq INTEGER NOT NULL,phase TEXT NOT NULL,reason TEXT NOT NULL,stamp TEXT NOT NULL,PRIMARY KEY(job,seq));
CREATE TABLE IF NOT EXISTS production_approvals(
  job TEXT PRIMARY KEY, grant_id TEXT NOT NULL, revision TEXT NOT NULL,
  tools TEXT NOT NULL, stamp TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS live_commands(
  job TEXT NOT NULL, item_id TEXT NOT NULL, seq INTEGER NOT NULL, action TEXT NOT NULL,
  status TEXT NOT NULL, program TEXT NOT NULL, output TEXT NOT NULL, exit INTEGER,
  digest TEXT NOT NULL, started_at TEXT NOT NULL, finished_at TEXT, elapsed_ms INTEGER,
  PRIMARY KEY(job, item_id));
