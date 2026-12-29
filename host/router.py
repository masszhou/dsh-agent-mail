"""One dedicated source, one serial worker. All durable truth stays on the Host."""
import fcntl
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import tempfile
import time
from datetime import datetime, timezone, timedelta

from check import decode, execute, read_file
from discovery import Discovery
import codex_settings
import workflow
import delegation
import windows
from history import enroll, open_database
from scanner import Outbox, stamp
from policy import HANDLERS, PUBLIC_ACCESS, TARGET, valid_text, sensitive, validate

UUID = r"[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}"
STAMP = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z"
KEYS = {"v", "id", "target", "task", "context", "created_at", "expires_at"}
RESERVED = re.compile(r"run:[0-9a-f]{64}|report:[0-9a-f-]{36}:[0-9a-f]{64}:(?:passed|failed)")
MILESTONES = {"ACCEPTED", "AWAITING_APPROVAL", "WAITING_CAPACITY", "OPERATOR_STARTED", "RUNNING",
              "HOST_CHECK_STARTED", "HOST_CHECK_PASSED", "PROMOTING", "CHECK_STARTED",
              "HOST_CLI_WORKING", "HOST_HTTPS_VERIFIED", "HOST_STAGE_REMOVED", "HOST_CLI_VERIFIED",
              "HOST_PREVIEW_LIVE", "HOST_PREVIEW_DELETED", "LAB_WORKING", "LAB_VERIFYING",
              "STAGE_PROVISIONING", "STAGE_READY", "STAGE_VERIFYING", "STAGE_REMOVED",
              "WAITING_CODEX", "WAITING_TOOL", "WAITING_TOKEN", "HOST_CONTINUING", "MAC_WORKING"}
REJECTIONS = {"ID_CONFLICT", "SENSITIVE_INPUT", "BAD_PREVIOUS"}
RETRYABLE = {"blocked", "expired", "failed", "cancelled", "completed", "rejected"}


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def canonical(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def parse(raw, uid, clock):
    data = decode(raw)
    if not isinstance(data, dict) or set(data) not in (KEYS, KEYS | {"previous"}):
        raise ValueError()
    if (type(data["v"]) is not int or data["v"] != 2 or data["id"] != uid
            or not valid_text(data["task"]) or len(data["task"]) > 2048
            or not isinstance(data["context"], list) or len(data["context"]) > 8
            or not all(valid_text(s) and len(s) <= 2048 for s in data["context"])):
        raise ValueError()
    for key, pattern in [("id", UUID), ("target", TARGET), ("created_at", STAMP),
                         ("expires_at", STAMP), ("previous", UUID)]:
        if key in data and (not isinstance(data[key], str) or not re.fullmatch(pattern, data[key])):
            raise ValueError()
    created, expires = (datetime.fromisoformat(data[k]) for k in ("created_at", "expires_at"))
    if not 0 < (expires-created).total_seconds() <= 3600 or data["created_at"] > clock:
        raise ValueError()
    return data


def write(path, data, *, repair=False):
    raw = canonical(data).encode()
    try:
        if read_file(path, 16384) == raw:
            return
    except FileNotFoundError:
        pass
    except ValueError:
        # Only Host-owned projections are replaceable. Never open a link target.
        if not repair:
            raise
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        try:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
            f.close()
            os.replace(f.name, path)
        finally:
            if os.path.exists(f.name):
                os.unlink(f.name)


def init(root):
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    for folder in (root, root/"private", root/"evidence", root/"out", root/"in"):
        folder.mkdir(mode=0o700, exist_ok=True)
        if folder.is_symlink() or folder.stat().st_uid != os.getuid() or folder.stat().st_mode & 0o077:
            raise ValueError("private directories required")


def connect(root):
    db = open_database(root, UUID)
    db.row_factory = sqlite3.Row
    db.executescript("""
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
    """)
    workflow.setup(db)
    delegation.setup(db)
    windows.setup(db)
    return db


def alert(row):
    # Constant AppleScript, no task or reply in notifications.
    subprocess.run(["/usr/bin/osascript", "-e",
                    'display notification "Open local mailbox status." with title "Agent Mail"'],
                   capture_output=True, timeout=5, check=True)


class Router:
    def __init__(self, root, route, *, clock=now, runner=execute, notify=alert):
        validate(route)
        init(root)
        self.lock = (root/"private/lock").open("a+")
        try:
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            self.lock.close()
            raise
        try:
            self.db = connect(root)
            try:
                self.initialize(root, route, clock, runner, notify)
            except BaseException:
                self.db.close()
                raise
        except BaseException:
            self.lock.close()
            raise

    def initialize(self, root, route, clock, runner, notify):
        self.root, self.route = root, route
        self.clock, self.runner, self.notify = clock, runner, notify
        self.stopping = False
        self.busy_poll = None
        self.discovery = Discovery(root, route, clock=clock, write=write, uuid=UUID, timestamp=STAMP, db=self.db)
        self.intake_busy = self.deferred = False
        self.outbox = Outbox(root/"out", UUID + r"\.json")
        self.inbox_stamp = None
        self.next_audit = 0
        self.snapshots = set()
        self.store, previous = enroll(self.db, UUID)
        self.checkpoint(previous)
        self.import_rejections()
        for row in self.db.execute("SELECT id FROM jobs WHERE state IN ('dispatching','running')").fetchall():
            try:
                if workflow.reconcile(self, row["id"]):
                    continue
            except ValueError:
                pass
            self.change(row["id"], "unknown", "INTERRUPTED", "host")
        self.publish()

    def checkpoint(self, uid):
        write(self.root/"private/store.json", {"store": self.store, "dispatch": uid})

    def import_rejections(self):
        # Pre-upgrade Hosts kept denials only in the Host-owned reply directory.
        # Import before scanning out/, even if a command already initialized the schema.
        with self.db:
            for file in (self.root/"in").glob("*.reject"):
                if not re.fullmatch(UUID, file.stem):
                    continue
                if self.db.execute("SELECT 1 FROM rejected WHERE id=?", (file.stem,)).fetchone():
                    continue
                try:
                    row = decode(read_file(file, 512))
                except (ValueError, RecursionError, OSError):
                    raise ValueError("Invalid legacy denial. Check the private inbox.") from None
                if (not isinstance(row, dict) or set(row) != {"id", "code"} or row["id"] != file.stem
                        or not isinstance(row["code"], str) or row["code"] not in REJECTIONS):
                    raise ValueError("Invalid legacy denial. Check the private inbox.")
                self.db.execute("INSERT OR IGNORE INTO rejected VALUES (?,?)", (file.stem,row["code"]))
            # An old implementation could have accepted a previously rejected retry.
            # Never cancel a legitimate original when a *different* packet reused its ID.
            for row in self.db.execute("""SELECT j.id,r.code FROM jobs j JOIN rejected r ON r.id=j.id
                                          WHERE j.state='accepted' AND r.code!='ID_CONFLICT'""").fetchall():
                self.transition(row["id"], "rejected", row["code"], "dsh")

    def close(self):
        # Drop the bound scheduler callback and its references to all peer caches.
        self.busy_poll = None
        self.db.close()
        self.lock.close()

    def transition(self, uid, state, code, actor, result=None):
        self.db.execute("UPDATE jobs SET seq=seq+1,state=?,code=?,actor=?,updated=?,result=? WHERE id=?",
                        (state, code, actor, self.clock(), result, uid))
        self.db.execute("INSERT INTO events SELECT id,seq,state,code,updated FROM jobs WHERE id=?", (uid,))

        windows.transition(self,uid,state)
        if code in ("HOST_CLI_WORKING","HOST_CLI_VERIFIED","MAC_WORKING","MAC_VERIFIED"):
            self.db.execute("UPDATE job_progress SET steps=steps+1 WHERE job=?", (uid,))
        if code in MILESTONES:
            current = self.db.execute("SELECT stages FROM job_progress WHERE job=?", (uid,)).fetchone()
            if current:
                stages = json.loads(current[0])
                if code not in stages:
                    self.db.execute("UPDATE job_progress SET stages=? WHERE job=?", (canonical(stages+[code]),uid))

    def change(self, uid, state, code, actor="host", result=None, *, mode=None, check_exit=None):
        with self.db:
            if mode is not None:
                self.db.execute("INSERT INTO execution(job,mode) VALUES(?,?)", (uid, mode))
            if check_exit is not None:
                self.db.execute("UPDATE execution SET check_exit=? WHERE job=?", (check_exit,uid))
            self.transition(uid, state, code, actor, result)
            parent = None
            if state in ("expired","cancelled"):
                row = self.db.execute("SELECT request FROM jobs WHERE id=?", (uid,)).fetchone()
                parent = delegation.end_response(self, json.loads(row[0]), state)
        if parent:
            self.publish(parent)
        self.publish(uid)
        if state not in ("running","dispatching","accepted") and (self.root/"private/desktop").is_dir():
            import consent
            consent.discard(self.root,uid)

    def publish_denial(self, uid, code):
        name = uid + ".reject"
        self.snapshots.add(name)
        write(self.root/"in"/name, {"id": uid, "code": code}, repair=True)

    def reject(self, uid, code):
        # No rejected request body, digest, or model output is stored.
        with self.db:
            self.db.execute("INSERT OR IGNORE INTO rejected VALUES (?,?)", (uid,code))
        self.publish_denial(uid, code)
        return code

    def publish(self, uid=None, *, delivery=None):
        sql = """SELECT d.id AS delivery,j.*,e.mode,e.check_exit FROM deliveries d
                 JOIN jobs j ON d.job=j.id LEFT JOIN execution e ON e.job=j.id"""
        if delivery is not None:
            rows = self.db.execute(sql + " WHERE d.id=?", (delivery,))
        elif uid is not None:
            rows = self.db.execute(sql + " WHERE d.job=?", (uid,))
        else:
            rows = self.db.execute(sql)
            self.next_audit = time.monotonic() + 300
            for denial in self.db.execute("SELECT id,code FROM rejected"):
                self.publish_denial(denial["id"], denial["code"])
        for row in rows:
            receipt = dict(v=2, id=row["delivery"], job=row["id"], seq=row["seq"], state=row["state"],
                           code=row["code"], next=row["actor"], updated_at=row["updated"])
            tracked = self.db.execute("SELECT * FROM job_progress WHERE job=?", (row["id"],)).fetchone()
            if tracked and (row["state"] in ("running","dispatching","accepted") or delegation.reserved(json.loads(row["request"])["task"])):
                prefs = json.loads(tracked["settings"])
                receipt["progress"] = dict(milestones=json.loads(tracked["stages"]),steps=tracked["steps"],
                                           **{k:prefs[k] for k in ("accept","stages","interval")})
            if row["result"] is not None:
                receipt["result"] = row["result"]
            for key in ("mode","check_exit"):
                if row[key] is not None:
                    receipt[key] = row[key]
            if row["code"] in ("AGENT_DELIVERED","AGENT_EXECUTED","AGENT_INCOMPLETE") and row["mode"] == "host-agent":
                delegation.restore(self.root, row["id"], row["result"], write)
            name = row["delivery"] + ".json"
            self.snapshots.add(name)
            write(self.root/"in"/name, receipt, repair=True)
            if row["state"] in ("unknown", "needs_decision", "failed") and row["actor"] == "host":
                with self.db:
                    first = self.db.execute("UPDATE jobs SET notified=1 WHERE id=? AND notified=0",
                                            (row["id"],)).rowcount
                if first and self.notify:
                    try:
                        self.notify(row)
                    except (OSError, subprocess.SubprocessError):
                        print("ALERT_UNAVAILABLE", flush=True)

    def accept(self, data, *, queue_only=False):
        uid = data["id"]
        rejected = self.db.execute("SELECT code FROM rejected WHERE id=?", (uid,)).fetchone()
        if rejected:
            return rejected["code"]
        raw = canonical(data)
        digest = hashlib.sha256(raw.encode()).hexdigest()
        seen = self.db.execute("SELECT * FROM deliveries WHERE id=?", (uid,)).fetchone()
        if seen:
            if seen["digest"] != digest:
                return self.reject(uid, "ID_CONFLICT")
            return "DUPLICATE"
        if sensitive(data):
            return self.reject(uid, "SENSITIVE_INPUT")
        # Do not let an invalid retry replace the dedup link to the original plan.
        if "previous" in data and (RESERVED.fullmatch(data["task"]) or delegation.reserved(data["task"])):
            return self.reject(uid, "BAD_PREVIOUS")
        identity = [data["target"], data["task"], data["context"]]
        key = hashlib.sha256(canonical(identity).encode()).hexdigest()
        last = self.db.execute("SELECT * FROM jobs WHERE task_key=? ORDER BY rowid DESC LIMIT 1",
                               (key,)).fetchone()
        previous = data.get("previous")
        expired = data["expires_at"] <= self.clock()
        link = last and (not previous or previous == last["previous"])
        if queue_only and link and not previous and delegation.reserved(data["task"]):
            # Comparing a previous Git snapshot needs the worker. Never recurse
            # from a heartbeat, or acknowledge a duplicate before comparing.
            return "DEFERRED"
        if link and not previous and not delegation.same_snapshot(self, data, last):
            link = False
        # A shutdown interrupted the lookup. Recheck the envelope on restart
        # rather than recording a new job on an inconclusive comparison.
        if self.stopping:
            return "DEFERRED"
        if previous and not link and (
                not last or previous != last["id"] or last["state"] not in RETRYABLE):
            return self.reject(uid, "BAD_PREVIOUS")
        job = last["id"] if link else uid
        parent = None
        with self.db:
            if not link:
                self.db.execute("INSERT INTO jobs(id,source,task_key,request,previous) VALUES(?,?,?,?,?)",
                                (uid, "cell", key, raw, previous))
                if expired:
                    self.transition(uid, "expired", "EXPIRED", "dsh")
                    parent = delegation.end_response(self, data, "expired")
                else:
                    prefs = codex_settings.resolve(codex_settings.load(self.root),data["target"])
                    self.db.execute("INSERT INTO job_progress(job,settings) VALUES(?,?)",(uid,canonical(prefs)))
                    self.transition(uid, "accepted", "ACCEPTED", "host")
            self.db.execute("INSERT INTO deliveries VALUES(?,?,?)", (uid, digest, job))
        if parent:
            self.publish(parent)
        self.publish(delivery=uid)
        return "LINKED" if link else "NEW"

    def scan(self, *, force=True):
        """A service poll uses directory hints. Explicit scans also inspect in-place edits."""
        self.discovery.poll()
        self.intake(force=force or self.deferred)
        self.deferred = False
        self.repair_inbox()

    def intake(self, *, force=False, queue_only=False):
        if self.intake_busy or self.stopping or (queue_only and self.db.in_transaction):
            return
        self.intake_busy = True
        try:
            self._receive(force,queue_only)
        finally:
            self.intake_busy = False

    def _receive(self,force,queue_only):
        deferred = False
        for index,(file,key) in enumerate(self.outbox.changed(force=force)):
            if queue_only and index >= 16:
                # Bound work during another command or approval wait.
                self.deferred = True
                break
            try:
                raw = read_file(file)
                data = parse(raw, file.stem, self.clock())
            except (OSError, ValueError, RecursionError, OverflowError):
                continue
            if self.accept(data,queue_only=queue_only) == "DEFERRED":
                deferred = True
            else:
                self.outbox.remember(file, key)
        if deferred:
            self.outbox.survey = 0 if not queue_only else time.monotonic() + 1
            self.deferred = True

    def repair_inbox(self):
        current = stamp((self.root/"in").stat())
        if time.monotonic() >= self.next_audit:
            self.publish()
        elif current != self.inbox_stamp:
            missing = self.snapshots.difference(os.listdir(self.root/"in"))
            for name in missing:
                if name.endswith(".reject"):
                    uid = name[:-7]
                    row = self.db.execute("SELECT code FROM rejected WHERE id=?", (uid,)).fetchone()
                    if row:
                        self.publish_denial(uid, row["code"])
                else:
                    self.publish(delivery=name[:-5])
        self.inbox_stamp = current

    def cancelled(self, uid):
        return bool(self.db.execute("SELECT 1 FROM cancel WHERE job=?", (uid,)).fetchone())

    def check_worker(self, uid):
        # The model stream calls this at least every 250 ms, so discovery also works
        # during a long turn. Discovery failure must not invalidate an active turn.
        try:
            if self.busy_poll is None:
                self.discovery.poll(busy=True)
            else:
                self.busy_poll()
        except OSError:
            pass
        return self.stopping or self.cancelled(uid)

    def preferences(self, uid, target):
        row = self.db.execute("SELECT settings FROM job_progress WHERE job=?", (uid,)).fetchone()
        return json.loads(row[0]) if row else codex_settings.resolve(codex_settings.load(self.root),target)

    def work(self):
        windows.tick(self)
        try:
            windows.purge(self)
        except (ValueError,OSError):
            print("WINDOW_LOCAL_CLEANUP_PENDING",flush=True)
        delegation.pause_check(self)
        workflow.resume(self)
        import consent
        rows = self.db.execute("""SELECT * FROM jobs WHERE state='accepted'
                               ORDER BY (source!='host'),(code='WAITING_CAPACITY'), rowid""")
        row = next((item for item in rows if consent.ready(self,item)),None)
        if not row or self.stopping:
            return False
        uid, request = row["id"], json.loads(row["request"])
        prefs = self.preferences(uid,request["target"])
        with codex_settings.bind(self,uid,prefs):
            return self.dispatch(row,uid,request,prefs)

    def dispatch(self,row,uid,request,prefs):
        # The Cell envelope is a hard upper bound on admission, never extend it.
        if prefs["queue"] < 60:
            until = datetime.fromisoformat(request["created_at"]) + timedelta(minutes=prefs["queue"])
            request["expires_at"] = min(request["expires_at"],until.strftime("%Y-%m-%dT%H:%M:%SZ"))
        if self.cancelled(uid):
            self.change(uid, "cancelled", "CANCELLED", "none")
            return True
        if request["expires_at"] <= self.clock() and not self.db.execute(
                "SELECT 1 FROM resolutions WHERE job=? AND consumed=1", (uid,)).fetchone():
            self.change(uid, "expired", "EXPIRED", "dsh")
            return True
        config = self.route["targets"].get(request["target"])
        cutoff = (datetime.fromisoformat(self.clock()) - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        count = self.db.execute("""SELECT COUNT(*) FROM events WHERE state='dispatching'
                                AND code='DISPATCHING' AND stamp>?""",
                                (cutoff,)).fetchone()[0]
        limit = codex_settings.load(self.root)["global"].get("hourly",self.route["hourly_limit"])
        if delegation.reserved(request["task"]):
            return delegation.handle(self, request, count >= limit and row["source"]!="host")
        reserved = RESERVED.fullmatch(request["task"])
        if reserved or row["code"] == "HOST_RESUMED":
            return workflow.handle(self, request, count >= limit)
        if not config:
            self.change(uid, "rejected", "TARGET_DENIED", "dsh")
            return True
        handler = HANDLERS[config["handler"]]
        try:
            data = handler.prepare(self.root, request, config, self.clock())
            blocked = handler.preflight(data)
        except (ValueError, RecursionError, OSError, TypeError):
            self.change(uid, "blocked", "INVALID_CONTEXT", "dsh")
            return True
        if blocked:
            self.change(uid, "blocked", blocked, "dsh")
            return True
        if count >= limit:
            self.change(uid, "blocked", "HOST_LIMIT", "dsh")
            return True
        if self.stopping:
            return False
        # The dispatch fence commits before creating a child. No replay past this point.
        self.change(uid, "dispatching", "DISPATCHING", mode=PUBLIC_ACCESS[config["handler"]])
        # A future restart must detect a missing or rolled-back database. If the
        # independent checkpoint cannot be saved, do not start an executor.
        self.checkpoint(uid)
        try:
            if hasattr(handler, "run_check"):
                self.change(uid, "dispatching", "CHECK_STARTED")
                problem = handler.run_check(data, config, lambda: self.check_worker(uid))
                if self.check_worker(uid):
                    self.change(uid, "unknown", "EXEC_UNCERTAIN")
                    return True
                if problem:
                    self.change(uid, "blocked", problem, "host")
                    return True
                self.change(uid, "dispatching", "CHECK_OK" if data["check_exit"] == 0 else "CHECK_FAILED",
                            check_exit=data["check_exit"])
            answer = self.runner(self.root, self.route["binary"], {"input": data, "build": handler.build},
                                 lambda: self.change(uid, "running", "RUNNING"),
                                 lambda: self.check_worker(uid))
            outcome = handler.finish(answer, data, config)
        except Exception:
            self.change(uid, "unknown", "EXEC_UNCERTAIN")
            return True
        state = self.db.execute("SELECT state FROM jobs WHERE id=?", (uid,)).fetchone()[0]
        if state != "running" or self.cancelled(uid):
            self.change(uid, "unknown", "EXEC_UNCERTAIN")
        else:
            self.change(uid, *outcome)
        return True
