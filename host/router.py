"""One dedicated source, one serial worker. All durable truth stays on the Host."""
import fcntl
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import tempfile
from datetime import datetime, timezone, timedelta

from check import decode, execute, read_file
from policy import HANDLERS, TARGET, valid_text, sensitive, validate

UUID = r"[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}"
STAMP = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z"
KEYS = {"v", "id", "target", "task", "context", "created_at", "expires_at"}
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


def write(path, data):
    raw = canonical(data).encode()
    try:
        if read_file(path, 16384) == raw:
            return
    except FileNotFoundError:
        pass
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, path)


def init(root):
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    for folder in (root, root/"private", root/"evidence", root/"out", root/"in"):
        folder.mkdir(mode=0o700, exist_ok=True)
        if folder.is_symlink() or folder.stat().st_uid != os.getuid() or folder.stat().st_mode & 0o077:
            raise ValueError("private directories required")


def connect(root):
    db = sqlite3.connect(root / "private/mail-v2.sqlite")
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
      CREATE TABLE IF NOT EXISTS cancel(job TEXT PRIMARY KEY);
    """)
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
        self.db = connect(root)
        self.root, self.route = root, route
        self.clock, self.runner, self.notify = clock, runner, notify
        self.stopping = False
        for row in self.db.execute("SELECT id FROM jobs WHERE state IN ('dispatching','running')").fetchall():
            self.change(row["id"], "unknown", "INTERRUPTED", "host")
        self.publish()

    def close(self):
        self.db.close()
        self.lock.close()

    def transition(self, uid, state, code, actor, result=None):
        self.db.execute("UPDATE jobs SET seq=seq+1,state=?,code=?,actor=?,updated=?,result=? WHERE id=?",
                        (state, code, actor, self.clock(), result, uid))
        self.db.execute("INSERT INTO events SELECT id,seq,state,code,updated FROM jobs WHERE id=?", (uid,))

    def change(self, uid, state, code, actor="host", result=None):
        with self.db:
            self.transition(uid, state, code, actor, result)
        self.publish(uid)

    def publish(self, uid=None):
        rows = self.db.execute("""SELECT d.id AS delivery,j.* FROM jobs j JOIN deliveries d ON d.job=j.id
                                WHERE ? IS NULL OR j.id=?""", (uid, uid)).fetchall()
        for row in rows:
            receipt = dict(v=2, id=row["delivery"], job=row["id"], seq=row["seq"], state=row["state"],
                           code=row["code"], next=row["actor"], updated_at=row["updated"])
            if row["result"] is not None:
                receipt["result"] = row["result"]
            write(self.root/"in"/(row["delivery"]+".json"), receipt)
            if row["state"] in ("unknown", "needs_decision", "failed") and row["actor"] == "host":
                with self.db:
                    first = self.db.execute("UPDATE jobs SET notified=1 WHERE id=? AND notified=0",
                                            (row["id"],)).rowcount
                if first and self.notify:
                    try:
                        self.notify(row)
                    except (OSError, subprocess.SubprocessError):
                        print("ALERT_UNAVAILABLE", flush=True)

    def accept(self, data):
        uid = data["id"]
        raw = canonical(data)
        digest = hashlib.sha256(raw.encode()).hexdigest()
        seen = self.db.execute("SELECT * FROM deliveries WHERE id=?", (uid,)).fetchone()
        if seen:
            if seen["digest"] != digest:
                return "ID_CONFLICT"
            return "DUPLICATE"
        if sensitive(data):
            return "SENSITIVE_INPUT"
        identity = [data["target"], data["task"], data["context"]]
        key = hashlib.sha256(canonical(identity).encode()).hexdigest()
        last = self.db.execute("SELECT * FROM jobs WHERE task_key=? ORDER BY rowid DESC LIMIT 1",
                               (key,)).fetchone()
        previous = data.get("previous")
        expired = data["expires_at"] <= self.clock()
        link = last and (not previous or previous == last["previous"])
        if previous and not link and (
                not last or previous != last["id"] or last["state"] not in RETRYABLE):
            return "BAD_PREVIOUS"
        job = last["id"] if link else uid
        with self.db:
            if not link:
                self.db.execute("INSERT INTO jobs(id,source,task_key,request,previous) VALUES(?,?,?,?,?)",
                                (uid, "cell", key, raw, previous))
                if expired:
                    self.transition(uid, "expired", "EXPIRED", "dsh")
                else:
                    self.transition(uid, "accepted", "ACCEPTED", "host")
            self.db.execute("INSERT INTO deliveries VALUES(?,?,?)", (uid, digest, job))
        self.publish(job)
        return "LINKED" if link else "NEW"

    def scan(self):
        for file in sorted((self.root/"out").iterdir()):
            if not re.fullmatch(UUID + r"\.json", file.name):
                continue
            try:
                raw = read_file(file)
                data = parse(raw, file.stem, self.clock())
            except (OSError, ValueError, RecursionError, OverflowError):
                continue
            result = self.accept(data)
            if result in ("ID_CONFLICT", "BAD_PREVIOUS", "SENSITIVE_INPUT"):
                # Separate rejection, never overwrite the first valid delivery.
                write(self.root/"in"/(file.stem+".reject"), {"id": file.stem, "code": result})
        self.publish()

    def cancelled(self, uid):
        return bool(self.db.execute("SELECT 1 FROM cancel WHERE job=?", (uid,)).fetchone())

    def work(self):
        row = self.db.execute("SELECT * FROM jobs WHERE state='accepted' ORDER BY rowid LIMIT 1").fetchone()
        if not row or self.stopping:
            return False
        uid, request = row["id"], json.loads(row["request"])
        if self.cancelled(uid):
            self.change(uid, "cancelled", "CANCELLED", "none")
            return True
        if request["expires_at"] <= self.clock():
            self.change(uid, "expired", "EXPIRED", "dsh")
            return True
        config = self.route["targets"].get(request["target"])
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
        cutoff = (datetime.fromisoformat(self.clock()) - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        count = self.db.execute("SELECT COUNT(*) FROM events WHERE state='dispatching' AND stamp>?",
                                (cutoff,)).fetchone()[0]
        if count >= self.route["hourly_limit"]:
            self.change(uid, "blocked", "HOST_LIMIT", "dsh")
            return True
        if self.stopping:
            return False
        # The dispatch fence commits before creating a child. No replay past this point.
        self.change(uid, "dispatching", "DISPATCHING")
        try:
            answer = self.runner(self.root, self.route["binary"], {"input": data, "build": handler.build},
                                 lambda: self.change(uid, "running", "RUNNING"),
                                 lambda: self.stopping or self.cancelled(uid))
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
