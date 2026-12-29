"""Read-only operator snapshot. No model invocation, raw paths, aliases or task data."""

import fcntl
import json
import os
import re
import sqlite3
import stat

from history import marker, open_database
from router import UUID, now
import plans
import grants


STATES = (
    "accepted",
    "dispatching",
    "running",
    "completed",
    "unknown",
    "blocked",
    "failed",
    "needs_decision",
    "expired",
    "cancelled",
    "rejected",
)


def inspect_dirs(root):
    for folder in (root, root / "private", root / "out", root / "in", root / "evidence"):
        info = folder.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("FOLDERS_INVALID")


def lock_state(root):
    try:
        fd = os.open(root / "private/lock", os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    except FileNotFoundError:
        return "free"
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("LOCK_INVALID")
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            return "held"
        return "free"
    finally:
        os.close(fd)


def snapshot(root, route):
    lock = lock_state(root)
    anchored = marker(root, UUID) is not None
    db = open_database(root, UUID, readonly=True)
    jobs = dict.fromkeys(STATES, 0)
    deliveries = set()
    denied = set()
    history = "new"
    awaiting_cell = 0
    outstanding_windows = cleanup_windows = 0
    try:
        if db is not None:
            db.execute("BEGIN")
            if db.execute("PRAGMA quick_check(1)").fetchone() != ("ok",):
                raise ValueError("HISTORY_UNAVAILABLE")
            history = "checked" if anchored else "legacy"
            for state, count in db.execute("SELECT state,COUNT(*) FROM jobs GROUP BY state"):
                if state not in jobs:
                    raise ValueError("HISTORY_STATE")
                jobs[state] = count
            awaiting_cell = db.execute("""SELECT count(*) FROM jobs
                                            WHERE code IN ('CELL_INPUT_REQUIRED','CELL_CHECK_REQUIRED')""").fetchone()[0]
            deliveries = {row[0] for row in db.execute("SELECT id FROM deliveries")}
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='rejected'").fetchone():
                denied = {row[0] for row in db.execute("SELECT id FROM rejected")}
            # Older mailboxes have no window tables. Read only the resource
            # ledger: a missing turn or a finished job cannot prove cleanup.
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='test_windows'").fetchone():
                outstanding_windows, cleanup_windows = db.execute("""
                    SELECT COUNT(*), COUNT(CASE WHEN cleanup_due OR expires_at<=?
                        OR state IN ('closing','failed','unknown') THEN 1 END)
                    FROM test_windows WHERE state NOT IN ('closed','released_unverified')""", (now(),)).fetchone()
        scopes = grants.records(root, route)
        active = plans.offers(plans.records(root, route, now()), db, now())
    finally:
        if db:
            db.close()
    out = {name[:-5] for name in os.listdir(root / "out") if re.fullmatch(UUID + r"\.json", name)}
    inbox = set(os.listdir(root / "in"))
    expected = {uid + ".json" for uid in deliveries} | {uid + ".reject" for uid in denied}
    missing = len(expected - inbox)
    waiting = len(out - deliveries - denied)
    attention = jobs["unknown"] + jobs["needs_decision"] + jobs["failed"]
    if lock == "free":
        attention += jobs["running"] + jobs["dispatching"]
    return dict(
        active_plans=len(active),
        awaiting_cell=awaiting_cell,
        outstanding_windows=outstanding_windows,
        cleanup_windows=cleanup_windows,
        standing_grants=len(scopes),
        state="stopped" if lock == "free" else "locked",
        worker_lock=lock,
        history=history,
        target_count=len(route["targets"]) + len(active) + len(scopes),
        binary_executable=os.path.isfile(route["binary"]) and os.access(route["binary"], os.X_OK),
        jobs=jobs,
        denials=len(denied),
        attention=attention,
        missing_receipts=missing,
        pending_files=waiting,
    )


def doctor(root, route_for):
    stage = "FOLDERS_INVALID"
    try:
        inspect_dirs(root)
        stage = "ROUTE_INVALID"
        route = route_for(root)
        stage = "HISTORY_UNAVAILABLE"
        report = snapshot(root, route)
    except (OSError, ValueError, TypeError, RecursionError, OverflowError, sqlite3.Error) as error:
        # Never pass through parser, OS, SQLite or configuration messages.
        code = str(error)
        if stage != "HISTORY_UNAVAILABLE" or not re.fullmatch(r"HISTORY_[A-Z_]{1,32}|LOCK_INVALID", code):
            code = stage
        print(json.dumps(dict(state="error", code=code)))
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0
