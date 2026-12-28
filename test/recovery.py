"""Crash a disposable worker at specific boundaries, independently count real dispatches.

Never accepts a mailbox path on the public command line. No external model.
"""

import argparse
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
import uuid

SRC = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SRC / "host"))
from router import Router, now, write

PHASES = (
    "before_scan",
    "accepted",
    "dispatching",
    "checkpoint",
    "invoked",
    "running",
    "answered",
    "completed",
)
FENCED = {"dispatching", "checkpoint", "invoked", "running", "answered"}


def open_worker(root, phase, limit):
    def interrupt(point):
        if phase == point:
            os._exit(71)

    def fake(_root, binary, invocation, started, stop):
        # Independent append-only invocation record, written before any turn event.
        with (root / "invocations").open("a") as f:
            f.write(invocation["input"]["task"] + "\n")
            f.flush()
            os.fsync(f.fileno())
        interrupt("invoked")
        started()
        interrupt("running")
        assert not stop()
        interrupt("answered")
        return dict(nonce="fake", status="answered", result="ack")

    class Instrumented(Router):
        def change(self, uid, state, code, *args, **kwargs):
            super().change(uid, state, code, *args, **kwargs)
            interrupt(state)

        def checkpoint(self, uid):
            super().checkpoint(uid)
            if uid and hasattr(self, "active"):
                interrupt("checkpoint")

    worker = Instrumented(
        root,
        dict(binary="/unused", targets={"example": {"handler": "text-only"}}, hourly_limit=limit),
        runner=fake,
        notify=None,
    )
    worker.active = True
    interrupt("before_scan")
    return worker


def child():
    opts = json.loads(sys.stdin.readline())
    root = Path(opts["root"])
    worker = open_worker(root, opts["phase"], opts["limit"])
    try:
        worker.scan(force=False)
        if (
            opts["phase"] == "accepted"
            and worker.db.execute("SELECT id FROM jobs WHERE state='accepted'").fetchone()
        ):
            os._exit(71)
        worker.work()
    finally:
        worker.close()


def run(root, rounds, interval, limit):
    begun = time.monotonic()
    open_worker(root, "none", limit).close()
    completed = unknown = blocked = interrupted = 0
    expected = set()
    for i in range(rounds):
        tick = time.monotonic()
        phase = PHASES[i % len(PHASES)]
        uid = str(uuid.uuid4())
        expires = (datetime.now(timezone.utc) + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        request = dict(
            v=2, id=uid, task=uid, target="example", context=[], created_at=now(), expires_at=expires
        )
        write(root / "out" / (uid + ".json"), request)
        child_exit = subprocess.run(
            [sys.executable, "-EsB", "-c", "from recovery import child; child()"],
            cwd=SRC / "test",
            text=True,
            timeout=30,
            input=json.dumps(dict(root=str(root), phase=phase, limit=limit)) + "\n",
        ).returncode
        assert child_exit in (0, 71)
        interrupted += int(child_exit == 71)
        worker = open_worker(root, "none", limit)
        try:
            # Add an alias and remove the current snapshot before receiving the result.
            alias = str(uuid.uuid4())
            write(root / "out" / (alias + ".json"), dict(request, id=alias))
            (root / "in" / (uid + ".json")).unlink(missing_ok=True)
            worker.scan(force=False)
            worker.work()
            assert not worker.work()
            a, b = [json.loads((root / "in" / (key + ".json")).read_bytes()) for key in (uid, alias)]
            assert a["job"] == b["job"] and a["state"] == b["state"] and a["seq"] == b["seq"]
            if a["state"] == "blocked":
                assert a["code"] == "HOST_LIMIT"
                blocked += 1
            elif phase in FENCED:
                assert a["state"] == "unknown" and a["code"] == "INTERRUPTED" and child_exit == 71
                unknown += 1
                if phase in ("invoked", "running", "answered"):
                    expected.add(uid)
                early = str(uuid.uuid4())
                write(root / "out" / (early + ".json"), dict(request, id=early, previous=a["job"]))
                worker.scan()
                assert not worker.work()
                assert json.loads((root / "in" / (early + ".reject")).read_bytes())["code"] == "BAD_PREVIOUS"
            else:
                assert a["state"] == "completed" and a["result"] == b["result"] == "ack" and child_exit == 71
                expected.add(uid)
                completed += 1
            log = root / "invocations"
            actual = log.read_text().splitlines() if log.exists() else []
            assert len(actual) == len(set(actual)) and set(actual) == expected
            assert worker.db.execute("PRAGMA quick_check").fetchone()[0] == "ok"
            assert worker.db.execute("SELECT COUNT(*) FROM deliveries").fetchone()[0] == (i + 1) * 2
        finally:
            worker.close()
        print(
            json.dumps(
                dict(
                    round=i + 1,
                    phase=phase,
                    seconds=round(time.monotonic() - begun, 2),
                    completed=completed,
                    unknown=unknown,
                    blocked=blocked,
                    crashes=interrupted,
                    invocations=len(expected),
                    cycle_ms=round((time.monotonic() - tick) * 1000, 1),
                )
            ),
            flush=True,
        )
        if i + 1 < rounds:
            time.sleep(max(0, begun + (i + 1) * interval - time.monotonic()))
    db = sqlite3.connect(root / "private/mail-v2.sqlite")
    try:
        assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        stamps = [
            datetime.fromisoformat(r[0])
            for r in db.execute("SELECT stamp FROM events WHERE state='dispatching' ORDER BY stamp")
        ]
        for earlier, later in zip(stamps, stamps[limit:]):
            assert (later - earlier).total_seconds() >= 3600
        assert completed + unknown + blocked == rounds
        print(
            json.dumps(
                dict(
                    complete=True,
                    rounds=rounds,
                    dispatches=len(stamps),
                    integrity="ok",
                    hourly_limit=limit,
                    duplicates=len(actual) - len(set(actual)),
                )
            ),
            flush=True,
        )
    finally:
        db.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--rounds", type=int, default=len(PHASES))
    parser.add_argument("--interval", type=float, default=0)
    parser.add_argument("--limit", type=int, default=120)
    args = parser.parse_args()
    if (
        not __debug__
        or not 1 <= args.rounds <= 1000
        or not 0 <= args.interval <= 3600
        or not 1 <= args.limit <= 120
    ):
        parser.error("Use assertions, 1..1000 rounds, intervals up to one hour, quota 1..120")
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(tmp).resolve(), args.rounds, args.interval, args.limit)
