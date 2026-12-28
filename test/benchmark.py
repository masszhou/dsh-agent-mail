"""Measure idle, directory refresh, full audit and stub delivery separately."""

import argparse
import hashlib
import json
from pathlib import Path
import statistics
import sys
import tempfile
import time
from unittest.mock import patch
import uuid

SRC = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SRC / "host"))
import router


def request():
    uid = str(uuid.uuid4())
    return dict(
        v=2,
        id=uid,
        target="text",
        task="test " + uid,
        context=[],
        created_at="2030-01-01T10:00:00Z",
        expires_at="2030-01-01T11:00:00Z",
    )


def seed(worker, n):
    """Populate synthetic history without charging a model or measuring setup."""
    with worker.db:
        for _ in range(n - worker.db.execute("SELECT COUNT(*) FROM jobs").fetchone()[0]):
            data = request()
            uid, raw = data["id"], router.canonical(data)
            (worker.root / "out" / (uid + ".json")).write_text(raw)
            worker.db.execute(
                """INSERT INTO jobs(id,source,task_key,request,state,code,actor,seq,updated,result)
                                 VALUES(?,?,?,?,?,?,?,?,?,?)""",
                (uid, "cell", uid, raw, "completed", "ANSWER", "none", 4, data["created_at"], "ok"),
            )
            worker.db.execute(
                "INSERT INTO deliveries VALUES(?,?,?)", (uid, hashlib.sha256(raw.encode()).hexdigest(), uid)
            )
            row = dict(
                v=2,
                id=uid,
                job=uid,
                seq=4,
                state="completed",
                code="ANSWER",
                next="none",
                updated_at=data["created_at"],
                result="ok",
            )
            (worker.root / "in" / (uid + ".json")).write_text(router.canonical(row))


def measure(worker, n, samples):
    seed(worker, n)
    worker.scan()

    def poll():
        worker.scan(force=False)

    def survey():
        worker.outbox.survey = worker.discovery.next_scan = 0
        poll()

    def audit():
        worker.outbox.audit = worker.next_audit = 0
        survey()

    def deliver():
        data = request()
        name = data["id"] + ".json"
        (worker.root / "out" / name).write_text(router.canonical(data))
        poll()
        assert worker.work()
        assert json.loads((worker.root / "in" / name).read_bytes())["state"] == "completed"

    result = dict(history=n, samples=samples)
    original = router.read_file
    for name, run in [("idle", poll), ("survey", survey), ("audit", audit), ("delivery", deliver)]:
        durations = []
        reads = 0

        def counted(*args, **kwargs):
            nonlocal reads
            reads += 1
            return original(*args, **kwargs)

        with patch.object(router, "read_file", counted):
            for _ in range(samples):
                start = time.perf_counter()
                run()
                durations.append((time.perf_counter() - start) * 1000)
        result[name + "_median_ms"] = round(statistics.median(durations), 3)
        result[name + "_reads_per_sample"] = reads / samples
    print(json.dumps(result), flush=True)


def answer(root, binary, invocation, started, stop):
    started()
    return dict(nonce="probe", status="answered", result="ok")


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("--samples", type=int, default=5)
    args = cli.parse_args()
    if not __debug__ or not 1 <= args.samples <= 25:
        cli.error("Run with assertions enabled and 1 to 25 samples.")
    with tempfile.TemporaryDirectory() as tmp:
        route = dict(binary="/unused", hourly_limit=120, targets=dict(text=dict(handler="text-only")))
        worker = router.Router(
            Path(tmp).resolve(), route, runner=answer, clock=lambda: "2030-01-01T10:10:00Z", notify=None
        )
        try:
            for n in (0, 100, 1000, 5000):
                measure(worker, n, args.samples)
        finally:
            worker.close()
