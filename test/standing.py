"""Two disposable DSH processes and two real Router lifetimes. No account or model calls."""
import argparse
from contextlib import closing
import hashlib
import json
from pathlib import Path
import random
import subprocess
import tempfile
import time
from unittest.mock import patch

from interop import command, Router
import autonomous_cli
import grants
import mail
import plans
import router


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def operator(binary, work, data, started, stop, *, audit=None):
    """Only the executor is simulated. Read the actual staged inputs and write real inert output."""
    assert not stop()
    started()
    values = list(map(int, (work / "project/readings.txt").read_text().splitlines()))
    assert data["scope"] == "deliver" and data["project"] == "sample"
    if data["intent"] == "inspect":
        if "cell_reply" not in data:
            return dict(outcome="needs_cell", commands=0, trace=digest(""),
                        summary="What total did the Cell observe?")
        total = str(sum(values))
        assert data["cell_reply"] == total
        assert data["questions"] == ["What total did the Cell observe?"]
        return dict(outcome="done", commands=1, trace=digest("sum:" + total), summary="Totals agree.")
    direction, = data["context"]
    assert direction in ("ascending", "descending") and "cell_reply" not in data
    result = "".join(f"{n}\n" for n in sorted(values, reverse=direction == "descending"))
    (work / "output/ranking.txt").write_text(result)
    return dict(outcome="done", commands=1, trace=digest("sort:" + result), summary="Ranking saved.")


def run_cell(worker, image, intent, readings):
    cmd = command(worker.root, image, "standing.mjs", intent, readings)
    deadline = time.monotonic() + 35
    with subprocess.Popen(cmd, stdin=subprocess.DEVNULL) as cell:
        try:
            while cell.poll() is None:
                if time.monotonic() >= deadline:
                    raise TimeoutError("Standing grant integration")
                worker.scan(force=False)
                worker.work()
                time.sleep(.04)
            assert cell.returncode == 0
        finally:
            if cell.poll() is None:
                cell.terminate()


def exercise(root, image):
    router.init(root)
    route = dict(binary="/unused", hourly_limit=3, targets={})
    router.write(root / "route.json", route)
    private = root / "private"
    project = private / "projects/sample"
    for folder in (private / "approvals", project.parent, project):
        folder.mkdir(mode=0o700)
    values = random.sample(range(1, 100), 8)
    readings = "".join(f"{value}\n" for value in values)
    (project / "readings.txt").write_text(readings)
    router.write(private / "approvals/sample.json", dict(target="worker", project="sample", scope="deliver",
                 runtime="macos", brief="Use the local sample only."))
    grant = grants.issue(root, route, "sample")
    # Neither task exists at approval time. The Cell chooses each goal and learns the grant by probing.
    with patch.object(autonomous_cli, "run", side_effect=operator) as executor:
        for intent, total in (("inspect", 2), ("deliver", 3)):
            with closing(Router(root, route, notify=None)) as worker:
                assert not plans.records(root, route, worker.clock())
                assert grants.public(grants.records(root, route)["worker"]) == grant
                run_cell(worker, image, intent, readings)
                assert executor.call_count == total
                assert worker.db.execute("SELECT COUNT(*) FROM deliveries").fetchone()[0] == total
                assert worker.db.execute("SELECT COUNT(*) FROM plan_runs").fetchone()[0] == 0
                rows = worker.db.execute("SELECT id,request FROM jobs ORDER BY rowid").fetchall()
                assert len(rows) == total
                if intent == "inspect":
                    assert not (private / "deliveries").exists()
                    assert mail.status_rows(root, rows[1]["id"])[("job", rows[1]["id"])]["code"] == "AGENT_EXECUTED"

    question, answer, second = [row["id"] for row in rows]
    original, reply, other = [json.loads(row["request"]) for row in rows]
    assert original["context"][0] != other["context"][0]
    assert original["task"] == f'delegate:{grant["id"]}:inspect'
    assert reply["task"] == f'respond:{grant["id"]}:{question}' and reply["context"] == [str(sum(values))]
    assert other["task"] == f'delegate:{grant["id"]}:deliver'
    assert all("previous" not in req for req in (original, reply, other))
    runs = [mail.status_rows(root, uid)[("job", uid)] for uid in (question, answer, second)]
    assert [row["code"] for row in runs] == ["CELL_RESPONDED", "AGENT_EXECUTED", "AGENT_DELIVERED"]
    assert runs[0]["continuation"] == answer and runs[1]["parent"] == question and "parent" not in runs[2]
    assert [event["code"] for event in runs[0]["events"]][-2:] == ["CELL_INPUT_REQUIRED", "CELL_RESPONDED"]
    assert {row["grant_id"] for row in runs} == {grant["id"]}
    assert {row["snapshot"] for row in runs} == {plans.digest({"readings.txt": digest(readings)})}
    assert [row["calls"] for row in runs] == [0, 1, 1]
    assert runs[1]["trace"] == digest("sum:" + str(sum(values)))
    output, = (private / "deliveries").iterdir()
    assert output.name == second
    saved = (output / "ranking.txt").read_text()
    assert list(map(int, saved.splitlines())) == sorted(values, reverse=other["context"][1] == "descending")
    assert runs[2]["trace"] == digest("sort:" + saved)
    assert runs[2]["artifact"] == plans.digest({"ranking.txt": digest(saved)})
    print("Verified one standing grant, zero plans, two independent goals, one Cell reply and three owner wakes.")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("image", help="Trusted local DSH image")
    args = cli.parse_args()
    if not __debug__ or args.image.startswith("-") or any(c.isspace() for c in args.image):
        cli.error("Use assertions and a local image name")
    with tempfile.TemporaryDirectory(dir="/private/tmp") as tmp:
        exercise(Path(tmp).resolve() / "mail", args.image)
