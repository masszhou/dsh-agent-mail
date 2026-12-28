"""Rearm a native DSH observer across two simulated local decisions and a hot reload."""
from pathlib import Path
import selectors
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

from interop import command, Router, SRC

sys.path.insert(0, str(SRC / "examples"))
import gate
import local_release
import operator_cli
import plans
import workflow


def exercise(base, image):
    root = base / "mail"
    route = dict(binary="/unused", targets={}, hourly_limit=4)
    worker = Router(root, route, notify=None)
    decisions = iter(("needs_auth", "needs_decision", "ready"))

    def fixture(binary, workspace, goal, started, stop, timeout):
        started()
        return next(decisions)

    try:
        approval, _ = local_release.stage(base, root, release=False, cell_check=None)
        plans.authorize(root, route, approval, worker.clock())
        with patch.object(operator_cli, "run", side_effect=fixture) as cli, \
                patch.object(gate, "run", return_value=0) as check, \
                subprocess.Popen(command(root, image, "pause.mjs"), stdin=subprocess.DEVNULL,
                                 stdout=subprocess.PIPE, text=True) as cell:
            try:
                # The worker services both the model's probe and the run's fresh probe.
                deadline = time.monotonic() + 15
                while not worker.work():
                    if cell.poll() is not None or time.monotonic() >= deadline:
                        raise TimeoutError("No handoff")
                    worker.scan(force=False)
                    time.sleep(.05)
                uid, = worker.db.execute("SELECT id FROM jobs").fetchall()
                with selectors.DefaultSelector() as selector:
                    selector.register(cell.stdout, selectors.EVENT_READ)
                    for code in ("HOST_AUTH_REQUIRED", "ROADMAP_REQUIRED"):
                        assert selector.select(15), code
                        assert cell.stdout.readline().strip() == code
                        row, = worker.db.execute("SELECT id, seq, state, code FROM jobs").fetchall()
                        assert row["id"] == uid["id"] and row["state"] == "needs_decision"
                        assert row["code"] == code and not check.called
                        # The synthetic owner resolves the local requirement outside mail.
                        workflow.resolve(worker.db, row["id"], row["seq"])
                        assert worker.work()
                output = cell.communicate(timeout=15)[0]
                assert cell.returncode == 0
                assert cli.call_count == 3 and check.call_count == 1
                assert len(list((root / "out").glob("*.json"))) == 1
                assert worker.db.execute("SELECT code FROM jobs").fetchone()[0] == "HOST_VERIFIED"
                print(output.rstrip())
            finally:
                if cell.poll() is None:
                    cell.terminate()
    finally:
        worker.close()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir="/private/tmp") as tmp:
        exercise(Path(tmp).resolve(), sys.argv[1])
