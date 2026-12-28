"""Loopback HTTP protocol tests, no model service and no credentials."""
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from interop import command, Router


def exercise(root, image, api, scenario):
    calls = []

    def fixture(_, binary, data, started, stop):
        started()
        calls.append(data["input"])
        return dict(nonce="fixture", status="answered", result=data["input"]["context"][0])

    route = dict(binary="/unused", targets={"host-codex":{"handler":"text-only"}}, hourly_limit=3)
    worker = Router(root, route, runner=fixture, notify=None)
    try:
        cmd = command(root, image, "provider.mjs", api, scenario)
        with subprocess.Popen(cmd, stdin=subprocess.DEVNULL) as proc:
            try:
                until = time.monotonic() + 40
                while proc.poll() is None:
                    if time.monotonic() > until:
                        raise TimeoutError()
                    worker.scan(force=False)
                    worker.work()
                    time.sleep(.05)
                assert proc.returncode == 0
            finally:
                if proc.poll() is None:
                    proc.terminate()
        assert len(calls) == (0 if scenario == "rejected" else 1)
        assert len(list((root / "out").glob("*.json"))) == (scenario != "rejected")
        assert worker.db.execute("SELECT COUNT(*) FROM rejected").fetchone()[0] == 0
    finally:
        worker.close()


if __name__ == "__main__":
    for api in ("openai-completions", "openai-responses"):
        for scenario in ("success", "rejected"):
            with tempfile.TemporaryDirectory(dir="/private/tmp") as tmp:
                exercise(Path(tmp), sys.argv[1], api, scenario)
