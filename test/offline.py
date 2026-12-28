"""One real DSH watcher. No real model or account. Optionally cross the one-hour TTL."""

import argparse
from pathlib import Path
import subprocess
import tempfile
import time

from interop import command, Router


def offline(root, image, expire):
    calls = 0

    def answer(_root, binary, invocation, started, stop):
        nonlocal calls
        calls += 1
        started()
        return dict(nonce="fake", status="answered", result="sample")

    route = dict(binary="/unused", hourly_limit=2, targets={"example": {"handler": "text-only"}})
    Router(root, route, runner=answer, notify=None).close()
    client = command(root, image, "offline.mjs", "unconfirmed" if expire else "completed")
    start = time.monotonic()
    with subprocess.Popen(client, stdin=subprocess.DEVNULL) as cell:
        router = None
        try:
            while not list((root / "out").glob("*.json")):
                assert cell.poll() is None and time.monotonic() - start < 30
                time.sleep(0.2)
            enqueued = time.monotonic()
            delay = 3605 if expire else 5
            print("waiting for real deadline", delay, flush=True)
            while time.monotonic() - enqueued < delay:
                if cell.poll() is not None:
                    assert expire and cell.returncode == 0 and time.monotonic() - enqueued >= 3597
                    break
                time.sleep(1)
            if expire:
                assert cell.wait(timeout=150) == 0
                assert not list((root / "in").glob("*.json"))
            router = Router(root, route, runner=answer, notify=None)
            router.scan(force=False)
            if not expire:
                assert router.work()
            assert not router.work()
            assert cell.wait(timeout=20) == 0
            assert calls == int(not expire)
            states = [r[0] for r in router.db.execute("SELECT state FROM events ORDER BY rowid")]
            assert states == (["expired"] if expire else ["accepted", "dispatching", "running", "completed"])
            print(
                "host events",
                states,
                "executions",
                calls,
                "elapsed",
                round(time.monotonic() - start, 1),
                flush=True,
            )
        finally:
            if cell.poll() is None:
                cell.terminate()
            if router:
                router.close()


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("image")
    cli.add_argument("--expire", action="store_true", help="Wait a full hour without faking the clock")
    args = cli.parse_args()
    if not __debug__:
        cli.error("Run with assertions enabled")
    with tempfile.TemporaryDirectory(dir="/private/tmp") as tmp:
        offline(Path(tmp), args.image, args.expire)
