"""Finite two-process soak. JSONL metrics only. No live model or machine configuration."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import selectors
import subprocess
import sys
import tempfile
import time

SRC = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SRC / 'host'))
from router import Router


def sample(root, duration, interval):
    start = time.monotonic()
    executions = 0

    def responder(_root, binary, invocation, started, stop):
        nonlocal executions
        assert binary == "/unused"
        executions += 1
        started()
        assert not stop()
        return dict(nonce="unused", status="answered", result=invocation["input"]["context"][0])

    def open_router():
        return Router(root, dict(binary='/unused', hourly_limit=120, targets={'test': {'handler':'text-only'}}),
                      runner=responder, notify=None)

    def open_peer():
        return subprocess.Popen(['node', str(SRC/'test/endurance.mjs'), str(root)],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def send(action, **args):
        peer.stdin.write(json.dumps(dict(action=action, args=args)) + '\n')
        peer.stdin.flush()

    def receive(timeout=6):
        with selectors.DefaultSelector() as selector:
            selector.register(peer.stdout, selectors.EVENT_READ)
            assert selector.select(timeout), "no peer response before deadline"
        return json.loads(peer.stdout.readline())

    def call(action, **args):
        send(action, **args)
        return receive()

    def end_peer():
        peer.stdin.close()
        peer.stdout.close()
        assert peer.wait(timeout=5) == 0

    worker = open_router()
    peer = open_peer()
    count = restarts = repairs = polls = 0
    peak = 0.0
    try:
        while time.monotonic() - start < duration:
            before = time.monotonic()
            send("probe")
            with selectors.DefaultSelector() as selector:
                selector.register(peer.stdout, selectors.EVENT_READ)
                while not selector.select(0.05):
                    worker.scan(force=False)
                    assert time.monotonic() - before < 6
            assert receive()["state"] == "reachable"
            handshake = time.monotonic() - before
            index = count + 1
            task = dict(target='test', task='Echo', context=[f"sample-{index}"])
            first = call("submit", **task)
            if index % 7 == 0:
                worker.scan(force=False)
                worker.close()
                worker = open_router()
                restarts += 1
            second = call("submit", **task)
            worker.scan(force=False)
            assert worker.work()
            assert not worker.work()
            if index % 5 == 0:
                (root/"in"/(first["id"]+".json")).unlink()
                worker.scan(force=False)
                repairs += 1
            if index % 11 == 0:
                end_peer()
                peer = open_peer()
            result = call("status", id=first["id"])
            other = call("status", id=second["id"])
            assert result["job"] == other["job"]
            assert result["state"] == other["state"] == "completed"
            assert result["result"] == other["result"] == task["context"][0]
            assert executions == index
            count = index
            print(json.dumps(dict(utc=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                                  elapsed_s=round(time.monotonic()-start,2), rounds=count, submissions=count*2,
                                  executions=executions, restarts=restarts, repairs=repairs, idle_polls=polls,
                                  probe_ms=round(handshake*1000,1), max_idle_ms=round(peak*1000,2),
                                  control_files=len(worker.discovery.live))), flush=True)
            until = min(start + duration, before + interval)
            while time.monotonic() < until:
                time.sleep(min(1, max(0,until - time.monotonic())))
                tick = time.monotonic()
                worker.scan(force=False)
                assert not worker.work()
                polls += 1
                peak = max(peak, time.monotonic() - tick)
        assert worker.db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert worker.db.execute("SELECT COUNT(*) FROM deliveries").fetchone()[0] == 2*count
        assert worker.db.execute("SELECT COUNT(*) FROM events WHERE state='running'").fetchone()[0] == count
        print(json.dumps(dict(complete=True, rounds=count, integrity="ok",
                              elapsed_s=round(time.monotonic()-start,2))), flush=True)
    finally:
        worker.close()
        end_peer()


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("--seconds", type=int, default=8)
    cli.add_argument("--interval", type=float, default=.6)
    args = cli.parse_args()
    if args.interval <= 0 or args.seconds <= 0 or (args.seconds > 15 and args.interval < 31):
        cli.error("Use a positive interval. For long tests, allow at least 31 seconds per round.")
    if not __debug__:
        cli.error("Run without -O so test assertions remain active")
    with tempfile.TemporaryDirectory() as temp:
        sample(Path(temp).resolve(), args.seconds, args.interval)
