"""One serial Host, two simultaneously live disposable DSH tool registries."""

import argparse
from contextlib import ExitStack
from pathlib import Path
import subprocess
import tempfile
import time

from interop import command, Router
from service import Scheduler


def exercise(root, image):
    roots = [root / name for name in ("red", "blue")]
    calls = []

    def answer(local, binary, invocation, started, stop):
        calls.append(local.name)
        started()
        if len(calls) == 1:
            assert local == roots[0]
            key = next(local.joinpath("out").glob("????????-*.json")).stem
            clients[1].stdin.write(key + "\n")
            clients[1].stdin.flush()
            # Both mailboxes must receive a second task before returning to the scheduler.
            end = time.monotonic() + 15
            while True:
                assert not stop()
                assert time.monotonic() < end
                counts = [len(list((folder / "out").glob("????????-*.json"))) for folder in roots]
                if counts == [2, 1]:
                    break
                time.sleep(0.05)
        return dict(nonce="fake", status="answered", result=local.name)

    with ExitStack() as stack:
        workers = []
        clients = []
        for folder in roots:
            targets = {"example": {"handler": "text-only"}, folder.name: {"handler": "text-only"}}
            route = dict(binary="/unused", targets=targets, hourly_limit=3)
            worker = Router(folder, route, runner=answer, notify=None)
            stack.callback(worker.close)
            workers.append(worker)
        scheduler = Scheduler(workers)
        for folder in roots:
            cmd = command(folder, image, "two_cells.mjs", folder.name)
            proc = stack.enter_context(subprocess.Popen(cmd, text=True, stdin=subprocess.PIPE))
            stack.callback(lambda child=proc: child.terminate() if child.poll() is None else None)
            clients.append(proc)
        end = time.monotonic() + 35
        while not all(c.poll() is not None for c in clients):
            assert all(c.poll() in (None, 0) for c in clients)
            assert time.monotonic() < end
            scheduler.tick()
            time.sleep(0.05)
        assert all(c.returncode == 0 for c in clients)
        assert calls == ["red", "blue", "red"]
        print("serial order", calls)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("image")
    args = parser.parse_args()
    if not __debug__:
        parser.error("Enable assertions")
    with tempfile.TemporaryDirectory(dir="/private/tmp") as tmp:
        exercise(Path(tmp), args.image)
