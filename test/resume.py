"""Rejoin one durable request in a completely new disposable DSH process."""

import argparse
from pathlib import Path
import selectors
import subprocess
import tempfile

from interop import command, Router


def run(root, image):
    calls = []

    def answer(local, binary, invocation, started, stop):
        started()
        calls.append(invocation["input"])
        return dict(nonce="fake", status="answered", result="once")

    worker = Router(
        root,
        dict(binary="/unused", targets={"example": {"handler": "text-only"}}, hourly_limit=3),
        runner=answer,
        notify=None,
    )
    try:
        subprocess.run(
            command(root, image, "resume.mjs", "send"), stdin=subprocess.DEVNULL, timeout=20, check=True
        )
        [path] = (root / "out").glob("*.json")
        with subprocess.Popen(
            command(root, image, "resume.mjs", "collect", path.stem),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            text=True,
        ) as cell:
            try:
                with selectors.DefaultSelector() as selector:
                    selector.register(cell.stdout, selectors.EVENT_READ)
                    assert selector.select(15)
                    assert cell.stdout.readline().strip() == "attached"
                worker.scan(force=False)
                assert worker.work()
                assert not worker.work()
                output = cell.communicate(timeout=20)[0]
                assert cell.returncode == 0
                print(output.rstrip())
            finally:
                if cell.poll() is None:
                    cell.terminate()
        assert len(calls) == 1 and len(list((root / "out").glob("*.json"))) == 1
    finally:
        worker.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("image")
    args = parser.parse_args()
    if not __debug__:
        parser.error("Enable assertions")
    with tempfile.TemporaryDirectory(dir="/private/tmp") as tmp:
        run(Path(tmp), args.image)
