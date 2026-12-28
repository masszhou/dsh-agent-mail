"""Linux/Python sender and separate Node sender use one synthetic trust domain."""

import argparse
import json
from pathlib import Path
import selectors
import subprocess
import tempfile
import time

from interop import Router, SRC


def receive(worker, proc):
    end = time.monotonic() + 15
    with selectors.DefaultSelector() as selector:
        selector.register(proc.stdout, selectors.EVENT_READ)
        while not selector.select(0.05):
            worker.scan(force=False)
            worker.work()
            assert time.monotonic() < end
        line = proc.stdout.readline()
        assert line, "client disconnected"
        return line


def run(root, image):
    seen = []

    def answer(_root, binary, invocation, started, stop):
        started()
        seen.append(invocation["input"])
        return dict(nonce="fake", status="answered", result=invocation["input"]["context"][0])

    router = Router(
        root,
        dict(binary="/unused", hourly_limit=3, targets={"sample": {"handler": "text-only"}}),
        runner=answer,
        notify=None,
    )
    command = [
        "podman",
        "run",
        "--pull=never",
        "--rm",
        "-i",
        "--network",
        "none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "-v",
        f"{root}/in:/run/agent-mail/in:ro",
        "-v",
        f"{root}/out:/run/agent-mail/out:rw",
        "-v",
        f"{SRC}/examples/mailbox_peer.py:/mail/mailbox_peer.py:ro",
        "-v",
        f"{SRC}/test/python_peer.py:/mail/test.py:ro",
        "--entrypoint",
        "python3",
        image,
        "-EsB",
        "/mail/test.py",
    ]
    opts = dict(stdout=subprocess.PIPE, stdin=subprocess.PIPE, text=True)
    try:
        with (
            subprocess.Popen(command, **opts) as client,
            subprocess.Popen(["node", str(SRC / "test/endurance.mjs"), str(root)], **opts) as node,
        ):
            try:
                first = json.loads(receive(router, client))

                def send(action, **args):
                    node.stdin.write(json.dumps(dict(action=action, args=args)) + "\n")
                    node.stdin.flush()
                    return json.loads(receive(router, node))

                assert send("status", id=first["id"]) == first
                second = send("submit", target="sample", task="Echo", context=["中文\nsecond line 🐦"])
                router.scan()
                assert not router.work()
                linked = send("status", id=second["id"])
                assert linked["job"] == first["job"] and linked["result"] == first["result"]
                client.stdin.write(json.dumps(linked) + "\n")
                client.stdin.flush()
                assert receive(router, client).strip() == "ok"
                node.stdin.close()
                assert client.wait(5) == node.wait(5) == 0
                assert len(seen) == 2 and seen[0] == seen[1]
                assert router.db.execute("SELECT COUNT(*) FROM deliveries").fetchone()[0] == 3
                assert router.db.execute("SELECT COUNT(*) FROM rejected").fetchone()[0] == 1
                print("Linux Python + Node: 3 deliveries, 2 explicit rounds, 1 denial, consistent receipts")
            finally:
                for proc in (client, node):
                    if proc.poll() is None:
                        proc.terminate()
    finally:
        router.close()


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("image", help="Trusted local image with Python 3.11+")
    args = cli.parse_args()
    if not __debug__:
        cli.error("Run with assertions enabled")
    with tempfile.TemporaryDirectory(dir="/private/tmp") as tmp:
        run(Path(tmp), args.image)
