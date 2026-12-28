"""Runs as an independent Linux client. Only the public example is imported."""

from mailbox_peer import Mailbox
import json
import sys
import time

box = Mailbox("/run/agent-mail")


def terminal(uid):
    until = time.monotonic() + 10
    while time.monotonic() < until:
        result = box.status(uid)
        if result["state"] not in ("submitted", "accepted", "dispatching", "running"):
            return result
        time.sleep(0.05)
    raise TimeoutError()


probe = box.probe()
assert probe == dict(state="reachable", protocol=2, targets=["sample"], busy=False,
                     access=[dict(target="sample", mode="text-only")])
task = dict(target="sample", task="Echo", context=["中文\r\nsecond line 🐦"])
first = box.submit(**task)
result = terminal(first["id"])
assert result["state"] == "completed" and result["trust"] == "untrusted_data"
assert result["result"] == "中文\nsecond line 🐦"
print(json.dumps(result), flush=True)
other = json.loads(sys.stdin.readline())
assert other["id"] != first["id"] and terminal(other["id"]) == other
assert result["job"] == other["job"]
last = box.submit(**task, previous=other["job"])
new = terminal(last["id"])
assert new["job"] == last["id"] and new["state"] == "completed"
assert new["job"] != result["job"] and new["result"] == result["result"]
denied = terminal(box.submit(**task, previous="00000000-0000-4000-8000-000000000001")["id"])
assert denied["state"] == "rejected" and denied["code"] == "BAD_PREVIOUS"
print("ok", flush=True)
