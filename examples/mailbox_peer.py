"""Small independent POSIX sender. Uses only Python 3.11+ standard library.

Use a dedicated pair of mounts. The receiving directory must be read-only.
No model, database, DSH, Host implementation or account configuration required.
"""

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import time
import uuid

ID = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}")
TARGET = re.compile(r"[a-z][a-z0-9-]{0,47}")
INVALID = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\ufeff\u202a-\u202e\u2066-\u2069\ud800-\udfff]")
PENDING = {"accepted", "dispatching", "running"}
FINAL = {"completed", "blocked", "failed", "expired", "rejected", "cancelled", "unknown", "needs_decision"}


def require(condition):
    if not condition:
        raise ValueError("INVALID_HANDOFF")


def wire_text(value):
    require(isinstance(value, str))
    text = value.replace("\r\n", "\n")
    require(text.strip() and len(text) <= 2048 and not INVALID.search(text))
    return text


def stamp(clock):
    return clock.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def encode(task, target, context, previous, uid, clock):
    require(isinstance(target, str) and TARGET.fullmatch(target))
    require(isinstance(context, list) and len(context) <= 8)
    row = dict(
        v=2,
        id=uid,
        target=target,
        task=wire_text(task),
        context=[wire_text(s) for s in context],
        created_at=stamp(clock),
        expires_at=stamp(clock + timedelta(hours=1)),
    )
    if previous is not None:
        require(isinstance(previous, str) and ID.fullmatch(previous))
        row["previous"] = previous
    payload = json.dumps(row, ensure_ascii=False, separators=(",", ":")).encode()
    require(len(payload) <= 4096)
    return payload


def unique(items):
    values = dict(items)
    require(len(values) == len(items))
    return values


def read(path, limit):
    require(stat.S_ISREG(path.lstat().st_mode))
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= limit)
        raw = os.read(fd, limit + 1)
        require(len(raw) == info.st_size)
    finally:
        os.close(fd)
    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    require(isinstance(obj, dict))
    return obj


class Mailbox:
    def __init__(self, base, *, require_read_only=True):
        self.sender, self.receiver = Path(base) / "out", Path(base) / "in"
        self.require_read_only = require_read_only

    def check(self):
        for folder in (self.sender, self.receiver):
            require(stat.S_ISDIR(folder.lstat().st_mode))
        require(not self.sender.samefile(self.receiver))
        if self.require_read_only and os.access(self.receiver, os.W_OK):
            raise PermissionError("INBOX_WRITABLE")

    def _send(self, name, payload):
        self.check()
        with tempfile.NamedTemporaryFile(dir=self.sender, prefix=".", delete=False) as tmp:
            try:
                tmp.write(payload)
                tmp.flush()
                os.fsync(tmp.fileno())
                tmp.close()
                os.replace(tmp.name, self.sender / name)
            finally:
                Path(tmp.name).unlink(missing_ok=True)

    def probe(self, timeout=3.5):
        uid = str(uuid.uuid4())
        name = f"hello-{uid}.json"
        row = dict(hello=1, id=uid, versions=[2], created_at=stamp(datetime.now(timezone.utc)))
        self._send(name, json.dumps(row).encode())
        try:
            until = time.monotonic() + timeout
            while time.monotonic() < until:
                try:
                    reply = read(self.receiver / name, 8192)
                except FileNotFoundError:
                    time.sleep(0.1)
                    continue
                require(
                    type(reply["hello"]) is int
                    and reply["hello"] == 1
                    and reply["id"] == uid
                    and type(reply["busy"]) is bool
                    and type(reply["selected"]) is int
                )
                if reply["selected"] == 0:
                    return {"state": "incompatible"}
                targets = reply["targets"]
                require(
                    reply["selected"] == 2
                    and isinstance(targets, list)
                    and len(targets) <= 128
                    and all(isinstance(t, str) and TARGET.fullmatch(t) for t in targets)
                    and reply["max_request_bytes"] == 4096
                    and reply["max_result_bytes"] == 2048
                    and reply["ttl_seconds"] == 3600
                )
                modes = reply.get("access", ["unknown"] * len(targets))
                require(isinstance(modes, list) and len(modes) == len(targets)
                        and len(set(targets)) == len(targets)
                        and all(mode in ("unknown", "text-only", "files-read", "evidence-only", "isolated-check")
                                for mode in modes))
                return dict(state="reachable", protocol=2, targets=targets, busy=reply["busy"],
                            access=[dict(target=t, mode=m) for t, m in zip(targets, modes)])
            return {"state": "unconfirmed"}
        finally:
            (self.sender / name).unlink(missing_ok=True)

    def submit(self, *, task, target, context=None, previous=None):
        uid = str(uuid.uuid4())
        payload = encode(
            task, target, [] if context is None else context, previous, uid, datetime.now(timezone.utc)
        )
        self._send(uid + ".json", payload)
        return dict(id=uid, state="submitted")

    def status(self, uid):
        require(isinstance(uid, str) and ID.fullmatch(uid))
        self.check()
        try:
            refusal = read(self.receiver / (uid + ".reject"), 512)
        except FileNotFoundError:
            pass
        else:
            require(
                refusal["id"] == uid and refusal["code"] in ("BAD_PREVIOUS", "SENSITIVE_INPUT", "ID_CONFLICT")
            )
            return dict(id=uid, state="rejected", code=refusal["code"])
        try:
            row = read(self.receiver / (uid + ".json"), 8192)
        except FileNotFoundError:
            try:
                request = read(self.sender / (uid + ".json"), 4096)
            except FileNotFoundError:
                return dict(id=uid, state="not_found")
            require(request["v"] == 2 and request["id"] == uid)
            expired = datetime.fromisoformat(request["expires_at"]) <= datetime.now(timezone.utc)
            return dict(id=uid, state="unconfirmed" if expired else "submitted")
        require(
            row["v"] == 2
            and row["id"] == uid
            and ID.fullmatch(row["job"])
            and type(row["seq"]) is int
            and 0 < row["seq"] < 2**53
            and row["state"] in PENDING | FINAL
            and row["next"] in ("host", "dsh", "none")
            and re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", row["code"])
            and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", row["updated_at"])
        )
        view = {key: row[key] for key in ("id", "job", "seq", "state", "code", "next", "updated_at")}
        if "mode" in row:
            require(row["mode"] in ("text-only", "files-read", "evidence-only", "isolated-check"))
            view["mode"] = row["mode"]
        if "check_exit" in row:
            require(row.get("mode") == "isolated-check" and type(row["check_exit"]) is int
                    and 0 <= row["check_exit"] < 125)
            view["check_exit"] = row["check_exit"]
        if row["code"] == "CHECK_PASSED":
            require(row.get("check_exit") == 0 and row["state"] == "completed")
        if row["code"] == "CHECK_FAILED":
            require(row.get("check_exit", 0) > 0)
        if "result" in row:
            result = row["result"]
            require(row["state"] in FINAL and wire_text(result) == result and len(result.encode()) <= 2048)
            view.update(result=result, trust="untrusted_data")
        return view
