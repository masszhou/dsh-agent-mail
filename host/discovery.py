"""One round-trip proves both mounts reach the same live peer. It grants no privileges."""
from datetime import datetime
import os
import re
import stat
import time

from check import decode, read_file
from policy import PUBLIC_ACCESS
import plans
import grants as projects
from scanner import stamp

MAX_RESPONSES = 32
WINDOW_SECONDS = 60


class Discovery:
    def __init__(self, root, route, *, clock, write, uuid, timestamp, monotonic=time.monotonic, db=None):
        self.sender = root / "out"
        self.receiver = root / "in"
        self.route = route
        self.db = db
        self.clock = clock
        self.write = write
        self.monotonic = monotonic
        self.name = re.compile(r"hello-(" + uuid + r")\.json")
        self.timestamp = re.compile(timestamp)
        self.last = None
        self.next_scan = 0
        self.live = {}
        # The Host is the sole writer here. Only expire files in our control namespace.
        for file in self.receiver.iterdir():
            if self.name.fullmatch(file.name) and stat.S_ISREG(file.lstat().st_mode):
                self.live[file.name] = monotonic() + WINDOW_SECONDS

    def _parse(self, name, uid):
        data = decode(read_file(self.sender/name, 512))
        if (not isinstance(data, dict) or set(data) != {"hello", "id", "versions", "created_at"}
                or type(data["hello"]) is not int or data["hello"] != 1 or data["id"] != uid
                or not isinstance(data["created_at"], str) or not self.timestamp.fullmatch(data["created_at"])
                or not isinstance(data["versions"], list) or not 1 <= len(data["versions"]) <= 8
                or not all(type(v) is int and 0 < v < 256 for v in data["versions"])):
            return None
        age = datetime.fromisoformat(self.clock()) - datetime.fromisoformat(data["created_at"])
        if abs(age.total_seconds()) >= WINDOW_SECONDS:
            return None
        # Discovery 3 extends v2 task envelopes. A legacy client cannot
        # interpret plan modes, so only expose them to an opt-in peer.
        if 2 not in data["versions"]:
            return 0
        return max(v for v in data["versions"] if v in (2, 3, 4, 5))

    def poll(self, busy=False):
        tick = self.monotonic()
        for name, until in list(self.live.items()):
            if tick >= until:
                (self.receiver/name).unlink(missing_ok=True)
                del self.live[name]
        current = stamp(self.sender.stat())
        if current == self.last and tick < self.next_scan:
            return
        self.last = current
        # A client removes its unique request after reading the response or
        # abandoning the probe. Retaining those replies for a full minute
        # can otherwise starve a new delegation even with no probes in flight.
        self.next_scan = tick + 2
        names = {name for name in os.listdir(self.sender) if name.startswith("hello-")}
        for name in self.live.keys() - names:
            (self.receiver/name).unlink(missing_ok=True)
            del self.live[name]
        if len(self.live) >= MAX_RESPONSES:
            return
        for name in sorted(names):
            if not name.startswith("hello-") or name in self.live:
                continue
            match = self.name.fullmatch(name)
            if not match:
                continue
            uid = match[1]
            try:
                version = self._parse(name, uid)
            except (OSError, ValueError, RecursionError, OverflowError):
                continue
            if version is None:
                continue
            reply = dict(hello=1, id=uid, selected=version, busy=busy)
            if version:
                grants = plans.active(self.sender.parent, self.route, self.clock()) if version >= 3 else {}
                grants = plans.offers(grants, self.db, self.clock())
                # Negotiate independently of whether single-use plans have finished.
                scopes = projects.active(self.sender.parent, self.route) if version >= 4 else {}
                if version < 5:
                    scopes = {k:v for k,v in scopes.items() if not v["config"].get("report")}
                if version >= 4:
                    reply["grants"] = [projects.public(record) for record in scopes.values()]
                if version >= 5 and self.db is not None:
                    import windows
                    reviews = []
                    offers = windows.offers(self.db,scopes,self.clock(),reviews=reviews)
                    if offers:
                        reply["windows"] = offers
                        released=windows.releases(self.db,scopes)
                        if released:
                            reply["window_releases"]=released
                    if reviews:
                        reply["window_review"] = reviews
                targets = sorted(set(self.route["targets"]) | set(grants) | set(scopes))
                access = [projects.MODE if name in scopes else
                          plans.mode(grants[name]["manifest"]) if name in grants else
                          PUBLIC_ACCESS[self.route["targets"][name]["handler"]] for name in targets]
                if grants:
                    reply["plans"] = [plans.public(record) for record in grants.values()]
                reply.update(targets=targets, access=access, max_request_bytes=4096,
                             max_result_bytes=2048, ttl_seconds=3600)
            self.write(self.receiver/name, reply)
            self.live[name] = tick + WINDOW_SECONDS
            if len(self.live) >= MAX_RESPONSES:
                break
