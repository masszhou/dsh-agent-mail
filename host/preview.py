"""Host-managed publication of files from a public, verified Git tree.

The Host supplies an independent provider driver and DNS suffix. The operator
chooses the release files and checks. Neither the operator nor the Cell gets
the provider login, a path into the Host or a way to send arbitrary payloads.
"""
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time

from check import decode, read_file, Uncertain

RULES = """
This grant authorizes a real temporary PUBLIC deployment of the project's already public
tracked static release files. The Host provides a credentialed deployment driver. You choose
the appropriate release files, prepare, run tests and control the deployment. Do not use any
other provider, modify accounts, publish secrets or print private URLs. Do not launch a local
service instead. One deployment per request. Follow this control interface in the task root:
1. Atomically write publish.json as {"files":["path/to/file.json"]} with your list of release
files, relative to project/. Only original UTF-8 data from the approved public Git commit,
1 MiB total, can be published. Each file will be available at / followed by its exact path.
2. Wait up to 180 seconds for published.json with state=live and origin. readiness_attempts
counts the Host's initial checks of the first file, ending with three correct 200s.
Report any delay and test the public route yourself. Record first responses and failures.
You may retry transient errors for up to 30 seconds. A retry cannot satisfy a first-attempt
requirement. Do not print the origin. Require normal TLS and hostname validation.
3. Exercise the real preview using independent client requests. Write ready.json containing
{"path":"/path/to/file.json"} to request an independent GET. Wait for witness.json and verify
its status, bytes and response_sha256 against the source. Never write these replies yourself.
4. After verification atomically write retire.json with {"remove":true}. Wait up to 240 seconds
for retired.json with state=deleted, withdrawn_status 404 or 410 and post_delete_statuses ending
in three consecutive 404/410 responses on that same path. Zero means no usable HTTP response.
Verify the removal evidence in your last shell command. Report any delay in withdrawal.
If publication or testing fails still request removal. Never fake evidence. If state is auth
request needs_auth. On any failure explain what remains. Write short observations without URLs.
"""


def _reply(work, name, data):
    with tempfile.NamedTemporaryFile(dir=work, delete=False, mode="w") as out:
        json.dump(data, out)
    os.replace(out.name, work/name)


def _require(ok):
    if not ok:
        raise Uncertain()


def waiting(heartbeat, operation, *args):
    """Keep the serial router responsive while a blocking operation settles.

    Never abandon a provider write on cancellation. Its result and the cleanup
    of any side effects must be handled in order by the caller.
    """
    if heartbeat is None:
        return operation(*args)
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        job = pool.submit(operation, *args)
        while not concurrent.futures.wait([job], timeout=.2).done:
            heartbeat()
        return job.result()


def _driver(path, request):
    info = path.lstat()
    _require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o022
             and path.resolve() == path)
    env = dict(PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin", HOME=str(Path.home()),
               LANG="en_US.UTF-8", CI="true")
    result = subprocess.run([sys.executable,"-EsB",str(path)],cwd=path.parent,
                            env=env, input=json.dumps(request).encode(),
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=150)
    _require(result.returncode == 0 and len(result.stdout)<=4096)
    value = decode(result.stdout)
    _require(isinstance(value,dict))
    return value


def recover(path, heartbeat):
    reply = waiting(heartbeat, _driver, Path(path), {"action":"recover"})
    _require(reply.get("state") == "recovered")
    _require(all(type(reply.get(k)) is int and reply[k] >= 0 for k in ("removed", "pending")))
    return reply["removed"], reply["pending"]


class Publication:
    def __init__(self, path, domain, files, witness):
        self.path = Path(path)
        self.domain = domain
        self.files = files
        self.witness = witness
        self.work = witness.work
        self.name = witness.domain.split(".")[0]
        self.pending = self.attempted = self.live = self.deleted = self.auth = False
        self.status = None
        self.post_delete = None
        self.paths = set()
        self.next = 0
        self.heartbeat = None
        self.stopping = lambda: False

    def call(self, action, **data):
        return waiting(self.heartbeat, _driver, self.path, dict(action=action,name=self.name,**data))

    def selection(self):
        names = decode(read_file(self.work/"publish.json",16384))["files"]
        if not isinstance(names,list) or not 1<=len(names)<=200:
            raise ValueError()
        chosen = {}
        total = 0
        for name in names:
            if (not isinstance(name,str) or not re.fullmatch(r"[a-zA-Z0-9_~-][a-zA-Z0-9._~/-]{0,239}",name)
                    or name not in self.files or any(not part or part.startswith(".") for part in name.split("/"))):
                raise ValueError()
            data = self.files[name]
            total += len(data)
            if total>1048576 or b"\0" in data:
                raise ValueError()
            chosen["/"+name] = data.decode()
        return chosen

    def poll(self):
        if self.deleted or time.monotonic()<self.next:
            return
        self.next = time.monotonic()+.2
        if not self.attempted:
            try:
                chosen = self.selection()
            except FileNotFoundError:
                return
            except (TypeError, KeyError, ValueError, OSError):
                self.attempted = True
                _reply(self.work,"published.json",dict(state="invalid_selection"))
                return
            _require(not self.stopping())
            self.attempted = self.pending = True
            response = self.call("publish",files=chosen)
            if response.get("state")=="auth":
                # A driver may return auth only before any mutation.
                self.pending = False
                self.auth = True
                _reply(self.work,"published.json",dict(state="auth"))
                return
            host = response.get("host")
            _require(response.get("state")=="live" and isinstance(host,str) and len(host)<=253
                     and re.fullmatch(re.escape(self.name)+r"\.(?:[a-z0-9][a-z0-9-]{0,62}\.)*"+re.escape(self.domain),host))
            self.witness.domain = host
            self.paths = set(chosen)
            self.witness.allowed_paths = self.paths
            self.live = True
            _require(not self.stopping())
            first = next(iter(chosen))
            attempts = self.witness.confirm_origin(first, self.files[first[1:]], self.stopping)
            _require(not self.stopping())
            self.witness.progress("HOST_PREVIEW_LIVE")
            _reply(self.work,"published.json",dict(state="live",origin="https://"+host,
                                                    readiness_attempts=attempts))
        if self.live:
            self.witness.poll()
            try:
                retire = decode(read_file(self.work/"retire.json",100))
            except FileNotFoundError:
                return
            if retire==dict(remove=True):
                self.cleanup()

    def confirm_deleted(self):
        # A provider may stop listing a deployment while an edge still serves it.
        # Keep the whole sequence, including failures, for the receiving Cell.
        observed = []
        end = time.monotonic() + 40
        for attempt in range(12):
            _require(not self.stopping() and time.monotonic() < end)
            observed.append(self.witness.retirement_status())
            _require(not self.stopping())
            if len(observed) >= 3 and all(s in (404,410) for s in observed[-3:]):
                return observed
            if attempt < 11:
                waiting(self.heartbeat, time.sleep, 2)
        raise Uncertain()

    def cleanup(self):
        if not self.pending:
            return
        try:
            if self.live and self.witness.result and not self.stopping():
                facts = self.witness.result
                _require(facts["path"] in self.paths)
                expected = self.files[facts["path"][1:]]
                _require(facts["response_sha256"] == hashlib.sha256(expected).hexdigest()
                         and facts["bytes"] == len(expected))
                _require(self.call("withdraw").get("state")=="withdrawn")
                for attempt in range(15):
                    _require(not self.stopping())
                    try:
                        self.status = self.witness.withdrawal()
                        break
                    except (OSError,Uncertain):
                        if attempt==14:
                            raise Uncertain()
                        waiting(self.heartbeat, time.sleep, 2)
                self.witness.progress("HOST_PREVIEW_WITHDRAWN")
        finally:
            self.live = False
            _require(self.call("delete").get("state")=="deleted")
            self.deleted = True
            self.pending = False
            self.witness.progress("HOST_PREVIEW_DELETED")
        if self.status is not None:
            self.post_delete = self.confirm_deleted()
            _reply(self.work,"retired.json",dict(state="deleted",withdrawn_status=self.status,
                                                  post_delete_statuses=self.post_delete))
