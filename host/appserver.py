"""Host-only Codex App Server transport for one ephemeral turn.

The client uses a private stdio pipe, never a shared daemon or a resumed thread.
A local reviewer answers a specific server request. An approval is not evidence
of execution: only completed command items with observed exit codes count.
"""
import contextlib
import json
import os
import re
import selectors
import signal
import subprocess
import tempfile
from pathlib import Path
import time

import codex_settings
from check import decode, Uncertain

COMMAND = "item/commandExecution/requestApproval"
FILE = "item/fileChange/requestApproval"
PERMISSIONS = "item/permissions/requestApproval"
AUTO = ("item/autoApprovalReview/started", "item/autoApprovalReview/completed")
REVIEWERS = {"ask": "user", "auto": "auto_review"}
TURN_FEATURE = "request_permissions_tool"
COMMAND_FEATURE = "exec_permission_approvals"
FEATURES = (TURN_FEATURE, COMMAND_FEATURE)
_MAX_LINE = 8 * 1024 * 1024


def _require(condition):
    if not condition:
        raise Uncertain()


class _Stopped(Uncertain):
    pass


class _PolicyMismatch(Uncertain):
    pass


class _RuntimeFailure(Uncertain):
    """Local audit code only. Never include a server message or command."""
    def __init__(self, reason):
        self.reason = reason


def _check(halt, deadline):
    if time.monotonic() >= codex_settings.deadline(deadline) or halt():
        raise _Stopped()


def _terminate(process):
    with contextlib.suppress(BrokenPipeError, OSError):
        process.stdin.close()
    try:
        process.wait(timeout=1)
    except subprocess.TimeoutExpired:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)
        process.wait(timeout=3)


def _lines(process, halt, deadline, maximum):
    """Bound the transport and keep normal Host heartbeats/cancellation active."""
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ)
        buf = b""
        while True:
            _check(halt, deadline)
            if not selector.select(.15):
                continue
            data = os.read(process.stdout.fileno(), 65536)
            if not data:
                break
            maximum -= len(data)
            _require(maximum >= 0)
            buf += data
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                _require(len(line) <= _MAX_LINE)
                if line.strip():
                    yield line
            _require(len(buf) <= _MAX_LINE)
        if buf.strip():
            raise _RuntimeFailure("STREAM_TRUNCATED")


def _display(binary, command, env, work, halt, deadline):
    """CLI display commands only. Do not query account or dump configuration."""
    args = [binary, command, "list", "--disable", "plugins", "--disable", "apps"]
    with subprocess.Popen(args, cwd=work, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, start_new_session=True) as proc:
        try:
            end = min(deadline, time.monotonic() + 15)
            for row in _lines(proc, halt, end, 2 * 1024 * 1024):
                yield row.split()
            _require(proc.wait(timeout=2) == 0)
        finally:
            _terminate(proc)


def _features(binary, env, work, halt, deadline, observed):
    # Check capabilities, not a version number. Older servers may only have
    # the separate request_permissions tool. The handshake remains mandatory.
    found = {row[0] for row in _display(binary, "features", env, work, halt, deadline)
             if row and b"removed" not in row}
    enabled = tuple(name for name in FEATURES if name.encode() in found)
    if observed and enabled != FEATURES:
        reason = "TURN_ONLY" if TURN_FEATURE in enabled else "COMMAND_ONLY" if enabled else "STANDARD_ONLY"
        observed("agentMail/runtimeFallback", dict(reason=reason))
    return enabled


def _mcp_names(binary, env, work, halt, deadline):
    # app-server doesn't support exec's --ignore-user-config. A bare
    # mcp_servers={} merges into existing tables rather than clearing them.
    # Ask the CLI for its display list (not JSON config or secrets) with
    # the same app/plugin flags. Never persist or echo rows or server names.
    names = set()
    for fields in _display(binary, "mcp", env, work, halt, deadline):
        if b"enabled" in fields[-3:]:
            _require(re.fullmatch(rb"[A-Za-z0-9_-]{1,128}", fields[0]))
            names.add(fields[0].decode("ascii"))
    _require(len(names) <= 256)
    return sorted(names)


def _launch(args, mode, disabled, features=FEATURES):
    """Carry the Host's explicit profile over without mixing legacy sandboxes."""
    _require(mode in REVIEWERS and args[1] == "exec")
    cli = [args[0], "app-server", "--listen", "stdio://", "--strict-config"]
    instructions = None
    opts = iter(args[2:])
    for flag in opts:
        if flag in ("--json", "--ephemeral", "--strict-config", "--ignore-user-config",
                    "--ignore-rules", "--skip-git-repo-check", "-"):
            continue
        if flag == "--output-schema":
            next(opts)
            continue
        _require(flag in ("-c", "--disable", "--enable"))
        value = next(opts)
        if flag == "-c":
            key, _, content = value.partition("=")
            if key == "developer_instructions":
                instructions = json.loads(content)
                continue
            if key in ("approval_policy", "approvals_reviewer", "mcp_servers"):
                continue
        elif value in FEATURES:
            continue
        cli += [flag, value]
    _require(isinstance(instructions, str) and instructions)
    for name in disabled:
        cli += ["-c", f"mcp_servers.{name}.enabled=false"]
    cli += ["-c", 'approval_policy="on-request"', "-c",
            "approvals_reviewer=" + json.dumps(REVIEWERS[mode])]
    for flag in features:
        cli += ["--enable", flag]
    instructions += "\nUse only permission tools available in this runtime and only within the Host grant."
    if COMMAND_FEATURE in features:
        instructions += ("\nPrefer a scoped shell call with sandbox_permissions=with_additional_permissions"
                         " and additional_permissions limited to that command.")
    if TURN_FEATURE in features:
        instructions += ("\nFor access across several commands, use the built-in request_permissions"
                         " tool first with the precise scope and then execute normally if approved.")
    instructions += """
Do not ask to access other sessions, production, or unrelated data. Do not retry denied
actions or substitute another mechanism to bypass a decision. A grant is not evidence that
anything ran. Check the actual command result. Never use apply_patch or GUI automation.
Only use native shell commands for verifiable actions. If unable to finish, return blocked.
"""
    return cli, instructions


def _subset(actual, requested):
    if type(actual) is not type(requested):
        return False
    if isinstance(actual, dict):
        return all(k in requested and _subset(v, requested[k]) for k, v in actual.items())
    if isinstance(actual, list):
        return all(item in requested for item in actual)
    return actual == requested


def _decision(method, params, review):
    """Only allow explicit client decisions. Never install a persistent rule."""
    if method == PERMISSIONS:
        requested = params.get("permissions")
        _require(isinstance(requested, dict) and requested)
        requested = json.loads(json.dumps(requested))
        result = review(method, params)
        if (isinstance(result, dict) and isinstance(result.get("permissions"), dict)
                and result.get("scope", "turn") in ("turn", "session")
                and _subset(result["permissions"], requested)):
            return dict(permissions=result["permissions"], scope=result.get("scope", "turn"))
        return dict(permissions={}, scope="turn")
    _require(method in (COMMAND, FILE))
    if method == COMMAND:
        _require(params.get("command") or params.get("networkApprovalContext"))
    result = review(method, params)
    decision = result.get("decision") if isinstance(result, dict) else None
    if decision not in ("accept", "acceptForSession", "decline", "cancel"):
        decision = "decline"
    allowed = params.get("availableDecisions")
    if allowed is not None and decision not in allowed:
        decision = "decline"
    return dict(decision=decision)


class _Session:
    def __init__(self, work, instructions, prompt, schema, mode, review, observed, allow_mcp, send):
        self.work = str(work)
        self.instructions, self.prompt, self.schema = instructions, prompt, schema
        self.mode, self.review, self.observed = mode, review, observed
        self.allow_mcp, self.send = allow_mcp, send
        self.thread = self.turn = None
        self.phase = "initialize"
        self.seen = set()
        self.pending = {}
        self.started_at = {}
        self.parallel = set()
        self.requests = set()
        self.reviews = set()
        self.tools = {}
        self.unverified = False

    def initialize(self):
        self.send(dict(id=1, method="initialize", params=dict(
            clientInfo=dict(name="agent_mail", title="Agent Mail", version="1.0"),
            capabilities=dict(experimentalApi=True))))

    def _response(self, message):
        key = message["id"]
        result = message["result"]
        _require(type(key) is int and isinstance(result, dict))
        if key == 1 and self.phase == "initialize":
            self.phase = "thread"
            self.send(dict(method="initialized", params={}))
            self.send(dict(id=2, method="thread/start", params=dict(
                cwd=self.work, ephemeral=True, approvalPolicy="on-request",
                approvalsReviewer=REVIEWERS[self.mode], permissions="mail",
                developerInstructions=self.instructions)))
        elif key == 2 and self.phase == "thread":
            self.thread = result["thread"]["id"]
            if not (isinstance(self.thread, str) and self.thread
                    and result["thread"].get("ephemeral") is True
                    and result.get("approvalPolicy") == "on-request"
                    and result.get("approvalsReviewer") == REVIEWERS[self.mode]
                    and (result.get("activePermissionProfile") or {}).get("id") == "mail"
                    and (result.get("sandbox") or {}).get("type") == "workspaceWrite"
                    and result.get("cwd") == self.work):
                raise _PolicyMismatch()
            codex_settings.handshake(result)
            self.phase = "turn"
            yield {"type": "thread.started"}
            self.send(dict(id=3, method="turn/start", params=dict(
                threadId=self.thread, input=[dict(type="text", text=self.prompt)],
                outputSchema=self.schema)))
        elif key == 3 and self.phase == "turn":
            self.turn = result["turn"]["id"]
            _require(isinstance(self.turn, str) and self.turn)
            self.phase = "pending"
        else:
            raise Uncertain()

    def _approval(self, method, params, key):
        _require(type(key) in (str, int) and key not in self.requests and len(self.requests) < 1000)
        self.requests.add(key)
        if method not in (COMMAND, FILE, PERMISSIONS):
            self.send(dict(id=key, error={"code": -32601, "message": "Unsupported Host request"}))
            return
        _require(self.phase == "running" and params.get("threadId") == self.thread
                 and params.get("turnId") == self.turn and params.get("itemId"))
        if method == FILE and params["itemId"] in self.tools:
            item = self.tools[params["itemId"]]
            _require(item["type"] == "fileChange")
            params = dict(params, changes=item["changes"])
        if method == COMMAND and not params.get("networkApprovalContext"):
            _require(self.pending.get(params["itemId"]) == params.get("command"))
        if self.mode == "auto":
            # Never answer an automatic review on the reviewer's behalf.
            if self.observed:
                self.observed("agentMail/approvalDeclined",dict(method=method))
            response = (dict(permissions={}, scope="turn") if method == PERMISSIONS
                        else dict(decision="decline"))
        else:
            response = _decision(method, params, self.review)
        # A previous verification cannot certify an action requested later.
        self.unverified = True
        self.send(dict(id=key, result=response))

    def _command(self, method, item):
        key = item["id"]
        _require(isinstance(key, str) and key and isinstance(item["command"], str))
        command = dict(type="command_execution", id=key, command=item["command"])
        if method == "item/started":
            _require(key not in self.seen and len(self.seen) < 10000 and len(self.pending) < 64
                     and item["status"] == "inProgress")
            self.seen.add(key)
            if self.pending:
                self.parallel.update(self.pending)
                self.parallel.add(key)
            self.pending[key] = command["command"]
            self.started_at[key] = time.monotonic()
            return
        _require(key in self.pending and self.pending.pop(key) == item["command"])
        elapsed = int((time.monotonic()-self.started_at.pop(key))*1000)
        if item["status"] == "declined":
            # No process was launched. Do not invent an exit code for a refusal.
            self.unverified = True
        else:
            # The server emits null for successful commands with no stdout/stderr.
            output = item.get("aggregatedOutput")
            _require(item["status"] in ("failed", "completed"))
            code = item.get("exitCode")
            if code is None:
                raise _RuntimeFailure("COMMAND_EXIT_MISSING")
            if type(code) is not int or not 0 <= code <= 255:
                raise _RuntimeFailure("COMMAND_EXIT_INVALID")
            _require(output is None or isinstance(output, str))
            # Publish completed peers immediately, including when a later
            # command never returns. No overlapping command can certify a turn.
            command["elapsed_ms"] = item["durationMs"] if type(item.get("durationMs")) is int else elapsed
            command["overlap"] = key in self.parallel
            self.unverified = False
            yield dict(type="item.started", item=dict(command, status="in_progress"))
            yield dict(type="item.completed", item=dict(command, status=item["status"],
                       exit_code=item["exitCode"], aggregated_output=output or ""))

    def read(self, message):
        _require(isinstance(message, dict) and "error" not in message and self.phase != "finished")
        if "method" not in message:
            yield from self._response(message)
            return
        method = message["method"]
        params = message.get("params") or {}
        if "id" in message:
            self._approval(method, params, message["id"])
            return
        if method == "mcpServer/startupStatus/updated":
            _require(self.allow_mcp or params.get("status") not in ("starting", "ready"))
        elif method == "turn/started":
            _require(self.phase == "pending" and params["turn"]["id"] == self.turn
                     and params["threadId"] == self.thread)
            self.phase = "running"
            yield {"type": "turn.started"}
        elif method == "thread/tokenUsage/updated":
            if params.get("threadId")==self.thread and self.turn and params.get("turnId")==self.turn:
                codex_settings.usage((params.get("tokenUsage") or {}).get("total"), cumulative=True)
        elif method in AUTO:
            _require(self.phase == "running" and params["threadId"] == self.thread
                     and params["turnId"] == self.turn)
            self.unverified = True
            if method == AUTO[0]:
                _require(params["reviewId"] not in self.reviews)
                self.reviews.add(params["reviewId"])
            else:
                _require(params["reviewId"] in self.reviews)
                self.reviews.remove(params["reviewId"])
            if self.observed:
                self.observed(method, params)
        elif method in ("item/started", "item/completed"):
            _require(self.phase == "running" and params["threadId"] == self.thread
                     and params["turnId"] == self.turn)
            item = params["item"]
            kind = item["type"]
            if kind == "commandExecution":
                if method=="item/completed" and item["status"]=="declined" and self.observed:
                    self.observed(method, params)
                yield from self._command(method, item)
            elif kind == "agentMessage":
                if method == "item/completed" and item.get("phase") != "commentary":
                    _require(not self.pending and not self.reviews and not self.tools)
                    if self.unverified and item["text"].lstrip().startswith("{"):
                        _require(decode(item["text"].encode())["outcome"] != "done")
                    yield dict(type="item.completed", item=dict(type="agent_message", text=item["text"]))
            elif kind in ("fileChange", "mcpToolCall"):
                _require(kind == "fileChange" or self.allow_mcp)
                self.unverified = True
                if method == "item/started":
                    _require(item["id"] not in self.tools)
                    self.tools[item["id"]] = item
                else:
                    _require(self.tools.pop(item["id"])["type"] == kind)
                    if self.observed:
                        self.observed(method, params)
            elif kind not in ("reasoning", "userMessage", "plan", "contextCompaction"):
                raise Uncertain()
        elif method == "turn/completed":
            _require(self.phase == "running" and params["threadId"] == self.thread
                     and params["turn"]["id"] == self.turn)
            if params["turn"]["status"] != "completed" or params["turn"].get("error"):
                raise _RuntimeFailure("TURN_FAILED")
            _require(not self.pending and not self.reviews and not self.tools)
            self.phase = "finished"
            yield {"type": "turn.completed"}
        elif method == "error" and not params.get("willRetry"):
            raise _RuntimeFailure("TURN_ERROR")


def events(args, env, work, prompt, schema, halt, deadline, review, mode, observed=None, *, allow_mcp=False):
    """Yield the same command/message envelope consumed by autonomous_cli._read.

    review(method, params) runs on the router thread and must poll its own deadline
    and cancellation during any UI wait. All messages are scoped to this one
    ephemeral thread/turn. observed is a local audit sink, not a second reviewer.
    """
    session = None
    try:
        _check(halt, deadline)
        features = _features(args[0], env, work, halt, deadline, observed)
        disabled = [] if allow_mcp else _mcp_names(args[0], env, work, halt, deadline)
        cli, instructions = _launch(args, mode, disabled, features)
        with subprocess.Popen(cli, cwd=work, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, start_new_session=True) as proc:
            try:
                def send(message):
                    _check(halt, deadline)
                    proc.stdin.write(json.dumps(message, ensure_ascii=False, allow_nan=False).encode() + b"\n")
                    proc.stdin.flush()

                session = _Session(work, instructions, prompt, schema, mode, review, observed, allow_mcp, send)
                session.initialize()
                for line in _lines(proc, halt, deadline, 64 * 1024 * 1024):
                    yield from session.read(decode(line))
                    if session.phase == "finished":
                        return
                raise _RuntimeFailure("STREAM_CLOSED")
            finally:
                _terminate(proc)
    except _Stopped:
        raise
    except (Uncertain, OSError, ValueError, TypeError, IndexError, KeyError, AttributeError,
            subprocess.SubprocessError, StopIteration) as error:
        if observed:
            if session is None or session.phase in ("initialize", "thread"):
                reason = "POLICY_MISMATCH" if isinstance(error, _PolicyMismatch) else "STARTUP_FAILED"
            elif session.phase in ("turn", "pending"):
                reason = "TURN_START_FAILED"
            elif isinstance(error, _RuntimeFailure):
                reason = error.reason
            elif isinstance(error, (BrokenPipeError, ConnectionResetError)):
                reason = "STREAM_CLOSED"
            else:
                reason = "STREAM_INVALID"
            observed("agentMail/runtimeUnavailable", dict(reason=reason))
        raise Uncertain() from None


def models(binary):
    """Query this installation's catalogue without a thread, prompt or turn."""
    with tempfile.TemporaryDirectory(dir="/private/tmp") as home:
        env = dict(HOME=home,CODEX_HOME=str(Path.home()/".codex"),PATH="/opt/homebrew/bin:/usr/bin:/bin")
        args = [binary,"app-server","--listen","stdio://","--disable","apps","--disable","plugins"]
        with subprocess.Popen(args,cwd=home,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL,start_new_session=True) as proc:
            try:
                def send(message):
                    proc.stdin.write(json.dumps(message).encode()+b"\n")
                    proc.stdin.flush()
                send(dict(id=1,method="initialize",params=dict(
                    clientInfo=dict(name="agent_mail",title="Agent Mail",version="1.0"),
                    capabilities=dict(experimentalApi=True))))
                rows=[]
                cursor=None
                for line in _lines(proc,lambda:False,time.monotonic()+15,8*1024*1024):
                    data=decode(line)
                    _require("error" not in data)
                    if data.get("id")==1:
                        send(dict(method="initialized",params={}))
                    elif data.get("id")==2:
                        for item in data["result"]["data"]:
                            if codex_settings.NAME.fullmatch(item["id"]):
                                rows.append(dict(id=item["id"],
                                    efforts=[o["reasoningEffort"] for o in item["supportedReasoningEfforts"]],
                                    tiers=[t["id"] for t in (item.get("serviceTiers") or [])]))
                        cursor=data["result"].get("nextCursor")
                        if not cursor:
                            return rows
                    else:
                        continue
                    send(dict(id=2,method="model/list",params=dict(cursor=cursor)))
                raise Uncertain()
            finally:
                _terminate(proc)
