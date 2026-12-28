"""Shared file checks and a tool-free Codex JSONL transport for Host handlers."""
import json
import os
import secrets
import selectors
import signal
import stat
import subprocess
import tempfile
import time
from pathlib import Path


def unique(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError("duplicate key")
    return dict(pairs)


def decode(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique)


def read_file(path, limit=4096):
    if not stat.S_ISREG(os.lstat(path).st_mode):
        raise ValueError("regular file required")
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit:
            raise ValueError("not a small regular file")
        data = os.read(fd, limit + 1)
        if len(data) != info.st_size:
            raise ValueError("changed size")
        return data
    finally:
        os.close(fd)


DISABLED = ("apps shell_tool plugins memories multi_agent hooks shell_snapshot "
            "in_app_browser code_mode request_permissions_tool").split()


def arguments(binary, schema):
    import codex_settings
    # CLI can discover global instruction files even with --ignore-user-config.
    # Mask those inputs independently of the model's read-only sandbox.
    home = Path.home()
    hidden = [home / ".codex" / item for item in
              ("AGENTS.md", "AGENTS.override.md", "skills", "memories", "sessions", "archived_sessions")]
    hidden.extend([home / ".agents", home / ".ssh", home / ".aws", home / ".gnupg"])
    filters = " ".join("(subpath " + json.dumps(str(path.resolve())) + ")" for path in hidden)
    profile = "(version 1)(allow default)(deny file-read* " + filters + ")"
    return ["/usr/bin/sandbox-exec", "-p", profile, binary, "exec", "--ephemeral", "--sandbox", "read-only", "--json",
            "--enable", "skip_host_skill_discovery", "--enable", "omit_skill_descriptions",
            "--strict-config", "--ignore-user-config", "--ignore-rules",
            "--skip-git-repo-check", "--output-schema", str(schema),
            "-c", 'approval_policy="never"', "-c", 'web_search="disabled"',
            "-c", "project_doc_max_bytes=0", "-c", "mcp_servers={}",
            *codex_settings.arguments(),
            *[s for feature in DISABLED for s in ("--disable", feature)], "-"]


class Uncertain(Exception):
    pass


def stream(proc, started, stop, timeout):
    deadline = time.monotonic() + timeout
    with selectors.DefaultSelector() as selector:
        selector.register(proc.stdout, selectors.EVENT_READ)
        buf = b""
        size = 0
        running = complete = False
        answer = None
        while True:
            if stop() or time.monotonic() >= deadline:
                raise Uncertain()
            if not selector.select(0.25):
                continue
            block = os.read(proc.stdout.fileno(), 8192)
            if not block:
                break
            size += len(block)
            if size > 131072:
                raise Uncertain()
            buf += block
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                event = decode(line)
                kind = event["type"]
                if complete:
                    raise Uncertain()
                if not running and kind == "item.completed" and event["item"]["type"] == "error":
                    # Known startup diagnostics from the two deliberate isolation controls.
                    message = event["item"].get("message", "")
                    if message.startswith(("Under-development features enabled: omit_skill_descriptions, skip_host_skill_discovery.",
                                           "Failed to read global AGENTS.md instructions from ")):
                        continue
                if kind == "turn.started" and not running:
                    running = True
                    started()
                elif kind == "turn.completed" and running and answer is not None:
                    import codex_settings
                    codex_settings.usage(event.get('usage'))
                    complete = True
                elif kind == "item.completed" and running:
                    item = event["item"]
                    if item["type"] == "reasoning":
                        continue
                    if item["type"] != "agent_message" or answer is not None:
                        raise Uncertain()
                    # A CLI may emit progress prose before its schema response.
                    # Never use that prose as evidence or model input.
                    if not item["text"].lstrip().startswith("{"):
                        continue
                    answer = item["text"]
                elif kind == "item.started" and event["item"]["type"] in ("reasoning", "agent_message"):
                    continue
                elif kind != "thread.started":
                    raise Uncertain()
        if buf.strip() or not complete or proc.wait(timeout=3) != 0:
            raise Uncertain()
        return decode(answer.encode())


def execute(root, binary, invocation, started, stop, timeout=120):
    nonce = secrets.token_hex(16)
    schema, text = invocation["build"](invocation["input"], nonce)
    prompt = text.encode("utf-8")
    with tempfile.TemporaryDirectory(dir="/private/tmp") as work, tempfile.TemporaryFile() as instructions:
        instructions.write(prompt)
        instructions.seek(0)
        schema_path = Path(work) / "schema.json"
        schema_path.write_text(json.dumps(schema))
        env = {"HOME": work, "CODEX_HOME": str(Path.home()/".codex"), "PATH": "/usr/bin:/bin:/opt/homebrew/bin"}
        if stop():
            raise Uncertain()
        with subprocess.Popen(arguments(binary, schema_path), cwd=work, env=env,
                              stdin=instructions, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, start_new_session=True) as proc:
            try:
                answer = stream(proc, started, stop, timeout)
            finally:
                if proc.poll() is None:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait()
    if not isinstance(answer, dict) or answer.get("nonce") != nonce:
        raise Uncertain()
    return answer
