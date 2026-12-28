#!/usr/bin/env python3
"""User-level controls. Execute only an independently trusted, private installation."""
import argparse
import fcntl
import json
import os
import plistlib
import re
import shutil
import signal
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

from check import decode, read_file
from policy import validate, sensitive
from diagnostics import doctor
from service import scheduling
from router import UUID, Router, connect, init, now, parse, write

LABEL = "local.dsh.agent-mail"
DEFAULT = Path.home() / "Library/Application Support/AgentMailbox"
DOMAIN = f"gui/{os.getuid()}"
PLIST = Path.home() / "Library/LaunchAgents" / (LABEL + ".plist")


def route_for(root):
    return validate(decode(read_file(root / "route.json")))


def check_cli(route):
    check = subprocess.run([route["binary"], "--version"], capture_output=True, timeout=10,
                           env={"HOME": str(Path.home()), "PATH": "/usr/bin:/bin"})
    if check.returncode or check.stdout.strip() != b"codex-cli 0.166.0":
        raise RuntimeError("Verify tool isolation before changing the tested CLI version")


def serve(root, additional):
    with scheduling([root, *additional], route_for, check_cli) as scheduler:
        signal.signal(signal.SIGTERM, scheduler.stop)
        signal.signal(signal.SIGINT, scheduler.stop)
        while not scheduler.stopping:
            if not scheduler.tick():
                time.sleep(1)


def launch(root, command):
    target = DOMAIN + "/" + LABEL
    def loaded():
        return subprocess.run(["/bin/launchctl", "print", target], capture_output=True).returncode == 0
    if root != DEFAULT or Path(__file__).resolve().parent != root / "bin":
        raise ValueError("LaunchAgent requires the private installation")
    spec = dict(Label=LABEL, ProgramArguments=[sys.executable, "-EsB", str(root/"bin/mail.py"), "serve"],
                RunAtLoad=True, KeepAlive=dict(SuccessfulExit=False), ThrottleInterval=30,
                WorkingDirectory=str(root), Umask=0o077, ProcessType="Background")
    if PLIST.exists() and plistlib.loads(read_file(PLIST)) != spec:
        raise ValueError("Different LaunchAgent already installed")
    if loaded() and not PLIST.exists():
        raise ValueError("Label in use")
    if command == "start" and not loaded():
        check_cli(route_for(root))
        PLIST.parent.mkdir(exist_ok=True)
        if not PLIST.exists():
            with PLIST.open("xb") as f:
                plistlib.dump(spec, f)
        subprocess.run(["/bin/launchctl", "bootstrap", DOMAIN, str(PLIST)], check=True)
    if command == "stop":
        if loaded():
            subprocess.run(["/bin/launchctl", "bootout", target], check=True)
        PLIST.unlink(missing_ok=True)
    def active():
        with (root/"private/lock").open("a+") as f:
            try:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return False
            except BlockingIOError:
                return True
    if command != "status":
        for _ in range(50):
            if active() == (command == "start") and loaded() == (command == "start"):
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("Verify LaunchAgent and foreground worker state")
    print("LaunchAgent", "loaded" if loaded() else "unloaded", "worker", "active" if active() else "inactive")


def display(db, uid, pending):
    rows = db.execute("""SELECT * FROM jobs WHERE ? IS NULL OR id=(
        SELECT job FROM deliveries WHERE id=?) ORDER BY rowid DESC""", (uid, uid)).fetchall()
    for row in rows:
        if pending and row["state"] not in ("accepted", "running", "dispatching", "unknown", "needs_decision"):
            continue
        item = {key: row[key] for key in ("id", "state", "code", "seq", "previous", "updated")}
        request = json.loads(row["request"])
        item["target"] = request["target"]
        if pending or uid:
            item["request"] = request
        if uid and row["result"]:
            item["result"] = row["result"]
        if uid:
            item["events"] = [dict(e) for e in db.execute(
                "SELECT seq,state,stamp FROM events WHERE job=? ORDER BY seq", (row["id"],))]
        print(json.dumps(item, ensure_ascii=False))
    if uid and not rows:
        raise ValueError("No matching delivery")


def unaccepted(root, db, uid, pending):
    for path in (root/"out").iterdir():
        if not re.fullmatch(UUID + r"\.json", path.name) or (uid and uid != path.stem):
            continue
        if db.execute("SELECT 1 FROM rejected WHERE id=?", (path.stem,)).fetchone():
            continue
        if db.execute("SELECT 1 FROM deliveries WHERE id=?", (path.stem,)).fetchone():
            continue
        try:
            request = parse(read_file(path), path.stem, now())
        except (ValueError, RecursionError, OSError, OverflowError):
            continue
        item = {"id": path.stem, "state": "no_acceptance"}
        if pending and not sensitive(request):
            item["request"] = request
        print(json.dumps(item))
        if uid:
            return True
    return False


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=DEFAULT)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("init")
    sub.add_parser("serve").add_argument("--also", type=Path, action="append", default=[],
                                        help="Additional independent Host mailbox root, foreground only")
    for cmd in ("start", "stop", "export", "doctor"):
        sub.add_parser(cmd)
    sub.add_parser("status").add_argument("id", nargs="?")
    for cmd in ("cancel", "reconcile-stopped"):
        sub.add_parser(cmd).add_argument("id")
    args = parser.parse_args()
    root = args.root.absolute()
    cmd = args.command
    if cmd == "doctor":
        sys.exit(doctor(root, route_for))
    if cmd == "serve":
        return serve(root, args.also)
    init(root)
    if cmd == "init":
        if any((root/name).exists() for name in ("route.json","private/mail-v2.sqlite","private/store.json")):
            raise ValueError("Refusing to replace route or reuse history")
        binary = shutil.which("codex")
        if not binary:
            raise ValueError("Codex CLI required")
        write(root/"route.json", dict(binary=binary, targets={"host-codex": {"handler": "text-only"}},
                                      hourly_limit=12))
        return
    if cmd in ("start", "stop"):
        return launch(root, cmd)
    uid = getattr(args, "id", None)
    if uid and not re.fullmatch(UUID, uid):
        raise ValueError("Invalid ID")
    if cmd == "status" and root == DEFAULT:
        launch(root, cmd)
    db = connect(root)
    if cmd == "status" and uid:
        rejected = db.execute("SELECT code FROM rejected WHERE id=?", (uid,)).fetchone()
        if rejected:
            print(json.dumps({"id":uid, "state":"rejected", "code":rejected["code"]}))
            if not db.execute("SELECT 1 FROM deliveries WHERE id=?", (uid,)).fetchone():
                db.close()
                return
    if cmd == "cancel":
        with db:
            if not db.execute("SELECT id FROM jobs WHERE id=? AND state IN ('accepted','dispatching','running')",
                              (uid,)).fetchone():
                raise ValueError("No cancellable job")
            db.execute("INSERT OR IGNORE INTO cancel VALUES(?)", (uid,))
        print("Cancellation requested. Verify final status.")
    if cmd == "reconcile-stopped":
        # Explicit Host assertion after verifying no execution remains. Never auto-replay.
        router = Router(root, route_for(root))
        try:
            if not db.execute("SELECT id FROM jobs WHERE id=? AND state='unknown'", (uid,)).fetchone():
                raise ValueError("Not unknown")
            router.change(uid, "cancelled", "RECONCILED", "none")
        finally:
            router.close()
    if cmd not in ("status", "export") or not unaccepted(root, db, uid, cmd == "export"):
        display(db, uid, cmd == "export")
    db.close()


if __name__ == "__main__":
    try:
        main()
    except (ValueError, RuntimeError, OSError, sqlite3.Error, subprocess.SubprocessError) as error:
        print(str(error) if isinstance(error, (ValueError, RuntimeError)) else type(error).__name__, file=sys.stderr)
        sys.exit(1)
