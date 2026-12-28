"""Install or roll back Host code in a stopped, initialized mailbox. Never replace user state."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import sys
import tempfile
import uuid

SOURCE = Path(__file__).resolve().parent / "host"
sys.path.insert(0, str(SOURCE))
from diagnostics import inspect_dirs, snapshot
from mail import DEFAULT, route_for

BACKUP = "before-0.6.0"
MODULES = ("check", "diagnostics", "discovery", "forum", "history", "isolated",
           "mail", "policy", "router", "scanner", "service")


def ready(root):
    inspect_dirs(root)
    config = route_for(root)
    report = snapshot(root, config)
    if (report["attention"] or report["missing_receipts"] or report["pending_files"]
            or any(report["jobs"][s] for s in ("accepted", "dispatching", "running"))):
        raise ValueError("Check pending work and receipts before switching versions.")
    return report["state"]


def check_code(path, root):
    if path.is_symlink() or not path.is_dir() or (path / "mail.py").is_symlink():
        raise ValueError("Expected a trusted private code directory.")
    result = subprocess.run([sys.executable, "-EsB", str(path / "mail.py"), "--root", str(root), "doctor"],
                            capture_output=True, timeout=15)
    if result.returncode or not json.loads(result.stdout)["binary_executable"]:
        raise ValueError("Host self-check failed. Check the route and CLI before retrying.")


def change(root, rollback=False, check_only=False):
    state = ready(root)
    current = root / "bin"
    previous = root / "private" / BACKUP
    candidate = previous if rollback else SOURCE
    check_code(candidate, root)
    if check_only:
        print("Preflight passed. Worker:", state)
        return
    if state != "stopped":
        raise ValueError("Stop the idle Host before updating. No changes made.")
    if current.is_symlink() or not current.is_dir() or not (current / "mail.py").is_file():
        raise ValueError("No previous installation found.")
    if not rollback and os.path.lexists(previous):
        raise ValueError("Backup already exists. Refusing to overwrite it.")
    with tempfile.TemporaryDirectory(dir=root / "private") as scratch:
        staged = Path(scratch) / "staged"
        saved = root / "private" / ("rolled-back-" + str(uuid.uuid4())) if rollback else previous
        if not rollback:
            staged.mkdir(mode=0o700)
            for module in MODULES:
                name = module + ".py"
                source = SOURCE / name
                if source.is_symlink() or not source.is_file():
                    raise ValueError("Incomplete release.")
                (staged / name).write_bytes(source.read_bytes())
            check_code(staged, root)
        else:
            staged = previous
        # The worker must not be able to start during the code switch.
        fd = os.open(root / "private/lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        with os.fdopen(fd, "r+b") as lock:
            if not stat.S_ISREG(os.fstat(lock.fileno()).st_mode):
                raise ValueError("Invalid lock.")
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            ready(root)
            current.rename(saved)
            try:
                staged.rename(current)
            except BaseException:
                saved.rename(current)
                raise
    print("Host code restored." if rollback else "Host code updated. Previous code backed up.")
    print("History and permissions unchanged. Start the Host when ready.")


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=DEFAULT)
    parser.add_argument("--rollback", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    try:
        change(args.root.resolve(strict=True), args.rollback, args.check)
    except (OSError, sqlite3.Error, subprocess.SubprocessError) as exc:
        sys.exit("Upgrade failed: " + type(exc).__name__)
    except ValueError as exc:
        sys.exit(str(exc))
