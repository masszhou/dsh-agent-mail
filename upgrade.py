"""Install or roll back Host code in a stopped, initialized mailbox. Never replace user state."""
import argparse
import contextlib
import fcntl
import hashlib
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
from check import read_file
from diagnostics import inspect_dirs, snapshot
import grants
from history import open_database
from mail import DEFAULT, route_for
import plans
from router import UUID
import windows

VERSION = "0.15.0"
BACKUP = "before-" + VERSION
# The public 0.13.0 installer copied host/*.py without writing a version
# marker. SHA-256 of the canonical {filename: SHA-256} map at fcc6b5f.
UNMARKED_013 = "4faa9f29be1ae16743c5eac7f28630ce4f7374e1c699a129209674e9155a9fbb"
MODULES = ("trace_sources","trace_events","trace_log","trace_check",
           "windows","codex_settings","appserver","consent","vault","native","preview","evidence","git_source","staging","autonomous_cli", "delegation", "grants", "lab", "check", "diagnostics", "discovery", "forum", "history", "isolated",
           "gate", "mail", "operator_cli", "plans", "policy", "promotion", "workflow", "router", "scanner", "service")


def recovery_upgrade(root, config, count):
    """Only the forward recovery release may carry an idle, failed window."""
    code = root / "bin"
    if VERSION != "0.15.0" or code.is_symlink() or not code.is_dir():
        return False
    version = code / ".version"
    if os.path.lexists(version):
        if read_file(version, 64).strip() not in (b"0.13.0",b"0.14.0",b"0.14.1",b"0.14.2",b"0.14.3"):
            return False
    else:
        manifest = {p.name: hashlib.sha256(read_file(p, 1024 * 1024)).hexdigest() for p in code.glob("*.py")}
        if plans.digest(manifest) != UNMARKED_013:
            return False
    desktop = root / "private/desktop"
    if any(any(desktop.glob(p)) for p in ("pending-*.json", "reply-*.json", "delete-*.json")):
        return False
    db = open_database(root, UUID, readonly=True)
    if db is None:
        return False
    with contextlib.closing(db):
        db.execute("BEGIN")
        return windows.dormant_for_upgrade(db, grants.records(root, config), count)


def ready(root, rollback=False):
    inspect_dirs(root)
    config = route_for(root)
    report = snapshot(root, config)
    if (report["attention"] or report["awaiting_cell"] or report["missing_receipts"] or report["pending_files"]
            or any(report["jobs"][s] for s in ("accepted", "dispatching", "running"))):
        raise ValueError("Check pending work and receipts before switching versions.")
    count = report["outstanding_windows"]
    if count and (rollback or not recovery_upgrade(root, config, count)):
        raise ValueError("Close test windows and verify cleanup before switching versions.")
    return report["state"]


def check_code(path, root):
    if path.is_symlink() or not path.is_dir() or (path / "mail.py").is_symlink():
        raise ValueError("Expected a trusted private code directory.")
    result = subprocess.run([sys.executable, "-EsB", str(path / "mail.py"), "--root", str(root), "doctor"],
                            capture_output=True, timeout=15)
    if result.returncode or not json.loads(result.stdout)["binary_executable"]:
        raise ValueError("Host self-check failed. Check the route and CLI before retrying.")


def check_rollback(root, candidate):
    if any((root / "private/grants").glob("*.json")):
        raise ValueError("Revoke standing project grants before rollback.")
    if any((root / "private/plans").glob("*.json")):
        raise ValueError("Retire Host plans before rollback.")
    db = open_database(root, UUID, readonly=True)
    if db is None:
        return
    try:
        if (db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='window_releases'").fetchone()
                and db.execute("SELECT 1 FROM window_releases LIMIT 1").fetchone()
                and b"released_unverified" not in read_file(candidate/"windows.py",1024*1024)):
            raise ValueError("Previous Host cannot distinguish a released slot from verified cleanup.")
        if db.execute("SELECT 1 FROM jobs WHERE code IN ('CELL_CHECK_REQUIRED','CELL_INPUT_REQUIRED') LIMIT 1").fetchone():
            raise ValueError("Let the current worker finish outstanding Cell checks before rollback.")
        # 0.5.1 predates the isolated checker and regenerates receipts without
        # execution evidence. Even a failed continuation needs its parent's mode.
        if not (candidate / "isolated.py").is_file() and db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='execution'").fetchone():
            if db.execute("""SELECT 1 FROM execution WHERE check_exit IS NOT NULL
                          OR mode IN ('host-verify','host-release','host-agent') LIMIT 1""").fetchone():
                raise ValueError("Previous Host cannot preserve existing check or plan receipts.")
    finally:
        db.close()


def change(root, rollback=False, check_only=False):
    state = ready(root, rollback)
    current = root / "bin"
    previous = root / "private" / BACKUP
    candidate = previous if rollback else SOURCE
    if rollback:
        check_rollback(root, candidate)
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
            (staged / ".version").write_text(VERSION + "\n")
            check_code(staged, root)
        else:
            staged = previous
        # The worker must not be able to start during the code switch.
        fd = os.open(root / "private/lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        with os.fdopen(fd, "r+b") as lock, plans.locked(root):
            if not stat.S_ISREG(os.fstat(lock.fileno()).st_mode):
                raise ValueError("Invalid lock.")
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            ready(root, rollback)
            if rollback:
                check_rollback(root, candidate)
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
