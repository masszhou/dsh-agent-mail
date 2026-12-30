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
import plans
import grants
import workflow
from policy import validate, sensitive
from diagnostics import doctor, inspect_dirs, lock_state
from history import open_database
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


def serve(root, additional, quiet=False):
    with scheduling([root, *additional], route_for, check_cli) as scheduler:
        if quiet:
            for worker in scheduler.workers:
                worker.notify = None
        signal.signal(signal.SIGTERM, scheduler.stop)
        signal.signal(signal.SIGINT, scheduler.stop)
        while not scheduler.stopping:
            if not scheduler.tick():
                scheduler.recover_idle()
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


def status_rows(root, uid=None):
    """Read one consistent snapshot, including deliveries refused before a job existed."""
    inspect_dirs(root)
    rows = {}
    db = open_database(root, UUID, readonly=True)
    if db is not None:
        try:
            db.row_factory = sqlite3.Row
            db.execute("BEGIN")
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='rejected'").fetchone():
                for denial in db.execute("SELECT id,code FROM rejected WHERE ? IS NULL OR id=? ORDER BY rowid DESC",
                                         (uid, uid)):
                    rows[("denial", denial["id"])] = dict(denial, state="rejected", stage="intake")
            sql = "SELECT d.id AS delivery,j.*"
            execution = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='execution'").fetchone()
            if execution:
                sql += ",e.mode,e.check_exit"
            sql += " FROM deliveries d JOIN jobs j ON d.job=j.id"
            if execution:
                sql += " LEFT JOIN execution e ON e.job=j.id"
            sql += " WHERE ? IS NULL OR d.id=? ORDER BY d.rowid DESC"
            for row in db.execute(sql, (uid, uid)):
                item = {key: row[key] for key in ("state", "code", "seq", "previous", "updated")}
                item.update(id=row["delivery"], job=row["id"], target=json.loads(row["request"])["target"])
                if execution:
                    item.update({k: row[k] for k in ("mode", "check_exit") if row[k] is not None})
                if item.get("mode") == grants.MODE:
                    run = db.execute("SELECT * FROM agent_runs WHERE job=?", (row["id"],)).fetchone()
                    if run:
                        item.update({k:run[k] for k in ("grant_id","intent","parent","snapshot","calls",
                                                        "trace","artifact") if run[k] is not None})
                    if row["code"] in ("CELL_INPUT_REQUIRED","AGENT_EXECUTED","AGENT_DELIVERED","AGENT_INCOMPLETE"):
                        details = json.loads(row["result"])
                        item.update({k:details[k] for k in ("project","runtime","revision","tree","report")
                                     if k in details})
                    if uid:
                        item["checks"] = [dict(c) for c in db.execute(
                            "SELECT seq,action,exit,verified,program_digest,output_digest FROM agent_checks WHERE job=? ORDER BY seq",
                            (row["id"],))]
                    if row["code"] == "CELL_RESPONDED":
                        item["continuation"] = json.loads(row["result"])["continuation"]
                if item.get("mode") in plans.MODES:
                    task = json.loads(row["request"])["task"].split(":")
                    if task[0] == "report":
                        item["parent"] = task[1]
                    if row["code"] == "CELL_REPORTED":
                        item["continuation"] = json.loads(row["result"])["continuation"]
                    if row["state"] == "needs_decision":
                        current = plans.active(root, route_for(root), now()).get(item["target"])
                        if current and "hold" in current["manifest"] and plans.digest(current) in task:
                            item["note"] = current["manifest"]["hold"]["note"]
                    item["plan"] = task[1 if task[0] == "run" else 2]
                    if uid and row["state"] == "completed":
                        item["artifact"] = json.loads(row["result"])["artifact"]
                if uid:
                    item["events"] = [dict(e) for e in db.execute(
                        "SELECT seq,state,code,stamp FROM events WHERE job=? ORDER BY seq", (row["id"],))]
                rows[("job", row["delivery"])] = item
        finally:
            db.close()
    known = {key[1] for key in rows}
    for path in (root/"out").iterdir():
        if not re.fullmatch(UUID + r"\.json", path.name) or (uid and path.stem != uid) or path.stem in known:
            continue
        try:
            request = parse(read_file(path), path.stem, now())
            state = "unconfirmed" if request["expires_at"] <= now() else "no_acceptance"
        except (ValueError, RecursionError, OSError, OverflowError):
            state = "unreadable"
        rows[("pending", path.stem)] = dict(id=path.stem, state=state)
    return rows


def status(root, uid, watch):
    previous = {}
    while True:
        rows = status_rows(root, uid)
        if root == DEFAULT:
            loaded = subprocess.run(["/bin/launchctl", "print", DOMAIN + "/" + LABEL],
                                    capture_output=True).returncode == 0
            state = "active" if lock_state(root) == "held" else "inactive"
            rows = {("service", None): "LaunchAgent %s worker %s" %
                    ("loaded" if loaded else "unloaded", state), **rows}
        for key, row in rows.items():
            if previous.get(key) != row:
                print(row if isinstance(row, str) else json.dumps(row), flush=True)
        if uid and not any(key[1] == uid for key in rows) and not watch:
            raise ValueError("No matching delivery")
        if not watch:
            return
        previous = rows
        time.sleep(1)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=DEFAULT)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("init")
    sub.add_parser("plans")
    sub.add_parser("grants")
    sub.add_parser("grant").add_argument("name")
    remove = sub.add_parser("ungrant")
    remove.add_argument("target")
    remove.add_argument("grant_id")
    sub.add_parser("authorize").add_argument("manifest", help="Private approval filename, without .json")
    advance = sub.add_parser("advance", help="Trusted builder: offer a new revision after a completed plan")
    advance.add_argument("manifest")
    advance.add_argument("predecessor")
    revoke = sub.add_parser("revoke")
    revoke.add_argument("target")
    revoke.add_argument("plan")
    resume = sub.add_parser("resolve")
    resume.add_argument("id")
    resume.add_argument("seq", type=int)
    resume.add_argument("--decision-stdin", action="store_true",
                        help="Read a non-sensitive product choice from standard input")
    foreground = sub.add_parser("serve")
    foreground.add_argument("--also", type=Path, action="append", default=[],
                            help="Additional independent Host mailbox root, foreground only")
    foreground.add_argument("--no-notifications", action="store_true", help="Suppress desktop alerts in foreground tests")
    for cmd in ("start", "stop", "export", "doctor"):
        sub.add_parser(cmd)
    trace = sub.add_parser("diagnose", help="Inspect Host evidence without repeating a task")
    selector = trace.add_mutually_exclusive_group()
    selector.add_argument("id", nargs="?", help="Job or delivery ID, or unique first eight characters")
    selector.add_argument("--self-test", action="store_true", help="Test with disposable local probes only")
    focus = trace.add_mutually_exclusive_group()
    focus.add_argument("--step",type=int)
    focus.add_argument("--op",type=int)
    trace.add_argument("--json",action="store_true")
    report = sub.add_parser("status")
    report.add_argument("id", nargs="?")
    report.add_argument("--watch", action="store_true", help="Print changes until interrupted")
    for cmd in ("cancel", "reconcile-stopped"):
        sub.add_parser(cmd).add_argument("id")
    args = parser.parse_args()
    root = args.root.absolute()
    cmd = args.command
    if cmd in ("grants", "grant", "ungrant"):
        inspect_dirs(root)
        route = route_for(root)
        if cmd == "grant":
            print(json.dumps(grants.issue(root, route, args.name)))
        elif cmd == "ungrant":
            grants.revoke(root, args.target, args.grant_id)
            print("Standing grant revoked.")
        else:
            for record in grants.records(root, route).values():
                print(json.dumps(grants.public(record)))
        return
    if cmd in ("plans", "authorize", "advance", "revoke"):
        inspect_dirs(root)
        route = route_for(root)
        if cmd == "plans":
            db = open_database(root, UUID, readonly=True)
            try:
                for entry in plans.records(root, route, now(), include_expired=True).values():
                    print(json.dumps(dict(plans.public(entry), mode=plans.mode(entry["manifest"]),
                                          phase=plans.phase(db, entry, now()))))
            finally:
                if db is not None:
                    db.close()
        elif cmd in ("authorize", "advance"):
            if not plans.match(plans.TARGET, args.manifest):
                raise ValueError("Invalid local approval name")
            path = root / "private/approvals" / (args.manifest + ".json")
            if cmd == "advance":
                db = open_database(root, UUID, readonly=True)
                try:
                    print(json.dumps(plans.authorize(root, route, path, now(), db=db, predecessor=args.predecessor)))
                finally:
                    if db is not None:
                        db.close()
            else:
                print(json.dumps(plans.authorize(root, route, path, now())))
        else:
            plans.revoke(root, args.target, args.plan)
            print("Plan revoked.")
        return
    if cmd == "diagnose":
        import trace_log
        if args.self_test:
            if args.step is not None or args.op is not None:
                raise ValueError("Select an existing job to inspect an operation or step.")
            import trace_check
            return trace_check.run(args.json)
        inspect_dirs(root)
        db = open_database(root, UUID, readonly=True)
        if db is None:
            raise ValueError("No Host history.")
        try:
            db.execute("BEGIN")
            report = trace_log.inspect(db, args.id)
        finally:
            db.close()
        return trace_log.display(report,args.step,args.op,args.json)
    if cmd == "doctor":
        sys.exit(doctor(root, route_for))
    if cmd == "serve":
        return serve(root, args.also, args.no_notifications)
    uid = getattr(args, "id", None)
    if uid and not re.fullmatch(UUID, uid):
        raise ValueError("Invalid ID")
    if cmd == "status":
        try:
            return status(root, uid, args.watch)
        except KeyboardInterrupt:
            return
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
    db = connect(root)
    if cmd == "resolve":
        try:
            decision = None
            if args.decision_stdin:
                raw = sys.stdin.buffer.readline(514)
                try:
                    decision = raw.removesuffix(b"\n").decode("utf-8")
                except UnicodeError:
                    raise ValueError("Invalid product choice") from None
                if not sys.stdin.isatty() and sys.stdin.buffer.read(1):
                    raise ValueError("Expected one line only")
            workflow.resolve(db, uid, args.seq, decision)
        finally:
            db.close()
        print("Local resolution recorded. The worker will recheck the authorized scope.")
        return
    if cmd == "cancel":
        with db:
            if not db.execute("""SELECT id FROM jobs WHERE id=? AND (state IN ('accepted','dispatching','running')
                              OR code IN ('CELL_CHECK_REQUIRED','CELL_INPUT_REQUIRED')
                              OR (state='needs_decision' AND code IN ('HOST_AUTH_REQUIRED','ROADMAP_REQUIRED')))""",
                              (uid,)).fetchone():
                raise ValueError("No cancellable job")
            db.execute("INSERT OR IGNORE INTO cancel VALUES(?)", (uid,))
        print("Cancellation requested. Verify final status.")
        db.close()
        return
    if cmd == "reconcile-stopped":
        # Explicit Host assertion after verifying no execution remains. Never auto-replay.
        router = Router(root, route_for(root))
        try:
            if not db.execute("SELECT id FROM jobs WHERE id=? AND state='unknown'", (uid,)).fetchone():
                raise ValueError("Not unknown")
            if not workflow.reconcile(router, uid):
                router.change(uid, "cancelled", "RECONCILED", "none")
        finally:
            router.close()
        db.close()
        print("Reconciliation recorded. Verify final status.")
        return
    if cmd == "export":
        unaccepted(root, db, uid, True)
        display(db, uid, True)
    else:
        display(db, uid, False)
    db.close()


if __name__ == "__main__":
    try:
        main()
    except (ValueError, TypeError, RecursionError, RuntimeError, OSError, sqlite3.Error, subprocess.SubprocessError) as error:
        print(str(error) if isinstance(error, (ValueError, RuntimeError)) else type(error).__name__, file=sys.stderr)
        sys.exit(1)
