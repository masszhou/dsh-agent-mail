"""One bounded Cell check, one independent Host run. Raw mail never enters the operator."""
import json
from pathlib import Path
import re
import tempfile

import gate
import plans
import promotion
from check import Uncertain
from policy import SENSITIVE, valid_text


def setup(db):
    db.executescript("""
      CREATE TABLE IF NOT EXISTS plan_runs(
        plan TEXT PRIMARY KEY, origin TEXT NOT NULL UNIQUE, continuation TEXT UNIQUE);
      CREATE TABLE IF NOT EXISTS promotions(
        job TEXT PRIMARY KEY, destination TEXT NOT NULL, pins TEXT NOT NULL, summary TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS resolutions(
        job TEXT PRIMARY KEY, seq INTEGER NOT NULL, consumed INTEGER DEFAULT 0);
      CREATE TABLE IF NOT EXISTS product_decisions(
        job TEXT PRIMARY KEY, seq INTEGER NOT NULL, choice TEXT NOT NULL);
    """)


def continuation(router, job, plan, parent, summary):
    # The first response consumes the request, even on failure. ID alone is
    # insufficient. Match the durable original, current grant and destination.
    db = router.db
    with db:
        row = db.execute("""SELECT j.state,j.code,j.request,r.continuation FROM plan_runs r
                       JOIN jobs j ON j.id=r.origin WHERE r.plan=? AND r.origin=?""",
                         (plan, parent)).fetchone()
        if (not row or row["state"] != "blocked"
                or json.loads(row["request"])["target"] != job["target"]):
            return False
        if row["continuation"] is not None:
            return row["continuation"] == job["id"] and row["code"] == "CELL_REPORTED"
        if row["code"] != "CELL_CHECK_REQUIRED":
            return False
        db.execute("UPDATE plan_runs SET continuation=? WHERE plan=?", (job["id"], plan))
        router.transition(parent, "blocked", "CELL_REPORTED", "dsh",
                          plans.canonical(dict(summary, continuation=job["id"])))
    router.publish(parent)
    return True


def resolve(db, uid, seq, decision=None):
    """Local operator asserts a *specific* outstanding decision was addressed outside mail."""
    if decision is not None and not (valid_text(decision) and decision.isprintable()
                                     and len(decision.encode()) <= 512 and not SENSITIVE.search(decision)):
        raise ValueError("Provide one non-sensitive product choice, at most 512 UTF-8 bytes")
    with db:
        n = db.execute("""INSERT OR REPLACE INTO resolutions(job,seq)
            SELECT id,seq FROM jobs WHERE id=? AND seq=? AND state='needs_decision'
            AND code IN ('HOST_AUTH_REQUIRED','ROADMAP_REQUIRED')
            AND NOT EXISTS (SELECT 1 FROM resolutions WHERE job=? AND seq=?)
            AND id IN (SELECT origin FROM plan_runs UNION SELECT continuation FROM plan_runs
                       UNION SELECT job FROM agent_runs)""",
                       (uid, seq, uid, seq)).rowcount
        if n != 1:
            raise ValueError("No matching paused Host job")
        if decision is not None:
            n = db.execute("""INSERT OR REPLACE INTO product_decisions(job,seq,choice)
                SELECT j.id,j.seq,? FROM jobs j JOIN agent_runs a ON a.job=j.id
                WHERE j.id=? AND j.seq=? AND j.code='ROADMAP_REQUIRED'""",
                (decision, uid, seq)).rowcount
            if n != 1:
                raise ValueError("Product choices only apply to delegated roadmap decisions")


def resume(router):
    db = router.db
    # A local rejection, revocation or timeout must also finish a paused delivery.
    paused = db.execute("""SELECT j.id,j.request,j.code FROM jobs j JOIN execution e ON e.job=j.id
                  WHERE (j.state='needs_decision' OR j.code='CELL_CHECK_REQUIRED')
                  AND e.mode IN ('host-verify','host-release')""").fetchall()
    if paused:
        current = plans.active(router.root, router.route, router.clock())
        for item in paused:
            req = json.loads(item["request"])
            plan = req["task"].split(":")[1 if req["task"].startswith("run:") else 2]
            if router.cancelled(item["id"]):
                router.change(item["id"], "cancelled", "CANCELLED", "none")
            elif plans.digest(current.get(req["target"])) != plan:
                router.change(item["id"], "blocked", "PLAN_UNAVAILABLE")
            elif item["code"] == "CELL_CHECK_REQUIRED":
                # Intake may have expired or cancelled a report before it
                # reached continuation(). Fail closed on either outcome.
                prefix = "report:" + item["id"] + ":" + plan + ":"
                keys = [plans.digest([req["target"], prefix + outcome, []]) for outcome in ("passed", "failed")]
                ended = db.execute("""SELECT state FROM jobs WHERE task_key IN (?,?)
                                   AND state IN ('expired','cancelled') ORDER BY rowid LIMIT 1""", keys).fetchone()
                if ended:
                    router.change(item["id"], ended[0], "REPORT_" + ended[0].upper(), "dsh")
    with db:
        row = db.execute("""SELECT j.id FROM resolutions r JOIN jobs j ON r.job=j.id
                  WHERE r.consumed=0 AND j.state='needs_decision' AND j.seq=r.seq LIMIT 1""").fetchone()
        if not row:
            return
        uid = row["id"]
        db.execute("UPDATE resolutions SET consumed=1 WHERE job=?", (uid,))
        db.execute("UPDATE jobs SET notified=0 WHERE id=?", (uid,))
        router.transition(uid, "accepted", "HOST_RESUMED", "host")
    router.publish(uid)


def handle(router, request, quota_full):
    uid, target = request["id"], request["target"]
    def change(state, code, actor="host", result=None, **options):
        router.change(uid, state, code, actor, result, **options)
        return True

    if request["context"] or "previous" in request:
        return change("rejected", "PLAN_FORMAT", "dsh")
    record = plans.active(router.root, router.route, router.clock()).get(target)
    if not record:
        return change("rejected", "PLAN_UNAVAILABLE", "dsh")
    plan = plans.digest(record)
    manifest = record["manifest"]
    mode = plans.mode(manifest)
    prior = router.db.execute("SELECT mode FROM execution WHERE job=?", (uid,)).fetchone()
    first = {} if prior else {"mode": mode}
    if prior and prior[0] != mode:
        return change("rejected", "PLAN_MISMATCH", "dsh")
    fields = plans.public(record)
    summary = dict(target=target, plan=plan, project=fields["project"], revision=fields["revision"])
    task = request["task"]
    if task == "run:" + plan:
        with router.db:
            router.db.execute("INSERT OR IGNORE INTO plan_runs(plan,origin) VALUES(?,?)", (plan, uid))
            origin = router.db.execute("SELECT origin FROM plan_runs WHERE plan=?", (plan,)).fetchone()
        if origin[0] != uid:
            return change("rejected", "PLAN_CONSUMED", "dsh")
        if manifest["cell_check"]:
            payload = plans.canonical(dict(summary, cell_check=manifest["cell_check"]))
            return change("blocked", "CELL_CHECK_REQUIRED", "dsh", payload, **first)
    else:
        report = re.fullmatch(r"report:([0-9a-f-]{36}):" + plan + r":(passed|failed)", task)
        if not report or not manifest["cell_check"]:
            return change("rejected", "PLAN_MISMATCH", "dsh")
        if not continuation(router, request, plan, report[1], summary):
            return change("rejected", "REPORT_UNEXPECTED", "dsh")
        if report[2] == "failed":
            return change("blocked", "CELL_CHECK_FAILED", "dsh", **first)
    hold = manifest.get("hold")
    if hold and not prior:
        return change("needs_decision", "HOST_AUTH_REQUIRED" if hold["kind"] == "auth" else "ROADMAP_REQUIRED",
                      **first)
    if quota_full:
        # Keep the SAME delivery queued until capacity returns or its TTL expires.
        # Let later intake, vetoes and cancellations proceed.
        if router.db.execute("SELECT code FROM jobs WHERE id=?", (uid,)).fetchone()[0] != "WAITING_CAPACITY":
            return change("accepted", "WAITING_CAPACITY", **first)
        return False
    try:
        files = plans.snapshot(manifest)
    except (OSError, ValueError):
        return change("blocked", "SNAPSHOT_MISMATCH", **first)

    def valid():
        active = plans.active(router.root, router.route, router.clock())
        return active.get(target) == record

    def stop():
        return router.check_worker(uid) or not valid()

    if stop():
        return change("blocked", "PLAN_UNAVAILABLE")
    change("dispatching", "DISPATCHING", **first)
    router.checkpoint(uid)
    try:
        import operator_cli
        with tempfile.TemporaryDirectory(dir="/private/tmp") as tmp:
            workspace = Path(tmp).resolve()
            gate.stage(workspace, {k:v for k,v in files.items() if k not in manifest.get("opaque", [])})
            verdict = operator_cli.run(router.route["binary"], workspace, manifest["goal"],
                                       lambda: change("running", "OPERATOR_STARTED"), stop, 900)
        if stop():
            raise Uncertain()
        if verdict in ("needs_auth", "needs_decision"):
            return change("needs_decision", "HOST_AUTH_REQUIRED" if verdict == "needs_auth" else "ROADMAP_REQUIRED")
        if verdict != "ready":
            return change("blocked", "OPERATOR_BLOCKED")
        # No model message, scratch diff, Cell report or exit status of the
        # model process can substitute for this check of the ORIGINAL bytes.
        change("running", "HOST_CHECK_STARTED")
        result = gate.run(files, manifest["gate"], stop)
        if stop():
            raise Uncertain()
        if type(result) is not int or not 0 <= result <= 124:
            return change("blocked", "CHECK_UNAVAILABLE")
        if result:
            return change("blocked", "HOST_CHECK_FAILED", check_exit=result)
        change("running", "HOST_CHECK_PASSED", check_exit=0)
        artifacts = {name: files[name] for name in manifest["artifacts"]}
        summary["artifact"] = plans.digest({name: manifest["files"][name] for name in artifacts})
        code = "HOST_VERIFIED"
        with plans.locked(router.root):
            if stop():
                return change("blocked", "PLAN_UNAVAILABLE")
            if mode == "host-release":
                # Bind independent release evidence before the pointer can move.
                # Recovery must still work if the grant is revoked or the source rotated.
                pins = {name: manifest["files"][name] for name in artifacts}
                with router.db:
                    router.db.execute("INSERT INTO promotions VALUES (?,?,?,?)",
                                      (uid, plans.canonical(manifest["promotion"]),
                                       plans.canonical(pins), plans.canonical(summary)))
                    router.transition(uid, "running", "PROMOTING", "host")
                router.publish(uid)
                code = promotion.promote(manifest["promotion"], plan, artifacts, stop)
                if code not in ("PROMOTED", "ALREADY_PROMOTED"):
                    return change("blocked", code)
            return change("completed", code, "none", plans.canonical(summary))
    except Exception:
        # Never resend an uncertain action. Host may need to inspect a release pointer.
        return change("unknown", "EXEC_UNCERTAIN")

def reconcile(router, uid):
    """Prove the state of an interrupted promotion, without invoking any action again."""
    db = router.db
    row = db.execute("""SELECT p.destination,p.pins,p.summary,e.mode,e.check_exit,j.request
                     FROM promotions p JOIN jobs j ON p.job=j.id JOIN execution e ON e.job=j.id
                     WHERE j.id=? AND j.state IN ('running','unknown')""", (uid,)).fetchone()
    if not row:
        return False
    try:
        assertable = json.loads(row["summary"])
        pins = json.loads(row["pins"])
        destination = json.loads(row["destination"])
        plan = assertable["plan"]
        grant = db.execute("""SELECT plan FROM plan_runs WHERE COALESCE(continuation,origin)=?""",
                           (uid,)).fetchone()
        if (row["mode"] != "host-release" or row["check_exit"] != 0
                or not grant or grant[0] != plan or assertable["artifact"] != plans.digest(pins)
                or assertable["target"] != json.loads(row["request"])["target"]):
            raise Uncertain()
        with plans.locked(router.root):
            verdict = promotion.reconcile(destination, plan, pins)
        if verdict == "PROMOTED":
            router.change(uid, "completed", verdict, "none", row["summary"])
        elif verdict == "RELEASE_ROLLED_BACK":
            router.change(uid, "blocked", verdict)
        else:
            raise Uncertain()
    except (Uncertain, ValueError, OSError, TypeError, KeyError):
        raise ValueError("Release status uncertain. Preserve state for local inspection.") from None
    return True
