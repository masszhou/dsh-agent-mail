"""A reusable project grant authorizes a boundary, never a request or a particular answer."""
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile

import gate
import grants
import plans
from check import Uncertain
from policy import SENSITIVE, valid_text

DELEGATE = re.compile(r"delegate:([a-f0-9]{64}):(inspect|deliver)(?::([a-f0-9]{64}))?")
RESPOND = re.compile(r"respond:([a-f0-9]{64}):([a-f0-9-]{36})")
MAX_REPLIES = 2


def reserved(task):
    return DELEGATE.fullmatch(task) or RESPOND.fullmatch(task)


def setup(db):
    db.executescript("""
      CREATE TABLE IF NOT EXISTS agent_runs(
        job TEXT PRIMARY KEY, grant_id TEXT NOT NULL, parent TEXT UNIQUE, depth INTEGER NOT NULL,
        intent TEXT NOT NULL, snapshot TEXT, calls INTEGER DEFAULT 0, trace TEXT, artifact TEXT);
      CREATE TABLE IF NOT EXISTS agent_checks(
        job TEXT NOT NULL, seq INTEGER NOT NULL, action TEXT NOT NULL, program_digest TEXT NOT NULL,
        exit INTEGER NOT NULL, output_digest TEXT NOT NULL, verified INTEGER NOT NULL, PRIMARY KEY(job,seq));
      CREATE TABLE IF NOT EXISTS agent_questions(job TEXT PRIMARY KEY, summary TEXT NOT NULL);
    """)


def same_snapshot(router, req, last):
    # A completed answer is reusable only for the same project bytes. Keep
    # interrupted jobs fenced, and never retry a response or mutate an old ID.
    if not DELEGATE.fullmatch(req["task"]):
        return True
    for _ in range(MAX_REPLIES):
        if last["code"] != "CELL_RESPONDED":
            break
        last = router.db.execute("""SELECT j.* FROM jobs j JOIN agent_runs a ON j.id=a.job
                                   WHERE a.parent=?""",(last["id"],)).fetchone()
        if not last:
            return True
    available_retry = last["code"] == "PROJECT_UNAVAILABLE" and not router.db.execute(
        "SELECT 1 FROM events WHERE job=? AND state='dispatching'",(last["id"],)).fetchone()
    if not available_retry and last["state"] != "completed" and last["code"] != "PROJECT_CHANGED":
        return True
    record = grants.active(router.root,router.route).get(req["target"])
    if not record or plans.digest(record) != DELEGATE.fullmatch(req["task"])[1]:
        return False
    previous = router.db.execute("SELECT snapshot FROM agent_runs WHERE job=?",(last["id"],)).fetchone()
    try:
        bundle = DELEGATE.fullmatch(req["task"])[3]
        current = grants.candidate(router.root,record["config"],bundle)
        return not available_retry and previous is not None and grants.fingerprint(current) == previous[0]
    except (OSError,ValueError):
        return available_retry


def end_response(router, req, state):
    """In the same transaction, finish a question whose valid reply expired before dispatch."""
    match = RESPOND.fullmatch(req["task"])
    if not match or len(req["context"]) != 1 or "previous" in req:
        return None
    prior = router.db.execute("""SELECT j.request FROM jobs j JOIN agent_runs a ON j.id=a.job
                               WHERE j.id=? AND j.code='CELL_INPUT_REQUIRED' AND a.grant_id=?""",
                              (match[2], match[1])).fetchone()
    if not prior or json.loads(prior["request"])["target"] != req["target"]:
        return None
    router.transition(match[2], state, "RESPONSE_" + state.upper(), "dsh")
    return match[2]


def pause_check(router):
    rows = router.db.execute("""SELECT j.id,j.request,a.grant_id FROM jobs j JOIN agent_runs a ON j.id=a.job
                             WHERE j.state='needs_decision' OR j.code='CELL_INPUT_REQUIRED'""").fetchall()
    if rows:
        active = grants.active(router.root, router.route)
        for uid, raw, grant in rows:
            if router.cancelled(uid):
                router.change(uid, "cancelled", "CANCELLED", "none")
            elif plans.digest(active.get(json.loads(raw)["target"])) != grant:
                router.change(uid, "blocked", "GRANT_UNAVAILABLE", "host")


def bind(router, req, grant, config):
    """Claim at most one continuation for each question. Replay after a crash reuses the claim."""
    db = router.db
    uid = req["id"]
    existing = db.execute("SELECT * FROM agent_runs WHERE job=?", (uid,)).fetchone()
    if existing:
        return existing
    initial = DELEGATE.fullmatch(req["task"])
    parent = snapshot = None
    depth = 0
    if initial:
        intent = initial[2]
        if (config.get("input") == "cell") != bool(initial[3]):
            return None
        if intent == "deliver" and config["scope"] != "deliver":
            return None
    else:
        parent = RESPOND.fullmatch(req["task"])[2]
        prior = db.execute("""SELECT a.*,j.code,j.request FROM agent_runs a JOIN jobs j ON a.job=j.id
                            WHERE a.job=? AND a.grant_id=?""", (parent, grant)).fetchone()
        if (not prior or prior["code"] != "CELL_INPUT_REQUIRED" or len(req["context"]) != 1
                or json.loads(prior["request"])["target"] != req["target"]
                or prior["depth"] >= MAX_REPLIES or router.cancelled(parent)):
            return None
        intent, snapshot, depth = prior["intent"], prior["snapshot"], prior["depth"]+1
    with db:
        db.execute("""INSERT INTO agent_runs(job,grant_id,parent,depth,intent,snapshot)
                      VALUES(?,?,?,?,?,?)""", (uid, grant, parent, depth, intent, snapshot))
        db.execute("INSERT INTO execution(job,mode) VALUES(?,?)", (uid, grants.MODE))
        if parent:
            router.transition(parent, "blocked", "CELL_RESPONDED", "dsh", plans.canonical(dict(continuation=uid)))
    if parent:
        router.publish(parent)
    return db.execute("SELECT * FROM agent_runs WHERE job=?", (uid,)).fetchone()


def build_input(db, row, config, req):
    replies, questions = [], []
    cursor = row
    chain = [row["job"]]
    while cursor["parent"]:
        chain.append(cursor["parent"])
        parent = db.execute("""SELECT a.*,j.request FROM agent_runs a JOIN jobs j ON a.job=j.id
                             WHERE a.job=?""", (cursor["parent"],)).fetchone()
        replies.append(req["context"][0])
        question = db.execute("SELECT summary FROM agent_questions WHERE job=?", (cursor["parent"],)).fetchone()
        if question:
            questions.append(question[0])
        req = json.loads(parent["request"])
        cursor = parent
    data = {k:config[k] for k in ("project", "scope", "brief")}
    data.update(intent=row["intent"], task=req["context"][0], context=req["context"][1:])
    if replies:
        data["cell_reply"] = replies[0]
        if questions:
            data["questions"] = list(reversed(questions))
        if len(replies) > 1:
            data["prior_reply"] = replies[1]
    resolved = db.execute("""SELECT e.code FROM events e JOIN resolutions r ON e.job=r.job AND e.seq=r.seq
                             WHERE e.job=? AND r.consumed=1 AND e.state='needs_decision'""",
                          (row["job"],)).fetchone()
    if resolved:
        data["resolved"] = resolved[0]
    # Keep the latest explicit product choice through a sign-in or Cell reply.
    # This never selects a runtime, changes a grant or authorizes a new job.
    for uid in chain:
        choice = db.execute("""SELECT p.choice FROM product_decisions p JOIN events e
                     ON e.job=p.job AND e.seq=p.seq WHERE p.job=? AND e.code='ROADMAP_REQUIRED'""",
                            (uid,)).fetchone()
        if choice:
            data["product_choice"] = choice[0]
            break
    return data, DELEGATE.fullmatch(req["task"])[3]


def publish(root, uid, files, stop):
    """Only Host-owned inert copies are retained. The mailbox never becomes executable storage."""
    folder = root / "private/deliveries"
    folder.mkdir(mode=0o700, exist_ok=True)
    plans.private(folder, True)
    dest = folder / uid
    if os.path.lexists(dest):
        raise Uncertain()
    with tempfile.TemporaryDirectory(dir=folder) as temp:
        stage = Path(temp)/"output"
        stage.mkdir(mode=0o700)
        gate.stage(stage, files)
        if grants.snapshot(stage, output=True) != files or stop():
            raise Uncertain()
        stage.rename(dest)
        plans.sync(folder)
    if grants.snapshot(dest, output=True) != files:
        raise Uncertain()


def attachment(files):
    data = {name: raw.decode("utf-8") for name,raw in files.items()}
    if len(plans.canonical(data).encode()) > 4*1024*1024:
        raise ValueError("Attachment too large")
    return data


def restore(root, uid, raw, write):
    """Repair only a previously authorized projection, independently of the current grant."""
    details = json.loads(raw)
    if "returned" not in details:
        return
    path = root/"in"/("delivery-" + uid + ".json")
    try:
        if hashlib.sha256(grants.read_file(path,4*1024*1024)).hexdigest() == details["returned"]:
            return
    except (OSError,ValueError):
        pass
    try:
        source = root/"private/deliveries"/uid
        files = grants.snapshot(source,output=True)
        data = attachment(files)
        if grants.fingerprint(files) == details["artifact"] and plans.digest(data) == details["returned"]:
            write(path,data,repair=True)
    except (OSError,ValueError):
        # The receipt is durable. A missing attachment must fail verification
        # on the recipient, never suppress unrelated receipts or re-run a job.
        return


def disposition(outcome):
    if not isinstance(outcome, dict) or set(outcome) != {"outcome","summary","commands","trace"}:
        raise Uncertain()
    message = outcome["summary"]
    if (not valid_text(message) or SENSITIVE.search(message) or len(message.encode()) > 1100
            or type(outcome["commands"]) is not int or not 0 <= outcome["commands"] <= 10000
            or not plans.match(plans.HEX, outcome["trace"])):
        raise Uncertain()
    return outcome["outcome"], message


def handle(router, req, quota_full):
    uid, target = req["id"], req["target"]
    def change(state, code, actor="host", result=None, **options):
        router.change(uid, state, code, actor, result, **options)
        return True

    if "previous" in req or not req["context"]:
        return change("rejected", "INVALID_DELEGATION", "dsh")
    token = reserved(req["task"])[1]
    record = grants.active(router.root, router.route).get(target)
    if not record or plans.digest(record) != token:
        return change("rejected", "GRANT_UNAVAILABLE", "dsh")
    config = record["config"]
    row = bind(router, req, token, config)
    if not row:
        return change("rejected", "DELEGATION_DENIED", "dsh")
    if quota_full:
        if router.db.execute("SELECT code FROM jobs WHERE id=?", (uid,)).fetchone()[0] != "WAITING_CAPACITY":
            return change("accepted", "WAITING_CAPACITY")
        return False

    def stop():
        return (router.check_worker(uid)
                or grants.active(router.root, router.route).get(target) != record)

    data, bundle = build_input(router.db, row, config, req)
    try:
        files = grants.candidate(router.root,config,bundle)
    except (OSError,ValueError):
        return change("blocked", "PROJECT_UNAVAILABLE")
    snapshot = grants.fingerprint(files)
    if row["snapshot"] is not None and row["snapshot"] != snapshot:
        return change("blocked", "PROJECT_CHANGED")
    if stop():
        return change("blocked", "GRANT_UNAVAILABLE")
    with router.db:
        router.db.execute("UPDATE agent_runs SET snapshot=? WHERE job=?", (snapshot, uid))
        router.transition(uid, "dispatching", "DISPATCHING", "host")
    router.publish(uid)
    router.checkpoint(uid)
    launched = False

    def started():
        nonlocal launched
        if not launched:
            launched = True
            change("running", "OPERATOR_STARTED")

    def audit(action, script, ret, output, verified):
        if config["runtime"] == "macos":
            change("running","MAC_VERIFIED" if verified else "MAC_WORKING")
        with router.db:
            router.db.execute("""INSERT INTO agent_checks SELECT id,seq,?,?,?,?,? FROM jobs WHERE id=?""",
                              (action, script, ret, output, int(verified), uid))

    try:
        with tempfile.TemporaryDirectory(dir="/private/tmp") as tmp:
            work = Path(tmp).resolve()
            (work / "project").mkdir(mode=0o700)
            (work / "output").mkdir(mode=0o700)
            gate.stage(work/"project", files)
            if config["runtime"] == "macos":
                import autonomous_cli
                verdict = autonomous_cli.run(router.route["binary"], work, data, started, stop, audit=audit)
            else:
                import lab
                verdict = lab.run(router.route["binary"], work, data, started, stop, config["image"],
                                  lambda code: change("running",code),audit=audit)
            if not launched or stop():
                raise Uncertain()
            status, summary = disposition(verdict)
            if grants.snapshot(work/"project") != files:
                return change("blocked", "PROJECT_CHANGED")
            evidence = dict(target=target, grant=token, project=data["project"], intent=row["intent"],
                            snapshot=snapshot, runtime=config["runtime"], commands=verdict["commands"], trace=verdict["trace"], summary=summary)
            if config["runtime"] == "isolated-linux":
                # Never infer resource cleanup from a model summary.
                event = router.db.execute("SELECT code FROM jobs WHERE id=?", (uid,)).fetchone()
                if not event or event[0] != "LAB_REMOVED":
                    raise Uncertain()
                evidence["cleanup"] = "removed"
            if bundle:
                evidence["bundle"] = bundle
            with router.db:
                router.db.execute("UPDATE agent_runs SET calls=?,trace=? WHERE job=?",
                                  (verdict["commands"],verdict["trace"],uid))
            if status in ("needs_auth","needs_decision"):
                return change("needs_decision","HOST_AUTH_REQUIRED" if status=="needs_auth" else
                              "ROADMAP_REQUIRED","host",summary)
            if status == "blocked":
                return change("blocked","AGENT_BLOCKED","host",summary)
            if status == "needs_cell":
                if row["depth"] >= MAX_REPLIES:
                    return change("blocked","CELL_INPUT_LIMIT","dsh",summary)
                result = plans.canonical(evidence)
                if len(result.encode()) > 2048:
                    return change("blocked","OUTPUT_WITHHELD")
                with router.db:
                    router.db.execute("INSERT OR REPLACE INTO agent_questions VALUES(?,?)",(uid,summary))
                return change("blocked","CELL_INPUT_REQUIRED","dsh",result)
            if status != "done" or not verdict["commands"]:
                raise Uncertain()
            artifacts = None
            if row["intent"] == "deliver":
                try:
                    artifacts = grants.snapshot(work/"output", output=True)
                except (OSError,ValueError):
                    return change("blocked","OUTPUT_WITHHELD")
                evidence["artifact"] = grants.fingerprint(artifacts)
                if config.get("share") == "cell":
                    try:
                        evidence["returned"] = plans.digest(attachment(artifacts))
                    except ValueError:
                        return change("blocked","OUTPUT_WITHHELD")
            result = plans.canonical(evidence)
            if len(result.encode()) > 2048:
                return change("blocked","OUTPUT_WITHHELD")
            with plans.locked(router.root):
                if stop():
                    return change("blocked","GRANT_UNAVAILABLE")
                try:
                    current = grants.candidate(router.root,config,bundle)
                except (ValueError, OSError):
                    current = None
                if current != files:
                    return change("blocked","PROJECT_CHANGED")
                if artifacts:
                    change("running","STORING_ARTIFACT")
                    publish(router.root,uid,artifacts,stop)
                    with router.db:
                        router.db.execute("UPDATE agent_runs SET artifact=? WHERE job=?", (evidence["artifact"],uid))
                return change("completed","AGENT_DELIVERED" if artifacts else "AGENT_EXECUTED","none",result,
                              check_exit=0)
    except Exception:
        # Never turn a partial stream or unconfirmed cleanup into a success.
        return change("unknown", "EXEC_UNCERTAIN")
