"""A reusable project grant authorizes a boundary, never a request or a particular answer."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import tempfile
import windows
import trace_log

import gate
import grants
import plans
from check import Uncertain
from policy import SENSITIVE, valid_text

DELEGATE = re.compile(r"delegate:([a-f0-9]{64}):(inspect|deliver)(?::([a-f0-9]{64}|[a-f0-9]{40}))?(?::(open|continue|extend|close)(?::([a-f0-9-]{36}))?)?")
RESPOND = re.compile(r"respond:([a-f0-9]{64}):([a-f0-9-]{36})")
MAX_REPLIES = 2


def reserved(task):
    return DELEGATE.fullmatch(task) or RESPOND.fullmatch(task)


def setup(db):
    trace_log.setup(db)
    db.executescript("""
      CREATE TABLE IF NOT EXISTS agent_runs(
        job TEXT PRIMARY KEY, grant_id TEXT NOT NULL, parent TEXT UNIQUE, depth INTEGER NOT NULL,
        intent TEXT NOT NULL, snapshot TEXT, calls INTEGER DEFAULT 0, trace TEXT, artifact TEXT);
      CREATE TABLE IF NOT EXISTS agent_checks(
        job TEXT NOT NULL, seq INTEGER NOT NULL, action TEXT NOT NULL, program_digest TEXT NOT NULL,
        exit INTEGER NOT NULL, output_digest TEXT NOT NULL, verified INTEGER NOT NULL, PRIMARY KEY(job,seq));
      CREATE TABLE IF NOT EXISTS agent_questions(job TEXT PRIMARY KEY, summary TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS source_pins(job TEXT PRIMARY KEY, revision TEXT NOT NULL);
    """)


def same_snapshot(router, req, last):
    # A completed answer is reusable only for the same project bytes. Keep
    # interrupted jobs fenced, and never retry a response or mutate an old ID.
    if not DELEGATE.fullmatch(req["task"]):
        return True
    if DELEGATE.fullmatch(req["task"])[4]=="open":
        old = windows.lookup(router.db,last["id"])
        if old is not None and old["state"] in ("closed","released_unverified"):
            return False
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
        if record["config"].get("input") == "git":
            import git_source
            pin = router.db.execute("SELECT revision FROM source_pins WHERE job=?",(last["id"],)).fetchone()
            if not available_retry and bundle and pin and pin[0] == bundle:
                return True
            def stop():
                return (router.check_worker(req["id"])
                        or grants.active(router.root,router.route).get(req["target"]) != record)
            _, info = git_source.monitored(record["config"],bundle,stop)
            return bool(not available_retry and pin and isinstance(info,dict)
                        and plans.match(r"[a-f0-9]{40}",info.get("revision"))
                        and pin[0] == info["revision"])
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
        if len(initial[3] or "") not in {"cell":(64,), "git":(0,40)}.get(config.get("input"), (0,)):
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


def publish(root, uid, files, stop, *, partial=False):
    """Only Host-owned inert copies are retained. The mailbox never becomes executable storage."""
    folder = root / ("private/observations" if partial else "private/deliveries")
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
    if "report" in details:
        import evidence
        if not evidence.restore(root,uid,details["report"],write):
            return
    if "returned" not in details and details.get("intent") == "deliver" and details.get("report"):
        # Older clients still see a normal incomplete receipt. Only the
        # hash-bound report can authorize a separate copy of observations.
        try:
            raw_report = grants.read_file(root/"in"/("report-"+uid+".json"),evidence.LIMIT)
            if hashlib.sha256(raw_report).hexdigest() != details["report"]:
                return
            doc = json.loads(raw_report)
            if doc.get("partial") is True and doc.get("job") == uid and "partial_returned" in doc:
                digest = doc["partial_returned"]
                data = attachment(grants.snapshot(root/"private/observations"/uid,output=True))
                if plans.digest(data) == digest:
                    write(root/"in"/("delivery-"+uid+".json"),data,repair=True)
        except (OSError,ValueError):
            pass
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
    with tempfile.TemporaryDirectory(dir="/private/tmp") as preparation:
        return _handle(router,req,quota_full,Path(preparation))


def _handle(router, req, quota_full, preparation):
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
    direct = config["runtime"] == "host-cli"
    row = bind(router, req, token, config)
    if not row:
        return change("rejected", "DELEGATION_DENIED", "dsh")
    initial = DELEGATE.fullmatch(req["task"])
    window = None
    if initial and initial[4]:
        with plans.locked(router.root),router.db:
            if grants.active(router.root,router.route).get(target)==record:
                window = windows.claim(router,req,config,initial)
        if not window:
            return change("rejected","DELEGATION_DENIED","dsh")
    elif "window" in config and any(w["target"]==target for w in windows.outstanding(router.db)):
        return change("rejected","DELEGATION_DENIED","dsh")
    if quota_full:
        if router.db.execute("SELECT code FROM jobs WHERE id=?", (uid,)).fetchone()[0] != "WAITING_CAPACITY":
            return change("accepted", "WAITING_CAPACITY")
        return False

    def stop():
        return (router.check_worker(uid)
                or (window and window["action"]!="close" and window["expires_at"]
                    and window["expires_at"]<=router.clock())
                or grants.active(router.root, router.route).get(target) != record)

    def interrupted():
        if router.cancelled(uid):
            return change("cancelled", "CANCELLED", "none")
        if router.stopping:
            return False  # Still accepted, no dispatch. Resume safely on the next launch.
        return change("blocked", "GRANT_UNAVAILABLE")

    data, bundle = build_input(router.db, row, config, req)
    meta = None
    try:
        if config.get("input") == "git":
            import git_source
            pins = {k:v for k,v in router.db.execute("SELECT job,revision FROM source_pins WHERE job IN (?,?)",
                                                     (uid,row["parent"]))}
            requested = bundle
            if row["snapshot"] is not None:
                pinned = pins.get(row["parent"] or uid)
                if (not pinned or len(set(pins.values())) != 1 or (bundle and bundle != pinned)
                        or not re.fullmatch("[0-9a-f]{40}", pinned)):
                    return change("blocked","PROJECT_CHANGED")
                requested = pinned
            opts = {"checkout":preparation/"checkout"} if direct else {}
            if window and (window["action"]!="open" or row["snapshot"] is not None):
                # Approval may take a long time. Re-verify the cached commit the
                # operator reviewed, even if the remote has since disappeared.
                files, meta = windows.source(router,window,opts["checkout"],config["ref"])
            else:
                files, meta = git_source.monitored(config,requested,stop,**opts)
                if window:
                    windows.cache(router,window,opts["checkout"])
            if (not isinstance(meta,dict) or not all(plans.match(r"[a-f0-9]{40}",meta.get(k))
                                                       for k in ("revision","tree"))
                    or meta.get("ref") != config["ref"] or meta.get("files") != len(files)
                    or meta.get("bytes") != sum(map(len,files.values()))
                    or not isinstance(meta.get("executable"),list)
                    or not all(isinstance(s,str) and s in files for s in meta["executable"])):
                return change("blocked","PROJECT_UNAVAILABLE")
            if requested and meta["revision"] != requested:
                return change("blocked","PROJECT_CHANGED")
            bundle = None
            data["source"] = {k:meta[k] for k in ("revision","tree","ref","files","bytes")}
        else:
            files = grants.candidate(router.root,config,bundle)
    except (OSError,ValueError):
        if config.get("input") == "git" and stop():
            return interrupted()
        return change("blocked", "PROJECT_UNAVAILABLE")
    snapshot = grants.fingerprint(files)
    if row["snapshot"] is not None and row["snapshot"] != snapshot:
        return change("blocked", "PROJECT_CHANGED")
    if stop():
        return interrupted()
    with router.db:
        if meta:
            router.db.execute("INSERT OR IGNORE INTO source_pins VALUES(?,?)",(uid,meta["revision"]))
        router.db.execute("UPDATE agent_runs SET snapshot=? WHERE job=?", (snapshot, uid))
    if direct and "desktop" in config:
        import consent
        try:
            allowed = consent.preflight(router,req,token,config,data,meta)
        except (ValueError,OSError,TypeError,KeyError,AttributeError,RecursionError):
            return change("blocked","APPROVAL_INVALID")
        if allowed is None:
            return change("accepted","AWAITING_APPROVAL")
        if not allowed:
            return change("blocked","APPROVAL_DENIED")
        if stop():
            return interrupted()
        if window and window["action"]=="open" and "window_brief" in config:
            try:
                ready=consent.Session(router,uid,token,config,stop).check_open_credentials()
            except (ValueError,OSError,KeyError,TypeError):
                return change("blocked","APPROVAL_INVALID")
            if not ready:
                return change("blocked","APPROVAL_DENIED")
            if stop():
                return interrupted()
    if window and window["action"]!="close" and window["expires_at"] and window["expires_at"]<=router.clock():
        return change("expired","EXPIRED","host")
    with router.db:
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
        if direct:
            change("running","HOST_CLI_VERIFIED" if verified else "HOST_CLI_WORKING")
        elif config["runtime"] == "macos":
            change("running","MAC_VERIFIED" if verified else "MAC_WORKING")
        with router.db:
            router.db.execute("""INSERT INTO agent_checks SELECT id,seq,?,?,?,?,? FROM jobs WHERE id=?""",
                              (action, script, ret, output, int(verified), uid))
            audit.journal.commit(router.db, uid, (action, script, ret, output, int(verified)))

    try:
        with tempfile.TemporaryDirectory(dir="/private/tmp") as tmp:
            work = Path(tmp).resolve()
            if direct:
                (preparation/"checkout").rename(work/"project")
            else:
                (work / "project").mkdir(mode=0o700)
            (work / "output").mkdir(mode=0o700)
            gate.stage(work/"project", files)
            report = None
            deployment = {}
            options = {}
            if config.get("report"):
                import evidence as reports
                report = reports.Evidence(uid,config,token,files,meta,snapshot)
                options["record"] = report.record
                if meta:
                    options["executable"] = meta["executable"]
                if config.get("staging"):
                    options["deployment"] = deployment
                    options["connection"] = config.get("connection")
            audit.journal = trace_log.Journal(
                work, files, report.private_filters if report else set(), config["runtime"] != "isolated-linux")
            if direct:
                import native
                for path in meta["executable"]:
                    (work/"project"/path).chmod(0o755)
                remote = {"preview_domain":config["preview_domain"]} if "preview_domain" in config else {}
                if "desktop" in config:
                    remote["session"] = consent.Session(router,uid,token,config,stop)
                if window:
                    remote["turn"] = windows.session(router,window)
                    if remote["session"].elevated:
                        data["brief"]=config["window_brief"]
                if "preview_driver" in config:
                    remote.update(driver=config["preview_driver"],public_files=files)
                verdict = native.run(router.route["binary"],work,data,started,stop,
                                     lambda code: change("running",code),audit=audit,record=report.record,
                                     deployment=options.get("deployment"),tools=config.get("tools",()),**remote)
            elif config["runtime"] == "macos":
                import autonomous_cli
                verdict = autonomous_cli.run(router.route["binary"], work, data, started, stop, audit=audit)
            else:
                import lab
                verdict = lab.run(router.route["binary"], work, data, started, stop, config["image"],
                                  lambda code: change("running",code),audit=audit,**options)
            if not launched or stop():
                raise Uncertain()
            checked = verdict.pop("checked_output", None) if direct and isinstance(verdict,dict) else None
            status, summary = disposition(verdict)
            if direct:
                # The CLI works on a throwaway checkout. Never read a path
                # through a link installed by the build in that checkout.
                for name, raw in files.items():
                    item = work/"project"/name
                    if item.resolve()!=item or grants.read_file(item,len(raw)) != raw:
                        return change("blocked","PROJECT_CHANGED")
            elif meta:
                # Git exports contain binary, hidden and zero-length files. Read the
                # exact immutable input, never a second (potentially newer) branch.
                if any((work/"project"/name).read_bytes() != raw for name,raw in files.items()):
                    return change("blocked","PROJECT_CHANGED")
            elif grants.snapshot(work/"project") != files:
                return change("blocked", "PROJECT_CHANGED")
            evidence = dict(target=target, grant=token, project=data["project"], intent=row["intent"],
                            snapshot=snapshot, runtime=config["runtime"], commands=verdict["commands"], trace=verdict["trace"], summary=summary)
            if direct:
                evidence["cleanup"] = "removed"
            elif config["runtime"] == "isolated-linux":
                # Never infer resource cleanup from a model summary.
                event = router.db.execute("SELECT code FROM jobs WHERE id=?", (uid,)).fetchone()
                if not event or event[0] != "LAB_REMOVED":
                    raise Uncertain()
                evidence["cleanup"] = "removed"
            if bundle:
                evidence["bundle"] = bundle
            if meta:
                evidence.update(revision=meta["revision"], tree=meta["tree"])
            if report:
                # The public step chain can be recomputed without the unabridged
                # private command. It still binds every original byte digest.
                evidence["trace"] = report.trace_digest()
            with router.db:
                router.db.execute("UPDATE agent_runs SET calls=?,trace=? WHERE job=?",
                                  (verdict["commands"],evidence["trace"],uid))
            if window and status=="needs_cell":
                status="blocked"
            if status in ("needs_auth","needs_decision"):
                return change("needs_decision","HOST_AUTH_REQUIRED" if status=="needs_auth" else
                              "ROADMAP_REQUIRED","host",summary)
            artifacts = None
            if direct and status == "done" and row["intent"] == "deliver":
                try:
                    artifacts = grants.snapshot(work/"output", output=True)
                    if config.get("share") == "cell":
                        attachment(artifacts)
                except (OSError,ValueError):
                    status = "blocked"
                    summary = "Requested files did not pass delivery validation. Only the execution report is available."
                    evidence["summary"] = summary
            if window and (status!="done" or window["action"]!="close"):
                evidence["cleanup"]="workspace_removed"
                if status!="done":
                    # No lifecycle handoff on a failed turn, including a failure
                    # after a successful HTTPS check but rejected output files.
                    deployment.clear()
            if status == "blocked":
                if report and verdict["commands"] and not stop():
                    # Observations never become a promotable delivery.
                    observations = None
                    if direct:
                        if checked and row["intent"] == "deliver" and config.get("share") == "cell":
                            try:
                                current = grants.snapshot(work/"output", output=True)
                                if plans.digest(attachment(current)) == checked:
                                    observations = current
                            except (OSError, ValueError):
                                pass
                        shutil.rmtree(work)
                        change("running","HOST_WORKSPACE_REMOVED")
                    try:
                        from router import write
                        document = report.build(evidence,deployment or None,partial=True)
                        if observations and len(plans.canonical(document).encode()) + 100 <= reports.LIMIT:
                            document["partial_returned"] = checked
                        evidence["report"] = plans.digest(document)
                        if len(plans.canonical(evidence).encode())>2048:
                            evidence["summary"] = summary[:135]
                        partial = plans.canonical(evidence)
                        if len(partial.encode())<=2048:
                            with plans.locked(router.root):
                                if stop():
                                    return change("blocked","GRANT_UNAVAILABLE")
                                if "partial_returned" in document:
                                    publish(router.root,uid,observations,stop,partial=True)
                                reports.save(router.root,uid,document,write)
                                return change("blocked","AGENT_INCOMPLETE","host",partial)
                    except (ValueError,OSError):
                        pass
                return change("blocked","AGENT_BLOCKED","host",summary)
            if status == "needs_cell":
                if direct:
                    shutil.rmtree(work)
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
            if row["intent"] == "deliver":
                try:
                    if artifacts is None:
                        artifacts = grants.snapshot(work/"output", output=True)
                except (OSError,ValueError):
                    return change("blocked","OUTPUT_WITHHELD")
                evidence["artifact"] = grants.fingerprint(artifacts)
                if config.get("share") == "cell":
                    try:
                        evidence["returned"] = plans.digest(attachment(artifacts))
                    except ValueError:
                        return change("blocked","OUTPUT_WITHHELD")
            if direct:
                shutil.rmtree(work)
                if work.exists():
                    raise Uncertain()
                change("running","HOST_WORKSPACE_REMOVED")
            if report:
                if config.get("staging") and not direct and not (
                        deployment.get("removed") is True and deployment.get("ports_closed") is True
                        and deployment.get("tls_verified") is True and deployment.get("containers_removed") == 3
                        and deployment.get("client_requests",0) > 0):
                    raise Uncertain()
                if window:
                    with router.db:
                        windows.stage(router.db,uid,deployment)
                elif direct and config.get("staging") and deployment.get("removed") is not True:
                    raise Uncertain()
                try:
                    document = report.build(evidence, deployment or None)
                    evidence["report"] = plans.digest(document)
                except ValueError:
                    return change("blocked","OUTPUT_WITHHELD")
            result = plans.canonical(evidence)
            if report and len(result.encode()) > 2048:
                # Keep the detailed evidence, truncate only the optional narrative.
                evidence["summary"] = summary.encode()[:max(0, len(summary.encode()) - len(result.encode()) + 1940)].decode("utf-8","ignore") or "See report."
                result = plans.canonical(evidence)
            if len(result.encode()) > 2048:
                return change("blocked","OUTPUT_WITHHELD")
            with plans.locked(router.root):
                if stop():
                    return change("blocked","GRANT_UNAVAILABLE")
                try:
                    current = files if meta else grants.candidate(router.root,config,bundle)
                except (ValueError, OSError):
                    current = None
                if current != files:
                    return change("blocked","PROJECT_CHANGED")
                if report:
                    from router import write
                    if reports.save(router.root,uid,document,write) != evidence["report"]:
                        raise Uncertain()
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
