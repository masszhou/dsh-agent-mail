"""Host-owned, resumable test windows. A window is not a long-running CLI process.

Only the Host chooses the origin, scope, revision and clock. Each action is a
new, separately audited delegation. Cleanup is work too; expiry never proves it.
"""
import contextlib
from datetime import datetime, timedelta
import json
import os
import secrets
import shutil
import sqlite3
import uuid

import plans
from check import Uncertain


def setup(db):
    db.executescript("""
      CREATE TABLE IF NOT EXISTS test_windows(
        id TEXT PRIMARY KEY, target TEXT NOT NULL, grant_id TEXT NOT NULL, revision TEXT NOT NULL,
        origin TEXT NOT NULL, minutes INTEGER NOT NULL, max_minutes INTEGER NOT NULL,
        state TEXT NOT NULL, latest TEXT NOT NULL, expires_at TEXT, hard_end TEXT, proof TEXT,
        cleanup_due INTEGER DEFAULT 0);
      CREATE TABLE IF NOT EXISTS window_releases(
        root TEXT PRIMARY KEY, latest TEXT UNIQUE NOT NULL, grant_id TEXT NOT NULL, revision TEXT NOT NULL,
        target TEXT NOT NULL, review TEXT NOT NULL, stamp TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS window_access(
        root TEXT PRIMARY KEY, grant_id TEXT NOT NULL, elevated INTEGER NOT NULL CHECK(elevated IN (0,1)));
      CREATE TABLE IF NOT EXISTS window_recovery_access(
        job TEXT PRIMARY KEY, root TEXT NOT NULL, grant_id TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS window_recovery_pins(
        job TEXT PRIMARY KEY, digest TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS window_turns(
        job TEXT PRIMARY KEY, root TEXT NOT NULL, action TEXT NOT NULL, parent TEXT,
        old_state TEXT, launched INTEGER DEFAULT 0, proposed TEXT, evidence TEXT);
    """)
    # Replace the old partial index without an interval in which the target is unprotected.
    # Keep one_window's name so an old installer cannot silently add its old predicate.
    with db:
        db.execute("BEGIN IMMEDIATE")
        prior=db.execute("SELECT sql FROM sqlite_master WHERE type='index' AND name='one_window'").fetchone()
        if prior and "released_unverified" not in prior[0]:
            db.execute("DROP INDEX one_window")
        db.execute("""CREATE UNIQUE INDEX IF NOT EXISTS one_window ON test_windows(target)
                      WHERE state NOT IN ('closed','released_unverified')""")


def _rows(db, condition, args=()):
    if db is None or not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='test_windows'").fetchone():
        return []
    cursor = db.execute("""SELECT w.id,w.target,w.grant_id AS 'grant',w.revision,w.origin,w.minutes,
                         w.max_minutes,w.state,w.latest,w.expires_at,w.hard_end,w.proof,t.action,
                         t.parent,t.old_state,t.launched,t.proposed,t.evidence,w.cleanup_due
                         FROM test_windows w JOIN window_turns t ON w.id=t.root WHERE """+condition,args)
    return [dict(zip([c[0] for c in cursor.description],row)) for row in cursor]


def lookup(db,uid):
    rows = _rows(db,"t.job=?",(uid,))
    return rows[0] if rows else None


def outstanding(db):
    return _rows(db,"w.latest=t.job AND w.state NOT IN ('closed','released_unverified')")


def recovery_choice(db,w,uid):
    """A one-turn recovery grant never rewrites the opening decision."""
    if not uid or not w or w["action"]!="close" or not db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='window_recovery_access'").fetchone():
        return False
    return bool(db.execute("""SELECT 1 FROM window_recovery_access
                            WHERE job=? AND root=? AND grant_id=?""",(uid,w["id"],w["grant"])).fetchone())


def scope_choice(db,w,uid=None):
    """Historical decision for the App, including closed windows. Older hosts had no choice."""
    if not w or not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='window_access'").fetchone():
        return None
    if recovery_choice(db,w,uid):
        return True
    row=db.execute("SELECT elevated FROM window_access WHERE root=? AND grant_id=?",
                   (w["id"],w["grant"])).fetchone()
    return bool(row[0]) if row else None


def activated(db,uid,grant):
    """Require the current turn of the same open window. A historical decision is never a grant."""
    w=lookup(db,uid)
    return bool(w and w["latest"]==uid and w["grant"]==grant and
                w["state"] in ("preparing","working","closing") and scope_choice(db,w,uid))


def require_idle(root,target):
    from history import open_database
    from router import UUID
    db = open_database(root,UUID,readonly=True)
    if db is not None:
        with contextlib.closing(db):
            if any(w["target"]==target for w in outstanding(db)):
                raise ValueError("Close the test window before changing this grant.")


def later(stamp, minutes):
    return (datetime.fromisoformat(stamp)+timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")


def releases(db,scopes):
    """A previous reservation is history, never a permission or a live URL."""
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='window_releases'").fetchone():
        return []
    result=[]
    for target,record in scopes.items():
        config=record["config"]
        if "window" not in config:
            continue
        row=db.execute("""SELECT r.root,r.latest,j.result FROM window_releases r
            JOIN test_windows w ON w.id=r.root AND w.latest=r.latest AND w.target=r.target
            JOIN jobs j ON j.id=r.latest WHERE r.target=? AND w.state='released_unverified'
            ORDER BY r.rowid DESC LIMIT 1""",(target,)).fetchone()
        if row and json.loads(row[2]).get("project")==config["project"]:
            result.append(dict(target=target,id=row[0],latest=row[1],state="released_unverified"))
    return result


def offers(db, scopes, now, *, reviews=None):
    result = []
    active = {w["target"]:w for w in outstanding(db)}
    for target,record in scopes.items():
        limits = record["config"].get("window")
        if not limits:
            continue
        row = dict(target=target, grant=plans.digest(record), expiry="host", **limits)
        w = active.get(target)
        if w and w["grant"]==row["grant"]:
            current = {key:w[key] for key in ("id","latest","state","expires_at","revision")}
            live = w["state"]=="ready" and w["expires_at"]>now
            current["origin"] = w["origin"] if live else None
            if w["state"] in ("ready","unverified") and w["expires_at"]<=now:
                current["state"]="closing"
            row["current"] = current
        if reviews is not None and "window_brief" in record["config"]:
            # Keep the older v5 windows schema intact. No instructions or binding names on the wire.
            state="required"
            if "current" in row:
                choice=scope_choice(db,w,w["latest"] if w["state"]=="closing" else None)
                state="pending" if choice is None else "enabled" if choice else "default"
            reviews.append(dict(target=target,grant=row["grant"],state=state))
        result.append(row)
    return result


def claim(router, req, config, match):
    """Fence follow-ups by the latest job, never caller-provided names or URLs."""
    db, uid, target = router.db,req["id"],req["target"]
    token, _, revision, action, parent = match.groups()
    old = lookup(db,uid)
    if old:
        return old if old["latest"]==uid and old["state"] in ("preparing","working","closing") else None
    if "window" not in config or len(revision or "")!=40:
        return None
    if action=="open":
        if parent or any(w["target"]==target for w in outstanding(db)):
            return None
        root, previous = uid,None
        origin = "https://am-"+secrets.token_hex(10)+"."+config["preview_domain"]
        limits = config["window"]
        db.execute("""INSERT INTO test_windows(id,target,grant_id,revision,origin,minutes,max_minutes,state,latest)
                    VALUES(?,?,?,?,?,?,?,'preparing',?)""",
                   (uid,target,token,revision,origin,limits["minutes"],limits["max_minutes"],uid))
    else:
        w = lookup(db,parent)
        if not w or (w["target"],w["grant"],w["revision"],w["latest"])!=(target,token,revision,parent):
            return None
        root, previous = w["id"],w["state"]
        if action=="close":
            if previous not in ("ready","unverified","unknown","failed"):
                return None
        elif (previous not in ("ready","unverified") or w["expires_at"]<=router.clock()
              or (action=="extend" and (previous!="ready" or w["expires_at"]>=w["hard_end"]))):
            return None
        db.execute("UPDATE test_windows SET latest=?,state=?,cleanup_due=0 WHERE id=?",
                   (uid,"closing" if action=="close" else "working",root))
    db.execute("INSERT INTO window_turns(job,root,action,parent,old_state) VALUES(?,?,?,?,?)",
               (uid,root,action,parent,previous))
    return lookup(db,uid)


def _base(router,w):
    base = router.root/"private/windows"
    base.mkdir(exist_ok=True,mode=0o700)
    plans.private(base,True)
    path = base/w["id"]
    path.mkdir(exist_ok=True,mode=0o700)
    plans.private(path,True)
    return path


def cache(router,w,checkout):
    """Save only the freshly verified detached Git metadata, before the CLI can run."""
    path = _base(router,w)/"source"
    if not path.exists():
        import tempfile
        with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
            stage = path.parent/os.path.basename(tmp)/"source"
            shutil.copytree(checkout/".git",stage)
            stage.chmod(0o700)
            stage.rename(path)
            plans.sync(path.parent)


def source(router,w,checkout,ref):
    import git_source
    path = _base(router,w)/"source"
    plans.private(path,True)
    return git_source.detached(path,w["revision"],checkout,ref)


def session(router,w):
    path = _base(router,w)/"recovery"
    path.mkdir(mode=0o700,exist_ok=True)
    plans.private(path,True)
    notes = []
    for row in router.db.execute("""SELECT j.request,j.result FROM window_turns t JOIN jobs j ON t.job=j.id
                               WHERE t.root=? AND j.id!=? ORDER BY t.rowid DESC LIMIT 4""",(w["id"],w["latest"])):
        entry = dict(goal=json.loads(row[0])["context"][0])
        if row[1]:
            with contextlib.suppress(ValueError,AttributeError):
                entry["observation"]=json.loads(row[1]).get("summary","")
        notes.append(entry)
    return Turn(router,w,path,list(reversed(notes)))


class Turn:
    def __init__(self,router,w,path,notes):
        self.router,self.row,self.path,self.notes = router,w,path,notes
        self.closing = w["action"]=="close"

    def previous_attempts(self):
        """Local evidence only. A stopped operator says nothing about remote state."""
        import consent
        rows = self.router.db.execute("""
            SELECT t.job,t.action,j.state,j.code,j.updated,
                   (SELECT count(*) FROM agent_checks WHERE job=t.job),
                   EXISTS(SELECT 1 FROM events WHERE job=t.job AND code='OPERATOR_STARTED'),
                   EXISTS(SELECT 1 FROM events WHERE job=t.job AND state='unknown')
              FROM window_turns t JOIN jobs j ON t.job=j.id
              WHERE t.root=? AND t.job!=? ORDER BY t.rowid DESC LIMIT 12
            """,(self.row["id"],self.row["latest"]))
        attempts=[]
        for job,action,state,code,stamp,steps,started,uncertain in rows:
            entry=dict(job=job,action=action,state=state,code=code,updated=stamp,
                       recorded_steps=steps,operator_start_recorded=bool(started),
                       previously_uncertain=bool(uncertain))
            try:
                # Only outcome codes. No command, field reference, or stored text.
                cli=[x["code"] for x in consent.history(self.router.root,job)
                     if x["code"].startswith("CLI ")]
                entry.update(recorded_cli_results=len(cli),recent_cli_results=cli[-12:])
            except (ValueError,TypeError,KeyError,OSError,Uncertain):
                entry["audit_unavailable"]=True
            attempts.append(entry)
        return list(reversed(attempts))

    def instructions(self):
        w = self.row
        result=dict(id=w["id"], action=w["action"], minutes=w["minutes"], max_minutes=w["max_minutes"],
                    current_deadline=w["expires_at"], maximum_deadline=w["hard_end"],
                    recovery_directory=str(self.path), resumed=bool(w["launched"]))
        if self.closing:
            result["prior_attempts"]=self.previous_attempts()
            if scope_choice(self.router.db,w) is False:
                result["opened_with_base_scope"]=True
        return result

    def observe(self,witness):
        if not witness.result or self.closing:
            return
        with self.router.db:
            self.router.db.execute("UPDATE test_windows SET proof=? WHERE id=?",
                                   (plans.canonical(witness.result),self.row["id"]))

    def finish(self,witness):
        w = self.row
        if "https://"+witness.domain!=w["origin"]:
            raise Uncertain()
        window = dict(id=w["id"], action=w["action"], origin=w["origin"], expires_at=None)
        if w["parent"]:
            window["parent"] = w["parent"]
        if self.closing:
            proof = json.loads(w["proof"]) if w["proof"] else dict(path="/",absence_only=True)
            witness.result = proof
            proof["withdrawn_status"] = witness.withdrawal()
        else:
            if not witness.result:
                raise Uncertain()
            # Do not expose an address which was live only during the CLI's earlier checks.
            proof = witness._get(witness.result["path"])
            if not proof:
                raise Uncertain()
            now = self.router.clock()
            if w["action"]=="open":
                end = later(now,w["minutes"])
            else:
                end = w["expires_at"]
                if end<=now:
                    raise Uncertain()
                if w["action"]=="extend":
                    end = min(later(end,w["minutes"]),w["hard_end"])
            window["expires_at"]=end
        return dict(kind="host-cli",remote=True,removed=self.closing,tls_verified=True,window=window,**proof)


def stage(db,uid,deployment):
    w = lookup(db,uid)
    if not w:
        raise Uncertain()
    part = deployment.get("window") or {}
    if (w["latest"]!=uid or (w["id"],w["action"],w["origin"])!=(part.get("id"),part.get("action"),part.get("origin"))
            or part.get("parent")!=w["parent"] or deployment.get("removed")!=(w["action"]=="close")):
        raise Uncertain()
    proof = None if w["action"]=="close" else plans.canonical(
        {k:deployment[k] for k in ("path","status","bytes","response_sha256")})
    db.execute("UPDATE window_turns SET proposed=?,evidence=? WHERE job=?", (part["expires_at"],proof,uid))


def transition(router,uid,state):
    """Run in the job transaction. Never publish 'removed' on failure or cancellation."""
    db = router.db
    if state=="dispatching":
        db.execute("UPDATE window_turns SET launched=1 WHERE job=?",(uid,))
        return
    if state in ("running","dispatching","accepted","needs_decision"):
        return
    w = lookup(db,uid)
    if not w or w["latest"]!=uid or w["state"] not in ("preparing","working","closing"):
        return
    root, action = w["id"],w["action"]
    if state=="completed":
        if action=="close":
            db.execute("UPDATE test_windows SET state='closed',expires_at=NULL,cleanup_due=0 WHERE id=?",(root,))
        else:
            end = w["proposed"]
            if not w["evidence"] or not end or end<=router.clock():
                raise Uncertain()
            hard = w["hard_end"] or later(end,w["max_minutes"]-w["minutes"])
            db.execute("UPDATE test_windows SET state='ready', expires_at=?,hard_end=?,proof=? WHERE id=?",
                       (end,hard,w["evidence"],root))
    elif (action=="close" and not w["launched"] and state=="expired"
          and w["old_state"] in ("ready","unverified")
          and db.execute("SELECT source FROM jobs WHERE id=?",(uid,)).fetchone()[0]=="cell"):
        # A queued Cell request can expire before it runs. The Host still
        # owes the original window its own, independently authorized cleanup.
        db.execute("UPDATE test_windows SET state=?,latest=? WHERE id=?",
                   (w["old_state"],w["parent"],root))
    elif action=="close":
        db.execute("UPDATE test_windows SET state=?,cleanup_due=0 WHERE id=?",
                   ("unknown" if state=="unknown" else "failed",root))
    elif not w["launched"]:
        if action=="open":
            db.execute("UPDATE test_windows SET state='closed' WHERE id=?",(root,))
        else:
            db.execute("UPDATE test_windows SET state=?,latest=? WHERE id=?",
                       (w["old_state"],w["parent"],root))
    elif action=="open" or state=="unknown":
        db.execute("UPDATE test_windows SET state='unknown',cleanup_due=1 WHERE id=?",(root,))
    else:
        # Keep the original deadline, but withhold an old URL until reverified.
        db.execute("UPDATE test_windows SET state='unverified' WHERE id=?",(root,))


def purge(router):
    """No checkpoint or private recovery files survive verified cleanup."""
    base = router.root/"private/windows"
    if not base.exists():
        return
    plans.private(base,True)
    for path in base.iterdir():
        row = router.db.execute("SELECT grant_id FROM test_windows WHERE id=? AND state='closed'",
                                (path.name,)).fetchone()
        if row:
            import consent
            plans.private(path,True)
            # Window permits have a separate key. Keep project permissions,
            # credential references and the audit log intact.
            key = consent.window_key(row[0], {"id":path.name})
            with plans.locked(router.root):
                directory = consent.home(router.root)
                prefix = "permit-"+key+"-"
                for permit in directory.glob(prefix+"*.json"):
                    resource = permit.name[len(prefix):-5]
                    consent.remember(router.root,key,resource,False)
            shutil.rmtree(path)


def tick(router):
    """Queue cleanup through normal approval, scope, execution and evidence checks.

    An unavailable Mac cannot guarantee remote deletion on time. On restart
    perform only the outstanding close; never replay deployment or diagnosis.
    """
    import grants
    from router import write
    now = router.clock()
    for w in outstanding(router.db):
        due = w["expires_at"] and w["expires_at"]<=now
        if w["state"] in ("preparing","working","closing"):
            row = router.db.execute("SELECT state,updated,code,source FROM jobs WHERE id=?",(w["latest"],)).fetchone()
            # Expiry starts retirement. It cannot also expire a new request
            # for credentials needed to retire those same resources.
            queued_close = row[2]=="WAITING_CAPACITY" and row[3]=="cell" and not w["launched"]
            stop_work = due and (w["action"]!="close" or queued_close)
            if row[0]=="needs_decision" and (stop_work or later(row[1],w["minutes"])<=now):
                router.change(w["latest"],"expired","EXPIRED","host")
            elif stop_work and row[0]=="accepted":
                router.change(w["latest"],"expired","EXPIRED","host")
            continue
        if not w["cleanup_due"] and not (w["state"] in ("ready","unverified") and due):
            continue
        task = f"delegate:{w['grant']}:inspect:{w['revision']}:close:{w['latest']}"
        # If the grant store is temporarily unreadable, wait for the exact
        # grant to return. Dispatch still checks the generation independently.
        current = grants.active(router.root,router.route).get(w["target"])
        if not current or plans.digest(current)!=w["grant"]:
            continue
        # An expiry or rejection *before claim* leaves the parent unchanged.
        # Distinguish that case from a retry of an executed turn. Otherwise
        # mailbox dedup links every tick to the same unstarted terminal job.
        prior,pending,veto = router.db.execute("""
            SELECT COUNT(*),COUNT(CASE WHEN state IN
                   ('accepted','needs_decision','dispatching','running') THEN 1 END),
                   COUNT(CASE WHEN source='host' AND state='cancelled' THEN 1 END)
            FROM jobs WHERE json_extract(request,'$.task')=? AND json_extract(request,'$.target')=?
            """,(task,w["target"])).fetchone()
        if pending:
            continue
        if veto:
            # A local cancellation before claim is still a deliberate stop.
            # Leave cleanup discoverable for an explicit new close request.
            with router.db:
                router.db.execute("UPDATE test_windows SET state='failed',cleanup_due=0 WHERE id=?",(w["id"],))
            continue
        context = ["Host expiry or interruption. Close only this test window. Verify resource removal and restoration."]
        if prior:
            context.append(f"Prior unclaimed cleanup requests: {prior}.")
        uid = str(uuid.uuid4())
        request = dict(v=2,id=uid,target=w["target"],task=task,created_at=now,expires_at=later(now,60),
                       context=context)
        # Commit the cleanup request before projecting its non-secret envelope.
        if router.accept(request)=="NEW":
            with router.db:
                router.db.execute("UPDATE jobs SET source='host' WHERE id=?",(uid,))
            with contextlib.suppress(OSError,ValueError):
                write(router.root/"out"/(uid+".json"),request)


def dormant_for_upgrade(db, scopes, expected):
    """Read-only check for stranded failed windows. Never treat them as closed."""
    rows = outstanding(db)
    if not expected or len(rows) != expected:
        return False  # Includes an orphaned ledger row or a change since the snapshot.
    for w in rows:
        record = scopes.get(w["target"])
        if (w["state"] != "failed" or w["cleanup_due"] != 0
                or not record or plans.digest(record) != w["grant"] or "window" not in record["config"]):
            return False
        # A failed label alone cannot vouch for the latest turn. Check the
        # opening revision and the recovery parent against the Host's journal.
        if not db.execute("""
                SELECT 1 FROM window_turns t
                JOIN window_turns opening ON opening.job=t.root AND opening.root=t.root AND opening.action='open'
                JOIN source_pins s ON s.job=t.root
                JOIN agent_runs a ON a.job=t.job
                JOIN agent_runs original ON original.job=t.root AND original.grant_id=a.grant_id
                JOIN jobs j ON j.id=t.job
                WHERE t.root=? AND t.job=? AND s.revision=? AND a.grant_id=?
                  AND (j.state IN ('blocked','expired','cancelled','rejected')
                       OR (j.state='completed' AND t.action!='close'))
                """, (w["id"], w["latest"], w["revision"], w["grant"])).fetchone():
            return False
    return True

