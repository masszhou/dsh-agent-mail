"""Private, bounded diagnostics. No raw command, free-form stderr or task text in this ledger."""
import json
import re
import sqlite3

import plans
import trace_events
from trace_sources import Sources

KEEP = 30
BUDGET = 1536 * 1024
EXCEPTIONS = re.compile(rb"(?m)^(SyntaxError|IndentationError|ValueError|TypeError|KeyError|IndexError|"
                        rb"ReferenceError|ModuleNotFoundError|ImportError|AttributeError|FileNotFoundError|"
                        rb"TimeoutError|ConnectionRefusedError|PermissionError|AssertionError|RuntimeError|"
                        rb"ZeroDivisionError|OSError|ConnectionResetError|SSLError|JSONDecodeError):")
FRAMES = re.compile(rb'(?m)^\s{0,8}File "([^"\n]{1,512})", line ([1-9][0-9]{0,5})(?:,|$)')


def setup(db):
    db.execute("""CREATE TABLE IF NOT EXISTS trace_frames(
        job TEXT NOT NULL, seq INTEGER NOT NULL, frame TEXT NOT NULL, digest TEXT NOT NULL,
        PRIMARY KEY(job,seq))""")


def hint(raw, sources):
    """Report a symptom in output without copying exception text or guessing causation."""
    end = raw[-32768:]
    exceptions = list(EXCEPTIONS.finditer(end))
    if not exceptions:
        return None
    last = exceptions[-1]
    result = dict(exception=last[1].decode())
    lines = FRAMES.findall(end[:last.start()])
    if lines:
        result["line"] = int(lines[-1][1])
        if sources:
            for path, number in reversed(lines):
                relative = path.decode("utf-8","replace").removeprefix(str(sources.work)+"/")
                source = sources.lookup(relative)
                if source:
                    result["frame"] = dict(path=source[0], last_seen_sha256=source[1], line=int(number))
                    break
    return result


class Journal:
    """Collect at command completion, in the same commit as the matching command audit."""
    def __init__(self, work, files, private, capture_sources=True):
        self.private = private
        self.sources = Sources(work, files, private) if capture_sources else None
        self.pending = None
        self.remaining = BUDGET
        self.previous = None
        self.pruned = False

    def observe(self, output, ret, elapsed_ms=None, program=""):
        self.pending = None
        if self.remaining <= 0:
            return
        try:
            raw = output if isinstance(output, bytes) else output.encode()
            parsed = trace_events.parse(raw, self.private)
            frame = dict(events=parsed["events"], events_limited=parsed["limited"], rejected=parsed["rejected"])
            if type(elapsed_ms) is int and 0 <= elapsed_ms <= 86400000:
                frame["elapsed_ms"] = elapsed_ms
            if self.sources:
                try:
                    frame["sources"] = self.sources.capture()
                    # A command mentioning a file is a lead, not proof it executed these bytes.
                    refs = []
                    if "\n" not in program and len(program) <= 4096:
                        for name in re.findall(r"[^\s\x22';&|()<>]+",program):
                            ref = self.sources.lookup(name)
                            if ref and ref not in refs and len(refs)<8:
                                refs.append(ref)
                    if refs:
                        frame["references"] = [dict(path=p,last_seen_sha256=h) for p,h in refs]
                except Exception:
                    frame["sources"] = dict(files=[], limited=True)
            if ret and (error := hint(raw, self.sources)):
                frame["hint"] = error
            self.pending = frame
        except Exception:
            # Missing telemetry must never prevent cleanup or replay a side effect.
            self.pending = dict(events=[], events_limited=True, rejected=0)

    def commit(self, db, uid, audit):
        frame, self.pending = self.pending, None
        if frame is None:
            return
        try:
            seq = db.execute("SELECT seq FROM jobs WHERE id=?", (uid,)).fetchone()[0]
            if not self.pruned:
                # One Host executor per mailbox. Never prune the command audit itself.
                db.execute("""DELETE FROM trace_frames WHERE job IN (
                    SELECT job FROM trace_frames WHERE job<>? GROUP BY job
                    ORDER BY max(rowid) DESC LIMIT -1 OFFSET ?)""", (uid, KEEP-1))
                prior = db.execute("SELECT digest FROM trace_frames WHERE job=? ORDER BY seq DESC LIMIT 1",
                                   (uid,)).fetchone()
                self.previous = prior[0] if prior else None
                self.pruned = True
            raw = plans.canonical(frame)
            if len(raw.encode()) > self.remaining:
                raw = plans.canonical(dict(events=[], events_limited=True, rejected=0, exhausted=True))
                self.remaining = 0
            self.remaining -= len(raw.encode())
            digest = plans.digest([uid, seq, *audit, self.previous, raw])
            db.execute("INSERT INTO trace_frames VALUES(?,?,?,?)", (uid, seq, raw, digest))
            self.previous = digest
        except (sqlite3.Error, TypeError, ValueError, RecursionError):
            # The reader pairs every frame against the permanent audit and flags gaps.
            return


def observe(audit, output, ret, elapsed_ms=None, program=""):
    journal = getattr(audit, "journal", None)
    if isinstance(journal, Journal):
        journal.observe(output, ret, elapsed_ms, program)


def resolve(db, prefix):
    if prefix is None:
        row = db.execute("""SELECT id FROM jobs WHERE state IN ('blocked','failed','unknown')
            ORDER BY updated DESC,rowid DESC LIMIT 1""").fetchone()
        if not row:
            raise ValueError("No blocked, failed or uncertain job. Specify an ID.")
        return row[0]
    if not isinstance(prefix, str) or not re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9-]{1,27})?", prefix):
        raise ValueError("Use the job ID or its first eight characters.")
    rows = db.execute("""SELECT id FROM jobs WHERE id LIKE ?
        UNION SELECT job FROM deliveries WHERE id LIKE ? LIMIT 2""", (prefix+"%", prefix+"%")).fetchall()
    if len(rows) != 1:
        raise ValueError("Unknown or ambiguous job. Use a unique ID.")
    return rows[0][0]


def inspect(db, prefix):
    """Read one consistent snapshot; return structured gaps for older jobs and interruptions."""
    uid = resolve(db, prefix)
    state, code = db.execute("SELECT state,code FROM jobs WHERE id=?", (uid,)).fetchone()
    tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    pin = db.execute("SELECT revision FROM source_pins WHERE job=?", (uid,)).fetchone() if "source_pins" in tables else None
    phases = [dict(seq=s, code=c, at=t) for s,c,t in db.execute(
        "SELECT seq,code,stamp FROM events WHERE job=? ORDER BY seq", (uid,)) if c!="HOST_CLI_WORKING"]
    audit = db.execute("""SELECT seq,action,program_digest,exit,output_digest,verified
        FROM agent_checks WHERE job=? ORDER BY seq""", (uid,)).fetchall() if "agent_checks" in tables else []
    frames = {s:(raw,d) for s,raw,d in db.execute(
        "SELECT seq,frame,digest FROM trace_frames WHERE job=?", (uid,))} if "trace_frames" in tables else {}
    stamps = dict(db.execute("SELECT seq,stamp FROM events WHERE job=?", (uid,)))
    dispatches = [x["seq"] for x in phases if x["code"] == "DISPATCHING"]
    previous = None
    steps = []
    attempts = {}
    matched = 0
    versions = {}
    for i, (seq,*fields) in enumerate(audit,1):
        action, program, ret, output, verified = fields
        attempt = sum(seq >= start for start in dispatches) or 1
        group = attempts.setdefault(attempt, [])
        item = dict(step=i, attempt=attempt, turn_step=len(group)+1,
                    seq=seq, at=stamps.get(seq), action=action, program_sha256=program,
                    output_sha256=output, exit=ret, verified=bool(verified))
        if seq in frames:
            raw, digest = frames.pop(seq)
            if plans.digest([uid, seq, *fields, previous, raw]) != digest:
                raise ValueError("Diagnostic chain mismatch. Evidence cannot be trusted.")
            item.update(json.loads(raw))
            matched += 1
            previous = digest
        else:
            item["unavailable"] = True
        for file in item.get("sources",{}).get("files",[]):
            versions[attempt,file["path"],file["sha256"]] = i
        for ref in item.get("references",[]):
            ref["observed_step"] = versions.get((attempt,ref["path"],ref["last_seen_sha256"]))
        steps.append(item)
        group.append(item)
    if frames:
        raise ValueError("Orphan diagnostic frame. Evidence cannot be trusted.")
    gaps = sum(1 for s in steps if s.get("rejected") or s.get("events_limited") or s.get("unavailable"))
    trace = "unavailable" if not matched else "partial" if gaps else "matched"
    findings = [dict(f,attempt=attempt) for attempt, group in attempts.items()
                for f in trace_events.analyze(group)]
    return dict(job=uid, state=state, code=code, revision=pin[0] if pin else None, phases=phases,
                chain=trace, matched=matched, commands=len(steps), steps=steps, findings=findings,
                missing_or_limited=gaps, nonzero=[s["step"] for s in steps if s["exit"]])


def display(result, step=None, op=None, as_json=False):
    """An observation is not a trusted instruction, even when its digest matches."""
    steps = result["steps"]
    if step is not None:
        if not 1 <= step <= len(steps):
            raise ValueError("No matching step.")
        steps = [steps[step-1]]
    if op is not None:
        steps = [s for s in steps if any(e["op"]==op for e in s.get("events", []))]
        if not steps:
            raise ValueError("No matching operation.")
    findings = [f for f in result["findings"] if (op is None or f["op"] == op)
                and (step is None or any(e["step"] == step for e in f["evidence"]))]
    if as_json:
        print(plans.canonical(dict(result, steps=steps, findings=findings)))
        return
    print(result["job"], result["state"], result["code"])
    print("Diagnostic chain:",result["chain"],str(result["matched"])+"/"+str(result["commands"]),
          "| nonzero steps:",", ".join(map(str,result["nonzero"])) or "none")
    if result["revision"]:
        print("Revision:",result["revision"])
    if result["missing_or_limited"]:
        print("Missing, rejected or incomplete telemetry at", result["missing_or_limited"], "step(s).")
    if not findings:
        print("No failing operation with trace evidence in this selection. Origin unconfirmed.")
    for finding in findings:
        print("Attempt",finding["attempt"],"operation",finding["op"],"|",finding["finding"],"|",finding["source"] or "origin unconfirmed",
              finding["reason"] or "", "| task-reported, not independently verified")
        for event in finding["evidence"]:
            print("  Step",event["step"],event["layer"],event["phase"],event.get("status",""),
                  event.get("reason",""), "line "+str(event["line"]) if "line" in event else "")
    if step is None and op is None:
        steps = [s for s in steps if s["exit"] or s.get("sources",{}).get("files") or s.get("sources",{}).get("limited")]
    for item in steps:
        files = item.get("sources",{})
        print("Step",item["step"],"| attempt",item["attempt"],"report step",item["turn_step"],
              "|",item["at"],"| exit",item["exit"],
              "| "+str(item["elapsed_ms"])+" ms" if "elapsed_ms" in item else "",
              "| output hint "+plans.canonical(item["hint"]) if "hint" in item else "",
              "| source capture limited" if files.get("limited") else "")
        for ref in item.get("references",[]):
            print("  Mentions",ref["path"],"| last observed at step",ref["observed_step"] or "unknown")
        for change in files.get("files",[]):
            print("  Structural diff",change["path"],change["sha256"][:12],
                  "(truncated)" if change["truncated"] else "")
            if step is not None:
                print(change["diff"])
    if step is None:
        print("Inspect locally with --step N or --json. No task was run.")
