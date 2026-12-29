"""Local, single-user Mac UI. One JSON request on stdin, one response. No shell dispatch."""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import time

sys.path.insert(0,str(Path(__file__).resolve().parent.parent/"host"))
from check import decode, read_file
from diagnostics import lock_state
from history import open_database
import codex_settings
import consent, delegation, grants, mail, plans, windows, workflow
from router import UUID

def require(test):
    if not test:
        raise ValueError("Invalid input")


def controls_dir():
    # Only use sibling launchers in an explicitly managed, private service directory.
    bundle=Path(__file__).resolve().parents[3]
    directory=bundle.parent
    if bundle.name=="Agent Mail.app" and (directory/".managed/control.py").is_file():
        plans.private(directory,True)
        return directory
    return None


def plain(value, limit=4096):
    if not isinstance(value, str):
        return ""
    return "".join(c if c.isprintable() or c=="\n" else " " for c in value)[:limit]


def job_summary(row, projects):
    req = json.loads(row["request"])
    target = req['target']
    text = req['task']
    if text.startswith(('delegate:', 'respond:')):
        text = next(iter(req['context']), '')
    result = row['result'] or ''
    try:
        info=json.loads(result)
    except ValueError:
        info={}
    if not isinstance(info,dict):
        info={}
    binding=delegation.reserved(req["task"])
    project=info.get("project")
    if not isinstance(project,str):
        project=projects.get((target,binding[1]),"") if binding else ""
    return dict(id=row['id'],target=target,project=project,goal=plain(text),
                state=row['state'],code=row['code'],updated=row['updated'],seq=row['seq'],
                summary=plain(info.get('summary',result if not info else ''),1500),
                revision=row['revision'] or '',steps=row['steps'],errors=row['errors'],
                started=row['started'] or row['updated'],trace=plain(info.get('trace')),
                report=bool(info.get('report')),delivery=bool(info.get('returned')))


def snapshot(root):
    route=mail.route_for(root)
    records=grants.records(root,route)
    items=[]
    for target,r in sorted(records.items()):
        c=r['config']
        item=grants.public(r)
        item.update(brief=plain(c.get('brief')),managed="preview_driver" in c,
                    window_brief=c.get("window_brief"),window_only=c.get("window_only",[]),
                    window_tools=c.get("window_tools"),window_checks=c.get("window_checks",[]),
                    window_witnesses=c.get("window_witnesses",[]),
                    repository=c.get("repository",""),tracking=c.get("tracking",""),
                    domain=c.get("preview_domain",""),window=c.get("window"),review="legacy",remember=False,bindings=[])
        if "desktop" in c:
            item.update(consent.public(root,target,item['id']))
        items.append(item)
    jobs=[]
    active=[]
    projects={(r["target"],r["id"]):r["project"] for r in items}
    db=open_database(root,UUID,readonly=True)
    if db:
        with contextlib.closing(db):
            db.row_factory=sqlite3.Row
            db.execute("PRAGMA query_only=ON")
            db.execute("BEGIN")
            pinned=set()
            for w in windows.outstanding(db):
                active.append({k:w[k] for k in ("id","target","state","latest","expires_at","hard_end","grant","revision")})
                active[-1]["elevated"]=windows.scope_choice(db,w,w["latest"] if w["state"]=="closing" else None)
                if w["state"]=="failed":
                    review=consent.release_review(root,db,w,records.get(w["target"]))
                    if review:
                        active[-1]["releasable"]=review
                        pinned.add(w["latest"])
                for item in items:
                    if item["id"]==w["grant"] and item["window"] is not None:
                        key=consent.window_key(item["id"],w)
                        item["window_task"]=consent.remember(root,key,"task")
                        for binding in item["bindings"]:
                            binding["window_tool"]=consent.remember(root,key,"cli-"+binding["alias"])
            tables={row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            revision="(SELECT revision FROM source_pins WHERE job=j.id)" if "source_pins" in tables else "NULL"
            checks="(SELECT COUNT(*) FROM agent_checks WHERE job=j.id{})"
            count=checks.format("") if "agent_checks" in tables else "0"
            errors=checks.format(" AND exit<>0") if "agent_checks" in tables else "0"
            for row in db.execute(f"""SELECT j.*,{revision} revision,
                (SELECT stamp FROM events WHERE job=j.id ORDER BY seq LIMIT 1) started,
                {count} steps,{errors} errors FROM jobs AS j
                ORDER BY CASE WHEN j.state IN ('running','dispatching','accepted','needs_decision') THEN 0 ELSE 1 END,
                j.updated DESC, j.rowid DESC"""):
                if len(jobs)>=300 and row["state"] not in ("running","dispatching","accepted","needs_decision"):
                    if not pinned:
                        break
                    if row["id"] not in pinned:
                        continue
                pinned.discard(row["id"])
                jobs.append(job_summary(row,projects))
    waiting=[]
    if (root/"private/desktop").is_dir():
        waiting=consent.pending(root)
        if not getattr(consent,'OPEN_TOOL_SELECTION',False):
            for item in waiting:
                item.pop('allow_tools',None)
    version=root/"bin/.version"
    settings=codex_settings.load(root)
    settings["local"]=codex_settings.local()
    settings["defaults"]=dict(codex_settings.DEFAULT,hourly=route['hourly_limit'])
    return dict(codex=settings,online=lock_state(root)=="held",jobs=jobs,grants=items,pending=waiting,windows=active,
                cleanup=len(list((root/"private/desktop").glob("delete-*.json"))),
                version=version.read_text().strip() if version.is_file() else "local",
                integrated=(root/"bin/consent.py").is_file() or root!=mail.DEFAULT)


def detail(root, uid):
    require(re.fullmatch(UUID,uid))
    with contextlib.closing(open_database(root,UUID,readonly=True)) as db:
        db.execute("PRAGMA query_only=ON")
        row=db.execute("SELECT request,result FROM jobs WHERE id=?",(uid,)).fetchone()
        require(row)
        events=[dict(stamp=a,code=b) for a,b in db.execute(
            "SELECT stamp,code FROM events WHERE job=? ORDER BY seq",(uid,))]
        req=json.loads(row[0])
        context=req.get('context',[])
        grant_id=None
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='agent_runs'").fetchone():
            run=db.execute("SELECT grant_id FROM agent_runs WHERE job=?",(uid,)).fetchone()
            if run and re.fullmatch(r"[a-f0-9]{64}",run[0]):
                grant_id=run[0]
        if req['task'].startswith(('delegate:','respond:')):
            context=context[1:]
        steps=[]
        deployment=[]
        attachment=None
        info={}
        if row[1]:
            with contextlib.suppress(ValueError):
                data=json.loads(row[1])
                if isinstance(data,dict):
                    info=data
        if info.get('report'):
            raw=read_file(root/"in"/("report-"+uid+".json"),8*1024*1024)
            require(hashlib.sha256(raw).hexdigest()==info['report'])
            data=decode(raw)
            require(data['job']==uid)
            steps=[dict(action=plain(s.get('action')),program=plain(s.get('program'),12000),
                        output=plain(s.get('output'),12000),exit=s['exit'],digest=s['program_sha256'])
                   for s in data.get("steps",[])]
            partial=data.get("partial") is True
            checksum=data.get('partial_returned') if partial else info.get('returned')
            if checksum:
                attachment=dict(partial=partial,verified=False,files=[],digest=checksum)
                with contextlib.suppress(ValueError,OSError,TypeError):
                    body=read_file(root/"in"/("delivery-"+uid+".json"),4*1024*1024)
                    require(hashlib.sha256(body).hexdigest()==checksum)
                    files=decode(body)
                    require(isinstance(files,dict) and 0<len(files)<=32)
                    require(all(isinstance(value,str) for value in files.values()))
                    attachment.update(verified=True,files=[dict(name=plain(k,240),size=len(v.encode()),
                        preview=plain(v,4000)) for k,v in files.items()])
            dep=data.get('deployment') or {}
            for key in ('remote','status','tls_verified','removed','withdrawn_status','post_delete_statuses','ports_closed'):
                if key in dep:
                    deployment.append(key+" = "+json.dumps(dep[key]))
            if isinstance(dep.get("window"),dict):
                for key in ("id","action","expires_at"):
                    deployment.append("window."+key+" = "+json.dumps(dep["window"].get(key)))
        if (root/"private/desktop").is_dir():
            for entry in consent.history(root,uid):
                position=len(events)
                if entry["code"].startswith("TASK_"):
                    position=next((i for i,e in enumerate(events) if e["stamp"]==entry["stamp"]
                                   and e["code"] in ("DISPATCHING","APPROVAL_DENIED")),position)
                events.insert(position,entry)
            events.sort(key=lambda e:e['stamp'])
        facts={}
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='codex_usage'").fetchone():
            usage=db.execute("SELECT facts FROM codex_usage WHERE job=?",(uid,)).fetchone()
            if usage:
                facts=json.loads(usage[0])
        w=windows.lookup(db,uid)
        elevated=windows.scope_choice(db,w,uid) if w and w["grant"]==grant_id else None
        return dict(codex=facts,attachment=attachment,id=uid,grant_id=grant_id,window_elevated=elevated,events=events,steps=steps,
                    released_unverified=bool(w and w["state"]=="released_unverified"),
                    context=[plain(s) for s in context],deployment=deployment)


def dispatch(root, request):
    cmd=request["action"]
    if {"window_tools","window_checks","window_witnesses"}.intersection(request):
        require(getattr(consent,"SCOPE_REVIEW",False))
    if {"activate_window","window_brief","window_only"}.intersection(request):
        require(getattr(consent,"WINDOW_AUTHORITY",False))
    if cmd=="answer" and "tools" in request:
        require(getattr(consent,"OPEN_TOOL_SELECTION",False))
    if cmd=="snapshot":
        return snapshot(root)
    if cmd=="detail":
        return detail(root,request["id"])
    if cmd=="release_unverified":
        require(root!=mail.DEFAULT or (root/"bin/consent.py").is_file())
        return consent.release_unverified(root,request,mail.route_for(root))
    if cmd=="models":
        import appserver
        return dict(models=appserver.models(mail.route_for(root)["binary"]))
    if cmd=="preferences":
        require(root!=mail.DEFAULT or (root/"bin/codex_settings.py").is_file())
        return codex_settings.save(root,mail.route_for(root),request)
    if cmd=="locate":
        import vault
        name=request["name"]
        require(vault.ALIAS.fullmatch(name))
        path=shutil.which(name,path=vault.PATH)
        if not path:
            raise consent.Error("CLI_NOT_FOUND")
        return dict(path=path)
    if cmd=="check_op":
        import vault
        require(request.get("confirm") is True)
        if not vault.check_op(request["reference"],request.get("expected")):
            raise consent.Error("OP_FAILED")
        return {}
    if cmd in ("start","stop"):
        require(root==mail.DEFAULT)
        if cmd=="stop":
            with contextlib.closing(open_database(root,UUID,readonly=True)) as db:
                require(db and not db.execute("SELECT 1 FROM jobs WHERE state IN "
                                              "('running','dispatching','accepted') LIMIT 1").fetchone())
        controls=controls_dir()
        launcher=controls/(cmd+".command") if controls else None
        if launcher and launcher.is_file():
            require(launcher.resolve()==launcher and launcher.stat().st_uid==os.getuid()
                    and not launcher.stat().st_mode & 0o022)
            command=[str(launcher)]
        else:
            command=[sys.executable,"-EsB",str(root/"bin/mail.py"),"--root",str(root),cmd]
        p=subprocess.run(command,cwd=root,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL,timeout=60)
        require(p.returncode==0)
        return {}
    if cmd in ("resolve","cancel"):
        require(re.fullmatch(UUID,request["id"]) and type(request['seq']) is int)
        with contextlib.closing(mail.connect(root)) as db:
            if cmd=="cancel":
                require(request.get("confirm") is True)
                with db:
                    changed=db.execute("""INSERT OR IGNORE INTO cancel SELECT id FROM jobs
                        WHERE id=? AND seq=? AND (state IN ('accepted','dispatching','running')
                        OR code IN ('CELL_CHECK_REQUIRED','CELL_INPUT_REQUIRED')
                        OR (state='needs_decision' AND code IN ('HOST_AUTH_REQUIRED','ROADMAP_REQUIRED')))""",
                        (request["id"],request["seq"])).rowcount
                    require(changed==1)
                return {}
            pause=db.execute("SELECT j.code,a.job FROM jobs j LEFT JOIN agent_runs a ON a.job=j.id "
                             "WHERE j.id=? AND j.seq=?",(request["id"],request["seq"])).fetchone()
            require(pause)
            if pause[0]=="ROADMAP_REQUIRED" and pause[1]:
                require(isinstance(request.get("choice"),str) and request["choice"].strip())
            workflow.resolve(db,request['id'],request['seq'],request.get('choice') or None)
        return {}
    require(root!=mail.DEFAULT or (root/"bin/consent.py").is_file())
    return consent.command(root,request,mail.route_for(root))


if __name__=="__main__":
    os.umask(0o077)
    try:
        where=Path(sys.argv[1])
        require(where.resolve(strict=True)==where and where.is_absolute())
        plans.private(where,True)
        plans.private(where/"private",True)
        raw=sys.stdin.buffer.read(131073)
        require(len(raw)<=131072)
        req=decode(raw)
        print(json.dumps(dispatch(where,req),ensure_ascii=False))
    except Exception as exc:
        # Never put arguments, credential details, command text or stderr in the UI protocol.
        print(json.dumps({"failure":getattr(exc,"safe_code","UNAVAILABLE")}))
        sys.exit(1)
