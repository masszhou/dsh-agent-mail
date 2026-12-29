"""Host-only approvals. Neither a Cell message nor an agent response is a grant."""
import contextlib
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import select
import sqlite3
import stat
import tempfile
import time

from check import decode, read_file, Uncertain
import grants
import codex_settings
import plans
import vault
from policy import INVALID, TARGET

KEY = re.compile(r"[a-f0-9]{64}")
JOB = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")
OPEN_TOOL_SELECTION = True
WINDOW_AUTHORITY = True
SCOPE_REVIEW = True
OP_REMEDY = {
    "OP_CLI": "Host 无法启动 op。请检查 1Password CLI 和指定启动器的路径及文件权限。",
    "OP_ACCOUNT": "请检查 Mac 钥匙串是否解锁、服务账号令牌是否有效，以及它能否访问下方保险库。无需修改业务密码。",
    "OP_UNLOCK": "请打开并解锁 1Password，确认已登录并允许 CLI 访问。",
    "OP_FIELD": "指定字段不可用。请在 1Password 中检查保险库、条目名称和字段，补齐或更新有效内容。",
    "OP_TIMEOUT": "1Password CLI 读取超时。请检查 Mac 有没有待确认的系统访问提示，核对来源及 1Password 连接后继续。超时不能说明密码有误。",
    "OP_UNAVAILABLE": "暂时无法读取字段。请核对 1Password 的 CLI 集成、访问权限和连接。",
    "OP_REJECTED": "工具返回了凭证拒绝信息。请核对下方条目的账号与目标是否匹配，必要时在 1Password 中更新字段。",
}
SENSITIVE = re.compile(r"(?i)-----BEGIN |op://|://[^\s/:]+:[^\s@]+@|"
                       r"\b(?:token|secret|password|authorization|cookie|api[-_]?key|"
                       r"(?:[a-z0-9]+[_-])+(?:secret|token|key|password))['\"]?\s*[:=]\s*\S|"
                       r"\bbearer\s+\S{8,}|(?:gh[pousr]_|github_pat_|sk[-_]|sbp_|eyJ)[\w.-]{8,}")


class Error(ValueError):
    def __init__(self, code="INVALID"):
        self.safe_code = code
        super().__init__(code)


def require(ok, code="INVALID"):
    if not ok:
        raise Error(code)


def stamp():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00","Z")


def home(root):
    folder = root/"private/desktop"
    plans.private(root/"private", True)
    folder.mkdir(exist_ok=True,mode=0o700)
    plans.private(folder,True)
    return folder


def read(path):
    plans.private(path)
    return decode(read_file(path,131072))


def put(path, data):
    raw = plans.canonical(data).encode()
    require(len(raw)<=131072)
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as f:
        try:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
            f.close()
            os.replace(f.name,path)
            plans.sync(path.parent)
        finally:
            Path(f.name).unlink(missing_ok=True)


def check_options(settings):
    require(isinstance(settings,dict) and set(settings)=={"review","mcp","bindings"})
    require(settings["review"] in ("ask","auto") and type(settings["mcp"]) is bool)
    bindings = settings["bindings"]
    require(isinstance(bindings,list) and len(bindings)<=12)
    aliases = set()
    for b in bindings:
        require(isinstance(b,dict) and set(b)=={"alias","source","reference","variable","executable","identity"})
        require(all(isinstance(v,str) for v in b.values()) and KEY.fullmatch(b["identity"]))
        require(vault.ALIAS.fullmatch(b["alias"]) and b["alias"] not in aliases)
        require(b["source"] in ("op","login","keychain","once"))
        aliases.add(b["alias"])


def identity(path):
    info=Path(path).stat()
    return plans.digest([info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns])


def unpin(binding):
    return {k:v for k,v in binding.items() if k!="identity"}


def remember(root, grant, resource, mode=None):
    require(KEY.fullmatch(grant) and (resource=="task" or re.fullmatch(r"cli-[a-z][a-z0-9_-]{0,47}",resource)))
    path=home(root)/("permit-"+grant+"-"+resource+".json")
    if mode is True:
        put(path,dict(grant=grant,resource=resource,approved=stamp()))
    elif mode is False:
        path.unlink(missing_ok=True)
    try:
        entry=read(path)
    except FileNotFoundError:
        return False
    return entry["grant"]==grant and entry["resource"]==resource


def window_scope(db,uid,target,grant,now):
    """Only Host-owned state qualifies a job for reuse of window permissions."""
    import windows
    row=windows.lookup(db,uid)
    if not row:
        return None
    close=row["action"]=="close"
    expires=row.get("expires_at")
    require(JOB.fullmatch(row["id"]) and row["target"]==target and row["grant"]==grant
            and row["latest"]==uid and row["action"] in ("open","continue","extend","close")
            and row["state"]==("closing" if close else "preparing" if row["action"]=="open" else "working")
            and (close or (expires>now if expires else row["state"]=="preparing")),"STALE")
    return {k:row.get(k) for k in ("id","action","expires_at","hard_end","minutes","max_minutes")}


def window_key(grant,scope):
    return plans.digest(["window",grant,scope["id"]])


def expiry(scope,limit):
    if scope and scope["action"]!="close" and scope.get("expires_at"):
        return min(scope["expires_at"],limit)
    return limit


def public(root,target,token):
    require(re.fullmatch(TARGET,target))
    record=read(root/"private/grants"/(target+".json"))
    require(plans.digest(record)==token,"STALE")
    desktop=record["config"].get("desktop")
    if desktop is None:
        return {}
    check_options(desktop)
    bindings=[]
    for b in desktop["bindings"]:
        value=unpin(b)
        if value["source"]=="keychain":
            value["reference"]=""
        value["trusted"]=(b["alias"] not in record["config"].get("window_only",())
                          and remember(root,token,"cli-"+b["alias"]))
        bindings.append(value)
    return dict(review=desktop["review"],mcp=desktop["mcp"],bindings=bindings,
                remember=remember(root,token,"task"))


def audit(root,uid,code,**fields):
    require(JOB.fullmatch(uid))
    path=home(root)/("log-"+uid+".jsonl")
    fd=os.open(path,os.O_WRONLY|os.O_APPEND|os.O_CREAT|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"ab") as f:
        plans.private(path)
        f.write((plans.canonical(dict(stamp=stamp(),code=code,**fields))+"\n").encode())
        f.flush()
        os.fsync(f.fileno())


def history(root,uid):
    require(JOB.fullmatch(uid))
    path=home(root)/("log-"+uid+".jsonl")
    if not path.exists():
        return []
    plans.private(path)
    rows=[]
    for line in read_file(path,4*1024*1024).splitlines():
        row=json.loads(line)
        entry=dict(stamp=row["stamp"],code=row["code"])
        if row["code"] in ("TASK_WINDOW_TOOLS","WINDOW_PERMIT","WINDOW_RECOVERY_APPROVED") and isinstance(row.get("resources"),list):
            aliases=[s[4:] for s in row["resources"] if isinstance(s,str)
                     and s.startswith("cli-") and vault.ALIAS.fullmatch(s[4:])]
            if aliases:
                entry["permitted_tools"]=aliases
        rows.append(entry)
    return rows


def interrupted_open_review(root,db,w,record,rows,audit_rows):
    """A stopped, never handed-over attempt may need an owner decision.

    A cancelled call is not proof of no effects. Require independent checks
    after the last interruption and retain the original failed evidence.
    """
    config=record["config"]
    checks=set(config.get("window_checks",()))
    witnesses=set(config.get("window_witnesses",()))
    if not checks or not witnesses or rows[0][6]!="RECONCILED" or rows[-1][6]!="AGENT_INCOMPLETE":
        return None
    audits=[]
    last={}
    observed=set()
    for row in rows:
        job=row[0]
        events=audit_rows(job)
        audits.append(events)
        calls=[e for e in events if e["code"].startswith("CLI ")]
        if row[6]=="RECONCILED":
            # Only a local stopped-worker assertion can settle an interrupted
            # execution. Never use a later 404 as a substitute.
            if not db.execute("SELECT 1 FROM events WHERE job=? AND state='unknown'",(job,)).fetchone():
                return None
            if any(e.get("result")!="CANCELLED" or e.get("exit") is not None for e in calls):
                return None
            last.clear()
            observed.clear()
        else:
            for e in calls:
                if e.get("result") not in ("OK","CLI_FAILED") or type(e.get("exit")) is not int:
                    return None
                last[e["alias"]]=e
                if e["result"]=="OK" and e["exit"]==0:
                    observed.add(e["alias"])
    activation=[e for e in audits[0] if e["code"]=="WINDOW_SCOPE_ENABLED"]
    if (len(activation)!=1 or activation[0].get("grant")!=w["grant"] or
            activation[0].get("revision")!=w["revision"] or activation[0].get("window")!=w["id"]):
        return None
    if not witnesses.issubset(observed):
        return None
    for alias in checks:
        e=last.get(alias,{})
        if e.get("status_check") is not True or e.get("verified") is not True or e.get("exit")!=0:
            return None
    return plans.digest(["interrupted",w,[list(r) for r in rows],audits])


def release_review(root,db,w,record):
    """Offer an explicit owner decision, never a successful cleanup receipt."""
    import windows
    try:
        if (not record or w["grant"]!=plans.digest(record) or w["state"]!="failed"
                or w["cleanup_due"]!=0 or w["action"]!="close" or w["launched"]!=1
                or any(w[k] is not None for k in ("expires_at","hard_end","proof"))
                or not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='window_releases'").fetchone()):
            return None
        elevated=windows.scope_choice(db,w)
        if elevated is None or (not elevated and not windows.recovery_choice(db,w,w["latest"])):
            return None
        uid=w["latest"]
        rows=db.execute("""SELECT t.job,t.action,t.old_state,t.evidence,t.proposed,
                                  j.state,j.code,j.result,a.grant_id,s.revision
                           FROM window_turns t LEFT JOIN jobs j ON j.id=t.job
                           LEFT JOIN agent_runs a ON a.job=t.job LEFT JOIN source_pins s ON s.job=t.job
                           WHERE t.root=? ORDER BY t.rowid""",(w["id"],)).fetchall()
        if not rows or rows[0][0]!=w["id"] or rows[-1][0]!=uid:
            return None
        for job,action,prior,evidence,proposed,state,code,result,grant,rev in rows:
            if (action!=("open" if job==w["id"] else "close") or prior not in (None,"unknown","failed")
                    or evidence is not None or proposed is not None or grant!=w["grant"] or rev!=w["revision"]):
                return None
            require(JOB.fullmatch(job))
            if elevated and state=="cancelled" and code=="RECONCILED" and result is None:
                continue
            if state!="blocked" or code!="AGENT_INCOMPLETE":
                return None
            report=read_file(root/"in"/("report-"+job+".json"),8*1024*1024)
            if hashlib.sha256(report).hexdigest()!=json.loads(result)["report"]:
                return None
            doc=decode(report)
            if (doc["job"]!=job or doc["revision"]!=rev or doc["grant"]!=grant
                    or doc.get("partial") is not True or doc.get("deployment")):
                return None
            if "partial_returned" in doc:
                attachment=read_file(root/"in"/("delivery-"+job+".json"),4*1024*1024)
                if hashlib.sha256(attachment).hexdigest()!=doc["partial_returned"]:
                    return None
        def audit_rows(job):
            require(JOB.fullmatch(job))
            log=root/"private/desktop"/("log-"+job+".jsonl")
            plans.private(log)
            return [json.loads(line) for line in read_file(log,4*1024*1024).splitlines()]
        if elevated:
            return interrupted_open_review(root,db,w,record,rows,audit_rows)
        opening=audit_rows(w["id"])
        if ([x["code"] for x in opening]!=["WINDOW_SCOPE_DEFAULT","TASK_WINDOW"]
                or opening[0]["window"]!=w["id"] or any(x["grant"]!=w["grant"] for x in opening)):
            return None
        events=audit_rows(uid)
        approvals=[x for x in events if x["code"]=="WINDOW_RECOVERY_APPROVED"]
        if (len(approvals)!=1 or approvals[0]["window"]!=w["id"] or approvals[0]["grant"]!=w["grant"]
                or approvals[0]["revision"]!=w["revision"]):
            return None
        last={x["alias"]:x for x in events if x["code"].startswith("CLI ")}
        config=record["config"]
        checks=set(config.get("window_checks",()))
        if approvals[0].get("recovery_digest"):
            pin=db.execute("SELECT digest FROM window_recovery_pins WHERE job=?",(uid,)).fetchone()
            offer=recovery_offer(root,config,w["grant"],w["id"])
            if not pin or not offer or pin[0]!=plans.digest(offer) or pin[0]!=approvals[0]["recovery_digest"]:
                return None
            checks.update(b["alias"] for b in offer["bindings"])
        verified={name for name,x in last.items() if x.get("status_check") is True and
                  x.get("verified") is True and x.get("result")=="OK" and x.get("exit")==0}
        if not checks or not checks.issubset(verified):
            return None
        return plans.digest([w,[list(r) for r in rows],opening,events])
    except (ValueError,OSError,KeyError,TypeError,AttributeError,sqlite3.Error,Uncertain,vault.Unavailable):
        return None


def release_unverified(root,request,route):
    """Free only the slot. Keep all failed jobs, recovery files, permissions and evidence."""
    from history import open_database
    from router import UUID
    import windows
    require(set(request)=={"action","id","latest","target","revision","grant","review","confirm"}
            and request["action"]=="release_unverified" and request["confirm"] is True
            and plans.match(UUID,request["latest"]) and plans.match(KEY.pattern,request["review"]),"STALE")
    with plans.locked(root),contextlib.closing(open_database(root,UUID)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        w=windows.lookup(db,request["latest"])
        require(w and all(request[k]==w[k] for k in ("id","latest","target","revision","grant")),"STALE")
        record=grants.records(root,route).get(w["target"])
        require(release_review(root,db,w,record)==request["review"],"STALE")
        db.execute("INSERT INTO window_releases VALUES(?,?,?,?,?,?,?)",
                   (w["id"],w["latest"],w["grant"],w["revision"],w["target"],request["review"],stamp()))
        require(db.execute("""UPDATE test_windows SET state='released_unverified'
                              WHERE id=? AND latest=? AND state='failed' AND cleanup_due=0""",
                           (w["id"],w["latest"])).rowcount==1,"STALE")
    return {}


def task_key(uid):
    require(JOB.fullmatch(uid))
    return hashlib.sha256(("task:"+uid).encode()).hexdigest()


def packet(uid, grant, target, kind, title, body, expires, choices, *, alias=""):
    require(JOB.fullmatch(uid) and KEY.fullmatch(grant))
    key=task_key(uid) if kind=="task" else secrets.token_hex(32)
    return dict(id=key,nonce=secrets.token_hex(24),job=uid,target=target,grant=grant,
                kind=kind,title=title,body=body,expires=expires,choices=choices,alias=alias)


def pending(root):
    result=[]
    folder=home(root)
    for item in pending_all(root):
        if (item['expires']>stamp()
                and not (folder/("reply-"+item['id']+".json")).exists()):
            result.append(item)
    return sorted(result,key=lambda r:r['expires'])


def required_tools(config):
    return config.get("window_tools",config.get("window_only",[]))


def recovery_offer(root,config,token,window_id):
    """Local replacement status readers. Never change a retained grant or copy secrets."""
    directory=root/"private/recovery-tools"
    if not os.path.lexists(directory):
        return None
    plans.private(directory,True)
    path=directory/(config["target"]+".json")
    if not os.path.lexists(path):
        return None
    row=read(path)
    require(isinstance(row,dict) and set(row)=={"grant","window","note","bindings"},"STALE")
    if row["grant"]!=token or row["window"]!=window_id:
        return None
    note=row["note"]
    require(isinstance(note,str) and note.strip() and len(note.encode())<=2048 and
            not INVALID.search(note) and not SENSITIVE.search(note),"STALE")
    check_options(dict(config["desktop"],bindings=row["bindings"]))
    original={b["alias"]:b for b in config["desktop"]["bindings"]}
    require(row["bindings"],"STALE")
    for b in row["bindings"]:
        name=b["alias"]
        require(name in required_tools(config) and original[name]["source"]==b["source"]=="login"
                and not b["variable"] and not b["reference"] and vault.validate(unpin(b))==unpin(b)
                and identity(b["executable"])==b["identity"],"STALE")
    return row


def recovery_review(offer):
    return dict(digest=plans.digest(offer),note=offer["note"],
                readers={b["alias"]:b["executable"] for b in offer["bindings"]})


def _selection(item, reply, config):
    """Validate the entire Host offer. The client cannot compose a different grant."""
    scope=item.get("window")
    review=item.get("scope_review")
    supplemental=item.get("recovery_review")
    if supplemental is not None:
        require(review=="recovery" and isinstance(supplemental,dict)
                and plans.match(KEY.pattern,supplemental.get("digest")),"STALE")
    if "recovery_digest" in reply:
        require(supplemental is not None and reply.get("choice")=="window","STALE")
    if review or (config and "window_brief" in config and item.get("allow_tools")):
        require(review in ("open","recovery") and config and "window_brief" in config
                and "window" in config and isinstance(scope,dict)
                and item.get("choices")==["deny","window"] and item["kind"]=="task" and not item["alias"]
                and item.get("allow_tools") is True and item["id"]==task_key(item["job"])
                and ((review=="open" and scope.get("action")=="open" and scope.get("id")==item["job"])
                     or (review=="recovery" and scope.get("action")=="close" and scope.get("id")!=item["job"]))
                and item.get("required_tools")==required_tools(config),"STALE")
        if reply.get("choice")=="deny":
            require(not {"activate_window","tools","confirm"}.intersection(reply),"STALE")
            return {}
        tools=reply.get("tools",[])
        require(reply.get("choice")=="window" and reply.get("confirm") is True
                and reply.get("activate_window") is True and isinstance(tools,list)
                and len(tools)==len(item["required_tools"]) and all(isinstance(a,str) for a in tools)
                and set(tools)==set(item["required_tools"]),"STALE")
        approved=dict(confirm=True,activate_window=True)
        if supplemental is not None:
            require(reply.get("recovery_digest")==supplemental["digest"],"STALE")
            approved["recovery_digest"]=supplemental["digest"]
        if "tools" in reply:
            approved["tools"]=tools
        return approved
    require("activate_window" not in reply,"STALE")
    if "tools" not in reply and "activate_window" not in reply:
        require("confirm" not in reply,"STALE")
        return {}
    require(reply.get("confirm") is True and reply.get("choice")=="window"
            and item.get("allow_tools") is True and item["kind"]=="task" and not item["alias"]
            and isinstance(scope,dict) and scope.get("action")=="open" and scope.get("id")==item["job"]
            and item["id"]==task_key(item["job"]) and config and "window" in config,"STALE")
    selected=dict(confirm=True)
    if "tools" not in reply:
        return selected
    tools=reply["tools"]
    allowed={b["alias"] for b in config["desktop"]["bindings"]}
    if not selected.get("activate_window"):
        allowed.difference_update(config.get("window_only",()))
    require(isinstance(tools,list) and tools and all(isinstance(a,str) and a in allowed for a in tools)
            and len(tools)==len(set(tools)))
    return dict(tools=tools,**selected)


def _bound(item,choice,selection):
    # Preserve the signature of older replies. Dropping, adding or changing
    # a selection in a signed response must invalidate the entire approval.
    return plans.digest([item,choice,selection] if selection else [item,choice])


def _response(root,item,config=None):
    folder=home(root)
    answer=folder/("reply-"+item['id']+".json")
    try:
        result=read(answer)
    except FileNotFoundError:
        return None,{}
    require(isinstance(result,dict) and result.get("nonce")==item["nonce"],"STALE")
    selection=_selection(item,result,config)
    require(set(result)=={"choice","nonce","bound"}|set(selection)
            and result.get("bound")==_bound(item,result.get("choice"),selection),"STALE")
    require(result.get("choice") in item["choices"])
    return result["choice"],selection


def consume(root,item):
    return _response(root,item)[0]


def clear(root,key):
    require(KEY.fullmatch(key))
    folder=home(root)
    for name in ("pending-"+key+".json","reply-"+key+".json","input-"+key):
        (folder/name).unlink(missing_ok=True)


def discard(root,uid):
    folder=root/"private/desktop"
    if not folder.exists():
        return
    clear(root,task_key(uid))
    for item in pending_all(root):
        if item["job"]==uid:
            clear(root,item["id"])


def pending_all(root):
    for path in home(root).glob("pending-*.json"):
        try:
            item=read(path)
            if (isinstance(item,dict) and KEY.fullmatch(item["id"]) and JOB.fullmatch(item["job"])
                    and path.name=="pending-"+item["id"]+".json" and KEY.fullmatch(item["grant"])
                    and all(isinstance(item[k],str) for k in ("nonce","target","title","body","kind","expires","alias"))
                    and isinstance(item["choices"],list) and len(item["choices"])>=2
                    and all(x in ("deny","once","session","task","window","project") for x in item["choices"])):
                yield item
        except (OSError,ValueError,TypeError,KeyError,RecursionError):
            continue


def alive(root,uid,kind,item):
    dbpath=root/"private/mail-v2.sqlite"
    with contextlib.closing(sqlite3.connect(dbpath.as_uri()+"?mode=ro",uri=True)) as db:
        row=db.execute("""SELECT j.state,j.code FROM jobs j LEFT JOIN cancel c ON j.id=c.job
                       WHERE j.id=? AND c.job IS NULL""",(uid,)).fetchone()
        if "window" in item or "window" in item["choices"]:
            scope=window_scope(db,uid,item["target"],item["grant"],stamp())
            require(scope and item.get("window")==scope,"STALE")
        return row and ((kind=="task" and row==("accepted","AWAITING_APPROVAL")) or
                        (kind!="task" and row[0] in ("running","dispatching")))


def answer(root, request, route):
    key=request["id"]
    require(KEY.fullmatch(key))
    folder=home(root)
    with plans.locked(root):
        path=folder/("pending-"+key+".json")
        answer=folder/("reply-"+key+".json")
        require(path.is_file() and not answer.exists(),"STALE")
        item=read(path)
        choice=request["choice"]
        require(item["id"]==key and item["nonce"]==request.get("nonce") and item["expires"]>stamp(),"STALE")
        require(choice in item["choices"] and alive(root,item["job"],item["kind"],item),"STALE")
        active=grants.active(root,route).get(item["target"])
        require(active and plans.digest(active)==item["grant"],"STALE")
        if choice!="deny" and "recovery_review" in item:
            offer=recovery_offer(root,active["config"],item["grant"],item["window"]["id"])
            require(offer and recovery_review(offer)==item["recovery_review"],"STALE")
        selection=_selection(item,request,active["config"])
        if selection:
            require(set(request)=={"action","id","choice","nonce"}|set(selection)
                    and request["action"]=="answer")
        if item['kind']=='token' and choice!='deny':
            token=request["token"]
            require(isinstance(token,str) and token.isprintable() and token.strip() and len(token.encode())<=8192)
            payload=token.encode()
            pipe=folder/("input-"+key)
            fd=os.open(pipe,os.O_WRONLY|os.O_NONBLOCK|os.O_NOFOLLOW)
            try:
                info=os.fstat(fd)
                require(stat.S_ISFIFO(info.st_mode) and info.st_uid==os.getuid() and not info.st_mode&0o077
                        and info.st_nlink==1 and item["pipe"]==[info.st_dev,info.st_ino])
                require(os.write(fd,payload)==len(payload))
            finally:
                os.close(fd)
        put(answer,dict(choice=choice,nonce=item["nonce"],bound=_bound(item,choice,selection),**selection))
    return {}


def ready(router,row):
    """A pending human decision must not stall unrelated delegations or discovery."""
    if row["code"]!="AWAITING_APPROVAL" or router.cancelled(row["id"]):
        return True
    folder=home(router.root)
    key=task_key(row["id"])
    try:
        if json.loads(row["request"])["expires_at"]<=router.clock():
            return True
        item=read(folder/("pending-"+key+".json"))
        return item['expires']<=router.clock() or (folder/("reply-"+key+".json")).exists() or (
            plans.digest(grants.active(router.root,router.route).get(item["target"]))!=item["grant"])
    except (ValueError,OSError,KeyError,TypeError,RecursionError):
        return True


def preflight(router,req,token,config,data,meta):
    """Pin human approval to this delivery, grant generation and source revision."""
    # Do not let a previously submitted reply recreate a permission after
    # forget(). Only the short read/consume operation holds this lock.
    with plans.locked(router.root):
        return _preflight(router,req,token,config,data,meta)


def _preflight(router,req,token,config,data,meta):
    uid=req["id"]
    folder=home(router.root)
    key=task_key(uid)
    target=req['target']
    path=folder/("pending-"+key+".json")
    body="\n\n".join([data["task"],*data["context"]])
    scope=window_scope(router.db,uid,target,token,router.clock()) if "window" in config else None
    choices=["deny","task","window","project"] if scope else ["deny","task","project"]
    expires=expiry(scope,req["expires_at"])
    if "questions" in data:
        body+="\n\nHost 提问\n"+"\n".join(data["questions"])
    labels={"prior_reply":"此前的 DSH 补充","cell_reply":"本次 DSH 补充",
            "resolved":"Host 暂停原因","product_choice":"本机产品决策"}
    for name,title in labels.items():
        if name in data:
            body+="\n\n"+title+"\n"+data[name]
    description=("Git "+meta["revision"]+"\n"+config["ref"]+" · "+data["intent"]+"\n\n"+body)
    binding=dict(request=req,grant=token,data=data,meta=meta)
    can_select=scope and scope["action"]=="open" and not router.db.execute(
        "SELECT launched FROM window_turns WHERE job=?",(uid,)).fetchone()[0]
    review=None
    extra=None
    if scope and "window_brief" in config:
        import windows
        if can_select:
            review="open"
        elif scope["action"]=="close":
            turn=windows.lookup(router.db,uid)
            if not turn["launched"] and turn["old_state"]=="failed":
                offer=recovery_offer(router.root,config,token,scope["id"])
                if offer:
                    extra=recovery_review(offer)
                    binding["recovery_review"]=extra
            if extra or not windows.activated(router.db,uid,token):
                review="recovery"
    if review:
        choices=["deny","window"]
        binding.update(scope_review=review,required_tools=required_tools(config),window=scope,allow_tools=True)
    elif can_select:
        choices.remove("project")
    if path.exists():
        item=read(path)
        require(item.get("scope_review")==review and item.get("recovery_review")==extra,"STALE")
        if review:
            require(item.get("allow_tools") is True and item.get("required_tools")==binding["required_tools"],"STALE")
        if "allow_tools" in item:
            require(item["allow_tools"] is True and (can_select or review),"STALE")
            binding["allow_tools"]=True
        require(item.get("binding")==plans.digest(binding) and item["body"]==description and item["grant"]==token and item["job"]==uid
                and item["expires"]==expires and item["id"]==key and not item["alias"]
                and item["choices"]==choices and item.get("window")==scope and item["title"]=="审阅本次委托"
                and item["target"]==target and item["kind"]=="task" and item["expires"]>router.clock(),"STALE")
        choice,selection=_response(router.root,item,config)
        if not choice:
            return None
        tools=selection.get("tools",[])
        if tools or review:
            require(plans.digest(grants.active(router.root,router.route).get(target))==token
                    and alive(router.root,uid,"task",item) and item["expires"]>router.clock(),"STALE")
        if review=="open" and choice!="deny":
            with router.db:
                router.db.execute("INSERT OR IGNORE INTO window_access VALUES(?,?,1)",(uid,token))
                require(router.db.execute("SELECT elevated FROM window_access WHERE root=? AND grant_id=?",
                                          (uid,token)).fetchone()[0]==1,"STALE")
            audit(router.root,uid,"WINDOW_SCOPE_ENABLED",
                  grant=token,window=uid,revision=meta["revision"])
        if review=="recovery" and choice!="deny":
            with router.db:
                router.db.execute("INSERT INTO window_recovery_access VALUES(?,?,?)",(uid,scope["id"],token))
                if extra:
                    router.db.execute("INSERT INTO window_recovery_pins VALUES(?,?)",(uid,extra["digest"]))
                audit(router.root,uid,"WINDOW_RECOVERY_APPROVED",grant=token,window=scope["id"],
                      revision=meta["revision"],resources=["cli-"+a for a in tools],
                      recovery_digest=extra["digest"] if extra else None)
        elif tools:
            _permit(router.root,token,scope,uid,meta["revision"],True,tools,"TASK_WINDOW_TOOLS")
        else:
            if choice=="project":
                remember(router.root,token,"task",True)
            if choice=="window":
                remember(router.root,window_key(token,scope),"task",True)
            audit(router.root,uid,"TASK_"+choice.upper(),grant=token,revision=meta["revision"])
        clear(router.root,key)
        return choice in ("task","window","project")
    if not review and not can_select and scope and remember(router.root,window_key(token,scope),"task"):
        audit(router.root,uid,"TASK_WINDOW_ALLOWED",grant=token,revision=meta["revision"])
        return True
    if not review and not can_select and remember(router.root,token,"task"):
        audit(router.root,uid,"TASK_PROJECT_ALLOWED",grant=token,revision=meta["revision"])
        return True
    require(expires>router.clock(),"STALE")
    item=packet(uid,token,target,"task","审阅本次委托",description,expires,choices)
    if scope:
        item["window"]=scope
    if review:
        item.update(scope_review=review,required_tools=binding["required_tools"])
        if extra:
            item["recovery_review"]=extra
    if can_select or review:
        item["allow_tools"]=binding["allow_tools"]=True
    item["binding"]=plans.digest(binding)
    put(path,item)
    if review:
        audit(router.root,uid,"WINDOW_REVIEW_OFFERED",grant=token,window=scope["id"],
              revision=meta["revision"],review=review,tools=item["required_tools"],digest=plans.digest(item))
    return None


class _CleanupBroker(vault.Broker):
    """Keep retired names off the credential broker and shadow PATH fallbacks."""
    def __init__(self,*args,disabled,restricted=(),**kwargs):
        super().__init__(*args,**kwargs)
        self.disabled=disabled
        self.restricted=restricted

    @property
    def instructions(self):
        if not self.disabled:
            return super().instructions
        return (super().instructions+" The following aliases changed or are unavailable: "
                +", ".join(self.disabled)+". Never invoke or replace them. Use only remaining approved tools "
                "for cleanup. Return blocked unless you can independently verify complete restoration.")

    def install_commands(self,folder):
        super().install_commands(folder)
        for alias in (*self.disabled,*self.restricted):
            path=folder/alias
            code="CLI_CHANGED" if alias in self.disabled else "CLI_NOT_AUTHORIZED"
            with path.open("x",encoding="utf-8") as f:
                f.write(f"#!/bin/sh\necho 'Host CLI: {code}' >&2\nexit 125\n")
            path.chmod(0o500)


class Session:
    def __init__(self, router, uid, token, config, stop):
        self.uid, self.root, self.token = uid, router.root, token
        self.config = config
        self.router = router
        self.scope = (window_scope(router.db,uid,config["target"],token,router.clock())
                      if "window" in config else None)
        import windows
        self.elevated=bool(self.scope and "window_brief" in config and windows.activated(router.db,uid,token))
        self.window_only=set(config.get("window_only",()))
        self.restricted=set() if self.elevated else self.window_only
        self.stop = stop
        self.settings = config["desktop"]
        self.mode = self.settings["review"]
        self.mcp = self.settings["mcp"]
        self.recovery=bool(self.elevated and windows.recovery_choice(router.db,windows.lookup(router.db,uid),uid))
        self.granted = set(required_tools(config)) if self.recovery else set()
        self.checks = set(config.get("window_checks",())) if self.elevated else set()
        self.witnesses = set(config.get("window_witnesses",())) if self.elevated else set()
        self.readers={}
        self.recovery_note=None
        if self.recovery:
            pin=router.db.execute("SELECT digest FROM window_recovery_pins WHERE job=?",(uid,)).fetchone()
            if pin:
                offer=recovery_offer(self.root,config,token,self.scope["id"])
                require(offer and plans.digest(offer)==pin[0],"STALE")
                self.readers={b["alias"]:b for b in offer["bindings"]}
                self.recovery_note=offer["note"]
                self.checks.update(self.readers)
                self.settings=dict(self.settings,bindings=[self.readers.get(b["alias"],b)
                                   for b in self.settings["bindings"]])
        self.verified = set()
        self.observed_tools = set()
        self.declined = set(self.restricted)
        self.deadline = 0
        self.failures = set()
        self.tool_request = None

    def current(self):
        if not self.scope:
            return True
        try:
            return self.scope==window_scope(self.router.db,self.uid,self.config["target"],
                                            self.token,self.router.clock())
        except Error:
            return False

    def reconcile(self,result):
        """A later verification marker cannot cancel an observed refusal or lost CLI result."""
        issues=self.failures
        if self.elevated and self.scope["action"]=="close" and result["outcome"]=="done":
            missing=(self.checks-self.verified) | (self.witnesses-self.observed_tools)
            # A public HTTP probe cannot prove restoration of private resources.
            if missing or (required_tools(self.config) and not self.observed_tools):
                audit(self.root,self.uid,"WINDOW_EVIDENCE_MISSING",missing=sorted(missing))
                result.update(outcome="blocked",summary="Cleanup is unverified. Missing Host CLI evidence. "
                              "Keep the recovery record and verify each resource before closing.")
            else:
                audit(self.root,self.uid,"WINDOW_CLI_EVIDENCE",verified=sorted(self.verified),
                      observed=sorted(self.observed_tools))
        if not issues:
            return
        if any(s.endswith("_UNKNOWN") or s=="CANCELLED" for s in issues):
            result.update(outcome="blocked",summary="CLI result uncertain. Check resources before any retry.")
        elif issues <= {"AUTH_REQUIRED","KEYCHAIN_UNAVAILABLE"}:
            result.update(outcome="needs_auth",summary="A Host CLI sign-in or credential was unavailable.")
        elif result["outcome"]!="blocked":
            result.update(outcome="blocked",summary="A required action was denied or unavailable. Check the Host approvals.")

    def request(self,kind,title,body,choices,alias=""):
        if (len(body.encode())>65536 or INVALID.search(body) or SENSITIVE.search(body)
                or not self.current() or self.stop()):
            audit(self.root,self.uid,"UNSAFE_OR_CANCELLED_REQUEST")
            return "deny",None
        now = time.monotonic()
        if now >= codex_settings.deadline(self.deadline):
            audit(self.root,self.uid,kind.upper()+"_TIMEOUT")
            return "deny",None
        expires = now + codex_settings.options()["approval"] * 60
        iso=datetime.fromtimestamp(time.time()+expires-time.monotonic(),timezone.utc).isoformat(
            timespec="seconds").replace("+00:00","Z")
        item=packet(self.uid,self.token,self.config['target'],kind,title,body,expiry(self.scope,iso),choices,alias=alias)
        if self.scope:
            item["window"]=self.scope
        folder=home(self.root)
        key=item['id']
        fd=None
        try:
            if kind=="token":
                fifo=folder/("input-"+key)
                os.mkfifo(fifo,0o600)
                fd=os.open(fifo,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW)
                pipe_info=os.fstat(fd)
                item["pipe"]=[pipe_info.st_dev,pipe_info.st_ino]
            put(folder/("pending-"+key+".json"),item)
            audit(self.root,self.uid,kind.upper()+"_REVIEW",digest=plans.digest(item))
            with codex_settings.waiting(kind):
                return self._wait(item,expires,fd,kind)
        finally:
            if fd is not None:
                os.close(fd)
            clear(self.root,key)

    def _wait(self,item,expires,fd,kind):
        while time.monotonic()<expires and self.current() and not self.stop():
            if kind=="tool":
                with plans.locked(self.root):
                    if not (home(self.root)/("pending-"+item["id"]+".json")).exists():
                        audit(self.root,self.uid,"TOOL_REVOKED")
                        return "deny",None
                    result=consume(self.root,item)
                    if result in ("project","window"):
                        key=self.token if result=="project" else window_key(self.token,self.scope)
                        remember(self.root,key,"cli-"+item["alias"],True)
            else:
                result=consume(self.root,item)
            if result:
                secret=None
                if fd is not None and result!="deny":
                    secret=os.read(fd,8193).decode("utf-8")
                    require(bool(secret) and len(secret.encode())<=8192)
                audit(self.root,self.uid,kind.upper()+"_"+result.upper(),digest=plans.digest(item))
                return result,secret
            time.sleep(.17)
        audit(self.root,self.uid,kind.upper()+"_TIMEOUT")
        return "deny",None

    def review(self,method,params):
        result=self._review(method,params)
        if result.get("decision")=="decline" or result.get("permissions")=={}:
            self.failures.add("DENIED")
        return result

    def _review(self,method,params):
        """A response can grant only the current server request, never future commands."""
        is_permissions = method=="item/permissions/requestApproval"
        decline = {"permissions":{},"scope":"turn"} if is_permissions else {"decision":"decline"}
        if self.mode!="ask":
            return decline
        if is_permissions:
            requested=params.get("permissions")
            if not isinstance(requested,dict) or not requested:
                return decline
            title="Codex 请求额外权限"
        elif method=="item/commandExecution/requestApproval":
            title="Codex 请求网络访问" if params.get("networkApprovalContext") else "Codex 请求执行命令"
            if not params.get("command") and not params.get("networkApprovalContext"):
                return decline
        elif method=="item/fileChange/requestApproval":
            title="Codex 请求修改文件"
            if not (params.get("grantRoot") or params.get("changes")):
                return decline
        else:
            return decline
        scope=["deny","once"]
        offered=params.get('availableDecisions') or []
        if is_permissions or not offered or 'acceptForSession' in offered:
            scope.append('session')
        display={k:v for k,v in params.items() if k not in
                 ('itemId','threadId','turnId','approvalId','availableDecisions',
                  'proposedExecpolicyAmendment','proposedNetworkPolicyAmendments') and v is not None}
        body=json.dumps(display,ensure_ascii=False,indent=2)
        choice,_=self.request("permissions" if is_permissions else "codex",title,body,scope)
        if choice=="deny":
            return decline
        if is_permissions:
            return {"permissions":requested,"scope":"session" if choice=="session" else "turn"}
        decision="acceptForSession" if choice=="session" else "accept"
        return {"decision":decision} if not offered or decision in offered else decline

    def observed(self,method,params):
        if method=="agentMail/approvalDeclined":
            self.failures.add("DENIED")
            audit(self.root,self.uid,"AUTO_REVIEW_DECLINED")
        elif method in ("agentMail/runtimeFallback","agentMail/runtimeUnavailable"):
            reason=str(params.get("reason","UNKNOWN"))
            audit(self.root,self.uid,"RUNTIME_"+(reason if re.fullmatch("[A-Z_]{1,48}",reason) else "UNKNOWN"))
        elif method=="item/autoApprovalReview/completed":
            result=str((params.get("review") or {}).get("status","unknown")).upper()
            if result!="APPROVED":
                self.failures.add("DENIED")
            audit(self.root,self.uid,"AUTO_REVIEW_"+(result if re.fullmatch("[A-Z_]{1,48}",result) else "UNKNOWN"))
        elif method=="item/completed":
            kind=(params.get("item") or {}).get("type")
            if (params.get("item") or {}).get("status")=="declined":
                self.failures.add("DENIED")
            if kind in ("fileChange","mcpToolCall"):
                audit(self.root,self.uid,"CODEX_"+kind.upper())

    def authorize(self,binding,args):
        self.tool_request=None
        alias=binding["alias"]
        if alias in self.readers and args!=["status"]:
            audit(self.root,self.uid,"RECOVERY_STATUS_ONLY",alias=alias)
            return False
        if alias in self.declined or not self.current():
            return False
        details=dict(tool=alias,executable=binding['executable'],credential=binding["source"],
                     cwd=binding["cwd"],args=args)
        body=json.dumps(details,ensure_ascii=False,indent=2)
        if SENSITIVE.search(body) or INVALID.search(body) or self.stop():
            return False
        self.tool_request=(alias,body)
        key="cli-"+alias
        with plans.locked(self.root):
            if alias in self.granted or (alias not in self.window_only and remember(self.root,self.token,key)):
                audit(self.root,self.uid,"TOOL_ALLOWED "+alias,digest=plans.digest(details))
                return True
            choices=["deny","once","task","project"]
            if self.scope:
                if remember(self.root,window_key(self.token,self.scope),key):
                    audit(self.root,self.uid,"TOOL_WINDOW_ALLOWED "+alias,digest=plans.digest(details))
                    return True
                choices.insert(-1,"window")
            if alias in self.window_only:
                choices.remove("project")
            if self.recovery:
                choices=["deny","once","task"]
        choice,_=self.request("tool","授权工具 · "+alias,body,choices,alias)
        if choice=="task":
            self.granted.add(alias)
        return choice!="deny"

    def once(self,alias):
        body="此处只接收当前工具单次调用的令牌。"
        if self.tool_request and self.tool_request[0]==alias:
            body+="\n"+self.tool_request[1]
        self.tool_request=None
        choice,value=self.request("token","一次性令牌 · "+alias,
                                  body,["deny","once"],alias)
        if choice=="deny":
            self.failures.add("DENIED")
        return value

    def check_open_credentials(self):
        """Check only the fields explicitly approved for this new window.

        Complete any owner interaction before the dispatch fence. No shell,
        command timeout, or external resource exists while the owner responds.
        Never gate cleanup on the availability of a different resource.
        """
        if not (self.scope and self.scope["action"]=="open" and self.elevated):
            return True
        bindings={b["alias"]:b for b in self.settings["bindings"]}
        key=window_key(self.token,self.scope)
        seen=set()
        self.deadline=time.monotonic()+codex_settings.options()["minutes"]*60
        for alias in required_tools(self.config):
            binding=bindings[alias]
            if binding["source"]!="op" or binding["reference"] in seen:
                continue
            require(vault.validate(unpin(binding))==unpin(binding),"STALE")
            seen.add(binding["reference"])
            while True:
                if (self.stop() or not self.current() or
                        time.monotonic()>=codex_settings.deadline(self.deadline) or
                        not remember(self.root,key,"cli-"+alias) or
                        binding["identity"]!=identity(binding["executable"])):
                    return False
                reason=vault.probe_field(binding["reference"],self.stop)
                if reason is None:
                    if not self.current() or not remember(self.root,key,"cli-"+alias):
                        return False
                    audit(self.root,self.uid,"OP_FIELD_READY",alias=alias)
                    break
                if reason not in OP_REMEDY:
                    return False
                audit(self.root,self.uid,reason,alias=alias)
                choice,_=self.request("credential","请检查 1Password · "+alias,
                    OP_REMEDY[reason]+"\n开窗前检查。尚未启动 Codex 或执行部署。继续后会在原任务中重新检查。",["deny","once"],alias)
                if choice!="once":
                    return False
        return True

    def recover(self,alias,reason):
        # The local App resolves the item name from its pinned project settings.
        # Never put a field reference, CLI diagnostic or token in the request.
        if (reason not in OP_REMEDY or not self.tool_request or self.tool_request[0]!=alias
                or not (alias in self.checks or any(b["alias"]==alias and b["source"]=="op"
                                                   for b in self.settings["bindings"]))):
            return False
        note=("工具已运行一次。继续后，Codex 会收到原退出结果，Host 不会自动重放该命令。"
              if reason=="OP_REJECTED" or alias in self.checks else "工具尚未运行。继续后将重新读取同一字段，再执行已批准的命令。")
        hint=OP_REMEDY[reason] if alias not in self.checks else (
            "请检查此工具的 1Password CLI、Mac 钥匙串及服务账号的保险库访问权限。无需更改业务密码。")
        audit(self.root,self.uid,reason,alias=alias)
        choice,_=self.request("credential","请检查 1Password · "+alias,
                              hint+"\n"+note,["deny","once"],alias)
        if choice!="once":
            self.declined.add(alias)
            self.failures.add("DENIED")
            return False
        return True

    def record(self,event):
        alias=event["alias"]
        if event["result"]=="OK" and event.get("exit")==0:
            self.observed_tools.add(alias)
        if alias in self.checks:
            if event.get("verified") is True:
                self.verified.add(alias)
            else:
                self.verified.discard(alias)
        if event["result"] not in ("OK","CLI_FAILED"):
            self.failures.add(event["result"])
        if event.get("client_lost_before_start"):
            audit(self.root,self.uid,"CLI_CLIENT_LOST_BEFORE_START",alias=alias)
        code="CLI "+event["alias"]+" · "+event["result"]
        if event.get("exit") is not None:
            code+=" · exit "+str(event["exit"])
        audit(self.root,self.uid,code,**event)

    def broker(self,work):
        selected=[]
        disabled=[]
        closing=self.scope and self.scope["action"]=="close"
        for item in self.settings["bindings"]:
            if item["alias"] in self.restricted:
                continue
            try:
                valid=item["identity"]==identity(item["executable"])
                if valid and closing:
                    valid=vault.validate(unpin(item))==unpin(item)
            except (OSError,vault.Unavailable):
                valid=False
            if not valid:
                if not closing:
                    raise Uncertain()
                disabled.append(item["alias"])
                self.declined.add(item["alias"])
                audit(self.root,self.uid,"CLI_CHANGED "+item["alias"])
                continue
            selected.append(unpin(item))
        deadline=None
        if self.scope and self.scope["action"]!="close" and self.scope["expires_at"]:
            deadline=datetime.fromisoformat(self.scope["expires_at"]).timestamp()
        options=dict(once=self.once,recover=self.recover,expires=deadline,checks=self.checks)
        if disabled or self.restricted:
            if disabled and not selected:
                raise Uncertain()
            broker=_CleanupBroker(work,selected,self.authorize,self.record,disabled=disabled,
                                  restricted=self.restricted,**options)
        else:
            broker=vault.Broker(work,selected,self.authorize,self.record,**options)
        if closing:
            # A package update can race the checks above. Reconcile the broker's
            # final resolved paths with the original grant after it pins them.
            for item in self.settings["bindings"]:
                approved=broker.bindings.get(item["alias"])
                if approved and (approved!=unpin(item) or identity(approved["executable"])!=item["identity"]):
                    raise Uncertain()
        return broker


def queue_delete(root,key):
    require(vault.ENTRY.fullmatch(key))
    put(home(root)/("delete-"+key+".json"),dict(key=key))


def cleanup_keys(root,route):
    used={b['reference'] for r in grants.records(root,route).values()
          for b in r["config"].get("desktop",{}).get("bindings",[]) if b["source"]=="keychain"}
    for path in home(root).glob("delete-*.json"):
        key=read(path)["key"]
        require(vault.ENTRY.fullmatch(key) and path.name=="delete-"+key+".json")
        if key not in used:
            try:
                vault.forget(key)
            except ValueError:
                raise Error("KEYCHAIN_CLEANUP") from None
        path.unlink()


def set_window(record,request):
    if "window" not in request:
        return
    require(request.get("confirm") is True)
    if request["window"] is None:
        record.pop("window",None)
    else:
        # grants.validate checks remote scope, permitted durations and driver.
        record["window"]=request["window"]


def register(root,request,route):
    """Create a project capability from a local UI action. No task or login is recorded."""
    require(request.get("confirm") is True)
    target=request["name"]
    level=request["level"]
    require(isinstance(target,str) and re.fullmatch(TARGET,target) and level in ("build","local","remote"))
    record=dict(target=target,project=request["project"],runtime="host-cli",input="git",report=True,
                repository=request["repository"],ref=request["ref"],scope=request["scope"],brief=request["brief"],
                desktop=dict(review=request["review"],mcp=False,bindings=[]))
    if request.get("tracking") is True:
        record["tracking"]="origin"
    if request.get("share") is True:
        record["share"]="cell"
    if level!="build":
        record["staging"]=True
    if level=="remote":
        record["preview_domain"]=request["domain"]
    set_window(record,request)
    grants.validate(record,route)
    with plans.locked(root):
        active=grants.records(root,route)
        directory=root/"private/grants"
        directory.mkdir(mode=0o700,exist_ok=True)
        plans.private(directory,True)
        other=root/"private/plans"
        require(target not in active and not (other/(target+".json")).exists(),"DUPLICATE")
        require(len(active)<grants.LIMIT and len(active)+len(route["targets"])+len(list(other.glob("*.json")))<128)
        home(root)
        put(directory/(target+".json"),dict(config=record,generation=secrets.token_hex(32)))
    return {}


def _permit(root,token,scope,uid,revision,task,tools,code):
    """Under the Host approval lock grant only the reviewed resources, task last."""
    key=window_key(token,scope)
    selected=["cli-"+a for a in tools]+(["task"] if task else [])
    added=[r for r in selected if not remember(root,key,r)]
    require(added,"STALE")
    try:
        for resource in added:
            remember(root,key,resource,True)
        audit(root,uid,code,grant=token,window=scope["id"],revision=revision,resources=added)
    except BaseException:
        for resource in added:
            remember(root,key,resource,False)
        raise


def window_permit(root,request,route):
    """Local, explicit add-only permission. Never answer a pending approval."""
    import windows
    from history import open_database
    from router import UUID
    require(set(request)=={"action","target","grant","id","latest","revision","confirm","task","tools"}
            and request["action"]=="window_permit" and request["confirm"] is True)
    target,token,uid=request["target"],request["grant"],request["latest"]
    task,tools=request["task"],request["tools"]
    require(isinstance(target,str) and re.fullmatch(TARGET,target)
            and isinstance(token,str) and KEY.fullmatch(token)
            and all(isinstance(k,str) and JOB.fullmatch(k) for k in (uid,request["id"]))
            and isinstance(request["revision"],str) and re.fullmatch(r"[a-f0-9]{40}",request["revision"])
            and type(task) is bool and isinstance(tools,list) and (task or tools)
            and all(isinstance(a,str) and vault.ALIAS.fullmatch(a) for a in tools)
            and len(tools)==len(set(tools)))
    with plans.locked(root):
        record=grants.records(root,route).get(target)
        require(record and plans.digest(record)==token and "window" in record["config"],"STALE")
        allowed={b["alias"] for b in record["config"]["desktop"]["bindings"]}
        require(set(tools)<=allowed)
        db=open_database(root,UUID,readonly=True)
        require(db is not None,"STALE")
        with contextlib.closing(db):
            db.execute("BEGIN")
            w=windows.lookup(db,uid)
            require(w and all(w[k]==request[k] for k in ("target","grant","id","latest","revision")),"STALE")
            require(windows.scope_choice(db,w) or not set(tools).intersection(record["config"].get("window_only",())))
            job=db.execute("""SELECT j.state FROM jobs j LEFT JOIN cancel c ON j.id=c.job
                              WHERE j.id=? AND c.job IS NULL""",(uid,)).fetchone()
            running=w["state"] in ("preparing","working") and job and job[0] in ("dispatching","running")
            require(running or (w["state"]=="ready" and job==("completed",)),"STALE")
            require((w["expires_at"] is None and w["state"]=="preparing")
                    or (w["expires_at"] and w["expires_at"]>stamp()),"STALE")
            require(not any(item["job"]==uid and (item["alias"] in tools or item["kind"]=="task")
                            for item in pending_all(root)),"BUSY")
            _permit(root,token,w,uid,w["revision"],task,tools,"WINDOW_PERMIT")
    return {}


def command(root,request,route):
    action=request["action"]
    require("activate_window" not in request or action=="answer")
    require("recovery_digest" not in request or action=="answer")
    require(not {"window_only","window_brief","window_tools","window_checks","window_witnesses"}.intersection(request)
            or action=="configure")
    require("tools" not in request or action in ("answer","window_permit"))
    if action=="window_permit":
        return window_permit(root,request,route)
    if action=="answer":
        return answer(root,request,route)
    if action=="register":
        return register(root,request,route)
    if action=="cleanup_keys":
        with plans.locked(root):
            cleanup_keys(root,route)
        return {}
    require(action in ("configure","attach","detach","forget","create","retire"))
    home(root)
    target=request["target"]
    require(isinstance(target,str) and re.fullmatch(TARGET,target))
    with plans.locked(root):
        active=grants.records(root,route)
        row=active.get(target)
        require(row and plans.digest(row)==request.get("grant"),"STALE")
        record=row["config"].copy()
        require(record["runtime"]=="host-cli")
        folder=root/"private/grants"
        settings=record.get('desktop',dict(review="ask",mcp=False,bindings=[]))
        dbpath=root/"private/mail-v2.sqlite"
        keys=[request["grant"]]
        if dbpath.exists():
            with contextlib.closing(sqlite3.connect(dbpath.as_uri()+"?mode=ro",uri=True)) as db:
                if "window" in record:
                    import windows
                    for w in windows.outstanding(db):
                        if w["target"]==target:
                            require(action=="forget","WINDOW_ACTIVE")
                            keys.append(window_key(request["grant"],w))
                if action!="forget":
                    busy=db.execute("""SELECT request FROM jobs WHERE state IN
                                    ('accepted','dispatching','running','needs_decision') OR code='CELL_INPUT_REQUIRED'""")
                    require(not any(json.loads(r[0])["target"]==target for r in busy),"BUSY")
        if action=="forget":
            # A reply is durable before the worker consumes it. Retire the
            # nonce too: task review will be reissued; a tool must stop.
            for item in list(pending_all(root)):
                if item["grant"]!=request["grant"] or item["kind"] not in ("task","tool"):
                    continue
                try:
                    reply=read(home(root)/("reply-"+item["id"]+".json"))
                except FileNotFoundError:
                    continue
                if isinstance(reply,dict) and reply.get("choice") in ("project","window"):
                    clear(root,item["id"])
            for key in keys:
                for resource in ["task"]+["cli-"+b["alias"] for b in settings["bindings"]]:
                    remember(root,key,resource,False)
            return {}
        old_key=new_key=None
        if action=="retire":
            require("desktop" in record)
            require(not settings["bindings"])
            codex_settings.forget(root,target)
            (folder/(target+".json")).unlink()
            plans.sync(folder)
            return {}
        if action=="configure":
            if request["review"]=="legacy":
                require(not settings["bindings"])
                record.pop("desktop",None)
                record.pop("window",None)
                record.pop("window_brief",None)
                record.pop("window_only",None)
                record.pop("window_tools",None)
                record.pop("window_checks",None)
                record.pop("window_witnesses",None)
            else:
                settings.update(review=request["review"],mcp=request.get("mcp",False))
                record["desktop"]=settings
                if "brief" in request:
                    require(request.get("confirm") is True)
                    record["brief"]=request["brief"]
                set_window(record,request)
                if "window" not in record or request.get("window_brief") == "":
                    require(not record.get("window_only"))
                    record.pop("window_brief",None)
                    record.pop("window_tools",None)
                    record.pop("window_checks",None)
                    record.pop("window_witnesses",None)
                for field,empty in (("window_brief",""),("window_only",[]),("window_tools",None),
                                    ("window_checks",[]),("window_witnesses",[])):
                    if field in request:
                        require(request.get("confirm") is True)
                        if request[field]==empty:
                            record.pop(field,None)
                        else:
                            record[field]=request[field]
        elif action=="create":
            new=request["name"]
            require(re.fullmatch(TARGET,new) and new not in active and len(active)<grants.LIMIT)
            require(not (root/"private/plans"/(new+".json")).exists())
            require(not (folder/(new+".json")).exists())
            for key in ("preview_driver","preview_recovery","preview_domain","staging","tools","window",
                        "window_brief","window_only","window_tools","window_checks","window_witnesses"):
                record.pop(key,None)
            record.update(target=new,brief=request["brief"],staging=True,preview_domain=request["domain"],
                          desktop=dict(review=request["review"],mcp=False,bindings=[]))
            set_window(record,request)
            target=new
        elif action=="attach":
            require("desktop" in record and request.get("confirm") is True)
            item=request['binding'].copy()
            if item.get("source")=="keychain":
                require(not item.get("reference"))
                item["reference"]="0"*32
            try:
                binding=vault.validate(item)
            except ValueError:
                raise Error("INVALID_BINDING") from None
            require(not any(b["alias"]==binding["alias"] for b in settings["bindings"]))
            binding["identity"]=identity(binding["executable"])
            settings["bindings"].append(binding)
        elif action=="detach":
            require("desktop" in record)
            current=next((x for x in settings["bindings"] if x["alias"]==request.get("alias")),None)
            require(current)
            if current["source"]=="keychain":
                old_key=current["reference"]
            settings["bindings"].remove(current)
            require(current["alias"] not in record.get("window_checks",()))
            require(current["alias"] not in record.get("window_witnesses",()))
            if current["alias"] in record.get("window_tools",()):
                record["window_tools"].remove(current["alias"])
            if current["alias"] in record.get("window_only",()):
                record["window_only"].remove(current["alias"])
                if not record["window_only"]:
                    del record["window_only"]
        grants.validate(record,route)
        row=dict(config=record,generation=secrets.token_hex(32))
        require(len(plans.canonical(row).encode())<=8192)
        if action=="attach" and binding['source']=="keychain":
            try:
                new_key=vault.save(request['token'])
                binding["reference"]=new_key
            except ValueError:
                raise Error("KEYCHAIN") from None
        if old_key:
            queue_delete(root,old_key)
        try:
            put(folder/(target+".json"),row)
        except Exception:
            if new_key:
                try:
                    vault.forget(new_key)
                except ValueError:
                    queue_delete(root,new_key)
                    raise Error("KEYCHAIN_CLEANUP") from None
            raise
        if old_key:
            cleanup_keys(root,route)
    return {}
