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
        value["trusted"]=remember(root,token,"cli-"+b["alias"])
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
        rows.append(dict(stamp=row["stamp"],code=row["code"]))
    return rows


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


def consume(root,item):
    folder=home(root)
    answer=folder/("reply-"+item['id']+".json")
    try:
        result=read(answer)
    except FileNotFoundError:
        return None
    require(isinstance(result,dict) and result.get("nonce")==item["nonce"]
            and result.get("bound")==plans.digest([item,result.get("choice")]),"STALE")
    require(result.get("choice") in item["choices"])
    return result["choice"]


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
                    and all(x in ("deny","once","session","task","project") for x in item["choices"])):
                yield item
        except (OSError,ValueError,TypeError,KeyError,RecursionError):
            continue


def alive(root,uid,kind):
    dbpath=root/"private/mail-v2.sqlite"
    with contextlib.closing(sqlite3.connect(dbpath.as_uri()+"?mode=ro",uri=True)) as db:
        row=db.execute("""SELECT j.state,j.code FROM jobs j LEFT JOIN cancel c ON j.id=c.job
                       WHERE j.id=? AND c.job IS NULL""",(uid,)).fetchone()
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
        require(choice in item["choices"] and alive(root,item["job"],item["kind"]),"STALE")
        active=grants.active(root,route).get(item["target"])
        require(active and plans.digest(active)==item["grant"],"STALE")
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
        put(answer,dict(choice=choice,nonce=item["nonce"],bound=plans.digest([item,choice])))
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
    uid=req["id"]
    folder=home(router.root)
    key=task_key(uid)
    target=req['target']
    path=folder/("pending-"+key+".json")
    body="\n\n".join([data["task"],*data["context"]])
    if "questions" in data:
        body+="\n\nHost 提问\n"+"\n".join(data["questions"])
    labels={"prior_reply":"此前的 DSH 补充","cell_reply":"本次 DSH 补充",
            "resolved":"Host 暂停原因","product_choice":"本机产品决策"}
    for name,title in labels.items():
        if name in data:
            body+="\n\n"+title+"\n"+data[name]
    description=("Git "+meta["revision"]+"\n"+config["ref"]+" · "+data["intent"]+"\n\n"+body)
    binding=plans.digest(dict(request=req,grant=token,data=data,meta=meta))
    if path.exists():
        item=read(path)
        require(item.get("binding")==binding and item["body"]==description and item["grant"]==token and item["job"]==uid
                and item["expires"]==req["expires_at"] and item["id"]==key and not item["alias"]
                and item["choices"]==["deny","task","project"] and item["title"]=="审阅本次委托"
                and item["target"]==target and item["kind"]=="task" and item["expires"]>router.clock(),"STALE")
        choice=consume(router.root,item)
        if not choice:
            return None
        if choice=="project":
            remember(router.root,token,"task",True)
        audit(router.root,uid,"TASK_"+choice.upper(),grant=token,revision=meta["revision"])
        clear(router.root,key)
        return choice in ("task","project")
    if remember(router.root,token,"task"):
        audit(router.root,uid,"TASK_PROJECT_ALLOWED",grant=token,revision=meta["revision"])
        return True
    require(req["expires_at"]>router.clock(),"STALE")
    item=packet(uid,token,target,"task","审阅本次委托",description,req["expires_at"],["deny","task","project"])
    item["binding"]=binding
    put(path,item)
    return None


class Session:
    def __init__(self, router, uid, token, config, stop):
        self.uid, self.root, self.token = uid, router.root, token
        self.config = config
        self.stop = stop
        self.settings = config["desktop"]
        self.mode = self.settings["review"]
        self.mcp = self.settings["mcp"]
        self.granted = set()
        self.deadline = 0
        self.failures = set()
        self.tool_request = None

    def reconcile(self,result):
        """A later verification marker cannot cancel an observed refusal or lost CLI result."""
        issues=self.failures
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
                or self.stop()):
            audit(self.root,self.uid,"UNSAFE_OR_CANCELLED_REQUEST")
            return "deny",None
        now = time.monotonic()
        if now >= codex_settings.deadline(self.deadline):
            audit(self.root,self.uid,kind.upper()+"_TIMEOUT")
            return "deny",None
        expires = now + codex_settings.options()["approval"] * 60
        iso=datetime.fromtimestamp(time.time()+expires-time.monotonic(),timezone.utc).isoformat(
            timespec="seconds").replace("+00:00","Z")
        item=packet(self.uid,self.token,self.config['target'],kind,title,body,iso,choices,alias=alias)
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
        while time.monotonic()<expires and not self.stop():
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
        details=dict(tool=alias,executable=binding['executable'],credential=binding["source"],
                     cwd=binding["cwd"],args=args)
        body=json.dumps(details,ensure_ascii=False,indent=2)
        if SENSITIVE.search(body) or INVALID.search(body) or self.stop():
            return False
        self.tool_request=(alias,body)
        key="cli-"+alias
        if alias in self.granted or remember(self.root,self.token,key):
            audit(self.root,self.uid,"TOOL_ALLOWED "+alias,digest=plans.digest(details))
            return True
        choice,_=self.request("tool","授权工具 · "+alias,body,["deny","once","task","project"],alias)
        if choice=="project":
            remember(self.root,self.token,key,True)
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

    def record(self,event):
        if event["result"] not in ("OK","CLI_FAILED"):
            self.failures.add(event["result"])
        code="CLI "+event["alias"]+" · "+event["result"]
        if event.get("exit") is not None:
            code+=" · exit "+str(event["exit"])
        audit(self.root,self.uid,code,**event)

    def broker(self,work):
        selected=[]
        for item in self.settings["bindings"]:
            if item["identity"]!=identity(item["executable"]):
                raise Uncertain()
            selected.append(unpin(item))
        return vault.Broker(work,selected,self.authorize,self.record,once=self.once)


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


def command(root,request,route):
    action=request["action"]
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
        if action=="forget":
            for resource in ["task"]+["cli-"+b["alias"] for b in settings["bindings"]]:
                remember(root,request["grant"],resource,False)
            return {}
        dbpath=root/"private/mail-v2.sqlite"
        if dbpath.exists():
            with contextlib.closing(sqlite3.connect(dbpath.as_uri()+"?mode=ro",uri=True)) as db:
                busy=db.execute("""SELECT request FROM jobs WHERE state IN
                                ('accepted','dispatching','running','needs_decision') OR code='CELL_INPUT_REQUIRED'""")
                require(not any(json.loads(r[0])["target"]==target for r in busy),"BUSY")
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
            else:
                settings.update(review=request["review"],mcp=request.get("mcp",False))
                record["desktop"]=settings
        elif action=="create":
            new=request["name"]
            require(re.fullmatch(TARGET,new) and new not in active and len(active)<grants.LIMIT)
            require(not (root/"private/plans"/(new+".json")).exists())
            require(not (folder/(new+".json")).exists())
            for key in ("preview_driver","preview_recovery","preview_domain","staging","tools"):
                record.pop(key,None)
            record.update(target=new,brief=request["brief"],staging=True,preview_domain=request["domain"],
                          desktop=dict(review=request["review"],mcp=False,bindings=[]))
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
