"""Private Host bridge for temporary, static workers. No arbitrary commands or routes."""
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import signal
import stat
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent
CLI = ROOT / "node_modules/wrangler/bin/wrangler.js"
STATE = ROOT / ".ownership"
PATH = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"
LIMIT = 1024 * 1024
LEASE = 45 * 60  # Longer than one Host CLI execution.
DEADLINE = float("inf")
NAME = re.compile(r"am-[a-f0-9]{20}")
OWNER = re.compile(r"[a-f0-9]{20}")
MIME = {".json":"application/json", ".map":"application/json", ".txt":"text/plain",
        ".html":"text/html", ".htm":"text/html", ".md":"text/markdown", ".csv":"text/csv",
        ".tsv":"text/tab-separated-values", ".xml":"application/xml", ".css":"text/css",
        ".js":"text/javascript", ".mjs":"text/javascript", ".svg":"image/svg+xml",
        ".webmanifest":"application/manifest+json", ".jsonl":"application/x-ndjson"}

WORKER = r"""
export default {
  fetch(request) {
    const headers = {
      "Cache-Control":"no-store", "X-Robots-Tag":"noindex, nofollow, noarchive",
      "X-Content-Type-Options":"nosniff", "Referrer-Policy":"no-referrer",
      "Content-Security-Policy":"default-src 'none'; frame-ancestors 'none'; sandbox",
      "Content-Type":"text/plain; charset=utf-8"
    };
    const send=(status,text)=>new Response(request.method==="HEAD" ? null : text,{status,headers});
    if (files === null) return send(410,"Gone");
    if (request.method!=="GET" && request.method!=="HEAD") {
      headers.Allow="GET, HEAD";
      return send(405,"Method Not Allowed");
    }
    const hit=files.get(new URL(request.url).pathname);
    if (!hit) return send(404,"Not Found");
    headers["Content-Type"]=hit[0]+"; charset=utf-8";
    return send(200,hit[1]);
  }
};
"""


class Problem(Exception):
    pass


def require(ok, code="INVALID"):
    if not ok:
        raise Problem(code)


def unique(items):
    result = dict(items)
    require(len(items)==len(result))
    return result


def dumps(value):
    return json.dumps(value,ensure_ascii=False,separators=(",",":"),allow_nan=False)


def source(files):
    if files is None:
        return "const files=null;\n"+WORKER
    require(isinstance(files,dict) and 1<=len(files)<=1024)
    table=[]
    total=0
    for key,text in files.items():
        require(isinstance(key,str) and re.fullmatch(r"/[A-Za-z0-9._~/-]{0,511}",key))
        require(key=="/" or all(part and not part.startswith(".") for part in key[1:].split("/")))
        require(isinstance(text,str))
        total+=len(text.encode())
        require(total<=LIMIT,"TOO_LARGE")
        table.append([key,[MIME.get(Path(key).suffix.lower(),"text/plain"),text]])
    # Only a JSON literal is variable. None of the input is evaluated as code.
    literal=dumps(table).replace("\u2028","\\u2028").replace("\u2029","\\u2029")
    return "const files=new Map("+literal+");\n"+WORKER


def save(name,row):
    path=STATE/(name+".json")
    with tempfile.NamedTemporaryFile(dir=STATE,delete=False) as out:
        out.write(dumps(row).encode())
        out.flush()
        os.fsync(out.fileno())
    os.replace(out.name,path)
    fd=os.open(STATE,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def load(name):
    path=STATE/(name+".json")
    if not os.path.lexists(path):
        return None
    info=path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid==os.getuid() and info.st_nlink==1
            and not info.st_mode&0o077 and info.st_size<=1024,"LOCAL_STATE")
    row=json.loads(path.read_bytes(),object_pairs_hook=unique)
    require(row["name"]==name and OWNER.fullmatch(row["owner"])
            and row["phase"] in ("publishing","live","withdrawing","withdrawn","deleting","deleted"),"LOCAL_STATE")
    # Older drivers recorded neither a lease nor a delayed deletion check.
    row.setdefault("lease_until",int(info.st_mtime)+LEASE)
    require(type(row["lease_until"]) is int and row["lease_until"]>0
            and type(row.get("last_check",0)) is int
            and type(row.get("recheck",True)) is bool,"LOCAL_STATE")
    return row


def invoke(work,*args):
    env={"PATH":PATH,"HOME":str(Path.home()),"TMPDIR":str(work),"LC_ALL":"C","CI":"true",
         "NO_COLOR":"1","WRANGLER_SEND_METRICS":"false","WRANGLER_LOG_SANITIZE":"true",
         "WRANGLER_LOG_PATH":str(work/"wrangler.log"),"CLOUDFLARE_LOAD_DEV_VARS_FROM_DOT_ENV":"false"}
    remaining=DEADLINE-time.monotonic()
    require(remaining>1,"CLI_TIMEOUT")
    command=[str(CLI),*args,"--config",str(work/"wrangler.json")]
    with subprocess.Popen(command,cwd=work,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE,start_new_session=True) as proc:
        try:
            stdout,stderr=proc.communicate(timeout=min(50,remaining))
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid,signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.communicate()
            raise Problem("CLI_TIMEOUT")
    strip=lambda x:re.sub(r"\x1b\[[0-9;]*m","",x.decode("utf-8","replace"))
    return proc.returncode,strip(stdout),strip(stderr)


def execute(work,name,*args):
    code,out,err=invoke(work,*args)
    if code==0:
        return out
    msg=out+"\n"+err
    if re.search(r"(?i)\[code:\s*(?:10000|9109|9106|9103|10001)\]|authentication error|"
                 r"not logged in|not authenticated|failed to authenticate|oauth error|"
                 r"non-interactive.*(?:account|api.token)|cloudflare_api_token|"
                 r"more than one account|token.*expired|failed to refresh",msg):
        raise Problem("AUTH")
    if args[:2]==("versions","list"):
        compact=re.sub(r"\s+","",msg)
        if name in compact and re.search(r"\[code:(?:10007|10090)\]",compact):
            return None
        raise Problem("LOOKUP_FAILED")
    raise Problem("DELETE_FAILED" if args[0]=="delete" else "DEPLOY_FAILED")


def versions(work,name):
    out=execute(work,name,"versions","list","--name",name,"--json")
    if out is None:
        return None
    try:
        entries=json.loads(out,object_pairs_hook=unique)
    except ValueError:
        raise Problem("LOOKUP_INVALID")
    require(isinstance(entries,list),"LOOKUP_INVALID")
    return entries


def tags(row):
    return ("am-"+row["owner"]+"-live","am-"+row["owner"]+"-gone")


def ownership(entries,row):
    require(entries is not None and 1<=len(entries)<10,"OWNER_UNVERIFIED")
    allowed=tags(row)
    for entry in entries:
        require(isinstance(entry,dict) and isinstance(entry.get("annotations"),dict)
                and entry["annotations"].get("workers/tag") in allowed,"OWNER_UNVERIFIED")
    return entries[-1]["annotations"]["workers/tag"]


def deploy(work,name,row,script,withdraw=False):
    tag=tags(row)[int(withdraw)]
    (work/"worker.mjs").write_text(script,encoding="utf-8")
    out=execute(work,name,"deploy","--name",name,"--no-bundle","--tag",tag)
    hosts=set(re.findall(r"https://("+name+r"\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.workers\.dev)(?=[/\s]|$)",out))
    require(len(hosts)==1,"HOST_UNVERIFIED")
    host=hosts.pop()
    require(row.get("host",host)==host,"HOST_CHANGED")
    for wait in (0,1,2):
        if wait:
            time.sleep(wait)
        entries=versions(work,name)
        if entries and ownership(entries,row)==tag:
            row.update(phase="withdrawn" if withdraw else "live",host=host,withdrawn=withdraw,
                       lease_until=int(time.time())+LEASE)
            save(name,row)
            return {"state":"withdrawn"} if withdraw else {"state":"live","host":host}
    raise Problem("DEPLOY_UNCONFIRMED")


def configure(work,name):
    config=dict(name=name,main="worker.mjs",compatibility_date="2025-01-01",workers_dev=True,
                preview_urls=False,send_metrics=False,observability={"enabled":False})
    (work/"wrangler.json").write_text(dumps(config),encoding="utf-8")


def remove(work,name,row,*,recovery=False):
    entries=versions(work,name)
    # A provider might commit a timed-out upload after an initial absent read.
    # Keep one delayed check for ambiguous writes and pre-lease tombstones.
    recheck=row.get("recheck",row["phase"] in ("publishing","withdrawing","deleting","deleted"))
    if row["phase"]=="deleted" and not recheck:
        require(entries is None,"NAME_REUSED")
        return False
    if entries is not None:
        ownership(entries,row)
        row.update(phase="deleting",recheck=recheck)
        save(name,row)
        execute(work,name,"delete",name)
    # A CLI success or a missing local file is never deletion evidence.
    for wait in (0,1,2):
        if wait:
            time.sleep(wait)
        remaining=versions(work,name)
        if remaining is None:
            row.update(phase="deleted",recheck=recheck and not recovery)
            save(name,row)
            return entries is not None
        ownership(remaining,row)
    raise Problem("DELETE_UNCONFIRMED")


def recover(work):
    # Only local ownership records can contribute a candidate. Never enumerate
    # the account. Rotate retries so a single provider failure cannot starve others.
    due=[]
    removed=pending=0
    for path in STATE.glob("am-*.json"):
        if not NAME.fullmatch(path.stem):
            continue
        try:
            row=load(path.stem)
            if row["phase"]=="deleted" and not row.get("recheck",True):
                continue
            if row["lease_until"]<=time.time():
                due.append(row)
        except (Problem,OSError,ValueError,TypeError,KeyError,RecursionError):
            pending+=1
    due.sort(key=lambda row:(row.get("last_check",0),row["lease_until"],row["name"]))
    for i,row in enumerate(due):
        if i>=5 or DEADLINE-time.monotonic()<5:
            pending+=len(due)-i
            break
        try:
            name=row["name"]
            row["last_check"]=int(time.time())
            save(name,row)
            folder=work/name
            folder.mkdir(mode=0o700)
            configure(folder,name)
            if remove(folder,name,row,recovery=True):
                removed+=1
        except Problem as exc:
            if str(exc)=="AUTH":
                raise Problem("AUTH_REQUIRED_CLEANUP")
            pending+=1
        except (OSError,ValueError,TypeError,KeyError,RecursionError):
            pending+=1
    return {"state":"recovered","removed":removed,"pending":pending}


def run(work,action,name,script):
    configure(work,name)
    row=load(name)
    if action=="publish":
        require(row is None,"ALREADY_RESERVED")
        require(versions(work,name) is None,"NAME_EXISTS")
        row=dict(name=name,owner=secrets.token_hex(10),phase="publishing",withdrawn=False,
                 lease_until=int(time.time())+LEASE)
        # Save authority before the only call that can create a Worker.
        save(name,row)
        return deploy(work,name,row,script)
    require(row is not None,"NOT_OWNED")
    if action=="delete":
        remove(work,name,row)
        return {"state":"deleted"}
    require(row["phase"] not in ("deleting","deleted"),"DELETE_PENDING")
    entries=versions(work,name)
    require(entries is not None,"ALREADY_ABSENT")
    latest=ownership(entries,row)
    if row["phase"]=="withdrawn" and latest==tags(row)[1]:
        return {"state":"withdrawn"}
    row.update(phase="withdrawing",lease_until=int(time.time())+LEASE)
    save(name,row)
    return deploy(work,name,row,script,True)


def handle(data):
    require(isinstance(data,dict))
    action=data.get("action")
    name=data.get("name")
    if action=="recover":
        require(set(data)=={"action"})
    else:
        require(action in ("publish","withdraw","delete") and isinstance(name,str) and NAME.fullmatch(name))
        require(set(data)==({"action","name","files"} if action=="publish" else {"action","name"}))
        require(action!="publish" or isinstance(data["files"],dict))
        script=source(data.get("files"))
    STATE.mkdir(mode=0o700,exist_ok=True)
    for folder in (ROOT,STATE):
        info=folder.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid==os.getuid() and not info.st_mode&0o077,"LOCAL_STATE")
    lock=os.open(STATE/"lock",os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        try:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            raise Problem("BUSY")
        with tempfile.TemporaryDirectory(dir="/private/tmp") as tmp:
            if action=="recover":
                return recover(Path(tmp))
            try:
                return run(Path(tmp),action,name,script)
            except Problem as exc:
                if str(exc)=="AUTH" and load(name) is not None:
                    raise Problem("AUTH_REQUIRED_CLEANUP")
                raise
    finally:
        os.close(lock)


def main():
    global DEADLINE
    DEADLINE=time.monotonic()+135
    os.umask(0o077)
    try:
        raw=sys.stdin.buffer.read(8*LIMIT+1)
        require(len(raw)<=8*LIMIT,"TOO_LARGE")
        result=handle(json.loads(raw.decode("utf-8"),object_pairs_hook=unique))
    except Problem as exc:
        result={"state":"auth"} if str(exc)=="AUTH" else {"state":"error","code":str(exc)}
    except (ValueError,TypeError,RecursionError):
        result={"state":"error","code":"INVALID"}
    except Exception:
        result={"state":"error","code":"LOCAL_FAILURE"}
    print(dumps(result),flush=True)


if __name__=="__main__":
    main()
