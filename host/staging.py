"""Host-managed ephemeral HTTPS deployments on a dedicated Podman engine.

The builder, application, TLS gateway and verification client have separate
filesystems and process namespaces. No application port is bound on the Mac.
The engine connection, mounts, probes and reclamation stay outside model control.
"""
import base64
import hashlib
import json
import re
import time

from check import decode, Uncertain

GUIDE = """
This grant REQUIRES an actual disposable staging deployment. Host controls deployment,
TLS, a separate client and teardown. No remote/public access. Use these actions:
* run: In the builder /work, inspect project, build/test as appropriate, prepare the release
  as regular files under /work/release (max 32 MiB, 5000 files, no symlinks). Use the
  actual application/content, not a substitute. Include an adapter only if necessary
  and disclose it. For static projects serve the actual release files. Avoid shipping
  private or development files. The approved image and dependencies are the same in
  each container. Do not start the staging server in the builder.
* deploy: script is the startup shell for a new Linux service container. It runs once
  in /work/release with ONLY these shipped files. Run your HTTP service in foreground
  on 127.0.0.1:8080 (PORT=8080). Host creates a separate TLS gateway and checks GET /
  or the path you put on an optional first line '# GET /path'. Choose a 2xx or 3xx
  readiness URL. For a failed deployment you may repair and redeploy, up to 3 attempts.
* verify: The script runs in a separate clean client without the release, project or
  builder files. BASE_URL=https://127.0.0.1:8443 with trusted temporary CA through
  NODE_EXTRA_CA_CERTS and SSL_CERT_FILE. Use Node.js fetch or https to actually test
  that HTTPS endpoint, assert business expectations, print concise verifiable data,
  exit nonzero on any failure. No TLS bypass. A successful verify must make a real TLS
  request. For deliver you may write directly to /work/output in the client or in
  the builder. Use distinct filenames. Finish with done after reading results.
Host automatically provides a separate report (including inspect), with Git revision,
tree, path/size/mode/SHA-256 of every source file, command and output hashes and safe
excerpts, deployment readiness and client response SHA-256, HTTP status, enforced
teardown (checks both ports closed, containers and temporary filesystems removed).
Do not try to remove containers or predict the result. The report follows your decision.
Where relevant verify the deployed bytes against the original project hashes yourself.
"""
# Data and code cross only inside explicitly authorized containers, over stdin.
PACK = b"""node <<'NODE'
const fs=require('fs'), root='/work/release', result=[]
let total=0
function walk(path,depth) {
  if(depth>32 || result.length>5000) throw Error()
  const file=path?root+'/'+path:root
  const info=fs.lstatSync(file)
  if(info.isDirectory()) {
    for(const n of fs.readdirSync(file).sort()) walk(path?path+'/'+n:n,depth+1)
  } else {
    if(!info.isFile() || info.nlink!==1 || (total+=info.size)>33554432) throw Error()
    result.push([path,(info.mode&73)?1:0,fs.readFileSync(file).toString('base64')])
  }
}
try { walk('',0); process.stdout.write(JSON.stringify(result)) }
catch { process.exitCode=2 }
NODE
"""
UNPACK = r"""
const fs=require('fs'), hash=require('crypto').createHash('sha256')
const raw=fs.readFileSync(0)
const files=JSON.parse(raw)
fs.mkdirSync('/work/release')
process.chdir('/work/release')
for(const [p,mode,data] of files) {
  fs.mkdirSync(require('path').dirname(p),{recursive:true})
  fs.writeFileSync(p,Buffer.from(data,'base64'),{flag:'wx',mode:mode?0o755:0o644})
  if(fs.readFileSync(p).toString('base64')!==data) throw Error()
}
console.log(hash.update(raw).digest('hex'))
"""
GATEWAY = r"""
const fs=require('fs'),http=require('http'),https=require('https')
require('child_process').execFileSync('openssl',['req','-x509','-newkey','rsa:2048',
  '-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=IP:127.0.0.1,DNS:localhost',
  '-keyout','tls.key','-out','tls.crt'],{stdio:'ignore'})
const crypto=require('crypto')
let count=0
const server=https.createServer({key:fs.readFileSync('tls.key'),cert:fs.readFileSync('tls.crt')},(req,res)=>{
  const up=http.request({hostname:'127.0.0.1',port:8080,path:req.url,method:req.method,
    headers:{...req.headers,'x-forwarded-proto':'https'}},r=>{
      const hash=crypto.createHash('sha256');let bytes=0
      r.on('data',d=>{bytes+=d.length;hash.update(d)})
      r.on('end',()=>{
        if(count++ < 4096) fs.appendFileSync('observed',JSON.stringify({status:r.statusCode,
          bytes,response_sha256:hash.digest('hex')})+'\n')
      })
      res.writeHead(r.statusCode,r.headers); r.pipe(res)
    })
  up.setTimeout(15000,()=>up.destroy())
  up.on('error',()=>{if(!res.headersSent)res.writeHead(502);res.end()})
  req.pipe(up)
}).listen(8443,'127.0.0.1')
const timer=setInterval(()=>{
  if(fs.existsSync('stop')) {
    clearInterval(timer)
    const hold=setInterval(()=>{},10000)
    server.close();server.closeAllConnections()
  }
},100)
"""
CLOSED = r"""
const net=require('net'),fs=require('fs')
fs.writeFileSync('stop','')
function check(port,remaining) {
 const c=net.connect(port,'127.0.0.1')
 c.setTimeout(1500,()=>process.exit(2))
 c.on('connect',()=>{
   c.destroy()
   if(remaining>0)setTimeout(()=>check(port,remaining-1),150)
   else process.exit(1)
 })
 c.on('error',e=>{
   if(e.code!=='ECONNREFUSED')process.exit(2)
   console.log(port)
 })
}
check(8080,15);check(8443,15)
"""
PROBE = r"""
const https=require('https'), fs=require('fs'), crypto=require('crypto')
const path=fs.readFileSync(0,'utf8')
let left=60
function retry(){ if(--left>0)setTimeout(probe,250); else process.exit(1) }
function probe(){
 const r=https.get({hostname:'127.0.0.1',port:8443,path,ca:fs.readFileSync('tls.crt'),
   agent:false,timeout:3000},res=>{
   if (!res.socket.authorized || res.statusCode<200 || res.statusCode>=400) {
     res.destroy(); return retry()
   }
   const hash=crypto.createHash('sha256');let bytes=0
   res.on('data',d=>{bytes+=d.length;if(bytes>33554432)process.exit(2);hash.update(d)})
   res.on('end',()=>{console.log(JSON.stringify({status:res.statusCode,bytes,response_sha256:hash.digest('hex')}))})
   res.on('error',()=>process.exit(2))
 })
 r.on('timeout',()=>r.destroy());r.on('error',retry)
}
probe()
"""


def validate(raw):
    """Treat the builder as untrusted. Never unpack its output onto the Host."""
    files = decode(raw)
    if not isinstance(files,list) or not 1 <= len(files) <= 5000:
        raise ValueError()
    seen, parents, total = set(), set(), 0
    for item in files:
        if not isinstance(item,list) or len(item) != 3:
            raise ValueError()
        path, mode, encoded = item
        if not (isinstance(path,str) and path.isprintable() and len(path.encode()) <= 512
                and "\\" not in path and path not in seen and path not in parents
                and type(mode) is int and mode in (0,1) and isinstance(encoded,str)):
            raise ValueError()
        parts = path.split("/")
        if len(parts)>32 or any(n in ("",".","..",".git") or len(n.encode())>255 for n in parts):
            raise ValueError()
        prefixes = {"/".join(parts[:i]) for i in range(1,len(parts))}
        if prefixes & seen:
            raise ValueError()
        parents.update(prefixes)
        seen.add(path)
        total += len(base64.b64decode(encoded, validate=True))
        if total > 32*1024*1024:
            raise ValueError()
    return len(files)


class Stage:
    def __init__(self, engine, image, timeout, invoke, stop, progress, evidence, connection=None):
        self.engine, self.image, self.timeout = engine, image, timeout
        self.invoke, self.stop, self.progress = invoke, stop, progress
        self.evidence, self.names, self.attempts = evidence, [], 0
        self.connection = connection
        if connection and not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}",connection):
            raise ValueError("Invalid engine alias")

    def call(self, args, data=b"", seconds=35, limit=65536, cleanup=False):
        if not cleanup and self.stop():
            raise Uncertain()
        if self.connection:
            args = ["--connection",self.connection,*args]
        return self.invoke(self.engine,args,(lambda:False) if cleanup else self.stop,
                           seconds,input_data=data,limit=limit)

    def start(self, network="none", gateway=False):
        args = ["run","--detach","--rm","--pull=never","--network="+network,
                "--http-proxy=false","--read-only","--image-volume=ignore","--no-healthcheck",
                "--log-driver=none","--cap-drop=ALL","--security-opt=no-new-privileges",
                "--user=65534:65534","--pids-limit=128","--memory=1g","--cpus=2",
                "--timeout="+str(self.timeout),"--tmpfs=/work:rw,nosuid,nodev,size=512M,mode=1777",
                "--workdir=/work","--env=HOME=/work"]
        if gateway:
            args.extend(["--entrypoint=node",self.image,"-e",GATEWAY])
        else:
            args.extend(["--entrypoint=/bin/sleep",self.image,str(self.timeout)])
        # Never interrupt an in-flight allocation before recovering its engine ID.
        code, raw = self.call(args,cleanup=True)
        if code or not re.fullmatch(rb"[0-9a-f]{64}",raw.strip()):
            raise Uncertain()
        cid = raw.strip().decode("ascii")
        self.names.append(cid)
        return cid

    def close(self):
        failed = False
        for cid in reversed(self.names):
            if self.evidence and cid == self.names[0]:
                try:
                    code,closed = self.call(["exec",cid,"node","-e",CLOSED],cleanup=True)
                    failed |= bool(code or sorted(closed.splitlines()) != [b"8080",b"8443"])
                except Exception:
                    failed = True
            try:
                code,_ = self.call(["rm","--force","--time=1","--ignore",cid],cleanup=True)
                absent,_ = self.call(["container","exists",cid],cleanup=True)
                failed |= bool(code or absent != 1)
            except Exception:
                failed = True
        if failed:
            raise Uncertain()
        if self.evidence:
            self.evidence.update(removed=True,ports_closed=True,containers_removed=len(self.names))
        self.names.clear()
        if self.attempts:
            self.progress("STAGE_REMOVED")

    def deploy(self, script, builder):
        if self.attempts >= 3:
            return 1, b"No deployment attempts remaining."
        if self.names:
            self.close()
        self.evidence.clear()
        self.attempts += 1
        self.progress("STAGE_PACKING")
        code, payload = builder(PACK, 50*1024*1024)
        try:
            if code:
                raise ValueError()
            count = validate(payload)
        except (ValueError,TypeError,RecursionError):
            return 1,b"Prepare regular release files under /work/release. Check sizes, links and names."
        digest = hashlib.sha256(payload).hexdigest()
        path = "/"
        directed = re.fullmatch(r"# GET (/[a-zA-Z0-9./_~-]{0,240})",script.splitlines()[0])
        if directed:
            path = directed[1]
        self.progress("STAGE_PROVISIONING")
        gateway = self.start(gateway=True)
        app = self.start("container:"+gateway)
        code, installed = self.call(["exec","-i",app,"node","-e",UNPACK],payload,seconds=90)
        if code or installed.strip() != digest.encode():
            raise Uncertain()
        self.progress("STAGE_DEPLOYING")
        code,_ = self.call(["exec","-i",app,"/bin/sh","-eu","-c","cat > /work/launch.sh"],script.encode())
        if code:
            raise Uncertain()
        code,_ = self.call(["exec","--detach",app,"/bin/sh","-c",
                           "cd release && PORT=8080 /bin/sh -eu ../launch.sh >../launch.log 2>&1"])
        if code:
            raise Uncertain()
        self.progress("STAGE_PROBING")
        code, raw = self.call(["exec","-i",gateway,"node","-e",PROBE],path.encode(),seconds=50)
        if code:
            _, tail = self.call(["exec",app,"tail","-c","1200","launch.log"])
            return 1,b"No verified 2xx/3xx HTTPS response at readiness path. "+tail
        observed = decode(raw)
        if (set(observed) != {"status","response_sha256","bytes"} or not 200 <= observed["status"] < 400
                or not re.fullmatch("[a-f0-9]{64}",observed["response_sha256"])):
            raise Uncertain()
        # The client has the public certificate only. The key stays in the gateway.
        code,cert = self.call(["exec",gateway,"cat","tls.crt"])
        if code or not cert.startswith(b"-----BEGIN CERTIFICATE-----"):
            raise Uncertain()
        self.client = self.start("container:"+gateway)
        code,_ = self.call(["exec","-i",self.client,"/bin/sh","-c","mkdir output && cat > tls.crt"],cert)
        if code:
            raise Uncertain()
        self.evidence.update(kind="podman",remote=bool(self.connection),image=self.image,bundle=digest,
                             tls_verified=True,path=path,client_requests=0,client_responses=[],
                             files=count,attempts=self.attempts,removed=False,**observed)
        self.progress("STAGE_READY")
        return 0,("Deployed %d files. Verified HTTPS GET %s status %d, %d bytes. "
                  "Use verify in separate client." % (count,path,observed["status"],observed["bytes"])).encode()

    def client_command(self, raw, limit):
        args = ["exec","-i","--env=BASE_URL=https://127.0.0.1:8443","--env=NODE_EXTRA_CA_CERTS=/work/tls.crt",
                "--env=SSL_CERT_FILE=/work/tls.crt",self.client,"/bin/sh","-c",
                "/bin/sh -eu -s 2>&1; rc=$?; if [ \"$rc\" -ge 125 ]; then exit 124; fi; exit \"$rc\""]
        return self.call(args,raw,seconds=125,limit=limit)

    def observed(self):
        code,raw = self.call(["exec",self.names[0],"cat","observed"],limit=1024*1024)
        if code:
            raise Uncertain()
        return [decode(line) for line in raw.splitlines()]

    def verify(self, script):
        if not self.evidence or self.evidence.get("removed") is not False:
            return 1,b"Deploy the prepared release first."
        self.progress("STAGE_VERIFYING")
        start = len(self.observed())
        code, result = self.client_command(script.encode()+b"\n",262144)
        fresh = self.observed()[start:]
        self.evidence["client_requests"] += len(fresh)
        self.evidence["client_responses"].extend(fresh[:max(0,128-len(self.evidence["client_responses"]))])
        if not code and not fresh:
            return 1, b"No HTTPS response was observed. Verify the deployed service at BASE_URL."
        return code,result
