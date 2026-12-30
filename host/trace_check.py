"""A disposable local check of the diagnostic reader, writer and a real loopback exchange."""
from contextlib import closing
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import uuid

import evidence
import grants
import plans
import router
import trace_log


# No replay, external address, model, tools, project or credentials. Each server
# reports only its own boundary. Record independent hit counts to check attribution.
_PROBE = '''import http.client, http.server, json, threading
from contextlib import contextmanager
def record(op, layer, phase, **fields):
    print("TRACE", json.dumps(dict(op=op,layer=layer,phase=phase,**fields)),flush=True)

def get(port, op):
    c = http.client.HTTPConnection("127.0.0.1",port,timeout=3)
    try:
        c.request("GET", "/"+str(op))
        return c.getresponse().status
    finally:
        c.close()

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass
    def do_GET(self):
        op = int(self.path[1:])
        self.server.hits.append(op)
        if self.server.next_port is None:
            code = 502
            record(op,"upstream","error",status=code,reason="unavailable")
        elif op == 1:
            code = 500
            record(op,"service","error",status=code,reason="configuration")
        elif op == 2:
            remote = get(self.server.next_port, op)
            code = 500 if remote >= 500 else remote
            record(op,"service","return",status=code)
        else:
            code = 500
        self.send_response_only(code)
        self.end_headers()

@contextmanager
def server(next_port=None):
    with http.server.HTTPServer(("127.0.0.1",0),Handler) as server:
        server.next_port,server.hits = next_port,[]
        thread = threading.Thread(target=server.serve_forever,args=(0.02,),daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join(2)

with server() as upstream,server(upstream.server_port) as service:
    for op in (1,2,3):
        status = get(service.server_port,op)
        record(op,"client","return",status=status,expected=200)
    if service.hits != [1,2,3] or upstream.hits != [2]:
        raise RuntimeError("Probe mismatch")
    print("Counters verified")
raise ValueError("private-fixture-sentinel")
'''


def check(ok):
    if not ok:
        raise RuntimeError("Local diagnostic check failed.")


def run(as_json=False):
    begin = time.monotonic()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()/"mail"
        router.init(root)
        uid = str(uuid.uuid4())
        snapshot = grants.fingerprint({})
        report = evidence.Evidence(uid,dict(runtime="host-cli",target="probe"),"a"*64,{},None,snapshot)
        with closing(router.connect(root)) as db, tempfile.TemporaryDirectory(dir=tmp) as folder:
            work = Path(folder).resolve()
            journal = trace_log.Journal(work,{},set())
            (work/"probe.py").write_text(_PROBE)
            proc = subprocess.run([sys.executable,"-ISB","probe.py"], cwd=work, timeout=12,
                                  env={},stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
            if b"PermissionError:" in proc.stdout:
                raise RuntimeError("The self-test needs local loopback socket permission.")
            check(proc.returncode==1 and b"Counters verified" in proc.stdout)
            a,b = report.record("run","python3 -ISB probe.py",proc.returncode,proc.stdout,False)
            audit = ("run",a,proc.returncode,b,0)
            journal.observe(proc.stdout,proc.returncode)
            with db:
                db.execute("INSERT INTO jobs(id,state,code,seq) VALUES(?,'blocked','AGENT_INCOMPLETE',1)",(uid,))
                db.execute("INSERT INTO agent_checks VALUES(?,1,?,?,?,?,?)",(uid,*audit))
                journal.commit(db,uid,audit)
        check(not work.exists())
        with closing(router.open_database(root, router.UUID, readonly=True)) as db:
            result = trace_log.inspect(db,uid)
        found = result["findings"]
        check(result["chain"]=="matched" and len(found)==3)
        check([f["source"] for f in found]==["service","upstream",None])
        check(found[1]["translated"] and found[2]["finding"]=="symptom_only")
        check(all(f["evidence"][-1]["status"]==500 for f in found))
        error = result["steps"][0]["hint"]
        check(error["exception"]=="ValueError" and error["frame"]["path"]=="probe.py"
              and error["frame"]["line"]==len(_PROBE.splitlines()))
        public = report.build(dict(target="probe",grant="a"*64,snapshot=snapshot,
                                   commands=1,trace=report.trace_digest()),partial=True)
        check(len(public["diagnostics"]["events"])==6 and "diff" not in plans.canonical(public))
        check("private-fixture-sentinel" not in plans.canonical([result,public]))
    summary = dict(passed=True, scope="local synthetic probes", model_calls=0,
                   attempts=[dict(status=500,source=f["source"],finding=f["finding"]) for f in found],
                   matched_counters=True, status_translation=True, traceback_line=error["frame"]["line"],
                   workspace_removed=True, private_diff=True, elapsed_ms=int((time.monotonic()-begin)*1000))
    if as_json:
        print(json.dumps(summary))
    else:
        print("PASS | Local synthetic probes | No model or cloud calls")
        print("Same client HTTP 500 | service error | upstream 502 mapped to 500 | unknown origin")
        print("Verified request counts, redaction, traceback line and evidence after cleanup.",
              summary["elapsed_ms"],"ms")
