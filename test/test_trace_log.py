"""Private history and public task evidence after the disposable workspace is gone."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

if __package__:
    from . import test_native as fixture, test_autonomous_cli as stream
else:
    import test_native as fixture, test_autonomous_cli as stream
import evidence
import grants
import plans
import router
import trace_log


class TraceHistory(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.root = self.base/"mail"
        router.init(self.root)
        self.db = router.connect(self.root)
        self.addCleanup(self.db.close)
        self.uid = str(uuid4())
        self.db.execute("INSERT INTO jobs(id,state,code,seq) VALUES(?,'blocked','AGENT_INCOMPLETE',0)",(self.uid,))

    def observe(self, seq, journal, raw, uid=None):
        uid = uid or self.uid
        a = ("run","a"*64,1,"b"*64,0)
        journal.observe(raw,1,7)
        with self.db:
            self.db.execute("UPDATE jobs SET seq=? WHERE id=?",(seq,uid))
            self.db.execute("INSERT INTO agent_checks VALUES(?,?,?,?,?,?,?)",(uid,seq,*a))
            journal.commit(self.db,uid,a)

    def test_partial_history_and_ambiguous_input(self):
        self.db.execute("DROP TABLE trace_frames")
        self.db.execute("INSERT INTO agent_checks VALUES(?,2,'run','a',1,'b',0)",(self.uid,))
        self.assertEqual(trace_log.inspect(self.db,None)["chain"],"unavailable")
        self.db.execute("INSERT INTO deliveries VALUES(?,'hash',?)",(self.uid[:8]+"-other",str(uuid4())))
        for prefix in (self.uid[:8],"","/private","%",self.uid[:6]):
            with self.assertRaises(ValueError):
                trace_log.inspect(self.db,prefix)

    def test_corruption_and_orphans_do_not_silently_change_attribution(self):
        log = trace_log.Journal(self.base,{},set(),False)
        self.observe(2,log,b'')
        self.observe(3,log,b'TRACE {"op":4,"layer":"client","phase":"return","status":504}')
        result = trace_log.inspect(self.db,self.uid)
        self.assertEqual(result["findings"][0]["finding"],"symptom_only")
        self.db.execute("UPDATE trace_frames SET frame='{}' WHERE seq=2")
        with self.assertRaisesRegex(ValueError,"mismatch"):
            trace_log.inspect(self.db,self.uid)
        self.db.execute("DELETE FROM agent_checks")
        with self.assertRaisesRegex(ValueError,"Orphan"):
            trace_log.inspect(self.db,self.uid)

    def test_resumed_attempts_do_not_merge_same_operation_number(self):
        for i in [1,3]:
            self.db.execute("INSERT INTO events VALUES(?,?,'dispatching','DISPATCHING','now')",(self.uid,i))
            self.observe(i+1,trace_log.Journal(self.base,{},set(),False),
                         b'TRACE {"op":1,"layer":"tool","phase":"error","reason":"exit"}')
        report = trace_log.inspect(self.db,self.uid)
        self.assertEqual(report["chain"],"matched")
        self.assertEqual([(f["attempt"],f["finding"]) for f in report["findings"]],
                         [(1,"reported_origin"),(2,"reported_origin")])
        self.assertEqual([x["turn_step"] for x in report["steps"]],[1,1])

    def test_exhaustion_and_rotation_preserve_audit(self):
        log = trace_log.Journal(self.base,{},set(),False)
        log.remaining = 1
        self.observe(1,log,b"")
        self.assertEqual(trace_log.inspect(self.db,self.uid)["chain"],"partial")
        with patch.object(trace_log,"KEEP",1):
            uid=str(uuid4())
            self.db.execute("INSERT INTO jobs(id,seq) VALUES(?,0)",(uid,))
            self.observe(1,trace_log.Journal(self.base,{},set(),False),b"",uid)
        previous = trace_log.inspect(self.db,self.uid)
        self.assertEqual((previous["chain"],previous["commands"]),("unavailable",1))
        self.assertEqual(trace_log.inspect(self.db,uid)["chain"],"matched")

    def test_closed_public_schema_and_limits(self):
        snapshot = grants.fingerprint({})
        report = evidence.Evidence(self.uid,dict(runtime="host-cli",target="sample"),"a"*64,{},None,snapshot)
        row = b'TRACE {"op":1,"layer":"build","phase":"error","reason":"dependency"}\n'
        for _ in range(3):
            report.record("run","printenv",1,row*120+b'TRACE {"payload":"private-canary"}\n',False)
        report.record("run",'print("TRACE","private-canary")',1,b'TRACE {"reason":"private-canary"}',False)
        report.record("run","python3 probe.py",1,b'TRACE {\n"payload":"private-canary"\n}',False)
        report.record("run","python3 probe.py",1,row+b'ValueError: private-canary\n'
                      b'OBSERVE {"check":"build","actual":false,"expected":true}',False)
        value = report.build(dict(target="sample",grant="a"*64,snapshot=snapshot,
                                  commands=6,trace=report.trace_digest()),partial=True)
        self.assertEqual(len(value["diagnostics"]["events"]),256)
        self.assertTrue(value["diagnostics"]["limited"])
        self.assertNotIn("private-canary",plans.canonical(value))
        self.assertNotIn("TRACE ",plans.canonical(value))
        self.assertEqual(value["steps"][-2]["output_view"],"withheld")
        self.assertTrue(value["steps"][-1]["output"].startswith("OBSERVE "))


class NativeDiagnostic(unittest.TestCase):
    def setUp(self):
        self.case = fixture.NativeMailbox()
        self.addCleanup(self.case.doCleanups)
        self.case.setUp()
        self.host = self.case.host
        self.host.issue()

    def probe(self, binary, work, data, started, stop, progress, *, audit, record, **kwargs):
        self.work = work
        def events():
            yield {"type":"thread.started"}
            yield {"type":"turn.started"}
            (work/"probe.py").write_text('raise RuntimeError("private-canary")\n')
            yield from stream.command("a","printenv",0,"completed","")
            out = ('TRACE {"op":1,"layer":"build","phase":"error","reason":"dependency","line":1}\n'
                   f'  File "{work}/probe.py", line 1, in check\nRuntimeError: private-canary')
            yield from stream.command("b","python3 probe.py",1,"failed",out)
            if getattr(self,"interrupt",False):
                raise RuntimeError("lost stream")
            yield stream.answer("blocked")
            yield stream.END
        return stream.cli._read(events(),stream.NONCE,fixture.MARKER,started,audit,record)

    def test_private_frame_remains_when_operator_is_interrupted(self):
        self.interrupt = True
        self.case.operator.side_effect = self.probe
        job = self.case.send()
        self.assertEqual(job["code"],"EXEC_UNCERTAIN")
        self.assertFalse(self.work.exists())
        self.assertFalse(self.case.report(job).exists())
        info = trace_log.inspect(self.host.worker.db,job["job"])
        self.assertEqual(info["chain"],"matched")
        self.assertEqual(info["findings"][0]["source"],"build")

    def test_after_cleanup_local_detail_and_cell_projection(self):
        self.case.operator.side_effect = self.probe
        job = self.case.send()
        self.assertEqual(job["code"],"AGENT_INCOMPLETE")
        self.assertFalse(self.work.exists())
        path = self.case.report(job)
        raw = path.read_text()
        self.assertNotIn("private-canary",raw)
        self.assertNotIn("last_seen_sha256",raw)
        self.assertNotIn("Structural diff",raw)
        self.assertEqual(json.loads(raw)["diagnostics"]["events"][0]["step"],2)
        db = self.host.root / "private/mail-v2.sqlite"
        before = db.stat().st_mtime_ns
        info = self.host.command("diagnose",job["job"][:8],"--op","1","--json")
        self.assertNotIn(b"private-canary",info)
        local = json.loads(info)
        self.assertEqual((local["chain"],local["findings"][0]["reason"]),("matched","dependency"))
        item, = local["steps"]
        self.assertEqual(item["references"][0]["observed_step"],1)
        self.assertEqual(item["hint"]["frame"]["line"],1)
        self.assertEqual(item["hint"]["exception"],"RuntimeError")
        self.assertIn(b"raise RuntimeError",self.host.command("diagnose","--step","1"))
        self.assertEqual(before,db.stat().st_mtime_ns)
        self.assertEqual(self.case.operator.call_count,1)


if __name__=="__main__":
    unittest.main()
