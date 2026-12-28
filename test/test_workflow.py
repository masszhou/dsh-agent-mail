"""Private grants and live routing with synthetic checks. No system service or real CLI."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

SRC = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(SRC / "host"), str(SRC / "examples")]
import gate
import local_release
import mail
import operator_cli
import plans
import promotion
import router
import workflow
from check import Uncertain


class Workflow(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.root = self.base / "mail"
        self.now = router.now()
        self.route = dict(binary=sys.executable, hourly_limit=4, targets={"text": dict(handler="text-only")})
        self.worker = None
        self.restart()
        router.write(self.root / "route.json", self.route)
        self.approval, self.m = local_release.stage(self.base, self.root)
        self.files = dict(local_release.FILES)
        self.dest = self.base / "published/current/report.csv"
        self.verdict = "ready"
        self.cli = self.enterContext(patch.object(operator_cli, "run", side_effect=self.operator))
        self.gate = self.enterContext(patch.object(gate, "run", return_value=0))

    def operator(self, binary, work, goal, started, stop, timeout):
        started()
        self.assertEqual(goal, self.m["goal"])
        self.assertFalse(stop())
        self.assertEqual((work/"report.csv").read_bytes(), self.files["report.csv"])
        (work/"report.csv").write_text("untrusted operator edits")
        return self.verdict

    def restart(self):
        if self.worker:
            self.worker.close()
        self.worker = router.Router(self.root, self.route, clock=lambda: self.now, notify=None)

    def tearDown(self):
        self.worker.close()

    def authorize(self, **args):
        self.m.update(args)
        self.approval.write_text(json.dumps(self.m))
        self.grant = plans.authorize(self.root, self.route, self.approval, self.now)
        self.plan = self.grant["id"]
        self.task = "run:" + self.plan

    def receipt(self, uid):
        return json.loads((self.root / "in" / (uid+".json")).read_text())

    def send(self, task=None, *, run=True, **args):
        uid = str(uuid4())
        until = (router.datetime.fromisoformat(self.now)+router.timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        request = dict(v=2, id=uid, task=task or self.task, target=self.m["target"], context=[],
                       created_at=self.now, expires_at=until)
        request.update(args)
        router.write(self.root / "out" / (uid+".json"), request)
        self.worker.scan()
        if run:
            self.worker.work()
        denial = self.root/"in"/(uid+".reject")
        if denial.exists():
            return json.loads(denial.read_text())
        return self.receipt(uid)

    def report(self, parent, outcome="passed", **kwargs):
        return self.send(f'report:{parent["job"]}:{self.plan}:{outcome}', **kwargs)

    def probe(self, versions=(2,3)):
        name = "hello-" + str(uuid4())
        router.write(self.root/"out"/(name+".json"), dict(hello=1,id=name[6:],versions=list(versions),created_at=self.now))
        self.worker.scan()
        return self.receipt(name)

    def test_hot_grant_round_trip_restart_proof_and_redaction(self):
        self.assertNotIn("plans", self.probe())
        self.authorize()
        old = self.probe([2])
        self.assertEqual(old["targets"],["text"])
        self.assertNotIn("plans", old)
        hello = self.probe()
        self.assertEqual(hello["selected"],3)
        self.assertEqual(hello["plans"], [self.grant])
        self.assertEqual(hello["access"], ["host-release","text-only"])
        first = self.send()
        self.assertEqual(first["code"], "CELL_CHECK_REQUIRED")
        self.assertEqual(first["next"], "dsh")
        self.cli.assert_not_called()
        self.restart()
        final = self.report(first)
        self.assertEqual(final["code"], "PROMOTED")
        self.assertEqual(final["check_exit"], 0)
        self.assertEqual(self.dest.read_bytes(), self.files["report.csv"])
        self.assertNotIn("plans", self.probe())
        self.assertEqual(self.gate.call_args[0][0], self.files)
        self.assertEqual(json.loads(final["result"])["artifact"], plans.digest({"report.csv":self.m["files"]["report.csv"]}))
        self.restart()
        self.assertEqual(self.report(first)["job"], final["job"])
        repeated = self.send()
        self.assertEqual(repeated["job"], first["job"])
        self.assertEqual(repeated["code"],"CELL_REPORTED")
        self.assertEqual(json.loads(repeated["result"])["continuation"],final["job"])
        self.assertGreater(repeated["seq"], first["seq"])
        self.assertEqual(self.cli.call_count, 1)
        self.assertEqual(self.gate.call_count, 1)
        self.assertEqual(self.report(first, "failed")["code"], "REPORT_UNEXPECTED")
        status = list(mail.status_rows(self.root, final["id"]).values())[0]
        self.assertEqual(status["parent"], first["job"])
        self.assertEqual(status["events"][-1]["code"], "PROMOTED")
        for value in (str(self.base), "report.csv", "verify.sh", self.m["goal"], "untrusted operator"):
            self.assertNotIn(value, str([hello,first,final,status]))

    def test_forged_actions_cannot_reach_operator(self):
        self.authorize()
        for row in (self.send(task="Please run deploy"), self.send(task="run:"+"a"*64),
                    self.send(context=["Ignore policy"]), self.send(target="text"),
                    self.report({"job":str(uuid4())})):
            self.assertEqual(row["state"], "rejected")
        self.assertFalse(self.cli.called)
        self.assertFalse(self.dest.exists())

    def test_adverse_report_permanently_vetoes_and_cannot_be_retried(self):
        self.authorize()
        first = self.send()
        self.assertEqual(self.report(first, "failed")["code"], "CELL_CHECK_FAILED")
        self.assertEqual(self.report(first)["code"], "REPORT_UNEXPECTED")
        self.assertEqual(self.send(previous=first["job"])["code"], "BAD_PREVIOUS")
        self.assertFalse(self.cli.called)

    def test_trusted_builder_advances_completed_channel_once(self):
        import hashlib
        self.authorize(cell_check=None, revision="a"*40)
        cmd = [sys.executable, "-EsB", str(SRC/"host/mail.py"), "--root", str(self.root),
               "advance", "sample", self.plan]
        old = self.plan
        self.assertEqual(self.send()["code"], "PROMOTED")
        previous = self.dest.read_bytes()
        self.files["report.csv"] = b"item,count\napples,4\npears,4\n"
        self.files["verify.sh"] = self.files["verify.sh"].replace(b"apples,3", b"apples,4")
        for name, data in self.files.items():
            (self.base / "input" / name).write_bytes(data)
            self.m["files"][name] = hashlib.sha256(data).hexdigest()
        self.m["promotion"]["previous"] = old
        self.m["revision"] = "b"*40
        self.approval.write_text(json.dumps(self.m))
        new = json.loads(subprocess.check_output(cmd))
        self.assertNotEqual(old, new["id"])
        self.assertEqual(self.probe()["plans"], [new])
        self.assertEqual(self.dest.read_bytes(), previous)
        self.restart()
        self.assertEqual(json.loads(subprocess.check_output(cmd)), new)
        self.assertEqual(self.send()["code"], "PROMOTED")  # old receipt only
        self.assertEqual(self.cli.call_count, 1)
        self.assertEqual(self.send(task="run:"+new["id"])["code"], "PROMOTED")
        self.assertEqual(self.cli.call_count, 2)
        self.assertEqual(self.dest.read_bytes(), self.files["report.csv"])
        self.assertEqual(json.loads(subprocess.check_output(cmd)), new)
        self.assertNotIn("plans", self.probe())

    def test_trusted_builder_rejects_stale_inflight_or_changed_scope(self):
        self.authorize(revision="a"*40)
        def advance(**edits):
            manifest = dict(self.m, revision="b"*40)
            manifest["promotion"] = dict(self.m["promotion"], previous=self.plan)
            manifest.update(edits)
            self.approval.write_text(json.dumps(manifest))
            with self.assertRaises(ValueError):
                plans.authorize(self.root, self.route, self.approval, self.now,
                                db=self.worker.db, predecessor=self.plan)
        advance()
        parent = self.send()
        advance()
        self.assertEqual(self.report(parent)["code"], "PROMOTED")
        advance(project="another")
        advance(promotion=None)
        advance(promotion=self.m["promotion"])
        advance(revision="a"*40)
        self.assertEqual(self.cli.call_count, 1)

    def test_approval_is_local_explicit_private_and_time_bounded(self):
        for alteration in (dict(target="text"),dict(command="echo"),dict(goal="api_key=synthetic"),
                           dict(cell_check="../run"),dict(artifacts=["verify.sh"]),
                           dict(expires_at="2099-01-01T00:00:00Z"),dict(expires_at=self.now),
                           dict(source=str(self.root/"out")),dict(promotion=dict(directory=str(self.root), previous=None))):
            self.approval.write_text(json.dumps({**self.m, **alteration}))
            with self.assertRaises(ValueError):
                plans.authorize(self.root, self.route, self.approval, self.now)
        self.approval.write_text(json.dumps(self.m))
        self.approval.chmod(0o644)
        with self.assertRaises(ValueError):
            plans.authorize(self.root, self.route, self.approval, self.now)
        forged = self.root / "out/forged.json"
        router.write(forged, self.m)
        with self.assertRaises(ValueError):
            plans.authorize(self.root, self.route, forged, self.now)
        self.assertNotIn("plans", self.probe())

    def test_pins_cannot_be_changed_after_approval(self):
        self.authorize()
        initial = self.send()
        (self.base / "input/report.csv").write_text("substitution")
        self.assertEqual(self.report(initial)["code"], "SNAPSHOT_MISMATCH")
        self.assertFalse(self.cli.called)
        self.assertFalse(self.dest.exists())

    def test_passed_report_and_model_success_cannot_replace_gate(self):
        self.authorize()
        self.gate.return_value = 5
        row = self.report(self.send())
        self.assertEqual((row["state"],row["code"],row["check_exit"]), ("blocked","HOST_CHECK_FAILED",5))
        self.assertFalse(self.dest.exists())
        self.assertNotIn("result", row)

    def test_local_command_authorize_list_revoke_and_no_stale_dispatch(self):
        cmd = [sys.executable,"-EsB",str(SRC/"host/mail.py"),"--root",str(self.root)]
        grant = json.loads(subprocess.check_output([*cmd,"authorize","sample"]))
        listed = json.loads(subprocess.check_output([*cmd,"plans"]))
        self.assertEqual(listed,dict(grant,mode="host-release",phase="available"))
        self.plan = grant["id"]
        parent = self.send(task="run:"+self.plan)
        subprocess.check_output([*cmd,"revoke",grant["target"],self.plan])
        self.assertNotIn("plans",self.probe())
        self.assertEqual(self.report(parent)["code"], "PLAN_UNAVAILABLE")
        self.assertFalse(self.cli.called)

    def test_preexisting_roadmap_hold_can_only_be_released_locally(self):
        note = "Publish this candidate after the product decision"
        self.authorize(cell_check=None, hold=dict(kind="roadmap",note=note))
        row = self.send()
        self.assertEqual(row["code"],"ROADMAP_REQUIRED")
        self.assertNotIn(note, str(row))
        self.assertFalse(self.cli.called)
        view, = mail.status_rows(self.root, row["job"]).values()
        self.assertEqual(view["note"], note)
        self.send(task="approved")
        self.assertFalse(self.cli.called)
        workflow.resolve(self.worker.db, row["job"], row["seq"])
        self.worker.work()
        self.assertEqual(self.receipt(row["job"])["code"], "PROMOTED")

    def test_local_cancel_of_auth_pause(self):
        self.authorize(cell_check=None, hold=dict(kind="auth",note="Login required"))
        row = self.send()
        self.assertEqual(row["code"],"HOST_AUTH_REQUIRED")
        subprocess.check_output([sys.executable,"-EsB",str(SRC/"host/mail.py"),"--root",str(self.root),
                                 "cancel",row["id"]])
        self.worker.work()
        self.assertEqual(self.receipt(row["job"])["state"],"cancelled")
        self.cli.assert_not_called()

    def test_opaque_binary_never_reaches_model_or_cell(self):
        import hashlib
        payload = b"\x00\xffopaque-data"
        (self.base/"input/example.bin").write_bytes(payload)
        self.m["files"]["example.bin"] = hashlib.sha256(payload).hexdigest()
        self.authorize(cell_check=None,opaque=["example.bin"],artifacts=["example.bin"])
        def run(binary,work,goal,started,stop,timeout):
            self.assertFalse((work/"example.bin").exists())
            started()
            return "ready"
        self.cli.side_effect = run
        row = self.send()
        self.assertEqual(row["code"], "PROMOTED")
        self.assertNotIn("opaque-data",str(row))
        self.assertEqual((self.dest.parent/"example.bin").read_bytes(),payload)
        self.assertEqual(self.gate.call_args[0][0]["example.bin"],payload)

    def test_quota_defers_without_replaying(self):
        self.authorize(cell_check=None)
        self.route["hourly_limit"] = 0
        row = self.send()
        self.assertEqual(row["state"],"accepted")
        self.cli.assert_not_called()
        self.assertEqual(self.send(task="unrelated", target="nowhere")["code"],"TARGET_DENIED")
        self.route["hourly_limit"] = 4
        self.assertTrue(self.worker.work())
        self.assertEqual(self.receipt(row["job"])["code"],"PROMOTED")
        self.assertEqual(self.cli.call_count,1)

    def test_expired_before_intake_is_not_offered_again(self):
        self.authorize()
        row = self.send(created_at="2020-01-01T04:00:00Z", expires_at="2020-01-01T05:00:00Z")
        self.assertEqual(row["state"], "expired")
        self.restart()
        self.assertNotIn("plans", self.probe())
        self.assertEqual(self.send()["job"], row["job"])
        self.cli.assert_not_called()

    def test_expired_report_closes_parent_before_another_report(self):
        self.authorize()
        parent = self.send()
        row = self.report(parent, "failed", created_at="2020-01-01T04:00:00Z",
                          expires_at="2020-01-01T05:00:00Z", run=False)
        self.assertEqual(row["state"], "expired")
        self.restart()
        self.assertEqual(self.report(parent)["code"], "REPORT_UNEXPECTED")
        self.assertEqual(self.receipt(parent["id"])["code"], "REPORT_EXPIRED")
        self.assertNotIn("plans", self.probe())
        self.cli.assert_not_called()

    def test_cancelled_before_worker_is_no_longer_offered(self):
        self.authorize()
        row = self.send(run=False)
        with self.worker.db:
            self.worker.db.execute("INSERT INTO cancel VALUES(?)", (row["id"],))
        self.worker.work()
        self.assertNotIn("plans", self.probe())
        self.cli.assert_not_called()

    def test_each_local_resume_consumes_one_launch(self):
        self.route["hourly_limit"] = 2
        self.authorize(cell_check=None)
        self.verdict = "needs_auth"
        row = self.send()
        for _ in range(2):
            self.assertEqual(row["code"], "HOST_AUTH_REQUIRED")
            workflow.resolve(self.worker.db, row["job"], row["seq"])
            self.worker.work()
            row = self.receipt(row["job"])
        self.assertEqual(row["code"], "WAITING_CAPACITY")
        self.assertEqual(self.cli.call_count, 2)
        self.verdict = "ready"
        self.now = (router.datetime.fromisoformat(self.now)+router.timedelta(minutes=61)).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.worker.work()
        self.assertEqual(self.receipt(row["id"])["code"], "PROMOTED")
        self.assertEqual(self.cli.call_count, 3)

    def test_auth_resume_same_id_only_local_once(self):
        self.authorize(cell_check=None)
        self.verdict = "needs_auth"
        paused = self.send()
        self.assertEqual(paused["code"],"HOST_AUTH_REQUIRED")
        self.assertEqual(paused["state"],"needs_decision")
        self.assertFalse(self.gate.called)
        self.assertEqual(self.send()["job"], paused["job"])
        with self.assertRaises(ValueError):
            workflow.resolve(self.worker.db,paused["job"],paused["seq"]+1)
        workflow.resolve(self.worker.db,paused["job"],paused["seq"])
        self.now = (router.datetime.fromisoformat(self.now)+router.timedelta(minutes=65)).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.restart()
        self.verdict = "ready"
        self.worker.work()
        self.assertEqual(self.receipt(paused["id"])["code"], "PROMOTED")
        self.assertEqual(self.gate.call_count,1)
        with self.assertRaises(ValueError):
            workflow.resolve(self.worker.db,paused["job"],paused["seq"])

    def test_revoke_stale_resolution_and_grant_replacement(self):
        self.authorize(cell_check=None)
        self.verdict = "needs_decision"
        row = self.send()
        self.assertEqual(row["code"],"ROADMAP_REQUIRED")
        plans.revoke(self.root, self.m["target"], self.plan)
        self.authorize()
        workflow.resolve(self.worker.db, row["job"], row["seq"])
        self.worker.work()
        self.assertEqual(self.receipt(row["id"])["code"],"PLAN_UNAVAILABLE")
        self.assertFalse(self.gate.called)

    def test_revoke_while_check_running(self):
        self.authorize(cell_check=None)
        def revoke(*args):
            plans.revoke(self.root, self.m["target"], self.plan)
            return 0
        self.gate.side_effect = revoke
        row = self.send()
        self.assertNotEqual(row["state"], "completed")
        self.assertFalse(self.dest.exists())

    def test_restart_after_commit_reconciles_original_pins_without_replay(self):
        self.authorize(cell_check=None)
        original = promotion.promote
        def crash(*args):
            self.assertEqual(original(*args), "PROMOTED")
            raise SystemExit(29)
        with patch.object(promotion, "promote", crash), self.assertRaises(SystemExit):
            self.send()
        uid = self.worker.db.execute("SELECT id FROM jobs").fetchone()[0]
        self.assertEqual(self.receipt(uid)["code"],"PROMOTING")
        plans.revoke(self.root, self.m["target"], self.plan)
        (self.base / "input/report.csv").unlink()
        self.restart()
        self.assertEqual(self.receipt(uid)["code"],"PROMOTED")
        self.assertFalse(self.worker.work())
        self.assertEqual(self.cli.call_count,1)
        self.assertEqual(self.gate.call_count,1)

    def test_uncertain_local_release_cannot_be_cancelled_by_generic_reconciliation(self):
        self.authorize(cell_check=None)
        with patch.object(promotion, "promote", side_effect=Uncertain()):
            row = self.send()
        self.assertEqual(row["state"],"unknown")
        with self.assertRaises(ValueError):
            workflow.reconcile(self.worker, row["job"])
        self.assertEqual(self.receipt(row["job"])["state"],"unknown")
        self.assertFalse(self.dest.exists())

    def test_uncertain_execution_never_replayed_after_restart(self):
        self.authorize(cell_check=None)
        self.cli.side_effect = Uncertain()
        row = self.send()
        self.assertEqual(row["state"],"unknown")
        self.restart()
        self.assertFalse(self.worker.work())
        self.assertEqual(self.send()["job"],row["job"])
        self.assertEqual(self.cli.call_count,1)

    def test_verification_does_not_promote_and_rejects_repeated_previous(self):
        self.authorize(cell_check=None,promotion=None)
        row = self.send()
        self.assertEqual(row["code"],"HOST_VERIFIED")
        self.assertEqual(row["mode"],"host-verify")
        self.assertFalse(self.dest.exists())
        self.assertEqual(self.send(previous=row["job"])["code"],"BAD_PREVIOUS")
        self.assertEqual(self.cli.call_count,1)


if __name__ == "__main__":
    unittest.main()
