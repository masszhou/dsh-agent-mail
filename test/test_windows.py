"""Real durable Host turns with a synthetic Git repo, fake HTTPS and a scripted native CLI."""
import json
from pathlib import Path
import unittest
from unittest.mock import patch

if __package__:
    from . import test_autonomous_cli as stream, test_git_source as git, test_delegation as fixture
else:
    import test_autonomous_cli as stream, test_git_source as git, test_delegation as fixture
import appserver
import consent
import grants
import native
import windows
import workflow


class WindowFlow(unittest.TestCase):
    def setUp(self):
        h = self.host = fixture.Delegation()
        g = self.repo = git.Fixture()
        for suite in (h,g):
            self.addCleanup(suite.doCleanups)
            suite.setUp()
        h.issue(runtime="host-cli",input="git",ref=git.BRANCH,repository=str(g.root),
                report=True,share="cell",desktop=dict(review="ask",bindings=[],mcp=False),
                window=dict(minutes=60,max_minutes=120),staging=True,preview_domain="preview.invalid")
        self.turns = []
        self.after = 404
        self.crash = False
        self.status = "done"
        self.live = True
        self.enterContext(patch.object(appserver,"events",side_effect=self.events))
        self.enterContext(patch.object(native.Witness,"_get",side_effect=self.observe))
        self.enterContext(patch.object(native.Witness,"_retirement_status",side_effect=lambda:self.after))

    def observe(self,path):
        if self.live:
            return dict(path=path,status=200,bytes=2,response_sha256="b"*64)

    def events(self,args,env,work,prompt,schema,halt,deadline,review,mode,observe,*,allow_mcp):
        packet = json.loads(prompt)
        host = packet["host"]
        info = host["window"]
        self.turns.append(packet)
        yield {"type":"thread.started"}
        yield {"type":"turn.started"}
        if self.crash:
            raise fixture.PowerLoss()
        path = Path(info["recovery_directory"])
        self.assertIn("MAIL_RECOVERY"," ".join(args))
        self.assertEqual((work/"project/sample.txt").read_bytes(),b"sample\n")
        if info["action"]=="open":
            (path/"inventory").write_text("private fixture")
        elif info["action"]!="close":
            self.assertEqual((path/"inventory").read_text(),"private fixture")
        if info["action"]!="close":
            (work/"ready.json").write_text('{"path":"/health"}')
            self.assertFalse(halt())
            self.assertTrue((work/"witness.json").exists())
        if host["intent"]=="deliver":
            (work/"output/notes.txt").write_text("measured")
        marker = host["verification_marker"]
        yield from stream.command("last","test -e project/sample.txt && echo "+marker,stdout=marker)
        yield stream.answer(self.status,"Observed",nonce=packet["nonce"])
        yield stream.END

    def send(self,action,parent=None,goal="Check",revision=None,intent="inspect"):
        h = self.host
        suffix = ":"+parent if parent else ""
        return h.send(goal,task=f"delegate:{h.key}:{intent}:{revision or self.repo.tip}:{action}{suffix}")

    def approve(self,choice="window"):
        h=self.host
        item,=consent.pending(h.root)
        consent.command(h.root,dict(action="answer",id=item["id"],nonce=item["nonce"],choice=choice),h.route)
        self.assertTrue(h.worker.work())
        return h.receipt(item["job"])

    def probe(self):
        return self.host.probe((2,5))["windows"][0].get("current")

    def proof(self,row):
        report=json.loads((self.host.root/"in"/("report-"+row["id"]+".json")).read_bytes())
        return report["deployment"]

    def start(self):
        self.assertEqual(self.send("open",intent="deliver")["code"],"AWAITING_APPROVAL")
        self.assertEqual(self.probe()["state"],"preparing")
        row=self.approve()
        self.assertEqual(row["code"],"AGENT_DELIVERED")
        self.assertEqual(json.loads(row["result"])["cleanup"],"workspace_removed")
        return row

    def test_window_restarts_no_refetch_feedback_extend_and_close(self):
        h=self.host
        start=self.start()
        self.assertFalse(self.proof(start)["removed"])
        root=start["id"]
        active=self.probe()
        self.assertEqual(active["origin"],self.proof(start)["window"]["origin"])
        self.assertEqual(active["expires_at"],windows.later(h.now,60))
        self.assertEqual(active["latest"],root)
        with self.assertRaises(ValueError):
            grants.revoke(h.root,"worker",h.key)
        h.restart()
        (self.repo.git/git.BRANCH).unlink()
        h.now=windows.later(h.now,12)
        second=self.send("continue",root,"User saw a problem")
        self.assertEqual(second["code"],"AGENT_EXECUTED")
        self.assertEqual(self.turns[-1]["untrusted_cell"]["prior_turns"][0]["goal"],"Check")
        self.assertEqual(self.probe()["expires_at"],active["expires_at"])
        self.assertEqual(self.send("close",root)["code"],"DELEGATION_DENIED")
        self.assertEqual(self.send("extend",second["id"],revision="a"*40)["code"],"DELEGATION_DENIED")
        extension=self.send("extend",second["id"])
        self.assertEqual(self.probe()["expires_at"],windows.later(active["expires_at"],60))
        self.assertEqual(self.send("extend",extension["id"])["code"],"DELEGATION_DENIED")
        h.restart()
        close=self.send("close",extension["id"])
        ledger=self.turns[-1]["host"]["window"]["prior_attempts"]
        self.assertEqual([a["job"] for a in ledger],[root,second["id"],extension["id"]])
        self.assertTrue(all(a["operator_start_recorded"] and a["recorded_steps"] for a in ledger))
        self.assertNotIn("User saw a problem",json.dumps(ledger))
        self.assertEqual(self.proof(close)["withdrawn_status"],404)
        self.assertIsNone(self.probe())
        self.assertEqual(len({p["host"]["preview_origin"] for p in self.turns}),1)
        self.assertEqual(len(self.turns),4)
        key=consent.window_key(h.key,{"id":root})
        self.assertTrue(consent.remember(h.root,key,"task"))
        consent.remember(h.root,h.key,"cli-fixture",True)
        consent.remember(h.root,key,"cli-fixture",True)
        self.assertFalse(h.worker.work())
        self.assertFalse(consent.remember(h.root,key,"task"))
        self.assertFalse(consent.remember(h.root,key,"cli-fixture"))
        self.assertTrue(consent.remember(h.root,h.key,"cli-fixture"))
        self.assertFalse((h.root/"private/windows"/root).exists())
        grants.revoke(h.root,"worker",h.key)

    def test_reviewed_snapshot_survives_remote_loss_before_approval(self):
        self.assertEqual(self.send("open",intent="deliver")["code"],"AWAITING_APPROVAL")
        (self.repo.git/git.BRANCH).unlink()
        self.host.restart()
        self.assertEqual(self.approve()["code"],"AGENT_DELIVERED")
        self.assertEqual(self.probe()["state"],"ready")

    def test_unsuccessful_followup_withholds_address_until_rechecked(self):
        uid=self.start()["id"]
        before=self.probe()
        self.status="blocked"
        res=self.send("continue",uid)
        self.assertEqual(res["code"],"AGENT_INCOMPLETE")
        self.assertEqual(self.probe()["state"],"unverified")
        self.assertIsNone(self.probe()["origin"])
        self.assertEqual(self.probe()["expires_at"],before["expires_at"])
        self.assertEqual(self.send("extend",res["id"])["code"],"DELEGATION_DENIED")
        self.status="done"
        self.assertEqual(self.send("continue",res["id"])["state"],"completed")
        self.assertEqual(self.probe()["origin"],before["origin"])
        self.assertEqual(self.probe()["expires_at"],before["expires_at"])

    def test_failed_extension_still_closes_at_original_expiry(self):
        uid=self.start()["id"]
        self.status="blocked"
        self.assertEqual(self.send("extend",uid)["state"],"blocked")
        self.assertEqual(self.probe()["state"],"unverified")
        self.host.now=windows.later(self.host.now,61)
        self.status="done"
        self.host.restart()
        self.assertTrue(self.host.worker.work())
        self.assertIsNone(self.probe())
        self.assertEqual(self.turns[-1]["host"]["window"]["action"],"close")

    def test_expiry_runs_one_cleanup_after_restart(self):
        root=self.start()["id"]
        h=self.host
        h.now=windows.later(h.now,61)
        h.restart()
        self.assertIsNone(self.probe()["origin"])
        self.assertTrue(h.worker.work())
        self.assertIsNone(self.probe())
        self.assertFalse(h.worker.work())
        self.assertEqual([x["host"]["window"]["action"] for x in self.turns],["open","close"])
        self.assertEqual(self.send("continue",root)["code"],"DELEGATION_DENIED")
        self.assertEqual(self.send("open",intent="deliver")["code"],"AWAITING_APPROVAL")

    def test_expiry_waits_for_exact_grant_and_recovers_rejection_before_claim(self):
        self.start()
        h=self.host
        h.now=windows.later(h.now,61)
        original=grants.active(h.root,h.route)["worker"]
        def count():
            return h.worker.db.execute("SELECT COUNT(*) FROM deliveries").fetchone()[0]
        with patch.object(grants,"active",return_value={"worker":dict(original,generation="a"*64)}):
            self.assertFalse(h.worker.work())
            self.assertEqual(count(),1)
        windows.tick(h.worker)
        self.assertEqual(count(),2)
        with patch.object(grants,"active",return_value={}):
            self.assertTrue(h.worker.work())
            self.assertEqual(h.worker.db.execute("SELECT code FROM jobs WHERE source='host'").fetchone()[0],
                             "GRANT_UNAVAILABLE")
            for _ in range(3):
                self.assertFalse(h.worker.work())
            self.assertEqual(count(),2)
        h.restart()
        self.assertTrue(h.worker.work())
        self.assertFalse(h.worker.work())
        self.assertEqual(count(),3)
        self.assertIsNone(self.probe())
        self.assertEqual([x["host"]["window"]["action"] for x in self.turns],["open","close"])

    def test_cell_close_expiring_in_queue_preserves_host_cleanup(self):
        h=self.host
        h.route["hourly_limit"]=1
        root=self.start()["id"]
        task=f"delegate:{h.key}:inspect:{self.repo.tip}:close:{root}"
        row=h.send("End early",task=task,expires_at=windows.later(h.now,1))
        self.assertEqual(row["code"],"WAITING_CAPACITY")
        h.now=windows.later(h.now,2)
        h.restart()
        self.assertTrue(h.worker.work())
        self.assertEqual(h.receipt(row["id"])["code"],"EXPIRED")
        self.assertEqual(self.probe()["latest"],root)
        self.assertEqual(self.probe()["state"],"ready")
        self.assertFalse(h.worker.work())
        # A second queued close would outlive the environment. The Host
        # must retire it at the original deadline, even after a restart.
        retry=self.send("close",root,"End before expiry")
        self.assertEqual(retry["code"],"WAITING_CAPACITY")
        h.now=windows.later(h.now,58)
        h.restart()
        h.worker.work()
        self.assertEqual(h.receipt(retry["id"])["code"],"EXPIRED")
        self.assertTrue(h.worker.work())
        self.assertFalse(h.worker.work())
        self.assertIsNone(self.probe())
        self.assertEqual([x["host"]["window"]["action"] for x in self.turns],["open","close"])
        self.assertEqual(h.worker.db.execute("SELECT COUNT(*) FROM jobs WHERE source='host'").fetchone()[0],1)

    def test_unclaimed_close_envelope_can_expire_during_sleep(self):
        self.start()
        h=self.host
        h.now=windows.later(h.now,61)
        windows.tick(h.worker)
        h.now=windows.later(h.now,61)
        h.restart()
        self.assertTrue(h.worker.work())
        self.assertEqual(h.worker.db.execute("SELECT code FROM jobs WHERE source='host'").fetchone()[0],"EXPIRED")
        self.assertTrue(h.worker.work())
        self.assertFalse(h.worker.work())
        self.assertIsNone(self.probe())
        self.assertEqual([x["host"]["window"]["action"] for x in self.turns],["open","close"])

    def test_unclaimed_local_cancel_is_not_an_authorization_to_retry(self):
        root=self.start()["id"]
        h=self.host
        h.now=windows.later(h.now,61)
        windows.tick(h.worker)
        with h.worker.db:
            h.worker.db.execute("INSERT INTO cancel SELECT id FROM jobs WHERE source='host'")
        self.assertTrue(h.worker.work())
        h.restart()
        self.assertFalse(h.worker.work())
        self.assertEqual(self.probe()["state"],"failed")
        self.assertEqual(len(self.turns),1)
        self.assertEqual(self.send("close",root)["code"],"AGENT_EXECUTED")
        self.assertIsNone(self.probe())

    def test_expiry_close_keeps_its_own_auth_wait_and_resumes_only_cleanup(self):
        self.start()
        h=self.host
        h.now=windows.later(h.now,61)
        self.status="needs_auth"
        self.assertTrue(h.worker.work())
        h.now=windows.later(h.now,5)
        h.restart()
        self.assertFalse(h.worker.work())
        uid,seq,code=h.worker.db.execute("SELECT id,seq,code FROM jobs WHERE source='host'").fetchone()
        self.assertEqual(code,"HOST_AUTH_REQUIRED")
        self.assertEqual(self.probe()["state"],"closing")
        workflow.resolve(h.worker.db,uid,seq)
        self.status="done"
        self.assertTrue(h.worker.work())
        self.assertTrue(self.turns[-1]["host"]["window"]["resumed"])
        self.assertEqual(self.proof(h.receipt(uid))["withdrawn_status"],404)
        self.assertIsNone(self.probe())
        self.assertEqual([x["host"]["window"]["action"] for x in self.turns],["open","close","close"])

    def test_close_auth_wait_is_bounded_and_timeout_does_not_retry_itself(self):
        self.start()
        h=self.host
        self.status="needs_auth"
        h.now=windows.later(h.now,61)
        self.assertTrue(h.worker.work())
        h.now=windows.later(h.now,60)
        self.assertFalse(h.worker.work())
        current=self.probe()
        self.assertEqual(current["state"],"failed")
        self.assertEqual(h.receipt(current["latest"])["code"],"EXPIRED")
        self.assertFalse(h.worker.work())
        self.assertEqual(len(self.turns),2)

    def test_cleanup_failure_stays_visible_until_verified_retry(self):
        root=self.start()["id"]
        self.after=503
        reply=self.send("close",root)
        self.assertEqual(reply["state"],"unknown")
        self.assertEqual(self.probe()["state"],"unknown")
        self.assertIsNone(self.probe()["origin"])
        self.assertFalse(self.host.worker.work())
        self.after=410
        row=self.send("close",reply["id"])
        prior=self.turns[-1]["host"]["window"]["prior_attempts"][-1]
        self.assertEqual((prior["job"],prior["state"],prior["previously_uncertain"]),
                         (reply["id"],"unknown",True))
        self.assertEqual(self.proof(row)["withdrawn_status"],410)
        self.assertIsNone(self.probe())

    def test_crash_before_witness_closes_without_inventing_live_proof(self):
        self.send("open")
        self.crash=True
        with self.assertRaises(fixture.PowerLoss):
            self.approve()
        self.host.restart()
        self.crash=False
        self.assertTrue(self.host.worker.work())
        self.assertIsNone(self.probe())
        uid=self.host.worker.db.execute("SELECT id FROM jobs WHERE source='host'").fetchone()[0]
        record=self.proof(self.host.receipt(uid))
        self.assertTrue(record["absence_only"])
        self.assertNotIn("status",record)

    def test_refused_open_never_launches_or_creates_cleanup_job(self):
        self.send("open")
        self.assertEqual(self.approve("deny")["code"],"APPROVAL_DENIED")
        self.assertIsNone(self.probe())
        self.assertFalse(self.host.worker.work())
        self.assertFalse(self.turns)

    def test_stale_delivery_cannot_trigger_redeployment(self):
        row=self.start()
        again=self.send("open",intent="deliver")
        self.assertEqual(again["job"],row["job"])
        self.assertEqual(self.send("open",goal="new goal")["code"],"DELEGATION_DENIED")
        self.assertEqual(len(self.turns),1)

    def test_error_after_live_observation_leads_to_cleanup(self):
        self.status="blocked"
        self.send("open")
        result=self.approve()
        self.assertEqual(result["code"],"AGENT_INCOMPLETE")
        self.assertEqual(json.loads(result["result"])["cleanup"],"workspace_removed")
        self.assertEqual(self.probe()["state"],"unknown")
        self.status="done"
        self.assertTrue(self.host.worker.work())
        self.assertIsNone(self.probe())

