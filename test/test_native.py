"""Offline Host CLI acceptance through real mailboxes, grants, audit rows and reports."""
import hashlib
import json
import subprocess
import sys
import unittest
from unittest.mock import patch
from uuid import uuid4

if __package__:
    from . import test_autonomous_cli as stream, test_delegation as fixture
else:
    import test_autonomous_cli as stream, test_delegation as fixture

import git_source
import native


FIRST = "a"*40
SECOND = "b"*40
TREE = "c"*40
BRANCH = "refs/heads/topic/review"
MARKER = "verified_" + "e"*20
VERIFY = "test -s project/sample && echo " + MARKER
FILES = {"sample":b"synthetic data", "bin/inspect":b"fixture", "empty":b"", ".config":b"binary\0data"}


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


class NativeMailbox(unittest.TestCase):
    def test_native_browser_guidance_avoids_mac_crash_dialogs(self):
        for name in ("Chrome","Chromium","Firefox","WebKit","headless variants","Lightpanda"):
            self.assertIn(name, native.RULES)

    def setUp(self):
        # Compose these helpers without registering their tests a second time.
        host = self.host = fixture.Delegation()
        self.addCleanup(host.doCleanups)
        host.setUp()
        host.config.update(runtime="host-cli", input="git", report=True, ref=BRANCH,
                           repository=str(host.root.parent/"offline-repository"), tracking="origin",
                           tools=[str(host.root.parent/"test-tools/bin")])
        self.tip = FIRST
        self.outcome = "done"
        self.confirm = True
        self.stage = dict(kind="host-cli", remote=False, tls_verified=True, ports_closed=True,
                          removed=True, path="/check", status=200, bytes=2, response_sha256=digest(b"ok"))
        self.acquire = self.enterContext(patch.object(git_source, "acquire", side_effect=self.checkout))
        self.operator = self.enterContext(patch.object(native, "run", side_effect=self.run_cli))
        self.workspaces = []
        self.observed = []

    def checkout(self, config, revision=None, *, checkout=None):
        # Different commits are allowed to have identical trees.
        commit = self.tip if revision is None else revision
        if commit not in (FIRST, SECOND):
            raise ValueError("Unavailable synthetic commit")
        if checkout is not None:
            (checkout/".git").mkdir(parents=True, mode=0o700)
            (checkout/".git/HEAD").write_text(commit+"\n")
        return dict(FILES), dict(revision=commit, tree=TREE, ref=BRANCH, files=len(FILES),
                                 bytes=sum(map(len,FILES.values())), executable=["bin/inspect"])

    def run_cli(self, binary, work, request, started, stop, progress, *, audit, record, deployment=None, tools=()):
        # Only the actual CLI process is replaced. Its event parser and privacy
        # filters must observe every step, including an unsuccessful first try.
        project = work/"project"
        self.workspaces.append(work)
        self.observed.append(dict(head=(project/".git/HEAD").read_text().strip(),
                                  executable=(project/"bin/inspect").stat().st_mode & 0o111,
                                  source={k:(project/k).read_bytes() for k in FILES},
                                  request=request, tools=tools, staging=deployment is not None))
        events = [{"type":"thread.started"}, {"type":"turn.started"}]
        if self.outcome == "done":
            events.extend(stream.command("first","test -e project/old",1,"failed",self.host.config["brief"]))
            events.extend(stream.command("last",VERIFY,stdout=MARKER if self.confirm else "unverified"))
        events.extend((stream.answer(self.outcome,"Synthetic observation"),stream.END))
        verdict = stream.cli._read(events, stream.NONCE, MARKER, started, audit, record)
        if deployment is not None and self.stage:
            deployment.update(self.stage)
            if self.stage.get("removed") is True:
                progress("HOST_STAGE_REMOVED")
        for path, data in self.host.files.items():
            (work/"output"/path).write_bytes(data)
        if self.host.during_run:
            self.host.during_run(work, stop)
        if getattr(self,"precheck",False):
            probe = native.DeliveryCheck(work)
            (work/"check-output.json").write_text("1")
            probe.poll()
            verdict["checked_output"] = probe.accepted
            if self.precheck == "changed":
                (work/"output/notes.txt").write_text("different")
        return verdict

    def send(self, revision=None, intent="inspect", **options):
        suffix = "" if revision is None else ":" + revision
        return self.host.send(task=f"delegate:{self.host.key}:{intent}{suffix}", **options)

    def report(self, row):
        return self.host.root / "in" / ("report-" + row["job"] + ".json")

    def withheld(self, row):
        self.assertIn(row["state"], ("rejected","blocked","unknown"))
        self.assertNotIn("check_exit", row)
        self.assertFalse(self.report(row).exists())
        self.assertFalse((self.host.delivery/row["job"]).exists())
        self.assertFalse((self.host.root/"in"/("delivery-"+row["job"]+".json")).exists())

    def test_v5_only_public_grant_and_no_legacy_route(self):
        host = self.host
        host.issue(staging=True, share="cell")
        for versions in ((2,), (2,3), (2,3,4)):
            reply = host.probe(versions)
            self.assertNotIn(host.grant["target"], reply["targets"])
            self.assertEqual(reply.get("grants",[]), [])
        reply = host.probe((2,3,4,5))
        self.assertEqual((reply["selected"],reply["busy"]),(5,False))
        self.assertEqual(reply["grants"], [dict(id=host.key, target="worker", project="sample", scope="deliver",
                         runtime="host-cli", input="git", ref=BRANCH, report=True, share="cell", staging=True)])
        self.assertEqual(json.loads(host.command("grants")),host.grant)
        self.assertEqual(dict(zip(reply["targets"],reply["access"]))["worker"], "host-agent")
        self.assertFalse(host.worker.db.execute("SELECT 1 FROM jobs").fetchone())
        self.acquire.assert_not_called()
        self.operator.assert_not_called()

    def test_native_and_git_grants_require_report_and_valid_host_inputs(self):
        host = self.host
        original = dict(host.config)
        for edit in (dict(report=False), dict(report=1), dict(ref="HEAD"), dict(ref="refs/heads/bad..name"),
                     dict(input="cell"), dict(image="1"*64), dict(connection="unexpected",staging=True),
                     dict(tools=["relative"]), dict(tools=[]), dict(tracking="other")):
            host.config = dict(original)
            with self.subTest(edit=edit), self.assertRaises(ValueError):
                host.issue(**edit)
        for runtime in ("host-cli","isolated-linux"):
            host.config = dict(original,runtime=runtime)
            host.config.pop("report")
            if runtime=="isolated-linux":
                host.config.pop("tools")
                host.config["image"] = "e"*64
            with self.subTest(runtime=runtime), self.assertRaises(ValueError):
                host.issue()
        self.assertEqual(host.probe((2,3,4,5))["grants"],[])
        self.acquire.assert_not_called()
        self.operator.assert_not_called()

    def test_requested_revision_must_be_full_and_available_without_branch_fallback(self):
        host = self.host
        host.issue(scope="inspect")
        for candidate in ("", "HEAD", FIRST[:7], FIRST.upper(), FIRST+"0", "b"*64, "refs/heads/main", FIRST+":other"):
            with self.subTest(candidate=candidate):
                self.withheld(self.send(candidate))
        self.withheld(self.send(FIRST,intent="deliver"))
        self.acquire.assert_not_called()
        missing = "f"*40
        blocked = self.send(missing)
        self.withheld(blocked)
        self.assertEqual(blocked["code"],"PROJECT_UNAVAILABLE")
        self.assertEqual(self.acquire.call_args.args[1],missing)
        self.operator.assert_not_called()
        host.cli.assert_not_called()
        host.linux.assert_not_called()
        host.legacy.assert_not_called()

    def test_unpinned_same_commit_is_reused_and_a_new_commit_reruns_even_for_identical_files(self):
        host = self.host
        host.issue()
        first = self.send()
        self.assertEqual(first["code"],"AGENT_EXECUTED")
        host.restart()
        self.assertEqual(self.send()["job"],first["job"])
        self.tip = SECOND
        next_task = self.send()
        self.assertNotEqual(first["job"],next_task["job"])
        old, new = (json.loads(row["result"]) for row in (first,next_task))
        self.assertEqual((old["revision"],new["revision"]),(FIRST,SECOND))
        self.assertEqual(old["snapshot"],new["snapshot"])
        self.assertEqual(host.receipt(first["id"]),first)
        self.assertEqual(self.send()["job"],next_task["job"])
        self.assertEqual(self.operator.call_count,2)

    def test_discovery_stays_busy_during_git_checkout_and_dedup(self):
        host = self.host
        host.issue()
        popen = subprocess.Popen
        calls = []

        def delayed(*args, **kwargs):
            # Queue a real hello only once acquisition is underway. No scan()
            # may run here, since it could admit a second delivery recursively.
            uid = str(uuid4())
            fixture.router.write(host.root/"out"/("hello-"+uid+".json"),
                                 dict(hello=1,id=uid,versions=[2,5],created_at=host.now))
            def wait_for_hello(_command, **options):
                return popen([sys.executable, "-EsB", "-c", "import time; time.sleep(.4)"], **options)
            with patch.object(subprocess, "Popen", side_effect=wait_for_hello):
                git_source._git(host.root,"rev-parse","HEAD")
            reply = host.receipt("hello-"+uid)
            self.assertEqual((reply["selected"],reply["busy"]), (5,True))
            calls.append("checkout" in kwargs)
            return self.checkout(*args, **kwargs)

        self.acquire.side_effect = delayed
        first = self.send()
        self.assertEqual(first["code"], "AGENT_EXECUTED")
        self.assertEqual(self.send()["job"], first["job"])
        self.assertEqual(calls, [True,False])
        self.operator.assert_called_once()

    def test_cancel_during_acquisition_never_dispatches_or_publishes(self):
        host = self.host
        host.issue()
        pending = self.send(run=False)
        def cancelled(*args, **kwargs):
            host.command("cancel",pending["id"])
            raise ValueError("Interrupted synthetic checkout")
        self.acquire.side_effect = cancelled
        host.worker.work()
        row = host.receipt(pending["id"])
        self.assertEqual((row["state"],row["code"],row["next"]), ("cancelled","CANCELLED","none"))
        self.assertFalse(self.report(row).exists())
        self.assertFalse(host.worker.db.execute("SELECT 1 FROM source_pins").fetchone())
        self.operator.assert_not_called()

    def test_revocation_during_acquisition_prevents_dispatch(self):
        host = self.host
        host.issue()
        def revoked(*args, **kwargs):
            fixture.grants.revoke(host.root,host.config["target"],host.key)
            raise ValueError("Synthetic grant withdrawal")
        self.acquire.side_effect = revoked
        row = self.send()
        self.assertEqual((row["state"],row["code"]), ("blocked","GRANT_UNAVAILABLE"))
        self.assertFalse(host.worker.db.execute("SELECT 1 FROM source_pins").fetchone())
        self.operator.assert_not_called()

    def test_shutdown_during_acquisition_preserves_pending_delivery(self):
        host = self.host
        host.issue()
        pending = self.send(run=False)
        def stopping(*args, **kwargs):
            host.worker.stopping = True
            raise ValueError("Stopping synthetic checkout")
        self.acquire.side_effect = stopping
        self.assertFalse(host.worker.work())
        self.assertEqual(host.receipt(pending["id"])["state"], "accepted")
        self.operator.assert_not_called()
        self.acquire.side_effect = self.checkout
        host.restart()
        self.assertTrue(host.worker.work())
        self.assertEqual(host.receipt(pending["id"])["code"], "AGENT_EXECUTED")
        self.operator.assert_called_once()

    def test_shutdown_during_ref_dedup_rechecks_on_restart_without_redispatch(self):
        host = self.host
        host.issue()
        original = self.send()
        incoming = str(uuid4())
        packet = json.loads((host.root/"out"/(original["id"]+".json")).read_bytes())
        fixture.router.write(host.root/"out"/(incoming+".json"), dict(packet,id=incoming))
        def stopping(*args, **kwargs):
            host.worker.stopping = True
            raise ValueError("Interrupted synthetic comparison")
        self.acquire.side_effect = stopping
        host.worker.scan()
        self.assertFalse((host.root/"in"/(incoming+".json")).exists())
        self.assertEqual(host.worker.db.execute("SELECT COUNT(*) FROM jobs").fetchone()[0],1)
        self.acquire.side_effect = self.checkout
        host.restart()
        host.worker.scan()
        self.assertFalse(host.worker.work())
        self.assertEqual(host.receipt(incoming)["job"], original["job"])
        self.assertEqual(host.receipt(original["id"]), original)
        self.operator.assert_called_once()

    def test_auto_ref_dedup_needs_a_complete_revision_from_the_source_reader(self):
        self.host.issue()
        first = self.send()
        self.assertEqual(first["code"],"AGENT_EXECUTED")
        original = self.report(first).read_bytes()

        def malformed(*args, **kwargs):
            files, meta = self.checkout(*args, **kwargs)
            meta.pop("revision")
            return files, meta

        self.acquire.side_effect = malformed
        denied = self.send()
        self.assertNotEqual(first["job"],denied["job"])
        self.withheld(denied)
        self.assertEqual(self.host.receipt(first["id"]),first)
        self.assertEqual(self.report(first).read_bytes(),original)
        self.operator.assert_called_once()

    def test_no_retry_until_the_original_missing_commit_becomes_available(self):
        self.host.issue()
        self.acquire.side_effect = ValueError("Unavailable synthetic commit")
        missing = self.send(FIRST)
        self.withheld(missing)
        self.assertEqual(self.send(FIRST)["job"],missing["job"])
        self.operator.assert_not_called()
        self.acquire.side_effect = self.checkout
        self.tip = SECOND
        self.host.restart()
        current = self.send(FIRST)
        self.assertNotEqual(current["job"],missing["job"])
        self.assertEqual(json.loads(current["result"])["revision"],FIRST)
        self.assertEqual(self.send(FIRST)["job"],current["job"])
        self.operator.assert_called_once()

    def test_missing_stored_revision_must_not_silently_substitute_a_new_branch_tip(self):
        host = self.host
        host.issue()
        self.outcome = "needs_cell"
        question = self.send()
        self.assertEqual(question["code"],"CELL_INPUT_REQUIRED")
        with host.worker.db:
            host.worker.db.execute("DELETE FROM source_pins WHERE job=?", (question["job"],))
        host.restart()
        self.outcome = "done"
        self.tip = SECOND
        self.withheld(host.respond(question))
        self.operator.assert_called_once()

    def test_incomplete_or_inconsistent_checkout_cannot_claim_the_requested_revision(self):
        self.host.issue()
        for field, value in (("revision",None), ("revision",SECOND), ("tree","short"), ("ref","refs/heads/other")):
            with self.subTest(field=field,value=value):
                def contradictory(*args, **kwargs):
                    files, metadata = self.checkout(*args, **kwargs)
                    if value is None:
                        metadata.pop(field)
                    else:
                        metadata[field] = value
                    return files, metadata
                self.acquire.side_effect = contradictory
                row = self.send(FIRST,goal="Check metadata " + field + str(value))
                self.withheld(row)
                self.operator.assert_not_called()

    def test_explicit_revision_runs_native_cli_without_deploying_or_exposing_private_details(self):
        host = self.host
        host.issue()
        self.tip = SECOND
        row = self.send(FIRST)
        self.assertEqual((row["code"],row["check_exit"]),("AGENT_EXECUTED",0))
        proof = json.loads(row["result"])
        self.assertEqual((proof["runtime"],proof["revision"],proof["tree"],proof["cleanup"]),
                         ("host-cli",FIRST,TREE,"removed"))
        self.assertEqual(proof["snapshot"],fixture.fingerprint(FILES))
        self.assertNotIn("bundle",proof)
        self.assertNotIn("artifact",proof)
        self.assertNotIn("returned",proof)
        self.assertFalse(host.delivery.exists())
        self.assertEqual(self.observed[0]["head"],FIRST)
        self.assertEqual(self.observed[0]["source"],FILES)
        self.assertEqual(self.observed[0]["executable"],0o111)
        self.assertEqual(self.observed[0]["tools"],host.config["tools"])
        self.assertFalse(self.observed[0]["staging"])
        data = self.observed[0]["request"]
        self.assertEqual(data["source"],dict(revision=FIRST,tree=TREE,ref=BRANCH,files=len(FILES),
                                            bytes=sum(map(len,FILES.values()))))
        self.assertEqual((data["task"],data["intent"]),("Check the inputs","inspect"))
        self.assertNotIn("repository",data)
        self.assertFalse(self.workspaces[0].exists())
        view = host.view(row)
        self.assertEqual([e["code"] for e in view["events"]][-4:],
                         ["HOST_CLI_WORKING","HOST_CLI_VERIFIED","HOST_WORKSPACE_REMOVED","AGENT_EXECUTED"])
        raw = self.report(row).read_bytes()
        self.assertEqual(digest(raw),proof["report"])
        report = json.loads(raw)
        self.assertEqual(report["job"],row["job"])
        self.assertNotIn("deployment",report)
        for field in ("target","grant","snapshot","trace","commands","revision","tree"):
            self.assertEqual(report[field],proof[field])
        for field in ("report","revision","tree"):
            self.assertEqual(view[field],proof[field])
        self.assertEqual(report["commands"],2)
        self.assertEqual({entry["path"]:(entry["sha256"],entry["size"],entry["mode"])
                          for entry in report["source"]},
                         {k:(digest(v),len(v),"100755" if k=="bin/inspect" else "100644") for k,v in FILES.items()})
        self.assertEqual([(s["action"],s["exit"],s["verified"]) for s in report["steps"]],
                         [("run",1,False),("verify",0,True)])
        self.assertEqual(report["steps"][-1]["program_sha256"],digest(VERIFY.encode()))
        self.assertEqual(report["steps"][-1]["output_sha256"],digest(MARKER.encode()))
        self.assertEqual([(c["program_digest"],c["output_digest"]) for c in view["checks"]],
                         [(s["program_sha256"],s["output_sha256"]) for s in report["steps"]])
        for hidden in (host.config["brief"],host.config["repository"],host.config["tools"][0],MARKER):
            self.assertNotIn(hidden,json.dumps([proof,report,view]))
        self.assertEqual(self.send(FIRST)["job"],row["job"])
        self.operator.assert_called_once()
        host.cli.assert_not_called()
        host.linux.assert_not_called()
        host.legacy.assert_not_called()

    def test_native_delivery_and_report_are_independent_recoverable_projections(self):
        host = self.host
        host.issue(share="cell")
        row = self.send(intent="deliver")
        self.assertEqual(row["code"],"AGENT_DELIVERED")
        proof = json.loads(row["result"])
        self.assertEqual(proof["artifact"],fixture.fingerprint(host.files))
        self.assertFalse(self.observed[0]["staging"])
        self.assertEqual((host.delivery/row["job"]/"notes.txt").read_bytes(),host.files["notes.txt"])
        public = self.report(row)
        private = host.root/"private/reports"/(row["job"]+".json")
        output = host.root/"in"/("delivery-"+row["job"]+".json")
        original = private.read_bytes()
        self.assertEqual(public.read_bytes(),original)
        self.assertEqual(digest(original),proof["report"])
        self.assertEqual(digest(output.read_bytes()),proof["returned"])
        self.assertEqual(json.loads(output.read_bytes()),{k:v.decode() for k,v in host.files.items()})
        public.unlink()
        output.unlink()
        host.restart()
        self.assertEqual(public.read_bytes(),original)
        self.assertEqual(digest(output.read_bytes()),proof["returned"])
        public.write_bytes(b"{}")
        host.restart()
        self.assertEqual(public.read_bytes(),original)
        private.write_bytes(b"{}")
        public.unlink()
        host.restart()
        self.assertFalse(public.exists())
        self.assertEqual(host.receipt(row["id"]),row)
        self.operator.assert_called_once()

    def test_native_inspection_does_not_share_outputs_even_with_a_deliver_grant(self):
        self.host.issue(share="cell")
        row = self.send()
        self.assertEqual(row["code"],"AGENT_EXECUTED")
        self.assertTrue(self.report(row).is_file())
        self.assertNotIn("returned",json.loads(row["result"]))
        self.assertFalse((self.host.root/"in"/("delivery-"+row["job"]+".json")).exists())

    def test_delivery_preflight_can_repair_without_leaking_rejected_output(self):
        root = self.host.root
        folder = root/"output"
        folder.mkdir(mode=0o700)
        probe = native.DeliveryCheck(root)
        probe.poll()
        (folder/"measure.json").write_text('{"authorization":false}')
        (root/"check-output.json").write_text("1")
        probe.poll()
        reply = (root/"checked-output.json").read_text()
        self.assertFalse(json.loads(reply)["accepted"])
        self.assertNotIn("authorization",reply)
        (folder/"measure.json").write_text('{"anonymous":true,"status":401}')
        (root/"check-output.json").write_text("2")
        probe.poll()
        self.assertEqual(json.loads((root/"checked-output.json").read_text()),dict(accepted=True,attempt=2))

    def test_blocked_task_can_share_prechecked_observations_without_success_or_artifact(self):
        self.host.issue(share="cell",staging=True)
        self.confirm = False
        self.precheck = True
        row = self.send(intent="deliver")
        self.assertEqual((row["state"],row["code"]),("blocked","AGENT_INCOMPLETE"))
        self.assertNotIn("check_exit", row)
        self.assertNotIn("artifact",json.loads(row["result"]))
        self.assertFalse((self.host.delivery/row["job"]).exists())
        path = self.host.root/"in"/("delivery-"+row["job"]+".json")
        expected = path.read_bytes()
        self.assertEqual(json.loads(expected)["notes.txt"].encode(), self.host.files["notes.txt"])
        self.assertEqual(json.loads(self.report(row).read_bytes())["partial_returned"],digest(expected))
        path.unlink()
        self.report(row).unlink()
        self.host.restart()
        self.assertEqual(path.read_bytes(),expected)
        self.operator.assert_called_once()

    def test_changed_observation_after_precheck_is_not_shared(self):
        self.host.issue(share="cell")
        self.confirm = False
        self.precheck = "changed"
        row = self.send(intent="deliver")
        self.assertNotIn("partial_returned",json.loads(self.report(row).read_bytes()))
        self.assertFalse((self.host.root/"in"/("delivery-"+row["job"]+".json")).exists())

    def test_unshared_observations_stay_private(self):
        self.host.issue()
        self.confirm = False
        self.precheck = True
        row = self.send(intent="deliver")
        self.assertNotIn("partial_returned",json.loads(self.report(row).read_bytes()))
        self.assertFalse((self.host.root/"in"/("delivery-"+row["job"]+".json")).exists())

    def test_missing_safe_delivery_retains_partial_report(self):
        self.host.issue(share="cell",staging=True)
        self.host.during_run = lambda work,stop:(work/"output/unsafe.txt").write_text("/tmp/private")
        row = self.send(intent="deliver")
        self.assertEqual((row["state"],row["code"]),("blocked","AGENT_INCOMPLETE"))
        report = json.loads(self.report(row).read_bytes())
        self.assertTrue(report["partial"] and report["deployment"]["removed"])
        self.assertNotIn("/tmp/private",json.dumps(report))
        self.assertFalse((self.host.root/"in"/("delivery-"+row["job"]+".json")).exists())
        self.assertFalse((self.host.delivery/row["job"]).exists())

    def test_stage_witness_must_confirm_tls_port_closure_and_removal(self):
        host = self.host
        host.issue(staging=True)
        full = dict(self.stage)
        for key in ("missing","removed","ports_closed","tls_verified","remote"):
            with self.subTest(key=key):
                self.stage = {} if key=="missing" else {**full,key:not full[key]}
                self.withheld(self.send(intent="deliver",goal="Observe staging "+key))
        self.stage = full
        row = self.send()
        self.assertEqual(row["code"],"AGENT_EXECUTED")
        self.assertEqual(json.loads(self.report(row).read_bytes())["deployment"],full)
        events = [entry["code"] for entry in host.view(row)["events"]]
        self.assertLess(events.index("HOST_STAGE_REMOVED"),events.index("HOST_WORKSPACE_REMOVED"))
        self.assertLess(events.index("HOST_WORKSPACE_REMOVED"),events.index("AGENT_EXECUTED"))
        self.assertTrue(all(not path.exists() for path in self.workspaces))

    def test_failure_to_remove_native_workspace_never_publishes_success(self):
        host = self.host
        host.issue(share="cell")
        original = fixture.delegation.shutil.rmtree
        failures = []
        def fail_first(path,*args,**kwargs):
            if not failures and path in self.workspaces:
                failures.append(path)
                raise OSError("Synthetic cleanup failure")
            return original(path,*args,**kwargs)
        with patch.object(fixture.delegation.shutil,"rmtree",side_effect=fail_first):
            row = self.send(intent="deliver")
        self.assertEqual(failures,self.workspaces)
        self.assertEqual(len(failures),1)
        self.assertFalse(failures[0].exists())
        self.withheld(row)
        self.assertNotIn("HOST_WORKSPACE_REMOVED",[e["code"] for e in host.view(row)["events"]])
        self.assertEqual(self.send(intent="deliver")["job"],row["job"])
        self.operator.assert_called_once()

    def test_unverified_operator_and_changed_tracked_source_cannot_publish(self):
        host = self.host
        host.issue(share="cell")
        self.confirm = False
        row = self.send(intent="deliver")
        self.assertEqual((row["state"],row["code"]),("blocked","AGENT_INCOMPLETE"))
        self.assertNotIn("check_exit",row)
        document = json.loads(self.report(row).read_bytes())
        self.assertTrue(document["partial"])
        self.assertFalse(document["steps"][-1]["verified"])
        self.assertFalse((host.delivery/row["job"]).exists())
        self.assertFalse((host.root/"in"/("delivery-"+row["job"]+".json")).exists())
        self.report(row).unlink()
        host.restart()
        self.assertEqual(json.loads(self.report(row).read_bytes()), document)
        self.confirm = True
        host.during_run = lambda work,stop:(work/"project/sample").write_text("changed")
        changed = self.send(goal="Test changed data",intent="deliver")
        self.assertEqual(changed["code"],"PROJECT_CHANGED")
        self.withheld(changed)
        self.assertEqual(self.operator.call_count,2)

    def test_resuming_an_auth_pause_keeps_the_pin_even_if_the_branch_moves(self):
        host = self.host
        host.issue()
        self.outcome = "needs_auth"
        paused = self.send()
        self.assertEqual((paused["state"],paused["code"]),("needs_decision","HOST_AUTH_REQUIRED"))
        self.assertFalse(self.report(paused).exists())
        self.assertFalse(self.workspaces[-1].exists())
        self.tip = SECOND
        self.outcome = "done"
        host.restart()
        self.assertFalse(host.worker.work())
        self.operator.assert_called_once()
        fixture.workflow.resolve(host.worker.db,paused["job"],paused["seq"])
        self.assertTrue(host.worker.work())
        resumed = host.receipt(paused["id"])
        self.assertEqual(resumed["code"],"AGENT_EXECUTED")
        self.assertEqual(json.loads(resumed["result"])["revision"],FIRST)
        self.assertEqual(self.observed[-1]["request"]["resolved"],"HOST_AUTH_REQUIRED")
        self.assertEqual([x["head"] for x in self.observed],[FIRST,FIRST])

    def test_queued_and_inflight_revocation_prevent_delivery(self):
        host = self.host
        host.issue(share="cell")
        queued = self.send(intent="deliver",run=False)
        fixture.grants.revoke(host.root,host.config["target"],host.key)
        host.worker.work()
        self.withheld(host.receipt(queued["id"]))
        self.operator.assert_not_called()
        host.issue()
        stopped = []
        def revoke(work,stop):
            stopped.append(stop())
            fixture.grants.revoke(host.root,host.config["target"],host.key)
            stopped.append(stop())
        host.during_run = revoke
        self.withheld(self.send(intent="deliver"))
        self.assertEqual(stopped,[False,True])
        self.operator.assert_called_once()
        self.assertEqual(host.probe((2,3,4,5))["grants"],[])

    def test_cell_followups_pin_the_original_checkout_through_restarts_and_dedup(self):
        host = self.host
        host.issue(share="cell")
        self.outcome = "needs_cell"
        question = self.send(intent="deliver")
        first = question
        self.tip = SECOND
        for index in range(2):
            self.assertEqual((question["code"],question["next"]),("CELL_INPUT_REQUIRED","dsh"))
            proof = json.loads(question["result"])
            self.assertEqual((proof["revision"],proof["tree"],proof["cleanup"]),(FIRST,TREE,"removed"))
            self.assertFalse(self.report(question).exists())
            self.assertFalse(self.workspaces[-1].exists())
            host.restart()
            self.assertFalse(host.worker.work())
            self.assertEqual(self.operator.call_count,index+1)
            if index:
                self.outcome = "done"
            reply = "Synthetic reply "+str(index)
            child = host.respond(question,reply)
            self.assertEqual(host.respond(question,reply)["job"],child["job"])
            self.assertEqual(host.receipt(question["id"])["code"],"CELL_RESPONDED")
            self.assertEqual(self.observed[-1]["request"]["cell_reply"],reply)
            self.assertEqual(self.observed[-1]["head"],FIRST)
            question = child
        self.assertEqual(question["code"],"AGENT_DELIVERED")
        self.assertEqual(json.loads(self.report(question).read_bytes())["revision"],FIRST)
        self.assertEqual(self.observed[-1]["request"]["prior_reply"],"Synthetic reply 0")
        self.assertEqual(self.operator.call_count,3)
        self.tip = FIRST
        self.assertEqual(self.send(intent="deliver")["job"],first["job"])
        self.tip = SECOND
        newer = self.send(intent="deliver")
        self.assertNotEqual(newer["job"],first["job"])
        self.assertEqual(json.loads(newer["result"])["revision"],SECOND)
        self.assertEqual(self.operator.call_count,4)


if __name__ == "__main__":
    unittest.main()
