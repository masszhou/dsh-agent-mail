"""Mac App JSON protocol. All mailboxes are temporary. Service controls never execute."""
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch
from uuid import uuid4

if __package__:
    from . import test_native as fixture
else:
    import test_native as fixture

import consent
import grants
import router

SCRIPT = Path(__file__).resolve().parents[1] / "macos/bridge.py"
spec = importlib.util.spec_from_file_location("desktop_bridge", SCRIPT)
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)


class DesktopBridge(unittest.TestCase):
    def setUp(self):
        self.lab = fixture.NativeMailbox()
        self.addCleanup(self.lab.doCleanups)
        self.lab.setUp()
        self.host = self.lab.host
        self.host.config.pop("tools")
        self.host.issue(staging=True, share="cell")
        self.root = self.host.root

        def run(*args, session=None, **kwargs):
            return self.lab.run_cli(*args, **kwargs)
        self.lab.operator.side_effect = run

    def wire(self, payload, *, root=None, fails=False):
        # Match the Swift client's isolated Python invocation and JSON stdin.
        raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        proc = subprocess.run([sys.executable, "-IB", str(SCRIPT), str(root or self.root)],
                              cwd=SCRIPT.parent, input=raw, capture_output=True, timeout=10,
                              env={"HOME": str(self.root.parent), "PATH": "/usr/bin:/bin", "LANG": "C"})
        self.assertEqual(proc.stderr, b"")
        self.assertEqual(proc.returncode, 1 if fails else 0)
        data = json.loads(proc.stdout)
        if fails:
            self.assertEqual(set(data), {"failure"})
            self.assertRegex(data["failure"], "^[A-Z_]{1,48}$")
        else:
            self.assertNotIn("failure", data)
        return data

    def app(self, action, **args):
        return bridge.dispatch(self.root, dict(action=action, **args))

    def enable(self):
        self.wire(dict(action="configure", target="worker", grant=self.host.key, review="ask", mcp=True))
        self.host.grant = grants.public(grants.records(self.root, self.host.route)["worker"])
        self.host.key = self.host.grant["id"]

    def fields(self, data, **groups):
        for kind, names in groups.items():
            for name in names.split():
                self.assertIs(type(data[name]), {"text": str, "integer": int, "flag": bool, "array": list}[kind],
                              name)

    def test_snapshot_matches_swift_contract_and_reports_actual_lock_and_version(self):
        snap = self.wire(dict(action="snapshot"))
        self.fields(snap, text="version", flag="online integrated", array="grants jobs pending")
        self.assertTrue(snap["online"])
        self.assertTrue(snap["integrated"])
        self.assertEqual(snap["jobs"], [])
        self.assertEqual(snap["pending"], [])
        grant, = snap["grants"]
        self.fields(grant, text="id project target runtime scope brief domain review ref repository tracking share",
                    flag="managed remember staging report", array="bindings")
        self.assertEqual((grant["id"], grant["review"], grant["staging"]), (self.host.key, "legacy", True))
        # Host-only provenance belongs in the App, never in the Cell's probe result.
        self.assertEqual((grant["repository"], grant["tracking"]), (self.host.config["repository"], "origin"))
        cell_grant, = self.host.probe((2, 5))["grants"]
        self.assertNotIn("repository", cell_grant)
        self.assertNotIn("tracking", cell_grant)
        self.host.worker.close()
        (self.root / "bin").mkdir(mode=0o700)
        (self.root / "bin/.version").write_text("1.2.3\n")
        snap = self.wire(dict(action="snapshot"))
        self.assertFalse(snap["online"])
        self.assertEqual(snap["version"], "1.2.3")
        self.host.restart()

    def test_snapshot_of_unused_mailbox_does_not_create_history(self):
        root = self.root.parent / "unused"
        router.init(root)
        router.write(root / "route.json", self.host.route)
        snap = self.wire(dict(action="snapshot"), root=root)
        self.assertFalse(snap["online"])
        self.assertEqual((snap["pending"], snap["grants"], snap["jobs"]), ([], [], []))
        self.assertFalse(list((root / "private").iterdir()))

    def test_remote_window_configuration_and_scope_do_not_expose_private_state(self):
        grants.revoke(self.root,"worker",self.host.key)
        self.host.issue(preview_domain="preview.invalid")
        window=dict(minutes=60,max_minutes=120)
        args=dict(action="configure",target="worker",grant=self.host.key,review="ask",
                  brief="Temporary remote resources only",window=window,confirm=True)
        self.assertEqual(self.wire(dict(args,confirm=False),fails=True)["failure"],"INVALID")
        for invalid in [dict(minutes=1,max_minutes=0),dict(minutes=3,max_minutes=2),
                        dict(minutes=True,max_minutes=60),dict(minutes=1,max_minutes=1441)]:
            self.wire(dict(args,window=invalid),fails=True)
        self.wire(args)
        item,=self.app("snapshot")["grants"]
        self.assertEqual((item["brief"],item["window"]),(args["brief"],window))
        self.host.key=item["id"]
        tag=f"delegate:{self.host.key}:inspect:{fixture.FIRST}:open"
        row=self.host.send("Keep available",task=tag)
        snap=self.wire(dict(action="snapshot"))
        prompt,=snap["pending"]
        current,=snap["windows"]
        self.assertEqual(current["id"],row["job"])
        self.assertEqual(current["state"],"preparing")
        self.assertEqual(current["grant"],item["id"])
        self.assertRegex(current["revision"],r"^[a-f0-9]{40}$")
        self.assertEqual(prompt["window"]["id"],current["id"])
        self.assertIn("window",prompt["choices"])
        self.assertIs(prompt["allow_tools"],True)
        self.assertNotIn("origin",current)
        self.assertNotIn("proof",current)
        self.assertEqual(self.wire(dict(args,grant=item["id"],window=None),fails=True)["failure"],"WINDOW_ACTIVE")
        self.wire(dict(action="answer",id=prompt["id"],nonce=prompt["nonce"],choice="deny"))
        self.assertTrue(self.host.worker.work())
        self.assertEqual(self.app("snapshot")["windows"],[])
        self.wire(dict(args,grant=item["id"],window=None))
        self.assertIsNone(self.app("snapshot")["grants"][0]["window"])

    def test_local_credential_hint_survives_revoking_permits(self):
        self.enable()
        script=self.root.parent/"fake-app"
        script.write_text("#!/bin/sh\nexit 0\n")
        script.chmod(0o700)
        item=dict(alias="tool",source="op",reference="op://Examples/Synthetic/access",
                  variable="ACCESS",executable=str(script))
        self.app("attach",target="worker",grant=self.host.key,confirm=True,binding=item)
        grant,=self.app("snapshot")["grants"]
        consent.remember(self.root,grant["id"],"cli-tool",True)
        self.app("forget",target="worker",grant=grant["id"])
        binding,=self.wire(dict(action="snapshot"))["grants"][0]["bindings"]
        self.assertFalse(binding["trusted"])
        self.assertEqual(binding["reference"],item["reference"])
        self.assertNotIn(item["reference"],repr(self.host.probe((2,5))))

    def test_completed_job_has_real_step_fields_context_hashes_and_deployment(self):
        row = self.host.send(intent="deliver", context=["独立验收", "Check the final result"])
        self.assertEqual(row["code"], "AGENT_DELIVERED")
        job, = self.wire(dict(action="snapshot"))["jobs"]
        self.fields(job, text="id goal project target state code updated started summary revision trace",
                    integer="steps errors seq", flag="report delivery")
        receipt = json.loads(row["result"])
        self.assertEqual((job["id"], job["goal"], job["project"], job["target"]),
                         (row["job"], "独立验收", "sample", "worker"))
        self.assertEqual((job["state"], job["code"], job["seq"]), (row["state"], row["code"], row["seq"]))
        self.assertEqual((job["revision"], job["steps"], job["errors"]), (fixture.FIRST, 2, 1))
        self.assertEqual((job["summary"], job["trace"]), (receipt["summary"], receipt["trace"]))
        self.assertTrue(job["report"] and job["delivery"])
        detail = self.wire(dict(action="detail", id=job["id"]))
        self.fields(detail, text="id", array="steps events deployment context")
        self.assertEqual(detail["context"], ["Check the final result"])
        self.assertEqual(detail["events"][-1]["code"], "AGENT_DELIVERED")
        for event in detail["events"]:
            self.fields(event, text="stamp code")
        for text in ("status = 200", "tls_verified = true", "ports_closed = true", "removed = true"):
            self.assertIn(text, detail["deployment"])
        report = json.loads(self.lab.report(row).read_bytes())
        self.assertEqual([(s["action"], s["exit"]) for s in detail["steps"]], [("run", 1), ("verify", 0)])
        for step, original in zip(detail["steps"], report["steps"], strict=True):
            self.fields(step, text="action program output digest", integer="exit")
            self.assertEqual(step["digest"], original["program_sha256"])
            self.assertEqual(step["program"], original.get("program", ""))
            self.assertEqual(step["output"], original.get("output", ""))
        self.assertNotIn(self.host.config["brief"], str(detail))
        self.assertNotIn(fixture.MARKER, str(detail))
        self.assertEqual(detail["steps"][-1]["digest"], hashlib.sha256(fixture.VERIFY.encode()).hexdigest())

    def test_partial_attachment_verified_and_tamper_hides_preview_not_report(self):
        self.lab.confirm = False
        self.lab.precheck = True
        row = self.host.send(intent="deliver")
        request = dict(action="detail",id=row["job"])
        detail = self.wire(request)
        attachment = detail["attachment"]
        self.assertTrue(attachment["partial"] and attachment["verified"])
        self.assertEqual(attachment["files"][0]["preview"],self.host.files["notes.txt"].decode())
        (self.root/"in"/("delivery-"+row["job"]+".json")).write_text('{"other":"bad value"}')
        changed = self.wire(request)
        self.assertFalse(changed["attachment"]["verified"])
        self.assertEqual(changed["attachment"]["files"],[])
        self.assertEqual(changed["steps"],detail["steps"])

    def test_running_and_waiting_jobs_do_not_claim_a_completed_report(self):
        observed = []

        def observe(work, stop):
            job, = self.app("snapshot")["jobs"]
            observed.append((job, self.app("detail", id=job["id"])))

        self.host.during_run = observe
        row = self.host.send()
        self.assertEqual(row["code"], "AGENT_EXECUTED")
        job, detail = observed[0]
        self.assertEqual((job["state"], job["steps"], job["errors"]), ("running", 2, 1))
        self.assertFalse(job["report"] or job["delivery"])
        self.assertEqual(detail["steps"], [])
        waiting = self.host.send("Next task", run=False)
        active, done = self.app("snapshot")["jobs"]
        self.assertEqual((active["id"], active["state"], active["steps"]), (waiting["id"], "accepted", 0))
        self.assertEqual(done["id"], row["job"])
        self.assertTrue(done["report"])
        self.assertFalse(done["delivery"])

    def test_past_delivery_stays_with_its_original_project_when_target_is_reused(self):
        delivered = self.host.send()
        grant_id = self.host.key
        grants.revoke(self.root, self.host.grant["target"], self.host.key)
        self.host.issue(project="replacement")
        snap = self.app("snapshot")
        self.assertEqual(snap["grants"][0]["project"], "replacement")
        job, = snap["jobs"]
        self.assertEqual(job["id"], delivered["job"])
        self.assertEqual(job["project"], json.loads(delivered["result"])["project"])
        detail = self.app("detail", id=job["id"])
        self.assertEqual(detail["grant_id"], grant_id)
        self.assertNotEqual(detail["grant_id"],self.host.key)

    def test_selected_tools_are_separate_from_actual_calls_and_private_bindings(self):
        uid=self.host.send()["job"]
        consent.audit(self.root,uid,"TASK_WINDOW_TOOLS",resources=["task","cli-a","cli-b"],
                      grant=self.host.key,reference="not-a-public-field")
        consent.audit(self.root,uid,"CLI a · OK · exit 0",alias="a",exit=0)
        detail=self.wire(dict(action="detail",id=uid))
        self.assertEqual(detail["grant_id"], self.host.key)
        selected=[e["permitted_tools"] for e in detail["events"] if "permitted_tools" in e]
        self.assertEqual(selected,[["a","b"]])
        self.assertNotIn("not-a-public-field",str(detail))
        self.assertNotIn("permitted_tools",str(self.host.receipt(uid)))

    def test_tampered_or_missing_report_is_not_rendered(self):
        row = self.host.send()
        path = self.lab.report(row)
        content = path.read_bytes()
        path.write_bytes(content.replace(b"project/old", b"untrusted-preview"))
        self.assertNotEqual(path.read_bytes(), content)
        request = dict(action="detail", id=row["job"])
        self.wire(request, fails=True)
        path.unlink()
        self.wire(request, fails=True)

    def test_snapshot_answer_resume_and_history_are_one_job(self):
        self.enable()
        row = self.host.send("Inspect the fixture")
        snap = self.wire(dict(action="snapshot"))
        grant, = snap["grants"]
        self.assertEqual((grant["review"], grant["mcp"], grant["remember"]), ("ask", True, False))
        job, = snap["jobs"]
        pending, = snap["pending"]
        self.fields(pending, text="id nonce job target grant kind title body expires alias", array="choices")
        self.assertEqual(job["code"], "AWAITING_APPROVAL")
        self.assertEqual((job["id"], pending["job"], pending["grant"]), (row["job"], row["job"], self.host.key))
        self.assertEqual(pending["choices"], ["deny", "task", "project"])
        self.assertIn(job["goal"], pending["body"])
        self.assertIn(job["revision"], pending["body"])
        change = dict(action="configure", grant=self.host.key, target="worker", review="auto")
        self.assertEqual(self.wire(change, fails=True)["failure"], "BUSY")
        reply = dict(action="answer", id=pending["id"], nonce=pending["nonce"], choice="task")
        self.assertEqual(self.wire(dict(reply, nonce="old"), fails=True)["failure"], "STALE")
        self.assertEqual(self.wire(reply), {})
        self.assertEqual(self.wire(reply, fails=True)["failure"], "STALE")
        self.assertEqual(self.app("snapshot")["pending"], [])
        self.lab.operator.assert_not_called()
        self.host.restart()
        self.assertTrue(self.host.worker.work())
        self.lab.operator.assert_called_once()
        job, = self.app("snapshot")["jobs"]
        self.assertEqual((job["id"], job["code"]), (row["job"], "AGENT_EXECUTED"))
        codes = [event["code"] for event in self.app("detail", id=job["id"])["events"]]
        for code in ("AWAITING_APPROVAL", "TASK_TASK", "DISPATCHING", "AGENT_EXECUTED"):
            self.assertIn(code, codes)

    def test_expired_and_denied_requests_have_no_execution(self):
        self.enable()
        self.host.send("Short task")
        self.host.send("Another task")
        first, second = self.app("snapshot")["pending"]
        self.wire(dict(action="answer", id=first["id"], nonce=first["nonce"], choice="deny"))
        self.host.worker.work()
        self.assertEqual(self.host.receipt(first["job"])["code"], "APPROVAL_DENIED")
        self.host.now = second["expires"]
        with patch.object(consent, "stamp", return_value=self.host.now):
            self.assertEqual(self.app("snapshot")["pending"], [])
            with self.assertRaisesRegex(consent.Error, "STALE"):
                self.app("answer", id=second["id"], nonce=second["nonce"], choice="task")
        self.host.worker.work()
        self.assertEqual(self.host.receipt(second["job"])["code"], "EXPIRED")
        self.lab.operator.assert_not_called()

    def test_same_second_timeline_keeps_human_decision_before_dispatch_or_denial(self):
        self.enable()
        with patch.object(consent, "stamp", return_value=self.host.now):
            for choice, event, next_code in (("task", "TASK_TASK", "DISPATCHING"),
                                             ("deny", "TASK_DENY", "APPROVAL_DENIED")):
                row = self.host.send("Check " + choice)
                item, = self.app("snapshot")["pending"]
                self.app("answer", id=item["id"], nonce=item["nonce"], choice=choice)
                self.host.worker.work()
                codes = [e["code"] for e in self.app("detail", id=row["job"])["events"]]
                self.assertLess(codes.index("AWAITING_APPROVAL"), codes.index(event))
                self.assertLess(codes.index(event), codes.index(next_code))

    def test_pause_resolution_is_tied_to_exact_sequence_and_current_question(self):
        self.lab.outcome = "needs_decision"
        row = self.host.send()
        job, = self.app("snapshot")["jobs"]
        self.assertEqual((job["state"], job["code"]), ("needs_decision", "ROADMAP_REQUIRED"))
        request = dict(action="resolve", id=row["job"], seq=job["seq"], choice="Option B")
        for bad in (dict(seq=job["seq"] + 1), dict(seq=True), dict(choice="two\nlines"),dict(choice=" ")):
            self.wire(dict(request, **bad), fails=True)
        self.wire(request)
        self.wire(request, fails=True)
        self.lab.outcome = "done"
        self.host.worker.work()
        self.assertEqual(self.lab.observed[-1]["request"]["product_choice"], "Option B")
        self.assertEqual(self.host.receipt(row["job"])["code"], "AGENT_EXECUTED")

    def test_before_history_migration_still_shows_queued_work(self):
        self.host.send(run=False)
        db=self.host.worker.db
        with db:
            db.execute("DROP TABLE source_pins")
            db.execute("DROP TABLE agent_checks")
        job,=self.app("snapshot")["jobs"]
        self.assertEqual((job["revision"],job["steps"],job["errors"]),("",0,0))

    def test_cancel_checks_current_job_and_sequence(self):
        row=self.host.send(run=False)
        job,=self.app("snapshot")["jobs"]
        request=dict(action="cancel",id=row["job"],seq=job["seq"],confirm=True)
        for bad in (dict(seq=job["seq"]+1),dict(confirm=False)):
            self.wire(dict(request,**bad),fails=True)
        self.wire(request)
        self.host.worker.work()
        self.assertEqual(self.host.receipt(row["job"])["code"],"CANCELLED")

    def test_add_git_project_without_predefined_command_or_credentials(self):
        base=dict(action="register",name="cloud-test",project="example",scope="deliver",level="remote",
                  confirm=True,share=True,repository="git@github.com:example/repo.git",ref="refs/heads/main",
                  domain="testing.example",brief="Test only",review="ask")
        for bad in (dict(confirm=False),dict(level="unknown"),dict(domain="https://invalid")):
            self.wire(dict(base,**bad),fails=True)
        self.wire(base)
        self.wire(base,fails=True)
        grant=next(g for g in self.app("snapshot")["grants"] if g["target"]=="cloud-test")
        self.assertTrue(grant["remote"] and grant["staging"] and not grant["managed"])
        self.assertEqual((grant["share"],grant["review"],grant["bindings"]),("cell","ask",[]))

    def test_json_rejects_bad_framing_paths_and_input_without_echo(self):
        for payload in (b"{", b"[]", b'{"action":"snapshot","action":"snapshot"}',
                        b'{"action":"snapshot"}' + b" " * 131073 + b"other",
                        dict(action="unknown", token="sensitive fixture"), dict(action="detail", id="../missing"),
                        dict(action="detail", id=str(uuid4()))):
            with self.subTest(kind=type(payload)):
                self.wire(payload, fails=True)
        link = self.root.parent / "other"
        link.symlink_to(self.root, target_is_directory=True)
        self.wire(dict(action="snapshot"), root=link, fails=True)
        self.assertEqual(self.app("snapshot")["jobs"], [])
        self.lab.operator.assert_not_called()

    def test_legacy_installation_does_not_accept_app_grant_changes(self):
        with patch.object(bridge.mail, "DEFAULT", self.root):
            self.assertFalse(self.app("snapshot")["integrated"])
            with self.assertRaises(ValueError):
                self.app("configure", target="worker", grant=self.host.key, review="ask")
            (self.root / "bin").mkdir(mode=0o700)
            (self.root / "bin/consent.py").touch()
            self.assertTrue(self.app("snapshot")["integrated"])
            self.app("configure", target="worker", grant=self.host.key, review="ask")
            self.assertEqual(self.app("snapshot")["grants"][0]["review"], "ask")

    def test_no_service_actions_on_nondefault_roots_and_no_unsafe_launcher(self):
        base = self.root.parent
        controls = base / "controls"
        controls.mkdir(parents=True)
        launcher = controls / "start.command"
        with patch.object(bridge,"controls_dir",return_value=controls), patch.object(subprocess, "run") as process:
            for cmd in ("start", "stop"):
                with self.assertRaises(ValueError):
                    self.app(cmd)
            with patch.object(bridge.mail, "DEFAULT", self.root):
                launcher.symlink_to(self.root / "route.json")
                with self.assertRaises(ValueError):
                    self.app("start")
                launcher.unlink()
                launcher.touch()
                launcher.chmod(0o777)
                with self.assertRaises(ValueError):
                    self.app("start")
            process.assert_not_called()

    def test_trusted_controls_use_fixed_argv_and_propagate_failure(self):
        base = self.root.parent
        controls = base / "controls"
        controls.mkdir(parents=True)
        with patch.object(bridge,"controls_dir",return_value=controls), patch.object(bridge.mail, "DEFAULT", self.root), \
                patch.object(subprocess, "run") as process:
            process.return_value.returncode = 0
            for cmd in ("start", "stop"):
                launcher = controls / (cmd + ".command")
                launcher.touch()
                launcher.chmod(0o700)
                self.assertEqual(self.app(cmd), {})
                self.assertEqual(process.call_args.args[0], [str(launcher)])
                self.assertEqual(process.call_args.kwargs["cwd"], self.root)
                self.assertEqual(process.call_args.kwargs["stdin"], subprocess.DEVNULL)
                self.assertFalse(process.call_args.kwargs.get("shell"))
            process.return_value.returncode = 1
            with self.assertRaises(ValueError):
                self.app("start")

    def test_stop_checks_live_work_even_beyond_history_page(self):
        pending = self.host.send(run=False)
        db = self.host.worker.db
        with db:
            db.executemany("""INSERT INTO jobs(id,source,request,state,code,seq,updated)
                              VALUES(?, 'cell', ?, 'needs_decision', 'ROADMAP_REQUIRED', 1, ?)""",
                           [(str(uuid4()), json.dumps(dict(target="worker", task="Review", context=[])),
                             self.host.now) for _ in range(300)])
        with patch.object(Path, "home", return_value=self.root.parent), \
                patch.object(bridge.mail, "DEFAULT", self.root), patch.object(subprocess, "run") as process:
            self.assertIn(pending["job"], [row["id"] for row in self.app("snapshot")["jobs"]])
            for state in ("accepted", "dispatching", "running"):
                with db:
                    db.execute("UPDATE jobs SET state=? WHERE id=?", (state, pending["job"]))
                with self.subTest(state=state), self.assertRaises(ValueError):
                    self.app("stop")
            process.assert_not_called()

    def test_tool_lookup_and_op_check_are_explicit_and_never_return_field_value(self):
        with patch.object(bridge.shutil, "which", return_value=None) as lookup:
            with self.assertRaises(ValueError):
                self.app("locate", name="../unsafe")
            lookup.assert_not_called()
            with self.assertRaisesRegex(consent.Error, "CLI_NOT_FOUND"):
                self.app("locate", name="example")
            lookup.return_value = str(self.root.parent / "sample")
            self.assertEqual(self.app("locate", name="sample"), dict(path=lookup.return_value))
        reference = "op://Synthetic/Example/fake"
        with patch.object(consent.vault, "check_op", return_value=False) as read:
            for confirm in (False, 1, "true"):
                with self.assertRaises(ValueError):
                    self.app("check_op", reference=reference, confirm=confirm)
            read.assert_not_called()
            with self.assertRaisesRegex(consent.Error, "OP_FAILED"):
                self.app("check_op", reference=reference, confirm=True)
            read.return_value = True
            response = self.app("check_op", reference=reference, confirm=True, expected="synthetic comparison")
            read.assert_called_with(reference, "synthetic comparison")
            self.assertEqual(response, {})

    def test_keychain_cleanup_is_retryable_and_publishes_only_count(self):
        self.enable()
        executable = self.root.parent / "fake"
        executable.touch()
        executable.chmod(0o700)
        binding = dict(alias="sample", executable=str(executable), source="keychain",
                       variable="EXAMPLE_VALUE", reference="")
        key = "a" * 32
        with patch.object(consent.vault, "save", return_value=key), \
                patch.object(consent.vault, "forget", side_effect=ValueError("offline")) as forget:
            self.app("attach", target="worker", grant=self.host.key, binding=binding,
                     confirm=True, token="synthetic-only")
            grant, = self.app("snapshot")["grants"]
            tool, = grant["bindings"]
            self.fields(tool, text="alias executable source variable reference", flag="trusted")
            self.assertEqual(tool["reference"], "")
            self.assertNotIn("synthetic-only", str(grant))
            self.assertNotIn(key, str(grant))
            with self.assertRaisesRegex(consent.Error, "KEYCHAIN_CLEANUP"):
                self.app("detach", target="worker", grant=grant["id"], alias="sample")
            snap = self.app("snapshot")
            self.assertEqual(snap["cleanup"], 1)
            self.assertEqual(snap["grants"][0]["bindings"], [])
            self.assertNotIn(key, str(snap))
            forget.side_effect = None
            self.assertEqual(self.app("cleanup_keys"), {})
            self.assertEqual(forget.call_count, 2)
            forget.assert_called_with(key)
            self.assertEqual(self.app("snapshot")["cleanup"], 0)


if __name__ == "__main__":
    unittest.main()
