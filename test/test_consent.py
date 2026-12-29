"""Offline App approvals with real grant generations, mailbox, SQLite history and FIFO."""
import json
import os
import subprocess
import time
import unittest
from unittest.mock import patch

if __package__:
    from . import test_native as fixture
else:
    import test_native as fixture

import appserver
import consent
import grants
import plans
import service
import vault
import windows
import workflow


class Consent(unittest.TestCase):
    def setUp(self):
        # Reuse the synthetic Git checkout and CLI event stream, never a user's CLI or account.
        self.native_run = fixture.native.run
        self.lab = fixture.NativeMailbox()
        self.addCleanup(self.lab.doCleanups)
        self.lab.setUp()
        self.host = self.lab.host
        self.root, self.route = self.host.root, self.host.route
        self.host.config.pop("tools")
        self.host.issue()

        def run(*args, session, **kwargs):
            self.sessions.append(session)
            return self.lab.run_cli(*args, **kwargs)

        self.sessions = []
        self.lab.operator.side_effect = run
        self.folder = consent.home(self.root)
        self.tool = self.root.parent / "sample"
        self.tool.write_text("#!/bin/sh\nexit 1\n")
        self.tool.chmod(0o700)
        self.binding = dict(alias="sample", executable=str(self.tool),
                            variable="SAMPLE_ACCESS", source="once", reference="")
        self.enterContext(patch.object(vault, "_keychain_request", side_effect=AssertionError("real keychain")))
        self.edit("configure", review="ask", mcp=False)

    def edit(self, action, **changes):
        request = dict(action=action, target="worker", grant=self.host.key)
        consent.command(self.root, dict(request, **changes), self.route)
        self.host.grant = grants.public(grants.records(self.root, self.route)["worker"])
        self.host.key = self.host.grant["id"]

    def settings(self):
        return consent.public(self.root, "worker", self.host.key)

    def ask(self, goal="Check the inputs"):
        row = self.host.send(goal)
        self.assertEqual((row["state"], row["code"]), ("accepted", "AWAITING_APPROVAL"))
        item, = [r for r in consent.pending(self.root) if r["job"] == row["id"]]
        self.assertEqual((item["kind"], item["grant"], item["target"]), ("task", self.host.key, "worker"))
        self.assertIn(goal, item["body"])
        return item

    def decide(self, item, choice, **extra):
        request = dict(action="answer", id=item["id"], nonce=item["nonce"], choice=choice)
        return consent.command(self.root, dict(request, **extra), self.route)

    def status(self, item):
        return self.host.receipt(item["job"])["code"]

    def tick(self):
        return service.Scheduler([self.host.worker]).tick()

    def codes(self, uid):
        return [r["code"] for r in consent.history(self.root, uid)]

    def test_idle_approval_survives_restart_and_runs_once_on_pinned_revision(self):
        item = self.ask()
        self.assertIn(fixture.FIRST, item["body"])
        self.assertIn(fixture.BRANCH, item["body"])
        self.assertFalse(self.tick())
        self.lab.operator.assert_not_called()
        self.host.restart()
        self.assertEqual(consent.pending(self.root), [item])
        self.assertFalse(self.tick())
        self.decide(item, "task")
        self.assertEqual(consent.pending(self.root), [])
        self.lab.tip = fixture.SECOND
        self.host.restart()
        self.assertTrue(self.tick())
        self.assertEqual(self.status(item), "AGENT_EXECUTED")
        self.assertEqual(self.lab.observed[0]["head"], fixture.FIRST)
        session, = self.sessions
        self.assertIsInstance(session, consent.Session)
        self.assertEqual((session.uid, session.token, session.mode, session.mcp),
                         (item["job"], item["grant"], "ask", False))
        self.assertFalse(self.tick())
        self.lab.operator.assert_called_once()
        self.assertIn("TASK_TASK", self.codes(item["job"]))
        self.assertFalse(list(self.folder.glob("reply-*")))
        self.assertFalse(self.settings()["remember"])
        self.ask("Verify a different release")

    def test_two_pending_tasks_do_not_block_each_other_or_discovery(self):
        first, second = self.ask("First"), self.ask("Second")
        self.assertEqual(len(consent.pending(self.root)), 2)
        self.assertFalse(self.tick())
        self.assertEqual(self.host.probe((2, 5))["grants"], [self.host.grant])
        with self.assertRaisesRegex(consent.Error, "STALE"):
            self.decide(first, "task", nonce=second["nonce"])
        self.decide(second, "task")
        self.assertTrue(self.tick())
        self.assertEqual((self.status(first), self.status(second)), ("AWAITING_APPROVAL", "AGENT_EXECUTED"))
        self.assertEqual(self.lab.observed[0]["request"]["task"], "Second")
        self.decide(first, "deny")
        self.assertTrue(self.tick())
        self.assertEqual(self.status(first), "APPROVAL_DENIED")
        self.assertIn("TASK_DENY", self.codes(first["job"]))
        self.lab.operator.assert_called_once()
        self.assertEqual(consent.pending(self.root), [])

    def test_project_approval_is_reusable_only_until_reset_or_grant_change(self):
        first = self.ask()
        self.decide(first, "project")
        self.assertTrue(self.tick())
        self.assertTrue(self.settings()["remember"])
        self.host.restart()
        second = self.host.send("New task on this project")
        self.assertEqual(second["code"], "AGENT_EXECUTED")
        self.assertIn("TASK_PROJECT_ALLOWED", self.codes(second["id"]))
        self.edit("forget")
        self.assertFalse(self.settings()["remember"])
        third = self.ask("Third")
        self.decide(third, "project")
        self.tick()
        previous = self.host.key
        self.edit("configure", review="auto", mcp=True)
        self.assertNotEqual(previous, self.host.key)
        self.assertFalse(self.settings()["remember"])
        self.ask("New configuration still needs project consent")

    def test_stale_nonce_unknown_choice_replayed_answer_and_busy_edit(self):
        item = self.ask()
        for options in (dict(choice="all"), dict(choice="task", nonce="wrong")):
            with self.subTest(options=options), self.assertRaisesRegex(consent.Error, "STALE"):
                self.decide(item, **options)
        with self.assertRaisesRegex(consent.Error, "BUSY"):
            self.edit("configure", review="auto")
        self.decide(item, "deny")
        for after in (False, True):
            if after:
                self.tick()
            with self.assertRaisesRegex(consent.Error, "STALE"):
                self.decide(item, "project")
        self.assertEqual(self.status(item), "APPROVAL_DENIED")
        self.assertFalse(self.settings()["remember"])
        self.lab.operator.assert_not_called()

    def test_expired_item_cannot_be_approved_or_dispatch(self):
        item = self.ask()
        self.host.now = item["expires"]
        with patch.object(consent, "stamp", return_value=self.host.now):
            self.assertEqual(consent.pending(self.root), [])
            with self.assertRaisesRegex(consent.Error, "STALE"):
                self.decide(item, "task")
            self.tick()
        self.assertEqual(self.status(item), "EXPIRED")
        self.assertFalse(list(self.folder.glob("pending-*")))
        self.lab.operator.assert_not_called()

    def test_bad_packet_expiry_cannot_hold_an_expired_job_open(self):
        item = self.ask()
        path = self.folder / ("pending-" + item["id"] + ".json")
        consent.put(path, dict(item, expires="2099-12-31T23:59:59Z"))
        self.host.now = item["expires"]
        self.assertTrue(self.tick())
        self.assertEqual(self.status(item), "EXPIRED")
        self.assertEqual(consent.pending(self.root), [])
        self.lab.operator.assert_not_called()

    def test_grant_revocation_and_cancel_invalidate_pending_app_decision(self):
        first, second = self.ask("First"), self.ask("Second")
        self.host.command("cancel", first["job"])
        with self.assertRaisesRegex(consent.Error, "STALE"):
            self.decide(first, "task")
        self.tick()
        self.assertEqual(self.status(first), "CANCELLED")
        grants.revoke(self.root, "worker", self.host.key)
        with self.assertRaisesRegex(consent.Error, "STALE"):
            self.decide(second, "task")
        self.tick()
        self.assertEqual(self.status(second), "GRANT_UNAVAILABLE")
        self.assertEqual(consent.pending(self.root), [])
        self.lab.operator.assert_not_called()

    def test_replacing_project_after_approval_cannot_resume_or_remember(self):
        item = self.ask()
        self.decide(item, "project")
        grants.revoke(self.root, "worker", self.host.key)
        self.host.issue()
        self.assertNotEqual(self.host.key, item["grant"])
        self.tick()
        self.assertEqual(self.status(item), "GRANT_UNAVAILABLE")
        self.assertFalse(consent.remember(self.root, item["grant"], "task"))
        self.lab.operator.assert_not_called()

    def test_changed_files_under_same_revision_block_approved_task(self):
        item = self.ask()
        self.decide(item, "task")
        with patch.dict(fixture.FILES, {"sample": b"modified"}):
            self.tick()
        self.assertEqual(self.status(item), "PROJECT_CHANGED")
        self.lab.operator.assert_not_called()

    def test_reply_bound_to_unmodified_packet_and_task_body(self):
        for field in ("body", "bound", "nonce"):
            item = self.ask("Check " + field)
            self.decide(item, "project")
            name = "pending-" if field == "body" else "reply-"
            path = self.folder / (name + item["id"] + ".json")
            consent.put(path, dict(consent.read(path), **{field: "changed"}))
            self.tick()
            self.assertEqual(self.status(item), "APPROVAL_INVALID")
            self.assertFalse(self.settings()["remember"])
        self.lab.operator.assert_not_called()

    def test_denial_cannot_be_promoted_by_editing_only_the_choice(self):
        item = self.ask()
        self.decide(item, "deny")
        path = self.folder / ("reply-" + item["id"] + ".json")
        consent.put(path, dict(consent.read(path), choice="project"))
        self.tick()
        self.assertEqual(self.status(item), "APPROVAL_INVALID")
        self.assertFalse(self.settings()["remember"])
        self.lab.operator.assert_not_called()

    def test_modified_action_list_cannot_turn_a_cli_choice_into_project_consent(self):
        item = self.ask()
        path = self.folder / ("pending-" + item["id"] + ".json")
        consent.put(path, dict(item, choices=["deny", "once"]))
        try:
            self.decide(item, "once")
        except consent.Error:
            pass  # The App may reject the packet before the worker gets a chance.
        self.tick()
        self.assertIn(self.status(item), ("AWAITING_APPROVAL", "APPROVAL_INVALID"))
        self.assertFalse(self.settings()["remember"])
        self.lab.operator.assert_not_called()

    def test_corrupt_pending_item_cannot_break_an_unrelated_approval_or_stop_worker(self):
        healthy = self.ask("Ordinary task")
        for corruption in ("truncated", "missing-fields", "symlink"):
            item = self.ask("Invalid " + corruption)
            self.decide(item, "task")
            path = self.folder / ("pending-" + item["id"] + ".json")
            if corruption == "symlink":
                path.unlink()
                path.symlink_to(self.folder / ("reply-" + item["id"] + ".json"))
            else:
                path.write_bytes(b"{" if corruption == "truncated" else b"{}")
            self.assertEqual(consent.pending(self.root), [healthy])
            self.tick()
            self.assertEqual(self.status(item), "APPROVAL_INVALID")
        self.decide(healthy, "task")
        self.tick()
        self.assertEqual(self.status(healthy), "AGENT_EXECUTED")
        self.lab.operator.assert_called_once()

    def test_receipt_nonce_cannot_be_reused_on_another_task(self):
        first, second = self.ask("First"), self.ask("Second")
        self.decide(first, "task")
        path = self.folder / ("reply-" + first["id"] + ".json")
        consent.put(self.folder / ("reply-" + second["id"] + ".json"), consent.read(path))
        self.tick()
        self.tick()
        self.assertEqual((self.status(first), self.status(second)), ("AGENT_EXECUTED", "APPROVAL_INVALID"))
        self.lab.operator.assert_called_once()

    def test_task_shape_change_after_consent_is_stale_even_if_display_text_matches(self):
        item = self.ask("A\nB")
        self.decide(item, "task")
        db = self.host.worker.db
        with db:
            request = json.loads(db.execute("SELECT request FROM jobs WHERE id=?", (item["job"],)).fetchone()[0])
            request["context"] = ["A", "B"]
            db.execute("UPDATE jobs SET request=? WHERE id=?", (json.dumps(request), item["job"]))
        self.tick()
        self.assertEqual(self.status(item), "APPROVAL_INVALID")
        self.lab.operator.assert_not_called()

    def test_roadmap_resolution_reuses_job_but_invalidates_the_first_app_prompt(self):
        self.lab.outcome = "needs_decision"
        initial = self.ask()
        self.decide(initial, "task")
        self.tick()
        uid = initial["job"]
        row = self.host.receipt(uid)
        self.assertEqual(row["code"], "ROADMAP_REQUIRED")
        workflow.resolve(self.host.worker.db, uid, row["seq"], "Try option B")
        self.host.restart()
        self.lab.outcome = "done"
        self.tick()
        resumed, = consent.pending(self.root)
        self.assertEqual(resumed["job"], uid)
        self.assertIn("Try option B", resumed["body"])
        self.assertNotEqual(initial["nonce"], resumed["nonce"])
        with self.assertRaisesRegex(consent.Error, "STALE"):
            self.decide(initial, "project")
        self.decide(resumed, "task")
        self.tick()
        self.assertEqual(self.status(initial), "AGENT_EXECUTED")
        self.assertEqual(self.lab.observed[-1]["request"]["product_choice"], "Try option B")
        self.assertFalse(self.settings()["remember"])

    def session(self):
        # Isolate callbacks from the native CLI. The App still checks the real jobs table.
        row = self.host.send("Callback fixture " + str(len(self.sessions)), run=False)
        self.host.worker.change(row["job"], "running", "OPERATOR_STARTED")
        config = grants.records(self.root, self.route)["worker"]["config"]
        session = consent.Session(self.host.worker, row["job"], self.host.key, config, lambda: False)
        session.deadline = time.monotonic() + 30
        self.sessions.append(session)
        return session

    def choose(self, kind, choice, **extra):
        # Run the App callback at the worker's first wait. No sleep or background thread.
        def callback(_):
            item, = consent.pending(self.root)
            self.assertEqual(item["kind"], kind)
            self.assertIn(choice, item["choices"])
            self.decide(item, choice, **extra)
            self.last_prompt = item
        return patch.object(consent.time, "sleep", side_effect=callback)

    def test_codex_decisions_match_request_and_do_not_create_standing_grants(self):
        session = self.session()
        command = "item/commandExecution/requestApproval"
        with patch.object(session, "request", side_effect=AssertionError("incomplete prompt")):
            for method in (command, "item/fileChange/requestApproval", "unknown"):
                self.assertEqual(session.review(method, {}), {"decision": "decline"})
            self.assertEqual(session.review("item/permissions/requestApproval", {}),
                             {"permissions": {}, "scope": "turn"})
        with self.choose("codex", "once"):
            result = session.review(command, dict(command="sample show", availableDecisions=["accept", "decline"],
                                                   proposedExecpolicyAmendment=["unused"]))
            self.assertEqual(result, {"decision": "accept"})
            self.assertNotIn("session", self.last_prompt["choices"])
            self.assertEqual(json.loads(self.last_prompt["body"]), {"command": "sample show"})
        with self.choose("codex", "session"):
            result = session.review("item/fileChange/requestApproval", {"grantRoot": "project"})
            self.assertEqual(result, {"decision": "acceptForSession"})
        with self.choose("codex", "deny"):
            result = session.review(command, {"networkApprovalContext": {"host": "example.invalid"}})
            self.assertEqual(result, {"decision": "decline"})
        permissions = {"network": {"enabled": True}}
        for choice, scope in (("once", "turn"), ("session", "session"), ("deny", "turn")):
            with self.choose("permissions", choice):
                result = session.review("item/permissions/requestApproval", {"permissions": permissions})
                self.assertEqual(result, {"permissions": {} if choice == "deny" else permissions, "scope": scope})
        self.assertFalse(self.settings()["remember"])
        self.assertEqual(consent.pending(self.root), [])

    def test_native_dispatch_wires_review_mcp_and_private_cli_binding(self):
        # Replace just the model transport and checkout. Exercise real approval routing and evidence.
        self.edit("configure", review="ask", mcp=True)
        binding = dict(self.binding, source="op", reference="op://Examples/Synthetic/access")
        self.edit("attach", binding=binding, confirm=True)
        item = self.ask()
        self.decide(item, "task")
        self.lab.operator.side_effect = self.native_run
        observed = []

        def events(args, env, work, prompt, schema, halt, deadline, review, mode, observe, *, allow_mcp):
            envelope = json.loads(prompt)
            marker = envelope["host"]["verification_marker"]
            command = "test -s project/sample && echo " + marker
            yield {"type": "thread.started"}
            yield {"type": "turn.started"}
            decision = review("item/commandExecution/requestApproval", {"command": command})
            observed.append((mode, allow_mcp, decision, (work / "mail_cli.py").exists(), envelope))
            yield from fixture.stream.command("last", command, stdout=marker)
            yield fixture.stream.answer(nonce=envelope["nonce"])
            yield fixture.stream.END

        with patch.object(fixture.subprocess, "Popen", side_effect=AssertionError("unexpected child")), \
                patch.object(appserver, "events", side_effect=events), self.choose("codex", "once"):
            self.tick()
        self.assertEqual(self.status(item), "AGENT_EXECUTED")
        self.assertEqual(observed[0][:4], ("ask", True, {"decision": "accept"}, True))
        envelope = observed[0][-1]
        self.assertIn("sample", envelope["host"]["approved_clis"])
        for private in (binding["reference"], binding["executable"], binding["variable"]):
            self.assertNotIn(private, json.dumps(envelope))
        self.assertIn("CODEX_ONCE", self.codes(item["job"]))

    def test_denial_and_unknown_tool_outcomes_override_later_model_success(self):
        for outcome,expected in [("DENIED","blocked"),("AUTH_REQUIRED","needs_auth"),
                                 ("CLI_CHANGED","blocked"),("TIMEOUT_UNKNOWN","blocked"),
                                 ("CLI_FAILED","done"),("OK","done")]:
            with self.subTest(outcome=outcome):
                session=self.session()
                session.record(dict(alias="tool",result=outcome,exit=0 if outcome=="OK" else None))
                result=dict(outcome="done")
                session.reconcile(result)
                self.assertEqual(result["outcome"],expected)
        for mode in ("decline","auto","server"):
            session=self.session()
            if mode=="decline":
                with self.choose("codex","deny"):
                    session.review("item/commandExecution/requestApproval",dict(command="attempt"))
            elif mode=="auto":
                session.observed("item/autoApprovalReview/completed",dict(review=dict(status="denied")))
            else:
                session.observed("item/completed",dict(item=dict(type="commandExecution",status="declined")))
            result=dict(outcome="done")
            session.reconcile(result)
            self.assertEqual(result["outcome"],"blocked")

    def test_stopped_expired_or_sensitive_cli_request_cannot_be_approved(self):
        session = self.session()
        with patch.object(consent.time, "sleep", side_effect=AssertionError("unexpected review")):
            for body in ("op://example/test/field", "line\0break", "x" * 65537):
                self.assertEqual(session.request("tool", "", body, ["deny", "once"]), ("deny", None))
            session.deadline = time.monotonic() - 1
            self.assertIsNone(session.once("sample"))
            self.assertIn("TOKEN_TIMEOUT", self.codes(session.uid))
            session.stop = lambda: True
            self.assertFalse(session.authorize(dict(self.binding, cwd="project"), ["check"]))
        self.assertFalse(list(self.folder.glob("input-*")))
        self.assertEqual(consent.pending(self.root), [])

    def test_interrupted_tool_review_is_cleared_on_restart_and_cannot_be_replayed(self):
        session = self.session()
        self.assertEqual(self.codes(session.uid), [])
        item = consent.packet(session.uid, session.token, "worker", "tool", "Review", "sample status",
                              "2099-12-31T23:59:59Z", ["deny", "once"], alias="sample")
        consent.put(self.folder / ("pending-" + item["id"] + ".json"), item)
        self.assertEqual(consent.pending(self.root), [item])
        self.host.restart()
        self.assertEqual(self.status(item), "INTERRUPTED")
        self.assertEqual(consent.pending(self.root), [])
        with self.assertRaisesRegex(consent.Error, "STALE"):
            self.decide(item, "once")
        self.lab.operator.assert_not_called()

    def test_auto_reviewer_requires_its_own_verdict_and_records_only_safe_status(self):
        self.edit("configure", review="auto", mcp=True)
        session = self.session()
        self.assertTrue(session.mcp)
        with patch.object(session, "request", side_effect=AssertionError("unexpected review")):
            self.assertEqual(session.review("item/commandExecution/requestApproval", {"command": "inspect"}),
                             {"decision": "decline"})
            self.assertEqual(session.review("item/permissions/requestApproval", {"permissions": {"network": {}}}),
                             {"permissions": {}, "scope": "turn"})
        for value in ("approved", "unexpected body!"):
            session.observed("item/autoApprovalReview/completed", {"review": {"status": value}})
        session.observed("item/completed", {"item": {"type": "mcpToolCall", "arguments": "private"}})
        self.assertEqual(self.codes(session.uid),
                         ["AUTO_REVIEW_APPROVED", "AUTO_REVIEW_UNKNOWN", "CODEX_MCPTOOLCALL"])
        self.assertNotIn("private", str(consent.history(self.root, session.uid)))

    def test_cli_once_task_project_and_forget_are_independent_of_task_consent(self):
        self.edit("attach", binding=self.binding, confirm=True)
        binding = dict(self.binding, cwd="project")
        session = self.session()
        for choice in ("once", "deny", "task"):
            with self.choose("tool", choice):
                self.assertEqual(session.authorize(binding, ["list", "test"]), choice != "deny")
                self.assertEqual(json.loads(self.last_prompt["body"])["args"], ["list", "test"])
        with patch.object(session, "request", side_effect=AssertionError("duplicate task prompt")):
            self.assertTrue(session.authorize(binding, ["status"]))
            self.assertFalse(session.authorize(binding, ["op://example/test/field"]))
        self.assertFalse(self.settings()["bindings"][0]["trusted"])
        with self.choose("tool", "project"):
            self.assertTrue(self.session().authorize(binding, ["list"]))
        with patch.object(consent.Session, "request", side_effect=AssertionError("duplicate project prompt")):
            self.assertTrue(self.session().authorize(binding, ["status"]))
        self.assertTrue(self.settings()["bindings"][0]["trusted"])
        self.assertFalse(self.settings()["remember"])
        for session in self.sessions:
            self.host.worker.change(session.uid, "blocked", "AGENT_BLOCKED")
        self.edit("forget")
        self.assertFalse(self.settings()["bindings"][0]["trusted"])

    def test_credential_prompt_uses_alias_without_sending_or_storing_reference(self):
        reference="op://Examples/Synthetic/access"
        self.edit("attach",binding=dict(self.binding,source="op",reference=reference),confirm=True)
        session=self.session()
        binding=dict(self.binding,cwd="project",source="op",reference=reference)
        with self.choose("tool","task"):
            self.assertTrue(session.authorize(binding,["status"]))
        with self.choose("credential","once"):
            self.assertTrue(session.recover("sample","OP_FIELD"))
        prompt=self.last_prompt
        self.assertIn("字段",prompt["body"])
        self.assertEqual(prompt["alias"],"sample")
        self.assertEqual(prompt["choices"],["deny","once"])
        self.assertNotIn(reference,str(prompt))
        with self.choose("credential","once"):
            self.assertTrue(session.recover("sample","OP_ACCOUNT"))
        self.assertIn("服务账号", self.last_prompt["body"])
        self.assertNotIn(reference, str(self.last_prompt))
        with self.choose("credential","deny"):
            self.assertFalse(session.recover("sample","OP_REJECTED"))
        self.assertFalse(session.authorize(binding,["status"]))
        self.assertFalse(session.recover("unknown","OP_UNLOCK"))
        self.assertFalse(session.recover("sample","unknown"))
        self.assertIn("OP_FIELD",self.codes(session.uid))
        for directory in (self.folder,self.root/"in"):
            for path in directory.iterdir():
                self.assertNotIn(reference.encode(),path.read_bytes())
        self.assertEqual(self.settings()["bindings"][0]["reference"],reference)

    def window_request(self,extra=()):
        import delegation
        h=self.host
        grants.revoke(self.root,"worker",h.key)
        h.issue(staging=True,preview_domain="preview.invalid")
        self.edit("configure",review="ask",confirm=True,window=dict(minutes=60,max_minutes=120))
        self.edit("attach",binding=self.binding,confirm=True)
        for alias in extra:
            path=self.tool.with_name("tool-"+alias)
            path.write_bytes(self.tool.read_bytes())
            path.chmod(0o700)
            self.edit("attach",binding=dict(self.binding,alias=alias,executable=str(path)),confirm=True)
        config=grants.records(self.root,self.route)["worker"]["config"]
        tag=f"delegate:{h.key}:inspect:{fixture.FIRST}:open"
        uid=h.send("Window fixture",task=tag,run=False)["job"]
        with h.worker.db as db:
            req=json.loads(db.execute("SELECT request FROM jobs WHERE id=?",(uid,)).fetchone()[0])
            windows.claim(h.worker,req,config,delegation.DELEGATE.fullmatch(tag))
        return dict(action="window_permit",target="worker",grant=h.key,id=uid,latest=uid,
                    revision=fixture.FIRST,confirm=True,task=True,tools=["sample"])

    def open_review(self,legacy=False,remembered=False):
        req=self.window_request(("second","other"))
        h=self.host
        if remembered:
            consent.remember(self.root,h.key,"task",True)
        job=req["id"]
        config=grants.records(self.root,self.route)["worker"]["config"]
        request=json.loads(h.worker.db.execute("SELECT request FROM jobs WHERE id=?",(job,)).fetchone()[0])
        data=dict(task=request["context"][0],context=[],intent="inspect")
        meta=dict(revision=fixture.FIRST)
        def verify():
            return consent.preflight(h.worker,request,h.key,config,data,meta)
        self.assertIsNone(verify())
        h.worker.change(job,"accepted","AWAITING_APPROVAL")
        item,=consent.pending(self.root)
        self.assertIs(item["allow_tools"],True)
        if legacy:
            item.pop("allow_tools")
            item["binding"]=plans.digest(dict(request=request,grant=h.key,data=data,meta=meta))
            consent.put(self.folder/("pending-"+item["id"]+".json"),item)
        return item,verify,consent.window_key(h.key,req)

    def test_open_review_applies_only_selected_tools_and_task_at_acceptance(self):
        item,verify,key=self.open_review()
        self.decide(item,"window",confirm=True,tools=["sample","second"])
        self.assertFalse(list(self.folder.glob("permit-*")))
        self.host.restart()
        self.assertTrue(verify())
        for resource in ("cli-sample","cli-second","task"):
            self.assertTrue(consent.remember(self.root,key,resource))
            self.assertFalse(consent.remember(self.root,self.host.key,resource))
        self.assertFalse(consent.remember(self.root,key,"cli-other"))
        self.assertEqual(self.codes(item["job"]),["TASK_WINDOW_TOOLS"])
        entry=json.loads((self.folder/("log-"+item["job"]+".jsonl")).read_bytes())
        self.assertEqual(entry["resources"],["cli-sample","cli-second","task"])
        self.assertFalse(list(self.folder.glob("reply-*")))

    def test_forget_before_open_reply_is_consumed_requires_a_new_review(self):
        item,verify,key=self.open_review()
        self.decide(item,"window",confirm=True,tools=["sample"])
        self.edit("forget")
        self.host.restart()
        self.assertIsNone(verify())
        prompt,=consent.pending(self.root)
        self.assertNotEqual(item["nonce"],prompt["nonce"])
        with self.assertRaisesRegex(consent.Error,"STALE"):
            self.decide(item,"window",confirm=True,tools=["sample"])
        self.assertFalse(consent.remember(self.root,key,"task"))
        self.assertFalse(consent.remember(self.root,key,"cli-sample"))
        self.decide(prompt,"task")
        self.assertTrue(verify())
        self.assertFalse(list(self.folder.glob("permit-*")))

    def test_forget_clears_unconsumed_project_reply_but_not_one_off_approval(self):
        first=self.ask("First")
        second=self.ask("Second")
        self.decide(first,"project")
        self.decide(second,"task")
        self.edit("forget")
        self.tick()
        self.tick()
        self.assertEqual(self.status(first),"AWAITING_APPROVAL")
        self.assertEqual(self.status(second),"AGENT_EXECUTED")
        self.assertFalse(self.settings()["remember"])

    def test_forget_during_unconsumed_tool_approval_does_not_restore_window_permission(self):
        request=self.window_request()
        h=self.host
        h.worker.change(request["id"],"dispatching","DISPATCHING")
        config=grants.records(self.root,self.route)["worker"]["config"]
        session=consent.Session(h.worker,request["id"],h.key,config,lambda:False)
        session.deadline=time.monotonic()+15
        def callback(_):
            item,=consent.pending(self.root)
            self.decide(item,"window")
            self.edit("forget")
        with patch.object(consent.time,"sleep",side_effect=callback):
            self.assertFalse(session.authorize(dict(self.binding,cwd="project"),["status"]))
        self.assertIn("TOOL_REVOKED",self.codes(session.uid))
        self.assertFalse(list(self.folder.glob("permit-*")))
        self.assertFalse(consent.pending(self.root))

    def test_close_retires_changed_or_missing_tool_but_keeps_other_pinned_commands(self):
        import delegation
        request=self.window_request(("backup",))
        h=self.host
        root=request["id"]
        h.worker.change(root,"dispatching","DISPATCHING")
        with h.worker.db as db:
            db.execute("UPDATE window_turns SET proposed=?,evidence='{}' WHERE job=?",
                       (windows.later(h.now,60),root))
        h.worker.change(root,"completed","AGENT_EXECUTED")
        consent.command(self.root,dict(request,tools=["sample","backup"]),self.route)
        tag=f"delegate:{h.key}:inspect:{fixture.FIRST}:close:{root}"
        uid=h.send("Cleanup",task=tag,run=False)["job"]
        config=grants.records(self.root,self.route)["worker"]["config"]
        with h.worker.db as db:
            req=json.loads(db.execute("SELECT request FROM jobs WHERE id=?",(uid,)).fetchone()[0])
            windows.claim(h.worker,req,config,delegation.DELEGATE.fullmatch(tag))
        h.worker.change(uid,"dispatching","DISPATCHING")
        work=self.root.parent/"cleanup"
        work.mkdir(mode=0o700)
        for scenario in ("changed","missing"):
            with self.subTest(scenario=scenario):
                if scenario=="changed":
                    self.tool.write_text("#!/bin/sh\nexit 99\n")
                else:
                    self.tool.unlink()
                session=consent.Session(h.worker,uid,h.key,config,lambda:False)
                broker=session.broker(work)
                self.assertEqual(list(broker.bindings),["backup"])
                self.assertIn("unavailable: sample",broker.instructions)
                self.assertFalse(session.authorize(dict(self.binding,cwd="project"),["list"]))
                self.assertTrue(session.authorize(dict(broker.bindings["backup"],cwd="project"),["list"]))
                commands=self.root.parent/scenario
                broker.install_commands(commands)
                result=subprocess.run(["sample"],env={"PATH":os.pathsep.join(map(str,(commands,self.tool.parent)))},
                                      capture_output=True,timeout=5)
                self.assertEqual((result.returncode,result.stderr.strip()),(125,b"Host CLI: CLI_CHANGED"))
        self.assertIn("CLI_CHANGED sample",self.codes(uid))
        validate=vault.validate
        def update_during_checks(binding):
            value=validate(binding)
            self.tool.with_name("tool-backup").write_text("#!/bin/sh\nexit 99\n")
            return value
        with patch.object(vault,"validate",side_effect=update_during_checks),self.assertRaises(consent.Uncertain):
            consent.Session(h.worker,uid,h.key,config,lambda:False).broker(work)
        self.tool.with_name("tool-backup").unlink()
        with self.assertRaises(consent.Uncertain):
            consent.Session(h.worker,uid,h.key,config,lambda:False).broker(work)

    def test_even_an_ordinary_open_needs_fresh_review(self):
        item,verify,key=self.open_review(remembered=True)
        self.assertNotIn("project",item["choices"])
        self.decide(item,"window")
        self.assertTrue(verify())
        self.assertTrue(consent.remember(self.root,key,"task"))

    def test_open_review_selection_cannot_change_scope_skip_confirmation_or_invent_aliases(self):
        item,verify,key=self.open_review()
        expected=dict(choice="window",confirm=True,tools=["sample"])
        for changes in (dict(confirm=False),dict(confirm=1),dict(choice="task"),dict(choice="project"),
                        dict(choice="deny"),dict(nonce="wrong"),dict(tools=["sample","sample"]),
                        dict(tools=["missing"]),dict(tools=["sample",1]),dict(tools="sample"),
                        dict(tools=None),dict(tools=[]),dict(window=item["window"])):
            with self.subTest(changes=changes),self.assertRaises(consent.Error):
                self.decide(item,**dict(expected,**changes))
        with self.assertRaises(consent.Error):
            self.decide(item,"window",tools=["sample"])
        path=self.folder/("pending-"+item["id"]+".json")
        for action in ("continue","extend","close"):
            consent.put(path,dict(item,window=dict(item["window"],action=action)))
            with self.assertRaises(consent.Error):
                self.decide(item,**expected)
        consent.put(path,item)
        self.decide(item,"task")
        self.assertTrue(verify())
        self.assertEqual(self.codes(item["job"]),["TASK_TASK"])
        self.assertFalse(list(self.folder.glob("permit-*")))

    def test_open_review_reply_cannot_omit_replace_or_extend_selected_tools(self):
        item,verify,key=self.open_review()
        self.decide(item,"window",confirm=True,tools=["sample"])
        path=self.folder/("reply-"+item["id"]+".json")
        original=consent.read(path)
        dropped={k:v for k,v in original.items() if k not in ("tools","confirm")}
        for forged in (dropped,dict(original,confirm=False),dict(original,tools=["second"]),
                       dict(original,tools=["sample","second"]),dict(original,choice="project")):
            consent.put(path,forged)
            with self.assertRaises(consent.Error):
                verify()
            self.assertFalse(list(self.folder.glob("permit-*")))
        consent.put(path,original)
        with patch.object(consent,"audit",side_effect=OSError()),self.assertRaises(OSError):
            verify()
        self.assertFalse(list(self.folder.glob("permit-*")))

    def test_open_review_accepts_existing_packet_without_granting_new_tools(self):
        item,verify,key=self.open_review(legacy=True)
        with self.assertRaises(consent.Error):
            self.decide(item,"window",confirm=True,tools=["sample"])
        self.decide(item,"window")
        path=self.folder/("reply-"+item["id"]+".json")
        legacy=consent.read(path)
        self.assertEqual(legacy["bound"],plans.digest([item,"window"]))
        consent.put(path,dict(legacy,confirm=True,tools=["sample"]))
        with self.assertRaises(consent.Error):
            verify()
        consent.put(path,legacy)
        self.assertTrue(verify())
        self.assertTrue(consent.remember(self.root,key,"task"))
        self.assertFalse(consent.remember(self.root,key,"cli-sample"))
        self.assertEqual(self.codes(item["job"]),["TASK_WINDOW"])

    def test_non_window_review_never_accepts_tool_selection(self):
        item=self.ask()
        self.assertNotIn("allow_tools",item)
        with self.assertRaises(consent.Error):
            self.decide(item,"task",tools=["sample"],confirm=True)
        self.assertEqual(consent.pending(self.root),[item])

    def test_add_window_permissions_independently_during_open_and_revoke(self):
        request=self.window_request()
        token=self.host.key
        key=consent.window_key(token,request)
        uid=request["id"]
        with self.assertRaisesRegex(consent.Error,"STALE"):
            consent.command(self.root,request,self.route)
        self.host.worker.change(uid,"dispatching","DISPATCHING")
        consent.command(self.root,dict(request,task=False),self.route)
        self.assertTrue(consent.remember(self.root,key,"cli-sample"))
        self.assertFalse(consent.remember(self.root,key,"task"))
        self.host.worker.change(uid,"running","OPERATOR_STARTED")
        consent.command(self.root,dict(request,tools=[]),self.route)
        self.assertTrue(consent.remember(self.root,key,"task"))
        self.assertEqual(self.codes(uid),["WINDOW_PERMIT","WINDOW_PERMIT"])
        self.assertFalse(self.settings()["remember"])
        self.assertFalse(self.settings()["bindings"][0]["trusted"])
        with self.assertRaisesRegex(consent.Error,"STALE"):
            consent.command(self.root,request,self.route)
        self.edit("forget")
        self.assertFalse(consent.remember(self.root,key,"task"))
        self.assertFalse(consent.remember(self.root,key,"cli-sample"))

    def test_add_window_permissions_rejects_stale_unconfirmed_or_cancelled_selection(self):
        request=self.window_request()
        uid=request["id"]
        self.host.worker.change(uid,"running","OPERATOR_STARTED")
        other="00000000-0000-4000-8000-000000000000"
        for edit in (dict(confirm=False),dict(confirm=1),dict(task=1),dict(target="other"),
                     dict(tools=["sample","other"]),dict(tools=["sample","sample"]),
                     dict(tools=[],task=False),dict(id=other),dict(latest=other),
                     dict(revision=fixture.SECOND),dict(grant="0"*64),dict(project=True)):
            with self.subTest(edit=edit),self.assertRaises(consent.Error):
                consent.command(self.root,dict(request,**edit),self.route)
        with self.host.worker.db as db:
            db.execute("INSERT INTO cancel VALUES(?)",(uid,))
        with self.assertRaisesRegex(consent.Error,"STALE"):
            consent.command(self.root,request,self.route)
        self.assertFalse(list(self.folder.glob("permit-*")))
        self.assertEqual(self.codes(uid),[])

    def test_add_window_permissions_cannot_answer_or_replace_pending_tool(self):
        request=self.window_request()
        uid=request["id"]
        self.host.worker.change(uid,"running","OPERATOR_STARTED")
        item=consent.packet(uid,self.host.key,"worker","tool","Review","Synthetic",
                            windows.later(self.host.now,10),["deny","once","window"],alias="sample")
        consent.put(self.folder/("pending-"+item["id"]+".json"),item)
        with self.assertRaisesRegex(consent.Error,"BUSY"):
            consent.command(self.root,request,self.route)
        self.assertFalse(list(self.folder.glob("permit-*")))
        consent.command(self.root,dict(request,tools=[]),self.route)
        self.assertEqual(consent.pending(self.root),[item])
        self.assertFalse(list(self.folder.glob("reply-*")))

    def test_add_window_permissions_after_open_checks_latest_deadline_and_state(self):
        request=self.window_request()
        uid=request["id"]
        worker=self.host.worker
        worker.change(uid,"dispatching","DISPATCHING")
        with worker.db as db:
            db.execute("UPDATE window_turns SET proposed=?,evidence='{}' WHERE job=?",
                       (windows.later(self.host.now,60),uid))
        worker.change(uid,"completed","AGENT_EXECUTED")
        consent.command(self.root,dict(request,tools=[]),self.route)
        with patch.object(consent,"stamp",return_value=windows.later(self.host.now,60)):
            with self.assertRaisesRegex(consent.Error,"STALE"):
                consent.command(self.root,request,self.route)
        for state in ("unknown","failed","closing","closed"):
            with worker.db as db:
                db.execute("UPDATE test_windows SET state=? WHERE id=?",(state,uid))
            with self.subTest(state=state),self.assertRaisesRegex(consent.Error,"STALE"):
                consent.command(self.root,request,self.route)
        self.assertFalse(consent.remember(self.root,consent.window_key(self.host.key,request),"cli-sample"))

    def test_followup_permission_pins_current_turn_and_rolls_back_on_audit_failure(self):
        import delegation
        request=self.window_request()
        h=self.host
        uid=request["id"]
        key=consent.window_key(h.key,request)
        h.worker.change(uid,"dispatching","DISPATCHING")
        with h.worker.db as db:
            db.execute("UPDATE window_turns SET proposed=?,evidence='{}' WHERE job=?",
                       (windows.later(h.now,60),uid))
        h.worker.change(uid,"completed","AGENT_EXECUTED")
        consent.command(self.root,dict(request,tools=[]),self.route)
        tag=f"delegate:{h.key}:inspect:{fixture.FIRST}:continue:{uid}"
        next_id=h.send("Follow-up",task=tag,run=False)["job"]
        config=grants.records(self.root,self.route)["worker"]["config"]
        with h.worker.db as db:
            req=json.loads(db.execute("SELECT request FROM jobs WHERE id=?",(next_id,)).fetchone()[0])
            windows.claim(h.worker,req,config,delegation.DELEGATE.fullmatch(tag))
        h.worker.change(next_id,"dispatching","DISPATCHING")
        with self.assertRaisesRegex(consent.Error,"STALE"):
            consent.command(self.root,request,self.route)
        follow=dict(request,latest=next_id)
        with patch.object(consent,"audit",side_effect=OSError()),self.assertRaises(OSError):
            consent.command(self.root,follow,self.route)
        self.assertTrue(consent.remember(self.root,key,"task"))
        self.assertFalse(consent.remember(self.root,key,"cli-sample"))
        consent.command(self.root,follow,self.route)
        self.assertTrue(consent.remember(self.root,key,"cli-sample"))
        self.assertEqual(self.codes(next_id),["WINDOW_PERMIT"])

    def test_window_permit_allows_only_related_commands_and_delayed_close(self):
        grants.revoke(self.root,"worker",self.host.key)
        self.host.issue(staging=True,preview_domain="preview.invalid")
        limits=dict(minutes=60,max_minutes=120)
        self.edit("configure",review="ask",confirm=True,window=limits)
        self.edit("attach",binding=self.binding,confirm=True)
        binding=dict(self.binding,cwd="project")
        config=grants.records(self.root,self.route)["worker"]["config"]
        def claim(action,previous=None):
            import delegation
            tag=f"delegate:{self.host.key}:inspect:{fixture.FIRST}:{action}"
            if previous:
                tag+=":"+previous.uid
            row=self.host.send("Window "+action,task=tag,run=False)
            db=self.host.worker.db
            req=json.loads(db.execute("SELECT request FROM jobs WHERE id=?",(row["job"],)).fetchone()[0])
            with db:
                self.assertIsNotNone(windows.claim(self.host.worker,req,config,delegation.DELEGATE.fullmatch(tag)))
            self.host.worker.change(row["job"],"running","OPERATOR_STARTED")
            session=consent.Session(self.host.worker,row["job"],self.host.key,config,lambda:False)
            session.deadline=time.monotonic()+15
            return session
        def ready(session):
            with self.host.worker.db as db:
                db.execute("UPDATE test_windows SET state='ready', expires_at=?,hard_end=? WHERE latest=?",
                           (windows.later(self.host.now,60),windows.later(self.host.now,120),session.uid))
        start=claim("open")
        with self.choose("tool","window"):
            self.assertTrue(start.authorize(binding,["status"]))
            self.assertEqual(self.last_prompt["window"]["id"],start.uid)
        self.assertFalse(self.settings()["bindings"][0]["trusted"])
        ready(start)
        continuation=claim("continue",start)
        with patch.object(consent.Session,"request",side_effect=AssertionError("unexpected review")):
            self.assertFalse(start.authorize(binding,["status"]))
            self.assertTrue(continuation.authorize(binding,["status"]))
            ready(continuation)
            extension=claim("extend",continuation)
            self.assertTrue(extension.authorize(binding,["status"]))
            ready(extension)
            self.host.now=windows.later(self.host.now,61)
            self.assertFalse(extension.authorize(binding,["status"]))
            close=claim("close",extension)
            self.assertTrue(close.authorize(binding,["cleanup"]))
        with self.assertRaisesRegex(consent.Error,"WINDOW_ACTIVE"):
            self.edit("detach",alias="sample")
        self.edit("forget")
        with self.choose("tool","deny"):
            self.assertFalse(close.authorize(binding,["cleanup"]))
        self.assertEqual(len(self.settings()["bindings"]),1)

    def test_tool_history_shows_result_and_exit_without_internal_digests(self):
        session = self.session()
        session.record(dict(alias="sample", result="DENIED", exit=None))
        session.record(dict(alias="sample", result="OK", exit=0, output_sha256="b" * 64))
        self.assertEqual(self.codes(session.uid), ["CLI sample · DENIED", "CLI sample · OK · exit 0"])
        self.assertNotIn("output_sha256", str(consent.history(self.root, session.uid)))

    def test_once_value_uses_fifo_and_is_absent_from_history_and_receipts(self):
        session = self.session()
        value = "synthetic-clipboard-fixture"
        with self.choose("token", "once", token=value):
            self.assertEqual(session.once("sample"), value)
        with self.choose("token", "deny"):
            self.assertIsNone(session.once("sample"))
        self.assertFalse(list(self.folder.glob("input-*")))
        self.assertFalse(list(self.folder.glob("reply-*")))
        for directory in (self.folder, self.root / "in"):
            for path in directory.iterdir():
                self.assertNotIn(value.encode(), path.read_bytes())

    def test_replaced_fifo_cannot_receive_an_app_value(self):
        session = self.session()

        def replace(_):
            item, = consent.pending(self.root)
            path = self.folder / ("input-" + item["id"])
            path.unlink()
            os.mkfifo(path, 0o600)
            fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
            try:
                with self.assertRaises(consent.Error):
                    self.decide(item, "once", token="synthetic")
                self.assertEqual(os.read(fd, 100), b"")
            finally:
                os.close(fd)
            self.decide(item, "deny")

        with patch.object(consent.time, "sleep", side_effect=replace):
            self.assertIsNone(session.once("sample"))
        self.assertFalse(list(self.folder.glob("input-*")))

    def test_tool_binding_requires_confirmation_and_executable_identity(self):
        with self.assertRaises(consent.Error):
            self.edit("attach", binding=self.binding)
        with self.assertRaisesRegex(consent.Error, "INVALID_BINDING"):
            self.edit("attach", binding=dict(self.binding, variable="PATH"), confirm=True)
        old = self.host.key
        self.edit("attach", binding=self.binding, confirm=True)
        self.assertNotEqual(old, self.host.key)
        with self.assertRaisesRegex(consent.Error, "STALE"):
            consent.public(self.root, "worker", old)
        with self.assertRaises(consent.Error):
            self.edit("configure", review="legacy")
        with self.assertRaises(consent.Error):
            self.edit("attach", binding=self.binding, confirm=True)
        public = json.dumps(self.host.probe((2, 5)))
        for text in ("desktop", str(self.tool), "SAMPLE_ACCESS", "bindings"):
            self.assertNotIn(text, public)
        self.tool.write_text("changed")
        with self.assertRaises(consent.Uncertain):
            self.session().broker(self.root.parent)

    def test_cli_revoke_preserves_retry_for_keychain_cleanup(self):
        entry="e"*32
        with patch.object(vault,"save",return_value=entry),patch.object(vault,"forget",side_effect=ValueError()) as forget:
            self.edit("attach",binding=dict(self.binding,source="keychain"),confirm=True,token="fixture")
            grants.revoke(self.root,"worker",self.host.key)
            self.assertNotIn("worker",grants.active(self.root,self.host.route))
            self.assertEqual(len(list(self.folder.glob("delete-*.json"))),1)
            forget.side_effect=None
            consent.cleanup_keys(self.root,self.host.route)
            self.assertFalse(list(self.folder.glob("delete-*.json")))
            self.assertEqual(forget.call_count,2)

    def test_repeat_tool_shows_current_arguments_before_token_entry(self):
        session=self.session()
        binding=dict(self.binding,cwd="project")
        session.granted.add("sample")
        for arg in ("first","next"):
            self.assertTrue(session.authorize(binding,[arg]))
            with self.choose("token","deny"):
                self.assertIsNone(session.once("sample"))
                self.assertIn(arg,self.last_prompt["body"])

    def test_keychain_reference_is_private_and_failed_save_is_rolled_back(self):
        binding = dict(self.binding, source="keychain")
        entry = "e" * 32
        with patch.object(vault, "save", return_value=entry), patch.object(vault, "forget") as forget:
            with patch.object(consent, "put", side_effect=OSError("interrupted")), self.assertRaises(OSError):
                self.edit("attach", binding=binding, confirm=True, token="fixture")
            forget.assert_called_once_with(entry)
            self.assertEqual(self.settings()["bindings"], [])
            forget.reset_mock()
            self.edit("attach", binding=binding, confirm=True, token="fixture")
            self.assertEqual(self.settings()["bindings"][0]["reference"], "")
            self.assertNotIn(entry, str(self.settings()))
            self.edit("detach", alias="sample")
            forget.assert_called_once_with(entry)
            self.assertEqual(self.settings()["bindings"], [])

    def test_keychain_errors_distinguish_attach_failure_and_detach_cleanup(self):
        binding = dict(self.binding, source="keychain")
        key = self.host.key
        with patch.object(vault, "save", side_effect=ValueError("private message")):
            with self.assertRaisesRegex(consent.Error, "^KEYCHAIN$"):
                self.edit("attach", binding=binding, confirm=True, token="fixture")
        self.assertEqual(self.host.key, key)
        with patch.object(vault, "save", return_value="b" * 32):
            self.edit("attach", binding=binding, confirm=True, token="fixture")
        with patch.object(vault, "forget", side_effect=ValueError("private message")):
            with self.assertRaisesRegex(consent.Error, "^KEYCHAIN_CLEANUP$"):
                self.edit("detach", alias="sample")
        record = grants.records(self.root, self.route)["worker"]
        self.assertEqual(record["config"]["desktop"]["bindings"], [])

    def test_create_and_retire_separate_environment_without_copying_trust(self):
        self.edit("attach", binding=self.binding, confirm=True)
        original = self.host.key
        consent.remember(self.root, original, "task", True)
        self.edit("create", name="preview", domain="example.invalid", brief="Disposable preview", review="ask")
        records = grants.records(self.root, self.route)
        self.assertEqual(original, plans.digest(records["worker"]))
        new = plans.digest(records["preview"])
        self.assertEqual(records["preview"]["config"]["preview_domain"], "example.invalid")
        settings = consent.public(self.root, "preview", new)
        self.assertEqual(settings, dict(review="ask", mcp=False, bindings=[], remember=False))
        self.edit("retire", target="preview", grant=new)
        self.assertEqual(list(grants.records(self.root, self.route)), ["worker"])
        self.assertTrue(self.settings()["remember"])

    def test_invalid_settings_and_stale_generation_cannot_replace_configuration(self):
        old = self.host.key
        for changes in (dict(review="allow-everything"), dict(review="ask", mcp=1)):
            with self.assertRaises(ValueError):
                self.edit("configure", **changes)
        self.assertEqual(self.host.key, old)
        self.edit("configure", review="legacy")
        self.assertEqual(self.settings(), {})
        with self.assertRaisesRegex(consent.Error, "STALE"):
            self.edit("configure", review="auto", grant=old)


if __name__ == "__main__":
    unittest.main()
