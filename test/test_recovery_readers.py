"""Verify one-close status readers with a disposable mailbox and two local fixture CLIs."""
import json
import unittest

if __package__:
    from . import test_window_recovery as recovery, test_window_scope as scope
else:
    import test_window_recovery as recovery, test_window_scope as scope

import consent
import plans
import windows


ALIAS = scope.LIMITED
NOTE = "Check only the original fixture inventory."
VERIFIED = b'{"verified":true,"reader":"replacement"}\n'
STATUS = (ALIAS, ("status",), (0, VERIFIED))


class RecoveryReaders(unittest.TestCase):
    def setUp(self):
        old = self.old = recovery.WindowRecovery()
        self.addCleanup(old.doCleanups)
        old.setUp()
        h = self.host = old.host
        self.case = old.case
        self.grant = h.root / "private/grants/worker.json"
        self.original = self.grant.read_bytes()
        self.path = h.root / "private/recovery-tools/worker.json"
        self.path.parent.mkdir(mode=0o700)
        self.reader = h.root.parent / "replacement-reader"
        self.reader.write_text("#!/bin/sh\necho '" + VERIFIED.decode().strip() + "'\n")
        self.reader.chmod(0o700)
        self.binding = dict(alias=ALIAS, executable=str(self.reader), source="login",
                            identity=consent.identity(self.reader), reference="", variable="")
        self.offer = dict(grant=h.key, window=old.root, note=NOTE, bindings=[self.binding])
        self.digest = plans.digest(self.offer)
        consent.put(self.path, self.offer)
        self.case.cleanup_calls = [STATUS]

    def request(self):
        item = self.old.retry()
        shown, = scope.bridge.snapshot(self.host.root)["pending"]
        expected = dict(digest=self.digest, note=NOTE, readers={ALIAS: str(self.reader)})
        self.assertEqual(item["recovery_review"], expected)
        self.assertEqual(shown["recovery_review"], expected)
        return item

    def approve(self, item, **updates):
        args = dict(activate_window=True, tools=[ALIAS], confirm=True, recovery_digest=self.digest)
        self.case.answer(item, **dict(args, **updates))

    def assert_no_authorization(self):
        for table in ("window_recovery_access", "window_recovery_pins"):
            self.assertFalse(self.host.worker.db.execute("SELECT * FROM " + table).fetchall())
        self.assertEqual(self.case.briefs(), [scope.BASE, scope.BASE])
        self.old.assert_history_unchanged()
        self.assertEqual(self.grant.read_bytes(), self.original)

    def test_approval_is_pinned_for_one_close_and_preserves_original_history(self):
        h = self.host
        item = self.request()
        self.approve(item)
        h.restart()
        uid = self.case.execute(item)
        prompt = self.old.flow.turns[-1]["host"]
        self.assertEqual(prompt["window"]["status_only"], [ALIAS])
        self.assertEqual(prompt["window"]["recovery_note"], NOTE)
        self.assertIn("status_only", prompt["approved_clis"])
        self.assertIsNone(self.old.flow.probe())
        h.restart()
        self.assertFalse(h.worker.work())
        self.assertEqual(self.grant.read_bytes(), self.original)
        self.old.assert_history_unchanged()
        self.assertFalse(windows.activated(h.worker.db, uid, h.key))
        self.assertIs(scope.bridge.detail(h.root, uid)["window_elevated"], True)
        proof, = h.worker.db.execute("""
            SELECT a.job, a.root, a.grant_id, p.digest FROM window_recovery_access a
            JOIN window_recovery_pins p ON p.job=a.job""")
        self.assertEqual(tuple(proof), (uid, self.old.root, h.key, self.digest))
        log = consent.home(h.root) / ("log-" + uid + ".jsonl")
        records = [json.loads(line) for line in log.read_text().splitlines()]
        decision, = [r for r in records if r["code"] == "WINDOW_RECOVERY_APPROVED"]
        self.assertEqual(decision["recovery_digest"], self.digest)
        self.assertEqual(decision["resources"], ["cli-" + ALIAS])
        self.assertTrue(any(r.get("verified") is True and r.get("alias") == ALIAS for r in records))
        for receipt in (h.root / "in").glob("*.json"):
            for value in (NOTE, str(self.reader), self.digest):
                self.assertNotIn(value, receipt.read_text())
        new = self.case.ask("New environment")
        self.assertNotIn("recovery_review", new)
        with self.assertRaises(consent.Error):
            self.approve(new)
        self.case.approve(new)
        self.case.execute(new)  # The saved alias executes the original CLI again.
        self.assertNotIn("status_only", self.old.flow.turns[-1]["host"]["window"])

    def test_missing_or_changed_digest_never_approves_and_denial_still_works(self):
        item = self.request()
        with self.assertRaises(consent.Error):
            self.case.approve(item)
        for update in (dict(recovery_digest="0" * 64), dict(recovery_digest=None),
                       dict(tools=[scope.BASIC]), dict(tools=[ALIAS, scope.BASIC]),
                       dict(confirm=False), dict(activate_window=False)):
            with self.subTest(update=update), self.assertRaises(consent.Error):
                self.approve(item, **update)
        with self.assertRaises(consent.Error):
            self.case.answer(item, "deny", recovery_digest=self.digest)
        self.case.answer(item, "deny")
        self.case.execute(item, "APPROVAL_DENIED")
        self.assertEqual(self.old.flow.probe()["state"], "failed")
        self.assert_no_authorization()

    def test_tampering_after_approval_cannot_launch_reader(self):
        for change in ("strip_digest", "edit_note", "remove_offer", "replace_program"):
            with self.subTest(change=change):
                consent.put(self.path, self.offer)
                item = self.request()
                self.approve(item)
                if change == "strip_digest":
                    reply = consent.home(self.host.root) / ("reply-" + item["id"] + ".json")
                    row = consent.read(reply)
                    del row["recovery_digest"]
                    consent.put(reply, row)
                elif change == "edit_note":
                    consent.put(self.path, dict(self.offer, note="Changed after approval"))
                elif change == "remove_offer":
                    self.path.unlink()
                else:
                    self.reader.write_text("#!/bin/sh\nexit 1\n")
                self.host.restart()
                self.case.execute(item, "APPROVAL_INVALID")
                self.assertEqual(self.old.flow.probe()["state"], "failed")
                self.assert_no_authorization()

    def test_only_the_failed_window_and_its_original_grant_can_offer_a_reader(self):
        h = self.host
        for change in (dict(window=self.old.parent), dict(grant="0" * 64)):
            with self.subTest(change=change):
                consent.put(self.path, dict(self.offer, **change))
                item = self.old.retry()
                self.assertNotIn("recovery_review", item)
                with self.assertRaises(consent.Error):
                    self.approve(item)
                self.case.answer(item, "deny")
                self.case.execute(item, "APPROVAL_DENIED")
        consent.put(self.path, self.offer)
        item = self.request()
        for change in (dict(window=item["job"]), dict(grant="1" * 64), dict(note="Changed before approval")):
            with self.subTest(change=change):
                consent.put(self.path, dict(self.offer, **change))
                with self.assertRaises(consent.Error):
                    self.approve(item)
        self.assertEqual(consent.pending(h.root), [item])
        self.assert_no_authorization()

    def test_reader_cannot_change_credential_source_or_add_unauthorized_tools(self):
        h = self.host
        for update in (dict(bindings=[]), dict(bindings=[self.binding, self.binding]),
                       dict(bindings=[dict(self.binding, alias=scope.BASIC)]),
                       dict(bindings=[dict(self.binding, alias="other")]),
                       dict(bindings=[dict(self.binding, source="once", variable="FIXTURE")]),
                       dict(bindings=[dict(self.binding, reference="unused")]),
                       dict(bindings=[dict(self.binding, identity="f" * 64)]),
                       dict(note=""), dict(extra=True)):
            with self.subTest(update=update):
                consent.put(self.path, dict(self.offer, **update))
                with self.assertRaises(ValueError):
                    consent.recovery_offer(h.root, h.config, h.key, self.old.root)
        self.assert_no_authorization()

    def test_only_a_positive_receipt_and_zero_exit_prove_recovery(self):
        for reply, code in ((b'{"verified":false}\n', 0), (b'{"verified":"true"}\n', 0),
                            (b'{"verified":true}\n', 1)):
            with self.subTest(reply=reply, code=code):
                self.reader.write_text(f"#!/bin/sh\necho '{reply.decode().strip()}'\nexit {code}\n")
                self.binding["identity"] = consent.identity(self.reader)
                self.digest = plans.digest(self.offer)
                consent.put(self.path, self.offer)
                self.case.cleanup_calls = [(ALIAS, ("status",), (code, reply))]
                item = self.request()
                self.approve(item)
                uid = self.case.execute(item, "AGENT_INCOMPLETE")
                self.assertIn("WINDOW_EVIDENCE_MISSING",
                              [r["code"] for r in consent.history(self.host.root, uid)])
                self.assertEqual(self.old.flow.probe()["state"], "failed")
        self.old.assert_history_unchanged()

    def test_only_exact_status_can_run_and_http_absence_alone_never_closes(self):
        for args in ((), ("create",), ("retire",), ("status", "--extra")):
            with self.subTest(args=args):
                self.case.cleanup_calls = [(ALIAS, args, (125, b""))]
                item = self.request()
                self.approve(item)
                uid = self.case.execute(item, "AGENT_INCOMPLETE")
                codes = [r["code"] for r in consent.history(self.host.root, uid)]
                self.assertIn("RECOVERY_STATUS_ONLY", codes)
                self.assertIn("WINDOW_EVIDENCE_MISSING", codes)
                self.assertEqual(self.old.flow.probe()["state"], "failed")
                self.assertFalse(windows.activated(self.host.worker.db, uid, self.host.key))
        self.case.cleanup_calls = [STATUS]
        item = self.request()
        self.approve(item)
        self.case.execute(item)
        self.old.assert_history_unchanged()
