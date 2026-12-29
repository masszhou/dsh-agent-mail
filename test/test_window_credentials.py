"""Offline window acceptance through the real router, App bridge and CLI pipe."""
import time
import unittest
from unittest.mock import patch

if __package__:
    from . import test_window_scope as scope
else:
    import test_window_scope as scope

import appserver
import consent
import grants
import vault
import windows


FIELD = "op://Test Store/Example service/access"
OTHER = "op://Test Store/Unselected service/access"
VALUE = "synthetic-field-for-window-tests"


class WindowCredentials(unittest.TestCase):
    def setUp(self):
        fixture = self.fixture = scope.WindowScope()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.host = fixture.host
        self.read = self.enterContext(patch.object(vault, "_read_op", return_value=VALUE))
        self.enterContext(patch.object(vault, "_op_program", side_effect=AssertionError("real op")))
        grants.revoke(self.host.root, "worker", self.host.key)
        desktop = self.host.config["desktop"]
        bindings = [dict(b, source="op", reference=FIELD, variable="FIXTURE_ACCESS")
                    for b in desktop["bindings"]]
        bindings.append(dict(bindings[0], alias="optional-tool", reference=OTHER))
        bindings.append(dict(desktop["bindings"][0], alias="login-tool"))
        self.host.issue(desktop=dict(desktop, bindings=bindings),
                        window_only=[scope.BASIC, scope.LIMITED, "optional-tool"],
                        window_tools=[scope.BASIC, scope.LIMITED, "login-tool"])

    def codes(self, uid):
        return [r["code"] for r in consent.history(self.host.root, uid)]

    def check_unstarted(self, uid):
        row = windows.lookup(self.host.worker.db, uid)
        self.assertEqual((row["launched"], row["cleanup_due"]), (0, 0))
        self.assertEqual(self.host.receipt(uid)["progress"]["steps"], 0)
        self.assertFalse(self.fixture.flow.turns)
        appserver.events.assert_not_called()
        self.assertFalse(any(c.startswith("CLI ") for c in self.codes(uid)))

    def open_after_timeout(self, choice):
        item = self.fixture.ask()
        uid = item["job"]
        self.check_unstarted(uid)
        self.fixture.approve(item)
        self.read.assert_not_called()
        self.read.side_effect = [vault.CredentialIssue("OP_TIMEOUT"), VALUE, VALUE]

        def review(session, request, expires, fd, kind):
            self.assertEqual((kind, request["job"], request["alias"]),
                             ("credential", uid, scope.BASIC))
            self.assertEqual(request["choices"], ["deny", "once"])
            self.assertEqual(consent.pending(self.host.root), [request])
            row = self.host.receipt(uid)
            self.assertEqual((row["state"], row["code"]), ("running", "WAITING_TOKEN"))
            self.check_unstarted(uid)
            self.assertIn("OP_TIMEOUT", self.codes(uid))
            self.assertIn("CREDENTIAL_REVIEW", self.codes(uid))
            if choice == "timeout":
                expires = time.monotonic() - 1
            else:
                self.fixture.answer(request, choice)
            return self.fixture.wait(session, request, expires, fd, kind)

        with patch.object(consent.Session, "_wait", new=review):
            self.fixture.execute(item, "AGENT_EXECUTED" if choice == "once" else "APPROVAL_DENIED")
        self.assertFalse(consent.pending(self.host.root))
        self.assertEqual(self.codes(uid).count("CREDENTIAL_REVIEW"), 1)
        self.assertIn("CREDENTIAL_" + choice.upper(), self.codes(uid))
        self.assertEqual([c.args[0] for c in self.read.call_args_list],
                         [FIELD] * (3 if choice == "once" else 1))
        for path in (self.host.root / "in").glob("*.json"):
            payload = path.read_text()
            for value in (FIELD, OTHER, VALUE):
                self.assertNotIn(value, payload)
        return uid

    def test_owner_resumes_same_open_before_starting_any_cli(self):
        uid = self.open_after_timeout("once")
        self.assertEqual(self.fixture.flow.probe()["latest"], uid)
        self.assertEqual(self.fixture.flow.probe()["state"], "ready")
        self.assertEqual(len(self.fixture.flow.turns), 1)
        self.assertEqual(sum(c.startswith("CLI ") for c in self.codes(uid)), 1)
        self.assertEqual(self.codes(uid).count("WINDOW_SCOPE_ENABLED"), 1)
        self.assertEqual(self.codes(uid).count("OP_FIELD_READY"), 1)
        self.assertEqual(self.host.worker.db.execute("SELECT COUNT(*) FROM jobs").fetchone()[0], 1)

    def check_aborted(self, choice):
        uid = self.open_after_timeout(choice)
        self.assertEqual(self.host.receipt(uid)["state"], "blocked")
        self.check_unstarted(uid)
        self.assertEqual(windows.lookup(self.host.worker.db, uid)["state"], "closed")
        self.host.restart()
        self.assertFalse(self.host.worker.work())
        self.assertFalse(windows.outstanding(self.host.worker.db))
        self.assertEqual(self.host.worker.db.execute("SELECT COUNT(*) FROM jobs").fetchone()[0], 1)
        self.check_unstarted(uid)

    def test_declined_credential_does_not_schedule_cleanup(self):
        self.check_aborted("deny")

    def test_expired_credential_review_does_not_schedule_cleanup(self):
        self.check_aborted("timeout")

    def test_only_selected_fields_once_at_open_even_without_a_cli_call(self):
        self.fixture.call_tool = None
        item = self.fixture.ask()
        self.fixture.approve(item)
        uid = self.fixture.execute(item)
        self.read.assert_called_once()
        self.assertEqual(self.read.call_args.args[0], FIELD)
        self.read.reset_mock()
        follow = self.fixture.flow.send("continue", uid)
        self.assertEqual(follow["code"], "AGENT_EXECUTED")
        # A separate login-backed witness can close even if op is offline.
        self.fixture.call_tool = "login-tool"
        self.assertEqual(self.fixture.flow.send("close", follow["id"])["code"], "AGENT_EXECUTED")
        self.read.assert_not_called()

    def test_declining_the_window_does_not_touch_any_field(self):
        item = self.fixture.ask()
        self.fixture.answer(item, "deny")
        self.fixture.execute(item, "APPROVAL_DENIED")
        self.read.assert_not_called()
        self.check_unstarted(item["job"])


if __name__ == "__main__":
    unittest.main()
