"""Releasing a failed reservation must never turn incomplete work into verified cleanup."""
import json
import unittest

if __package__:
    from . import test_recovery_readers as readers
else:
    import test_recovery_readers as readers

import consent
import windows


bridge = readers.scope.bridge


class WindowRelease(unittest.TestCase):
    def setUp(self):
        fixture = self.fixture = readers.RecoveryReaders()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.case, self.flow = fixture.case, fixture.old.flow
        self.host, self.root = fixture.host, fixture.old.root
        self.flow.status = "blocked"
        self.recovery = self.host.root / "private/windows" / self.root / "recovery"
        self.inventory = self.recovery / "inventory"
        self.inventory.write_bytes(b"synthetic recovery instructions")

    def retry(self):
        item = self.fixture.request()
        self.fixture.approve(item)
        uid = self.case.execute(item, "AGENT_INCOMPLETE")
        self.assertEqual(self.flow.probe()["state"], "failed")
        self.assertEqual(self.host.receipt(uid)["state"], "blocked")
        return uid

    def current(self):
        window, = bridge.snapshot(self.host.root)["windows"]
        return window

    def review(self):
        uid = self.retry()
        log = consent.home(self.host.root) / ("log-" + uid + ".jsonl")
        entries = [json.loads(line) for line in log.read_text().splitlines()]
        self.assertTrue(any(e.get("status_check") is True and e.get("verified") is True
                            and e.get("exit") == 0 and e["alias"] == readers.ALIAS for e in entries))
        window = self.current()
        self.assertEqual(window["latest"], uid)
        self.assertRegex(window["releasable"], r"^[0-9a-f]{64}$")
        return self.request(window)

    @staticmethod
    def request(window):
        return dict(action="release_unverified", id=window["id"], target=window["target"],
                    grant=window["grant"], latest=window["latest"], revision=window["revision"],
                    review=window.get("releasable") or "0" * 64, confirm=True)

    def reject(self, request):
        with self.assertRaises(ValueError):
            bridge.dispatch(self.host.root, request)

    def assert_not_offered(self, old=None):
        window = self.current()
        self.assertFalse(window.get("releasable"))
        self.reject(old or self.request(window))
        self.assertEqual(self.current()["state"], window["state"])

    def test_release_preserves_failed_receipts_and_history_and_allows_fresh_review(self):
        h = self.host
        # A failed reservation can predate the partial-index migration.
        with h.worker.db as db:
            db.execute("DROP INDEX one_window")
            db.execute("CREATE UNIQUE INDEX one_window ON test_windows(target) WHERE state!='closed'")
        h.restart()
        request = self.review()
        jobs = (self.root, self.fixture.old.parent, request["latest"])
        details = {job: bridge.detail(h.root, job) for job in jobs}
        records = {p: p.read_bytes() for uid in jobs for p in (h.root / "in").glob("*" + uid + ".json")}
        self.assertTrue(all(h.root / "in" / ("report-" + uid + ".json") in records for uid in jobs))
        self.assertNotIn("releasable", self.flow.probe())
        before = len(self.flow.turns)
        bridge.dispatch(h.root, request)
        self.reject(request)
        h.restart()
        self.assertFalse(h.worker.work())
        self.assertEqual(len(self.flow.turns), before)
        self.assertIsNone(self.flow.probe())
        self.assertEqual(windows.releases(h.worker.db, {"worker":{"config":h.config}}),
                         [dict(target="worker",id=self.root,latest=jobs[-1],state="released_unverified")])
        self.assertEqual(windows.releases(h.worker.db, {"worker":{"config":dict(h.config,project="other")}}),[])
        self.case.assert_review("required")
        proof, = h.worker.db.execute("SELECT root, latest, grant_id, target, revision, review FROM window_releases")
        fields = ("id", "latest", "grant", "target", "revision", "review")
        self.assertEqual(tuple(proof), tuple(request[k] for k in fields))
        self.assertEqual(self.fixture.grant.read_bytes(), self.fixture.original)
        for uid in jobs:
            row = windows.lookup(h.worker.db, uid)
            self.assertEqual(row["state"], "released_unverified")
            self.assertEqual(row["latest"], jobs[-1])
            self.assertFalse(windows.activated(h.worker.db, uid, h.key))
            self.assertEqual(h.receipt(uid)["code"], "AGENT_INCOMPLETE")
            self.assertEqual(h.receipt(uid)["state"], "blocked")
            current = bridge.detail(h.root, uid)
            self.assertIs(current["released_unverified"], True)
            for key, value in details[uid].items():
                if key == "events":
                    for event in value:
                        self.assertIn(event, current["events"])
                elif key != "released_unverified":
                    self.assertEqual(current[key], value)
        self.assertEqual(self.flow.send("close", jobs[-1], goal="Retry obsolete close")["code"],
                         "DELEGATION_DENIED")
        self.assertFalse(consent.pending(h.root))
        self.flow.status = "done"
        self.case.cleanup_calls = None
        # Resubmitting the original task must not deduplicate to its blocked receipt.
        item = self.case.ask("Retain a private environment")
        self.assertNotEqual(item["job"], self.root)
        self.assertNotIn("recovery_review", item)
        self.reject(request)
        self.case.approve(item)
        new = self.case.execute(item)
        self.assertFalse(bridge.detail(h.root, new).get("released_unverified"))
        self.assertEqual(self.flow.send("close", new)["code"], "AGENT_EXECUTED")
        h.restart()
        self.assertFalse(h.worker.work())
        self.assertEqual(self.inventory.read_bytes(), b"synthetic recovery instructions")
        self.assertEqual({p: p.read_bytes() for p in records}, records)
        self.assertEqual(windows.lookup(h.worker.db, self.root)["state"], "released_unverified")

    def test_exact_review_requires_all_fields_and_a_fresh_confirmed_decision(self):
        request = self.review()
        for field in set(request) - {"action"}:
            with self.subTest(missing=field):
                self.reject({k: v for k, v in request.items() if k != field})
        for change in (dict(id=self.fixture.old.parent), dict(latest=self.root), dict(target="other"),
                       dict(grant="0" * 64), dict(revision="1" * 40), dict(review="2" * 64),
                       dict(confirm=False), dict(confirm=1), dict(extra=True)):
            with self.subTest(change=change):
                self.reject(dict(request, **change))
        self.assertEqual(self.request(self.current()), request)
        fresh = self.review()
        self.assertNotEqual(fresh["review"], request["review"])
        self.reject(request)
        self.reject(dict(fresh, review=request["review"]))
        self.assertEqual(self.current()["state"], "failed")

    def test_no_release_without_verified_status_in_latest_close(self):
        self.assert_not_offered()
        old = self.review()
        self.case.cleanup_calls = []
        self.retry()
        self.assert_not_offered(old)
        self.assert_not_offered()
        self.fixture.old.assert_history_unchanged()

    def test_previous_live_window_or_elevated_open_is_ineligible(self):
        request = self.review()
        db = self.host.worker.db
        with db:
            db.execute("UPDATE window_access SET elevated=1 WHERE root=?", (self.root,))
        self.assert_not_offered(request)
        with db:
            db.execute("UPDATE window_access SET elevated=0 WHERE root=?", (self.root,))
            db.execute("UPDATE test_windows SET expires_at=?,hard_end=?,proof='{}' WHERE id=?",
                       (self.host.now, windows.later(self.host.now, 60), self.root))
            db.execute("UPDATE window_turns SET old_state='ready' WHERE job=?", (self.fixture.old.parent,))
        self.assert_not_offered(request)

    def test_changed_reports_or_additional_open_cli_evidence_invalidate_review(self):
        request = self.review()
        for uid in (self.root, self.fixture.old.parent, request["latest"]):
            with self.subTest(uid=uid):
                path = self.host.root / "in" / ("report-" + uid + ".json")
                original = path.read_bytes()
                path.write_bytes(original + b"\n")
                self.assert_not_offered(request)
                path.write_bytes(original)
        consent.audit(self.host.root, self.root, "CLI fixture-basic · OK · exit 0",
                      alias=readers.scope.BASIC, result="OK", exit=0)
        self.assert_not_offered(request)

    def test_missing_pin_or_later_negative_status_blocks_release(self):
        request = self.review()
        db = self.host.worker.db
        job = request["latest"]
        with db:
            db.execute("DELETE FROM window_recovery_pins WHERE job=?", (job,))
        self.assert_not_offered(request)
        with db:
            db.execute("INSERT INTO window_recovery_pins VALUES(?, ?)", (job, self.fixture.digest))
        self.assertEqual(self.request(self.current()), request)
        consent.audit(self.host.root, job, "CLI fixture-admin · OK · exit 0",
                      alias=readers.ALIAS, result="OK", exit=0, status_check=True, verified=False)
        self.assert_not_offered(request)
