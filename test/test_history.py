"""Loss and rollback tests use disposable files. Never operate on a real mailbox."""

import shutil
import sqlite3
import sys
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "host"))
import router


class History(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.history = self.root / "private" / "mail-v2.sqlite"
        self.guard = self.root / "private" / "store.json"
        self.calls = 0
        self.uid = str(uuid.uuid4())
        self.name = self.uid + ".json"
        self.route = dict(binary="/unused", targets={"sample": dict(handler="text-only")}, hourly_limit=3)
        w = self.open()
        router.write(
            self.root / "out" / self.name,
            dict(
                id=self.uid,
                v=2,
                target="sample",
                task="test",
                context=[],
                created_at="2030-01-01T10:00:00Z",
                expires_at="2030-01-01T11:00:00Z",
            ),
        )
        w.scan()
        w.close()

    def open(self):
        def answer(root, binary, invocation, started, stop):
            started()
            self.calls += 1
            return dict(nonce="fake", status="answered", result="test")

        return router.Router(
            self.root, self.route, runner=answer, notify=None, clock=lambda: "2030-01-01T10:05:00Z"
        )

    def complete(self):
        w = self.open()
        try:
            self.assertTrue(w.work())
            self.assertEqual(self.calls, 1)
        finally:
            w.close()

    def refuse(self):
        with self.assertRaisesRegex(ValueError, "HISTORY"):
            w = self.open()
            w.close()
        self.assertEqual(self.calls, 1)

    def test_missing_database_does_not_bootstrap_even_without_receipt(self):
        self.complete()
        self.history.rename(self.root / "saved")
        (self.root / "in" / self.name).unlink()
        self.refuse()
        self.assertFalse(self.history.exists())
        (self.root / "saved").rename(self.history)
        w = self.open()
        w.scan()
        self.assertFalse(w.work())
        w.close()
        self.assertEqual(self.calls, 1)

    def test_stale_database_restore_detected_before_receipt_overwrite(self):
        shutil.copyfile(self.history, self.root / "old")
        self.complete()
        shutil.copyfile(self.root / "old", self.history)
        self.refuse()
        self.assertIn("completed", (self.root / "in" / self.name).read_text())

    def test_empty_and_foreign_databases_never_override_history(self):
        self.complete()
        other = self.root / "other"
        router.Router(other, self.route, notify=None).close()
        shutil.copyfile(other / "private/mail-v2.sqlite", self.history)
        self.refuse()
        self.history.write_bytes(b"")
        self.refuse()
        self.assertEqual(self.history.stat().st_size, 0)

    def test_malformed_guard_cannot_be_used_as_new_mailbox(self):
        self.complete()
        self.guard.write_text("{}")
        self.refuse()

    def test_legacy_orphan_receipt_stops_bootstrap(self):
        self.complete()
        self.history.unlink()
        self.guard.unlink(missing_ok=True)
        self.refuse()

    def test_legacy_database_with_history_can_upgrade(self):
        self.complete()
        self.guard.unlink(missing_ok=True)
        db = sqlite3.connect(self.history)
        db.execute("DROP TABLE IF EXISTS mailbox_identity")
        db.commit()
        db.close()
        w = self.open()
        w.scan()
        self.assertFalse(w.work())
        w.close()
        self.assertTrue(self.guard.exists())
        self.assertEqual(self.calls, 1)

    def test_marker_failure_never_launches_child(self):
        w = self.open()
        with patch.object(w, "checkpoint", side_effect=OSError("unavailable")):
            with self.assertRaises(OSError):
                w.work()
        w.close()
        self.assertEqual(self.calls, 0)
        w = self.open()
        self.assertFalse(w.work())
        self.assertIn("unknown", (self.root / "in" / self.name).read_text())
        w.close()
