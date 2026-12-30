"""Stopped-host upgrades can unlock recovery without clearing a failed window."""
import contextlib
import json
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import unittest

if __package__:
    from . import test_window_recovery as fixture
else:
    import test_window_recovery as fixture


SRC = Path(__file__).resolve().parents[1]


class RecoveryUpgrade(unittest.TestCase):
    def setUp(self):
        recovery = self.recovery = fixture.WindowRecovery()
        self.addCleanup(recovery.doCleanups)
        recovery.setUp()
        self.host = h = recovery.host
        self.root = h.root
        self.code = self.root / "bin"
        shutil.copytree(SRC / "host", self.code)
        self.version = self.code / ".version"
        self.version.write_text("0.13.0\n")
        self.private = self.root / "private"
        self.database = self.private / "mail-v2.sqlite"
        self.grant = self.private / "grants/worker.json"
        self.backup = self.private / "before-0.15.0"
        # A real 0.13 database has neither one-turn approvals nor status pins.
        with h.worker.db:
            h.worker.db.execute("DROP TABLE window_recovery_access")
            h.worker.db.execute("DROP TABLE window_recovery_pins")
        h.worker.close()

    def switch(self, *args, ok=False):
        cmd = [sys.executable, "-EsB", str(SRC / "upgrade.py"), "--root", str(self.root), *args]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode == 0, ok, result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        if not ok and "--rollback" not in args:
            self.assertFalse(self.backup.exists())

    def test_forward_preserves_mail_permissions_and_recovery_history(self):
        before = {p: p.read_bytes() for p in (self.database, self.grant, self.root / "route.json",
                                             *(self.root / "in").glob("*.json"),
                                             *(self.private / "desktop").glob("*.*"))}
        self.switch("--rollback", "--check")
        self.switch("--check", ok=True)
        self.switch(ok=True)
        self.assertEqual(self.version.read_text().strip(), "0.15.0")
        self.assertEqual((self.backup / ".version").read_text().strip(), "0.13.0")
        self.assertEqual({p: p.read_bytes() for p in before}, before)
        self.switch("--rollback", "--check")
        self.switch("--rollback")
        self.host.restart()
        self.assertFalse(self.host.worker.work())
        self.recovery.assert_history_unchanged()
        self.recovery.case.assert_review("default", self.recovery.parent)
        item = self.recovery.retry()
        self.recovery.case.approve(item)
        self.recovery.case.execute(item)
        self.recovery.case.assert_review("required")
        self.recovery.assert_history_unchanged()

    def test_forward_from_previous_recovery_release(self):
        self.version.write_text("0.14.3\n")
        self.switch("--check", ok=True)
        self.version.write_text("0.14.2\n")
        self.switch("--check", ok=True)
        self.version.write_text("0.14.0\n")
        self.switch("--check", ok=True)
        self.version.write_text("0.14.1\n")
        with contextlib.closing(sqlite3.connect(self.database)) as db:
            db.execute("CREATE TABLE window_recovery_access(job TEXT PRIMARY KEY,root TEXT NOT NULL,grant_id TEXT NOT NULL)")
            db.execute("CREATE TABLE window_recovery_pins(job TEXT PRIMARY KEY,digest TEXT NOT NULL)")
        self.switch("--check", ok=True)
        self.switch(ok=True)
        self.assertEqual(self.version.read_text().strip(), "0.15.0")
        self.assertEqual((self.backup / ".version").read_text().strip(), "0.14.1")
        self.host.restart()
        self.assertFalse(self.host.worker.db.execute("SELECT * FROM window_recovery_pins").fetchall())
        self.recovery.assert_history_unchanged()

    def test_incompatible_source_version_or_modified_grant_is_refused(self):
        for version in ("0.12.1", "0.15.0", "0.16.0", ""):
            with self.subTest(version=version):
                self.version.write_text(version)
                self.switch("--check")
        self.version.unlink()
        self.switch("--check")  # The current source is not an unmarked 0.13 installation.
        self.version.write_text("0.13.0\n")
        row = json.loads(self.grant.read_bytes())
        row["generation"] = "0" * 64
        self.grant.write_text(json.dumps(row))
        self.switch("--check")
        self.grant.unlink()
        self.switch()

    def test_live_unknown_queued_or_incomplete_ledger_cannot_use_exception(self):
        with contextlib.closing(sqlite3.connect(self.database)) as db:
            for state in ("ready", "unverified", "preparing", "working", "closing", "unknown"):
                with self.subTest(state=state):
                    db.execute("UPDATE test_windows SET state=?", (state,))
                    db.commit()
                    self.switch("--check")
            db.execute("UPDATE test_windows SET state='failed', cleanup_due=1")
            db.commit()
            self.switch("--check")
            db.execute("UPDATE test_windows SET cleanup_due=0, latest='missing-turn'")
            db.commit()
            self.switch()

    def test_pending_decision_delivery_or_worker_lock_prevents_switch(self):
        for path in (self.private / "desktop/pending-test.json", self.private / "desktop/reply-test.json",
                     self.root / "out/00000000-0000-4000-8000-000000000001.json"):
            path.write_text("{}")
            self.switch()
            path.unlink()
        self.host.restart()
        self.switch("--check", ok=True)
        self.switch()
        self.recovery.retry()
        self.switch("--check")
