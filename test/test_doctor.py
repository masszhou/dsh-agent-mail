"""The support view must not create mail or expose task, route or machine details."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import uuid

SRC = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SRC / "host"))
import router


class Diagnostics(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.route = dict(
            binary=sys.executable, targets={"internal-only": {"handler": "text-only"}}, hourly_limit=3
        )
        router.init(self.root)
        router.write(self.root / "route.json", self.route)
        self.id = str(uuid.uuid4())

    def report(self, code=0):
        proc = subprocess.run(
            [sys.executable, "-EsB", str(SRC / "host/mail.py"), "--root", str(self.root), "doctor"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(proc.returncode, code, proc.stderr)
        self.assertFalse(proc.stderr)
        for marker in (str(self.root), str(Path.home()), sys.executable, "internal-only", "hidden", self.id):
            self.assertNotIn(marker, proc.stdout)
        return json.loads(proc.stdout)

    def test_idle_without_initializing_store(self):
        before = list((self.root / "private").iterdir())
        report = self.report()
        self.assertEqual(report["worker_lock"], "free")
        self.assertEqual(report["history"], "new")
        self.assertEqual(report["state"], "stopped")
        self.assertEqual(before, list((self.root / "private").iterdir()))

    def test_counts_only_and_missing_projection(self):
        worker = router.Router(self.root, self.route, notify=None, clock=lambda: "2030-01-01T10:05:00Z")
        self.addCleanup(worker.close)
        router.write(
            self.root / "out" / (self.id + ".json"),
            dict(
                id=self.id,
                v=2,
                task="hidden",
                target="internal-only",
                context=[],
                created_at="2030-01-01T10:00:00Z",
                expires_at="2030-01-01T11:00:00Z",
            ),
        )
        report = self.report()
        self.assertEqual(report["pending_files"], 1)
        self.assertEqual(report["worker_lock"], "held")
        worker.scan()
        report = self.report()
        self.assertEqual(report["jobs"]["accepted"], 1)
        self.assertEqual(report["pending_files"], 0)
        self.assertEqual(report["missing_receipts"], 0)
        (self.root / "in" / (self.id + ".json")).unlink()
        report = self.report()
        self.assertEqual(report["missing_receipts"], 1)
        self.assertFalse((self.root / "in" / (self.id + ".json")).exists())
        worker.change(self.id, "unknown", "EXEC_UNCERTAIN")
        self.assertEqual(self.report()["attention"], 1)

    def test_lost_history_is_reported_without_recreating_database(self):
        router.Router(self.root, self.route, notify=None).close()
        path = self.root / "private/mail-v2.sqlite"
        path.unlink()
        report = self.report(1)
        self.assertEqual(report, {"state": "error", "code": "HISTORY_MISSING"})
        self.assertFalse(path.exists())

    def test_bad_route_is_redacted_and_missing_root_is_not_created(self):
        (self.root / "route.json").write_text("hidden: " + str(self.root))
        self.assertEqual(self.report(1)["code"], "ROUTE_INVALID")
        self.root = self.root / "absent"
        self.assertEqual(self.report(1)["code"], "FOLDERS_INVALID")
        self.assertFalse(self.root.exists())
