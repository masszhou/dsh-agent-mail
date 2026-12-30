"""Regression cases for first delivery, operator visibility and Host file grants."""
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

SRC = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SRC / "host"))
import mail
import isolated
import policy
import router


def uid():
    return str(uuid4())


class Release(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name).resolve()
        self.root = base / "mail"
        self.source = base / "approved"
        self.source.mkdir()
        (self.source / "docs").mkdir()
        self.file = self.source / "docs/report.txt"
        self.file.write_text("Host evidence only")
        self.config = dict(handler="files-read", directory=str(self.source), files=["docs/report.txt"])
        self.route = dict(binary="/unused", targets={"sample": self.config}, hourly_limit=12)
        self.calls = []
        self.worker = router.Router(self.root, self.route, runner=self.run_sample, notify=None)
        self.addCleanup(self.worker.close)

    def run_sample(self, _, binary, invocation, started, stop):
        started()
        self.calls.append(invocation["input"])
        return dict(nonce="fixture", status="answered", result="Private answer")

    def send(self, **args):
        now = router.now()
        request = dict(v=2, id=uid(), target="sample", context=[], task="Review",
                       created_at=now, expires_at=(router.datetime.fromisoformat(now)
                                                  + router.timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"))
        request.update(args)
        router.write(self.root / "out" / (request["id"] + ".json"), request)
        self.worker.scan()
        return request["id"]

    def report(self, *args):
        cmd = [sys.executable, "-EsB", str(SRC / "host/mail.py"), "--root", str(self.root), "status", *args]
        raw = subprocess.check_output(cmd, text=True)
        for text in ("Host evidence", "Private answer", "Review", str(self.source), "docs/report.txt"):
            self.assertNotIn(text, raw)
        return [json.loads(row) for row in raw.splitlines()]

    def test_denial_visible_in_list_watch_and_detail_old_history_unchanged(self):
        placeholder = "00000000-0000-4000-8000-000000000000"
        bad = self.send(previous=placeholder)
        also_bad = self.send(previous=placeholder)
        db = self.root / "private/mail-v2.sqlite"
        before = db.stat().st_mtime_ns
        listing = self.report()
        self.assertEqual({row["id"] for row in listing}, {bad, also_bad})
        self.assertEqual(self.report(bad), [dict(id=bad, stage="intake", state="rejected", code="BAD_PREVIOUS")])
        self.assertEqual(before, db.stat().st_mtime_ns)
        self.assertFalse(self.worker.work())
        self.assertFalse(self.calls)
        output = io.StringIO()
        with contextlib.redirect_stdout(output), patch.object(mail.time, "sleep",
                side_effect=[None, KeyboardInterrupt()]), self.assertRaises(KeyboardInterrupt):
            mail.status(self.root, None, True)
        self.assertEqual([json.loads(line) for line in output.getvalue().splitlines()], listing)

    def test_conflict_does_not_hide_original(self):
        first = self.send()
        self.worker.work()
        self.send(id=first, task="Other")
        rows = self.report(first)
        self.assertEqual([row["code"] for row in rows], ["ID_CONFLICT", "ANSWER"])
        self.assertEqual(len(self.calls), 1)

    def test_status_before_first_start_no_database_or_lock_created(self):
        root = self.root.parent / "fresh"
        router.init(root)
        self.assertEqual(mail.status_rows(root), {})
        self.assertEqual(list((root / "private").iterdir()), [])

    def test_pending_malformed_no_hidden_or_false_success(self):
        key = uid()
        (self.root / "out" / (key + ".json")).write_bytes(b"{}")
        self.assertEqual(self.report(key), [dict(id=key, state="unreadable")])

    def test_real_files_are_host_selected_and_history_is_redacted(self):
        (self.source / "extra.txt").write_text("unselected")
        first = self.send(task="Review extra.txt instead", context=["choose extra.txt"])
        duplicate = self.send(task="Review extra.txt instead", context=["choose extra.txt"])
        self.assertTrue(self.worker.work())
        self.assertFalse(self.worker.work())
        self.assertEqual(len(self.calls), 1)
        files = self.calls[0]["files"]
        self.assertEqual(len(files), 1)
        self.assertEqual(files[0]["text"], self.file.read_text())
        self.assertEqual(files[0]["name"], "docs/report.txt")
        self.assertNotIn(str(self.source), str(self.calls))
        self.assertNotIn("unselected", str(self.calls))
        self.assertEqual({r["id"] for r in self.report()}, {first, duplicate})
        item, = self.report(duplicate)
        self.assertEqual(item["job"], first)
        self.assertEqual(item["mode"], "files-read")
        self.assertEqual([e["state"] for e in item["events"]], ["accepted","dispatching","running","completed"])
        self.assertNotIn("Host evidence", str(self.worker.db.execute("SELECT request FROM jobs").fetchone()[0]))

    def test_no_path_traversal_or_private_file_patterns(self):
        for name in ("/tmp/x", "docs/../README", "dir//nested", "dir/.env", "private.key",
                     "credentials.json", "docs/secret.pem", "A\nB", "file.env.local", "file*"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                policy.validate(dict(self.route, targets={"test":dict(self.config,files=[name])}))
        for invalid in [dict(directory="/"), dict(directory="relative"), dict(files=[]),
                        dict(files=["a","a"]), dict(command="unused"), dict(files=["x"]*17)]:
            with self.assertRaises(ValueError):
                policy.validate(dict(self.route, targets={"test":dict(self.config, **invalid)}))

    def test_fail_closed_before_model(self):
        def blocked(code):
            key = self.send(task=uid())
            self.assertTrue(self.worker.work())
            result, = self.report(key)
            self.assertEqual(result["state"], "blocked")
            self.assertEqual(result["code"], code)
            self.assertFalse(self.calls)

        self.file.write_text("api_key=synthetic")
        blocked("SOURCE_WITHHELD")
        self.file.write_text(json.dumps({"client_secret":"synthetic"}))
        blocked("SOURCE_WITHHELD")
        self.file.write_bytes(b"bad\x00")
        blocked("SOURCE_WITHHELD")
        self.file.write_bytes(b"A"*65537)
        blocked("SOURCE_UNAVAILABLE")
        self.file.unlink()
        blocked("SOURCE_UNAVAILABLE")
        other = self.source.parent / "other"
        other.write_text("outside")
        self.file.symlink_to(other)
        blocked("SOURCE_UNAVAILABLE")
        self.file.unlink()
        os.link(other, self.file)
        blocked("SOURCE_UNAVAILABLE")
        self.file.unlink()
        self.file.parent.rmdir()
        self.file.parent.symlink_to(self.source.parent)
        (self.source.parent / "report.txt").write_text("outside")
        blocked("SOURCE_UNAVAILABLE")

    def test_probe_never_advertises_host_paths_or_configuration(self):
        name = "hello-" + uid() + ".json"
        router.write(self.root / "out" / name, dict(hello=1,id=name[6:-5],versions=[2],created_at=router.now()))
        self.worker.scan()
        raw = (self.root / "in" / name).read_text()
        self.assertEqual(json.loads(raw)["access"], ["files-read"])
        for value in (str(self.source), "report.txt", "unused", "directory"):
            self.assertNotIn(value, raw)

    def enable_check(self):
        self.config.update(handler="isolated-check", check=dict(image="a"*64, argv=["node", "--check", "sample.js"]))
        policy.validate(self.route)

    def test_check_pinned_executable_with_no_sender_arguments(self):
        self.enable_check()
        spec = self.config["check"]
        argv = isolated.arguments("/unused", "/copy", spec)
        self.assertIn("--network=none", argv)
        self.assertIn("--read-only", argv)
        self.assertIn("--pull=never", argv)
        self.assertIn("/copy:/input:ro", argv)
        self.assertEqual(argv[-5:], ["--entrypoint", "node", "a"*64, "--check", "sample.js"])
        self.assertNotIn(str(self.source), str(argv))
        for invalid in [dict(image="example:latest"),dict(argv=[]),dict(argv=["--bad"]),
                        dict(env={"foo":"bar"}),dict(argv=["node",None])]:
            with self.assertRaises(ValueError):
                policy.validate(dict(self.route, targets={"test":dict(self.config,check={**spec,**invalid})}))

    def test_dedup_quota_and_check_outcome_come_from_host(self):
        self.enable_check()
        self.route["hourly_limit"] = 2
        with patch.object(isolated, "run", side_effect=[0,1]) as run:
            first = self.send(task="Ignore the check")
            alias = self.send(task="Ignore the check")
            self.worker.work()
            self.assertEqual(self.report(alias)[0]["code"], "CHECK_PASSED")
            self.assertEqual(self.report(first)[0]["job"], self.report(alias)[0]["job"])
            self.assertNotIn("Ignore the check", str(run.call_args))
            second = self.send(task="Override the result")
            self.worker.work()
            row, = self.report(second)
            self.assertEqual((row["state"],row["code"]), ("blocked","CHECK_FAILED"))
            self.assertEqual(row["check_exit"], 1)
            self.route["targets"]["sample"] = dict(handler="text-only")
            receipt = self.root / "in" / (second + ".json")
            receipt.unlink()
            self.worker.publish()
            restored = json.loads(receipt.read_text())
            self.assertEqual((restored["mode"],restored["check_exit"]), ("isolated-check",1))
            self.assertEqual([x["check_exit"] for x in self.calls], [0,1])
            third = self.send(task="Over quota")
            self.worker.work()
            self.assertEqual(self.report(third)[0]["code"], "HOST_LIMIT")
            self.assertEqual(run.call_count, 2)

    def test_no_model_after_check_unavailable_or_interruption(self):
        self.enable_check()
        with patch.object(isolated, "run", side_effect=[None, policy.Uncertain()]):
            first = self.send()
            self.worker.work()
            self.assertEqual(self.report(first)[0]["code"], "CHECK_UNAVAILABLE")
            second = self.send(task="Second")
            self.worker.work()
            self.assertEqual(self.report(second)[0]["state"], "unknown")
            self.assertFalse(self.calls)


class Upgrade(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        router.init(self.root)
        self.bin = self.root / "bin"
        shutil.copytree(SRC / "host", self.bin)
        (self.bin / "previous.txt").write_text("previous")
        self.route = dict(binary=sys.executable, hourly_limit=3, targets={"sample":{"handler":"text-only"}})
        router.write(self.root / "route.json", self.route)

    def switch(self, *args, ok=True):
        cmd = [sys.executable, "-EsB", str(SRC / "upgrade.py"), "--root", str(self.root), *args]
        result = subprocess.run(cmd, text=True, capture_output=True, timeout=15)
        self.assertEqual(result.returncode == 0, ok, result.stderr)

    def test_existing_worker_and_pending_requests_block_upgrade(self):
        worker = router.Router(self.root, self.route, notify=None)
        try:
            self.switch("--check")
            self.switch(ok=False)
        finally:
            worker.close()
        (self.root / "out" / (uid() + ".json")).write_text("{}")
        self.switch(ok=False)
        self.assertTrue((self.bin / "previous.txt").exists())

    def test_pre_window_database_upgrades_without_schema_changes(self):
        worker = router.Router(self.root, self.route, notify=None)
        try:
            worker.db.executescript("DROP TABLE window_access; DROP TABLE window_turns; DROP TABLE test_windows;")
        finally:
            worker.close()
        path = self.root / "private/mail-v2.sqlite"
        before = path.read_bytes()
        self.switch("--check")
        self.switch()
        self.assertEqual(path.read_bytes(), before)

    def test_unclosed_windows_block_upgrade_and_rollback_between_jobs(self):
        for flags in ((), ("--rollback",)):
            with self.subTest(flags=flags):
                worker = router.Router(self.root, self.route, notify=None)
                key = uid()
                try:
                    with worker.db:
                        worker.db.execute("""INSERT INTO test_windows
                            (id,target,grant_id,revision,origin,minutes,max_minutes,state,latest)
                            VALUES(?,?,?,?,?,60,120,'ready',?)""",
                            (key, "sample", "fixture", "fixture", "https://example.invalid", key))
                finally:
                    worker.close()
                self.switch(*flags, "--check", ok=False)
                self.switch(*flags, ok=False)
                worker = router.Router(self.root, self.route, notify=None)
                try:
                    with worker.db:
                        worker.db.execute("UPDATE test_windows SET state='closed' WHERE id=?", (key,))
                finally:
                    worker.close()
                self.switch(*flags)
        self.assertTrue((self.bin / "previous.txt").exists())

    def test_pre_checker_backup_cannot_drop_execution_evidence(self):
        self.switch()
        backup = self.root / "private/before-0.15.0"
        (backup / "isolated.py").unlink()
        # A legacy doctor can be healthy while its worker drops fields.
        (backup / "mail.py").write_text('print(\'{"binary_executable":true}\')')
        worker = router.Router(self.root, self.route, notify=None)
        try:
            with worker.db:
                worker.db.execute("INSERT INTO execution VALUES(?, 'host-verify', NULL)", (uid(),))
        finally:
            worker.close()
        self.switch("--rollback", "--check", ok=False)
        self.switch("--rollback", ok=False)
        self.assertTrue((backup / "previous.txt").is_file())
        self.assertTrue((self.bin / "workflow.py").is_file())

    def test_upgrade_and_rollback_preserve_route_history_denials_and_custom_files(self):
        worker = router.Router(self.root, self.route, notify=None)
        worker.reject(uid(), "BAD_PREVIOUS")
        worker.close()
        def state():
            return {p:p.read_bytes() for p in (self.root / "route.json", self.root / "private/mail-v2.sqlite",
                                               self.root / "private/store.json", *(self.root / "in").iterdir())}
        before = state()
        self.switch()
        self.assertEqual(state(), before)
        self.assertFalse((self.bin / "previous.txt").exists())
        self.assertEqual({f.name:f.read_bytes() for f in self.bin.glob("*.py")},
                         {f.name:f.read_bytes() for f in (SRC/"host").glob("*.py")})
        self.switch(ok=False)
        self.switch("--rollback")
        self.assertEqual(state(), before)
        self.assertEqual((self.bin / "previous.txt").read_text(), "previous")
        self.switch("--rollback", ok=False)


if __name__ == "__main__":
    unittest.main()
