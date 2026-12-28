"""Local data-only promotion. All stores are synthetic, private and disposable."""
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "host"))
import promotion


OLD, NEW, THIRD = ("a" * 64, "b" * 64, "c" * 64)
FILES = {"docs/Report 1.txt": b"first", "data": b"\x00\xff"}
PINS = {name: hashlib.sha256(data).hexdigest() for name, data in FILES.items()}


class Promotion(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.root = self.base / "output"
        self.root.mkdir(mode=0o700)
        self.config = {"directory": str(self.root), "previous": None}
        self.current = self.root / "current"

    def deploy(self, plan=OLD, files=FILES, previous=None, stop=lambda: False):
        return promotion.promote(dict(self.config, previous=previous), plan, files, stop)

    def reconcile(self, plan=OLD, previous=None, hashes=PINS):
        return promotion.reconcile(dict(self.config, previous=previous), plan, hashes)

    def crash(self, phase, plan=OLD, previous=None):
        switch = promotion._switch

        def interrupted(root, target):
            if phase == "after":
                switch(root, target)
            elif phase == "prepared":
                os.symlink("releases/" + target, ".next", dir_fd=root)
            else:
                self.assertEqual(phase, "before")
            raise OSError("interrupted")

        with patch.object(promotion, "_switch", interrupted), self.assertRaises(promotion.Uncertain):
            self.deploy(plan, previous=previous)

    def test_promote_replay_and_upgrade(self):
        self.assertEqual(self.deploy(), "PROMOTED")
        self.assertEqual(self.current.readlink(), Path("releases") / OLD)
        for name, value in FILES.items():
            path = self.current / name
            self.assertEqual(path.read_bytes(), value)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        before = self.current.lstat().st_ino
        self.assertEqual(self.deploy(), "ALREADY_PROMOTED")
        self.assertEqual(self.current.lstat().st_ino, before)
        self.assertEqual(self.deploy(NEW, {"data": b"second"}, OLD), "PROMOTED")
        self.assertEqual(self.current.readlink(), Path("releases") / NEW)
        self.assertEqual((self.current / "data").read_bytes(), b"second")
        self.assertEqual((self.root / "releases" / OLD / "data").read_bytes(), FILES["data"])
        self.assertFalse((self.current / "docs").exists())

    def test_compare_and_switch_and_retired_plan(self):
        self.assertEqual(self.deploy(previous=NEW), "STALE_RELEASE")
        self.assertEqual(list(self.root.iterdir()), [])
        self.assertEqual(self.deploy(), "PROMOTED")
        self.assertEqual(self.deploy(files={"data": b"changed"}), "STALE_RELEASE")
        self.assertEqual(self.deploy(NEW, previous=THIRD), "STALE_RELEASE")
        self.assertFalse((self.root / "releases" / NEW).exists())
        self.assertEqual(self.deploy(NEW, previous=OLD), "PROMOTED")
        self.assertEqual(self.deploy(), "STALE_RELEASE")
        self.assertEqual(self.deploy(previous=NEW), "RELEASE_BLOCKED")
        self.assertEqual(self.current.readlink(), Path("releases") / NEW)

    def test_policy_and_artifact_boundaries(self):
        for path in ("", "relative", "/", "//absolute", "/a/..", "/a/./b", "/a/b/", "/a\0b", "/a\nb", None):
            self.assertFalse(promotion.validate(dict(self.config, directory=path)))
        for digest in (OLD[:63], OLD.upper(), OLD + "\n", 0, False, {}):
            self.assertFalse(promotion.validate(dict(self.config, previous=digest)))
            self.assertEqual(self.deploy(digest), "RELEASE_BLOCKED")
        self.assertFalse(promotion.validate(dict(self.config, extra=True)))
        self.assertFalse(promotion.validate({"directory": str(self.root)}))
        for bad in (None, {}, {"a": "unsafe"}, {"a": b"x", "a/b": b"y"}, {"a/b": b"x", "a": b"y"},
                    {"a": bytes(16 * 1024 * 1024 + 1)}, {str(i): b"x" for i in range(257)}):
            self.assertEqual(self.deploy(files=bad), "RELEASE_BLOCKED")
        for name in ("/a", "../a", "a/../b", ".", "a/", "a//b", "a/./b", ".env", "a/b ", "a\0b"):
            self.assertEqual(self.deploy(files={name:b"x"}), "RELEASE_BLOCKED")
        self.assertEqual(list(self.root.iterdir()), [])

    def test_refuse_arbitrary_directory_and_unsafe_ancestors(self):
        foreign = self.root / "foreign"
        foreign.write_bytes(b"untouched")
        self.assertEqual(self.deploy(), "RELEASE_BLOCKED")
        self.assertEqual(foreign.read_bytes(), b"untouched")
        self.assertEqual(list(self.root.iterdir()), [foreign])
        foreign.unlink()
        direct, indirect = self.base / "direct", self.base / "indirect"
        direct.symlink_to(self.root)
        indirect.symlink_to(self.base)
        for location in (direct, indirect / "output", self.base / "absent"):
            self.config["directory"] = str(location)
            self.assertEqual(self.deploy(), "RELEASE_BLOCKED")
        self.config["directory"] = str(self.root)
        self.root.chmod(0o750)
        self.assertEqual(self.deploy(), "RELEASE_BLOCKED")
        self.root.chmod(0o700)
        self.base.chmod(0o777)
        try:
            self.assertEqual(self.deploy(), "RELEASE_BLOCKED")
        finally:
            self.base.chmod(0o700)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_modified_active_release_is_never_reused_or_trusted_for_rollback(self):
        self.assertEqual(self.deploy(), "PROMOTED")
        data = self.current / "data"
        data.write_bytes(b"changed")
        self.assertEqual(self.deploy(), "RELEASE_BLOCKED")
        self.assertEqual(self.deploy(NEW, previous=OLD), "RELEASE_BLOCKED")
        data.write_bytes(FILES["data"])
        other = self.base / "outside"
        os.link(data, other)
        self.assertEqual(self.deploy(), "RELEASE_BLOCKED")
        data.unlink()
        data.symlink_to(other)
        self.assertEqual(self.deploy(NEW, previous=OLD), "RELEASE_BLOCKED")
        self.assertFalse((self.root / "releases" / NEW).exists())
        self.assertEqual(other.read_bytes(), FILES["data"])

    def test_pointer_and_store_symlinks_refused(self):
        self.assertEqual(self.deploy(), "PROMOTED")
        self.current.unlink()
        self.current.symlink_to(self.root / "releases" / OLD)
        self.assertEqual(self.deploy(NEW, previous=OLD), "RELEASE_BLOCKED")
        self.current.unlink()
        self.current.symlink_to(Path("releases") / OLD)
        moved = self.base / "outside"
        (self.root / "releases").rename(moved)
        (self.root / "releases").symlink_to(moved)
        self.assertEqual(self.deploy(NEW, previous=OLD), "RELEASE_BLOCKED")
        self.assertFalse((moved / NEW).exists())

    def test_cancel_and_parallel_deploy(self):
        self.assertEqual(self.deploy(stop=lambda: True), "RELEASE_BLOCKED")
        self.assertEqual(list(self.root.iterdir()), [])
        calls = []

        def stop():
            if calls:
                # Another publisher cannot enter the same store between validation and commit.
                self.assertEqual(self.deploy(NEW), "RELEASE_BLOCKED")
                return True
            calls.append(True)
            return False

        self.assertEqual(self.deploy(stop=stop), "RELEASE_BLOCKED")
        self.assertFalse(self.current.is_symlink())
        self.assertEqual(self.deploy(NEW), "PROMOTED")

    def test_cancellation_between_files_cannot_switch_current(self):
        candidate = self.root / "releases" / OLD
        self.assertEqual(self.deploy(stop=lambda: (candidate / "docs/Report 1.txt").exists()),
                         "RELEASE_BLOCKED")
        self.assertFalse((candidate / "data").exists())
        self.assertFalse(self.current.is_symlink())
        self.assertEqual(self.deploy(), "RELEASE_BLOCKED")

    def test_cancel_right_before_and_after_switch_preserves_previous(self):
        self.assertEqual(self.deploy(), "PROMOTED")
        pending = self.root / ".pending"
        self.assertEqual(self.deploy(NEW, previous=OLD, stop=pending.exists), "RELEASE_BLOCKED")
        self.assertFalse(pending.exists())
        self.assertEqual(self.current.readlink(), Path("releases") / OLD)
        self.assertEqual(self.deploy(THIRD, previous=OLD,
                                     stop=lambda: self.current.readlink() == Path("releases") / THIRD),
                         "RELEASE_ROLLED_BACK")
        self.assertFalse(pending.exists())
        self.assertEqual(self.deploy(), "ALREADY_PROMOTED")

    def test_corruption_after_switch_restores_initial_absence_then_prior_version(self):
        switch = promotion._switch

        def corrupt(root, plan):
            switch(root, plan)
            if plan in (OLD, THIRD):
                (self.current / "data").write_bytes(b"bad")

        with patch.object(promotion, "_switch", corrupt):
            self.assertEqual(self.deploy(), "RELEASE_ROLLED_BACK")
            self.assertFalse(self.current.is_symlink())
            self.assertEqual(self.deploy(NEW), "PROMOTED")
            self.assertEqual(self.deploy(THIRD, previous=NEW), "RELEASE_ROLLED_BACK")
            self.assertEqual(self.current.readlink(), Path("releases") / NEW)
            self.assertEqual(self.deploy(NEW), "ALREADY_PROMOTED")
            self.assertEqual(self.deploy(THIRD, previous=NEW), "RELEASE_BLOCKED")

    def test_crash_after_switch_fences_replay(self):
        self.crash("after")
        self.assertEqual(self.current.readlink(), Path("releases") / OLD)
        with self.assertRaises(promotion.Uncertain):
            self.deploy()
        with self.assertRaises(promotion.Uncertain):
            self.deploy(NEW, previous=OLD)
        inode = self.current.lstat().st_ino
        with patch.object(promotion, "_switch", side_effect=AssertionError):
            self.assertEqual(self.reconcile(), "PROMOTED")
            self.assertEqual(self.reconcile(), "PROMOTED")
        self.assertEqual(self.current.lstat().st_ino, inode)
        self.assertEqual(self.deploy(), "ALREADY_PROMOTED")

    def test_interrupted_first_switch_discards_only_matched_transients(self):
        self.crash("prepared")
        link = self.root / ".next"
        pending = self.root / ".pending"
        self.assertTrue(link.is_symlink() and pending.is_file())
        with self.assertRaises(promotion.Uncertain):
            self.reconcile(NEW)
        self.assertTrue(link.is_symlink() and pending.is_file())
        self.assertEqual(self.reconcile(), "RELEASE_ROLLED_BACK")
        self.assertFalse(link.is_symlink() or pending.exists() or self.current.is_symlink())
        self.assertTrue((self.root / "releases" / OLD).is_dir())
        self.assertEqual(self.reconcile(), "RELEASE_ROLLED_BACK")
        self.assertEqual(self.deploy(), "RELEASE_BLOCKED")

    def test_interrupted_upgrade_before_switch_preserves_previous(self):
        self.assertEqual(self.deploy(), "PROMOTED")
        inode = self.current.lstat().st_ino
        self.crash("before", NEW, OLD)
        with patch.object(promotion, "_switch", side_effect=AssertionError):
            self.assertEqual(self.reconcile(NEW, OLD), "RELEASE_ROLLED_BACK")
        self.assertEqual(self.current.lstat().st_ino, inode)
        self.assertEqual(self.deploy(), "ALREADY_PROMOTED")

    def test_upgrade_crash_requires_exact_independent_plan_previous_and_file_pins(self):
        self.assertEqual(self.deploy(), "PROMOTED")
        self.crash("after", NEW, OLD)
        marker, pending = self.root / promotion._STATE, self.root / ".pending"
        original = (marker.read_bytes(), pending.read_bytes())
        for args in [(THIRD, OLD), (NEW, None), (NEW, THIRD), (NEW, OLD, {}),
                     (NEW, OLD, {"data": PINS["data"]}), (NEW, OLD, dict(PINS, data=OLD)),
                     (NEW, OLD, dict(PINS, data=b"bad"))]:
            with self.assertRaises(promotion.Uncertain):
                self.reconcile(*args)
            self.assertEqual(original, (marker.read_bytes(), pending.read_bytes()))
        self.assertEqual(self.reconcile(NEW, OLD), "PROMOTED")
        self.assertFalse(pending.exists())
        self.assertEqual(self.deploy(NEW, previous=OLD), "ALREADY_PROMOTED")
        with self.assertRaises(promotion.Uncertain):
            self.reconcile(NEW, THIRD)
        with self.assertRaises(promotion.Uncertain):
            self.reconcile()

    def test_foreign_marker_and_malformed_pending_never_overwrite_state(self):
        self.crash("after")
        marker, pending = self.root / promotion._STATE, self.root / ".pending"
        prior = marker.read_bytes()
        good = json.loads(pending.read_bytes())
        for contents in (b"{}", b"broken", json.dumps(dict(good, previous=THIRD)).encode(),
                         json.dumps(dict(good, plan=NEW)).encode()):
            pending.write_bytes(contents)
            with self.assertRaises(promotion.Uncertain):
                self.reconcile()
            self.assertEqual(marker.read_bytes(), prior)
            self.assertEqual(pending.read_bytes(), contents)
        foreign = self.base / "other"
        foreign.write_bytes(json.dumps(good).encode())
        foreign.chmod(0o600)
        pending.unlink()
        pending.symlink_to(foreign)
        with self.assertRaises(promotion.Uncertain):
            self.reconcile()
        self.assertTrue(pending.is_symlink())
        self.assertEqual(marker.read_bytes(), prior)

    def test_stale_next_marker_never_removed(self):
        self.assertEqual(self.deploy(), "PROMOTED")
        self.crash("before", NEW, OLD)
        link = self.root / ".next"
        link.symlink_to("releases/" + THIRD)
        with self.assertRaises(promotion.Uncertain):
            self.reconcile(NEW, OLD)
        self.assertEqual(link.readlink(), Path("releases") / THIRD)
        self.assertTrue((self.root / ".pending").exists())

    def test_unfinished_rollback_blocks_reconciliation(self):
        self.assertEqual(self.deploy(), "PROMOTED")
        self.crash("after", NEW, OLD)
        (self.root / ".next").symlink_to("releases/" + OLD)
        with self.assertRaises(promotion.Uncertain):
            self.reconcile(NEW, OLD)
        self.assertTrue((self.root / ".pending").exists())

    def test_reconcile_requires_intact_old_and_new_versions(self):
        with self.assertRaises(promotion.Uncertain):
            self.reconcile()
        self.assertEqual(list(self.root.iterdir()), [])
        self.assertEqual(self.deploy(), "PROMOTED")
        self.crash("after", NEW, OLD)
        for plan in (OLD, NEW):
            path = self.root / "releases" / plan / "data"
            path.write_bytes(b"corrupt")
            with self.assertRaises(promotion.Uncertain):
                self.reconcile(NEW, OLD)
            self.assertTrue((self.root / ".pending").exists())
            path.write_bytes(FILES["data"])
        self.assertEqual(self.reconcile(NEW, OLD), "PROMOTED")
        (self.current / "data").write_bytes(b"changed")
        with self.assertRaises(promotion.Uncertain):
            self.reconcile(NEW, OLD)

    def test_external_pointer_replacement_is_never_overwritten_during_rollback(self):
        switch = promotion._switch

        def intervene(root, plan):
            switch(root, plan)
            self.current.unlink()
            self.current.write_bytes(b"operator intervention")

        with patch.object(promotion, "_switch", intervene), self.assertRaises(promotion.Uncertain):
            self.deploy()
        self.assertEqual(self.current.read_bytes(), b"operator intervention")

    def test_unverifiable_rollback_is_uncertain(self):
        self.assertEqual(self.deploy(), "PROMOTED")
        switch = promotion._switch

        def corrupt(root, plan):
            switch(root, plan)
            (self.current / "data").write_bytes(b"bad")

        with patch.object(promotion, "_switch", corrupt), self.assertRaises(promotion.Uncertain):
            self.deploy(NEW, previous=OLD)
        with self.assertRaises(promotion.Uncertain):
            self.deploy(THIRD, previous=OLD)


if __name__ == "__main__":
    unittest.main()
