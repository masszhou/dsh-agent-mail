import os
import sys
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'host'))
import router
import discovery


class DiscoveryTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name).resolve()
        self.route = dict(binary='/not-used', hourly_limit=3, targets={
            'editor': {'handler':'text-only'}, 'analyst': {'handler':'text-only'}})
        self.clock = "2030-01-01T10:00:00Z"
        self.worker = router.Router(self.root, self.route, clock=lambda:self.clock,
                                    runner=lambda *_:self.fail("Unexpected model call"))
        self.tick = 10
        self.worker.discovery.monotonic = lambda:self.tick

    def tearDown(self):
        self.worker.close()
        self.tmp.cleanup()

    def hello(self, **kw):
        uid = str(uuid.uuid4())
        request = dict(hello=1,id=uid,versions=[2],created_at=self.clock)
        request.update(kw)
        name = f"hello-{uid}.json"
        router.write(self.root/"out"/name, request)
        return self.root/"in"/name

    def test_idle_duplex_and_negotiation(self):
        receipt = self.hello(versions=[1, 2, 3])
        self.worker.scan(force=False)
        response = router.decode(receipt.read_bytes())
        self.assertEqual(response, dict(hello=1,id=receipt.stem[6:],selected=3,busy=False,
                                       targets=["analyst","editor"],access=["text-only","text-only"],max_request_bytes=4096,
                                       max_result_bytes=2048,ttl_seconds=3600))
        self.assertFalse(self.worker.work())
        self.assertFalse(self.worker.db.execute("SELECT id FROM jobs").fetchall())
        self.assertNotIn('not-used',receipt.read_text())
        self.assertNotIn('handler',receipt.read_text())

    def test_busy_probe_and_incompatible_version(self):
        compatible = self.hello()
        incompatible = self.hello(versions=[3])
        self.worker.check_worker('not-a-job')
        self.assertTrue(router.decode(compatible.read_bytes())['busy'])
        self.assertEqual(router.decode(incompatible.read_bytes()),
                         dict(hello=1,id=incompatible.stem[6:],selected=0,busy=True))

    def test_unsafe_control_inputs_never_reach_model(self):
        for args in [dict(id="other"),dict(versions=[True]),dict(hello=True),dict(versions=[1]*10),
                     dict(created_at="2029-01-01T10:00:00Z"),dict(approve=True),dict(task="bad"),
                     dict(created_at="2030-01-01T10:01:00Z"),dict(binary="/bad"),dict(versions=[])]:
            self.hello(**args)
        path = self.root/"out"/self.hello().name
        path.unlink()
        path.symlink_to(self.root/"private"/"mail-v2.sqlite")
        self.worker.scan()
        self.assertEqual(list((self.root/'in').iterdir()), [])
        self.assertFalse(self.worker.work())

    def test_bound_and_expire_only_own_files(self):
        keep = self.root/"in"/"hello-not-a-uuid.json"
        keep.write_text("unchanged")
        for _ in range(discovery.MAX_RESPONSES+2):
            self.hello()
        self.worker.scan(force=False)
        self.assertEqual(len(self.worker.discovery.live),discovery.MAX_RESPONSES)
        self.tick += discovery.WINDOW_SECONDS + 1
        self.clock = "2030-01-01T10:01:01Z"
        self.worker.scan(force=False)
        self.assertEqual(list((self.root/'in').iterdir()), [keep])
        self.assertEqual(keep.read_text(), "unchanged")

    def test_poll_skips_unchanged_files_and_repairs_receipts(self):
        uid = str(uuid.uuid4())
        path = self.root/"out"/(uid+".json")
        data = dict(id=uid,v=2,target="editor",task="test",context=[],created_at=self.clock,
                    expires_at="2030-01-01T11:00:00Z")
        router.write(path,data)
        self.worker.scan(force=False)
        receipt = self.root/'in'/path.name
        self.assertTrue(receipt.exists())
        with patch.object(router,'read_file', wraps=router.read_file) as read:
            self.worker.scan(force=False)
            self.worker.scan()
            self.assertEqual(read.call_count,0)
        receipt.unlink()
        self.worker.scan(force=False)
        self.assertIn('accepted', receipt.read_text())
        # Change only the contents and restore the old mtime.
        stat = path.stat()
        path.write_text(router.canonical(dict(data, task="demo")))
        os.utime(path,ns=(stat.st_atime_ns, stat.st_mtime_ns))
        self.worker.outbox.survey = 0
        self.worker.scan(force=False)
        self.assertIn("ID_CONFLICT",receipt.with_suffix(".reject").read_text())

    def test_consumed_probes_do_not_starve_the_next_delegation(self):
        pending = self.hello()
        for _ in range(3 * discovery.MAX_RESPONSES):
            receipt = self.hello(versions=[2,5])
            self.worker.discovery.poll(busy=True)
            self.assertTrue(router.decode(receipt.read_bytes())["busy"])
            self.assertTrue(pending.exists())
            self.assertEqual(len(self.worker.discovery.live),2)
            (self.root/"out"/receipt.name).unlink()
            self.tick += .2
        self.worker.discovery.poll()
        self.assertEqual(list(self.worker.discovery.live),[pending.name])
        self.assertEqual(list((self.root/"in").iterdir()),[pending])
        self.assertFalse(self.worker.work())

    def test_a_full_control_directory_reclaims_only_vacated_slots(self):
        responses = [self.hello() for _ in range(discovery.MAX_RESPONSES)]
        self.worker.discovery.poll()
        waiting = self.hello()
        self.worker.discovery.poll()
        self.assertFalse(waiting.exists())
        (self.root/"out"/responses[0].name).unlink()
        self.worker.discovery.poll()
        self.assertTrue(waiting.exists())
        self.assertFalse(responses[0].exists())
        self.assertTrue(all(path.exists() for path in responses[1:]))
        self.assertEqual(len(self.worker.discovery.live),discovery.MAX_RESPONSES)

    def test_damaged_snapshot_and_coarse_timestamps_get_full_audit(self):
        uid = str(uuid.uuid4())
        path = self.root/"out"/(uid+".json")
        router.write(path,dict(id=uid,v=2,target="editor",task="test",context=[],created_at=self.clock,
                               expires_at="2030-01-01T11:00:00Z"))
        self.worker.scan(force=False)
        receipt = self.root/'in'/path.name
        receipt.write_text("corrupt")
        self.worker.next_audit = 0
        self.worker.outbox.survey = self.worker.outbox.audit = 0
        self.worker.scan(force=False)
        self.assertIn('accepted', receipt.read_text())
        self.assertEqual(self.worker.db.execute('SELECT count(*) FROM jobs').fetchone()[0],1)
