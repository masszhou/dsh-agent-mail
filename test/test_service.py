"""One Host process, two synthetic cells with deliberately colliding request IDs."""

import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "host"))
import router
import service
import grants
import preview

CLOCK = "2030-01-01T10:00:00Z"


def uid():
    return str(uuid.uuid4())


class SeparateCells(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.roots = [self.root / name for name in ("red", "blue")]
        self.routes = {}
        self.calls = []
        for root in self.roots:
            router.init(root)
            self.routes[root] = dict(
                binary="/unused",
                hourly_limit=3,
                targets={"common": {"handler": "text-only"}, root.name: {"handler": "text-only"}},
            )

    def serve(self):
        session = service.scheduling(self.roots, self.routes.__getitem__, lambda route: None)
        scheduler = self.enterContext(session)
        for worker in scheduler.workers:
            worker.runner = self.respond
            worker.clock = lambda: CLOCK
            worker.discovery.clock = worker.clock
            worker.notify = None
        return scheduler

    def respond(self, root, binary, invocation, started, stop):
        self.calls.append(root.name)
        started()
        self.assertFalse(stop())
        return dict(nonce="fake", status="answered", result=root.name)

    def submit(self, idx, token, task, target="common"):
        request = dict(
            v=2,
            id=token,
            target=target,
            task=task,
            context=[],
            created_at=CLOCK,
            expires_at="2030-01-01T10:30:00Z",
        )
        router.write(self.roots[idx] / "out" / (token + ".json"), request)
        return self.roots[idx] / "in" / (token + ".json")

    def test_round_robin_distinct_results_and_quota(self):
        self.routes[self.roots[0]]["hourly_limit"] = 2
        scheduler = self.serve()
        receipts = []
        for i in range(3):
            token = uid()
            receipts.append([self.submit(k, token, str(i)) for k in (0, 1)])
        for _ in range(6):
            self.assertTrue(scheduler.tick())
        self.assertFalse(scheduler.tick())
        self.assertEqual(self.calls, ["red", "blue", "red", "blue", "blue"])
        # Directory enumeration has no ordering guarantee. Fairness is by mailbox.
        red = [json.loads(pair[0].read_text()) for pair in receipts]
        blue = [json.loads(pair[1].read_text()) for pair in receipts]
        self.assertCountEqual([row.get("result", row["code"]) for row in red], ["red", "red", "HOST_LIMIT"])
        self.assertEqual([row["result"] for row in blue], ["blue"] * 3)
        for k in (0, 1):
            denial = self.submit(k, uid(), "test", self.roots[1 - k].name)
            self.assertTrue(scheduler.tick())
            self.assertEqual(json.loads(denial.read_text())["code"], "TARGET_DENIED")

    def test_busy_worker_acknowledges_next_task_without_running_it(self):
        scheduler = self.serve()
        second = self.submit(1,uid(),"queue while active")
        scheduler.busy_poll()
        receipt = json.loads(second.read_text())
        self.assertEqual(receipt["state"],"accepted")
        self.assertEqual(receipt["progress"]["milestones"],["ACCEPTED"])
        self.assertFalse(self.calls)
        self.assertTrue(scheduler.tick())
        self.assertEqual(self.calls,["blue"])
        self.assertFalse(scheduler.tick())

    def test_busy_handshake_isolated_and_stop_reaches_all(self):
        scheduler = self.serve()
        token = uid()
        name = "hello-" + token + ".json"
        for root in self.roots:
            router.write(root / "out" / name, dict(hello=1, id=token, created_at=CLOCK, versions=[2]))
        scheduler.busy_poll()
        for root in self.roots:
            reply = json.loads((root / "in" / name).read_text())
            self.assertTrue(reply["busy"])
            self.assertEqual(reply["targets"], sorted(["common", root.name]))
        self.submit(0, uid(), "pending")
        scheduler.stop()
        self.assertFalse(scheduler.tick())
        self.assertTrue(all(w.stopping for w in scheduler.workers))
        self.assertFalse(self.calls)

    def test_unavailable_discovery_does_not_stop_a_sibling(self):
        scheduler = self.serve()
        self.submit(0, uid(), "test")
        with patch.object(scheduler.workers[1].discovery, "poll", side_effect=OSError()):
            self.assertTrue(scheduler.tick())
        self.assertEqual(self.calls, ["red"])

    def install_driver(self, idx, *, target='sample', recovery=True):
        root = self.roots[idx]
        driver = self.root/"driver.py"
        driver.write_text("""import json,sys,time
assert json.load(sys.stdin)=={"action":"recover"}
time.sleep(.4)
print(json.dumps(dict(state="recovered", removed=2, pending=1, detail="private")))
""")
        driver.chmod(0o600)
        config = dict(target=target, project="demo", scope="inspect", runtime="host-cli",
                      input="git", repository="https://github.com/example/sample.git",
                      ref="refs/heads/main", report=True, staging=True, preview_domain="preview.invalid",
                      preview_driver=str(driver), brief="Temporary preview")
        if recovery:
            config.update(preview_recovery=True)
        intake = root/"private/approvals"
        intake.mkdir(exist_ok=True, mode=0o700)
        router.write(intake/"example.json", config)
        return grants.issue(root, self.routes[root], "example")

    def test_idle_only_opt_in_recovery_keeps_all_mailboxes_responsive(self):
        scheduler = self.serve()
        grant = self.install_driver(0)
        for field in ("preview_driver", "preview_recovery"):
            self.assertNotIn(field,grant)
        token = uid()
        name = "hello-"+token+".json"
        for root in self.roots:
            router.write(root/"out"/name, dict(hello=1,id=token,created_at=CLOCK,versions=[2]))
        scheduler.recover_idle()
        for root in self.roots:
            self.assertTrue(json.loads((root/"in"/name).read_bytes())["busy"])
        summary = self.roots[0]/"private/preview-recovery.json"
        stats = json.loads(summary.read_bytes())
        self.assertIs(type(stats.pop("checked_at")), int)
        self.assertEqual(stats,dict(drivers=1,removed=2,pending=1,errors=0))
        self.assertFalse((self.roots[1]/"private/preview-recovery.json").exists())
        with patch.object(preview,"recover") as run:
            scheduler.recover_idle()
            grants.revoke(self.roots[0], grant["target"], grant["id"])
            scheduler.next_recovery = 0
            scheduler.recover_idle()
            self.install_driver(0,recovery=False)
            scheduler.next_recovery = 0
            scheduler.recover_idle()
            run.assert_not_called()

    def test_recovery_rechecks_each_grant_and_refuses_a_shared_directory(self):
        scheduler = self.serve()
        self.install_driver(0)
        with self.assertRaises(ValueError):
            self.install_driver(0,target="other",recovery=False)
        self.install_driver(1)
        with patch.object(preview,"recover") as run:
            scheduler.recover_idle()
            run.assert_not_called()
        for root in self.roots:
            self.assertEqual(json.loads((root/"private/preview-recovery.json").read_bytes())["errors"],1)

    def test_recovery_failure_is_local_and_nonfatal(self):
        scheduler = self.serve()
        self.install_driver(0)
        for value in ({"state":"error"}, {"state":"recovered","pending":False,"removed":-1},
                      {"state":"recovered","pending":0,"removed":True}):
            scheduler.next_recovery = 0
            with patch.object(preview,"_driver",return_value=value):
                scheduler.recover_idle()
            stats = json.loads((self.roots[0]/"private/preview-recovery.json").read_bytes())
            self.assertEqual((stats["errors"],stats["removed"]),(1,0))
        self.submit(1,uid(),"next")
        self.assertTrue(scheduler.tick())
        scheduler.next_recovery = 0
        scheduler.stop()
        with patch.object(preview,"recover") as run:
            scheduler.recover_idle()
            run.assert_not_called()

    def test_reject_duplicate_alias_nested_and_insecure_paths(self):
        red, blue = self.roots
        link = self.root / "link"
        link.symlink_to(red)
        for roots in ([red, red], [red, link], [red, red / "private"], [red / "private", red]):
            with self.assertRaises(ValueError):
                service.separate_roots(roots)
        (blue / "in").chmod(0o755)
        with self.assertRaisesRegex(ValueError, "FOLDERS_INVALID"):
            service.separate_roots(self.roots)
        self.assertFalse((red / "private/mail-v2.sqlite").exists())

    def test_failed_second_worker_releases_first_lock(self):
        first, second = self.roots
        held = router.Router(second, self.routes[second])
        self.addCleanup(held.close)
        with self.assertRaises(BlockingIOError):
            self.serve()
        router.Router(first, self.routes[first]).close()

    def test_closed_workers_release_peer_callbacks(self):
        with service.scheduling(self.roots, self.routes.__getitem__, lambda route: None) as scheduler:
            peers = scheduler.workers
            self.assertTrue(all(callable(worker.busy_poll) for worker in peers))
        # A retained closed Router must not keep the peer group and its caches alive.
        self.assertTrue(all(worker.busy_poll is None for worker in peers))
