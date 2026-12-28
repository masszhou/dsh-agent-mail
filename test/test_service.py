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
