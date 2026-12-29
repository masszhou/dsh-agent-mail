"""Reproduce a 0.13 failed window in a disposable mailbox and exercise recovery."""
import json
from pathlib import Path
import shutil
import subprocess
import time
import unittest
from unittest.mock import patch

if __package__:
    from . import test_window_scope as fixture
else:
    import test_window_scope as fixture

import appserver
import consent
import router
import windows


class WindowRecovery(unittest.TestCase):
    def setUp(self):
        case = self.case = fixture.WindowScope()
        self.addCleanup(case.doCleanups)
        case.setUp()
        h = self.host = case.host
        self.flow = case.flow

        # Reproduce only the obsolete preflight decision. The mailbox, audit,
        # incomplete receipts, automatic close and restart use the real router.
        with patch.object(consent, "preflight", side_effect=self.legacy_decision):
            appserver.events.side_effect = self.legacy_model
            row = self.flow.send("open", goal="Retain a private environment")
            self.root = row["id"]
            self.assertEqual(row["code"], "AGENT_INCOMPLETE")
            self.assertEqual(self.flow.probe()["state"], "unknown")
            self.assertTrue(h.worker.work())
            self.parent = self.flow.probe()["latest"]
            self.assertEqual(h.receipt(self.parent)["code"], "AGENT_INCOMPLETE")
        appserver.events.side_effect = case.events
        self.assertEqual(case.briefs(), [fixture.BASE, fixture.BASE])
        self.assertEqual([x["code"] for x in consent.history(h.root, self.root)],
                         ["WINDOW_SCOPE_DEFAULT", "TASK_WINDOW"])
        self.assertEqual([x["code"] for x in consent.history(h.root, self.parent)],
                         ["TASK_WINDOW_ALLOWED"])
        self.history = [fixture.bridge.detail(h.root, job) for job in (self.root, self.parent)]
        h.restart()
        self.assertFalse(h.worker.work())
        self.assertEqual(self.flow.probe()["state"], "failed")
        case.assert_review("default", self.parent)

    def legacy_decision(self, host, req, token, config, data, meta):
        job = req["id"]
        row = windows.lookup(host.db, job)
        if row["action"] == "open":
            with host.db:
                host.db.execute("INSERT INTO window_access VALUES(?,?,0)", (job, token))
            consent.remember(host.root, consent.window_key(token, row), "task", True)
            consent.audit(host.root, job, "WINDOW_SCOPE_DEFAULT", grant=token, window=job)
            consent.audit(host.root, job, "TASK_WINDOW", grant=token)
        else:
            self.assertEqual(row["action"], "close")
            consent.audit(host.root, job, "TASK_WINDOW_ALLOWED", grant=token)
        return True

    def legacy_model(self, args, env, work, prompt, *rest, **kwargs):
        stream = fixture.window_tests.stream
        packet = json.loads(prompt)
        self.flow.turns.append(packet)
        host = packet["host"]
        self.assertNotIn(fixture.LIMITED, host.get("approved_clis", ""))
        yield {"type": "thread.started"}
        yield {"type": "turn.started"}
        marker = host["verification_marker"]
        yield from stream.command("last", "test -e project/sample.txt && echo " + marker, stdout=marker)
        yield stream.answer("blocked", "Could not verify private resources", nonce=packet["nonce"])
        yield stream.END

    def retry(self):
        latest = self.flow.probe()["latest"]
        row = self.flow.send("close", latest, goal="Check and retire only this environment")
        self.assertEqual(row["code"], "AWAITING_APPROVAL")
        item, = consent.pending(self.host.root)
        self.assertEqual(item["job"], row["id"])
        self.assertEqual(item["window"]["id"], self.root)
        self.assertEqual(item["window"]["action"], "close")
        self.case.assert_scope(item, "recovery")
        return item

    def assert_history_unchanged(self):
        h = self.host
        for job, original in zip((self.root, self.parent), self.history):
            self.assertIs(original["window_elevated"], False)
            self.assertEqual(fixture.bridge.detail(h.root, job), original)
        self.assertEqual(h.worker.db.execute(
            "SELECT elevated FROM window_access WHERE root=? AND grant_id=?", (self.root, h.key)
        ).fetchone()[0], 0)

    def test_denial_and_expiry_do_not_run_or_reuse_recovery_approval(self):
        h = self.host
        for name in ("task", "cli-" + fixture.LIMITED):
            consent.remember(h.root, h.key, name, True)
        item = self.retry()
        for bad in ({}, {"confirm": True, "activate_window": True},
                    {"confirm": True, "tools": [fixture.LIMITED]},
                    {"confirm": True, "activate_window": True, "tools": [fixture.LIMITED, fixture.BASIC]}):
            with self.subTest(bad=bad), self.assertRaises(consent.Error):
                self.case.answer(item, **bad)
        self.case.answer(item, "deny")
        self.case.execute(item, "APPROVAL_DENIED")
        self.assertEqual(self.flow.probe()["state"], "failed")
        self.assertFalse(h.worker.work())
        replacement = self.retry()
        with self.assertRaises(consent.Error):
            self.case.approve(item)
        self.case.approve(replacement)
        h.now = windows.later(h.now, 61)
        h.restart()
        self.case.execute(replacement, "EXPIRED")
        self.assertFalse(h.worker.work())
        self.assertEqual(self.flow.probe()["state"], "failed")
        self.assertEqual(self.case.briefs(), [fixture.BASE, fixture.BASE])
        self.assert_history_unchanged()

    def test_blocked_recovery_needs_new_review_even_with_http_404(self):
        h = self.host
        item = self.retry()
        self.case.approve(item)
        h.restart()
        self.flow.status = "blocked"
        failed = self.case.execute(item, "AGENT_INCOMPLETE")
        self.assertEqual(self.flow.probe()["state"], "failed")
        self.assertFalse(windows.activated(h.worker.db, failed, h.key))
        self.assertFalse(consent.remember(h.root, consent.window_key(h.key, {"id": self.root}),
                                          "cli-" + fixture.LIMITED))
        self.assertFalse(h.worker.work())
        self.assert_history_unchanged()
        h.restart()
        self.assertEqual(self.flow.send("close", self.parent, goal="Stale parent")["code"], "DELEGATION_DENIED")
        second = self.retry()
        self.case.approve(second)
        self.flow.status = "done"
        closed = self.case.execute(second)
        self.assertEqual(self.case.briefs(), [fixture.BASE, fixture.BASE, fixture.EXTRA, fixture.EXTRA])
        self.assertFalse(windows.activated(h.worker.db, closed, h.key))
        self.assert_history_unchanged()
        proof = self.flow.proof(h.receipt(closed))
        self.assertTrue(proof["absence_only"])
        self.assertEqual(proof["withdrawn_status"], 404)
        self.assertEqual(proof["window"]["parent"], failed)
        self.case.assert_review("required")
        new = self.case.ask("Try a new environment")
        self.case.answer(new, "deny")
        self.case.execute(new, "APPROVAL_DENIED")
        self.assertFalse(h.worker.work())

    def test_https_verification_failure_never_releases_window(self):
        self.flow.after = 503
        item = self.retry()
        self.case.approve(item)
        self.case.execute(item, "EXEC_UNCERTAIN")
        self.assertEqual(self.flow.probe()["state"], "unknown")
        self.assertFalse(self.host.worker.work())
        self.assert_history_unchanged()
        self.retry()

    def test_http_absence_and_model_done_are_not_private_recovery_evidence(self):
        self.case.call_tool = None
        self.flow.after = 404
        self.flow.status = "done"
        item = self.retry()
        self.case.approve(item)
        failed = self.case.execute(item, "AGENT_INCOMPLETE")
        self.assertIn("WINDOW_EVIDENCE_MISSING",
                      [x["code"] for x in consent.history(self.host.root, failed)])
        self.assertEqual(self.flow.probe()["state"], "failed")
        self.assertTrue(self.flow.turns[-1]["host"]["window"]["recovery_only"])
        self.assertTrue(self.flow.turns[-1]["host"]["window"]["opened_with_base_scope"])
        self.assertEqual(self.flow.turns[-1]["host"]["window"]["unavailable_at_open"], [fixture.LIMITED])
        # A historical one-turn permit must not look live after the failed turn.
        self.assertEqual(self.host.probe((2, 5))["window_review"][0]["state"], "default")
        window, = fixture.bridge.snapshot(self.host.root)["windows"]
        self.assertIs(window["elevated"], False)
        self.assertIs(fixture.bridge.detail(self.host.root, failed)["window_elevated"], True)
        self.assert_history_unchanged()
        self.retry()

    @unittest.skipUnless(shutil.which("node"), "Node.js is required for mailbox interoperability")
    def test_real_client_recovers_only_latest_then_requests_a_new_window(self):
        h = self.host
        with subprocess.Popen([shutil.which("node"), "--input-type=module", "-e", CLIENT, str(h.root)],
                              cwd=Path(__file__).resolve().parents[1], stdin=subprocess.DEVNULL,
                              env={"HOME": str(h.root.parent), "PATH": "/bin:/usr/bin"},
                              stderr=subprocess.PIPE, text=True) as proc:
            end = time.monotonic() + 20
            prompts = []
            try:
                while proc.poll() is None:
                    self.assertLess(time.monotonic(), end)
                    h.now = router.now()
                    h.worker.scan(force=False)
                    h.worker.work()
                    for item in consent.pending(h.root):
                        kind = item["scope_review"]
                        self.case.assert_scope(item, kind)
                        prompts.append(kind)
                        self.case.approve(item)
                    time.sleep(.025)
                self.assertEqual(proc.returncode, 0, proc.stderr.read())
            finally:
                if proc.poll() is None:
                    proc.terminate()
        self.assertEqual(prompts, ["recovery", "open"])
        self.assert_history_unchanged()
        self.case.assert_review("required")
        self.assertEqual(self.case.briefs(), [fixture.BASE] * 2 + [fixture.EXTRA] * 3)


CLIENT = """
import assert from 'node:assert/strict'
import { setTimeout as sleep } from 'node:timers/promises'
import { mailbox, isPending } from './client.mjs'
const box = mailbox(process.argv[1])
const { windows:[{ target, grant, current }] } = await box.probe({})
assert.equal(current.state, 'failed')
assert.equal((await box.status({id:current.latest})).code, 'AGENT_INCOMPLETE')
const send = (window, parent) => box.delegate({
  target, grant, window, task:'Test ' + window, intent:'inspect', context:[],
  ...(parent ? {parent} : {revision:current.revision})
})
assert.equal((await send('open')).code, 'WINDOW_ACTIVE')
assert.equal((await send('continue', current.latest)).code, 'WINDOW_NOT_READY')
assert.equal((await send('extend', current.latest)).code, 'WINDOW_NOT_READY')
assert.equal((await send('close', current.id)).code, 'WINDOW_CHANGED')
for (const action of ['close', 'open', 'close']) {
  const peer = await box.probe({})
  const parent = peer.windows[0].current?.latest
  if (action === 'open') assert.equal(peer.window_review[0].state, 'required')
  const {id, state} = await send(action, parent)
  assert.equal(state, 'submitted')
  let row
  do {
    await sleep(50)
    row = await box.status({id})
  } while (isPending(row.state))
  assert.equal(row.state, 'completed', row.code)
  assert.equal(row.report_summary.window.action, action)
  assert.equal(row.report_summary.window.parent, parent)
  if (action === 'close') assert.equal(row.report_summary.withdrawn_status, 404)
}
"""
