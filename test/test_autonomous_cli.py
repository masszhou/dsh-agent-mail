"""Synthetic scopes and CLI event streams. No model or live mailbox."""
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "host"))
import autonomous_cli as cli

REQUEST = dict(project="fixture", scope="deliver", brief="Offline test", intent="inspect",
               task="Synthetic question", context=["untrusted fixture"])
NONCE = "nonce_fixture"
MARKER = "verified_fixture"
CHECK = "test -s project/sample && echo " + MARKER
END = {"type": "turn.completed"}


def answer(outcome="done", summary="Verified", nonce=NONCE):
    value = json.dumps(dict(outcome=outcome, summary=summary, nonce=nonce))
    return {"type": "item.completed", "item": {"type": "agent_message", "text": value}}


def command(label, cmd=CHECK, code=0, status="completed", stdout=MARKER + "\n"):
    item = dict(type="command_execution", id=label, command=cmd)
    return (dict(type="item.started", item=dict(item, status="in_progress")),
            dict(type="item.completed", item=dict(item, status=status, exit_code=code, aggregated_output=stdout)))


class EventChecks(unittest.TestCase):
    def verdict(self, *items):
        started = []
        events = [{"type": "thread.started"}, {"type": "turn.started"}, *items, END]
        result = cli._read(events, NONCE, MARKER, lambda: started.append(True))
        self.assertEqual(started, [True])
        self.assertEqual(set(result), {"outcome", "summary", "trace", "commands"})
        return result

    def test_private_audit_never_contains_commands_or_output(self):
        logs = []
        events = [{"type":"thread.started"}, {"type":"turn.started"},
                  *command("a","cat project/old",1,"failed","private"), *command("b"), answer(), END]
        cli._read(events, NONCE, MARKER, lambda: None, lambda *row: logs.append(row))
        self.assertEqual([(r[0],r[2],r[4]) for r in logs],[("run",1,False),("verify",0,True)])
        self.assertNotIn("private", repr(logs))
        self.assertNotIn("cat project", repr(logs))

    def test_trace_binds_command_and_exit_with_final_independent_recheck(self):
        diagnostic = command("a", "cat project/old", 1, "failed", "private")
        verify = command("b")
        result = self.verdict(*diagnostic, *verify, answer())
        self.assertEqual(result["outcome"], "done")
        self.assertEqual(result["commands"], 2)
        digest = hashlib.sha256()
        for pair in (["cat project/old", 1], [CHECK, 0]):
            digest.update(json.dumps(pair, separators=(",", ":")).encode() + b"\n")
        self.assertEqual(result["trace"], digest.hexdigest())
        self.assertNotIn("private", json.dumps(result))
        self.assertNotIn("cat project/old", json.dumps(result))

    def test_no_success_from_fabricated_or_unobserved_result(self):
        good = command("a")
        failed = command("b", code=1, status="failed")
        for stream in (
            (), failed, (*good, *failed), (*failed, *command("c", "true")),
            command("d", "echo " + MARKER), command("e", stdout="missing"),
            command("obsolete", "echo " + MARKER + " && true"),
            command("f", stdout=MARKER + "\nstale"), command("g", status="failed"),
            (good[0], failed[0], failed[1], good[1]), (failed[0], good[0], good[1], failed[1]),
        ):
            with self.subTest(stream=stream):
                result = self.verdict(*stream, answer())
                self.assertEqual(result["outcome"], "blocked")
                self.assertNotEqual(result["summary"], "Verified")

    def test_invalid_or_partial_stream_is_uncertain(self):
        start, done = command("a")
        for stream in (
            (start,), (done,), (start, start), (start, done, done),
            (start, answer(), done), (answer(), start, done), (start, done, answer()),
            (start, command("a", "true")[1]), (start, command("b")[1]),
            command("f", code=None), command("g", code=False), command("h", code=-1),
            ({"type": "item.completed", "item": {"type": "mcp_tool_call"}},),
            ({"type": "turn.failed"},),
        ):
            with self.subTest(stream=stream), self.assertRaises(cli.Uncertain):
                self.verdict(*stream, answer())
        for invalid in (answer(nonce="wrong"), answer("bad"), answer(summary="字"*367), answer(summary="")):
            with self.assertRaises(cli.Uncertain):
                self.verdict(start, done, invalid)

    def test_decisions_without_execution_and_suppressed_sensitive_output(self):
        for outcome in ("blocked", "needs_cell", "needs_auth", "needs_decision"):
            result = self.verdict(answer(outcome, "Missing input"))
            self.assertEqual(result["outcome"], outcome)
            self.assertEqual(result["commands"], 0)
        for value in (NONCE, MARKER, "/private/tmp/fixture", "password=fixture"):
            result = self.verdict(*command("a"), answer(summary=value))
            self.assertEqual(result["outcome"], "blocked")
            self.assertNotIn(value, result["summary"])

    def test_trust_split_and_scope(self):
        request = dict(REQUEST, cell_reply="Fixture reply")
        host, cell = cli._request(request)
        self.assertEqual(set(host), {"scope", "project", "brief"})
        self.assertEqual(set(cell), {"task", "context", "intent", "cell_reply"})
        for update in (dict(intent="release"), dict(scope="inspect", intent="deliver"),
                       dict(target="/bin/sh"), dict(context=["password=fixture"]), dict(context=["x"]*8),
                       dict(brief="字"*342), dict(task="x"*2049), dict(cell_reply="x"*2049)):
            with self.subTest(update=update), self.assertRaises(cli.Uncertain):
                cli._request(dict(REQUEST, **update))

    def test_profile_only_allows_the_selected_output(self):
        work = Path("/private/tmp/work")
        for deliver in (True, False):
            args = cli._arguments("/cli", work, "/schema", deliver)
            profile, = [a for a in args if a.startswith("permissions.mail.filesystem=")]
            self.assertIn('"/private/tmp/work"="read"', profile)
            self.assertIn('"/private/tmp/work/scratch"="write"', profile)
            self.assertEqual('"/private/tmp/work/output"="write"' in profile, deliver)
            self.assertEqual(profile.count('="write"'), 1 + deliver)
            for setting in ('default_permissions="mail"', "permissions.mail.network.enabled=false",
                            'shell_environment_policy.inherit="none"', 'approval_policy="never"',
                            'web_search="disabled"', "project_doc_max_bytes=0", "project_root_markers=[]",
                            "skills.include_instructions=false", "mcp_servers={}", "--ignore-user-config"):
                self.assertIn(setting, args)
            self.assertNotIn("--sandbox", args)
            self.assertFalse(any("danger" in arg for arg in args))


@unittest.skipUnless(Path("/private/tmp").is_dir(), "Mac temporary directory required")
class ProcessChecks(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir="/private/tmp")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.work = root / "copy"
        self.work.mkdir(mode=0o700)
        for folder in ("project", "output"):
            (self.work / folder).mkdir(mode=0o700)
        (self.work / "project/sample").write_text("synthetic")
        self.binary = root / "cli"
        self.binary.write_text(f"#!{sys.executable} -EsB\n" + """
from pathlib import Path
import json, os, sys, time
assert 'FIXTURE_PRIVATE' not in os.environ
assert Path('scratch').is_dir()
data = json.load(sys.stdin)
host = data['host']
assert set(host) == {'brief','allowed_operation','project','scope','verification_marker'}
task = data['untrusted_cell']['task']
assert task not in ' '.join(sys.argv)
def event(kind, **fields):
    print(json.dumps(dict(type=kind, **fields)), flush=True)
event('thread.started')
event('turn.started')
if task == 'pause-fixture': time.sleep(20)
marker = host['verification_marker']
cmd = 'test -s project/sample && echo ' + marker
item = dict(type='command_execution', id='fixture', command=cmd)
event('item.started', item=dict(item, status='in_progress'))
if task == 'emit-data': Path('output/report.txt').write_text('example')
event('item.completed', item=dict(item, status='completed', exit_code=0, aggregated_output=marker))
outcome = 'needs_cell' if task == 'cell-fixture' else 'done'
text = json.dumps(dict(outcome=outcome, nonce=data['nonce'], summary='Verified'))
event('item.completed', item=dict(type='agent_message', text=text))
event('turn.completed')
if task == 'late-error': sys.exit(1)
""")
        self.binary.chmod(0o700)
        self.entered = False

    def begin(self):
        self.entered = True

    def invoke(self, stop=lambda: False, **fields):
        return cli.run(str(self.binary), self.work, dict(REQUEST, **fields), self.begin, stop, 5)

    def test_private_invocation(self):
        with patch.dict(os.environ, {"FIXTURE_PRIVATE": "private"}):
            result = self.invoke(intent="deliver", task="emit-data")
        self.assertTrue(self.entered)
        self.assertEqual(result["outcome"], "done")
        self.assertEqual(result["commands"], 1)

    def test_missing_artifact(self):
        self.assertEqual(self.invoke(intent="deliver")["outcome"], "blocked")

    def test_unexpected_artifact(self):
        self.assertEqual(self.invoke(task="emit-data")["outcome"], "blocked")

    def test_caller_controls_reply_budget(self):
        self.assertEqual(self.invoke(task="cell-fixture", cell_reply="first result")["outcome"], "needs_cell")

    def test_cancel_during_command_stream(self):
        started = time.monotonic()
        with self.assertRaises(cli.Uncertain):
            self.invoke(stop=lambda: self.entered, task="pause-fixture")
        self.assertTrue(self.entered)
        self.assertLess(time.monotonic()-started, 6)

    def test_late_process_error(self):
        with self.assertRaises(cli.Uncertain):
            self.invoke(task="late-error")

    def test_work_must_be_disposable(self):
        project = self.work / "project"
        for name in (".codex", "AGENTS.md", "linked"):
            path = project / name
            if name == "linked":
                path.symlink_to(self.binary)
            else:
                path.write_bytes(b"fixture")
            with self.assertRaises(cli.Uncertain):
                self.invoke()
            path.unlink()
        (self.work / "output/stale.txt").write_text("stale")
        with self.assertRaises(cli.Uncertain):
            self.invoke()
        self.assertFalse(self.entered)


if __name__ == "__main__":
    unittest.main()
