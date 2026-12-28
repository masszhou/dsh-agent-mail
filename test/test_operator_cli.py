"""Operator CLI regressions. Never invoke the installed CLI in the fixture suite."""
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "host"))
import operator_cli as cli


START = [{"type": "thread.started"}, {"type": "turn.started"}]
END = {"type": "turn.completed"}
CMD = {"type": "item.started", "item": {"id": "i", "type": "command_execution", "status": "in_progress"}}
DONE = {"type": "item.completed", "item": {
    "id": "i", "type": "command_execution", "status": "completed", "exit_code": 0, "aggregated_output": "private"}}


def answer(value):
    return {"type": "item.completed", "item": {"type": "agent_message", "text": value}}


def result(outcome="ready", **kwargs):
    return answer(json.dumps({"nonce": "sample", "outcome": outcome, **kwargs}))


class EventChecks(unittest.TestCase):
    def test_expired_turn_cannot_trigger_more_operator_side_effects(self):
        read, write = os.pipe()
        os.close(write)
        with os.fdopen(read,"rb") as stream:
            proc = type("Process", (), {"stdout":stream})
            with self.assertRaises(cli.Uncertain):
                list(cli._events(proc, lambda:self.fail("expired turn was polled"),time.monotonic()-1))

    def verdict(self, *items):
        started = []
        value = cli._disposition([*START, *items, END], "sample", lambda: started.append(True))
        self.assertEqual(started, [True])
        return value

    def test_only_status_leaves_runner(self):
        self.assertEqual(self.verdict(answer("progress"), CMD, DONE, result()), "ready")
        for outcome in ("blocked", "needs_auth", "needs_decision"):
            self.assertEqual(self.verdict(result(outcome)), outcome)

    def test_zero_exit_required(self):
        self.assertEqual(self.verdict(result()), "blocked")
        for update in ({"exit_code": False}, {"exit_code": 1}, {"exit_code": None}, {"status": "failed"}):
            bad = dict(DONE, item={**DONE["item"], **update})
            self.assertEqual(self.verdict(CMD, bad, result()), "blocked")

    def test_command_failures_are_sticky_regardless_of_order(self):
        begin = dict(CMD, item={**CMD["item"], "id": "j"})
        end = dict(DONE, item={**DONE["item"], "id": "j"})
        self.assertEqual(self.verdict(CMD, begin, end, DONE, result()), "ready")
        for update in ({"exit_code": 1}, {"exit_code": False}, {"exit_code": None}, {"status": "failed"}):
            bad = dict(DONE, item={**DONE["item"], **update})
            for events in ((CMD, bad, begin, end), (begin, CMD, bad, end), (CMD, begin, end, bad)):
                with self.subTest(events=events):
                    self.assertEqual(self.verdict(*events, result()), "blocked")
            self.assertEqual(self.verdict(CMD, bad, result("needs_auth")), "needs_auth")

    def test_cannot_infer_success_from_incomplete_or_unexpected_actions(self):
        for items in (
            [CMD], [DONE], [CMD, CMD], [CMD, DONE, DONE], [CMD, DONE, CMD],
            [CMD, result(), DONE], [result(), CMD, DONE], [CMD, DONE, result()],
            [CMD, DONE, result("blocked"), answer("progress")],
            [CMD, DONE, result(), END], [CMD, DONE, {"type": "turn.failed"}],
            [CMD, DONE, {"type": "item.completed", "item": {"type": "mcp_tool_call"}}],
            [CMD, DONE, {"type": "item.completed", "item": {"type": "error", "message": "failure"}}],
        ):
            with self.subTest(items=items), self.assertRaises(cli.Uncertain):
                self.verdict(*items, result())
        for malformed in (result(nonce="wrong"), result(extra="private"), result("unknown")):
            with self.assertRaises(cli.Uncertain):
                self.verdict(CMD, DONE, malformed)

    def test_explicit_narrow_command_profile(self):
        args = cli._arguments("/cli", Path("/private/tmp/work"), "/schema")
        self.assertNotIn("--sandbox", args)
        self.assertFalse(any("danger" in arg for arg in args))
        for setting in ('default_permissions="mail"', 'approval_policy="never"', 'mcp_servers={}',
                        "permissions.mail.network.enabled=false", 'shell_environment_policy.inherit="none"',
                        "allow_login_shell=false", 'web_search="disabled"', "project_doc_max_bytes=0",
                        "project_root_markers=[]", "project_doc_fallback_filenames=[]",
                        "skills.include_instructions=false",
                        "--ephemeral", "--ignore-user-config", "--strict-config"):
            self.assertIn(setting, args)
        profile, = [a for a in args if a.startswith("permissions.mail.filesystem=")]
        for rule in ('":minimal"="read"', '"/private/tmp/work"="write"', '"/private/tmp"="deny"'):
            self.assertIn(rule, profile)
        self.assertEqual(profile.count('="write"'), 1)
        disabled = {args[i+1] for i, flag in enumerate(args) if flag == "--disable"}
        self.assertTrue({"hooks", "plugins", "apps", "memories", "multi_agent", "skill_search"}.issubset(disabled))
        self.assertNotIn("shell_tool", disabled)


@unittest.skipUnless(Path("/private/tmp").is_dir(), "Mac temporary directory required")
class OperatorProcess(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir="/private/tmp")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.work = root / "test"
        self.work.mkdir(mode=0o700)
        (self.work / "sample").write_bytes(b"fixture")
        self.binary = root / "cli"
        self.binary.write_text(f"#!{sys.executable} -EsB\n" + """
import json, os, sys, time
assert 'FIXTURE_PRIVATE' not in os.environ
assert os.path.exists('sample')
assert os.environ['HOME'] != os.getcwd()
data = json.loads(sys.stdin.read().splitlines()[-1])
goal = data['goal']
assert goal not in sys.argv
def event(kind, **fields):
    print(json.dumps(dict(type=kind, **fields)), flush=True)
event('thread.started')
event('turn.started')
if goal == 'pause': time.sleep(20)
if goal == 'flood': print('x' * 1100000)
event('item.started', item=dict(type='command_execution', id='a', status='in_progress'))
event('item.completed', item=dict(type='command_execution', id='a', status='completed', exit_code=0))
text = json.dumps(dict(outcome='ready', nonce=data['nonce']))
if goal == 'malformed': text = 'private'
event('item.completed', item=dict(type='agent_message', text=text))
event('turn.completed')
if goal == 'partial': print('123', end='')
if goal == 'fail': sys.exit(1)
""")
        self.binary.chmod(0o700)
        self.entered = False

    def begin(self):
        self.entered = True

    def invoke(self, goal, stop=lambda: False, timeout=5):
        return cli.run(str(self.binary), self.work, goal, self.begin, stop, timeout)

    def test_ephemeral_subprocess(self):
        with patch.dict(os.environ, {"FIXTURE_PRIVATE": "private"}):
            self.assertEqual(self.invoke("trusted fixture"), "ready")
        self.assertTrue(self.entered)

    def test_abort_invalid_stream_or_failed_process(self):
        for goal in ("malformed", "partial", "fail", "flood"):
            with self.subTest(goal=goal), self.assertRaises(cli.Uncertain) as failure:
                self.invoke(goal)
            self.assertEqual(str(failure.exception), "")

    def test_stop_and_timeout(self):
        started = time.monotonic()
        with self.assertRaises(cli.Uncertain):
            self.invoke("pause", stop=lambda: True)
        self.assertFalse(self.entered)
        with self.assertRaises(cli.Uncertain):
            self.invoke("pause", stop=lambda: self.entered)
        self.assertTrue(self.entered)
        with self.assertRaises(cli.Uncertain):
            self.invoke("pause", timeout=1)
        self.assertLess(time.monotonic()-started, 8)

    def test_reject_unsafe_workspaces(self):
        self.work.chmod(0o755)
        with self.assertRaises(cli.Uncertain):
            self.invoke("forbidden")
        self.work.chmod(0o700)
        bad = self.work / "bad"
        bad.symlink_to(self.binary)
        with self.assertRaises(cli.Uncertain):
            self.invoke("forbidden")
        bad.unlink()
        (self.work / ".codex").mkdir()
        with self.assertRaises(cli.Uncertain):
            self.invoke("forbidden")
        self.assertFalse(self.entered)

    def test_reject_instruction_files_in_copy(self):
        folder = self.work / "nested"
        folder.mkdir()
        for name in ("AGENTS.md", "agents.OVERRIDE.md"):
            with self.subTest(name=name):
                path = folder / name
                path.write_text("untrusted fixture")
                with self.assertRaises(cli.Uncertain):
                    self.invoke("forbidden")
                path.unlink()
        self.assertFalse(self.entered)


if __name__ == "__main__":
    unittest.main()
