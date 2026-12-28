"""Offline lab regressions. Use synthetic model decisions and an in-memory engine."""
import base64
import copy
from functools import partial
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "host"))
import lab

IMAGE = "1" * 64
CID = "2" * 64
REQUEST = dict(project="fixture", scope="deliver", brief="Offline sample", intent="inspect",
               task="Check the example", context=["Untrusted input"])
RUN = "printf sample > scratch.txt"
VERIFY = "test -s scratch.txt && echo passed"
PASS = (0, b"passed\n")


def action(verb, script="", summary="Checked"):
    return dict(action=verb, script=script, summary=summary)


def artifact(name, content=b"example"):
    return name.encode("ascii") + b" " + base64.b64encode(content) + b"\n"


class Fixture(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name).resolve()
        self.output = self.work / "output"
        self.source = self.work / "project"
        self.output.mkdir(mode=0o700)
        self.source.mkdir(mode=0o700)
        (self.source / "sample.txt").write_bytes(b"fixture")


class Decisions(Fixture):
    def operate(self, actions, results=(), *, stop=lambda: False, audit=None, **fields):
        self.facts, self.progress = [], []
        self.started = Mock()
        self.command = Mock(side_effect=results)
        steps = iter(actions)

        def decide(root, binary, invocation, begin, halt, timeout):
            begin()
            self.facts.append(copy.deepcopy(invocation["input"]))
            return next(steps)

        return lab.operate("/fixture", dict(REQUEST, **fields), self.started, stop, self.command,
                           self.output, self.progress.append, decide=decide, audit=audit)

    def test_verification_follows_diagnosis_and_repair(self):
        steps = [action("verify", VERIFY), action("run", RUN), action("verify", VERIFY), action("done")]
        result = self.operate(steps, [(1, b"missing\n"), (0, b""), PASS], cell_reply="Cell sample")
        self.started.assert_called_once()
        self.assertEqual(self.progress, ["LAB_VERIFYING", "LAB_WORKING", "LAB_VERIFYING"])
        self.assertEqual([call.args[0] for call in self.command.call_args_list],
                         [(s + "\n").encode() for s in (VERIFY, RUN, VERIFY)])
        self.assertEqual(self.facts[0]["history"], [])
        self.assertEqual(self.facts[0]["host"]["brief"], REQUEST["brief"])
        self.assertNotIn("task", self.facts[0]["host"])
        self.assertEqual(self.facts[0]["cell"]["cell_reply"], "Cell sample")
        self.assertEqual([s["exit"] for s in self.facts[-1]["history"]], [1, 0, 0])
        self.assertEqual(self.facts[-1]["history"][-1]["output"], "passed")
        self.assertEqual(set(result), {"outcome", "commands", "trace", "summary"})
        self.assertEqual((result["outcome"], result["commands"]), ("done", 3))
        self.assertRegex(result["trace"], r"^[a-f0-9]{64}$")
        self.assertNotIn(RUN, json.dumps(result))
        self.assertNotIn("missing", json.dumps(result))
        self.assertEqual(list(self.output.iterdir()), [])

    def test_no_done_without_current_successful_verification_and_evidence(self):
        verify, run = action("verify", VERIFY), action("run", RUN)
        for steps, responses in (
            ([], []), ([run], [PASS]), ([verify], [(1, b"failed")]),
            ([verify], [(0, b" \n")]), ([verify], [(0, b"password=fixture")]),
            ([verify], [(0, b"x" * 1900)]), ([verify, run], [PASS, PASS]),
            ([verify, verify], [PASS, (1, b"failed")]),
        ):
            with self.subTest(steps=steps, count=len(responses)):
                result = self.operate([*steps, action("done")], responses)
                self.assertEqual(result["outcome"], "blocked")
                self.assertEqual(result["commands"], len(responses))

    def test_audit_binds_each_command_and_output_without_copying_raw_values(self):
        steps = [action("run", RUN), action("verify", VERIFY), action("verify", VERIFY), action("done")]
        replies = [(1, b"failed"), (0, b"password=fixture"), PASS]
        audit = Mock()
        result = self.operate(steps, replies, audit=audit)
        self.assertEqual(result["outcome"], "done")
        self.assertEqual([call.args for call in audit.call_args_list], [
            (step["action"], hashlib.sha256(step["script"].encode()).hexdigest(),
             ret, hashlib.sha256(stdout).hexdigest(), verified)
            for step, (ret, stdout), verified in zip(steps, replies, (False, False, True))])
        with self.assertRaises(lab.Uncertain):
            self.operate(steps, replies, audit=Mock(side_effect=lab.Uncertain))
        self.command.assert_called_once()

    def test_reject_invalid_actions_and_ambiguous_engine_exit(self):
        for step in (action("verify"), action("run", "x" * 32769), action("done", RUN), action("other")):
            with self.subTest(verb=step["action"]), self.assertRaises(lab.Uncertain):
                self.operate([step])
            self.command.assert_not_called()
        for code in (-1, 125, 127):
            with self.subTest(code=code), self.assertRaises(lab.Uncertain):
                self.operate([action("verify", VERIFY), action("done")], [(code, b"ignored")])

    def test_cancel_before_model_or_between_model_and_command(self):
        for calls in (0, 1):
            with self.subTest(calls=calls), self.assertRaises(lab.Uncertain):
                self.operate([action("run", RUN)], stop=lambda: len(self.facts) >= calls)
            self.assertEqual(len(self.facts), calls)
            self.command.assert_not_called()

    def test_step_budget_and_safe_history(self):
        data = (b"password=fixture\n" + b"x" * 1900 + b"\n" + b"short\n" * 1600)
        result = self.operate([action("run", RUN)] * lab.MAX_STEPS, [(0, data)] * lab.MAX_STEPS)
        self.assertEqual(result["outcome"], "blocked")
        self.assertEqual(result["commands"], lab.MAX_STEPS)
        history = self.facts[-1]["history"]
        self.assertNotIn("password=fixture", json.dumps(history))
        self.assertNotIn("x" * 1900, json.dumps(history))
        self.assertIn("[truncated]", history[-1]["output"])
        self.assertLessEqual(len(history[0]["output"]), 600)

    def test_decisions_and_sensitive_or_oversize_summary(self):
        for outcome in ("blocked", "needs_cell", "needs_auth", "needs_decision"):
            result = self.operate([action(outcome)])
            self.assertEqual((result["outcome"], result["commands"]), (outcome, 0))
        for text in ("password=fixture", "测" * 367, "/private/tmp/fixture"):
            result = self.operate([action("verify", VERIFY), action("done", summary=text)], [PASS])
            self.assertEqual(result["outcome"], "blocked")
            self.assertNotIn(text, result["summary"])

    def test_repair_withheld_summary_does_not_repeat_the_verification(self):
        for brief, outcome in [("Observed", "done"), ("password=fixture", "blocked")]:
            steps = iter([action("verify", VERIFY),action("done", summary="password=fixture")])
            command = Mock(return_value=PASS)
            refine = Mock(return_value=brief)
            result = lab.operate("/fixture",REQUEST,Mock(),lambda:False,command,self.output,Mock(),
                                 decide=lambda *a,**k:next(steps),refine=refine)
            self.assertEqual(result["outcome"],outcome)
            command.assert_called_once()
            refine.assert_called_once()
            self.assertNotIn("password=fixture",str(refine.call_args))

    def test_delivery_only_after_verification_and_successful_collection(self):
        checks = [action("verify", VERIFY), action("done")]
        files = artifact("result.txt", "验收".encode()) + artifact("sample.json", b"{}")
        for responses in ([(1, b"failed")], [PASS, (1, files)], [PASS, (0, b"")]):
            self.assertEqual(self.operate(checks, responses, intent="deliver")["outcome"], "blocked")
            self.assertEqual(list(self.output.iterdir()), [])
        result = self.operate(checks, [PASS, (0, files)], intent="deliver")
        self.assertEqual((result["outcome"], result["commands"]), ("done", 1))
        self.assertEqual((self.output / "result.txt").read_text(encoding="utf-8"), "验收")
        self.assertEqual((self.output / "sample.json").read_bytes(), b"{}")

    def test_all_output_validated_before_writing_first_file(self):
        prefix = artifact("first.txt")
        for bad in (artifact("../other.txt"), artifact(".hidden.txt"), artifact("run.sh"),
                    artifact("first.txt"), artifact("empty.txt", b" "), artifact("raw.txt", b"\xff"),
                    artifact("data.txt", b"password=fixture"), artifact("code.txt", b"#!/bin/sh"),
                    b"bad.txt ???\n", artifact("large.txt", b"x" * (2 * 1024 * 1024)),
                    b"".join(artifact(str(i) + ".txt") for i in range(32))):
            with self.subTest(prefix=bad[:16]), self.assertRaises(ValueError):
                lab.collect(lambda script, limit: (0, prefix + bad), self.output)
            self.assertEqual(list(self.output.iterdir()), [])
            self.assertFalse((self.work / "other.txt").exists())

    def test_collector_rejects_links_executables_and_hidden_files(self):
        # Exercise only the fixed Host collector in a synthetic output folder.
        staging = self.work / "staging"
        staging.mkdir()
        (staging / "data.txt").write_bytes(b"fixture")

        def collect(script, limit):
            self.assertTrue(script.startswith(b"cd /work/output\n"))
            proc = subprocess.run(["/bin/sh", "-eu", "-s"], cwd=staging,
                                  env={"PATH": "/usr/bin:/bin", "HOME": str(self.work)},
                                  input=script.replace(b"cd /work/output\n", b"", 1),
                                  capture_output=True, timeout=3)
            return proc.returncode, proc.stdout

        for name in ("link.txt", "executable.txt", ".hidden.txt"):
            bad = staging / name
            if name == "link.txt":
                bad.symlink_to("data.txt")
            else:
                bad.write_bytes(b"sample")
                if name == "executable.txt":
                    bad.chmod(0o700)
            with self.subTest(name=name), self.assertRaises(ValueError):
                lab.collect(collect, self.output)
            self.assertEqual(list(self.output.iterdir()), [])
            bad.unlink()
        lab.collect(collect, self.output)
        self.assertEqual((self.output / "data.txt").read_bytes(), b"fixture")


class Isolation(Fixture):
    def test_unprivileged_offline_image_with_a_single_read_only_mount(self):
        args = lab.base_args(IMAGE, self.source, 120)
        for flag in ("--rm", "--pull=never", "--network=none", "--http-proxy=false",
                     "--read-only", "--image-volume=ignore", "--no-healthcheck", "--log-driver=none",
                     "--cap-drop=ALL", "--security-opt=no-new-privileges", "--user=65534:65534",
                     "--pids-limit=128", "--memory=2g", "--cpus=2", "--timeout=120",
                     "--tmpfs=/work:rw,nosuid,nodev,size=768M,mode=1777", "--workdir=/work"):
            self.assertIn(flag, args)
        self.assertEqual(args[-2:], [IMAGE, "120"])
        self.assertEqual(args.count("--volume"), 1)
        self.assertEqual(args[args.index("--volume") + 1], str(self.source) + ":/project:ro")
        self.assertFalse(any(arg.startswith(("--privileged", "--device", "--mount")) for arg in args))
        for bad in ("fixture:latest", "a" * 63, IMAGE + "0", "sha256:" + IMAGE):
            with self.assertRaises(ValueError):
                lab.base_args(bad, self.source, 120)

    def test_transport_separates_stderr_and_enforces_deadline_and_size(self):
        def invoke(program, *, stop=False, seconds=3, limit=128):
            return lab.invoke(sys.executable, ["-IB", "-c", program], lambda: stop, seconds,
                              input_data=b"sample", limit=limit)

        with patch.dict(os.environ, {"LAB_FIXTURE_PRIVATE": "synthetic", "HOME": str(self.work)}):
            self.assertEqual(invoke("import sys, os; assert 'LAB_FIXTURE_PRIVATE' not in os.environ; "
                                    "print('engine diagnostic', file=sys.stderr); print(sys.stdin.read())"),
                             (0, b"sample\n"))
        with self.assertRaises(lab.Uncertain):
            invoke("print('oversized')", limit=2)
        for kwargs in (dict(seconds=0), dict(stop=True)):
            with self.assertRaises(lab.Uncertain):
                invoke("import time; time.sleep(2)", **kwargs)

    def execute(self, *, setup=0, remove=0, exists=1, cancel=False, cid=CID):
        self.events = []
        self.calls = []
        self.audit = Mock()
        steps = iter((action("verify", VERIFY), action("done")))
        cancelled = False

        def engine(binary, args, stop, seconds, **kw):
            self.calls.append(args)
            self.assertNotIn(REQUEST["task"], args)
            if args[0] == "run":
                return 0, cid.encode() + b"\n"
            if args[0] == "exec":
                self.assertEqual(args[1:3], ["-i", CID])
                self.assertIn("input_data", kw)
                if len(self.calls) == 2:
                    return setup, b""
                self.assertEqual(kw["input_data"], (VERIFY + "\n").encode())
                return PASS
            self.assertFalse(stop())
            if args[0] == "rm":
                self.assertEqual(args, ["rm", "--force", "--ignore", CID])
                return remove, b""
            self.assertEqual(args, ["container", "exists", CID])
            return exists, b""

        def decide(root, binary, invocation, begin, halt, timeout):
            nonlocal cancelled
            begin()
            cancelled = cancel
            return next(steps)

        with patch.object(lab.os, "access", return_value=True), patch.object(lab, "invoke", engine), \
                patch.object(lab, "operate", partial(lab.operate, decide=decide)):
            return lab.run("/fixture", self.work, REQUEST, Mock(), lambda: cancelled, IMAGE,
                           self.events.append, audit=self.audit)

    def test_cleanup_verified_on_success_setup_failure_and_cancellation(self):
        for kwargs in ({}, dict(setup=1), dict(cancel=True)):
            with self.subTest(**kwargs):
                if kwargs:
                    with self.assertRaises(lab.Uncertain):
                        self.execute(**kwargs)
                    self.audit.assert_not_called()
                else:
                    self.assertEqual(self.execute()["outcome"], "done")
                    self.audit.assert_called_once()
                self.assertEqual([a[0] for a in self.calls],
                                 ["run", "exec"] + ([] if kwargs else ["exec"]) + ["rm", "container"])
                self.assertIn("LAB_REMOVED", self.events)
                self.assertEqual(self.source.stat().st_mode & 0o777, 0o700)

    def test_ambiguous_cleanup_or_untrusted_id_cannot_complete(self):
        for kwargs in (dict(remove=1), dict(exists=0), dict(exists=125), dict(cid="ambiguous")):
            with self.subTest(**kwargs), self.assertRaises(lab.Uncertain):
                self.execute(**kwargs)
            self.assertNotIn("LAB_REMOVED", self.events)
            self.assertEqual(self.source.stat().st_mode & 0o777, 0o700)
        self.assertEqual([a[0] for a in self.calls], ["run"])


if __name__ == "__main__":
    unittest.main()
