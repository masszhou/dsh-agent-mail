"""Local App Server protocol and release checks. No Codex or remote account."""
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "host"))
import appserver as api
import autonomous_cli
import native
from check import Uncertain


WORK = "/tmp/sample"
THREAD = "test-thread"
TURN = "test-turn"
MARKER = "verified_fixture"
VERIFY = "test -s sample && echo " + MARKER


def notice(method, **params):
    return dict(method=method, params=dict(threadId=THREAD, turnId=TURN, **params))


def item(kind, key, *, complete=False, **fields):
    return notice("item/completed" if complete else "item/started",
                  item=dict(type=kind, id=key, **fields))


def command(key, text=VERIFY, *, status="completed", code=0, output=MARKER+"\n"):
    return [item("commandExecution", key, command=text, status="inProgress"),
            item("commandExecution", key, complete=True, command=text, status=status,
                 aggregatedOutput=output, exitCode=code)]


def answer(outcome="done"):
    return item("agentMessage", "answer", complete=True, phase="final_answer",
                text=json.dumps(dict(nonce="nonce", outcome=outcome, summary="Recorded")))


def request(method=api.COMMAND, key=1, **fields):
    return dict(notice(method, itemId="one", **fields), id=key)


def end(status="completed"):
    return notice("turn/completed", turn=dict(id=TURN, status=status))


class Client(unittest.TestCase):
    def begin(self, mode="ask", mcp=False, **response):
        self.sent, self.events = [], []
        self.review = Mock(return_value=dict(decision="accept"))
        self.observed = Mock()
        self.session = api._Session(WORK, "Authorized Host", "goal", autonomous_cli.SCHEMA,
                                    mode, self.review, self.observed, mcp, self.sent.append)
        self.session.initialize()
        result = dict(approvalPolicy="on-request", approvalsReviewer=api.REVIEWERS[mode],
                      activePermissionProfile=dict(id="mail"), sandbox=dict(type="workspaceWrite"), cwd=WORK,
                      thread=dict(id=THREAD, ephemeral=True))
        result.update(response)
        self.emit(dict(id=1, result={}), dict(id=2, result=result),
                  dict(id=3, result=dict(turn=dict(id=TURN))),
                  notice("turn/started", turn=dict(id=TURN)))

    def emit(self, *messages):
        for message in messages:
            self.events.extend(self.session.read(message))

    def result(self):
        return autonomous_cli._read(iter(self.events), "nonce", MARKER, lambda: None)

    def test_measured_settings_before_turn_and_token_usage_only_from_this_turn(self):
        with patch.object(api.codex_settings,"handshake",side_effect=Uncertain()):
            with self.assertRaises(Uncertain):
                self.begin(model="other")
            self.assertNotIn("turn/start",[row["method"] for row in self.sent])
        with patch.object(api.codex_settings,"usage") as emit:
            self.begin(model="sample",reasoningEffort="high")
            totals=dict(inputTokens=11,outputTokens=8,totalTokens=19)
            message=notice("thread/tokenUsage/updated",tokenUsage=dict(total=totals))
            self.emit(message)
            emit.assert_called_once_with(totals,cumulative=True)
            message["params"]["threadId"]="other"
            self.emit(message)
            self.assertEqual(emit.call_count,1)

    def test_isolated_one_turn_profile_and_real_command_evidence(self):
        self.begin()
        self.assertEqual([x["method"] for x in self.sent],
                         ["initialize", "initialized", "thread/start", "turn/start"])
        self.assertTrue(self.sent[2]["params"]["ephemeral"])
        self.assertEqual(self.sent[2]["params"]["permissions"], "mail")
        self.assertEqual(self.sent[3]["params"]["outputSchema"], autonomous_cli.SCHEMA)
        self.emit(item("agentMessage", "info", complete=True, phase="commentary", text="{ not a result }"),
                  *command("one", "test -s missing", status="failed", code=1, output=None),
                  *command("two"), answer(), end())
        verdict = self.result()
        self.assertEqual((verdict["outcome"], verdict["commands"]), ("done", 2))
        trace = hashlib.sha256()
        for row in [["test -s missing", 1], [VERIFY, 0]]:
            trace.update(json.dumps(row, separators=(",", ":")).encode()+b"\n")
        self.assertEqual(verdict["trace"], trace.hexdigest())

    def test_partial_parallel_group_reaches_audit_without_certifying_success(self):
        self.begin()
        a,done = command("a")
        b,other = command("b")
        self.emit(a,b,done)
        self.assertEqual(self.events[-1]["type"],"item.completed")
        audit = Mock()
        with self.assertRaises(Uncertain):
            autonomous_cli._read(iter(self.events),"nonce",MARKER,lambda: None,audit)
        self.assertEqual(audit.call_count,1)
        self.assertFalse(audit.call_args.args[-1])
        self.emit(other,answer(),end())
        self.assertEqual(self.result()["outcome"],"blocked")

    def test_abort_if_runtime_changes_effective_permissions(self):
        for options in [dict(approvalPolicy="never"), dict(approvalsReviewer="auto_review"),
                        dict(activePermissionProfile=dict(id="different")),
                        dict(sandbox=dict(type="dangerFullAccess")),
                        dict(cwd="/unrelated"), dict(thread=dict(id=THREAD, ephemeral=False))]:
            with self.subTest(options=options), self.assertRaises(Uncertain):
                self.begin(**options)
            self.assertNotIn("turn/start", [x["method"] for x in self.sent])

    def test_launch_preserves_host_profile_no_legacy_exec_flags(self):
        initial = native.arguments("/usr/bin/codex", Path(WORK), "schema", (), False)
        for mode, value in api.REVIEWERS.items():
            cli, instructions = api._launch(initial, mode, ["fixture"])
            self.assertEqual(cli[:4], [initial[0], "app-server", "--listen", "stdio://"])
            self.assertIn("request_permissions", instructions)
            self.assertIn('default_permissions="mail"', cli)
            self.assertIn('permissions.mail.network.enabled=true', cli)
            self.assertIn('shell_environment_policy.inherit="none"', cli)
            self.assertIn('approval_policy="on-request"', cli)
            self.assertIn("approvals_reviewer=" + json.dumps(value), cli)
            self.assertIn("mcp_servers.fixture.enabled=false", cli)
            self.assertEqual(cli[cli.index("request_permissions_tool")-1], "--enable")
            self.assertEqual(cli[cli.index("exec_permission_approvals")-1], "--enable")
            for forbidden in ("--ignore-user-config", "--ignore-rules", "--json", "--sandbox",
                              "--ephemeral", "--output-schema", 'approval_policy="never"'):
                self.assertNotIn(forbidden, cli)

    def test_single_manual_command_approval_counts_only_real_completions(self):
        self.begin()
        start, done = command("one")
        extra = dict(fileSystem=dict(read=["sample"]))
        self.emit(start, request(command=VERIFY, additionalPermissions=extra))
        self.assertEqual(self.review.call_args.args[1]["additionalPermissions"], extra)
        self.assertEqual(self.sent[-1], dict(id=1, result=dict(decision="accept")))
        self.assertNotIn("item.completed", [m["type"] for m in self.events])
        self.emit(done, answer(), end())
        self.assertEqual(self.result()["commands"], 1)

    def test_no_completion_after_accepted_command_is_uncertain(self):
        self.begin()
        self.emit(command("one")[0], request(command=VERIFY))
        with self.assertRaises(Uncertain):
            self.emit(answer("blocked"))

    def test_deny_does_not_invent_shell_exit_status(self):
        self.begin()
        self.review.return_value = dict(decision="decline")
        start, denied = command("one", status="declined", code=None, output=None)
        self.emit(start, request(command=VERIFY), denied, answer("blocked"), end())
        verdict = self.result()
        self.assertEqual((verdict["outcome"], verdict["commands"]), ("blocked", 0))

    def test_prior_marker_cannot_certify_later_refusal(self):
        self.begin()
        self.review.return_value = dict(decision="decline")
        self.emit(*command("old"), *command("one", status="declined", code=None))
        with self.assertRaises(Uncertain):
            self.emit(answer())

    def test_reject_replayed_and_misrouted_requests(self):
        for mismatch in ["threadId", "turnId", "command", "itemId"]:
            self.begin()
            message = request(command=VERIFY)
            message["params"][mismatch] = "other"
            self.emit(command("one")[0])
            with self.assertRaises(Uncertain):
                self.emit(message)
            self.review.assert_not_called()
        self.begin()
        self.emit(command("one")[0], request(command=VERIFY))
        with self.assertRaises(Uncertain):
            self.emit(request(command=VERIFY))
        self.review.assert_called_once()

    def test_human_cannot_widen_request_or_persist_execpolicy_rule(self):
        self.begin()
        self.review.return_value = dict(decision="acceptForSession")
        self.emit(command("one")[0], request(command=VERIFY, availableDecisions=["accept", "decline"]))
        self.assertEqual(self.sent[-1]["result"]["decision"], "decline")
        self.review.return_value = dict(decision={"acceptWithExecpolicyAmendment": {}})
        self.emit(request(command=VERIFY, key=2))
        self.assertEqual(self.sent[-1]["result"]["decision"], "decline")

    def test_file_details_network_context_and_permission_subset(self):
        self.begin()
        changes = [dict(path="sample", diff="fixture")]
        self.emit(item("fileChange", "one", changes=changes),
                  request(api.FILE), item("fileChange", "one", complete=True, changes=changes))
        self.assertEqual(self.review.call_args.args[1]["changes"], changes)
        self.emit(request(api.COMMAND, 2, networkApprovalContext=dict(host="example.invalid")))
        self.assertEqual(self.sent[-1]["result"]["decision"], "accept")
        requested = dict(fileSystem=dict(write=["sample", "other"]))
        self.review.return_value = dict(scope="session", permissions=dict(fileSystem=dict(write=["sample"])))
        self.emit(request(api.PERMISSIONS, 3, permissions=requested))
        self.assertEqual(self.sent[-1]["result"], self.review.return_value)
        for n, value in enumerate([{"network": dict(enabled=True)}, {"fileSystem": dict(write=["else"])}]):
            self.review.return_value = dict(permissions=value)
            self.emit(request(api.PERMISSIONS, 4+n, permissions=requested))
            self.assertEqual(self.sent[-1]["result"], dict(scope="turn", permissions={}))

    def test_automatic_reviewer_cannot_be_substituted(self):
        self.begin(mode="auto")
        self.assertEqual(self.sent[2]["params"]["approvalsReviewer"], "auto_review")
        self.emit(request(api.PERMISSIONS, permissions=dict(network=dict(enabled=True))))
        self.assertEqual(self.sent[-1]["result"]["permissions"], {})
        self.review.assert_not_called()
        self.emit(notice(api.AUTO[0], reviewId="server"),
                  notice(api.AUTO[1], reviewId="server", review=dict(status="approved")),
                  *command("one"), answer(), end())
        self.assertEqual(self.observed.call_args.args[1]["review"]["status"], "approved")
        self.assertEqual(self.result()["outcome"], "done")

    def test_partial_review_and_side_effect_after_verify_cannot_be_success(self):
        for last in [notice(api.AUTO[0], reviewId="r"),
                     item("fileChange", "patch", changes=[]),
                     item("mcpToolCall", "tool")]:
            self.begin(mcp=True)
            self.emit(*command("one"), last)
            with self.assertRaises(Uncertain):
                self.emit(answer())

    def test_no_mcp_start_when_disabled_and_no_unrecognized_approval(self):
        self.begin()
        self.emit(request("unsupported/requestApproval"))
        self.assertEqual(self.sent[-1]["error"]["code"], -32601)
        self.review.assert_not_called()
        with self.assertRaises(Uncertain):
            self.emit(notice("mcpServer/startupStatus/updated", status="starting"))

    def test_reject_invalid_streams(self):
        for bad in [dict(error={}), notice("error"), end("failed"), command("missing")[1],
                    item("unknownTool", "new")]:
            self.begin()
            with self.assertRaises(Uncertain):
                self.emit(bad)

    def test_stopped_or_expired_session_launches_nothing(self):
        for halt, deadline in [(lambda: True, time.monotonic()+1), (lambda: False, 0)]:
            with patch.object(api.subprocess, "Popen") as run:
                with self.assertRaises(Uncertain):
                    list(api.events([], {}, WORK, "", {}, halt, deadline, self.fail, "ask"))
                run.assert_not_called()

    def test_only_enabled_servers_are_disabled_by_name(self):
        with tempfile.TemporaryDirectory() as work:
            fixture = Path(work) / "codex"
            fixture.write_text("""#!/bin/sh
test "$1 $2" = "mcp list" || exit 1
echo 'Name Command Args Env Cwd Status Auth'
echo 'stdio_a /bin/false - - - enabled Unsupported'
echo 'stdio_b /bin/false - - - disabled OAuth'
echo 'Name URL Bearer Token Env Var Status Auth'
echo 'http-a https://example.invalid - enabled Bearer token'
""")
            fixture.chmod(0o700)
            self.assertEqual(api._mcp_names(str(fixture), {}, work, lambda: False, time.monotonic()+5),
                             ["http-a", "stdio_a"])

    def test_feature_fallback_preserves_native_approval_policy(self):
        args = native.arguments("/usr/bin/codex", Path(WORK), "schema", (), False)
        for enabled, reason in [(api.TURN_FEATURE, "TURN_ONLY"), (api.COMMAND_FEATURE, "COMMAND_ONLY"),
                                (None, "STANDARD_ONLY")]:
            observed = Mock()
            display = [[name.encode(), b"stable" if name == enabled else b"removed", b"false"]
                       for name in api.FEATURES]
            with patch.object(api, "_display", return_value=display):
                features = api._features(None, None, None, None, None, observed)
            observed.assert_called_once_with("agentMail/runtimeFallback", dict(reason=reason))
            cli, _ = api._launch(args, "ask", [], features)
            self.assertEqual(set(cli) & set(api.FEATURES), {enabled} if enabled else set())
            self.assertIn('approval_policy="on-request"', cli)
            self.assertIn('approvals_reviewer="user"', cli)

    def test_failed_runtime_reports_local_reason_without_sending_the_turn(self):
        with tempfile.TemporaryDirectory() as work:
            fixture = Path(work) / "codex"
            args = native.arguments(str(fixture), Path(work), "schema", (), False)
            for reason, boot in [
                ("STARTUP_FAILED", 'exit 1'),
                ("POLICY_MISMATCH", """read line
echo '{"id":1,"result":{}}'
read line
read line
echo '{"id":2,"result":{"thread":{"id":"fixture","ephemeral":true},"approvalPolicy":"never"}}'
if read line; then touch unexpected; fi""")]:
                observed = Mock()
                fixture.write_text("""#!/bin/sh
case "$1" in
    features) echo exec_permission_approvals; echo request_permissions_tool;;
    mcp) exit 0;;
    app-server) """ + boot + ";;\nesac\n")
                fixture.chmod(0o700)
                with self.assertRaises(Uncertain):
                    list(api.events(args, {}, work, "goal", {}, lambda: False, time.monotonic()+5,
                                    self.fail, "ask", observed))
                observed.assert_called_once_with("agentMail/runtimeUnavailable", dict(reason=reason))
                self.assertFalse((Path(work)/"unexpected").exists())

    def test_stream_abort_and_oversized_frame_are_not_success(self):
        for data in [b"{}", b"123456789\n"]:
            reader, writer = os.pipe()
            with os.fdopen(reader, "rb") as out:
                with os.fdopen(writer, "wb") as stream:
                    stream.write(data)
                with self.assertRaises(Uncertain):
                    list(api._lines(Mock(stdout=out), lambda: False, time.monotonic()+2, 8))


if __name__ == "__main__":
    unittest.main()
