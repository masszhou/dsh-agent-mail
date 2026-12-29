"""Fixture streams only. No Codex installation, user settings or service access."""
import io
import json
import os
from pathlib import Path
import sys
import time
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "host"))
import appserver as api
from check import Uncertain


START = [
    dict(id=1, result={}),
    dict(id=2, result=dict(thread=dict(id="thread", ephemeral=True), cwd="/work",
                           approvalPolicy="on-request", approvalsReviewer="user",
                           activePermissionProfile=dict(id="mail"), sandbox=dict(type="workspaceWrite"))),
    dict(id=3, result=dict(turn=dict(id="turn"))),
    dict(method="turn/started", params=dict(threadId="thread", turn=dict(id="turn"))),
]


def command(complete=False, **fields):
    item = dict(type="commandExecution", id="command", command="private command",
                status="failed" if complete else "inProgress", **fields)
    return dict(method="item/completed" if complete else "item/started",
                params=dict(threadId="thread", turnId="turn", item=item))


def end(status="completed", **fields):
    return dict(method="turn/completed",
                params=dict(threadId="thread", turn=dict(id="turn", status=status, **fields)))


class Diagnostics(unittest.TestCase):
    def trace(self, messages, reason, tail=b""):
        observed = Mock()
        reader, writer = os.pipe()
        with os.fdopen(reader, "rb") as stream, patch.object(api, "_features", return_value=()), \
                patch.object(api, "_mcp_names", return_value=[]), \
                patch.object(api, "_launch", return_value=(["fixture"], "instructions")), \
                patch.object(api.subprocess, "Popen") as launch:
            with os.fdopen(writer, "wb") as target:
                for message in messages:
                    target.write(json.dumps(message).encode() + b"\n")
                target.write(tail)
            proc = launch.return_value.__enter__.return_value
            proc.stdout, proc.stdin = stream, io.BytesIO()
            events = api.events(["fixture"], {}, "/work", "private goal", {}, lambda: False,
                                time.monotonic() + 5, self.fail, "ask", observed)
            if reason:
                with self.assertRaises(Uncertain):
                    list(events)
                observed.assert_called_once_with("agentMail/runtimeUnavailable", dict(reason=reason))
            else:
                self.assertEqual(list(events)[-1], {"type": "turn.completed"})
                observed.assert_not_called()
            self.assertTrue(proc.stdin.closed)
            proc.wait.assert_called_once_with(timeout=1)

    def test_command_exit_must_be_a_byte_and_never_appears_in_diagnostics(self):
        for fields in ({}, dict(exitCode=None)):
            self.trace([*START, command(), command(True, **fields)], "COMMAND_EXIT_MISSING")
        for code in (-9, 256, False, 1.0, "private output"):
            self.trace([*START, command(), command(True, exitCode=code)], "COMMAND_EXIT_INVALID")
        for code in (0, 124, 255):
            self.trace([*START, command(), command(True, exitCode=code), end()], None)

    def test_turn_start_and_early_stream_loss_are_distinct(self):
        for count in (2, 3):
            self.trace(START[:count], "TURN_START_FAILED")
        self.trace([*START, command()], "STREAM_CLOSED")
        self.trace(START, "STREAM_TRUNCATED", tail=b'{"private":')
        self.trace(START, "STREAM_INVALID", tail=b"private invalid data\n")

    def test_turn_failure_is_distinct_from_retriable_server_error(self):
        error = dict(message="private error")
        self.trace([*START, command(), end("failed", error=error)], "TURN_FAILED")
        self.trace([*START, end(error=error)], "TURN_FAILED")
        self.trace([*START, dict(method="error", params=dict(error=error))], "TURN_ERROR")
        retry = dict(method="error", params=dict(error=error, willRetry=True))
        self.trace([*START, retry, end()], None)
