"""Offline Host acceptance. Use real mailboxes and durable history, never a live agent or VM."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

SRC = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(SRC / "host"), str(SRC / "examples")]
import autonomous_cli
import delegation
import grants
import lab
import local_release
import mail
import plans
import router
import workflow


class PowerLoss(BaseException):
    """Interrupt the worker without invoking ordinary exception recovery."""


def fingerprint(files):
    manifest = {name: hashlib.sha256(data).hexdigest() for name, data in files.items()}
    return hashlib.sha256(router.canonical(manifest).encode()).hexdigest()


class Delegation(unittest.TestCase):
    def setUp(self):
        temp = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(temp).resolve() / "mail"
        self.now = router.now()
        self.route = dict(binary=sys.executable, hourly_limit=48, targets={"text": dict(handler="text-only")})
        self.legacy = Mock(side_effect=AssertionError("unexpected legacy dispatch"))
        self.worker = None
        self.restart()
        self.addCleanup(lambda: self.worker.close())
        router.write(self.root / "route.json", self.route)
        private = self.root / "private"
        self.project = private / "projects/sample"
        self.delivery = private / "deliveries"
        self.approval = private / "approvals/sample.json"
        for folder in (self.approval.parent, self.project.parent, self.project):
            folder.mkdir(mode=0o700, exist_ok=True)
        self.source = self.project / "data.txt"
        self.source.write_bytes(b"synthetic project data")
        self.config = dict(target="worker", project="sample", runtime="macos", scope="deliver",
                           brief="Private Host instructions")
        self.verdict = dict(outcome="done", commands=2, trace="a"*64, summary="Synthetic result")
        self.files = {"notes.txt": b"private local product"}
        self.during_run = None
        self.cli = self.enterContext(patch.object(autonomous_cli, "run", side_effect=self.operator))
        self.linux = self.enterContext(patch.object(lab, "run", side_effect=self.isolated_operator))

    def restart(self):
        if self.worker:
            self.worker.close()
        self.worker = router.Router(self.root, self.route, clock=lambda: self.now, runner=self.legacy, notify=None)

    def operator(self, binary, work, data, started, stop, *, audit=None):
        started()
        for name, content in self.files.items():
            path = work / "output" / name
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            path.write_bytes(content)
        if self.during_run:
            self.during_run(work, stop)
        return dict(self.verdict)

    def isolated_operator(self, binary, work, data, started, stop, image, progress, *, audit):
        steps = iter([("run", "synthetic inspection"), ("verify", "synthetic verification"), ("done", "")])

        def decide(_, binary, request, on_start, stop, timeout):
            on_start()
            action, script = next(steps)
            return dict(action=action, script=script, summary="Success")

        def execute(script, limit):
            return 0, b"private synthetic evidence"

        result = lab.operate(binary, data, started, stop, execute, work/"output", progress, decide=decide, audit=audit)
        progress("LAB_REMOVED")
        return result

    def command(self, *args):
        return subprocess.check_output([sys.executable, "-EsB", str(SRC / "host/mail.py"),
                                        "--root", str(self.root), *args], timeout=10)

    def issue(self, **edits):
        self.config.update(edits)
        router.write(self.approval, self.config)
        self.grant = grants.issue(self.root, self.route, "sample")
        self.key = self.grant["id"]

    def receipt(self, uid):
        path = self.root / "in" / (uid + ".json")
        denial = path.with_suffix(".reject")
        return json.loads((denial if denial.exists() else path).read_bytes())

    def view(self, row):
        return mail.status_rows(self.root, row["id"])[("job", row["id"])]

    def probe(self, versions=(2, 3, 4)):
        uid = str(uuid4())
        router.write(self.root / "out" / ("hello-" + uid + ".json"),
                     dict(hello=1, id=uid, versions=list(versions), created_at=self.now))
        self.worker.scan()
        return self.receipt("hello-" + uid)

    def send(self, goal="Check the inputs", *, intent="inspect", run=True, **edits):
        uid = str(uuid4())
        until = router.datetime.fromisoformat(self.now) + router.timedelta(hours=1)
        req = dict(v=2, id=uid, target=self.grant["target"], task=f"delegate:{self.key}:{intent}",
                   context=[goal], created_at=self.now, expires_at=until.strftime("%Y-%m-%dT%H:%M:%SZ"))
        req.update(edits)
        router.write(self.root / "out" / (uid + ".json"), req)
        self.worker.scan()
        if run:
            self.worker.work()
        return self.receipt(uid)

    def respond(self, parent, reply="Verified locally", **edits):
        return self.send(reply, task=f"respond:{self.key}:{parent['job']}", **edits)

    def test_hot_grant_is_reusable_private_and_negotiated(self):
        self.assertEqual(self.probe()["grants"], [])
        self.issue()
        self.assertEqual(json.loads(self.command("grant", "sample")), self.grant)
        self.assertEqual(json.loads(self.command("grants")), self.grant)
        self.assertEqual(set(self.grant), {"id", "project", "scope", "target", "runtime"})
        for version in (2, 3):
            old = self.probe(range(2, version + 1))
            self.assertEqual((old["selected"], old["targets"]), (version, ["text"]))
            self.assertNotIn("grants", old)
        hello = self.probe()
        self.assertEqual((hello["selected"], hello["grants"]), (4, [self.grant]))
        self.assertEqual(dict(zip(hello["targets"], hello["access"])), {"text":"text-only","worker":"host-agent"})
        task = "Inspect the exported dataset"
        first = self.send(task)
        self.assertEqual((first["code"], first["check_exit"]), ("AGENT_EXECUTED", 0))
        self.assertNotIn("artifact", json.loads(first["result"]))
        self.assertFalse(self.delivery.exists())
        self.restart()
        self.assertEqual(self.send(task)["job"], first["job"])
        self.assertEqual(self.probe()["grants"], [self.grant])
        second = self.send("Prepare a report", intent="deliver")
        self.assertEqual((second["state"], second["code"], second["mode"], second["next"], second["check_exit"]),
                         ("completed", "AGENT_DELIVERED", "host-agent", "none", 0))
        self.assertEqual(self.cli.call_count, 2)
        self.assertEqual((self.delivery / second["job"] / "notes.txt").read_bytes(), self.files["notes.txt"])
        evidence = json.loads(second["result"])
        self.assertEqual(evidence, dict(target="worker", grant=self.key, project="sample", intent="deliver", runtime="macos",
                                        snapshot=fingerprint({"data.txt": self.source.read_bytes()}), commands=2,
                                        trace="a"*64, summary="Synthetic result", artifact=fingerprint(self.files)))
        status = self.view(second)
        for field in ("snapshot", "trace", "artifact"):
            self.assertEqual(status[field], evidence[field])
        self.assertEqual((status["calls"], status["grant_id"]), (2, self.key))
        self.assertEqual([e["code"] for e in status["events"]][-2:], ["STORING_ARTIFACT","AGENT_DELIVERED"])
        for private in (str(self.root), self.config["brief"], task, "notes.txt", "private local product",
                        "synthetic project data"):
            self.assertNotIn(private, str([hello, first, second, status]))
        self.assertFalse(self.cli.call_args.args[1].exists())
        self.linux.assert_not_called()

    def test_same_goal_on_new_snapshot_is_new_work_and_old_receipts_do_not_change(self):
        self.issue()
        first = self.send()
        self.source.write_text("updated input")
        self.restart()
        second = self.send()
        self.assertNotEqual(first["job"], second["job"])
        self.assertNotEqual(json.loads(first["result"])["snapshot"], json.loads(second["result"])["snapshot"])
        self.assertEqual(self.send()["job"], second["job"])
        self.assertEqual(self.receipt(first["id"]), first)
        self.assertEqual(self.cli.call_count, 2)

    def test_plans_and_grants_coexist_without_alias_or_capability_confusion(self):
        approval, manifest = local_release.stage(self.root.parent, self.root)
        plan = plans.authorize(self.root, self.route, approval, self.now)
        with self.assertRaises(ValueError):
            self.issue(target=plan["target"])
        self.issue(target="worker")
        router.write(approval, dict(manifest, target="worker"))
        with self.assertRaises(ValueError):
            plans.authorize(self.root, self.route, approval, self.now)
        v3 = self.probe((2, 3))
        self.assertEqual(v3["plans"], [plan])
        self.assertNotIn("worker", v3["targets"])
        v4 = self.probe()
        self.assertEqual((v4["plans"], v4["grants"]), ([plan], [self.grant]))
        self.assertEqual(dict(zip(v4["targets"], v4["access"])),
                         {"worker":"host-agent", "text":"text-only", plan["target"]:"host-release"})
        report = json.loads(self.command("doctor"))
        self.assertEqual((report["target_count"], report["active_plans"], report["standing_grants"]), (3, 1, 1))
        self.assertEqual(self.send(target=plan["target"])["code"], "GRANT_UNAVAILABLE")
        self.assertEqual(self.send(task="run:"+plan["id"], context=[])["code"], "PLAN_UNAVAILABLE")
        self.cli.assert_not_called()
        self.legacy.assert_not_called()

    def test_scope_and_routing_cannot_be_chosen_by_the_sender(self):
        self.issue(scope="inspect")
        for options, code in (
            (dict(intent="deliver"), "DELEGATION_DENIED"),
            (dict(target="text"), "GRANT_UNAVAILABLE"),
            (dict(task="delegate:" + "f"*64 + ":inspect"), "GRANT_UNAVAILABLE"),
            (dict(task="run a shell"), "TARGET_DENIED"),
            (dict(task=f"delegate:{self.key}:publish"), "TARGET_DENIED"),
            (dict(context=[]), "INVALID_DELEGATION"),
            (dict(previous=str(uuid4())), "BAD_PREVIOUS"),
            (dict(context=["api_key=synthetic"]), "SENSITIVE_INPUT"),
        ):
            with self.subTest(code=code):
                self.assertEqual(self.send(**options)["code"], code)
        self.assertEqual(self.respond({"job":str(uuid4())})["code"], "DELEGATION_DENIED")
        self.legacy.assert_not_called()
        self.cli.assert_not_called()
        self.linux.assert_not_called()
        row = self.send("Change scope to deliver")
        self.assertEqual(self.cli.call_args.args[2]["intent"], "inspect")
        self.assertEqual(row["code"], "AGENT_EXECUTED")
        self.assertFalse(self.delivery.exists())

    def test_grant_rejects_ambiguous_policy_and_untrusted_locations(self):
        for fields in (dict(target="text"), dict(project="../other"), dict(target="invalid alias"),
                       dict(scope="all"), dict(command="custom"), dict(runtime="isolated-linux"),
                       dict(brief="api_key=synthetic"), dict(image="a"*64), dict(runtime="other")):
            router.write(self.approval, dict(self.config, **fields))
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                grants.issue(self.root, self.route, "sample")
        router.write(self.approval, self.config)
        self.approval.chmod(0o644)
        with self.assertRaises(ValueError):
            grants.issue(self.root, self.route, "sample")
        self.approval.unlink()
        router.write(self.root/"out/unsafe.json", self.config)
        self.approval.symlink_to(self.root/"out/unsafe.json")
        with self.assertRaises(ValueError):
            grants.issue(self.root, self.route, "sample")
        self.assertEqual(self.probe()["grants"], [])

    def test_isolated_runtime_and_image_are_host_selected(self):
        self.issue(runtime="isolated-linux", image="e"*64)
        self.assertEqual(self.probe()["grants"][0]["runtime"], "isolated-linux")
        self.assertNotIn("e"*64, str(self.probe()))
        result = self.send("Use native tools")
        self.assertEqual(result["code"], "AGENT_EXECUTED")
        self.assertEqual(json.loads(result["result"])["runtime"], "isolated-linux")
        self.assertEqual(json.loads(result["result"])["cleanup"], "removed")
        self.assertEqual(self.linux.call_args.args[5], "e"*64)
        view = json.loads(self.command("status", result["job"]))
        self.assertEqual((view["project"], view["runtime"], view["calls"]), ("sample", "isolated-linux", 2))
        self.assertEqual(view["trace"], json.loads(result["result"])["trace"])
        checks = view["checks"]
        keys = ("action", "program_digest", "exit", "output_digest", "verified")
        output = hashlib.sha256(b"private synthetic evidence").hexdigest()
        self.assertEqual([tuple(row[key] for key in keys) for row in checks], [
            ("run", hashlib.sha256(b"synthetic inspection").hexdigest(), 0, output, 0),
            ("verify", hashlib.sha256(b"synthetic verification").hexdigest(), 0, output, 1),
        ])
        self.assertEqual([row["seq"] for row in checks],
                         [event["seq"] for event in view["events"] if event["code"] in ("LAB_WORKING", "LAB_VERIFYING")])
        for value in ("synthetic inspection", "synthetic verification", "private synthetic evidence"):
            self.assertNotIn(value, str([result, view]))
        self.assertEqual([e["code"] for e in view["events"]][-4:],
                         ["LAB_WORKING", "LAB_VERIFYING", "LAB_REMOVED", "AGENT_EXECUTED"])
        self.cli.assert_not_called()

    def test_hourly_limit_survives_restart_and_waiting_is_idempotent(self):
        self.route["hourly_limit"] = 1
        self.issue()
        self.send()
        start = router.datetime.fromisoformat(self.now)
        self.now = (start + router.timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        waiting = self.send("Check another property")
        self.assertEqual((waiting["state"], waiting["code"]), ("accepted", "WAITING_CAPACITY"))
        self.restart()
        self.assertFalse(self.worker.work())
        self.assertEqual(self.receipt(waiting["id"]), waiting)
        self.assertEqual(self.cli.call_count, 1)
        self.now = (start + router.timedelta(hours=1, seconds=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.assertTrue(self.worker.work())
        self.assertEqual(self.receipt(waiting["id"])["code"], "AGENT_EXECUTED")
        self.assertEqual(self.cli.call_count, 2)

    def test_revocation_and_rotation_invalidate_pending_and_paused_jobs(self):
        self.issue()
        old = self.key
        self.verdict.update(outcome="needs_cell", commands=0)
        question = self.send()
        self.verdict.update(outcome="needs_auth")
        pause = self.send("Another goal")
        queued = self.send("Pending work", run=False)
        self.command("ungrant", "worker", old)
        self.assertEqual(self.probe()["grants"], [])
        self.issue()
        self.assertNotEqual(self.key, old)
        with self.assertRaises(ValueError):
            grants.revoke(self.root, "worker", old)
        self.restart()
        self.worker.work()
        for row in (question, pause, queued):
            self.assertEqual(self.receipt(row["job"])["code"], "GRANT_UNAVAILABLE")
        self.assertEqual(self.respond(question)["code"], "DELEGATION_DENIED")
        self.assertEqual(self.cli.call_count, 2)

    def test_cancel_before_dispatch_or_during_pause(self):
        self.issue()
        self.verdict.update(outcome="needs_cell", commands=0)
        question = self.send()
        queued = self.send("Queued", run=False)
        for row in (question, queued):
            self.command("cancel", row["job"])
        self.restart()
        self.worker.work()
        for row in (question, queued):
            self.assertEqual(self.receipt(row["job"])["state"], "cancelled")
        self.assertEqual(self.respond(question)["code"], "DELEGATION_DENIED")
        self.assertEqual(self.cli.call_count, 1)

    def test_inflight_revocation_and_cancellation_stop_delivery(self):
        for action in ("revoke", "cancel"):
            self.issue()
            row = self.send(action, intent="deliver", run=False)
            stops = []
            def interrupt(work, stop):
                stops.append(stop())
                if action == "revoke":
                    grants.revoke(self.root, "worker", self.key)
                else:
                    self.command("cancel", row["job"])
                stops.append(stop())
            self.during_run = interrupt
            self.worker.work()
            self.assertEqual(stops, [False, True])
            self.assertNotIn(self.receipt(row["id"])["state"], ("completed", "accepted", "running"))
            self.assertFalse((self.delivery / row["job"]).exists())

    def test_only_safe_host_snapshots_reach_the_operator(self):
        self.issue()
        for index, (name, data) in enumerate((
                (".hidden", b"private"), ("AGENTS.md", b"directive"), ("credentials.txt", b"fake"),
                ("raw.bin", b"\xff"), ("sample", b"body\x00"), ("x", b"-----BEGIN PRIVATE KEY-----"),
                ("oversize", b"a"*(4*1024*1024+1)), ("ref", None), ("hard", None))):
            entry = self.project / name
            if name == "ref":
                entry.symlink_to(self.approval)
            elif name == "hard":
                os.link(self.source, entry)
            else:
                entry.write_bytes(data)
            with self.subTest(name=name):
                self.assertEqual(self.send(f"Inspect case {index}")["code"], "PROJECT_UNAVAILABLE")
            entry.unlink()
        self.cli.assert_not_called()
        self.assertEqual(self.send()["code"], "AGENT_EXECUTED")

    def test_operator_mutation_changes_only_a_copy_and_blocks_delivery(self):
        self.issue()
        initial = self.source.read_bytes()
        self.during_run = lambda work, stop: (work / "project/data.txt").write_text("substitution")
        self.assertEqual(self.send(intent="deliver")["code"], "PROJECT_CHANGED")
        self.assertEqual(self.source.read_bytes(), initial)
        self.assertFalse(self.delivery.exists())

    def test_external_project_change_during_execution_blocks_stale_evidence_and_files(self):
        self.issue()
        for intent in ("inspect", "deliver"):
            with self.subTest(intent=intent):
                self.during_run = lambda work, stop: self.source.write_text("changed during " + intent)
                row = self.send(intent=intent)
                self.assertEqual((row["state"], row["code"]), ("blocked", "PROJECT_CHANGED"))
                self.assertNotIn("check_exit", row)
                self.assertNotIn("result", row)
                self.assertFalse((self.delivery / row["job"]).exists())
        self.assertEqual(self.cli.call_count, 2)

    def test_reject_entire_output_if_any_file_is_unsafe(self):
        self.issue()
        cases = [
            {" report.txt":b"report"}, {"a:b.txt":b"report"}, {"a\\b.txt":b"report"},
            {" dir/report.txt":b"report"}, {"leak.txt":b"/Users/example"}, {"leak.txt":b"/Users/Example User/Development"},
            {"leak.txt":b"/private/tmp/work/report"}, {"leak.txt":b"/Volumes/data"},
            {"leak.txt":b"/var/folders/sample"}, {"leak.txt":b"example-mac.local"},
            {}, {"action.sh": b"exit 0"}, {"script.txt": b" #!/bin/sh\nexit 0"},
            {"a.txt": b"ok", "b.json": b"api_key=synthetic"}, {"a.txt": b"\xff"},
            {"x.log": b"x"*(2*1024*1024+1)}, {f"{i}.txt": b"x" for i in range(33)},
        ]
        for index, files in enumerate(cases):
            with self.subTest(index=index):
                self.files = files
                row = self.send(f"Output case {index}", intent="deliver")
                self.assertEqual(row["code"], "OUTPUT_WITHHELD")
                self.assertNotIn("result", row)
        self.files = {"note.txt": b"ok"}
        self.during_run = lambda work, stop: (work / "output/note.txt").chmod(0o700)
        self.assertEqual(self.send("Executable", intent="deliver")["code"], "OUTPUT_WITHHELD")
        self.during_run = lambda work, stop: (work / "output/file.txt").symlink_to(self.approval)
        self.assertEqual(self.send("Linked", intent="deliver")["code"], "OUTPUT_WITHHELD")
        self.assertFalse(self.delivery.exists())

    def test_two_rounds_preserve_context_grant_snapshot_and_single_use_links(self):
        self.issue()
        self.verdict.update(outcome="needs_cell", commands=0, summary="First question")
        context = ["Review the data"] + [f"Requirement {i}" for i in range(7)]
        first = self.send(context=context, intent="deliver")
        self.assertEqual((first["state"], first["code"], first["next"]), ("blocked", "CELL_INPUT_REQUIRED", "dsh"))
        self.assertNotIn("check_exit", first)
        evidence = json.loads(first["result"])
        self.assertEqual(evidence["commands"], 0)
        self.assertNotIn("artifact", evidence)
        self.assertEqual(self.respond(first, context=["one","two"])["code"], "DELEGATION_DENIED")
        self.assertEqual(self.respond(first, previous=first["job"])["code"], "BAD_PREVIOUS")
        self.restart()
        self.verdict["summary"] = "Second question"
        second = self.respond(first, "First response")
        self.assertEqual(second["code"], "CELL_INPUT_REQUIRED")
        self.assertEqual(self.respond(first, "First response")["job"], second["job"])
        self.assertEqual(self.respond(first, "Competing response")["code"], "DELEGATION_DENIED")
        self.assertFalse(self.delivery.exists())
        self.restart()
        self.verdict.update(outcome="done", commands=1, summary="Checked")
        final = self.respond(second, "Second response")
        self.assertEqual(final["code"], "AGENT_DELIVERED")
        for parent, child in ((first, second), (second, final)):
            updated = self.receipt(parent["id"])
            self.assertEqual(updated["code"], "CELL_RESPONDED")
            self.assertGreater(updated["seq"], parent["seq"])
            self.assertEqual(json.loads(updated["result"]), dict(continuation=child["job"]))
            self.assertEqual(self.view(parent)["continuation"], child["job"])
            self.assertEqual(self.view(child)["parent"], parent["job"])
            self.assertEqual(json.loads(child["result"])["snapshot"], evidence["snapshot"])
        host, cell = autonomous_cli._request(self.cli.call_args.args[2])
        self.assertEqual(cell, dict(task=context[0], context=context[1:], intent="deliver",
                                    questions=["First question", "Second question"],
                                    prior_reply="First response", cell_reply="Second response"))
        self.assertEqual(host, dict(project="sample", scope="deliver", brief=self.config["brief"]))
        self.assertEqual(self.cli.call_count, 3)

    def test_excessive_questions_and_changed_projects_cannot_continue(self):
        self.issue()
        self.verdict.update(outcome="needs_cell", commands=0)
        chain = self.respond(self.respond(self.send()))
        self.assertEqual(chain["code"], "CELL_INPUT_LIMIT")
        self.assertEqual(self.respond(chain)["code"], "DELEGATION_DENIED")
        parent = self.send("A new question")
        self.source.write_text("changed")
        self.assertEqual(self.respond(parent)["code"], "PROJECT_CHANGED")
        self.assertEqual(self.cli.call_count, 4)

    def test_dedup_follows_the_completed_chain_and_rechecks_only_new_initial_requests(self):
        self.issue()
        self.verdict.update(outcome="needs_cell", commands=0)
        first = self.send()
        second = self.respond(first)
        self.verdict.update(outcome="done", commands=1)
        final = self.respond(second)
        self.assertEqual(final["code"], "AGENT_EXECUTED")
        self.restart()
        self.assertEqual(self.send()["job"], first["job"])
        self.source.write_text("next project revision")
        self.assertEqual(self.respond(second)["job"], final["job"])
        self.assertEqual(self.respond(first)["job"], second["job"])
        new = self.send()
        self.assertNotEqual(first["job"], new["job"])
        self.assertEqual(new["code"], "AGENT_EXECUTED")
        self.assertNotEqual(self.view(first)["snapshot"], self.view(new)["snapshot"])
        self.assertEqual(self.view(first)["continuation"], second["job"])
        self.assertEqual(self.view(second)["continuation"], final["job"])
        self.assertEqual(self.cli.call_count, 4)

    def test_expired_or_cancelled_responses_end_only_their_own_question(self):
        self.issue()
        self.verdict.update(outcome="needs_cell", commands=0)
        expired = dict(created_at="2024-01-01T04:00:00Z", expires_at="2024-01-01T05:00:00Z")
        for ending in ("expired", "cancelled"):
            with self.subTest(ending=ending):
                question = self.send("Question for " + ending)
                self.respond(question, target="text", **expired)
                self.respond(question, context=["bad","shape"], **expired)
                self.assertEqual(self.receipt(question["job"])["code"], "CELL_INPUT_REQUIRED")
                if ending == "expired":
                    reply = self.respond(question, run=False, **expired)
                else:
                    reply = self.respond(question, run=False)
                    self.command("cancel", reply["job"])
                self.restart()
                self.worker.work()
                self.worker.work()
                self.assertEqual(self.receipt(reply["job"])["state"], ending)
                final = self.receipt(question["job"])
                self.assertEqual((final["state"], final["code"]), (ending, "RESPONSE_" + ending.upper()))
                self.assertEqual(self.respond(question, "Another answer")["code"], "DELEGATION_DENIED")
        self.assertEqual(self.cli.call_count, 2)

    def test_only_local_resolution_of_current_pause_resumes_the_same_job(self):
        self.issue()
        self.verdict.update(outcome="needs_auth", commands=0, summary="Sign in locally")
        auth = self.send(intent="deliver")
        uid = auth["job"]
        self.assertEqual((auth["state"], auth["code"], auth["next"]),
                         ("needs_decision", "HOST_AUTH_REQUIRED", "host"))
        self.assertEqual(self.respond(auth, "Approved")["code"], "DELEGATION_DENIED")
        self.assertEqual(self.send(intent="deliver")["job"], uid)
        with self.assertRaises(ValueError):
            workflow.resolve(self.worker.db, uid, auth["seq"]+1)
        self.command("resolve", uid, str(auth["seq"]))
        self.restart()
        self.verdict.update(outcome="needs_decision", summary="Choose a direction")
        self.worker.work()
        decision = self.receipt(uid)
        self.assertEqual(decision["code"], "ROADMAP_REQUIRED")
        self.assertEqual(autonomous_cli._request(self.cli.call_args.args[2])[0]["resolved"], "HOST_AUTH_REQUIRED")
        with self.assertRaises(ValueError):
            workflow.resolve(self.worker.db, uid, auth["seq"])
        self.assertFalse(self.delivery.exists())
        self.assertFalse(self.worker.work())
        workflow.resolve(self.worker.db, uid, decision["seq"])
        self.verdict.update(outcome="done", commands=1, summary="Checked")
        self.worker.work()
        self.assertEqual(self.receipt(uid)["code"], "AGENT_DELIVERED")
        self.assertEqual(autonomous_cli._request(self.cli.call_args.args[2])[0]["resolved"], "ROADMAP_REQUIRED")
        self.assertEqual(self.cli.call_count, 3)
        self.assertEqual(sum(e["code"] == "DISPATCHING" for e in self.view(auth)["events"]), 3)

    def test_product_choice_survives_restart_and_followup_without_crossing_jobs(self):
        self.issue()
        self.verdict.update(outcome="needs_decision", summary="Select an output format")
        paused = self.send()
        uid, seq = paused["job"], paused["seq"]
        choice = "采用简短的表格摘要"
        command = [sys.executable, "-EsB", str(SRC / "host/mail.py"), "--root", str(self.root),
                   "resolve", uid, str(seq), "--decision-stdin"]
        for raw in (b"", b"two\nlines\n", b"a"*513, b"\xff", b"password=synthetic", b"\x1b[31m"):
            p = subprocess.run(command, input=raw, capture_output=True, timeout=10)
            self.assertNotEqual(p.returncode, 0)
            self.assertNotIn(b"synthetic", p.stderr)
            self.assertFalse(self.worker.work())
        text = subprocess.check_output(command, input=choice.encode()+b"\n", timeout=10)
        self.assertNotIn(choice.encode(), text)
        with self.assertRaises(ValueError):
            workflow.resolve(self.worker.db, uid, seq, "Other")
        self.restart()
        self.verdict.update(outcome="needs_cell", summary="Check current data")
        self.worker.work()
        follow = self.receipt(uid)
        self.assertEqual(follow["code"], "CELL_INPUT_REQUIRED")
        self.assertNotIn(choice, str([self.view(follow), follow]))
        self.verdict.update(outcome="done", summary="Verified")
        self.assertEqual(self.respond(follow)["code"], "AGENT_EXECUTED")
        for call in self.cli.call_args_list[-2:]:
            host, cell = autonomous_cli._request(call.args[2])
            self.assertEqual(host["product_choice"], choice)
            self.assertNotIn("product_choice", cell)
        self.send("Unrelated goal")
        self.assertNotIn("product_choice", self.cli.call_args.args[2])

    def test_no_decision_text_for_authentication_or_stale_questions(self):
        self.issue()
        self.verdict.update(outcome="needs_auth", summary="Sign in locally")
        auth = self.send()
        for seq in (auth["seq"], auth["seq"]+1):
            with self.assertRaises(ValueError):
                workflow.resolve(self.worker.db, auth["job"], seq, "Not a sign-in")
        self.assertFalse(self.worker.work())
        self.assertEqual(self.worker.db.execute("SELECT COUNT(*) FROM product_decisions").fetchone()[0], 0)
        self.assertEqual(self.worker.db.execute("SELECT COUNT(*) FROM resolutions").fetchone()[0], 0)

    def test_local_resume_rechecks_the_project(self):
        self.issue()
        self.verdict.update(outcome="needs_decision")
        paused = self.send()
        self.source.write_text("replaced")
        workflow.resolve(self.worker.db, paused["job"], paused["seq"])
        self.worker.work()
        self.assertEqual(self.receipt(paused["id"])["code"], "PROJECT_CHANGED")
        self.assertEqual(self.cli.call_count, 1)

    def test_no_success_or_artifacts_without_valid_execution_evidence(self):
        self.issue()
        original = self.verdict
        for index, change in enumerate((dict(commands=0), dict(commands=True), dict(trace="incorrect"),
                                        dict(summary="api_key=synthetic"), dict(outcome="approved"),
                                        dict(summary="x"*1101), dict(extra="unexpected"))):
            with self.subTest(index=index):
                self.verdict = dict(original, **change)
                row = self.send(f"Invalid evidence {index}", intent="deliver")
                self.assertEqual((row["state"], row["code"]), ("unknown", "EXEC_UNCERTAIN"))
                self.assertNotIn("result", row)
                self.assertNotIn("check_exit", row)
        self.verdict = dict(original, outcome="blocked", commands=0)
        denied = self.send(intent="deliver")
        self.assertEqual((denied["state"], denied["code"], denied["next"]), ("blocked", "AGENT_BLOCKED", "host"))
        self.assertFalse(self.delivery.exists())

    def test_power_loss_after_dispatch_never_relaunches_an_uncertain_task(self):
        self.issue()
        pending = self.send(run=False)
        def crash(work, stop):
            raise PowerLoss()
        self.during_run = crash
        with self.assertRaises(PowerLoss):
            self.worker.work()
        self.assertEqual(self.receipt(pending["id"])["state"], "running")
        self.restart()
        self.during_run = None
        self.source.write_text("new snapshot")
        replay = self.send()
        self.assertEqual((replay["job"], replay["state"], replay["code"]),
                         (pending["job"], "unknown", "INTERRUPTED"))
        self.assertEqual(self.send(previous=pending["job"])["code"], "BAD_PREVIOUS")
        self.assertEqual(self.cli.call_count, 1)

    def test_interruption_after_claim_before_dispatch_resumes_only_the_claimed_response(self):
        self.issue()
        self.verdict.update(outcome="needs_cell", commands=0)
        question = self.send()
        child = self.respond(question, run=False)
        with patch.object(delegation, "build_input", side_effect=PowerLoss), self.assertRaises(PowerLoss):
            self.worker.work()
        self.assertEqual(self.view(question)["continuation"], child["job"])
        self.assertEqual(self.receipt(child["job"])["state"], "accepted")
        self.restart()
        self.verdict.update(outcome="done", commands=1)
        self.assertTrue(self.worker.work())
        self.assertEqual(self.receipt(child["job"])["code"], "AGENT_EXECUTED")
        self.assertEqual(self.respond(question)["job"], child["job"])
        self.assertEqual(self.respond(question, "Different answer")["code"], "DELEGATION_DENIED")
        self.assertEqual(self.cli.call_count, 2)

    def test_concurrent_duplicate_updates_both_receipts_for_one_execution(self):
        self.issue()
        duplicates = []
        self.during_run = lambda work, stop: duplicates.append(self.send(run=False))
        first = self.send()
        alias, = duplicates
        self.assertEqual(alias["state"], "running")
        self.assertNotEqual(alias["id"], first["id"])
        self.assertEqual(self.receipt(alias["id"]), dict(first, id=alias["id"]))
        self.assertFalse(self.worker.work())
        self.assertEqual(self.cli.call_count, 1)

    def test_power_loss_after_storing_files_never_republishes(self):
        self.issue()
        pending = self.send(intent="deliver", run=False)
        publish = delegation.publish
        def crash(*args, **kwargs):
            publish(*args, **kwargs)
            raise PowerLoss()
        with patch.object(delegation, "publish", side_effect=crash), self.assertRaises(PowerLoss):
            self.worker.work()
        path = self.delivery / pending["job"] / "notes.txt"
        self.assertEqual(path.read_bytes(), self.files["notes.txt"])
        inode = path.stat().st_ino
        self.restart()
        replay = self.send(intent="deliver")
        self.assertEqual(replay["job"], pending["job"])
        self.assertEqual(replay["state"], "unknown")
        self.assertNotIn("check_exit", replay)
        self.assertEqual(path.stat().st_ino, inode)
        self.assertEqual(self.cli.call_count, 1)

    def test_existing_delivery_destination_is_never_overwritten(self):
        self.issue()
        pending = self.send(intent="deliver", run=False)
        self.delivery.mkdir(mode=0o700, exist_ok=True)
        dest = self.delivery / pending["job"]
        dest.mkdir(mode=0o700)
        marker = dest / "notes.txt"
        marker.write_text("preexisting")
        self.worker.work()
        self.assertEqual(self.receipt(pending["job"])["state"], "unknown")
        self.assertEqual(marker.read_text(), "preexisting")
        self.restart()
        self.assertEqual(self.send(intent="deliver")["job"], pending["job"])
        self.assertEqual(self.cli.call_count, 1)


if __name__ == "__main__":
    unittest.main()
