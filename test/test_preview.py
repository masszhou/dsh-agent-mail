"""Remote preview contract with synthetic Git bytes and in-memory driver and HTTPS peers."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "host"))
import grants
import native
import preview
from check import Uncertain

DOMAIN = "preview.example.invalid"
NAME = "assets/data.json"
BODY = '{"message":"样例"}\n'.encode()
FACTS = dict(path="/"+NAME, status=200, bytes=len(BODY), response_sha256=hashlib.sha256(BODY).hexdigest())
PRIVATE = "driver-only diagnostics"


class Fixture(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.work = self.root/"task"
        self.work.mkdir(mode=0o700)
        self.driver = self.root/"provider.py"
        self.driver.write_text("raise AssertionError('offline test only')")
        self.driver.chmod(0o600)
        self.files = {NAME: BODY, "other.txt": b"not selected"}
        self.events, self.requests, self.calls = [], [], []
        self.now, self.network_status, self.withdrawn = 10, 200, 410
        self.body, self.remaining = BODY, 0
        self.overrides = {}
        self.enterContext(patch.object(Path, "home", return_value=self.root))
        self.enterContext(patch.object(preview.time, "monotonic", side_effect=lambda: self.now))
        self.enterContext(patch.object(preview.time, "sleep"))
        self.enterContext(patch.object(native.socket, "socket", side_effect=AssertionError("network disabled")))
        self.enterContext(patch.object(native.http.client, "HTTPSConnection", side_effect=self.connect))
        self.enterContext(patch.object(preview.subprocess, "run", side_effect=self.invoke))
        self.witness = native.Witness(self.work, self.events.append, DOMAIN)
        # NativePreview constructs its own real Witness and exercises propagation separately.
        self.witness.confirm_origin = Mock(return_value=3)
        self.publication = preview.Publication(self.driver, DOMAIN, self.files, self.witness)

    def write(self, name, data):
        (self.work/(name+".json")).write_text(json.dumps(data))

    def read(self, name):
        return json.loads((self.work/(name+".json")).read_text())

    def poll(self):
        self.now += 10
        self.publication.poll()

    def invoke(self, args, **kwargs):
        self.assertEqual(args, [sys.executable, "-EsB", str(self.driver)])
        self.assertEqual(kwargs["cwd"], self.driver.parent)
        self.assertEqual(kwargs["stderr"], subprocess.DEVNULL)
        self.assertEqual(kwargs["stdout"], subprocess.PIPE)
        self.assertNotIn("SSH_AUTH_SOCK", kwargs["env"])
        message = json.loads(kwargs["input"])
        self.assertRegex(message["name"], r"^am-[0-9a-f]{20}$")
        self.calls.append(message)
        action = message["action"]
        reply = self.overrides.get(action, {
            "publish": dict(state="live", host=message["name"]+"."+DOMAIN),
            "withdraw": dict(state="withdrawn"),
            "delete": dict(state="deleted"),
        }[action])
        if isinstance(reply, BaseException):
            raise reply
        return subprocess.CompletedProcess(args, 0, json.dumps(dict(reply, debug=PRIVATE)).encode())

    def connect(self, domain, timeout):
        self.assertTrue(domain.endswith("."+DOMAIN))
        conn = Mock()

        def request(method, path, headers):
            self.requests.append((domain,method,path,headers))
            code = self.withdrawn if headers.get("Cache-Control") == "no-cache" else self.network_status
            if isinstance(code,list):
                code = code.pop(0)
            if isinstance(code, BaseException):
                raise code
            response = Mock(status=code, length=self.remaining)
            response.read.return_value = self.body
            conn.getresponse.return_value = response
        conn.request.side_effect = request
        return conn

    def actions(self):
        return [c["action"] for c in self.calls]

    def publish(self):
        self.write("publish", {"files":[NAME]})
        self.write("ready", {"path":"/"+NAME})
        self.poll()


class Publication(Fixture):
    def test_driver_only_for_public_git_with_native_remote_staging(self):
        config = dict(target="staging", project="sample", scope="inspect", runtime="host-cli",
                      input="git", repository="https://github.com/example/sample.git",
                      ref="refs/heads/main", report=True, staging=True, preview_domain=DOMAIN,
                      preview_driver=str(self.driver), brief="Temporary preview of approved files")
        route = {"targets":{}}
        grants.validate(config, route)
        grants.validate(dict(config,preview_recovery=True), route)
        for option in (False, 1, "true", None):
            with self.assertRaises(ValueError):
                grants.validate(dict(config,preview_recovery=option),route)
        with self.assertRaises(ValueError):
            grants.validate(dict({k:v for k,v in config.items() if k != "preview_driver"},
                                 preview_recovery=True),route)
        public = grants.public(dict(config=config, generation="e"*64))
        self.assertTrue(public["remote"])
        for field in ("preview_driver", "preview_domain", "repository", "brief"):
            self.assertNotIn(field, public)
        for change in (dict(repository=str(self.root)), dict(repository="git@github.com:example/sample.git"),
                       dict(repository="https://example.invalid/repository.git"), dict(input="cell"),
                       dict(runtime="isolated-linux", image="1"*64), dict(staging=False),
                       dict(preview_domain="invalid"), dict(preview_driver="../driver.py"),
                       dict(preview_driver="/srv/sample/driver.sh")):
            with self.subTest(field=next(iter(change))), self.assertRaises(ValueError):
                grants.validate(dict(config, **change), route)
        for key in ("preview_domain", "staging", "report", "input"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                grants.validate({k:v for k,v in config.items() if k != key}, route)

    def test_untrusted_or_linked_driver_is_not_invoked(self):
        self.driver.chmod(0o660)
        with self.assertRaises(Uncertain):
            self.publication.call("publish")
        self.driver.chmod(0o600)
        link = self.root/"link.py"
        link.symlink_to(self.driver)
        self.publication.path = link
        with self.assertRaises(Uncertain):
            self.publication.call("publish")
        self.assertFalse(self.calls)

    def test_expired_before_publication_and_cancelled_during_publication(self):
        self.publication.stopping = lambda: True
        with self.assertRaises(Uncertain):
            self.publish()
        self.publication.cleanup()
        self.assertEqual(self.actions(),[])
        self.publication.stopping = lambda: bool(self.calls)
        with self.assertRaises(Uncertain):
            self.poll()
        self.publication.cleanup()
        self.assertEqual(self.actions(),["publish","delete"])
        self.assertFalse(self.requests)
        self.assertEqual(self.events,["HOST_PREVIEW_DELETED"])

    def test_selects_pinned_bytes_once_and_never_takes_operator_content(self):
        staged = self.work/"project"/NAME
        staged.parent.mkdir(parents=True)
        staged.write_text("operator edit")
        self.publish()
        self.assertEqual(self.calls, [dict(action="publish",name=self.publication.name,
                                          files={"/"+NAME:BODY.decode()})])
        self.assertEqual(self.read("published"), dict(state="live", origin="https://"+self.witness.domain,
                                                      readiness_attempts=3))
        self.assertEqual(self.read("witness"), FACTS)
        self.write("publish", {"files":["other.txt"]})
        self.write("witness", dict(FACTS, status=500, bytes=999))
        self.write("retire", {"remove":True})
        self.poll()
        self.publication.cleanup()
        self.assertEqual(self.actions(), ["publish","withdraw","delete"])
        self.assertTrue(all(c["name"] == self.publication.name for c in self.calls))
        self.assertEqual(self.witness.result, FACTS)
        self.assertEqual(self.read("retired"), dict(state="deleted",withdrawn_status=410,
                                                    post_delete_statuses=[410]*3))
        self.assertEqual([r[1:3] for r in self.requests], [("GET","/"+NAME)]*5)
        self.assertTrue(all(r[3] == {"Cache-Control":"no-cache"} for r in self.requests[1:]))
        self.assertEqual(self.events, ["HOST_PREVIEW_LIVE","HOST_HTTPS_VERIFIED",
                                       "HOST_PREVIEW_WITHDRAWN","HOST_PREVIEW_DELETED"])
        for path in self.work.glob("*.json"):
            self.assertNotIn(PRIVATE, path.read_text())

    def test_invalid_selection_is_terminal_and_cannot_trigger_publication(self):
        self.files.update({"bad.bin":b"\xff", "null.txt":b"a\0b", "big":b"x"*(1024*1024+1),
                           ".hidden":b"data", "data/.hidden":b"data", "../escape":b"data"})
        for files in ([], [NAME]*201, {"new":"operator body"}, ["untracked"], ["bad.bin"],
                      ["null.txt"], ["big"], ["../escape"], [".hidden"], ["data/.hidden"],
                      ["/"+NAME], [NAME,{"new":"payload"}]):
            with self.subTest(key=str(files)[:15]):
                p = preview.Publication(self.driver, DOMAIN, self.files, self.witness)
                self.write("publish", {"files":files})
                p.poll()
                self.assertEqual(self.read("published"), {"state":"invalid_selection"})
                self.now += 5
                self.write("publish", {"files":[NAME]})
                p.poll()
                p.cleanup()
        self.assertFalse(self.calls)
        self.assertFalse(self.requests)

    def test_unselected_file_cannot_trigger_a_probe(self):
        self.write("publish", {"files":[NAME]})
        for path in ("/other.txt","/../escape","/"+NAME+"?query","https://example.invalid/"):
            self.write("ready", {"path":path})
            self.poll()
        self.assertFalse(self.requests)
        self.assertIsNone(self.witness.result)
        self.publication.cleanup()
        self.assertEqual(self.actions(), ["publish","delete"])
        self.assertIsNone(self.publication.status)

    def test_linked_selection_is_rejected_without_opening_a_private_path(self):
        private = self.root/"driver-data.json"
        private.write_text(json.dumps({"files":[NAME]}))
        (self.work/"publish.json").symlink_to(private)
        self.poll()
        self.assertEqual(self.read("published"), {"state":"invalid_selection"})
        self.assertFalse(self.calls)

    def test_auth_stops_before_mutation_and_exposes_only_the_state(self):
        self.overrides["publish"] = dict(state="auth",message=PRIVATE)
        self.publish()
        self.publication.cleanup()
        self.assertTrue(self.publication.auth)
        self.assertEqual(self.read("published"), {"state":"auth"})
        self.assertEqual(self.actions(), ["publish"])
        self.assertFalse(self.requests)

    def test_wrong_host_or_ambiguous_publish_still_attempts_deletion(self):
        for response in (dict(state="live",host="other."+DOMAIN),
                         dict(state="live",host=self.publication.name+"."+DOMAIN+".invalid"),
                         dict(state="error"), dict(state="auth", detail="x"*4096), Uncertain()):
            with self.subTest(response=response):
                self.calls.clear()
                self.publication = preview.Publication(self.driver, DOMAIN, self.files, self.witness)
                self.overrides["publish"] = response
                with self.assertRaises(Uncertain):
                    try:
                        self.publish()
                    finally:
                        self.publication.cleanup()
                self.assertEqual(self.actions(), ["publish","delete"])
                self.assertFalse(self.requests)
                self.assertIsNone(self.publication.status)

    def test_successful_https_with_wrong_bytes_is_not_a_release(self):
        self.body = b"x"*len(BODY)
        self.publish()
        self.write("witness", FACTS)
        with self.assertRaises(Uncertain):
            self.publication.cleanup()
        self.assertEqual(self.actions(), ["publish","delete"])
        self.assertNotEqual(self.witness.result["response_sha256"], FACTS["response_sha256"])
        self.assertIsNone(self.publication.status)

    def test_failed_or_truncated_response_cannot_be_forged_in_workspace(self):
        self.write("witness", FACTS)
        self.write("retired", {"state":"deleted","withdrawn_status":404})
        for self.network_status,self.remaining in ((500,0), (200,1), (OSError("unreachable"),0)):
            self.publish()
            self.assertIsNone(self.witness.result)
        self.publication.cleanup()
        self.assertIsNone(self.publication.status)
        self.assertEqual(self.actions(), ["publish","delete"])
        self.assertEqual(len(self.requests), 3)

    def test_withdrawal_demands_404_or_410_from_the_same_origin(self):
        self.publish()
        for self.withdrawn in (200, 301, 401, 403, 429, 500):
            with self.subTest(status=self.withdrawn), self.assertRaises(Uncertain):
                self.witness.withdrawal()
        for self.withdrawn in (404,410):
            self.assertEqual(self.witness.withdrawal(), self.withdrawn)
        self.assertTrue(all(req[:3] == self.requests[0][:3] for req in self.requests))
        self.withdrawn = OSError("no HTTPS response")
        with self.assertRaises(Uncertain):
            self.publication.cleanup()
        self.assertEqual(self.actions(), ["publish","withdraw","delete"])
        self.assertIsNone(self.publication.status)
        self.assertNotIn("HOST_PREVIEW_WITHDRAWN", self.events)

    def test_unconfirmed_driver_removal_cannot_publish_retirement_receipt(self):
        self.overrides["delete"] = dict(state="pending")
        self.publish()
        with self.assertRaises(Uncertain):
            self.publication.cleanup()
        self.assertTrue(self.publication.pending)
        self.assertFalse(self.publication.deleted)
        self.assertFalse((self.work/"retired.json").exists())
        self.assertNotIn("HOST_PREVIEW_DELETED", self.events)


class NativePreview(Fixture):
    """Keep the CLI event parser, polling callback and cleanup stack in the test path."""
    def run_operator(self, scenario):
        self.deployment = {}
        self.prompt = None
        self.scenario = scenario
        request = dict(project="sample", scope="inspect", intent="inspect",
                       source=dict(revision="a"*40, tree="b"*40), brief="Temporary static preview",
                       task="Verify the public file", context=[])
        temporary = tempfile.TemporaryDirectory
        with patch.object(native.tempfile, "TemporaryDirectory", side_effect=lambda **_: temporary(dir=self.root)), \
                patch.object(native.subprocess, "Popen", side_effect=self.spawn), \
                patch.object(native.os, "killpg"), \
                patch.object(native.operator_cli, "_events", side_effect=self.model):
            return native.run("/fixture", self.work, request, Mock(), lambda: False, self.events.append,
                              audit=Mock(), record=Mock(), deployment=self.deployment,
                              preview_domain=DOMAIN, driver=str(self.driver), public_files=self.files)

    def spawn(self, args, **kwargs):
        self.prompt = json.load(kwargs["stdin"])
        visible = json.dumps([self.prompt, args, kwargs["env"]])
        for value in (str(self.driver), PRIVATE, DOMAIN, "not selected"):
            self.assertNotIn(value, visible)
        return MagicMock()

    def model(self, proc, halt, deadline):
        yield dict(type="thread.started")
        yield dict(type="turn.started")
        if self.scenario == "forged":
            self.write("published", {"state":"live"})
            self.write("witness", FACTS)
            self.write("retired", {"state":"deleted","withdrawn_status":404})
        else:
            self.write("publish", {"files":[NAME]})
        self.write("ready", {"path":"/"+NAME})
        self.assertFalse(halt())
        if self.scenario == "interrupted":
            raise Uncertain()
        if self.scenario != "implicit cleanup":
            self.write("retire", {"remove":True})
            self.now += 3
            self.assertFalse(halt())
        for path in self.work.glob("*.json"):
            self.assertNotIn(PRIVATE, path.read_text())
            self.assertNotIn(str(self.driver), path.read_text())
        marker = self.prompt["host"]["verification_marker"]
        command = dict(type="command_execution", id="last", command="test -s witness.json && echo "+marker)
        yield dict(type="item.started", item=dict(command, status="in_progress"))
        yield dict(type="item.completed", item=dict(command, status="completed", exit_code=0,
                                                   aggregated_output=marker))
        answer = dict(nonce=self.prompt["nonce"], outcome="done", summary="Synthetic check finished")
        yield dict(type="item.completed", item=dict(type="agent_message", text=json.dumps(answer)))
        yield dict(type="turn.completed")

    def test_driver_reply_is_private_and_evidence_is_measured_independently(self):
        self.withdrawn = 404
        result = self.run_operator("success")
        self.assertEqual(result["outcome"], "done")
        self.assertEqual(self.actions(), ["publish","withdraw","delete"])
        self.assertEqual(self.deployment, dict(FACTS, kind="host-cli", remote=True,
                         resource_sha256=hashlib.sha256(self.calls[0]["name"].encode()).hexdigest(),
                         withdrawn_status=404, post_delete_statuses=[404]*3, removed=True, tls_verified=True))
        self.assertNotIn(PRIVATE, str((self.deployment, result)))
        self.assertEqual(self.events[-1], "HOST_STAGE_REMOVED")

    def test_late_route_does_not_consume_the_requested_observation(self):
        self.network_status = [OSError(),404,200,200,500,200,200,200,200]
        self.assertEqual(self.run_operator("success")["outcome"],"done")
        self.assertEqual(self.network_status,[])
        self.assertEqual(self.events.count("HOST_HTTPS_VERIFIED"),1)
        self.assertEqual(self.read("published")["readiness_attempts"],8)
        self.assertEqual(len(self.requests),13)
        self.assertEqual(self.actions(),["publish","withdraw","delete"])

    def test_interleaved_errors_never_mark_the_preview_ready(self):
        self.network_status = [200,200,500]*4
        with self.assertRaises(Uncertain):
            self.run_operator("success")
        self.assertNotIn("HOST_PREVIEW_LIVE", self.events)
        self.assertFalse((self.work/"published.json").exists())
        self.assertEqual(self.actions(),["publish","delete"])

    def test_post_delete_requires_consecutive_observations_and_reports_all_attempts(self):
        self.withdrawn = [410,404,410,200,404,410,OSError(),503,404,410,404]
        self.assertEqual(self.run_operator("success")["outcome"],"done")
        self.assertEqual(self.withdrawn,[])
        observed = [404,410,200,404,410,0,503,404,410,404]
        self.assertEqual(self.deployment["post_delete_statuses"],observed)
        self.assertEqual(self.read("retired")["post_delete_statuses"],observed)
        self.assertTrue(all(r[:3]==self.requests[0][:3] for r in self.requests))
        self.assertEqual(self.actions(),["publish","withdraw","delete"])

    def test_provider_deletion_alone_never_certifies_an_unstable_public_route(self):
        self.withdrawn = [410] + [404,410,200]*4
        with self.assertRaises(Uncertain):
            self.run_operator("success")
        self.assertEqual(self.withdrawn,[])
        self.assertEqual(self.actions(),["publish","withdraw","delete"])
        self.assertIn("HOST_PREVIEW_DELETED",self.events)
        self.assertNotIn("HOST_STAGE_REMOVED",self.events)
        self.assertFalse((self.work/"retired.json").exists())
        self.assertEqual(self.deployment,{})

    def test_no_propagation_or_wrong_bytes_still_removes_the_preview(self):
        self.network_status = 404
        with self.assertRaises(Uncertain):
            self.run_operator("success")
        self.assertEqual(self.actions(),["publish","delete"])
        self.assertNotIn("HOST_PREVIEW_LIVE",self.events)
        self.assertFalse((self.work/"published.json").exists())
        self.network_status = 200
        self.body = b"stale"
        with self.assertRaises(Uncertain):
            self.witness = native.Witness(self.work,self.events.append,DOMAIN)
            self.witness.confirm_origin("/"+NAME,BODY,lambda:False)
        self.assertFalse((self.work/"witness.json").exists())

    def test_model_cannot_certify_itself_even_with_a_successful_final_command(self):
        result = self.run_operator("forged")
        self.assertEqual(result["outcome"], "blocked")
        self.assertFalse(self.calls)
        self.assertFalse(self.requests)
        self.assertEqual(self.deployment, {})
        self.assertNotIn("HOST_STAGE_REMOVED", self.events)

    def test_sign_in_required_does_not_export_driver_response_or_claim_deployment(self):
        self.overrides["publish"] = dict(state="auth", diagnostic=PRIVATE)
        result = self.run_operator("auth")
        self.assertEqual(result["outcome"], "needs_auth")
        self.assertNotIn(PRIVATE, str(result))
        self.assertEqual(self.actions(), ["publish"])
        self.assertEqual(self.deployment, {})

    def test_operator_exception_triggers_cleanup_without_claiming_success(self):
        with self.assertRaises(Uncertain):
            self.run_operator("interrupted")
        self.assertEqual(self.actions(), ["publish","withdraw","delete"])
        self.assertEqual(self.events[-1], "HOST_PREVIEW_DELETED")
        self.assertEqual(self.deployment, {})

    def test_live_response_after_withdrawal_prevents_completion_and_forces_deletion(self):
        self.withdrawn = 200
        with self.assertRaises(Uncertain):
            self.run_operator("implicit cleanup")
        self.assertEqual(self.actions(), ["publish","withdraw","delete"])
        self.assertEqual(self.deployment, {})
        self.assertNotIn("HOST_STAGE_REMOVED", self.events)
        self.assertNotIn("HOST_PREVIEW_WITHDRAWN", self.events)


if __name__ == "__main__":
    unittest.main()
