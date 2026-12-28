"""Offline-only checks. The provider executable is replaced before any call."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


EXAMPLE = Path(__file__).resolve().parents[1] / "examples/worker-preview/driver.py"
SPEC = importlib.util.spec_from_file_location("worker_preview", EXAMPLE)
driver = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(driver)
NAME = "am-" + "a"*20
HOST = NAME + ".example.workers.dev"
FILES = {"/data.json": '{"value":"offline"}', "/text.txt": 'quote " slash \\ newline \n中文\u2028'}
PUBLISH = dict(action="publish",name=NAME,files=FILES)
WITHDRAW = dict(action="withdraw",name=NAME)
DELETE = dict(action="delete",name=NAME)


class Provider:
    """An in-memory CLI transcript. No access to Wrangler, OAuth or the network."""
    def __init__(self):
        self.calls = []
        self.versions = None
        self.fault = None

    def __call__(self, work, *args):
        self.calls.append(args[0])
        config = json.loads((work/"wrangler.json").read_text())
        assert config["name"] == NAME and config["workers_dev"] and not config["preview_urls"]
        assert "routes" not in config and "route" not in config
        if args[0] == "versions":
            assert args == ("versions","list","--name",NAME,"--json")
            if self.fault == "auth":
                return 1, "", "Authentication error, provider diagnostic"
            if self.fault == "unknown":
                return 1, "", "Temporary lookup failure"
            if self.fault == "wrong-name":
                return 1, "", "Other script [code: 10007]"
            if self.versions is None:
                return 1, "", "Worker "+NAME+" not found [code: 10007]"
            return 0, json.dumps(self.versions), ""
        if args[0] == "deploy":
            assert args[1:5] == ("--name",NAME,"--no-bundle","--tag")
            assert (work/"worker.mjs").is_file()
            if self.versions is None:
                self.versions = []
            self.versions.append({"annotations":{"workers/tag":args[-1]}})
            if self.fault == "interrupted":
                return 1, "", "Connection interrupted after upload"
            if self.fault == "late-auth":
                return 1, "", "Authentication error"
            host = "unrelated.invalid" if self.fault == "wrong-host" else HOST
            return 0, "https://"+host+"\n", ""
        assert args == ("delete", NAME)
        if self.fault != "silent":
            self.versions = None
        if self.fault == "interrupted":
            return 1, "", "Network error"
        return 0, "Deleted", ""


class Preview(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory
        self.root = Path(self.enterContext(temp())).resolve()
        self.cli = Provider()
        self.enterContext(patch.multiple(driver,ROOT=self.root,STATE=self.root/".ownership",
                                         CLI=self.root/"missing",invoke=self.cli))
        self.enterContext(patch.object(driver.time,"sleep",return_value=None))
        # Also exercise the macOS example on systems that do not have /private/tmp.
        self.enterContext(patch.object(driver.tempfile,"TemporaryDirectory",side_effect=lambda **kw:temp(dir=self.root)))

    def error(self, data, code):
        with self.assertRaises(driver.Problem) as failure:
            driver.handle(data)
        self.assertEqual(str(failure.exception),code)

    def test_live_withdraw_delete_and_replay(self):
        self.assertEqual(driver.handle(PUBLISH),dict(state="live",host=HOST))
        self.error(PUBLISH,"ALREADY_RESERVED")
        self.assertEqual(driver.handle(WITHDRAW),dict(state="withdrawn"))
        self.assertEqual(driver.handle(WITHDRAW),dict(state="withdrawn"))
        self.assertTrue(driver.load(NAME)["withdrawn"])
        self.assertEqual(driver.handle(DELETE),dict(state="deleted"))
        self.assertEqual(self.cli.calls[-2:],["delete","versions"])
        self.assertEqual(driver.handle(DELETE),dict(state="deleted"))
        self.assertEqual(self.cli.calls.count("delete"),1)
        self.assertEqual(self.cli.calls.count("deploy"),2)
        self.assertEqual((driver.STATE/(NAME+".json")).stat().st_mode & 0o077,0)

    def test_fail_closed_before_proven_absence(self):
        for fault in ("unknown","wrong-name"):
            self.cli.fault = fault
            self.error(PUBLISH,"LOOKUP_FAILED")
        self.cli.fault = None
        for entries in ([],[{}]):
            self.cli.versions = entries
            self.error(PUBLISH,"NAME_EXISTS")
        self.error(DELETE,"NOT_OWNED")
        self.error(WITHDRAW,"NOT_OWNED")
        self.assertTrue(all(call=="versions" for call in self.cli.calls))

    def test_foreign_changes_block_mutations(self):
        driver.handle(PUBLISH)
        self.cli.versions.append({"annotations":{"workers/tag":"foreign"}})
        self.error(DELETE,"OWNER_UNVERIFIED")
        self.error(WITHDRAW,"OWNER_UNVERIFIED")
        self.assertEqual(self.cli.calls.count("deploy"),1)
        self.assertNotIn("delete",self.cli.calls)

    def test_cleanup_during_ambiguous_creation_and_deletion(self):
        self.cli.fault = "interrupted"
        self.error(PUBLISH,"DEPLOY_FAILED")
        self.cli.fault = "auth"
        self.error(DELETE,"AUTH_REQUIRED_CLEANUP")
        self.cli.fault = "silent"
        self.error(DELETE,"DELETE_UNCONFIRMED")
        self.cli.fault = "interrupted"
        self.error(DELETE,"DELETE_FAILED")
        self.cli.fault = None
        self.assertEqual(driver.handle(DELETE),dict(state="deleted"))
        self.assertFalse(driver.load(NAME)["withdrawn"])

    def test_wrong_deployed_host_cannot_be_accepted(self):
        self.cli.fault = "wrong-host"
        self.error(PUBLISH,"HOST_UNVERIFIED")
        self.assertEqual(driver.handle(DELETE),dict(state="deleted"))

    def test_auth_is_reported_only_before_possible_creation(self):
        def message(value):
            output = io.StringIO()
            stream = SimpleNamespace(buffer=io.BytesIO(value.encode()))
            with patch.object(sys,"stdin",stream), patch.object(driver.os,"umask"), \
                    patch.object(driver,"DEADLINE",float("inf")), contextlib.redirect_stdout(output):
                driver.main()
            return json.loads(output.getvalue())
        self.cli.fault = "auth"
        self.assertEqual(message(json.dumps(PUBLISH)),{"state":"auth"})
        self.cli.fault = "late-auth"
        self.assertEqual(message(json.dumps(PUBLISH)),{"state":"error","code":"AUTH_REQUIRED_CLEANUP"})
        self.assertEqual(message('{"action":"x","action":"y"}'),{"state":"error","code":"INVALID"})

    def test_reject_arbitrary_input_and_limit_utf8_bytes(self):
        for data in (dict(PUBLISH,name="other"),dict(PUBLISH,name=NAME.upper()),dict(PUBLISH,route="invalid"),
                     dict(PUBLISH,files=None),dict(PUBLISH,files={}),dict(DELETE,files=FILES),
                     dict(PUBLISH,files={"/.private":"hidden"}),dict(PUBLISH,files={"/a/../b":"bad"}),
                     dict(PUBLISH,files={"relative":"bad"}),dict(PUBLISH,files={"/a":{}})):
            self.error(data,"INVALID")
        self.error(dict(PUBLISH,files={"/a":"é"*(driver.LIMIT//2+1)}),"TOO_LARGE")
        self.assertFalse(self.cli.calls)

    def test_cli_process_environment_drops_provider_and_agent_variables(self):
        child = SimpleNamespace(returncode=0,communicate=lambda **kw:(b"[]",b""))
        env = dict(CLOUDFLARE_API_TOKEN="unused",CF_ACCOUNT_ID="unused",SSH_AUTH_SOCK="/unused",
                   NODE_OPTIONS="unused",HTTP_PROXY="unused")
        with patch.dict(os.environ,env), patch.object(subprocess,"Popen") as popen:
            popen.return_value.__enter__.return_value = child
            self.assertEqual(INVOKE(self.root,"versions","list"),(0,"[]",""))
        args, opts = popen.call_args
        self.assertFalse(set(opts["env"]) & env.keys())
        self.assertEqual(opts["cwd"],self.root)
        self.assertEqual(opts["stdin"],subprocess.DEVNULL)
        self.assertTrue(Path(args[0][0]).is_absolute())
        self.assertEqual(args[0][-2:],["--config",str(self.root/"wrangler.json")])

    @unittest.skipUnless(shutil.which("node"), "Node.js is required for Worker response tests")
    def test_static_worker_in_node_without_network(self):
        for files in (FILES,None):
            code = driver.source(files).replace("export default {","const worker={")+r"""
import assert from "node:assert/strict";
for (const method of ["GET","HEAD","POST"]) {
  const response=worker.fetch({method,url:"https://example.invalid/data.json"});
  assert.equal(response.status,files===null?410:method==="POST"?405:200);
  assert.equal(response.headers.get("cache-control"),"no-store");
  assert.match(response.headers.get("x-robots-tag"),/noindex/);
  if (method==="HEAD") assert.equal(await response.text(),"");
  if (files && method==="GET") {
    assert.match(response.headers.get("content-type"),/^application\/json/);
    assert.deepEqual(await response.json(),{value:"offline"});
    const missing=worker.fetch({method,url:"https://example.invalid/missing"});
    assert.equal(missing.status,404);
  }
}
"""
            subprocess.run([shutil.which("node"),"--input-type=module","-"],input=code.encode(),
                           env={"HOME":str(self.root),"PATH":"/usr/bin:/bin"},cwd=self.root,timeout=10,check=True)


INVOKE = driver.invoke

if __name__=="__main__":
    unittest.main()
