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
RECOVER = dict(action="recover")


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

    def recovery(self, clock, removed=0, pending=0):
        # Host schedules this operation only with an active preview_recovery=true grant.
        with patch.object(driver.time,"time",return_value=clock):
            self.assertEqual(driver.handle(RECOVER),
                             dict(state="recovered",removed=removed,pending=pending))

    def test_expired_crash_recovers_without_touching_live_jobs(self):
        now=int(driver.time.time())
        driver.handle(PUBLISH)
        deadline=driver.load(NAME)["lease_until"]
        self.assertGreaterEqual(deadline-now,40*60)
        self.cli.calls.clear()
        self.recovery(deadline-1)
        self.assertEqual(self.cli.calls,[])
        self.recovery(deadline+1,removed=1)
        self.assertEqual(self.cli.calls,["versions","delete","versions"])
        self.cli.calls.clear()
        self.recovery(deadline+100)
        self.assertEqual(self.cli.calls,[])

    def test_publish_timeout_followed_by_late_provider_commit(self):
        self.cli.fault="interrupted"
        self.error(PUBLISH,"DEPLOY_FAILED")
        versions,self.cli.versions=self.cli.versions,None
        self.cli.fault=None
        self.assertEqual(driver.handle(DELETE),dict(state="deleted"))
        row=driver.load(NAME)
        self.assertTrue(row["recheck"])
        self.cli.versions=versions
        self.recovery(row["lease_until"]-1)
        self.assertEqual(self.cli.calls.count("delete"),0)
        self.recovery(row["lease_until"]+1,removed=1)
        self.assertFalse(driver.load(NAME)["recheck"])
        self.assertIsNone(self.cli.versions)

    def test_legacy_deleted_record_has_one_delayed_check(self):
        driver.handle(PUBLISH)
        row=driver.load(NAME)
        row.pop("lease_until")
        row.update(phase="deleted")
        driver.save(NAME,row)
        last=int((driver.STATE/(NAME+".json")).stat().st_mtime)
        self.cli.calls.clear()
        self.recovery(last+driver.LEASE-1)
        self.assertFalse(self.cli.calls)
        self.recovery(last+driver.LEASE+1,removed=1)
        self.recovery(last+driver.LEASE+1000)
        self.assertEqual(self.cli.calls.count("delete"),1)

    def test_recovery_rechecks_all_remote_tags_and_defers_unconfirmed_deletes(self):
        driver.handle(PUBLISH)
        when=driver.load(NAME)["lease_until"]+1
        self.cli.versions.append({"annotations":{"workers/tag":"unknown"}})
        self.recovery(when,pending=1)
        self.assertNotIn("delete",self.cli.calls)
        self.cli.versions.pop()
        self.cli.fault="silent"
        self.recovery(when+1,pending=1)
        self.cli.fault="auth"
        with patch.object(driver.time,"time",return_value=when+2):
            self.error(RECOVER,"AUTH_REQUIRED_CLEANUP")
        self.cli.fault=None
        self.recovery(when+3,removed=1)

    def test_ordinary_deletion_does_not_schedule_a_second_remote_call(self):
        driver.handle(PUBLISH)
        driver.handle(WITHDRAW)
        driver.handle(DELETE)
        self.cli.calls.clear()
        self.recovery(driver.load(NAME)["lease_until"]+100)
        self.assertFalse(self.cli.calls)

    def test_no_remote_lookup_without_valid_local_authority(self):
        # preview_recovery is a Host grant setting. A request cannot opt itself in.
        self.error(dict(RECOVER,preview_recovery=True),"INVALID")
        self.error(dict(RECOVER,name=NAME),"INVALID")
        self.error(dict(RECOVER,files=FILES),"INVALID")
        self.recovery(1)
        invalid=driver.STATE/(NAME+".json")
        invalid.write_text("{}")
        invalid.chmod(0o600)
        self.recovery(10**10,pending=1)
        invalid.unlink()
        invalid.symlink_to(self.root/"missing")
        self.recovery(10**10,pending=1)
        self.assertFalse(self.cli.calls)

    def test_bounded_recovery_rotates_retries(self):
        self.recovery(1)
        for n in range(7):
            key="am-"+format(n,"020x")
            driver.save(key,dict(name=key,owner="a"*20,phase="live",lease_until=1))
        calls=[]
        def absent(work,*args):
            self.assertEqual(args[:3],("versions","list","--name"))
            calls.append(args[3])
            return 1,"","Unknown worker "+args[3]+" [code: 10007]"
        with patch.object(driver,"invoke",side_effect=absent):
            self.recovery(100,pending=2)
            self.assertEqual(len(set(calls)),5)
            self.recovery(200)
            self.assertEqual(len(set(calls)),7)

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
