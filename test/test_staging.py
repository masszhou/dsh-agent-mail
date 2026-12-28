"""Exercise the optional Linux deployment path without a model, daemon, keys or network."""
import base64
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "host"))
import lab
import staging


def encode(value):
    return json.dumps(value, separators=(",", ":")).encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


IMAGE = "9" * 64
FILES = [["app.js", 1, "b2s="], ["assets/example", 0, "AP8="]]
PACKAGE = encode(FILES)
START = "# GET /ready\nnode app.js"
VERIFY = "node check.js"
CERT = b"-----BEGIN CERTIFICATE-----\nfixture\n-----END CERTIFICATE-----\n"
READY = dict(status=302, bytes=2, response_sha256=digest(b"ok"))
OBSERVED = dict(status=200, bytes=4, response_sha256=digest(b"pass"))


class Engine:
    """A closed transport. Anything outside the expected calls fails the test."""
    def __init__(self, fault=None, fresh=True):
        self.fault, self.fresh = fault, fresh
        self.calls, self.ids, self.removed, self.checked = [], [], [], []
        self.responses = [READY]  # The initial readiness check is not a client request.
        self.builder = None

    def __call__(self, engine, args, stop, seconds, *, input_data=b"", limit=65536):
        if stop():
            raise staging.Uncertain()
        connection = None
        if args[0] == "--connection":
            connection, args = args[1], args[2:]
        self.calls.append((connection, args, input_data))
        if args[0] == "run":
            if self.fault == "invalid id" and len(self.ids) == 2:
                return 0, b"not-an-engine-id"
            cid = f"{len(self.ids)+1:064x}"
            self.ids.append(cid)
            if "--volume" in args:
                self.builder = cid
            return 0, cid.encode() + b"\n"
        if args[0] == "rm":
            self.removed.append(args[-1])
            if self.fault == "interrupted removal" and len(self.removed) == 1:
                raise OSError("interrupted")
            return int(self.fault == "failed removal" and len(self.removed) == 1), b""
        if args[:2] == ["container", "exists"]:
            self.checked.append(args[-1])
            return (0 if self.fault == "still present" and len(self.checked) == 1 else 1), b""
        if args[0] != "exec":
            raise AssertionError("Unexpected engine action")
        if args[-1] == staging.CLOSED:
            return 0, b"8080\n" if self.fault == "port open" else b"8443\n8080\n"
        if args[-1] == staging.UNPACK:
            return 0, b"wrong" if self.fault == "bad digest" else digest(input_data).encode()
        if args[-1] == "cat > /work/launch.sh":
            return 0, b""
        if args[1] == "--detach":
            return int(self.fault == "launch"), b""
        if args[-1] == staging.PROBE:
            if self.fault == "unready":
                return 1, b""
            if self.fault == "bad status":
                return 0, encode(dict(READY, status=404))
            if self.fault == "bad hash":
                return 0, encode(dict(READY, response_sha256="bad"))
            return 0, encode(READY)
        if args[-1] == "launch.log":
            return 0, b"startup failed"
        if args[-2:] == ["cat", "tls.crt"]:
            return 0, b"missing" if self.fault == "certificate" else CERT
        if args[-1] == "mkdir output && cat > tls.crt":
            return int(self.fault == "client setup"), b""
        if args[-2:] == ["cat", "observed"]:
            return int(self.fault == "unreadable observations"), b"".join(encode(r)+b"\n" for r in self.responses)
        if input_data == staging.PACK:
            return 0, PACKAGE
        if input_data.startswith(b"cd /work/output"):
            client = any(s.startswith("--env=BASE_URL=") for s in args)
            name = b"client.txt" if client or self.fault == "duplicate output" else b"builder.txt"
            return 0, name + b" " + base64.b64encode(b"fixture") + b"\n"
        if input_data == (VERIFY+"\n").encode():
            if self.fresh:
                self.responses.append(OBSERVED)
            return int(self.fault == "check failed"), b"test output\n"
        if input_data.startswith(b"mkdir project output;") or input_data == b"prepare release\n":
            return 0, b""
        raise AssertionError("Unexpected engine command")


class Packages(unittest.TestCase):
    def test_bad_packages_stop_before_any_container_allocation(self):
        self.assertEqual(staging.validate(PACKAGE), 2)
        names = ["/root", "..", "a/../b", "a/./b", "a//b", "a/.git/x", "a\\b", "unsafe\n",
                 "é"*128, "a/"*32+"file", "x"*254+"/"+"y"*254+"/abc"]
        bad = [b"invalid", b"[]", b"{}", b"\xff", encode([None]), encode([["x",0]]),
               encode([["x",True,""]]), encode([["x",2,""]]), encode([["x",0,"???"]]),
               encode([["x",0,True]]), encode([["x",0,""]]*5001)]
        for paths in [[p] for p in names] + [["a","a"], ["a","a/b"], ["a/b","a"]]:
            bad.append(encode([[p,0,""] for p in paths]))
        for n, raw in enumerate(bad):
            with self.subTest(case=n):
                invoke = Mock(side_effect=AssertionError("unexpected engine access"))
                stage = staging.Stage("fixture", IMAGE, 60, invoke, lambda: False, Mock(), {})
                code, _ = stage.deploy(START, lambda *_: (0, raw))
                self.assertEqual(code, 1)
                self.assertEqual(stage.names, [])
                invoke.assert_not_called()

    def test_package_limit_is_on_total_decoded_bytes(self):
        # Exercise the boundary without a large allocation on every unit run.
        with patch.object(staging.base64, "b64decode", return_value=range(16*1024*1024)):
            self.assertEqual(staging.validate(PACKAGE), 2)
            with self.assertRaises(ValueError):
                staging.validate(encode(FILES+[["extra",0,""]]))

    def test_deploy_action_only_exists_with_an_explicit_stage(self):
        schema, _ = lab.build_stage({}, "nonce")
        self.assertIn("deploy", schema["properties"]["action"]["enum"])
        self.assertNotIn("deploy", lab.build({}, "nonce")[0]["properties"]["action"]["enum"])
        with self.assertRaises(staging.Uncertain):
            lab.operate("fixture", {}, Mock(), lambda: False, Mock(), None, Mock(),
                        decide=Mock(return_value=dict(action="deploy", script=START, summary="Launch")))
        for name in ("--other", "bad alias", "system/path", "a"*64):
            with self.assertRaises(ValueError):
                staging.Stage("fixture", IMAGE, 60, Mock(), lambda: False, Mock(), {}, name)


class TransportScripts(unittest.TestCase):
    """Run the actual JavaScript against in-memory streams, without opening sockets."""
    def exercise(self, source, harness):
        setup = r"""
const assert = require('node:assert/strict')
const { EventEmitter } = require('node:events')
const source = require('node:fs').readFileSync(0, 'utf8')
function run(modules) {
  const output = []
  require('node:vm').runInNewContext(source, {
    require(name) {
      if (name === 'crypto') return require('node:crypto')
      assert(Object.hasOwn(modules, name))
      return modules[name]
    },
    console: {log: value => output.push(value)},
    process: {exit: code => {throw Error('exit ' + code)}, stdout:{write: value => output.push(value)},
              set exitCode(code) {throw Error('exit ' + code)}},
    setTimeout: fn => fn(), setInterval: () => 1,
  }, {timeout: 1000})
  return output
}
"""
        result = subprocess.run([shutil.which("node"), "-e", setup+harness], input=source.encode(),
                                capture_output=True, timeout=5, env={})
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", "replace"))

    def test_packer_never_reads_links_or_nonregular_files(self):
        body = staging.PACK.split(b"\n", 1)[1].rsplit(b"\nNODE", 1)[0].decode()
        self.exercise(body, r"""
let reads = 0
function pack(regular, nlink, size) {
  const fs = {
    readdirSync: () => ['app.js'],
    lstatSync: path => ({isDirectory: () => path === '/work/release',
                        isFile: () => regular, nlink, size, mode:0o755}),
    readFileSync() {
      reads++
      return Buffer.from('ok')
    }
  }
  return run({fs})
}
assert.deepEqual(JSON.parse(pack(true,1,2)[0]), [['app.js',1,'b2s=']])
assert.throws(() => pack(false,1,2), /exit 2/)
assert.throws(() => pack(true,2,2), /exit 2/)
assert.throws(() => pack(true,1,33554433), /exit 2/)
assert.equal(reads, 1)
""")

    def test_https_probe_checks_identity_status_and_response_bytes(self):
        self.exercise(staging.PROBE, r"""
function probe(authorized, statusCode) {
  const fs = {readFileSync: path => path === 0 ? '/ready' : 'fixture-cert'}
  const https = {get(options, read) {
    assert.equal(options.hostname, '127.0.0.1')
    assert.equal(options.port, 8443)
    assert.equal(options.ca, 'fixture-cert')
    assert.equal(options.path, '/ready')
    assert.notEqual(options.rejectUnauthorized, false)
    const res = Object.assign(new EventEmitter(), {socket:{authorized},statusCode,destroy() {}})
    read(res)
    res.emit('data', Buffer.from('o'))
    res.emit('data', Buffer.from('k'))
    res.emit('end')
    return new EventEmitter()
  }}
  return run({fs,https})
}
assert.throws(() => probe(false,200), /exit 1/)
assert.throws(() => probe(true,500), /exit 1/)
const result = probe(true,302)
assert.equal(result.length, 1)
assert.deepEqual(JSON.parse(result[0]), """ + encode(READY).decode() + ")")

    def test_gateway_witness_reports_only_bytes_status_and_digest(self):
        self.exercise(staging.GATEWAY, r"""
const entries = []
const fs = {
  readFileSync: name => name,
  appendFileSync(name, line) {assert.equal(name,'observed');entries.push(JSON.parse(line))}
}
let serve
const https = {createServer(options, handler) {
  serve = handler
  assert.equal(options.cert, 'tls.crt')
  assert.equal(options.key, 'tls.key')
  return {listen(port,host) {assert.equal(port,8443);assert.equal(host,'127.0.0.1')}}
}}
const http = {request(options, handler) {
  assert.equal(options.hostname,'127.0.0.1')
  assert.equal(options.port,8080)
  assert.equal(options.headers['x-forwarded-proto'],'https')
  const stream = Object.assign(new EventEmitter(), {statusCode:200,headers:{},pipe(){}})
  handler(stream)
  stream.emit('data',Buffer.from('pass'))
  stream.emit('end')
  return Object.assign(new EventEmitter(),{setTimeout(){}})
}}
run({fs,http,https,child_process:{execFileSync(){}}})
serve({url:'/sample',method:'GET',headers:{},pipe(){}},{writeHead(){}})
assert.deepEqual(entries, [""" + encode(OBSERVED).decode() + "])")

    def test_close_checks_both_ports_and_requires_connection_refused(self):
        self.exercise(staging.CLOSED, r"""
function check(mode) {
  const fs = {writeFileSync: name => assert.equal(name,'stop')}
  const net = {connect(port,host) {
    assert.equal(host,'127.0.0.1')
    return {
      setTimeout(){}, destroy(){},
      on(event, handler) {
        if (mode === 'open' && event === 'connect') handler()
        if (event === 'error') handler({code:mode})
      }
    }
  }}
  return run({fs,net})
}
assert.deepEqual(check('ECONNREFUSED'), [8080,8443])
assert.throws(() => check('open'), /exit 1/)
assert.throws(() => check('EHOSTUNREACH'), /exit 2/)
""")


class Deployment(unittest.TestCase):
    def run_job(self, fault=None, *, fresh=True, deliver=False):
        work = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        for name in ("project", "output"):
            (work/name).mkdir()
        self.work = work
        self.engine, self.progress, self.receipt = Engine(fault, fresh), [], {}
        self.record = Mock()
        decisions = Mock(side_effect=[dict(action=verb, script=script, summary="Checked")
                        for verb, script in (("run","prepare release"), ("deploy",START),
                                             ("verify",VERIFY), ("done",""))])
        operate = lab.operate

        def offline(*args, **kwargs):
            return operate(*args, **kwargs, decide=decisions)

        with patch.object(lab, "invoke", self.engine), patch.object(lab, "operate", offline), \
                patch.object(lab.os, "access", return_value=True), \
                patch.object(lab.subprocess, "Popen", side_effect=AssertionError("offline test only")):
            return lab.run("fixture", work, {"intent":"deliver" if deliver else "inspect"}, Mock(),
                           lambda: False, IMAGE, self.progress.append, deployment=self.receipt,
                           record=self.record, connection="test-engine")

    def assert_reclaimed(self):
        self.assertEqual(self.engine.removed, self.engine.ids[::-1])
        self.assertEqual(self.engine.checked, self.engine.removed)
        self.assertEqual(self.progress[-1], "LAB_REMOVED")
        self.assertEqual((self.work/"project").stat().st_mode & 0o777, 0o700)

    def test_builder_gateway_app_and_client_are_distinct_and_disposable(self):
        result = self.run_job()
        self.assertEqual((result["outcome"], result["commands"]), ("done", 3))
        self.assert_reclaimed()
        builder, gateway, app, client = self.engine.ids
        starts = [(alias,args) for alias,args,_ in self.engine.calls if args[0] == "run"]
        self.assertEqual([alias for alias,_ in starts], [None]+["test-engine"]*3)
        for i, (_, args) in enumerate(starts):
            self.assertIn(IMAGE, args)
            self.assertIn("--network=" + ("none" if i < 2 else "container:"+gateway), args)
            self.assertEqual("--volume" in args, i==0)
            self.assertTrue({"--read-only","--cap-drop=ALL","--pull=never","--user=65534:65534",
                             "--http-proxy=false","--security-opt=no-new-privileges"} <= set(args))
            self.assertFalse(any(s.startswith(("--publish","--privileged","--mount")) for s in args))
        calls = [(args,data) for _,args,data in self.engine.calls]
        self.assertIn((["exec","-i",app,"node","-e",staging.UNPACK], PACKAGE), calls)
        self.assertIn((["exec","-i",gateway,"node","-e",staging.PROBE], b"/ready"), calls)
        self.assertTrue(any(builder in args and data == staging.PACK for args,data in calls))
        self.assertTrue(any(app in args and data == START.encode() for args,data in calls))
        self.assertTrue(any(args[:3] == ["exec","--detach",app] and "PORT=8080" in args[-1] for args,_ in calls))
        self.assertTrue(any(client in args and data == CERT for args,data in calls))
        self.assertTrue(all(START not in args and VERIFY not in args and "tls.key" not in args for args,_ in calls))
        command, = [args for args,data in calls if data == (VERIFY+"\n").encode()]
        self.assertIn(client, command)
        self.assertIn("--env=BASE_URL=https://127.0.0.1:8443", command)
        self.assertIn("--env=NODE_EXTRA_CA_CERTS=/work/tls.crt", command)
        self.assertIn("--env=SSL_CERT_FILE=/work/tls.crt", command)
        self.assertEqual([call.args[0] for call in self.record.call_args_list], ["run","deploy","verify"])
        self.assertTrue(self.record.call_args.args[-1])
        self.assertEqual(self.receipt, dict(kind="podman", remote=True, image=IMAGE, bundle=digest(PACKAGE),
                         tls_verified=True, path="/ready", files=2, attempts=1, **READY, client_requests=1,
                         client_responses=[OBSERVED], ports_closed=True, removed=True, containers_removed=3))
        self.assertEqual(self.progress[-2:], ["STAGE_REMOVED","LAB_REMOVED"])

    def test_verification_needs_a_fresh_response_and_zero_exit(self):
        for fault, fresh in ((None,False), ("check failed",True)):
            with self.subTest(fault=fault):
                result = self.run_job(fault, fresh=fresh)
                self.assertEqual(result["outcome"], "blocked")
                self.assertFalse(self.record.call_args.args[-1])
                self.assertEqual(self.receipt["client_requests"], int(fresh))
                self.assert_reclaimed()

    def test_failures_during_provisioning_still_reclaim_every_known_id(self):
        for fault in ("invalid id","bad digest","launch","bad status","bad hash","certificate",
                      "client setup","unreadable observations"):
            with self.subTest(fault=fault):
                with self.assertRaises(staging.Uncertain):
                    self.run_job(fault)
                self.assert_reclaimed()
                self.assertIn("LAB_INCOMPLETE", self.progress)
                self.assertNotIn("not-an-engine-id", self.engine.removed)

    def test_unconfirmed_cleanup_overrides_done_and_still_attempts_all_removals(self):
        for fault in ("failed removal", "interrupted removal", "still present", "port open"):
            with self.subTest(fault=fault):
                with self.assertRaises(staging.Uncertain):
                    self.run_job(fault)
                self.assertEqual(self.engine.removed, self.engine.ids[::-1])
                self.assertEqual(self.progress[-1], "LAB_REMOVED")
                self.assertNotIn("STAGE_REMOVED", self.progress)
                self.assertFalse(self.receipt["removed"])
                self.assertNotIn("ports_closed", self.receipt)

    def test_failed_probe_can_redeploy_only_after_removal_and_attempts_are_bounded(self):
        engine = Engine("unready")
        stage = staging.Stage("fixture", IMAGE, 60, engine, lambda: False, Mock(), {})
        builder = Mock(return_value=(0, PACKAGE))
        self.assertNotEqual(stage.verify(VERIFY)[0], 0)
        code, message = stage.deploy(START, builder)
        self.assertEqual(code, 1)
        self.assertIn(b"startup failed", message)
        self.assertEqual(stage.evidence, {})
        self.assertNotEqual(stage.verify(VERIFY)[0], 0)
        first = engine.ids.copy()
        engine.fault = None
        self.assertEqual(stage.deploy("# GET /bad?query\nnode app.js", builder)[0], 0)
        self.assertEqual(stage.evidence["path"], "/")
        self.assertEqual(engine.removed, first[::-1])
        self.assertEqual(stage.deploy(START, builder)[0], 0)
        self.assertEqual(stage.deploy(START, builder)[0], 1)
        self.assertEqual(stage.attempts, 3)
        self.assertEqual(builder.call_count, 3)
        stage.stop = lambda: True
        stage.close()
        self.assertCountEqual(engine.removed, engine.ids)
        self.assertEqual(engine.checked, engine.removed)
        self.assertEqual(stage.names, [])
        self.assertNotEqual(stage.verify(VERIFY)[0], 0)

    def test_distinct_builder_and_client_artifacts_only(self):
        self.assertEqual(self.run_job(deliver=True)["outcome"], "done")
        self.assertEqual({p.name for p in (self.work/"output").iterdir()}, {"builder.txt","client.txt"})
        self.assert_reclaimed()
        self.assertEqual(self.run_job("duplicate output", deliver=True)["outcome"], "blocked")
        self.assert_reclaimed()


if __name__ == "__main__":
    unittest.main()
