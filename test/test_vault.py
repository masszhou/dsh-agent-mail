"""Synthetic-only tests. No account, password manager or user keychain access."""
import base64
import ctypes
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "host"))
import vault


VALUE = "mock+value-for-cli-tests/only"
REF = "op://Test Store/Example service/access"
CLI = r"""#!/bin/sh
case "$1" in
    args) shift; printf '<%s>' "$@" ;;
    present) [ -n "$PROBE_TOKEN" ] && [ -z "$UNRELATED_VARIABLE" ] && echo yes ;;
    absent) [ -z "$PROBE_TOKEN" ] && [ -z "$UNRELATED_VARIABLE" ] && echo yes ;;
    cwd) [ -f flag ] && echo project ;;
    echo) printf '%s' "$PROBE_TOKEN"; echo details >&2 ;;
    stderr) printf '%s' "$PROBE_TOKEN" >&2 ;;
    fail) echo "not ready" >&2; exit 23 ;;
    sleep) sleep 30 ;;
    large) yes abc ;;
    *) echo unknown ;;
esac
"""


class Vault(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.work = self.base / "task"
        self.work.mkdir(mode=0o700)
        self.project = self.work / "project"
        self.project.mkdir()
        (self.project / "flag").touch()
        self.cli = self.base / "sample cli"
        self.cli.write_text(CLI)
        self.cli.chmod(0o700)
        self.binding = dict(alias="sample", executable=str(self.cli), variable="PROBE_TOKEN",
                            source="once", reference="")
        self.allowed = True
        self.approvals = []
        self.calls = []
        self.reports = []

    def authorize(self, binding, args):
        self.approvals.append((binding, args))
        return self.allowed

    def once(self, alias):
        self.calls.append(alias)
        return VALUE

    def start(self, bindings=None):
        rows = [self.binding] if bindings is None else bindings
        self.broker = self.enterContext(vault.Broker(self.work, rows, self.authorize,
                                                    self.reports.append, self.once))
        return self.broker

    def client(self, *args, alias="sample", cwd=None):
        proc = subprocess.Popen([sys.executable, "-ISB", str(self.work / "mail_cli.py"),
                                 alias, *args], cwd=cwd or self.work,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        def finish():
            if proc.poll() is None:
                proc.kill()
            proc.communicate()
        self.addCleanup(finish)
        return proc

    def wait(self, proc):
        end = time.monotonic() + 8
        while proc.poll() is None:
            self.broker.poll()
            if time.monotonic() >= end:
                self.fail("Timed out waiting for fixture helper")
            time.sleep(.005)
        out, err = proc.communicate()
        return proc.returncode, out.decode(), err.decode()

    def call(self, *args, **kwargs):
        return self.wait(self.client(*args, **kwargs))

    def test_path_alias_uses_same_approval_preserves_arguments_and_exit(self):
        broker = self.start()
        folder = self.base / "bound tools"
        broker.install_commands(folder)
        self.assertEqual(list(folder.iterdir()),[folder/"sample"])
        script = (folder/"sample").read_text()
        self.assertNotIn(str(self.cli),script)
        self.assertNotIn(VALUE,script)
        def run(*args):
            return self.wait(subprocess.Popen(["sample",*args],cwd=self.project,
                env={"PATH":str(folder)},stdout=subprocess.PIPE,stderr=subprocess.PIPE))
        args = ["args","one two","$(false)","*",""]
        self.assertEqual(run(*args),(0,"<one two><$(false)><*><>",""))
        self.assertEqual(self.approvals[0][1],args)
        self.assertEqual(self.approvals[0][0]["cwd"],"project")
        self.assertEqual(run("fail")[0],23)
        self.allowed = False
        self.assertEqual(run("present")[0],125)
        self.assertEqual(len(self.calls),2)

    def test_validate_normalizes_links_and_rejects_mutable_program(self):
        link = self.base / "link"
        link.symlink_to(self.cli)
        data = vault.validate(dict(self.binding, executable=str(link)))
        self.assertEqual(data, self.binding)
        self.cli.chmod(0o777)
        with self.assertRaises(ValueError):
            vault.validate(self.binding)

    def test_rejects_invalid_host_bindings(self):
        variants = [dict(alias="UPPER"),dict(alias="../path"),dict(executable="sample"),
                    dict(source="paste"),dict(source="login"),dict(reference=REF),
                    dict(source="keychain", reference="other"),dict(value=VALUE)]
        variants += [dict(variable=x) for x in ("PATH","HOME","ZDOTDIR","HTTP_PROXY","BASH_ENV",
                                                "NODE_OPTIONS","DYLD_INSERT_LIBRARIES","x=y")]
        for v in variants:
            with self.subTest(v=v), self.assertRaises(ValueError):
                vault.validate(dict(self.binding, **v))
        with self.assertRaises(ValueError):
            self.start([self.binding, self.binding])
        with self.assertRaises(ValueError):
            self.start([dict(self.binding, executable=str(self.cli.rename(self.project / "cli")))])

    def test_empty_bindings_no_ipc(self):
        b = self.start([])
        b.poll()
        self.assertEqual(b.instructions, "")
        self.assertFalse((self.work / "mail_cli.py").exists())
        self.assertFalse((self.work / ".mail-cli").exists())

    def test_package_credentials_are_usable_without_allowing_startup_hooks(self):
        for variable in ("NODE_AUTH_TOKEN","NPM_TOKEN","GIT_TOKEN","DENO_AUTH_TOKENS"):
            self.assertEqual(vault.validate(dict(self.binding,variable=variable))["variable"],variable)
        for variable in ("NODE_PATH","NPM_CONFIG_SCRIPT_SHELL","GIT_ASKPASS","GIT_SSH_COMMAND"):
            with self.assertRaises(ValueError):
                vault.validate(dict(self.binding,variable=variable))

    def test_op_reference_requires_complete_field(self):
        for ref in (REF, "op://Examples/demo/section/field"):
            row = vault.validate(dict(self.binding, source="op", reference=ref))
            self.assertEqual(row["reference"], ref)
        for ref in ("", "file:///tmp/x", "op://a/b", "op://a/../b", "op://a//c",
                    "op://a/b/c?attribute=otp", "op://a/b/c#d", "op://a/b/c%2fother"):
            with self.subTest(ref=ref), self.assertRaises(ValueError):
                vault.validate(dict(self.binding, source="op", reference=ref))

    def test_op_authorization_before_read_and_without_reference_disclosure(self):
        self.binding.update(source="op", reference=REF)
        b = self.start()
        self.assertNotIn(REF, b.instructions)
        with patch.object(vault, "_read_op", return_value=VALUE) as provider:
            self.allowed = False
            self.assertIn("DENIED", self.call("present")[2])
            provider.assert_not_called()
            self.allowed = True
            self.assertEqual(self.call("present"), (0, "yes\n", ""))
            provider.assert_called_once_with(REF, b.stop)
        self.assertEqual(self.calls, [])
        self.assertNotIn(REF, repr(self.reports))

    def test_explicit_one_field_check_exposes_only_boolean(self):
        with patch.object(vault,"_read_op",return_value=VALUE) as provider, \
                patch.object(sys,"stdout") as out, patch.object(sys,"stderr") as err:
            self.assertIs(vault.check_op(REF),True)
            self.assertIs(vault.check_op(REF,VALUE),True)
            self.assertIs(vault.check_op(REF,"different"),False)
            provider.return_value = "示例"
            self.assertIs(vault.check_op(REF,"示例"),True)
            provider.return_value = ""
            self.assertIs(vault.check_op(REF),False)
            provider.side_effect = vault.Unavailable("sensitive diagnostic")
            self.assertIs(vault.check_op(REF),False)
            self.assertEqual(len(provider.call_args_list),6)
            self.assertTrue(all(call.args[0]==REF for call in provider.call_args_list))
            out.write.assert_not_called()
            err.write.assert_not_called()

    def test_invalid_probe_never_invokes_provider(self):
        with patch.object(vault,"_read_op") as provider:
            for ref in (None, {}, "", "op://test/item", REF+"?value=wrong", REF+"\n"):
                self.assertIs(vault.check_op(ref),False)
            for marker in (True, "", "line\nbreak", "a"*(vault.MAX_TOKEN+1)):
                self.assertIs(vault.check_op(REF,marker),False)
            provider.assert_not_called()

    def test_op_timeout_fails_without_executing_cli_or_copying_diagnostics(self):
        self.binding.update(source="op", reference=REF)
        self.start()
        with patch.object(vault.shutil, "which", return_value=str(self.cli)), \
                patch.object(vault, "_run", side_effect=vault.Unavailable("TIMEOUT_UNKNOWN")) as invoke:
            self.assertIn("AUTH_REQUIRED", self.call("present")[2])
            self.assertEqual(invoke.call_count, 1)
            argv, env, _, timeout, _ = invoke.call_args.args
            self.assertEqual(argv, [str(self.cli), "read", "--no-newline", REF])
            self.assertNotIn("PROBE_TOKEN", env)
            self.assertEqual(timeout, vault.OP_TIMEOUT)

    def test_synthetic_provider_returns_one_field_and_diagnostics_stay_private(self):
        stub = self.base/"provider-stub"
        stub.write_text(f"""#!/bin/sh
[ "$#" = 3 ] && [ "$1" = read ] && [ "$2" = --no-newline ] && [ "$3" = '{REF}' ] || exit 5
echo 'private diagnostics' >&2
printf '%s' '{VALUE}'
""")
        stub.chmod(0o700)
        self.binding.update(source="op", reference=REF)
        self.start()
        with patch.object(vault.shutil,"which",return_value=str(stub)):
            self.assertEqual(self.call("present"),(0,"yes\n",""))
            self.assertIn("withheld",self.call("echo")[2])
            stub.write_text("#!/bin/sh\necho 'private diagnostics' >&2\nexit 1\n")
            self.assertEqual(self.call("present"),(125,"","Host CLI: AUTH_REQUIRED\n"))
        self.assertNotIn(REF,repr(self.reports))
        self.assertNotIn(VALUE,repr(self.reports))

    def test_keychain_bridge_uses_random_id_and_stdin_only(self):
        with patch.object(sys, "platform", "darwin"), \
                patch.object(vault.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, stdout=b"")) as run:
            entry = vault.save(VALUE)
            self.assertRegex(entry, r"^[a-f0-9]{32}$")
            self.assertNotIn(VALUE, repr(run.call_args.args))
            self.assertNotIn(VALUE, repr(run.call_args.kwargs["env"]))
            self.assertEqual(json.loads(run.call_args.kwargs["input"]), ["save", entry, VALUE])
            vault.forget(entry)
            self.assertEqual(json.loads(run.call_args.kwargs["input"]), ["forget", entry, ""])
            with self.assertRaises(ValueError):
                vault.forget("../item")
            self.assertEqual(run.call_count, 2)

    def test_keychain_failure_fails_closed(self):
        self.binding.update(source="keychain", reference="a"*32)
        self.start()
        with patch.object(vault, "_keychain_request",
                          side_effect=vault.Unavailable("KEYCHAIN_UNAVAILABLE")) as provider:
            result = self.call("present")
            self.assertEqual(result[0], 125)
            self.assertIn("KEYCHAIN_UNAVAILABLE", result[2])
            provider.assert_called_once_with("read", "a"*32)
        self.assertEqual(self.calls, [])

    def test_keychain_uses_exact_service_and_account_for_every_operation(self):
        # All framework entry points are replaced before the bridge runs.
        class Pointer(ctypes.c_void_p):
            @classmethod
            def in_dll(cls, lib, name):
                return Mock(value=name)
        sec, cf = Mock(), Mock()
        sec.SecItemAdd.return_value = sec.SecItemDelete.return_value = 0
        def find(query, result):
            result._obj.value = 1
            return 0
        sec.SecItemCopyMatching.side_effect = find
        cf.CFStringCreateWithCString.side_effect = lambda _, data, enc: data
        cf.CFDataCreate.side_effect = lambda _, data, n: data[:n]
        cf.CFDataGetLength.return_value = len(VALUE)
        entry = "a"*32
        with patch.object(ctypes,"CDLL",side_effect=[sec,cf]*3), \
                patch.object(ctypes,"c_void_p",Pointer), \
                patch.object(ctypes,"string_at",return_value=VALUE.encode()), \
                patch.object(sys,"stdout") as output:
            for action in ("save","read","forget"):
                cf.CFDictionarySetValue.reset_mock()
                vault._keychain(action,entry,VALUE if action=="save" else "")
                fields = {k:v for (_,k,v),_ in cf.CFDictionarySetValue.call_args_list}
                expected = dict(kSecClass="kSecClassGenericPassword",
                                kSecAttrAccount=entry.encode(),kSecAttrService=vault.SERVICE.encode())
                if action=="save":
                    expected.update(kSecValueData=VALUE.encode())
                if action=="read":
                    expected.update(kSecReturnData="kCFBooleanTrue")
                self.assertEqual(fields,expected)
            output.buffer.write.assert_called_once_with(VALUE.encode())
        sec.SecItemAdd.assert_called_once()
        sec.SecItemCopyMatching.assert_called_once()
        sec.SecItemDelete.assert_called_once()

    def test_approved_calls_with_stdin_only_and_no_unrelated_env(self):
        b = self.start()
        self.assertNotIn(str(self.cli), b.instructions)
        self.assertNotIn(self.binding["variable"], b.instructions)
        with patch.dict(os.environ, {"UNRELATED_VARIABLE":"SHOULD_NOT_PASS"}), \
                patch.object(vault, "_run", wraps=vault._run) as run:
            self.assertEqual(self.call("present"), (0, "yes\n", ""))
            argv, env = run.call_args.args[:2]
            self.assertNotIn(VALUE, repr([argv,env]))
            self.assertNotIn("PROBE_TOKEN", env)
            self.assertEqual(VALUE.encode(), run.call_args.kwargs["stdin"])
            self.assertNotEqual(env["HOME"], str(Path.home()))
        self.assertEqual(self.calls, ["sample"])
        self.assertEqual(self.approvals[0], (dict(self.binding,cwd="."), ["present"]))
        record = self.reports[0]
        self.assertEqual((record["alias"],record["exit"],record["result"]), ("sample",0,"OK"))
        self.assertRegex(record["argv_sha256"], r"^[0-9a-f]{64}$")
        self.assertRegex(record["output_sha256"], r"^[0-9a-f]{64}$")

    def test_login_mode_only_when_host_selected(self):
        self.binding.update(source="login",variable="")
        self.start()
        with patch.dict(os.environ, {"UNRELATED_VARIABLE":"SHOULD_NOT_PASS"}), \
                patch.object(vault, "_run", wraps=vault._run) as run:
            self.assertEqual(self.call("absent"), (0, "yes\n", ""))
            self.assertEqual(run.call_args.args[1]["HOME"],str(Path.home()))
        self.assertEqual(self.calls, [])

    def test_existing_login_cannot_bind_vault_reader_as_arbitrary_cli(self):
        manager = self.base / "fixture-vault-reader"
        manager.symlink_to(self.cli)
        with patch.object(vault.shutil,"which",return_value=str(self.cli)):
            with self.assertRaisesRegex(ValueError, "CREDENTIAL_MANAGER"):
                vault.validate(dict(self.binding, executable=str(manager),
                                    variable="", source="login"))
        unrelated = self.cli.rename(self.base/"op")
        # A name alone is not evidence that the file is a credential manager.
        self.assertEqual(vault.validate(dict(self.binding, executable=str(unrelated),
                                            variable="", source="login"))["source"],"login")

    def test_invalid_alias_or_explicit_denial_cannot_release_secret(self):
        self.start()
        self.assertIn("BAD_REQUEST", self.call("present",alias="other")[2])
        self.assertEqual(self.approvals, [])
        for value in (False, None, "true", 1):
            self.allowed = value
            self.assertIn("DENIED", self.call("present")[2])
        self.assertEqual(self.calls, [])
        self.assertEqual([x["result"] for x in self.reports],["DENIED"]*4)

    def test_once_token_absent(self):
        b = self.start()
        b.once = None
        self.assertIn("AUTH_REQUIRED", self.call("present")[2])

    def test_args_are_literal_and_exit_is_honest(self):
        self.start()
        self.assertEqual(self.call("args","two words","$(echo no)","; true"),
                         (0,"<two words><$(echo no)><; true>",""))
        self.assertEqual(self.call("fail"),(23,"","not ready\n"))
        self.assertEqual(self.reports[-1]["exit"],23)
        self.assertEqual(self.reports[-1]["result"],"CLI_FAILED")

    def test_echo_not_delivered_or_persisted(self):
        self.start()
        for case in ("echo","stderr"):
            code, out, err = self.call(case)
            self.assertEqual(code,0)
            self.assertEqual(out,"")
            self.assertIn("withheld",err)
        self.assertFalse(list((self.work/".mail-cli").iterdir()))
        self.assertNotIn(VALUE,repr(self.reports))
        for file in self.work.rglob("*"):
            if file.is_file():
                self.assertNotIn(VALUE.encode(),file.read_bytes())

    def test_masking_and_account_output(self):
        for raw in (VALUE, base64.b64encode(VALUE.encode()).decode(), "Bearer "+VALUE,
                    VALUE[:9]+"\n"+VALUE[9:], VALUE.encode().hex().upper(),
                    "api_key = short", "abcDEF"*10, '{"access_token":"sensitive"}',
                    "op://Test/example/token"):
            out, err = vault._safe(raw.encode(), b"", VALUE)
            self.assertIn("withheld",err)
            self.assertFalse(out)
        public = b"-"*72+b"\nhttps://testing-worker-78b41230122ab5.example.invalid\n"
        self.assertEqual(vault._safe(public, b"",None),(public.decode(),""))

    def test_timeout_and_output_limit_not_misreported_as_clean_exit(self):
        self.start()
        with patch.object(vault,"CLI_TIMEOUT",.2):
            self.assertIn("TIMEOUT_UNKNOWN", self.call("sleep")[2])
        with patch.object(vault,"LIMIT",1024):
            self.assertIn("OUTPUT_LIMIT_UNKNOWN", self.call("large")[2])
        self.assertTrue(all(x["exit"] is None for x in self.reports))

    def test_shutdown_delivers_cancellation_to_waiting_helper(self):
        with vault.Broker(self.work,[self.binding],self.authorize,self.reports.append,
                          self.once) as broker:
            proc = self.client("sleep")
            end = time.monotonic()+3
            while broker.pending is None:
                broker.poll()
                self.assertLess(time.monotonic(),end)
                time.sleep(.005)
        out, err = proc.communicate(timeout=3)
        self.assertEqual((proc.returncode,out),(125,b""))
        self.assertIn(b"CANCELLED",err)
        self.assertIsNone(self.reports[0]["exit"])

    def test_disconnected_helper_cannot_start_after_delayed_approval(self):
        broker = self.start()
        proc = self.client("present")
        def disconnected(binding, args):
            proc.terminate()
            proc.wait(timeout=2)
            return True
        broker.authorize = disconnected
        with patch.object(vault, "_run") as invoke:
            end = time.monotonic()+3
            while not self.reports:
                broker.poll()
                self.assertLess(time.monotonic(),end)
                time.sleep(.005)
            invoke.assert_not_called()
        self.assertEqual(self.reports[0]["result"],"CANCELLED")
        self.assertFalse(self.calls)

    def test_scoped_relative_working_directory(self):
        self.start()
        self.assertEqual(self.call("cwd",cwd=self.project),(0,"project\n",""))
        self.assertEqual(self.approvals[0][0]["cwd"],"project")
        (self.work/"link").symlink_to(self.base)
        for cwd in ("/","../","link","a/../project","./project"):
            with self.subTest(cwd=cwd), self.assertRaises((ValueError,OSError)):
                vault._directory(self.broker.root_fd,cwd)

    def test_external_change_during_review_cannot_replace_the_chosen_folder(self):
        b = self.start()
        def approve(binding, args):
            self.project.rename(self.work/"previous")
            self.project.mkdir()
            return True
        b.authorize = approve
        self.assertEqual(self.call("cwd",cwd=self.project),(0,"project\n",""))

    def test_reply_must_be_named_pipe_with_single_link(self):
        self.start()
        q = self.work/".mail-cli"
        for kind in ("file","link","fifo-link"):
            key = hashlib.sha256(kind.encode()).hexdigest()[:32]
            reply = q/(key+".pipe")
            if kind == "file":
                reply.write_text("unchanged")
            elif kind == "link":
                reply.symlink_to(self.cli)
            else:
                os.mkfifo(reply,0o600)
                os.link(reply,q/"duplicate")
            req = q/(key+".req")
            req.write_text(json.dumps(dict(cwd=".",alias="sample",args=["present"])))
            req.chmod(0o600)
            self.broker.poll()
            self.assertFalse(req.exists())
            self.assertEqual(self.cli.read_text(),CLI)
            if kind == "file":
                self.assertEqual(reply.read_text(),"unchanged")
        self.assertEqual(self.approvals,[])
        self.assertEqual(self.calls,[])

    def test_request_cannot_be_a_link(self):
        b = self.start()
        q = self.work/".mail-cli"
        target = self.base/"other.json"
        target.write_text(json.dumps(dict(cwd=".",alias="sample",args=["present"])))
        target.chmod(0o600)
        for kind in ("soft","hard"):
            request = q/(kind+".req")
            if kind=="soft":
                request.symlink_to(target)
            else:
                os.link(target,request)
            with self.assertRaises((OSError,ValueError)):
                b._read(request.name)
        self.assertEqual(self.approvals,[])

    def test_replacement_executable_is_rejected(self):
        b = self.start()
        def approve(binding, args):
            self.cli.rename(self.base/"old")
            self.cli.write_text(CLI)
            self.cli.chmod(0o700)
            return True
        b.authorize = approve
        self.assertIn("CLI_CHANGED",self.call("present")[2])
        self.assertFalse(self.calls)

    def test_reentrant_heartbeat_during_approval_is_safe(self):
        b = self.start()
        def approve(binding, args):
            self.assertTrue(b.reviewing)
            b.poll()
            return True
        b.authorize = approve
        self.assertEqual(self.call("present"),(0,"yes\n",""))
        self.assertEqual(len(self.reports),1)

    def test_concurrent_commands_keep_responses_separate(self):
        self.start()
        calls = [self.client("args",str(k)) for k in range(3)]
        for k,proc in enumerate(calls):
            self.assertEqual(self.wait(proc),(0,f"<{k}>",""))
        self.assertEqual(len(self.reports),3)
        self.assertEqual(len({r["argv_sha256"] for r in self.reports}),3)

    @unittest.skipUnless(shutil.which("node",path=vault.PATH),"Node unavailable")
    def test_node_script_supports_new_cli_without_provider_code(self):
        cli = self.base/"fixture.mjs"
        cli.write_text("process.stdout.write(process.env.PROBE_TOKEN ? process.argv[2] : 'missing')")
        cli.chmod(0o600)
        self.binding.update(executable=str(cli))
        self.start()
        self.assertEqual(self.call("verified"),(0,"verified",""))
