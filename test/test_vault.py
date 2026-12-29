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
    rejected) echo launched >>calls; echo 'password authentication failed for user' >&2; exit 9 ;;
    anonymous) echo 'HTTP 401 Unauthorized' >&2; exit 9 ;;
    fail) echo "not ready" >&2; exit 23 ;;
    streams) echo ran >>calls; printf 'sample output'; printf 'diagnostic\n' >&2; exit "$2" ;;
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
        self.enterContext(patch.dict(os.environ, {"HOME":str(self.base)}))
        self.bin = self.base/"synthetic-bin"
        self.bin.mkdir()
        self.default_op = self.bin/"op"
        self.default_op.write_text("#!/bin/sh\nexit 70\n")
        self.default_op.chmod(0o700)
        self.enterContext(patch.object(vault,"PATH",str(self.bin)+":"+vault.PATH))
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
        return proc.returncode, (out or b"").decode(), (err or b"").decode()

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

    def test_cli_early_reader_exit_does_not_replace_tool_failure_or_replay(self):
        broker = self.start()
        folder = self.base / "commands"
        broker.install_commands(folder)
        cases = [
            ("merged", 1, 1), ("merged", 0, 125),
            ("stdout", 23, 23), ("stdout", 0, 125),
            ("stderr", 1, 1), ("stderr", 0, 125),
            ("intact", 0, 0), ("intact", 120, 120),
        ]
        reader, writer = os.pipe()
        os.close(reader)
        self.addCleanup(os.close, writer)
        for n, (stream, tool_exit, expected) in enumerate(cases, 1):
            with self.subTest(stream=stream, exit=tool_exit):
                # "merged" is the alias side of 'tool 2>&1 | consumer'.
                out_fd = writer if stream in ("stdout","merged") else subprocess.PIPE
                err_fd = writer if stream=="stderr" else subprocess.PIPE
                with subprocess.Popen([folder / "sample", "streams", str(tool_exit)],
                        cwd=self.work, stdout=out_fd,
                        stderr=subprocess.STDOUT if stream=="merged" else err_fd) as proc:
                    code, out, err = self.wait(proc)
                self.assertEqual(code, expected)
                self.assertEqual(self.reports[-1]["exit"], tool_exit)
                self.assertEqual(len(self.reports), n)
                self.assertEqual((self.work/"calls").read_text().splitlines(), ["ran"]*n)
                self.assertNotIn(VALUE, out + err + str(self.reports))
                if stream=="stdout":
                    self.assertIn("diagnostic\n", err)
                    self.assertIn("OUTPUT_DELIVERY_FAILED", err)
                    self.assertIn("tool exit " + str(tool_exit), err)
                    self.assertNotIn("BrokenPipeError", err)
                elif stream=="intact":
                    self.assertEqual((out,err), ("sample output","diagnostic\n"))
                elif stream=="stderr":
                    self.assertEqual(out,"sample output")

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

    def private_entry(self):
        config=self.base/".config/dsh-agent-mail/op.json"
        config.parent.mkdir(parents=True,mode=0o700)
        wrapper=self.base/"private tools"/"field reader"
        wrapper.parent.mkdir(mode=0o700)
        wrapper.write_text(f"""#!/bin/sh
[ "$#" = 3 ] && [ "$1" = read ] && [ "$2" = --no-newline ] && [ "$3" = '{REF}' ] || exit 6
[ -z "$UNRELATED_VARIABLE" ] && [ -z "$OP_SERVICE_ACCOUNT_TOKEN" ] || exit 7
printf '%s' '{VALUE}'
""")
        wrapper.chmod(0o700)
        config.write_text(json.dumps({"executable":str(wrapper)}))
        config.chmod(0o600)
        return config,wrapper

    def test_private_entry_takes_precedence_for_check_and_approved_field_read(self):
        _,wrapper=self.private_entry()
        self.binding.update(source="op",reference=REF)
        broker=self.start()
        self.assertNotIn(str(wrapper),broker.instructions)
        with patch.dict(os.environ,{"UNRELATED_VARIABLE":"private","OP_SERVICE_ACCOUNT_TOKEN":"never passed"}), \
                patch.object(vault,"_run",wraps=vault._run) as invoke:
            self.allowed=False
            self.assertIn("DENIED",self.call("present")[2])
            invoke.assert_not_called()
            self.assertTrue(vault.check_op(REF,VALUE))
            self.allowed=True
            self.assertEqual(self.call("present"),(0,"yes\n",""))
            self.assertEqual(invoke.call_count,3)
            for attempt in invoke.call_args_list[:2]:
                self.assertEqual(attempt.args[0],[str(wrapper),"read","--no-newline",REF])
        for secret in (VALUE,REF,str(wrapper)):
            self.assertNotIn(secret,repr(self.reports))

    def test_explicit_override_rejects_bad_config_and_never_uses_default(self):
        config,wrapper=self.private_entry()
        valid=config.read_text()
        self.default_op.write_text(f"#!/bin/sh\nprintf '%s' '{VALUE}'\n")
        with patch.object(vault,"_run",side_effect=AssertionError("unexpected execution")):
            for invalid in ("", "broken", "{}", "[]", "null", '{"executable":"relative"}',
                            '{"executable":1}', '{"executable":"/a","executable":"/b"}',
                            json.dumps({"executable":str(wrapper),"extra":VALUE}), "x"*8193):
                config.write_text(invalid)
                self.assertFalse(vault.check_op(REF))
            config.write_text(valid)
            config.chmod(0o644)
            self.assertFalse(vault.check_op(REF))
            config.chmod(0o600)
            real=config.rename(config.with_suffix(".source"))
            config.symlink_to(real)
            self.assertFalse(vault.check_op(REF))
            config.unlink()
            config.symlink_to(config.with_suffix(".missing"))
            self.assertFalse(vault.check_op(REF))
            config.unlink()
            os.mkfifo(config,0o600)
            self.assertFalse(vault.check_op(REF))
            config.unlink()
        self.assertTrue(vault.check_op(REF,VALUE))

    def test_missing_unsafe_or_redirected_launcher_cannot_fall_back(self):
        _,wrapper=self.private_entry()
        self.default_op.write_text(f"#!/bin/sh\nprintf '%s' '{VALUE}'\n")
        with patch.object(vault,"_run",side_effect=AssertionError("unexpected execution")):
            for mode in (0o777,0o755,0o711,0o600,0o4700):
                wrapper.chmod(mode)
                self.assertFalse(vault.check_op(REF))
            wrapper.chmod(0o700)
            wrapper.parent.chmod(0o770)
            self.assertFalse(vault.check_op(REF))
            wrapper.parent.chmod(0o700)
            other=wrapper.rename(wrapper.with_suffix(".moved"))
            self.assertFalse(vault.check_op(REF))
            wrapper.symlink_to(other)
            self.assertFalse(vault.check_op(REF))
            wrapper.unlink()
            os.link(other,wrapper)
            self.assertFalse(vault.check_op(REF))

    def test_wrapper_failure_does_not_expose_diagnostic_or_run_any_other_cli(self):
        _,wrapper=self.private_entry()
        self.binding.update(source="op",reference=REF)
        broker=self.start()
        wrapper.write_text(f"#!/bin/sh\nprintf '%s' '{VALUE} {REF}' >&2\nexit 127\n")
        broker.recover=Mock(return_value=False)
        with patch.object(vault,"_run",wraps=vault._run) as invoke:
            self.assertEqual(self.call("present"),(125,"","Host CLI: DENIED\n"))
            self.assertEqual(invoke.call_count,1)
            broker.recover.assert_called_once_with("sample","OP_CLI")
        for secret in (VALUE,REF,str(wrapper)):
            self.assertNotIn(secret,repr(self.reports))

    def test_vault_readers_are_not_bindable_under_any_credential_source(self):
        _,wrapper=self.private_entry()
        alias=self.base/"another-name"
        alias.symlink_to(wrapper)
        for path in (self.default_op,wrapper,alias):
            for source,ref in [("login",""),("once",""),("op",REF),("keychain","a"*32)]:
                row=dict(self.binding,executable=str(path),source=source,reference=ref)
                if source=="login":
                    row["variable"]=""
                with self.subTest(path=path,source=source), self.assertRaisesRegex(vault.Unavailable,"CREDENTIAL_MANAGER"):
                    vault.validate(row)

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

    def test_op_hints_are_private_and_not_taken_from_cli_http_status(self):
        self.binding.update(source="op", reference=REF)
        broker=self.start()
        broker.recover=Mock(return_value=False)
        with patch.object(vault.shutil,"which",return_value=str(self.cli)):
            for raw,diagnostic,hint in [
                (b"","vault is locked","OP_UNLOCK"),
                (b"","keychain locked","OP_ACCOUNT"),
                (b"","invalid service account token","OP_ACCOUNT"),
                (b"","field not found","OP_FIELD"),
                (b"","unrelated failure","OP_UNAVAILABLE"),
                (b"\n","","OP_FIELD")]:
                with patch.object(vault,"_run",return_value=(int(bool(diagnostic)),raw,
                                 (diagnostic+" "+VALUE+" "+REF).encode())) as op:
                    self.assertEqual(self.call("present"),(125,"","Host CLI: DENIED\n"))
                    broker.recover.assert_called_with("sample",hint)
                    self.assertEqual(op.call_count,1)
                    self.assertNotIn(VALUE,repr(self.reports))
                    self.assertNotIn(REF,repr(self.reports))
        with patch.object(vault.shutil,"which",return_value=None):
            self.assertEqual(self.call("present")[0],125)
            broker.recover.assert_called_with("sample","OP_CLI")
        broker.recover.reset_mock()
        with patch.object(vault,"_read_op",return_value=VALUE):
            self.assertEqual(self.call("anonymous"),(9,"","HTTP 401 Unauthorized\n"))
            broker.recover.assert_not_called()

    def test_timeout_before_open_does_not_expose_a_secret_or_require_a_command(self):
        with patch.object(vault, "_op_program", return_value=str(self.cli)), \
                patch.object(vault, "_run", side_effect=vault.Unavailable("TIMEOUT_UNKNOWN")):
            self.assertEqual(vault.probe_field(REF, lambda: False), "OP_TIMEOUT")

    def test_reader_exited_during_field_review_never_starts_cli(self):
        self.binding.update(source="op", reference=REF)
        broker=self.start()
        proc=self.client("present")
        def fixed(alias,hint):
            proc.terminate()
            proc.wait(timeout=2)
            return True
        broker.recover=fixed
        with patch.object(vault, "_read_op", side_effect=vault.CredentialIssue("OP_TIMEOUT")), \
                patch.object(vault, "_run") as invoke:
            end=time.monotonic()+3
            while not self.reports:
                broker.poll()
                self.assertLess(time.monotonic(),end)
                time.sleep(.005)
            invoke.assert_not_called()
        self.assertEqual(self.reports[0]["result"],"CANCELLED")
        self.assertTrue(self.reports[0]["client_lost_before_start"])

    def test_field_fix_retries_only_read_and_preserves_approved_directory(self):
        self.binding.update(source="op",reference=REF)
        broker=self.start()
        def fixed(alias,hint):
            self.assertTrue(broker.reviewing)
            self.assertEqual((alias,hint),("sample","OP_FIELD"))
            self.project.rename(self.work/"previous")
            self.project.mkdir()
            return True
        broker.recover=fixed
        with patch.object(vault,"_read_op",side_effect=[vault.CredentialIssue("OP_FIELD"),VALUE]) as read, \
                patch.object(vault,"_run",wraps=vault._run) as invoke:
            self.assertEqual(self.call("cwd",cwd=self.project),(0,"project\n",""))
            self.assertEqual(read.call_count,2)
            self.assertTrue(all(call.args[0]==REF for call in read.call_args_list))
            self.assertEqual(invoke.call_count,1)
        self.assertEqual(len(self.approvals),1)
        self.assertEqual(len(self.reports),1)
        self.assertEqual(self.reports[0]["result"],"OK")

    def test_explicit_rejection_never_replays_even_after_user_update(self):
        self.binding.update(source="op",reference=REF)
        broker=self.start()
        broker.recover=Mock(return_value=True)
        with patch.object(vault,"_read_op",return_value=VALUE) as read:
            code,_,err=self.call("rejected")
        self.assertEqual(code,9)
        self.assertIn("Verify effects",err)
        self.assertEqual((self.work/"calls").read_text(),"launched\n")
        self.assertEqual(read.call_count,1)
        broker.recover.assert_called_once_with("sample","OP_REJECTED")
        self.assertEqual(self.reports[0]["result"],"CLI_FAILED")

    def test_window_expires_during_field_read_before_cli_start(self):
        self.binding.update(source="op",reference=REF)
        broker=self.start()
        broker.expires=time.time()+60
        def read(reference,stop):
            # Move only the observed wall clock, not the monotonic helper budget.
            clock.return_value=broker.expires+1
            return VALUE
        with patch.object(vault.time,"time",return_value=time.time()) as clock, \
                patch.object(vault,"_read_op",side_effect=read),patch.object(vault,"_run") as invoke:
            self.assertEqual(self.call("present"),(125,"","Host CLI: WINDOW_EXPIRED\n"))
            invoke.assert_not_called()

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
