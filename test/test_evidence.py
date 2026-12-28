"""Offline execution-report checks with synthetic sandbox output and a temporary mailbox."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "host"))
import evidence
import grants
import lab
import plans
import router


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


class Fixture(unittest.TestCase):
    def setUp(self):
        self.job = str(uuid4())
        self.config = dict(target="test-worker", brief="Private testing guidance", image="1"*64,
                           repository="/srv/fixture/hidden.git", connection="fixture-engine")
        self.files = {"src/users/sample.md": b"private source contents", "data.csv": b"1,2,3\n"}
        self.details = dict(target=self.config["target"], grant="a"*64, snapshot=grants.fingerprint(self.files),
                            commands=1, trace="c"*64, cleanup="removed", summary="Private worker prose")

    def recorder(self, files=None, meta=None):
        return evidence.Evidence(self.job, self.config, self.details["grant"],
                                 self.files if files is None else files, meta, self.details["snapshot"])

    def report(self):
        log = self.recorder()
        log.record("verify", "test -s data.csv && echo ok", 0, "ok\n", True)
        return log.build(self.details)


class ExecutionEvidence(Fixture):
    def test_explicit_observations_can_survive_private_logs_without_exposing_other_lines(self):
        self.config.update(runtime="host-cli")
        log = self.recorder()
        line = 'OBSERVE {"check":"anonymous-request","expected":401,"actual":403}'
        raw = "\n".join(["private path /tmp/example", "OBSERVE not-json",line,
                         'OBSERVE {"check":"private","expected":true,"actual":true,"extra":1}',
                         'OBSERVE {"check":"token","expected":true,"actual":true}',
                         'OBSERVE {"check":"name","expected":false,"actual":"/tmp/path"}'])
        log.record("run","node inspect.js",1,raw,False)
        log.record("run","printenv",1,raw,False)
        a,b = log.build(dict(self.details,commands=2))["steps"]
        self.assert_view(a,"output","redacted")
        self.assertEqual(a["output"],line)
        self.assertEqual(a["output_sha256"],sha(raw.encode()))
        self.assert_view(b,"output","withheld")

    def assert_view(self, step, field, view):
        self.assertEqual(step[field+"_view"], view)
        if view == "withheld":
            self.assertNotIn(field, step)
            self.assertNotIn(field+"_display_sha256", step)
        else:
            digest = sha(step[field].encode("utf-8"))
            self.assertEqual(step[field+"_display_sha256"], digest)
            self.assertEqual(digest == step[field+"_sha256"], view == "exact")

    def test_lab_audit_and_restored_report_match_even_above_receipt_size(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()/"mail"
        router.init(root)
        log = self.recorder()
        actions = [dict(action="run", script="echo checking", summary="Checking files") for _ in range(5)]
        actions.extend([dict(action="verify", script="test -s data.csv && echo passed", summary="Checked"),
                        dict(action="done", script="", summary="The sample passed")])
        run = Mock(side_effect=[(0,b"waiting\n"*700)]*5 + [(0,b"passed\n")])
        audit = Mock()
        result = lab.operate("/fixture", dict(intent="inspect", task="Check data"), Mock(), lambda: False,
                             run, root, Mock(), decide=Mock(side_effect=actions), audit=audit, record=log.record)
        self.assertEqual((result["outcome"], result["commands"]), ("done", 6))
        report = log.build(dict(self.details, **result))
        self.assertEqual([call.args for call in audit.call_args_list], [
            (s["action"], s["program_sha256"], s["exit"], s["output_sha256"], s["verified"])
            for s in report["steps"]])
        digest = evidence.save(root, self.job, report, router.write)
        public = root/"in"/("report-"+self.job+".json")
        self.assertGreater(public.stat().st_size, 16384)
        public.write_bytes(b"damaged")
        router.delegation.restore(root, self.job, json.dumps(dict(report=digest)), router.write)
        self.assertEqual(sha(public.read_bytes()), digest)
        self.assertEqual(run.call_count, 6)

    def test_exact_hashes_and_bounded_public_fields(self):
        log = self.recorder()
        command = "cd /work/project\nwc -l data.csv"
        output = "第一列\n2 data.csv\n"
        self.assertEqual(log.record("run", command, 1, output.encode(), False),
                         (sha(command.encode()), sha(output.encode())))
        log.record("verify", "curl -fsS http://127.0.0.1:8080/health", 0, "ready\n", True)
        report = log.build(dict(self.details, commands=2))
        self.assertEqual(set(report), {"job","target","grant","snapshot","trace","commands","source","steps"})
        self.assertEqual(report["job"], self.job)
        for field in ("target", "grant", "snapshot", "trace"):
            self.assertEqual(report[field], self.details[field])
        self.assertEqual(report["steps"][0], dict(action="run", exit=1, verified=False,
                        program_sha256=sha(command.encode()), output_sha256=sha(output.encode()),
                        program_display_sha256=sha(command.encode()), output_display_sha256=sha(output.encode()),
                        program_view="exact", output_view="exact",
                        program=command, output=output))
        self.assertEqual(report["steps"][1]["output"], "ready\n")
        self.assertEqual(report["source"], [
            dict(path=name, sha256=sha(data), size=len(data), mode="100644")
            for name, data in sorted(self.files.items())])
        for value in (self.config["brief"], self.config["image"], self.config["repository"],
                      self.details["summary"], "private source contents"):
            self.assertNotIn(value, json.dumps(report))

    def test_trace_binds_raw_steps_even_after_redaction(self):
        self.config["runtime"] = "host-cli"
        log = self.recorder()
        marker = "verified_" + "f"*20
        command = "/bin/zsh -lc 'test -s data.csv && echo " + marker + "'"
        output = "检查完成\n"+marker+"\n"
        log.record("run", "echo sample", 1, b"\xff", False)
        log.record("verify", command, 0, output, True)
        rows = [["run",sha(b"echo sample"),1,sha(b"\xff"),False],
                ["verify",sha(command.encode()),0,sha(output.encode()),True]]
        expected = sha(json.dumps(rows, separators=(",",":")).encode())
        self.assertEqual(log.trace_digest(), expected)
        details = dict(self.details, commands=2, trace=expected)
        report = log.build(details)
        self.assertEqual(report["trace_format"], "steps-v1")
        self.assertNotIn(marker, str(report))
        self.assertNotIn("trace_format", log.build(dict(details,trace=plans.digest(rows[::-1]))))
        first, final = report["steps"]
        self.assert_view(first, "program", "exact")
        self.assert_view(first, "output", "withheld")
        self.assert_view(final, "program", "redacted")
        self.assert_view(final, "output", "redacted")
        self.assertEqual(final["program_sha256"], rows[1][1])
        self.assertEqual(final["output_sha256"], rows[1][3])
        self.assertIn("test -s data.csv", final["program"])

    def test_native_script_preserves_safe_lines_and_hides_entire_private_blocks(self):
        self.config.update(runtime="host-cli", tools=["/srv/fixture/tools"], preview_domain="preview.invalid")
        cases = [
            "echo /Users/sample/hidden",
            "echo /srv/fixture/tools/hidden",
            "echo hidden.preview.invalid",
            "export API_KEY=hidden",
            "-----BEGIN PRIVATE " "KEY-----\nhidden\nnext value\n-----END PRIVATE KEY-----",
            "cat > .env <<'DATA'\nhidden\nnext value\nDATA",
            "password = '''\nhidden\nnext value\n'''",
            "token = \\\nhidden",
            "password=\nhidden",
        ]
        for case in cases:
            with self.subTest(case=case):
                log = self.recorder()
                command = "echo before\n"+case+"\necho after"
                log.record("run", command, 0, "unlabelled output", False)
                step = log.build(self.details)["steps"][0]
                self.assert_view(step, "program", "redacted")
                self.assert_view(step, "output", "withheld")
                self.assertEqual(step["program_sha256"], sha(command.encode()))
                self.assertIn("echo before", step["program"])
                self.assertIn("echo after", step["program"])
                self.assertNotIn("hidden", str(step))
                self.assertNotIn("next value", str(step))
        log = self.recorder()
        log.record("run", "-----BEGIN CERTIFICATE-----\nhidden\nnext value", 1, "other", False)
        self.assert_view(log.build(self.details)["steps"][0], "program", "withheld")

    def test_native_safe_multiline_commands_show_up_to_16_kib(self):
        self.config["runtime"] = "host-cli"
        for lines, view in ((750, "exact"), (2200, "redacted")):
            log = self.recorder()
            command = "echo 通过\n"*lines
            log.record("run", command, 0, "", False)
            step = log.build(self.details)["steps"][0]
            self.assert_view(step, "program", view)
            self.assert_view(step, "output", "exact")
            self.assertLessEqual(len(step["program"].encode()), 16384)
            if view == "exact":
                self.assertEqual(step["program"], command)
            else:
                self.assertTrue(step["program"].endswith("\n[truncated]"))

    def test_partial_reports_need_real_steps_but_allow_incomplete_deployment(self):
        log = self.recorder()
        with self.assertRaises(ValueError):
            log.build(dict(self.details, commands=0), partial=True)
        log.record("deploy", "start service", 1, "unavailable", False)
        details = dict(self.details, trace=log.trace_digest())
        with self.assertRaises(ValueError):
            log.build(details)
        report = log.build(details, partial=True)
        self.assertIs(report["partial"], True)
        self.assertEqual(report["trace_format"], "steps-v1")
        self.assertNotIn("deployment", report)
        self.assertEqual(report["steps"][0]["exit"], 1)
        with self.assertRaises(ValueError):
            log.build(details, {"removed":True}, partial=True)
        with self.assertRaises(ValueError):
            log.build(details, partial=1)

    def test_native_deployment_checks_local_ports_or_remote_withdrawal(self):
        self.config["runtime"] = "host-cli"
        log = self.recorder()
        log.record("run", "start service", 0, "ready", False)
        common = dict(kind="host-cli", removed=True, tls_verified=True, bytes=2, status=200,
                      response_sha256=sha(b"ok"), path="/ready")
        local = dict(common, remote=False, ports_closed=True)
        remote = dict(common, remote=True, withdrawn_status=410)
        self.assertTrue(log.build(self.details, remote, partial=True)["partial"])
        with self.assertRaises(ValueError):
            log.build(self.details, remote)
        with self.assertRaises(ValueError):
            log.build(self.details, dict(remote, removed=False), partial=True)
        log.record("verify", "check service", 0, "ready", True)
        details = dict(self.details, commands=2, trace=log.trace_digest())
        for data in (local, remote, dict(remote, withdrawn_status=404)):
            report = log.build(details, data)
            self.assertEqual(report["deployment"], data)
            self.assertNotIn("partial", report)
        for data in (dict(local, remote=True), dict(local, ports_closed=False), dict(remote, remote=False),
                     dict(remote, ports_closed=True), dict(remote, withdrawn_status=200),
                     dict(remote, withdrawn_status=404.0), dict(remote, tls_verified=False)):
            with self.subTest(data=data), self.assertRaises(ValueError):
                log.build(details, data)

    def test_managed_preview_post_delete_checks_are_optional_and_bounded(self):
        self.config["runtime"] = "host-cli"
        log = self.recorder()
        log.record("verify", "check service", 0, "ready", True)
        remote = dict(kind="host-cli", remote=True, removed=True, tls_verified=True, bytes=2, status=200,
                      response_sha256=sha(b"ok"), path="/ready", withdrawn_status=410)
        managed = dict(remote, resource_sha256=sha(b"preview"))
        self.assertEqual(log.build(self.details, managed)["deployment"], managed)
        tail = [404, 410, 404]
        for statuses in (tail, [200, 0, 100, 599, 410, 404, 410], [200]*9 + tail):
            deployment = dict(managed, post_delete_statuses=statuses)
            actual = log.build(self.details, deployment)["deployment"]
            self.assertEqual(actual, deployment)
            self.assertIsNot(actual["post_delete_statuses"], statuses)
        for statuses in (None, {}, "404", tuple(tail), [], [404, 410], [404]*13, [200, 404, 410],
                         [404, 0, 410], [404, 410, 200], *([n]+tail for n in
                         (True, False, None, "404", 99, -1, 600, 200.5, 404.0))):
            with self.subTest(statuses=statuses), self.assertRaises(ValueError):
                log.build(self.details, dict(managed, post_delete_statuses=statuses))
        local = dict(remote, remote=False, ports_closed=True)
        local.pop("withdrawn_status")
        for invalid in (remote, local, dict(managed, resource_sha256="bad"), dict(managed, kind="podman")):
            with self.assertRaises(ValueError):
                log.build(self.details, dict(invalid, post_delete_statuses=tail), partial=True)
        self.config["runtime"] = "isolated-linux"
        other = self.recorder()
        other.record("verify", "check service", 0, "ready", True)
        with self.assertRaises(ValueError):
            other.build(self.details, dict(managed, post_delete_statuses=tail))

    def test_pinned_git_source_with_empty_binary_and_executable_files(self):
        files = {"😀": b"", "Ａ": b"\x00\xff", ".flags": b"", "bin/test": b"echo success"}
        meta = dict(revision="d"*40, tree="e"*40, executable=["bin/test"], files=len(files),
                    bytes=sum(map(len, files.values())), ref="refs/heads/fixture")
        self.details.update(snapshot=grants.fingerprint(files))
        log = self.recorder(files, meta)
        log.record("verify", "bin/test", 0, "success", True)
        details = dict(self.details, revision=meta["revision"], tree=meta["tree"])
        report = log.build(details)
        self.assertEqual([x["path"] for x in report["source"]], [".flags", "bin/test", "Ａ", "😀"])
        self.assertEqual([x["mode"] for x in report["source"]], ["100644","100755","100644","100644"])
        self.assertEqual(report["source"][2]["sha256"], sha(b"\x00\xff"))
        self.assertEqual(report["source"][3]["size"], 0)
        self.assertEqual((report["revision"], report["tree"]), (meta["revision"], meta["tree"]))
        self.assertNotIn(meta["ref"], str(report))
        with self.assertRaises(ValueError):
            log.build(dict(details, tree="f"*40))
        with self.assertRaises(ValueError):
            self.recorder(files, dict(meta, executable=["missing"]))

    def test_only_checksums_bound_to_approved_source_are_printed(self):
        data = self.files["data.csv"]
        meta = dict(revision="d"*40, tree="e"*40, executable=[])
        log = self.recorder(meta=meta)
        checksums = [sha(data), hashlib.sha1(data, usedforsecurity=False).hexdigest(),
                     hashlib.sha1(f"blob {len(data)}\0".encode()+data, usedforsecurity=False).hexdigest(),
                     self.details["snapshot"], meta["revision"], meta["tree"]]
        command = "sha256sum data.csv\ntest -n " + checksums[0]
        unknown = ["a"*40, "2"*64]
        raw = "\n".join(checksums + unknown)
        log.record("verify", command, 0, raw, True)
        step = log.build(dict(self.details, revision=meta["revision"], tree=meta["tree"]))["steps"][0]
        self.assertEqual(step["program"], command)
        self.assertEqual(step["output"].splitlines(), checksums + ["[hash withheld]"]*2)
        self.assertEqual(step["output_sha256"], sha(raw.encode()))
        log = self.recorder()
        log.record("run", "echo status", 0, "Bearer " + sha(data), False)
        self.assertNotIn("output", log.build(self.details)["steps"][0])

    def test_staging_exposes_only_fixed_fields(self):
        data = dict(kind="podman", removed=True, remote=False, image="0"*64, bundle="1"*64,
                    files=2, attempts=1, status=200, response_sha256=sha(b"okay"), bytes=4)
        log = self.recorder()
        log.record("deploy", "start service", 0, "ready", False)
        log.record("verify", "test -s data.csv", 0, "passed", True)
        details = dict(self.details, commands=2)
        self.assertEqual(log.build(details, data)["deployment"], data)
        response = dict(status=404, bytes=7, response_sha256=sha(b"missing"))
        observed = dict(data, tls_verified=True, ports_closed=True, containers_removed=3,
                        path="/v1/ready", client_requests=2, client_responses=[response])
        self.assertEqual(log.build(details, observed)["deployment"], observed)
        for field in (dict(tls_verified=1), dict(ports_closed=False), dict(containers_removed=2),
                      dict(path="/a?b"), dict(path="/" + "a"*241), dict(client_requests=False),
                      dict(client_requests=-1), dict(client_requests=0), dict(client_responses="private")):
            with self.subTest(field=field), self.assertRaises(ValueError):
                log.build(details, dict(observed, **field))
        for field in (dict(status=99), dict(status=600), dict(bytes=-1), dict(bytes=True),
                      dict(response_sha256="bad"), dict(body="not allowed")):
            with self.subTest(field=field), self.assertRaises(ValueError):
                log.build(details, dict(observed, client_responses=[dict(response, **field)]))
        with self.assertRaises(ValueError):
            log.build(details)
        for change in (dict(removed=False), dict(remote=1), dict(image="bad"), dict(attempts=-1),
                       dict(details=self.config["brief"]), dict(status=True), dict(bytes=2**53),
                       dict(status=503), dict(attempts=4), dict(files=0)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                log.build(details, dict(data, **change))
        for code, verified in ((0,False), (1,True)):
            log = self.recorder()
            log.record("deploy", "start service", code, "result", False)
            log.record("verify", "check service", 0, "observed", verified)
            with self.assertRaises(ValueError):
                log.build(details, data)

    def test_private_output_is_withheld_without_losing_a_safe_command(self):
        examples = [
            b"\xff", "hello\0", "hello\tworld", "hello\rworld", "line\n\x1b[2J", "\u202etext",
            "\u200btext", "test\n" * 1500 + "api_key = x", "ＰＡＳＳＷＯＲＤ = a", "Cookie: a=b",
            "Authorization: Basic x", "key=hidden", "DB_PASSWORD=hidden", "token: a", "Bearer value",
            "-----BEGIN OPENSSH PRIVATE KEY-----", "ghp_" + "Z"*22, "AKIA" + "0"*16,
            "a"*48, "redis://localhost", "jdbc:sqlite:store.db", "postgres://example:test@test/db",
            "/Users/sample/path", "/private/tmp/demo", "/var/folders/fixture", "/home/demo",
            "C:\\Users\\demo", "~/private", "%2FUsers%2Fexample", r"\/Users\/example",
            "person@example.invalid", "host.local", "https://example.invalid", "10.1.2.3",
            self.config["brief"].upper(), self.config["repository"], self.config["connection"],
            "printenv", "whoami", "echo $HOME", "dbname=sample", "pguser=fixture", "SSH_KEY=hidden",
        ]
        for i, example in enumerate(examples):
            with self.subTest(index=i):
                log = self.recorder()
                raw = example if isinstance(example, bytes) else example.encode()
                log.record("run", "echo hello", 0, raw, False)
                step = log.build(self.details)["steps"][0]
                self.assert_view(step, "output", "withheld")
                self.assertEqual(step["output_sha256"],sha(raw))
                self.assert_view(step, "program", "exact")
                self.assertEqual(step["program"],"echo hello")
                if isinstance(example, str):
                    log = self.recorder()
                    log.record("run", example, 0, "unlabelled value", False)
                    step = log.build(self.details)["steps"][0]
                    self.assert_view(step, "program", "withheld")
                    self.assert_view(step, "output", "withheld")

    def test_previews_clip_on_utf8_boundaries_after_scanning(self):
        log = self.recorder()
        command = "echo yes\n" * 400
        output = "文档\n" * 1000
        log.record("run", command, 0, output, False)
        step = log.build(self.details)["steps"][0]
        for field, raw, limit in (("program",command,2048), ("output",output,4096)):
            self.assert_view(step, field, "redacted")
            self.assertLessEqual(len(step[field].encode()), limit)
            self.assertTrue(step[field].endswith("\n[truncated]"))
            self.assertTrue(raw.startswith(step[field].removesuffix("\n[truncated]")))
            self.assertEqual(step[field+"_sha256"], sha(raw.encode()))
        marker = "verified_" + "1"*20
        log = self.recorder()
        log.record("verify", "echo " + marker, 0, marker, True)
        step = log.build(self.details)["steps"][0]
        self.assertNotIn(marker, str(step))
        self.assertEqual(step["output_sha256"], sha(marker.encode()))

    def test_invalid_steps_and_receipt_mismatch(self):
        with self.assertRaises(ValueError):
            self.recorder({"different": b"contents"})
        log = self.recorder()
        for action, code, ok in (("run",0,True), ("verify",1,True), ("deploy",0,1), ("run",True,False),
                                 ("run",-1,False), ("run",256,False), ("other",0,False)):
            with self.subTest(action=action, code=code, ok=ok), self.assertRaises(ValueError):
                log.record(action, "true", code, "", ok)
        log.record("verify", "true", 0, "ok", True)
        for change in (dict(commands=True), dict(commands=2), dict(grant="0"*64), dict(snapshot="a"*64),
                       dict(target="other"), dict(trace="unavailable"), dict(tree="e"*40)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                log.build(dict(self.details, **change))

    def test_unsafe_source_paths_and_aliases(self):
        for names in (["/root/x"], ["../x"], ["a/./b"], ["a//b"], ["a\\b"], ["a/.git/x"],
                      ["a/.env"], ["a/.ssh/x"], ["a\nb"], ["a:b"], ["x", "x/y"],
                      ["A/first", "a/second"], ["café", "cafe\u0301"]):
            with self.subTest(names=names), self.assertRaises(ValueError):
                files = dict.fromkeys(names, b"data")
                self.details.update(snapshot=grants.fingerprint(files))
                self.recorder(files)

    def test_report_budget_drops_only_previews(self):
        self.assertEqual(evidence.LIMIT, 8*1024*1024)
        log = self.recorder()
        log.record("verify", "echo yes", 0, "ok\n"*1300, True)
        with patch.object(evidence, "LIMIT", 1400):
            small = log.build(self.details)
            self.assertLessEqual(len(plans.canonical(small).encode()), evidence.LIMIT)
            self.assert_view(small["steps"][0], "output", "withheld")
            self.assertEqual(small["steps"][0]["output_sha256"], sha(b"ok\n"*1300))
            self.assertEqual(len(small["source"]), 2)
        with patch.object(evidence, "LIMIT", 100), self.assertRaises(ValueError):
            log.build(self.details)

    def test_long_history_retains_terminal_verification_and_raw_trace(self):
        with patch.object(evidence, "LIMIT", 4096):
            log = self.recorder()
            log.record("run", "echo progress", 0, "progress\n"*390, False)
            log.record("verify", "echo final", 0, "done", True)
            report = log.build(dict(self.details, commands=2, trace=log.trace_digest()))
            self.assertLessEqual(len(plans.canonical(report).encode()), evidence.LIMIT)
            self.assertEqual(report["trace_format"], "steps-v1")
            self.assert_view(report["steps"][0], "output", "withheld")
            self.assert_view(report["steps"][1], "program", "exact")
            self.assert_view(report["steps"][1], "output", "exact")


class Projection(Fixture):
    def setUp(self):
        super().setUp()
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()/"mail"
        router.init(self.root)
        self.private = self.root/"private/reports"/(self.job+".json")
        self.public = self.root/"in"/("report-"+self.job+".json")
        self.document = self.report()
        self.digest = evidence.save(self.root, self.job, self.document, router.write)

    def restore(self):
        return evidence.restore(self.root, self.job, self.digest, router.write)

    def test_distinct_copies_canonical_bytes_and_read_only_fast_path(self):
        self.assertEqual(self.digest, plans.digest(self.document))
        self.assertFalse(self.private.samefile(self.public))
        plans.private(self.private.parent, True)
        for path in (self.private, self.public):
            plans.private(path)
            self.assertEqual(sha(path.read_bytes()), self.digest)
        write = Mock(side_effect=AssertionError("unexpected repair"))
        self.assertTrue(evidence.restore(self.root, self.job, self.digest, write))
        write.assert_not_called()
        self.public.unlink()
        self.assertTrue(self.restore())
        self.assertEqual(self.public.read_bytes(), self.private.read_bytes())
        self.public.write_bytes(b"malformed")
        self.assertTrue(self.restore())
        self.assertEqual(sha(self.public.read_bytes()), self.digest)

    def test_repair_never_follows_mailbox_link(self):
        outside = self.root/"untouched"
        outside.write_bytes(b"unrelated")
        self.public.unlink()
        self.public.symlink_to(outside)
        self.assertTrue(self.restore())
        self.assertFalse(self.public.is_symlink())
        self.assertEqual(outside.read_bytes(), b"unrelated")

    def test_tampered_private_copy_wrong_job_or_pin_do_not_republish(self):
        self.public.unlink()
        for change in (dict(job=str(uuid4())), dict(trace="1"*64)):
            altered = dict(self.document, **change)
            router.write(self.private, altered)
            self.assertFalse(self.restore())
            if "job" in change:
                self.assertFalse(evidence.restore(self.root, self.job, plans.digest(altered), router.write))
            with self.assertRaises(ValueError):
                evidence.save(self.root, self.job, self.document, router.write)
            self.assertFalse(self.public.exists())
        self.private.unlink()
        self.assertFalse(self.restore())
        self.assertFalse(self.public.exists())

    def test_private_permissions_links_and_invalid_ids_fail_closed(self):
        self.public.unlink()
        self.private.chmod(0o644)
        self.assertFalse(self.restore())
        self.private.chmod(0o600)
        link_target = self.root/"another"
        self.private.rename(link_target)
        self.private.symlink_to(link_target)
        self.assertFalse(self.restore())
        self.assertFalse(self.public.exists())
        for uid in ("../escape", self.job + "/file", "not-a-job"):
            self.assertFalse(evidence.restore(self.root, uid, self.digest, router.write))
            with self.assertRaises(ValueError):
                evidence.save(self.root, uid, dict(self.document, job=uid), router.write)

    def test_projection_failure_is_repairable_without_new_work(self):
        self.public.unlink()
        write = Mock(side_effect=OSError("interrupted"))
        self.assertFalse(evidence.restore(self.root, self.job, self.digest, write))
        write.assert_called_once_with(self.public, self.document, repair=True)
        self.assertTrue(self.restore())
        with patch.object(evidence, "LIMIT", 100), self.assertRaises(ValueError):
            evidence.save(self.root, self.job, self.document, router.write)


if __name__ == "__main__":
    unittest.main()
