"""Offline Cell bundles. Exercise the real Host mailbox; never start an agent or VM."""
import hashlib
import json
import os
import unittest

if __package__:
    from . import test_delegation as fixture
else:
    import test_delegation as fixture


def encode(data):
    return json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode()


class CellBundles(unittest.TestCase):
    def setUp(self):
        # Compose the existing fixture without inheriting or re-registering its tests.
        self.host = fixture.Delegation()
        self.addCleanup(self.host.doCleanups)
        self.host.setUp()
        self.data = {"src/readme.txt": "Synthetic input\n", "docs/notes.md": "检查内容\n"}

    def store(self, raw):
        digest = hashlib.sha256(raw).hexdigest()
        path = self.host.root / "out" / ("bundle-" + digest + ".json")
        path.write_bytes(raw)
        return digest, path

    def send(self, digest, intent="inspect", **options):
        return self.host.send(task=f"delegate:{self.host.key}:{intent}:{digest}", **options)

    def projection(self, row):
        return self.host.root / "in" / ("delivery-" + row["job"] + ".json")

    def shared(self, row):
        self.assertEqual((row["code"], row["check_exit"]), ("AGENT_DELIVERED", 0))
        evidence = json.loads(row["result"])
        self.assertEqual(evidence["artifact"], fixture.fingerprint(self.host.files))
        raw = self.projection(row).read_bytes()
        self.assertEqual(evidence["returned"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(json.loads(raw.decode("utf-8")), {k:v.decode() for k,v in self.host.files.items()})
        return raw

    def withheld(self, row, code=None):
        self.assertIn(row["state"], ("rejected", "blocked"))
        if code is not None:
            self.assertEqual(row["code"], code)
        self.assertNotIn("check_exit", row)
        self.assertFalse((self.host.delivery / row["job"]).exists())
        self.assertFalse(self.projection(row).exists())

    def no_dispatch(self):
        self.host.cli.assert_not_called()
        self.host.linux.assert_not_called()
        self.host.legacy.assert_not_called()

    def test_explicit_input_only_and_no_private_project_required(self):
        host = self.host
        host.source.unlink()
        host.project.rmdir()
        host.project.parent.rmdir()
        for value in (None, False, 1, "", "host", "private", "Cell", "cell/", {}, []):
            with self.subTest(value=value), self.assertRaises(ValueError):
                host.issue(input=value)
        host.issue(input="cell")
        self.assertEqual(host.grant["input"], "cell")
        self.assertEqual(host.probe()["grants"], [host.grant])
        self.assertEqual(json.loads(host.command("grants")), host.grant)
        self.assertNotIn("grants", host.probe((2, 3)))
        digest, _ = self.store(encode(self.data))
        row = self.send(digest)
        self.assertEqual(row["code"], "AGENT_EXECUTED")
        self.assertEqual(json.loads(row["result"])["bundle"], digest)
        self.assertFalse(host.project.parent.exists())

    def test_bound_bytes_are_the_only_input_and_the_request_is_reusable(self):
        host = self.host
        host.issue(input="cell")
        expected = {name:text.encode() for name,text in self.data.items()}
        digest, path = self.store(encode(self.data))
        observed = []

        def observe(work, stop):
            project = work / "project"
            observed.append({str(p.relative_to(project)):p.read_bytes() for p in project.rglob("*") if p.is_file()})

        host.during_run = observe
        first = self.send(digest, intent="deliver")
        self.assertEqual((first["code"], first["check_exit"]), ("AGENT_DELIVERED", 0))
        result = json.loads(first["result"])
        self.assertEqual((result["bundle"], result["snapshot"]), (digest, fixture.fingerprint(expected)))
        self.assertEqual(result["artifact"], fixture.fingerprint(host.files))
        self.assertNotIn("returned", result)
        self.assertFalse(self.projection(first).exists())
        self.assertEqual((host.delivery / first["job"] / "notes.txt").read_bytes(), host.files["notes.txt"])
        self.assertEqual(observed, [expected])
        self.assertEqual(path.read_bytes(), encode(self.data))
        for hidden in (str(host.root), "src/readme.txt", "Synthetic input", host.config["brief"]):
            self.assertNotIn(hidden, str([first, host.view(first), host.probe()]))
        host.source.write_text("changed unrelated local data")
        host.restart()
        self.assertEqual(self.send(digest, intent="deliver")["job"], first["job"])
        self.assertEqual(host.cli.call_count, 1)
        # Raw transport bytes and the decoded project snapshot are distinct identities.
        other, _ = self.store(json.dumps(self.data, indent=2).encode())
        second = self.send(other, intent="deliver")
        self.assertNotEqual(second["job"], first["job"])
        evidence = json.loads(second["result"])
        self.assertEqual(evidence["bundle"], other)
        self.assertEqual(evidence["snapshot"], result["snapshot"])
        self.assertEqual(host.receipt(first["id"]), first)
        self.assertEqual(observed, [expected, expected])

    def test_private_and_cell_inputs_cannot_substitute_for_each_other(self):
        host = self.host
        digest, _ = self.store(encode(self.data))
        host.issue()
        self.assertNotIn("input", host.grant)
        self.withheld(self.send(digest), "DELEGATION_DENIED")
        private_id = host.key
        host.issue(input="cell", target="cell-reader", scope="inspect")
        self.withheld(host.send(), "DELEGATION_DENIED")
        self.withheld(self.send(digest, intent="deliver"), "DELEGATION_DENIED")
        self.withheld(self.send(digest, target="worker"), "GRANT_UNAVAILABLE")
        self.withheld(host.send(task=f"delegate:{private_id}:inspect:{digest}"), "GRANT_UNAVAILABLE")
        for supplied in ("../sample.json", "bundle-" + digest + ".json", digest.upper(), digest[:-1], digest + ":extra"):
            with self.subTest(supplied=supplied):
                self.withheld(self.send(supplied))
        self.no_dispatch()

    def test_rejects_missing_mismatched_symlink_hardlink_and_directory(self):
        host = self.host
        host.issue(input="cell")
        self.withheld(self.send("0"*64), "PROJECT_UNAVAILABLE")
        for kind in ("different", "symlink", "hardlink", "directory"):
            with self.subTest(kind=kind):
                raw = encode({"file.txt": kind})
                digest, path = self.store(raw)
                original = host.root.parent / (kind + ".json")
                path.rename(original)
                if kind == "different":
                    path.write_bytes(raw + b"\n")
                elif kind == "symlink":
                    path.symlink_to(original)
                elif kind == "hardlink":
                    os.link(original, path)
                else:
                    path.mkdir()
                self.withheld(self.send(digest), "PROJECT_UNAVAILABLE")
                self.assertEqual(original.read_bytes(), raw)
        self.no_dispatch()

    def test_missing_bundle_before_dispatch_can_be_restored_and_retried_once(self):
        host = self.host
        host.issue(input="cell")
        raw = encode(self.data)
        digest = hashlib.sha256(raw).hexdigest()
        first = self.send(digest)
        self.withheld(first, "PROJECT_UNAVAILABLE")
        self.assertEqual(self.send(digest)["job"], first["job"])
        self.no_dispatch()
        self.store(raw)
        host.restart()
        retried = self.send(digest)
        self.assertNotEqual(retried["job"], first["job"])
        self.assertEqual(retried["code"], "AGENT_EXECUTED")
        self.assertEqual(json.loads(retried["result"])["bundle"], digest)
        self.assertEqual(host.receipt(first["id"]), first)
        self.assertEqual(self.send(digest)["job"], retried["job"])
        host.cli.assert_called_once()

    def test_rejects_invalid_json_non_text_duplicate_and_colliding_entries(self):
        self.host.issue(input="cell")
        invalid = [b"", b"not-json", b'{"a":"\xff"}', b'{"a":"one","a":"two"}',
                   encode({}), encode([]), encode({"a":"", "b":"ok"}), encode({"a":123}),
                   encode({"a":None}), encode({"a":{"b":"text"}}), encode({"a":"a\0b"}),
                   encode({"a":"one","A":"two"}), encode({"dir":"file","dir/file":"text"}),
                   encode({"dir/file":"text","dir":"file"}), encode({"DIR":"x", "dir/sub":"y"}),
                   encode({"src/a":"x","Src/b":"y"}), encode({"é.txt":"abc","e\u0301.txt":"def"}),
                   encode({"foo":"  \n "}), b'{"a":"\\ud800"}']
        for n, raw in enumerate(invalid):
            with self.subTest(case=n):
                digest, _ = self.store(raw)
                self.withheld(self.send(digest))
        self.no_dispatch()

    def test_rejects_unsafe_paths_instruction_files_and_secret_material(self):
        self.host.issue(input="cell")
        for path in ("", "/root.txt", "../escape", "a/../b", "./test", "a//b", "a/", "a\\b",
                     ".hidden", "a/.env", "a/.git/config", "AGENTS.md", "sub/agents.OVERRIDE.md", "reports/tmp/data.txt",
                     "node_modules/pkg/data", "project/NODE_MODULES/data", "keys/server.pem",
                     "keys/access.key", "auth.json", "keys/id_rsa", "foo:bar", "a/"*16 + "file",
                     "a"*241, "sub/folder./file", " space/dir", "uid\u202e.txt"):
            with self.subTest(path=path):
                digest, _ = self.store(encode({path:"synthetic"}))
                self.withheld(self.send(digest))
        for name in ("api_key", "password", "access_token", "client_secret"):
            with self.subTest(name=name):
                digest, _ = self.store(encode({"notes.txt":name+"=synthetic"}))
                self.withheld(self.send(digest))
        self.no_dispatch()

    def test_limits_count_entries_and_raw_utf8_bytes(self):
        self.host.issue(input="cell")
        limit = 4*1024*1024
        size = limit - len(encode({"a":""}))
        raw = encode({"a":"字"*(size//3) + "x"*(size%3)})
        self.assertEqual(len(raw), limit)
        large, _ = self.store(raw + b" ")
        self.withheld(self.send(large))
        many = {f"file-{i}.txt":"ok" for i in range(1001)}
        excess, _ = self.store(encode(many))
        self.withheld(self.send(excess))
        self.no_dispatch()
        allowed, _ = self.store(raw)
        self.assertEqual(self.send(allowed)["code"], "AGENT_EXECUTED")
        many.pop("file-1000.txt")
        allowed, _ = self.store(encode(many))
        self.assertEqual(self.send(allowed)["code"], "AGENT_EXECUTED")

    def test_nested_directory_limits_are_checked_before_operator_dispatch(self):
        self.host.issue(input="cell")
        # A project may have more directory entries than files. Avoid discovering
        # a limit only after the agent has run and reporting an uncertain outcome.
        nested = {f"d{i}/a/b/c.txt": "ok" for i in range(751)}
        digest, _ = self.store(encode(nested))
        self.withheld(self.send(digest), "PROJECT_UNAVAILABLE")
        self.no_dispatch()

    def test_question_and_responses_keep_the_original_bundle_across_restart(self):
        host = self.host
        host.issue(input="cell")
        digest, path = self.store(encode(self.data))
        host.verdict.update(outcome="needs_cell", commands=0, summary="Provide the observed result")
        parent = self.send(digest, intent="deliver")
        first = parent
        for n in range(2):
            self.assertEqual(parent["code"], "CELL_INPUT_REQUIRED")
            self.assertEqual(json.loads(parent["result"])["bundle"], digest)
            host.restart()
            if n:
                host.verdict.update(outcome="done", commands=1, summary="Verified")
            child = host.respond(parent)
            self.assertEqual(host.receipt(parent["id"])["code"], "CELL_RESPONDED")
            self.assertEqual(host.respond(parent)["job"], child["job"])
            parent = child
        self.assertEqual(parent["code"], "AGENT_DELIVERED")
        self.assertEqual(json.loads(parent["result"])["bundle"], digest)
        self.assertEqual(self.send(digest, intent="deliver")["job"], first["job"])
        path.unlink()
        missing = self.send(digest, intent="deliver")
        self.assertNotEqual(missing["job"], first["job"])
        self.withheld(missing, "PROJECT_UNAVAILABLE")
        self.assertEqual(host.receipt(parent["id"]), parent)
        self.assertEqual(host.cli.call_count, 3)

    def test_replies_recheck_original_bytes_and_do_not_switch_to_another_bundle(self):
        host = self.host
        host.issue(input="cell")
        digest, path = self.store(encode(self.data))
        other, _ = self.store(encode({"other.txt":"other"}))
        host.verdict.update(outcome="needs_cell", commands=0)
        question = self.send(digest, intent="deliver")
        self.assertEqual(question["code"], "CELL_INPUT_REQUIRED")
        host.verdict.update(outcome="done", commands=1)
        self.withheld(host.send(task=f"respond:{host.key}:{question['job']}:{other}"))
        host.restart()
        path.write_bytes(encode(self.data) + b" ")
        self.withheld(host.respond(question), "PROJECT_UNAVAILABLE")
        self.assertEqual(host.cli.call_count, 1)

    def test_changed_during_execution_cannot_publish(self):
        host = self.host
        host.issue(input="cell", share="cell")
        raw = encode(self.data)
        digest, path = self.store(raw)
        host.during_run = lambda work, stop: path.write_bytes(raw + b"\n")
        row = self.send(digest, intent="deliver")
        self.withheld(row, "PROJECT_CHANGED")
        self.assertEqual(host.cli.call_count, 1)
        self.assertFalse(host.delivery.exists())

    def test_paused_local_decision_cannot_resume_after_bundle_disappears(self):
        host = self.host
        host.issue(input="cell")
        digest, path = self.store(encode(self.data))
        host.verdict.update(outcome="needs_auth")
        row = self.send(digest, intent="deliver")
        self.assertEqual(row["code"], "HOST_AUTH_REQUIRED")
        path.unlink()
        host.restart()
        fixture.workflow.resolve(host.worker.db, row["job"], row["seq"])
        host.verdict.update(outcome="done")
        host.worker.work()
        self.withheld(host.receipt(row["id"]), "PROJECT_UNAVAILABLE")
        # A previous dispatch must still fence automatic retries.
        self.store(encode(self.data))
        self.assertEqual(self.send(digest, intent="deliver")["job"], row["job"])
        self.assertEqual(host.cli.call_count, 1)

    def test_isolated_linux_preserves_bundle_in_verified_evidence(self):
        host = self.host
        host.issue(input="cell", runtime="isolated-linux", image="e"*64)
        digest, _ = self.store(encode(self.data))
        row = self.send(digest)
        self.assertEqual(row["code"], "AGENT_EXECUTED")
        evidence = json.loads(row["result"])
        self.assertEqual((evidence["bundle"],evidence["runtime"]),(digest,"isolated-linux"))
        host.linux.assert_called_once()
        host.cli.assert_not_called()

    def test_only_a_deliver_grant_can_authorize_explicit_cell_sharing(self):
        host = self.host
        for value in (None, False, 1, "", "host", "private", "Cell", "cell/", {}, []):
            with self.subTest(value=value), self.assertRaises(ValueError):
                host.issue(share=value)
        with self.assertRaises(ValueError):
            host.issue(share="cell", scope="inspect")
        with self.assertRaises(ValueError):
            host.issue(share="cell", scope="inspect", input="cell")
        host.issue(scope="deliver", share="cell")
        self.assertEqual((host.grant["share"], host.grant["input"]), ("cell", "cell"))
        self.assertEqual(host.probe()["grants"], [host.grant])
        self.assertEqual(json.loads(host.command("grants")), host.grant)
        self.assertNotIn("grants", host.probe((2, 3)))
        self.no_dispatch()

    def test_private_delivery_stays_private_after_restart_and_later_grants(self):
        host = self.host
        host.issue()
        self.assertNotIn("share", host.grant)
        row = host.send(intent="deliver")
        self.assertEqual(row["code"], "AGENT_DELIVERED")
        self.assertNotIn("returned", json.loads(row["result"]))
        self.assertFalse(self.projection(row).exists())
        host.issue(target="sharing-worker", share="cell")
        host.restart()
        self.assertFalse(self.projection(row).exists())
        self.assertEqual(host.receipt(row["id"]), row)
        inspected = host.send()
        self.assertEqual(inspected["code"], "AGENT_EXECUTED")
        self.assertNotIn("returned", json.loads(inspected["result"]))
        self.assertFalse(self.projection(inspected).exists())

    def test_shared_output_validates_the_entire_relative_path(self):
        self.host.issue(share="cell")
        self.host.files = {"reports/tmp/result.txt": b"data"}
        self.withheld(self.host.send(intent="deliver"), "OUTPUT_WITHHELD")

    def test_shared_delivery_from_private_input_returns_outputs_only_by_job(self):
        host = self.host
        host.issue(share="cell")
        self.assertNotIn("input", host.grant)
        host.files = {"reports/index.md": "检查良好。\n".encode(), "notes.txt": b'line 1\n"line 2"\n'}
        first = host.send(intent="deliver")
        returned = self.shared(first)
        self.assertNotIn("bundle", json.loads(first["result"]))
        self.assertNotIn(host.source.read_bytes(), returned)
        self.assertNotIn(host.config["brief"].encode(), returned)
        retry = host.send(intent="deliver")
        self.assertNotEqual(first["id"], retry["id"])
        self.assertEqual(first["job"], retry["job"])
        self.assertEqual(self.shared(retry), returned)
        self.assertEqual(list((host.root / "in").glob("delivery-*.json")), [self.projection(first)])
        host.cli.assert_called_once()

    def test_cell_input_and_sharing_bind_both_hashes_only_on_completed_reply(self):
        host = self.host
        host.issue(input="cell", share="cell")
        digest, _ = self.store(encode(self.data))
        host.verdict.update(outcome="needs_cell", commands=0)
        question = self.send(digest, intent="deliver")
        self.assertEqual(question["code"], "CELL_INPUT_REQUIRED")
        self.assertNotIn("returned", json.loads(question["result"]))
        self.assertFalse(self.projection(question).exists())
        host.restart()
        host.verdict.update(outcome="done", commands=1)
        answer = host.respond(question)
        self.shared(answer)
        self.assertEqual(json.loads(answer["result"])["bundle"], digest)
        self.assertFalse(self.projection(question).exists())
        self.assertEqual(host.cli.call_count, 2)

    def test_shared_output_size_limit_counts_the_serialized_utf8_bytes(self):
        host = self.host
        host.issue(share="cell")
        limit = 4*1024*1024
        room = limit - len(encode({"notes.txt":""}))
        content = b'"'*(room//2) + b"x"*(room%2)
        # Escaped quotes expand on the wire. Both originals fit the local output limit.
        host.files = {"notes.txt":content + b"x"}
        self.assertLessEqual(len(host.files["notes.txt"]), 2*1024*1024)
        self.withheld(host.send("Exceeds by one byte", intent="deliver"), "OUTPUT_WITHHELD")
        host.files = {"notes.txt":content}
        allowed = host.send("Exactly at limit", intent="deliver")
        self.assertEqual(len(self.shared(allowed)), limit)

    def test_restart_repairs_projections_only_from_verified_private_files(self):
        host = self.host
        host.issue(share="cell")
        row = host.send(intent="deliver")
        original = self.shared(row)
        public = self.projection(row)
        private = host.delivery / row["job"] / "notes.txt"
        public.unlink()
        host.restart()
        self.assertEqual(public.read_bytes(), original)
        public.write_bytes(encode({"notes.txt":"altered projection"}))
        host.restart()
        self.assertEqual(public.read_bytes(), original)
        unrelated = host.root.parent / "unrelated.txt"
        unrelated.write_bytes(b"untouched")
        for kind in ("symlink", "hardlink"):
            with self.subTest(kind=kind):
                public.unlink()
                if kind == "symlink":
                    public.symlink_to(unrelated)
                else:
                    os.link(unrelated, public)
                host.restart()
                self.assertFalse(public.is_symlink())
                self.assertEqual(public.read_bytes(), original)
                self.assertEqual(unrelated.read_bytes(), b"untouched")
        self.assertEqual(private.read_bytes(), host.files["notes.txt"])
        public.unlink()
        private.write_bytes(b"modified local product")
        host.restart()
        self.assertFalse(public.exists())
        private.unlink()
        host.restart()
        self.assertFalse(public.exists())
        self.assertEqual(host.receipt(row["id"]), row)
        host.cli.assert_called_once()


if __name__ == "__main__":
    unittest.main()
