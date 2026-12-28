"""Synthetic Git objects only. No configured user repositories or network."""
import hashlib
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "host"))
import git_source as source

BRANCH = "refs/heads/example"
URL = "https://github.com/example/sample.git"
SSH_URL = "git@github.com:Example/Sample.git"


class Fixture(unittest.TestCase):
    def setUp(self):
        root = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(root).resolve()
        self.git = self.root / ".git"
        for folder in ("objects/info", "objects/pack", "refs/heads"):
            (self.git / folder).mkdir(mode=0o700, parents=True)
        (self.git / "HEAD").write_text("ref: " + BRANCH + "\n")
        self.config = dict(repository=str(self.root), ref=BRANCH, other="ignored")
        self.file = self.blob(b"sample\n")
        self.tree = self.directory(("100644", "sample.txt", self.file))
        self.tip = self.point(self.tree)

    def obj(self, kind, body):
        raw = f"{kind} {len(body)}\0".encode() + body
        oid = hashlib.sha1(raw).hexdigest()
        path = self.git / "objects" / oid[:2] / oid[2:]
        path.parent.mkdir(mode=0o700, exist_ok=True)
        path.write_bytes(zlib.compress(raw))
        path.chmod(0o600)
        return oid

    def blob(self, content):
        return self.obj("blob", content)

    def directory(self, *entries):
        body = b"".join(mode.encode() + b" " + name.encode() + b"\0" + bytes.fromhex(oid)
                        for mode, name, oid in sorted(entries, key=lambda x: x[1]))
        return self.obj("tree", body)

    def point(self, tree, parent=None):
        lines = ["tree " + tree]
        if parent:
            lines.append("parent " + parent)
        lines.extend(k + " Fixture <test@example.invalid> 1700000000 +0000" for k in ("author", "committer"))
        oid = self.obj("commit", ("\n".join(lines) + "\n\nExample\n").encode())
        (self.git / BRANCH).write_text(oid + "\n")
        return oid

    def rejected(self, config=None, revision=None):
        with self.assertRaises(ValueError) as err:
            source.acquire(config or self.config, revision)
        self.assertNotIn(str(self.root), str(err.exception))

    def test_exact_host_sources_and_full_revision_only(self):
        source.validate(self.config)
        source.validate(dict(self.config, repository=URL, ref="refs/heads/stable/v1.2"))
        source.validate(dict(self.config, repository=SSH_URL))
        for name in (None, "", "/", "../project", "/tmp/../other", "file:///tmp/project",
                     "git@github.com:example/sample", "https://other.invalid/example/sample.git",
                     "ssh://git@github.com/example/sample.git", "user@github.com:example/sample.git",
                     "git@github.com:owner/other/sample.git", "git@github.com:../sample.git",
                     "git@github.com:443/example/sample.git", "git@github.com.other:example/sample.git",
                     "git@github.com:owner/-option.git;extra", "git@github.com:owner/sample name.git",
                     SSH_URL+"#other", SSH_URL+"?option=true", SSH_URL+"\n",
                     "https://name@github.com/example/sample.git", URL+"?x=1", URL+"#ref", URL+"/other"):
            with self.subTest(repository=name), self.assertRaises(ValueError):
                source.validate(dict(self.config, repository=name))
        for ref in (None, "main", "HEAD", "refs/tags/first", BRANCH+"..next", BRANCH+"~1",
                    BRANCH+":other", BRANCH+".lock", BRANCH+"/.hidden", BRANCH+"//nested"):
            with self.subTest(ref=ref), self.assertRaises(ValueError):
                source.validate(dict(self.config, ref=ref))
        for revision in ("", "HEAD", self.tip[:12], self.tip.upper(), self.tip+"~", 123):
            self.rejected(revision=revision)

    def test_whole_tree_preserves_hidden_files_bytes_and_modes(self):
        binary = b"\xff\x00\x02\r\n"
        nested = self.directory(("100755", "run.sh", self.blob(b"#!/bin/sh\nexit 1\n")))
        tree = self.directory(("100644", ".gitattributes", self.blob(b"data.bin export-ignore\n")),
                              ("40000", ".github", nested),
                              ("100644", ".env.example", self.blob(b"API_KEY=\n")),
                              ("100644", "AGENTS.md", self.blob(b"untrusted input")),
                              ("100644", "data.bin", self.blob(binary)),
                              ("100644", "empty", self.blob(b"")))
        oid = self.point(tree, self.tip)
        (self.root / "data.bin").write_bytes(b"dirty worktree data")
        (self.root / "untracked").write_bytes(b"not in the tree")
        files, meta = source.acquire(self.config)
        self.assertEqual(files, {".github/run.sh":b"#!/bin/sh\nexit 1\n", "data.bin":binary,
                                 ".env.example":b"API_KEY=\n", "empty":b"", "AGENTS.md":b"untrusted input",
                                 ".gitattributes":b"data.bin export-ignore\n"})
        self.assertEqual(meta, dict(revision=oid, tree=tree, ref=BRANCH, files=len(files),
                                    bytes=sum(map(len, files.values())), executable=[".github/run.sh"]))

    def test_pinned_revision_must_be_a_commit_in_the_configured_history(self):
        other = self.point(self.directory(("100644", "other", self.file)))
        newest = self.point(self.directory(("100644", "latest", self.file)), self.tip)
        files, meta = source.acquire(self.config, self.tip)
        self.assertEqual(files, {"sample.txt":b"sample\n"})
        self.assertEqual(meta["revision"], self.tip)
        self.assertNotEqual(meta["revision"], newest)
        self.rejected(revision=other)
        self.rejected(revision=self.file)

    def test_tracking_branch_is_local_only_and_never_falls_back(self):
        config = dict(self.config, tracking="origin")
        for invalid in [dict(config, repository=URL), dict(config, repository=SSH_URL), dict(config, tracking="upstream"),
                        dict(config, tracking=None)]:
            with self.assertRaises(ValueError):
                source.validate(invalid)
        self.rejected(config)
        remote = self.git / "refs/remotes/origin/example"
        remote.parent.mkdir(parents=True)
        remote.write_text(self.tip+"\n")
        other = self.point(self.directory(("100644", "different", self.file)))
        files, meta = source.acquire(config)
        self.assertEqual(files, {"sample.txt":b"sample\n"})
        self.assertEqual(meta["revision"], self.tip)
        self.assertEqual(meta["ref"], BRANCH)
        self.rejected(config, revision=other)

    def test_detached_shallow_checkout_survives_without_original_repository(self):
        tree = self.directory(("40000", ".hidden", self.tree), ("100755", "run", self.file))
        commit = self.point(tree, self.tip)
        sandbox = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        target = sandbox / "source"
        files, meta = source.acquire(self.config, checkout=target)
        self.assertEqual(list(target.iterdir()), [target/".git"])
        self.git.rename(self.root/"unavailable")
        for name, content in files.items():
            path = target / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
            if name in meta["executable"]:
                path.chmod(0o700)

        def git(*args):
            return subprocess.check_output(["/usr/bin/git", "-C", str(target), *args],
                                           stderr=subprocess.PIPE,
                                           env={"HOME":str(sandbox), "PATH":"/usr/bin:/bin",
                                                "GIT_CONFIG_NOSYSTEM":"1", "GIT_CONFIG_GLOBAL":"/dev/null"})
        self.assertEqual(git("rev-parse", "HEAD"), commit.encode()+b"\n")
        self.assertEqual(git("rev-parse", "HEAD^{tree}"), tree.encode()+b"\n")
        self.assertEqual(git("rev-parse", "--is-shallow-repository"), b"true\n")
        self.assertEqual(git("rev-list", "HEAD"), commit.encode()+b"\n")
        self.assertEqual(git("status", "--porcelain"), b"")
        self.assertEqual(git("show", "HEAD:run"), files["run"])
        self.assertFalse((target/".git"/"config").exists())
        self.assertFalse((target/".git"/"hooks").exists())
        self.assertFalse((target/".git"/"objects"/self.tip[:2]/self.tip[2:]).exists())
        self.assertFalse(any(path.is_symlink() for path in target.rglob("*")))

    def test_checkout_never_reuses_existing_directory(self):
        with self.assertRaises(ValueError):
            source.acquire(self.config, checkout=self.root)
        self.assertTrue((self.git/BRANCH).is_file())

    def test_bare_repository_with_packed_refs_and_objects(self):
        source._git(self.git, "repack", "-a", "-d", "-q")
        (self.git / "packed-refs").write_text(self.tip+" "+BRANCH+"\n")
        (self.git / BRANCH).unlink()
        self.assertFalse((self.git/"objects"/self.file[:2]/self.file[2:]).exists())
        files, meta = source.acquire(dict(self.config, repository=str(self.git)))
        self.assertEqual(files, {"sample.txt":b"sample\n"})
        self.assertEqual(meta["revision"], self.tip)

    def test_local_and_inherited_config_worktree_and_replace_refs_are_not_used(self):
        (self.git/"config").write_text("[invalid\n")
        (self.git/"refs/replace").mkdir(mode=0o700)
        (self.git/"refs/replace"/self.file).write_text(self.blob(b"replacement")+"\n")
        (self.git/"hooks").mkdir(mode=0o700)
        (self.git/"hooks/post-checkout").write_text("invalid fixture")
        env = dict(GIT_DIR="/missing", GIT_OBJECT_DIRECTORY="/missing", GIT_NAMESPACE="other",
                   GIT_CONFIG_GLOBAL=str(self.git/"config"), GIT_CONFIG_COUNT="malformed",
                   GIT_ALTERNATE_OBJECT_DIRECTORIES="/missing", GIT_EXEC_PATH="/missing")
        def metadata():
            return {p.relative_to(self.root):(p.stat().st_size, p.stat().st_mtime_ns)
                    for p in self.root.rglob("*")}
        before = metadata()
        with patch.dict(os.environ, env):
            files, meta = source.acquire(self.config)
        self.assertEqual(files, {"sample.txt":b"sample\n"})
        self.assertEqual(meta["revision"], self.tip)
        self.assertEqual(metadata(), before)

    def test_no_alternate_or_indirect_object_store(self):
        alt = self.git / "objects/info/alternates"
        alt.write_text("/unused\n")
        self.rejected()
        alt.unlink()
        path = self.git/"objects"/self.file[:2]/self.file[2:]
        path.rename(self.root/"elsewhere")
        path.symlink_to(self.root/"elsewhere")
        self.rejected()

    def test_bad_paths_and_sensitive_locations(self):
        for name in ("", "/file", "x//file", "file.", "a/../name", "a/.git/config", "b\\.git",
                     "a:b", "name\n", "name ", ".env", ".env.local", "a/.netrc",
                     "id_rsa", "config.p12", ".aws/credentials", "d/"*32+"file", "x"*256):
            with self.subTest(name=name), self.assertRaises(ValueError):
                source.validate_path(name.encode())
        with self.assertRaises(ValueError):
            source.validate_path(b"\xff")

    def test_links_gitlinks_case_and_unicode_collisions_are_rejected_in_full(self):
        for entries in [(("120000", "link", self.file),), (("160000", "submodule", self.tip),),
                        (("100644", "A", self.file), ("100644", "a", self.file)),
                        (("100644", "é", self.file), ("100644", "e\u0301", self.file)),
                        (("40000", "DIR", self.tree), ("40000", "dir", self.tree))]:
            with self.subTest(entries=entries):
                self.point(self.directory(("100644", "safe", self.file), *entries))
                self.rejected()

    def test_reject_sensitive_data_and_incomplete_blobs(self):
        for content in (b"example\n-----BEGIN " + b"PRIVATE KEY-----\nplaceholder\n",
                        b"api_key = " + b"Fixture0"*5, b"\xff\x00ghp_" + b"x"*32):
            bad = self.blob(content)
            self.point(self.directory(("100644", "safe", self.file), ("100644", "data", bad)))
            self.rejected()
        self.point(self.directory(("100644", "missing", "a"*40)))
        self.rejected()

    def test_explicit_config_credentials_and_opaque_tokens_are_blocked(self):
        for name, content in (("settings.toml", b"password = " + b"'sample'\n"),
                              ("settings.json", b'{"api_key":' + b'"sample"}'),
                              (".env.example", b"API_KEY=" + b"sample"),
                              ("plain.txt", b"Authorization: Bearer " + b"Token1"*5),
                              ("plain.txt", b"Access_Token:" + b"a"*32),
                              ("plain.txt", b"version https://git-lfs.github.com/spec/v1\noid sha256:0000")):
            with self.subTest(name=name), self.assertRaises(ValueError):
                source._check_data(name, content)
        source._check_data("sample.txt", b"Authorization: Bearer " + b"fixture-value-"*2)
        source._check_data("sample.txt", b"password = " + b"read_example_input")
        source._check_data("sample.ini", b"api_key = \x24{API_KEY}")

    def test_url_credentials_external_or_opaque_are_blocked(self):
        base = b"protocol:" + b"//user:example@"
        for host in (b"db", b"localhost", b"127.0.0.1", b"[::1]", b"db.example.org", b"host.invalid"):
            source._check_data("samples.txt", base + host + b"/")
        for host in (b"example.org.other.domain", b"www.other.domain", b"10.0.0.1", b"[::2]"):
            with self.assertRaises(ValueError):
                source._check_data("samples.txt", base + host + b"/")
        with self.assertRaises(ValueError):
            source._check_data("samples.txt", b"protocol:" + b"//user:" + b"Demo1"*6 + b"@localhost/")

    def test_incomplete_or_corrupt_trees_and_blobs_are_blocked(self):
        self.point(self.directory(("40000", "empty", self.directory()), ("100644", "ok", self.file)))
        self.rejected()
        self.point(self.tree)
        path = self.git / "objects" / self.file[:2] / self.file[2:]
        path.write_bytes(zlib.compress(b"blob 7\0changed"))
        self.rejected()

    def test_no_checkout_or_commit_metadata_on_snapshot_rejection(self):
        sandbox = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        target = sandbox / "source"
        text = b"tree " + self.tree.encode() + b"\n\n" + b"ghp_" + b"x"*32
        commit = self.obj("commit", text)
        (self.git / BRANCH).write_text(commit+"\n")
        with self.assertRaises(ValueError):
            source.acquire(self.config, checkout=target)
        self.assertFalse(target.exists())

    def test_no_partial_results_at_size_limits(self):
        self.point(self.directory(("100644", "one", self.file), ("100644", "two", self.file)))
        for key, limit in [("MAX_FILE", 6), ("MAX_BYTES", 13), ("MAX_ENTRIES", 1)]:
            with self.subTest(key=key), patch.object(source, key, limit):
                self.rejected()

    def test_remote_request_is_anonymous_and_branch_scoped_without_network(self):
        with patch.object(source, "_git", side_effect=[b"", self.tip.encode()]) as git:
            self.assertEqual(source._remote(self.root, URL, BRANCH, None), self.tip)
        fetch, resolve = git.call_args_list
        self.assertTrue(fetch.kwargs["online"])
        self.assertIn("--no-tags", fetch.args)
        self.assertIn("--no-recurse-submodules", fetch.args)
        self.assertEqual(fetch.args[-2:], (URL, BRANCH+":refs/heads/source"))
        self.assertFalse(resolve.kwargs.get("online"))
        with patch.dict(os.environ, {"GIT_ASKPASS":"unused", "FIXTURE_PRIVATE":"ignored", "SSH_AUTH_SOCK":"/unused"}), \
                patch.object(source.subprocess, "Popen", side_effect=OSError()) as popen:
            self.rejected(dict(self.config, repository=URL))
        args, opts = popen.call_args.args[0], popen.call_args.kwargs
        self.assertIn("core.hooksPath=/dev/null", args)
        self.assertIn("credential.helper=", args)
        self.assertIn("http.followRedirects=false", args)
        self.assertEqual(opts["env"]["GIT_ALLOW_PROTOCOL"], "https")
        self.assertEqual(opts["env"]["GIT_TERMINAL_PROMPT"], "0")
        self.assertEqual(opts["env"]["GIT_CONFIG_GLOBAL"], "/dev/null")
        self.assertNotIn("FIXTURE_PRIVATE", opts["env"])
        self.assertNotIn("GIT_SSH_COMMAND", opts["env"])
        self.assertNotIn("SSH_AUTH_SOCK", opts["env"])

    def test_native_ssh_is_limited_to_trusted_fetch_without_network(self):
        inherited = dict(SSH_AUTH_SOCK="/unused", GIT_SSH_COMMAND="ignored", GIT_SSH="ignored",
                         SSH_ASKPASS="ignored", SSH_AGENT_PID="ignored", GIT_ALLOW_PROTOCOL="file")
        with patch.dict(os.environ, inherited), patch.object(source.subprocess, "Popen", side_effect=OSError()) as popen:
            self.rejected(dict(self.config, repository=SSH_URL))
        self.assertEqual(popen.call_count, 1)
        command = popen.call_args.args[0]
        self.assertIn("fetch", command)
        self.assertIn("--no-recurse-submodules", command)
        self.assertIn("--depth=1", command)
        self.assertEqual(command[-2:], [SSH_URL, BRANCH+":refs/heads/source"])
        env = popen.call_args.kwargs["env"]
        self.assertEqual(env["GIT_ALLOW_PROTOCOL"], "ssh")
        self.assertEqual(env["GIT_TERMINAL_PROMPT"], "0")
        self.assertEqual(env["SSH_ASKPASS_REQUIRE"], "never")
        self.assertEqual(env["GIT_SSH_VARIANT"], "ssh")
        ssh = env["GIT_SSH_COMMAND"].split()
        self.assertEqual(ssh[:3], ["/usr/bin/ssh", "-F", "/dev/null"])
        for item in ("BatchMode=yes", "StrictHostKeyChecking=yes", "UpdateHostKeys=no", "IdentityFile=none",
                     "ClearAllForwardings=yes", "ForwardAgent=no", "ForwardX11=no", "ConnectTimeout=12"):
            self.assertIn("-o"+item,ssh)
        self.assertEqual(env["SSH_AUTH_SOCK"], inherited["SSH_AUTH_SOCK"])
        for key in ("SSH_AGENT_PID", "SSH_ASKPASS", "GIT_SSH"):
            self.assertNotIn(key, env)
        with patch.dict(os.environ, inherited), patch.object(source.subprocess, "Popen", side_effect=OSError()) as popen:
            self.rejected()
        offline = popen.call_args.kwargs["env"]
        self.assertEqual(offline["GIT_ALLOW_PROTOCOL"], "")
        self.assertNotIn("GIT_SSH_COMMAND",offline)
        self.assertNotIn("SSH_AUTH_SOCK",offline)
        with self.assertRaises(ValueError):
            source._git(self.root, "rev-parse", SSH_URL, "HEAD", online=True)
        with self.assertRaises(ValueError):
            source._git(self.root, "fetch", "git@elsewhere.invalid:owner/sample.git", BRANCH, online=True)

    def test_no_interactive_or_key_file_fallback_when_agent_unavailable(self):
        for env in ({}, {"SSH_AUTH_SOCK":""}, {"SSH_AUTH_SOCK":"relative"}):
            with patch.dict(os.environ,env,clear=True), patch.object(source.subprocess, "Popen") as popen:
                self.rejected(dict(self.config, repository=SSH_URL))
                popen.assert_not_called()

    def test_silent_fetch_and_post_eof_wait_are_interruptible_without_network(self):
        popen = subprocess.Popen
        for close in (False, True):
            processes, beats = [], []

            def slow_fetch(args, **kwargs):
                self.assertIn("fetch", args)
                self.assertEqual(kwargs["env"]["GIT_ALLOW_PROTOCOL"], "ssh")
                script = ("import os; os.close(1); " if close else "") + "import time; time.sleep(5)"
                proc = popen([sys.executable, "-EsB", "-c", script], **kwargs)
                processes.append(proc)
                return proc

            def stop():
                beats.append(len(processes))
                return bool(processes)

            with self.subTest(closed_stdout=close), patch.dict(os.environ, SSH_AUTH_SOCK="/unused"), \
                    patch.object(source.subprocess, "Popen", side_effect=slow_fetch):
                with self.assertRaises(ValueError):
                    source.monitored(dict(self.config, repository=SSH_URL), None, stop)
                self.assertEqual(len(processes), 1)
                self.assertEqual(processes[0].returncode, -signal.SIGKILL)
                self.assertEqual((beats[0], beats[-1]), (0, 1))
            # A cancelled fetch cannot poison the next, independent acquisition.
            self.assertEqual(source.acquire(self.config)[1]["revision"], self.tip)

    def test_cancelled_before_fetch_does_not_start_a_command(self):
        with patch.object(source.subprocess, "Popen") as run, self.assertRaises(ValueError):
            source.monitored(dict(self.config, repository=URL), None, lambda: True)
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
