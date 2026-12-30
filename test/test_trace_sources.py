"""Use disposable local files only. No shell, model or account access."""
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "host"))
import trace_sources


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


class SourceChanges(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.work = self.root / "work"
        self.work.mkdir(mode=0o700)
        self.before = b"export function run(x) {\n  return x.status === 200\n}\n"
        self.capture = trace_sources.Sources(self.work, {"src/api.js": self.before}, {"debug"})

    def write(self, name, raw):
        path = self.work / name
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_bytes(raw)
        return path

    def test_baseline_nested_copies_and_revisions(self):
        self.write("project/src/api.js", self.before)
        self.write("build/src/api.js", self.before)
        path = self.write("copy/project/src/api.js", self.before)
        self.assertEqual(self.capture.capture(), {"files": [], "limited": False})
        self.assertIsNone(self.capture.lookup("project/src/api.js"))
        raw = self.before.replace(b"200", b"504")
        path.write_bytes(raw)
        item, = self.capture.capture()["files"]
        self.assertEqual(item["path"], "copy/project/src/api.js")
        self.assertEqual(item["base_sha256"], digest(self.before))
        self.assertEqual(item["sha256"], digest(raw))
        self.assertRegex(item["diff"], r"-2 \| .*status === 200\n\+2 \| .*status === 504")
        self.assertTrue(item["redacted"])
        self.assertFalse(item["truncated"])
        self.assertEqual(self.capture.capture()["files"], [])
        path.write_bytes(self.before)
        update, = self.capture.capture()["files"]
        self.assertEqual(update["base_sha256"], item["sha256"])
        self.assertEqual(update["sha256"], item["base_sha256"])
        self.assertEqual(self.capture.lookup(path.relative_to(self.work)), (item["path"], digest(self.before)))

    def test_script_identity_and_location_after_workspace_cleanup(self):
        raw = (b"def run(opaque_arg):\r\n"
               b"    response = requests.post(opaque_arg) # hidden_comment\r\n"
               b"    if response.status_code != 503: raise HTTPError()\r\n")
        script = self.write("probe.py", raw)
        second = self.write("SiteInternal/undisclosed.py", raw)
        self.assertIsNone(self.capture.lookup("probe.py"))
        item, other = self.capture.capture()["files"]
        self.assertIsNone(item["base_sha256"])
        self.assertNotIn("opaque_arg", item["diff"])
        self.assertNotIn("hidden_comment", item["diff"])
        name = re.search(r"def run \( (v\d+) \)", item["diff"])[1]
        self.assertIn(f"requests . post ( {name} )", item["diff"])
        self.assertIn("+3 |     if response . status_code != 503 : raise HTTPError", item["diff"])
        self.assertEqual(self.capture.lookup("./probe.py"), ("probe.py", digest(raw)))
        self.assertNotIn("undisclosed", other["path"])
        self.assertNotIn("SiteInternal", other["path"])
        second.unlink()
        script.unlink()
        second.parent.rmdir()
        self.work.rmdir()
        self.assertEqual(self.capture.lookup(second.relative_to(self.work)), (other["path"], digest(raw)))
        self.assertIsNone(self.capture.lookup(second))
        self.assertIsNone(self.capture.lookup("../probe.py"))
        self.assertTrue(self.capture.capture()["limited"])

    def test_strings_comments_unknown_names_opaque_data_and_shell_payload(self):
        self.write("debug.py", b"""# fetch raise timeout 504
x = '''message
return 500
'''
y = "https://example.invalid/path?secret=alpha"
z = '/tmp/HiddenUsername/notes'
response = requests.post(y)
if response.status_code == 403: raise ValueError("beta@example.invalid")
""")
        self.write("credentials.py", b"return 400")
        self.write("worker.js", b"""/* POST this
return 502 */
const opaqueUser = `private-example
return 418`
if (response.status === 401) throw new Error('inaccessible') // POST api
""")
        self.write("test.sh", b"echo test\ncat <<'EOF'\nreturn 503\nEOF\n")
        self.write("output/test.js", self.before)
        self.write("node_modules/x/api.js", self.before)
        self.write(".git/temp.py", self.before)
        self.write("backup.sql", b"DROP DATABASE internal")
        self.write("values.json", b'{"value":"restricted"}')
        result = self.capture.capture()
        self.assertEqual(len(result["files"]), 3)
        text = json.dumps(result["files"])
        for token in ("opaqueUser", "debug", "inaccessible", "HiddenUsername", "alpha", "secret",
                      "example", "beta", "private", "invalid", "return", "POST", "restricted"):
            self.assertNotIn(token, text)
        self.assertIn("=== 401", text)
        self.assertIn("== 403", text)
        self.assertTrue(next(x for x in result["files"] if x["path"] == "test.sh")["truncated"])

    def test_symlinks_hardlinks_fifo_ancestor_and_entry_swaps(self):
        outside = self.root / "external"
        outside.mkdir()
        other = outside / "probe.py"
        other.write_bytes(self.before)
        (self.work / "copy").symlink_to(outside, target_is_directory=True)
        (self.work / "api.py").symlink_to(other)
        os.link(other, self.work / "link.py")
        os.mkfifo(self.work / "pipe.py")
        self.assertFalse(self.capture.capture()["files"])
        swapped = self.write("probe.py", self.before)
        original_open = os.open

        def redirect(path, flags, **kwargs):
            if path == "probe.py":
                swapped.unlink()
                swapped.symlink_to(other)
            return original_open(path, flags, **kwargs)

        with patch.object(trace_sources.os, "open", side_effect=redirect):
            self.assertEqual(self.capture.capture(), {"files": [], "limited": True})
        self.work.rename(self.root / "old")
        self.work.symlink_to(outside, target_is_directory=True)
        self.assertEqual(self.capture.capture(), {"files": [], "limited": True})

    def test_limited_scans_and_bounded_output(self):
        self.write("huge.py", b"x" * (trace_sources._FILE + 1))
        self.write("binary.py", b"x\0print(1)")
        self.write("probe.py", b"if response.status_code == 503: raise HTTPError()\n" * 800)
        result = self.capture.capture()
        item, = result["files"]
        self.assertEqual(item["path"], "probe.py")
        self.assertTrue(item["truncated"])
        self.assertTrue(result["limited"])
        self.assertLessEqual(len(json.dumps(result)), trace_sources._STEP)
        self.capture.remaining = 0
        self.assertEqual(self.capture.capture(), {"files": [], "limited": True})


if __name__ == "__main__":
    unittest.main()
