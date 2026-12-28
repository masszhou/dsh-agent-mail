"""Real, pinned Podman checks and DSH registry. No external model or account access."""
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from interop import command, Router


def exercise(root, image):
    image_id = subprocess.check_output(["podman","image","inspect","--format","{{.Id}}",image],
                                       text=True).strip()
    source = root / "approved"
    source.mkdir(mode=0o700)
    content = b"sample\r\n"
    (source / "sample.txt").write_bytes(content)
    (source / "other.txt").write_bytes(b"excluded")
    program = """
const fs = require('node:fs')
const assert = require('node:assert/strict')
assert.equal(process.cwd(),'/input')
assert.equal(process.getuid(),65534)
assert.deepEqual(fs.readdirSync('.'), ['sample.txt'])
assert.deepEqual(fs.readFileSync('sample.txt'), Buffer.from([115,97,109,112,108,101,13,10]))
assert.throws(() => fs.writeFileSync('sample.txt','edited'), {code:'EROFS'})
assert(!fs.existsSync('/run/agent-mail'))
assert(!process.env.HTTP_PROXY)
process.exit(Number(process.argv[1]))
"""
    targets = {name:dict(handler="isolated-check", directory=str(source), files=["sample.txt"],
                         check=dict(image=image_id, argv=["node","-e",program,str(code)]))
               for name,code in (("check",0),("fail",7))}
    calls = []

    def fixture(_, binary, data, started, stop):
        started()
        calls.append(data["input"]["check_exit"])
        return dict(nonce="fixture", status="answered", result="Synthetic review")

    worker = Router(root, dict(binary="/unused",targets=targets,hourly_limit=3), runner=fixture, notify=None)
    try:
        cmd = command(root, image, "checks.mjs")
        with subprocess.Popen(cmd, stdin=subprocess.DEVNULL) as proc:
            try:
                until = time.monotonic() + 60
                while proc.poll() is None:
                    if time.monotonic() > until:
                        raise TimeoutError()
                    worker.scan(force=False)
                    worker.work()
                    time.sleep(.05)
                assert proc.returncode == 0
            finally:
                if proc.poll() is None:
                    proc.terminate()
        assert calls == [0,0,7]
        assert worker.db.execute("SELECT COUNT(*) FROM deliveries").fetchone()[0] == 5
        assert worker.db.execute("SELECT COUNT(*) FROM jobs").fetchone()[0] == 3
        assert (source / "sample.txt").read_bytes() == content
    finally:
        worker.close()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir="/private/tmp") as tmp:
        exercise(Path(tmp), sys.argv[1])
