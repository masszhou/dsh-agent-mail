"""End-to-end offline Cell + disposable Mac release. --live invokes real Codex twice as roles."""
import argparse
import contextlib
import hashlib
import tarfile
import json
from pathlib import Path
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from unittest.mock import patch

from interop import command, SRC, Router
from replay import MAIL, model_request, execute
import plans
import router
import operator_cli
import gate
sys.path.insert(0, str(SRC / "examples"))
from local_release import stage, FILES


def drive(root, image, live, grant, artifact, package):
    cmd = command(root, image, "flow.mjs", grant["revision"], artifact, "live" if live else "fixture")
    if package:
        cmd[2:2] = ["-v",f"{package}:/candidate.tgz:ro"]
        cmd.append("package")
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as cell:
        try:
            for line in cell.stdout:
                if not line.startswith("MODEL "):
                    print(line.rstrip(), flush=True)
                    continue
                assert live and len(line)<65536
                payload = json.loads(line[6:])
                answer = execute(root, shutil.which("codex"), {"build":model_request,"input":payload},
                                 lambda:None,lambda:False,timeout=90)["decision"]
                print("DSH model chose",answer["action"],flush=True)
                cell.stdin.write(json.dumps(answer)+"\n")
                cell.stdin.flush()
            assert cell.wait(timeout=10)==0
        finally:
            if cell.poll() is None:
                cell.terminate()


@contextlib.contextmanager
def worker(root, route, live):
    if live:
        with subprocess.Popen([*MAIL,"--root",str(root),"serve","--no-notifications"]) as proc:
            try:
                for _ in range(100):
                    assert proc.poll() is None
                    if (root/"private/mail-v2.sqlite").exists():
                        break
                    time.sleep(.1)
                yield
            finally:
                if proc.poll() is None:
                    proc.send_signal(signal.SIGTERM)
                proc.wait(timeout=10)
        return
    def ready(binary, path, goal, started, stop, timeout):
        started()
        return "ready"
    def serve():
        instance = Router(root, route, notify=None)
        try:
            while not done.is_set():
                instance.scan(force=False)
                instance.work()
                done.wait(.04)
        finally:
            instance.close()
    with patch.object(operator_cli,"run",ready), patch.object(gate,"run",return_value=0):
        done = threading.Event()
        th = threading.Thread(target=serve)
        th.start()
        try:
            yield
        finally:
            done.set()
            th.join(timeout=10)


def candidate(package, path, m):
    # The package stays opaque to the model. Linux reads a separate read-only
    # copy. The Host gate inspects the archive listing without extracting it.
    expected = {"package.json","index.mjs","client.mjs","icon.svg","README.md","LICENSE",
                "cordis.patch.yml","locale/en.json","locale/zh.json"}
    with tarfile.open(package, "r:gz") as archive:
        assert len(archive.getmembers()) == len(expected)
        for item in archive.getmembers():
            name = item.name.removeprefix("package/")
            assert item.isfile() and item.name == "package/"+name and name in expected
            assert archive.extractfile(item).read() == (SRC/name).read_bytes()
            expected.remove(name)
    assert not expected
    files = {"package.tgz": package.read_bytes(),
             "verify.sh": b'test "$(uname -s)" = Darwin\n/usr/bin/tar -tzf package.tgz | /usr/bin/grep -qx package/index.mjs\n',
             "operator.sh": b'test "$(uname -s)" = Darwin\n/usr/bin/grep -q dsh-agent-mail package.json\n',
             "package.json": (SRC/"package.json").read_bytes()}
    for name, raw in files.items():
        (Path(m["source"])/name).write_bytes(raw)
    m.update(project="mail-package",target="mac-package",artifacts=["package.tgz"],opaque=["package.tgz"],
             goal="Run /bin/sh -eu ./operator.sh once to check the Mac package metadata. Return ready only on exit 0.",
             files={name:hashlib.sha256(raw).hexdigest() for name,raw in files.items()})
    path.write_text(json.dumps(m))
    return files


def run(base, image, live, package=None):
    root = base/"mail"
    router.init(root)
    route = dict(binary=shutil.which("codex") if live else sys.executable,
                 hourly_limit=4,targets={"host-codex":dict(handler="text-only")})
    router.write(root/"route.json",route)
    path, m = stage(base,root)
    files = candidate(package,path,m) if package else FILES
    grant = plans.authorize(root,route,path,router.now())
    name, = m["artifacts"]
    artifact = plans.digest({name:m["files"][name]})
    with worker(root,route,live):
        drive(root,image,live,grant,artifact,package)
    with contextlib.closing(sqlite3.connect(root/"private/mail-v2.sqlite")) as db:
        events = [row[0] for row in db.execute("SELECT code FROM events ORDER BY rowid")]
        print("Host events",events)
        assert events == ["ACCEPTED","CELL_CHECK_REQUIRED","ACCEPTED","CELL_REPORTED","DISPATCHING","OPERATOR_STARTED",
                          "HOST_CHECK_STARTED","HOST_CHECK_PASSED","PROMOTING","PROMOTED"]
        assert db.execute("SELECT COUNT(*) FROM deliveries").fetchone()[0]==2
    assert (base/"published/current"/name).read_bytes()==files[name]
    print("Verified local promotion, original bytes and one dispatch")


if __name__=="__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("image")
    cli.add_argument("--live",action="store_true",help="Run real model calls and Mac gate on synthetic data")
    cli.add_argument("--package",type=Path,help="Verify and promote this checkout's npm pack archive in the fixture")
    args = cli.parse_args()
    with tempfile.TemporaryDirectory(dir="/private/tmp") as tmp:
        run(Path(tmp),args.image,args.live,args.package.resolve(strict=True) if args.package else None)
