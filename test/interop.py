"""Model-free interoperability test. Use a disposable DSH image and synthetic data only."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

SRC = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SRC / 'host'))
from router import Router


def command(root, image, script, *args, inbox=None):
    entry = f"/mail/test/{script}"
    if "MAIL_TEST_PACKAGE" in os.environ:
        package = Path(os.environ["MAIL_TEST_PACKAGE"]).resolve(strict=True)
        if ":" in str(package):
            raise ValueError("Invalid package path")
        for name in ("package.json", "client.mjs", "index.mjs", "cordis.patch.yml", "icon.svg",
                     "locale/en.json", "locale/zh.json"):
            path = package / name
            if not path.resolve().is_relative_to(package) or path.read_bytes() != (SRC / name).read_bytes():
                raise ValueError("Installed package differs from the release")
        version = json.loads((package / "package.json").read_text())["version"]
        plugin = ["-v", f"{package}:/mail/node_modules/dsh-agent-mail:ro", "-e", f"MAIL_TEST_VERSION={version}"]
    else:
        plugin = ["-v", f"{SRC}/index.mjs:/mail/index.mjs:ro",
                  "-v", f"{SRC}/client.mjs:/mail/client.mjs:ro"]
    return ["podman", "run", "--pull=never", "--rm", "-i", "--network", "none", "--read-only",
            "--cap-drop=ALL", "--security-opt=no-new-privileges",
            *plugin,
            "-v", f"{SRC}/test/runtime.mjs:/mail/test/runtime.mjs:ro",
            "-v", f"{SRC}/test/{script}:{entry}:ro",
            "-v", f"{root}/out:/run/agent-mail/out:rw",
            "-v", f"{inbox or root/'in'}:/run/agent-mail/in:ro",
            "--entrypoint", "node", image, entry, *args]


def exercise(root, image):
    def delayed_reply(_root, binary, invocation, started, stop):
        started()
        before = set(router.discovery.live)
        deadline = time.monotonic()+8
        while not router.discovery.live.keys() - before:
            assert not stop()
            assert time.monotonic() < deadline
            time.sleep(.05)
        return dict(nonce='fake', status='answered', result=invocation["input"]["context"][0])

    router = Router(root, dict(binary='/unused',hourly_limit=2,targets={'sample':{'handler':'text-only'}}),
                    runner=delayed_reply, notify=None)
    other = root / 'different-inbox'
    other.mkdir(mode=0o700)
    try:
        for scenario in ("normal", "offline", "split"):
            calls = command(root, image, "probe.mjs", scenario, inbox=other if scenario == 'split' else None)
            print(scenario, flush=True)
            with subprocess.Popen(calls, stdin=subprocess.DEVNULL) as proc:
                try:
                    deadline = time.monotonic() + 30
                    while proc.poll() is None:
                        if time.monotonic() >= deadline:
                            raise TimeoutError(scenario)
                        if scenario != "offline":
                            router.scan(force=False)
                            router.work()
                        time.sleep(.1)
                    assert proc.returncode == 0
                finally:
                    if proc.poll() is None:
                        proc.terminate()
            assert router.db.execute("SELECT COUNT(*) FROM jobs").fetchone()[0] == 1
        assert not list(other.iterdir())
        assert not list((root/'out').glob('hello-*'))
    finally:
        router.close()


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("image", help="trusted local DSH image")
    args = cli.parse_args()
    with tempfile.TemporaryDirectory(dir='/private/tmp') as tmp:
        exercise(Path(tmp), args.image)
    with tempfile.TemporaryDirectory(dir='/private/tmp') as tmp:
        root = Path(tmp)
        for folder in ('out', 'in'):
            (root/folder).mkdir(mode=0o700)
        subprocess.run(command(root,args.image,'unload.mjs'),timeout=20,check=True,stdin=subprocess.DEVNULL)
        assert len(list((root/'out').glob('*.json')))==2
