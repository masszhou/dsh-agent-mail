"""Optional Host-pinned check. An envelope cannot select a command, mount or image."""
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time

from check import Uncertain


def valid_check(config):
    if set(config) != {"image", "argv"}:
        return False
    argv, image = config["argv"], config["image"]
    return (isinstance(image, str) and re.fullmatch(r"[a-f0-9]{64}", image)
            and isinstance(argv, list) and 1 <= len(argv) <= 32
            and all(isinstance(arg, str) and 0 < len(arg) <= 512 and "\x00" not in arg for arg in argv)
            and re.fullmatch(r"[A-Za-z0-9/][A-Za-z0-9_./-]*", argv[0]))


def arguments(binary, snapshot, spec):
    return [binary, "run", "--pull=never", "--rm", "--network=none", "--http-proxy=false",
            "--read-only", "--image-volume=ignore", "--no-healthcheck", "--log-driver=none",
            "--cap-drop=ALL", "--security-opt=no-new-privileges", "--user=65534:65534",
            "--pids-limit=64", "--memory=256m", "--cpus=1", "--timeout=20", "--workdir=/input",
            "--volume", f"{snapshot}:/input:ro", "--entrypoint", spec["argv"][0],
            spec["image"], *spec["argv"][1:]]


def run(files, spec, stop):
    """Only the fixed check's exit status crosses the container boundary."""
    binary = next((p for p in ("/opt/homebrew/bin/podman", "/usr/local/bin/podman")
                   if os.access(p, os.X_OK)), None)
    if not binary:
        return None
    with tempfile.TemporaryDirectory(dir="/private/tmp") as tmp:
        snapshot = Path(tmp) / "snapshot"
        snapshot.mkdir()
        for file in files:
            dest = snapshot / file["name"]
            dest.parent.mkdir(parents=True, exist_ok=True)
            with dest.open("xb") as stream:
                stream.write(file["text"].encode())
            dest.chmod(0o444)
        for folder in snapshot.rglob("*"):
            if folder.is_dir():
                folder.chmod(0o755)
        snapshot.chmod(0o755)
        if stop():
            raise Uncertain()
        env = dict(HOME=str(Path.home()), PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin")
        with subprocess.Popen(arguments(binary, snapshot, spec), env=env, cwd=tmp,
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL) as proc:
            deadline = time.monotonic() + 35
            try:
                while proc.poll() is None:
                    if stop() or time.monotonic() > deadline:
                        raise Uncertain()
                    time.sleep(.15)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
            # Podman uses 125-127 for invocation errors. Signals or timeouts
            # never constitute evidence that a check ran to completion.
            return proc.returncode if 0 <= proc.returncode < 125 else None
