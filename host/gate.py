"""A separate Mac check on the original pinned snapshot, never the agent's scratch copy."""
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import time

from check import Uncertain

# Deny by default. Allow system dependencies and read access to a new snapshot only.
PROFILE = """(version 1)
(deny default)
(import "dyld-support.sb")
(allow process-fork process-exec sysctl-read)
(allow file-read-metadata (literal "/") (literal "/private") (literal "/private/tmp") (literal "/usr"))
(allow file-read* (subpath "/bin") (subpath "/usr/bin") (subpath "/usr/lib") (subpath "/usr/share") (subpath "/System/Library")
    (subpath "/Library/Apple") (literal "/dev/null") (subpath (param "SNAPSHOT")))
(allow file-write-data (literal "/dev/null"))
"""


def stage(work, files):
    for name, data in files.items():
        path = work / name
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with path.open("xb") as f:
            f.write(data)


def run(files, gate, stop, timeout=60):
    with tempfile.TemporaryDirectory(dir="/private/tmp") as tmp:
        work = Path(tmp).resolve()
        stage(work, files)
        if stop():
            raise Uncertain()
        cmd = ["/usr/bin/sandbox-exec", "-D", "SNAPSHOT=" + str(work), "-p", PROFILE,
               "/bin/sh", "-eu", "./" + gate]
        with subprocess.Popen(cmd, cwd=work, env={"PATH": "/usr/bin:/bin", "HOME": str(work), "LC_ALL": "C"},
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              start_new_session=True) as proc:
            try:
                deadline = time.monotonic() + timeout
                while proc.poll() is None:
                    if stop() or time.monotonic() >= deadline:
                        raise Uncertain()
                    time.sleep(.1)
                return proc.returncode if 0 <= proc.returncode <= 124 else None
            finally:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
