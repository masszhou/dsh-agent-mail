"""One regression entry point. Local fixtures only, never an actual model call."""

import argparse
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def run(*cmd, timeout=90):
    subprocess.run(cmd, check=True, cwd=ROOT, timeout=timeout)


def python(*args):
    run(sys.executable, "-EsB", *args)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--image", help="Opt into disconnected containers using a trusted local DSH image")
    args = cli.parse_args()
    if args.image and (args.image.startswith("-") or any(c.isspace() for c in args.image)):
        cli.error("Pass a local image name")
    run("node", "--test", *sorted(str(path.relative_to(ROOT)) for path in (ROOT / "test").glob("*.test.mjs")))
    # Includes the local mailbox, CLI subprocesses and recovery upgrade matrix.
    run(sys.executable, "-EsB", "-m", "unittest", "discover", "-s", "test", timeout=240)
    python("test/window_interop.py")
    python("test/recovery.py")
    python("test/recovery.py", "--rounds", "12", "--limit", "4")
    python("test/endurance.py")
    if args.image:
        for case in ("interop", "provider", "checks", "cross_language", "offline", "resume", "two_cells", "pause", "flow", "standing"):
            print("Isolated integration", case, flush=True)
            python(f"test/{case}.py", args.image)
    print("Fixture suite passed", "with containers" if args.image else "without containers")


if __name__ == "__main__":
    main()
