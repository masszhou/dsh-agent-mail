"""Generate a private, disposable cross-platform release example. No secrets or services."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import hashlib
import json
import os
import sys

FILES = {
    "report.csv": b"item,count\napples,3\npears,4\n",
    "verify.sh": b'''test "$(uname -s)" = Darwin
test "$(cat report.csv)" = "$(printf 'item,count\\napples,3\\npears,4')"
''',
}


def stage(base, root, *, release=True, cell_check="linux-export"):
    src = base / "input"
    src.mkdir(mode=0o700)
    for name, raw in FILES.items():
        (src / name).write_bytes(raw)
    dst = base / "published"
    dst.mkdir(mode=0o700)
    manifest = dict(
        target="mac-export", project="sample-export", source=str(src),
        files={k: hashlib.sha256(v).hexdigest() for k, v in FILES.items()},
        goal="Run /bin/sh -eu ./verify.sh once. Return ready only if the Mac test exits 0.",
        gate="verify.sh", artifacts=["report.csv"], cell_check=cell_check,
        expires_at=(datetime.now(timezone.utc) + timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        promotion=dict(directory=str(dst), previous=None) if release else None,
    )
    folder = root / "private/approvals"
    folder.mkdir(mode=0o700, exist_ok=True)
    approval = folder / "sample.json"
    with approval.open("x") as f:
        os.fchmod(f.fileno(), 0o600)
        json.dump(manifest, f)
    return approval, manifest


if __name__ == "__main__":
    os.umask(0o077)
    base = Path(sys.argv[1]).resolve(strict=True)
    root = base / "mail"
    if not (root/"route.json").is_file() or set(base.iterdir()) != {root}:
        raise SystemExit("Use a new private example directory containing only an initialized mail root.")
    stage(base, root)
    print("Sample prepared. No active grant until the Host authorizes sample.")
