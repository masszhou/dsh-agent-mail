"""Private, expiring Host authorizations. A mailbox request is never an authorization."""
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile
from datetime import datetime, timedelta

from check import decode, read_file
from policy import TARGET, SENSITIVE, read_approved, valid_text, valid_files
import promotion

HEX = r"[0-9a-f]{64}"
STAMP = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z"
MAX_ACTIVE = 12
MODES = ("host-verify", "host-release")
FIELDS = {"target", "project", "source", "files", "goal", "gate", "artifacts",
          "cell_check", "expires_at", "promotion"}


def canonical(data):
    return json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def digest(data):
    return hashlib.sha256(canonical(data).encode()).hexdigest()


def match(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value)


def require(ok):
    if not ok:
        raise ValueError("Invalid local plan or approval")


def private(path, directory=False):
    st = path.lstat()
    require(st.st_uid == os.getuid() and not st.st_mode & 0o077 and
            (stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode) and st.st_nlink == 1))


def check_manifest(m, root):
    require(isinstance(m, dict) and FIELDS <= set(m) <= FIELDS | {"opaque", "hold", "revision"})
    if "revision" in m:
        # A Host-supplied commit label from a trusted build, never a selector.
        # The independent file pins remain mandatory.
        require(match(r"[a-f0-9]{40}(?:[a-f0-9]{24})?", m["revision"]))
    if "hold" in m:
        hold = m["hold"]
        require(isinstance(hold, dict) and set(hold) == {"kind", "note"}
                and hold["kind"] in ("auth", "roadmap") and valid_text(hold["note"])
                and len(hold["note"]) <= 240 and not SENSITIVE.search(hold["note"]))
    require(all(match(TARGET, m[k]) for k in ("target", "project")))
    require(m["cell_check"] is None or match(TARGET, m["cell_check"]))
    require(match(STAMP, m["expires_at"]))
    datetime.fromisoformat(m["expires_at"])
    require(valid_text(m["goal"]) and len(m["goal"].encode()) <= 2048 and not SENSITIVE.search(m["goal"]))
    files = m["files"]
    require(isinstance(files, dict) and all(match(HEX, v) for v in files.values()))
    require(valid_files(dict(handler="files-read", directory=m["source"], files=list(files))))
    require(len({n.lower() for n in files}) == len(files))
    require(all(all(part[-1] not in " ." for part in name.split("/")) for name in files))
    require(not any(name.lower().endswith(("agents.md", "agents.override.md")) for name in files))
    require(isinstance(m["gate"], str) and m["gate"] in files and m["gate"].endswith(".sh"))
    outputs = m["artifacts"]
    require(isinstance(outputs, list) and outputs and all(isinstance(s, str) and s in files for s in outputs)
            and len(set(outputs)) == len(outputs) and m["gate"] not in outputs)
    opaque = m.get("opaque", [])
    require(isinstance(opaque, list) and all(isinstance(s, str) and s in outputs for s in opaque)
            and len(opaque) == len(set(opaque)))
    paths = [root.resolve(), Path(m["source"])]
    if m["promotion"] is not None:
        require(isinstance(m["promotion"], dict) and promotion.validate(m["promotion"]))
        paths.append(Path(m["promotion"]["directory"]))
    for i, path in enumerate(paths):
        require(path.is_absolute() and ".." not in path.parts)
        require(not any(path.is_relative_to(p) or p.is_relative_to(path) for p in paths[:i]))
    return m


def snapshot(manifest):
    """Read each Host-selected byte once and check against the independent pins."""
    remaining = 16 * 1024 * 1024
    text_budget = 1024 * 1024
    files = {}
    for name, expected in manifest["files"].items():
        raw = read_approved(manifest["source"], name, remaining)
        require(hashlib.sha256(raw).hexdigest() == expected)
        # Opaque payloads may be binary. They are never exposed to the model.
        if name not in manifest.get("opaque", []):
            text_budget -= len(raw)
            require(text_budget >= 0)
            text = raw.decode("utf-8").replace("\r\n", "\n")
            require(valid_text(text) and not SENSITIVE.search(text))
        files[name] = raw
        remaining -= len(raw)
    return files


def mode(m):
    return "host-verify" if m["promotion"] is None else "host-release"


def public(record):
    m = record["manifest"]
    return dict(target=m["target"], id=digest(record), project=m["project"], revision=m.get("revision") or digest(m["files"]),
                cell_check=m["cell_check"], expires_at=m["expires_at"])


def phase(db, record, now):
    if record["manifest"]["expires_at"] <= now:
        return "expired"
    if db is None or not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='plan_runs'").fetchone():
        return "available"
    row = db.execute("""SELECT j.state,j.code FROM plan_runs r
                       JOIN jobs j ON j.id=COALESCE(r.continuation,r.origin)
                       WHERE r.plan=?""", (digest(record),)).fetchone()
    if not row:
        # A delivery can expire in transit or be cancelled before the worker
        # binds it. Deduplication will always link another run to that job.
        key = digest([record["manifest"]["target"], "run:" + digest(record), []])
        ended = db.execute("SELECT state FROM jobs WHERE task_key=? AND state IN ('expired','cancelled') LIMIT 1",
                           (key,)).fetchone()
        if ended:
            return ended[0]
        return "available"
    return "waiting_cell" if row[1] == "CELL_CHECK_REQUIRED" else row[0]


def offers(records, db, now):
    return {key:record for key,record in records.items()
            if phase(db, record, now) in ("available", "waiting_cell")}


@contextlib.contextmanager
def locked(root):
    # Serialize revoke/replace with the final local promotion, never with an agent turn.
    fd = os.open(root/"private"/"plans.lock", os.O_NOFOLLOW | os.O_CREAT | os.O_RDWR, 0o600)
    with os.fdopen(fd, "r+b") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        yield


def records(root, route, now, *, include_expired=False):
    directory = root / "private/plans"
    try:
        private(directory, True)
    except FileNotFoundError:
        return {}
    result = {}
    for path in sorted(directory.glob("*.json")):
        private(path)
        record = decode(read_file(path, 32768))
        require(isinstance(record, dict) and set(record) in ({"manifest", "generation"},
                                                             {"manifest", "generation", "predecessor"}))
        require("predecessor" not in record or match(HEX, record["predecessor"]))
        require(match(HEX, record["generation"]))
        m = check_manifest(record["manifest"], root)
        require(path.name == m["target"] + ".json" and m["target"] not in route["targets"])
        if include_expired or m["expires_at"] > now:
            result[m["target"]] = record
    require(len(result) <= MAX_ACTIVE and len(result) + len(route["targets"]) <= 128)
    return result


def active(root, route, now):
    try:
        return records(root, route, now)
    except (ValueError, RecursionError, TypeError, OSError, OverflowError):
        return {}


def outside(a, b):
    # APFS can have several spellings for a directory, including case aliases.
    require(not any(parent.samefile(b) for parent in (a, *a.parents)))


def authorize(root, route, path, now, *, predecessor=None, db=None):
    # Only a local operator or trusted release controller can install a manifest.
    # It must never come from the mailbox, a repository checkout or a Cell mount.
    # A private intake distinct from in/ and out/. A path supplied by a
    # caller is only the name of a local file, never a URL or sender path.
    intake = root / "private/approvals"
    private(intake, True)
    require(path.parent == intake and match(r"[a-z][a-z0-9-]{0,47}\.json", path.name))
    private(path)
    m = check_manifest(decode(read_file(path, 24576)), root)
    require(m["target"] not in route["targets"])
    require(timedelta(0) < datetime.fromisoformat(m["expires_at"]) - datetime.fromisoformat(now)
            <= timedelta(days=7))
    source = Path(m["source"])
    require(source.resolve(strict=True) == source)
    private(source, True)
    outside(source, root)
    outside(root, source)
    snapshot(m)
    if m["promotion"] is not None:
        dst = Path(m["promotion"]["directory"])
        private(dst, True)
        require(dst.resolve(strict=True) == dst)
        for other in (root, source):
            outside(dst, other)
            outside(other, dst)
    with locked(root):
        directory = root / "private/plans"
        directory.mkdir(mode=0o700, exist_ok=True)
        existing = records(root, route, now, include_expired=True)
        projects = list((root/"private/grants").glob("*.json"))
        require(not (root/"private/grants"/(m["target"]+".json")).exists())
        if predecessor is None:
            require(len(existing) < MAX_ACTIVE and len(existing) + len(route["targets"]) + len(projects) < 128
                    and m["target"] not in existing)
        else:
            # A trusted local builder may advance the same channel after a
            # successful delivery. Never replace work in flight or an unknown
            # release. An old build event cannot silently roll a channel back.
            previous = existing.get(m["target"])
            require(db is not None and previous and match(HEX, predecessor))
            if previous["manifest"] == m:
                # The builder may have lost the command's output. No rearming.
                require(previous.get("predecessor") == predecessor)
                return public(previous)
            require(digest(previous) == predecessor)
            prior = previous["manifest"]
            require(prior["project"] == m["project"] and mode(prior) == mode(m))
            row = db.execute("""SELECT j.state, j.code FROM plan_runs r JOIN jobs j
                             ON j.id=COALESCE(r.continuation,r.origin) WHERE r.plan=?""",
                             (predecessor,)).fetchone()
            require(row and row[0] == "completed" and row[1] in ("HOST_VERIFIED","PROMOTED","ALREADY_PROMOTED"))
            require(public(previous)["revision"] != (m.get("revision") or digest(m["files"])))
            if m["promotion"] is not None:
                require(m["promotion"]["directory"] == prior["promotion"]["directory"]
                        and m["promotion"]["previous"] == predecessor)
        record = dict(generation=secrets.token_hex(32), manifest=m)
        if predecessor is not None:
            record["predecessor"] = predecessor
        with tempfile.NamedTemporaryFile(dir=directory, delete=False) as f:
            try:
                f.write(canonical(record).encode())
                f.flush()
                os.fsync(f.fileno())
                f.close()
                # Publish a single-link record. The exclusive lock also guards revocation.
                os.replace(f.name, directory / (m["target"] + ".json"))
                sync(directory)
            finally:
                Path(f.name).unlink(missing_ok=True)
    return public(record)


def sync(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def revoke(root, target, plan):
    require(match(TARGET, target) and match(HEX, plan))
    with locked(root):
        directory = root / "private/plans"
        private(directory, True)
        path = directory / (target + ".json")
        private(path)
        require(digest(decode(read_file(path, 32768))) == plan)
        path.unlink()
        sync(directory)
