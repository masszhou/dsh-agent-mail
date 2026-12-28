"""Publish pinned data files locally. The Host owns policy, bytes and destination.

The destination must start empty, mode 0700. Readers use current/<name>.
Only a relative symlink moves. A pending commit fences an interrupted switch
until the Host reconciles the pointer and manifests. No release is ever run.
"""
from contextlib import contextmanager, ExitStack
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat

from check import decode, Uncertain

_STATE = ".agent-mail-release-v1"
_PENDING = ".pending"
_NEXT = ".next"
_LIMIT = 16 * 1024 * 1024
_READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK


def _id(value):
    return isinstance(value, str) and bool(re.fullmatch(r"[a-f0-9]{64}", value))


def validate(config):
    if not isinstance(config, dict) or set(config) != {"directory", "previous"}:
        return False
    path = config["directory"]
    return (isinstance(path, str) and path.startswith("/") and path != "/"
            and all(part not in ("", ".", "..") for part in path[1:].split("/"))
            and not re.search(r"[\x00-\x1f\x7f\ud800-\udfff]", path)
            and (config["previous"] is None or _id(config["previous"])))


def _require(ok):
    if not ok:
        raise ValueError("Invalid release store")


@contextmanager
def _directory(parent, name, *, ancestor=False):
    fd = os.open(name, _READ | os.O_DIRECTORY, dir_fd=parent)
    try:
        info = os.fstat(fd)
        if ancestor:
            _require(info.st_uid in (0, os.getuid()))
            _require(not (info.st_mode & 0o022) or info.st_mode & stat.S_ISVTX)
        else:
            _require(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700)
        yield fd
    finally:
        os.close(fd)


@contextmanager
def _locked(path):
    with ExitStack() as stack:
        parts = Path(path).parts
        fd = None
        for i, part in enumerate(parts):
            fd = stack.enter_context(_directory(fd, part, ancestor=i < len(parts) - 1))
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield fd


def _write(parent, name, content):
    fd = os.open(name, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=parent)
    with os.fdopen(fd, "wb") as file:
        _require(file.write(content) == len(content))
        file.flush()
        os.fsync(file.fileno())


def _read(parent, name, limit):
    before = os.stat(name, dir_fd=parent, follow_symlinks=False)
    _require(stat.S_ISREG(before.st_mode))
    with os.fdopen(os.open(name, _READ, dir_fd=parent), "rb") as file:
        info = os.fstat(file.fileno())
        _require(os.path.samestat(before, info) and info.st_nlink == 1
                 and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o600
                 and info.st_size <= limit)
        data = file.read(limit + 1)
        after = os.fstat(file.fileno())
        _require(len(data) == info.st_size == after.st_size and after.st_mtime_ns == info.st_mtime_ns)
        return data


def _tree(files):
    _require(isinstance(files, dict) and 1 <= len(files) <= 256)
    tree = {}
    for name, value in files.items():
        _require(isinstance(name, str) and len(name) <= 240)
        parts = name.split("/")
        _require(all(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_. -]*", p) and p[-1] not in ". " for p in parts))
        node = tree
        for part in parts[:-1]:
            node = node.setdefault(part, {})
            _require(isinstance(node, dict))
        _require(parts[-1] not in node)
        node[parts[-1]] = value
    return tree


def _materialize(fd, tree, *, create, stop=None):
    if not create:
        _require(set(os.listdir(fd)) == set(tree))
    for name, value in tree.items():
        if isinstance(value, dict):
            if create:
                os.mkdir(name, 0o700, dir_fd=fd)
            with _directory(fd, name) as child:
                _materialize(child, value, create=create, stop=stop)
        elif create:
            _require(not stop())
            _write(fd, name, value)
        else:
            _require(hashlib.sha256(_read(fd, name, _LIMIT)).hexdigest() == value)
    if create:
        os.fsync(fd)


def _record(root, name):
    row = decode(_read(root, name, 131072))
    _require(isinstance(row, dict) and set(row) == {"plan", "previous", "files"})
    if row["plan"] is None:
        _require(row["previous"] is None and row["files"] == {})
    else:
        _require(_id(row["plan"]) and (row["previous"] is None or _id(row["previous"]))
                 and row["previous"] != row["plan"] and isinstance(row["files"], dict)
                 and all(_id(h) for h in row["files"].values()))
        _tree(row["files"])
    return row


def _pointer(root, plan, name="current"):
    if plan is None:
        _require(name not in os.listdir(root))
    else:
        info = os.stat(name, dir_fd=root, follow_symlinks=False)
        _require(stat.S_ISLNK(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1
                 and os.readlink(name, dir_fd=root) == "releases/" + plan)


def _verify(root, record, *, current=True):
    plan = record["plan"]
    if current:
        _pointer(root, plan)
    if plan is None:
        _require(record["files"] == {})
        return
    with _directory(root, "releases") as versions, _directory(versions, plan) as version:
        _materialize(version, _tree(record["files"]), create=False)


def _switch(root, plan):
    if plan is None:
        os.unlink("current", dir_fd=root)
    else:
        os.symlink("releases/" + plan, _NEXT, dir_fd=root)
        os.replace(_NEXT, "current", src_dir_fd=root, dst_dir_fd=root)
    os.fsync(root)


def _commit(root, prior, candidate, stop):
    # Keep the old manifest committed until we have re-read the installed bytes.
    # Never infer success from a symlink after a crash or replay a pending commit.
    try:
        _write(root, _PENDING, json.dumps(candidate).encode())
        os.fsync(root)
        if stop():
            os.unlink(_PENDING, dir_fd=root)
            os.fsync(root)
            return "RELEASE_BLOCKED"
        _pointer(root, prior["plan"])
        _switch(root, candidate["plan"])
        try:
            _verify(root, candidate)
            _require(not stop())
            _pointer(root, candidate["plan"])
        except (ValueError, OSError):
            # Do not overwrite an unexpected replacement by another operator.
            _pointer(root, candidate["plan"])
            _switch(root, prior["plan"])
            _verify(root, prior)
            os.unlink(_PENDING, dir_fd=root)
            os.fsync(root)
            return "RELEASE_ROLLED_BACK"
        os.replace(_PENDING, _STATE, src_dir_fd=root, dst_dir_fd=root)
        os.fsync(root)
        return "PROMOTED"
    except (ValueError, OSError):
        raise Uncertain() from None


def _promote(root, previous, candidate, files, stop):
    names = set(os.listdir(root))
    if not names:
        if previous is not None:
            return "STALE_RELEASE"
        prior = {"plan": None, "previous": None, "files": {}}
        os.mkdir("releases", 0o700, dir_fd=root)
        _write(root, _STATE, json.dumps(prior).encode())
        os.fsync(root)
    else:
        if _STATE in names and (_PENDING in names or _NEXT in names):
            raise Uncertain()
        _require(names in ({_STATE, "releases"}, {_STATE, "releases", "current"}))
        prior = _record(root, _STATE)
        _verify(root, prior)
    if stop():
        return "RELEASE_BLOCKED"
    if prior == candidate:
        return "ALREADY_PROMOTED"
    if prior["plan"] != previous:
        return "STALE_RELEASE"
    plan = candidate["plan"]
    with _directory(root, "releases") as versions:
        # Exclusive mkdir prevents reactivating a retired or partially written plan.
        os.mkdir(plan, 0o700, dir_fd=versions)
        with _directory(versions, plan) as version:
            _materialize(version, files, create=True, stop=stop)
        os.fsync(versions)
    _verify(root, candidate, current=False)
    if stop():
        return "RELEASE_BLOCKED"
    return _commit(root, prior, candidate, stop)


def promote(config, plan, files, stop):
    """Compare-and-switch an approved file set, without accepting Cell input."""
    try:
        _require(validate(config) and _id(plan) and plan != config["previous"] and isinstance(files, dict)
                 and all(isinstance(v, bytes) for v in files.values())
                 and sum(map(len, files.values())) <= _LIMIT)
        tree = _tree(files)
        record = {"plan": plan, "previous": config["previous"],
                  "files": {k: hashlib.sha256(v).hexdigest() for k, v in files.items()}}
        if stop():
            return "RELEASE_BLOCKED"
        with _locked(config["directory"]) as root:
            return _promote(root, config["previous"], record, tree, stop)
    except (ValueError, OSError, RecursionError):
        return "RELEASE_BLOCKED"


def _reconcile(root, candidate):
    names = set(os.listdir(root))
    _require(names - {"current", _NEXT, _PENDING} == {_STATE, "releases"})
    _require(_NEXT not in names or _PENDING in names)
    state = _record(root, _STATE)
    plan = candidate["plan"]
    with _directory(root, "releases") as versions:
        staged = plan in os.listdir(versions)
    if _PENDING not in names:
        _verify(root, state)
        if state == candidate:
            return "PROMOTED"
        _require(state["plan"] == candidate["previous"])
        if staged:
            _verify(root, candidate, current=False)
        return "RELEASE_ROLLED_BACK"

    # A pending record is created only after the candidate is fully staged.
    # Require both intact versions, the expected predecessor and a matching
    # journal before finalizing a switch or discarding an uninstalled pointer.
    _require(state["plan"] == candidate["previous"] and _record(root, _PENDING) == candidate)
    _verify(root, state, current=False)
    _verify(root, candidate, current=False)
    _require(_record(root, _STATE) == state and _record(root, _PENDING) == candidate)
    if "current" in names and os.readlink("current", dir_fd=root) == "releases/" + plan:
        # A leftover .next here could be a rollback in progress. Never use it.
        _require(_NEXT not in names)
        _pointer(root, plan)
        os.replace(_PENDING, _STATE, src_dir_fd=root, dst_dir_fd=root)
        os.fsync(root)
        _require(_record(root, _STATE) == candidate)
        _verify(root, candidate)
        return "PROMOTED"

    _pointer(root, state["plan"])
    if _NEXT in names:
        _pointer(root, plan, _NEXT)
        os.unlink(_NEXT, dir_fd=root)
        os.fsync(root)
    os.unlink(_PENDING, dir_fd=root)
    os.fsync(root)
    _verify(root, state)
    return "RELEASE_ROLLED_BACK"


def reconcile(config, plan, hashes):
    """Reconcile a Host journal with independently saved pins. Never change current."""
    try:
        _require(validate(config) and _id(plan) and plan != config["previous"]
                 and isinstance(hashes, dict) and all(_id(h) for h in hashes.values()))
        _tree(hashes)
        with _locked(config["directory"]) as root:
            return _reconcile(root, {"plan": plan, "previous": config["previous"], "files": hashes})
    except (ValueError, OSError, RecursionError):
        raise Uncertain() from None
