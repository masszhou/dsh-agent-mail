"""Read a complete, pinned Git tree for a Host-authorized isolated worker.

The Host selects the repository and branch. No checkout, filters, submodules,
project configuration or project programs run during acquisition.
"""
from contextvars import ContextVar
import hashlib
import ipaddress
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import stat
import subprocess
import tempfile
import time
import unicodedata
import zlib

from check import read_file

MAX_ENTRIES = 20_000
MAX_FILE = 16 * 1024 * 1024
MAX_BYTES = 100 * 1024 * 1024
MAX_PACK = 512 * 1024 * 1024
TIMEOUT = 120
OID = re.compile(r"[0-9a-f]{40}")
REMOTE = re.compile(r"(?:https://github\.com/|git@github\.com:)"
                    r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}\.git")
BRANCH = re.compile(r"refs/heads/[A-Za-z0-9_][A-Za-z0-9._/-]{0,199}")
SSH_COMMAND = ("/usr/bin/ssh -F /dev/null -oBatchMode=yes -oStrictHostKeyChecking=yes "
               "-oUpdateHostKeys=no -oClearAllForwardings=yes -oConnectTimeout=12 "
               "-oIdentityFile=none -oForwardAgent=no -oForwardX11=no "
               "-oPreferredAuthentications=publickey -oRequestTTY=no")
_PROGRESS = ContextVar("git_source_progress", default=None)


def _require(condition):
    if not condition:
        raise ValueError("Invalid Git source or unsupported snapshot")


def monitored(config, revision, stop, **options):
    """Keep the caller's mailbox responsive on its own SQLite thread during acquisition."""
    next_check = 0

    def check():
        nonlocal next_check
        now = time.monotonic()
        if now >= next_check:
            next_check = now + .2
            _require(not stop())

    token = _PROGRESS.set(check)
    try:
        check()
        return acquire(config, revision, **options)
    finally:
        _PROGRESS.reset(token)


def _poll():
    check = _PROGRESS.get()
    if check is not None:
        check()


def validate(config):
    """Validate just the Host's source policy, without accessing files or a remote."""
    _require(isinstance(config, dict))
    repo, ref = config.get("repository"), config.get("ref")
    _require(isinstance(repo, str) and repo.isprintable() and len(repo) <= 1024)
    if "tracking" in config:
        _require(config["tracking"] == "origin" and not REMOTE.fullmatch(repo))
    if REMOTE.fullmatch(repo):
        _require(".." not in repo and not repo.endswith("/.git"))
    else:
        path = Path(repo)
        _require(path.is_absolute() and not repo.startswith("//") and path != Path("/")
                 and ".." not in path.parts and str(path) == repo)
    _require(isinstance(ref, str) and BRANCH.fullmatch(ref) and ".." not in ref)
    _require(all(part and not part.startswith(".") and not part.endswith((".", ".lock"))
                 for part in ref.split("/")))


def _owned(path, directory=True):
    _poll()
    info = path.lstat()
    _require(info.st_uid == os.getuid() and not info.st_mode & 0o022 and
             (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)))


def _local(view, source, ref):
    """Expose object data only to an empty bare repository. Never read local config."""
    _require(source.resolve(strict=True) == source)
    _owned(source)
    git = source / ".git" if os.path.lexists(source / ".git") else source
    _owned(git)
    objects = git / "objects"
    _owned(objects)
    _require(not os.path.lexists(git / "commondir"))
    for name in ("alternates", "http-alternates"):
        _require(not os.path.lexists(objects / "info" / name))
    # Do not expose info/, grafts, replace refs, promisor metadata, helpers,
    # hooks, configuration includes or any worktree files to Git.
    for folder in objects.iterdir():
        if re.fullmatch("[0-9a-f]{2}", folder.name):
            _owned(folder)
            for entry in folder.iterdir():
                if re.fullmatch("[0-9a-f]{38}", entry.name):
                    _owned(entry, False)
            (view / "objects" / folder.name).symlink_to(folder, target_is_directory=True)
        elif folder.name == "pack":
            _owned(folder)
            for entry in folder.iterdir():
                if re.fullmatch(r"pack-[a-f0-9]{40}\.(?:idx|pack)", entry.name):
                    _owned(entry, False)
                    (view / "objects/pack" / entry.name).symlink_to(entry)
    file = git / ref
    _require(file.resolve() == file)
    if os.path.lexists(file):
        _owned(file, False)
        return read_file(file, 64).removesuffix(b"\n").decode("ascii")
    packed = git / "packed-refs"
    _owned(packed, False)
    matches = [line.split(b" ", 1)[0] for line in read_file(packed, 8*1024*1024).splitlines()
               if line.partition(b" ")[2] == ref.encode()]
    _require(len(matches) == 1)
    return matches[0].decode("ascii")


def _check_pack(view):
    total = 0
    for path in (view / "objects/pack").iterdir():
        try:
            total += path.stat().st_size
        except FileNotFoundError:
            # index-pack renames its temporary output during transfer.
            continue
        _require(total <= MAX_PACK)


def _git(view, *args, limit=128, data=b"", online=False):
    _poll()
    # No inherited Git variables, credential helpers, askpass, proxy or HOME.
    env = dict(PATH="/usr/bin:/bin", HOME=str(view), XDG_CONFIG_HOME=str(view), TMPDIR=str(view),
               LC_ALL="C", GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null",
               GIT_ATTR_NOSYSTEM="1", GIT_OPTIONAL_LOCKS="0", GIT_NO_REPLACE_OBJECTS="1",
               GIT_TERMINAL_PROMPT="0", GIT_ASKPASS="/usr/bin/false", GIT_NO_LAZY_FETCH="1",
               GIT_ALLOW_PROTOCOL="")
    if online:
        _require(len(args) >= 3 and args[0] == "fetch" and REMOTE.fullmatch(args[-2]))
        if args[-2].startswith("git@"):
            # Only the trusted fetch process may use native SSH authentication.
            # The worker receives a fresh repository with no connection settings.
            sock = os.environ.get("SSH_AUTH_SOCK")
            _require(sock and os.path.isabs(sock) and sock.isprintable())
            env.update(GIT_ALLOW_PROTOCOL="ssh", GIT_SSH_VARIANT="ssh",
                       GIT_SSH_COMMAND=SSH_COMMAND, SSH_ASKPASS_REQUIRE="never",
                       SSH_AUTH_SOCK=sock)
        else:
            env["GIT_ALLOW_PROTOCOL"] = "https"
    command = ["/usr/bin/git", "--git-dir=" + str(view), "-c", "core.hooksPath=/dev/null",
               "-c", "credential.helper=", "-c", "http.followRedirects=false", "-c", "gc.auto=0",
               "-c", "fetch.fsckObjects=true", "-c", "fetch.unpackLimit=1", *args]
    deadline = time.monotonic() + TIMEOUT
    output = bytearray()
    with tempfile.TemporaryFile(dir=view) as instructions:
        instructions.write(data)
        instructions.seek(0)
        with subprocess.Popen(command, cwd=view, env=env, stdin=instructions, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, start_new_session=True) as proc:
            try:
                with selectors.DefaultSelector() as selector:
                    selector.register(proc.stdout, selectors.EVENT_READ)
                    while True:
                        _poll()
                        _require(time.monotonic() < deadline)
                        if online:
                            _check_pack(view)
                        if not selector.select(.1):
                            continue
                        chunk = os.read(proc.stdout.fileno(), 65536)
                        if not chunk:
                            break
                        output.extend(chunk)
                        _require(len(output) <= limit)
                # Git may close stdout while still waiting on its transport.
                exited_by = time.monotonic() + 3
                while proc.poll() is None:
                    _poll()
                    _require(time.monotonic() < exited_by)
                    try:
                        proc.wait(timeout=.1)
                    except subprocess.TimeoutExpired:
                        continue
                _require(proc.returncode == 0)
                if online:
                    _check_pack(view)
            finally:
                if proc.poll() is None:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
    return bytes(output)


def _remote(view, repo, ref, revision):
    depth = [] if revision else ["--depth=1"]
    _git(view, "fetch", "--quiet", "--no-tags", "--no-recurse-submodules", "--no-auto-maintenance",
         "--no-write-fetch-head", *depth, repo, ref + ":refs/heads/source", online=True)
    return _git(view, "rev-parse", "--verify", "refs/heads/source").strip().decode("ascii")


_PRIVATE = re.compile(
    rb"-----BEGIN (?:[A-Z0-9 -]+ )?PRIVATE KEY-----(?=[ \t]*(?:\r?\n|\\n|$))"
    rb"|\b(?:gh[pousr]_|github_pat_|sk-|glpat-|xox[baprs]-|npm_|pypi-)[A-Za-z0-9_-]{16,}"
    rb"|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"
    rb"|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
_AUTH_URL = re.compile(rb"://[^/\s:]{0,128}:([^/\s@]{1,512})@(\[[a-fA-F0-9:]+\]|[A-Za-z0-9.-]{1,253})")
_BEARER = re.compile(rb"(?i)\bbearer[ \t]+([A-Za-z0-9._~+/-]{16,})")
_ASSIGNMENT = re.compile(
    rb"""(?im)(?:^|[ \t{,;])(["']?)(?:password|api[_-]?key|(?:access|refresh)[_-]?token|client[_-]?secret"""
    rb"""|_authToken)\1[ \t]*[:=][ \t]*["']?([A-Za-z0-9._~+/-]+)""")
_DENY_NAMES = {".git", ".netrc", ".git-credentials", ".ssh", ".aws", ".gnupg", ".codex",
               "id_rsa", "id_ed25519", "auth.json", "credentials.json", "credentials"}
_CONFIG_SUFFIXES = (".json", ".ini", ".toml", ".yml", ".yaml", ".cfg", ".conf", ".properties")


def _opaque(value):
    """High-confidence static token patterns, independent of source language."""
    return (len(value) >= 20 and (re.fullmatch(rb"[A-Fa-f0-9]{24,}", value)
            or re.search(rb"[A-Z]", value) and re.search(rb"[a-z]", value)
            and re.search(rb"[0-9]", value)))


def _external(host):
    host = host.strip(b"[]").lower().rstrip(b".").decode("ascii")
    try:
        return not ipaddress.ip_address(host).is_loopback
    except ValueError:
        # Single-label service names and reserved test domains occur in fixtures.
        return "." in host and not host.endswith((".localhost", ".invalid", ".example", ".test")) and not any(
            host == domain or host.endswith("." + domain)
            for domain in ("example.com", "example.net", "example.org"))


def _check_data(name, content):
    _require(not content.startswith(b"version https://git-lfs.github.com/spec/v1"))
    _require(not _PRIVATE.search(content))
    config = (name.casefold().endswith(_CONFIG_SUFFIXES)
              or name.rpartition("/")[2].casefold().startswith(".env."))
    for match in _ASSIGNMENT.finditer(content):
        _require(not config and not _opaque(match[2]))
    for match in _BEARER.finditer(content):
        _require(not config and not _opaque(match[1]))
    for password, host in _AUTH_URL.findall(content):
        _require(not _external(host) and not _opaque(password))


def validate_path(raw):
    """Validate one raw UTF-8 repository path. Return its original spelling."""
    _require(isinstance(raw, bytes))
    name = raw.decode("utf-8")
    parts = name.split("/")
    _require(len(raw) <= 512 and len(parts) <= 32 and name.isprintable() and "\\" not in name and ":" not in name)
    for part in parts:
        lower = part.casefold()
        _require(part and len(part.encode()) <= 255 and part == part.strip() and not part.endswith(".")
                 and lower not in _DENY_NAMES and not lower.endswith((".key", ".p12", ".pfx", ".jks")))
        if lower == ".env" or lower.startswith(".env."):
            _require(lower.endswith((".example", ".sample", ".template", ".dist")))
    return name


def _verify_object(oid, kind, body):
    # Match the configured Git object format, including the type and byte count.
    digest = hashlib.sha1(f"{kind} {len(body)}\0".encode())
    digest.update(body)
    _require(digest.hexdigest() == oid)


def _commit_tree(view, revision):
    body = _git(view, "cat-file", "commit", revision, limit=4*1024*1024)
    _verify_object(revision, "commit", body)
    tree = body.partition(b"\n")[0]
    _require(tree.startswith(b"tree ") and OID.fullmatch(tree[5:].decode("ascii")))
    return tree[5:].decode("ascii"), body


def _tree(view, tree):
    records = _git(view, "ls-tree", "-r", "-t", "-l", "-z", "--full-tree", tree,
                   limit=MAX_ENTRIES * 600)
    _require(records.endswith(b"\0") and records.count(b"\0") <= MAX_ENTRIES)
    seen, blobs, modes = set(), [], []
    trees = {b"": (tree, bytearray())}
    total = 0
    for record in records[:-1].split(b"\0"):
        _poll()
        header, _, raw = record.partition(b"\t")
        name = validate_path(raw)
        key = unicodedata.normalize("NFD", name).casefold()
        _require(key not in seen)
        seen.add(key)
        mode, kind, oid, size = header.decode("ascii").split()
        _require(OID.fullmatch(oid))
        parent, _, filename = raw.rpartition(b"/")
        _require(parent in trees)
        trees[parent][1].extend(mode.lstrip("0").encode() + b" " + filename + b"\0" + bytes.fromhex(oid))
        if (mode, kind) == ("040000", "tree"):
            trees[raw] = (oid, bytearray())
            continue
        _require(kind == "blob" and mode in ("100644", "100755"))
        size = int(size)
        total += size
        _require(0 <= size <= MAX_FILE and total <= MAX_BYTES)
        blobs.append((name, oid, size))
        if mode == "100755":
            modes.append(name)
    # Reject an empty directory or an incomplete traversal. No omitted paths.
    for oid, body in trees.values():
        _require(body)
        _verify_object(oid, "tree", body)
    raw = _git(view, "cat-file", "--batch", data=b"".join(oid.encode()+b"\n" for _, oid, _ in blobs),
               limit=total + 64 * len(blobs))
    files = {}
    offset = 0
    for name, oid, size in blobs:
        _poll()
        header = f"{oid} blob {size}\n".encode()
        _require(raw.startswith(header, offset))
        offset += len(header)
        content = raw[offset:offset+size]
        offset += size
        _require(raw[offset:offset+1] == b"\n")
        offset += 1
        _verify_object(oid, "blob", content)
        _check_data(name, content)
        files[name] = content
    _require(offset == len(raw))
    return files, total, sorted(modes), trees, blobs


def _checkout(target, commit, body, trees, blobs, files):
    """Write a detached, one-commit repository from verified in-memory bytes."""
    _require(isinstance(target, Path) and target.is_absolute() and target.name not in ("", ".", ".."))
    _require(target.parent.resolve(strict=True) == target.parent)
    _owned(target.parent)
    _require(not target.parent.stat().st_mode & 0o077)
    _require(not _PRIVATE.search(body) and not _ASSIGNMENT.search(body) and not _AUTH_URL.search(body))
    target.mkdir(mode=0o700)
    git = target / ".git"
    try:
        (git / "refs/heads").mkdir(parents=True)
        (git / "HEAD").write_text(commit + "\n", encoding="ascii")
        (git / "shallow").write_text(commit + "\n", encoding="ascii")
        written = set()

        def write_object(oid, kind, data):
            _poll()
            if oid in written:
                return
            path = git / "objects" / oid[:2] / oid[2:]
            path.parent.mkdir(parents=True, exist_ok=True)
            stream = zlib.compressobj()
            with path.open("xb") as file:
                file.write(stream.compress(f"{kind} {len(data)}\0".encode()))
                file.write(stream.compress(data))
                file.write(stream.flush())
            written.add(oid)

        write_object(commit, "commit", body)
        for oid, data in trees.values():
            write_object(oid, "tree", data)
        for name, oid, _ in blobs:
            write_object(oid, "blob", files[name])
        _git(git, "--work-tree=..", "read-tree", "HEAD")
    except BaseException:
        shutil.rmtree(target)
        raise


def detached(view,revision,checkout,ref):
    """Repeat the verified object traversal on a Host-private window snapshot."""
    _require(OID.fullmatch(revision) and BRANCH.fullmatch(ref))
    try:
        tree, body = _commit_tree(view, revision)
        files, size, modes, trees, blobs = _tree(view, tree)
        _checkout(checkout, revision, body, trees, blobs, files)
        return files, dict(revision=revision, tree=tree, ref=ref, files=len(files), bytes=size,
                           executable=modes)
    except (OSError, RuntimeError, subprocess.SubprocessError):
        raise ValueError("Pinned window source unavailable") from None


def acquire(config, revision=None, *, checkout=None):
    """Read the selected branch tip or an exact commit reachable from that tip."""
    validate(config)
    _require(revision is None or isinstance(revision, str) and OID.fullmatch(revision))
    repo, ref = config["repository"], config["ref"]
    try:
        with tempfile.TemporaryDirectory() as temp:
            view = Path(temp).resolve()
            (view / "objects/pack").mkdir(parents=True)
            (view / "refs/heads").mkdir(parents=True)
            (view / "HEAD").write_text("ref: refs/heads/unused\n")
            if REMOTE.fullmatch(repo):
                tip = _remote(view, repo, ref, revision)
            else:
                local_ref = "refs/remotes/origin/" + ref.removeprefix("refs/heads/") if "tracking" in config else ref
                tip = _local(view, Path(repo), local_ref)
            _require(OID.fullmatch(tip))
            commit = revision or tip
            tree, body = _commit_tree(view, commit)
            if commit != tip:
                _commit_tree(view, tip)
                _git(view, "merge-base", "--is-ancestor", commit, tip)
            files, size, modes, trees, blobs = _tree(view, tree)
            if checkout is not None:
                _checkout(checkout, commit, body, trees, blobs, files)
            return files, dict(revision=commit, tree=tree, ref=ref, files=len(files), bytes=size,
                               executable=modes)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        raise ValueError("Git snapshot unavailable or rejected") from None
