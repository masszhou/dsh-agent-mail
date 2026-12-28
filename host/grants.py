"""Standing project capabilities. There is deliberately no task, revision or command field."""
import hashlib
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile
import unicodedata

import plans
from check import decode, read_file
from policy import TARGET, SENSITIVE, read_approved, valid_text

MODE = "host-agent"
LIMIT = 16
SCOPES = ("inspect", "deliver")
RUNTIMES = ("macos", "isolated-linux")
SECRET_NAME = re.compile(r"(?i)(?:credential|secret|password|\.pem$|\.key$|\.p12$|\.env(?:\.|$)|^id_rsa|^auth\.json$)")
SAFE_OUTPUT = {".md", ".txt", ".json", ".csv", ".tsv", ".log", ".diff", ".patch"}
HEX = plans.HEX


def require(ok):
    if not ok:
        raise ValueError("Invalid project grant, input or output")


def validate(config, route):
    fields = {"target", "project", "scope", "runtime", "brief"}
    require(isinstance(config, dict) and config.get("runtime") in RUNTIMES)
    if config["runtime"] == "isolated-linux":
        fields.add("image")
        require(plans.match(HEX, config.get("image")))
    if "share" in config:
        fields.add("share")
        require(config["share"] == "cell" and config.get("scope") == "deliver")
    if "input" in config:
        fields.add("input")
        require(config["input"] == "cell")
    require(set(config) == fields)
    require(all(plans.match(TARGET, config[k]) for k in ("project", "target")))
    require(config["target"] not in route["targets"] and config["scope"] in SCOPES)
    require(valid_text(config["brief"]) and not SENSITIVE.search(config["brief"])
            and len(config["brief"].encode()) <= 1024)


def public(record):
    c = record["config"]
    return dict(id=plans.digest(record), **{k:c[k] for k in ("target", "project", "scope", "runtime", "input", "share") if k in c})


def records(root, route):
    directory = root / "private/grants"
    try:
        plans.private(directory, True)
    except FileNotFoundError:
        return {}
    result = {}
    for path in sorted(directory.glob("*.json")):
        plans.private(path)
        row = decode(read_file(path, 8192))
        require(isinstance(row, dict) and set(row) == {"config", "generation"})
        validate(row["config"], route)
        require(plans.match(HEX, row["generation"]))
        target = row["config"]["target"]
        require(path.name == target + ".json" and not (root/"private/plans"/path.name).exists())
        result[target] = row
    require(len(result) <= LIMIT and len(result) + len(route["targets"]) <= 128)
    return result


def active(root, route):
    try:
        return records(root, route)
    except (OSError, ValueError, TypeError, RecursionError, OverflowError):
        return {}


def project(root, name):
    require(plans.match(TARGET, name))
    folder = root / "private/projects"
    plans.private(folder, True)
    folder = folder / name
    plans.private(folder, True)
    return folder


def issue(root, route, name):
    # Only the trusted Host can write this directory. The folder is never mounted in a Cell.
    require(plans.match(TARGET, name))
    intake = root / "private/approvals"
    plans.private(intake, True)
    path = intake / (name + ".json")
    plans.private(path)
    config = decode(read_file(path, 4096))
    validate(config, route)
    if config.get("input") != "cell":
        snapshot(project(root, config["project"]))
    with plans.locked(root):
        directory = root / "private/grants"
        directory.mkdir(mode=0o700, exist_ok=True)
        existing = records(root, route)
        target = config["target"]
        if target in existing:
            require(existing[target]["config"] == config)
            return public(existing[target])
        others = list((root/"private/plans").glob("*.json"))
        require(len(existing) < LIMIT and len(existing) + len(others) + len(route["targets"]) < 128)
        require(not (root/"private/plans"/(target+".json")).exists())
        record = dict(config=config, generation=secrets.token_hex(32))
        with tempfile.NamedTemporaryFile(dir=directory, delete=False) as f:
            try:
                f.write(plans.canonical(record).encode())
                f.flush()
                os.fsync(f.fileno())
                f.close()
                os.replace(f.name, directory / (target+".json"))
                plans.sync(directory)
            finally:
                Path(f.name).unlink(missing_ok=True)
    return public(record)


def revoke(root, target, key):
    require(plans.match(TARGET, target) and plans.match(HEX, key))
    with plans.locked(root):
        path = root / "private/grants" / (target+".json")
        plans.private(path.parent, True)
        plans.private(path)
        require(plans.digest(decode(read_file(path, 8192))) == key)
        path.unlink()
        plans.sync(path.parent)


def snapshot(directory, *, output=False):
    """Snapshot a dedicated, curated export. It is not a general checkout or a user home."""
    plans.private(directory, True)
    require(directory.resolve(strict=True) == directory)
    remaining = (2 if output else 32) * 1024 * 1024
    limit = 32 if output else 3000
    files, seen = {}, set()
    stack = [directory]
    while stack:
        path = stack.pop()
        for child in path.iterdir():
            rel = child.relative_to(directory)
            info = child.lstat()
            require(info.st_uid == os.getuid() and len(rel.parts) <= 16 and len(str(rel).encode()) <= 240
                    and valid_text(child.name) and child.name.isprintable()
                    and not child.name.startswith((".", " ")) and child.name[-1] not in " ."
                    and ":" not in child.name and "\\" not in child.name
                    and child.name.casefold() not in ("agents.md", "agents.override.md", "node_modules")
                    and not SECRET_NAME.search(child.name) and not SENSITIVE.search(str(rel))
                    and str(rel).casefold() not in seen and len(seen) < limit)
            seen.add(str(rel).casefold())
            if stat.S_ISDIR(info.st_mode):
                stack.append(child)
                continue
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size > 0)
            raw = read_approved(str(directory), str(rel), min(remaining, 4*1024*1024))
            remaining -= len(raw)
            text = raw.decode("utf-8")
            require(valid_text(text) and "-----BEGIN PRIVATE KEY" not in text)
            # Source may contain documentation of credential field names.
            # The Host is responsible for a secret-free export. Never pass raw secrets.
            require(not re.search(r"(?i)-----BEGIN [A-Z0-9 -]*PRIVATE KEY|\b(?:sk-|gh[pousr]_|github_pat_)[a-z0-9_-]{16,}"
                                  r"|://[^/\s]+:[^/\s]+@|/Users/[^/\s]+/", text))
            if child.suffix.lower() in (".txt",".ini",".cfg",".conf",".toml",".json",".env",".csv",".tsv"):
                require(not SENSITIVE.search(text))
            if output:
                require(not info.st_mode & 0o111 and not text.lstrip().startswith("#!")
                        and child.suffix.lower() in SAFE_OUTPUT and not SENSITIVE.search(text))
            files[str(rel)] = raw
    require(not output or files)
    return files


def fingerprint(files):
    return plans.digest({key:hashlib.sha256(data).hexdigest() for key,data in files.items()})


def candidate(root, config, bundle):
    """Select exactly one input authority. Cell data never overlays a private export."""
    if config.get("input") != "cell":
        require(bundle is None)
        return snapshot(project(root, config["project"]))
    require(plans.match(HEX, bundle))
    raw = read_approved(str(root/"out"), "bundle-"+bundle+".json", 4*1024*1024)
    require(hashlib.sha256(raw).hexdigest() == bundle)
    try:
        values = decode(raw)
    except (RecursionError, OverflowError):
        raise ValueError("Invalid bundle") from None
    require(isinstance(values,dict) and 1 <= len(values) <= 1000)
    # Validate in memory before creating anything. Fail on case and Unicode
    # aliases, directory/file collisions and any attempt to inject instructions.
    files, names = {}, {}
    for path, text in values.items():
        require(valid_text(path) and len(path.encode()) <= 240 and path.isprintable() and not SENSITIVE.search(path)
                and not any(c in path for c in ("\\",":")) and valid_text(text))
        parts = path.split("/")
        require(1 <= len(parts) <= 16)
        for i, part in enumerate(parts):
            require(part and not part.startswith((".", " ")) and part[-1] not in " ."
                    and part.casefold() not in ("agents.md","agents.override.md","node_modules")
                    and not SECRET_NAME.search(part) and not SENSITIVE.search(part))
            key = "/".join(parts[:i+1])
            entry = (key, i+1 == len(parts))
            require(names.setdefault(unicodedata.normalize("NFD",key).casefold(),entry) == entry and len(names) <= 3000)
        require(not SENSITIVE.search(text))
        files[path] = text.encode("utf-8")
    return files
