"""Bounded, opt-in execution evidence. Only inert, explicitly selected data leaves the Host."""
import hashlib
import re
import unicodedata

import plans
import trace_events
from check import decode, read_file
from git_source import MAX_ENTRIES, validate_path
from policy import SENSITIVE, TARGET

LIMIT = 8 * 1024 * 1024
JOB = r"[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}"
OID = r"[0-9a-f]{40}"
MARKER = re.compile(r"verified_[a-f0-9]{20}\b")
DIGEST = re.compile(r"(?<![a-zA-Z0-9_-])[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?(?![a-zA-Z0-9_-])")
# A command that prints an environment variable can leave an unlabelled
# value in its output. Never show that output if any command line was unsafe.
PRIVATE = re.compile(
    r"(?i)(?:-----BEGIN|(?:password|passwd|passphrase|secret|token|api[_-]?key|credential|"
    r"authorization|cookie|session[_-]?id|private[_-]?key|access[_-]?key|database[_-]?url|"
    r"connection[_-]?string|\bbearer\b|\bbasic\s+|\bdsn\b|(?:^|\b|_)(?:key|pwd|auth|user(?:name)?|"
    r"db[_-]?(?:name|host|url|user|pass)|pg(?:host|user|database))\b[\x22']?\s*[:=])"
    r"|\b(?:AKIA|ASIA|xox[baprs]-|github_pat_|gh[pousr]_|sk[-_]|glpat-|eyJ)[a-z0-9_-]{6,}"
    r"|[a-z0-9]{28}|[a-z0-9][a-z0-9_+-]{38}"
    r"|\b(?:env|printenv|whoami|hostname|ifconfig)\b|\$(?:\{)?(?:home|user|logname|host|tmpdir|shell)\b"
    r"|/(?:users|home|root|tmp|private|opt|var|etc|library|volumes|applications|system|mnt|media)(?:/|\b)"
    r"|(?:^|[\s\x22'=])~[/a-z]|\b[a-z]:[\\/]|\.(?:aws|codex|ssh|gnupg|npmrc|netrc|env)\b"
    r"|[\w.+-]@\w|\.local\b|\b(?:10|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d+\.\d+"
    r"|(?<!http)(?<!https)://|https?://(?!(?:127\.0\.0\.1|localhost)(?:[\s/:\x22']|$))"
    r"|\b(?:postgres(?:ql)?|mysql|redis|mariadb|mongodb|jdbc|sqlite):"
    r"|\\(?:[xuU][a-f0-9]|[0-7]{2}|/|\\)|%[a-f0-9]{2})"
)


def _require(ok):
    if not ok:
        raise ValueError("Invalid execution evidence")


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _size(data):
    return len(plans.canonical(data).encode())


def _excerpt(text, limit):
    raw = text.encode()
    if len(raw) <= limit:
        return text
    suffix = "\n[truncated]"
    return raw[:limit-len(suffix)].decode("utf-8", "ignore") + suffix


def _redact_lines(program, safe):
    """Keep useful lines around a private block. An unclosed block consumes the rest."""
    visible = []
    end = None
    continuation = False
    for line in program.split("\n"):
        normalized = unicodedata.normalize("NFKC", line)
        if end is not None:
            if end.search(normalized):
                end = None
            continue
        pem = re.search(r"-----BEGIN ([A-Z0-9 -]{1,80}?)-----", normalized, re.I)
        if not pem and not continuation and (not line or safe(line)):
            visible.append(line)
            continue
        visible.append("[redacted]")
        continuation = normalized.rstrip().endswith("\\")
        # Secret payloads may span innocent-looking lines. Never recover a
        # prefix from a PEM body, sensitive here-document or multiline value.
        if pem:
            end = re.compile(r"-----END " + re.escape(pem[1]) + r"-----", re.I)
        elif "-----begin" in normalized.casefold():
            break
        elif "<<" in line:
            doc = re.search(r"""<<-?\s*['"]?([a-zA-Z_][a-zA-Z0-9_]*)['"]?""", line)
            if not doc:
                break
            end = re.compile(r"^\s*" + re.escape(doc[1]) + r"\s*$")
        elif block := re.search(r"""[:=]\s*(?:[rbuf]{0,2})('{3}|"{3}|'|"|\[|\{|\()""", normalized, re.I):
            closer = {"[": "]", "{": "}", "(": ")"}.get(block[1], block[1])
            if closer not in normalized[block.end():]:
                end = re.compile(re.escape(closer))
        elif normalized.rstrip().endswith((":", "=")):
            continuation = True
    if not any(s.strip() and s != "[redacted]" for s in visible):
        return None
    return "\n".join(visible)


def _preview(command, output, private, known, native):
    # Inspect before clipping. A binary or oversized output does not invalidate
    # a legible command, and neither display is used as the execution record.
    if len(command) > (262144 if native else 32768):
        return {}

    def safe(raw):
        clean = unicodedata.normalize("NFKC", raw).casefold()
        scrubbed = re.sub(r"\bprocess\.env\.(?:BASE_URL|PORT|NODE_EXTRA_CA_CERTS|SSL_CERT_FILE)\b",
                          "[staging interface]", raw)
        return (raw.replace("\n", "").isprintable() and not SENSITIVE.search(clean)
                and not any(value in clean for value in private)
                and not PRIVATE.search(unicodedata.normalize("NFKC", DIGEST.sub("[hash]", scrubbed))))

    def show(match):
        value = match[0]
        return value if value.lower() in known else "[hash withheld]"

    program = MARKER.sub("[verification marker]", command.decode())
    allowed = safe(program)
    if not allowed:
        program = _redact_lines(program, safe) if native and "\n" in program else None
        if not program:
            return {}
    result = dict(program=_excerpt(DIGEST.sub(show, program), 16384 if native else 2048))
    if not allowed or len(output) > 262144:
        return result
    try:
        text = MARKER.sub("[verification marker]", output.decode())
    except UnicodeDecodeError:
        return result
    if "TRACE" not in text and (not text or safe(text)):
        result["output"] = _excerpt(DIGEST.sub(show, text), 4096)
    elif native and "-----BEGIN" not in text.upper():
        # A harmless observation must not pull the rest of a private log into
        # the report. Keep only explicitly marked, bounded scalar test data.
        rows = []
        for line in text.split("\n"):
            if not line.startswith("OBSERVE ") or len(line)>256 or not safe(line):
                continue
            try:
                row = decode(line[8:].encode())
            except (ValueError,TypeError,RecursionError):
                continue
            if (isinstance(row,dict) and set(row)=={"check","expected","actual"}
                    and isinstance(row["check"],str) and all(
                        type(v) is bool or type(v) is int and abs(v)<=10**9
                        or isinstance(v,str) and re.fullmatch(r"[a-zA-Z0-9._ -]{1,60}",v)
                        for v in row.values())):
                rows.append(line)
        if rows:
            result["output"] = _excerpt("\n".join(rows), 4096)
    return result


def _display(step, field, value=None):
    if value is None:
        step.pop(field, None)
        step.pop(field+"_display_sha256", None)
        step[field+"_view"] = "withheld"
    else:
        step[field] = value
        digest = _sha(value.encode())
        step[field+"_display_sha256"] = digest
        step[field+"_view"] = "exact" if digest == step[field+"_sha256"] else "redacted"


def _manifest(files, executable):
    _require(len(files) <= MAX_ENTRIES and executable <= files.keys())
    source, entries = [], {}
    for path in sorted(files, key=str.encode):
        parts = validate_path(path.encode()).split("/")
        for i, part in enumerate(parts):
            name = "/".join(parts[:i+1])
            entry = (name, i+1 == len(parts))
            key = unicodedata.normalize("NFD", name).casefold()
            _require(entries.setdefault(key, entry) == entry and len(entries) <= MAX_ENTRIES
                     and not SENSITIVE.search(part))
        data = files[path]
        source.append(dict(path=path, sha256=_sha(data), size=len(data),
                           mode="100755" if path in executable else "100644"))
    return source


def _deployment(value):
    if isinstance(value,dict) and value.get("kind") == "host-cli":
        if "window" in value:
            item = value["window"]
            _require(isinstance(item,dict))
            fields={"id","action","origin","expires_at"}
            if item.get("action")!="open":
                fields.add("parent")
                _require(plans.match(JOB,item.get("parent")))
            _require(set(item)==fields
                     and plans.match(JOB,item["id"]) and item["action"] in ("open","continue","extend","close")
                     and plans.match(r"https://am-[a-f0-9]{20}\.[a-z0-9.-]{3,220}",item["origin"])
                     and value.get("remote") is True and value.get("tls_verified") is True)
            if item["action"]=="close":
                _require(item["expires_at"] is None)
                if "absence_only" in value:
                    _require(set(value)=={"kind","window","remote","path","removed","tls_verified","withdrawn_status","absence_only"}
                             and value["absence_only"] is True and value["path"]=="/" and value["removed"] is True
                             and type(value["withdrawn_status"]) is int and value["withdrawn_status"] in (404,410))
                    return dict(value)
            else:
                _require(plans.match(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z",item["expires_at"])
                         and set(value)=={"kind","window","remote","path","removed","tls_verified","status","bytes","response_sha256"}
                         and value["removed"] is False
                         and type(value["bytes"]) is int and 0<=value["bytes"]<=33554432
                         and type(value["status"]) is int and 200<=value["status"]<400
                         and plans.match(plans.HEX,value["response_sha256"])
                         and plans.match(r"/[a-zA-Z0-9./_~-]{0,240}",value["path"]))
                return dict(value)
        remote = value.get("remote")
        proof = "withdrawn_status" if remote else "ports_closed"
        resource = {"resource_sha256"} if "resource_sha256" in value else set()
        if resource:
            _require(remote is True and plans.match(plans.HEX, value["resource_sha256"]))
        if "window" in value:
            resource.add("window")
        if "post_delete_statuses" in value:
            statuses = value["post_delete_statuses"]
            _require(resource and isinstance(statuses, list) and 3 <= len(statuses) <= 12
                     and all(type(n) is int and (n == 0 or 100 <= n <= 599) for n in statuses)
                     and all(n in (404, 410) for n in statuses[-3:]))
            resource.add("post_delete_statuses")
            value = dict(value, post_delete_statuses=list(statuses))
        _require(set(value) == {"kind","remote","path","status","bytes","response_sha256","removed",
                                proof,"tls_verified"} | resource
                 and type(remote) is bool and value["removed"] is True
                 and (type(value[proof]) is int and value[proof] in (404,410) if remote else value[proof] is True)
                 and value["tls_verified"] is True and type(value["bytes"]) is int and 0<=value["bytes"]<=33554432
                 and type(value["status"]) is int and 200<=value["status"]<400
                 and plans.match(plans.HEX,value["response_sha256"])
                 and plans.match(r"/[a-zA-Z0-9./_~-]{0,240}",value["path"]))
        return dict(value)
    hashes = ("image", "bundle", "response_sha256")
    numbers = ("files", "attempts", "status", "bytes")
    required = {"removed", "kind", "remote", *hashes, *numbers}
    optional = {"tls_verified", "ports_closed", "containers_removed", "path", "client_requests", "client_responses"}
    _require(isinstance(value, dict) and required <= set(value) <= required | optional
             and value["removed"] is True and value["kind"] == "podman" and type(value["remote"]) is bool
             and all(plans.match(plans.HEX, value[k]) for k in hashes)
             and all(type(value[k]) is int for k in numbers) and 1 <= value["files"] <= 5000
             and 1 <= value["attempts"] <= 3 and 200 <= value["status"] < 400
             and 0 <= value["bytes"] <= 32*1024*1024)
    _require(value.get("tls_verified", True) is True and value.get("ports_closed", True) is True
             and type(value.get("containers_removed", 3)) is int and value.get("containers_removed", 3) == 3
             and plans.match(r"/[a-zA-Z0-9./_~-]{0,240}", value.get("path", "/")))
    result = dict(value)
    requests = value.get("client_requests", 0)
    _require(type(requests) is int and 0 <= requests < 2**53)
    if "client_responses" in value:
        responses = value["client_responses"]
        _require(isinstance(responses, list) and len(responses) <= requests)
        for item in responses:
            _require(isinstance(item, dict) and set(item) == {"status", "bytes", "response_sha256"}
                     and type(item["status"]) is int and 100 <= item["status"] <= 599
                     and type(item["bytes"]) is int and 0 <= item["bytes"] < 2**53
                     and plans.match(plans.HEX, item["response_sha256"]))
        result["client_responses"] = [dict(item) for item in responses]
    return result


class Evidence:
    def __init__(self, uid, config, grant, files, meta, snapshot):
        _require(plans.match(JOB, uid) and plans.match(TARGET, config.get("target"))
                 and plans.match(plans.HEX, grant) and plans.match(plans.HEX, snapshot))
        self._identity = dict(job=uid, target=config["target"], grant=grant, snapshot=snapshot)
        executable = set()
        if meta is not None:
            for name in ("revision", "tree"):
                _require(plans.match(OID, meta.get(name)))
                self._identity[name] = meta[name]
            executable = set(meta["executable"])
        self._source = _manifest(files, executable)
        _require(plans.digest({item["path"]: item["sha256"] for item in self._source}) == snapshot)
        # A long hex value might be a credential. Show only checksums we
        # can reproduce from the approved snapshot and its pinned Git IDs.
        self._known = {snapshot, *(item["sha256"] for item in self._source)}
        if meta is not None:
            self._known.update((meta["tree"], meta["revision"]))
        for content in files.values():
            self._known.add(hashlib.sha1(content, usedforsecurity=False).hexdigest())
            if meta is not None:
                blob = hashlib.sha1(f"blob {len(content)}\0".encode(), usedforsecurity=False)
                blob.update(content)
                self._known.add(blob.hexdigest())
        self._native = config.get("runtime") == "host-cli"
        private = (config.get("brief"), config.get("image"), config.get("repository"), config.get("preview_domain"),
                   config.get("connection"), config.get("preview_driver"), (meta or {}).get("ref"), *config.get("tools", ()))
        self._private = {unicodedata.normalize("NFKC", line).casefold()
                         for s in private if s for line in s.splitlines() if line.strip()}
        self._steps = []
        self._diagnostics = dict(format="trace-v1", limited=False, events=[])
        self._retained = self._oldest = 0

    @property
    def private_filters(self):
        return frozenset(self._private)

    def record(self, action, program, ret, output, verified):
        _require(action in ("run", "verify", "deploy") and type(ret) is int and 0 <= ret <= 255
                 and type(verified) is bool and (not verified or action == "verify" and ret == 0)
                 and isinstance(program, str) and program.strip() and isinstance(output, (str, bytes))
                 and len(self._steps) < 10000)
        raw = program.encode()
        stdout = output.encode() if isinstance(output, str) else output
        step = dict(action=action, exit=ret, verified=verified,
                    program_sha256=_sha(raw), output_sha256=_sha(stdout))
        # TRACE records have a narrower contract than command previews. Never
        # forward an unparsed payload or let a withheld command hide a valid event.
        diagnostic = self._diagnostics
        marked = b"TRACE " in stdout
        if marked:
            parsed = trace_events.parse(stdout, self._private)
            space = 256 - len(diagnostic["events"])
            diagnostic["events"].extend(dict(event,step=len(self._steps)+1) for event in parsed["events"][:space])
            if parsed["limited"] or parsed["rejected"] or len(parsed["events"]) > space:
                diagnostic["limited"] = True
        preview = {} if b"TRACE" in raw else _preview(raw, stdout, self._private, self._known, self._native)
        for field in ("program", "output"):
            _display(step, field, preview.get(field))
        self._steps.append(step)
        # Bound retained text while preserving the newest verification, even
        # if many verbose commands have already exhausted the preview budget.
        self._retained += _size(step)
        while self._retained > LIMIT and self._oldest < len(self._steps):
            old = self._steps[self._oldest]
            self._oldest += 1
            before = _size(old)
            _display(old, "output")
            _display(old, "program")
            self._retained -= before - _size(old)
        return step["program_sha256"], step["output_sha256"]

    def trace_digest(self):
        """Bind the original execution records in order, independently of display policy."""
        return plans.digest([[s["action"], s["program_sha256"], s["exit"], s["output_sha256"], s["verified"]]
                             for s in self._steps])

    def build(self, details, deployment=None, partial=False):
        # Never spread the worker verdict, the grant, Git metadata or Host
        # diagnostics into the report. Bind only the public receipt fields.
        commands = details.get("commands")
        _require(type(partial) is bool and type(commands) is int and commands == len(self._steps)
                 and (not partial or commands > 0)
                 and plans.match(plans.HEX, details.get("trace"))
                 and all(details.get(k) == v for k, v in self._identity.items() if k != "job")
                 and all((k in details) == (k in self._identity) for k in ("revision", "tree")))
        steps = [dict(step) for step in self._steps]
        report = dict(self._identity, source=[dict(item) for item in self._source],
                      commands=commands, trace=details["trace"], steps=steps)
        if details["trace"] == self.trace_digest():
            report["trace_format"] = "steps-v1"
            if self._diagnostics["events"] or self._diagnostics["limited"]:
                report["diagnostics"] = dict(self._diagnostics, events=list(self._diagnostics["events"]))
        if partial:
            report["partial"] = True
        deployments = [step for step in steps if step["action"] == "deploy"]
        native = isinstance(deployment,dict) and deployment.get("kind")=="host-cli"
        if not partial or deployment is not None:
            _require(bool(deployments) == (deployment is not None and not native))
        if deployment is not None:
            if isinstance(deployment,dict) and "post_delete_statuses" in deployment:
                _require(native and self._native)
            if not partial:
                _require(steps and steps[-1]["verified"] and (native or any(step["exit"] == 0 for step in deployments)))
            if "window" in deployment:
                _require(self._native and not partial)
            report["deployment"] = _deployment(deployment)
        # Sacrifice earlier output before dropping final verification commands.
        excess = _size(report) - LIMIT
        for field in ("output", "program"):
            for step in steps:
                if excess <= 0:
                    break
                if field in step:
                    before = _size(step)
                    _display(step, field)
                    excess -= before - _size(step)
        _require(excess <= 0)
        return report


def _paths(root, uid, create=False):
    _require(plans.match(JOB, uid))
    for path in (root, root/"private", root/"in"):
        plans.private(path, True)
    directory = root/"private/reports"
    if create:
        directory.mkdir(mode=0o700, exist_ok=True)
        plans.sync(root/"private")
    plans.private(directory, True)
    return directory/(uid + ".json"), root/"in"/("report-" + uid + ".json")


def save(root, uid, report, write):
    """Make the durable, Host-only copy before publishing the read-only projection."""
    _require(isinstance(report, dict) and report.get("job") == uid and _size(report) <= LIMIT)
    private, public = _paths(root, uid, create=True)
    digest = plans.digest(report)
    try:
        plans.private(private)
    except FileNotFoundError:
        write(private, report, repair=True)
        plans.private(private)
        plans.sync(private.parent)
    _require(_sha(read_file(private, LIMIT)) == digest)
    write(public, report, repair=True)
    _require(_sha(read_file(public, LIMIT)) == digest)
    return digest


def restore(root, uid, digest, write):
    """Repair only a receipt-pinned report. Never repeat work to reconstruct a lost attachment."""
    try:
        _require(plans.match(plans.HEX, digest))
        private, public = _paths(root, uid)
        try:
            if _sha(read_file(public, LIMIT)) == digest:
                return True
        except (ValueError, OSError):
            pass
        plans.private(private)
        raw = read_file(private, LIMIT)
        _require(_sha(raw) == digest)
        report = decode(raw)
        _require(isinstance(report, dict) and report.get("job") == uid and plans.digest(report) == digest)
        write(public, report, repair=True)
        return _sha(read_file(public, LIMIT)) == digest
    except (OSError, ValueError, TypeError, RecursionError, OverflowError):
        return False
