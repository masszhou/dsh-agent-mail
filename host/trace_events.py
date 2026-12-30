"""Small, closed-vocabulary diagnostics from untrusted command output.

An op identifies one attempt within one job. Each layer may start and finish
once. Use 'return' for an observed or forwarded response (even a 5xx) and
'error' only for an error generated at the instrumented boundary. These are
reports from the instrumented program, never proof from an independent witness.
"""
import re

from check import decode


LAYERS = frozenset("client edge service upstream database tool build verify".split())
PHASES = frozenset("start return error skip".split())
REASONS = frozenset("""
    timeout dns connect tls refused reset network unavailable invalid_input not_found denied
    rate_limit bad_response exception configuration dependency validation mismatch exit
    cancelled internal unknown
""".split())
_FIELDS = {"op", "layer", "phase", "reason", "line", "status", "expected"}
_INPUT = 1024 * 1024
_EVENTS = 128
_MARK = re.compile(rb"^TRACE ", re.MULTILINE)


def _integer(value, lo, hi):
    return type(value) is int and lo <= value <= hi


def _valid(row):
    if not (isinstance(row, dict) and row.keys() <= _FIELDS
            and _integer(row.get("op"), 1, 999999)):
        return False
    for key, allowed in (("layer", LAYERS), ("phase", PHASES), ("reason", REASONS)):
        if key == "reason" and key not in row:
            continue
        if type(row.get(key)) is not str or row[key] not in allowed:
            return False
    if "line" in row and not _integer(row["line"], 1, 1000000):
        return False
    if any(key in row and not _integer(row[key], 100, 599) for key in ("status", "expected")):
        return False
    return "status" not in row or row["phase"] in ("return", "error")


def parse(output: bytes, private: set) -> dict:
    """Keep only complete TRACE lines. Never include a bad line in an error."""
    events = []
    rejected = 0
    limited = len(output) > _INPUT
    if limited:
        # Discard both partial lines at the cut. In particular, never accept
        # a JSON prefix of an oversize or otherwise invalid record.
        head = output[:_INPUT // 2].rpartition(b"\n")[0]
        tail = output[-(_INPUT // 2):].partition(b"\n")[2]
        output = head + b"\n" + tail
    for match in _MARK.finditer(output):
        if len(events) >= _EVENTS or rejected >= _EVENTS:
            limited = True
            break
        start = match.end()
        end = output.find(b"\n", start, start + 385)
        if end == -1:
            end = len(output)
        if end - start > 384:
            rejected += 1
            continue
        try:
            row = decode(output[start:end])
        except (ValueError, RecursionError, OverflowError):
            rejected += 1
            continue
        if not _valid(row) or any(str(value) in private for value in row.values()):
            rejected += 1
            continue
        events.append(row)
    return dict(events=events, rejected=rejected, limited=limited)


def _finding(op, rows, lost):
    starts = set()
    ends = set()
    origins = []
    statuses = set()
    expected = {}
    conflict = symptom = skipped = False
    for row in rows:
        layer, phase = row["layer"], row["phase"]
        if layer in ends or (phase == "start" and layer in starts):
            # A reused op might splice two independent attempts together.
            conflict = True
        if "expected" in row and expected.setdefault(layer, row["expected"]) != row["expected"]:
            conflict = True
        if phase == "start":
            starts.add(layer)
            continue
        ends.add(layer)
        if phase == "skip":
            skipped = True
        if phase == "error":
            origins.append(row)
        if "status" in row:
            code = row["status"]
            statuses.add(code)
            mismatch = code != expected[layer] if layer in expected else code >= 400
            if mismatch:
                symptom = True
        elif phase == "return" and layer in expected:
            lost = True
        elif phase == "return" and "reason" in row:
            symptom = True
    missing = sorted(starts - ends)
    origin = None
    if conflict or len(origins) > 1:
        finding = "conflict"
    elif lost:
        finding = "incomplete"
    elif origins:
        origin = origins[0]
        finding = "reported_origin"
    elif symptom:
        finding = "symptom_only"
    elif missing or skipped:
        finding = "incomplete"
    else:
        return None
    return dict(op=op, finding=finding, basis="reported", evidence=rows,
                source=origin["layer"] if origin else None,
                reason=origin.get("reason") if origin else None, missing=missing,
                translated=len(statuses) > 1 and finding in ("reported_origin", "symptom_only"))


def analyze(steps: list) -> list:
    """Group one job's events by attempt. Never infer origin from a lone response."""
    groups = {}
    lost = set()
    for item in steps:
        if not isinstance(item, dict) or not _integer(item.get("step"), 1, 10000):
            continue
        events = item.get("events", [])
        if not isinstance(events, list):
            continue
        for index, row in enumerate(events[:_EVENTS], 1):
            if not _valid(row):
                if isinstance(row, dict) and _integer(row.get("op"), 1, 999999):
                    lost.add(row["op"])
                continue
            if item.get("events_limited") or item.get("limited") or len(events) > _EVENTS:
                lost.add(row["op"])
            record = dict(row, step=item["step"], event=index)
            groups.setdefault(record.pop("op"), []).append(record)
    return [result for op, rows in groups.items() if (result := _finding(op, rows, op in lost))]
