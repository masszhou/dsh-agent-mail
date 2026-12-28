"""Optional Host-only example. The transport knows nothing about release checks."""
import json
from datetime import datetime
import re
from check import decode, read_file, Uncertain

SHA = r"[0-9a-f]{40}"
TAG = r"v(?:0|[1-9][0-9]{0,4})(?:\.(?:0|[1-9][0-9]{0,4})){2}"
CHECKS = [
    "ISSUE", "TAG", "READINESS", "DEPENDENCIES", "RELEASE", "CI",
    "MIGRATION", "LEDGER_TOOL", "ROLLBACK", "HISTORY"
]
CODES = ["ALREADY_RELEASED", "STATIC_OK"] + [
    key + suffix for key in CHECKS for suffix in ("_MISSING", "_MISMATCH")
]


def collect(root, request, repo, clock):
    """Only Host-owned snapshots can supply evidence. Exact identity required."""
    sha = request["sha"]
    path = root / "evidence" / f"{request['issue']}-{request['tag']}-{sha}.json"
    try:
        data = decode(read_file(path, 16384))
    except FileNotFoundError:
        data = {}
    if not isinstance(data, dict):
        raise ValueError("bad evidence")
    matches = all(data.get(k) == v for k, v in (
        ("repo", repo), ("issue", request["issue"]), ("tag", request["tag"]), ("sha", sha)
    )) and type(data.get("issue")) is int
    if not matches:
        data = {}

    def check(field, expected):
        value = data.get(field)
        if value is None:
            return "missing"
        return "pass" if type(value) is type(expected) and value == expected else "fail"

    expected = data.get("migration_expected")
    migration = "missing"
    if expected == "none" or (isinstance(expected, str) and re.fullmatch("[a-f0-9]{64}", expected)):
        migration = check("migration_observed", expected)
    facts = dict(zip(CHECKS, [
        check("issue_verified", True), check("tag_sha", sha),
        check("release_readiness", "ready"), check("blocked_by", []),
        check("release_sha", sha), check("ci_passed_sha", sha), migration,
        check("ledger_restore", ["window", "seats", "packs"]),
        check("rollback_compatible", True), check("receipt_sha", "none")
    ], strict=True))
    # Receipt presence is historical. Absence and mutable gates need a recent snapshot.
    stale = True
    captured = data.get("captured_at")
    if isinstance(captured, str) and captured.endswith("Z"):
        age = datetime.fromisoformat(clock) - datetime.fromisoformat(captured)
        stale = not 0 <= age.total_seconds() <= 3600
    return {"deployed": data.get("receipt_sha") == sha, "checks": facts, "stale": stale}


def verdict(facts):
    if facts["deployed"]:
        return "ALREADY_RELEASED"
    for key in CHECKS:
        status = facts["checks"][key]
        if status != "pass":
            return key + ("_MISSING" if status == "missing" else "_MISMATCH")
    return "STATIC_OK"



def prepare(root, request, config, clock):
    context = request["context"]
    if (len(context) != 3 or not re.fullmatch(r"[1-9][0-9]{0,8}", context[0])
            or not re.fullmatch(TAG, context[1]) or not re.fullmatch(SHA, context[2])):
        raise ValueError("Invalid reference")
    candidate = dict(issue=int(context[0]), tag=context[1], sha=context[2])
    return collect(root, candidate, config["repo"], clock)


def preflight(facts):
    if not facts["deployed"]:
        if facts["checks"]["ISSUE"] == "missing":
            return "ISSUE_MISSING"
        if facts["stale"]:
            return "STALE_EVIDENCE"


def build(facts, nonce):
    schema = {"type": "object", "additionalProperties": False, "required": ["nonce", "code"],
              "properties": {"nonce": {"type": "string"}, "code": {"type": "string", "enum": CODES}}}
    prompt = ("Read-only static forum release review. No tools. Return the exact nonce and a code. "
              "If deployed is true, always return ALREADY_RELEASED. Otherwise inspect checks in "
              "the supplied order. For the FIRST non-pass return its name suffixed with _MISSING "
              "if missing, or _MISMATCH if fail. If all pass return STATIC_OK. "
              "No live production verification or authorization.\n" +
              json.dumps({"nonce": nonce, **facts}))

    return schema, prompt


def finish(answer, facts, config):
    if set(answer) != {"nonce", "code"} or answer["code"] not in CODES:
        raise Uncertain()
    code = answer["code"]
    if code != verdict(facts):
        return "failed", "CHECK_DISAGREEMENT", "host", None
    if code == "STATIC_OK" and config["decision"]:
        return "needs_decision", code, "host", None
    if code in ("STATIC_OK", "ALREADY_RELEASED"):
        return "completed", code, "none", None
    return "blocked", code, "dsh", None
