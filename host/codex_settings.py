"""Host-only preferences. No model or spending controls in incoming letters."""
import contextlib
import contextvars
import json
from pathlib import Path
import re
import time
import tomllib

from check import decode, read_file, Uncertain

DEFAULT = dict(minutes=120, approval=15, queue=60, interval=5, accept=True, stages=True)
LIMITS = dict(minutes=(1,480), approval=(1,60), queue=(1,60), hourly=(1,120), interval=(0,60))
KEYS = dict(model="model", effort="model_reasoning_effort", tier="service_tier")
NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,95}")
FILE = "codex-settings.json"
_current = contextvars.ContextVar("codex_run", default=None)


def clean(values, project=False):
    if not isinstance(values, dict):
        raise ValueError("Invalid preferences")
    for k,v in values.items():
        if k in KEYS:
            valid = isinstance(v,str) and NAME.fullmatch(v)
        elif k in LIMITS and (not project or k == "minutes"):
            low,high = LIMITS[k]
            valid = type(v) is int and low <= v <= high
        elif k in ("accept","stages") and not project:
            valid = type(v) is bool
        else:
            valid = False
        if not valid:
            raise ValueError("Invalid preference")
    return values


def local():
    # Legacy exec runners suppress user configuration. Import only these scalars.
    try:
        with (Path.home()/".codex/config.toml").open("rb") as f:
            cfg = tomllib.load(f)
        profile = cfg.get("profiles",{}).get(cfg.get("profile"),{})
        cfg.update(profile)
        return {k:cfg[name] for k,name in KEYS.items()
                if isinstance(cfg.get(name),str) and NAME.fullmatch(cfg[name])}
    except (OSError,ValueError,TypeError,AttributeError):
        return {}


def load(root):
    try:
        cfg = decode(read_file(root/"private"/FILE,65536))
    except FileNotFoundError:
        return {"global":{}, "projects":{}}
    clean(cfg["global"])
    for item in cfg["projects"].values():
        clean(item,True)
    return cfg


def save(root, route, request):
    import plans, grants, router
    with plans.locked(root):
        cfg = load(root)
        target = request.get("target")
        if target is None:
            cfg["global"] = clean(request["values"])
        else:
            record = grants.records(root,route).get(target)
            if not record or grants.public(record)["id"] != request.get("grant"):
                raise ValueError("Project changed")
            values = clean(request["values"],True)
            if values:
                cfg["projects"][target] = values
            else:
                cfg["projects"].pop(target,None)
        if len(router.canonical(cfg).encode()) > 16384:
            raise ValueError("Too many overrides")
        router.write(root/"private"/FILE,cfg)
    return {}


def forget(root,target):
    # Caller holds the same project lock as save().
    import router
    cfg = load(root)
    if cfg["projects"].pop(target,None) is not None:
        router.write(root/"private"/FILE,cfg)


def resolve(cfg,target):
    return {**DEFAULT, **cfg["global"], **cfg["projects"].get(target,{})}


def options():
    run = _current.get()
    return run.settings if run else DEFAULT


def arguments(interactive=False):
    # The App Server itself resolves omitted settings, including profiles.
    source = {} if interactive else local()
    source.update(options())
    return [flag for k,name in KEYS.items() if k in source
            for flag in ("-c", name+"="+json.dumps(source[k]))]


class Run:
    def __init__(self,router,uid,settings):
        self.router, self.uid, self.settings = router,uid,settings
        self.facts = {}
        self.paused = 0

    def write(self):
        with self.router.db:
            self.router.db.execute("INSERT OR REPLACE INTO codex_usage VALUES(?,?)",
                                   (self.uid,json.dumps(self.facts)))

    def handshake(self,result):
        observed = {k:result.get(name) for k,name in
                    (("model","model"),("effort","reasoningEffort"),("tier","serviceTier"))}
        for k,v in observed.items():
            if isinstance(v,str) and NAME.fullmatch(v):
                self.facts[k] = v
        mismatch = any(k in self.settings and self.settings[k] != self.facts.get(k) for k in KEYS)
        self.facts["mismatch"] = mismatch
        self.facts["minutes"] = self.settings["minutes"]
        self.write()
        if mismatch:
            raise Uncertain()

    def usage(self,values, *, cumulative):
        if not isinstance(values,dict):
            return
        fields = {"input":"inputTokens","output":"outputTokens","cached":"cachedInputTokens",
                  "reasoning":"reasoningOutputTokens","total":"totalTokens"}
        keys = fields if cumulative else {k:re.sub(r"([A-Z])",r"_\1",v).lower() for k,v in fields.items()}
        totals = {k:values[v] for k,v in keys.items() if type(values.get(v)) is int and 0<=values[v]<2**60}
        if "input" not in totals or "output" not in totals:
            return
        totals.setdefault("total",totals["input"]+totals["output"])
        if cumulative and self.facts.get("total",0)>totals["total"]:
            return
        for k,v in totals.items():
            self.facts[k] = v if cumulative else self.facts.get(k,0)+v
        self.write()


@contextlib.contextmanager
def bind(router,uid,settings):
    token = _current.set(Run(router,uid,settings))
    try:
        yield
    finally:
        _current.reset(token)


def handshake(result):
    run = _current.get()
    if run:
        run.handshake(result)


def usage(values, *, cumulative=False):
    run = _current.get()
    if run:
        run.usage(values,cumulative=cumulative)


def deadline(value):
    run = _current.get()
    return value + (run.paused if run else 0)


@contextlib.contextmanager
def waiting(kind):
    run = _current.get()
    if not run:
        yield
        return
    code = {"token":"WAITING_TOKEN","credential":"WAITING_TOKEN",
            "codex":"WAITING_CODEX","permissions":"WAITING_CODEX"}.get(kind,"WAITING_TOOL")
    run.router.change(run.uid,"running",code)
    start = time.monotonic()
    try:
        yield
    finally:
        run.paused += time.monotonic()-start
        run.router.change(run.uid,"running","HOST_CONTINUING")
