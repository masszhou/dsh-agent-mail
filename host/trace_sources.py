"""Host-only, non-executable structural changes from a disposable workspace.

The scanner does not replay a command, import the source, or walk a link. Its
output vocabulary is deliberately closed. Keep line numbers for stack traces,
not the original text of strings, arguments, identifiers or comments.
"""
import difflib
import hashlib
import json
import os
import re
import stat
import time


_STEP = 64 * 1024
_JOB = 512 * 1024
_FILE = 96 * 1024
_FLAGS = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
_SKIP = set("""output node_modules vendor bower_components venv site-packages
               __pycache__ coverage target deps cache logs data backups""".split())
_PRIVATE = re.compile(r"(?i)secret|credential|passwd|password|token|keychain|cookie|vault|private|"
                      r"api[-_]?key|id_rsa|\.env\b|\.min\.|\.bundle\.")
_SHELL = {"sh", "bash", "zsh"}
_EXT = _SHELL | set("py js cjs mjs jsx ts mts cts tsx go c cpp h java swift rs".split())
_ROLES = set("""project src lib server client worker api web app artifact build copy dist packages stage staging
                tmp temp test tests tools scripts script check checks probe main index run
                auth login request response proxy service gateway middleware router handler
                prepare deploy verify cleanup retry start stop setup smoke debug trace
                cli http https fetch status testdata db database open close connect adapter
                adapt prove gate config helper helpers validate validation entry point""".split())
_WORDS = set("""def class const function var let async await yield new get set import from as
                export default true false null undefined True False None try except catch
                throw raise finally return while do for in of if else elif then fi unless
                continue break switch case match and or not is with pass assert exit
                int str bool float list dict tuple isinstance len loads dumps read_text
                self this print log console stderr stdout write read run exec subprocess
                process code errno type message status status_code ok reason error Error
                Exception ValueError KeyError TypeError IOError OSError RuntimeError
                HTTPError URLError TimeoutError ConnectionError AssertionError
                request requests response Request Response fetch HTTPException http https
                urllib urlopen open send recv post head headers body json parse text method
                timeout connect close query execute commit rollback verify redirect
                curl echo done trap test func fn guard defer nil err fail reject resolve
                GET PUT POST DELETE PATCH HEAD OPTIONS""".split())
_STATUS = set("""100 101 200 201 202 204 206 301 302 303 304 307 308 400 401 402 403
                 404 405 406 408 409 410 412 413 415 418 422 423 425 426 429 431
                 500 501 502 503 504 505 507 520 521 522 523 524 525 526 530""".split())
_TOKENS = re.compile(r"""\\.|\w+|===|!==|=>|==|!=|<=|>=|\|\||&&|\?\.|<<|/\*|\*/|//|'''|\"{3}|\S""")
_OPERATORS = set("()[]{}.,:;=!?+-*<>|&%") | set("=== !== => == != <= >= || && ?. <<".split())
_STATUS_CONTEXT = {"status", "code", "status_code", "Response", "reject", "return", "HTTPError"}


def _signature(info):
    return (info.st_dev, info.st_ino, info.st_uid, info.st_nlink, info.st_mode,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _diff(before, after):
    """Compare original line digests, but only render the structural projection."""
    matcher = difflib.SequenceMatcher(None, [a for a, _ in before], [a for a, _ in after])
    for group in matcher.get_grouped_opcodes(n=2):
        for kind, a, b, c, d in group:
            if kind in ("delete", "replace"):
                for i in range(a, b):
                    yield f"-{i+1} | {before[i][1]}\n"
            for i in range(c, d):
                sign = " " if kind == "equal" else "+"
                yield f"{sign}{i+1} | {after[i][1]}\n"


class Sources:
    def __init__(self, work, files, private):
        self.work = work
        self.root = work.lstat()
        self.files = files
        self.private = {v.casefold() for v in private if v}
        self.symbols = {}
        self.seen = {}
        self.history = {}
        self.saved_lines = 0
        self.remaining = _JOB

    def _alias(self, name):
        # Stable within one job, never a cross-job identifier or reversible
        # fingerprint printed in a report.
        if len(name) > 96 or (name not in self.symbols and len(self.symbols) >= 8192):
            self.limited = True
            return "_"
        return "v" + str(self.symbols.setdefault(name, len(self.symbols) + 1))

    def _path(self, relative, ext):
        result = []
        for name in relative.rsplit(".", 1)[0].split("/"):
            parts = re.split("[-_.]", name)
            if all(word in _ROLES for word in parts) and not any(s in name for s in self.private):
                result.append(name)
            else:
                result.append(self._alias(name))
        return "/".join(result) + "." + ext

    def lookup(self, relative):
        """Last recorded workspace version only. Never resolve a traceback path."""
        name = os.fspath(relative)
        if not isinstance(name, str):
            return None
        name = name.removeprefix("./")
        if name in self.history:
            return self._path(name, name.rsplit(".", 1)[-1]), self.history[name][0]
        return None

    def _shape(self, raw, ext):
        if b"\0" in raw or len(raw) > _FILE:
            raise ValueError()
        # Match source line numbers even when strings contain form feed or
        # Unicode line separators that str.splitlines would consider a newline.
        lines = raw.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n").split("\n")
        if lines[-1] == "":
            lines.pop()
        shaped = []
        quote = None
        slash = ext not in _SHELL and ext != "py"
        for line in lines:
            if len(line) > 4096 or len(shaped) >= 2048:
                return shaped, True
            out = []
            for match in _TOKENS.finditer(line):
                value = match[0]
                if quote:
                    if value == quote:
                        quote = None
                elif (slash and value == "//") or (not slash and value == "#"):
                    break
                elif slash and value == "/*":
                    quote = "*/"
                elif value[0] in "'\"`":
                    quote = value
                    out.append("…")
                elif ext in _SHELL and value == "<<":
                    # Here documents can contain any data, including other scripts.
                    return shaped, True
                elif value in _OPERATORS:
                    out.append(value)
                elif value in _WORDS and value.casefold() not in self.private:
                    out.append(value)
                elif value.isdigit():
                    # Keep HTTP status comparisons, not arbitrary numbers.
                    status = any(v in _STATUS_CONTEXT for v in out[-8:])
                    out.append(value if status and value in _STATUS and value not in self.private else "…")
                elif value.isidentifier():
                    out.append(self._alias(value))
                else:
                    out.append("…")
            indent = min(16, len(line) - len(line.lstrip()))
            text = " " * indent + " ".join(out) if out else ""
            shaped.append((hashlib.sha256(line.encode()).digest(), text))
        return shaped, False

    def _capture_file(self, parent, name, relative, info):
        ext = name.rsplit(".", 1)[-1]
        signature = _signature(info)
        if ext not in _EXT or "." not in name or self.seen.get(relative) == signature:
            return
        if not (stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.getuid()):
            return
        if (info.st_size > min(_FILE, self.readable)
                or (len(self.seen) >= 4096 and relative not in self.seen)):
            self.limited = True
            return
        self.readable -= info.st_size
        fd = os.open(name, _FLAGS, dir_fd=parent)
        try:
            if _signature(os.fstat(fd)) != signature:
                raise ValueError()
            raw = os.read(fd, info.st_size + 1)
            if (len(raw) != info.st_size or _signature(os.fstat(fd)) != signature or
                    _signature(os.stat(name, dir_fd=parent, follow_symlinks=False)) != signature):
                raise ValueError()
        finally:
            os.close(fd)
        digest = hashlib.sha256(raw).hexdigest()
        truncated = False
        if relative in self.history:
            base, before = self.history[relative]
            if base == digest:
                self.seen[relative] = signature
                return
        else:
            # A build may copy the project to a new prefix. Match the longest
            # component suffix as a comparison baseline, not proof of ancestry.
            parts = relative.split("/")
            ref = next((self.files[p] for i in range(len(parts))
                        if (p := "/".join(parts[i:])) in self.files), None)
            if ref == raw:
                self.seen[relative] = signature
                return
            base = hashlib.sha256(ref).hexdigest() if ref is not None else None
            before, truncated = self._shape(ref or b"", ext)
        after, clipped = self._shape(raw, ext)
        truncated |= clipped
        total = self.saved_lines + len(after) - (len(before) if relative in self.history else 0)
        if total > 16384:
            self.limited = True
            return
        diff = []
        room = min(self.budget - 512, 16 * 1024)
        for line in _diff(before, after):
            room -= len(json.dumps(line)) - 2
            if room < 0:
                truncated = True
                break
            diff.append(line)
        item = dict(path=self._path(relative, ext), sha256=digest, base_sha256=base,
                    diff="".join(diff), redacted=True, truncated=truncated)
        size = len(json.dumps(item).encode())
        if size > self.budget:
            self.limited = True
            return
        self.budget -= size
        self.remaining -= size
        self.changes.append(item)
        self.saved_lines = total
        self.history[relative] = digest, after
        self.seen[relative] = signature

    def _scan(self, folder, prefix="", depth=0):
        # Never materialize an arbitrarily large listing or recurse into links.
        names = []
        with os.scandir(folder) as entries:
            for entry in entries:
                if not self.entries or len(names) >= 1024:
                    self.limited = True
                    break
                self.entries -= 1
                name = entry.name
                if (not name.startswith(".") and name.casefold() not in _SKIP
                        and len(name) <= 80 and not _PRIVATE.search(name)):
                    names.append(name)
        directories = []
        for name in sorted(names):
            if self._spent():
                return
            try:
                info = os.stat(name, dir_fd=folder, follow_symlinks=False)
                if info.st_dev != self.root.st_dev or info.st_uid != os.getuid():
                    continue
                if stat.S_ISDIR(info.st_mode):
                    directories.append((name, info))
                else:
                    self._capture_file(folder, name, prefix+name, info)
            except (OSError, ValueError):
                self.limited = True
        # Prefer generated entry points over the usually unchanged checkout.
        for name, info in sorted(directories, key=lambda x: x[0] == "project"):
            if self._spent() or not self.entries or depth >= 8:
                self.limited = True
                return
            try:
                child = os.open(name, _FLAGS | os.O_DIRECTORY, dir_fd=folder)
                try:
                    if not os.path.samestat(info, os.fstat(child)):
                        raise ValueError()
                    self._scan(child, prefix+name+"/", depth+1)
                finally:
                    os.close(child)
            except (OSError, ValueError):
                self.limited = True

    def _spent(self):
        if self.budget < 1024 or time.monotonic() > self.deadline:
            self.limited = True
            return True
        return False

    def capture(self):
        self.limited = False
        self.deadline = time.monotonic() + 0.15
        self.entries = 4096
        self.readable = 2 * 1024 * 1024
        self.budget = min(self.remaining, _STEP)
        self.changes = []
        try:
            fd = os.open(self.work, _FLAGS | os.O_DIRECTORY)
            try:
                if not os.path.samestat(self.root, os.fstat(fd)):
                    raise ValueError()
                self._scan(fd)
            finally:
                os.close(fd)
        except (OSError, ValueError):
            self.limited = True
        return {"files": self.changes, "limited": self.limited}
