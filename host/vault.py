"""Host-only CLI bindings and task-scoped credential delivery.

The mailbox and agent pass no environment, executable, vault reference, or raw
credential. A binding is trusted Host configuration. Its executable and ANY
extensions, scripts and descendants it launches must be trusted with its
access. Existing-login mode deliberately uses the user's HOME. Redaction
reduces accidental echoes; it cannot constrain a malicious CLI or token scope.
"""
import base64
import concurrent.futures
import contextlib
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import selectors
import shutil
import shlex
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import quote

PATH = "/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
SERVICE = "local.dsh.agent-mail.cli"
LIMIT = 128 * 1024
MAX_ARGS = 32768
MAX_TOKEN = 8192
OP_TIMEOUT = 75
CLI_TIMEOUT = 300
ALIAS = re.compile(r"[a-z][a-z0-9_-]{0,47}")
ENTRY = re.compile(r"[0-9a-f]{32}")
UNSAFE_ENV = re.compile(
    r"^(?:HOME$|USER$|PATH$|SHELL$|TMPDIR$|IFS$|ENV$|TERM$|CDPATH$|CI$|LANG$|LC_|"
    r"SSL_CERT_|HTTP_PROXY$|HTTPS_PROXY$|ALL_PROXY$|NO_PROXY$|DYLD_|LD_|"
    r"NODE_(?:OPTIONS|PATH|EXTRA_CA_CERTS|DEBUG|ICU_DATA|REPL_|V8_COVERAGE)|DENO_(?:DIR|CERT)|"
    r"BASH|ZDOTDIR|RUBY|PYTHON|PERL|GIT_(?:ASKPASS|CONFIG|DIR|EXEC|SSH|TRACE|WORK_TREE)|"
    r"NPM_CONFIG_|JAVA_|XDG_|OP_|CODEX_)")
ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
LEAK = re.compile(
    r"(?i)-----BEGIN |op://|://[^\s/:]+:[^\s@]+@|"
    r"\b(?:token|secret|password|authorization|set-cookie|cookie|api[-_]?key|"
    r"(?:[a-z0-9]+[_-])+(?:secret|token|key|password))['\"]?\s*[:=]\s*\S|"
    r"\b(?:bearer|basic)\s+\S+|(?:gh[pousr]_|github_pat_|sk[-_]|sbp_|eyJ)[\w.-]{6,}|"
    r"(?<![a-z0-9_+=-])(?=[_+=-]*[a-z0-9])[a-z0-9_+=-]{40,}(?![a-z0-9_+=-])")


class Unavailable(ValueError):
    """Stable error code, never the secret, process output or local paths."""


def _require(ok, reason="INVALID_BINDING"):
    if not ok:
        raise Unavailable(reason)


def _token(value):
    _require(isinstance(value, str) and value.strip() and
             value.isprintable() and len(value.encode()) <= MAX_TOKEN, "AUTH_REQUIRED")
    return value


def _program(value):
    _require(isinstance(value, str) and value.isprintable() and Path(value).is_absolute())
    try:
        path = Path(value).resolve(strict=True)
        s = path.stat()
        _require(stat.S_ISREG(s.st_mode) and not s.st_mode & 0o022 and
                 s.st_uid in (0, os.getuid()) and path.as_posix().isprintable() and
                 (os.access(path, os.X_OK) or
                  (path.suffix in (".js", ".cjs", ".mjs") and os.access(path, os.R_OK))))
        return str(path)
    except (OSError, RuntimeError):
        raise Unavailable("CLI_UNAVAILABLE") from None


def _op_field(ref):
    _require(isinstance(ref, str) and ref.startswith("op://") and ref.isprintable()
             and len(ref.encode()) <= 1024 and not any(c in ref for c in "?#%\\"))
    components = ref[5:].split("/")
    _require(len(components) in (3, 4)
             and all(v.strip() == v and v not in ("", ".", "..") for v in components))


def validate(binding):
    """Return canonical data suitable for a private Host binding, not a Cell."""
    _require(isinstance(binding, dict) and
             set(binding) <= {"alias", "executable", "variable", "source", "reference"})
    alias, source = binding.get("alias"), binding.get("source")
    ref, var = binding.get("reference", ""), binding.get("variable", "")
    _require(isinstance(alias, str) and ALIAS.fullmatch(alias) and
             isinstance(ref, str) and isinstance(var, str) and
             source in ("op", "keychain", "once", "login"))
    executable = _program(binding.get("executable"))
    if source == "login":
        _require(not var)
        # A credential manager with arbitrary arguments would turn a login
        # grant into a general "read any entry" tool. Compare actual file IDs,
        # not aliases or the names of unrelated applications.
        for path in (shutil.which("op", path=PATH), "/usr/bin/security"):
            if path and os.path.isfile(path):
                _require(not os.path.samefile(executable, path), "CREDENTIAL_MANAGER")
    else:
        _require(re.fullmatch(r"[A-Z][A-Z_0-9]{0,95}", var) and not UNSAFE_ENV.match(var))
    if source == "op":
        _op_field(ref)
    elif source == "keychain":
        _require(ENTRY.fullmatch(ref))
    else:
        _require(not ref)
    return dict(alias=alias, executable=executable,
                source=source, variable=var, reference=ref)


def _keychain_request(action, entry, token=""):
    """Run Security.framework in a bounded subprocess. No security(1) -w argv."""
    _require(isinstance(entry, str) and ENTRY.fullmatch(entry), "INVALID_ENTRY")
    _require(sys.platform == "darwin", "KEYCHAIN_UNAVAILABLE")
    try:
        data = json.dumps([action, entry, token], ensure_ascii=False).encode()
        proc = subprocess.run([sys.executable, "-ISB", str(Path(__file__).resolve()), "--keychain"],
                              input=data, stderr=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              cwd="/", env={"PATH": PATH, "HOME": str(Path.home())}, timeout=60)
        if proc.returncode == 0:
            return proc.stdout.decode("utf-8")
    except (OSError, subprocess.SubprocessError, UnicodeError):
        pass
    raise Unavailable("KEYCHAIN_UNAVAILABLE")


def save(token):
    entry = secrets.token_hex(16)
    _keychain_request("save", entry, _token(token))
    return entry


def forget(entry):
    _keychain_request("forget", entry)


def _keychain(action, entry, token):
    """Use a private service and random account ID. Never query by service alone."""
    import ctypes as c
    _require(ENTRY.fullmatch(entry) and action in ("save", "forget", "read"))
    sec = c.CDLL("/System/Library/Frameworks/Security.framework/Security")
    cf = c.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
    ptr, idx = c.c_void_p, c.c_long

    def symbol(lib, name):
        return ptr.in_dll(lib, name).value

    def call(fn, types, result, *args):
        fn.argtypes, fn.restype = types, result
        return fn(*args)

    # This subprocess exits immediately. Keys, values and dictionary stay live
    # until then, so CF callbacks are unnecessary.
    q = call(cf.CFDictionaryCreateMutable, [ptr, idx, ptr, ptr], ptr, None, 0, None, None)
    _require(q)

    def put(key, value):
        _require(value)
        call(cf.CFDictionarySetValue, [ptr, ptr, ptr], None, q, symbol(sec, key), value)

    def string(text):
        return call(cf.CFStringCreateWithCString, [ptr, c.c_char_p, c.c_uint32],
                    ptr, None, text.encode(), 0x08000100)

    put("kSecClass", symbol(sec, "kSecClassGenericPassword"))
    put("kSecAttrService", string(SERVICE))
    put("kSecAttrAccount", string(entry))
    if action == "save":
        raw = _token(token).encode()
        put("kSecValueData", call(cf.CFDataCreate, [ptr, c.c_char_p, idx],
                                  ptr, None, raw, len(raw)))
        _require(call(sec.SecItemAdd, [ptr, ptr], c.c_int32, q, None) == 0)
    elif action == "forget":
        _require(call(sec.SecItemDelete, [ptr], c.c_int32, q) in (0, -25300))
    else:
        put("kSecReturnData", symbol(cf, "kCFBooleanTrue"))
        result = ptr()
        status = call(sec.SecItemCopyMatching, [ptr, ptr], c.c_int32, q, c.byref(result))
        _require(status == 0 and result.value)
        n = call(cf.CFDataGetLength, [ptr], idx, result)
        _require(0 < n <= MAX_TOKEN)
        p = call(cf.CFDataGetBytePtr, [ptr], ptr, result)
        _require(p)
        sys.stdout.buffer.write(c.string_at(p, n))


if __name__ == "__main__":
    try:
        _require(sys.argv[1:] == ["--keychain"] and sys.platform == "darwin")
        _keychain(*json.loads(sys.stdin.buffer.read(65536)))
    except Exception:
        sys.exit(1)
    sys.exit(0)


def _run(argv, env, limit, timeout, stop, *, stdin=None, inherited=()):
    """Bound time and output. Capture in RAM only; never log exception details."""
    out, err = bytearray(), bytearray()
    end = time.monotonic() + timeout
    _require(not stop.is_set(), "CANCELLED")
    with subprocess.Popen(argv, env=env, cwd="/", pass_fds=inherited,
                          stdin=subprocess.DEVNULL if stdin is None else subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          start_new_session=True) as proc:
        try:
            if stdin is not None:
                proc.stdin.write(stdin)
                proc.stdin.close()
            with selectors.DefaultSelector() as sel:
                sel.register(proc.stdout, selectors.EVENT_READ, out)
                sel.register(proc.stderr, selectors.EVENT_READ, err)
                while sel.get_map() or proc.poll() is None:
                    _require(time.monotonic() < end, "TIMEOUT_UNKNOWN")
                    _require(not stop.is_set(), "CANCELLED")
                    for key, _ in sel.select(0.1):
                        part = os.read(key.fd, 16384)
                        if not part:
                            sel.unregister(key.fd)
                        else:
                            key.data.extend(part)
                            _require(len(out) + len(err) <= limit, "OUTPUT_LIMIT_UNKNOWN")
            return proc.returncode, bytes(out), bytes(err)
        finally:
            # Do not let a child keep an inherited credential after the command.
            with contextlib.suppress(ProcessLookupError):
                os.killpg(proc.pid, signal.SIGKILL)


def _read_op(reference, stop):
    """Only Host-authored field references; errors and stderr stay private."""
    try:
        binary = _program(shutil.which("op", path=PATH))
        env = dict(PATH=PATH, HOME=str(Path.home()), LC_ALL="en_US.UTF-8")
        code, raw, _ = _run([binary, "read", "--no-newline", reference],
                             env, 32768, OP_TIMEOUT, stop)
        if code == 0:
            return _token(raw.decode())
    except (OSError, UnicodeError, Unavailable):
        pass
    _require(not stop.is_set(), "CANCELLED")
    raise Unavailable("AUTH_REQUIRED")


def check_op(reference, expected=None):
    """Explicit local UI probe of one field. Return a Boolean, never diagnostics.

    Only the Host may trigger this. An optional synthetic test marker can check
    the complete value without displaying, logging or passing it on the CLI.
    """
    try:
        _op_field(reference)
        if expected is not None:
            _token(expected)
        value = _token(_read_op(reference, threading.Event()))
        return expected is None or hmac.compare_digest(value.encode(), expected.encode())
    except Exception:
        return False


def _safe(stdout, stderr, token):
    """Suppress both streams on a potential leak, including split writes."""
    values = [ANSI.sub("", s.decode("utf-8", "replace")) for s in (stdout, stderr)]
    both = "".join(values)
    variants = []
    if token:
        raw = token.encode()
        variants = [token, quote(token, safe=""), raw.hex(), raw.hex().upper(),
                    json.dumps(token)[1:-1], base64.b64encode(raw).decode().rstrip("="),
                    base64.urlsafe_b64encode(raw).decode().rstrip("=")]
    compact = "".join(both.split())
    if LEAK.search(both) or any("".join(t.split()) in compact for t in variants):
        return "", "CLI output withheld (potentially sensitive).\n"
    return tuple(values)


# An isolated, trusted Python trampoline changes into the pre-opened directory,
# installs one variable from the pipe and replaces itself with the designated
# executable. No shell, shell expansion, user Python startup files or argv secret.
_LAUNCH = r"""
import os, sys
fd = int(sys.argv[1])
os.fchdir(fd)
os.close(fd)
if sys.argv[2]:
    os.environ[sys.argv[2]] = sys.stdin.buffer.read().decode('utf-8')
os.execv(sys.argv[3], sys.argv[3:])
"""


def _connected(reply, stop):
    """Prove the reply pipe still has a reader before a delayed approval runs.

    On macOS, poll() can report a FIFO as writable even after the last reader
    has gone. A space is harmless leading JSON whitespace for the helper.
    """
    _require(not stop.is_set(), "CANCELLED")
    try:
        _require(os.fstat(reply).st_nlink == 1 and os.write(reply, b" ") == 1, "CANCELLED")
    except OSError:
        raise Unavailable("CANCELLED") from None


def _command(binding, args, folder, token, stop, pin, reply):
    try:
        _connected(reply, stop)
        if binding["source"] == "op":
            token = _read_op(binding["reference"], stop)
        elif binding["source"] == "keychain":
            token = _token(_keychain_request("read", binding["reference"]))
        elif binding["source"] == "once":
            token = _token(token)
        with tempfile.TemporaryDirectory() as temp:
            home = str(Path.home()) if binding["source"] == "login" else temp
            env = dict(PATH=PATH, HOME=home, TMPDIR=temp, LC_ALL="en_US.UTF-8",
                       CI="true", NO_COLOR="1", GIT_TERMINAL_PROMPT="0")
            binary = binding["executable"]
            _require(_identity(binary) == pin, "CLI_CHANGED")
            cmd = [binary, *args]
            if Path(binary).suffix in (".js", ".cjs", ".mjs"):
                cmd.insert(0, _program(shutil.which("node", path=PATH)))
            argv = [sys.executable, "-ISB", "-c", _LAUNCH, str(folder),
                    binding["variable"], *cmd]
            _connected(reply, stop)
            code, out, err = _run(argv, env, LIMIT, CLI_TIMEOUT, stop,
                                  stdin=token.encode() if token else None,
                                  inherited=(folder,))
            out, err = _safe(out, err, token)
            return ("OK" if code == 0 else "CLI_FAILED"), code, out, err
    except Unavailable as e:
        return str(e), None, "", ""
    except Exception:
        return "EXECUTION_UNKNOWN", None, "", ""
    finally:
        os.close(folder)


# The helper knows only the alias, relative working directory and non-secret
# arguments. Replies use a transient pipe, never a regular output file.
_HELPER = r'''import json, os, select, secrets, sys, time
from pathlib import Path

def request():
    root = Path(__file__).resolve().parent
    queue = root / ".mail-cli"
    key = secrets.token_hex(16)
    reply = queue / (key + ".pipe")
    msg = queue / (key + ".req")
    tmp = queue / (key + ".new")
    data = {"alias":sys.argv[1],"args":sys.argv[2:],
            "cwd":str(Path.cwd().relative_to(root))}
    os.umask(0o077)
    os.mkfifo(reply, 0o600)
    fd = os.open(reply, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    try:
        with tmp.open("x") as f:
            json.dump(data, f, ensure_ascii=False)
        tmp.rename(msg)
        raw = bytearray()
        # Tool permission and a one-off token may each wait up to one hour.
        end = time.monotonic() + 2 * 3600 + 600
        while time.monotonic() < end and len(raw) < 1024 * 1024:
            if not select.select([fd], [], [], 1.0)[0]:
                continue
            data = os.read(fd, 16384)
            if not data:
                if raw:
                    raise RuntimeError()
                time.sleep(0.05)
                continue
            raw.extend(data)
            if raw.endswith(b"\n"):
                r = json.loads(raw)
                sys.stdout.write(r["stdout"])
                sys.stderr.write(r["stderr"])
                if r["exit"] is None:
                    sys.stderr.write("Host CLI: " + r["result"] + "\n")
                    return 125
                return r["exit"] if 0 <= r["exit"] <= 255 else 126
        raise RuntimeError()
    finally:
        os.close(fd)
        for file in (reply, msg, tmp):
            file.unlink(missing_ok=True)
try:
    sys.exit(request())
except Exception:
    sys.stderr.write("Host CLI result unknown. Do not retry before checking existing state.\n")
    sys.exit(125)
'''


def _digest(obj):
    raw = json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()
    return hashlib.sha256(raw).hexdigest()


def _identity(path):
    try:
        s = os.lstat(path)
    except OSError:
        raise Unavailable("CLI_CHANGED") from None
    return (s.st_dev, s.st_ino, s.st_ctime_ns, s.st_mtime_ns, s.st_size)


def _directory(root_fd, name):
    _require(isinstance(name, str) and name.isprintable() and len(name) <= 1024)
    fd = os.dup(root_fd)
    try:
        if name != ".":
            for part in name.split("/"):
                _require(part not in ("", ".", ".."))
                sub = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                os.close(fd)
                fd = sub
        return fd
    except BaseException:
        os.close(fd)
        raise


class Broker:
    """One outstanding call at a time, polled by the task's existing event loop.

    authorize(binding_with_cwd, argv) must return the Boolean True. once(alias)
    obtains a pasted token through Host-private memory or IPC. audit(event)
    receives only an alias, outcome, exit, duration and non-secret digests.
    """
    def __init__(self, work, bindings, authorize, audit, once=None):
        self.work = Path(work).resolve(strict=True)
        self.bindings, self.pins = {}, {}
        for item in bindings:
            b = validate(item)
            _require(b["alias"] not in self.bindings)
            _require(not Path(b["executable"]).is_relative_to(self.work))
            self.bindings[b["alias"]] = b
            self.pins[b["alias"]] = _identity(b["executable"])
        self.authorize, self.audit, self.once = authorize, audit, once
        self.stop = threading.Event()
        self.pending = None
        self.reviewing = False
        self.seen = set()
        self.stack = contextlib.ExitStack()

    def install_commands(self, folder):
        """Install only the selected names in a Host-owned, read-only PATH entry.

        The task sees the same FIFO client as mail_cli.py, never the user's
        login directory, vault references, secret values or extra PATH entries.
        """
        folder.mkdir(mode=0o700)
        for alias in self.bindings:
            path = folder / alias
            command = shlex.join([sys.executable, "-ISB", str(self.work/"mail_cli.py"), alias])
            with path.open("x", encoding="utf-8") as f:
                f.write('#!/bin/sh\nexec ' + command + ' "$@"\n')
            path.chmod(0o500)

    @property
    def instructions(self):
        if not self.bindings:
            return ""
        return (
            "The Host supports these credentialed CLI aliases: "
            + ", ".join(self.bindings) + ". Use each alias directly on PATH from the task workspace. "
            "If PATH is reset, invoke python3 -ISB mail_cli.py ALIAS ARG... from the task root. "
            "Both use the same approval channel and original CLI. They forward argv and exit status, "
            "not stdin. Use relative files for input. Choose ordinary CLI arguments for the authorized goal. "
            "No passwords, tokens, "
            "secret references or login/export commands. Do not fetch or display secrets. "
            "Avoid project-supplied scripts, plugins and config hooks during credentialed "
            "commands, since children can inherit permissions. Use a separate artifact directory. "
            "A denial is final. If AUTH_REQUIRED or KEYCHAIN_UNAVAILABLE, return needs_auth. "
            "For timeout or unknown results stop and report uncertainty, never blindly retry."
        )

    def __enter__(self):
        if not self.bindings:
            return self
        try:
            self.pool = self.stack.enter_context(concurrent.futures.ThreadPoolExecutor(max_workers=1))
            self.root_fd = os.open(self.work, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
            self.stack.callback(os.close, self.root_fd)
            info = os.fstat(self.root_fd)
            _require(info.st_uid == os.getuid() and not info.st_mode & 0o077, "PRIVATE_WORK_REQUIRED")
            os.mkdir(".mail-cli", 0o700, dir_fd=self.root_fd)
            self.queue_fd = _directory(self.root_fd, ".mail-cli")
            self.stack.callback(os.close, self.queue_fd)
            with (self.work/"mail_cli.py").open("x", encoding="utf-8") as helper:
                helper.write(_HELPER)
            return self
        except BaseException:
            self.stack.close()
            raise

    def __exit__(self, *exc):
        self.stop.set()
        try:
            if self.pending:
                self._finish()
        finally:
            self.stack.close()

    def _reply_fd(self, name):
        s = os.stat(name, dir_fd=self.queue_fd, follow_symlinks=False)
        _require(stat.S_ISFIFO(s.st_mode) and s.st_nlink == 1 and
                 s.st_uid == os.getuid() and not s.st_mode & 0o077)
        fd = os.open(name, os.O_WRONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=self.queue_fd)
        if not os.path.samestat(s, os.fstat(fd)):
            os.close(fd)
            raise Unavailable("INVALID_PIPE")
        return fd

    def _read(self, name):
        flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
        fd = os.open(name, flags, dir_fd=self.queue_fd)
        try:
            s = os.fstat(fd)
            _require(stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid() and
                     not s.st_mode & 0o077 and s.st_nlink == 1 and s.st_size <= MAX_ARGS)
            raw = os.read(fd, MAX_ARGS + 1)
            _require(len(raw) == s.st_size)
            row = json.loads(raw)
        finally:
            os.close(fd)
        _require(isinstance(row, dict) and set(row) == {"alias", "args", "cwd"})
        alias, args = row["alias"], row["args"]
        _require(isinstance(alias, str) and alias in self.bindings and
                 isinstance(args, list) and len(args) <= 256 and
                 all(isinstance(a, str) and a.isprintable() for a in args))
        return row

    def _send(self, reply, status, code, out, err):
        buffer = json.dumps(dict(result=status, exit=code, stdout=out, stderr=err),
                            ensure_ascii=False).encode() + b"\n"
        end = time.monotonic() + 2
        try:
            while buffer and time.monotonic() < end:
                try:
                    buffer = buffer[os.write(reply, buffer):]
                except BlockingIOError:
                    time.sleep(.01)
        except OSError:
            pass  # The execution result is already part of the Host audit.
        finally:
            os.close(reply)

    def _record(self, reply, event, result):
        status, code, out, err = result
        event.update(result=status, exit=code, output_sha256=_digest([out, err]),
                     elapsed_ms=round((time.monotonic() - event.pop("start")) * 1000))
        try:
            self.audit(event)
        except BaseException:
            os.close(reply)
            raise
        self._send(reply, status, code, out, err)

    def _finish(self):
        reply, event, future = self.pending
        self.pending = None
        self._record(reply, event, future.result())

    def poll(self):
        if not self.bindings or self.stop.is_set() or self.reviewing:
            return
        if self.pending:
            if self.pending[-1].done():
                self._finish()
            return
        with os.scandir(self.queue_fd) as entries:
            for entry in entries:
                if re.fullmatch(r"[a-f0-9]{32}\.req", entry.name):
                    self.reviewing = True
                    try:
                        self._start(entry.name)
                    finally:
                        self.reviewing = False
                    return

    def _start(self, name):
        try:
            reply = self._reply_fd(name[:-4] + ".pipe")
        except (OSError, ValueError):
            with contextlib.suppress(OSError):
                os.unlink(name, dir_fd=self.queue_fd)
            return
        folder = None
        try:
            try:
                _require(name not in self.seen and len(self.seen) < 256)
                self.seen.add(name)
                row = self._read(name)
                alias, args = row["alias"], row["args"]
                binding = self.bindings[alias]
                folder = _directory(self.root_fd, row["cwd"])
            except (OSError, ValueError, RecursionError):
                self._send(reply, "BAD_REQUEST", None, "", "")
                return
            finally:
                with contextlib.suppress(OSError):
                    os.unlink(name, dir_fd=self.queue_fd)
            event = dict(alias=alias, start=time.monotonic(), argv_sha256=_digest(row))
            try:
                approved = self.authorize(dict(binding, cwd=row["cwd"]), list(args))
                if approved is not True:
                    raise Unavailable("DENIED")
                pin = self.pins[alias]
                _require(_identity(binding["executable"]) == pin, "CLI_CHANGED")
                token = None
                if binding["source"] == "once":
                    _connected(reply, self.stop)
                    token = _token(self.once(alias) if self.once else None)
                future = self.pool.submit(_command, binding, args, folder, token, self.stop, pin, reply)
            except Unavailable as e:
                self._record(reply, event, (str(e), None, "", ""))
                return
            except BaseException:
                os.close(reply)
                raise
            folder = None  # Ownership transferred to the worker.
            self.pending = (reply, event, future)
        finally:
            if folder is not None:
                os.close(folder)
