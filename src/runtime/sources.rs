//! Structural, non-executable projections for disposable source. Scan under
//! a held directory file descriptor so path swaps never lead outside the root.
use crate::sha;
use anyhow::{ensure, Result};
use regex::Regex;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CStr, CString};
use std::fs::{File, Metadata, OpenOptions};
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

const EXT: &str = "sh bash zsh py js cjs mjs jsx ts mts cts tsx go c cpp h java swift rs";
const SKIP:&str="output node_modules vendor bower_components venv site-packages __pycache__ coverage target deps cache logs data backups";
const ROLES:&str="project src lib server client worker api web app artifact build copy dist packages stage staging tmp temp test tests tools scripts script check checks probe main index run auth login request response proxy service gateway middleware router handler prepare deploy verify cleanup retry start stop setup smoke debug trace cli http https fetch status testdata db database open close connect adapter adapt prove gate config helper helpers validate validation entry point";
const WORDS:&str="def class const function var let async await yield new get set import from as export default true false null undefined True False None try except catch throw raise finally return while do for in of if else elif then fi unless continue break switch case match and or not is with pass assert exit int str bool float list dict tuple isinstance len loads dumps read_text self this print log console stderr stdout write read run exec subprocess process code errno type message status status_code ok reason error Error Exception ValueError KeyError TypeError IOError OSError RuntimeError HTTPError URLError TimeoutError ConnectionError AssertionError request requests response Request Response fetch HTTPException http https urllib urlopen open send recv post head headers body json parse text method timeout connect close query execute commit rollback verify redirect curl echo done trap test func fn guard defer nil err fail reject resolve GET PUT POST DELETE PATCH HEAD OPTIONS";
const LIMIT: usize = 96 * 1024;
static DENIED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)secret|credential|passwd|password|token|keychain|cookie|vault|private|api[-_]?key|id_rsa|\.env\b|\.min\.|\.bundle\.").unwrap()
});
static TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\\.|\w+|===|!==|=>|==|!=|<=|>=|\|\||&&|\?\.|<<|/\*|\*/|//|'''|"{3}|\S"#).unwrap()
});
static EXCEPTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^(SyntaxError|IndentationError|ValueError|TypeError|KeyError|IndexError|ReferenceError|ModuleNotFoundError|ImportError|AttributeError|FileNotFoundError|TimeoutError|ConnectionRefusedError|PermissionError|AssertionError|RuntimeError|ZeroDivisionError|OSError|ConnectionResetError|SSLError|JSONDecodeError):").unwrap()
});
static RUST_FRAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)^(?:error at |thread '[^'\n]{1,96}' panicked at | +--> )([^:\n]{1,512}\.rs):([1-9][0-9]{0,5}):[0-9]+"#).unwrap()
});
static JS_FRAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)^\s{1,12}at (?:[^()\n]{1,96} \()?(?:file://)?([^:\n]{1,512}\.(?:js|cjs|mjs|jsx|ts|tsx|mts|cts)):([1-9][0-9]{0,5}):[0-9]+"#).unwrap()
});
static SH_FRAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)^([^:\n]{1,512}\.(?:sh|zsh|bash)):\s*(?:line )?([1-9][0-9]{0,5}):"#).unwrap()
});
static FRAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)^\s{0,8}File "([^"\n]{1,512})", line ([1-9][0-9]{0,5})(?:,|$)"#).unwrap()
});

fn has(set: &str, word: &str) -> bool {
    set.split_whitespace().any(|k| k == word)
}
type Stamp = (u64, u64, u64, i64, i64, i64, i64);
fn stamp(m: &Metadata) -> Stamp {
    (
        m.dev(),
        m.ino(),
        m.len(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
    )
}
type Shape = Vec<(String, String)>;
struct Previous {
    digest: String,
    shape: Shape,
    alias: String,
    visible: bool,
}

pub(super) struct Sources {
    root: File,
    path: String,
    device: u64,
    private: BTreeSet<String>,
    symbols: BTreeMap<String, String>,
    files: BTreeMap<String, Previous>,
    seen: BTreeMap<String, Stamp>,
    changed: Vec<Value>,
    remaining: usize,
    saved: usize,
    budget: usize,
    entries: usize,
    readable: usize,
    limit: Instant,
    limited: bool,
}

fn entries(dir: &File, budget: &mut usize, limited: &mut bool) -> Result<Vec<String>> {
    let mut names = vec![];
    // Opening "." gets an independent directory cursor on every scan.
    unsafe {
        let fd = libc::openat(
            dir.as_raw_fd(),
            c".".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        );
        ensure!(fd >= 0, "TRACE_DIRECTORY");
        let p = libc::fdopendir(fd);
        if p.is_null() {
            libc::close(fd);
            anyhow::bail!("TRACE_DIRECTORY")
        }
        loop {
            let entry = libc::readdir(p);
            if entry.is_null() {
                break;
            }
            if *budget == 0 || names.len() >= 1024 {
                *limited = true;
                break;
            }
            *budget -= 1;
            let name = CStr::from_ptr((*entry).d_name.as_ptr());
            if let Ok(name) = name.to_str() {
                if !name.starts_with('.')
                    && name.len() <= 80
                    && !has(SKIP, &name.to_ascii_lowercase())
                    && !DENIED.is_match(name)
                {
                    names.push(name.to_owned());
                }
            }
        }
        libc::closedir(p);
    }
    names.sort_by_key(|s| (s == "project", s.clone()));
    Ok(names)
}

fn child(dir: &File, name: &str) -> Result<File> {
    let c = CString::new(name)?;
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            c.as_ptr(),
            libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_RDONLY | libc::O_CLOEXEC,
        )
    };
    ensure!(fd >= 0, "TRACE_FILE");
    Ok(unsafe { File::from_raw_fd(fd) })
}

impl Sources {
    pub fn new(work: &Path, private: &BTreeSet<String>) -> Result<Self> {
        let root = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(work)?;
        let device = root.metadata()?.dev();
        let mut me = Self {
            root,
            device,
            path: work.to_string_lossy().to_string(),
            private: private.clone(),
            symbols: BTreeMap::new(),
            files: BTreeMap::new(),
            seen: BTreeMap::new(),
            changed: vec![],
            remaining: 512 * 1024,
            saved: 0,
            budget: 0,
            entries: 0,
            readable: 0,
            limit: Instant::now(),
            limited: false,
        };
        // Observe the trusted initial bytes while the operator has not started yet.
        me.walk(true);
        Ok(me)
    }
    fn alias(&mut self, s: &str) -> String {
        let next = self.symbols.len() + 1;
        if s.len() > 96 || next > 8192 {
            self.limited = true;
            return "_".into();
        }
        self.symbols
            .entry(s.to_owned())
            .or_insert_with(|| format!("v{next}"))
            .clone()
    }
    fn display_path(&mut self, path: &str, ext: &str) -> String {
        let mut words = vec![];
        for name in path[..path.len() - 1 - ext.len()].split('/') {
            words.push(
                if name.split(['-', '_', '.']).all(|word| has(ROLES, word))
                    && !self.private.iter().any(|s| name.contains(s))
                {
                    name.to_owned()
                } else {
                    self.alias(name)
                },
            );
        }
        format!("{}.{ext}", words.join("/"))
    }
    fn shape(&mut self, s: &str, ext: &str) -> (Shape, bool) {
        let shell = has("bash zsh sh", ext);
        let slash = !shell && ext != "py";
        let mut quoted = "";
        let mut lines = Vec::new();
        for line in s.lines() {
            if line.len() > 4096 || lines.len() >= 2048 {
                return (lines, true);
            }
            let mut shown: Vec<String> = Vec::new();
            for tok in TOKEN.find_iter(line) {
                let t = tok.as_str();
                if !quoted.is_empty() {
                    if t == quoted {
                        quoted = ""
                    }
                    continue;
                }
                if (slash && t == "//") || (!slash && t == "#") {
                    break;
                }
                if slash && t == "/*" {
                    quoted = "*/";
                    continue;
                }
                if t.starts_with(['\'', '"', '`']) {
                    quoted = t;
                    shown.push("…".into());
                    continue;
                }
                if shell && t == "<<" {
                    return (lines, true);
                }
                if has(
                    "( ) [ ] { } . , : ; = ! ? + - * < > | & % === !== => == != <= >= || && ?. <<",
                    t,
                ) || (has(WORDS, t) && !self.private.contains(&t.to_lowercase()))
                {
                    shown.push(t.to_owned());
                } else if t.bytes().all(|b| b.is_ascii_digit()) {
                    let http = shown.iter().rev().take(8).any(|p| {
                        has(
                            "status code status_code Response reject return HTTPError",
                            p,
                        )
                    });
                    let code = t.parse::<u16>().is_ok_and(|n| (100..=599).contains(&n));
                    shown.push(
                        if http && code && t.len() == 3 && !self.private.contains(t) {
                            t
                        } else {
                            "…"
                        }
                        .into(),
                    );
                } else if t
                    .chars()
                    .all(|c| c.is_alphabetic() || c.is_ascii_digit() || c == '_')
                {
                    shown.push(self.alias(t))
                } else {
                    shown.push("…".into())
                }
            }
            lines.push((sha(line), shown.join(" ")));
        }
        (lines, false)
    }

    fn track(&mut self, file: &File, meta: &Metadata, path: &str, initial: bool) -> Result<()> {
        let Some((_, ext)) = path.rsplit_once('.') else {
            return Ok(());
        };
        if !has(EXT, ext)
            || !meta.is_file()
            || meta.nlink() != 1
            || self.seen.get(path) == Some(&stamp(meta))
        {
            return Ok(());
        }
        let n = meta.len() as usize;
        if n > LIMIT.min(self.readable) || self.seen.len() >= 4096 {
            self.limited = true;
            return Ok(());
        }
        self.readable -= n;
        let mut s = String::new();
        file.take(n as u64 + 1).read_to_string(&mut s)?;
        ensure!(s.len() == n && stamp(&file.metadata()?) == stamp(meta) && !s.contains('\0'));
        self.seen.insert(path.to_owned(), stamp(meta));
        let digest = sha(&s);
        let mut key = path.to_owned();
        if !self.files.contains_key(path) {
            let mut pieces = path.split('/').collect::<Vec<_>>();
            while !pieces.is_empty() {
                let k = format!("project/{}", pieces.join("/"));
                if self.files.contains_key(&k) {
                    key = k;
                    break;
                }
                pieces.remove(0);
            }
        }
        if self
            .files
            .get(&key)
            .is_some_and(|prev| prev.digest == digest)
        {
            return Ok(());
        }
        let (after, mut limited) = self.shape(&s, ext);
        let alias = self.display_path(path, ext);
        let prior = self.files.get(&key);
        let size = self
            .saved
            .saturating_sub(self.files.get(path).map_or(0, |p| p.shape.len()))
            + after.len();
        if size > 16384 {
            self.limited = true;
            return Ok(());
        }
        if !initial {
            let before = prior.map(|p| p.shape.as_slice()).unwrap_or_default();
            let start = before
                .iter()
                .zip(&after)
                .take_while(|(a, b)| a.0 == b.0)
                .count()
                .saturating_sub(2);
            let end = before[start..]
                .iter()
                .rev()
                .zip(after[start..].iter().rev())
                .take_while(|(a, b)| a.0 == b.0)
                .count()
                .saturating_sub(2);
            let mut diff = String::new();
            'render: for (sign, lines) in [('-', before), ('+', &after[..])] {
                for (i, (_, text)) in lines
                    .iter()
                    .enumerate()
                    .take(lines.len().saturating_sub(end))
                    .skip(start)
                {
                    let row = format!("{sign}{} | {text}\n", i + 1);
                    if diff.len() + row.len() > self.budget.saturating_sub(640).min(16 * 1024) {
                        limited = true;
                        break 'render;
                    }
                    diff.push_str(&row);
                }
            }
            let item = json!({"path":alias,"sha256":digest,"base_sha256":prior.map(|p|&p.digest),"diff":diff,"redacted":true,"truncated":limited});
            let cost = item.to_string().len();
            if cost > self.budget {
                self.limited = true;
                return Ok(());
            }
            self.remaining -= cost;
            self.budget -= cost;
            self.changed.push(item);
        }
        self.saved = size;
        self.files.insert(
            path.to_owned(),
            Previous {
                digest,
                shape: after,
                alias,
                visible: !initial,
            },
        );
        Ok(())
    }

    fn scan(&mut self, dir: &File, prefix: &str, depth: usize, initial: bool) -> Result<()> {
        for name in entries(dir, &mut self.entries, &mut self.limited)? {
            if self.budget < 1024 || Instant::now() >= self.limit {
                self.limited = true;
                break;
            }
            let path = format!("{prefix}{name}");
            let Ok(file) = child(dir, &name) else {
                continue;
            };
            let m = file.metadata()?;
            if m.dev() != self.device || m.uid() != unsafe { libc::getuid() } {
                continue;
            }
            if m.is_dir() {
                if depth >= 8 || self.entries == 0 {
                    self.limited = true;
                    continue;
                }
                if self
                    .scan(&file, &format!("{path}/"), depth + 1, initial)
                    .is_err()
                {
                    self.limited = true
                }
            } else if self.track(&file, &m, &path, initial).is_err() {
                self.limited = true
            }
        }
        Ok(())
    }
    fn walk(&mut self, initial: bool) {
        self.readable = 2 * 1024 * 1024;
        self.limit = Instant::now() + Duration::from_millis(if initial { 450 } else { 150 });
        self.budget = self.remaining.min(65536);
        self.entries = 4096;
        self.limited = false;
        if self
            .root
            .try_clone()
            .ok()
            .and_then(|d| self.scan(&d, "", 0, initial).ok())
            .is_none()
        {
            self.limited = true;
        }
    }
    pub fn capture(&mut self, frame: &mut Value, program: &str, output: &str, ret: u8) {
        self.walk(false);
        frame["sources"] =
            json!({"files":std::mem::take(&mut self.changed),"limited":self.limited});
        let lookup = |name: &str| {
            self.files
                .get(name.trim_start_matches("./"))
                .filter(|p| p.visible)
                .map(|p| json!({"path":p.alias,"last_seen_sha256":p.digest}))
        };
        if !program.contains('\n') && program.len() <= 4096 {
            let refs = program
                .split(|c: char| c.is_whitespace() || "\"';&|()<>".contains(c))
                .filter_map(lookup)
                .take(8)
                .collect::<Vec<_>>();
            if !refs.is_empty() {
                frame["references"] = json!(refs);
            }
        }
        if ret == 0 {
            return;
        }
        let mut start = output.len().saturating_sub(32768);
        while !output.is_char_boundary(start) {
            start += 1
        }
        let tail = &output[start..];
        let prefix = format!("{}/", self.path);
        for (regex, category) in [
            (&*RUST_FRAME, "Rust"),
            (&*JS_FRAME, "JavaScript"),
            (&*SH_FRAME, "Shell"),
        ] {
            for row in regex.captures_iter(tail) {
                if let Some(mut item) = lookup(row[1].strip_prefix(&prefix).unwrap_or(&row[1])) {
                    let number = row[2].parse::<u32>().unwrap_or_default();
                    item["line"] = json!(number);
                    frame["hint"] = json!({"exception":category,"line":number,"frame":item});
                    return;
                }
            }
        }
        let lower = tail.to_lowercase();
        for (phrase, code) in [
            ("temp file for here document", "SHELL_HEREDOC"),
            ("temporary file for here document", "SHELL_HEREDOC"),
            ("operation not permitted", "OPERATION_DENIED"),
            ("permission denied", "OPERATION_DENIED"),
            ("command not found", "COMMAND_MISSING"),
        ] {
            if lower.contains(phrase) {
                frame["hint"] = json!({"classification":code});
                break;
            }
        }
        if let Some(exception) = EXCEPTION.captures_iter(tail).last() {
            let mut hint = json!({"exception":&exception[1]});
            for row in FRAME.captures_iter(&tail[..exception.get(0).unwrap().start()]) {
                let number = row[2].parse::<u32>().unwrap_or_default();
                hint["line"] = json!(number);
                if let Some(mut item) = lookup(
                    row[1]
                        .strip_prefix(&format!("{}/", self.path))
                        .unwrap_or(&row[1]),
                ) {
                    item["line"] = json!(number);
                    hint["frame"] = item;
                }
            }
            frame["hint"] = hint;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_material_from_symlinks_or_private_source() {
        let work = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let p = work.path().join("project");
        std::fs::create_dir(&p).unwrap();
        std::fs::write(p.join("main.js"), "const status = 200").unwrap();
        let mut scanner = Sources::new(work.path(), &BTreeSet::new()).unwrap();
        std::fs::write(
            p.join("main.js"),
            "const status = 503; const sensitiveName = 'actual-value'",
        )
        .unwrap();
        std::fs::write(p.join("secrets.js"), "const status=403").unwrap();
        std::fs::write(other.path().join("extra.js"), "const status=404").unwrap();
        std::os::unix::fs::symlink(other.path(), p.join("outside")).unwrap();
        let mut frame = json!({});
        scanner.capture(
            &mut frame,
            "node project/main.js",
            "File \"project/main.js\", line 8\nTypeError: private",
            1,
        );
        let files = frame["sources"]["files"].as_array().unwrap();
        assert_eq!(files.len(), 1);
        assert!(files[0]["diff"].as_str().unwrap().contains("503"));
        assert!(!frame.to_string().contains("sensitiveName"));
        assert!(!frame.to_string().contains("actual-value"));
        assert_eq!(frame["hint"]["frame"]["line"], 8);
        scanner.capture(&mut frame, "test", "", 0);
        assert!(frame["sources"]["files"].as_array().unwrap().is_empty());
    }
}
