//! Atomic publication of Host-pinned bytes to a Host-owned local release directory.
use super::*;

pub(super) fn validate(c: &Value) -> Result<&Path> {
    ensure!(
        keys(c, &["directory", "previous"], &[])
            && (c["previous"].is_null() || hex_id(string(c, "previous")?, 64)),
        "RELEASE_CONFIG"
    );
    let name = string(c, "directory")?;
    ensure!(
        name.starts_with('/')
            && name[1..]
                .split('/')
                .all(|part| !matches!(part, "" | "." | ".."))
            && !name.chars().any(|c| c.is_control()),
        "RELEASE_PATH"
    );
    Ok(Path::new(name))
}

use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, RawFd};

const STATE: &str = ".agent-mail-release-v1";
const PENDING: &str = ".pending";
const NEXT: &str = ".next";
const CURRENT: &str = "current";
const RELEASES: &str = "releases";
const READ: i32 = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
fn check(n: i32) -> Result<i32> {
    if n == -1 {
        Err(std::io::Error::last_os_error().into())
    } else {
        Ok(n)
    }
}
fn who() -> u32 {
    unsafe { libc::getuid() }
}

struct Directory(File);
impl Directory {
    fn fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
    fn sync(&self) -> Result<()> {
        Ok(self.0.sync_all()?)
    }
    fn open(fd: RawFd, name: &str, ancestor: bool) -> Result<Self> {
        let name = CString::new(name)?;
        // SAFETY: name is NUL terminated; the successful open transfers one descriptor.
        let f = unsafe {
            File::from_raw_fd(check(libc::openat(
                fd,
                name.as_ptr(),
                READ | libc::O_DIRECTORY,
            ))?)
        };
        let m = f.metadata()?;
        if ancestor {
            ensure!(
                (m.uid() == 0 || m.uid() == who())
                    && (m.mode() & 0o022 == 0 || m.mode() & 0o1000 != 0),
                "UNSAFE_ANCESTOR"
            );
        } else {
            ensure!(
                m.uid() == who() && m.mode() & 0o7777 == 0o700,
                "UNSAFE_RELEASE_DIRECTORY"
            );
        }
        Ok(Self(f))
    }
    fn locked(path: &Path) -> Result<Self> {
        let mut base = Self::open(libc::AT_FDCWD, "/", true)?;
        let mut names = path
            .to_str()
            .context("RELEASE_PATH")?
            .split('/')
            .skip(1)
            .peekable();
        while let Some(part) = names.next() {
            base = Self::open(base.fd(), part, names.peek().is_some())?;
        }
        check(unsafe { libc::flock(base.fd(), libc::LOCK_EX | libc::LOCK_NB) })?;
        Ok(base)
    }
    fn child(&self, name: &str) -> Result<Self> {
        Self::open(self.fd(), name, false)
    }
    fn make(&self, name: &str) -> Result<Self> {
        let n = CString::new(name)?;
        check(unsafe { libc::mkdirat(self.fd(), n.as_ptr(), 0o700) })?;
        self.child(name)
    }
    fn stat(&self, name: &CStr) -> Result<libc::stat> {
        let mut info = std::mem::MaybeUninit::uninit();
        check(unsafe {
            libc::fstatat(
                self.fd(),
                name.as_ptr(),
                info.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        })?;
        Ok(unsafe { info.assume_init() })
    }
    fn entries(&self) -> Result<BTreeSet<String>> {
        // dup() would share the previous directory offset. Always re-open from this fd.
        let file = Self::open(self.fd(), ".", false)?.0;
        let ptr = unsafe { libc::fdopendir(file.as_raw_fd()) };
        if ptr.is_null() {
            return Err(std::io::Error::last_os_error().into());
        }
        let _owned_by_stream = file.into_raw_fd();
        struct Stream(*mut libc::DIR);
        impl Drop for Stream {
            fn drop(&mut self) {
                unsafe {
                    libc::closedir(self.0);
                }
            }
        }
        let stream = Stream(ptr);
        let mut names = BTreeSet::new();
        loop {
            // readdir returns null both at EOF and on error. An IO error must not look empty.
            #[cfg(target_os = "macos")]
            let errno = unsafe { libc::__error() };
            #[cfg(not(target_os = "macos"))]
            let errno = unsafe { libc::__errno_location() };
            unsafe { *errno = 0 };
            let row = unsafe { libc::readdir(stream.0) };
            if row.is_null() {
                let code = unsafe { *errno };
                if code != 0 {
                    return Err(std::io::Error::from_raw_os_error(code).into());
                }
                return Ok(names);
            }
            let name = unsafe { CStr::from_ptr((*row).d_name.as_ptr()) }.to_str()?;
            if !matches!(name, "." | "..") {
                names.insert(name.to_owned());
            }
        }
    }
    fn write(&self, name: &str, data: &[u8]) -> Result<()> {
        let n = CString::new(name)?;
        let flags =
            libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        let mut file = unsafe {
            File::from_raw_fd(check(libc::openat(
                self.fd(),
                n.as_ptr(),
                flags,
                0o600 as libc::c_uint,
            ))?)
        };
        file.write_all(data)?;
        file.sync_all()?;
        Ok(())
    }
    fn read(&self, name: &str, limit: usize) -> Result<Vec<u8>> {
        let n = CString::new(name)?;
        let stat = self.stat(&n)?;
        ensure!(
            stat.st_mode & libc::S_IFMT == libc::S_IFREG,
            "RELEASE_FILE_TYPE"
        );
        let mut file =
            unsafe { File::from_raw_fd(check(libc::openat(self.fd(), n.as_ptr(), READ))?) };
        let m = file.metadata()?;
        ensure!(
            stat.st_dev as u64 == m.dev()
                && stat.st_ino == m.ino()
                && m.nlink() == 1
                && m.uid() == who()
                && m.mode() & 0o7777 == 0o600
                && m.len() <= limit as u64,
            "BAD_RELEASE_FILE"
        );
        let mut bytes = Vec::new();
        (&mut file).take(limit as u64 + 1).read_to_end(&mut bytes)?;
        let end = file.metadata()?;
        ensure!(
            bytes.len() as u64 == m.len()
                && end.len() == m.len()
                && end.nlink() == 1
                && m.modified()? == end.modified()?
                && m.ctime() == end.ctime()
                && m.ctime_nsec() == end.ctime_nsec(),
            "RELEASE_FILE_CHANGED"
        );
        Ok(bytes)
    }
    fn remove(&self, name: &str) -> Result<()> {
        let n = CString::new(name)?;
        check(unsafe { libc::unlinkat(self.fd(), n.as_ptr(), 0) })?;
        self.sync()
    }
    fn rename(&self, from: &str, to: &str) -> Result<()> {
        let (from, to) = (CString::new(from)?, CString::new(to)?);
        check(unsafe { libc::renameat(self.fd(), from.as_ptr(), self.fd(), to.as_ptr()) })?;
        self.sync()
    }
    fn symlink(&self, plan: &str) -> Result<()> {
        let target = CString::new(format!("{RELEASES}/{plan}"))?;
        let name = CString::new(NEXT)?;
        check(unsafe { libc::symlinkat(target.as_ptr(), self.fd(), name.as_ptr()) })?;
        Ok(())
    }
    fn link(&self, name: &str) -> Result<String> {
        let n = CString::new(name)?;
        let st = self.stat(&n)?;
        ensure!(
            st.st_mode & libc::S_IFMT == libc::S_IFLNK && st.st_uid == who() && st.st_nlink == 1,
            "BAD_RELEASE_LINK"
        );
        let mut buf = [0u8; 256];
        let len =
            unsafe { libc::readlinkat(self.fd(), n.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
        if len < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        ensure!((len as usize) < buf.len(), "BAD_RELEASE_LINK");
        Ok(std::str::from_utf8(&buf[..len as usize])?.to_owned())
    }
    fn pointer(&self, name: &str, id: &Value) -> Result<()> {
        if id.is_null() {
            ensure!(!self.entries()?.contains(name), "UNEXPECTED_RELEASE_LINK");
        } else {
            let id = id.as_str().context("INVALID_PLAN")?;
            ensure!(
                self.link(name)? == format!("{RELEASES}/{id}"),
                "RELEASE_LINK_CHANGED"
            );
        }
        Ok(())
    }
    fn switch(&self, plan: &Value) -> Result<()> {
        if plan.is_null() {
            self.remove(CURRENT)
        } else {
            self.symlink(plan.as_str().context("INVALID_PLAN")?)?;
            self.rename(NEXT, CURRENT)
        }
    }
    fn state(&self, name: &str) -> Result<Value> {
        let row = decode(&self.read(name, 131072)?)?;
        ensure!(
            keys(&row, &["plan", "previous", "files"], &[]),
            "BAD_RELEASE_JOURNAL"
        );
        if row["plan"].is_null() {
            ensure!(
                row["previous"].is_null() && row["files"] == json!({}),
                "BAD_RELEASE_JOURNAL"
            );
        } else {
            ensure!(
                hex_id(string(&row, "plan")?, 64)
                    && (row["previous"].is_null() || hex_id(string(&row, "previous")?, 64))
                    && row["plan"] != row["previous"],
                "BAD_RELEASE_JOURNAL"
            );
            tree(&row["files"])?;
        }
        Ok(row)
    }
    fn verify(&self, row: &Value, pointer: bool) -> Result<()> {
        if pointer {
            self.pointer(CURRENT, &row["plan"])?;
        }
        if row["plan"].is_null() {
            ensure!(row["files"] == json!({}));
            return Ok(());
        }
        let dir = self.child(RELEASES)?.child(string(row, "plan")?)?;
        verify_files(&dir, &tree(&row["files"])?)?;
        if pointer {
            self.pointer(CURRENT, &row["plan"])?;
        }
        Ok(())
    }
}

// A prefix collision could turn a file into a directory. Reject before touching the store.
type Tree<'a> = BTreeMap<&'a str, Entry<'a>>;
enum Entry<'a> {
    Folder(Tree<'a>),
    Blob { path: &'a str, pin: &'a str },
}
fn tree(files: &Value) -> Result<Tree<'_>> {
    let files = files.as_object().context("INVALID_RELEASE_FILES")?;
    ensure!((1..=256).contains(&files.len()));
    let mut tree = Tree::new();
    for (path, pin) in files {
        let pin = pin.as_str().context("INVALID_DIGEST")?;
        ensure!(safe_path(path) && hex_id(pin, 64), "INVALID_ARTIFACT");
        let mut dir = &mut tree;
        let mut parts = path.split('/').peekable();
        while let Some(part) = parts.next() {
            if parts.peek().is_none() {
                ensure!(
                    dir.insert(part, Entry::Blob { path, pin }).is_none(),
                    "FILE_COLLISION"
                );
                break;
            }
            let Entry::Folder(sub) = dir
                .entry(part)
                .or_insert_with(|| Entry::Folder(Tree::new()))
            else {
                bail!("FILE_COLLISION")
            };
            dir = sub;
        }
    }
    Ok(tree)
}
fn verify_files(dir: &Directory, tree: &Tree) -> Result<()> {
    ensure!(
        dir.entries()?
            .iter()
            .map(String::as_str)
            .eq(tree.keys().copied()),
        "RELEASE_FILE_SET_CHANGED"
    );
    for (name, item) in tree {
        match item {
            Entry::Folder(sub) => verify_files(&dir.child(name)?, sub)?,
            Entry::Blob { pin, .. } => ensure!(
                sha(dir.read(name, MAX_SIZE)?) == *pin,
                "RELEASE_FILE_CHANGED"
            ),
        }
    }
    Ok(())
}
fn materialize(
    dir: &Directory,
    tree: &Tree,
    files: &Files,
    stop: &mut dyn FnMut() -> bool,
) -> Result<()> {
    for (name, item) in tree {
        match item {
            Entry::Folder(sub) => materialize(&dir.make(name)?, sub, files, stop)?,
            Entry::Blob { path, .. } => {
                ensure!(!stop(), "STOPPED");
                dir.write(name, files.get(*path).context("FILE_GONE")?)?;
            }
        }
    }
    dir.sync()
}

enum Prepared {
    Done(&'static str),
    Journaled,
    Ready(Directory, Value),
}
fn prepare(
    config: &Value,
    candidate: &Value,
    files: &Files,
    stop: &mut dyn FnMut() -> bool,
) -> Result<Prepared> {
    let path = validate(config)?;
    let id = string(candidate, "plan")?;
    let previous = &candidate["previous"];
    ensure!(
        hex_id(id, 64)
            && candidate["plan"] != *previous
            && files.values().map(Vec::len).sum::<usize>() <= MAX_SIZE
    );
    let tree = tree(&candidate["files"])?;
    ensure!(!stop(), "STOPPED");
    let root = Directory::locked(path)?;
    let names = root.entries()?;
    let prior = if names.is_empty() {
        if !previous.is_null() {
            return Ok(Prepared::Done("STALE_RELEASE"));
        }
        let initial = json!({"plan":null,"previous":null,"files":{}});
        root.make(RELEASES)?;
        root.write(STATE, initial.to_string().as_bytes())?;
        root.sync()?;
        initial
    } else {
        if names.contains(STATE) && (names.contains(PENDING) || names.contains(NEXT)) {
            return Ok(Prepared::Journaled);
        }
        ensure!(
            names.contains(STATE)
                && names.contains(RELEASES)
                && names
                    .iter()
                    .all(|n| matches!(n.as_str(), STATE | RELEASES | CURRENT))
        );
        let prior = root.state(STATE)?;
        root.verify(&prior, true)?;
        prior
    };
    ensure!(!stop(), "STOPPED");
    if prior == *candidate {
        return Ok(Prepared::Done("ALREADY_PROMOTED"));
    }
    if prior["plan"] != *previous {
        return Ok(Prepared::Done("STALE_RELEASE"));
    }
    let releases = root.child(RELEASES)?;
    // The generation directory must be new. A retirement or a partial write never rearms it.
    materialize(&releases.make(id)?, &tree, files, stop)?;
    releases.sync()?;
    root.verify(candidate, false)?;
    ensure!(!stop(), "STOPPED");
    Ok(Prepared::Ready(root, prior))
}
fn commit(
    root: &Directory,
    prior: &Value,
    candidate: &Value,
    stop: &mut dyn FnMut() -> bool,
) -> Result<&'static str> {
    root.write(PENDING, candidate.to_string().as_bytes())?;
    root.sync()?;
    let cancelled = stop();
    ensure!(
        root.state(PENDING)? == *candidate && root.state(STATE)? == *prior,
        "JOURNAL_CHANGED"
    );
    root.pointer(CURRENT, &prior["plan"])?;
    if cancelled {
        root.remove(PENDING)?;
        return Ok("RELEASE_BLOCKED");
    }
    root.switch(&candidate["plan"])?;
    let checked = root.verify(candidate, true).is_ok() && !stop();
    // A changed pointer, journal, or predecessor means another actor may have intervened.
    // Do not infer success, and do not overwrite that actor's choice during rollback.
    root.pointer(CURRENT, &candidate["plan"])?;
    ensure!(
        root.state(PENDING)? == *candidate && root.state(STATE)? == *prior,
        "JOURNAL_CHANGED"
    );
    if !checked || root.verify(candidate, true).is_err() {
        root.verify(prior, false)?;
        root.pointer(CURRENT, &candidate["plan"])?;
        root.switch(&prior["plan"])?;
        root.verify(prior, true)?;
        root.remove(PENDING)?;
        return Ok("RELEASE_ROLLED_BACK");
    }
    root.rename(PENDING, STATE)?;
    ensure!(root.state(STATE)? == *candidate, "JOURNAL_CHANGED");
    root.verify(candidate, true)?;
    Ok("PROMOTED")
}

pub(super) fn promote(
    config: &Value,
    plan: &str,
    files: &Files,
    stop: &mut dyn FnMut() -> bool,
) -> Result<&'static str> {
    let hashes: Map<String, Value> = files
        .iter()
        .map(|(name, data)| (name.clone(), sha(data).into()))
        .collect();
    let row = json!({"plan":plan,"previous":config["previous"],"files":hashes});
    match prepare(config, &row, files, stop) {
        Ok(Prepared::Done(status)) => Ok(status),
        Ok(Prepared::Journaled) => bail!("RELEASE_JOURNAL_PENDING"),
        Ok(Prepared::Ready(dir, prior)) => commit(&dir, &prior, &row, stop),
        Err(_) => Ok("RELEASE_BLOCKED"),
    }
}

pub(super) fn reconcile(config: &Value, plan: &str, pins: &Value) -> Result<&'static str> {
    let path = validate(config)?;
    ensure!(
        hex_id(plan, 64) && plan != config["previous"],
        "INVALID_PLAN"
    );
    tree(pins)?;
    let candidate = json!({"plan":plan,"previous":config["previous"],"files":pins});
    let root = Directory::locked(path)?;
    let names = root.entries()?;
    ensure!(
        names.contains(STATE)
            && names.contains(RELEASES)
            && names
                .iter()
                .all(|n| matches!(n.as_str(), STATE | RELEASES | CURRENT | NEXT | PENDING))
    );
    ensure!(
        !names.contains(NEXT) || names.contains(PENDING),
        "FOREIGN_POINTER"
    );
    let state = root.state(STATE)?;
    let staged = root.child(RELEASES)?.entries()?.contains(plan);
    if !names.contains(PENDING) {
        root.verify(&state, true)?;
        if state == candidate {
            return Ok("PROMOTED");
        }
        ensure!(state["plan"] == candidate["previous"], "BAD_PREDECESSOR");
        if staged {
            root.verify(&candidate, false)?;
        }
        return Ok("RELEASE_ROLLED_BACK");
    }

    // Reconciliation may finalize metadata, but never changes 'current' or repeats a test.
    ensure!(
        state["plan"] == candidate["previous"] && root.state(PENDING)? == candidate,
        "BAD_PREDECESSOR"
    );
    root.verify(&state, false)?;
    root.verify(&candidate, false)?;
    ensure!(
        root.state(STATE)? == state && root.state(PENDING)? == candidate,
        "JOURNAL_CHANGED"
    );
    if names.contains(CURRENT) && root.link(CURRENT)? == format!("{RELEASES}/{plan}") {
        ensure!(!names.contains(NEXT), "ROLLBACK_UNCERTAIN");
        root.pointer(CURRENT, &candidate["plan"])?;
        root.rename(PENDING, STATE)?;
        ensure!(root.state(STATE)? == candidate, "JOURNAL_CHANGED");
        root.verify(&candidate, true)?;
        return Ok("PROMOTED");
    }
    root.pointer(CURRENT, &state["plan"])?;
    if names.contains(NEXT) {
        root.pointer(NEXT, &candidate["plan"])?;
        root.remove(NEXT)?;
    }
    root.remove(PENDING)?;
    root.verify(&state, true)?;
    Ok("RELEASE_ROLLED_BACK")
}

#[cfg(test)]
#[path = "promotion_tests.rs"]
mod tests;
