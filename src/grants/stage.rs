//! Materialize validated input in a private Host directory. Every path component
//! is opened relative to its parent, including directories we create. A check
//! after recursive mkdir would be too late to prevent writes via a symlink.
use super::*;
use std::ffi::{CStr, CString};
use std::os::fd::{AsRawFd, FromRawFd};
use std::path::Component;

fn child(dir: &File, name: &CStr) -> Result<File> {
    let fd = dir.as_raw_fd();
    let flags = libc::O_DIRECTORY | libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW;
    // SAFETY: fd is borrowed from a live directory handle. name is one
    // validated component. The newly opened descriptor is owned by File.
    let open = || unsafe { libc::openat(fd, name.as_ptr(), flags) };
    let mut next = open();
    if next < 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::NotFound {
            return Err(error.into());
        }
        if unsafe { libc::mkdirat(fd, name.as_ptr(), 0o700) } < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        next = open();
        if next < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    Ok(unsafe { File::from_raw_fd(next) })
}
fn require_private(dir: &File) -> Result<()> {
    let m = dir.metadata()?;
    ensure!(
        m.uid() == unsafe { libc::getuid() } && m.mode() & 0o077 == 0,
        "PRIVATE_DIRECTORY_REQUIRED"
    );
    Ok(())
}
fn open_root(dir: &Path) -> Result<File> {
    ensure!(dir.is_absolute() && dir.parent().is_some(), "UNSAFE_PATH");
    let mut root = File::open("/")?;
    for component in dir.components().skip(1) {
        let Component::Normal(name) = component else {
            bail!("UNSAFE_PATH");
        };
        root = child(&root, &CString::new(name.as_encoded_bytes())?)?;
    }
    require_private(&root)?;
    Ok(root)
}
pub fn stage(dir: &Path, files: &Files, meta: &Value) -> Result<()> {
    let root = open_root(dir)?;
    let exec: BTreeSet<_> = meta["executable"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    for (name, data) in files {
        ensure!(
            !name.is_empty()
                && name
                    .split('/')
                    .all(|s| !matches!(s, "" | ".." | ".") && !s.contains('\0')),
            "UNSAFE_PATH"
        );
        let mut parts = name.split('/');
        let leaf = CString::new(parts.next_back().context("UNSAFE_PATH")?)?;
        let mut nested = None;
        for part in parts {
            let folder = child(nested.as_ref().unwrap_or(&root), &CString::new(part)?)?;
            require_private(&folder)?;
            nested = Some(folder);
        }
        let dir_fd = nested.as_ref().unwrap_or(&root).as_raw_fd();
        let mode: libc::c_int = if exec.contains(name.as_str()) {
            0o700
        } else {
            0o600
        };
        let flags =
            libc::O_CREAT | libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_EXCL | libc::O_CLOEXEC;
        // SAFETY: dir_fd remains open. leaf has no slash, NUL or parent
        // traversal. A successful openat returns an owned descriptor.
        let fd = unsafe { libc::openat(dir_fd, leaf.as_ptr(), flags, mode) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        unsafe { File::from_raw_fd(fd) }.write_all(data)?;
    }
    Ok(())
}
