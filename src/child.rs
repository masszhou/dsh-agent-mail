//! Cancellable child processes without pipe deadlock or logging raw stderr.
use crate::*;
use std::io::{Seek, SeekFrom};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command};
use std::time::{Duration, Instant};
pub struct ChildGuard(pub Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            unsafe {
                libc::kill(-(self.0.id() as i32), libc::SIGKILL);
            }
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}
pub fn capture(
    cmd: &mut Command,
    input: &[u8],
    max: usize,
    seconds: u64,
    poll: &mut dyn FnMut() -> Result<()>,
) -> Result<(i32, Vec<u8>)> {
    poll()?;
    let mut source = tempfile::tempfile()?;
    source.write_all(input)?;
    source.rewind()?;
    let mut out = tempfile::tempfile()?;
    let err = tempfile::tempfile()?;
    let started = Instant::now();
    let mut proc = ChildGuard(
        cmd.stdin(source)
            .stdout(out.try_clone()?)
            .stderr(err.try_clone()?)
            .process_group(0)
            .spawn()
            .context("PROCESS_SPAWN")?,
    );
    let status = loop {
        ensure!(
            out.metadata()?.len() <= max as u64 && err.metadata()?.len() <= 8 * 1024 * 1024,
            "PROCESS_OUTPUT_LIMIT"
        );
        if let Some(status) = proc.0.try_wait()? {
            break status;
        }
        poll()?;
        ensure!(
            started.elapsed() < Duration::from_secs(seconds),
            "PROCESS_TIMEOUT"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    out.seek(SeekFrom::Start(0))?;
    let mut data = vec![];
    out.take(max as u64 + 1).read_to_end(&mut data)?;
    ensure!(data.len() <= max);
    let code = status.code().context("PROCESS_SIGNAL")?;
    Ok((code, data))
}
