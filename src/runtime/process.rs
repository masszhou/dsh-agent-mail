//! Bounded stdio. Keep the application heartbeat and approval loop responsive
//! even when the child has not produced a complete JSON line yet.
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

const MAX_LINE: usize = 8 * 1024 * 1024;
pub(super) enum ReadEvent {
    Wait,
    Line(Vec<u8>),
    Eof,
}
pub(super) struct Transport {
    child: Child,
    source: Receiver<Result<Vec<u8>>>,
    status: Option<bool>,
    eof: bool,
}
impl Transport {
    pub fn spawn(cmd: &mut Command, mut remaining: usize) -> Result<Self> {
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .context("PROCESS_START_FAILED")?;
        let source = child.stdout.take().context("STREAM_CLOSED")?;
        let (tx, rx) = sync_channel(4);
        std::thread::spawn(move || {
            let mut reader = BufReader::new(source);
            loop {
                let mut buf = Vec::new();
                let cap = (MAX_LINE.min(remaining) + 2) as u64;
                let result = reader.by_ref().take(cap).read_until(10, &mut buf);
                let error = match result {
                    Ok(0) => break,
                    Ok(n) if n > remaining || n > MAX_LINE + 1 => Some("STREAM_LIMIT"),
                    Ok(_) if !buf.ends_with(b"\n") => Some("STREAM_TRUNCATED"),
                    Err(_) => Some("STREAM_CLOSED"),
                    Ok(n) => {
                        remaining -= n;
                        None
                    }
                };
                if let Some(reason) = error {
                    let _ = tx.send(Err(anyhow::anyhow!(reason)));
                    break;
                }
                if tx.send(Ok(buf)).is_err() {
                    break;
                }
            }
        });
        let result = Self {
            child,
            source: rx,
            status: None,
            eof: false,
        };
        let fd = result
            .child
            .stdin
            .as_ref()
            .context("STREAM_CLOSED")?
            .as_raw_fd();
        ensure!(
            unsafe { libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) } >= 0,
            "STREAM_SETUP"
        );
        Ok(result)
    }
    pub fn send(&mut self, v: &Value) -> Result<()> {
        let mut bytes = serde_json::to_vec(v)?;
        ensure!(bytes.len() <= 1024 * 1024, "REQUEST_TOO_LARGE");
        bytes.push(10);
        let mut input = bytes.as_slice();
        let writer = self.child.stdin.as_mut().context("STREAM_CLOSED")?;
        let until = Instant::now() + Duration::from_secs(3);
        while !input.is_empty() {
            ensure!(Instant::now() < until, "STREAM_WRITE_TIMEOUT");
            match writer.write(input) {
                Ok(0) => bail!("STREAM_CLOSED"),
                Ok(n) => input = &input[n..],
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5))
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => bail!("STREAM_CLOSED"),
            }
        }
        Ok(())
    }
    pub fn recv(&mut self) -> Result<ReadEvent> {
        if self.eof {
            return Ok(ReadEvent::Eof);
        }
        match self.source.recv_timeout(Duration::from_millis(100)) {
            Ok(Ok(line)) => Ok(ReadEvent::Line(line)),
            Ok(Err(e)) => Err(e),
            Err(RecvTimeoutError::Disconnected) => {
                self.eof = true;
                Ok(ReadEvent::Eof)
            }
            Err(RecvTimeoutError::Timeout) => Ok(ReadEvent::Wait),
        }
    }
    pub fn initialize(&mut self) -> Result<()> {
        self.send(&json!({"id":1,"method":"initialize","params":{
            "clientInfo":{"name":"agent_mail","title":"Agent Mail","version":env!("CARGO_PKG_VERSION")},
            "capabilities":{"experimentalApi":true}}}))
    }
    pub fn initialized(&mut self) -> Result<()> {
        self.send(&json!({"method":"initialized","params":{}}))
    }
    /// A durable pause needs the actual server process to finish after its
    /// acknowledgment. A successful write to its pipe alone proves nothing.
    pub fn confirmed_stop(&mut self) -> Result<()> {
        let end = Instant::now() + Duration::from_secs(3);
        self.close_input();
        loop {
            ensure!(Instant::now() < end, "BUDGET_INTERRUPTION_UNVERIFIED");
            match self.recv()? {
                ReadEvent::Wait => continue,
                ReadEvent::Eof => break,
                ReadEvent::Line(bytes) => {
                    let row = crate::decode(&bytes)?;
                    ensure!(
                        row["method"].is_string()
                            && row.get("id").is_none()
                            && row.get("error").is_none()
                            && !matches!(
                                row["method"].as_str(),
                                Some(
                                    "item/started"
                                        | "item/completed"
                                        | "turn/started"
                                        | "turn/completed"
                                        | "error"
                                )
                            ),
                        "BUDGET_INTERRUPTION_UNVERIFIED"
                    );
                }
            }
        }
        ensure!(self.wait(end), "BUDGET_INTERRUPTION_UNVERIFIED");
        Ok(())
    }
    pub fn close_input(&mut self) {
        drop(self.child.stdin.take());
    }
    pub fn wait(&mut self, until: Instant) -> bool {
        if let Some(ok) = self.status {
            return ok;
        }
        loop {
            if let Ok(Some(exit)) = self.child.try_wait() {
                self.status = Some(exit.success());
                return exit.success();
            }
            if Instant::now() >= until {
                return false;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}
impl Drop for Transport {
    fn drop(&mut self) {
        self.close_input();
        if self.status.is_some() {
            return;
        }
        self.wait(Instant::now() + Duration::from_millis(1000));
        if self.status.is_none() {
            // The process has its own PGID, and the wait above did not reap it.
            unsafe {
                libc::kill(-(self.child.id() as i32), libc::SIGKILL);
            }
            let _ = self.child.wait();
            self.status = Some(false);
        }
    }
}

/// Short bounded non-JSON programs such as curl and optional publication drivers.
/// A write runs to settlement before the caller decides how to compensate it.
pub(super) fn capture(
    cmd: &mut Command,
    input: Vec<u8>,
    limit: usize,
    seconds: u64,
    tick: &mut dyn FnMut(&str) -> Result<()>,
) -> Result<(i32, Vec<u8>)> {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .context("OBSERVATION_START_FAILED")?;
    let mut stdin = child.stdin.take().context("STREAM_CLOSED")?;
    let stdout = child.stdout.take().context("STREAM_CLOSED")?;
    let end = Instant::now() + Duration::from_secs(seconds);
    let (writer, done) = sync_channel(1);
    let (reader, data) = sync_channel(1);
    std::thread::spawn(move || {
        let _ = writer.send(stdin.write_all(&input));
    });
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let res = stdout
            .take(limit as u64 + 1)
            .read_to_end(&mut bytes)
            .map(|_| bytes);
        let _ = reader.send(res);
    });
    let mut stop = None;
    let status = loop {
        if let Some(s) = child.try_wait()? {
            break s;
        }
        if Instant::now() >= end {
            unsafe {
                libc::kill(-(child.id() as i32), libc::SIGKILL);
            }
            let _ = child.wait();
            bail!("OBSERVATION_TIMEOUT");
        }
        if stop.is_none() {
            stop = tick("").err();
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    if let Some(e) = stop {
        return Err(e);
    }
    done.recv_timeout(Duration::from_secs(1))
        .context("STREAM_CLOSED")??;
    let bytes = data
        .recv_timeout(Duration::from_secs(1))
        .context("STREAM_CLOSED")??;
    ensure!(bytes.len() <= limit, "OBSERVATION_LIMIT");
    Ok((status.code().unwrap_or(-1), bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn local(script: &str) -> Command {
        let mut cmd = Command::new("/bin/sh");
        cmd.env_clear().current_dir("/").args(["-c", script]);
        cmd
    }
    #[test]
    fn stop_requires_clean_stream_and_successful_exit() -> Result<()> {
        for script in [
            "printf 'missing newline'",
            r#"echo '{"method":"item/started"}'"#,
            r#"echo '{"id":10,"result":{}}'"#,
            "printf '[]\\n'",
            "exit 4",
        ] {
            let mut child = Transport::spawn(&mut local(script), 256)?;
            assert!(child.confirmed_stop().is_err());
        }
        let mut child = Transport::spawn(&mut local("exit 4"), 256)?;
        let end = Instant::now() + Duration::from_secs(2);
        assert!(!child.wait(end) && !child.wait(end));
        let mut child = Transport::spawn(
            &mut local(r#"echo '{"method":"thread/status/changed"}'"#),
            256,
        )?;
        child.confirmed_stop()?;
        Ok(())
    }
    #[test]
    fn malformed_stream_is_distinct_from_missing_reply() -> Result<()> {
        for (script, expected) in [
            ("printf missing", "STREAM_TRUNCATED"),
            ("echo 12345678", "STREAM_LIMIT"),
        ] {
            let mut child = Transport::spawn(&mut local(script), 8)?;
            let end = Instant::now() + Duration::from_secs(2);
            loop {
                ensure!(Instant::now() < end);
                match child.recv() {
                    Ok(ReadEvent::Wait) => continue,
                    Ok(_) => bail!("Malformed stream accepted"),
                    Err(error) => {
                        assert_eq!(error.to_string(), expected);
                        break;
                    }
                }
            }
        }
        Ok(())
    }
    #[test]
    fn capture_bounds_output_and_reports_real_exit() -> Result<()> {
        let err = capture(&mut local("echo oversized"), vec![], 3, 3, &mut |_| Ok(())).unwrap_err();
        assert_eq!(err.to_string(), "OBSERVATION_LIMIT");
        let (rc, raw) = capture(
            &mut local("printf rejected; exit 23"),
            vec![],
            16,
            3,
            &mut |_| Ok(()),
        )?;
        assert_eq!(rc, 23);
        assert_eq!(raw, b"rejected");
        Ok(())
    }
}
