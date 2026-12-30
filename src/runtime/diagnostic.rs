//! Explicit self-test only. All sockets bind loopback, all probe files and the
//! database are private and disposable. No model, command interpreter or cloud.
use super::{ensure, inspect, json, profile, Audit, Context, Duration, Instant, Result, Value};
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};

const WAIT: Duration = Duration::from_secs(3);

fn listener() -> Result<TcpListener> {
    let socket = TcpListener::bind("127.0.0.1:0").context("SELF_TEST_LOOPBACK_PERMISSION")?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

fn bounded(stream: TcpStream) -> Result<TcpStream> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(WAIT))?;
    stream.set_write_timeout(Some(WAIT))?;
    Ok(stream)
}

/// Establish both ends of a real HTTP exchange before answering it. No listener
/// survives the function and there is no background process to reap.
fn request(server: &TcpListener, op: u8, hits: &mut Vec<u8>) -> Result<(TcpStream, TcpStream)> {
    let mut client = bounded(TcpStream::connect_timeout(&server.local_addr()?, WAIT)?)?;
    let request = format!("GET /{op} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    client.write_all(request.as_bytes())?;
    let until = Instant::now() + WAIT;
    let (stream, address) = loop {
        match server.accept() {
            Ok(s) => break s,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < until => {
                std::thread::sleep(Duration::from_millis(1))
            }
            Err(e) => return Err(e).context("SELF_TEST_ACCEPT"),
        }
    };
    ensure!(address == client.local_addr()?, "SELF_TEST_WRONG_PEER");
    let mut stream = bounded(stream)?;
    let mut incoming = vec![0; request.len()];
    std::io::Read::read_exact(&mut stream, &mut incoming).context("SELF_TEST_READ")?;
    ensure!(incoming == request.as_bytes(), "SELF_TEST_REQUEST");
    hits.push(op);
    Ok((stream, client))
}

fn answer((mut server, client): (TcpStream, TcpStream), code: u16) -> Result<u16> {
    write!(
        server,
        "HTTP/1.1 {code} Test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )?;
    drop(server);
    let mut line = String::new();
    BufReader::new(client).read_line(&mut line)?;
    Ok(line
        .split_whitespace()
        .nth(1)
        .context("SELF_TEST_STATUS")?
        .parse()?)
}

fn probes() -> Result<(String, u32)> {
    let (service, upstream) = (listener()?, listener()?);
    let mut hits = vec![];
    let mut remote = vec![];
    let mut log = String::new();
    for op in 1..=3 {
        let pair = request(&service, op, &mut hits)?;
        let status = match op {
            1 => {
                let code = 500;
                let event = json!({"op":op,"layer":"service","phase":"error","status":code,"reason":"configuration"});
                log.push_str(&format!("TRACE {event}\n"));
                code
            }
            2 => {
                let outgoing = request(&upstream, op, &mut remote)?;
                let code = answer(outgoing, 502)?;
                let event = json!({"op":op,"layer":"upstream","phase":"error","status":code,"reason":"unavailable"});
                log.push_str(&format!("TRACE {event}\n"));
                let mapped = if code >= 500 { 500 } else { code };
                let event = json!({"op":op,"layer":"service","phase":"return","status":mapped});
                log.push_str(&format!("TRACE {event}\n"));
                mapped
            }
            _ => 500,
        };
        let observed = answer(pair, status)?;
        let event =
            json!({"op":op,"layer":"client","phase":"return","status":observed,"expected":200});
        log.push_str(&format!("TRACE {event}\n"));
    }
    ensure!(hits == [1, 2, 3] && remote == [2], "SELF_TEST_COUNTERS");
    // Trigger a diagnostic with a known source location. This is data for the
    // normal Rust diagnostic reader, not an actual process panic.
    let at = line!();
    log.push_str(&format!(
        "error at probe.rs:{at}:1: private-fixture-sentinel\n"
    ));
    Ok((log, at))
}

pub fn self_test() -> Result<Value> {
    let start = Instant::now();
    let root = profile::temp()?;
    let work = profile::temp()?;
    let folder = work.path().to_path_buf();
    crate::init(root.path())?;
    let id = crate::new_id();
    let req = json!({"id":id,"config":{"runtime":"host-cli"},"target":"probe",
        "grant":crate::sha("probe"),"snapshot":crate::digest(&json!({})),"manifest":[]});
    let source = include_str!("diagnostic.rs");
    let mut verdict = json!({"outcome":"blocked","summary":"local probe"});
    let line = {
        let db = crate::db::connect(root.path())?;
        db.execute(
            "INSERT INTO jobs(id,state,code,seq) VALUES(?1,'blocked','AGENT_INCOMPLETE',1)",
            [&id],
        )?;
        let mut audit = Audit::new(&db, &folder, &req)?;
        crate::put(&folder.join("probe.rs"), source.as_bytes())?;
        let (log, line) = probes()?;
        audit.record(
            &db,
            "agent-mail diagnose --self-test",
            1,
            &log,
            false,
            start.elapsed().as_millis() as u64,
        )?;
        audit.finish(&mut verdict);
        line
    };
    work.close()?;
    ensure!(!folder.try_exists()?, "SELF_TEST_CLEANUP");
    let db = crate::db::read(root.path())?;
    let history = inspect(&db, Some(&id))?;
    let found = &history["findings"];
    ensure!(
        history["chain"] == "matched" && found.as_array().is_some_and(|v| v.len() == 3),
        "SELF_TEST_CHAIN"
    );
    let mut attempts = vec![];
    for (i, origin) in [json!("service"), json!("upstream"), Value::Null]
        .into_iter()
        .enumerate()
    {
        let item = &found[i];
        ensure!(
            item["source"] == origin
                && item["evidence"]
                    .as_array()
                    .and_then(|v| v.last())
                    .is_some_and(|v| v["status"] == 500),
            "SELF_TEST_ORIGIN"
        );
        attempts.push(json!({"source":origin,"status":500,"finding":item["finding"]}));
    }
    ensure!(
        found[1]["translated"] == true && found[2]["finding"] == "symptom_only",
        "SELF_TEST_TRANSLATION"
    );
    let frame = &history["steps"][0]["hint"]["frame"];
    ensure!(
        frame["path"] == "probe.rs"
            && frame["line"] == line
            && frame["last_seen_sha256"] == crate::sha(source),
        "SELF_TEST_SOURCE"
    );
    let details = json!({"commands":1,"trace":verdict["trace"],"target":req["target"],"grant":req["grant"],"snapshot":req["snapshot"]});
    let report = super::evidence::build(&req, &verdict, &details, None)?;
    let private = history.to_string();
    let public = report.to_string();
    ensure!(
        report["diagnostics"]["events"]
            .as_array()
            .is_some_and(|v| v.len() == 6)
            && private.contains("\"diff\"")
            && !public.contains("\"diff\"")
            && !private.contains("private-fixture-sentinel")
            && !public.contains("private-fixture-sentinel"),
        "SELF_TEST_REDACTION"
    );
    drop(db);
    root.close()?;
    Ok(
        json!({"passed":true,"scope":"local synthetic probes","model_calls":0,"attempts":attempts,
        "matched_counters":true,"status_translation":true,"traceback_line":line,
        "workspace_removed":true,"private_diff":true,"elapsed_ms":start.elapsed().as_millis() as u64}),
    )
}

#[cfg(test)]
mod tests {
    #[test]
    #[ignore = "Requires permission to bind a disposable local loopback port."]
    fn loopback_self_test() {
        let result = super::self_test().unwrap();
        assert_eq!(result["passed"], true);
        assert_eq!(result["model_calls"], 0);
    }
}
