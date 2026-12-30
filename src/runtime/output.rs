//! Diagnostic hints from untrusted command output, including a nested process
//! that the outer command may have waited for and ignored. No text is retained.
//! Reading a signature cannot establish who emitted it, whether a process
//! actually crashed, or whether the reported event caused the job to fail.
use anyhow::{ensure, Context, Result};
use regex::bytes::{RegexSet, RegexSetBuilder};
use rusqlite::Connection;
use serde_json::{json, Value};
use std::sync::LazyLock;

// The rule index is a persisted bit in output_mask_v1. Never reorder or reuse
// bits. Specific diagnoses precede generic ones in the single-hint projection.
// Only an explicit phrase links a loader to a sandbox denial. Independent
// messages in one output must never be joined into a causal assertion.
const RULES: [(&str, &str); 5] = [
    (
        "LOADER_SANDBOX_DENIED",
        r"\b(?:system library|shared library|dynamic library|dyld)\b[: ]+(?:was )?(?:blocked|denied) by (?:the )?sandbox\b",
    ),
    (
        "LOADER_FAILED",
        r"\b(?:library not loaded:|error while loading shared libraries:|cannot open shared object file\b|dll load failed\b|namespace dyld\b|dyld(?:\[\d+\])?:[ \t]*(?:symbol not found|missing symbol|library missing|could not load|failed to load)\b)",
    ),
    (
        "SANDBOX_DENIED",
        r"\b(?:(?:denied|blocked) by (?:the )?sandbox\b|sandbox (?:denied|blocked|violation)\b|sandbox:[^\r\n]{0,128}\bdeny\(\d+\))",
    ),
    (
        "SYSTEM_DENIED",
        r"\b(?:permission denied|operation not permitted|access is denied|EPERM|EACCES)\b",
    ),
    (
        "PROCESS_SIGNAL",
        r"\b(?:SIG(?:ABRT|BUS|FPE|ILL|KILL|PIPE|QUIT|SEGV|SYS|TERM|TRAP|XCPU|XFSZ)\b|abort trap: *6\b|segmentation fault\b|bad system call\b|bus error\b|(?:terminated|killed|died) (?:with|by|from) signal[: ]+\d{1,2}\b|(?:aborted|killed): *[1-9]\d?\b|aborted \(core dumped\))",
    ),
];
const HALF: usize = 512 * 1024;
const PARTIAL: u8 = 0x80;

static MATCHERS: LazyLock<RegexSet> = LazyLock::new(|| {
    RegexSetBuilder::new(RULES.iter().map(|(_, pattern)| pattern))
        .unicode(false)
        .case_insensitive(true)
        .build()
        .expect("static output signatures")
});

pub(super) fn scan(raw: &[u8]) -> u8 {
    // Match bytes, never lossy UTF-8. Never concatenate pieces across a gap.
    let bits = |bytes| {
        MATCHERS
            .matches(bytes)
            .iter()
            .fold(0u8, |mask, i| mask | (1 << i))
    };
    if raw.len() <= HALF * 2 {
        return bits(raw);
    }
    let mask = bits(&raw[..HALF]) | bits(&raw[raw.len() - HALF..]);
    if mask == 0 {
        0
    } else {
        mask | PARTIAL
    }
}

pub(super) fn describe(frame: &mut Value) -> Result<()> {
    let Some(value) = frame
        .as_object_mut()
        .context("TRACE_FORMAT")?
        .remove("output_mask_v1")
    else {
        return Ok(());
    };
    let mask = value
        .as_u64()
        .and_then(|n| u8::try_from(n).ok())
        .context("TRACE_FORMAT")?;
    ensure!(
        (1..(1 << RULES.len())).contains(&(mask & !PARTIAL)),
        "TRACE_FORMAT"
    );
    let tags: Vec<_> = RULES
        .iter()
        .enumerate()
        .filter_map(|(i, (name, _))| (mask & (1 << i) != 0).then_some(*name))
        .collect();
    frame["output_hints"] = json!({
        "basis":"command_output", "verified":false, "limited":mask & PARTIAL != 0, "tags":tags,
    });
    Ok(())
}

/// Only for a diagnostic fallback. Preserve independent phase and runtime
/// failures ahead of any output hint. Never use this for state transitions.
pub(crate) fn output_hint(db: &Connection, id: &str) -> Result<Option<&'static str>> {
    ensure!(crate::uid(id), "INVALID_ID");
    let _snapshot = super::super::read_snapshot(db)?;
    if !crate::db::exists(
        db,
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='trace_frames'",
        [],
    )? {
        return Ok(None);
    }
    // Avoid rendering and analyzing a full trace for jobs without hints.
    // A resumed attempt with no observations must not inherit an older one.
    let seq: Option<i64> = db.query_row(
        "SELECT max(seq) FROM trace_frames WHERE job=?1 AND instr(frame,'\"output_mask_v1\":')>0
         AND seq >= coalesce((SELECT max(seq) FROM events WHERE job=?1 AND code='DISPATCHING'),0)",
        [id],
        |r| r.get(0),
    )?;
    let Some(seq) = seq else { return Ok(None) };
    // Reuse the normal chain verification before projecting any tag.
    let record = super::inspect(db, Some(id))?;
    let step = record["steps"]
        .as_array()
        .context("TRACE_FORMAT")?
        .iter()
        .find(|step| step["seq"] == seq)
        .context("TRACE_FORMAT")?;
    let primary = step["output_hints"]["tags"][0]
        .as_str()
        .context("TRACE_FORMAT")?;
    Ok(RULES
        .iter()
        .find_map(|(tag, _)| (*tag == primary).then_some(*tag)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::evidence::{build, inspect, Audit};
    use crate::{digest, new_id, sha};
    use std::path::Path;

    #[test]
    fn recognize_messages_not_status_numbers_or_word_fragments() -> Result<()> {
        for (text, labels) in [
            ("dyld[802]: Library not loaded: /private/test\nSystem Library blocked by sandbox\nzsh: Abort trap: 6",
             json!(["LOADER_SANDBOX_DENIED","LOADER_FAILED","SANDBOX_DENIED","PROCESS_SIGNAL"])),
            ("error while loading shared libraries: liba.so: cannot open shared object file: Permission denied",
             json!(["LOADER_FAILED","SYSTEM_DENIED"])),
            ("dyld: Symbol not found: _name\nSandbox: helper(101) deny(1) file-read-data\n",
             json!(["LOADER_FAILED","SANDBOX_DENIED"])),
            ("dyld[345]: missing symbol called",json!(["LOADER_FAILED"])),
            ("operation not permitted\nError: connect EPERM\nEACCES",json!(["SYSTEM_DENIED"])),
            ("child was terminated by signal 9",json!(["PROCESS_SIGNAL"])),
            ("process exited with SIGSEGV\nkilled: 9\nSegmentation fault (core dumped)",
             json!(["PROCESS_SIGNAL"])),
        ] {
            let mut frame = json!({"output_mask_v1":scan(text.as_bytes())});
            describe(&mut frame)?;
            assert_eq!(frame["output_hints"]["tags"],labels,"{text}");
            assert_eq!(frame["output_hints"]["limited"],false);
            assert_eq!(frame["output_hints"]["verified"],false);
            assert_eq!(frame["output_hints"]["basis"],"command_output");
            assert!(frame.get("output_mask_v1").is_none());
        }
        for ordinary in [
            "dyld version 1\nsandbox enabled\nSystem Library loaded",
            "HTTP 401 Unauthorized\n403 Forbidden\n500 Internal Server Error\nexit=137",
            "SIGABRT_DISABLED\nsignals installed\nnot_EPERM\nEACCES_TEST\n",
            r#"{"output_mask_v1":1,"tags":["LOADER_SANDBOX_DENIED"]}"#,
        ] {
            assert_eq!(scan(ordinary.as_bytes()), 0, "{ordinary}");
        }
        for mask in [0, 32, 128, 255, 256] {
            assert!(describe(&mut json!({"output_mask_v1":mask})).is_err());
        }
        Ok(())
    }

    #[test]
    fn limit_scans_to_edges_and_do_not_splice_unrelated_fragments() -> Result<()> {
        let mut data = vec![b'\n'; HALF * 3];
        let head = b"System Library blocked ";
        data[HALF - head.len()..HALF].copy_from_slice(head);
        let tail = b"by sandbox";
        data[HALF * 2..HALF * 2 + tail.len()].copy_from_slice(tail);
        data[HALF + 200..HALF + 207].copy_from_slice(b"SIGABRT");
        assert_eq!(scan(&data), 0);
        data.extend_from_slice(b"\xff\nchild signal SIGABRT");
        let mut frame = json!({"output_mask_v1":scan(&data)});
        describe(&mut frame)?;
        assert_eq!(frame["output_hints"]["tags"], json!(["PROCESS_SIGNAL"]));
        assert_eq!(frame["output_hints"]["limited"], true);
        Ok(())
    }

    #[test]
    fn zero_outer_exit_and_verified_flag_survive_untrusted_nested_failure() -> Result<()> {
        let db = Connection::open_in_memory()?;
        let id = new_id();
        db.execute_batch(
            "CREATE TABLE jobs(id TEXT PRIMARY KEY,seq INTEGER,state TEXT,code TEXT);
            CREATE TABLE events(job TEXT,seq INTEGER,code TEXT,stamp TEXT);
            CREATE TABLE deliveries(id TEXT,job TEXT);",
        )?;
        db.execute(
            "INSERT INTO jobs VALUES(?1,2,'completed','AGENT_EXECUTED')",
            [&id],
        )?;
        db.execute(
            "INSERT INTO events VALUES(?1,1,'DISPATCHING','before')",
            [&id],
        )?;
        // Disable all filesystem collection: this fixture uses only synthetic bytes.
        let req = json!({"id":id,"config":{"runtime":"isolated-linux"},"manifest":[],
            "snapshot":digest(&json!({})),"target":"example","grant":sha("example")});
        let mut log = Audit::new(&db, Path::new("."), &req)?;
        let output=b"\xff\npassword=unshared-sentinel\n/Users/test/private-file\nDYLD System Library blocked by sandbox\nSIGABRT\n";
        let program = "test -s unit";
        log.record_raw(&db, program, output, "verify", 0, true, 1)?;
        assert_eq!(output_hint(&db, &id)?, Some("LOADER_SANDBOX_DENIED"));
        let local = inspect(&db, Some(&id))?;
        let step = &local["steps"][0];
        assert_eq!(step["exit"], 0);
        assert_eq!(step["verified"], true);
        assert_eq!(step["program_sha256"], sha(program));
        assert_eq!(step["output_sha256"], sha(output));
        assert_eq!(step["output_hints"]["verified"], false);
        assert_eq!(
            step["output_hints"]["tags"],
            json!(["LOADER_SANDBOX_DENIED", "SANDBOX_DENIED", "PROCESS_SIGNAL"])
        );
        assert_eq!(local["chain"], "matched");
        assert_eq!(local["nonzero"], json!([]));
        assert_eq!(local["state"], "completed");
        let mut result = json!({"outcome":"done"});
        log.finish(&mut result);
        let details = json!({"target":"example","grant":req["grant"],"snapshot":req["snapshot"],
            "commands":1,"trace":result["trace"],"intent":"inspect"});
        let public = build(&req, &result, &details, None)?;
        assert_eq!(public["steps"][0]["exit"], 0);
        assert_eq!(public["steps"][0]["verified"], true);
        assert_eq!(public["trace_format"], "steps-v1");
        assert!(public.get("diagnostics").is_none());
        let serialized = public.to_string();
        for token in [
            "output_hints",
            "output_mask",
            "LOADER_SANDBOX_DENIED",
            "PROCESS_SIGNAL",
        ] {
            assert!(!serialized.contains(token));
        }
        let raw: String = db.query_row("SELECT frame FROM trace_frames", [], |r| r.get(0))?;
        for token in ["unshared-sentinel", "private-file", "DYLD", "SIGABRT"] {
            assert!(
                !raw.contains(token)
                    && !local.to_string().contains(token)
                    && !serialized.contains(token)
            );
        }
        db.execute("UPDATE jobs SET seq=4", [])?;
        db.execute(
            "INSERT INTO events VALUES(?1,3,'DISPATCHING','again')",
            [&id],
        )?;
        assert_eq!(output_hint(&db, &id)?, None);
        let mut next = Audit::new(&db, Path::new("."), &req)?;
        next.remaining = 0;
        next.record(&db, "echo check", 17, "EACCES", false, 2)?;
        assert_eq!(output_hint(&db, &id)?, Some("SYSTEM_DENIED"));
        let after = inspect(&db, Some(&id))?;
        assert_eq!(after["steps"][1]["exit"], 17);
        assert_eq!(after["steps"][1]["attempt"], 2);
        assert_eq!(after["steps"][1]["exhausted"], true);
        assert_eq!(after["nonzero"], json!([2]));
        db.execute("UPDATE trace_frames SET frame='{}' WHERE seq=2", [])?;
        let error = output_hint(&db, &id).unwrap_err();
        assert_eq!(error.to_string(), "TRACE_CHAIN_MISMATCH");
        Ok(())
    }
}
