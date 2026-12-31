//! Diagnostic facts are labels, counts and HTTP/exit statuses only. Never write
//! message text, arguments, URLs, protocol parameters or model-produced strings.
use super::{Connection, Result, Value};
use rusqlite::params;

#[derive(Debug)]
pub(super) struct Recorded;
impl std::fmt::Display for Recorded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("App Server event recorded")
    }
}
const CODES:&str="
TRACE_CHAIN_MISMATCH SUBAGENT_ACTIVITY SUBAGENT_INCOMPLETE SUBAGENT_INTERRUPTED SUBAGENT_LINEAGE SUBAGENT_SCOPE SUBAGENT_HISTORY
SUBAGENT_JOIN SUBAGENT_MISMATCH SUBAGENT_PENDING SUBAGENT_READ SUBAGENT_TIMEOUT SUBAGENT_COMMAND SUBAGENT_LIMIT
BUDGET_INTERRUPTION_UNVERIFIED COMMAND_EXIT_MISSING COMMAND_EXIT_INVALID STREAM_TRUNCATED STREAM_CLOSED STREAM_INVALID
STREAM_WRITE_TIMEOUT STREAM_LIMIT STREAM_SETUP TURN_ERROR TURN_FAILED TURN_START_FAILED STARTUP_FAILED
SETTINGS_MISMATCH POLICY_MISMATCH UNAUTHORIZED_MCP UNAUTHORIZED_MODEL_RUNTIME THREAD_MISMATCH WRONG_TURN THREAD_RESUME_FAILED
MISSING_ANSWER ANSWER_INVALID ANSWER_FORMAT REVIEW_MISMATCH TIME_BUDGET_EXHAUSTED OPERATOR_CRASH REQUEST_TOO_LARGE
WINDOW_EXPIRED WINDOW_LIMIT WINDOW_NO_LONGER_LIVE LIVE_WITNESS_MISSING HTTPS_TLS HTTPS_DNS HTTPS_TIMEOUT
HTTPS_CONNECT HTTPS_TRANSPORT HTTPS_WITHDRAWAL_UNVERIFIED HTTPS_STATUS HTTPS_NO_EVIDENCE INVALID_CERT
HOST_STOPPED GRANT_UNAVAILABLE PRIOR_EVIDENCE_UNVERIFIED PRIOR_EXECUTION_UNCERTAIN DUPLICATE_RUNTIME_DISPATCH
WORK_MOVED INVALID_REVIEWER CANCELLED UNKNOWN_ITEM COMMAND_CHANGED COMMAND_FORMAT COMMAND_LIMIT COMMAND_START
COMMAND_STATUS DUPLICATE_REVIEW DUPLICATE_TOOL LATE_REVIEW LATE_TOOL PENDING_COMMAND REVIEW_SCOPE
UNMATCHED_COMPLETION UNMATCHED_REVIEW UNMATCHED_TOOL UNTRACKED_SUBAGENT UNTRACKED_TOOL UNTRACKED_WEB_SEARCH
BAD_STEP MISSING_FIELD PROCESS_START_FAILED OBSERVATION_START_FAILED OBSERVATION_TIMEOUT OBSERVATION_LIMIT
HTTPS_INVALID HTTPS_LIMIT INVALID_WITNESS_PATH DRIVER_FAILED DRIVER_PATH DRIVER_RECOVERY DRIVER_REPLY INVALID_DRIVER
LOCAL_SERVICE_UNCONFIRMED PREVIEW_BYTES PREVIEW_CONTENT_CHANGED PREVIEW_DELETE_UNVERIFIED PREVIEW_DELETION_UNCONFIRMED
PREVIEW_MANIFEST PREVIEW_NOT_READY PREVIEW_PATH PREVIEW_SELECTION PREVIEW_WITHDRAWAL UNTRACKED_PREVIEW
LAB_BUILDER_MISSING LAB_CERT LAB_CLEANUP_UNVERIFIED LAB_CLIENT_MISSING LAB_CONNECTION LAB_DEPLOYMENT_UNVERIFIED
LAB_ENGINE_ERROR LAB_ENGINE_UNAVAILABLE LAB_ENTRY LAB_GOAL LAB_ID_MISSING LAB_IMAGE LAB_INSTALL LAB_MODEL_DUPLICATE
LAB_MODEL_INVALID LAB_MODEL_TIMEOUT LAB_MODEL_TOOL_REJECTED LAB_NAME LAB_NETWORK LAB_NOT_OWNED LAB_OBSERVER
LAB_OBSERVER_CHANGED LAB_OUTPUT LAB_OUTPUT_EMPTY LAB_OUTPUT_EXT LAB_OUTPUT_INVALID LAB_OUTPUT_PATH LAB_PACKAGE
LAB_PACKAGE_COUNT LAB_PACKAGE_LIMIT LAB_PAYLOAD LAB_PREPARATION LAB_PROBE LAB_REPLY LAB_SCOPE LAB_SCRIPT LAB_SOURCE
LAB_START STAGE_CLEANUP_UNVERIFIED INVALID_THREAD UNARMED_RUNTIME WINDOW_ACTION WINDOW_CHANGED WINDOW_INTERVAL
";
pub(super) fn safe_reason(error: &anyhow::Error) -> &'static str {
    let mut fallback = "RUNTIME_INTERNAL";
    for e in error.chain() {
        if e.downcast_ref::<rusqlite::Error>().is_some() {
            fallback = "RUNTIME_DATABASE"
        }
        if let Some(io) = e.downcast_ref::<std::io::Error>() {
            fallback = match io.kind() {
                std::io::ErrorKind::PermissionDenied => "RUNTIME_PERMISSION_DENIED",
                std::io::ErrorKind::NotFound => "RUNTIME_FILE_MISSING",
                _ => "RUNTIME_IO",
            };
        }
        let text = e.to_string();
        if let Some(label) = CODES.split_whitespace().find(|code| *code == text) {
            return label;
        }
    }
    fallback
}

fn label(value: &Value, known: &'static str) -> Option<&'static str> {
    value.as_str().map(|s| {
        known
            .split_whitespace()
            .find(|n| *n == s)
            .unwrap_or("other")
    })
}

pub(super) fn record(
    db: &Connection,
    job: &str,
    stage: &'static str,
    row: &Value,
    error: &anyhow::Error,
    commands: usize,
) -> Result<()> {
    let method=label(&row["method"],"item/started item/completed turn/started turn/completed error
        item/autoApprovalReview/started item/autoApprovalReview/completed item/commandExecution/requestApproval
        item/fileChange/requestApproval item/permissions/requestApproval thread/tokenUsage/updated
        mcpServer/startupStatus/updated");
    let item = &row["params"]["item"];
    let kind=label(&item["type"],"userMessage hookPrompt agentMessage functionCallOutput plan reasoning
        commandExecution fileChange mcpToolCall dynamicToolCall collabAgentToolCall subAgentActivity webSearch
        imageView sleep imageGeneration enteredReviewMode exitedReviewMode contextCompaction");
    let status = match kind {
        Some("subAgentActivity") => {
            label(&item["kind"], "started interacted interrupted completed")
        }
        _ => label(&item["status"], "inProgress completed failed declined"),
    };
    let exit = item["exitCode"]
        .as_i64()
        .filter(|n| (-1024..=1024).contains(n));
    db.execute_batch("CREATE TABLE IF NOT EXISTS runtime_faults(
        job TEXT NOT NULL, seq INTEGER NOT NULL, stage TEXT NOT NULL, method TEXT, item TEXT,
        status TEXT, exit INTEGER, commands INTEGER NOT NULL, reason TEXT NOT NULL, stamp TEXT NOT NULL,
        PRIMARY KEY(job,seq));")?;
    db.execute(
        "INSERT INTO runtime_faults
        SELECT ?1,coalesce(max(seq),0)+1,?2,?3,?4,?5,?6,?7,?8,?9 FROM runtime_faults WHERE job=?1",
        params![
            job,
            stage,
            method,
            kind,
            status,
            exit,
            commands,
            safe_reason(error),
            crate::now()
        ],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn known_faults_are_not_stream_errors_and_untrusted_fields_are_never_persisted() {
        let db = Connection::open_in_memory().unwrap();
        let kind = json!({"method":"item/started","params":{"item":{"type":"subAgentActivity","kind":"started","label":"private"}}});
        record(
            &db,
            "job",
            "app_server",
            &kind,
            &anyhow::anyhow!("UNTRACKED_SUBAGENT"),
            1,
        )
        .unwrap();
        let other = json!({"method":"custom-private","params":{"item":{"type":"private","status":"private"}}});
        record(
            &db,
            "job",
            "app_server",
            &other,
            &anyhow::anyhow!("private"),
            3,
        )
        .unwrap();
        let rows = crate::db::rows(&db, "SELECT * FROM runtime_faults ORDER BY seq", []).unwrap();
        assert_eq!(rows[0]["reason"], "UNTRACKED_SUBAGENT");
        assert_eq!(rows[0]["item"], "subAgentActivity");
        assert_eq!(rows[0]["status"], "started");
        assert_eq!(rows[1]["method"], "other");
        assert_eq!(rows[1]["reason"], "RUNTIME_INTERNAL");
        assert!(!json!(rows).to_string().contains("private"));
    }
}
