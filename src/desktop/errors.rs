//! Static English support text for the operator. File names, private paths,
//! CLI output, input JSON and raw operating-system errors stay local.
use super::*;

struct Reason(&'static str, &'static str, &'static [&'static str]);
const REASONS:&[Reason]=&[
    Reason("NEWER_VERSION_REQUIRED","Use a newer verified release for upgrades.",&["Use a newer verified version.","Nothing to install"]),
    Reason("NO_ROLLBACK_AVAILABLE","This installation has no previous managed release.",&["No previous installation available"]),
    Reason("USE_INSTALL","No existing Host was found. Use install.",&["No previous Host found. Use install."]),
    Reason("USE_UPGRADE","A Host is already installed. Use upgrade to preserve history.",&["Host already installed. Use upgrade."]),
    Reason("RUN_UPGRADE_RECOVER_INTERRUPTED","An earlier installation was interrupted. Run upgrade --recover-interrupted with the same service directory.",&["Interrupted installation. Run upgrade --recover-interrupted."]),
    Reason("SWITCH_FAILED_PRIOR_VERSION_RESTORED","The switch failed and the prior version was restored. Run check.command before trying another release.",&["Switch failed. Prior version restored."]),
    Reason("SWITCH_FAILED_CHECK_WORK_THEN_RUN_UPGRADE_RECOVER_INTERRUPTED","Recovery stopped before replacing changed or busy files. Review work and receipts, then run upgrade --recover-interrupted.",&[]),
    Reason("INVALID_OPTION","Check the command and its flags. Run recovery separately, and use --codex only for a new installation.",&[
        "Unknown or duplicate installation option","Invalid operator command or arguments","Missing service path","Missing App path",
        "Missing Codex path","Recovery must be a separate command","Invalid rollback options","Only a new install accepts --codex",
        "Missing operator command","Usage: status [DELIVERY_ID] [--watch] [--json]"]),
    Reason("CODEX_NOT_FOUND","Check the configured absolute path and execute permission for Codex CLI.",&["Codex executable required","Codex executable unavailable","Codex CLI required"]),
    Reason("CHECK_LAUNCHD_AND_WORKER_LOCK","The worker and launchd did not reach the same state. Review status.command and doctor.",&["Service state did not settle. Check launchd and worker lock."]),
    Reason("CAPABILITY_MISMATCH","The running Host reports different capabilities. Compare its version and grants with doctor.",&[
        "Unexpected Host response","Worker and local grants differ.","Invalid capabilities","Invalid target","Invalid project grant","Incomplete grant list","NO_TARGETS","NO_ACCESS","NO_GRANT_LIST"]),
    Reason("MAILBOX_PROBE_TIMEOUT","The Host did not reply. Check launchd and worker status. No task was submitted.",&["Mailbox handshake timed out. Check worker status."]),
    Reason("PENDING_WORK_OR_RECEIPTS","Finish pending work, approvals and receipts before switching releases. Run doctor for counts.",&["Outstanding work or receipts. No switch permitted."]),
    Reason("PENDING_WORK","Wait for active work and outstanding Cell requests to finish before stopping the worker.",&[]),
    Reason("WORK_CONTROL_UNCONFIRMED","A handoff, review or reply lacks its original Host acknowledgment. Check that work in DSH. Do not resend.",&[]),
    Reason("VERIFY_WINDOW_BEFORE_SWITCH","Verify cleanup of outstanding test windows before changing the Host.",&["Pending window or changed grant","Outstanding windows need verification before rollback."]),
    Reason("INCOMPLETE_RECOVERY_HISTORY","Review the original window and recovery records. No missing history can be inferred.",&["Incomplete window journal","Incomplete recovery lineage","Missing recovery history"]),
    Reason("RESOLVE_WORK_BEFORE_ROLLBACK","Resolve unfinished work and verify uncertain outcomes before rollback.",&["Resolve unfinished history before rollback.","Unfinished work requires this Host."]),
    Reason("APP_BUNDLE_REQUIRED","Include --app PATH to update the App and Host together.",&["Include --app PATH to upgrade the App and Host together.","Upgrade requires --app PATH to keep the App and Host together."]),
    Reason("APP_BUNDLE_INVALID","Use the signed Agent Mail app from this release. Verify its bundle identifier, version and embedded helper.",&[
        "Invalid App directory","App identifier or release does not match","Missing application metadata","Unknown App","Unrecognized existing application","Host and App helper differ"]),
    Reason("APP_OPEN_FAILED","Open the installed Agent Mail app and review Pending.",&["Open Agent Mail to review decisions.","Could not open Agent Mail"]),
    Reason("TOOL_BINDING_REQUIRED","Choose a Mac CLI target and one of its existing aliases. Preview drivers cannot be replaced here.",&[]),
    Reason("CANDIDATE_EXISTS","A candidate is already awaiting review. Open Pending in Agent Mail to confirm or decline it.",&[]),
    Reason("CLI_CHANGED","The selected executable changed. Review the new program in Agent Mail before using it.",&[]),
    Reason("INVALID_BINDING","Check the tool alias, executable path, ownership and permissions. Mailbox files are not eligible.",&[]),
    Reason("STALE","The target or approval changed. Review the current state in Agent Mail.",&[]),
    Reason("INVALID_SIGNATURE","The code signature could not be verified. Rebuild and verify the release before installation.",&["Code signature verification failed","Missing signing identity","Could not sign local Host executable"]),
    Reason("SIGNING_IDENTITY_CHANGED","Build the update with the original signing identity and expected helper identifier.",&["Refusing to replace an existing signing identity","Unexpected helper identity","Signing team changed. Build the new release with the original certificate."]),
    Reason("CUSTOM_LAUNCHER_PRESERVED","An existing launcher is customized or unmanaged. Review the launcher before upgrading.",&["An existing launcher has been customized. No changes made.","Refusing to overwrite an existing launcher"]),
    Reason("GRANTS_OR_PLANS_REQUIRE_CURRENT_HOST","Current grants and plans differ from the earlier release. Keep this Host to preserve their scope.",&["Current grants and plans require the Rust Host. No data removed."]),
    Reason("RELEASE_FETCH_FAILED","Could not download the indexed release. The installation was left unchanged.",&["Release fetch failed. Current installation unchanged."]),
    Reason("RELEASE_PIN_MISMATCH","The source commit or package version differs from the published release. Verify the index pin.",&["Release pin mismatch","Index changed an existing version pin","Release lost the indexed source pin","Indexed package mismatch"]),
    Reason("RELEASE_INDEX_INVALID","Use the supported plugin index with one matching release from the expected source.",&["Unknown index format","Missing plugins","No indexed release","Ambiguous release pin","Missing versions","Expected a single release pin","Unknown release origin","Index version is older than installed Host"]),
    Reason("RELEASE_SOURCE_INVALID","Check that the indexed release contains a complete, regular source tree.",&["Invalid source tree","Only regular files are accepted in a Host source release","Source size overflow","Release too large","Non-canonical source path","Incomplete source release"]),
    Reason("RELEASE_BUILD_FAILED","Review the local build output and toolchain. The running installation was left unchanged.",&["Build failed. Running installation unchanged."]),
    Reason("RELEASE_UPGRADE_FAILED","Review the installer diagnostic above. Check the installed version and recovery state.",&["Upgrade did not complete. Review the installer report."]),
    Reason("INSTALLED_FILES_CHANGED","Installed files or backups differ from the recorded release. Verify the original files before switching.",&[
        "Legacy Host no longer matches its recorded release","Host integrity check failed","Installed files or backups have been modified.","Host identity changed","Installation changed","Release changed","Release changed before commit","Installation changed during rollback","Destination occupied"]),
    Reason("ROLLBACK_IMAGE_INVALID","Verify the previous release, manifest and saved files. Keep the existing history and recovery journal.",&[
        "Previous installation does not match","Invalid rollback target","Missing previous Host","Invalid rollback image","Invalid rollback manifest","Damaged rollback files. No user data was changed.","Invalid release reference","Invalid switch component","Invalid manifest","Unexpected switch journal"]),
    Reason("OLDER_HOST_INCOMPATIBLE","The older Host cannot represent current check or recovery history. Keep the current release.",&["Previous Host cannot distinguish released windows.","Previous Host cannot preserve existing check history."]),
    Reason("STOP_BEFORE_LEGACY_ROLLBACK","No earlier LaunchAgent registration was saved. Stop an idle worker before explicit rollback.",&[]),
    Reason("UNSUPPORTED_LEGACY_RELEASE","Verify the previous version marker and release catalog before migration.",&["Unidentified legacy Host. Restore its original version marker before migration.","Unsupported legacy release","Non-UTF8 legacy file","Invalid version"]),
    Reason("SERVICE_PATH_INVALID","Use the original absolute service path on the same volume as the mailbox.",&["The service directory cannot change during an upgrade","Unexpected control directory","Invalid service directory","Unexpected service directory","Mailbox and service directory must use the same volume."]),
    Reason("FOLDERS_INVALID","Verify absolute mailbox paths, private directory ownership and separate in, out and evidence folders.",&["Use an absolute mailbox path","Invalid root","Invalid path","Missing parent","Untrusted installation file","Untrusted release file","Untrusted switch item","Unsupported filename"]),
    Reason("ROUTE_INVALID","Check route.json, the Codex executable and the configured targets.",&["Cannot reinitialize a mailbox"]),
    Reason("GRANTS_INVALID","Check the local Host grant records before switching versions.",&["INSECURE_CONFIG","CHANGED_CONFIG"]),
    Reason("PLANS_INVALID","Check local plan records and approved commands before switching versions.",&[]),
    Reason("VERSION_MISMATCH","Run the matching installed App and Host. Reopen the App after a release switch.",&["Use the installed Host to run this command.","Staged version mismatch"]),
    Reason("HOST_SELF_CHECK_FAILED","The candidate Host did not pass its own diagnostics. Run doctor against the mailbox.",&["Host self-check failed","Bad report"]),
    Reason("UNEXPECTED_SERVICE","Check the registered LaunchAgent, its executable and the original mailbox location.",&["Missing LaunchAgent registration"]),
    Reason("FOREGROUND_SERVICE","A foreground worker or inconsistent launchd state was detected. Review worker status before switching.",&["Foreground service or inconsistent worker state. No changes made."]),
    Reason("APPROVALS_CHANGED_DURING_SWITCH","Permissions changed during installation. Recheck the approved scope before retrying.",&[]),
    Reason("LAUNCHCTL_FAILED","Check launchd access and registration in the current Mac login session.",&[]),
    Reason("ALREADY_RUNNING","Another worker or installer holds the lock. Check status and wait for it to finish.",&[]),
    Reason("LOCK_INVALID","Check ownership and integrity of the worker lock file.",&[]),
    Reason("STATUS_NOT_FOUND","Check the full delivery identifier or use status --watch while waiting for acceptance.",&["No matching delivery"]),
    Reason("HOST_FILE_MISSING","A required file or directory is missing. Verify the installation paths and release contents.",&[]),
    Reason("HOST_PERMISSION_DENIED","The OS denied access. Check ownership and local permissions for the indicated operation.",&[]),
    Reason("HOST_STORAGE_FULL","Free disk space before switching releases. Keep the existing recovery files.",&[]),
    Reason("HOST_OPERATION_FAILED","Run doctor and inspect the local installation or switch journal before retrying.",&[]),
];

pub fn explain(code: &str) -> Option<&'static str> {
    if matches!(
        code,
        "HISTORY_FILE"
            | "HISTORY_MARKER"
            | "HISTORY_MISMATCH"
            | "HISTORY_MISSING"
            | "HISTORY_ORPHANS"
            | "HISTORY_ROLLBACK"
            | "HISTORY_STATE"
            | "HISTORY_UNAVAILABLE"
    ) {
        return Some("Mailbox history or its identity needs verification. Preserve both the ledger and the recovery files.");
    }
    if matches!(code, "PLIST_IO" | "PLIST_INVALID") {
        return Some("Check the installed LaunchAgent file before changing the service.");
    }
    REASONS.iter().find(|r| r.0 == code).map(|r| r.1)
}

pub(super) fn diagnostic(error: anyhow::Error) -> anyhow::Error {
    let message = error.to_string();
    if let Some(reason) = REASONS.iter().find(|r| r.2.contains(&message.as_str())) {
        return anyhow!(reason.0);
    }
    if message.starts_with("Switch failed (") {
        return anyhow!("SWITCH_FAILED_CHECK_WORK_THEN_RUN_UPGRADE_RECOVER_INTERRUPTED");
    }
    if let Some(e) = error.downcast_ref::<io::Error>() {
        match e.kind() {
            io::ErrorKind::NotFound => return anyhow!("HOST_FILE_MISSING"),
            io::ErrorKind::PermissionDenied => return anyhow!("HOST_PERMISSION_DENIED"),
            io::ErrorKind::StorageFull => return anyhow!("HOST_STORAGE_FULL"),
            _ => {}
        }
    }
    if explain(&message).is_some() {
        return error;
    }
    anyhow!("HOST_OPERATION_FAILED")
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn operator_explanations_are_unambiguous_and_never_echo_content() {
        let mut seen = BTreeSet::new();
        for r in REASONS {
            assert!(r.0.len() <= 72 && r.0.bytes().all(|c| c.is_ascii_uppercase() || c == b'_'));
            assert_eq!(explain(r.0), Some(r.1));
            assert!(seen.insert(r.0));
            for msg in r.2 {
                assert!(seen.insert(msg));
                assert_eq!(diagnostic(anyhow!(*msg)).to_string(), r.0);
            }
        }
        let private = "Unknown path /tmp/private and invalid JSON";
        assert_eq!(
            diagnostic(anyhow!("UNTRUSTED_OUTPUT_03")).to_string(),
            "HOST_OPERATION_FAILED"
        );
        assert!(explain(private).is_none());
        assert_eq!(
            diagnostic(anyhow!(private)).to_string(),
            "HOST_OPERATION_FAILED"
        );
        assert_eq!(
            diagnostic(anyhow!("Switch failed ({private})")).to_string(),
            "SWITCH_FAILED_CHECK_WORK_THEN_RUN_UPGRADE_RECOVER_INTERRUPTED"
        );
        assert_eq!(
            diagnostic(io::Error::from(io::ErrorKind::PermissionDenied).into()).to_string(),
            "HOST_PERMISSION_DENIED"
        );
    }
}
