//! Compatibility runners in synthetic, private mailboxes. Normal cargo test
//! never accesses a real DSH Cell, credentials, a cloud service or a model.
#[path = "runners/reliability.rs"]
mod reliability;
#[path = "runners/support.rs"]
mod support;
use agent_mail as mail;
#[path = "runners/cells.rs"]
mod cells;
#[path = "runners/export.rs"]
mod export;
#[path = "runners/native.rs"]
mod native;
#[path = "../examples/support/release.rs"]
mod release;
#[path = "runners/standing.rs"]
mod standing;
#[test]
#[ignore = "AM_TEST_IMAGE, opt-in 60 minute real-time expiry"]
fn expire_after_real_hour() -> anyhow::Result<()> {
    cells::late(true)
}
#[path = "runners/live.rs"]
mod live;
