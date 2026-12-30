use super::*;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::PathBuf;
const OLD: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const NEW: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const OTHER: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

struct Store {
    base: tempfile::TempDir,
    root: PathBuf,
    files: Files,
    pins: Value,
}
impl Store {
    fn new() -> Result<Self> {
        let base = scratch()?;
        let root = base.path().join("store");
        mkdir(&root)?;
        let files = Files::from([
            ("docs/Report 1.txt".into(), b"first".to_vec()),
            ("data".into(), vec![0, 255]),
        ]);
        let mut pins = json!({});
        for (name, bytes) in &files {
            pins[name] = sha(bytes).into();
        }
        Ok(Self {
            base,
            root,
            files,
            pins,
        })
    }
    fn config(&self, previous: Option<&str>) -> Value {
        json!({"directory":self.root,"previous":previous})
    }
    fn publish(&self, id: &str, previous: Option<&str>) -> Result<&'static str> {
        promote(&self.config(previous), id, &self.files, &mut || false)
    }
    fn check(&self, id: &str, previous: Option<&str>) -> Result<&'static str> {
        reconcile(&self.config(previous), id, &self.pins)
    }
    fn current(&self) -> Option<String> {
        fs::read_link(self.root.join(CURRENT))
            .ok()
            .and_then(|path| {
                path.strip_prefix(RELEASES)
                    .ok()
                    .map(|s| s.display().to_string())
            })
    }
    fn interrupt(&self, plan: &str, previous: Option<&str>, phase: &str) -> Result<()> {
        let row = json!({"plan":plan,"previous":previous,"files":self.pins});
        let Prepared::Ready(dir, _) =
            prepare(&self.config(previous), &row, &self.files, &mut || false)?
        else {
            bail!("PREPARE_FAILED")
        };
        if phase == "staged" {
            return Ok(());
        }
        dir.write(PENDING, row.to_string().as_bytes())?;
        match phase {
            "journal" => {}
            "prepared" => dir.symlink(plan)?,
            "switched" => dir.switch(&row["plan"])?,
            _ => panic!("invalid fixture phase"),
        }
        dir.sync()
    }
}
#[test]
fn promotion_replay_and_upgrade() -> Result<()> {
    let s = Store::new()?;
    assert_eq!(s.publish(OLD, None)?, "PROMOTED");
    assert_eq!(s.current().as_deref(), Some(OLD));
    let ptr = s.root.join(CURRENT);
    for (name, bytes) in &s.files {
        assert_eq!(fs::read(ptr.join(name))?, *bytes);
        assert_eq!(ptr.join(name).metadata()?.mode() & 0o7777, 0o600);
    }
    let inode = ptr.symlink_metadata()?.ino();
    assert_eq!(s.publish(OLD, None)?, "ALREADY_PROMOTED");
    assert_eq!(inode, ptr.symlink_metadata()?.ino());
    let files = Files::from([("data".into(), b"second".to_vec())]);
    assert_eq!(
        promote(&s.config(Some(OLD)), NEW, &files, &mut || false)?,
        "PROMOTED"
    );
    assert_eq!(s.current().as_deref(), Some(NEW));
    assert_eq!(fs::read(ptr.join("data"))?, b"second");
    assert_eq!(
        fs::read(s.root.join(RELEASES).join(OLD).join("data"))?,
        vec![0, 255]
    );
    assert!(!ptr.join("docs").exists());
    Ok(())
}
#[test]
fn compare_and_switch_rejects_stale_and_retired_generations() -> Result<()> {
    let s = Store::new()?;
    assert_eq!(s.publish(OLD, Some(NEW))?, "STALE_RELEASE");
    assert_eq!(s.root.read_dir()?.count(), 0);
    assert_eq!(s.publish(OLD, None)?, "PROMOTED");
    assert_eq!(s.publish(NEW, Some(OTHER))?, "STALE_RELEASE");
    assert!(!s.root.join(RELEASES).join(NEW).exists());
    assert_eq!(s.publish(NEW, Some(OLD))?, "PROMOTED");
    assert_eq!(s.publish(OLD, None)?, "STALE_RELEASE");
    assert_eq!(s.publish(OLD, Some(NEW))?, "RELEASE_BLOCKED");
    assert_eq!(s.current().as_deref(), Some(NEW));
    Ok(())
}
#[test]
fn malformed_paths_pins_and_prefix_collisions_are_rejected_before_publication() -> Result<()> {
    let s = Store::new()?;
    for path in [
        "",
        "relative",
        "/",
        "//absolute",
        "/a/..",
        "/a/./b",
        "/a/b/",
        "/a\0b",
        "/a\nb",
    ] {
        assert!(validate(&json!({"directory":path,"previous":null})).is_err());
    }
    for id in [
        "",
        &OLD[..63],
        &OLD.to_ascii_uppercase(),
        &format!("{OLD}\n"),
    ] {
        assert!(validate(&s.config(Some(id))).is_err());
        assert_eq!(s.publish(id, None)?, "RELEASE_BLOCKED");
    }
    for path in [
        "/a", "../a", "a/../b", ".", "a/", "a//b", "a/./b", ".env", "a/b ", "a\0b",
    ] {
        let files = Files::from([(path.into(), vec![1])]);
        assert_eq!(
            promote(&s.config(None), OLD, &files, &mut || false)?,
            "RELEASE_BLOCKED"
        );
    }
    let collision = Files::from([("a".into(), vec![1]), ("a/b".into(), vec![2])]);
    let excess: Files = (0..257).map(|i| (i.to_string(), vec![0])).collect();
    for files in [Files::new(), collision, excess] {
        assert_eq!(
            promote(&s.config(None), OLD, &files, &mut || false)?,
            "RELEASE_BLOCKED"
        );
    }
    assert_eq!(s.root.read_dir()?.count(), 0);
    Ok(())
}
#[test]
fn refuse_unsafe_ancestors_foreign_entries_and_aliases() -> Result<()> {
    let s = Store::new()?;
    let foreign = s.root.join("foreign");
    fs::write(&foreign, b"untouched")?;
    assert_eq!(s.publish(OLD, None)?, "RELEASE_BLOCKED");
    assert_eq!(fs::read(&foreign)?, b"untouched");
    fs::remove_file(foreign)?;
    let direct = s.base.path().join("direct");
    let indirect = s.base.path().join("indirect");
    symlink(&s.root, &direct)?;
    symlink(s.base.path(), &indirect)?;
    for location in [direct, indirect.join("store"), s.base.path().join("absent")] {
        let mut c = s.config(None);
        c["directory"] = json!(location);
        assert_eq!(
            promote(&c, OLD, &s.files, &mut || false)?,
            "RELEASE_BLOCKED"
        );
    }
    for (path, mode) in [(s.root.as_path(), 0o750), (s.base.path(), 0o777)] {
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
        let result = s.publish(OLD, None);
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        assert_eq!(result?, "RELEASE_BLOCKED");
    }
    assert_eq!(s.root.read_dir()?.count(), 0);
    Ok(())
}
#[test]
fn corrupted_or_linked_active_files_never_validate_as_prior() -> Result<()> {
    let s = Store::new()?;
    assert_eq!(s.publish(OLD, None)?, "PROMOTED");
    let data = s.root.join(CURRENT).join("data");
    fs::write(&data, b"changed")?;
    assert_eq!(s.publish(OLD, None)?, "RELEASE_BLOCKED");
    assert_eq!(s.publish(NEW, Some(OLD))?, "RELEASE_BLOCKED");
    fs::write(&data, &s.files["data"])?;
    let external = s.base.path().join("outside");
    fs::hard_link(&data, &external)?;
    assert_eq!(s.publish(OLD, None)?, "RELEASE_BLOCKED");
    fs::remove_file(&data)?;
    symlink(&external, &data)?;
    assert_eq!(s.publish(NEW, Some(OLD))?, "RELEASE_BLOCKED");
    assert!(!s.root.join(RELEASES).join(NEW).exists());
    assert_eq!(fs::read(external)?, vec![0, 255]);
    Ok(())
}
#[test]
fn store_links_and_noncanonical_pointers_cannot_redirect_approved_bytes() -> Result<()> {
    let s = Store::new()?;
    assert_eq!(s.publish(OLD, None)?, "PROMOTED");
    let pointer = s.root.join(CURRENT);
    fs::remove_file(&pointer)?;
    symlink(s.root.join(RELEASES).join(OLD), &pointer)?;
    assert_eq!(s.publish(NEW, Some(OLD))?, "RELEASE_BLOCKED");
    fs::remove_file(&pointer)?;
    symlink(Path::new(RELEASES).join(OLD), &pointer)?;
    let moved = s.base.path().join("outside");
    fs::rename(s.root.join(RELEASES), &moved)?;
    symlink(&moved, s.root.join(RELEASES))?;
    assert_eq!(s.publish(NEW, Some(OLD))?, "RELEASE_BLOCKED");
    assert!(!moved.join(NEW).exists());
    Ok(())
}
#[test]
fn parallel_publisher_and_partial_generation_are_fenced() -> Result<()> {
    let s = Store::new()?;
    let config = s.config(None);
    assert_eq!(
        promote(&config, OLD, &s.files, &mut || true)?,
        "RELEASE_BLOCKED"
    );
    assert_eq!(s.root.read_dir()?.count(), 0);
    let mut seen = false;
    let mut stop = || {
        if seen {
            assert_eq!(s.publish(NEW, None).unwrap(), "RELEASE_BLOCKED");
            true
        } else {
            seen = true;
            false
        }
    };
    assert_eq!(
        promote(&config, OLD, &s.files, &mut stop)?,
        "RELEASE_BLOCKED"
    );
    let candidate = s.root.join(RELEASES).join(OLD);
    assert_eq!(
        promote(&config, OLD, &s.files, &mut || candidate
            .join("data")
            .exists())?,
        "RELEASE_BLOCKED"
    );
    assert!(!candidate.join("docs/Report 1.txt").exists());
    assert_eq!(s.current(), None);
    assert_eq!(s.publish(OLD, None)?, "RELEASE_BLOCKED");
    assert_eq!(s.publish(NEW, None)?, "PROMOTED");
    Ok(())
}
#[test]
fn cancellation_before_and_after_switch_preserves_previous() -> Result<()> {
    let s = Store::new()?;
    assert_eq!(s.publish(OLD, None)?, "PROMOTED");
    let c = s.config(Some(OLD));
    let pending = s.root.join(PENDING);
    assert_eq!(
        promote(&c, NEW, &s.files, &mut || pending.exists())?,
        "RELEASE_BLOCKED"
    );
    assert!(!pending.exists());
    assert_eq!(s.current().as_deref(), Some(OLD));
    assert_eq!(
        promote(&c, OTHER, &s.files, &mut || s.current().as_deref()
            == Some(OTHER))?,
        "RELEASE_ROLLED_BACK"
    );
    assert!(!pending.exists());
    assert_eq!(s.current().as_deref(), Some(OLD));
    assert_eq!(s.publish(OLD, None)?, "ALREADY_PROMOTED");
    Ok(())
}
#[test]
fn corrupt_candidate_restores_absence_or_prior_version() -> Result<()> {
    for previous in [None, Some(OLD)] {
        let s = Store::new()?;
        if previous.is_some() {
            assert_eq!(s.publish(OLD, None)?, "PROMOTED")
        }
        let mut stop = || {
            if s.current().as_deref() == Some(NEW) {
                fs::write(s.root.join(CURRENT).join("data"), b"bad").unwrap();
            }
            false
        };
        assert_eq!(
            promote(&s.config(previous), NEW, &s.files, &mut stop)?,
            "RELEASE_ROLLED_BACK"
        );
        assert_eq!(s.current().as_deref(), previous);
        assert!(!s.root.join(PENDING).exists());
    }
    Ok(())
}

#[test]
fn crash_after_switch_blocks_replay_and_recovers_only_matching_candidate() -> Result<()> {
    let s = Store::new()?;
    s.interrupt(OLD, None, "switched")?;
    let inode = s.root.join(CURRENT).symlink_metadata()?.ino();
    assert!(s.publish(OLD, None).is_err());
    assert!(s.publish(NEW, None).is_err());
    assert!(s.check(NEW, None).is_err());
    assert_eq!(s.check(OLD, None)?, "PROMOTED");
    assert_eq!(s.check(OLD, None)?, "PROMOTED");
    assert_eq!(inode, s.root.join(CURRENT).symlink_metadata()?.ino());
    assert!(!s.root.join(PENDING).exists());
    assert_eq!(s.publish(OLD, None)?, "ALREADY_PROMOTED");
    Ok(())
}
#[test]
fn interrupted_before_switch_preserves_initial_absence_and_existing_generation() -> Result<()> {
    for phase in ["staged", "journal", "prepared"] {
        for parent in [None, Some(OLD)] {
            let s = Store::new()?;
            if parent.is_some() {
                assert_eq!(s.publish(OLD, None)?, "PROMOTED")
            }
            s.interrupt(NEW, parent, phase)?;
            assert_eq!(s.check(NEW, parent)?, "RELEASE_ROLLED_BACK");
            assert_eq!(s.current().as_deref(), parent);
            assert!(!s.root.join(PENDING).exists() && !s.root.join(NEXT).is_symlink());
            assert_eq!(s.publish(NEW, parent)?, "RELEASE_BLOCKED");
        }
    }
    Ok(())
}
#[test]
fn independent_file_pins_predecessor_and_plan_must_all_match() -> Result<()> {
    let s = Store::new()?;
    assert_eq!(s.publish(OLD, None)?, "PROMOTED");
    s.interrupt(NEW, Some(OLD), "switched")?;
    let prior = fs::read(s.root.join(STATE))?;
    let journal = fs::read(s.root.join(PENDING))?;
    for (plan, prev, pins) in [
        (OTHER, Some(OLD), s.pins.clone()),
        (NEW, None, s.pins.clone()),
        (NEW, Some(OLD), json!({"different":sha("different")})),
        (NEW, Some(OLD), json!({"invalid":"not-a-pin"})),
        (NEW, Some(OLD), json!({})),
    ] {
        assert!(reconcile(&s.config(prev), plan, &pins).is_err());
        assert_eq!(fs::read(s.root.join(STATE))?, prior);
        assert_eq!(fs::read(s.root.join(PENDING))?, journal);
    }
    assert_eq!(s.check(NEW, Some(OLD))?, "PROMOTED");
    Ok(())
}
#[test]
fn malformed_pending_and_foreign_marker_cannot_replace_state() -> Result<()> {
    let s = Store::new()?;
    s.interrupt(NEW, None, "switched")?;
    let state = fs::read(s.root.join(STATE))?;
    let pending = fs::read(s.root.join(PENDING))?;
    let foreign = s.root.join("foreign");
    fs::write(&foreign, b"preserve")?;
    assert!(s.check(NEW, None).is_err());
    assert_eq!(fs::read(&foreign)?, b"preserve");
    fs::remove_file(foreign)?;
    for bytes in [
        b"bad".as_slice(),
        br#"{"files":{},"previous":null,"plan":null}"#,
        br#"{"files":false,"files":{},"previous":null,"plan":null}"#,
    ] {
        fs::write(s.root.join(PENDING), bytes)?;
        assert!(s.check(NEW, None).is_err());
        assert_eq!(fs::read(s.root.join(STATE))?, state);
        assert_eq!(fs::read(s.root.join(PENDING))?, bytes);
    }
    fs::write(s.root.join(PENDING), pending)?;
    assert_eq!(s.check(NEW, None)?, "PROMOTED");
    Ok(())
}
#[test]
fn stale_next_and_unfinished_rollback_are_not_removed() -> Result<()> {
    for phase in ["journal", "switched"] {
        let s = Store::new()?;
        s.interrupt(NEW, None, phase)?;
        symlink(Path::new(RELEASES).join(OTHER), s.root.join(NEXT))?;
        assert!(s.check(NEW, None).is_err());
        assert!(s.root.join(NEXT).is_symlink() && s.root.join(PENDING).is_file());
    }
    let s = Store::new()?;
    assert_eq!(s.publish(OLD, None)?, "PROMOTED");
    symlink(Path::new(RELEASES).join(OTHER), s.root.join(NEXT))?;
    assert!(s.check(OLD, None).is_err());
    assert!(s.root.join(NEXT).is_symlink());
    Ok(())
}
#[test]
fn reconciliation_requires_both_releases_intact() -> Result<()> {
    for id in [OLD, NEW] {
        for phase in ["prepared", "switched"] {
            let s = Store::new()?;
            assert_eq!(s.publish(OLD, None)?, "PROMOTED");
            s.interrupt(NEW, Some(OLD), phase)?;
            let current = s.current();
            fs::write(s.root.join(RELEASES).join(id).join("data"), b"tamper")?;
            assert!(s.check(NEW, Some(OLD)).is_err());
            assert_eq!(s.current(), current);
            assert!(s.root.join(PENDING).is_file());
        }
    }
    Ok(())
}
#[test]
fn external_pointer_replacement_is_never_overwritten_during_rollback() -> Result<()> {
    let s = Store::new()?;
    assert_eq!(s.publish(OLD, None)?, "PROMOTED");
    let mut change = || {
        if s.current().as_deref() == Some(NEW) {
            fs::remove_file(s.root.join(CURRENT)).unwrap();
            symlink(Path::new(RELEASES).join(OTHER), s.root.join(CURRENT)).unwrap();
            true
        } else {
            false
        }
    };
    assert!(promote(&s.config(Some(OLD)), NEW, &s.files, &mut change).is_err());
    assert_eq!(s.current().as_deref(), Some(OTHER));
    assert!(s.root.join(PENDING).is_file());
    assert!(s.check(NEW, Some(OLD)).is_err());
    Ok(())
}
#[test]
fn cannot_roll_back_to_a_damaged_predecessor() -> Result<()> {
    let s = Store::new()?;
    assert_eq!(s.publish(OLD, None)?, "PROMOTED");
    let mut change = || {
        if s.current().as_deref() == Some(NEW) {
            fs::write(s.root.join(RELEASES).join(OLD).join("data"), b"changed").unwrap();
            true
        } else {
            false
        }
    };
    assert!(promote(&s.config(Some(OLD)), NEW, &s.files, &mut change).is_err());
    assert_eq!(s.current().as_deref(), Some(NEW));
    assert!(s.root.join(PENDING).is_file());
    assert!(s.check(NEW, Some(OLD)).is_err());
    Ok(())
}
