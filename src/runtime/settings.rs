//! Host-owned configuration. No model selection or spending control is read from mail.
use super::{atomic, read_regular};
use anyhow::{ensure, Context, Result};
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::path::Path;

pub fn defaults() -> Value {
    json!({"minutes":120,"approval":15,"queue":60,"interval":5,"accept":true,"stages":true})
}

pub(super) fn name(s: &str) -> bool {
    (1..=96).contains(&s.len())
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:/-".contains(&b))
}

const KEYS: [(&str, &str); 3] = [
    ("model", "model"),
    ("effort", "model_reasoning_effort"),
    ("tier", "service_tier"),
];
fn parse_local(raw: &str) -> Option<Value> {
    let v: toml::Value = toml::from_str(raw).ok()?;
    let profile = v
        .get("profile")
        .and_then(|n| v.get("profiles")?.get(n.as_str()?));
    let mut result = json!({});
    for (out, key) in KEYS {
        if let Some(s) = profile
            .and_then(|p| p.get(key))
            .or_else(|| v.get(key))
            .and_then(|v| v.as_str())
            .filter(|s| name(s))
        {
            result[out] = json!(s);
        }
    }
    Some(result)
}

pub(super) fn local_in(home: &Path) -> Value {
    let config = home.join("config.toml");
    std::fs::read_to_string(config)
        .ok()
        .and_then(|s| parse_local(&s))
        .unwrap_or_else(|| json!({}))
}

pub fn local() -> Value {
    std::env::var_os("HOME")
        .map(|home| local_in(&Path::new(&home).join(".codex")))
        .unwrap_or_else(|| json!({}))
}

pub fn clean(values: &Value, project: bool) -> Result<()> {
    for (key, v) in values.as_object().context("SETTINGS_FORMAT")? {
        let ok = match key.as_str() {
            "model" | "effort" | "tier" => v.as_str().is_some_and(name),
            "explain_model" | "explain_effort" if !project => v.as_str().is_some_and(name),
            "minutes" => v.as_u64().is_some_and(|n| (1..=480).contains(&n)),
            "approval" | "queue" if !project => v.as_u64().is_some_and(|n| (1..=60).contains(&n)),
            "hourly" if !project => v.as_u64().is_some_and(|n| (1..=120).contains(&n)),
            "interval" if !project => v.as_u64().is_some_and(|n| n <= 60),
            "accept" | "stages" if !project => v.is_boolean(),
            _ => false,
        };
        ensure!(ok, "SETTINGS_INVALID");
    }
    Ok(())
}

fn validate(cfg: &Value) -> Result<()> {
    ensure!(
        cfg.as_object().is_some_and(|o| o.len() == 2),
        "SETTINGS_FORMAT"
    );
    clean(&cfg["global"], false)?;
    for (target, item) in cfg["projects"].as_object().context("SETTINGS_FORMAT")? {
        ensure!(name(target), "SETTINGS_TARGET");
        clean(item, true)?;
    }
    Ok(())
}

pub fn load(root: &Path) -> Result<Value> {
    let path = root.join("private/codex-settings.json");
    if !path.try_exists()? && !path.is_symlink() {
        return Ok(json!({"global":{},"projects":{}}));
    }
    let cfg = crate::decode(&read_regular(&path, 65536)?)?;
    validate(&cfg)?;
    Ok(cfg)
}

/// Caller holds project lock and verifies the grant for target-specific edits.
pub fn save(root: &Path, cfg: &Value) -> Result<()> {
    validate(cfg)?;
    let raw = serde_json::to_vec(cfg)?;
    ensure!(raw.len() <= 16384, "SETTINGS_LIMIT");
    atomic(&root.join("private/codex-settings.json"), &raw)
}

pub fn resolve(cfg: &Value, target: &str) -> Value {
    let mut result = defaults();
    for src in [&cfg["global"], &cfg["projects"][target]] {
        if let Some(o) = src.as_object() {
            result.as_object_mut().expect("settings").extend(o.clone());
        }
    }
    result
}

pub(super) fn overrides(settings: &Value) -> Vec<String> {
    KEYS.into_iter()
        .filter_map(|(k, key)| settings.get(k).map(|v| format!("{key}={v}")))
        .collect()
}

const TOKENS: [(&str, &str); 5] = [
    ("input", "inputTokens"),
    ("output", "outputTokens"),
    ("cached", "cachedInputTokens"),
    ("reasoning", "reasoningOutputTokens"),
    ("total", "totalTokens"),
];

pub(super) struct Usage {
    facts: Value,
    baseline: Value,
    pub total: Value,
}
impl Usage {
    pub fn new(old: Value) -> Self {
        Self {
            facts: json!({}),
            baseline: old.clone(),
            total: old,
        }
    }
    fn write(&self, db: &Connection, id: &str) -> Result<()> {
        db.execute(
            "INSERT OR REPLACE INTO codex_usage(job,facts) VALUES(?1,?2)",
            params![id, self.facts.to_string()],
        )?;
        Ok(())
    }
    pub fn handshake(
        &mut self,
        db: &Connection,
        id: &str,
        settings: &Value,
        response: &Value,
    ) -> Result<()> {
        let mut mismatch = false;
        for (k, key) in [
            ("model", "model"),
            ("effort", "reasoningEffort"),
            ("tier", "serviceTier"),
        ] {
            if response[key].as_str().is_some_and(name) {
                self.facts[k] = response[key].clone();
            }
            mismatch |= settings.get(k).is_some_and(|v| v != &self.facts[k]);
        }
        self.facts["observed_at"] = json!("thread");
        self.facts["mismatch"] = json!(mismatch);
        self.facts["minutes"] = settings["minutes"].clone();
        self.write(db, id)?;
        ensure!(!mismatch, "SETTINGS_MISMATCH");
        Ok(())
    }
    /// App Server counters are thread totals. Bind only the delta to this job.
    pub fn update(&mut self, db: &Connection, id: &str, total: &Value) -> Result<()> {
        let mut incoming = json!({});
        for (k, key) in TOKENS {
            if let Some(n) = total[key].as_u64().filter(|n| *n < (1 << 60)) {
                incoming[k] = json!(n);
            }
        }
        let (Some(input), Some(output)) = (incoming["input"].as_u64(), incoming["output"].as_u64())
        else {
            return Ok(());
        };
        let all = incoming["total"].as_u64().unwrap_or(input + output);
        incoming["total"] = json!(all);
        if all < self.total["total"].as_u64().unwrap_or(0) {
            return Ok(());
        }
        for (k, _) in TOKENS {
            if let Some(n) = incoming[k].as_u64() {
                self.facts[k] = json!(n.saturating_sub(self.baseline[k].as_u64().unwrap_or(0)));
            }
        }
        self.total = incoming;
        self.write(db, id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn overrides_are_scoped_and_validated() {
        let cfg = json!({"global":{"model":"a","effort":"high","accept":false},"projects":{"x":{"model":"b","minutes":8}}});
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join("private")).unwrap();
        assert_eq!(resolve(&load(d.path()).unwrap(), "x")["minutes"], 120);
        save(d.path(), &cfg).unwrap();
        let stored = load(d.path()).unwrap();
        assert_eq!(stored, cfg);
        assert_eq!(resolve(&stored, "x")["model"], "b");
        assert_eq!(resolve(&stored, "x")["effort"], "high");
        assert_eq!(resolve(&stored, "y")["model"], "a");
        for bad in [
            json!({"model":"bad\narg"}),
            json!({"minutes":true}),
            json!({"minutes":0}),
            json!({"queue":9}),
            json!({"model":"-c"}),
        ] {
            assert!(clean(&bad, true).is_err());
        }
        let toml="model='default'\nprofile='ops'\n[profiles.ops]\nmodel='effective'\nmodel_reasoning_effort='high'\nignored='do-not-read'\n";
        assert_eq!(
            parse_local(toml),
            Some(json!({"model":"effective","effort":"high"}))
        );
    }
    #[test]
    fn validates_effective_options_and_never_charges_prior_turn() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE codex_usage(job TEXT PRIMARY KEY, facts TEXT);")
            .unwrap();
        let mut u = Usage::new(json!({"input":20,"output":2,"total":22}));
        let s = json!({"model":"demo","effort":"high","minutes":120});
        assert!(u
            .handshake(
                &db,
                "x",
                &s,
                &json!({"model":"demo","reasoningEffort":"low"})
            )
            .is_err());
        u.handshake(
            &db,
            "x",
            &s,
            &json!({"model":"demo","reasoningEffort":"high"}),
        )
        .unwrap();
        u.update(&db, "x", &json!({"inputTokens":23,"outputTokens":6}))
            .unwrap();
        u.update(&db, "x", &json!({"inputTokens":1,"outputTokens":0}))
            .unwrap();
        assert_eq!(u.facts["total"], 7);
        assert_eq!(u.facts["input"], 3);
        assert_eq!(u.facts["output"], 4);
    }
}
