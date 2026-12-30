//! Reader only for the historical, opt-in evidence snapshot example.
//! No new authorization, command, repository access or provider logic.
use crate::*;
use serde_json::json;
pub fn review(host: &mail::Host, r: &Value, c: &Value) -> Result<()> {
    let job = string(r, "id")?;
    let ctx = r["context"].as_array().context("BAD_CONTEXT")?;
    ensure!(ctx.len() == 3, "BAD_CONTEXT");
    let issue = ctx[0].as_str().context("BAD_ISSUE")?;
    let tag = ctx[1].as_str().context("BAD_TAG")?;
    let commit = ctx[2].as_str().context("BAD_REVISION")?;
    ensure!(
        Regex::new(r"^[1-9][0-9]{0,8}$")?.is_match(issue)
            && Regex::new(r"^v(?:0|[1-9][0-9]{0,4})(?:\.(?:0|[1-9][0-9]{0,4})){2}$")?.is_match(tag)
            && hex_id(commit, 40),
        "BAD_REFERENCE"
    );
    let file = host
        .root
        .join("evidence")
        .join(format!("{issue}-{tag}-{commit}.json"));
    let data = if file.try_exists()? {
        read_json(&file, 16384)?
    } else {
        json!({})
    };
    let bound = data["repo"] == c["repo"]
        && data["issue"] == issue.parse::<u64>()?
        && data["tag"] == tag
        && data["sha"] == commit;
    let mut checks = vec![];
    let mut expected = "STATIC_OK".to_owned();
    let rules = decode(include_bytes!("../examples/legacy-review.json"))?;
    for rule in rules["rules"].as_array().context("RULES")? {
        let key = rule[0].as_str().context("RULE_NAME")?;
        let field = rule[1].as_str().context("RULE_FIELD")?;
        let value = if let Some(var) = rule[2].as_str().and_then(|s| s.strip_prefix('$')) {
            &data[var]
        } else {
            &rule[2]
        };
        let missing = !bound
            || data[field].is_null()
            || value.is_null()
            || (rule[2] == "$migration_expected"
                && value != "none"
                && !value.as_str().is_some_and(|s| hex_id(s, 64)));
        let state = if missing {
            "MISSING"
        } else if value == &data[field] {
            "PASS"
        } else {
            "MISMATCH"
        };
        if state != "PASS" && expected == "STATIC_OK" {
            expected = format!("{key}_{state}");
        }
        checks.push(json!([key, state]));
    }
    let deployed = bound && data["receipt_sha"] == commit;
    if deployed {
        expected = "ALREADY_RELEASED".to_owned();
    } else if expected == "ISSUE_MISSING" {
        return host.change(job, "blocked", "ISSUE_MISSING", "dsh", None);
    } else if !data["captured_at"]
        .as_str()
        .and_then(|s| timestamp(s).ok())
        .is_some_and(|t| (0..=3600).contains(&(chrono::Utc::now().timestamp() - t)))
    {
        return host.change(job, "blocked", "STALE_EVIDENCE", "dsh", None);
    }
    let nonce = hex::encode(rand::random::<[u8; 16]>());
    let prompt=format!("Return nonce unchanged. Return ALREADY_RELEASED if deployed. Else find the first non-PASS and concatenate its key and status with underscore. If none, return STATIC_OK. {}",json!({"nonce":nonce,"deployed":deployed,"checks":checks}));
    let schema = json!({"type":"object","properties":{"nonce":{"type":"string"},"code":{"type":"string"}},"additionalProperties":false,"required":["nonce","code"]});
    host.fence(job, "evidence-only")?;
    let v = readonly::ask(host, job, &prompt, &schema, &nonce)?;
    if v["code"] != expected {
        return host.change(job, "failed", "CHECK_DISAGREEMENT", "host", None);
    }
    let (state, next) = match expected.as_str() {
        "STATIC_OK" if c["decision"] == true => ("needs_decision", "host"),
        "STATIC_OK" | "ALREADY_RELEASED" => ("completed", "none"),
        _ => ("blocked", "dsh"),
    };
    host.change(job, state, &expected, next, None)
}
