//! Validate every field crossing from an internal verdict to the Cell mailbox.
//! A TLS failure is not a withdrawal and observation-only evidence is not a
//! deployment. Keep the provider-independent receipt wire format stable.
use super::{trace, witness};
use crate::{hex_id, keys, sha, string, uid};
use anyhow::{ensure, Context, Result};
use serde_json::Value;

fn hash(v: &Value) -> bool {
    v.as_str().is_some_and(|s| hex_id(s, 64))
}
fn range(v: &Value, min: u64, max: u64) -> bool {
    v.as_u64().is_some_and(|n| (min..=max).contains(&n))
}
fn removed(v: &Value) -> bool {
    matches!(v.as_u64(), Some(404 | 410))
}
fn live(d: &Value) -> bool {
    range(&d["status"], 200, 399)
        && range(&d["bytes"], 0, 32 * 1024 * 1024)
        && hash(&d["response_sha256"])
}

fn window(req: &Value, d: &Value) -> Result<()> {
    let item = &d["window"];
    let job = &req["window"];
    let action = string(item, "action")?;
    let fields = &["id", "action", "origin", "expires_at"];
    ensure!(
        keys(item, fields, &["parent"])
            && uid(string(item, "id")?)
            && d["remote"] == true
            && d["tls_verified"] == true
            && matches!(action, "open" | "continue" | "extend" | "close")
            && ["id", "action", "origin", "parent"]
                .iter()
                .all(|k| item[*k] == job[*k])
            && witness::origin_valid(
                string(item, "origin")?,
                string(&req["config"], "preview_domain")?
            ),
        "REPORT_WINDOW"
    );
    if action == "open" {
        ensure!(item.get("parent").is_none(), "REPORT_WINDOW")
    } else {
        ensure!(uid(string(item, "parent")?), "REPORT_WINDOW")
    }
    if action == "close" {
        ensure!(
            item["expires_at"].is_null() && d["removed"] == true && removed(&d["withdrawn_status"]),
            "REPORT_WITHDRAWAL"
        );
        if d["absence_only"] == true {
            ensure!(
                job["proof"].is_null()
                    && d["path"] == "/"
                    && keys(
                        d,
                        &[
                            "kind",
                            "remote",
                            "path",
                            "removed",
                            "tls_verified",
                            "window",
                            "withdrawn_status",
                            "absence_only"
                        ],
                        &[]
                    ),
                "REPORT_ABSENCE"
            );
        } else {
            ensure!(
                live(d)
                    && keys(
                        d,
                        &[
                            "kind",
                            "remote",
                            "path",
                            "removed",
                            "tls_verified",
                            "window",
                            "withdrawn_status",
                            "status",
                            "bytes",
                            "response_sha256"
                        ],
                        &[]
                    )
                    && ["path", "status", "bytes", "response_sha256"]
                        .iter()
                        .all(|k| d[*k] == job["proof"][*k]),
                "REPORT_HISTORY"
            );
        }
    } else {
        ensure!(
            live(d)
                && d["removed"] == false
                && crate::timestamp(string(item, "expires_at")?).is_ok()
                && keys(
                    d,
                    &[
                        "kind",
                        "remote",
                        "path",
                        "removed",
                        "tls_verified",
                        "window",
                        "status",
                        "bytes",
                        "response_sha256"
                    ],
                    &[]
                ),
            "REPORT_LIVE"
        );
    }
    Ok(())
}

fn native(req: &Value, d: &Value) -> Result<()> {
    ensure!(
        d["tls_verified"] == true
            && d["remote"].is_boolean()
            && witness::allowed_path(string(d, "path")?),
        "REPORT_TLS"
    );
    if d.get("window").is_some() {
        return window(req, d);
    }
    ensure!(
        !req["window"].is_object() && live(d) && d["removed"] == true,
        "REPORT_DEPLOYMENT"
    );
    if d["remote"] == false {
        ensure!(
            keys(
                d,
                &[
                    "kind",
                    "remote",
                    "path",
                    "removed",
                    "tls_verified",
                    "ports_closed",
                    "status",
                    "bytes",
                    "response_sha256"
                ],
                &[]
            ) && d["ports_closed"] == true
                && !req["config"]["preview_domain"].is_string(),
            "REPORT_PORTS"
        );
    } else {
        ensure!(
            keys(
                d,
                &[
                    "kind",
                    "remote",
                    "path",
                    "removed",
                    "tls_verified",
                    "withdrawn_status",
                    "status",
                    "bytes",
                    "response_sha256"
                ],
                &["resource_sha256", "post_delete_statuses"]
            ) && removed(&d["withdrawn_status"])
                && req["config"]["preview_domain"].is_string(),
            "REPORT_WITHDRAWAL"
        );
        if let Some(resource) = d.get("resource_sha256") {
            ensure!(
                hash(resource) && req["config"]["preview_driver"].is_string(),
                "REPORT_RESOURCE"
            );
        }
        if let Some(values) = d.get("post_delete_statuses") {
            let list = values.as_array().context("REPORT_POST_DELETE")?;
            ensure!(
                hash(&d["resource_sha256"])
                    && (3..=12).contains(&list.len())
                    && list
                        .iter()
                        .all(|n| n.as_u64() == Some(0) || range(n, 100, 599))
                    && list.iter().rev().take(3).all(removed),
                "REPORT_POST_DELETE"
            );
        }
    }
    Ok(())
}

fn podman(req: &Value, d: &Value) -> Result<()> {
    ensure!(
        keys(
            d,
            &[
                "kind",
                "removed",
                "remote",
                "image",
                "bundle",
                "files",
                "attempts",
                "status",
                "bytes",
                "response_sha256"
            ],
            &[
                "tls_verified",
                "ports_closed",
                "containers_removed",
                "path",
                "client_requests",
                "client_responses"
            ]
        ) && live(d)
            && hash(&d["image"])
            && d["image"] == req["config"]["image"]
            && hash(&d["bundle"])
            && d["removed"] == true
            && d["remote"].is_boolean()
            && range(&d["files"], 1, 5000)
            && range(&d["attempts"], 1, 3)
            && d.get("path")
                .is_none_or(|v| v.as_str().is_some_and(witness::allowed_path))
            && d.get("tls_verified").is_none_or(|v| v == true)
            && d.get("ports_closed").is_none_or(|v| v == true)
            && d.get("containers_removed")
                .is_none_or(|v| v.as_u64() == Some(3)),
        "REPORT_LAB"
    );
    let requests = if let Some(value) = d.get("client_requests") {
        value
            .as_u64()
            .filter(|n| *n < 1 << 53)
            .context("REPORT_REQUESTS")?
    } else {
        0
    };
    if let Some(list) = d.get("client_responses") {
        let responses = list.as_array().context("REPORT_RESPONSES")?;
        ensure!(
            responses.len() as u64 <= requests
                && responses
                    .iter()
                    .all(|v| keys(v, &["status", "bytes", "response_sha256"], &[])
                        && range(&v["status"], 100, 599)
                        && range(&v["bytes"], 0, (1 << 53) - 1)
                        && hash(&v["response_sha256"])),
            "REPORT_RESPONSES"
        );
    }
    Ok(())
}

pub(super) fn deployment(req: &Value, d: &Value, steps: &[Value], partial: bool) -> Result<()> {
    ensure!(req["config"]["staging"] == true, "REPORT_STAGING");
    let deployed = steps.iter().any(|s| s["action"] == "deploy");
    match string(d, "kind")? {
        "host-cli" if req["config"]["runtime"] == "host-cli" && !deployed => native(req, d),
        "podman"
            if req["config"]["runtime"] == "isolated-linux"
                && deployed
                && (partial
                    || steps
                        .iter()
                        .any(|s| s["action"] == "deploy" && s["exit"] == 0)) =>
        {
            podman(req, d)
        }
        _ => anyhow::bail!("REPORT_RUNTIME"),
    }
}

pub(super) fn step(s: &Value) -> Result<()> {
    ensure!(
        keys(
            s,
            &[
                "action",
                "exit",
                "verified",
                "program_sha256",
                "output_sha256",
                "program_view",
                "output_view"
            ],
            &[
                "program",
                "output",
                "program_display_sha256",
                "output_display_sha256"
            ]
        ) && matches!(s["action"].as_str(), Some("run" | "verify" | "deploy"))
            && range(&s["exit"], 0, 255)
            && s["verified"].is_boolean()
            && (s["verified"] == false || s["action"] == "verify" && s["exit"] == 0),
        "REPORT_STEP"
    );
    for (field, capacity) in [("program", 16384), ("output", 4096)] {
        let view = string(s, &format!("{field}_view"))?;
        let original = &s[format!("{field}_sha256")];
        let display = format!("{field}_display_sha256");
        ensure!(hash(original), "REPORT_HASH");
        if view == "withheld" {
            ensure!(
                s.get(field).is_none() && s.get(&display).is_none(),
                "REPORT_WITHHELD"
            );
        } else {
            let text = string(s, field)?;
            let h = sha(text);
            ensure!(
                text.len() <= capacity
                    && s[&display] == h
                    && view == if original == &h { "exact" } else { "redacted" },
                "REPORT_DISPLAY"
            );
        }
    }
    Ok(())
}

pub(super) fn diagnostics(value: &Value, count: usize) -> Result<()> {
    ensure!(
        keys(value, &["format", "limited", "events"], &[])
            && value["format"] == "trace-v1"
            && value["limited"].is_boolean(),
        "REPORT_DIAGNOSTICS"
    );
    let events = value["events"].as_array().context("REPORT_DIAGNOSTICS")?;
    ensure!(events.len() <= 256, "REPORT_DIAGNOSTICS");
    let mut previous = 0;
    for event in events {
        let mut row = event.clone();
        let step = row
            .as_object_mut()
            .and_then(|m| m.remove("step"))
            .and_then(|v| v.as_u64())
            .context("REPORT_EVENT")?;
        ensure!(
            (1..=count as u64).contains(&step) && step >= previous && trace::valid(&row),
            "REPORT_EVENT"
        );
        previous = step;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn base() -> Value {
        json!({"kind":"host-cli","removed":true,"tls_verified":true,"bytes":2,
            "status":200,"response_sha256":sha("ok"),"path":"/ready"})
    }
    fn request() -> Value {
        json!({"config":{"runtime":"host-cli","staging":true,"preview_domain":"example.invalid"}})
    }
    fn remote() -> Value {
        let mut d = base();
        d["remote"] = json!(true);
        d["withdrawn_status"] = json!(404);
        d
    }

    #[test]
    fn local_and_remote_evidence_cannot_be_substituted() {
        let req = request();
        let data = remote();
        assert!(deployment(&req, &data, &[], false).is_ok());
        let mut local = base();
        local["remote"] = json!(false);
        local["ports_closed"] = json!(true);
        let mut local_req = req.clone();
        local_req["config"]["preview_domain"] = Value::Null;
        assert!(deployment(&local_req, &local, &[], true).is_ok());
        assert!(deployment(&req, &local, &[], true).is_err());
        assert!(deployment(&local_req, &data, &[], true).is_err());
        for (k, v) in [
            ("remote", json!(false)),
            ("withdrawn_status", json!(200)),
            ("withdrawn_status", json!(404.0)),
            ("removed", json!(false)),
            ("bytes", json!(true)),
            ("bytes", json!(33554433)),
            ("ports_closed", json!(true)),
            ("path", json!("/../x")),
            ("status", json!(400)),
            ("tls_verified", json!(false)),
            ("details", json!("private")),
        ] {
            let mut d = data.clone();
            d[k] = v;
            assert!(deployment(&req, &d, &[], true).is_err(), "{k}");
        }
    }

    #[test]
    fn managed_withdrawal_must_end_in_three_permanent_gone_responses() {
        let mut req = request();
        req["config"]["preview_driver"] = json!("managed");
        let mut d = remote();
        d["post_delete_statuses"] = json!([404, 410, 404]);
        assert!(deployment(&req, &d, &[], true).is_err());
        d["resource_sha256"] = json!(sha("resource"));
        for good in [
            json!([404, 410, 404]),
            json!([200, 0, 503, 410, 410, 404]),
            json!(vec![404; 12]),
        ] {
            d["post_delete_statuses"] = good;
            assert!(deployment(&req, &d, &[], true).is_ok());
        }
        for bad in [
            Value::Null,
            json!("404"),
            json!([404, 404]),
            json!([404, 0, 404]),
            json!([404, 410, 200]),
            json!([true, 410, 404, 410]),
            json!([600, 404, 410, 410]),
            json!([404.0, 404, 404]),
            json!(vec![404; 13]),
        ] {
            d["post_delete_statuses"] = bad;
            assert!(deployment(&req, &d, &[], true).is_err());
        }
    }

    #[test]
    fn retained_window_binds_exact_origin_and_reuses_original_witness() {
        let mut req = request();
        let mut d = base();
        d["remote"] = json!(true);
        d["removed"] = json!(false);
        let id = crate::new_id();
        let origin = format!("https://am-{}.example.invalid", "1".repeat(20));
        let w = json!({"id":id,"action":"open","origin":origin,"expires_at":crate::now()});
        d["window"] = w.clone();
        req["window"] = w;
        assert!(deployment(&req, &d, &[], false).is_ok());
        d["window"]["id"] = json!(crate::new_id());
        assert!(deployment(&req, &d, &[], false).is_err());
        d["window"] =
            json!({"id":id,"action":"close","parent":id,"origin":origin,"expires_at":null});
        req["window"] = d["window"].clone();
        d["removed"] = json!(true);
        d["withdrawn_status"] = json!(410);
        assert!(deployment(&req, &d, &[], false).is_err());
        req["window"]["proof"] = base();
        assert!(deployment(&req, &d, &[], false).is_ok());
        d["response_sha256"] = json!(sha("drift"));
        assert!(deployment(&req, &d, &[], false).is_err());
        let absent = json!({"kind":"host-cli","window":d["window"],"remote":true,"path":"/",
            "removed":true,"tls_verified":true,"withdrawn_status":404,"absence_only":true});
        assert!(deployment(&req, &absent, &[], false).is_err());
        req["window"]["proof"] = Value::Null;
        assert!(deployment(&req, &absent, &[], false).is_ok());
    }
    #[test]
    fn lab_client_responses_are_bounded_by_verified_counts() {
        let config =
            json!({"config":{"runtime":"isolated-linux","staging":true,"image":sha("image")}});
        let mut d = base();
        d["kind"] = json!("podman");
        d["remote"] = json!(false);
        for key in ["image", "bundle"] {
            d[key] = json!(sha(key));
        }
        d["files"] = json!(1);
        d["attempts"] = json!(1);
        d["client_requests"] = json!(1);
        d["client_responses"] = json!([{"status":503,"bytes":1,"response_sha256":sha("reply")}]);
        let deploy = [json!({"action":"deploy","exit":0})];
        assert!(deployment(&config, &d, &deploy, false).is_ok());
        assert!(deployment(&config, &d, &[], false).is_err());
        d["client_requests"] = json!(0);
        assert!(deployment(&config, &d, &deploy, false).is_err());
        d["client_requests"] = json!(1);
        d["client_responses"][0]["body"] = json!("private");
        assert!(deployment(&config, &d, &deploy, false).is_err());
    }
    #[test]
    fn forged_previews_and_extra_diagnostic_fields_are_rejected() {
        let mut s = json!({"action":"verify","exit":0,"verified":true,"program":"test",
            "program_view":"exact","program_sha256":sha("test"),"program_display_sha256":sha("test"),
            "output_view":"withheld","output_sha256":sha("hidden")});
        assert!(step(&s).is_ok());
        s["program"] = json!("changed");
        assert!(step(&s).is_err());
        s["program"] = json!("test");
        s["output"] = json!("hidden");
        assert!(step(&s).is_err());
        let mut d = json!({"format":"trace-v1","limited":false,"events":[{"op":1,"step":1,"layer":"client","phase":"return"}]});
        assert!(diagnostics(&d, 1).is_ok());
        d["events"][0]["step"] = json!(2);
        assert!(diagnostics(&d, 1).is_err());
        d["events"][0]["body"] = json!("hidden");
        assert!(diagnostics(&d, 2).is_err());
    }
}
