//! Parse the small, closed diagnostic vocabulary; never store the raw line.
use crate::{decode, keys};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn valid(row: &Value) -> bool {
    let one = |field: &str, values: &str| {
        row[field]
            .as_str()
            .is_some_and(|s| values.split_whitespace().any(|a| s == a))
    };
    let range = |key: &str, min, max| row[key].as_u64().is_some_and(|n| (min..=max).contains(&n));
    let optional = |k: &str| row.get(k).is_none();
    keys(row,&["op","layer","phase"],&["expected","status","line","reason"])
    &&range("op",1,999999)
    &&one("layer","client edge service upstream database tool build verify")
    &&one("phase","start return error skip")
    &&(optional("reason")||one("reason","timeout dns connect tls refused reset network unavailable invalid_input not_found denied rate_limit bad_response exception configuration dependency validation mismatch exit cancelled internal unknown"))
    &&(optional("line")||range("line",1,1000000))
    &&(optional("status")||(one("phase","error return")&&range("status",100,599)))
    &&(optional("expected")||range("expected",100,599))
}

pub(super) fn parse(raw: &[u8], private: &BTreeSet<String>) -> Value {
    const HALF: usize = 512 * 1024;
    let mut limited = raw.len() > 2 * HALF;
    let (a, b) = if limited {
        (
            &raw[..raw[..HALF].iter().rposition(|b| *b == 10).unwrap_or(0)],
            raw[raw.len() - HALF..]
                .splitn(2, |x| *x == 10)
                .nth(1)
                .unwrap_or_default(),
        )
    } else {
        (raw, &[][..])
    };
    let mut events = Vec::new();
    let mut rejected = 0;
    for line in [a, b]
        .into_iter()
        .flat_map(|area| area.split(|x| *x == 10))
        .filter_map(|line| line.strip_prefix(b"TRACE "))
    {
        if events.len() >= 128 || rejected >= 128 {
            limited = true;
            break;
        }
        if let Some(row) = (line.len() <= 384)
            .then(|| decode(line).ok())
            .flatten()
            .filter(valid)
            .filter(|r| {
                r.as_object().unwrap().values().all(|v| {
                    !private.contains(&v.as_str().map_or_else(|| v.to_string(), str::to_owned))
                })
            })
        {
            events.push(row);
        } else {
            rejected += 1
        }
    }
    json!({"events":events,"rejected":rejected,"events_limited":limited})
}

pub(super) fn analyze(steps: &[Value]) -> Vec<Value> {
    let mut groups = BTreeMap::<u64, Vec<Value>>::new();
    let mut lost = BTreeSet::new();
    for step in steps {
        let Some(n) = step["step"].as_u64().filter(|n| (1..=10000).contains(n)) else {
            continue;
        };
        let Some(events) = step["events"].as_array() else {
            continue;
        };
        for (i, event) in events.iter().take(128).enumerate() {
            let Some(op) = event["op"].as_u64() else {
                continue;
            };
            if !valid(event) {
                lost.insert(op);
                continue;
            }
            if events.len() > 128 || step["events_limited"] == true || step["limited"] == true {
                lost.insert(op);
            }
            let mut item = event.clone();
            item.as_object_mut().unwrap().remove("op");
            item["step"] = json!(n);
            item["event"] = json!(i + 1);
            groups.entry(op).or_default().push(item);
        }
    }
    let mut findings = Vec::new();
    for (op, rows) in groups {
        let mut starts = BTreeSet::new();
        let mut ends = BTreeSet::new();
        let mut codes = BTreeSet::new();
        let mut expected = BTreeMap::new();
        let mut origins = Vec::new();
        let (mut symptom, mut conflict, mut skipped) = (false, false, false);
        for row in &rows {
            let layer = row["layer"].as_str().unwrap();
            let phase = row["phase"].as_str().unwrap();
            conflict |= ends.contains(layer);
            if let Some(v) = row["expected"].as_u64() {
                conflict |= expected.insert(layer, v).is_some_and(|n| n != v);
            }
            if phase == "start" {
                conflict |= !starts.insert(layer);
                continue;
            }
            ends.insert(layer);
            skipped |= phase == "skip";
            if phase == "error" {
                origins.push(row);
            }
            if let Some(code) = row["status"].as_u64() {
                codes.insert(code);
                symptom |= expected.get(layer).map_or(code >= 400, |n| *n != code);
            } else if phase == "return" {
                if expected.contains_key(layer) {
                    lost.insert(op);
                } else {
                    symptom |= row.get("reason").is_some();
                }
            }
        }
        let missing: Vec<_> = starts.difference(&ends).collect();
        let finding = if conflict || origins.len() > 1 {
            "conflict"
        } else if lost.contains(&op) {
            "incomplete"
        } else if !origins.is_empty() {
            "reported_origin"
        } else if symptom {
            "symptom_only"
        } else if !missing.is_empty() || skipped {
            "incomplete"
        } else {
            continue;
        };
        let origin = if finding == "reported_origin" {
            origins[0]
        } else {
            &Value::Null
        };
        findings.push(
            json!({"op":op,"finding":finding,"basis":"reported","evidence":rows,
            "source":origin["layer"],"reason":origin["reason"],"missing":missing,
            "translated":codes.len()>1&&matches!(finding,"symptom_only"|"reported_origin")}),
        );
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    fn frame(index: usize, text: &str) -> Value {
        let mut f = parse(text.as_bytes(), &BTreeSet::new());
        f["step"] = json!(index);
        f
    }
    #[test]
    fn closed_schema_no_payload_or_coercion() {
        let base = json!({"op":1,"layer":"client","phase":"return"});
        let mut buf=b"\xff\nnoise\nTRACE \xff\nTRACE {\"op\":1,\"op\":2,\"phase\":\"error\",\"layer\":\"tool\"}\n".to_vec();
        let cases = [
            ("op", json!(true)),
            ("op", json!(0)),
            ("op", json!(200.0)),
            ("status", json!(600)),
            ("expected", json!("200")),
            ("line", json!(1000001)),
            ("payload", json!("private")),
            ("reason", json!("private")),
        ];
        for (k, v) in cases {
            let mut b = base.clone();
            b[k] = v;
            buf.extend(format!("TRACE {b}\n").bytes());
        }
        buf.extend(format!("TRACE {base}\r\n").bytes());
        let record = parse(&buf, &BTreeSet::new());
        assert_eq!(record["events"], json!([base]));
        assert_eq!(record["rejected"], 10);
        assert!(!record.to_string().contains("private"));
        assert_eq!(
            parse(b"TRACE {}\n".repeat(300).as_slice(), &BTreeSet::new())["rejected"],
            128
        );
    }
    #[test]
    fn input_boundaries_are_conservative() {
        let row = "TRACE {\"op\":1,\"layer\":\"client\",\"phase\":\"return\",\"status\":403}";
        let f = frame(
            1,
            &format!("{row}\n{row}{}{row}\n{row}", "x".repeat(1024 * 1024)),
        );
        assert_eq!(f["events"].as_array().unwrap().len(), 2);
        assert_eq!(f["rejected"], 0);
        assert_eq!(f["events_limited"], true);
        assert_eq!(analyze(&[f])[0]["finding"], "conflict");
    }
    #[test]
    fn attribution_distinguishes_symptom_and_origin() {
        let steps = [
            frame(
                2,
                r#"TRACE {"op":1,"layer":"client","phase":"return","status":503}
TRACE {"op":2,"layer":"client","phase":"start","expected":200}
TRACE {"op":3,"layer":"upstream","phase":"return","status":401,"expected":401}
TRACE {"op":4,"layer":"build","phase":"start"}
TRACE {"op":5,"layer":"tool","phase":"error","reason":"exit"}"#,
            ),
            frame(
                3,
                r#"TRACE {"op":2,"layer":"service","phase":"error","reason":"timeout","status":502}
TRACE {"op":2,"layer":"edge","phase":"return","status":503}
TRACE {"op":2,"layer":"client","phase":"return","status":503}
TRACE {"op":5,"layer":"service","phase":"error","reason":"timeout"}"#,
            ),
        ];
        let f = analyze(&steps);
        assert_eq!(f.len(), 4);
        assert_eq!(f[0]["finding"], "symptom_only");
        assert_eq!(f[1]["source"], "service");
        assert_eq!(f[1]["translated"], true);
        assert_eq!(f[1]["evidence"][3]["step"], 3);
        assert_eq!(f[2]["finding"], "incomplete");
        assert_eq!(f[3]["finding"], "conflict");
    }
}
