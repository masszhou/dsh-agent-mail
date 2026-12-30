use super::{mail, native, support::*};
use anyhow::{ensure, Result};
use mail::{db, mail::Host};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;

pub fn project(root: &Path) -> Result<(Value, String)> {
    mail::init(root)?;
    let dir = root.join("private/projects/sample");
    mail::mkdir(&dir)?;
    let mut values = (1..100).collect::<Vec<i32>>();
    rand::seq::SliceRandom::shuffle(values.as_mut_slice(), &mut rand::thread_rng());
    let readings = values[..8]
        .iter()
        .map(|n| format!("{n}\n"))
        .collect::<String>();
    mail::put(&dir.join("readings.txt"), readings.as_bytes())?;
    let grant = native::setup(
        root,
        &json!({"target":"worker","project":"sample","scope":"deliver","runtime":"macos","brief":"Use the local sample only."}),
    )?;
    Ok((grant, readings))
}

pub fn audit(h: &Host, grant: &Value, readings: &str) -> Result<()> {
    let id = mail::string(grant, "id")?;
    let mut values = readings
        .lines()
        .map(str::parse::<i32>)
        .collect::<Result<Vec<_>, _>>()?;
    let sum = values.iter().sum::<i32>().to_string();
    let snapshot = mail::digest(&json!({"readings.txt":mail::sha(readings)}));
    let runs = db::rows(
        &h.db,
        "SELECT a.*,j.code,j.request FROM agent_runs a JOIN jobs j ON a.job=j.id ORDER BY j.rowid",
        [],
    )?;
    ensure!(runs.len() == 3 && count(h, "SELECT count(*) FROM deliveries")? == 3);
    ensure!(count(h, "SELECT count(*) FROM plan_runs")? == 0);
    let initial = mail::string(&runs[0], "job")?;
    let mut direction = String::new();
    for (n, item) in runs.iter().enumerate() {
        let job = mail::string(item, "job")?;
        let req = mail::decode(mail::string(item, "request")?.as_bytes())?;
        assert!(req.get("previous").is_none());
        assert_eq!(item["grant_id"], id);
        assert_eq!(item["snapshot"], snapshot);
        assert_eq!(item["calls"], [0, 1, 1][n]);
        assert_eq!(
            item["code"],
            ["CELL_RESPONDED", "AGENT_EXECUTED", "AGENT_DELIVERED"][n]
        );
        match n {
            0 => {
                assert_eq!(req["task"], format!("delegate:{id}:inspect"));
                let seq = db::rows(
                    &h.db,
                    "SELECT code FROM events WHERE job=? ORDER BY rowid DESC LIMIT 2",
                    [job],
                )?;
                assert_eq!(seq[0]["code"], "CELL_RESPONDED");
                assert_eq!(seq[1]["code"], "CELL_INPUT_REQUIRED");
            }
            1 => {
                assert_eq!(req["task"], format!("respond:{id}:{initial}"));
                assert_eq!(item["parent"], initial);
                assert_eq!(req["context"], json!([sum]));
            }
            _ => {
                assert!(item["parent"].is_null());
                assert_eq!(req["task"], format!("delegate:{id}:deliver"));
                assert!(matches!(
                    req["context"][1].as_str(),
                    Some("ascending" | "descending")
                ));
                direction = req["context"][1].as_str().unwrap().to_string();
            }
        }
        let steps = db::rows(
            &h.db,
            "SELECT * FROM agent_checks WHERE job=? ORDER BY seq",
            [job],
        )?;
        ensure!(steps.len() == usize::from(n != 0));
        let trace = steps
            .iter()
            .map(|s| {
                json!([
                    s["action"],
                    s["program_digest"],
                    s["exit"],
                    s["output_digest"],
                    s["verified"] == 1
                ])
            })
            .collect::<Vec<_>>();
        assert_eq!(mail::digest(&json!(trace)), item["trace"]);
        assert!(steps.iter().all(|s| s["exit"] == 0 && s["verified"] == 1));
    }
    let dir = h.root.join("private/deliveries");
    assert_eq!(fs::read_dir(&dir)?.count(), 1);
    let saved = fs::read_to_string(dir.join(mail::string(&runs[2], "job")?).join("ranking.txt"))?;
    values.sort_unstable();
    if direction == "descending" {
        values.reverse()
    }
    assert_eq!(
        saved,
        values.iter().map(|n| format!("{n}\n")).collect::<String>()
    );
    assert_eq!(
        runs[2]["artifact"],
        mail::digest(&json!({"ranking.txt":mail::sha(saved)}))
    );
    integrity(h)
}
#[test]
fn separate_goals_one_standing_grant_answer_and_deliver() -> Result<()> {
    native::isolated(separate_goals_one_standing_grant_answer_and_deliver_fixture)
}
fn separate_goals_one_standing_grant_answer_and_deliver_fixture() -> Result<()> {
    let t = mail::scratch()?;
    let root = t.path();
    let (grant, readings) = project(root)?;
    let id = mail::string(&grant, "id")?;
    let total = readings
        .lines()
        .map(str::parse::<i32>)
        .collect::<Result<Vec<_>, _>>()?
        .iter()
        .sum::<i32>()
        .to_string();
    let mut parent = String::new();
    for n in 0..3 {
        let h = open(root)?;
        let mut r = request("worker");
        let (task, ctx) = match n {
            0 => (format!("delegate:{id}:inspect"), json!(["Check the sum"])),
            1 => (format!("respond:{id}:{parent}"), json!([total])),
            _ => (
                format!("delegate:{id}:deliver"),
                json!(["Save the readings in descending order", "descending"]),
            ),
        };
        r["task"] = json!(task);
        r["context"] = ctx;
        parent = mail::string(&r, "id")?.to_owned();
        send(root, &r)?;
        h.tick()?;
        let row = get(root, &parent)?;
        assert_eq!(
            row["code"],
            ["CELL_INPUT_REQUIRED", "AGENT_EXECUTED", "AGENT_DELIVERED"][n],
            "{row}"
        );
        if n < 2 {
            assert!(!root.join("private/deliveries").exists())
        } else {
            audit(&h, &grant, &readings)?;
        }
    }
    Ok(())
}
