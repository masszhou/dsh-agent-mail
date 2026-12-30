use agent_mail::*;
fn main() {
    unsafe {
        libc::umask(0o077);
    }
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.first().and_then(|v| v.to_str()) {
        Some("__host-cli") => std::process::exit(vault::cli()),
        Some("__host-keychain") => std::process::exit(vault::keychain_cli()),
        Some("--version" | "-V" | "version") => {
            println!("agent-mail {}", env!("CARGO_PKG_VERSION"))
        }
        _ => {
            if let Err(error) = dispatch(args) {
                let msg = error.to_string();
                let code = if msg.len() <= 72
                    && msg
                        .bytes()
                        .all(|c| c.is_ascii_uppercase() || c == b'_' || c.is_ascii_digit())
                {
                    msg.as_str()
                } else {
                    "HOST_COMMAND_FAILED"
                };
                eprintln!("{code}");
                if let Some(hint) = desktop::explain(code) {
                    eprintln!("{hint}");
                }
                std::process::exit(1)
            }
        }
    }
}
fn dispatch(args: Vec<std::ffi::OsString>) -> anyhow::Result<()> {
    use anyhow::{bail, ensure, Context};
    use serde_json::json;
    let mut args: Vec<String> = args
        .into_iter()
        .map(|x| {
            x.into_string()
                .map_err(|_| anyhow::anyhow!("INVALID_ARGUMENT"))
        })
        .collect::<anyhow::Result<_>>()?;
    let root = if args.first().is_some_and(|s| s == "--root") {
        let r = std::path::absolute(args.get(1).context("ROOT_REQUIRED")?)?;
        args.drain(..2);
        r
    } else {
        desktop::default_root()
    };
    let root = if root.try_exists()? {
        ensure!(!root.is_symlink(), "ROOT_LINK");
        root.canonicalize()?
    } else {
        root
    };
    let cmd = args.first().map(String::as_str).unwrap_or("--help");
    let rest = args.get(1..).unwrap_or_default();
    let arg = |i: usize| rest.get(i).map(String::as_str).context("MISSING_ARGUMENT");
    match cmd{
  "--version"|"-V"|"version"=>println!("agent-mail {}",env!("CARGO_PKG_VERSION")),
  "--help"|"-h"|"help"=>println!("agent-mail [--root DIR] COMMAND\n\n  install | upgrade | rollback | update | check\n  start | status [ID] [--watch] | stop | doctor | decide\n  init | serve [--also DIR] [--no-notifications]\n  grants | grant NAME | ungrant TARGET ID\n  plans | authorize MANIFEST | advance MANIFEST PREDECESSOR | revoke TARGET ID\n  diagnose [ID | --self-test] [--step N | --op N] [--json] | export | cancel ID | reconcile-stopped ID\n  resolve ID SEQ [--decision-stdin] | work [ID]\n  assign TARGET --stdin | reply ID\n  stage-tool TARGET ALIAS EXECUTABLE"),
  "bridge"|"stage-tool"|"install"|"upgrade"|"rollback"|"start"|"stop"|"check"|"decide"|"doctor"|"update"|"status"=>return desktop::run(&root,&args),
  "serve"=>return scheduler::serve(&root,rest),
  "plans"|"authorize"|"advance"|"revoke"=>return plans::cli(&root,&args),
  "reconcile-stopped" if rest.len()==1=>{
   let id=arg(0)?;ensure!(uid(id),"INVALID_ID");
   let host=mail::Host::open(&root,std::sync::Arc::default(),true)?;
   ensure!(db::exists(&host.db,"SELECT 1 FROM jobs WHERE id=? AND state='unknown'",[id])?,"NOT_UNKNOWN");
   if !plans::reconcile(&host,id)?{host.change(id,"cancelled","RECONCILED","none",None)?;}
   println!("Reconciliation recorded. Verify final status and cleanup independently.");
  },
  "assign" if rest.len()==2&&arg(1)?=="--stdin"=>{
   use std::io::Read;let mut text=String::new();std::io::stdin().take(1702).read_to_string(&mut text)?;
   let db=db::connect(&root)?;let id=workflow::assign(&db,arg(0)?,text.trim_end_matches('\n'))?;
   workflow::publish_requests(&root,&db)?;
   println!("{}",json!({"id":id,"next":"cell"}));
  },
  "reply" if rest.len()==1=>{
   ensure!(uid(arg(0)?),"INVALID_ID");let r=db::one(&db::read(&root)?,"SELECT id,issued,settled,reply FROM host_messages WHERE id=? AND id=job",[arg(0)?])?.context("ASSIGNMENT_NOT_FOUND")?;
   println!("{}",json!({"assignment":r,"trust":"untrusted_data"}));
  },
  "init" if rest.is_empty()=>{
   init(&root)?;
   ensure!(!["route.json","private/store.json","private/mail-v2.sqlite"].iter().any(|n|root.join(n).symlink_metadata().is_ok()),"ALREADY_INITIALIZED");
   let path=std::env::var_os("PATH").context("PATH")?;
   let binary=std::env::split_paths(&path).map(|p|p.join("codex")).find(|p|p.is_absolute()&&p.is_file()).context("CODEX_NOT_FOUND")?;
   write_json(&root.join("route.json"),&json!({"targets":{"host-codex":{"handler":"text-only"}},"binary":binary,"hourly_limit":12}))?;
  },
  "grants" if rest.is_empty()=>{
   for r in grants::records(&root,&route(&root)?)?.as_object().context("BAD_GRANTS")?.values(){println!("{}",grants::public(r));}
  },
  "grant" if rest.len()==1=>println!("{}",grants::issue(&root,&route(&root)?,arg(0)?)?),
  "ungrant" if rest.len()==2=>{grants::revoke(&root,arg(0)?,arg(1)?)?;println!("Standing grant revoked.")},
  "resolve" if rest.len()==2||rest.len()==3=>{
   let mut choice=String::new();
   if rest.len()==3{
    ensure!(arg(2)?=="--decision-stdin","INVALID_CHOICE");use std::io::Read;std::io::stdin().take(514).read_to_string(&mut choice)?;
    ensure!(choice.len()<=513,"CHOICE_TOO_LONG");
   }
   workflow::resolve(&db::connect(&root)?,arg(0)?,arg(1)?.parse()?,if rest.len()==3{Some(choice.trim_end_matches('\n'))}else{None})?;
   println!("Decision recorded. Verify final status.");
  },
  "cancel" if rest.len()==1=>{
   let id=arg(0)?;ensure!(uid(id),"INVALID_ID");let db=db::connect(&root)?;
   ensure!(db.execute("INSERT OR IGNORE INTO cancel SELECT id FROM jobs WHERE id=? AND (state IN ('accepted','dispatching','running','needs_decision') OR code IN ('CELL_INPUT_REQUIRED','CELL_CHECK_REQUIRED'))",[id])?==1,"NOT_CANCELLABLE");println!("Cancellation requested. Verify final status.");
  },
  "work" if rest.len()<=1=>{
   let id=rest.first().map(String::as_str).unwrap_or("");ensure!(id.is_empty()||uid(id),"INVALID_ID");let db=db::read(&root)?;
   for row in db::rows(&db,"SELECT id,target,status,spent,budget,recovery,latest,updated,epoch FROM work_items WHERE ?1='' OR id=?1 ORDER BY updated DESC",[id])?{println!("{row}");}
  },
  "export" if rest.is_empty()=>{
   let db=db::read(&root)?;
   for r in db::rows(&db,"SELECT id,state,code,actor,seq,updated FROM jobs WHERE state NOT IN ('completed','expired','cancelled','rejected') ORDER BY rowid",[])?{println!("{r}")}
  },
  "diagnose" if rest.iter().any(|arg|arg=="--self-test")=>{
   ensure!(rest.iter().all(|arg|matches!(arg.as_str(),"--self-test"|"--json")),"INVALID_OPTION");
   println!("{}",serde_json::to_string_pretty(&runtime::self_test()?)?);
  },
  "diagnose"=>{
   let mut id=None;let mut step=None;let mut op=None;
   let mut it=rest.iter();while let Some(v)=it.next(){
    match v.as_str(){
     "--json"=>{},"--step"=>step=Some(it.next().context("STEP_REQUIRED")?.parse::<usize>()?),
     "--op"=>op=Some(it.next().context("OP_REQUIRED")?.parse::<usize>()?),
     s if !s.starts_with('-')&&id.is_none()=>id=Some(s),_=>bail!("INVALID_OPTION")
    }
   }
   ensure!(step.is_none()||op.is_none(),"INVALID_OPTION");
   let db=db::read(&root)?;let mut report=runtime::inspect(&db,id)?;
   if db::exists(&db,"SELECT 1 FROM sqlite_master WHERE name='phase_faults'",[])?{
    if let Some(job)=report["job"].as_str(){report["faults"]=db::rows(&db,"SELECT seq,phase,reason,stamp FROM phase_faults WHERE job=? ORDER BY seq",[job])?.into();}
   }
   if let Some(job)=report["job"].as_str(){
    let attempt=runtime::attempt(&db,job)?;
    let work=if db::exists(&db,"SELECT 1 FROM sqlite_master WHERE name='work_jobs'",[])?{workflow::metadata(&db,job)?}else{None};
    report["execution_record"]=attempt;
    if let Some(w)=work{report["work"]=w;}
   }
   if let Some(n)=step.or(op){
    report=if step.is_some(){report["steps"].get(n.checked_sub(1).context("INVALID_INDEX")?).context("INDEX_NOT_FOUND")?.clone()}
     else{let ops:Vec<_>=report["operations"].as_array().context("MISSING_OPERATIONS")?.iter().filter(|v|v["op"]==n).cloned().collect();ensure!(!ops.is_empty(),"OP_NOT_FOUND");json!(ops)};
   }
   println!("{}",serde_json::to_string_pretty(&report)?);
  },
  _=>bail!("UNKNOWN_COMMAND")
 }
    Ok(())
}
