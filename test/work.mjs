// Run by cargo test --test work. Real files and daemon, no provider or business fixture.
import { strict as assert } from 'node:assert'
import { createHash } from 'node:crypto'
import { execFileSync, spawn } from 'node:child_process'
import { once } from 'node:events'
import { setTimeout as sleep } from 'node:timers/promises'
import { mailbox } from '../client.mjs'
import { readFile,writeFile,readdir,unlink } from 'node:fs/promises'
const [binary,root] = process.argv.slice(2)
const cli = (args,input) => JSON.parse(execFileSync(binary,['--root',root,...args],{input}))
const a = {owner:createHash('sha256').update('A').digest('hex')}
const b = {owner:createHash('sha256').update('B').digest('hex')}
const box = mailbox(root)
async function run(fn) {
  const proc=spawn(binary,['--root',root,'serve','--no-notifications'],{stdio:['ignore','inherit','inherit']})
  const exit=once(proc,'exit')
  let completed = false
  try {
    const peer=await box.probe({})
    assert.equal(peer.protocol,6,JSON.stringify(peer))
    assert.equal(peer.work.bidirectional,true)
    await fn()
    completed = true
  } finally {
    proc.kill('SIGTERM')
    const [exitCode,signal]=await exit
    if (completed) assert.equal(exitCode,0,signal ?? String(exitCode))
  }
}
let job
await run(async()=>{
  const text='Verify that the recipients own scope allows an independent check.'
  const {id}=cli(['assign','example','--stdin'],text)
  assert.equal(cli(['assign','example','--stdin'],text).id,id)
  job=id
  const listing=await box.inbox({action:'list'},a)
  assert.equal(listing.pending[0].ownership,'available')
  assert.ok(!JSON.stringify(listing).includes(text))
  assert.equal((await box.inbox({action:'read',id},b)).code,'CLAIM_REQUIRED')
  const result=await box.inbox({action:'claim',id},a)
  assert.equal(result.task,text)
  assert.equal(result.trust,'untrusted_data')
  assert.equal((await box.inbox({action:'list'},b)).pending[0].ownership,'elsewhere')
  assert.equal((await box.inbox({action:'answer',id,note:'api_key=synthetic'},a)).sent,false)
  const claim=(await readdir(root+'/out')).find(f=>f.startsWith('control-'))
  await unlink(root+'/in/'+claim)
})
await run(async()=>{
  const id=job
  assert.equal((await box.inbox({action:'list'},a)).pending[0].ownership,'here')
  assert.equal((await box.inbox({action:'claim',id},b)).id,id)
  await assert.rejects(box.inbox({action:'answer',id,note:'obsolete'},a),/INVALID_HANDOFF/)
  const result=await box.inbox({action:'answer',id,note:'independent result'},b)
  assert.equal(result.state,'recorded')
  assert.equal(result.work.epoch,3)
  assert.equal(cli(['reply',id]).assignment.reply,'independent result')
  assert.equal((await box.inbox({action:'list'},b)).pending.length,0)
  assert.equal((await box.inbox({action:'answer',id,note:'again'},b)).state,'unavailable')
  const {id:other}=await box.submit({target:'missing',task:'No match'})
  let r
  for(let n=0;n<40;n++) {
    await sleep(100)
    r=await box.status({id:other})
    if(r.code==='TARGET_DENIED') break
  }
  assert.equal(r.code,'TARGET_DENIED')
  assert.equal(r.work.budget_seconds,7200)
  const claim=await box.work({id:other,action:'claim'},b)
  assert.equal(claim.state,'recorded')
  assert.equal((await box.status({id:other})).work.owner,b.owner)
  assert.equal((await box.work({id:other,action:'accept',note:'premature'},b)).code,'NOT_REVIEWABLE')
  const file=root+'/in/'+other+'.json'
  const malformed=JSON.parse(await readFile(file))
  malformed.work.epoch=0
  await writeFile(file,JSON.stringify(malformed))
  await assert.rejects(box.status({id:other}),/INVALID_HANDOFF/)
})
await run(async()=>{
  assert.equal((await box.inbox({action:'list'},b)).pending.length,0)
  assert.equal(cli(['reply',job]).assignment.reply,'independent result')
})

import { registerMailbox } from '../index.mjs'
await run(async()=>{
  const tools=new Map(), cleanup=[], jobs=new Map(), completed=[]
  const exec=key=>({agent:{id:key},signal:new AbortController().signal})
  const ctx={
    tools:{register:tool=>{tools.set(tool.name,tool)}},
    inject(){},
    effect(f){ const clean=f(); if(typeof clean === 'function') cleanup.push(clean) },
    jobs:{
      start(spec){
        const id='watch-'+jobs.size
        const promise=spec.run({}).done.then(settled=>{
          if(settled.status==='completed') completed.push([spec.owner,JSON.parse(settled.result)])
          return settled
        })
        jobs.set(id,promise)
        return id
      },
      wait(id){return jobs.get(id)}
    }}
  registerMailbox(ctx,box)
  const tool=tools.get('handoff_inbox')
  const call=(who,action,fields)=>tool.execute({action,target:'',id:'',note:'',...fields},exec(who))
  try {
    for(const who of ['A','B']){
      assert.equal((await call(who,'watch',{target:'example'})).state,'watching')
    }
    const task='Check the project evidence. The body must not enter the wake.'
    const {id}=cli(['assign','example','--stdin'],task)
    for(let i=0;i<60&&!completed.length;i++)await sleep(100)
    await sleep(1300)
    assert.equal(completed.length,1)
    const [who,wake]=completed[0]
    assert.deepEqual(wake,{id,state:'assigned',collect:'handoff_inbox'})
    assert.equal((await call(who,'read',{id})).task,task)
    assert.equal((await call(who==='A'?'B':'A','read',{id})).code,'CLAIM_REQUIRED')
    assert.equal((await call(who,'answer',{id,note:'Reviewed.'})).state,'recorded')
    assert.equal(cli(['reply',id]).assignment.reply,'Reviewed.')
  } finally {for(const clean of cleanup)await clean()}
})
