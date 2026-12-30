import {test} from 'node:test'
import assert from 'node:assert/strict'
import {setTimeout as delay} from 'node:timers/promises'
import {registerMailbox} from '../index.mjs'

const id = '00000000-0000-4000-8000-000000000001'
const control = '10000000-0000-4000-8000-000000000005'
function session(t, box, options={}) {
  const agent = {id:'owner'}
  const tools = new Map(), cleanups = [], jobs = [], events = new Map()
  const ctx={
    tools:{
      register(tool){tools.set(tool.name,tool)},
      get(name){return options.root ? options.root(name,tools) : tools.get(name)}
    },
    get(key){return key==='systemPrompt' ? options.prompt : undefined},
    inject(deps,activate){activate(ctx)},
    on(event, handler){events.set(event, handler)},
    agents:{list:()=>options.records?[agent]:[], get:k=>agent.id===k ? agent:undefined},
    effect(f){ const clean=f(); if(typeof clean === 'function') cleanups.push(clean) },
    jobs:{
      list:()=>options.records,
      start(spec){
        jobs.push(spec.run({}))
        return String(jobs.length)
      },
      wait(key){return jobs[Number(key)-1].done}
    }
  }
  registerMailbox(ctx,box)
  t.after(async()=>{for(const cleanup of cleanups)await cleanup()})
  return {agent,tools,jobs,events}
}
for(const mode of ['unconfirmed','unconfigured','post_send_io']) {
  test('inbox watch stops on '+mode+' without issuing a second control',{timeout:5500}, async t=>{
    let list=0, received=0
    const box={
      async inbox({action},{signal}){
        if(action==='list'){
          if(list++===0)return {state:'inbox',pending:[]}
          signal.throwIfAborted()
          if(mode==='unconfigured')return {state:'unconfigured',code:'INBOX_MISSING'}
          return {state:'inbox',pending:[{id,ownership:'available'}]}
        }
        assert.equal(action,'receive')
        received++
        if(mode==='post_send_io')throw Object.assign(new Error('private data'),{code:'EIO'})
        return {state:'unconfirmed',control,task:'must be omitted'}
      }
    }
    const {agent,tools,jobs}=session(t,box)
    const caller=new AbortController()
    const result=await tools.get('handoff_inbox').execute({action:'watch',target:'example'},{agent,signal:caller.signal})
    assert.equal(result.state,'watching')
    if(mode==='unconfigured')caller.abort()
    const settled=await Promise.race([jobs[0].done,delay(2400,null,{ref:false})])
    assert.equal(received,mode==='unconfigured'?0:1)
    assert.equal(settled?.status,'completed')
    const wake=JSON.parse(settled.result)
    assert.equal(wake.collect,'handoff_inbox')
    assert.equal(wake.state,mode==='unconfigured'?'unconfigured':'unconfirmed')
    if(mode==='unconfirmed')assert.equal(wake.control,control)
    assert.doesNotMatch(settled.result,/private data|must be omitted/)
  })
}

for (const view of ['restricted','inbox','status','both','shadow','retired','native-inbox']) {
  test('restore only visible observers through '+view+' registry',async t=>{
    const stamp=Date.now()
    const records=[id,'inbox-review'].map(tag=>({owner:'owner',kind:'agent-mail',
      startedAt:stamp,label:'Agent Mail '+tag+' 0 '+(stamp+30000)}))
    let registry, reads=0, assemblies=0
    const {events,jobs,agent}=session(t,{},{
      root(name,tools){
        registry=tools
        if(view==='native-inbox') return name==='handoff_inbox'?tools.get(name):undefined
        return name==='run_code'?{name}:undefined
      },
      prompt:{async assemble(info){
        assert.deepEqual(Object.keys(info),['scope'])
        assert.equal(info.scope,agent)
        assemblies++
        const sections=['status','inbox'].filter(k=>['both','retired','shadow',k].includes(view))
          .map(k=>'handoff_'+k).map(name=>({name:'tool:'+name,retire:view==='retired',
            text:view==='shadow'?'shadow':registry.get(name).guidance.text}))
        return {sections}
      }}
    })
    agent.session={async readEvents(){reads++;return records.map(data=>({type:'job/registered',data}))}}
    await events.get('agent/created')({agent,source:'resume'})
    const count=view==='both'?2:['inbox','status','native-inbox'].includes(view)?1:0
    assert.equal(jobs.length,count)
    assert.equal(reads,count?1:0)
    assert.equal(assemblies,view==='native-inbox'?0:1)
  })
}

test('unowned legacy result calls for a claim and never sends an invalid control',async t=>{
  const {mkdtemp,mkdir,writeFile,rm,readdir}=await import('node:fs/promises')
  const {tmpdir}=await import('node:os')
  const {mailbox}=await import('../client.mjs')
  const dir=await mkdtemp(tmpdir()+'/mail-legacy-')
  t.after(()=>rm(dir,{recursive:true,force:true}))
  await mkdir(dir+'/in')
  await mkdir(dir+'/out')
  const box=mailbox(dir)
  const updated_at='2026-01-01T10:00:00Z'
  const work={id,latest:id,epoch:1,owner:'cell',status:'review',budget_seconds:7200,remaining_seconds:7180,recovery:'none',updated_at}
  const row={v:2,id,job:id,seq:3,state:'completed',code:'ANSWER',mode:'text-only',next:'none',updated_at,result:'OK',work}
  const review=()=>box.work({id,action:'accept',note:'Checked the output.'},{owner:'a'.repeat(64)})
  await writeFile(dir+'/in/'+id+'.json',JSON.stringify(row))
  assert.equal((await review()).code,'CLAIM_REQUIRED')
  work.owner='b'.repeat(64);work.epoch++
  await writeFile(dir+'/in/'+id+'.json',JSON.stringify(row))
  assert.equal((await review()).code,'STALE_OWNER')
  assert.deepEqual(await readdir(dir+'/out'),[])
})
