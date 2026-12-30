import {test} from 'node:test'
import assert from 'node:assert/strict'
import {setTimeout as delay} from 'node:timers/promises'
import {inject,progressObserver,registerMailbox} from '../index.mjs'

const id = '00000000-0000-4000-8000-000000000001'
const control = '10000000-0000-4000-8000-000000000005'
function session(t, box, options={}) {
  const agent = options.agent ?? {id:'owner'}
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

test('resume and reload catch up only this owner’s unseen progress',{timeout:5500},async t=>{
  const stamp=Date.now()-400
  const job={owner:'owner',kind:'agent-mail',startedAt:stamp,label:'Agent Mail '+id+' 0 '+(stamp+30000)}
  const first={id,seq:2,state:'accepted',code:'AWAITING_APPROVAL',
    progress:{accept:true,stages:true,interval:5,steps:0,milestones:['ACCEPTED','AWAITING_APPROVAL']}}
  const next={...first,state:'running',seq:3,code:'HOST_CLI_WORKING',
    progress:{...first.progress,steps:1,milestones:[...first.progress.milestones,'HOST_CLI_WORKING']}}
  function notice(owner='owner',at=stamp) {
    let m
    progressObserver({id:owner,steer:msg=>{m=msg}},id,at)(first,undefined,at)
    return JSON.parse(JSON.stringify(m))
  }
  const delivered=notice()
  const committed=data=>({type:'user/message',data})
  const spoofed={...delivered,source:{...delivered.source,kind:'user'}}
  const legacy={...delivered,source:{kind:'agent-mail',form:'notice',summary:'Host 已接收'}}
  async function observe({events=[],row=next,nextTurn=[],nextStep=[],hot=false}) {
    const sent=[]
    let reads=0, polls=0
    const polled=Promise.withResolvers()
    const agent={id:'owner',steer:m=>sent.push(m),inbox:{nextStep,nextTurn},session:{
      inheritedEventCount:17,
      async readEvents(offset){
        reads++
        assert.equal(offset,17)
        return [{type:'job/registered',data:job},...events]
      }
    }}
    const box={async status(){
      polls++
      polled.resolve()
      return row
    }}
    const {events:hooks}=session(t,box,{agent,records:hot?[job]:undefined})
    if(!hot) await hooks.get('agent/created')({agent,source:'resume'})
    await polled.promise
    await new Promise(resolve=>setImmediate(resolve))
    assert.equal(polls,1)
    assert.equal(reads,1)
    return sent.map(m=>m.source.summary)
  }
  const results=await Promise.all([
    observe({events:[committed(delivered)]}),
    observe({events:[committed(delivered)],hot:true}),
    observe({nextStep:[delivered],row:first}),
    observe({nextTurn:[delivered],row:first}),
    observe({events:[committed(delivered)],row:first}),
    observe({events:[committed(spoofed)]}),
    observe({events:[committed(notice('another'))]}),
    observe({events:[{type:'agent/inbox/spliced',data:{inserted:[delivered]}}]}),
    observe({events:[committed(legacy)]}),
    observe({events:[committed(notice('owner',stamp-360000))],row:first}),
  ])
  for(const ms of results.slice(0,2))assert.deepEqual(ms,['正在执行命令 · 已记录 1 条命令'])
  for(const ms of results.slice(2,5))assert.deepEqual(ms,[])
  for(const ms of results.slice(5,9))assert.match(ms[0],/Host 已接收 → 等待任务授权 → 正在执行命令/)
  assert.deepEqual(results[9],['等待任务授权'])
})

test('a live explicit handover moves progress to the new owner only',{timeout:5500},async t=>{
  const {createHash}=await import('node:crypto')
  const address=name=>createHash('sha256').update(name).digest('hex')
  const received=Promise.withResolvers()
  const old=[],fresh=[],first={id:'owner',steer:m=>old.push(m)}
  const second={id:'recipient',steer(m){fresh.push(m);received.resolve()}}
  const work={id,latest:id,epoch:1,owner:address(first.id)}
  const box={
    async status(){return {id,work:{...work},state:'running',seq:3,code:'HOST_CLI_WORKING',
      progress:{accept:true,stages:true,interval:0,steps:1,milestones:['ACCEPTED','HOST_CLI_WORKING']}}},
    async work({action},{owner}){
      assert.equal(action,'claim')
      work.epoch++
      work.owner=owner
      return {state:'recorded',work:{...work}}
    }
  }
  const {tools,jobs}=session(t,box,{agent:first})
  const call=(agent,name,args)=>tools.get(name).execute(args,{agent,signal:new AbortController().signal})
  const watching=await call(first,'handoff_status',{id,watch:true})
  assert.ok(watching.jobId)
  const result=await call(second,'handoff_work',{action:'claim',id})
  assert.ok(result.jobId)
  assert.equal((await jobs[0].done).status,'killed')
  assert.equal((await call(first,'handoff_status',{id,watch:true})).jobId,undefined)
  await received.promise
  assert.equal(old.length,0)
  assert.equal(fresh.length,1)
  assert.equal(fresh[0].source.progress.epoch,2)
  assert.equal(fresh[0].source.progress.owner,address(second.id))
})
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

// Opt in with the same built checkout as test/registry.mjs. DSH supplies its
// real queue, job registry and JSONL log. No account, external model or Cell.
if(process.env.DSH_CHECKOUT) test('DSH resumes a persisted progress observer after teardown',{timeout:15000},async t=>{
  const {mkdtemp,rm}=await import('node:fs/promises')
  const {tmpdir}=await import('node:os')
  const {resolve}=await import('node:path')
  const {pathToFileURL}=await import('node:url')
  const lib=path=>import(pathToFileURL(resolve(process.env.DSH_CHECKOUT,'packages',path,'lib/index.js')).href)
  const dep=name=>lib('core/tools/node_modules/@deepseek-ai/'+name)
  const {Context}=await dep('cordis')
  const {mountAgentLoopTestDependencies,mountAgentLoopTestHarness}=await dep('dsh-agent-loop-testkit')
  const {LlmAdapter,boundContextSummary}=await dep('dsh-llm')
  const {default:Jobs}=await lib('jobs/jobs-local')
  const toolJobs=await lib('jobs/tool-jobs')
  const store=await lib('session/session-persistence-jsonl')
  const root=await mkdtemp(tmpdir()+'/mail-observers-')
  t.after(()=>rm(root,{recursive:true,force:true}))
  const sessionId='progress-owner'
  const agentOptions={provider:'fixture',model:'fixture'}
  class Sink extends LlmAdapter {
    async resolveModel(provider,model){return {provider,id:model,name:model}}
    async *stream(){
      yield {type:'block-start',index:0,blockType:'text'}
      yield {type:'text-delta',index:0,text:'OK'}
      yield {type:'block-end',index:0,block:{type:'text',text:'OK'}}
      yield {type:'usage',usage:{inputTokens:1,outputTokens:1}}
      yield {type:'finish',reason:{kind:'stop'}}
    }
  }
  const milestones=['ACCEPTED','AWAITING_APPROVAL']
  async function run(resume){
    const ctx=new Context()
    try {
      await mountAgentLoopTestDependencies(ctx)
      await ctx.plugin(store,{root,compression:'none'})
      await ctx.plugin(Jobs)
      await ctx.plugin(toolJobs)
      await mountAgentLoopTestHarness(ctx)
      ctx.llm.registerAdapter(['fixture'],new Sink())
      const box={async status(){
        return {id,state:resume?'running':'accepted',code:milestones.at(-1),seq:milestones.length,
          progress:{accept:true,stages:true,interval:0,steps:0,milestones:[...milestones]}}
      }}
      await ctx.plugin(Object.assign(inner=>registerMailbox(inner,box),{inject}))
      const handled=Promise.withResolvers()
      ctx.on('agent/status',({agent,status})=>{
        if(agent.id===sessionId && status==='idle') handled.resolve()
      })
      const handle=resume?await ctx.agents.resume({resumeSessionId:sessionId,agentOptions})
        :await ctx.agents.create({sessionId,agentOptions})
      const {agent}=handle
      if(!resume){
        const status=ctx.tools.get('handoff_status',agent)
        const row=await status.execute({id,watch:true},{agent,signal:new AbortController().signal})
        assert.ok(row.jobId)
      }
      assert.equal(ctx.jobs.list(agent.id).filter(r=>r.status==='running').length,1)
      await handled.promise
      const log=await agent.session.readEvents()
      const messages=log.filter(e=>e.type==='user/message'&&e.data.source.kind==='agent-mail').map(e=>e.data)
      assert.equal(messages.length,resume?2:1)
      for(const m of messages){
        assert.equal(boundContextSummary(m.source.summary),m.source.summary)
        assert.ok(log.some(e=>e.type==='agent/inbox/spliced'&&e.data.inserted.some(x=>x.id===m.id)))
      }
      assert.equal(messages.at(-1).source.summary,resume?'正在执行命令':'Host 已接收 → 等待任务授权')
      await handle.dispose()
    } finally {await ctx.fiber.dispose()}
  }
  await run(false)
  milestones.push('HOST_CLI_WORKING')
  await run(true)
})
