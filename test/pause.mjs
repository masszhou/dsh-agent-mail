// Native DSH job notices, synthetic sender and synthetic Host decisions.
import assert from 'node:assert/strict'
import { setTimeout as sleep } from 'node:timers/promises'
import { ctx, llm, reload, unload } from './runtime.mjs'

const notices = []
class Receiver extends llm.LlmAdapter {
  async resolveModel(provider, model) { return { provider, id:model, name:model } }
  async *stream(options) {
    notices.push(JSON.stringify(options.messages.at(-1)))
    yield {type:'block-start',index:0,blockType:'text'}
    yield {type:'text-delta',index:0,text:'OK'}
    yield {type:'block-end',index:0,block:{type:'text',text:'OK'}}
    yield {type:'finish',reason:{kind:'stop'}}
  }
}
ctx.llm.registerAdapter(['local'],new Receiver())
const agentOptions = {provider:'local',model:'scripted'}
const owner = await ctx.agents.create({sessionId:'decision-owner',agentOptions})
let { agent } = owner
const exec = {agent,signal:AbortSignal.timeout(35000),callId:'plan-check',rootCallId:'plan-check'}
const call = (name,args) => ctx.tools.get(name).execute(args,exec)
const { plans:[plan], protocol } = await call('handoff_probe',{})
assert([4,5].includes(protocol))
const sent = await call('handoff_run',{target:plan.target,plan:plan.id})
assert(sent.id && sent.jobId)
async function collect(n,code) {
  for (let i=0; i<80 && notices.length<n; i++) await sleep(100)
  await agent.whenIdle()
  assert.equal(notices.length,n)
  assert(notices.at(-1).includes(sent.id) && notices.at(-1).includes(code))
  const receipt = await call('handoff_status',{id:sent.id,watch:false})
  assert.equal(receipt.code,code)
  assert.equal(receipt.job,sent.id)
  return receipt
}
const auth = await collect(1,'HOST_AUTH_REQUIRED')
assert(auth.jobId && auth.jobId !== sent.jobId)
const duplicate = await call('handoff_status',{id:sent.id,watch:true})
assert.equal(duplicate.jobId,auth.jobId)
// Recreate the same owner from the native job log at a crash boundary.
// Only this fixture's disposable SessionData is used.
const seed = await agent.session.readEvents()
const header = agent.session.header
await owner.dispose()
const data = await ctx.sessionData.create(header,{seed})
const resumed = await ctx.agents.createFromData(data,{mode:'restore',agentOptions})
agent = exec.agent = resumed.agent
const active = ctx.jobs.list(agent.id).filter(job => job.kind === 'agent-mail' && job.status === 'running')
assert.equal(active.length,1)
assert.notEqual(active[0].id,auth.jobId)
await sleep(1500)
assert.equal(notices.length,1)
console.log(auth.code)
const decision = await collect(2,'ROADMAP_REQUIRED')
assert(decision.jobId && decision.jobId !== auth.jobId)
await sleep(1500)
assert.equal(notices.length,2)
console.log(decision.code)
await reload()
const final = await collect(3,'HOST_VERIFIED')
assert.equal(final.evidence.plan,plan.id)
assert.equal(final.check_exit,0)
assert(!final.jobId)
await sleep(1200)
assert.equal(notices.length,3)
await unload()
await resumed.dispose()
console.log('Authentication, native restore, roadmap, reload and verification produced three wakes on one delivery')
