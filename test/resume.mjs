import assert from 'node:assert/strict'
import { setTimeout as sleep } from 'node:timers/promises'
import { ctx, llm, unload } from './runtime.mjs'

const stage = process.argv[2]
let calls = 0
class Model extends llm.LlmAdapter {
  async resolveModel(provider, model) { return { provider, id:model, name:model } }
  async *stream() {
    calls++
    yield {type:'block-start',index:0,blockType:'text'}
    yield {type:'text-delta',index:0,text:'OK'}
    yield {type:'block-end',index:0,block:{type:'text',text:'OK'}}
    yield {type:'finish',reason:{kind:'stop'}}
  }
}
ctx.llm.registerAdapter(['local'],new Model())
const agent = await ctx.agentLoop.create('resume-' + stage,{provider:'local',model:'scripted'})
const exec = {signal:AbortSignal.timeout(18000), agent,callId:'demo',rootCallId:'demo'}
const status = args => ctx.tools.get('handoff_status').execute(args,exec)
if (stage === 'send') {
  const request = await ctx.tools.get('handoff_submit').execute({target:'example',task:'Only once'},exec)
  assert(request.jobId)
  await unload()
  assert.equal(calls,0)
} else {
  const id = process.argv[3]
  const plain = await status({id})
  assert.equal(plain.state,'submitted')
  assert(!plain.jobId)
  const missing = await status({id:'00000000-0000-4000-8000-000000000001',watch:true})
  assert.equal(missing.state,'not_found')
  assert(!missing.jobId)
  await assert.rejects(status({id,watch:'true'}))
  await assert.rejects(status({id,watch:true,approve:true}))
  const [a,b] = await Promise.all([status({id,watch:true}),status({id,watch:true})])
  assert(a.jobId)
  assert.equal(a.jobId,b.jobId)
  console.log('attached')
  for (let i=0; i<120 && !calls; i++) await sleep(100)
  assert.equal(calls,1)
  const final = await status({id,watch:true})
  assert.equal(final.state,'completed')
  assert.equal(final.result,'once')
  assert(!final.jobId)
  await sleep(1200)
  assert.equal(calls,1)
  await unload()
  console.log('collected after restart, one wake')
}
