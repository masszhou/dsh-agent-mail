// Exercise DSH's real job wake-up against a deliberately offline peer.
// The scripted model performs no inference. Keep every input synthetic.
import assert from 'node:assert/strict'
import { ctx, llm, unload } from './runtime.mjs'

const expected = process.argv[2]
assert(['unconfirmed','completed'].includes(expected))
let step = 0, submitted, final
const started = performance.now()
const timeout = setTimeout(() => { console.error('TIMEOUT', step); process.exit(1) }, 3760000)
const elapsed = () => Math.round((performance.now() - started)/1000)
class Script extends llm.LlmAdapter {
  async resolveModel(provider, model) { return { provider, id: model, name: model } }
  async *stream(options) {
    step++
    const call = (name, args) => ({ type:'tool-call', id:'step-' + step, name, arguments:JSON.stringify(args) })
    const last = () => JSON.parse(options.messages.findLast(m => m.role === 'tool').content[0].text)
    let block = { type:'text', text:'Wait for receipt.' }
    if (step === 1) block = call('handoff_submit', {target:'example',task:'Return the supplied text',context:['sample']})
    else if (step === 2) {
      submitted = last()
      assert(submitted.jobId && submitted.id)
      assert.equal(submitted.state, 'submitted')
      console.log('watching', elapsed())
    } else if (step === 3) {
      assert(!JSON.stringify(options.messages.at(-1)).includes('"result":"sample"'))
      console.log('wake', elapsed())
      block = call('handoff_status', {id:submitted.id})
    } else {
      assert.equal(step,4)
      final = last()
      assert.equal(final.id, submitted.id)
      assert.equal(final.state, expected)
      if (expected === 'unconfirmed') assert.equal(final.code, 'NO_RECEIPT_AT_EXPIRY')
      else assert.equal(final.result,'sample')
      console.log('status',final.state,final.code,elapsed())
      block.text = final.state
    }
    yield {type:'block-start',index:0,blockType:block.type}
    yield block.name ? {type:'tool-call-delta',index:0,id:block.id,name:block.name,argumentsDelta:block.arguments}
      : {type:'text-delta',index:0,text:block.text}
    yield {type:'block-end',index:0,block}
    yield {type:'finish',reason:{kind:block.name?'tool-calls':'stop'}}
  }
}
ctx.llm.registerAdapter(['local'], new Script())
const agent = await ctx.agentLoop.create('offline-test', { provider:'local', model:'scripted' })
await new Promise((resolve,reject) => {
  ctx.on('agent/status', e => {
    if (e.agent !== agent || e.status !== 'idle' || step === 2 && submitted?.jobId) return
    if (final) return resolve()
    reject(new Error('Stopped at step ' + step))
  })
  agent.followup(llm.createUserMessage({content:[{type:'text',text:'Send one synthetic task.'}],source:{kind:'user'}}))
})
assert.equal(step,4)
await unload()
clearTimeout(timeout)
