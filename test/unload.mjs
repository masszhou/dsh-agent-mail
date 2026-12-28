// Unloading the plugin must detach its own watchers without waking the user.
import assert from 'node:assert/strict'
import { setTimeout as sleep } from 'node:timers/promises'
import { ctx, llm, unload } from './runtime.mjs'

let calls = 0
class Model extends llm.LlmAdapter {
  async resolveModel(provider, model) { return { provider, id:model, name:model } }
  async *stream() {
    calls++
    yield {type:'finish',reason:{kind:'stop'}}
  }
}
ctx.llm.registerAdapter(['local'],new Model())
const agent = await ctx.agentLoop.create('unload-test',{provider:'local',model:'scripted'})
const settled = []
ctx.jobs.events.subscribe({owner:agent.id}, event => {
  if (event.type === 'settled') settled.push([event.job.id,event.job.status,event.awaited])
})
const submit = ctx.tools.get('handoff_submit')
const tasks = await Promise.all(['one','two'].map(task => submit.execute(
  {target:'example',task}, {signal:AbortSignal.timeout(6000),agent,callId:task,rootCallId:task})))
assert(tasks.every(task => task.jobId))
await unload()
await sleep(1300)
console.log('unload', {settled:settled.length, calls})
assert.equal(settled.length,tasks.length)
assert.equal(calls,0)
for (const task of tasks) {
  assert.deepEqual(settled.find(item => item[0]===task.jobId), [task.jobId,'killed',true])
}
