// Unloading the plugin must detach its own watchers without waking the user.
import assert from 'node:assert/strict'
import { setTimeout as sleep } from 'node:timers/promises'
import { ctx, llm, unload, reload } from './runtime.mjs'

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
const unrelated = await ctx.agentLoop.create('other-owner',{provider:'local',model:'scripted'})
const settled = []
ctx.jobs.events.subscribe({owner:agent.id}, event => {
  if (event.type === 'settled') settled.push([event.job.id,event.job.status,event.awaited])
})
const submit = ctx.tools.get('handoff_submit')
const tasks = await Promise.all(['one','two'].map(task => submit.execute(
  {target:'example',task}, {signal:AbortSignal.timeout(6000),agent,callId:task,rootCallId:task})))
assert(tasks.every(task => task.jobId))
await reload()
await sleep(1300)
console.log('unload', {settled:settled.length, calls})
assert.equal(settled.length,tasks.length)
assert.equal(calls,0)
for (const task of tasks) {
  assert.deepEqual(settled.find(item => item[0]===task.jobId), [task.jobId,'killed',true])
}
const live = owner => ctx.jobs.list(owner.id).filter(job => job.kind === 'agent-mail' && job.status === 'running')
assert.equal(live(agent).length,2)
assert.equal(live(unrelated).length,0)
const cancelled = live(agent)[0]
ctx.jobs.kill(cancelled.id, agent.id)
await ctx.jobs.wait(cancelled.id, 1000, agent.id)
await reload()
assert.equal(live(agent).length,1)
assert.notEqual(live(agent)[0].label,cancelled.label)
assert.equal(live(unrelated).length,0)
await unload()
assert.equal(live(agent).length,0)
console.log('Recovered only detached observers for the original owner')
