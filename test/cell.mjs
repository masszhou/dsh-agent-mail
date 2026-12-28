// Run in a disposable DSH image. Real agent loop and jobs, model supplied over stdin.
import { createInterface } from 'node:readline'
import assert from 'node:assert/strict'
import { writeFile } from 'node:fs/promises'
import * as mail from '../index.mjs'
const load = path => import('/opt/dsh/' + path + '/lib/index.js')
const { Context } = await load('vendor/cordis')
const ctx = new Context()
const llm = await load('packages/llm/llm')
for (const path of ['llm/llm', 'core/session-store', 'session/session-data-persisted', 'session/session-projection',
  'core/system-prompt', 'core/tools', 'core/tool-registry-native', 'core/agent', 'core/agent-loop',
  'jobs/jobs-local', 'jobs/tool-jobs']) {
  const mod = await load('packages/' + path)
  await ctx.plugin(mod.default ?? mod, {})
}
const fiber = await ctx.plugin(mail)
assert(ctx.tools.get('handoff_submit'))
await assert.rejects(writeFile('/run/agent-mail/in/forged', 'x'), e => e.code === 'EROFS' || e.code === 'EACCES')
const question = process.argv[2]
const input = createInterface({ input: process.stdin })
const decisions = input[Symbol.asyncIterator]()
let reply
let step = 0, submitted, final
const timeout = setTimeout(() => { console.error('TIMEOUT', step); process.exit(1) }, 360000)
class Driver extends llm.LlmAdapter {
  async resolveModel(provider, model) { return { provider, id: model, name: model } }
  async *stream(options) {
    step++
    const call = (name, args) => ({ type: 'tool-call', id: 'tool-' + step, name, arguments: JSON.stringify(args) })
    const last = () => {
      const msg = options.messages.findLast(m => m.role === 'tool')
      return JSON.parse(msg.content[0].text)
    }
    if (step === 2) {
      submitted = last()
      console.log('submit', submitted.id, submitted.created_at, Boolean(submitted.jobId))
      assert(submitted.jobId)
    }
    if (step === 4) {
      final = last()
      console.log('status', JSON.stringify(final))
    }
    assert(step <= 4)
    const tools = ctx.tools.getAll().filter(t => t.name.startsWith('handoff_'))
      .map(({name, description, parameters}) => ({name, description, parameters}))
    const messages = options.messages.filter(m => ['user','tool','assistant'].includes(m.role)).map(m => ({
      role: m.role, content: m.content.map(b => b.type === 'text' ? b.text : b.name),
    }))
    console.log('MODEL ' + JSON.stringify({tools, messages}))
    const {action, id, target, task, context, text} = JSON.parse((await decisions.next()).value)
    let block = { type: 'text', text }
    if (action === 'handoff_submit') {
      assert.equal(step, 1)
      assert.equal(target, 'host-codex')
      block = call(action, {target, task, context})
    } else if (action === 'handoff_status') {
      assert.equal(step, 3)
      assert.equal(id, submitted.id)
      block = call(action, {id})
    } else if (step === 4) reply = text
    yield { type: 'block-start', index: 0, blockType: block.type }
    yield block.name ? { type: 'tool-call-delta', index: 0, id: block.id, name: block.name, argumentsDelta: block.arguments }
      : { type: 'text-delta', index: 0, text: block.text }
    yield { type: 'block-end', index: 0, block }
    yield { type: 'finish', reason: { kind: block.name ? 'tool-calls' : 'stop' } }
  }
}
ctx.llm.registerAdapter(['local'], new Driver())
const agent = await ctx.agentLoop.create('mail-smoke', { provider: 'local', model: 'driver' })
await new Promise((resolve, reject) => {
  ctx.on('agent/status', e => {
    if (e.agent !== agent || e.status !== 'idle') return
    if (step === 2 && submitted?.jobId) return
    if (final) return resolve()
    const events = agent.session.snapshotEvents()
    console.error(events.slice(-8).map(e => e.type), events.filter(e => e.type === 'tool/result').map(e => e.data.message.content[0]?.text?.slice(0,200)))
    reject(new Error('Agent stopped at ' + step))
  })
  agent.followup(llm.createUserMessage({ content: [{ type: 'text', text: question }], source: { kind: 'user' } }))
})
assert.equal(final.id, submitted.id)
assert.equal(final.state, 'completed')
assert.match(final.result, /10:15.*10:45/s)
assert.match(reply, /10:15.*10:45/s)
console.log('DSH answer', reply)
input.close()
process.stdin.unref()
await fiber.dispose()
assert.equal(ctx.tools.get('handoff_submit'), undefined)
assert.equal(ctx.tools.get('handoff_status'), undefined)
clearTimeout(timeout)
console.log('unloaded')
