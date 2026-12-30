// Real DSH jobs and owner wake-ups, scripted local adapter and synthetic measurements.
import assert from 'node:assert/strict'
import { createHash, randomInt } from 'node:crypto'
import { ctx, llm, unload } from './runtime.mjs'

const [intent, readings] = process.argv.slice(2)
assert(['inspect', 'deliver'].includes(intent))
const inspect = intent === 'inspect'
const values = readings.trim().split('\n').map(Number)
const total = String(values.reduce((a, b) => a + b, 0))
const direction = randomInt(2) ? 'ascending' : 'descending'
const ranking = [...values].sort((a, b) => direction === 'ascending' ? a - b : b - a).join('\n') + '\n'
const task = inspect ? 'Compare the total of these readings with the Cell measurement.'
  : 'Save the readings in ' + direction + ' order as ranking.txt.'
const digest = value => createHash('sha256').update(value).digest('hex')
const snapshot = digest(JSON.stringify({'readings.txt': digest(readings)}))
const deliveries = [], wakes = [], actions = []
let phase = 'start', grant, final
const timeout = setTimeout(() => { console.error('TIMEOUT', phase); process.exit(1) }, 25000)

ctx.tools.register({
  name: 'measure_sample', description: 'Read the synthetic measurements available to this Cell.',
  parameters: { type:'object', properties:{}, required:[], additionalProperties:false },
  output: { schema:{ type:'object' }, render: (_, result) => [{ type:'text', text:JSON.stringify(result) }] },
  async execute() {
    assert.equal(process.platform, 'linux')
    return { total }
  },
})

function choose(messages) {
  const last = () => JSON.parse(messages.findLast(m => m.role === 'tool').content[0].text)
  const tool = (next, name, args) => {
    phase = next
    actions.push(name)
    return { type:'tool-call', id:'step-' + actions.length, name, arguments:JSON.stringify(args) }
  }
  if (phase === 'start') return tool('probe', 'handoff_probe', {})
  if (phase === 'probe') {
    const peer = last()
    assert.equal(peer.state, 'reachable')
    assert.equal(peer.protocol, 6)
    assert.deepEqual(peer.plans, [])
    assert.equal(peer.grants.length, 1)
    grant = peer.grants[0]
    assert.equal(grant.project, 'sample')
    assert.equal(grant.runtime, 'macos')
    assert.equal(grant.scope, 'deliver')
    assert(peer.access.some(a => a.target === grant.target && a.mode === 'host-agent'))
    return tool('submitted', 'handoff_delegate', { target:grant.target, grant:grant.id, intent, task,
      context:inspect ? [] : [direction] })
  }
  if (phase === 'submitted') {
    const delivery = last()
    assert.equal(delivery.state, 'submitted')
    assert(delivery.id && delivery.jobId && delivery.observer)
    assert(!deliveries.some(d => d.id === delivery.id || d.jobId === delivery.jobId))
    deliveries.push(delivery)
    phase = 'wake'
    return { type:'text', text:'Waiting for the Host receipt.' }
  }
  if (phase === 'wake') {
    const notice = JSON.stringify(messages.at(-1))
    const id = deliveries.at(-1).id
    const code = inspect ? deliveries.length === 1 ? 'CELL_INPUT_REQUIRED' : 'AGENT_EXECUTED' : 'AGENT_DELIVERED'
    assert(notice.includes(id) && notice.includes(code) && notice.includes('handoff_status'))
    assert(!notice.includes('What total') && !notice.includes('Totals agree') && !notice.includes('Ranking saved'))
    wakes.push(code)
    return tool('receipt', 'handoff_status', { id, watch:false })
  }
  if (phase === 'measurement') {
    const measured = last()
    assert.equal(measured.total, total)
    return tool('submitted', 'handoff_respond', { id:deliveries[0].id, reply:measured.total })
  }
  assert.equal(phase, 'receipt')
  const row = last()
  assert.equal(row.id, deliveries.at(-1).id)
  assert.equal(row.job, row.id)
  assert.equal(row.code, wakes.at(-1))
  assert.equal(row.mode, 'host-agent')
  assert.equal(row.trust, 'untrusted_data')
  const details = row.cell_request ?? row.evidence
  assert.equal(details.grant, grant.id)
  assert.equal(details.target, grant.target)
  assert.equal(details.project, grant.project)
  assert.equal(details.runtime, grant.runtime)
  assert.equal(details.intent, intent)
  assert.equal(details.snapshot, snapshot)
  if (row.code === 'CELL_INPUT_REQUIRED') {
    assert.equal(row.state, 'blocked')
    assert.equal(row.next, 'dsh')
    assert.equal(details.commands, 0)
    assert.equal(details.summary, 'What total did the Cell observe?')
    return tool('measurement', 'measure_sample', {})
  }
  assert.equal(row.state, 'completed')
  assert.equal(row.next, 'none')
  assert.equal(row.check_exit, 0)
  assert.equal(details.commands, 1)
  assert.match(details.trace,/^[a-f0-9]{64}$/) // Host independently recomputes from the recorded command stream.
  assert.equal(details.artifact, inspect ? undefined : digest(JSON.stringify({'ranking.txt':digest(ranking)})))
  final = row.code
  phase = 'done'
  return { type:'text', text:'Collected and checked ' + final }
}

class Fixture extends llm.LlmAdapter {
  async resolveModel(provider, model) { return { provider, id:model, name:model } }
  async *stream(options) {
    const block = choose(options.messages)
    yield { type:'block-start', index:0, blockType:block.type }
    yield block.name ? { type:'tool-call-delta', index:0, id:block.id, name:block.name, argumentsDelta:block.arguments }
      : { type:'text-delta', index:0, text:block.text }
    yield { type:'block-end', index:0, block }
    yield { type:'finish', reason:{kind:block.name ? 'tool-calls' : 'stop'} }
  }
}
ctx.llm.registerAdapter(['local'], new Fixture())
const agent = await ctx.agentLoop.create('standing-' + intent, { provider:'local', model:'scripted' })
await new Promise((resolve, reject) => {
  ctx.on('agent/status', e => {
    if (e.agent !== agent || e.status !== 'idle' || phase === 'wake') return
    if (phase === 'done') return resolve()
    reject(new Error('Stopped before receipt in phase ' + phase))
  })
  agent.followup(llm.createUserMessage({ content:[{type:'text',text:task}], source:{kind:'user'} }))
})
assert.deepEqual(wakes, inspect ? ['CELL_INPUT_REQUIRED','AGENT_EXECUTED'] : ['AGENT_DELIVERED'])
assert.deepEqual(actions, ['handoff_probe','handoff_delegate','handoff_status',
  ...inspect ? ['measure_sample','handoff_respond','handoff_status'] : []])
const jobs = ctx.jobs.list(agent.id).filter(j => j.kind === 'agent-mail')
assert.equal(jobs.length, deliveries.length)
assert(deliveries.every(d => jobs.some(j => j.id === d.jobId && j.status === 'completed' && j.owner === agent.id)))
console.log('Cell collected', final, 'after', wakes.length, 'automatic owner wake(s)')
await unload()
clearTimeout(timeout)
