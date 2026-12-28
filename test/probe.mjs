// Runs inside a disposable, disconnected DSH container. Uses DSH's real registry but no model.
import assert from 'node:assert/strict'
import { setTimeout as sleep } from 'node:timers/promises'
import { ctx, unload } from './runtime.mjs'
import { readdir, readFile } from 'node:fs/promises'

const call = (name, args = {}) => ctx.tools.get(name).execute(args, { signal: AbortSignal.timeout(6000) })
const probe = () => call('handoff_probe')
const scenario = process.argv[2]
const initial = await probe()
console.log('initial', JSON.stringify(initial))
if (scenario === 'split' || scenario === 'offline') {
  assert.equal(initial.state, 'unconfirmed')
} else {
  assert.equal(initial.state, 'reachable')
  assert.deepEqual(initial.targets, ['sample'])
  assert.equal(initial.access[0].mode, 'text-only')
  assert.equal(initial.busy, false)
  const tool = ctx.tools.get('handoff_submit')
  const args = {target:'sample',task:'Return the supplied text',context:['hello']}
  assert.deepEqual(Object.keys(tool.parameters.properties).sort(), Object.keys(args).sort())
  const stale = await call('handoff_submit', {...args,previous:'00000000-0000-4000-8000-000000000000'})
  assert.equal(stale.code, 'UNEXPECTED_PREVIOUS')
  assert.deepEqual(await readdir('/run/agent-mail/out'), [])
  const { id } = await call('handoff_submit', args)
  const sent = JSON.parse(await readFile('/run/agent-mail/out/' + id + '.json', 'utf8'))
  assert(!('previous' in sent))
  const status = () => call('handoff_status', {id})
  async function waitFor(state) {
    for (let i=0; i<100; i++) {
      const row = await status()
      if (row.state === state) return row
      await sleep(100)
    }
    assert.fail('timeout waiting for ' + state)
  }
  await waitFor('running')
  assert.equal((await call('handoff_retry', {id})).code, 'NOT_RETRYABLE')
  const busy = await probe()
  assert.equal(busy.state, 'reachable')
  assert.equal(busy.busy, true)
  console.log('during work', JSON.stringify(busy))
  const result = await waitFor('completed')
  assert.equal(result.result, 'hello')
  assert.equal(result.trust, 'untrusted_data')
  console.log('retrieved', result.state, result.seq)
}
await unload()
