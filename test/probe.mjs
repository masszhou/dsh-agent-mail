// Runs inside a disposable, disconnected DSH container. Uses DSH's real registry but no model.
import assert from 'node:assert/strict'
import { setTimeout as sleep } from 'node:timers/promises'
import { ctx, unload } from './runtime.mjs'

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
  assert.equal(initial.busy, false)
  const { id } = await call('handoff_submit', {target:'sample',task:'Return the supplied text',context:['hello']})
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
