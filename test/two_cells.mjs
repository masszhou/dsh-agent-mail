import { createInterface } from 'node:readline'
import { setTimeout as sleep } from 'node:timers/promises'
import assert from 'node:assert/strict'
import { ctx, unload } from './runtime.mjs'

const side = process.argv[2]
const tool = (name, args = {}) => ctx.tools.get(name).execute(args, { signal: AbortSignal.timeout(6000) })
const submit = task => tool('handoff_submit', {target:'example',task})
const status = id => tool('handoff_status', {id})
const deadline = AbortSignal.timeout(25000)
async function until(id, state) {
  while (true) {
    deadline.throwIfAborted()
    const result = await status(id)
    if (result.state === state) return result
    await sleep(50)
  }
}

if (side === 'blue') {
  const input = createInterface({input:process.stdin})
  const otherId = (await input[Symbol.asyncIterator]().next()).value
  input.close()
  process.stdin.unref()
  assert.equal((await status(otherId)).state, 'not_found')
}
const peer = await tool('handoff_probe')
assert.equal(peer.state,'reachable')
// A busy worker in a different trust domain does not leak its activity.
assert.equal(peer.busy,false)
assert.deepEqual(peer.targets,[side,'example'].sort())
const shared = await submit('Same text in both cells')
if (side === 'red') {
  await until(shared.id,'running')
  const other = await submit('Second request from red')
  assert.equal((await until(other.id,'completed')).result,'red')
}
assert.equal((await until(shared.id,'completed')).result,side)
console.log(side,'isolated receipts, busy =',peer.busy)
await unload()
