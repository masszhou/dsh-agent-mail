import assert from 'node:assert/strict'
import { setTimeout as sleep } from 'node:timers/promises'
import { ctx, unload } from './runtime.mjs'

const call = (name, args) => ctx.tools.get(name).execute(args, {signal:AbortSignal.timeout(6000)})
async function collect({id}) {
  assert(id)
  for (let i=0; i<200; i++) {
    const row = await call('handoff_status', {id})
    if (['completed','blocked','unknown','rejected'].includes(row.state)) return row
    await sleep(100)
  }
  throw new Error('No terminal receipt')
}
const info = await call('handoff_probe',{})
assert.deepEqual(info.access.map(t => t.mode),['isolated-check','isolated-check'])
assert(!JSON.stringify(info).includes('sample.txt'))
const task = {target:'check',task:'Review the fixed local check',context:['untrusted selection ignored']}
const first = await collect(await call('handoff_submit',task))
assert.equal(first.state,'completed')
assert.equal(first.code,'CHECK_PASSED')
assert.equal(first.check_exit,0)
assert.equal(first.mode,'isolated-check')
const duplicate = await collect(await call('handoff_submit',task))
assert.equal(duplicate.job,first.job)
const retry = await collect(await call('handoff_retry',{id:duplicate.id}))
assert.notEqual(retry.job, first.job)
assert.equal(retry.code,'CHECK_PASSED')
const repeated = await collect(await call('handoff_retry',{id:duplicate.id}))
assert.equal(repeated.job, retry.job)
const failed = await collect(await call('handoff_submit',{...task,target:'fail'}))
assert.equal(failed.state,'blocked')
assert.equal(failed.code,'CHECK_FAILED')
assert.equal(failed.check_exit,7)
console.log('Real checks, duplicate, explicit retry, repeat retry and nonzero exit verified')
await unload()
