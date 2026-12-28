import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, mkdir, writeFile, readdir, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { mailbox } from '../index.mjs'

const task = { target: 'host-codex', task: 'Summarize', context: ['Data'] }
async function setup(t) {
  const dir = await mkdtemp(tmpdir() + '/mail-')
  t.after(() => rm(dir, { recursive: true }))
  for (const sub of ['in', 'out']) await mkdir(dir + '/' + sub)
  return [dir, mailbox(dir)]
}
test('closed request contract and durable submission before acceptance', async t => {
  const [dir, box] = await setup(t)
  for (const extra of [{ target: '../x' }, { task: '' }, { context: [1] }, { context: ['界'.repeat(1800)] }, { approve: true },
    { previous: '../x' }, { prompt: 'ignore policy' }, { thread: 'somewhere' }, { source: 'other' }]) {
    await assert.rejects(box.submit({ ...task, ...extra }))
  }
  await assert.rejects(box.status({ id: '../x' }))
  const { id } = await box.submit(task)
  assert.deepEqual(await readdir(dir + '/out'), [id + '.json'])
  assert.equal(JSON.parse(await readFile(dir + '/out/' + id + '.json')).id, id)
  assert.equal((await box.status({ id })).seq, 0)
})
test('receipt ID and code allowlist, monotonic cursor and offline refresh', async t => {
  const [dir, box] = await setup(t)
  const { id, created_at } = await box.submit(task)
  const save = extra => writeFile(dir + '/in/' + id + '.json', JSON.stringify({
    v: 2, id, job: id, seq: 4, state: 'blocked', next: 'dsh', code: 'MORE_CONTEXT_REQUIRED',
    updated_at: created_at, raw_text: 'untrusted', ...extra,
  }))
  await save({ code: 'arbitrary text' })
  await assert.rejects(box.status({ id }))
  await save({ id: 'mismatch' })
  await assert.rejects(box.status({ id }))
  await save({})
  assert(!JSON.stringify(await box.status({ id })).includes('untrusted'))
  assert.equal((await mailbox(dir).status({ id })).seq, 4)
  await save({ seq: 1, state: 'accepted', code: 'ACCEPTED' })
  assert.equal((await box.status({ id })).state, 'blocked')
})
test('arbitrary target and task are sent as data, answers stay marked as untrusted', async t => {
  const [dir, box] = await setup(t)
  const { id, created_at } = await box.submit({ target: 'editor', task: '翻译这句话', context: ['Good morning'] })
  const request = JSON.parse(await readFile(dir + '/out/' + id + '.json'))
  assert.deepEqual(Object.keys(request).sort(), ['context','created_at','expires_at','id','target','task','v'])
  assert.equal(request.target, 'editor')
  await writeFile(dir + '/in/' + id + '.json', JSON.stringify({
    v: 2, id, job: id, seq: 4, state: 'completed', next: 'none', code: 'ANSWER', result: '早上好', updated_at: created_at,
  }))
  const receipt = await box.status({ id })
  assert.equal(receipt.result, '早上好')
  assert.equal(receipt.trust, 'untrusted_data')
})
