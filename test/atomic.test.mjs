import assert from 'node:assert/strict'
import { link, mkdir, mkdtemp, open, rename, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { test } from 'node:test'
import { mailbox } from '../client.mjs'

// Schedule the Host's real atomic rename after the Cell opens the receipt but
// before it inspects the descriptor. No sleeps, synthetic stat values or races.
async function fixture(t, replacements) {
  const dir = await mkdtemp(tmpdir() + '/mail-atomic-')
  t.after(() => rm(dir, {recursive:true, force:true}))
  for (const folder of ['in', 'out']) await mkdir(dir + '/' + folder)
  const box = mailbox(dir)
  const { id, created_at } = await box.submit({target:'example', task:'Synthetic task'})
  const path = dir + '/in/' + id + '.json'
  const receipt = {v:2, id, job:id, seq:1, mode:'text-only', updated_at:created_at,
    state:'running', code:'RUNNING', next:'host'}
  await writeFile(path, JSON.stringify(receipt))
  const sample = await open(path, 'r')
  const prototype = Object.getPrototypeOf(sample)
  await sample.close()
  const stat = prototype.stat
  const handles = []
  t.mock.method(prototype, 'stat', async function (...args) {
    handles.push(this)
    if (handles.length <= replacements) {
      await writeFile(path + '.tmp', JSON.stringify({...receipt, seq:handles.length + 1,
        state:'completed', code:'ANSWER', next:'none', result:'updated'}))
      await rename(path + '.tmp', path)
    }
    return stat.apply(this, args)
  })
  return { path, handles, status: () => box.status({id}) }
}

test('a replaced receipt is reopened and the unlinked descriptor is closed', async t => {
  const { status, handles } = await fixture(t, 1)
  const row = await status()
  assert.equal(row.state, 'completed')
  assert.equal(row.result, 'updated')
  assert.equal(handles.length, 2)
  assert(handles.every(handle => handle.fd === -1))
})

test('continuous replacement has bounded retries and remains recoverable', async t => {
  const { status, handles } = await fixture(t, 8)
  await assert.rejects(status(), {code:'EAGAIN'})
  assert.equal(handles.length, 8)
  assert(handles.every(handle => handle.fd === -1))
  assert.equal((await status()).seq, 9)
})

test('a hard-linked receipt is rejected immediately', async t => {
  const { status, path, handles } = await fixture(t, 0)
  await link(path, path + '.alias')
  await assert.rejects(status(), /INVALID_HANDOFF/)
  assert.equal(handles.length, 1)
  assert.equal(handles[0].fd, -1)
})
