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

async function serveProbe(dir, reply) {
  for (let count = 0; count < 100; count++) {
    const file = (await readdir(dir + '/out')).find(name => name.startsWith('hello-'))
    if (file) {
      const hello = JSON.parse(await readFile(dir + '/out/' + file))
      assert.deepEqual(Object.keys(hello).sort(), ['created_at','hello','id','versions'])
      assert.equal(file, 'hello-' + hello.id + '.json')
      const row = { hello: 1, id: hello.id, selected: 2, busy: false, targets: ['editor'],
        max_request_bytes: 4096, max_result_bytes: 2048, ttl_seconds: 3600, ...reply }
      await writeFile(dir + '/in/' + file, JSON.stringify(row))
      return
    }
    await new Promise(resolve => setTimeout(resolve, 10))
  }
  throw new Error('No hello file')
}

test('probe requires the same fresh nonce and filters unexpected fields', async t => {
  const [dir, box] = await setup(t)
  const [info] = await Promise.all([box.probe({}), serveProbe(dir, {private: 'hidden'})])
  assert.equal(info.state, 'reachable')
  assert.deepEqual(info.targets, ['editor'])
  assert(!('private' in info))
  assert.deepEqual(await readdir(dir + '/out'), [])
  await assert.rejects(Promise.all([box.probe({}), serveProbe(dir, {id:'wrong'})]))
  await assert.rejects(Promise.all([box.probe({}), serveProbe(dir, {targets:['../x']})]))
  const [incompatible] = await Promise.all([box.probe({}), serveProbe(dir, {selected:0})])
  assert.equal(incompatible.state, 'incompatible')
})

test('old probe response cannot claim connectivity after peer shutdown', async t => {
  const [dir, box] = await setup(t)
  await Promise.all([box.probe({}), serveProbe(dir, {})])
  const info = await box.probe({}, {timeout: 100})
  assert.equal(info.state, 'unconfirmed')
  assert.deepEqual(await readdir(dir + '/out'), [])
})

test('probe respects cancellation and never accepts arbitrary permissions', async t => {
  const [dir, box] = await setup(t)
  await assert.rejects(box.probe({command: 'bad'}))
  await assert.rejects(box.probe({}, {signal: AbortSignal.timeout(50)}), {name:'AbortError'})
  assert.deepEqual(await readdir(dir + '/out'), [])
})

test('receipt reader refuses symlinks, oversized files and broken UTF-8', async t => {
  const { symlink, unlink } = await import('node:fs/promises')
  const [dir, box] = await setup(t)
  const { id } = await box.submit(task)
  const path = dir + '/in/' + id + '.json'
  await symlink(dir + '/out/' + id + '.json', path)
  await assert.rejects(box.status({id}), {code:'ELOOP'})
  await unlink(path)
  await writeFile(path, ' '.repeat(8193))
  await assert.rejects(box.status({id}), /INVALID_HANDOFF/)
  await writeFile(path, Buffer.from([255]))
  await assert.rejects(box.status({id}))
})

test('missing folders or writable Cell inbox prevent unobservable delivery', async t => {
  const [dir] = await setup(t)
  const box = mailbox(dir, { requireReadOnlyInbox: true })
  assert.equal((await box.submit(task)).code, 'INBOX_WRITABLE')
  assert.deepEqual(await readdir(dir + '/out'), [])
  await rm(dir + '/out', {recursive:true})
  assert.equal((await box.probe({})).code, 'OUTBOX_MISSING')
  await rm(dir + '/in', {recursive:true})
  assert.equal((await box.status({id:'00000000-0000-4000-8000-000000000001'})).code, 'INBOX_MISSING')
})

test('lack of evidence never reports a phantom submission or confirmed expiry', async t => {
  const [dir, box] = await setup(t)
  const id = '00000000-0000-4000-8000-000000000002'
  assert.equal((await box.status({id})).state, 'not_found')
  const delivery = await box.submit(task)
  assert.equal((await box.status({id:delivery.id})).state, 'submitted')
  const path = dir + '/out/' + delivery.id + '.json'
  const original = JSON.parse(await readFile(path))
  await writeFile(path, JSON.stringify({...original, expires_at:'2020-01-01T10:00:00Z'}))
  assert.equal((await box.status({id:delivery.id})).state, 'unconfirmed')
})

test('normalize CRLF for cross-platform input without accepting standalone CR', async t => {
  const [dir, box] = await setup(t)
  const {id} = await box.submit({ ...task, task: 'hello\r\nworld', context: ['a\r\nb'] })
  const raw = JSON.parse(await readFile(dir + '/out/' + id + '.json'))
  assert.equal(raw.task, 'hello\nworld')
  assert.deepEqual(raw.context, ['a\nb'])
  await assert.rejects(box.submit({...task, task:'hello\rworld'}))
})

test('shared text vectors match delivery on the wire', async t => {
  const [dir, box] = await setup(t)
  const vectors = JSON.parse(await readFile(new URL('text-vectors.json', import.meta.url)))
  const mismatches = []
  for (const v of vectors) {
    const input = v.value ?? v.unit.repeat(v.count) + (v.tail || '')
    for (const field of ['task','context']) {
      const arg = { target:'example', task:'test', [field]:field === 'task' ? input : [input] }
      try {
        const { id } = await box.submit(arg)
        if (!v.valid) mismatches.push(v.case + ':accepted')
        const raw = JSON.parse(await readFile(dir + '/out/' + id + '.json'))
        assert.equal(field === 'task' ? raw.task : raw.context[0], v.wire ?? input.replaceAll('\r\n','\n'))
      } catch (e) {
        if (e.message !== 'INVALID_HANDOFF') throw e
        if (v.valid) mismatches.push(v.case + ':refused')
      }
    }
  }
  assert.deepEqual(mismatches, [])
})
