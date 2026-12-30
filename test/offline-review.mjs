// Called by tests/offline_review.rs. Only the Codex app-server is scripted.
import assert from 'node:assert/strict'
import { execFileSync, spawn } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { copyFile, mkdir, readFile, rename, writeFile } from 'node:fs/promises'
import { createInterface } from 'node:readline'
import { setTimeout as sleep } from 'node:timers/promises'
import { isPending, mailbox } from '../client.mjs'

const sha = value => createHash('sha256').update(value).digest('hex')
const readings = '13\n29\n'
const windows = 'x'.repeat(142) + 'Line 1\r\nLine 2\r\nLine 3\r\nLine 4\r\n'
const snapshot = sha(JSON.stringify({ 'readings.txt': sha(readings), 'windows.txt': sha(windows) }))
const initialCheck = 'printf first'
const trace = sha(JSON.stringify([['run', sha(initialCheck), 0, sha('first'), false]]))
const reason = 'The sample still needs a second check.'

async function model() {
  const emit = message => console.log(JSON.stringify(message))
  let threadId, resume
  for await (const line of createInterface({ input: process.stdin })) {
    const { id, method, params: p } = JSON.parse(line)
    const result = result => emit({ id, result })
    if (method === 'initialize') result({})
    if (method === 'thread/start' || method === 'thread/resume') {
      resume = method === 'thread/resume'
      threadId = p.threadId ?? randomUUID()
      result({ thread: { id: threadId, ephemeral: p.ephemeral ?? false },
        approvalPolicy: p.approvalPolicy, approvalsReviewer: p.approvalsReviewer,
        activePermissionProfile: { id: 'mail' }, sandbox: { type: 'workspaceWrite' },
        cwd: p.cwd, model: 'fixture', reasoningEffort: 'high' })
    }
    if (method !== 'turn/start') continue
    const turnId = randomUUID()
    const event = (method, fields) => emit({ method, params: { threadId, turnId, ...fields } })
    const turn = { id: turnId, status: 'inProgress' }
    result({ turn })
    event('turn/started', { turn })
    assert.equal(p.threadId, threadId)
    assert.equal(await readFile('project/readings.txt', 'utf8'), readings)
    assert.deepEqual(await readFile('project/windows.txt'), Buffer.from(windows))
    const { nonce, host } = JSON.parse(p.input[0].text)
    assert.equal(host.intent, 'inspect')
    const marker = host.verification_marker
    assert.match(marker, /^[A-Za-z0-9_-]+$/)
    if (resume) {
      assert.equal(host.continuity.continuity, 'resumed')
      assert.equal(host.continuity.verified_history, true)
      assert.equal(host.continuity.prior_receipt.trace, trace)
      assert.equal(host.continuity.prior_receipt.summary, reason)
    } else {
      // Make budget consumption observable even with whole-second accounting.
      await sleep(1100)
    }
    // Never interpolate Cell data in a shell command.
    const command = resume ? 'test -s project/readings.txt && echo ' + marker : initialCheck
    const item = { id: randomUUID(), type: 'commandExecution', command }
    event('item/started', { item: { ...item, status: 'inProgress' } })
    const aggregatedOutput = execFileSync('/bin/sh', ['-c', command],
      { encoding: 'utf8', env: { PATH: '/usr/bin:/bin' } })
    event('item/completed', { item: { ...item, status: 'completed', exitCode: 0, aggregatedOutput } })
    const answer = { nonce, outcome: resume ? 'done' : 'blocked',
      summary: resume ? 'The second check passed.' : reason }
    event('item/completed', { item: { type: 'agentMessage', id: randomUUID(),
      phase: 'final_answer', text: JSON.stringify(answer) } })
    event('turn/completed', { turn: { id: turnId, status: 'completed', error: null } })
  }
}

async function settled(box, submission) {
  assert.ok(submission.id, JSON.stringify(submission))
  for (let n = 0; n < 200; n++) {
    await sleep(100)
    const row = await box.status({ id: submission.id })
    if (!isPending(row.state)) return row
  }
  assert.fail('Timed out waiting for offline receipt')
}

// Deliberately damage a copy, never the daemon's inbox. A good cached offer
// must not survive a missing, malformed or mismatched offer at the same seq.
async function malformedReceipts(root, id, owner) {
  const path = root + '/shadow'
  await mkdir(path + '/in', { recursive: true })
  await mkdir(path + '/out')
  await copyFile(root + '/out/' + id + '.json', path + '/out/' + id + '.json')
  const original = JSON.parse(await readFile(root + '/in/' + id + '.json'))
  const file = path + '/in/' + id + '.json'
  const box = mailbox(path)
  for (const corrupt of [
    row => { delete row.rework },
    row => { delete row.rework.trace },
    row => { row.rework.commands++ },
    row => { row.rework.grant = sha('unrelated grant') },
    row => { row.rework.target = 'different' },
    row => { row.rework.intent = 'deliver' },
    row => { row.rework.snapshot = 'invalid' },
    row => { row.incident.boundary = 'unconfirmed' },
  ]) {
    await writeFile(file, JSON.stringify(original))
    assert.deepEqual((await box.status({ id })).rework, original.rework)
    const row = structuredClone(original)
    corrupt(row)
    await writeFile(file, JSON.stringify(row))
    assert.equal((await box.status({ id })).rework, undefined)
    const result = await box.work({ id, action: 'changes', note: 'Retry.' }, owner)
    assert.equal(result.code, 'NOT_REVIEWABLE')
  }
}

async function review(binary, root, stop) {
  const proc = spawn(binary, ['--root', root, 'serve', '--no-notifications'],
    { stdio: ['ignore', 'inherit', 'inherit'] })
  const exit = once(proc, 'exit')
  let completed = false
  try {
    const owner = { owner: sha('original Cell session') }
    const box = mailbox(root)
    const peer = await box.probe({})
    assert.equal(peer.protocol, 6)
    assert.equal(peer.grants.length, 1)
    const grant = peer.grants[0]
    assert.equal(grant.runtime, 'macos')
    assert.equal(grant.input, 'cell')
    assert.equal(grant.report, undefined)
    const payload = JSON.stringify({ 'readings.txt': readings, 'windows.txt': windows })
    assert.equal(Buffer.byteLength(payload), 226)
    const bundle = sha(payload)
    await writeFile(root + '/out/input.tmp', payload, { mode: 0o600 })
    await rename(root + '/out/input.tmp', root + '/out/bundle-' + bundle + '.json')
    const route = { target: grant.target, grant: grant.id, intent: 'inspect' }
    const args = { ...route, bundle, context: [], task: 'Check the sample readings.' }
    const first = await settled(box, await box.delegate(args, owner))
    assert.equal(first.code, 'AGENT_BLOCKED', JSON.stringify(first))
    assert.equal(first.state, 'blocked')
    assert.equal(first.result, reason)
    assert.equal(first.incident.boundary, 'recorded')
    assert.equal(first.incident.commands, 1)
    assert.equal(first.work.owner, owner.owner)
    assert.equal(first.work.status, 'blocked')
    assert.ok(first.work.remaining_seconds < first.work.budget_seconds)
    const id = first.id
    const accept = await box.work({ id, action: 'accept', note: 'Premature.' }, owner)
    assert.equal(accept.code, 'NOT_REVIEWABLE')
    const next = { ...args, resume: id, task: 'Complete the second check.' }
    assert.equal((await box.delegate(next, owner)).code, 'NOT_CONTINUABLE')
    const changes = { id, action: 'changes', note: 'Verify the sample file.' }
    assert.deepEqual(first.rework, { ...route, snapshot, trace, commands: 1 })
    assert.equal((await box.work(changes, { owner: sha('other') })).code, 'STALE_OWNER')
    if (stop === 'blocked') {
      await malformedReceipts(root, id, owner)
      completed = true
      return
    }
    const revised = await box.work(changes, owner)
    assert.equal(revised.state, 'recorded')
    assert.equal(revised.work.status, 'changes_requested')
    assert.equal(revised.work.id, first.work.id)
    if (stop === 'changes') {
      completed = true
      return
    }

    // Start from persisted envelopes, with no in-memory map of submitted jobs.
    const cold = mailbox(root)
    const second = await settled(cold, await cold.delegate(next, owner))
    assert.equal(second.code, 'AGENT_EXECUTED', JSON.stringify(second))
    assert.equal(second.state, 'completed')
    assert.notEqual(second.id, first.id)
    assert.equal(second.evidence.snapshot, snapshot)
    assert.equal(second.evidence.commands, 1)
    assert.notEqual(second.evidence.trace, trace)
    assert.equal(second.work.id, first.work.id)
    assert.equal(second.work.owner, owner.owner)
    assert.equal(second.work.budget_seconds, first.work.budget_seconds)
    assert.ok(second.work.remaining_seconds <= first.work.remaining_seconds)
    assert.equal(second.work.status, 'review')
    const successor = { owner: sha('new Cell session') }
    const claim = await cold.work({ id: second.id, action: 'claim', note: '接管理由' }, successor)
    assert.equal(claim.state, 'recorded')
    assert.match(claim.claim_note, /discarded/i)
    const control = JSON.parse(await readFile(root + '/out/control-' + claim.control + '.json'))
    assert.equal(Object.hasOwn(control, 'note'), false)
    assert.equal(claim.handover?.original?.goal, args.task)
    assert.equal(claim.handover.current.goal, next.task)
    assert.equal(claim.handover.current.bundle, bundle)
    assert.equal(claim.handover.current.bundle_path, root + '/out/bundle-' + bundle + '.json')
    assert.equal(claim.handover.trust, 'untrusted_data')
    assert.equal((await cold.work({ id: second.id, action: 'accept', note: 'Checked.' }, owner)).code, 'STALE_OWNER')
    const signed = await cold.work({ id: second.id, action: 'accept', note: 'Checked.' }, successor)
    assert.equal(signed.state, 'recorded')
    assert.equal(signed.work.status, 'accepted_result')
    assert.equal(signed.work.id, first.work.id)
    for (const mailboxAfter of [box, mailbox(root)]) {
      const earlier = await mailboxAfter.status({id})
      assert.equal(earlier.code, 'AGENT_BLOCKED')
      assert.equal(earlier.rework, undefined)
      assert.equal(earlier.work.latest,second.id)
      assert.deepEqual(earlier.recorded_attempt, {snapshot,trace,commands:1})
      assert.equal((await mailboxAfter.work(changes,successor)).code,'REFRESH_WORK')
    }
    // A changed outbox must not supply a replacement goal.
    const file = root + '/out/' + id + '.json'
    const old = await readFile(file)
    const changed = JSON.parse(old)
    changed.context[0] = 'Different goal.'
    await writeFile(file, JSON.stringify(changed))
    const invalid = await cold.work({ id: second.id, action: 'claim' }, successor)
    assert.equal(invalid.handover?.state, 'unverified')
    assert.equal(invalid.handover?.original, undefined)
    await writeFile(file, old)
    completed = true
  } finally {
    proc.kill('SIGTERM')
    const [code, signal] = await exit
    if (completed) assert.equal(code, 0, signal ?? String(code))
  }
}

switch (process.argv[2]) {
  case 'features':
    console.log('shell_tool stable true\nrequest_permissions_tool stable true\nexec_permission_approvals stable true')
    break
  case 'mcp': break
  case 'app-server': await model(); break
  default: await review(...process.argv.slice(2))
}
