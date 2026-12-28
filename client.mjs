import { randomUUID } from 'node:crypto'
import { access, constants, lstat, open, rename, unlink } from 'node:fs/promises'
import { setTimeout as sleep } from 'node:timers/promises'

export const uuid = '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
export const target = '^[a-z][a-z0-9-]{0,47}$'
const valid = (value, pattern) => typeof value === 'string' && new RegExp(pattern).test(value)
const stamp = ms => new Date(ms).toISOString().replace(/[.][0-9]{3}Z$/, 'Z')
const pending = new Set(['submitted', 'accepted', 'dispatching', 'running'])
export const isPending = state => pending.has(state)
const terminal = new Set(['completed', 'blocked', 'unknown', 'failed', 'expired', 'needs_decision', 'cancelled', 'rejected'])
const retryable = new Set(['completed', 'blocked', 'failed', 'expired', 'cancelled', 'rejected'])
const capabilities = {
  'text-only': 'Supplied text only. No local files, command execution, web access or changes.',
  'files-read': 'Read only the files chosen by the Host. No arbitrary paths, command execution, web access or changes.',
  'isolated-check': 'Run one fixed Host check offline on approved file copies. No sender commands, live access or workspace changes.',
  'evidence-only': 'Host-provided evidence only. No live access or changes.',
  'unknown': 'Older Host did not advertise access. Do not assume file, command, web or write access.',
}
const guidance = new Map([
  ['TARGET_DENIED', 'This destination is not configured. Probe access and ask the Host owner to check the route.'],
  ['SOURCE_UNAVAILABLE', 'The Host could not read the approved file set. Check the Host configuration.'],
  ['SOURCE_WITHHELD', 'The Host refused the approved inputs. Review them privately before requesting a new run.'],
  ['CHECK_UNAVAILABLE', 'No verified check exit. Verify the pinned image and Podman on the Host.'],
  ['CHECK_FAILED', 'The fixed Host check returned a nonzero exit code. The task did not pass.'],
  ['CHECK_PASSED', 'The fixed Host check exited successfully. This confirms only that check.'],
  ['MORE_CONTEXT_REQUIRED', 'The requested work is incomplete. Check the missing evidence and available Host access.'],
  ['OUTPUT_WITHHELD', 'Work was not confirmed. The reply failed the Host output checks. Do not retry automatically.'],
  ['HOST_LIMIT', 'The Host execution limit was reached. Do not resubmit automatically.'],
  ['EXEC_UNCERTAIN', 'Execution may have started. Reconcile on the Host before requesting more work.'],
  ['INTERRUPTED', 'The Host was interrupted. Verify any execution on the Host. Do not replay.'],
])
const clean = value => typeof value === 'string' && value.trim().length > 0
  && !/[\x00-\x08\x0b-\x1f\x7f-\x9f\ufeff\u202a-\u202e\u2066-\u2069\p{Cs}]/u.test(value)

function wireText(value) {
  requireValid(typeof value === 'string' && value.length <= 4096)
  const normalized = value.replaceAll('\r\n', '\n')
  requireValid(clean(normalized) && [...normalized].length <= 2048)
  return normalized
}

const errors = {
  OUTBOX_MISSING: 'Mount the sender out directory read-write.',
  INBOX_MISSING: 'Mount the reply in directory read-only.',
  OUTBOX_UNAVAILABLE: 'Verify write access to the out directory.',
  INBOX_UNAVAILABLE: 'Verify read access to the in directory.',
  INBOX_WRITABLE: 'The Cell must not have write access to the in directory.',
  SAME_DIRECTORY: 'Use separate directories for requests and replies.',
}

class MountError extends Error {
  constructor(code) {
    super(code)
    this.code = code
  }
  receipt() {
    return { state: 'unconfigured', code: this.code, reason: errors[this.code] }
  }
}

async function directory(path, channel, mode) {
  try {
    const stat = await lstat(path)
    if (!stat.isDirectory()) throw new MountError(channel + '_UNAVAILABLE')
    await access(path, mode | constants.X_OK)
    return stat
  } catch (e) {
    throw new MountError(channel + (e.code === 'ENOENT' ? '_MISSING' : '_UNAVAILABLE'))
  }
}

async function checkPair(base, requireReadOnlyInbox) {
  const inbox = await directory(base + '/in', 'INBOX', constants.R_OK)
  const outbox = await directory(base + '/out', 'OUTBOX', constants.W_OK)
  if (outbox.dev === inbox.dev && outbox.ino === inbox.ino) throw new MountError('SAME_DIRECTORY')
  if (requireReadOnlyInbox) {
    try { await access(base + '/in', constants.W_OK) }
    catch (e) {
      if (['EACCES', 'EROFS', 'EPERM'].includes(e.code)) return
      throw new MountError('INBOX_UNAVAILABLE')
    }
    throw new MountError('INBOX_WRITABLE')
  }
}

function requireValid(value) {
  if (!value) throw new Error('INVALID_HANDOFF')
}

async function send(base, name, data) {
  const tmp = base + '/out/.' + name
  const fd = await open(tmp, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600)
  try {
    try {
      await fd.writeFile(data)
      await fd.sync()
    } finally { await fd.close() }
    await rename(tmp, base + '/out/' + name)
  } catch (error) {
    await unlink(tmp).catch(() => {})
    throw error
  }
}

// Treat mounted data as external. A size check followed by readFile would be racy.
async function receive(path, limit = 8192) {
  const fd = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
  try {
    const stat = await fd.stat()
    requireValid(stat.isFile() && stat.nlink === 1 && stat.size <= limit)
    const buffer = Buffer.alloc(limit + 1)
    const { bytesRead } = await fd.read(buffer, 0, buffer.length, 0)
    requireValid(bytesRead === stat.size)
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(buffer.subarray(0, bytesRead)))
  } finally { await fd.close() }
}

async function probe(base, args, { signal, timeout = 3500 } = {}) {
  requireValid(args && Object.keys(args).length === 0)
  const id = randomUUID()
  const file = 'hello-' + id + '.json'
  const hello = { hello: 1, id, versions: [2], created_at: stamp(Date.now()) }
  signal?.throwIfAborted()
  await send(base, file, JSON.stringify(hello))
  try {
    const deadline = performance.now() + timeout
    do {
      signal?.throwIfAborted()
      let row
      try { row = await receive(base + '/in/' + file) }
      catch (error) {
        if (error.code !== 'ENOENT') throw error
        await sleep(100, undefined, { signal })
        continue
      }
      requireValid(row && row.hello === 1 && row.id === id && typeof row.busy === 'boolean')
      if (row.selected === 0) return { state: 'incompatible' }
      requireValid(row.selected === 2 && Array.isArray(row.targets)
        && row.targets.length <= 128 && row.targets.every(t => valid(t, target))
        && row.max_request_bytes === 4096 && row.max_result_bytes === 2048 && row.ttl_seconds === 3600)
      const modes = row.access === undefined ? row.targets.map(() => 'unknown') : row.access
      requireValid(Array.isArray(modes) && modes.length === row.targets.length
        && new Set(row.targets).size === row.targets.length
        && modes.every(mode => typeof mode === 'string' && Object.hasOwn(capabilities, mode)))
      const access = row.targets.map((target, i) => ({ target, mode: modes[i], scope: capabilities[modes[i]] }))
      return { state: 'reachable', protocol: row.selected, busy: row.busy, targets: row.targets, access,
        max_request_bytes: row.max_request_bytes, max_result_bytes: row.max_result_bytes,
        ttl_seconds: row.ttl_seconds }
    } while (performance.now() < deadline)
    return { state: 'unconfirmed', reason: 'No matching handshake. Check service, versions and mounts.' }
  } finally { await unlink(base + '/out/' + file).catch(() => {}) }
}

async function localStatus(base, id) {
  // A random UUID is not proof of submission. Neither is a missing receipt.
  let request
  try { request = await receive(base + '/out/' + id + '.json', 4096) }
  catch (error) {
    if (error.code === 'ENOENT') return { id, seq: 0, state: 'not_found', code: 'NO_LOCAL_RECORD' }
    throw error
  }
  requireValid(request.v === 2 && request.id === id && Number.isFinite(Date.parse(request.expires_at)))
  if (Date.parse(request.expires_at) <= Date.now()) {
    return { id, seq: 0, state: 'unconfirmed', code: 'NO_RECEIPT_AT_EXPIRY' }
  }
  return { id, seq: 0, state: 'submitted', expires_at: request.expires_at }
}

export function mailbox(base, { requireReadOnlyInbox = false } = {}) {
  const latest = new Map()
  async function submit(args) {
    requireValid(args && Object.keys(args).every(k => ['target', 'task', 'context', 'previous'].includes(k))
      && valid(args.target, target)
      && (!('context' in args) || (Array.isArray(args.context) && args.context.length <= 8))
      && (!('previous' in args) || valid(args.previous, uuid)))
    const id = randomUUID()
    const time = Date.now()
    const request = { v: 2, id, target: args.target, task: wireText(args.task),
      context: Array.from(args.context ?? [], wireText),
      ...(args.previous ? { previous: args.previous } : {}), created_at: stamp(time), expires_at: stamp(time + 3600000) }
    const raw = JSON.stringify(request)
    requireValid(Buffer.byteLength(raw) <= 4096)
    await send(base, id + '.json', raw)
    return { id, state: 'submitted', created_at: request.created_at }
  }

  async function status(args) {
    requireValid(args && Object.keys(args).length === 1 && valid(args.id, uuid))
    const { id } = args
    const file = base + '/in/' + id
    let row
    try {
      const rejection = await receive(file + '.reject', 512)
      requireValid(rejection.id === id && ['ID_CONFLICT', 'BAD_PREVIOUS', 'SENSITIVE_INPUT'].includes(rejection.code))
      const reasons = {
        BAD_PREVIOUS: 'No matching prior job. This delivery was refused before execution. Do not auto-resubmit.',
        SENSITIVE_INPUT: 'Refused before execution. Remove sensitive data and request a new delegation.',
        ID_CONFLICT: 'Delivery ID reused with different content. Verify the original on the Host before taking action.',
      }
      return { id, state: 'rejected', code: rejection.code, reason: reasons[rejection.code] }
    } catch (e) { if (e.code !== 'ENOENT') throw e }
    try {
      row = await receive(file + '.json')
    } catch (e) {
      if (e.code !== 'ENOENT') throw e
      const cached = latest.get(id)
      return cached ? { ...cached, cached: true } : localStatus(base, id)
    }
    const { v, job, seq, state, code, next, updated_at, result, mode, check_exit } = row
    requireValid(v === 2 && row.id === id && valid(job, uuid) && Number.isSafeInteger(seq) && seq > 0
      && state !== 'submitted' && (pending.has(state) || terminal.has(state))
      && (mode === undefined || (typeof mode === 'string' && Object.hasOwn(capabilities, mode)))
      && (check_exit === undefined || (mode === 'isolated-check' && Number.isInteger(check_exit)
        && check_exit >= 0 && check_exit < 125))
      && (code !== 'CHECK_PASSED' || (check_exit === 0 && state === 'completed'))
      && (code !== 'CHECK_FAILED' || check_exit > 0)
      && valid(code, '^[A-Z][A-Z0-9_]{0,63}$') && ['host','dsh','none'].includes(next)
      && valid(updated_at, '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$')
      && (result === undefined || (terminal.has(state) && clean(result) && Buffer.byteLength(result) <= 2048)))
    if ((latest.get(id)?.seq ?? 0) < seq) {
      if (latest.size >= 1024 && !latest.has(id)) latest.delete(latest.keys().next().value)
      latest.set(id, { id, job, seq, state, code, next, updated_at,
        ...(mode === undefined ? {} : { mode }),
        ...(check_exit === undefined ? {} : { check_exit }),
        ...(guidance.has(code) ? { reason: guidance.get(code) } : {}),
        ...(result === undefined ? {} : { result, trust: 'untrusted_data' }) })
    }
    return { ...latest.get(id) }
  }
  async function retry(args) {
    const receipt = await status(args)
    if (!receipt.job || receipt.cached || !retryable.has(receipt.state)) {
      return { id: args.id, state: 'invalid', code: 'NOT_RETRYABLE', prior_state: receipt.state }
    }
    // Load the prior envelope here so the model need not reproduce the original
    // text or invent a link. The Host independently checks identity and state.
    const letter = await receive(base + '/out/' + args.id + '.json', 4096)
    requireValid(letter.id === args.id && letter.v === 2)
    const { target, task, context } = letter
    return submit({ target, task, context, previous: receipt.job })
  }
  const checked = operation => async (...args) => {
    try {
      await checkPair(base, requireReadOnlyInbox)
      return await operation(...args)
    } catch (error) {
      if (error instanceof MountError) return error.receipt()
      throw error
    }
  }
  return { submit: checked(submit), retry: checked(retry), status: checked(status),
    probe: checked((args, options) => probe(base, args, options)) }
}
