// Each action starts without process memory. Submit and verify through the
// public client only, leaving the synthetic Host to issue all responses.
import assert from 'node:assert/strict'
import { setTimeout as sleep } from 'node:timers/promises'
import { mailbox, isPending } from '../client.mjs'

const [path,action,revision] = process.argv.slice(2)
const box = mailbox(path)
const peer = await box.probe({})
assert.equal(peer.state,'reachable')
const [offer] = peer.windows
const request = { target:offer.target, grant:offer.grant, intent:'deliver', window:action, context:[],
  task:action === 'continue' ? 'Check the reported issue' : 'Test ' + action }
if (action === 'open') request.revision = revision
else request.parent = offer.current.latest
const sent = await box.delegate(request)
assert.equal(sent.state,'submitted')
const query = { id:sent.id }
let row
do {
  await sleep(50)
  row = await box.status(query)
} while (isPending(row.state))
assert.equal(row.state,'completed',row.code)
assert.deepEqual(row,await mailbox(path).status(query))
assert.equal(row.window_action,action)
assert.equal(row.report_summary.window.action,action)
assert.equal(row.report_summary.window.parent,request.parent)
assert.equal(row.parent,request.parent)
assert.equal(row.evidence.revision,revision)
assert(row.report_summary.commands_checked > 0)
assert(row.returned_path)
assert.equal(row.report_summary.deployment_removed,action === 'close')
const { windows:[{ current }] } = await mailbox(path).probe({})
if (action === 'close') {
  assert.equal(current,undefined)
  assert.equal(row.report_summary.withdrawn_status,404)
} else {
  assert.equal(current.origin,row.report_summary.window.origin)
  assert.equal(current.latest,row.job)
  assert.equal(current.expires_at,row.report_summary.window.expires_at)
}
const history = await mailbox(path).history()
assert(history.deliveries.some(d => d.id === sent.id && d.window_action === action && d.state === 'completed'))
assert.equal(history.deliveries.length,['open','continue','extend','close'].indexOf(action)+1)
console.log('Window interop',action,row.code,row.evidence.cleanup)
