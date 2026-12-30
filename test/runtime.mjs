import assert from 'node:assert/strict'
import { writeFile } from 'node:fs/promises'
const installed = process.env.MAIL_TEST_VERSION
const mail = await import(installed ? 'dsh-agent-mail' : '../index.mjs')
if (installed) {
  const {default: meta} = await import('dsh-agent-mail/package.json', {with:{type:'json'}})
  assert.equal(meta.version, installed)
  assert.equal(meta.name, 'dsh-agent-mail')
  assert.equal(meta.scripts, undefined)
  assert.equal(mail.mailbox, (await import('dsh-agent-mail/mailbox')).mailbox)
  // Some test clients reserve stdout for synchronization with the Host.
  console.error('installed package', meta.version)
}
const load = path => import('/opt/dsh/' + path + '/lib/index.js')
const { Context } = await load('vendor/cordis')
const ctx = new Context()
const llm = await load('packages/llm/llm')
for (const path of ['llm/llm', 'core/session-store', 'session/session-data-persisted', 'session/session-projection',
  'core/system-prompt', 'core/tools', 'core/tool-registry-native', 'core/agent', 'core/agent-loop',
  'jobs/jobs-local', 'jobs/tool-jobs']) {
  const mod = await load('packages/' + path)
  await ctx.plugin(mod.default ?? mod, {})
}
let fiber = await ctx.plugin(mail)
const names = ['handoff_submit','handoff_status','handoff_probe','handoff_retry','handoff_run','handoff_report',
  'handoff_delegate','handoff_respond','handoff_history','handoff_inbox','handoff_work']
for (const name of names) assert(ctx.tools.get(name))
await assert.rejects(writeFile('/run/agent-mail/in/forged', 'x'), e => e.code === 'EROFS' || e.code === 'EACCES')

export { ctx, llm }
export async function reload() {
  await unload()
  fiber = await ctx.plugin(mail)
  for (const name of names) assert(ctx.tools.get(name))
}
export async function unload() {
  await fiber.dispose()
  for (const tool of names) {
    assert.equal(ctx.tools.get(tool), undefined)
  }
  console.log('unloaded')
}
