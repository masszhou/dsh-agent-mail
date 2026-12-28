import assert from 'node:assert/strict'
import { writeFile } from 'node:fs/promises'
import * as mail from '../index.mjs'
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
const fiber = await ctx.plugin(mail)
assert(ctx.tools.get('handoff_submit'))
await assert.rejects(writeFile('/run/agent-mail/in/forged', 'x'), e => e.code === 'EROFS' || e.code === 'EACCES')

export { ctx, llm }
export async function unload() {
  await fiber.dispose()
  for (const tool of ['handoff_submit','handoff_status','handoff_probe']) {
    assert.equal(ctx.tools.get(tool), undefined)
  }
  console.log('unloaded')
}
