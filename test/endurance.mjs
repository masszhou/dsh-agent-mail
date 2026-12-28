// Exercise the same mailbox implementation in a separate Node process.
// No model, account, project, or running service is used.
import { createInterface } from 'node:readline'
import { mailbox } from '../index.mjs'

const box = mailbox(process.argv[2])
for await (const line of createInterface({ input: process.stdin })) {
  const { action, args } = JSON.parse(line)
  if (!['submit', 'status', 'probe'].includes(action)) throw new Error('Unsupported test call')
  const result = await box[action](args)
  console.log(JSON.stringify(result))
}
