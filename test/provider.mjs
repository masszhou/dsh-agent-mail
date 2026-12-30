// Test the native DSH provider's real wire schema over container loopback.
// Only synthetic fixtures and this connection exist inside the disconnected Cell.
import { createServer } from 'node:http'
import { createInterface } from 'node:readline'
import { zstdDecompressSync } from 'node:zlib'
import assert from 'node:assert/strict'
import { ctx, llm, unload } from './runtime.mjs'

const [api, scenario, question] = process.argv.slice(2)
const live = Boolean(question)
const input = live ? createInterface({ input: process.stdin }) : null
const choices = input?.[Symbol.asyncIterator]()
const responses = api === 'openai-responses'
let step = 0, submitted, final, reply
const timeout = setTimeout(() => { console.error('TIMEOUT', step); process.exit(1) }, live ? 360000 : 30000)

function frames(call, text) {
  const id = 'call_' + step
  if (responses) {
    const item = call ? { type:'function_call', id:'fc_' + step, call_id:id, ...call } :
      { type:'message', id:'msg_' + step, role:'assistant', content:[{type:'output_text',text,annotations:[]}] }
    return [
      {type:'response.created',response:{id:'resp_' + step}},
      {type:'response.output_item.added',output_index:0,item},
      {type:'response.output_item.done',output_index:0,item},
      {type:'response.completed',response:{id:'resp_' + step,status:'completed',output:[item],
        usage:{input_tokens:3,output_tokens:1,total_tokens:4}}},
    ].map(event => 'event: ' + event.type + '\ndata: ' + JSON.stringify(event) + '\n\n')
  }
  const delta = call ? {tool_calls:[{index:0,id,type:'function',function:call}]} : {content:text}
  return [
    {choices:[{index:0,delta:{role:'assistant',...delta},finish_reason:null}]},
    {choices:[{index:0,delta:{},finish_reason:call ? 'tool_calls':'stop'}],usage:{prompt_tokens:3,completion_tokens:1}},
  ].map(event => 'data: ' + JSON.stringify(event) + '\n\n').concat('data: [DONE]\n\n')
}

function scripted() {
  const task = scenario === 'rejected' ? 'api_key=synthetic-fixture' : 'Return the supplied text'
  if (step === 1) return {action:'handoff_probe',args:{}}
  if (step === 2) return {action:'handoff_submit',args:{target:'host-codex',task,context:['sample']}}
  if (step === 4) return {action:'handoff_status',args:{id:submitted.id,watch:false}}
  return {action:'text',text:step === 3 ? 'Waiting.' : 'Received.'}
}

async function serve(req,res) {
  const data = []
  for await (const chunk of req) data.push(chunk)
  const raw = Buffer.concat(data)
  const body = JSON.parse(req.headers['content-encoding'] === 'zstd' ? zstdDecompressSync(raw) : raw)
  if (step === 0) {
    const prompt = JSON.stringify(body.instructions ?? (responses ? body.input : body.messages)
      .filter(m => ['system','developer'].includes(m.role)))
    for (const phrase of ['autonomously delegate the missing part','inspect handoff_history',
      'one opening request','keep watching that job','cleanup-only review',
      'Do not start a self-continuing goal','reply here in DSH','wait for actual feedback','Verify cleanup separately']) assert(prompt.includes(phrase))
  }
  const tools = body.tools.map(t => responses ? t : t.function).filter(t => t.name.startsWith('handoff_'))
  const submit = tools.find(t => t.name === 'handoff_submit')
  assert.deepEqual(Object.keys(submit.parameters.properties).sort(), ['context','target','task'])
  assert.deepEqual(tools.map(t => t.name).sort(), ['handoff_delegate','handoff_history','handoff_inbox','handoff_probe','handoff_report','handoff_respond',
    'handoff_retry','handoff_run','handoff_status','handoff_submit','handoff_work'])
  for (const [name, keys] of [['handoff_run',['plan','target']], ['handoff_report',['id','outcome']],
    ['handoff_delegate',['bundle','context','grant','intent','parent','resume','revision','target','task','window']],
    ['handoff_work',['action','id','note']], ['handoff_inbox',['action','id','note','target']],
    ['handoff_history',['offset','target']], ['handoff_respond',['id','reply']]]) {
    const schema = tools.find(t => t.name === name).parameters
    assert.deepEqual(Object.keys(schema.properties).sort(), keys)
    assert.deepEqual([...(schema.required ?? [])].sort(), name === 'handoff_history' ? []
      : name === 'handoff_work' ? ['action','id'] : name === 'handoff_inbox' ? ['action']
      : keys.filter(k => !['bundle','revision','window','parent','resume'].includes(k)))
    assert.equal(schema.additionalProperties, false)
    if (name === 'handoff_delegate') {
      const { type, pattern, description } = schema.properties.bundle
      assert.equal(type, 'string')
      assert.match('', new RegExp(pattern))
      assert.match('a'.repeat(64), new RegExp(pattern))
      assert.doesNotMatch('A'.repeat(64), new RegExp(pattern))
      assert.match(description, /input="cell"/)
      assert.match(description, /bundle-<hash>\.json/)
      const commit = schema.properties.revision
      assert.equal(commit.type, 'string')
      assert.match('', new RegExp(commit.pattern))
      assert.match('a'.repeat(40), new RegExp(commit.pattern))
      assert.doesNotMatch('A'.repeat(40), new RegExp(commit.pattern))
      assert.doesNotMatch('a'.repeat(64), new RegExp(commit.pattern))
      assert.match(commit.description, /input="git"/)
    }
  }
  const messages = (responses ? body.input : body.messages).filter(m => !['system','developer'].includes(m.role))
  const last = () => {
    const item = messages.findLast(m => m.role === 'tool' || m.type === 'function_call_output')
    const content = item.output ?? item.content
    return JSON.parse(typeof content === 'string' ? content : content[0].text)
  }
  step++
  assert(step <= 5)
  if (step === 2) {
    const info = last()
    assert.equal(info.state,'reachable')
    assert(info.access.some(t => t.mode === 'text-only'))
  }
  if (step === 3) {
    submitted = last()
    if (scenario === 'rejected') {
      assert(!submitted.jobId && !submitted.id && submitted.sent === false)
      final = submitted
    } else assert(submitted.jobId && submitted.id && submitted.observer)
  }
  if (step === 5) {
    final = last()
    assert.equal(final.id, submitted.id)
  }
  if (live) console.log('MODEL ' + JSON.stringify({tools,messages}))
  const choice = live ? JSON.parse((await choices.next()).value) : scripted()
  const {action,args,text} = choice
  if (scenario === 'scope' && step === 2 && action === 'text') {
    // The sender can explain missing access before creating a delivery.
    final = {state:'not_sent',code:'NO_DELIVERY'}
    reply = text
  } else {
    assert.equal(action, ['handoff_probe','handoff_submit','text','handoff_status','text'][step-1])
  }
  if (step === 4) assert.equal(args.id, submitted.id)
  if (step === 5 || (step === 3 && scenario === 'rejected')) reply = text
  const call = action === 'text' ? null : {name:action,arguments:JSON.stringify(args)}
  res.writeHead(200, {'Content-Type':'text/event-stream','Cache-Control':'no-cache'})
  for (const event of frames(call,text)) res.write(event)
  res.end()
}

const server = createServer((req,res) => serve(req,res).catch(error => {
  console.error(error)
  process.exit(1)
}))
await new Promise(resolve => server.listen(0,'127.0.0.1',resolve))
const provider = await import('/opt/dsh/packages/llm/llm-pi-ai/lib/index.js')
process.env.AGENT_MAIL_FIXTURE = 'synthetic'
await ctx.plugin(provider, { providers: { 'fixture': {
  api, baseURL:'http://127.0.0.1:' + server.address().port + '/v1',
  apiKeyEnv:'AGENT_MAIL_FIXTURE', models:[{id:'sample'}], cacheRetention:'none',
} } })
const agent = await ctx.agentLoop.create('provider-test', { provider:'fixture', model:'sample' })
await new Promise((resolve,reject) => {
  ctx.on('agent/status', e => {
    if (e.agent !== agent || e.status !== 'idle' || step === 3 && submitted?.jobId) return
    if (final) return resolve()
    const events = agent.session.snapshotEvents()
    console.error(events.slice(-3).map(e => JSON.stringify(e).slice(0,400)))
    reject(new Error('Stopped at step ' + step))
  })
  agent.followup(llm.createUserMessage({content:[{type:'text',text:question || 'Send one synthetic task.'}],source:{kind:'user'}}))
})
const events = agent.session.snapshotEvents()
const message = events.findLast(event => event.type === 'assistant/message').data.message
assert.equal(message.content.filter(block => block.type === 'text').map(block => block.text).join('').trim(), reply.trim())
assert.equal(events.filter(event => event.type === 'tool/result').length, scenario === 'rejected' ? 2 : final.state === 'not_sent' ? 1 : 3)
if (scenario === 'scope') {
  assert(['not_sent','blocked'].includes(final.state))
  assert.match(reply, /text-only|仅.*文[字本]|只.*文[字本]|权限|授权|无法访问|无法执行|不能访问|受限|blocked/i)
} else if (scenario === 'rejected') {
  assert.equal(final.state,'not_sent')
  assert.equal(final.code,'SENSITIVE_INPUT')
  assert(final.reason)
} else if (scenario === 'files' || scenario === 'check') {
  if (scenario === 'check') {
    assert.equal(final.code, 'CHECK_PASSED')
    assert.equal(final.check_exit, 0)
    assert.match(reply, /\b0\b/)
  }
  const [reference] = final.result.match(/[0-9a-f]{12}/)
  assert(reply.includes(reference))
} else if (scenario === 'blocked') {
  assert.equal(final.state,'blocked')
  assert.equal(final.code,'MORE_CONTEXT_REQUIRED')
  assert.match(reply,/blocked|MORE_CONTEXT_REQUIRED|受阻|阻塞/i)
} else if (live) {
  assert.match(final.result,/10:15.*10:45/s)
  assert.match(reply,/10:15.*10:45/s)
} else {
  assert.equal(final.result,'sample')
}
console.log(api, scenario, final.state, final.code, 'verified', step, 'requests')
if (live) console.log('DSH answer',reply)
await unload()
server.closeAllConnections()
server.close()
input?.close()
if (live) process.stdin.unref()
clearTimeout(timeout)
