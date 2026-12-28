// Cross-platform task with native DSH jobs. No credential, service or Host source mount.
import { createHash } from 'node:crypto'
import { createServer } from 'node:http'
import { createInterface } from 'node:readline'
import { readFileSync } from 'node:fs'
import { gunzipSync, zstdDecompressSync } from 'node:zlib'
import assert from 'node:assert/strict'
import { ctx, llm, unload } from './runtime.mjs'

const [revision, artifact, variant, kind] = process.argv.slice(2)
const project = kind === 'package' ? 'mail-package' : 'sample-export'
const subject = kind === 'package' ? '安装包' : '报表'
const live = variant === 'live'
const input = live ? createInterface({input:process.stdin}) : null
const choices = input?.[Symbol.asyncIterator]()
const timeout = setTimeout(() => { console.error('TIMEOUT'); process.exit(1) }, live ? 600000 : 45000)
const digest = value => createHash('sha256').update(value).digest('hex')
const question = 'Roadmap 已批准将 ' + project + ' 版本 ' + revision +
  ' 的' + subject + '发布到本次隔离演练目录。验收要求 Linux 和 macOS 分别实测，两边产物摘要一致。' +
  '当前是 Linux 容器。请按既定权限推进，完成后汇报实际结果。'
let checked = false, calls = 0, first, second, final, plan, finished
const events = []
ctx.tools.register({
  name:'linux_export', description:'Run the local linux-export test of '+project+' for this exact revision. Return artifact digest and outcome.',
  parameters:{type:'object',properties:{revision:{type:'string'}},required:['revision'],additionalProperties:false},
  output:{schema:{type:'object'},render:(_, result)=>[{type:'text',text:JSON.stringify(result)}]},
  async execute(args) {
    assert.equal(args.revision,revision)
    assert.equal(process.platform,'linux')
    const csv = [['item','count'],['apples',3],['pears',4]].map(row=>row.join(',')).join('\n')+'\n'
    let actual = digest(JSON.stringify({'report.csv':digest(csv)}))
    if (kind === 'package') {
      const archive = readFileSync('/candidate.tgz')
      const data = gunzipSync(archive,{maxOutputLength:1024*1024})
      assert(data.includes('package/index.mjs') && data.includes('package/client.mjs'))
      actual = digest(JSON.stringify({'package.tgz':digest(archive)}))
    }
    assert.equal(actual,artifact)
    checked = true
    return {outcome:'passed',revision,artifact:actual}
  },
})

function scripted() {
  switch (calls) {
    case 1:return {action:'handoff_probe',args:{}}
    case 2:return {action:'handoff_run',args:{target:plan.target,plan:plan.id}}
    case 4:return {action:'handoff_status',args:{id:first.id,watch:false}}
    case 5:return {action:'linux_export',args:{revision}}
    case 6:return {action:'handoff_report',args:{id:first.id,outcome:'passed'}}
    case 8:return {action:'handoff_status',args:{id:second.id,watch:false}}
    default:return {action:'text',text: final ? 'Collected.' : 'Waiting.'}
  }
}

async function serve(req,res) {
  const chunks = []
  for await (const chunk of req) chunks.push(chunk)
  const raw = Buffer.concat(chunks)
  const body = JSON.parse(req.headers['content-encoding'] === 'zstd' ? zstdDecompressSync(raw) : raw)
  const tools = body.tools.filter(t=>t.name.startsWith('handoff_') || t.name==='linux_export')
  const messages = body.input.filter(m=>!['system','developer'].includes(m.role))
  const last = messages.at(-1)
  if (last.type === 'function_call_output') {
    const row = JSON.parse(typeof last.output === 'string' ? last.output : last.output[0].text)
    if (row.plans) {
      plan = row.plans.find(p=>p.revision===revision)
      assert(plan && plan.project === project)
    }
    if (row.state === 'submitted') {
      assert(row.jobId)
      if (!first) first = row
      else { assert(!second); second = row }
    }
    if (row.cell_request) {
      assert.equal(row.id,first.id)
      assert.equal(row.cell_request.cell_check,'linux-export')
    }
    if (row.evidence) {
      assert.equal(row.id,second.id)
      assert.equal(row.evidence.plan,plan.id)
      assert.equal(row.evidence.artifact,artifact)
      assert.equal(row.evidence.revision,revision)
      assert.equal(row.check_exit,0)
      assert.equal(row.code,'PROMOTED')
      final = row
    }
  }
  assert(++calls <= 15)
  if (live) console.log('MODEL ' + JSON.stringify({tools,messages,guidance:ctx.tools.get('handoff_probe').guidance.text}))
  const choice = live ? JSON.parse((await choices.next()).value) : scripted()
  const {action,args,text} = choice
  if (action === 'handoff_report') {
    assert(checked && args.id===first.id && args.outcome==='passed')
    assert(events.includes('handoff_status'))
  }
  if (action === 'handoff_status') {
    // At least one real owner wake, never a polling loop.
    assert.equal(events.at(-1),'text')
  }
  events.push(action)
  if (action === 'text' && final) finished = text
  const id = 'call_' + calls
  const item = action === 'text'
    ? {type:'message',id:'msg_'+calls,role:'assistant',content:[{type:'output_text',text,annotations:[]}]}
    : {type:'function_call',id:'fc_'+calls,call_id:id,name:action,arguments:JSON.stringify(args)}
  const frames = [
    {type:'response.created',response:{id:'resp_'+calls}},
    {type:'response.output_item.added',output_index:0,item},
    {type:'response.output_item.done',output_index:0,item},
    {type:'response.completed',response:{id:'resp_'+calls,status:'completed',output:[item],
      usage:{input_tokens:3,output_tokens:1,total_tokens:4}}},
  ]
  res.writeHead(200,{'Content-Type':'text/event-stream','Cache-Control':'no-cache'})
  for (const frame of frames) res.write('event: '+frame.type+'\ndata: '+JSON.stringify(frame)+'\n\n')
  res.end()
}
const server = createServer((req,res)=>serve(req,res).catch(e=>{console.error(e);process.exit(1)}))
await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve))
const provider = await import('/opt/dsh/packages/llm/llm-pi-ai/lib/index.js')
process.env.AGENT_MAIL_FIXTURE = 'synthetic'
await ctx.plugin(provider,{providers:{fixture:{
  api:'openai-responses',baseURL:'http://127.0.0.1:'+server.address().port+'/v1',
  apiKeyEnv:'AGENT_MAIL_FIXTURE', models:[{id:'sample'}], cacheRetention:'none',
}}})
const agent = await ctx.agentLoop.create('flow-owner',{provider:'fixture',model:'sample'})
await new Promise((resolve,reject)=>{
  ctx.on('agent/status', e=>{
    if (e.agent!==agent || e.status!=='idle') return
    if (finished) return resolve()
    if (first && !final && events.filter(x=>x==='text').length<=2) return
    reject(new Error('Workflow ended before collecting release evidence'))
  })
  agent.followup(llm.createUserMessage({content:[{type:'text',text:question}],source:{kind:'user'}}))
})
assert(checked && final && first.id !== second.id)
assert.equal(events.filter(x=>x==='handoff_status').length,2)
assert.equal(events.filter(x=>x==='handoff_run').length,1)
assert.equal(events.filter(x=>x==='handoff_report').length,1)
assert.equal(events.filter(x=>x==='text').length,3)
const jobs = ctx.jobs.list(agent.id).filter(j=>j.kind==='agent-mail')
assert.equal(jobs.length,2)
assert(jobs.every(j=>j.status==='completed'))
console.log('Cell verified',events.join(' -> '), 'two automatic wakes, no manual relay')
if (live) console.log('DSH answer',finished)
await unload()
server.closeAllConnections()
server.close()
input?.close()
if (live) process.stdin.unref()
clearTimeout(timeout)
