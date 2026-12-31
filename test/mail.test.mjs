import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { mkdtemp, mkdir, writeFile, opendir, readdir, readFile, rename, rm, symlink, link } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { apply, mailbox, registerMailbox } from '../index.mjs'
import { isPaused } from '../client.mjs'

const task = { target: 'host-codex', task: 'Summarize', context: ['Data'] }
async function setup(t) {
  const dir = await mkdtemp(tmpdir() + '/mail-')
  t.after(() => rm(dir, { recursive: true }))
  for (const sub of ['in', 'out']) await mkdir(dir + '/' + sub)
  return [dir, mailbox(dir)]
}
for (const name of ['handoff_work', 'handoff_inbox']) {
  test(name + ' discards an optional claim note before sending the strict control', async t => {
    const [dir, box] = await setup(t)
    const tools = new Map()
    registerMailbox({ inject() {}, effect(f) { const clean = f(); if (typeof clean === 'function') t.after(clean) },
      tools: { register(tool) { tools.set(tool.name, tool) } } }, box)
    const exec = { agent: { id: 'successor' }, signal: new AbortController().signal }
    const id = randomUUID(), note = '接管理由', updated_at = '2026-01-01T10:00:00Z'
    const claim = extra => tools.get(name).execute({ id, action: 'claim', note, ...extra }, exec)
    const work = { id, latest:id, owner:'cell', epoch:1, status:'review', budget_seconds:7200,
      remaining_seconds:7160, recovery:'none', updated_at }
    const save = () => name === 'handoff_work'
      ? writeFile(dir+'/in/'+id+'.json', JSON.stringify({v:2,id,job:id,seq:4,mode:'text-only',state:'completed',
          next:'none',code:'ANSWER',result:'Done',updated_at,work}))
      : writeFile(dir+'/in/assignment-'+id+'.json', JSON.stringify({v:1,id,target:'example',sender:'host',
          created_at:updated_at,task:'Read the sample.',owner:work.owner,epoch:work.epoch}))
    await save()
    for (const bad of [{authority:true}, {note:null}, {note:' '}, {note:'界'.repeat(501)}])
      await assert.rejects(claim(bad), /INVALID_HANDOFF/)
    assert.deepEqual(await readdir(dir+'/out'), [])
    const acknowledge = async () => {
      for (let n = 0; n < 100; n++) {
        const file = (await readdir(dir+'/out')).find(f => f.startsWith('control-'))
        if (!file) { await new Promise(resolve => setTimeout(resolve, 10)); continue }
        const raw = JSON.parse(await readFile(dir+'/out/'+file))
        assert.deepEqual(raw,{id:raw.id,action:'claim',work:id,latest:id,epoch:1,owner:hash(exec.agent.id)})
        work.owner = raw.owner
        work.epoch++
        await save()
        await writeFile(dir+'/in/.'+file,JSON.stringify({id:raw.id,ok:true,current:work}))
        await rename(dir+'/in/.'+file,dir+'/in/'+file)
        return
      }
      assert.fail('No claim control')
    }
    const [answer] = await Promise.all([claim(),acknowledge()])
    assert.equal(answer.state, name === 'handoff_work' ? 'completed' : 'assigned')
    assert.match(answer.claim_note, /discarded/i)
    assert.ok(!JSON.stringify(answer).includes(note))
    assert.equal((await claim({note:'api_key=synthetic'})).code, 'SENSITIVE_INPUT')
    assert.equal((await readdir(dir+'/out')).length,1)
  })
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
      assert.deepEqual(hello.versions,[2,3,4,5,6])
      assert.equal(file, 'hello-' + hello.id + '.json')
      const row = { hello: 1, id: hello.id, selected: 2, busy: false, targets: ['editor'],
        max_request_bytes: 4096, max_result_bytes: 2048, ttl_seconds: 3600, ...reply }
      await writeFile(dir + '/in/.' + file, JSON.stringify(row))
      await rename(dir + '/in/.' + file, dir + '/in/' + file)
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
  assert.equal(info.protocol,2)
  assert.deepEqual(info.targets, ['editor'])
  assert.equal(info.access[0].mode, 'unknown')
  const [capable] = await Promise.all([box.probe({}), serveProbe(dir, {access:['files-read']})])
  assert.equal(capable.access[0].mode, 'files-read')
  for (const access of [[], ['operator'], ['text-only','files-read'], ['__proto__'], false]) {
    await assert.rejects(Promise.all([box.probe({}), serveProbe(dir, {access})]), /INVALID_HANDOFF/)
  }
  assert(!('private' in info))
  assert.deepEqual(await readdir(dir + '/out'), [])
  await assert.rejects(Promise.all([box.probe({}), serveProbe(dir, {id:'wrong'})]))
  await assert.rejects(Promise.all([box.probe({}), serveProbe(dir, {targets:['../x']})]))
  const [incompatible] = await Promise.all([box.probe({}), serveProbe(dir, {selected:0})])
  assert.equal(incompatible.state, 'incompatible')
})

test('retry requires a real terminal receipt and derives the previous job from it', async t => {
  const [dir, box] = await setup(t)
  const {id} = await box.submit(task)
  const job = '00000000-0000-4000-8000-000000000002'
  assert.equal((await box.retry({id:job})).code, 'NOT_RETRYABLE')
  assert.equal((await box.retry({id})).code, 'NOT_RETRYABLE')
  const path = dir + '/in/' + id + '.json'
  let seq = 0
  for (const state of ['running', 'unknown', 'needs_decision', 'completed']) {
    await writeFile(path, JSON.stringify({v:2,id,job,seq:++seq,state,code:'FIXTURE',next:'none',
      updated_at:'2030-01-01T10:00:00Z'}))
    if (state !== 'completed') assert.equal((await box.retry({id})).code, 'NOT_RETRYABLE')
  }
  await assert.rejects(box.retry({id,task:'Different'}))
  assert.equal((await readdir(dir + '/out')).length, 1)
  const repeat = await box.retry({id})
  assert.equal(repeat.state,'submitted')
  const letter = JSON.parse(await readFile(dir + '/out/' + repeat.id + '.json','utf8'))
  assert.equal(letter.previous,job)
  assert.equal(letter.task,task.task)
  assert.deepEqual(letter.context,task.context)
  await rm(path)
  assert.equal((await box.retry({id})).code, 'NOT_RETRYABLE')
})

test('refused deliveries never provide an automatic retry link', async t => {
  const [dir, box] = await setup(t)
  const {id} = await box.submit(task)
  for (const code of ['BAD_PREVIOUS','ID_CONFLICT','SENSITIVE_INPUT']) {
    await writeFile(dir + '/in/' + id + '.reject', JSON.stringify({id,code}))
    const denied = await box.status({id})
    assert.equal(denied.state, 'rejected')
    assert.equal(denied.code, code)
    assert(denied.reason)
    assert.equal((await box.retry({id})).code, 'NOT_RETRYABLE')
  }
  assert.equal((await readdir(dir + '/out')).length, 1)
})

test('check claims require a matching Host mode and verified exit status', async t => {
  const [dir, box] = await setup(t)
  const {id} = await box.submit(task)
  const row = { v:2,id,job:id,seq:4,mode:'isolated-check',state:'completed',code:'CHECK_PASSED',
    check_exit:0,next:'none',updated_at:'2030-01-01T10:00:00Z' }
  const path = dir + '/in/' + id + '.json'
  for (const extra of [{mode:'unknown'}, {mode:'text-only'}, {check_exit:false}, {check_exit:12},
                       {check_exit:undefined}, {code:'CHECK_FAILED'}, {state:'blocked'}]) {
    await writeFile(path, JSON.stringify({...row,...extra}))
    await assert.rejects(box.status({id}), /INVALID_HANDOFF/)
  }
  await writeFile(path, JSON.stringify(row))
  assert.equal((await box.status({id})).check_exit, 0)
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

function offer(mode = 'host-verify', check = null) {
  const plan = { target:'operator', id:'d'.repeat(64), project:'sample', revision:'e'.repeat(64),
    cell_check:check, expires_at:new Date(Date.now()+3600000).toISOString().slice(0,19)+'Z' }
  const peer = { selected:3, targets:[plan.target], access:[mode], plans:[plan] }
  const args = { target:plan.target, plan:plan.id }
  const detail = { ...args, project:plan.project, revision:plan.revision }
  return { peer, plan, args, detail }
}

async function exchange(dir, peer, action) {
  const [delivery] = await Promise.all([action,serveProbe(dir,peer)])
  return delivery
}

async function respond(dir, request, changes) {
  const row = { v:2, id:request.id, job:request.id, seq:2, state:'blocked', code:'CELL_CHECK_REQUIRED',
    mode:'host-verify', next:'dsh', updated_at:request.created_at, ...changes }
  await writeFile(dir+'/in/'+request.id+'.json', JSON.stringify(row))
}

test('probe exposes bounded aliases and plan IDs, never Host-only configuration', async t => {
  const [dir, box] = await setup(t)
  const { peer, plan } = offer()
  const info = await exchange(dir,peer,box.probe({}))
  assert.equal(info.protocol,3)
  assert.deepEqual(info.plans,[plan])
  for (const extra of [{selected:2}, {selected:6}, {access:['text-only']}, {plans:[plan,plan]}, {plans:[null]}, {plans:null}, {plans:'run'}]) {
    await assert.rejects(exchange(dir,{...peer,...extra},box.probe({})), /INVALID_HANDOFF/)
  }
  for (const extra of [{id:'a'.repeat(63)}, {revision:'HEAD'}, {project:'../elsewhere'},
    {target:'unknown'}, {cell_check:'run anything'}, {secret:'fixture'}, {expires_at:'2030-02-31T12:15:00Z'}]) {
    await assert.rejects(exchange(dir,{...peer,plans:[{...plan,...extra}]},box.probe({})), /INVALID_HANDOFF/)
  }
  assert.deepEqual(await readdir(dir+'/out'),[])
})

test('a plan needs a fresh matching offer, exact arguments and a dedicated tool', async t => {
  const [dir, box] = await setup(t)
  const { peer, plan, args } = offer()
  for (const extra of [{plan:'x'},{target:'../missing'},{approve:true},{task:'other'},{previous:'old'}, {context:[]}]) {
    await assert.rejects(box.run({...args,...extra}), /INVALID_HANDOFF/)
  }
  for (const token of ['run:'+plan.id, 'report:00000000-0000-4000-8000-000000000001:'+plan.id+':passed']) {
    await assert.rejects(box.submit({target:plan.target,task:token}), /INVALID_HANDOFF/)
  }
  for (const fresh of [{}, {...peer,plans:[]}, {...peer,plans:[{...plan,id:'a'.repeat(64)}]},
    {...peer,plans:[{...plan,expires_at:'2000-01-01T10:00:00Z'}]}]) {
    const result = await exchange(dir,fresh,box.run(args))
    assert.equal(result.code,'PLAN_UNAVAILABLE')
    assert.equal(result.sent,false)
  }
  assert.equal((await box.run(args,{timeout:10})).sent,false)
  assert.deepEqual(await readdir(dir+'/out'),[])
})

test('Cell response binds a live parent job to a fresh matching plan and can advance it only one step', async t => {
  const [dir, box] = await setup(t)
  const { peer, plan, args, detail } = offer('host-release','linux-build')
  const run = await exchange(dir,peer,box.run(args))
  const id = run.id
  const letter = JSON.parse(await readFile(dir+'/out/'+id+'.json'))
  assert.equal(letter.task,'run:'+plan.id)
  assert.deepEqual(letter.context,[])
  assert(!('previous' in letter))
  const report = {id,outcome:'passed'}
  assert.equal((await box.report(report)).code,'NOT_REPORTABLE')
  const job = '00000000-0000-4000-8000-000000000001'
  const request = {...detail,cell_check:plan.cell_check}
  await respond(dir,run,{job,mode:'host-release',result:JSON.stringify(request)})
  const receipt = await box.status({id})
  assert.deepEqual(receipt.cell_request,request)
  assert(!('result' in receipt))
  assert.equal((await box.retry({id})).code,'NOT_RETRYABLE')
  for (const bad of [{outcome:'unchecked'}, {id:job,output:'untrusted'}, {id:'x'}, {command:'x'}]) {
    await assert.rejects(box.report({...report,...bad}), /INVALID_HANDOFF/)
  }
  for (const mismatch of [{plans:[]},{access:['host-verify']},{plans:[{...plan,cell_check:'other'}]},
    {plans:[{...plan,revision:'a'.repeat(64)}]}]) {
    assert.equal((await exchange(dir,{...peer,...mismatch},box.report(report))).code,'PLAN_UNAVAILABLE')
  }
  const attempts = await exchange(dir,peer,Promise.all([box.report(report),box.report(report)]))
  const reply = attempts.find(r => r.state === 'submitted')
  assert(reply)
  assert.equal(attempts.find(r => r.sent === false)?.code,'REPORT_IN_PROGRESS')
  assert.deepEqual(await box.report(report),{state:'not_sent',code:'REPORT_ALREADY_SUBMITTED',sent:false,continuation:reply.id})
  const local = JSON.parse(await readFile(dir+'/out/'+reply.id+'.json'))
  assert.equal(local.task, ['report',job,plan.id,'passed'].join(':'))
  assert.deepEqual(local.context,[])
  assert(!('previous' in local))
  const reported = {job,seq:3,mode:'host-release',code:'CELL_REPORTED'}
  for (const continuation of [id,job,'missing']) {
    await respond(dir,run,{...reported,result:JSON.stringify({...detail,continuation})})
    await assert.rejects(box.status({id}),/INVALID_HANDOFF/)
  }
  await respond(dir,run,{...reported,result:JSON.stringify({...detail,continuation:reply.id})})
  const followed = await mailbox(dir).status({id})
  assert.equal(followed.continuation,reply.id)
  assert(!('cell_request' in followed))
  assert.deepEqual(await mailbox(dir).report(report),{state:'not_sent',code:'CELL_REPORTED',continuation:reply.id,sent:false})
  await respond(dir,reply,{mode:'host-release',result:JSON.stringify(request)})
  await assert.rejects(box.status({id:reply.id}), /INVALID_HANDOFF/)
  const proof = {...detail,artifact:'9'.repeat(64)}
  await respond(dir,reply,{mode:'host-release',state:'completed',code:'PROMOTED',next:'none',check_exit:0,result:JSON.stringify(proof)})
  const complete = await box.status({id:reply.id})
  assert.deepEqual(complete.evidence,proof)
  assert(!('cell_request' in complete || 'result' in complete))
  assert.equal((await box.retry({id:reply.id})).code,'NOT_RETRYABLE')
  assert.equal((await box.report({id:reply.id,outcome:'passed'})).code,'NOT_REPORTABLE')
  await rm(dir+'/in/'+id+'.json')
  assert.equal((await box.report(report)).code,'NOT_REPORTABLE')
  assert.equal((await readdir(dir+'/out')).length,2)
})

test('a Cell failure cannot be claimed as successful Host verification', async t => {
  const [dir, box] = await setup(t)
  const { peer, plan, args, detail } = offer('host-verify','test')
  const run = await exchange(dir,peer,box.run(args))
  const request = {...detail,cell_check:plan.cell_check}
  for (const bad of [{cell_check:'other'}, {cell_check:'../../cmd'}, {target:'wrong'}, {path:'hidden'},
    {plan:'b'.repeat(64)}, {revision:'0'.repeat(64)}, {project:'other'}]) {
    await respond(dir,run,{result:JSON.stringify({...request,...bad})})
    await assert.rejects(box.status({id:run.id}), /INVALID_HANDOFF/)
  }
  await respond(dir,run,{result:JSON.stringify(request)})
  const reply = await exchange(dir,peer,box.report({id:run.id,outcome:'failed'}))
  await respond(dir,reply,{state:'completed',code:'HOST_VERIFIED',next:'none',check_exit:0,
    result:JSON.stringify({...detail,artifact:'9'.repeat(64)})})
  await assert.rejects(box.status({id:reply.id}),/INVALID_HANDOFF/)
  await respond(dir,reply,{code:'CELL_CHECK_FAILED'})
  assert.equal((await box.status({id:reply.id})).state,'blocked')
})

test('Host proof must match real local delivery, paused approval resumes same ID and a zero exit alone is insufficient', async t => {
  const [dir, box] = await setup(t)
  const {peer,args,detail} = offer()
  const run = await exchange(dir,peer,box.run(args))
  const id = run.id
  const proof = {...detail,artifact:'9'.repeat(64)}
  const success = {seq:6,state:'completed',code:'HOST_VERIFIED',next:'none',check_exit:0,result:JSON.stringify(proof)}
  for (const bad of [{code:'PROMOTED'}, {code:'ALREADY_PROMOTED'}, {code:'ANSWER'}, {mode:'text-only'}, {mode:undefined},
    {check_exit:false}, {check_exit:7}, {next:'dsh'}, {state:'running'}, {result:undefined}, {result:'not JSON'},
    {result:JSON.stringify({...proof,plan:'b'.repeat(64)})}, {result:JSON.stringify({...proof,command:'x'})},
    {result:JSON.stringify({...proof,artifact:'bad'})}]) {
    await respond(dir,run,{...success,...bad})
    await assert.rejects(box.status({id}),/INVALID_HANDOFF/)
  }
  await respond(dir,run,{state:'needs_decision',next:'host',code:'HOST_AUTH_REQUIRED'})
  assert.equal((await box.status({id})).state,'needs_decision')
  assert.equal((await box.retry({id})).code,'NOT_RETRYABLE')
  await respond(dir,run,{seq:3,state:'accepted',next:'host',code:'HOST_RESUMED'})
  assert.equal((await box.status({id})).state,'accepted')
  await respond(dir,run,{seq:5,state:'running',next:'host',code:'HOST_CHECK_PASSED',check_exit:0})
  assert.equal((await box.status({id})).state,'running')
  await respond(dir,run,success)
  assert.deepEqual((await box.status({id})).evidence,proof)
  assert.deepEqual((await mailbox(dir).status({id})).evidence,proof)
  await writeFile(dir+'/out/'+id+'.json',JSON.stringify({v:2,id,target:args.target,context:[],task:'fake'}))
  await assert.rejects(mailbox(dir).status({id}),/INVALID_HANDOFF/)
})

function grantOffer(scope = 'deliver', runtime = 'macos') {
  const grant = { target:'worker', id:'4'.repeat(64), project:'sample', scope, runtime }
  const peer = { selected:4, targets:[grant.target], access:['host-agent'], grants:[grant] }
  const args = { target:grant.target, grant:grant.id, intent:scope, task:'Verify the sample', context:['test input'] }
  const evidence = { target:args.target, grant:args.grant, project:grant.project, intent:args.intent, runtime,
    snapshot:'a'.repeat(64), commands:1, trace:'b'.repeat(64), summary:'Sample output' }
  if (runtime==='isolated-linux' || runtime==='host-cli') evidence.cleanup='removed'
  return { grant, peer, args, evidence }
}

function cellOffer(scope = 'inspect', runtime = 'macos') {
  const offer = grantOffer(scope, runtime)
  offer.grant.input = 'cell'
  return offer
}

function reportOffer({ git = true, scope = 'inspect', staging = false, runtime = 'isolated-linux' } = {}) {
  const offer = grantOffer(scope, runtime)
  offer.peer.selected = 5
  offer.grant.report = true
  if (staging) offer.grant.staging = true
  if (git) {
    Object.assign(offer.grant, {input:'git',ref:'refs/heads/topic/review-1'})
    Object.assign(offer.evidence, {revision:'c'.repeat(40),tree:'d'.repeat(40)})
  }
  return offer
}

function documentFor(job, evidence) {
  const { target, grant, snapshot, trace, commands, revision, tree } = evidence
  return { job, target, grant, snapshot, trace, commands, revision, tree,
    source:[{path:'src/readme.txt',sha256:'2'.repeat(64),size:7,mode:'100644'}],
    steps:[{action:'verify',exit:0,verified:true,program_sha256:'3'.repeat(64),output_sha256:'4'.repeat(64),
      program:'private command preview',output:'untrusted output preview'}] }
}

const hash = raw => createHash('sha256').update(raw).digest('hex')
const inspected = proof => ({mode:'host-agent',state:'completed',code:'AGENT_EXECUTED',check_exit:0,next:'none',
  result:JSON.stringify(proof)})

function invalidReport(row) {
  assert.equal(row.state, 'unconfirmed')
  assert.equal(row.code, 'REPORT_UNVERIFIED')
  assert.equal(row.next, 'host')
  assert.match(row.reason, /Do not .*resubmit/)
  for (const key of ['result','evidence','partial_evidence','cell_request','report_path','report_summary','returned_path']) {
    assert(!Object.hasOwn(row,key))
  }
}

function tracedDocument(job, evidence) {
  // Independent vectors from Python json.dumps with ensure_ascii=False,
  // sort_keys=True and separators=(',',':'). Preserve numeric keys as strings.
  const paths = ['2','10','文/π"one','𐀀','Ａ','__proto__','src/e\u0301','README']
  const source = paths.map(path => ({path,sha256:hash(path),size:Buffer.byteLength(path),mode:'100644'}))
  const exact = (program,output,exit) => ({action:'run',exit,verified:false,program,output,
    program_view:'exact',output_view:'exact',program_sha256:hash(program),output_sha256:hash(output),
    program_display_sha256:hash(program),output_display_sha256:hash(output)})
  const steps = [
    exact('test -s sample','警告\n',1),
    {action:'run',exit:0,verified:false,program_view:'withheld',output_view:'withheld',
      program_sha256:hash('private command'),output_sha256:hash('private output')},
    exact('true','',0),
    {...exact('verify && echo [marker]','verification\n[truncated]',0),action:'verify',verified:true,
      program_view:'redacted',output_view:'redacted',program_sha256:hash('verify && echo marker'),
      output_sha256:hash('verification succeeded\nmarker')},
  ]
  return {...documentFor(job,evidence),source,steps,commands:steps.length,trace_format:'steps-v1',
    snapshot:'5cec5341bb20680e059110bfe59e0a4f0e4f8167556f6b8ffe5e5c3d0e722a9f',
    trace:'86955276b179fb1c84b9b3b1bbaa4488f5596c4778291896782300ddb8e33ac4'}
}

test('steps-v1 matches Python source ordering, trace and UTF-8 previews without exposing them', async t => {
  const [dir, box] = await setup(t)
  const {args,peer,grant,evidence} = reportOffer({runtime:'host-cli',scope:'deliver'})
  grant.share = 'cell'
  const delivery = await exchange(dir,peer,box.delegate(args))
  const {id} = delivery
  const doc = tracedDocument(id,evidence)
  const {snapshot,trace,commands} = doc
  const bytes = JSON.stringify(doc)
  const file = '{"note.txt":"example"}'
  await writeFile(dir+'/in/report-'+id+'.json',bytes)
  await writeFile(dir+'/in/delivery-'+id+'.json',file)
  await respond(dir,delivery,delivered({...evidence,snapshot,trace,commands,report:hash(bytes)},file))
  for (const client of [box,mailbox(dir)]) {
    const row = await client.status({id})
    assert.equal(row.state,'completed')
    assert.equal(row.evidence.trace,trace)
    assert.deepEqual(row.report_summary,{source_files:8,steps:4,nonzero_exits:1,verified_steps:1,
      trace_format:'steps-v1',snapshot_verified:true,commands_checked:4,
      program_views:{exact:2,redacted:1,withheld:1},output_views:{exact:2,redacted:1,withheld:1}})
    assert.match(row.reason,/program_display_sha256/)
    assert.match(row.reason,/output_display_sha256/)
    assert.match(row.reason,/Only exact views/)
    assert.doesNotMatch(JSON.stringify(row),/verify && echo|truncated\]|警告|README|private output/)
  }
})

test('trace-v1 is an optional bounded index, including on a fresh session with no original grant', async t => {
  const [dir, box] = await setup(t)
  const {args,peer,evidence} = reportOffer({runtime:'host-cli'})
  const delivery = await exchange(dir,peer,box.delegate(args))
  const {id} = delivery
  const doc = tracedDocument(id,evidence)
  const {snapshot,trace,commands} = doc
  const signals = [
    {step:2,op:3,layer:'client',phase:'return',reason:'timeout'},
    {step:2,op:1,layer:'upstream',phase:'error',status:502,reason:'timeout',line:48},
    {step:2,op:1,layer:'edge',phase:'return',status:504},
    {step:2,op:1,layer:'client',phase:'return',status:200,expected:204},
  ]
  const events = [
    {step:1,op:2,layer:'service',phase:'start',expected:404},
    {step:1,op:2,layer:'service',phase:'return',status:404},
    {step:1,op:1,layer:'client',phase:'start'},
    ...signals,
    ...Array.from({length:249}, (_,i) => ({step:4,op:999999-i,layer:'verify',phase:'error',line:1000000})),
  ]
  doc.diagnostics = {format:'trace-v1',limited:true,events}
  const raw = JSON.stringify(doc)
  const path = dir+'/in/report-'+id+'.json'
  await writeFile(path,raw)
  await respond(dir,delivery,inspected({...evidence,snapshot,trace,commands,report:hash(raw)}))
  for (const client of [box,mailbox(dir)]) {
    const row = await client.status({id})
    assert.equal(row.state,'completed')
    assert.deepEqual(row.report_summary.diagnostics,{format:'trace-v1',source:'task_reported',limited:true,
      event_count:256,signals:events.slice(3,9),omitted_signals:247})
    assert.match(row.reason,/task-reported leads/)
    assert.doesNotMatch(JSON.stringify(row),/verify && echo|private output|警告/)
  }
  events[3].reason = 'reset'
  await writeFile(path,JSON.stringify(doc))
  invalidReport(await box.status({id}))
  assert.deepEqual(await readdir(dir+'/out'),[id+'.json'])
})

test('trace-v1 rejects malformed, unbound, untyped or excessive diagnostics even with a matching report hash', async t => {
  const [dir, box] = await setup(t)
  const {args,peer,evidence} = reportOffer({runtime:'host-cli'})
  const delivery = await exchange(dir,peer,box.delegate(args))
  const {id} = delivery
  const doc = tracedDocument(id,evidence)
  const {snapshot,trace,commands} = doc
  const event = {step:2,op:1,layer:'tool',phase:'error',reason:'exit'}
  const good = {format:'trace-v1',limited:false,events:[event]}
  let seq = 0
  async function check(diagnostics, edits={}) {
    const raw = JSON.stringify({...doc,diagnostics,...edits})
    await writeFile(dir+'/in/report-'+id+'.json',raw)
    await respond(dir,delivery,{...inspected({...evidence,snapshot,trace,commands,report:hash(raw)}),seq:++seq})
    const row = await box.status({id})
    invalidReport(row)
    assert.doesNotMatch(JSON.stringify(row),/injected/)
  }
  await check(good,{trace_format:undefined})
  for (const bad of [null, [], {...good,format:'unknown'}, {...good,limited:1}, {...good,events:{}},
    {...good,extra:'injected'}, {...good,events:Array(257).fill(event)}, {...good,events:[null]},
    {...good,events:[event,{...event,step:1}]}]) await check(bad)
  for (const invalid of [{step:0},{step:5},{step:true},{step:'1'},{step:1.2},{op:0},{op:1000000},{op:null},
    {layer:'injected'},{phase:'__proto__'},{reason:'injected'},{reason:['timeout']},{line:0},{line:1000001},
    {status:99},{status:600},{status:'502'},{expected:false},{expected:600},{status:201,phase:'start'},
    {status:201,phase:'skip'},{url:'injected'}])
    await check({...good,events:[event,{...event,...invalid}]})
})

test('trace-v1 diagnosis guidance is registered before the first tool call in a new session', () => {
  const tools = new Map()
  apply({effect:fn=>fn(), tools:{register:tool=>tools.set(tool.name,tool)}, inject:()=>{}})
  const guide = tools.get('handoff_probe').guidance.text
  assert.match(guide,/delivery ID and job ID/)
  assert.match(guide,/report_summary\.diagnostics/)
  assert.match(guide,/smallest local check/)
  assert.match(guide,/Never automatically resubmit, reopen a window or rerun the full test/)
  assert.match(tools.get('handoff_status').description,/task-reported events/)
})

test('steps-v1 rejects tampered command order, manifest, original hashes, views and display digests', async t => {
  const [dir, box] = await setup(t)
  const {args,peer,evidence} = reportOffer()
  const delivery = await exchange(dir,peer,box.delegate(args))
  const {id} = delivery
  const doc = tracedDocument(id,evidence)
  const {snapshot,trace,commands} = doc
  let seq = 0
  async function check(change) {
    const altered = structuredClone(doc)
    change(altered)
    const raw = JSON.stringify(altered)
    await writeFile(dir+'/in/report-'+id+'.json',raw)
    await respond(dir,delivery,{...inspected({...evidence,snapshot,trace,commands,report:hash(raw)}),seq:++seq})
    invalidReport(await box.status({id}))
  }
  for (const invalid of ['steps-v2','',1,null]) await check(r => { r.trace_format = invalid })
  await check(r => { r.partial = true })
  await check(r => { r.source[0].path = 'other' })
  await check(r => { r.source[1].sha256 = 'f'.repeat(64) })
  await check(r => { r.source.pop() })
  await check(r => { [r.steps[0],r.steps[1]] = [r.steps[1],r.steps[0]] })
  await check(r => { r.steps[0].exit = 0 })
  await check(r => { r.steps[1].program_sha256 = 'e'.repeat(64) })
  await check(r => { r.steps[3].verified = false })
  for (const field of ['program','output']) {
    const display = field + '_display_sha256'
    const view = field + '_view'
    await check(r => { delete r.steps[0][view] })
    await check(r => { r.steps[0][view] = 'truncated' })
    await check(r => { r.steps[0][view] = '__proto__' })
    await check(r => { r.steps[0][field] += ' ' })
    await check(r => { r.steps[3][view] = 'exact' })
    await check(r => { delete r.steps[3][display] })
    await check(r => { delete r.steps[3][field] })
    await check(r => { r.steps[3][display] = 'a'.repeat(64) })
    await check(r => { r.steps[3][field] = '\ud800'; r.steps[3][display] = hash('\ud800') })
    await check(r => { r.steps[1][field] = '' })
    await check(r => { r.steps[1][display] = hash('') })
  }
  assert.equal((await box.retry({id})).code,'NOT_RETRYABLE')
  assert.deepEqual(await readdir(dir+'/out'),[id+'.json'])
})

test('AGENT_INCOMPLETE keeps verified partial results without declaring success or permitting retries', async t => {
  const [dir,box] = await setup(t)
  const {args,peer,grant,evidence} = reportOffer({runtime:'host-cli',scope:'deliver',staging:true})
  grant.share = 'cell'
  const delivery = await exchange(dir,peer,box.delegate(args))
  const {id} = delivery
  const doc = tracedDocument(id,evidence)
  doc.steps.pop()
  doc.partial = true
  doc.commands = doc.steps.length
  doc.trace = hash(JSON.stringify(doc.steps.map(s => [s.action,s.program_sha256,s.exit,s.output_sha256,s.verified])))
  const {snapshot,trace,commands} = doc
  let seq = 0
  async function save(deployment, edits={}, envelope={}) {
    const raw = JSON.stringify({...doc,deployment})
    await writeFile(dir+'/in/report-'+id+'.json',raw)
    const proof = {...evidence,snapshot,trace,commands,report:hash(raw),...edits}
    await respond(dir,delivery,{mode:'host-agent',state:'blocked',next:'host',code:'AGENT_INCOMPLETE',
      result:JSON.stringify(proof),seq:++seq,...envelope})
    return box.status({id})
  }
  for (const envelope of [{mode:'text-only'},{mode:undefined},{state:'completed'},{next:'dsh'},{check_exit:0},{check_exit:2}]) {
    await assert.rejects(save(undefined,{},envelope),/INVALID_HANDOFF/)
  }
  for (const edits of [{artifact:'f'.repeat(64)},{returned:'f'.repeat(64)},{commands:0}]) {
    await assert.rejects(save(undefined,edits),/INVALID_HANDOFF/)
  }
  invalidReport(await save(undefined,{report:undefined}))
  for (const flag of [false,undefined,1,'true']) {
    doc.partial = flag
    invalidReport(await save())
  }
  doc.partial = true
  const deployed = {kind:'host-cli',removed:true,ports_closed:true,tls_verified:true,status:200,bytes:5,
    response_sha256:hash('ready'),path:'/health'}
  for (const bad of [{removed:false},{tls_verified:false},{ports_closed:false},{status:500}])
    invalidReport(await save({...deployed,...bad}))
  for (const deployment of [undefined,deployed]) {
    const row = await save(deployment)
    assert.equal(row.state,'blocked')
    assert.equal(row.next,'host')
    assert.equal(row.code,'AGENT_INCOMPLETE')
    assert.equal(row.partial_evidence.commands,3)
    assert.equal(row.report_path,dir+'/in/report-'+id+'.json')
    assert.equal(row.report_summary.commands_checked,3)
    assert.equal(row.report_summary.verified_steps,0)
    assert.equal(row.report_summary.deployment_removed,deployment?.removed)
    assert.equal(row.trust,'untrusted_data')
    assert.match(row.reason,/incomplete.*Do not mark.*passed/)
    for (const key of ['evidence','cell_request','result','returned_path','check_exit']) assert(!(key in row))
    assert.deepEqual(await mailbox(dir).status({id}),row)
  }
  const observations = JSON.stringify({'observations.json':'{"measured":true}'})
  const path = dir+'/in/delivery-'+id+'.json'
  doc.partial_returned = hash(observations)
  doc.diagnostics = {format:'trace-v1',limited:false,events:[
    {step:1,op:3,layer:'build',phase:'error',reason:'dependency'},
  ]}
  assert.equal((await save(deployed)).code,'RETURN_UNVERIFIED')
  await writeFile(path,observations)
  const incomplete = await box.status({id})
  assert.equal(incomplete.returned_path,path)
  assert.equal(incomplete.report_summary.partial_returned,hash(observations))
  assert.deepEqual(incomplete.report_summary.diagnostics.signals,doc.diagnostics.events)
  assert.equal(incomplete.state,'blocked')
  assert.equal(incomplete.evidence,undefined)
  assert.match(incomplete.reason,/incomplete.*Partial observations/)
  assert.deepEqual(await mailbox(dir).status({id}),incomplete)
  await writeFile(path,'{}')
  assert.equal((await box.status({id})).code,'RETURN_UNVERIFIED')
  await writeFile(path,observations)
  assert.equal((await box.retry({id})).code,'NOT_RETRYABLE')
  assert.equal((await box.respond({id,reply:'more'})).code,'NOT_RESPONDABLE')
  await rm(dir+'/in/'+id+'.json')
  assert.equal((await box.status({id})).cached,true)
  await rm(dir+'/in/report-'+id+'.json')
  invalidReport(await box.status({id}))
  assert.deepEqual(await readdir(dir+'/out'),[id+'.json'])
})

test('v5 advertises Host branches and reports without private configuration or v4 downgrade', async t => {
  const [dir, box] = await setup(t)
  const { grant, peer } = reportOffer({staging:true})
  const selected = await exchange(dir, {...peer, repository:'private'}, box.probe({}))
  assert.equal(selected.protocol,5)
  assert.deepEqual(selected.grants,[grant])
  assert(!('repository' in selected || 'bundle_instructions' in selected))
  await assert.rejects(exchange(dir,{...peer,selected:4},box.probe({})), /INVALID_HANDOFF/)
  for (const bad of [{repository:'private'}, {path:'internal'}, {report:false}, {report:undefined}, {staging:1},
    {runtime:'macos'}, {input:'cell'}, {input:undefined}, {ref:undefined}, {ref:'HEAD'}, {ref:'refs/tags/release'},
    {ref:'refs/heads/a/../b'}, {ref:'refs/heads/a/.hidden'}, {ref:'refs/heads/main.lock'},
    {ref:'refs/heads/a//b'}, {ref:'refs/heads/a b'}, {ref:'refs/heads/'+'a'.repeat(201)}]) {
    await assert.rejects(exchange(dir,{...peer,grants:[{...grant,...bad}]},box.probe({})), /INVALID_HANDOFF/)
  }
  const other = grantOffer('inspect','isolated-linux')
  await assert.rejects(exchange(dir,{...other.peer,selected:5,grants:[{...other.grant,staging:true}]},
    box.probe({})), /INVALID_HANDOFF/)
  assert.deepEqual(await readdir(dir+'/out'),[])
})

test('host-cli requires a v5 Git grant and describes native Mac access only for that target', async t => {
  const [dir, box] = await setup(t)
  const { grant, peer } = reportOffer({runtime:'host-cli',scope:'deliver',staging:true})
  grant.share = 'cell'
  const linux = {...grant,target:'offline',id:'8'.repeat(64),runtime:'isolated-linux'}
  const info = await exchange(dir,{...peer,targets:[linux.target,grant.target],
    access:['host-agent','host-agent'],grants:[grant,linux]},box.probe({}))
  assert.deepEqual(info.grants,[grant,linux])
  assert.match(info.access[1].scope,/Codex CLI runs directly on the Mac.*local tools and network access/)
  assert.match(info.access[0].scope,/offline Linux/)
  assert.doesNotMatch(info.access[0].scope,/Codex CLI/)
  await assert.rejects(exchange(dir,{...peer,selected:4},box.probe({})), /INVALID_HANDOFF/)
  for (const bad of [{input:undefined,ref:undefined},{input:'cell',ref:undefined},{report:undefined},
    {report:false},{staging:false},{ref:undefined},{repository:'private'},{runtime:'toString'}]) {
    await assert.rejects(exchange(dir,{...peer,grants:[{...grant,...bad}]},box.probe({})), /INVALID_HANDOFF/)
  }
  assert.deepEqual(await readdir(dir+'/out'),[])
})

test('host-cli checks cleanup on Cell questions and resumes the same Git snapshot without staging', async t => {
  const [dir, box] = await setup(t)
  const {args, peer, evidence} = reportOffer({runtime:'host-cli'})
  const first = await exchange(dir,peer,box.delegate(args))
  const ask = {mode:'host-agent',code:'CELL_INPUT_REQUIRED'}
  for (const cleanup of [undefined, 'pending']) {
    await respond(dir,first,{...ask,result:JSON.stringify({...evidence,commands:0,cleanup})})
    await assert.rejects(box.status({id:first.id}),/INVALID_HANDOFF/)
  }
  await respond(dir,first,{...ask,result:JSON.stringify({...evidence,commands:0})})
  const resumed = mailbox(dir)
  const next = await exchange(dir,peer,resumed.respond({id:first.id,reply:'Observed ready'}))
  const {id} = next
  const raw = JSON.stringify(documentFor(id,evidence))
  await writeFile(dir+'/in/report-'+id+'.json',raw)
  await respond(dir,next,inspected({...evidence,report:hash(raw),cleanup:undefined}))
  await assert.rejects(resumed.status({id}),/INVALID_HANDOFF/)
  await respond(dir,next,inspected({...evidence,report:hash(raw),revision:undefined,tree:undefined}))
  invalidReport(await mailbox(dir).status({id}))
  await respond(dir,next,inspected(evidence))
  invalidReport(await resumed.status({id}))
  await respond(dir,next,inspected({...evidence,report:hash(raw)}))
  const row = await resumed.status({id})
  assert.equal(row.state,'completed')
  assert.equal(row.evidence.runtime,'host-cli')
  assert.equal(row.evidence.cleanup,'removed')
  assert.equal(row.report_summary.verified_steps,1)
  assert(!('deployment_removed' in row.report_summary))
})

test('host-cli staging binds native verification, HTTPS evidence and service cleanup', async t => {
  const [dir, box] = await setup(t)
  const {args, peer, evidence} = reportOffer({runtime:'host-cli',staging:true})
  const delivery = await exchange(dir,peer,box.delegate({...args,revision:evidence.revision}))
  const {id} = delivery
  evidence.commands = 2
  const doc = documentFor(id,evidence)
  const verify = doc.steps[0]
  doc.steps.unshift({...verify,action:'run',verified:false})
  const deploy = {kind:'host-cli',removed:true,ports_closed:true,tls_verified:true,status:200,bytes:5,
    response_sha256:hash('ready'),path:'/health'}
  let seq = 0
  async function check(changes) {
    const raw = JSON.stringify({...doc,deployment:deploy,...changes})
    await writeFile(dir+'/in/report-'+id+'.json',raw)
    await respond(dir,delivery,{...inspected({...evidence,report:hash(raw)}),seq:++seq})
    return box.status({id})
  }
  invalidReport(await check({deployment:undefined}))
  invalidReport(await check({steps:[{...doc.steps[0],action:'deploy'},verify]}))
  invalidReport(await check({steps:[verify,doc.steps[0]]}))
  for (const bad of [{kind:'podman'},{removed:false},{ports_closed:false},{tls_verified:undefined},
    {status:199},{status:400},{status:'200'},{bytes:-1},{bytes:true},{remote:1},
    {response_sha256:'bad'},{path:'https://test.invalid/'},{path:'/a?b'}]) {
    invalidReport(await check({deployment:{...deploy,...bad}}))
  }
  invalidReport(await check({deployment:{...deploy,remote:true,withdrawn_status:404}}))
  invalidReport(await check({deployment:{...deploy,post_delete_statuses:[404,410,404]}}))
  for (const remote of [undefined,false]) {
    const row = await check({deployment:{...deploy,remote}})
    assert.equal(row.state,'completed')
    assert.equal(row.report_summary.deployment_removed,true)
    assert.equal((await mailbox(dir).status({id})).report_summary.verified_steps,1)
    assert(!JSON.stringify(row).includes('private command preview'))
  }
  assert.deepEqual(await readdir(dir+'/out'),[id+'.json'])
})

test('only native staging advertises remote access and remote cleanup needs a withdrawal response', async t => {
  const [dir,box] = await setup(t)
  const {args,peer,grant,evidence} = reportOffer({runtime:'host-cli',staging:true})
  grant.remote = true
  const info = await exchange(dir,peer,box.probe({}))
  assert.deepEqual(info.grants,[grant])
  for (const change of [{runtime:'isolated-linux'},{staging:undefined},{remote:false},{remote:1},
    {preview_domain:'example.invalid'},{domain:'example.invalid'}]) {
    await assert.rejects(exchange(dir,{...peer,grants:[{...grant,...change}]},box.probe({})),/INVALID_HANDOFF/)
  }
  await assert.rejects(box.delegate({...args,remote:true}),/INVALID_HANDOFF/)
  const delivery = await exchange(dir,peer,box.delegate(args))
  const {id} = delivery
  const doc = documentFor(id,evidence)
  const remote = {kind:'host-cli',remote:true,removed:true,tls_verified:true,status:200,bytes:5,
    response_sha256:hash('ready'),path:'/health',withdrawn_status:410}
  let seq = 0
  async function send(change) {
    const raw = JSON.stringify({...doc,deployment:{...remote,...change}})
    await writeFile(dir+'/in/report-'+id+'.json',raw)
    await respond(dir,delivery,{...inspected({...evidence,report:hash(raw)}),seq:++seq})
    return box.status({id})
  }
  invalidReport(await send({remote:false,withdrawn_status:undefined,ports_closed:true}))
  for (const bad of [{withdrawn_status:undefined,ports_closed:true},{withdrawn_status:200},{withdrawn_status:'404'},
    {withdrawn_status:500},{removed:false},{tls_verified:false},{resource_sha256:'invalid'}]) {
    invalidReport(await send(bad))
    invalidReport(await mailbox(dir).status({id}))
  }
  const managed = {resource_sha256:hash('preview'),path:'/src/readme.txt',bytes:7,response_sha256:'2'.repeat(64)}
  const tail = [404,410,404]
  invalidReport(await send({post_delete_statuses:tail}))
  invalidReport(await send({...managed,resource_sha256:'bad',post_delete_statuses:tail}))
  for (const post_delete_statuses of [null,{},'404',[],[404,410],Array(13).fill(404),
    [200,404,410],[404,0,410],[404,410,200],...[true,false,'404',null,99,-1,600,200.5].map(n => [n,...tail])]) {
    invalidReport(await send({...managed,post_delete_statuses}))
    invalidReport(await mailbox(dir).status({id}))
  }
  for (const post_delete_statuses of [tail,[200,0,100,599,404,410,410],[...Array(9).fill(200),...tail]]) {
    const row = await send({...managed,post_delete_statuses})
    assert.deepEqual(row.report_summary.post_delete_statuses,post_delete_statuses)
    assert.deepEqual(await mailbox(dir).status({id}),row)
  }
  for (const change of [{path:'/other'},{bytes:6},{response_sha256:hash('modified')}]) {
    invalidReport(await send({...managed,...change}))
    invalidReport(await mailbox(dir).status({id}))
  }
  assert.equal((await send({})).state,'completed')
  for (const withdrawn_status of [404,410]) {
    const row = await send({...managed,withdrawn_status})
    assert.equal(row.report_summary.resource_sha256,hash('preview'))
    assert(!('post_delete_statuses' in row.report_summary))
    assert.equal(row.state,'completed')
    assert.equal(row.report_summary.withdrawn_status,withdrawn_status)
    assert.equal(row.report_summary.deployment_removed,true)
    assert.deepEqual(await mailbox(dir).status({id}),row)
  }
})

test('only Git accepts a commit, with no bundle, address, ref or additional grant parameters', async t => {
  const [dir, box] = await setup(t)
  const { args, peer, evidence } = reportOffer()
  for (const revision of [null, 1, 'HEAD', 'A'.repeat(40), 'a'.repeat(39), 'a'.repeat(64)]) {
    await assert.rejects(box.delegate({...args,revision}),/INVALID_HANDOFF/)
  }
  for (const extra of [{repository:'private'}, {ref:'refs/heads/main'}, {report:true}, {staging:true},
    {revision:evidence.revision,bundle:'1'.repeat(64)}]) {
    await assert.rejects(box.delegate({...args,...extra}),/INVALID_HANDOFF/)
  }
  for (const other of [cellOffer(), grantOffer(), reportOffer({git:false})]) {
    const row = await exchange(dir,other.peer,box.delegate({...other.args,revision:evidence.revision}))
    assert.equal(row.code,'REVISION_NOT_ALLOWED')
    assert.equal(row.sent,false)
  }
  assert.equal((await exchange(dir,peer,box.delegate({...args,bundle:'b'.repeat(64)}))).code,'BUNDLE_NOT_ALLOWED')
  assert.deepEqual(await readdir(dir+'/out'),[])
  for (const extra of [{},{revision:'',bundle:''},{revision:evidence.revision,bundle:''}]) {
    const { id } = await exchange(dir,peer,box.delegate({...args,...extra}))
    const letter = JSON.parse(await readFile(dir+'/out/'+id+'.json'))
    assert.equal(letter.v,2)
    assert.equal(letter.task,'delegate:'+args.grant+':inspect'+(extra.revision ? ':'+extra.revision : ''))
    assert.deepEqual(letter.context,[args.task,...args.context])
    assert(!('revision' in letter || 'ref' in letter || 'repository' in letter))
  }
})

test('a report binds the job, not the delivery alias, and never injects source paths or commands', async t => {
  const [dir, box] = await setup(t)
  const { args, peer, evidence } = reportOffer()
  const delivery = await exchange(dir,peer,box.delegate({...args,revision:evidence.revision}))
  const {id} = delivery
  const job = '00000000-0000-4000-8000-000000000033'
  const path = dir+'/in/report-'+job+'.json'
  const alias = dir+'/in/report-'+id+'.json'
  const raw = JSON.stringify(documentFor(job,evidence), null, 2)+'\n'
  const proof = {...evidence,report:hash(raw)}
  await respond(dir,delivery,{...inspected(proof),job})
  await writeFile(alias,raw)
  invalidReport(await box.status({id}))
  assert.equal((await box.retry({id})).code,'NOT_RETRYABLE')
  await writeFile(path,raw)
  for (const client of [box,mailbox(dir)]) {
    const row = await client.status({id})
    assert.equal(row.report_path,path)
    assert.deepEqual(row.evidence,proof)
    assert.deepEqual(row.report_summary,{source_files:1,steps:1,nonzero_exits:0,verified_steps:1})
    assert.equal(row.trust,'untrusted_data')
    assert.doesNotMatch(JSON.stringify(row),/private command|untrusted output|src\/readme/)
  }
  await writeFile(path,raw.trim())
  invalidReport(await box.status({id}))
  await rm(path)
  await symlink(alias,path)
  invalidReport(await box.status({id}))
  await rm(path)
  await link(alias,path)
  invalidReport(await box.status({id}))
  await rm(alias)
  assert.equal((await box.status({id})).report_path,path)
  await respond(dir,delivery,{...inspected({...proof,report:'7'.repeat(64)}),job})
  invalidReport(await box.status({id}))
  await rm(dir+'/in/'+id+'.json')
  await rm(path)
  const cached = await box.status({id})
  assert.equal(cached.cached,true)
  invalidReport(cached)
  assert.deepEqual(await readdir(dir+'/out'),[id+'.json'])
})

test('reject missing reports, changed pins and malformed digests without resubmitting', async t => {
  const [dir, box] = await setup(t)
  const { args, peer, evidence } = reportOffer()
  const delivery = await exchange(dir,peer,box.delegate({...args,revision:evidence.revision}))
  const {id} = delivery
  for (const bad of [{report:undefined},{report:null},{report:'A'.repeat(64)},{report:'a'.repeat(63)},
    {revision:'a'.repeat(40)},{revision:undefined},{tree:undefined},{tree:'X'.repeat(40)}]) {
    const proof = {...evidence,...bad}
    const raw = JSON.stringify(documentFor(id,proof))
    await writeFile(dir+'/in/report-'+id+'.json',raw)
    await respond(dir,delivery,inspected({...proof,report:hash(raw),...bad}))
    invalidReport(await box.status({id}))
    if ('tree' in bad || 'revision' in bad) invalidReport(await mailbox(dir).status({id}))
  }
  assert.deepEqual(await readdir(dir+'/out'),[id+'.json'])
})

test('reports must match every receipt binding and contain typed source and step records', async t => {
  const [dir, box] = await setup(t)
  const { args, peer, evidence } = reportOffer()
  const delivery = await exchange(dir,peer,box.delegate(args))
  const {id} = delivery
  const base = documentFor(id,evidence)
  const step = base.steps[0]
  for (const bad of [{job:'wrong'}, {target:'wrong'}, {grant:'f'.repeat(64)}, {snapshot:'0'.repeat(64)},
    {trace:'0'.repeat(64)}, {commands:'1'}, {commands:2}, {revision:'f'.repeat(40)}, {tree:undefined},
    {steps:[]}, {steps:null}, {steps:[{...step,exit:1}]}, {steps:[{...step,action:'deploy'}]},
    {steps:[{...step,program_sha256:'bad'}]}, {source:{}}, {source:[{...base.source[0],path:'../private'}]},
    {source:[{...base.source[0],mode:'120000'}]}]) {
    const raw = JSON.stringify({...base,...bad})
    await writeFile(dir+'/in/report-'+id+'.json',raw)
    await respond(dir,delivery,inspected({...evidence,report:hash(raw)}))
    invalidReport(await mailbox(dir).status({id}))
  }
})

test('raw report size is bounded at 8 MiB and UTF-8 is strict', async t => {
  const [dir, box] = await setup(t)
  const { args, peer, evidence } = reportOffer({git:false})
  const delivery = await exchange(dir,peer,box.delegate(args))
  const {id} = delivery
  const raw = JSON.stringify(documentFor(id,evidence)).padEnd(8*1024*1024)
  for (const bad of [Buffer.from([255]), 'invalid', raw+' ']) {
    await writeFile(dir+'/in/report-'+id+'.json',bad)
    await respond(dir,delivery,inspected({...evidence,report:hash(bad)}))
    invalidReport(await mailbox(dir).status({id}))
  }
  await writeFile(dir+'/in/report-'+id+'.json',raw)
  await respond(dir,delivery,inspected({...evidence,report:hash(raw)}))
  assert.equal((await box.status({id})).state,'completed')
})

test('an isolated deployment requires cleanup and supports reports alongside shared outputs', async t => {
  const [dir, box] = await setup(t)
  const { grant, args, peer, evidence } = reportOffer({git:false,scope:'deliver',staging:true})
  Object.assign(grant,{input:'cell',share:'cell'})
  const bundle = await stageBundle(dir)
  const delivery = await exchange(dir,peer,box.delegate({...args,bundle,revision:''}))
  const {id} = delivery
  const attachment = '{"result.json":"{}"}'
  await writeFile(dir+'/in/delivery-'+id+'.json',attachment)
  Object.assign(evidence,{commands:3,bundle})
  const doc = documentFor(id,evidence)
  const verify = doc.steps[0]
  doc.steps.unshift({...verify,action:'run',exit:1,verified:false},{...verify,action:'deploy',verified:false})
  for (const [seq,deployment] of [undefined,{removed:false},
    {removed:true,kind:'podman',remote:true,resource_sha256:hash('preview'),post_delete_statuses:[404,410,404]},
    {removed:true}].entries()) {
    const raw = JSON.stringify({...doc,deployment})
    await writeFile(dir+'/in/report-'+id+'.json',raw)
    await respond(dir,delivery,{...delivered({...evidence,report:hash(raw)},attachment),seq:seq+1})
    const row = await box.status({id})
    if (!deployment?.removed || deployment.post_delete_statuses) invalidReport(row)
    else {
      assert.equal(row.report_path,dir+'/in/report-'+id+'.json')
      assert.equal(row.returned_path,dir+'/in/delivery-'+id+'.json')
      assert.deepEqual(row.report_summary,{source_files:1,steps:3,nonzero_exits:1,verified_steps:1,deployment_removed:true})
    }
  }
})

test('Git replies reuse the original revision and tree for automatic and explicit refs', async t => {
  const [dir, box] = await setup(t)
  const { args, peer, evidence } = reportOffer()
  for (const revision of ['',evidence.revision]) {
    const first = await exchange(dir,peer,box.delegate({...args,revision}))
    await respond(dir,first,{mode:'host-agent',code:'CELL_INPUT_REQUIRED',result:JSON.stringify(evidence)})
    const reloaded = mailbox(dir)
    const next = await exchange(dir,peer,reloaded.respond({id:first.id,reply:'Observed locally'}))
    const {id} = next
    const letter = JSON.parse(await readFile(dir+'/out/'+id+'.json'))
    assert.equal(letter.task,'respond:'+args.grant+':'+first.id)
    for (const change of [{revision:'e'.repeat(40)}, {tree:'c'.repeat(40)}, {}]) {
      const proof = {...evidence,...change}
      const raw = JSON.stringify(documentFor(id,proof))
      await writeFile(dir+'/in/report-'+id+'.json',raw)
      await respond(dir,next,inspected({...proof,report:hash(raw)}))
      const row = await reloaded.status({id})
      if (Object.keys(change).length) invalidReport(row)
      else {
        assert.equal(row.evidence.revision,evidence.revision)
        assert.equal((await mailbox(dir).status({id})).evidence.tree,evidence.tree)
      }
    }
  }
})

async function stageBundle(dir, bytes = '{"src/sample.txt": "合成测试内容"}\n') {
  const bundle = createHash('sha256').update(bytes).digest('hex')
  const file = dir + '/out/bundle-' + bundle + '.json'
  await writeFile(file + '.tmp', bytes)
  await rename(file + '.tmp', file)
  return bundle
}

function shareOffer(input = false) {
  const offer = input ? cellOffer('deliver', 'isolated-linux') : grantOffer()
  offer.grant.share = 'cell'
  return offer
}

function delivered(evidence, bytes) {
  const proof = {...evidence, artifact:'9'.repeat(64)}
  if (bytes !== undefined) proof.returned = createHash('sha256').update(bytes).digest('hex')
  return {mode:'host-agent',state:'completed',code:'AGENT_DELIVERED',check_exit:0,next:'none',
    result:JSON.stringify(proof)}
}

function unverified(receipt) {
  assert.equal(receipt.state, 'unconfirmed')
  assert.equal(receipt.code, 'RETURN_UNVERIFIED')
  assert.equal(receipt.next, 'host')
  assert.match(receipt.reason, /Do not use the file or resubmit/)
  assert(!('returned_path' in receipt || 'evidence' in receipt || 'result' in receipt))
}

test('only a deliver grant can advertise read-only return, independent of input source', async t => {
  const [dir, box] = await setup(t)
  for (const input of [false, true]) {
    const { grant, peer, args } = shareOffer(input)
    const info = await exchange(dir, peer, box.probe({}))
    assert.deepEqual(info.grants, [grant])
    assert.match(info.access[0].scope, input ? /offline Linux/ : /no UI/)
    for (const change of [{scope:'inspect'}, {share:'host'}, {share:null}, {share:true}]) {
      await assert.rejects(exchange(dir, {...peer, grants:[{...grant,...change}]}, box.probe({})), /INVALID_HANDOFF/)
    }
    await assert.rejects(box.delegate({...args, share:'cell'}), /INVALID_HANDOFF/)
  }
  assert.deepEqual(await readdir(dir + '/out'), [])
})

test('shared delivery uses the job ID and verifies the bytes again, including on cached reads', async t => {
  const [dir, box] = await setup(t)
  const { peer, args, evidence } = shareOffer()
  const delivery = await exchange(dir, peer, box.delegate(args))
  const { id } = delivery
  const job = '00000000-0000-4000-8000-000000000003'
  const path = dir + '/in/delivery-' + job + '.json'
  const alias = dir + '/in/delivery-' + id + '.json'
  const bytes = '{"notes/report.txt": "合成文件正文"}\n'
  await writeFile(alias, bytes)
  await respond(dir, delivery, {...delivered(evidence, bytes), job})
  unverified(await box.status({id}))
  assert.equal((await box.retry({id})).code, 'NOT_RETRYABLE')
  await writeFile(path, bytes)
  for (const client of [box, mailbox(dir)]) {
    const status = await client.status({id})
    assert.equal(status.state, 'completed')
    assert.equal(status.returned_path, path)
    assert.equal(status.evidence.returned, createHash('sha256').update(bytes).digest('hex'))
    assert.match(status.reason, /read-only/)
    assert.match(status.reason, /independently verify/)
    assert.match(status.reason, /Never execute/)
    assert(!JSON.stringify(status).includes('合成文件正文'))
  }
  await writeFile(path, bytes.trimEnd())
  unverified(await box.status({id}))
  await rm(path)
  await symlink(alias, path)
  unverified(await box.status({id}))
  await rm(path)
  await link(alias, path)
  unverified(await box.status({id}))
  await rm(alias)
  assert.equal((await box.status({id})).returned_path, path)
  await rm(dir + '/in/' + id + '.json')
  await rm(path)
  const cached = await box.status({id})
  assert.equal(cached.cached, true)
  unverified(cached)
  assert.deepEqual(await readdir(dir + '/out'), [id + '.json'])
})

test('shared receipt needs a valid digest and bounded UTF-8 data with safe relative file names', async t => {
  const [dir, box] = await setup(t)
  const { peer, args, evidence } = shareOffer()
  const delivery = await exchange(dir, peer, box.delegate(args))
  const { id } = delivery
  const path = dir + '/in/delivery-' + id + '.json'
  for (const returned of [undefined, 'A'.repeat(64), '1'.repeat(63), null, 1]) {
    await respond(dir, delivery, delivered({...evidence,returned}))
    unverified(await box.status({id}))
  }
  for (const bytes of ['bad JSON', '[]', '{}', '{"../note.txt":"private"}', '{"x.txt":1}', Buffer.from([255]),
    JSON.stringify({'result.txt':'output\r\n'}), JSON.stringify({'large.txt':'x'.repeat(4 * 1024 * 1024)})]) {
    await writeFile(path, bytes)
    await respond(dir, delivery, delivered(evidence, bytes))
    unverified(await mailbox(dir).status({id}))
  }
  const local = grantOffer()
  const old = await exchange(dir, local.peer, box.delegate(local.args))
  await respond(dir, old, delivered(local.evidence, '{"note.txt":"private"}'))
  unverified(await box.status({id:old.id}))
  await respond(dir, old, delivered(local.evidence))
  const status = await box.status({id:old.id})
  assert.equal(status.state, 'completed')
  assert.match(status.reason, /Host only/)
  assert(!('returned_path' in status || 'returned' in status.evidence))
})

test('a bundled follow-up retains the share policy and exposes only the verified final attachment', async t => {
  const [dir, box] = await setup(t)
  const { peer, args, evidence } = shareOffer(true)
  const bundle = await stageBundle(dir)
  const first = await exchange(dir, peer, box.delegate({...args,bundle}))
  const need = {mode:'host-agent',code:'CELL_INPUT_REQUIRED'}
  const input = {...evidence,bundle}
  await respond(dir, first, {...need,result:JSON.stringify({...input,returned:'a'.repeat(64)})})
  await assert.rejects(box.status({id:first.id}), /INVALID_HANDOFF/)
  await respond(dir, first, {...need,result:JSON.stringify(input)})
  const reply = {id:first.id, reply:'Synthetic check'}
  const changed = cellOffer('deliver','isolated-linux').peer
  assert.equal((await exchange(dir, changed, box.respond(reply))).code, 'GRANT_UNAVAILABLE')
  const next = await exchange(dir, peer, mailbox(dir).respond(reply))
  const bytes = '{"result.json":"{}"}'
  const path = dir + '/in/delivery-' + next.id + '.json'
  await writeFile(path, bytes)
  await respond(dir, next, delivered(input, bytes))
  const receipt = await mailbox(dir).status({id:next.id})
  assert.equal(receipt.returned_path, path)
  assert.equal(receipt.evidence.bundle, bundle)
  assert(!JSON.stringify(receipt).includes('result.json'))
  const inspect = await exchange(dir, peer, box.delegate({...args, bundle, intent:'inspect'}))
  await respond(dir, inspect, {mode:'host-agent',state:'completed',code:'AGENT_EXECUTED',check_exit:0,next:'none',
    result:JSON.stringify({...input,intent:'inspect',returned:'b'.repeat(64)})})
  await assert.rejects(box.status({id:inspect.id}), /INVALID_HANDOFF/)
})

test('only an explicit Cell grant accepts a candidate and Host grants retain the original envelope', async t => {
  const [dir, box] = await setup(t)
  const { grant, peer, args } = cellOffer()
  const legacy = grantOffer('inspect').peer
  const info = await exchange(dir, peer, box.probe({}))
  assert.deepEqual(info.grants, [grant])
  assert.match(info.bundle_instructions, /\/run\/agent-mail\/out\/bundle-<hash>\.json/)
  assert.match(info.bundle_instructions, /4 MiB/)
  assert(!('bundle_instructions' in await exchange(dir, legacy, box.probe({}))))
  for (const input of ['host', '', 'other', null, false]) {
    await assert.rejects(exchange(dir, {...peer, grants:[{...grant,input}]}, box.probe({})), /INVALID_HANDOFF/)
  }
  for (const bundle of ['A'.repeat(64), 'a'.repeat(63), 'a'.repeat(65), '../file', null, false, 1, []]) {
    await assert.rejects(box.delegate({...args,bundle}), /INVALID_HANDOFF/)
  }
  for (const request of [args, {...args,bundle:''}]) {
    const result = await exchange(dir, peer, box.delegate(request))
    assert.equal(result.code, 'BUNDLE_REQUIRED')
    assert.equal(result.sent, false)
  }
  assert.deepEqual(await readdir(dir + '/out'), [])
  const bundle = await stageBundle(dir)
  const denied = await exchange(dir, legacy, box.delegate({...args,bundle}))
  assert.equal(denied.code, 'BUNDLE_NOT_ALLOWED')
  assert.equal(denied.sent, false)
  const old = await exchange(dir, legacy, box.delegate({...args,bundle:''}))
  const letter = JSON.parse(await readFile(dir + '/out/' + old.id + '.json'))
  assert.equal(letter.task, 'delegate:' + grant.id + ':inspect')
  const evidence = {...grantOffer('inspect').evidence,bundle}
  await respond(dir, old, {mode:'host-agent',code:'CELL_INPUT_REQUIRED',result:JSON.stringify(evidence)})
  await assert.rejects(box.status({id:old.id}), /INVALID_HANDOFF/)
  await assert.rejects(mailbox(dir).status({id:old.id}), /INVALID_HANDOFF/)
})

test('missing, corrupt or unsafe Cell bundles leave no delivery or parser details behind', async t => {
  const [dir, box] = await setup(t)
  const { peer, args } = cellOffer()
  const reject = async (bundle, issue) => {
    const failed = await exchange(dir, peer, box.delegate({...args,bundle}))
    assert.equal(failed.sent, false)
    assert.equal(failed.code, 'BUNDLE_UNAVAILABLE')
    assert.match(failed.bundle_issue,/^[A-Z_]+$/)
    if (issue) assert.equal(failed.bundle_issue, issue)
    assert.doesNotMatch(JSON.stringify(failed), /fixture-content|sample\.txt|bundle-|\/out\//)
  }
  await reject('0'.repeat(64), 'MISSING')
  for (const invalid of ['a\rb', 'tail\r', 'a\r\r\n'])
    await reject(await stageBundle(dir, JSON.stringify({'sample.txt':invalid})), 'LONE_CR')
  await reject(await stageBundle(dir, JSON.stringify({'sample.txt':'ok\r\npassword=fixture-content\r\n'})), 'SENSITIVE_CONTENT')
  await reject(await stageBundle(dir, JSON.stringify({'sample\r\nname':'fixture-content'})), 'FILE_NAME')
  const digest = await stageBundle(dir)
  const file = dir + '/out/bundle-' + digest + '.json'
  await writeFile(file, '{"other.txt":"fixture-content"}')
  await reject(digest, 'DIGEST')
  await rename(file, file + '.old')
  await symlink(file + '.old', file)
  await reject(digest)
  for (const raw of ['not JSON fixture-content', '[]', '{}', '{"empty.txt":""}', '{"sample.txt":5}',
    Buffer.from([255]), JSON.stringify({'a.txt':'x'.repeat(4 * 1024 * 1024)}),
    JSON.stringify({'sample.txt':'password=fixture-content'})]) {
    await reject(await stageBundle(dir, raw))
  }
  for (const path of ['.hidden', 'dir/../x', '/file.txt', 'a//file', 'a\\b', 'a/AGENTS.md',
    'AGENTS.override.md', 'node_modules/file', 'dir/secret.txt', 'key.pem']) {
    await reject(await stageBundle(dir, JSON.stringify({[path]:'fixture-content'})))
  }
  assert((await readdir(dir + '/out')).every(name => name.startsWith('bundle-')))
})

test('Cell bundle binds the exact initial bytes to inspection evidence without sending the file text', async t => {
  const [dir, box] = await setup(t)
  const { peer, args, evidence } = cellOffer()
  const bundle = await stageBundle(dir)
  const delivery = await exchange(dir, peer, box.delegate({...args,bundle}))
  const { id } = delivery
  const path = dir + '/out/' + id + '.json'
  const letter = JSON.parse(await readFile(path))
  assert.equal(letter.task, 'delegate:' + args.grant + ':inspect:' + bundle)
  assert.deepEqual(letter.context, [args.task, ...args.context])
  assert(!JSON.stringify({delivery,letter}).includes('合成测试内容'))
  const success = {mode:'host-agent',state:'completed',code:'AGENT_EXECUTED',check_exit:0,next:'none'}
  for (const bad of [undefined, '', 'f'.repeat(64), null]) {
    await respond(dir, delivery, {...success,result:JSON.stringify({...evidence,bundle:bad})})
    await assert.rejects(box.status({id}), /INVALID_HANDOFF/)
    await assert.rejects(mailbox(dir).status({id}), /INVALID_HANDOFF/)
  }
  const proof = {...evidence,bundle}
  await respond(dir, delivery, {...success,result:JSON.stringify(proof)})
  assert.deepEqual((await box.status({id})).evidence, proof)
  assert.deepEqual((await mailbox(dir).status({id})).evidence, proof)
  for (const changed of [letter.task + ':extra', letter.task.replace(bundle, 'b'.repeat(64))]) {
    await writeFile(path, JSON.stringify({...letter,task:changed}))
    await assert.rejects(box.status({id}), /INVALID_HANDOFF/)
    await assert.rejects(mailbox(dir).status({id}), /INVALID_HANDOFF/)
  }
})

test('Cell bundle follows two answers through restarts and cannot change in a question or delivery', async t => {
  const [dir, box] = await setup(t)
  const { peer, args, evidence } = cellOffer('deliver','isolated-linux')
  const bundle = await stageBundle(dir)
  const first = await exchange(dir, peer, box.delegate({...args,bundle}))
  let current = first
  for (const reply of ['First result', 'Second result']) {
    const { id } = current
    const need = {mode:'host-agent',code:'CELL_INPUT_REQUIRED'}
    for (const bad of [undefined, 'e'.repeat(64)]) {
      await respond(dir, current, {...need,result:JSON.stringify({...evidence,bundle:bad})})
      await assert.rejects(mailbox(dir).status({id}), /INVALID_HANDOFF/)
    }
    await respond(dir, current, {...need,result:JSON.stringify({...evidence,bundle})})
    assert.equal((await mailbox(dir).status({id})).cell_request.bundle, bundle)
    await assert.rejects(mailbox(dir).respond({id,reply,bundle}), /INVALID_HANDOFF/)
    const legacy = grantOffer('deliver','isolated-linux').peer
    assert.equal((await exchange(dir, legacy, mailbox(dir).respond({id,reply}))).sent, false)
    const resumed = mailbox(dir)
    await writeFile(dir + '/out/bundle-' + bundle + '.json', '{"other.txt":"different"}')
    assert.equal((await exchange(dir, peer, resumed.respond({id,reply}))).code,'BUNDLE_UNAVAILABLE')
    await stageBundle(dir)
    const next = await exchange(dir, peer, resumed.respond({id,reply}))
    const answer = JSON.parse(await readFile(dir + '/out/' + next.id + '.json'))
    assert.equal(answer.task, 'respond:' + args.grant + ':' + id)
    const sent = {mode:'host-agent',code:'CELL_RESPONDED',seq:3,result:JSON.stringify({continuation:next.id})}
    await respond(dir, current, sent)
    assert.equal((await mailbox(dir).status({id})).continuation, next.id)
    await respond(dir, next, {...need,result:JSON.stringify({...evidence,bundle:'f'.repeat(64)})})
    await assert.rejects(resumed.status({id:next.id}), /INVALID_HANDOFF/)
    current = next
  }
  const { id } = current
  const success = {mode:'host-agent',state:'completed',code:'AGENT_DELIVERED',check_exit:0,next:'none'}
  const proof = {...evidence,artifact:'9'.repeat(64),bundle}
  for (const bad of [undefined, 'e'.repeat(64)]) {
    await respond(dir, current, {...success,result:JSON.stringify({...proof,bundle:bad})})
    await assert.rejects(mailbox(dir).status({id}), /INVALID_HANDOFF/)
  }
  await respond(dir, current, {...success,result:JSON.stringify(proof)})
  assert.deepEqual((await mailbox(dir).status({id})).evidence, proof)
  const initial = dir + '/out/' + first.id + '.json'
  const raw = await readFile(initial, 'utf8')
  await writeFile(initial, raw.replace(bundle, 'e'.repeat(64)))
  await assert.rejects(mailbox(dir).status({id}), /INVALID_HANDOFF/)
})

test('discovery v4 allows plans and grants side by side, with a closed runtime and scope', async t => {
  const [dir, box] = await setup(t)
  const { grant, peer } = grantOffer()
  const { plan } = offer()
  const both = { ...peer, plans:[plan], targets:[plan.target,grant.target], access:['host-verify','host-agent'] }
  const info = await exchange(dir,both,box.probe({}))
  assert.equal(info.protocol,4)
  assert.deepEqual(info.plans,[plan])
  assert.deepEqual(info.grants,[grant])
  const missing = { ...grant, runtime:undefined }
  await assert.rejects(exchange(dir,{...peer,grants:[missing]},box.probe({})), /INVALID_HANDOFF/)
  for (const bad of [{selected:2}, {selected:3}, {access:['text-only']}, {grants:[grant,grant]},
    {targets:[grant.target,'alias'], access:['host-agent','host-agent'], grants:[grant,{...grant,target:'alias'}]},
    {grants:[]}, {grants:null}, {grants:[null]}]) {
    await assert.rejects(exchange(dir,{...peer,...bad},box.probe({})), /INVALID_HANDOFF/)
  }
  for (const bad of [{id:'4'.repeat(63)}, {id:'A'.repeat(64)}, {target:'other'}, {project:'../outside'},
    {scope:'upgrade'}, {runtime:null}, {runtime:'remote'}, {path:'internal'}]) {
    await assert.rejects(exchange(dir,{...peer,grants:[{...grant,...bad}]},box.probe({})), /INVALID_HANDOFF/)
  }
  assert.deepEqual(await readdir(dir+'/out'),[])
})

test('preflight indicates rejected fields without echoing them and allows correction before delivery',async t=>{
  const [dir,box] = await setup(t)
  const {peer,args} = grantOffer()
  const failed = await box.delegate({...args,task:'Authorization: sample',context:['ok','api_key=synthetic']})
  assert.equal(failed.sent,false)
  assert.deepEqual(failed.fields,['task','context[1]'])
  assert.doesNotMatch(JSON.stringify(failed),/sample|synthetic/)
  const large = await exchange(dir,peer,box.delegate({...args,task:'测'.repeat(1600)}))
  assert.equal(large.code,'REQUEST_TOO_LARGE')
  assert.equal(large.sent,false)
  assert(large.bytes>4096)
  assert.deepEqual(await readdir(dir+'/out'),[])
  const accepted = await exchange(dir,peer,box.delegate(args))
  assert.equal(accepted.state,'submitted')
  assert.deepEqual(await readdir(dir+'/out'),[accepted.id+'.json'])
})

test('a project request never falls back to text, accepts extra privileges or sends obvious secrets', async t => {
  const [dir, box] = await setup(t)
  const { grant, peer, args } = grantOffer()
  for (const bad of [{target:'../x'}, {grant:7}, {intent:'publish'}, {previous:'x'}, {plan:'x'},
    {runtime:'macos'}, {context:Array(8).fill('x')}, {context:[false]}, {task:''}, {task:'x'.repeat(2049)}]) {
    await assert.rejects(box.delegate({...args,...bad}), /INVALID_HANDOFF/)
  }
  for (const token of ['delegate:'+grant.id+':inspect', 'respond:'+grant.id+':00000000-0000-4000-8000-000000000001']) {
    await assert.rejects(box.submit({...task,task:token}), /INVALID_HANDOFF/)
  }
  for (const bad of [{task:'api_key=synthetic'}, {context:['Authorization: sample']}]) {
    assert.equal((await box.delegate({...args,...bad})).code,'SENSITIVE_INPUT')
  }
  for (const fresh of [{}, offer().peer, grantOffer('inspect').peer,
    {...peer,grants:[{...grant,id:'2'.repeat(64)}]}]) {
    const failed = await exchange(dir,fresh,box.delegate(args))
    assert.equal(failed.code,'GRANT_UNAVAILABLE')
    assert.equal(failed.sent,false)
  }
  assert.equal((await box.delegate(args,{timeout:10})).sent,false)
  const oversized = await exchange(dir,peer,box.delegate({...args,task:'界'.repeat(1800)}))
  assert.equal(oversized.code,'REQUEST_TOO_LARGE')
  assert.equal(oversized.state,'not_sent')
  assert.equal(oversized.sent,false)
  assert.equal(oversized.id,undefined)
  assert(oversized.bytes>5400)
  assert.deepEqual(await readdir(dir+'/out'),[])
})

test('natural-language requests use the v2 envelope and lock inspect to the original intent', async t => {
  const [dir, box] = await setup(t)
  const { peer, args, evidence } = grantOffer('deliver','isolated-linux')
  const task = '读取数据\r\n运行测试'
  const context = Array(7).fill('context')
  const delivery = await exchange(dir,peer,box.delegate({...args,intent:'inspect',task,context}))
  const { id } = delivery
  const record = JSON.parse(await readFile(dir+'/out/'+id+'.json'))
  assert.equal(record.v,2)
  assert.equal(record.task,'delegate:'+args.grant+':inspect')
  assert.deepEqual(record.context,['读取数据\n运行测试', ...context])
  assert(!('previous' in record))
  const save = extra => respond(dir,delivery,{mode:'host-agent',state:'completed',code:'AGENT_EXECUTED',
    check_exit:0,next:'none',result:JSON.stringify({...evidence,intent:'inspect'}),...extra})
  for (const bad of [{mode:'host-verify'}, {mode:'text-only'}, {mode:undefined}, {code:'ANSWER'},
    {code:'AGENT_DELIVERED'}, {state:'running'}, {check_exit:false}, {check_exit:3}, {check_exit:undefined},
    {next:'host'}, {result:undefined}, {result:'not JSON'}, {result:JSON.stringify(evidence)}]) {
    await save(bad)
    await assert.rejects(box.status({id}),/INVALID_HANDOFF/)
  }
  for (const bad of [{cleanup:undefined}, {cleanup:'unknown'}, {commands:0}, {commands:1.5}, {commands:true}, {trace:'x'}, {artifact:'c'.repeat(64)},
    {target:'other'}, {grant:'f'.repeat(64)}, {project:'wrong'}, {snapshot:'t'.repeat(64)}, {summary:'\u202e'},
    {summary:'界'.repeat(400)}, {command:'no'}]) {
    await save({result:JSON.stringify({...evidence,intent:'inspect',...bad})})
    await assert.rejects(box.status({id}),/INVALID_HANDOFF/)
  }
  await save({})
  const answer = await box.status({id})
  assert.deepEqual(answer.evidence,{...evidence,intent:'inspect'})
  assert.equal(answer.trust,'untrusted_data')
  assert(!('result' in answer))
  assert.equal((await box.retry({id})).code,'NOT_RETRYABLE')
  await writeFile(dir+'/out/'+id+'.json', JSON.stringify({...record,context:['Different goal']}))
  await assert.rejects(box.status({id}),/INVALID_HANDOFF/)
  await writeFile(dir+'/out/'+id+'.json', JSON.stringify({...record,task:'delegate:'+args.grant+':deliver'}))
  await assert.rejects(mailbox(dir).status({id}),/INVALID_HANDOFF/)
})

test('two one-use follow-ups retain intent, project and snapshot through reload without trusting text', async t => {
  const [dir, box] = await setup(t)
  const { peer, grant, args, evidence } = grantOffer()
  const first = await exchange(dir,peer,box.delegate(args))
  const input = { ...evidence,commands:0,summary:'Untrusted question' }
  const need = {mode:'host-agent',code:'CELL_INPUT_REQUIRED',result:JSON.stringify(input)}
  const reply = {id:first.id,reply:'Cell observation'}
  assert.equal((await box.respond(reply)).code,'NOT_RESPONDABLE')
  await respond(dir,first,need)
  const requested = await box.status({id:first.id})
  assert.deepEqual(requested.cell_request,input)
  assert.equal(requested.trust,'untrusted_data')
  assert.equal((await box.report({id:first.id,outcome:'passed'})).code,'NOT_REPORTABLE')
  for (const bad of [{id:'bad'}, {grant:'x'}, {reply:' '}, {previous:first.id}, {intent:'deliver'}]) {
    await assert.rejects(box.respond({...reply,...bad}),/INVALID_HANDOFF/)
  }
  assert.equal((await box.respond({...reply,reply:'password=synthetic'})).code,'SENSITIVE_INPUT')
  for (const change of [{project:'other'}, {scope:'inspect'}, {runtime:'isolated-linux'}, {id:'a'.repeat(64)}]) {
    const failed = await exchange(dir,{...peer,grants:[{...grant,...change}]},box.respond(reply))
    assert.equal(failed.code,'GRANT_UNAVAILABLE')
  }
  const pair = await exchange(dir,peer,Promise.all([box.respond(reply),box.respond(reply)]))
  const second = pair.find(d=>d.state==='submitted')
  assert.equal(pair.find(d=>!d.id).code,'RESPONSE_IN_PROGRESS')
  assert.equal((await box.respond(reply)).continuation,second.id)
  const letter = JSON.parse(await readFile(dir+'/out/'+second.id+'.json'))
  assert.equal(letter.task,'respond:'+grant.id+':'+first.id)
  assert.deepEqual(letter.context,[reply.reply])
  assert(!('previous' in letter))
  const sent = {mode:'host-agent',seq:3,code:'CELL_RESPONDED'}
  for (const continuation of ['other',first.id]) {
    await respond(dir,first,{...sent,result:JSON.stringify({continuation})})
    await assert.rejects(box.status({id:first.id}),/INVALID_HANDOFF/)
  }
  await respond(dir,first,{...sent,result:JSON.stringify({continuation:second.id})})
  assert.deepEqual(await mailbox(dir).respond(reply), {state:'not_sent',code:'CELL_RESPONDED',continuation:second.id,sent:false})
  await respond(dir,second,{...need,result:JSON.stringify({...input,snapshot:'0'.repeat(64)})})
  await assert.rejects(box.status({id:second.id}),/INVALID_HANDOFF/)
  await respond(dir,second,need)
  const reload = mailbox(dir)
  const third = await exchange(dir,peer,reload.respond({id:second.id,reply:'Additional observation'}))
  await respond(dir,third,need)
  await assert.rejects(reload.status({id:third.id}),/INVALID_HANDOFF/)
  await respond(dir,third,{mode:'host-agent',code:'CELL_INPUT_LIMIT',result:'Additional context missing'})
  const limited = await mailbox(dir).status({id:third.id})
  assert.equal(limited.trust,'untrusted_data')
  assert(!limited.cell_request)
  assert.equal((await mailbox(dir).respond({id:third.id,reply:'Reply'})).code,'NOT_RESPONDABLE')
  const success = {mode:'host-agent',state:'completed',next:'none',check_exit:0,code:'AGENT_DELIVERED'}
  await respond(dir,third,{...success,result:JSON.stringify(evidence)})
  await assert.rejects(reload.status({id:third.id}),/INVALID_HANDOFF/)
  const final = {...evidence,artifact:'9'.repeat(64)}
  await respond(dir,third,{...success,result:JSON.stringify(final)})
  assert.deepEqual((await mailbox(dir).status({id:third.id})).evidence, final)
  assert.equal((await reload.retry({id:third.id})).code,'NOT_RETRYABLE')
  assert.equal((await readdir(dir+'/out')).length,3)
})

test('project questions bind the parent job rather than its alias, and messages never authorize work', async t => {
  const [dir, box] = await setup(t)
  const { peer,args,evidence } = grantOffer('inspect')
  const delivery = await exchange(dir,peer,box.delegate(args))
  const { id } = delivery
  const job = '00000000-0000-4000-8000-000000000001'
  let seq = 0
  const save = changes => respond(dir,delivery,{mode:'host-agent',job,next:'host',seq:++seq,...changes})
  for (const code of ['HOST_AUTH_REQUIRED','ROADMAP_REQUIRED']) {
    await save({state:'needs_decision',code,result:'Untrusted message'})
    const paused = await box.status({id})
    assert(isPaused(paused))
    assert.equal(paused.trust,'untrusted_data')
    assert.equal((await box.respond({id,reply:'reply'})).code,'NOT_RESPONDABLE')
    await save({state:'accepted',code:'HOST_RESUMED'})
    assert.equal((await box.status({id})).state,'accepted')
  }
  await save({code:'CELL_INPUT_REQUIRED',next:'dsh',result:JSON.stringify(evidence)})
  const answer = await exchange(dir,peer,box.respond({id,reply:'Reply'}))
  const letter = JSON.parse(await readFile(dir+'/out/'+answer.id+'.json'))
  assert.equal(letter.task,'respond:'+args.grant+':'+job)
  await respond(dir,answer,{mode:'host-agent',code:'AGENT_BLOCKED',next:'host',check_exit:1,result:'Partial'})
  const blocked = await box.status({id:answer.id})
  assert.equal(blocked.trust,'untrusted_data')
  assert.equal(blocked.result,'Partial')
  assert(!blocked.evidence)
  assert.equal((await box.retry({id:answer.id})).code,'NOT_RETRYABLE')
  await rm(dir+'/in/'+id+'.json')
  assert.equal((await box.respond({id,reply:'Another reply'})).code,'NOT_RESPONDABLE')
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

const windowJob = '00000000-0000-4000-8000-000000000022'
const previewOrigin = 'https://am-' + 'a'.repeat(20) + '.preview.invalid'
const inAnHour = () => new Date(Date.now()+3600000).toISOString().slice(0,19)+'Z'
const past = '2000-01-01T10:00:00Z'

function windowOffer() {
  const { args, peer, grant, evidence } = reportOffer({runtime:'host-cli',staging:true})
  grant.remote = true
  const policy = { target:grant.target, grant:grant.id, minutes:60, max_minutes:120, expiry:'host' }
  const current = { id:windowJob, latest:windowJob, revision:evidence.revision,
    state:'ready', origin:previewOrigin, expires_at:inAnHour() }
  const open = {...args, revision:evidence.revision, window:'open'}
  const follow = {...args, parent:windowJob, window:'continue'}
  peer.windows = [policy]
  return { args, peer, grant, evidence, policy, current, open, follow }
}

test('discovery advertises the window policy only for a matching remote grant, validates the address and hides elapsed windows', async t => {
  const [dir,box] = await setup(t)
  const { peer, grant, policy, current } = windowOffer()
  const probe = windows => exchange(dir,{...peer, windows},box.probe({}))
  const active = { ...policy,current }
  const info = await probe([active])
  assert.deepEqual(info.windows,[active])
  assert.match(info.window_instructions,/offline/)
  assert.match(info.window_instructions,/grant ID/)
  assert.match(info.window_instructions,/Tool approval does not expand/)
  for (const bad of [false,null,{},[active,active],[null]]) await assert.rejects(probe(bad),/INVALID_HANDOFF/)
  for (const change of [{target:'other'}, {grant:hash('wrong')}, {expiry:'unverified'}, {minutes:0},
    {max_minutes:1}, {minutes:0.1}, {max_minutes:1441}, {current:null}, {credentials:true}])
    await assert.rejects(probe([{ ...active,...change }]),/INVALID_HANDOFF/)
  for (const origin of [null,'https://other.invalid',previewOrigin+'/',previewOrigin+'?x=3',previewOrigin+':1234',
    previewOrigin+'@other.invalid',previewOrigin+'.8',previewOrigin.replace('https','http'),previewOrigin.replace('am-','other-')])
    await assert.rejects(probe([{...policy,current:{...current,origin}}]),/INVALID_HANDOFF/)
  for (const change of [{state:'failed'}, {id:'root'}, {latest:'latest'}, {expires_at:null}, {expires_at:'expired'},
    {revision:'HEAD'}, {extra:'other'}])
    await assert.rejects(probe([{...policy,current:{...current,...change}}]),/INVALID_HANDOFF/)
  const expired = await probe([{...policy,current:{...current,expires_at:past}}])
  assert.equal(expired.windows[0].current.elapsed,true)
  assert.equal(expired.windows[0].current.origin,null)
  delete grant.remote
  await assert.rejects(probe([policy]),/INVALID_HANDOFF/)
  assert.deepEqual(await readdir(dir+'/out'),[])
})

test('window review stays bound to a single advertised grant and never accepts private scope text', async t => {
  const [dir,box] = await setup(t)
  const { peer, policy, current } = windowOffer()
  const review = {target:policy.target,grant:policy.grant,state:'required'}
  const probe = (window_review, w=policy) => exchange(dir,{...peer, windows:[w],window_review},box.probe({}))
  assert.deepEqual((await probe([review])).window_review,[review])
  const active = { ...policy,current }
  for (const state of ['enabled','default','pending']) {
    const r = {...review,state}
    assert.deepEqual((await probe([r],active)).window_review,[r])
    await assert.rejects(probe([r]),/INVALID_HANDOFF/)
  }
  for (const bad of [false,null,{},[review,review],[null],[{...review,brief:'private'}],
    [{...review,target:'unknown'}],[{...review,grant:hash('wrong')}],[{...review,state:'unknown'}]])
    await assert.rejects(probe(bad),/INVALID_HANDOFF/)
  await assert.rejects(probe([review],active),/INVALID_HANDOFF/)
})

test('release history is separate from availability and never carries an address or permissions', async t => {
  const [dir,box] = await setup(t)
  const {peer, policy, current} = windowOffer()
  const row = { target:policy.target, id:current.id, latest:randomUUID(), state:'released_unverified' }
  const probe = (window_releases, w=policy) => exchange(dir,{...peer, windows:[w],window_releases},box.probe({}))
  const r = await probe([row])
  assert.deepEqual(r.window_releases,[row])
  assert.equal(r.windows[0].current,undefined)
  const singleTurn = { ...row, latest: row.id }
  assert.deepEqual((await probe([singleTurn])).window_releases,[singleTurn])
  for (const bad of [false,null,{},[row,row],[null],[{...row,origin:current.origin}],[{...row,grant:policy.grant}],
    [{...row,target:'unknown'}],[{...row,state:'closed'}]])
    await assert.rejects(probe(bad),/INVALID_HANDOFF/)
  await assert.rejects(probe([row],{...policy,current}),/INVALID_HANDOFF/)
})

test('retained requests require a pinned opening and fresh matching latest job, never downgrade or change revision', async t => {
  const [dir,box] = await setup(t)
  const { args, peer, policy, current, open, follow } = windowOffer()
  for (const bad of [{...open,window:'change'}, {...open,revision:''}, {...open,parent:windowJob},
    {...open,bundle:hash('bundle')}, {...args,parent:windowJob}, {...follow,parent:''}, {...follow,parent:'bad'}])
    await assert.rejects(box.delegate(bad),/INVALID_HANDOFF/)
  const no = async (offer, request, code) => {
    const row = await exchange(dir,offer,box.delegate(request))
    assert.equal(row.sent,false)
    assert.equal(row.code,code)
    assert.equal(row.id,undefined)
  }
  await no({...peer,windows:undefined},open,'WINDOW_UNAVAILABLE')
  await no(peer,follow,'WINDOW_CHANGED')
  policy.current = current
  await no(peer,args,'WINDOW_ACTIVE')
  await no(peer,open,'WINDOW_ACTIVE')
  await no(peer,{...follow,parent:windowJob.replace('22','23')},'WINDOW_CHANGED')
  await no(peer,{...follow,revision:'4'.repeat(40)},'WINDOW_CHANGED')
  current.expires_at = past
  await no(peer,follow,'WINDOW_NOT_READY')
  current.origin = null
  for (const state of ['working','failed','unknown','closing','preparing']) {
    current.state = state
    await no(peer,follow,'WINDOW_NOT_READY')
  }
  assert.deepEqual(await readdir(dir+'/out'),[])
})

test('independent Cell clients open, continue after feedback, extend and close only the latest window', async t => {
  const [dir] = await setup(t)
  const { args, peer, policy, current, evidence, open } = windowOffer()
  let previous, root
  for (const action of ['open','continue','extend','close']) {
    const sender = mailbox(dir)
    const close = action === 'close'
    const request = !previous ? {...open,parent:''}
      : {...args, revision:'', parent:previous, window:action, task:'Test feedback',context:[]}
    const sent = await exchange(dir,peer,sender.delegate(request))
    const { id } = sent
    root ??= id
    const raw = JSON.parse(await readFile(dir+'/out/'+id+'.json'))
    assert.equal(raw.task,['delegate',args.grant,args.intent,evidence.revision,action,previous].filter(Boolean).join(':'))
    const window = {id:root, action, origin:previewOrigin, expires_at:close ? null : current.expires_at,
      ...(previous ? {parent:previous} : {})}
    const deployment = {kind:'host-cli',remote:true,tls_verified:true,path:'/check',status:200,
      response_sha256:hash('up'), bytes:2, removed:close,window, ...(close ? {withdrawn_status:404} : {})}
    const report = JSON.stringify({...documentFor(id,evidence),deployment})
    const cleanup = close ? 'removed' : 'workspace_removed'
    await writeFile(dir+'/in/report-'+id+'.json',report)
    await respond(dir,sent,inspected({...evidence,report:hash(report),cleanup}))
    for (const client of [sender,mailbox(dir)]) {
      const row = await client.status({id})
      assert.equal(row.state,'completed')
      assert.equal(row.report_summary.deployment_removed,close)
      assert.equal(row.report_summary.withdrawn_status,close ? 404 : undefined)
      assert.deepEqual(row.report_summary.window,window)
      assert.equal(row.parent,previous)
      assert.match(row.reason,/fresh handoff_probe/)
    }
    if (!previous) {
      const legacy = await mailbox(dir).work({id, action:'claim'}, {owner:hash('another session')})
      assert.equal(legacy.code,'NO_WORK_RECORD')
      assert.match(legacy.reason,/current\.latest/)
      assert.match(legacy.reason,/no claim/i)
      assert.match(legacy.reason,/never resubmit/i)
      assert.deepEqual(await readdir(dir+'/out'),[id+'.json'])
    }
    if (previous) {
      const file = dir+'/out/'+id+'.json'
      await writeFile(file,JSON.stringify({...raw,task:raw.task.replace(previous,windowJob)}))
      invalidReport(await mailbox(dir).status({id}))
      await writeFile(file,JSON.stringify(raw))
    }
    policy.current = { ...current, id:root, latest:id }
    previous = id
  }
  const records = await mailbox(dir).history({target:args.target})
  assert.equal(records.deliveries.length,4)
  assert.equal(records.deliveries.find(d=>d.window_action==='close').id,previous)
  assert.equal(records.deliveries.find(d=>d.window_action==='continue').parent,root)
  assert.doesNotMatch(JSON.stringify(records),/preview\.invalid|feedback|output|Viewer|Verify/)
})

test('withhold an unverified origin and allow diagnosis or retirement but no extension', async t => {
  const [dir,box] = await setup(t)
  const { peer, current, policy, follow } = windowOffer()
  policy.current = {...current,state:'unverified',origin:null}
  const probe = await exchange(dir,peer,box.probe({}))
  assert.equal(probe.windows[0].current.origin,null)
  const rejected = await exchange(dir,peer,box.delegate({...follow,window:'extend'}))
  assert.equal(rejected.code,'WINDOW_NOT_READY')
  for (const window of ['continue','close']) {
    const row = await exchange(dir,peer,box.delegate({...follow,window}))
    assert.ok(row.id)
  }
})

test('an incomplete window never attests to remote removal', async t => {
  const [dir,box] = await setup(t)
  const { peer, evidence, open } = windowOffer()
  const sent = await exchange(dir,peer,box.delegate(open))
  const { id } = sent
  const report = JSON.stringify({...documentFor(id,evidence),partial:true})
  await writeFile(dir+'/in/report-'+id+'.json',report)
  async function attempt(cleanup,seq) {
    await respond(dir,sent,{mode:'host-agent',state:'blocked',next:'host',code:'AGENT_INCOMPLETE',seq,
      result:JSON.stringify({...evidence,report:hash(report),cleanup})})
    return box.status({id})
  }
  await assert.rejects(attempt('removed',1),/INVALID_HANDOFF/)
  const row = await attempt('workspace_removed',2)
  assert.equal(row.partial_evidence.cleanup,'workspace_removed')
  assert.equal(row.report_summary.deployment_removed,undefined)
})

test('window evidence must agree with the requested action, origin, receipt, workspace cleanup and independent witness', async t => {
  const [dir,box] = await setup(t)
  const { peer, policy, current, evidence, open } = windowOffer()
  const sent = await exchange(dir,peer,box.delegate(open))
  const { id } = sent
  const window = {id,action:'open',origin:previewOrigin,expires_at:current.expires_at}
  const deployment = {kind:'host-cli',remote:true,tls_verified:true,path:'/',status:200,
    response_sha256:hash('up'), bytes:2, removed:false,window}
  let seq = 0
  async function check(d,cleanup='workspace_removed') {
    const report = JSON.stringify({...documentFor(id,evidence),deployment:d})
    await writeFile(dir+'/in/report-'+id+'.json',report)
    await respond(dir,sent,{...inspected({...evidence,report:hash(report),cleanup}),seq:++seq})
    return box.status({id})
  }
  await assert.rejects(check(deployment,'removed'),/INVALID_HANDOFF/)
  invalidReport(await check(undefined))
  for (const change of [{window:undefined}, {window:null}, {removed:true}, {withdrawn_status:404}, {remote:false},
    {status:undefined}, {ports_closed:true}, {tls_verified:false}, {absence_only:true}])
    invalidReport(await check({...deployment,...change}))
  for (const change of [{origin:'https://other.invalid'}, {id:windowJob}, {action:'continue'}, {expires_at:null},
    {action:'close',expires_at:null}, {extra:'private'}])
    invalidReport(await check({...deployment,window:{...window,...change}}))
  assert.equal((await check(deployment)).state,'completed')
  policy.current = {...current,id,latest:id}
  const next = await exchange(dir,peer,box.delegate({...open,window:'continue',parent:id}))
  for (const change of [{id:windowJob},{origin:previewOrigin.replace('-a','-0')}]) {
    const report = JSON.stringify({...documentFor(next.id,evidence),
      deployment:{...deployment,window:{...window,action:'continue',...change}}})
    await writeFile(dir+'/in/report-'+next.id+'.json',report)
    await respond(dir,next,{...inspected({...evidence,report:hash(report),cleanup:'workspace_removed'}),seq:++seq})
    invalidReport(await box.status({id:next.id}))
  }
})

test('a failed or uncertain environment can be closed with absence-only evidence, never live proof', async t => {
  const [dir,box] = await setup(t)
  const { peer, policy, current, evidence, follow } = windowOffer()
  for (const state of ['failed','unknown']) {
    policy.current = {...current,state,origin:null,expires_at:null}
    const sent = await exchange(dir,peer,box.delegate({...follow,window:'close'}))
    const { id } = sent
    const window = {id:windowJob,action:'close',origin:previewOrigin,expires_at:null}
    const d = {kind:'host-cli',remote:true,tls_verified:true,path:'/',removed:true,absence_only:true,
      window,withdrawn_status:410}
    let seq = 0
    async function check(change) {
      const report = JSON.stringify({...documentFor(id,evidence),deployment:{...d,...change}})
      await writeFile(dir+'/in/report-'+id+'.json',report)
      await respond(dir,sent,{...inspected({...evidence,report:hash(report)}),seq:++seq})
      return mailbox(dir).status({id})
    }
    for (const change of [{status:200},{removed:false},{tls_verified:false},{withdrawn_status:500},
      {absence_only:undefined},{window:{...window,expires_at:inAnHour()}}]) invalidReport(await check(change))
    const row = await check({})
    assert.equal(row.report_summary.absence_only,true)
    assert.equal(row.parent,undefined) // Older reports do not attest to a parent.
    assert.match(row.reason,/Absence proof only/)
  }
})

test('a new session can find prior work without leaking prompts, attaching observers or trusting malformed files', async t => {
  const [dir,box] = await setup(t)
  const sent = await box.submit(task)
  const other = await box.submit({...task,target:'reader'})
  await respond(dir,sent,{state:'running',code:'RUNNING',mode:'text-only',next:'host'})
  await symlink(dir+'/out/'+sent.id+'.json',dir+'/out/'+windowJob+'.json')
  const history = await mailbox(dir).history()
  assert.equal(history.skipped,1)
  assert.equal(history.deliveries.length,2)
  assert.equal(history.deliveries.find(d=>d.id===sent.id).state,'running')
  assert.equal(history.deliveries.find(d=>d.id===other.id).state,'submitted')
  assert.equal((await box.history({target:other.target ?? 'reader'})).deliveries.length,1)
  assert.doesNotMatch(JSON.stringify(history),/Summarize|Data/)
  for (const bad of [null, [], {offset:-1}, {target:'../other'}, {include_text:true}])
    await assert.rejects(box.history(bad),/INVALID_HANDOFF/)
  for (let i=0;i<11;i++) await box.submit({...task,task:'Private request '+i})
  const first = await box.history({target:'',offset:0})
  assert.equal(first.next_offset,12)
  const last = await box.history({offset:12})
  assert.equal(last.deliveries.length,1)
  assert(!first.deliveries.some(d=>d.id===last.deliveries[0].id))
  assert.equal((await readdir(dir+'/out')).length,14)
})

test('history finds late directory entries and pages all deliveries across bounded blocks', async t => {
  const [dir,box] = await setup(t)
  const letter = {v:2,...task,created_at:'2025-01-01T00:00:00Z',expires_at:'2025-01-01T00:15:00Z'}
  const ids = Array.from({length:2065},(_,i) => '00000000-0000-4000-8000-' + String(i).padStart(12,'0'))
  const write = (id,extra) => writeFile(dir+'/out/'+id+'.json',JSON.stringify({...letter,id,...extra}))
  for (let i=0;i<ids.length;i+=16)
    await Promise.all(ids.slice(i,i+16).map(id => write(id)))
  let latest
  for await (const entry of await opendir(dir+'/out')) latest = entry.name.slice(0,-5)
  const parent = ids.find(id=>id!==latest)
  const taskName = ['delegate',hash('grant'),'inspect',hash('revision').slice(0,40),'close',parent].join(':')
  await write(latest,{target:'cleanup',task:taskName})
  const done = {state:'completed',code:'AGENT_EXECUTED',mode:'host-agent',next:'none',updated_at:'2025-01-01T03:00:00Z'}
  await respond(dir,{id:latest},done)
  const filtered = await box.history({target:'cleanup'})
  assert.equal(filtered.truncated,false)
  assert.deepEqual(filtered.deliveries.map(row=>[row.id,row.window_action,row.parent]),[[latest,'close',parent]])
  const expected = [latest,...ids.filter(id=>id!==latest)]
  let offset = 0
  const found = []
  do {
    const page = await box.history({offset})
    assert.equal(page.skipped,0)
    assert.equal(page.truncated,false)
    assert(page.deliveries.length <= 12)
    found.push(...page.deliveries.map(row=>row.id))
    if (page.next_offset !== undefined) assert.equal(page.next_offset,offset+12)
    offset = page.next_offset
  } while (offset !== undefined)
  assert.deepEqual(found,expected)
  assert.deepEqual((await box.history({offset:Number.MAX_SAFE_INTEGER})).deliveries,[])
  const aligned = await mailbox(dir).history({offset:1019})
  assert.deepEqual(aligned.deliveries.map(row=>row.id),expected.slice(1019,1031))
  const updated = ids.find(id=>id!==latest)
  await respond(dir,{id:updated},{...done,updated_at:'2025-01-01T04:00:00Z'})
  assert.equal((await box.history()).deliveries[0].id,updated)
  await assert.rejects(box.history({offset:12},{signal:AbortSignal.abort()}),{name:'AbortError'})
})

test('fault signal is bounded, optional and never converts a zero exit to success', async t=>{
  const [dir,box]=await setup(t)
  const {id}=await box.submit(task)
  const incident={boundary:'unconfirmed',phase:'agent_runtime',reason:'STREAM_INVALID',runtime:'STREAM_TRUNCATED',commands:4,nonzero:1,last_exit:0}
  const row={v:2,id,job:id,seq:8,mode:'host-agent',state:'unknown',code:'EXEC_UNCERTAIN',next:'host',updated_at:'2026-02-25T01:22:23Z',incident}
  const file=dir+'/in/'+id+'.json'
  await writeFile(file,JSON.stringify(row))
  const result=await box.status({id})
  assert.equal(result.state,'unknown')
  assert.deepEqual(result.incident,incident)
  assert.equal(result.evidence,undefined)
  for(const malformed of [{...incident,token:'EXAMPLE'},{...incident,commands:0},{...incident,reason:'output with whitespace'}]) {
    await writeFile(file,JSON.stringify({...row,incident:malformed}))
    const status=await mailbox(dir).status({id})
    assert.equal(status.incident,undefined)
    assert.equal(status.state,'unknown')
  }
})

test('preflight distinguishes a changed executable from an unavailable credential launcher', async t=>{
  const [dir,box]=await setup(t)
  for(const [code,hint] of [['CLI_CHANGED',/executable/],['OP_CLI',/1Password CLI/]]) {
    const {id}=await box.submit(task)
    const incident={boundary:'not_dispatched',phase:'credentials',reason:code,runtime:null,commands:0,nonzero:0,last_exit:null}
    await writeFile(dir+'/in/'+id+'.json', JSON.stringify({v:2,id,job:id,seq:4,mode:'host-agent',state:'blocked',
      code,next:'host',updated_at:'2026-02-25T01:22:23Z',incident}))
    const result=await box.status({id})
    assert.equal(result.code,code)
    assert.equal(result.incident.boundary,'not_dispatched')
    assert.match(result.reason,hint)
    assert.equal(result.evidence,undefined)
    assert.equal(result.rework,undefined)
  }
})

test('production grants advertise explicitly and require an exact 40-char Git revision', async t=>{
  const [dir,box]=await setup(t)
  const prodGrant={ target:'sample-prod', id:hash('prod-grant'), project:'sample', scope:'deliver',
    runtime:'host-cli', input:'git', ref:'refs/heads/main', report:true, share:'cell', production:true }
  const peer={ selected:6, busy:false, targets:['sample-prod'], access:['host-agent'], grants:[prodGrant],
    work:{ version:1, bidirectional:true, ownership:'epoch', default_budget_seconds:7200 },
    max_request_bytes:4096, max_result_bytes:2048, ttl_seconds:3600 }
  const probed=await exchange(dir,peer,box.probe({}))
  assert.equal(probed.grants[0].production,true)
  assert.doesNotMatch(probed.access[0].scope,/No production deployment\./)
  assert.match(probed.access[0].scope,/pinned production operations/)
  // Invalid combinations must be rejected on probe.
  for (const bad of [
    { ...prodGrant, staging:true },
    { ...prodGrant, staging:true, remote:true },
    { ...prodGrant, runtime:'macos', input:'cell', ref:undefined, report:undefined },
  ]) {
    const cleanBad=Object.fromEntries(Object.entries(bad).filter(([,v])=>v!==undefined))
    await assert.rejects(exchange(dir,{ ...peer, grants:[cleanBad] },box.probe({})), /INVALID_HANDOFF/)
  }
  // Missing revision on a production grant is rejected locally before delivery.
  const noPin=await exchange(dir,peer,box.delegate({
    target:'sample-prod', grant:prodGrant.id, intent:'deliver',
    task:'Deploy production update', context:[]
  }))
  assert.equal(noPin.sent,false)
  assert.equal(noPin.code,'REVISION_REQUIRED')
  // Exact 40-char revision submits cleanly.
  const rev='c'.repeat(40)
  const sent=await exchange(dir,peer,box.delegate({
    target:'sample-prod', grant:prodGrant.id, intent:'deliver', revision:rev,
    task:'Deploy pinned production update', context:[]
  }))
  assert.equal(sent.state,'submitted')
  assert.ok(sent.id)
  // Cell tool definition for handoff_delegate must not contradict production=true grants.
  const src=await readFile(new URL('../index.mjs',import.meta.url),'utf8')
  assert.doesNotMatch(src,/Send no repository address, secrets or production actions\./)
  assert.match(src,/production=true and an explicit 40-character Git revision/)
})
