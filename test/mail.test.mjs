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
      assert.deepEqual(hello.versions,[2,3])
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
  for (const extra of [{selected:2}, {selected:4}, {access:['text-only']}, {plans:[plan,plan]}, {plans:[null]}, {plans:null}, {plans:'run'}]) {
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
