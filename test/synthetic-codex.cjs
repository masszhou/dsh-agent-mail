// Process-level Codex fixture. Invoked from disposable Rust-owned workspaces only.
// It executes fixed sample checks, never reproduces client-supplied commands.
const { readFileSync, writeFileSync, existsSync } = require('node:fs')
const { createInterface } = require('node:readline')
const { execFileSync } = require('node:child_process')
const { randomUUID } = require('node:crypto')
const assert = require('node:assert/strict')
const wait = ms => new Promise(resolve => setTimeout(resolve, ms))
const emit = message => console.log(JSON.stringify(message))

async function appServer() {
  let threadId
  for await (const line of createInterface({input:process.stdin})) {
    const { id, method, params:p } = JSON.parse(line)
    const result = result => emit({id, result})
    const turnId = 'turn-' + randomUUID()
    const event = (method, fields) => emit({method,params:{threadId,turnId,...fields}})
    switch (method) {
      case 'initialize': result({}); break
      case 'initialized': break
      case 'thread/start':
      case 'thread/resume':
        if (method === 'thread/resume' && existsSync(__dirname + '/fixture-preferences')) {
          assert(process.argv.includes('model="fixture"'))
          assert(process.argv.includes('model_reasoning_effort="high"'))
        }
        threadId = p.threadId ?? randomUUID()
        result({thread:{id:threadId,ephemeral:p.ephemeral ?? false},
          approvalPolicy:p.approvalPolicy,approvalsReviewer:p.approvalsReviewer,
          activePermissionProfile:{id:'mail'},sandbox:{type:'workspaceWrite'},cwd:p.cwd,
          model:'fixture',reasoningEffort:'high'})
        break
      case 'turn/start': {
        assert.equal(threadId,p.threadId)
        const { nonce, host, untrusted_cell:cell } = JSON.parse(p.input[0].text)
        const marker = host.verification_marker
        assert.match(marker,/^[A-Za-z0-9_-]+$/)
        result({turn:{id:turnId,status:'inProgress'}})
        event('turn/started',{turn:{id:turnId,status:'inProgress'}})
        const verify = check => {
          const command = check + ' && echo ' + marker
          const item = {id:randomUUID(),type:'commandExecution',command}
          event('item/started',{item:{...item,status:'inProgress'}})
          const aggregatedOutput = execFileSync('/bin/sh',['-c',command],{encoding:'utf8',env:{PATH:'/usr/bin:/bin'}})
          event('item/completed',{item:{...item,status:'completed',exitCode:0,aggregatedOutput}})
        }
        let outcome = 'done', summary = 'ready'
        if (host.window) {
          assert.equal(readFileSync('project/sample.txt','utf8'),'fixture\n')
          const closing = host.window.action === 'close'
          writeFileSync('output/result.txt',closing ? 'closed\n' : 'ready\n')
          if (closing) verify('test -d project')
          else {
            writeFileSync('ready.json',JSON.stringify({path:'/ready'}))
            for (let i=0; i<200 && !existsSync('witness.json'); i++) await wait(25)
            const witnessed = JSON.parse(readFileSync('witness.json','utf8'))
            assert.equal(witnessed.status,200)
            assert.equal(witnessed.path,'/ready')
            verify('test -s witness.json')
          }
        } else {
          const values = readFileSync('project/readings.txt','utf8').trim().split('\n').map(Number)
          const total = String(values.reduce((a,b) => a+b,0))
          if (host.intent === 'inspect') {
            if (cell.cell_reply === undefined) {
              outcome = 'needs_cell'
              summary = 'What total did the Cell observe?'
            } else {
              assert.equal(cell.cell_reply,total)
              assert.deepEqual(cell.questions,["What total did the Cell observe?"])
              verify('test -s project/readings.txt')
              summary = 'Totals agree'
            }
          } else {
            assert.equal(host.intent,'deliver')
            assert(['ascending','descending'].includes(cell.context[0]))
            assert.equal(cell.cell_reply,undefined)
            const desc = cell.context[0] === 'descending'
            writeFileSync('output/ranking.txt',values.sort((a,b)=>desc?b-a:a-b).join('\n')+'\n')
            verify('test -s output/ranking.txt')
            summary = 'Ranking saved'
          }
        }
        event('item/completed',{item:{type:'agentMessage',id:randomUUID(),phase:'final_answer',
          text:JSON.stringify({nonce,outcome,summary})}})
        event('turn/completed',{turn:{id:turnId,status:'completed',error:null}})
        break
      }
      default: throw new Error('Unsupported request method')
    }
  }
}

function operator() {
  const {nonce} = JSON.parse(readFileSync(0,'utf8').trim().split('\n').at(-1))
  assert.match(nonce,/^[a-f0-9]{32}$/)
  const file = __dirname + '/operator.json'
  const state = JSON.parse(readFileSync(file,'utf8'))
  const outcome = state.decisions.shift()
  assert(['needs_auth','needs_decision','ready'].includes(outcome))
  writeFileSync(file,JSON.stringify(state))
  emit({type:'thread.started'})
  emit({type:'turn.started'})
  if (outcome === 'ready') {
    assert(['operator.sh','verify.sh'].includes(state.script))
    assert.equal(require('node:crypto').createHash('sha256').update(readFileSync(state.script)).digest('hex'),state.digest)
    const item = {id:'check',type:'command_execution'}
    emit({type:'item.started',item:{...item,status:'in_progress'}})
    execFileSync('/bin/sh',['-eu','./'+state.script],{env:{PATH:'/usr/bin:/bin'}})
    emit({type:'item.completed',item:{...item,status:'completed',exit_code:0}})
  }
  emit({type:'item.completed',item:{type:'agent_message',text:JSON.stringify({nonce,outcome})}})
  emit({type:'turn.completed'})
}

switch (process.argv[2]) {
  case 'exec': operator(); break
  case 'features': console.log('shell_tool stable true\nrequest_permissions_tool stable true\nexec_permission_approvals stable true'); break
  case 'mcp': break
  case 'app-server': appServer().catch(error=>{console.error(error);process.exitCode=1;process.stdin.destroy()}); break
  default: throw new Error('Unsupported test CLI invocation')
}
