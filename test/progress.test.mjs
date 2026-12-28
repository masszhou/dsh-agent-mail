import test from 'node:test'
import assert from 'node:assert/strict'
import { progressObserver } from '../index.mjs'

const id = '00000000-0000-4000-8000-000000000001'
function fixture(config={}) {
  const agent={steer:m=>messages.push(m)}
  const messages=[], lines=[]
  let update=progressObserver(agent,id,0)
  const handle={updateProgress:s=>lines.push(s)}
  const send=(code,milestones,seq,now=1000,extra={})=>update({
    code,state:code==='AWAITING_APPROVAL'?'accepted':'running',seq,
    progress:{accept:true,stages:true,interval:5,steps:0,milestones,...config}, ...extra
  },handle,now)
  return {send,messages,lines,reload:()=>{update=progressObserver(agent,id,2)}}
}

test('Host progress reaches only the owner, survives quick transitions, excludes raw details',()=>{
  const {send,messages,lines,reload}=fixture()
  const stages=['ACCEPTED','AWAITING_APPROVAL']
  send('AWAITING_APPROVAL',stages,2)
  assert.match(messages[0].content[0].text,/Host 已接收 → 等待任务授权/)
  assert.equal(messages[0].source.kind,'agent-mail')
  assert.equal(lines[0],'等待任务授权')
  reload()
  send('AWAITING_APPROVAL',stages,2)
  assert.equal(messages.length,1)
  stages.push('OPERATOR_STARTED','HOST_CLI_WORKING','UNTRUSTED_CONTENT')
  send('HOST_CLI_WORKING',stages,6)
  assert.match(messages[1].source.summary,/Host Codex 正在执行/)
  send('WAITING_TOOL',stages,7)
  send('WAITING_TOOL',stages,7)
  assert.equal(messages.length,3)
  send('WAITING_TOOL',stages,9)
  assert.equal(messages.length,4)
  send('UNTRUSTED_CONTENT',stages,10,600000,{state:'completed'})
  assert.equal(messages.length,4)
  assert.ok(messages.every(m=>m.content[0].text.includes(id)))
  assert.ok(!JSON.stringify(messages).includes('UNTRUSTED_CONTENT'))
})

test('timer reports the last receipt, never advances completion or sends cached progress',()=>{
  const {send,messages}=fixture({accept:false,stages:false,steps:8})
  send('HOST_CLI_WORKING',['ACCEPTED','HOST_CLI_WORKING'],3,299999)
  assert.equal(messages.length,0)
  send('HOST_CLI_WORKING',[],3,300000,{cached:true})
  assert.equal(messages.length,0)
  send('HOST_CLI_WORKING',[],3,300000)
  assert.match(messages[0].source.summary,/8 条命令/)
  send('HOST_CLI_WORKING',[],3,300001)
  assert.equal(messages.length,1)
  const off=fixture({accept:false,stages:false,interval:0})
  off.send('OPERATOR_STARTED',['ACCEPTED','OPERATOR_STARTED'],3,600000)
  assert.equal(off.messages.length,0)
  assert.equal(off.lines.length,1)
})
