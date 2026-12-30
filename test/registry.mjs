// Optional integration with a built DSH checkout. No browser, session or provider.
import {resolve as absolute} from 'node:path'
import {pathToFileURL} from 'node:url'
if (!process.env.DSH_CHECKOUT) throw new Error('DSH_CHECKOUT is required')
const resolve = path => pathToFileURL(absolute(process.env.DSH_CHECKOUT,path)).href
import {strict as assert} from 'node:assert'
const dep=name=>import(resolve('packages/core/tools/node_modules/@deepseek-ai/'+name+'/lib/index.js'))
const {Context}=await dep('cordis')
const {MemorySessionDataService}=await dep('dsh-agent-loop-testkit')
const {default:Projection}=await dep('dsh-session-projection')
const {default:SystemPrompt}=await dep('dsh-system-prompt')
const {createScope}=await dep('dsh-scope')
const {default:Tools}=await import(resolve('packages/core/tools/lib/index.js'))
const {ToolStep}=await import(resolve('packages/core/tools/lib/pipeline.js'))
const Native=await dep('dsh-tool-registry-native')
const {PtcToolRegistry}=await import(resolve('packages/core/tool-registry-ptc/lib/index.js'))
import {registerMailbox,inject} from '../index.mjs'
const id='40000000-0000-4000-8000-000000000001'
const cases=[
 ['native', {}, ['inbox','status']],
 ['ptc', {}, ['inbox','status']],
 ['native', {allow:['handoff_probe']}, []],
 ['ptc', {allow:['handoff_probe']}, []],
 ['native', {deny:['handoff_status']}, ['inbox']],
 ['ptc', {deny:['handoff_status']}, ['inbox']],
 ['native', {deny:['handoff_inbox']}, ['status']],
 ['ptc', {deny:['handoff_inbox']}, ['status']],
]
const failures=[]
for(const scenario of ['resume','hot','new']) for(const [mode,filter,expected] of cases){
 const ctx=new Context()
 let scope,registry,agent,starts=[],reads=0,life
 try{
  await ctx.plugin(MemorySessionDataService)
  await ctx.plugin(Projection)
  await ctx.plugin(SystemPrompt)
  await ctx.plugin(Tools)
  if(mode==='native') await ctx.plugin(Native,{})
  else await ctx.plugin(Object.assign(inner=>{
    registry=new PtcToolRegistry(inner,{name:'run_code',runtime:{language:'typescript',programFormat:'function-body'},host:'bound'})
    registry.mountRoot()
  },{inject:['tools','systemPrompt']}))
  const stamp=Date.now()-400
  const records = [id,'inbox-test'].map(key=>({kind:'agent-mail',owner:'synthetic',label:'Agent Mail '+key+' 0 '+(stamp+300000),startedAt:stamp}))
  const jobs={start(opts){starts.push(opts.label.includes('inbox-')?'inbox':'status');return 'mock-job-'+starts.length},list(){return records.map(row=>({...row,status:'killed',detail:'Observer detached'}))},async wait(){}}
  const agents={get:(n)=>n===agent?.id?agent:undefined,list:()=>agent?[agent]:[]}
  ctx.provide('jobs',jobs)
  ctx.provide('agents',agents)
  const mount=()=>ctx.plugin(Object.assign(inner=>{life=inner;registerMailbox(inner,{})},{inject}))
  await mount()
  agent={id:'synthetic',session:{inheritedEventCount:0,async readEvents(){reads++;return records.map(data=>({type:'job/registered',data}))}}}
  await ctx.plugin(Object.assign(inner=>{scope=createScope(inner,agent);agent.ctx=scope.ctx},{inject:['tools','systemPrompt']}))
  if(Object.keys(filter).length) scope.ctx.tools.restrict(filter)
  if(scenario==='hot'){ await life.fiber.dispose(); await mount() }
  await new Promise(resolve=>setImmediate(resolve))
  const step=ToolStep.capture(ctx.tools,agent)
  const prompt=await ctx.systemPrompt.assemble({scope:agent,toolStep:step})
  const guide=prompt.sections.find(s=>s.name==='tool:handoff_probe')?.text??''
  const visible=['inbox','status'].filter(k=>!!(mode==='native'?ctx.tools.get('handoff_'+k,agent):registry.bindings(agent).find(t=>t.name==='handoff_'+k)))
  const hasGuide=guide.includes('Agent Mail delegation guide')
  if(scenario!=='hot') await ctx.serial('agent/created',{agent,source:scenario})
  await new Promise(resolve=>setImmediate(resolve))
  const result={mode,scenario,filter,visible,hasGuide,reads,starts:starts.sort(),expected}
  console.log(JSON.stringify(result))
  if(!hasGuide||reads!==Number(scenario==='resume'&&expected.length>0)||String(visible)!==String(expected)||String(starts)!==String(scenario==='new'?[]:expected))failures.push(result)
 }finally{await ctx.fiber.dispose()}
}
console.log('cases='+3*cases.length+' failures='+failures.length)
assert.deepEqual(failures,[])
