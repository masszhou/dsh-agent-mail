const net=require('net'),fs=require('fs')
fs.writeFileSync('stop','')
function check(port,remaining) {
 const c=net.connect(port,'127.0.0.1')
 c.setTimeout(1500,()=>process.exit(2))
 c.on('connect',()=>{
   c.destroy()
   if(remaining>0)setTimeout(()=>check(port,remaining-1),150)
   else process.exit(1)
 })
 c.on('error',e=>{
   if(e.code!=='ECONNREFUSED')process.exit(2)
   console.log(port)
 })
}
check(8080,15);check(8443,15)
