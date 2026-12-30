const https=require('https'), fs=require('fs'), crypto=require('crypto')
const path=fs.readFileSync(0,'utf8')
let left=60
function retry(){ if(--left>0)setTimeout(probe,250); else process.exit(1) }
function probe(){
 const r=https.get({hostname:'127.0.0.1',port:8443,path,ca:fs.readFileSync('tls.crt'),
   agent:false,timeout:3000},res=>{
   if (!res.socket.authorized || res.statusCode<200 || res.statusCode>=400) {
     res.destroy(); return retry()
   }
   const hash=crypto.createHash('sha256');let bytes=0
   res.on('data',d=>{bytes+=d.length;if(bytes>33554432)process.exit(2);hash.update(d)})
   res.on('end',()=>{console.log(JSON.stringify({status:res.statusCode,bytes,response_sha256:hash.digest('hex')}))})
   res.on('error',()=>process.exit(2))
 })
 r.on('timeout',()=>r.destroy());r.on('error',retry)
}
probe()
