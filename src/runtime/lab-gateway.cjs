const fs=require('fs'),http=require('http'),https=require('https')
require('child_process').execFileSync('openssl',['req','-x509','-newkey','rsa:2048',
  '-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=IP:127.0.0.1,DNS:localhost',
  '-keyout','tls.key','-out','tls.crt'],{stdio:'ignore'})
const crypto=require('crypto')
let count=0
const server=https.createServer({key:fs.readFileSync('tls.key'),cert:fs.readFileSync('tls.crt')},(req,res)=>{
  const up=http.request({hostname:'127.0.0.1',port:8080,path:req.url,method:req.method,
    headers:{...req.headers,'x-forwarded-proto':'https'}},r=>{
      const hash=crypto.createHash('sha256');let bytes=0
      r.on('data',d=>{bytes+=d.length;hash.update(d)})
      r.on('end',()=>{
        if(count++ < 4096) fs.appendFileSync('observed',JSON.stringify({status:r.statusCode,
          bytes,response_sha256:hash.digest('hex')})+'\n')
      })
      res.writeHead(r.statusCode,r.headers); r.pipe(res)
    })
  up.setTimeout(15000,()=>up.destroy())
  up.on('error',()=>{if(!res.headersSent)res.writeHead(502);res.end()})
  req.pipe(up)
}).listen(8443,'127.0.0.1')
const timer=setInterval(()=>{
  if(fs.existsSync('stop')) {
    clearInterval(timer)
    const hold=setInterval(()=>{},10000)
    server.close();server.closeAllConnections()
  }
},100)
