const fs=require('fs'), hash=require('crypto').createHash('sha256')
const raw=fs.readFileSync(0)
const files=JSON.parse(raw)
fs.mkdirSync('/work/release')
process.chdir('/work/release')
for(const [p,mode,data] of files) {
  fs.mkdirSync(require('path').dirname(p),{recursive:true})
  fs.writeFileSync(p,Buffer.from(data,'base64'),{flag:'wx',mode:mode?0o755:0o644})
  if(fs.readFileSync(p).toString('base64')!==data) throw Error()
}
console.log(hash.update(raw).digest('hex'))
