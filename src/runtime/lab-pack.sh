node <<'NODE'
const fs=require('fs'), root='/work/release', result=[]
let total=0
function walk(path,depth) {
  if(depth>32 || result.length>5000) throw Error()
  const file=path?root+'/'+path:root
  const info=fs.lstatSync(file)
  if(info.isDirectory()) {
    for(const n of fs.readdirSync(file).sort()) walk(path?path+'/'+n:n,depth+1)
  } else {
    if(!info.isFile() || info.nlink!==1 || (total+=info.size)>33554432) throw Error()
    result.push([path,(info.mode&73)?1:0,fs.readFileSync(file).toString('base64')])
  }
}
try { walk('',0); process.stdout.write(JSON.stringify(result)) }
catch { process.exitCode=2 }
NODE
