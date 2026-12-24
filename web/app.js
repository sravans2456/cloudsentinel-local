const $=id=>document.getElementById(id)
const hex=b=>Array.from(new Uint8Array(b),x=>x.toString(16).padStart(2,'0')).join('')
const hash=async b=>hex(await crypto.subtle.digest('SHA-256',b))
function download(data,name){
 const a=$('save')
 URL.revokeObjectURL(a.href)
 a.href=URL.createObjectURL(new Blob([data]))
 a.download=name
 a.textContent='Download '+name
 a.hidden=false
}
$('go').onclick=async()=>{
 $('save').hidden=true
 $('go').disabled=true
 $('result').textContent='Working…'
 try{
 const r=await run()
 $('result').textContent=typeof r==='string'?r:JSON.stringify(r,null,2)
 }catch(e){$('result').textContent=e.message}
 finally{$('go').disabled=false}
}
import {classify} from './classify.js'
import {generateIdentity,unlock,encrypt,decrypt} from './crypto.js'
async function run(){
 const f=$('file').files[0]
 if(!f||!f.size||f.size>32*1024*1024)throw Error('Choose a nonempty file up to 32 MB.')
 const bytes=await f.arrayBuffer()

 const classification=await classify(f,bytes)
 const key=await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt'])
 const id=await generateIdentity(key)
 const bundle=await encrypt(bytes,id.public)
 const restored=await decrypt(bundle,await unlock(id.vault,key))
 return {...classification,bytes:f.size,recipient_check:await hash(bytes)===await hash(restored)?'Verified':'Failed'}
}
