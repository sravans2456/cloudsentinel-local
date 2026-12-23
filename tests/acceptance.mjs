// Runs the actual frontend cryptography and classification modules against live services.
// Node 22+ supplies Web Crypto, File and fetch. Only a temporary data directory is used.
import assert from "node:assert/strict";
import { access,mkdtemp,readFile,writeFile,readdir,rm } from "node:fs/promises";
import { spawn,execFileSync } from "node:child_process";
import { createHmac } from "node:crypto";

import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { setTimeout as delay } from "node:timers/promises";
import { credentials,generateIdentity,unlock,encrypt,decrypt,unwrap,wrap,decode,encode } from "../frontend/crypto.js";
import { classify } from "../frontend/classify.js";

const root=fileURLToPath(new URL("../", import.meta.url));
const dir=await mkdtemp(join(root,".sentinel-qa-"));
const python=process.env.PYTHON || (process.platform==="win32"?"python":"python3");
const app=spawn(python,["run.py","--data-dir",dir],{cwd:root,env:{...process.env,SENTINEL_DATA:dir},stdio:["pipe","pipe","inherit"]});
app.stdout.pipe(process.stderr);
const childrenClosed=new Promise(resolve=>app.once("close",resolve));
const origin="http://127.0.0.1:4200";
const checks=[];
function pass(s){checks.push(s);console.log("PASS",s);}
function code(secret,delta=0){
  const bits=Array.from(secret,c=>"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c).toString(2).padStart(5,"0")).join("");
  const k=Buffer.from(bits.match(/.{8}/g).map(byte=>parseInt(byte,2)));
  const buf=Buffer.alloc(8);buf.writeBigUInt64BE(BigInt(Math.floor(Date.now()/30000)+delta));
  const mac=createHmac("sha1",k).update(buf).digest();
  return ((mac.readUInt32BE(mac[19]&15)&0x7fffffff)%1000000).toString().padStart(6,"0");
}
function fixture(sql){
  execFileSync(python,["-c","import sqlite3,sys\nwith sqlite3.connect(sys.argv[1]) as db: db.execute(sys.argv[2])",join(dir,"catalog.sqlite3"),sql]);
}
class Client{
  constructor(name){this.name=name;this.cookies=new Map();}
  async call(path,method="GET",body,status=200){
    const headers={Cookie:[...this.cookies].map(([k,v])=>k+"="+v).join("; ")};
    if(body!==undefined)headers["Content-Type"]="application/json";
    const r=await fetch(origin+"/api/"+path,{method,body:JSON.stringify(body),headers});
    for(const c of r.headers.getSetCookie()){const [k,v]=c.split(";")[0].split("=");this.cookies.set(k,v);}
    const data=await r.json();
    assert.equal(r.status,status,path+" "+JSON.stringify(data).slice(0,250));return data;
  }
  async register(){
    const login=await credentials(this.name,"synth-passphrase-for-qa");
    const bundle=await generateIdentity(login.vaultKey);this.public=bundle.public;
    const account={name:this.name,proof:login.proof};
    this.secret=(await this.call("signup","POST",{...account,...bundle})).secret;
    await this.call("login","POST",account,428);
    const returned=await this.call("login","POST",{...account,code:code(this.secret,-1)});
    this.private=await unlock(returned.vault,login.vaultKey);
  }
}
async function until(fn){
  let lastError;
  const deadline=Date.now()+15_000;
  while(Date.now()<deadline){try{if(await fn())return;}catch(error){lastError=error;}await delay(250);}
  throw new Error("Service did not reach expected state", { cause: lastError });
}
try{
  await until(async()=> {await access(join(dir,"catalog.sqlite3"));return app.exitCode===null && (await fetch(origin)).ok;});
  const a=new Client("hospital-a"),b=new Client("hospital-b");
  await a.register();await b.register();
  await until(async()=> (await a.call("overview")).nodes.every(Boolean));
  pass("Two identities, new-device MFA and three live storage services");
  const source=await readFile(join(root,"examples","referral.txt"));
  const file=new File([source],"referral.txt"),raw=await file.arrayBuffer();
  const result=await classify(file,raw);assert.equal(result.level,"Restricted");
  const bin=new File(["binary"],"unknown.docx");assert.equal((await classify(bin,await bin.arrayBuffer())).level,"Restricted");
  const corpus=[
    ["Team meeting","Public"],["Shared research agenda","Public"],
    ["Contact demo@example.invalid","Internal"],["Write to qa@demo.invalid","Internal"],
    ["Call 98765 43210","Confidential"],["Mobile +91 9876543210","Confidential"],
    ["Synthetic PAN ABCDE1234F","Restricted"],["Patient alias SAMPLE-4","Restricted"],
    ["Number 2345 6789 0123","Restricted"],["Send contact a@b.test with diagnosis","Restricted"]];
  for(const [content,expected] of corpus){const f=new File([content],"demo.txt");assert.equal((await classify(f,await f.arrayBuffer())).level,expected);}
  pass("Ten synthetic PII/classification fixtures and a conservative binary fallback");
  const env=await encrypt(raw,a.public);
  const payload={...env,name:file.name,level:result.level};
  const {id}=await a.call("files","POST",payload);
  const copies=await Promise.all([..."ABC"].map(n=>readFile(join(dir,"node-"+n,id))));
  assert.deepEqual(copies[0],copies[1]);assert.deepEqual(copies[1],copies[2]);assert.equal(copies[0].includes(source),false);
  pass("Encrypted upload wrote three byte-identical ciphertext copies");
  const get="files/"+id+"/download", share="files/"+id+"/shares";
  await b.call(get,"GET",undefined,403);
  pass("Authenticated account without a grant denied");
  const info=await a.call("files/"+id+"/recipient/hospital-b");
  const wrapped=await wrap(await unwrap(info.wrapped,a.private,true),info.public);
  const grant={recipient:b.name,hours:1,wrapped};
  await a.call(share,"POST",grant);
  const normal=await b.call(get);
  assert.deepEqual(Buffer.from(await decrypt(normal,b.private)),source);
  await assert.rejects(()=>decrypt(normal,a.private));
  const altered=decode(normal.data);altered[0]^=1;
  await assert.rejects(()=>decrypt({...normal,data:encode(altered)},b.private));
  pass("Recipient decrypts original bytes; wrong key and modified ciphertext rejected");
  app.stdin.write("A\n");await until(async()=>!(await b.call("overview")).nodes[0]);
  const start=performance.now();
  const fallback=await b.call(get);
  assert.equal(fallback.node,"B");assert.deepEqual(Buffer.from(await decrypt(fallback,b.private)),source);
  const elapsed=performance.now()-start;
  pass("Stopped A service; verified B download and client-side decryption");
  await b.call("files","POST",payload,503);
  assert.deepEqual(await readdir(join(dir,"node-B")),[id]);assert.deepEqual(await readdir(join(dir,"node-C")),[id]);
  pass("Upload refused during outage, reachable partial replicas cleaned up");
  await writeFile(join(dir,"node-B",id),"bad replica");
  assert.equal((await b.call(get)).node,"C");
  await writeFile(join(dir,"node-C",id),"bad replica");await b.call(get,"GET",undefined,503);
  pass("Bad digest skipped; reads fail closed with no intact replica");
  app.stdin.write("A\n");await until(async()=>(await a.call("overview")).nodes[0]);
  fixture("UPDATE grants SET expires=0 WHERE name='hospital-b'");
  await b.call(get,"GET",undefined,403);await a.call(share,"POST",grant);
  await a.call(share+"/hospital-b","DELETE");await b.call(get,"GET",undefined,403);
  pass("Expiry and owner revocation enforced on existing session");
  fixture("UPDATE sessions SET mfa=0 WHERE name='hospital-a'");
  await a.call(get,"GET",undefined,428);
  const fresh=code(a.secret);await a.call("mfa","POST",{code:fresh});
  await a.call("mfa","POST",{code:fresh},403);await a.call(get);
  pass("Fresh step-up required; replayed TOTP rejected");
  let revoked=false;
  for(let i=0;i<16;i++){
    const res=await fetch(origin+"/api/"+get,{headers:{Cookie:[...a.cookies].map(([k,v])=>k+"="+v).join("; ")}});
    if(res.status===403){assert.match((await res.json()).detail,/revoked/);revoked=true;break;}
    assert.equal(res.status,200);
  }
  assert.ok(revoked);await a.call(get,"GET",undefined,401);
  pass("Repeated downloads triggered session revocation");
  assert.equal((await b.call("audit")).valid,true);
  fixture("UPDATE events SET detail='modified in test' WHERE id=1");
  assert.equal((await b.call("audit")).valid,false);
  pass("Audit verification detected edited entry");
  fixture("UPDATE sessions SET expires=0 WHERE name='hospital-b'");
  await b.call("overview","GET",undefined,401);
  pass("Expired session denied");
  console.log(JSON.stringify({checks:checks.length,example_bytes:source.length,primary_outage_read_and_decrypt_ms:+elapsed.toFixed(2)}));
}finally{
  if(process.platform==="win32" && app.exitCode===null)app.stdin.end("QUIT\n");
  else app.kill("SIGINT");
  await childrenClosed;
  await rm(dir,{recursive:true,force:true});
}
