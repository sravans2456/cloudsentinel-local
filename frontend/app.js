import { credentials,generateIdentity,unlock,encrypt,decrypt,wrap,unwrap } from "./crypto.js";
import { classify } from "./classify.js";
const $ = id => document.getElementById(id);
let user, privateKey, publicKey, snapshot, activeFile, selected, signup=false, poll, messageTimer;
function el(tag,text,cls) {
  const node = document.createElement(tag);
  if(text != null) node.textContent = text;
  if(cls) node.className=cls;
  return node;
}
function message(text,error=false) {
  const dialog = [...document.querySelectorAll("dialog[open]")].at(-1);
  if(dialog && error) {
    let node = dialog.querySelector(".inline-error");
    if(!node){node=el("p",null,"inline-error"); node.setAttribute("role","alert"); dialog.append(node);}
    node.textContent=text;
  } else {
    $("notice").textContent=text; $("notice").hidden=false;
    clearTimeout(messageTimer); messageTimer=setTimeout(()=>$("notice").hidden=true,8000);
  }
}
async function api(path,method="GET",payload) {
  const opts={method,headers:{}};
  if(payload !== undefined){opts.headers["Content-Type"]="application/json";opts.body=JSON.stringify(payload);}
  const res=await fetch("/api/"+path,opts);
  const data=await res.json();
  if(!res.ok){
    const error=new Error(typeof data.detail==="string"?data.detail:"Check the submitted fields.");
    error.status=res.status;throw error;
  }
  return data;
}
function showDialog(id) {
  const dialog=$(id);
  dialog.querySelector(".inline-error")?.remove();
  if(!dialog.open) dialog.showModal();
}
document.querySelectorAll("[data-close]").forEach(b=>b.onclick=()=>b.closest("dialog").close());
function task(action) {
  return async event=>{
    event?.preventDefault();
    const control=event?.submitter || (event?.currentTarget?.tagName==="BUTTON" && event.currentTarget);
    if(control) control.disabled=true;
    try {await action();} catch(e){message(e.message,true);}
    finally {if(control) control.disabled=false;}
  };
}
function stepUp(){
  return new Promise((resolve,reject)=>{
    $("stepCode").value="";showDialog("stepDialog");
    let verified=false;
    $("stepDialog").addEventListener("close",()=>verified?resolve():reject(new Error("Verification cancelled.")),{once:true});
    $("stepForm").onsubmit=task(async()=>{
      await api("mfa","POST",{code:$("stepCode").value});
      verified=true;$("stepDialog").close();
    });
  });
}
async function authorized(path,method,payload) {
  try{return await api(path,method,payload);}
  catch(e){
    if(e.status!==428) throw e;
    await stepUp();
    return api(path,method,payload);
  }
}
function authMode(create) {
  signup=create;
  $("authTitle").textContent=create?"Create an account":"Sign in";
  $("authSubmit").textContent=$("authTitle").textContent;
  $("authHint").textContent=create?"Use a unique password of at least 12 characters and have an authenticator ready.":"Unlock your workspace on this device.";
  $("switchMode").textContent=create?"Back to sign in":"Create an account";
  $("password").autocomplete=create?"new-password":"current-password";
  $("enroll").hidden=true;$("seed").textContent="";$("codeLabel").hidden=true;$("code").value="";
}
$("switchMode").onclick=()=>authMode(!signup);
$("authform").onsubmit=task(async()=>{
  const name=$("username").value.trim().toLowerCase();
  const {proof,vaultKey}=await credentials(name,$("password").value);
  if(signup){
    const bundle=await generateIdentity(vaultKey);
    const result=await api("signup","POST",{name,proof,...bundle});
    authMode(false);$("codeLabel").hidden=false;$("seed").textContent=result.secret;
    $("enroll").hidden=false;$("code").focus();return;
  }
  let result;
  try {result=await api("login","POST",{name,proof,code:$("code").value});}
  catch(e){if(e.status===428){$("codeLabel").hidden=false;$("code").focus();}throw e;}
  privateKey=await unlock(result.vault,vaultKey);publicKey=result.public;user=name;
  $("password").value="";$("identity").textContent="@"+name;authMode(false);
  $("workspace").hidden=false;$("auth").hidden=true;$("logout").hidden=false;
  await refresh();clearInterval(poll);poll=setInterval(backgroundRefresh,4000);
});
function lock() {
  clearInterval(poll);user=null;privateKey=null;publicKey=null;snapshot=null;selected=null;
  for(const d of document.querySelectorAll("dialog[open]")) d.close();
  $("workspace").hidden=true;$("auth").hidden=false;$("logout").hidden=true;
  $("fileList").replaceChildren();$("events").replaceChildren();$("grants").replaceChildren();$("operatorList").replaceChildren();$("operatorTab").hidden=true;$("dlpFile").value="";$("dlpResult").textContent="";$("labResult").textContent="";document.querySelector('nav button[data-tab="files"]').click();
}
$("logout").onclick=task(async()=>{await api("logout","POST",{});lock();});
async function backgroundRefresh(){
  if(document.hidden || !user) return;
  try{await refresh();}catch(e){if(e.status===401)lock();message(e.message,true);}
}
const fmt=t=>new Date(t*1000).toLocaleString();
function row(title,description) {
  const r=el("div",null,"row"),info=el("div");
  info.append(el("strong",title),el("small",description));r.append(info);return r;
}
function button(title,fn){
  const b=el("button",title);b.type="button";b.onclick=task(fn);return b;
}
async function refresh() {
  const actor=user;
  const data=await api("overview");
  if(!user || actor!==user)return;
  snapshot=data;
  $("operatorTab").hidden=!data.operator;
  $("threatList").replaceChildren(...data.events.filter(e=>/Risk|Denied|Challenge|Warning/.test(e.detail+e.outcome)).map(e=>row(e.action+" · "+e.outcome,e.detail)));
  $("classList").replaceChildren(...["Public","Internal","Confidential","Restricted"].map(level=>row(level,String(data.files.filter(f=>f.level===level).length)+" accessible files")));
  $("benchList").replaceChildren(...data.files.map(f=>row(f.name,f.ms.toFixed(2)+" ms · "+f.size+" bytes")));
  $("fileCount").textContent=data.files.length;$("nodeCount").textContent=data.nodes.filter(Boolean).length+" / 3";
  $("denyCount").textContent=data.blocked;
  const files=data.files.map(f=>{
    const r=row(f.name,`Owner @${f.owner} · ${(f.size/1024).toFixed(1)} KiB · AES ${f.ms.toFixed(2)} ms`+(f.expires?" · Expires "+fmt(f.expires):""));
    const a=el("div",null,"actions");a.append(el("span",f.level,"tag "+(f.level==="Restricted"?"warn":"good")));
    a.append(button("Download",()=>download(f)));
    if(f.owner===user) a.append(button("Share",()=>openShare(f)));
    r.append(a);return r;
  });
  $("fileList").replaceChildren(...(files.length?files:[el("p","Documents you upload or receive will appear here.","empty")]));
  $("events").replaceChildren(...data.events.map(e=>{
    const r=row(e.action,fmt(e.ts)+" · "+e.detail);
    r.append(el("span",e.outcome,"tag "+({Denied:"danger",Challenge:"warn",Warning:"warn"}[e.outcome]||"good")));return r;
  }));
  $("nodeList").replaceChildren(...data.nodes.map((up,i)=>{
    const r=row("Storage node "+"ABC"[i],i===0?"First read target":"Fallback target "+i);
    r.append(el("span",up?"Online":"Offline","tag "+(up?"good":"danger")));return r;
  }));
}
document.querySelectorAll("nav button").forEach(b=>b.onclick=()=>{
  document.querySelectorAll("nav button").forEach(x=>{const active=x===b;x.classList.toggle("selected",active);$(x.dataset.tab).hidden=!active;});
});
$("verify").onclick=task(async()=>{$("auditStatus").textContent=(await api("audit")).valid?"Audit chain verified.":"Integrity check failed.";});
$("uploadOpen").onclick=()=>{
  selected=null;$("file").value="";$("restrict").checked=false;$("scan").textContent="";$("uploadSubmit").disabled=true;
  showDialog("uploadDialog");
};
$("file").onchange=async()=>{
  selected=null;$("uploadSubmit").disabled=true;
  const file=$("file").files[0];
  if(!file)return;
  if(file.size>8*1024**2){$("scan").textContent="Choose a file of 8 MiB or smaller.";return;}
  $("scan").textContent="Inspecting document locally…";
  try{
    const bytes=await file.arrayBuffer(), result=await classify(file,bytes);
    if($("file").files[0]!==file)return;
    selected={file,bytes,...result};$("scan").textContent=result.level+" · "+result.reason;$("uploadSubmit").disabled=false;
  }catch(e){message(e.message,true);}
};
$("uploadForm").onsubmit=task(async()=>{
  if(!selected)throw new Error("Choose a document.");
  const {file,bytes,level}=selected;
  const encrypted=await encrypt(bytes,publicKey);
  await authorized("files","POST",{...encrypted,name:file.name,level:$("restrict").checked?"Restricted":level});
  $("uploadDialog").close();selected=null;await refresh();message("Encrypted document saved to all three nodes.");
});
async function download(f){
  const bundle=await authorized("files/"+f.id+"/download");
  const plain=await decrypt(bundle,privateKey);
  const url=URL.createObjectURL(new Blob([plain],{type:"application/octet-stream"}));
  const a=el("a");a.href=url;a.download=bundle.name;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
  await refresh();message("Decrypted on this device from node "+bundle.node+".");
}
function openShare(f){
  activeFile=f;$("sharingFile").textContent=f.name;$("recipient").value="";
  renderGrants();showDialog("shareDialog");
}
function renderGrants(){
  $("grants").replaceChildren(...snapshot.shares.filter(g=>g.file===activeFile.id).map(g=>{
    const r=row("@"+g.name,"Expires "+fmt(g.expires));r.append(button("Revoke",async()=>{
      await authorized("files/"+activeFile.id+"/shares/"+g.name,"DELETE");
      await refresh();renderGrants();message("Future access revoked.");
    }));return r;
  }));
}
$("shareForm").onsubmit=task(async()=>{
  const recipient=$("recipient").value.trim().toLowerCase(),base="files/"+activeFile.id;
  const info=await authorized(base+"/recipient/"+encodeURIComponent(recipient));
  const key=await unwrap(info.wrapped,privateKey,true);
  await authorized(base+"/shares","POST",{recipient,wrapped:await wrap(key,info.public),hours:Number($("hours").value)});
  await refresh();renderGrants();$("recipient").value="";message("Access granted to @"+recipient+".");
});

$("dlpFile").onchange=task(async()=>{const f=$("dlpFile").files[0];if(!f)return;if(f.size>8*1024**2)throw new Error("Maximum 8 MiB");const r=await classify(f,await f.arrayBuffer());$("dlpResult").textContent=r.level+" · "+r.reason;});
document.querySelectorAll("[data-case]").forEach(b=>b.onclick=task(async()=>{const r=await api("lab/"+b.dataset.case);$("labResult").textContent=`Risk ${r.score}/100 · ${r.decision} · ${r.reasons.join(", ") || "Ordinary activity"}`;}));
$("operatorLoad").onclick=task(async()=>{const r=await authorized("operator");$("operatorList").replaceChildren(el("p",r.audit?"Audit chain valid":"Audit integrity failure"),...r.users.map(u=>{const n=row(u.name,"Registered account");if(u.name!==user)n.append(button("Revoke sessions",async()=>{const x=await authorized("operator/revoke/"+encodeURIComponent(u.name),"POST",{});message(x.count+" sessions revoked");}));return n;}),...r.events.map(e=>row(e.actor+" · "+e.action+" · "+e.outcome,e.detail)));});
$("repair").onclick=task(async()=>{const r=await authorized("operator/repair","POST",{});message(`${r.repaired} repaired; ${r.failed} failures`);});
