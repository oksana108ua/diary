'use strict';
// Firebase REST: no third-party executable scripts. All diary payloads encrypted locally.
const cloud=(()=>{
const api='AIzaSyAcctIDyajB1C-zXXR1lyPcxipmdmLBi1w', base='https://firestore.googleapis.com/v1/projects/ponimayu-sebya/databases/(default)/documents/';
let token=null,uid=null,revision=null,doc=null,master=null;
const random=n=>crypto.getRandomValues(new Uint8Array(n));
async function request(url,method,body,auth=false){const r=await fetch(url,{method,headers:{'Content-Type':'application/json',...(auth?{Authorization:'Bearer '+token}:{})},...(body?{body:JSON.stringify(body)}:{})});const j=await r.json();if(!r.ok){const e=new Error(j.error?.message||'NETWORK');e.code=r.status;throw e}return j}
const identity=(op,body)=>request('https://identitytoolkit.googleapis.com/v1/accounts:'+op+'?key='+api,'POST',body);
const path=()=>base+'users/'+encodeURIComponent(uid)+'/vault/current';
async function login(email,password,register=false){const a=await identity(register?'signUp':'signInWithPassword',{email,password,returnSecureToken:true});const u=await identity('lookup',{idToken:a.idToken});if(!u.users?.[0]?.emailVerified){if(register)await identity('sendOobCode',{requestType:'VERIFY_EMAIL',idToken:a.idToken,continueUrl:'https://oksana108ua.github.io/diary/'});return false}token=a.idToken;uid=a.localId;try{const d=await request(path(),'GET',null,true);revision=d.updateTime;doc=JSON.parse(d.fields.payload.stringValue)}catch(e){if(e.code!==404)throw e;revision=null;doc=null}return true}
async function resend(email,password){const a=await identity('signInWithPassword',{email,password,returnSecureToken:true});await identity('sendOobCode',{requestType:'VERIFY_EMAIL',idToken:a.idToken,continueUrl:'https://oksana108ua.github.io/diary/'})}
const reset=email=>identity('sendOobCode',{requestType:'PASSWORD_RESET',email});
async function wrap(secret,raw){const s=random(16),k=await derive(secret,s);return await seal(k,s,Array.from(raw))}
async function unwrap(secret,raw){const o=envelope(raw),k=await derive(secret,un64(o.salt));const a=JSON.parse(dec.decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:un64(o.iv)},k,un64(o.data))));if(!Array.isArray(a)||a.length!==32||a.some(x=>!Number.isInteger(x)||x<0||x>255))throw Error('KEY');return new Uint8Array(a)}
async function write(next){const payload=JSON.stringify(next);if(enc.encode(payload).length>950000)throw Error('LIMIT');const q=revision?'currentDocument.updateTime='+encodeURIComponent(revision):'currentDocument.exists=false';const d=await request(path()+'?'+q,'PATCH',{fields:{payload:{stringValue:payload}}},true);revision=d.updateTime;doc=next}
async function activate(raw){master=raw;return crypto.subtle.importKey('raw',raw,'AES-GCM',false,['encrypt','decrypt'])}
async function create(password,recovery,initialRecords=[],initialWeeks={}){const raw=random(32),k=await activate(raw),s=random(16);await write({password:await wrap(password,raw),recovery:await wrap(recovery,raw),records:await seal(k,s,initialRecords),weeks:await seal(k,s,initialWeeks)});return k}
async function unlock(password,recovery){const raw=await unwrap(recovery||password,recovery?doc.recovery:doc.password);const k=await activate(raw);if(recovery)await write({...doc,password:await wrap(password,raw)});return k}
async function rotate(recovery){if(!master)throw Error('LOCK');await write({...doc,recovery:await wrap(recovery,master)})}
async function save(field,value){await write({...doc,[field]:value})}
async function archive(){if(!doc)return;await request(base+'users/'+encodeURIComponent(uid)+'/vault/archive-'+crypto.randomUUID()+'?currentDocument.exists=false','PATCH',{fields:{payload:{stringValue:JSON.stringify(doc)}}},true)}
async function eraseAll(password,email){const a=await identity('signInWithPassword',{email,password,returnSecureToken:true});if(a.localId!==uid)throw Error('ACCOUNT');token=a.idToken;const root=base+'users/'+encodeURIComponent(uid)+'/vault';let page;do{const d=await request(root+'?pageSize=100'+(page?'&pageToken='+encodeURIComponent(page):''),'GET',null,true);for(const item of d.documents||[])await request('https://firestore.googleapis.com/v1/'+item.name,'DELETE',null,true);page=d.nextPageToken}while(page);await identity('delete',{idToken:token});clear()}
function clear(){if(master)master.fill(0);master=null;token=uid=revision=doc=null}
return {login,resend,reset,create,unlock,rotate,save,archive,eraseAll,clear,get doc(){return doc},get active(){return !!master},generate:()=>Array.from(random(24),x=>x.toString(16).padStart(2,'0')).join('')};})();
