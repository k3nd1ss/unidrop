import test from 'node:test';import assert from 'node:assert/strict';
import {build} from 'esbuild';import {database,user,api} from './db.mjs';
await build({entryPoints:['supabase/functions/unidrop/core.ts'],outfile:'tests/.edge-test.mjs',platform:'node',format:'esm',bundle:true});
const {makeHandler,hmac,randomCode}=await import('./.edge-test.mjs');
let db,uid,handle;const config={url:'http://localhost',key:'',pepper:'p'.repeat(64),createCode:'owner-creation-code-for-local-tests',cronSecret:'c'.repeat(64),origins:['http://localhost:8788']};
test.before(async()=>{db=await database();uid=await user(db);handle=makeHandler({auth:{getUser:async token=>({data:{user:token==='good'?{id:uid}:null},error:token!=='good'})},rpc:async(name,p)=>{try{let result;if(name==='ud_api')result=await api(db,p.p_uid,p.p_op,p.p);else result=(await db.query('select public.ud_gate($1,$2) data',[p.p_key,p.p_limit])).rows[0].data;return {data:result}}catch(error){return{error}}}},config)});test.after(async()=>db?.close());
function request(op,payload={},headers={}){return new Request('http://localhost/functions/v1/unidrop',{method:'POST',headers:{Origin:config.origins[0],Authorization:'Bearer good','Content-Type':'application/json',...headers},body:JSON.stringify({op,payload})})}
test('CORS, missing JWT and forged user are rejected',async()=>{
 assert.equal((await handle(request('state',{}, {Origin:'https://evil.example'}))).status,403);
 assert.equal((await handle(request('state',{}, {Authorization:'Bearer wrong'}))).status,401);
 assert.equal((await handle(request('state',{uid:crypto.randomUUID()}))).status,401);
});
test('operator creation code protects free quota; only HMACs reach SQL',async()=>{
 assert.equal((await handle(request('create',{createCode:'wrong'}))).status,403);
 const r=await handle(request('create',{createCode:config.createCode,name:'Browser'}));assert.equal(r.status,200);const data=await r.json();assert.match(data.code,/^\d{8}$/);assert.equal(data.recovery.length,64);
 const stored=(await db.query('select code_hash,recovery_hash from unidrop.spaces')).rows[0];assert.equal(stored.code_hash,await hmac(config.pepper,data.code));assert.notEqual(stored.recovery_hash,data.recovery);
 assert.equal((await handle(request('state'))).status,200);
});
test('JSON request size is bounded even without Content-Length',async()=>{const r=await handle(request('add',{text:'x'.repeat(560001)}));assert.equal(r.status,413)});
test('random code preserves leading zeros and eight-digit range',()=>{for(let n=0;n<1000;n++)assert.match(randomCode(),/^\d{8}$/)});
