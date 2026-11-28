import test from 'node:test';
import assert from 'node:assert/strict';
import {database,user,api} from './db.mjs';
let db;test.before(async()=>{db=await database()});test.after(async()=>db?.close());
async function create(){const uid=await user(db);await api(db,uid,'create',{code_hash:crypto.randomUUID(),recovery_hash:crypto.randomUUID(),name:'Computer'});return uid}
test('spaces and roles: join requires owner approval and never grants owner',async()=>{
 const owner=await create(),s=await api(db,owner,'state'),phone=await user(db);
 const hash=(await db.query('select code_hash from unidrop.spaces where id=$1',[s.space.id])).rows[0].code_hash;
 const pending=await api(db,phone,'join',{code_hash:hash,name:'Phone'});assert.ok(pending.pending);
 await assert.rejects(api(db,phone,'state'),/UD:401/);
 await api(db,owner,'approve',{id:pending.pending,approve:true});await api(db,phone,'claim',{request:pending.pending});
 assert.equal((await api(db,phone,'state')).session.role,'member');
 await assert.rejects(api(db,phone,'settings',{name:'attack',retention:0}),/UD:403/);
 await api(db,phone,'logout');await assert.rejects(api(db,phone,'state'),/UD:401/);
});
test('CRUD, version conflict, idempotency, filtering and undo',async()=>{
 const u=await create();const p={text:'Привет 🌙',kind:'text',requestId:crypto.randomUUID()};const item=await api(db,u,'add',p);
 assert.deepEqual(await api(db,u,'add',p),item);
 await api(db,u,'edit',{id:item.id,version:1,text:'New text',pinned:true});
 await assert.rejects(api(db,u,'edit',{id:item.id,version:1,text:'Lost update'}),/UD:409/);
 assert.equal((await api(db,u,'items',{kind:'pinned',q:'new'})).items.length,1);
 await api(db,u,'batch',{ids:[item.id]});assert.equal((await api(db,u,'items')).items.length,0);
 await api(db,u,'batch',{ids:[item.id],action:'restore'});assert.equal((await api(db,u,'items')).items.length,1);
 await assert.rejects(api(db,u,'add',{...p,requestId:crypto.randomUUID(),text:'javascript:alert(1)',kind:'link'}),/UD:400/);
});
test('space isolation, revocation and opaque Realtime signal',async()=>{
 const a=await create(),b=await create();const it=await api(db,a,'add',{kind:'text',text:'secret',requestId:crypto.randomUUID()});
 assert.deepEqual((await api(db,b,'items')).items,[]);await assert.rejects(api(db,b,'edit',{id:it.id,version:1,text:'stolen'}),/UD:404/);
 const signal=await db.query('select * from public.ud_events where uid=$1',[a]);assert.deepEqual(Object.keys(signal.rows[0]).sort(),['revision','uid']);
 await db.exec('set role anon');await assert.rejects(db.query('select public.ud_api($1,$2,$3)',[a,'state','{}']),/permission denied/);await db.exec('reset role');
 await db.query("select set_config('request.jwt.claim.sub',$1,false)",[a]);await db.exec('set role authenticated');
 assert.equal((await db.query('select * from public.ud_events')).rows.length,1);
 await assert.rejects(db.query('select * from unidrop.items'),/permission denied/);
 await db.exec('reset role');
});
test('global quota reserves full worst-case file size; Storage RLS blocks outsiders and replay',async()=>{
 const a=await create(),b=await create();const reservation=await api(db,a,'reserve',{filename:'test.bin',size:10,requestId:crypto.randomUUID()});
 const uid=a;await db.query("select set_config('request.jwt.claim.sub',$1,false)",[uid]);await db.exec('set role authenticated');
 await db.query("insert into storage.objects(bucket_id,name,metadata) values('unidrop-files',$1,'{\"size\":10}')",[reservation.object]);
 await db.exec('reset role');await db.query("select set_config('request.jwt.claim.sub',$1,false)",[b]);await db.exec('set role authenticated');
 await assert.rejects(db.query("insert into storage.objects(bucket_id,name,metadata) values('unidrop-thumbs',$1,'{\"size\":1}')",[reservation.thumbnail]),/row-level security/);
 await db.exec('reset role');await api(db,a,'finish',{id:reservation.id,kind:'file'});
 assert.equal((await api(db,a,'items')).items[0].size,10);
 await db.query("select set_config('request.jwt.claim.sub',$1,false)",[a]);await db.exec('set role authenticated');
 await assert.rejects(db.query("insert into storage.objects(bucket_id,name,metadata) values('unidrop-thumbs',$1,'{\"size\":1}')",[reservation.thumbnail]),/row-level security/);
 await db.exec('reset role');
 await assert.rejects(api(db,a,'reserve',{filename:'large',size:52428801,requestId:crypto.randomUUID()}),/UD:413/);
 const r1=await api(db,a,'reserve',{filename:'1',size:1,requestId:crypto.randomUUID()});await api(db,a,'reserve',{filename:'2',size:1,requestId:crypto.randomUUID()});await api(db,a,'reserve',{filename:'3',size:1,requestId:crypto.randomUUID()});
 await assert.rejects(api(db,a,'reserve',{filename:'4',size:1,requestId:crypto.randomUUID()}),/UD:413/);
 assert.ok(r1.object.includes('/original'));
});
test('cleanup never erases Storage metadata directly; pinned items survive retention',async()=>{
 const u=await create();const first=await api(db,u,'add',{text:'expire',kind:'text',requestId:crypto.randomUUID()}),pinned=await api(db,u,'add',{text:'keep',kind:'text',requestId:crypto.randomUUID()});
 await api(db,u,'edit',{id:pinned.id,version:1,pinned:true});await db.query('update unidrop.items set created=created-700000 where id in ($1,$2)',[first.id,pinned.id]);
 await db.query('select public.ud_gc_list()');assert.equal((await api(db,u,'items')).items.length,1);
 await db.query('update unidrop.items set deleted=deleted-31 where id=$1',[first.id]);await db.query('select public.ud_gc_list()');
 assert.equal((await db.query('select id from unidrop.items where id=$1',[first.id])).rows.length,0);
 assert.equal((await db.query('select id from unidrop.items where id=$1',[pinned.id])).rows.length,1);
});
test('failed authentication attempts consume separate persistent gate quotas',async()=>{
 const key=crypto.randomUUID();for(let i=0;i<10;i++)assert.equal((await db.query('select public.ud_gate($1,10) ok',[key])).rows[0].ok,true);
 assert.equal((await db.query('select public.ud_gate($1,10) ok',[key])).rows[0].ok,false);
});
