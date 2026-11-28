import test from 'node:test';import assert from 'node:assert/strict';
import {Cloud} from '../public/cloud.js';
const originalFetch=globalThis.fetch;
test.afterEach(()=>globalThis.fetch=originalFetch);
function client(){const c=Object.create(Cloud.prototype);c.config={supabaseUrl:'https://test.invalid',publishableKey:'public'};c.auth=async()=>({access_token:'test'});return c}
test('read recovers from a dropped connection and always has an abort deadline',async()=>{
 let calls=0;globalThis.fetch=async(_url,options)=>{assert.ok(options.signal);if(++calls===1)throw Error('Connection reset');return Response.json({items:[]})};
 assert.deepEqual(await client().call('items'),{items:[]});assert.equal(calls,2);
});
test('mutation is not replayed after an ambiguous network failure',async()=>{
 let calls=0;globalThis.fetch=async()=>{calls++;throw Error('Connection reset')};
 await assert.rejects(client().call('add',{text:'one'}),/действие могло сохраниться/);assert.equal(calls,1);
});
test('revoked session HTTP 401 is returned immediately without a retry',async()=>{
 let calls=0;globalThis.fetch=async()=>{calls++;return Response.json({error:'Сессия завершена'},{status:401})};
 await assert.rejects(client().call('items'),e=>e.status===401);assert.equal(calls,1);
});
