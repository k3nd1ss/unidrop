// Platform-independent request handler, also exercised by local HTTP tests.
export type Admin = any;
export type Environment = {url:string; key:string; pepper:string; createCode:string; cronSecret:string; origins:string[]};
export const encoder=new TextEncoder();
export async function hmac(secret:string,value:string){
 const key=await crypto.subtle.importKey('raw',encoder.encode(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']);
 return [...new Uint8Array(await crypto.subtle.sign('HMAC',key,encoder.encode(value)))].map(n=>n.toString(16).padStart(2,'0')).join('');
}
export function randomToken(){return [...crypto.getRandomValues(new Uint8Array(32))].map(n=>n.toString(16).padStart(2,'0')).join('')}
export function randomCode(){let n:number;do{n=crypto.getRandomValues(new Uint32Array(1))[0]}while(n>=4200000000);return String(n%100000000).padStart(8,'0')}
export class HttpError extends Error{constructor(public status:number,message:string){super(message)}}
function check(ok:any,status:number,message:string):asserts ok{if(!ok)throw new HttpError(status,message)}
function parseDbError(error:any){const match=/UD:(\d{3}):([^\n]+)/.exec(error?.message||'');if(match)return new HttpError(Number(match[1]),match[2]);if(error?.code==='23505')return new HttpError(409,'Повторный запрос. Повторите действие.');if(['22P02','23502','23514'].includes(error?.code))return new HttpError(400,'Некорректные данные');return new HttpError(503,'Облако временно недоступно. Повторите позже.')}

export function makeHandler(admin:Admin,env:Environment){
 async function rpc(name:string,args?:any){const {data,error}=await admin.rpc(name,args);if(error)throw parseDbError(error);return data}
 async function gate(key:string,limit:number){check(await rpc('ud_gate',{p_key:key,p_limit:limit}),429,'Слишком много попыток. Повторите через 15 минут.')}
 return async(request:Request)=>{
  const origin=request.headers.get('origin')||'';
  const allowed=env.origins.includes(origin);
  const headers:Record<string,string>={'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Vary':'Origin'};
  if(allowed){headers['Access-Control-Allow-Origin']=origin;headers['Access-Control-Allow-Headers']='authorization, apikey, content-type, x-client-info';headers['Access-Control-Allow-Methods']='POST, OPTIONS'}
  function reply(body:any,status=200){return new Response(JSON.stringify(body),{status,headers})}
  try{
   const pathname=new URL(request.url).pathname;
   check(request.method==='POST'||request.method==='OPTIONS',405,'Метод не поддерживается');
   if(pathname.endsWith('/cleanup')){
    check(request.method==='POST'&&env.cronSecret.length>=32,403,'Доступ запрещён');
    check(await hmac(env.pepper,request.headers.get('x-unidrop-cron')||'')===await hmac(env.pepper,env.cronSecret),403,'Доступ запрещён');
    const jobs=await rpc('ud_gc_list');let removed=0;
    for(const job of jobs){
     let ok=true;
     for(const [bucket,path] of [['unidrop-files',job.object],['unidrop-thumbs',job.thumbnail]]){
      if(!path)continue;
      const {error}=await admin.storage.from(bucket).remove([path]);if(error)ok=false;
     }
     if(ok){await rpc('ud_gc_done',{p_id:job.id});removed++}
    }
    return reply({removed,pending:jobs.length-removed});
   }
   check(allowed,403,'Этот адрес сайта не разрешён владельцем');
   if(request.method==='OPTIONS')return new Response(null,{status:204,headers});
   check(env.pepper.length>=32&&env.createCode.length>=16,503,'Облако ещё не настроено');
   const authorization=request.headers.get('authorization')||'';
   check(/^Bearer .+/.test(authorization),401,'Нет сессии браузера');
   const {data:{user}={},error:authError}=await admin.auth.getUser(authorization.slice(7));
   check(user&&!authError,401,'Сессия браузера завершена');
   // Read at most 560 KB even if Content-Length is omitted or forged.
   const reader=request.body?.getReader();let length=0,chunks:Uint8Array[]=[];
   if(reader){while(true){const {value,done}=await reader.read();if(done)break;length+=value.length;if(length>560000){await reader.cancel();throw new HttpError(413,'Слишком большой запрос')}chunks.push(value)}}
   const bytes=new Uint8Array(length);let at=0;for(const chunk of chunks){bytes.set(chunk,at);at+=chunk.length}
   let input:any;try{input=JSON.parse(new TextDecoder().decode(bytes))}catch{throw new HttpError(400,'Некорректный запрос')}
   check(input&&typeof input==='object'&&!Array.isArray(input),400,'Некорректный запрос');
   const {op}=input;let p={...(input.payload||{})};
   delete p.code_hash;delete p.invite_hash;delete p.recovery_hash;
   check(typeof op==='string'&&op.length<32&&typeof p==='object',400,'Некорректный запрос');
   // UID always comes from verified Supabase Auth, never from input.payload.
   if(['create','join','recover','claim'].includes(op)){
    await gate('entry:global',150);await gate('entry:'+user.id,op==='claim'?100:10);
   }
   if(['create','join','recover','claim'].includes(op))p.agent=(request.headers.get('user-agent')||'').slice(0,300);
   let extra:any={};
   if(op==='create'){
    check(await hmac(env.pepper,String(p.createCode||''))===await hmac(env.pepper,env.createCode),403,'Нужен код создания пространств от владельца сайта');
    await gate('create:global',10);
    const code=randomCode(),recovery=randomToken();
    p.code_hash=await hmac(env.pepper,code);p.recovery_hash=await hmac(env.pepper,recovery);delete p.createCode;
    extra={code,recovery};
   }
   if(op==='join'){
    if(p.invite){p.invite_hash=await hmac(env.pepper,String(p.invite));delete p.invite}
    else{const code=String(p.code||'').replace(/\s/g,'');check(/^\d{8}$/.test(code),400,'Введите восемь цифр');p.code_hash=await hmac(env.pepper,code);delete p.code}
   }
   if(op==='recover'){p.recovery_hash=await hmac(env.pepper,String(p.recovery||''));delete p.recovery}
   if(op==='claim'){p.request=p.pending;delete p.pending}
   if(op==='rotate'){const code=randomCode();p.code_hash=await hmac(env.pepper,code);extra={code}}
   if(op==='invite'){const token=randomToken();p.invite_hash=await hmac(env.pepper,token);const sitePath=/^\/[a-zA-Z0-9_\/-]*$/.test(p.sitePath||'')?p.sitePath:'/';extra={url:origin+sitePath+'#invite='+token,expires:Date.now()/1000+120}}
   if(op==='file')await gate('download:'+user.id,500);
   if(op==='reserve')await gate('upload:'+user.id,100);
   const data=await rpc('ud_api',{p_uid:user.id,p_op:op,p});
   if(op==='file'){
    check(data.path,404,'Файл не найден');
    const {data:signed,error}=await admin.storage.from(data.bucket).createSignedUrl(data.path,45,p.variant==='download'?{download:data.filename}:{});
    if(error)throw new HttpError(503,'Не удалось открыть файл');
    return reply({url:signed.signedUrl,expires:Date.now()/1000+40,mime:data.mime});
   }
   return reply({...data,...extra});
  }catch(error){if(error instanceof HttpError)return reply({error:error.message},error.status);return reply({error:'Не удалось выполнить запрос. Повторите действие.'},500)}
 }
}
