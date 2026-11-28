import {createClient} from '@supabase/supabase-js';
import QRCode from 'qrcode';
export class Cloud{
 constructor(config={}){
  this.config=config;this.urls=new Map();this.pendingUrls=new Map();this.ready=!!(config.supabaseUrl&&config.publishableKey);
  if(this.ready)this.client=createClient(config.supabaseUrl,config.publishableKey,{auth:{persistSession:true,autoRefreshToken:true,detectSessionInUrl:false},realtime:{params:{eventsPerSecond:5}}});
 }
 async auth(create=false){
  if(!this.ready)throw Error('Сайт ещё не настроен владельцем. Попробуйте позже.');
  const {data:{session},error}=await this.client.auth.getSession();if(error)throw Error('Не удалось восстановить сессию браузера');
  if(session)return session;
  if(!create)throw Object.assign(Error('Сессия завершена. Подключитесь снова.'),{status:401});
  const {data,error:signupError}=await this.client.auth.signInAnonymously();
  if(signupError)throw Error('Не удалось подключить браузер. Проверьте доступность Supabase и настройки входа.');
  return data.session;
 }
 async call(op,payload={}){
  if(op==='invite')payload={...payload,sitePath:new URL('.',location.href).pathname};
  const session=await this.auth(['create','join','recover'].includes(op));
  const readable=['state','items','file'].includes(op);let response,data;
  for(let attempt=0;attempt<(readable?2:1);attempt++){
   try{
    response=await fetch(this.config.supabaseUrl+'/functions/v1/unidrop',{method:'POST',signal:AbortSignal.timeout(readable?6000:12000),headers:{'Content-Type':'application/json','apikey':this.config.publishableKey,'Authorization':'Bearer '+session.access_token},body:JSON.stringify({op,payload})});
    data=await response.json();break;
   }catch{
    if(readable&&attempt===0){await new Promise(resolve=>setTimeout(resolve,250));continue}
    throw Error(readable?'Нет связи с облаком. Повторите после восстановления интернета.':'Нет ответа облака. Проверьте историю перед повтором: действие могло сохраниться.');
   }
  }
  if(!response.ok)throw Object.assign(Error(data.error||'Облако отклонило запрос'),{status:response.status});
  return data;
 }
 async api(path,method='GET',body={}){
  const url=new URL(path,location.origin),p=url.pathname;let op,payload={...body};
  const fixed={'/api/spaces':'create','/api/join':'join','/api/recover':'recover','/api/claim':'claim','/api/state':'state','/api/logout':'logout','/api/batch':'batch','/api/settings':'settings','/api/rotate':'rotate','/api/revoke-all':'revoke-all','/api/invite':'invite'};
  if(p==='/api/items'){op=method==='GET'?'items':'add';if(method==='GET')payload=Object.fromEntries(url.searchParams)}
  else if(p.startsWith('/api/items/')){op=method==='DELETE'?'delete':'edit';payload.id=p.split('/').pop()}
  else if(p.startsWith('/api/devices/')){op=method==='DELETE'?'device-delete':'device-edit';payload.id=p.split('/').pop()}
  else if(p.startsWith('/api/requests/')){op='approve';payload.id=p.split('/').pop()}
  else op=fixed[p];
  if(!op)throw Error('Неизвестное действие');
  const result=await this.call(op,payload);
  if(op==='logout'){this.urls.clear();await this.client.auth.signOut({scope:'local'})}
  return result;
 }
 async watch(handlers){
  const session=await this.auth();let closed=false,timer;
  const connection={readyState:0,close:()=>{closed=true;connection.readyState=2;clearInterval(timer);this.client.removeChannel(channel)}};
  const channel=this.client.channel('ud:'+session.user.id+':'+crypto.randomUUID()).on('postgres_changes',{event:'*',schema:'public',table:'ud_events',filter:'uid=eq.'+session.user.id},()=>{if(!closed)handlers.sync()});
  channel.subscribe(status=>{if(closed)return;connection.readyState=status==='SUBSCRIBED'?1:0;if(connection.readyState){handlers.open();handlers.sync()}else handlers.error()});
  // Revocation is also rechecked while visible if a Realtime event was missed.
  timer=setInterval(async()=>{if(closed||document.hidden)return;try{await this.call('state');if(!closed)handlers.sync()}catch(e){if(e.status===401)handlers.revoked();else handlers.error()}},120000);
  return connection;
 }
 async fileUrl(id,variant='download'){
  const key=id+':'+variant,cache=this.urls.get(key);if(cache&&cache.expires>Date.now()/1000)return cache.url;
  if(this.pendingUrls.has(key))return this.pendingUrls.get(key);
  const work=this.call('file',{id,variant}).then(data=>{this.urls.set(key,data);return data.url}).finally(()=>this.pendingUrls.delete(key));
  this.pendingUrls.set(key,work);return work;
 }
 async qr(url){return QRCode.toDataURL(url,{width:240,margin:2,errorCorrectionLevel:'M'})}
 async thumbnail(file){
  if(!['image/png','image/jpeg','image/webp','image/gif'].includes(file.type))return null;
  let bitmap;try{
   bitmap=await createImageBitmap(file);if(bitmap.width*bitmap.height>25000000)return null;
   const c=document.createElement('canvas'),ratio=Math.min(1,480/bitmap.width,320/bitmap.height);c.width=Math.max(1,Math.round(bitmap.width*ratio));c.height=Math.max(1,Math.round(bitmap.height*ratio));
   c.getContext('2d').drawImage(bitmap,0,0,c.width,c.height);
   const blob=await new Promise(resolve=>c.toBlob(resolve,'image/webp',.75));
   if(!blob||blob.type!=='image/webp'||blob.size>262144)return null;
   return {blob,width:bitmap.width,height:bitmap.height};
  }catch{return null}finally{bitmap?.close()}
 }
 async upload(file,onProgress){
  if(!file.size||file.size>52428800)throw Error('Файл должен быть не больше 50 МБ и не пустым');
  const session=await this.auth(),thumb=await this.thumbnail(file);
  const reserved=await this.call('reserve',{filename:file.name,size:file.size,requestId:crypto.randomUUID()});
  if(reserved.status==='ready')return reserved;
  const put=(bucket,path,blob,type,progress)=>new Promise((resolve,reject)=>{
   const xhr=new XMLHttpRequest();xhr.open('POST',this.config.supabaseUrl+'/storage/v1/object/'+bucket+'/'+path);xhr.setRequestHeader('Authorization','Bearer '+session.access_token);xhr.setRequestHeader('apikey',this.config.publishableKey);xhr.setRequestHeader('Content-Type',type);xhr.setRequestHeader('cache-control','no-store');xhr.timeout=180000;
   xhr.upload.onprogress=e=>{if(e.lengthComputable)progress?.(Math.round(e.loaded/e.total*100))};
   xhr.onload=()=>{if(xhr.status>=200&&xhr.status<300)resolve();else reject(Error('Облако отклонило загрузку. Проверьте лимит файлов и доступ устройства.'))};xhr.onerror=()=>reject(Error('Загрузка прервана. Повторите при восстановлении сети.'));xhr.ontimeout=()=>reject(Error('Время загрузки истекло. Повторите с более стабильной сетью.'));xhr.send(blob);
  });
  await put('unidrop-files',reserved.object,file,'application/octet-stream',onProgress);
  if(thumb)await put('unidrop-thumbs',reserved.thumbnail,thumb.blob,'image/webp');
  return this.call('finish',{id:reserved.id,kind:thumb?'image':'file',mime:file.type,width:thumb?.width,height:thumb?.height});
 }
}
