import { createClient } from 'npm:@supabase/supabase-js@2.119.2';
import { makeHandler } from './core.ts';
const get=(name:string)=>Deno.env.get(name)||'';
const url=get('SUPABASE_URL');
const admin=createClient(url,get('SUPABASE_SERVICE_ROLE_KEY'),{auth:{persistSession:false,autoRefreshToken:false}});
let config:any,loaded=0;
Deno.serve(async(req:Request)=>{
 if(!config||Date.now()-loaded>60000){
  const {data,error}=await admin.rpc('ud_runtime_config');
  if(error||!data)return new Response('{"error":"Облако ещё не настроено"}',{status:503,headers:{'Content-Type':'application/json'}});
  config=data;loaded=Date.now();
 }
 return makeHandler(admin,{url,key:'',...config})(req);
});
