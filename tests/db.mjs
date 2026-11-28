import {PGlite} from '@electric-sql/pglite';
import {readFile} from 'node:fs/promises';
export async function database(){
 const db=new PGlite();
 await db.exec(`
 create role anon nologin;create role authenticated nologin;create role service_role nologin bypassrls;
 create schema auth;create schema storage;
 create table auth.users(id uuid primary key);
 create function auth.uid() returns uuid language sql stable as $$ select nullif(current_setting('request.jwt.claim.sub',true),'')::uuid $$;
 grant usage on schema auth to anon,authenticated;
 grant execute on function auth.uid() to anon,authenticated;
 create table storage.buckets(id text primary key,name text,public boolean,file_size_limit bigint,allowed_mime_types text[]);
 create table storage.objects(id uuid primary key default gen_random_uuid(),bucket_id text references storage.buckets(id),name text,metadata jsonb,unique(bucket_id,name));
 alter table storage.objects enable row level security;
 grant usage on schema storage to authenticated;
 grant insert,select,update,delete on storage.objects to authenticated;
 create publication supabase_realtime;
 `);
 await db.exec(await readFile(new URL('../supabase/migrations/202611290001_unidrop.sql',import.meta.url),'utf8'));
 return db;
}
export async function user(db,id=crypto.randomUUID()){await db.query('insert into auth.users values($1)',[id]);return id}
export async function api(db,uid,op,p={}){const r=await db.query('select public.ud_api($1,$2,$3::jsonb) as data',[uid,op,JSON.stringify(p)]);return r.rows[0].data}
