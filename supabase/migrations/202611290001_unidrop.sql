-- UniDrop Supabase Free. Secrets stay in Edge Functions, never in browser config.
create schema if not exists unidrop;
revoke all on schema unidrop from public, anon, authenticated;
grant usage on schema unidrop to service_role;

create table unidrop.spaces (
 id uuid primary key default gen_random_uuid(), code_hash text unique not null,
 recovery_hash text unique not null, name text not null default 'Моё пространство',
 retention integer not null default 604800 check(retention in (0,3600,86400,604800,2592000)),
 locked boolean not null default true, created double precision not null, active double precision not null
);
create table unidrop.sessions (
 id uuid primary key default gen_random_uuid(), uid uuid not null references auth.users(id) on delete cascade,
 space uuid not null references unidrop.spaces(id) on delete cascade,
 role text not null check(role in ('owner','member')), name text not null, agent text not null,
 created double precision not null, seen double precision not null, expires double precision not null,
 revoked boolean not null default false
);
create unique index ud_one_active_session on unidrop.sessions(uid) where not revoked;
create index on unidrop.sessions(space);
create table unidrop.items (
 id uuid primary key default gen_random_uuid(), space uuid not null references unidrop.spaces(id) on delete cascade,
 device uuid not null, kind text not null check(kind in ('text','link','code','file','image')),
 title text not null default '', text text not null default '', language text not null default 'text',
 filename text, mime text, size bigint not null default 0, reserved bigint not null default 0,
 object text, thumbnail text, width integer, height integer,
 status text not null default 'ready' check(status in ('pending','ready','purging')),
 pinned boolean not null default false, created double precision not null, updated double precision not null,
 version integer not null default 1, deleted double precision, request_id text not null,
 unique(space,request_id)
);
create index on unidrop.items(space,status,deleted,pinned,created desc);
create table unidrop.invites(hash text primary key,space uuid not null references unidrop.spaces(id) on delete cascade,expires double precision not null);
create table unidrop.requests(id uuid primary key default gen_random_uuid(), uid uuid not null references auth.users(id) on delete cascade,space uuid not null references unidrop.spaces(id) on delete cascade,name text not null,agent text not null,status text not null default 'pending',expires double precision not null);
create index on unidrop.requests(uid);
create table unidrop.rates(key text primary key,count integer not null,reset double precision not null);
-- Platform-owned private configuration. Generated secrets never enter source code.
create table unidrop.runtime(id boolean primary key default true check(id),pepper text not null,create_code text not null,cron_secret text not null,origins text[] not null default array['http://localhost:8788']);
insert into unidrop.runtime(id,pepper,create_code,cron_secret) values(true,replace(gen_random_uuid()::text||gen_random_uuid()::text,'-',''),replace(gen_random_uuid()::text||gen_random_uuid()::text,'-',''),replace(gen_random_uuid()::text||gen_random_uuid()::text,'-',''));
create function public.ud_runtime_config() returns jsonb language sql security definer set search_path='' as $$
 select jsonb_build_object('pepper',pepper,'createCode',create_code,'cronSecret',cron_secret,'origins',origins) from unidrop.runtime where id;
$$;
-- The only browser-readable table contains no clipboard data, codes or filenames.
create table public.ud_events(uid uuid primary key references auth.users(id) on delete cascade,revision uuid not null default gen_random_uuid());
alter table public.ud_events enable row level security;
create policy ud_event_read on public.ud_events for select to authenticated using(uid=auth.uid());
revoke all on public.ud_events from anon, authenticated;
grant select on public.ud_events to authenticated;
alter publication supabase_realtime add table public.ud_events;

create function unidrop.assert(ok boolean,message text,status integer default 400) returns void language plpgsql set search_path='' as $$
begin if not coalesce(ok,false) then raise exception 'UD:%:%',status,message; end if; end $$;

create function unidrop.bump(sid uuid) returns void language sql set search_path='' as $$
 insert into public.ud_events(uid,revision) select uid,gen_random_uuid() from (select distinct uid from unidrop.sessions where space=sid) users
 on conflict(uid) do update set revision=gen_random_uuid();
$$;

create function unidrop.quota(sid uuid,extra bigint,new_item boolean default true) returns void language plpgsql set search_path='' as $$
declare total bigint; used bigint; texts bigint; n bigint; sn bigint;
begin
 select coalesce(sum(size+reserved),0),coalesce(sum(octet_length(text)+octet_length(title)),0),count(*) into total,texts,n from unidrop.items;
 select coalesce(sum(size+reserved+octet_length(text)+octet_length(title)),0),count(*) into used,sn from unidrop.items where space=sid;
 perform unidrop.assert(total+extra<=838860800,'Общая квота файлов проекта 800 МБ исчерпана',413);
 perform unidrop.assert(used+extra<=209715200,'Квота пространства 200 МБ исчерпана',413);
 perform unidrop.assert(texts+extra<=33554432 or extra>262344,'Квота текстовых данных проекта исчерпана',413);
 perform unidrop.assert(not new_item or (n<3000 and sn<1000),'Достигнут лимит записей. Удалите ненужное.',413);
end $$;

-- Executed only by the Edge Function. Separate RPC means failed joins still count.
create function public.ud_gate(p_key text,p_limit integer) returns boolean language plpgsql security definer set search_path='' as $$
declare n integer; t double precision:=extract(epoch from clock_timestamp());
begin
 insert into unidrop.rates values(p_key,1,t+900) on conflict(key) do update
 set count=case when unidrop.rates.reset<t then 1 else unidrop.rates.count+1 end,
 reset=case when unidrop.rates.reset<t then t+900 else unidrop.rates.reset end returning count into n;
 return n<=p_limit;
end $$;

create function public.ud_api(p_uid uuid,p_op text,p jsonb default '{}') returns jsonb language plpgsql security definer set search_path='' as $$
declare
 t double precision:=extract(epoch from clock_timestamp()); s unidrop.sessions; sp unidrop.spaces;
 it unidrop.items; old unidrop.sessions; rid uuid; iid uuid; sid uuid; result jsonb; members jsonb;
 reqs jsonb; total bigint; used bigint; n bigint; retained integer; text_value text; type_value text;
 object_size bigint; thumb_size bigint; objects_total bigint; text_total bigint; request_key text;
begin
 -- A single transaction lock makes project-wide quota reservations race safe.
 perform pg_advisory_xact_lock(583919027);
 perform unidrop.assert(p_uid is not null,'Нет сессии браузера',401);
 perform unidrop.assert(octet_length(p::text)<=560000,'Слишком большой запрос',413);
 if p_op in ('create','join','recover','claim') then
   if p_op='create' then
     perform unidrop.assert((select count(*) from unidrop.spaces)<20,'Достигнут предел 20 пространств',413);
     insert into unidrop.spaces(code_hash,recovery_hash,created,active) values(p->>'code_hash',p->>'recovery_hash',t,t) returning * into sp;
   elsif p_op='recover' then
     select * into sp from unidrop.spaces where recovery_hash=p->>'recovery_hash';
     perform unidrop.assert(found,'Ключ восстановления не найден',404);
   elsif p_op='claim' then
     select * into sp from unidrop.spaces where id=(select space from unidrop.requests where uid=p_uid and id=(p->>'request')::uuid and expires>t);
     perform unidrop.assert(found,'Запрос подключения истёк',404);
     select jsonb_build_object('status',status,'name',name,'agent',agent) into result from unidrop.requests where id=(p->>'request')::uuid and uid=p_uid;
     if result->>'status'<>'approved' then return result-'name'-'agent'; end if;
     p:=p||jsonb_build_object('name',result->>'name','agent',result->>'agent');
     delete from unidrop.requests where id=(p->>'request')::uuid;
   else
     if p ? 'invite_hash' then
       delete from unidrop.invites where hash=p->>'invite_hash' and expires>t returning space into sid;
       select * into sp from unidrop.spaces where id=sid;
     else select * into sp from unidrop.spaces where code_hash=p->>'code_hash'; end if;
     perform unidrop.assert(found,'Неверный код или приглашение истекло',404);
     if sp.locked then
       delete from unidrop.requests where uid=p_uid;
       insert into unidrop.requests(uid,space,name,agent,expires) values(p_uid,sp.id,left(coalesce(p->>'name','Новое устройство'),80),left(coalesce(p->>'agent',''),300),t+300) returning id into rid;
       perform unidrop.bump(sp.id);
       return jsonb_build_object('pending',rid);
     end if;
   end if;
   perform unidrop.assert(sp.active>t-7776000,'Пространство истекло',404);
   perform unidrop.assert((select count(*) from unidrop.sessions where not revoked and expires>t)<100,'Достигнут лимит устройств проекта',413);
   for old in select * from unidrop.sessions where uid=p_uid and not revoked loop
     update unidrop.sessions set revoked=true where id=old.id;
     perform unidrop.bump(old.space);
   end loop;
   insert into unidrop.sessions(uid,space,role,name,agent,created,seen,expires)
   values(p_uid,sp.id,case when p_op in ('create','recover') then 'owner' else 'member' end,left(coalesce(p->>'name','Новое устройство'),80),left(coalesce(p->>'agent',''),300),t,t,t+2592000);
   update unidrop.spaces set active=t where id=sp.id;
   perform unidrop.bump(sp.id);
   return jsonb_build_object('status','approved');
 end if;
 select * into s from unidrop.sessions where uid=p_uid and not revoked and expires>t;
 perform unidrop.assert(found,'Сессия завершена. Подключитесь снова.',401);
 select * into sp from unidrop.spaces where id=s.space;
 perform unidrop.assert(sp.active>t-7776000,'Пространство истекло',401);
 update unidrop.spaces set active=t where id=sp.id;
 update unidrop.sessions set seen=t where id=s.id;
 if p_op='state' then
   select coalesce(jsonb_agg(jsonb_build_object('id',id,'name',name,'agent',agent,'role',role,'seen',seen,'online',seen>t-180) order by created),'[]') into members from unidrop.sessions where space=sp.id and not revoked and expires>t;
   select coalesce(jsonb_agg(jsonb_build_object('id',id,'name',name,'agent',agent)),'[]') into reqs from unidrop.requests where space=sp.id and status='pending' and expires>t and s.role='owner';
   select coalesce(sum(size+reserved+octet_length(text)+octet_length(title)),0),count(*) filter(where deleted is null and status='ready') into used,n from unidrop.items where space=sp.id;
   select coalesce(sum(size+reserved),0) into total from unidrop.items;
   return jsonb_build_object('space',to_jsonb(sp)-'code_hash'-'recovery_hash'-'active','session',jsonb_build_object('id',s.id,'role',s.role),'devices',members,'pending',reqs,'usage',used,'count',n,'projectUsage',total,'projectLimit',838860800,'limits',jsonb_build_object('file',52428800,'space',209715200,'items',1000,'text',262144),'inactiveDays',90);
 elsif p_op='logout' then
   update unidrop.sessions set revoked=true where id=s.id;
 elsif p_op='items' then
   select coalesce(jsonb_agg(v order by (v->>'pinned')::boolean desc,(v->>'created')::double precision desc,v->>'id' desc),'[]') into result from (
     select (to_jsonb(i)-'space'-'object'-'thumbnail'-'reserved'-'request_id'-'status')||jsonb_build_object('device_name',d.name) as v
     from unidrop.items i left join unidrop.sessions d on d.id=i.device
     where i.space=sp.id and i.deleted is null and i.status='ready'
     and (sp.retention=0 or i.pinned or i.created+sp.retention>t)
     and (coalesce(p->>'kind','all')='all' or (p->>'kind'='pinned' and i.pinned) or i.kind=p->>'kind')
     and (coalesce(p->>'q','')='' or position(lower(p->>'q') in lower(i.text||' '||i.title||' '||coalesce(i.filename,'')))>0)
     order by i.pinned desc,i.created desc,i.id desc limit 51 offset greatest(0,least(3000,coalesce((p->>'offset')::int,0)))
   ) rows;
   return jsonb_build_object('items',case when jsonb_array_length(result)>50 then result-50 else result end,'more',jsonb_array_length(result)>50);
 elsif p_op='add' then
   text_value:=coalesce(p->>'text',''); type_value:=coalesce(p->>'kind','text');
   perform unidrop.assert(type_value in ('text','link','code') and length(trim(text_value))>0,'Добавьте содержимое');
   perform unidrop.assert(octet_length(text_value)<=262144,'Текст превышает 256 КБ',413);
   perform unidrop.assert(type_value<>'link' or text_value ~ '^https?://[^[:space:]]+$','Нужна ссылка http или https');
   request_key:=left(p->>'requestId',100);
   perform unidrop.assert(length(request_key)>0,'Нужен ключ запроса');
   select id into iid from unidrop.items where space=sp.id and request_id=request_key;
   if found then return jsonb_build_object('id',iid); end if;
   perform unidrop.quota(sp.id,octet_length(text_value)+200);
   select coalesce(sum(octet_length(text)+octet_length(title)),0) into text_total from unidrop.items;
   perform unidrop.assert(text_total+octet_length(text_value)+200<=33554432,'Квота текста проекта исчерпана',413);
   insert into unidrop.items(space,device,kind,title,text,language,created,updated,request_id) values(sp.id,s.id,type_value,left(coalesce(p->>'title',''),200),text_value,left(coalesce(p->>'language','text'),30),t,t,request_key) returning id into iid;
   perform unidrop.bump(sp.id); return jsonb_build_object('id',iid);
 elsif p_op='reserve' then
   perform unidrop.assert((p->>'size')::bigint between 1 and 52428800,'Максимум 50 МБ на файл',413);
   select * into it from unidrop.items where space=sp.id and request_id=left(p->>'requestId',100);
   if not found then
     perform unidrop.quota(sp.id,52690944);
     iid:=gen_random_uuid();
     insert into unidrop.items(id,space,device,kind,filename,mime,reserved,object,thumbnail,status,created,updated,request_id)
     values(iid,sp.id,s.id,'file',left(coalesce(p->>'filename','file'),200),'application/octet-stream',52690944,sp.id::text||'/'||iid::text||'/original',sp.id::text||'/'||iid::text||'/thumb.webp','pending',t,t,left(p->>'requestId',100)) returning * into it;
   end if;
   return jsonb_build_object('id',it.id,'object',it.object,'thumbnail',it.thumbnail,'status',it.status);
 elsif p_op='finish' then
   select * into it from unidrop.items where id=(p->>'id')::uuid and space=sp.id and device=s.id;
   perform unidrop.assert(found,'Загрузка не найдена',404);
   if it.status='ready' then return jsonb_build_object('id',it.id); end if;
   perform unidrop.assert(it.status='pending' and it.created>t-900,'Время загрузки истекло',410);
   select (metadata->>'size')::bigint into object_size from storage.objects where bucket_id='unidrop-files' and name=it.object;
   perform unidrop.assert(object_size between 1 and 52428800,'Файл не загружен или превышает 50 МБ');
   select (metadata->>'size')::bigint into thumb_size from storage.objects where bucket_id='unidrop-thumbs' and name=it.thumbnail;
   perform unidrop.assert(coalesce(thumb_size,0)<=262144,'Миниатюра превышает лимит');
   update unidrop.items set status='ready',reserved=0,size=object_size+coalesce(thumb_size,0),kind=case when p->>'kind'='image' and thumb_size>0 then 'image' else 'file' end,
     mime=case when p->>'mime' in ('image/png','image/jpeg','image/webp','image/gif') then p->>'mime' else 'application/octet-stream' end,
     width=least(25000000,greatest(1,(p->>'width')::int)),height=least(25000000,greatest(1,(p->>'height')::int)),updated=t where id=it.id;
   perform unidrop.bump(sp.id);return jsonb_build_object('id',it.id);
 elsif p_op='file' then
   select * into it from unidrop.items where id=(p->>'id')::uuid and space=sp.id and status='ready' and deleted is null;
   perform unidrop.assert(found,'Файл не найден',404);
   perform unidrop.assert(sp.retention=0 or it.pinned or it.created+sp.retention>t,'Файл истёк',404);
   return jsonb_build_object('path',case when p->>'variant'='thumb' then it.thumbnail else it.object end,'bucket',case when p->>'variant'='thumb' then 'unidrop-thumbs' else 'unidrop-files' end,'filename',it.filename,'mime',it.mime);
 elsif p_op in ('edit','delete') then
   select * into it from unidrop.items where id=(p->>'id')::uuid and space=sp.id and status='ready' and deleted is null;
   perform unidrop.assert(found,'Элемент не найден',404);
   perform unidrop.assert(it.version=(p->>'version')::int,'Элемент уже изменён на другом устройстве. Откройте его снова.',409);
   if p_op='delete' then update unidrop.items set deleted=t,updated=t,version=version+1 where id=it.id;
   else
     text_value:=coalesce(p->>'text',it.text);
     perform unidrop.assert(octet_length(text_value)<=262144,'Текст превышает лимит',413);
     perform unidrop.assert(it.kind not in ('text','code','link') or length(trim(text_value))>0,'Добавьте содержимое');
     perform unidrop.assert(it.kind<>'link' or text_value ~ '^https?://[^[:space:]]+$','Нужна ссылка http или https');
     perform unidrop.quota(sp.id,greatest(0,octet_length(text_value)-octet_length(it.text))+200,false);
     update unidrop.items set title=left(coalesce(p->>'title',title),200),text=text_value,pinned=coalesce((p->>'pinned')::boolean,pinned),updated=t,version=version+1 where id=it.id;
   end if;
 elsif p_op='batch' then
   perform unidrop.assert(jsonb_typeof(p->'ids')='array' and jsonb_array_length(p->'ids') between 1 and 1000,'Выберите элементы');
   if p->>'action'='restore' then
     update unidrop.items set deleted=null,updated=t,version=version+1 where space=sp.id and status='ready' and deleted>t-30 and id::text in (select jsonb_array_elements_text(p->'ids'));
   else update unidrop.items set deleted=t,updated=t,version=version+1 where space=sp.id and status='ready' and deleted is null and id::text in (select jsonb_array_elements_text(p->'ids')); end if;
 elsif p_op in ('device-edit','device-delete') then
   perform unidrop.assert(s.id::text=p->>'id' or s.role='owner','Нужны права владельца',403);
   if p_op='device-delete' then update unidrop.sessions set revoked=true where id=(p->>'id')::uuid and space=sp.id;
   else
     perform unidrop.assert(length(trim(p->>'name')) between 1 and 80,'Введите название');
     update unidrop.sessions set name=p->>'name' where id=(p->>'id')::uuid and space=sp.id;
   end if;
 else
   perform unidrop.assert(s.role='owner','Нужны права владельца пространства',403);
   if p_op='settings' then
     retained:=(p->>'retention')::int;
     perform unidrop.assert(retained in (0,3600,86400,604800,2592000),'Неверный срок хранения');
     update unidrop.spaces set name=left(coalesce(p->>'name','Моё пространство'),80),retention=retained,locked=coalesce((p->>'locked')::boolean,true) where id=sp.id;
   elsif p_op='rotate' then
     update unidrop.spaces set code_hash=p->>'code_hash' where id=sp.id;
     delete from unidrop.invites where space=sp.id;delete from unidrop.requests where space=sp.id;
   elsif p_op='revoke-all' then
     update unidrop.sessions set revoked=true where space=sp.id and id<>s.id;
     delete from unidrop.invites where space=sp.id;delete from unidrop.requests where space=sp.id;
   elsif p_op='invite' then
     insert into unidrop.invites values(p->>'invite_hash',sp.id,t+120);
   elsif p_op='approve' then
     update unidrop.requests set status=case when (p->>'approve')::boolean then 'approved' else 'denied' end where id=(p->>'id')::uuid and space=sp.id and expires>t;
   else perform unidrop.assert(false,'Адрес не найден',404); end if;
 end if;
 perform unidrop.bump(sp.id);
 return '{}'::jsonb;
end $$;

-- A browser can INSERT only into its own pending upload reservation. No UPDATE,
-- DELETE, SELECT or upsert policies: immutable objects, downloads via short URLs.
create function public.ud_can_upload(bucket text,path text) returns boolean language sql stable security definer set search_path='' as $$
 select exists(select 1 from unidrop.items i join unidrop.sessions s on s.id=i.device
 where s.uid=auth.uid() and not s.revoked and s.expires>extract(epoch from now())
 and i.status='pending' and i.created>extract(epoch from now())-900
 and ((bucket='unidrop-files' and i.object=path) or (bucket='unidrop-thumbs' and i.thumbnail=path)));
$$;
insert into storage.buckets(id,name,public,file_size_limit,allowed_mime_types) values
 ('unidrop-files','unidrop-files',false,52428800,array['application/octet-stream']),
 ('unidrop-thumbs','unidrop-thumbs',false,262144,array['image/webp']);
create policy ud_upload_reserved on storage.objects for insert to authenticated with check(public.ud_can_upload(bucket_id,name));

-- Storage objects MUST be deleted via Storage API, not by deleting metadata SQL.
create function public.ud_gc_list() returns jsonb language plpgsql security definer set search_path='' as $$
declare t double precision:=extract(epoch from clock_timestamp()); r record; jobs jsonb;
begin
 perform pg_advisory_xact_lock(583919027);
 for r in update unidrop.items i set deleted=t,updated=t,version=version+1 from unidrop.spaces s
   where i.space=s.id and i.deleted is null and i.status='ready'
   and ((not i.pinned and s.retention>0 and i.created+s.retention<t) or s.active<t-7776000) returning i.space loop perform unidrop.bump(r.space);end loop;
 update unidrop.items set status='purging' where id in (select id from unidrop.items where (deleted<t-30 and status='ready') or (status='pending' and created<t-7200) limit 100);
 delete from unidrop.items where status='purging' and object is null;
 select coalesce(jsonb_agg(jsonb_build_object('id',id,'object',object,'thumbnail',thumbnail)),'[]') into jobs from (select * from unidrop.items where status='purging' limit 100) rows;
 delete from unidrop.rates where reset<t-86400;
 delete from unidrop.invites where expires<t;
 delete from unidrop.requests where expires<t;
 delete from unidrop.spaces s where s.active<t-7776000 and not exists(select 1 from unidrop.items i where i.space=s.id);
 return jobs;
end $$;
create function public.ud_gc_done(p_id uuid) returns void language sql security definer set search_path='' as $$
 delete from unidrop.items where id=p_id and status='purging';
$$;

revoke all on all tables in schema unidrop from public, anon, authenticated;
revoke all on all functions in schema unidrop from public, anon, authenticated;
revoke all on function public.ud_api(uuid,text,jsonb),public.ud_gate(text,integer),public.ud_gc_list(),public.ud_gc_done(uuid),public.ud_runtime_config() from public,anon,authenticated;
grant execute on function public.ud_api(uuid,text,jsonb),public.ud_gate(text,integer),public.ud_gc_list(),public.ud_gc_done(uuid),public.ud_runtime_config() to service_role;
revoke all on function public.ud_can_upload(text,text) from public,anon;
grant execute on function public.ud_can_upload(text,text) to authenticated;
