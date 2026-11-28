-- Supabase extensions; intentionally separate from the portable core tests.
create extension if not exists pg_cron;
create extension if not exists pg_net with schema extensions;
create function unidrop.schedule_cleanup() returns bigint language plpgsql security definer set search_path='' as $$
declare job bigint;
begin
 select cron.schedule('unidrop-cleanup','*/10 * * * *',$job$
   select net.http_post(
     url := 'https://gjwhrsaoeztzjlmrccoz.supabase.co/functions/v1/unidrop/cleanup',
     headers := jsonb_build_object('Content-Type','application/json','x-unidrop-cron',(select cron_secret from unidrop.runtime where id)),
     body := '{}'::jsonb,
     timeout_milliseconds := 120000
   );
 $job$) into job;
 return job;
end $$;
revoke all on function unidrop.schedule_cleanup() from public,anon,authenticated;
select unidrop.schedule_cleanup();
