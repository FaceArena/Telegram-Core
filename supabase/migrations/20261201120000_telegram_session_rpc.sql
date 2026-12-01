-- TelegramCore: private storage and service-role-only RPCs for encrypted MTProto sessions.
-- Idempotent. Run in the Supabase SQL editor (or `supabase db push`) for the project used by SUPABASE_URL.
-- Sessions are stored AES-256-GCM encrypted by the API server; the database never sees the plaintext.

create schema if not exists private;
revoke all on schema private from public, anon, authenticated;

create table if not exists private.telegram_sessions (
  user_id uuid primary key references auth.users(id) on delete cascade
);
alter table private.telegram_sessions
  add column if not exists telegram_user_id text,
  add column if not exists phone_last4 text,
  add column if not exists encrypted_session_base64 text,
  add column if not exists nonce_base64 text,
  add column if not exists key_version integer not null default 1,
  add column if not exists connection_status text not null default 'connected',
  add column if not exists created_at timestamptz not null default now(),
  add column if not exists updated_at timestamptz not null default now(),
  add column if not exists last_connected_at timestamptz;

-- No policies on purpose: with RLS on, anon/authenticated see nothing; service_role bypasses RLS.
alter table private.telegram_sessions enable row level security;
revoke all on table private.telegram_sessions from public, anon, authenticated;

-- Reads the role from the verified PostgREST JWT claims (works for legacy JWT keys and the gateway-issued
-- JWT for sb_secret_* keys). Anything other than service_role is rejected.
create or replace function private.tc_require_service_role() returns void
language plpgsql stable security invoker
set search_path = pg_catalog
as $$
declare r text;
begin
  r := coalesce(
    nullif(current_setting('request.jwt.claim.role', true), ''),
    nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'role'
  );
  if r is distinct from 'service_role' then
    raise exception 'service_role_required' using errcode = '42501';
  end if;
end $$;
revoke all on function private.tc_require_service_role() from public, anon, authenticated;

-- Drop every overload of the four RPCs so a stale signature cannot shadow the new ones.
do $$
declare f record;
begin
  for f in
    select p.oid::regprocedure as sig from pg_proc p join pg_namespace n on n.oid = p.pronamespace
    where n.nspname = 'public'
      and p.proname in ('tc_save_telegram_session','tc_get_telegram_session','tc_delete_telegram_session','tc_set_telegram_status')
  loop
    execute 'drop function ' || f.sig;
  end loop;
end $$;

create function public.tc_save_telegram_session(
  p_user_id uuid, p_telegram_user_id text, p_phone_last4 text,
  p_encrypted_session_base64 text, p_nonce_base64 text, p_key_version integer default 1
) returns void
language plpgsql security definer
set search_path = pg_catalog, private
as $$
begin
  perform private.tc_require_service_role();
  if p_user_id is null or coalesce(p_encrypted_session_base64,'') = '' or coalesce(p_nonce_base64,'') = '' then
    raise exception 'invalid_arguments' using errcode = '22023';
  end if;
  insert into private.telegram_sessions as t
    (user_id, telegram_user_id, phone_last4, encrypted_session_base64, nonce_base64, key_version, connection_status, updated_at, last_connected_at)
  values
    (p_user_id, p_telegram_user_id, p_phone_last4, p_encrypted_session_base64, p_nonce_base64, coalesce(p_key_version,1), 'connected', now(), now())
  on conflict (user_id) do update set
    telegram_user_id = excluded.telegram_user_id, phone_last4 = excluded.phone_last4,
    encrypted_session_base64 = excluded.encrypted_session_base64, nonce_base64 = excluded.nonce_base64,
    key_version = excluded.key_version, connection_status = 'connected',
    updated_at = now(), last_connected_at = now();
end $$;

create function public.tc_get_telegram_session(p_user_id uuid)
returns table (telegram_user_id text, phone_last4 text, encrypted_session_base64 text, nonce_base64 text, key_version integer, connection_status text)
language plpgsql security definer
set search_path = pg_catalog, private
as $$
begin
  perform private.tc_require_service_role();
  return query
    select t.telegram_user_id, t.phone_last4, t.encrypted_session_base64, t.nonce_base64, t.key_version, t.connection_status
    from private.telegram_sessions t where t.user_id = p_user_id;
end $$;

create function public.tc_set_telegram_status(p_user_id uuid, p_status text) returns void
language plpgsql security definer
set search_path = pg_catalog, private
as $$
begin
  perform private.tc_require_service_role();
  if p_status not in ('connected','error','disconnected') then
    raise exception 'invalid_status' using errcode = '22023';
  end if;
  update private.telegram_sessions set connection_status = p_status, updated_at = now() where user_id = p_user_id;
end $$;

create function public.tc_delete_telegram_session(p_user_id uuid) returns void
language plpgsql security definer
set search_path = pg_catalog, private
as $$
begin
  perform private.tc_require_service_role();
  delete from private.telegram_sessions where user_id = p_user_id;
end $$;

revoke all on function public.tc_save_telegram_session(uuid,text,text,text,text,integer) from public, anon, authenticated;
revoke all on function public.tc_get_telegram_session(uuid) from public, anon, authenticated;
revoke all on function public.tc_set_telegram_status(uuid,text) from public, anon, authenticated;
revoke all on function public.tc_delete_telegram_session(uuid) from public, anon, authenticated;
grant execute on function public.tc_save_telegram_session(uuid,text,text,text,text,integer) to service_role;
grant execute on function public.tc_get_telegram_session(uuid) to service_role;
grant execute on function public.tc_set_telegram_status(uuid,text) to service_role;
grant execute on function public.tc_delete_telegram_session(uuid) to service_role;
grant usage on schema private to service_role;
grant select, insert, update, delete on private.telegram_sessions to service_role;
notify pgrst, 'reload schema';
