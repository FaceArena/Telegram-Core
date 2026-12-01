-- Telegram Business secretary: private connection and message storage.
create table if not exists private.telegram_business_connections (
  connection_id text primary key,
  user_id uuid not null references auth.users(id) on delete cascade,
  telegram_user_id text not null,
  is_enabled boolean not null default false,
  can_reply boolean not null default false,
  mode text not null default 'auto' check (mode in ('auto','approval','draft')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index if not exists telegram_business_connections_user_idx on private.telegram_business_connections(user_id);
create table if not exists private.telegram_business_updates (
  update_id bigint primary key,
  processed_at timestamptz not null default now()
);
create table if not exists private.telegram_business_messages (
  id bigint generated always as identity primary key,
  connection_id text not null references private.telegram_business_connections(connection_id) on delete cascade,
  chat_id text not null,
  role text not null check (role in ('user','assistant')),
  message_text text not null,
  created_at timestamptz not null default now()
);
create index if not exists telegram_business_messages_history_idx on private.telegram_business_messages(connection_id, chat_id, created_at desc);
alter table private.telegram_business_connections enable row level security;
alter table private.telegram_business_updates enable row level security;
alter table private.telegram_business_messages enable row level security;
revoke all on private.telegram_business_connections, private.telegram_business_updates, private.telegram_business_messages from public, anon, authenticated;
grant usage on schema private to service_role;
grant select, insert, update, delete on private.telegram_business_connections, private.telegram_business_updates, private.telegram_business_messages to service_role;
grant usage, select on sequence private.telegram_business_messages_id_seq to service_role;

create or replace function public.tc_business_save_connection(p_connection_id text,p_telegram_user_id text,p_is_enabled boolean,p_can_reply boolean)
returns table(user_id uuid) language plpgsql security definer set search_path=pg_catalog,private as $$
declare v_user_id uuid;
begin
  perform private.tc_require_service_role();
  select s.user_id into v_user_id from private.telegram_sessions s
  where s.telegram_user_id=p_telegram_user_id and s.connection_status='connected' limit 1;
  if v_user_id is null then return; end if;
  insert into private.telegram_business_connections as c(connection_id,user_id,telegram_user_id,is_enabled,can_reply,updated_at)
  values(p_connection_id,v_user_id,p_telegram_user_id,coalesce(p_is_enabled,false),coalesce(p_can_reply,false),now())
  on conflict(connection_id) do update set user_id=excluded.user_id,telegram_user_id=excluded.telegram_user_id,
    is_enabled=excluded.is_enabled,can_reply=excluded.can_reply,updated_at=now();
  return query select v_user_id;
end $$;

create or replace function public.tc_business_get_connection(p_connection_id text)
returns table(user_id uuid,telegram_user_id text,is_enabled boolean,can_reply boolean,mode text)
language plpgsql security definer set search_path=pg_catalog,private as $$
begin
  perform private.tc_require_service_role();
  return query select c.user_id,c.telegram_user_id,c.is_enabled,c.can_reply,c.mode
  from private.telegram_business_connections c where c.connection_id=p_connection_id;
end $$;

create or replace function public.tc_business_is_update_processed(p_update_id bigint)
returns boolean language plpgsql security definer set search_path=pg_catalog,private as $$
begin
  perform private.tc_require_service_role();
  return exists(select 1 from private.telegram_business_updates u where u.update_id=p_update_id);
end $$;

create or replace function public.tc_business_mark_update_processed(p_update_id bigint)
returns void language plpgsql security definer set search_path=pg_catalog,private as $$
begin
  perform private.tc_require_service_role();
  insert into private.telegram_business_updates(update_id) values(p_update_id) on conflict do nothing;
  delete from private.telegram_business_updates where processed_at < now()-interval '14 days';
end $$;

create or replace function public.tc_business_add_message(p_connection_id text,p_chat_id text,p_role text,p_message_text text)
returns table(role text,message_text text,created_at timestamptz)
language plpgsql security definer set search_path=pg_catalog,private as $$
begin
  perform private.tc_require_service_role();
  if p_role not in ('user','assistant') or length(coalesce(p_message_text,''))=0 then
    raise exception 'invalid_message' using errcode='22023';
  end if;
  insert into private.telegram_business_messages(connection_id,chat_id,role,message_text)
  values(p_connection_id,p_chat_id,p_role,left(p_message_text,4000));
  delete from private.telegram_business_messages m
  where m.connection_id=p_connection_id and m.chat_id=p_chat_id
    and m.id not in (select x.id from private.telegram_business_messages x
      where x.connection_id=p_connection_id and x.chat_id=p_chat_id
      order by x.created_at desc,x.id desc limit 20);
  return query select m.role,m.message_text,m.created_at from private.telegram_business_messages m
    where m.connection_id=p_connection_id and m.chat_id=p_chat_id order by m.created_at asc,m.id asc;
end $$;

create or replace function public.tc_business_set_mode(p_user_id uuid,p_mode text)
returns void language plpgsql security definer set search_path=pg_catalog,private as $$
begin
  perform private.tc_require_service_role();
  if p_mode not in ('auto','approval','draft') then raise exception 'invalid_mode' using errcode='22023'; end if;
  update private.telegram_business_connections set mode=p_mode,updated_at=now() where user_id=p_user_id;
end $$;

revoke all on function public.tc_business_save_connection(text,text,boolean,boolean) from public,anon,authenticated;
revoke all on function public.tc_business_get_connection(text) from public,anon,authenticated;
revoke all on function public.tc_business_is_update_processed(bigint) from public,anon,authenticated;
revoke all on function public.tc_business_mark_update_processed(bigint) from public,anon,authenticated;
revoke all on function public.tc_business_add_message(text,text,text,text) from public,anon,authenticated;
revoke all on function public.tc_business_set_mode(uuid,text) from public,anon,authenticated;
grant execute on function public.tc_business_save_connection(text,text,boolean,boolean) to service_role;
grant execute on function public.tc_business_get_connection(text) to service_role;
grant execute on function public.tc_business_is_update_processed(bigint) to service_role;
grant execute on function public.tc_business_mark_update_processed(bigint) to service_role;
grant execute on function public.tc_business_add_message(text,text,text,text) to service_role;
grant execute on function public.tc_business_set_mode(uuid,text) to service_role;
notify pgrst,'reload schema';
