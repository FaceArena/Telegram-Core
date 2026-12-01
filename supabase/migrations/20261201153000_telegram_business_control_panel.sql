-- Telegram Business assistant control panel: settings, conversation history and approval drafts.
alter table private.telegram_business_connections
  add column if not exists assistant_enabled boolean not null default true,
  add column if not exists instructions text not null default '';

create table if not exists private.telegram_business_drafts (
  id uuid primary key default gen_random_uuid(),
  connection_id text not null references private.telegram_business_connections(connection_id) on delete cascade,
  chat_id text not null,
  reply_to_message_id bigint,
  draft_text text not null,
  status text not null default 'pending',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
alter table private.telegram_business_drafts drop constraint if exists telegram_business_drafts_status_check;
alter table private.telegram_business_drafts add constraint telegram_business_drafts_status_check
  check (status in ('pending','sending','sent','rejected'));
create index if not exists telegram_business_drafts_user_idx
  on private.telegram_business_drafts(connection_id,status,created_at desc);
alter table private.telegram_business_drafts enable row level security;
revoke all on private.telegram_business_drafts from public,anon,authenticated;
grant select,insert,update,delete on private.telegram_business_drafts to service_role;

drop function if exists public.tc_business_get_connection(text);
create function public.tc_business_get_connection(p_connection_id text)
returns table(user_id uuid,telegram_user_id text,is_enabled boolean,can_reply boolean,mode text,assistant_enabled boolean,instructions text)
language plpgsql security definer set search_path=pg_catalog,private as $$
begin
  perform private.tc_require_service_role();
  return query select c.user_id,c.telegram_user_id,c.is_enabled,c.can_reply,c.mode,c.assistant_enabled,c.instructions
  from private.telegram_business_connections c where c.connection_id=p_connection_id;
end $$;

create or replace function public.tc_business_get_settings(p_user_id uuid)
returns table(connection_id text,telegram_user_id text,is_enabled boolean,can_reply boolean,mode text,assistant_enabled boolean,instructions text)
language plpgsql security definer set search_path=pg_catalog,private as $$
begin
  perform private.tc_require_service_role();
  return query select c.connection_id,c.telegram_user_id,c.is_enabled,c.can_reply,c.mode,c.assistant_enabled,c.instructions
  from private.telegram_business_connections c where c.user_id=p_user_id order by c.updated_at desc limit 1;
end $$;

create or replace function public.tc_business_update_settings(p_user_id uuid,p_assistant_enabled boolean,p_mode text,p_instructions text)
returns void language plpgsql security definer set search_path=pg_catalog,private as $$
begin
  perform private.tc_require_service_role();
  if p_mode not in ('auto','approval','draft') then raise exception 'invalid_mode' using errcode='22023'; end if;
  update private.telegram_business_connections
  set assistant_enabled=coalesce(p_assistant_enabled,true),mode=p_mode,instructions=left(coalesce(p_instructions,''),3000),updated_at=now()
  where user_id=p_user_id;
end $$;

create or replace function public.tc_business_list_chats(p_user_id uuid)
returns table(connection_id text,chat_id text,last_message text,last_role text,last_at timestamptz,message_count bigint)
language plpgsql security definer set search_path=pg_catalog,private as $$
begin
  perform private.tc_require_service_role();
  return query
  with owned as (select c.connection_id from private.telegram_business_connections c where c.user_id=p_user_id),
  ranked as (
    select m.connection_id,m.chat_id,m.message_text,m.role,m.created_at,
      row_number() over(partition by m.connection_id,m.chat_id order by m.created_at desc,m.id desc) rn,
      count(*) over(partition by m.connection_id,m.chat_id) cnt
    from private.telegram_business_messages m join owned o using(connection_id)
  )
  select r.connection_id,r.chat_id,r.message_text,r.role,r.created_at,r.cnt
  from ranked r where r.rn=1 order by r.created_at desc limit 100;
end $$;

create or replace function public.tc_business_get_chat_messages(p_user_id uuid,p_chat_id text)
returns table(role text,message_text text,created_at timestamptz)
language plpgsql security definer set search_path=pg_catalog,private as $$
begin
  perform private.tc_require_service_role();
  return query
  select m.role,m.message_text,m.created_at
  from private.telegram_business_messages m
  join private.telegram_business_connections c using(connection_id)
  where c.user_id=p_user_id and m.chat_id=p_chat_id
  order by m.created_at desc,m.id desc limit 50;
end $$;

create or replace function public.tc_business_create_draft(p_connection_id text,p_chat_id text,p_reply_to_message_id bigint,p_draft_text text)
returns uuid language plpgsql security definer set search_path=pg_catalog,private as $$
declare v_id uuid;
begin
  perform private.tc_require_service_role();
  insert into private.telegram_business_drafts(connection_id,chat_id,reply_to_message_id,draft_text)
  values(p_connection_id,p_chat_id,p_reply_to_message_id,left(p_draft_text,3900)) returning id into v_id;
  return v_id;
end $$;

create or replace function public.tc_business_list_drafts(p_user_id uuid)
returns table(id uuid,connection_id text,chat_id text,reply_to_message_id bigint,draft_text text,created_at timestamptz)
language plpgsql security definer set search_path=pg_catalog,private as $$
begin
  perform private.tc_require_service_role();
  return query select d.id,d.connection_id,d.chat_id,d.reply_to_message_id,d.draft_text,d.created_at
  from private.telegram_business_drafts d join private.telegram_business_connections c using(connection_id)
  where c.user_id=p_user_id and d.status='pending' order by d.created_at desc limit 100;
end $$;

create or replace function public.tc_business_claim_draft(p_user_id uuid,p_draft_id uuid)
returns table(id uuid,connection_id text,chat_id text,reply_to_message_id bigint,draft_text text)
language plpgsql security definer set search_path=pg_catalog,private as $$
begin
  perform private.tc_require_service_role();
  return query update private.telegram_business_drafts d set status='sending',updated_at=now()
  from private.telegram_business_connections c
  where d.connection_id=c.connection_id and c.user_id=p_user_id and d.id=p_draft_id and d.status='pending'
  returning d.id,d.connection_id,d.chat_id,d.reply_to_message_id,d.draft_text;
end $$;

create or replace function public.tc_business_finish_draft(p_user_id uuid,p_draft_id uuid,p_status text)
returns table(connection_id text,chat_id text,reply_to_message_id bigint,draft_text text)
language plpgsql security definer set search_path=pg_catalog,private as $$
begin
  perform private.tc_require_service_role();
  if p_status not in ('pending','sent','rejected') then raise exception 'invalid_status' using errcode='22023'; end if;
  return query update private.telegram_business_drafts d set status=p_status,updated_at=now()
  from private.telegram_business_connections c
  where d.connection_id=c.connection_id and c.user_id=p_user_id and d.id=p_draft_id and d.status in ('pending','sending')
  returning d.connection_id,d.chat_id,d.reply_to_message_id,d.draft_text;
end $$;

revoke all on function public.tc_business_get_connection(text) from public,anon,authenticated;
revoke all on function public.tc_business_get_settings(uuid) from public,anon,authenticated;
revoke all on function public.tc_business_update_settings(uuid,boolean,text,text) from public,anon,authenticated;
revoke all on function public.tc_business_list_chats(uuid) from public,anon,authenticated;
revoke all on function public.tc_business_get_chat_messages(uuid,text) from public,anon,authenticated;
revoke all on function public.tc_business_create_draft(text,text,bigint,text) from public,anon,authenticated;
revoke all on function public.tc_business_list_drafts(uuid) from public,anon,authenticated;
revoke all on function public.tc_business_claim_draft(uuid,uuid) from public,anon,authenticated;
revoke all on function public.tc_business_finish_draft(uuid,uuid,text) from public,anon,authenticated;
grant execute on function public.tc_business_get_connection(text) to service_role;
grant execute on function public.tc_business_get_settings(uuid) to service_role;
grant execute on function public.tc_business_update_settings(uuid,boolean,text,text) to service_role;
grant execute on function public.tc_business_list_chats(uuid) to service_role;
grant execute on function public.tc_business_get_chat_messages(uuid,text) to service_role;
grant execute on function public.tc_business_create_draft(text,text,bigint,text) to service_role;
grant execute on function public.tc_business_list_drafts(uuid) to service_role;
grant execute on function public.tc_business_claim_draft(uuid,uuid) to service_role;
grant execute on function public.tc_business_finish_draft(uuid,uuid,text) to service_role;
notify pgrst,'reload schema';
