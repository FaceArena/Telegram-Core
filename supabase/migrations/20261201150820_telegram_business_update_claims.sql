-- Atomic webhook update claiming and conversation history reads.
create or replace function public.tc_business_claim_update(p_update_id bigint)
returns boolean language plpgsql security definer set search_path=pg_catalog,private as $$
declare inserted_count integer;
begin
  perform private.tc_require_service_role();
  insert into private.telegram_business_updates(update_id) values(p_update_id) on conflict do nothing;
  get diagnostics inserted_count = row_count;
  return inserted_count=1;
end $$;

create or replace function public.tc_business_release_update(p_update_id bigint)
returns void language plpgsql security definer set search_path=pg_catalog,private as $$
begin
  perform private.tc_require_service_role();
  delete from private.telegram_business_updates where update_id=p_update_id;
end $$;

create or replace function public.tc_business_get_history(p_connection_id text,p_chat_id text)
returns table(role text,message_text text,created_at timestamptz)
language plpgsql security definer set search_path=pg_catalog,private as $$
begin
  perform private.tc_require_service_role();
  return query select m.role,m.message_text,m.created_at from private.telegram_business_messages m
    where m.connection_id=p_connection_id and m.chat_id=p_chat_id
    order by m.created_at desc,m.id desc limit 18;
end $$;

revoke all on function public.tc_business_claim_update(bigint) from public,anon,authenticated;
revoke all on function public.tc_business_release_update(bigint) from public,anon,authenticated;
revoke all on function public.tc_business_get_history(text,text) from public,anon,authenticated;
grant execute on function public.tc_business_claim_update(bigint) to service_role;
grant execute on function public.tc_business_release_update(bigint) to service_role;
grant execute on function public.tc_business_get_history(text,text) to service_role;
notify pgrst,'reload schema';
