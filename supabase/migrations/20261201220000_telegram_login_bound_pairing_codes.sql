-- Bind pairing codes to the Telegram account that authenticated on the website.
alter table private.telegram_bot_pairing_codes
  add column if not exists telegram_user_id text;

create or replace function public.tc_bot_create_pairing_code(
  p_user_id uuid,
  p_code_hash text,
  p_telegram_user_id text
)
returns timestamptz
language plpgsql
security definer
set search_path=pg_catalog,private
as $$
declare
  v_exp timestamptz := now()+interval '10 minutes';
begin
  perform private.tc_require_service_role();
  if p_telegram_user_id is null or p_telegram_user_id !~ '^[0-9]{1,20}$' then
    raise exception 'invalid_telegram_user_id' using errcode='22023';
  end if;
  delete from private.telegram_bot_pairing_codes
    where user_id=p_user_id or expires_at<now();
  insert into private.telegram_bot_pairing_codes(code_hash,user_id,telegram_user_id,expires_at)
    values(p_code_hash,p_user_id,p_telegram_user_id,v_exp);
  return v_exp;
end $$;

create or replace function public.tc_bot_claim_pairing_code(
  p_code_hash text,
  p_telegram_user_id text
)
returns table(user_id uuid)
language plpgsql
security definer
set search_path=pg_catalog,private
as $$
declare
  v_user uuid;
begin
  perform private.tc_require_service_role();
  select c.user_id into v_user
  from private.telegram_bot_pairing_codes c
  where c.code_hash=p_code_hash
    and c.expires_at>now()
    and c.telegram_user_id=p_telegram_user_id
  for update;
  if v_user is null then return; end if;
  insert into private.telegram_bot_links(telegram_user_id,user_id)
    values(p_telegram_user_id,v_user)
    on conflict(telegram_user_id) do update set user_id=excluded.user_id,linked_at=now();
  delete from private.telegram_bot_pairing_codes where code_hash=p_code_hash;
  return query select v_user;
end $$;

revoke all on function public.tc_bot_create_pairing_code(uuid,text,text) from public,anon,authenticated;
revoke all on function public.tc_bot_claim_pairing_code(text,text) from public,anon,authenticated;
grant execute on function public.tc_bot_create_pairing_code(uuid,text,text) to service_role;
grant execute on function public.tc_bot_claim_pairing_code(text,text) to service_role;
notify pgrst,'reload schema';
