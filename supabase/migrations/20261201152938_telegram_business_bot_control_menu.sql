-- Owner-only Telegram Business settings lookup for the bot's private control menu.
-- This migration is already applied to the TelegramCore Supabase project; keep it in
-- the repository so fresh environments receive the same RPC and permissions.

create or replace function public.tc_business_get_settings_by_telegram_id(p_telegram_user_id text)
returns table(
  user_id uuid,
  connection_id text,
  is_enabled boolean,
  can_reply boolean,
  mode text,
  assistant_enabled boolean,
  instructions text
)
language plpgsql
security definer
set search_path = pg_catalog, private
as $$
begin
  perform private.tc_require_service_role();
  return query
  select
    c.user_id,
    c.connection_id,
    c.is_enabled,
    c.can_reply,
    c.mode,
    c.assistant_enabled,
    c.instructions
  from private.telegram_business_connections c
  where c.telegram_user_id = p_telegram_user_id
  order by c.updated_at desc
  limit 1;
end;
$$;

revoke all on function public.tc_business_get_settings_by_telegram_id(text) from public, anon, authenticated;
grant execute on function public.tc_business_get_settings_by_telegram_id(text) to service_role;
notify pgrst, 'reload schema';
