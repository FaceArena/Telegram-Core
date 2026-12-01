# TelegramCore API

Node 20 + Fastify + GramJS service for per-user Telegram MTProto connections.

## Railway
Deploy this repository's root directory. Start command: `npm start`.

Required variables already prepared in Railway:
- `SUPABASE_URL`
- `SUPABASE_SERVICE_ROLE_KEY`
- `TELEGRAM_API_ID`
- `TELEGRAM_API_HASH`
- `TELEGRAM_SESSION_ENCRYPTION_KEY` (64 hex characters)

`SUPABASE_SERVICE_ROLE_KEY` must be the project's secret/service_role key (JWT with `role: service_role`, or an `sb_secret_...` key) from the same project as `SUPABASE_URL`; the anon/publishable key makes the private RPCs fail with `service_role_required`. The server logs the key kind/role (never the key) on startup and refuses Telegram login when it is wrong.

Apply `supabase/migrations/*.sql` to the Supabase project (SQL editor or `supabase db push`) to create `private.telegram_sessions` and the service-role-only RPCs.

Also set `FRONTEND_ORIGIN=https://afcfb02c.telegram-core.pages.dev`.

Expose the Railway service with a public HTTPS domain. Health check: `/health`.

## API
All /v1 endpoints require a Supabase access token in Authorization: Bearer.
- GET /v1/telegram/status
- POST /v1/telegram/auth/start { phone }
- POST /v1/telegram/auth/verify { code }
- POST /v1/telegram/auth/password { password } (only when Telegram 2FA is enabled)
- DELETE /v1/telegram/session

Sessions are encrypted using AES-256-GCM before storage. Only the service role can call the Supabase RPC functions; browser clients cannot read private.telegram_sessions.

## Important
This service handles Telegram MTProto account authorization, not the Telegram website OAuth login. The pending login challenge is held in memory for five minutes; finish the code/2FA flow in the same running instance.
