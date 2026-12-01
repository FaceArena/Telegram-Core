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


## Telegram Business Secretary

The API supports Telegram Business / Secretary Mode through the existing TelegramCore bot.

Optional Railway variable:
- `TELEGRAM_BOT_TOKEN` — token of the existing TelegramCore bot from @BotFather. Never commit it to GitHub or expose it in frontend code.

When this variable is present, the server automatically configures the Telegram Bot API webhook at:
`https://telegram-core-production.up.railway.app/v1/telegram/business/webhook`

The webhook secret is derived server-side from the bot token unless `TELEGRAM_WEBHOOK_SECRET` is explicitly configured. The feature uses the existing Cloudflare Workers AI provider and only sends replies when Telegram grants the connected business account the `can_reply` right.

The Telegram account must also be linked to the corresponding TelegramCore user through the app's existing QR/MTProto connection. The Business connection is stored separately from the personal MTProto session.


## Telegram Business control panel

The Settings screen includes a Business assistant panel for:
- enabling/disabling automatic processing;
- selecting automatic replies, approval queue, or draft-only mode;
- storing owner instructions server-side;
- reviewing recent Business conversations;
- approving or rejecting generated drafts.

Apply all migrations in `supabase/migrations/`. The Business control API is authenticated with the user's Supabase session and all conversation/draft queries are scoped to the signed-in TelegramCore user. The bot token is validated with Bot API `getMe` before `setWebhook`; logs include only the bot username/ID and Telegram's error description, never the token.
