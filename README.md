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

The bot can be linked without QR/MTProto: in TelegramCore Settings generate a one-time pairing code, then send `/link 12345678` to the bot. The code expires after 10 minutes and is stored only as a SHA-256 hash. Telegram Business connections are matched to this bot pairing. QR/phone MTProto login remains optional and is only needed for personal-account Telegram tools in the web app.


## Telegram Business control panel

The Settings screen includes a Business assistant panel for:
- enabling/disabling automatic processing;
- selecting automatic replies, approval queue, or draft-only mode;
- storing owner instructions server-side;
- reviewing recent Business conversations;
- approving or rejecting generated drafts.

Apply all migrations in `supabase/migrations/`. The Business control API is authenticated with the user's Supabase session and all conversation/draft queries are scoped to the signed-in TelegramCore user. The bot token is validated with Bot API `getMe` before `setWebhook`; logs include only the bot username/ID and Telegram's error description, never the token.


## Telegram bot AI and controls

The bot exposes only `/start` in its command list. After pairing, send ordinary text to chat with Cloudflare Workers AI. The inline menu controls:
- assistant enable/disable;
- Business reply mode (automatic, approval, draft);
- tone, answer length, and language;
- owner instructions;
- pending draft approval/rejection;
- daily request and estimated-token limits.

Default daily limits are 100 AI requests and 50,000 estimated input tokens. Limits can be selected in the bot menu (50/25k, 100/50k, 250/100k, 500/250k). Usage counters reset at 00:00 UTC. Token accounting is an estimate based on prompt and conversation input length, not provider-billed token telemetry. Bot conversations are stored server-side with a rolling 20-message cap per Telegram chat.

Apply all migrations in `supabase/migrations/` before deploying the backend. The pairing flow requires the `telegram_bot_pairing_and_ai_limits`, `telegram_bot_ai_preferences`, `telegram_bot_link_existing_business_owner`, `telegram_bot_ai_chat_history`, and `business_link_via_bot_pairing` migrations (along with the earlier Business migrations).
