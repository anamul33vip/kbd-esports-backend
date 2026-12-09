# KBD Esports — Replacement Backend

Node.js (zero dependencies, built-ins only) replacement for the dead Manus PHP
backend of the KBD Esports user app (`com.limited.khelobangladesh.managed`
v3.0.1/vc18). Storage is Firebase Realtime Database (REST) in the AS ANAMUL
project, subtree `adwatch/cfg/kbd/`.

## Run

```bash
PORT=3000 KBD_API_KEY=<real key> MASTER_ADMIN_USER=<master username> \
MASTER_ADMIN_PASS=<master password> node server.js
# or: npm start
```

Node >= 18 required (global `fetch` is used for RTDB calls). No `npm install`
needed — there are no dependencies.

## Environment variables

| Var | Required | Purpose |
|---|---|---|
| `PORT` | no (default 3000) | Listen port |
| `KBD_API_KEY` | yes | Static API key shared with the app. HMAC secret and `API-Key` header value. If unset, HMAC verification is skipped (logged at boot). |
| `MASTER_ADMIN_USER` | yes | Master admin username, seeded on first boot |
| `MASTER_ADMIN_PASS` | yes | Master admin password (scrypt-hashed at seed, never stored plaintext) |
| `KBD_DEV_OTP` | no (default 0) | `1` = include the password-reset OTP in the API response. **Testing only, never in production** (it would leak OTPs). |
| `EMAILUX_API_KEY` | yes, for forgot-password email | EmailUX API key (emailux.com → ESP Providers → API keys on the SMTP sending account). Without it, `send_otp` answers 502 `EMAIL_NOT_CONFIGURED` instead of pretending the email was sent. Never commit it. |
| `EMAILUX_FROM` | no (default `rifat1231234567809368@gmail.com`) | Connected sender address on the OTP email. Must match the connected Gmail SMTP account. |
| `EMAILUX_FROM_NAME` | no (default `KBD Esports`) | Display name on the OTP email. |
| `EMAILUX_EXPERIENCE_ID` | no (default `kbd_esports_password_reset_otp`) | Email Studio template/experience ID. Subject/body live in the template; the backend only sends `data.otp`. |
| `EMAILUX_API_URL` | no (default `https://render.emailux.com/v1/deliver`) | Deliver-API endpoint. Tests only. |
| `GMAIL_USER` / `GMAIL_APP_PASSWORD` / `GMAIL_SENDER_EMAIL` / `GMAIL_SENDER_NAME` / `GMAIL_SMTP_HOST` / `GMAIL_SMTP_PORT` / `GMAIL_SMTP_FALLBACK_PORT` / `GMAIL_SMTP_NO_TLS` / `GMAIL_SMTP_TLS_INSECURE` | — | **ABANDONED 2026-12-08** — Gmail SMTP is dead on Render: the TCP connect to smtp.gmail.com times out (ETIMEDOUT) on both port 587 and port 465; Render egress blocks outbound SMTP. See ASSUMPTIONS.md. These vars are no longer read. |
| `MAILJET_API_KEY` / `MAILJET_SECRET_KEY` / `MAILJET_SENDER_EMAIL` / `MAILJET_SENDER_NAME` / `MAILJET_API_URL` | — | **ABANDONED 2026-12-08** — Mailjet suspended sending on the account (API error mj-0001); see ASSUMPTIONS.md. These vars are no longer read. |
| `ELASTICEMAIL_API_KEY` / `ELASTICEMAIL_FROM` / `ELASTICEMAIL_FROM_NAME` / `ELASTICEMAIL_API_URL` | — | **ABANDONED 2026-12-08** — Elastic Email's account requires payment-card verification before it can send, and the user has no card; see ASSUMPTIONS.md. These vars are no longer read. |
| `BREVO_API_KEY` / `BREVO_FROM` / `BREVO_FROM_NAME` / `BREVO_API_URL` | — | **ABANDONED 2026-12-08** — Brevo's verification email never arrived (twice), so no Brevo account or API key ever existed; see ASSUMPTIONS.md. These vars are no longer read. |

## HMAC (verified from the APK smali)

`LoginPage.D0()` / `y4/Q.h()` — confirmed by reading the smali:

```
signature = Base64(HMAC-SHA256(apiKey, endpointPath + timestampMillis + rawJsonBody))
```

- `endpointPath` WITH leading slash, WITHOUT query string (e.g. `/auth_login.php`)
- `timestampMillis` = `System.currentTimeMillis()` as a decimal string
- `rawJsonBody` = the exact `JSONObject.toString()` string the app sends
- Base64 is NO_WRAP (no trailing newline)
- Headers: `X-Timestamp`, `X-Signature`

Enforced (missing/bad/expired timestamp → HTTP 401 JSON) on
`/auth_login.php`, `/auth_refresh.php`, and `/password_reset_secure.php` when
the app sends the signature. Other endpoints accept the `API-Key` header
(wrong value → 401) and/or `Authorization: Bearer <access_token>`.
Timestamp skew allowed: ±10 minutes.

## User endpoints (all 36, exact paths from the APK)

Auth/session: `/auth_login.php`, `/auth_refresh.php`, `/validate_token.php`,
`/register.php`, `/password_reset_secure.php`, `/me.php`,
`/fetch_user_update.php`, `/check_ban.php`, `/check_user_status.php`

Matches: `/get_matches.php` (`?gametype=&page=&limit=`), `/get_live_matches.php`,
`/get_my_matches.php`, `/get_single_match.php` (`?matchno=`),
`/get_participants.php`, `/new_match_join.php`, `/get_room_details.php`
(`?matchno=`), `/show_result.php` (`?matchno=`), `/get_results.php`,
`/get_total_match_count.php`, `/get_winners_history.php` (`?month=`),
`/get_alltime_leaderboard.php`, `/get_monthly_leaderboard.php`

Wallet/payments: `/get_wallet_balance.php`, `/get_add_money_limits.php`,
`/addmoneyauto_v3.php`, `/notify_deposit.php`, `/get_payment_methods.php`,
`/get_payment_images.php`, `/paymentinstruction.php`,
`/request_withdraw_yes.php`, `/get_myhistory.php`

Content/misc: `/get_notice.php`, `/get_notifications.php`, `/get_rules.php`,
`/get_support.php`, `/get_app_update.php`, `/developers.php`,
`/referinformation.php`, `/register_push_device.php`

Every endpoint returns JSON, never HTML and never a stack trace. GET and POST
are both accepted where the app could plausibly use either. Unknown paths
return HTTP 404 JSON.

## Auth model

- Username + password only (no OTP at login, matching the app).
- Passwords: `crypto.scrypt` + per-user random salt, never plaintext.
- Login returns `access_token` + `refresh_token` (random 32-byte hex),
  stored server-side: access 24 h, refresh 30 d. Refresh rotates the pair
  (old refresh token is deleted).
- Login response shape (from `LoginPage` smali): top-level `access_token`,
  `refresh_token`, `device_id`, `token`, `username`, `user`. Error shape:
  `{success:false, error:"..."}`; a banned account gets exactly
  `"Your account has been banned."`.

## Money rules

- **Deposits are manual, never auto-verified.** `addmoneyauto_v3.php` /
  `notify_deposit.php` validate the TrxID format (bKash 10 alnum, Nagad 8
  alnum, Rocket 10 digits) and the admin-set min/max limits, then store the
  deposit as `pending`. An admin approves it in the admin API, which credits
  the wallet. Duplicate TrxID (same method + same TrxID) is rejected (409).
  The app's `am_secure_note` claim ("payment will be auto-verified") is NOT
  honoured — there is no merchant API; see ASSUMPTIONS.md.
- **Withdrawal hold (documented choice):** at request time the amount is
  HELD — `wallet.held += amount`, `withdrawableamount` drops, `balance`
  is unchanged. On admin approval the held amount is debited from `balance`
  and added to `paid`. On rejection the hold is released (balance untouched).
- **Idempotency:** wallet-affecting writes accept an `Idempotency-Key`
  header (or `idempotency_key` in the body). Replaying a key returns the
  original result without double-applying.
- Every wallet change writes a `transactions/{id}` record and an audit entry
  in `logs/`.
- Joining a match debits the entry fee from the wallet (insufficient funds
  → `WALLET_ERROR`, the app's own error code). Results payout credits
  winners once — a match accepts results only once unless re-opened with
  `reopen:true`.

## Admin API (all under `/admin/`, JSON)

`POST /admin/login.php` → `{ok, token, role, permissions}` (admin token,
12 h). Every other admin endpoint requires
`Authorization: Bearer <admin_token>` **and** a server-side permission check —
a sub-admin with a permission OFF gets HTTP 403, enforced in code.

| Endpoint | Permission | Notes |
|---|---|---|
| `GET /admin/dashboard.php` | — (any admin) | users, matches, deposits/withdrawals sums, wallet totals, recent activity |
| `GET/POST /admin/users.php`, `GET/POST /admin/users/{id}.php` | `users` | search/ban/unban/suspend, create user |
| `POST /admin/wallet/adjust.php` | `wallet` | `{user_id, amount, type: credit\|debit, reason}` — reason required, idempotent |
| `GET/POST /admin/deposits.php`, `GET/POST /admin/deposits/{id}.php` | `deposits` | approve (credits wallet) / reject, `payment_reference` |
| `GET/POST /admin/withdrawals.php`, `GET/POST /admin/withdrawals/{id}.php` | `withdrawals` | approve (debits held amount) / reject (releases hold) |
| `GET/POST /admin/matches.php`, `GET/POST /admin/matches/{id}.php` | `matches` | create/edit/delete/duplicate |
| `POST /admin/matches/{id}/room.php` | `matches` | `{room_id, room_password, release_at}` |
| `POST /admin/matches/{id}/results.php` | `matches` | `{winners:[{username, rank, prize, kills}]}`; once only unless `reopen:true` |
| `GET/POST /admin/banners.php`, `GET/POST /admin/banners/{id}.php` | `banners` | CRUD |
| `GET/POST /admin/notices.php`, `GET/POST /admin/notices/{id}.php` | `notices` | CRUD |
| `GET/POST /admin/subadmins.php`, `GET/POST /admin/subadmins/{id}.php` | `admin_create` | per-permission ON/OFF flags; see below |
| `GET/POST /admin/settings.php` | `settings` | payment numbers, support number, maintenance, app update info |
| `GET /admin/logs.php` | `logs` | audit log |

Permissions: `users, wallet, deposits, withdrawals, matches, banners,
notices, payments, admin_create, settings, logs`. Only the master (or a
sub-admin with `admin_create`) can create/edit sub-admins. **No endpoint
allows changing your own permissions** — editing your own record returns 403.

## Seeding

On first boot, if `adwatch/cfg/kbd/settings` is missing, ONLY config is
seeded: payment methods (bKash/Nagad/Rocket, numbers empty — the admin sets
them), empty support number, default add-money limits (min 50 / max 25000),
withdraw limits (min 100 / max 25000), maintenance OFF, app-update info
(latest 3.0.1, code 18, no forced update). **No fake users, no fake matches,
no fake balances.** The master admin is seeded from the env vars.

## RTDB layout (subtree `adwatch/cfg/kbd/`)

`settings`, `users/{uid}`, `users_by_name/{lower}`, `users_by_email/{lower}`,
`matches/{id}`, `participations/{id}`, `deposits/{id}`,
`deposits_by_txn/{METHOD_TXNID}`, `withdrawals/{id}`, `transactions/{id}`,
`notices/{id}`, `banners/{id}`, `notifications/{id}`, `results/{id}`,
`sessions/{token}`, `admins/{id}`, `admins_by_name/{lower}`,
`admin_sessions/{token}`, `banned_devices/{device_id}`,
`reset_otps/{user_id}`, `push_devices/{id}`, `idempotency/{key}`, `logs/{id}`,
`counters` (reserved).

## Test helpers (local testing only)

- `test_client.js <METHOD> <PATH> [JSON-BODY] [extra headers...]` — computes
  the app's HMAC and prints the response. Env: `KBD_API_KEY`, `KBD_BASE`.
- `test_driver.js` — runs the full user + admin flow against a local server
  and appends outputs to `test_out.txt`. Env: `KBD_API_KEY`, `KBD_BASE`.

## Maintenance mode

`settings.maintenance = true` makes all user endpoints return HTTP 503 JSON
`{success:false, error:"App is under maintenance...", error_code:"MAINTENANCE"}`,
except `/get_app_update.php`, `/check_ban.php` and all `/admin/*` routes.
