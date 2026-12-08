# ASSUMPTIONS — KBD Esports backend

Every place where the exact original contract could not be recovered from the
APK (smali + strings) and a best-guess was implemented. Verified items are
marked [VERIFIED]; everything else is a guess to confirm against the live app.

## [VERIFIED] HMAC signing

From `LoginPage.D0()` and `y4/Q.h()` smali: `Base64(HMAC-SHA256(apiKey,
endpointPath + timestampMillis + rawJsonBody))`, path WITH leading slash and
WITHOUT query string, body = raw `JSONObject.toString()`, Base64 NO_WRAP
(flag 2). Headers `X-Timestamp` / `X-Signature`. Confirmed at the login and
refresh call sites (`/auth_login.php`, `/auth_refresh.php`).

## [VERIFIED] Response keys read by the app

- Login/register/refresh: top-level `access_token`, `refresh_token`,
  `device_id`, optional `token`; error case: `error` string; exact string
  `"Your account has been banned."` triggers the ban dialog.
- Wallet (`get_wallet_balance.php`): `{success, data:{user_id, username,
  balance, amountwon, bonus, kill, paid, totalplayed, transaction,
  withdrawableamount, referer_id}}` — matches the local `walletdb` columns.
- Matches (`get_matches.php`): top-level `matches` array; pagination
  `?gametype=&page=&limit=`; single match: `match` object. Match fields used:
  `matchno, matchtitle, gametype, game_type, matchtype, entryfee,
  matchentryfee, winprize, totalwinprize, perkill, timeanddate, map,
  entrytype, limit_players, slots, roomid, matchjoin`.
- Gametypes seen in the app: `pubg, pubgtdm, freefirecs, tournament,
  valorant, freefire, efootball`.
- Add-money limits (`get_add_money_limits.php`): `{success, min, max}`.
  Add-money error codes seen: `METHOD_DISABLED`, `AMOUNT_BELOW_MIN`,
  `AMOUNT_ABOVE_MAX` (with `min`/`max`).
- App update (`get_app_update.php`): `version, changelogs, link, date`.
- Check ban (`check_ban.php`): `{success, message}`; banned message is
  `"Your device is banned from using this app."`.
- Rules: array items with `rule_text`, `rule_category`.
- Notice: `notice_text`, `notice_home`.
- Support: `support_number` (+ `whatsapplink` in match details).
- Referral: `refermessage`.
- Join: request carries `matchno` + `player_names`; success message
  `"Successfully Joined"`; participants response key `playerList` also seen;
  wallet error code `WALLET_ERROR`.
- Withdraw: request fields `mobile_number, amount, method`.
- Push registration: `fcm_token` (+ `device_id`) → `/register_push_device.php`.
- Password reset: OTP-by-email flow with 6-digit code, `otp_sent_time`,
  `PASSWORD_MIN_LENGTH`, `"Session expired. Please verify OTP again"`.
- Profile (`fetch_user_update.php` / `me.php`): `{success, user:{username,
  email, phone}}`; update messages `"Profile updated successfully"` /
  `"Password updated successfully"`.
- Leaderboard: key `topusers` seen; winners history: `?month=` param.
- `get_total_match_count.php`: key `total_match_count` seen.

## Guesses / assumptions (unverified against the live app)

1. **Envelope convention**: most non-auth endpoints return
   `{success:true, ...}` plus the data keys above. The app checks `success`
   in several places (wallet, add-money, withdraw, profile); where the
   original used a bare object, the extra `success` field is harmless.
2. **Register request body**: `username, email, password, mobile_number,
   phone, device_id, referer_id/referral_code`. The smali shows the required
   fields (Email/Username/Password/Mobile Number) and `android_id`; the exact
   JSON key for the mobile field is assumed `mobile_number` (also accepted:
   `phone`, `mobilenumber`). Register returns the same token shape as login
   (the response handler reads `access_token`/`refresh_token`/`device_id`).
3. **Add-money request body**: `amount, method/input_method, txnid`. The
   smali shows `txnid`, `amount`, `input_method` keys nearby; `method` is
   also accepted. The `am_type` / `bkash_payment` vs `bkash_send_money`
   distinction is normalised to `bkash` for TrxID validation.
4. **Deposit is NOT auto-verified.** The app's `am_secure_note` promises
   automatic verification, but no merchant API exists in the APK and the
   original server-side mechanism is unknown. Deposits stay `pending` until
   an admin approves. This is a deliberate, documented deviation.
5. **Password reset has no email sender.** No SMTP/email provider is
   configured. The OTP is generated and stored server-side; it is returned in
   the response ONLY when `KBD_DEV_OTP=1`. In production an email provider
   (or an admin-issued reset) is still needed — see README. The multi-step
   shape (`action: send_otp | verify_otp | reset_password`) is assumed; the
   server also infers the step from the fields present.
6. **Leaderboard scoring**: all-time ranks by `wallet.amountwon`, monthly by
   `wallet.monthly_won`, which is accumulated on every prize payout. Note:
   `monthly_won` is never reset — a monthly reset job (or an admin action)
   is still needed to zero it at month start; until then the monthly board
   drifts toward the all-time board over time.
7. **Match `status` values**: `upcoming | live | completed | cancelled |
   deleted`. `get_matches.php` returns all non-deleted matches (the app
   filters by gametype); `get_live_matches.php` returns `status=live` only.
8. **`get_results.php` / `show_result.php`**: return `{results, winners,
   matchno, matchtitle, totalwinprize}`; winners carry `username,
   player_name, rank, prize, amount_won, winprize, kills`.
9. **`get_myhistory.php`**: returns the user's `transactions` as
   `{history, transactions, total}`.
10. **`get_notifications.php`**: returns notifications addressed to the user
    or to `all`; the app's FCM path only needs the list shape.
11. **`get_notice.php`**: returns the latest active notice as `notice_text` /
    `notice_home` plus the `notices` array.
12. **`get_support.php`**: `{support_number, support:{support_number},
    whatsapp_link, whatsapplink}`.
13. **`get_payment_methods.php`**: methods array plus the legacy flat keys
    (`bkash, bkash_merchant/bkashmerchant, nagad, rocket, addmoney`) the
    local `payment` Room table caches.
14. **`get_payment_images.php` / `paymentinstruction.php`**: flat banner/guide
    keys (`bkash_send_money_banner`, `bkash_payment_banner`, `nagad_banner`,
    `rocket_banner`; `*_guide` texts) plus nested `images`/`instructions`
    objects.
15. **`check_user_status.php`**: `{status, banned, suspended, active}`.
16. **`validate_token.php`**: `{valid:true, user}` / 401 `{valid:false}`.
17. **`developers.php`**: `{developers, data}` from settings.
18. **Withdraw limits**: min 100 / max 25000 (assumed; the app shows limits
    only for add-money — withdraw limits are admin-settable in settings).
19. **Referral bonus**: settings `referral.bonus` defaults to 0; no automatic
    referral credit is implemented (the original referral payout rules are
    unknown). `referinformation.php` returns `refermessage`, `referral_code`,
    `referral_bonus`, `refer_link`.
20. **Maintenance response**: HTTP 503 JSON with `error_code:"MAINTENANCE"`.
    The app has an `AppMaintenance` activity; the exact trigger response is
    unknown.
21. **Admin API is entirely new** (the app has no admin UI). Paths, shapes
    and permission names are our own design, documented in README.md.
22. **RTDB concurrency**: wallet changes are read-modify-write per request
    (no RTDB transactions). Under heavy concurrent load a race could
    double-apply; acceptable for this scale, idempotency keys mitigate
    replays. A future hardening step is RTDB transactions or a queue.
23. **`monthly_won` reset**: accumulated on prize payout; no automatic
    month-start reset exists yet (see #6).

## Fix 2026-12-08 — form-encoded registration (live bug, user-reported)
- The real app sends POST /register.php as `application/x-www-form-urlencoded`
  (Volley getParams: username, password, email, phone, deviceid,
  referedperson?, referstatus=0) — NOT JSON. The original server.js only
  JSON.parsed the body, so every registration failed with 400 'Invalid JSON
  body' (confirmed on-device by the user). Fix: readBody now parses
  form-encoded bodies (and falls back to form parsing when JSON fails and the
  body looks like key=value pairs). The register handler also accepts the
  app's field spellings deviceid and referedperson, and echoes device_id.
- Only registration is form-encoded (verified by grepping all app smali);
  every other app request is application/json.

## Dual-key HMAC (2026-12-08) — second KBD app
- The older KBD app (com.limited.khelobangladesh v3.0, DIP BRO cert) signs HMAC
  with a DIFFERENT static apiKey than the .managed app. server.js now accepts
  a second key via env var KBD_API_KEY_2: verifyHmac and checkApiKeyHeader
  accept a signature/header matching EITHER KBD_API_KEY or KBD_API_KEY_2.
  Set KBD_API_KEY_2 in Render before deploying, or the second app's logins
  will 401 INVALID_SIGNATURE. Key values are never stored in code or repo.
