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
5. **Password reset sends the OTP by EmailUX (deliver API, HTTPS).** The OTP is generated
   and stored server-side and emailed via POST
   https://render.emailux.com/v1/deliver (JSON body
   `{experienceId, channel:'email', channelData:{toEmail, fromEmail,
   fromEmailName}, data:{otp}}`, headers `x-api-key` + `x-provider: smtp`,
   `EMAILUX_API_KEY`, Render env only) from the connected sender
   address (default rifat1231234567809368@gmail.com). The subject/body
   live in the Email Studio template (experienceId
   kbd_esports_password_reset_otp), so the backend sends only the OTP.
   It is returned in the response ONLY when `KBD_DEV_OTP=1`. The
   multi-step shape (`action: send_otp | verify_otp | reset_password`)
   is assumed; the server also infers the step from the fields present.
   (Provider history 2026-12-08: Mailjet, then Brevo (verification email
   never arrived, abandoned), then Gmail SMTP (Render egress blocks
   outbound SMTP, see the dated section at the end of this file), then
   Elastic Email (account requires payment-card verification, user has
   no card), then Brevo again (verification email never arrived a second
   time — DEAD), now EmailUX 2026-12-09: Gmail SMTP account connected
   in EmailUX, API key + template live. The API key is bound to the
   SMTP account, so `x-provider` MUST be `smtp`, never `gmail`.)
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
    [VERIFIED 2026-12-08] The User app's NotificationsActivity reads this
    endpoint and requires `id` NUMERIC (optLong — epoch-millis),
    `created_at` ISO-8601 parseable by `Instant.parse`, and `category` one
    of `all / announcements / wallet / rewards / matches`.

## [VERIFIED] Notifications v1.4 (2026-12-08)

- Rejecting a deposit or withdrawal now also writes a `/notifications` row
  (`category: "wallet"`, numeric epoch-millis id, ISO `created_at`) with the
  reject reason in the body, so the affected user sees it in the bell inbox.
  Before v1.4 nothing ever wrote `/notifications` (live node was null) and
  a reject was silent.
- Admin broadcast API (perm `notices`): `POST /admin/notifications.php`
  `{title, body, category?, user_id?}` (`user_id` defaults to `'all'`;
  a user id or username targets one user), `GET /admin/notifications.php`
  (list, newest first), `DELETE /admin/notifications/{id}.php`.
  Audited as `admin.notification_create` / `admin.notification_delete`.
- Sub-admin fixes (v1.4): `publicAdmin` now includes `disabled`; `delete`
  is a REAL hard delete (removes `/admins/{id}` AND `/admins_by_name/{name}`
  so the username can be re-created; audited `admin.subadmin_delete`);
  `disable` stays soft; `enable` and password-reset are audited
  (`admin.subadmin_enable`, `admin.subadmin_password_reset`); one edit
  request now applies BOTH permissions and password. Dashboard access is
  unchanged: any logged-in admin (no per-perm gate).
- Push-device hygiene (v1.4): `POST /register_push_device.php` derives
  `user_id` from the Bearer token when present, stores `installation_id`
  as `device_id`, and dedups by `fcm_token` (update instead of duplicate
  row). Unauthenticated callers still work with `user_id ''`.

## [VERIFIED] FCM push is BLOCKED — no credential exists (2026-12-08)

Real notification-bar push is NOT implemented and CANNOT be implemented
from this backend as it stands:

- The User app's Firebase project is `khelobangladesh-98538` — the
  ORIGINAL developer's project, not the user's `as-anamul` project. The
  app will only accept pushes sent with that project's credentials.
- Searched `~/workspace/kbd_esports/` and the backend for any FCM server
  key, service-account JSON (`private_key`), or `google-services.json`:
  NONE exists. (The only `AAAA…` string found is the dummy bad-HMAC
  signature in `test_driver.js`, not a key.) No key was invented and no
  send was faked.
- The app itself is ready to display a push (`KbdMessagingService`,
  channel `kbd_updates`, deep-links to NotificationsActivity, subscribes
  to topic `all_users`) — but sending needs a service-account credential
  for `khelobangladesh-98538`, which only the original developer can
  provide (or the app must be rebuilt against a Firebase project the user
  owns).
- Working delivery channels today: the in-app notification center
  (`/get_notifications.php`, fed by v1.4 above) and the notice dialog
  (`/get_notice.php`).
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

## v1.2 (2026-12-08) — backend image hosting + settings exposure fixes
- Image hosting: POST/GET/DELETE /admin/images.php (admin, perm `settings`)
  + public GET /banner/pay/:file. Upload body {slot, base64, content_type};
  slot must be one of the 6 working payment slots
  (bkash_send_money_banner, bkash_payment_banner, bkash_send_money_guide,
  bkash_payment_guide, nagad_guide, rocket_guide) or "banner" (home
  banners). Only real WebP (RIFF/WEBP magic) <= 500KB is accepted.
  Filename is generated server-side:
  <slot>_<6-digit-seq(Date.now()%1000000)>_<6-hex>.webp, regenerated on
  collision. Served URL: https://kbd-esports-backend.onrender.com/banner/pay/<filename>
  (PUBLIC_BASE constant, KBD_PUBLIC_BASE env override). A payment-slot
  upload ALSO writes the URL into settings (payment_images for banner
  slots, payment_instructions for guide slots — guides hold image URLs,
  not text). Delete clears the slot if it points at the file's URL.
  Rate limit: 20 uploads/day/admin (counter /image_uploads/<admin>/<date>).
  GOTCHA: RTDB keys may not contain '.', so /images/<filename> paths use
  safeKey() ('.' -> '_'); the record stores the true filename.
  GET /banner/pay/:file serves exact bytes, Content-Type image/webp,
  Cache-Control public, max-age=86400; 404 JSON when missing, 400 on a bad
  filename pattern. All verified by test_v12_images.js (66/66).
- Settings seed: payment_instructions now has addmoney/roomid/matchjoin
  (default '' each — all 7 keys required by paymentinstruction.php);
  the dead `notices: []` seed key was removed (live store is /notices).
- Notice `diamond` (URL string) is accepted on create + edit whitelist;
  get_notice.php already returned it.
- Per-method deposit limits are REAL: depositRequest enforces
  addmoney.<method>_min/_max when > 0, else global min/max. Seed values
  equal the globals, so behaviour is unchanged until an admin changes them.
- get_app_update.php now honours stored latest_version/latest_code and
  update_available compares against latest_version (B2).
- Banner edit (B1): an incoming action of "edit" is never stored as the
  tap URL (dropped; action = link). (B4): editing `image` also updates
  `image_url`. (B3): get_banners.php returns a stable positive int id
  (numId hash of the string id) instead of 0 for every banner.
- Leaderboard `me`: with a valid Bearer token, get_monthly/alltime_leaderboard
  return the real me {matches, amount_won, rank, prize, gap_to_prize};
  without auth me stays null. Also returns days_left + rewards_enabled.
- get_support.php returns support_number + whatsapp_link exactly as stored
  (verified: a wa.me URI round-trips). No code change needed there; the
  value flip to wa.me is a live settings change.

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

## v1.1 (2026-12-08) — Admin v1.1 features, all verified against the v3.0 app's smali
- Smali-audited field names (the app uses getString(), NOT optString(), for
  most of these — a missing key throws and the screen shows nothing):
  * Banners: GET /get_banners.php returns {banners:[{id:int, imagelink,
    menuID}]} — menuID is the tap URL opened with ACTION_VIEW (empty = no
    action). The endpoint was missing entirely before v1.1.
  * Notice: GET /get_notice.php returns BOTH notice_text AND notice_home
    (the fragment getString()s notice_home even though it only displays
    notice_text; a missing key throws).
  * Rules: AllRules POSTs /get_rules.php {"game_type": one of freefire,
    freefirecs, pubg, pubgtdm, efootball, tournament} and shows ONLY the
    LAST rule's text in a single TextView — so the backend returns ONE
    combined item (rule_text = texts joined with <br/><br/>).
  * Developers: GET /developers.php returns data as a non-null HTML STRING
    (the app optString("data")s it); a JSON null rendered as the literal
    word "null" — that was the video's bug.
  * Payment numbers: /paymentinstruction.php returns {success:true,
    data:[{bkash_number, nagad_number, rocket_number, addmoney, roomid,
    matchjoin, bkash_merchant}]} — all 7 getString()d by AddMoneyPage.
  * Payment images/guides: /get_payment_images.php returns {success:true,
    slots:{bkash_send_money_banner, bkash_payment_banner, nagad_banner,
    rocket_banner, bkash_send_money_guide, bkash_payment_guide,
    nagad_guide, rocket_guide}}.
  * Payment methods: /get_payment_methods.php returns success + 4
    optBoolean flags bkash_send/bkash_payment/nagad/rocket (y4/K).
    NOTE: nagad/rocket are BOOLEANS here, not numbers — optBoolean on a
    number string returns false (method disabled). Numbers live in
    paymentinstruction.php / methods[] / payment{}.
  * Support: /get_support.php returns {success:true,
    support:[{support_number}]} — support MUST be an ARRAY.
  * Leaderboard: /get_monthly_leaderboard.php and
    /get_alltime_leaderboard.php return {success, top:[{rank, username,
    matches, amount_won, prize}], prizes:[{rank, prize}], me:null,
    total_prize, month} (y4/u.c + y4/s.a). Prizes are server-driven from
    the leaderboard setting.
- Deposit bonus: setting deposit_bonus {tiers:[{min_amount, bonus}]}
  (video: 299->50, 499->100, 999->250). Applied in the deposit APPROVE
  handler (highest tier reached); recorded as a deposit_bonus wallet
  transaction and on the deposit record.
- Withdraw daily limit: setting withdraw {daily_max_count, daily_max_amount}
  (video: 1/day, max 500). Enforced in the withdraw request handler
  (counts today's pending+approved); errors DAILY_WITHDRAW_COUNT /
  DAILY_WITHDRAW_AMOUNT. A missing return-value bug (errJson returns
  undefined, so a rejected request continued to hold funds) was fixed —
  the daily check now returns a boolean.
- Leaderboard admin: GET/POST /admin/leaderboard.php (perm settings).
  Lazy monthly reset: when settings.leaderboard_month != current YYYY-MM,
  the previous month's top-10 are archived to /leaderboard_history/{month}
  with their configured prizes, monthly_won is zeroed for all users, and
  the month is stamped. POST action=distribute credits the current
  month's top-10 per configured prizes, idempotent via
  /leaderboard_distributions/{month}; action=reset forces the reset.
  GET /get_winners_history.php now merges /results winners AND
  /leaderboard_history winners so the Winners History tab shows both.
- No secret (API key, token, password) is in server.js, the Admin APK, or
  any file in this repo. Keys come from Render env vars only.

## Audit reconciliation (2026-12-08) — withdraw + wallet `data` must be a JSON string
- The User app's MyWithdraw success handler (both apps) does
  getString("data") -> StringEncryptionUtil.decrypt() -> new JSONObject,
  then getInt("user_id") (value discarded), getString("txnid") (shown in
  the toast), getInt("amount") (discarded). Without a `data` key the app
  shows "Parsing Error" even though the withdrawal was created.
  get_wallet_balance does the same decrypt+parse and getInt()s user_id,
  username, balance, amountwon, bonus, kill, paid, totalplayed,
  transaction, withdrawableamount (referer_id optInt).
- decrypt() returns a plaintext JSON string UNCHANGED: the v3.0 app's
  decrypt catches every exception and returns the input, and a JSON
  string is not valid Base64 so Android's Base64.decode throws; the
  .managed app's decrypt is a literal no-op (return input). So `data`
  is returned as a PLAIN JSON STRING — no AES key is needed server-side.
- user_id MUST be numeric (getInt): the backend's string uids
  ("u_...") would throw. walletOf now returns user_id as numId(u.id), a
  stable positive int hash of the uid. get_wallet_balance (GET+POST)
  returns data as JSON.stringify(walletOf(u)); withdraw success returns
  data as JSON.stringify({user_id:numId, txnid:wid, amount}).
- get_notice.php also returns `diamond` (URL string, default "") — the
  x4/v diamond button reads getString("diamond") and opens it. The
  MainActivity dialog checks has("notice_text") but displays
  getString("notice_home"); the home ticker shows notice_text.
- paymentinstruction.php returns BOTH "data" and "instructions" arrays
  (identical objects) — AddMoneyPage reads "data", WalletLandingView
  reads "instructions".
- KNOWN GAP (not fixed — needs a product decision): get_payment_images
  slots are filtered by the app (y4/G.j): a slot value is kept ONLY if
  it starts with <api-base>/banner/pay/ AND matches
  ^[a-z_]+_\d+_[0-9a-f]{6}\.webp$. Any other URL (e.g. a GitHub raw link
  or example.com) is dropped silently and the bundled drawable is used.
  The *_guide slots hold IMAGE URLs, not text. So the Admin's payment
  banner/guide URL fields only take effect if the image is hosted on
  the backend itself at /banner/pay/<name>_<digits>_<6hex>.webp — that
  needs an image-upload/hosting feature (Render disk is ephemeral).
- KNOWN GAP: AddMoneyPage opens support_number with ACTION_VIEW, so it
  must be a full URI (e.g. https://wa.me/880...) not a bare phone
  number. The live support_number is currently a bare number.
- Withdraw error display: HTTP 200 + {success:false, error} shows a
  "Withdrawal Failed" dialog; HTTP 4xx + {"error":...} shows a
  "Dear User" dialog with the message. Daily-limit rejections use 400
  + error_code, so the message reaches the user.

## 2026-12-08 09:45 — Q0 match contract (v1.3 fix)
The User app's match model Q0 (used by BOTH the match list and the Results
list) does getInt/getString on these fields and THROWS if any is missing
or wrong-typed, breaking the whole list: id:int, date:string, joined:int,
gametype:int (card-thumbnail code 0=BR Regular, 1=Lone Wolf 2v2, 2=Clash
Squad, 3=CS 2v2, 4=BR Solo/Survival, 5=Lone Wolf 1v1, 6=Valorant — from the
app's packed-switch on gametype -> drawable), isLive/isResult/
isTournament/registration:int (0/1), limit_players:int, map:string,
matchentryfee:int, matchtitle:string, matchtype:string, perkill:int,
time:string, totalwinprize:STRING, version:string, whatsapplink:string,
winprize:int, matchno:int. matchPublic now returns this contract (User
mode); the Admin APK reads id/gametype as strings for its edit URLs and
display, so Admin endpoints use matchPublic(m, true) which keeps those
two as strings. matchno is now generated numeric (6-digit) — a "KBD..."
string matchno broke Q0.getInt and the join flow (which sends matchno
back as an int). get_results.php without matchno now returns the results
LIST {matches:[Q0 matches with results]} instead of 400 "matchno is
required" (that 400 made the app show "Error loading results").
get_notice.php omits notice_text/notice_home when the notice is empty —
the app shows the notice dialog whenever the key EXISTS (even ""), which
made a blank dialog with only an Okay button.

## 2026-12-08 11:05 — "Back to login" bug: /validate_token.php + /check_user_status.php
- The v3.0 app's MainActivity.onResume() calls h1() -> g1(token) -> POST
  /validate_token.php with JSON body {token, api_key} and NO Authorization
  header. My backend's authUser() only read Bearer, so it ALWAYS 401'd.
  The app's Volley error listener for that call is T0(), which calls H0()
  (removes token/access_token/refresh_token, remember_me=false) and sends
  the user to LoginPage. That is why the app went back to login on every
  resume (dismissing the notice, returning from another app, tapping).
  The 401 itself was silent (L0 is a no-op) — only the error listener
  mattered. FIX: authUserFlexible() accepts the token from Bearer OR body
  (token/access_token), and resolves a numeric user_id for
  /check_user_status.php (the app sends {user_id} in the body, no Bearer;
  its error listener J0 is a no-op so it never logged out, but returning the
  real status is correct). /validate_token.php + /check_user_status.php now
  use authUserFlexible. Banned/suspended users are still rejected on the
  token path.

## 2026-12-08 11:40 — Admin v1.3 audit gaps G1–G4 (fixed)
- G1: The Admin's Withdrawals screen reads `account_number`, but withdrawals
  are stored with `mobile_number` (from /request_withdraw_yes.php), so every
  row showed "অ্যাকাউন্ট: -" and the admin could never see the number to pay
  to. FIX: GET /admin/withdrawals.php (list) and GET /admin/withdrawals/{id}.php
  now alias `account_number = mobile_number || ''` on the returned records.
- G2: Room `release_at` was a placebo — stored as `room_released_at` but never
  read anywhere, so /get_room_details.php returned the room as soon as
  room_id existed. FIX: get_room_details returns 404 "Room details not
  released yet" while room_released_at (ISO) is in the future. An unparseable
  value releases immediately (fail open, old rooms unaffected).
- G3: GET /paymentinstruction.php returned `addmoney: ins.addmoney ||
  ins.bkash_send_money_guide`, leaking a seed guide sentence into a field the
  app treats as a link. FIX: `addmoney: ins.addmoney || ''`.
- G4: `force_update` never reached the v3.0 app, which reads ONLY
  update_info.appversion (hardcoded '3.0' = up-to-date). FIX: when
  force_update is on, update_info.appversion is the stored latest_version so
  the v3.0 app shows its update dialog with the admin's link; when off it
  stays '3.0' (no dialog). update_info also carries force_update now.

## 2026-12-08 15:00 — Forgot-password OTP email: Brevo wired in (send_otp)

- ROOT CAUSE (confirmed in code): POST /password_reset_secure.php `send_otp`
  generated a 6-digit OTP, stored it in /reset_otps/{userId} (10-min expiry),
  and answered 'OTP Sent! Check Your Email' — but NO email was ever sent.
  verify_otp / reset_password already worked once the user HAD the code.
- FIX: `send_otp` now emails the code via the Brevo transactional API
  (POST https://api.brevo.com/v3/smtp/email, plain `fetch`, zero new deps).
  Bengali subject 'KBD Esports — পাসওয়ার্ড রিসেট কোড', body with the
  6-digit code + 10-minute expiry. OTP generation, storage, expiry,
  verify_otp and reset_password are unchanged.
- HONEST FAILURE: if the email cannot be sent, `send_otp` answers 502
  `EMAIL_SEND_FAILED` (or 502 `EMAIL_NOT_CONFIGURED` when no API key is set)
  and never claims success; the stored OTP row is dropped so a retry mints a
  fresh code. The OTP is never in the response in production (KBD_DEV_OTP=1
  behaviour unchanged, testing only).
- PROVIDER CHOICE: Brevo free tier (300 emails/day, no card, no domain
  needed — only the SENDER email must be verified, one click in the inbox).
  Resend was REJECTED: without a verified domain it only delivers to its own
  account email, and the user has no domain with DNS control. Gmail SMTP was
  the earlier plan (push_and_otp_prep.md) but needs a Gmail App Password the
  user was asked for 2026-11-01 and again 2026-12-08 14:02 and never sent.
- ENV (Render): `BREVO_API_KEY` (required; app.brevo.com > Settings > SMTP &
  API > API Keys — never commit it), `BREVO_SENDER_EMAIL` (default
  anamulp587@gmail.com — must be verified in Brevo: Senders, Domains &
  Dedicated IPs > Senders), `BREVO_SENDER_NAME` (default 'KBD Esports'),
  `BREVO_API_URL` (tests only).
- STILL NEEDED BEFORE IT WORKS LIVE (not done by this change — no browser
  access in this session): create the Brevo account with anamulp587@gmail.com,
  click the verification link in that inbox, verify the sender
  anamulp587@gmail.com, create the API key, set BREVO_API_KEY in Render, deploy.
  Until then the live server answers 502 EMAIL_NOT_CONFIGURED on send_otp.
- TESTED 2026-12-08 (local server on port 3100, stub Brevo on 127.0.0.1:4001,
  live RTDB, test users otp_test_user / otp_fail_user): 33/33 checks passed —
  register -> send_otp (stub captured exactly one email, correct To/subject/
  6-digit code matching the stored OTP, sender anamulp587@gmail.com) ->
  verify_otp -> reset_password -> login with new password OK / old password
  401; provider 401 -> 502 EMAIL_SEND_FAILED with no OTP leak and OTP row
  dropped; no key -> 502 EMAIL_NOT_CONFIGURED; unknown email still 404.
  All test rows wiped afterwards (users, indexes, reset_otps, sessions,
  audit logs) — verified clean; the one remaining /reset_otps key belongs to
  a pre-existing real user and was not touched. Real delivery to a live inbox
  is NOT yet verified — after the Brevo account + key + deploy, send one real
  OTP to a test account and confirm it arrives before telling users it works.
- NOTE: a live probe POST to api.brevo.com from this VM timed out awaiting an
  approval and was NOT performed; Brevo API reachability from Render is
  therefore unproven until the first real send after deploy.

## 2026-12-08 16:20 — Forgot-password OTP email: Brevo ABANDONED, Mailjet wired in (send_otp)

- WHY THE SWITCH: Brevo (commit e6a0ac3c) was never verified live — its
  account-verification email never arrived at the Rifat Gmail after two
  sends and 10+ minutes (inbox + spam checked, 2026-12-08 15:33-15:44), so
  no Brevo account or API key ever existed. SendGrid/Twilio was then tried
  and also abandoned: signup needs mandatory phone 2FA and SMS/voice
  delivery failed to both of the user's numbers, and the Cloudflare
  Turnstile check rejected the first browser (passed on a fresh browser).
- MAILJET IS SET UP AND VERIFIED (2026-12-08, by the parent): free account
  for rifat1231234567809368@gmail.com (Md Rifat), account activated, Free
  plan (6,000 emails/month, 200/day), sender rifat1231234567809368@gmail.com
  verified Active. API Key + Secret Key exist (parent holds them).
- FIX: `sendOtpEmail` now uses the Mailjet Send API v3.1
  (POST https://api.mailjet.com/v3.1/send, HTTP Basic Auth — API Key as
  username, Secret Key as password, Base64 "key:secret", plain `fetch`,
  zero new deps). Same Bengali subject 'KBD Esports — পাসওয়ার্ড রিসেট
  কোড', body with the 6-digit code + 10-minute expiry. OTP generation,
  storage, expiry, verify_otp and reset_password are unchanged.
- HONEST FAILURE (unchanged): provider failure -> 502 `EMAIL_SEND_FAILED`;
  no API key OR secret set -> 502 `EMAIL_NOT_CONFIGURED`; stored OTP row
  dropped on failure; OTP never in the response in production (KBD_DEV_OTP=1
  behaviour unchanged, testing only).
- ENV (Render): `MAILJET_API_KEY` + `MAILJET_SECRET_KEY` (both required;
  app.mailjet.com > Account > API keys — never commit them),
  `MAILJET_SENDER_EMAIL` (default rifat1231234567809368@gmail.com — verified
  in Mailjet: Account > Sender addresses), `MAILJET_SENDER_NAME` (default
  'KBD Esports'), `MAILJET_API_URL` (tests only). Old `BREVO_*` vars are
  no longer read by server.js.
- STILL NEEDED BEFORE IT WORKS LIVE: set MAILJET_API_KEY + MAILJET_SECRET_KEY
  in Render, deploy this commit, then send one real OTP to a test account
  and confirm it arrives in the inbox before telling users it works. Until
  the keys are set, live `send_otp` answers 502 `EMAIL_NOT_CONFIGURED`.
- TESTED 2026-12-08 (local server on port 3100, stub Mailjet on
  127.0.0.1:4002, live RTDB, test users mj_test_user / mj_fail_user):
  32/32 checks passed — register -> send_otp (stub captured exactly one
  email, correct To/subject/6-digit code matching the stored OTP, sender
  rifat1231234567809368@gmail.com, Basic Auth header present) ->
  verify_otp -> reset_password -> login with new password OK / old password
  401; provider 401 -> 502 EMAIL_SEND_FAILED with no OTP leak and OTP row
  dropped; no key -> 502 EMAIL_NOT_CONFIGURED; unknown email still 404.
  All test rows wiped afterwards — verified clean. Real delivery to a live
  inbox is NOT yet verified — after the keys + deploy, send one real OTP
  and confirm it arrives before telling users it works.
- RACE FIX found by this test: the failure handler dropped the stored OTP
  row fire-and-forget (dbDelete without waiting), so in the no-key path —
  which rejects synchronously, with no network round-trip — the 502 went
  out before the delete landed and the row was briefly still readable.
  The handler now awaits the delete before answering 502, so the drop is
  guaranteed on every failure path. Response body/status unchanged.

## 2026-12-08 18:28 — Forgot-password OTP email: Mailjet ABANDONED, Gmail SMTP wired in (send_otp)

- WHY THE SWITCH: Mailjet (commit 3db228a8, deployed live 16:31) never
  delivered a real OTP — the first real test at 16:33 returned 502
  `EMAIL_SEND_FAILED`, and a direct Mailjet API call returned HTTP 401
  ErrorCode `mj-0001`: "Your account has been temporarily blocked." The
  Mailjet dashboard showed "sending activity is currently suspended".
  Support ticket #4372882 was opened; support asked about monthly volume
  and then about a custom domain for SPF/DKIM (the account has none —
  only a free Gmail sender). As of 18:28 support had not unblocked it.
  Mailjet stays a backup path only if support lifts the suspension.
- GMAIL SMTP IS THE LIVE PATH NOW: the user generated a Gmail App Password
  on his own phone for his Gmail account (the SMTP sender). No App Password
  value is recorded anywhere — it must be set as a Render env var only.
- FIX: `sendOtpEmail` now sends via Gmail SMTP, zero new deps (Node
  built-ins `net` + `tls` + `crypto` only): smtp.gmail.com:587, STARTTLS,
  AUTH LOGIN (Base64 username/password), MIME multipart/alternative with
  Base64 text/plain + text/html parts so the Bengali subject/body survive
  7-bit SMTP. Same Bengali subject 'KBD Esports — পাসওয়ার্ড রিসেট
  কোড', body with the 6-digit code + 10-minute expiry. OTP generation,
  storage, expiry, verify_otp and reset_password are unchanged.
- HONEST FAILURE (unchanged): provider failure -> 502 `EMAIL_SEND_FAILED`;
  no GMAIL_USER OR GMAIL_APP_PASSWORD set -> 502 `EMAIL_NOT_CONFIGURED`;
  stored OTP row dropped on failure (delete awaited before answering);
  OTP never in the response in production (KBD_DEV_OTP=1 behaviour
  unchanged, testing only).
- ENV (Render): `GMAIL_USER` + `GMAIL_APP_PASSWORD` (both required; App
  Password is made at Google Account > Security > 2-Step Verification >
  App passwords — it is NOT the account password, never commit it),
  `GMAIL_SENDER_EMAIL` (default GMAIL_USER), `GMAIL_SENDER_NAME`
  (default 'KBD Esports'), `GMAIL_SMTP_HOST` / `GMAIL_SMTP_PORT`
  (tests only), `GMAIL_SMTP_NO_TLS` / `GMAIL_SMTP_TLS_INSECURE`
  (tests only, never production). Old `MAILJET_*` vars are no longer
  read by server.js. The old Mailjet env vars should be removed from
  Render (or left unset — they are ignored).
- STILL NEEDED BEFORE IT WORKS LIVE: set GMAIL_USER + GMAIL_APP_PASSWORD
  in Render, deploy this commit, then send one real OTP to a test account
  and confirm it arrives in the inbox before telling users it works.
  Until the vars are set, live `send_otp` answers 502
  `EMAIL_NOT_CONFIGURED`.
- TESTED 2026-12-08 (local server on port 3100, stub SMTP with real
  STARTTLS on 127.0.0.1:4003, live RTDB, test users gm_test_user /
  gm_fail_user): 34/34 checks passed — register -> send_otp (stub
  captured exactly one message, correct RCPT TO/subject/6-digit code
  matching the stored OTP, sender the test Gmail, AUTH LOGIN credentials
  correct, STARTTLS actually negotiated, session spoke
  EHLO/AUTH/MAIL/RCPT/DATA/QUIT) -> verify_otp -> reset_password
  -> login with new password OK / old password 401; provider failure
  (550 on RCPT TO) -> 502 EMAIL_SEND_FAILED with no OTP leak and OTP row
  dropped; no credentials -> 502 EMAIL_NOT_CONFIGURED; unknown email
  still 404. All test rows wiped afterwards — verified clean (including
  two orphan Mailjet-test email-index rows the earlier harness had left
  behind, removed as orphans pointing at deleted users). Real
  delivery to a live inbox is NOT yet verified — after the env vars +
  deploy, send one real OTP and confirm it arrives before telling users
  it works.

## 2026-12-08 18:58 — Gmail SMTP: connect-stage logging + one-time 465 fallback

- WHY: the live send_otp failed with 502 EMAIL_SEND_FAILED and the Render
  log showed only `[smtp] send failed stage=connect reply=- error=smtp
  error: socket error` — the TCP connect to smtp.gmail.com:587 never
  established, with no Node error code, so DNS vs refused vs timeout vs
  egress-blocked could not be told apart. The App Password was NOT the
  problem (auth is never reached when connect fails).
- FIX (server.js, `smtpSendMail`): the socket-error path now logs the Node
  error code and message, e.g.
  `[smtp] send failed stage=connect host=smtp.gmail.com port=587 reply=-
  error=ECONNREFUSED: connect ECONNREFUSED 142.250.x.x:587`, and every
  connect attempt is logged (`[smtp] connect smtp.gmail.com:587 STARTTLS`).
  A connect-stage failure (error/close/timeout while stage is still
  'connect') retries ONCE on port 465 with implicit TLS (SMTPS — TLS from
  the first byte, then EHLO/AUTH/MAIL/RCPT/DATA, no STARTTLS step), logged
  as `[smtp] connect smtp.gmail.com:465 (fallback) implicit TLS`. Only a
  connect-stage failure retries; auth/recipient/DATA rejections fail at
  once, and if 465 also fails its error is logged the same way and the
  502 EMAIL_SEND_FAILED is returned as before. New env
  `GMAIL_SMTP_FALLBACK_PORT` (tests only, default 465). Zero new deps;
  OTP flow, Bengali subject/body, 502 behaviour and the whitespace-strip
  on GMAIL_APP_PASSWORD are unchanged.
- HOST/PORT CONFIRMED: the code reads ONLY `GMAIL_SMTP_HOST` (default
  smtp.gmail.com) and `GMAIL_SMTP_PORT` (default 587). Render's
  SMTP_HOST / SMTP_PORT / SMTP_SECURE env vars are NOT read by server.js
  (they are inert); the effective target is smtp.gmail.com:587, and an
  empty host value falls back to the default.
- TESTED 2026-12-08 (test_gmail_smtp.js, local servers + stub SMTP with
  real STARTTLS on 127.0.0.1:4003 and an implicit-TLS stub on
  127.0.0.1:4005, live RTDB): 59/59 checks passed — the previous 40
  (happy path, 550 provider failure, no credentials, unknown email, 535
  AUTH failure + no credential leak) plus 19 new: primary port dead ->
  fallback delivers the mail over implicit TLS (OTP matches the stored
  OTP, session spoke EHLO/AUTH/MAIL/RCPT/DATA/QUIT with no STARTTLS,
  log shows both connect attempts and ECONNREFUSED with host/port); both
  ports dead -> 502 EMAIL_SEND_FAILED with both attempts logged and the
  OTP row dropped. All test rows wiped afterwards — verified clean.
  Real delivery to a live inbox is STILL not verified — after deploy,
  send one real OTP and confirm it arrives before telling users it works.

## 2026-12-08 19:30 — Forgot-password OTP email: Gmail SMTP ABANDONED, Elastic Email HTTPS API wired in (send_otp)

- WHY THE SWITCH: Gmail SMTP (commit e6d8be7b, deployed live 18:40) never
  delivered a real OTP — every live send_otp test returned 502
  EMAIL_SEND_FAILED, and the Render log showed the TCP connect to
  smtp.gmail.com failing as `ETIMEDOUT: socket error` on BOTH port 587
  (STARTTLS) and port 465 (implicit TLS fallback), ~2s after the connect
  attempt, even after the whole-attempt timeout was raised 15s -> 30s
  (commit 9bceba77). A fast ETIMEDOUT on both ports is Render egress
  blocking outbound SMTP, not a password or timeout problem — the App
  Password was never the issue (auth is never reached when connect fails).
  Direct SMTP from this Render service cannot work.
- ELASTIC EMAIL WAS THE LIVE PATH 2026-12-08 19:35–~22:30 (abandoned —
  its account requires payment-card verification before it can send,
  and the user has no card): free account for
  rifat1231234567809368@gmail.com (Md Rifat), account activated, sender
  rifat1231234567809368@gmail.com Verified, API key "KBD Esports OTP"
  with "Send email via HTTP" permission. No API key value is recorded
  anywhere — it must be set as a Render env var only.
- FIX: `sendOtpEmail` now sends via the Elastic Email Send API v2
  (POST https://api.elasticemail.com/v2/email/send,
  application/x-www-form-urlencoded, fields apikey/from/fromName/to/
  subject/bodyHtml/bodyText/isTransactional=true), zero new deps (Node
  built-in `https` only). The SMTP client code (net + tls, EHLO/STARTTLS/
  AUTH LOGIN, 465 fallback) is removed entirely — no SMTP fallback is
  kept. Same Bengali subject 'KBD Esports — পাসওয়ার্ড রিসেট কোড', body
  with the 6-digit code + 10-minute expiry. OTP generation, storage,
  expiry, verify_otp and reset_password are unchanged.
- HONEST FAILURE (unchanged): provider failure -> 502 `EMAIL_SEND_FAILED`
  with one `[elasticemail] send failed status=<http status> reply=<API
  response text>` log line (API key and OTP never logged); no
  ELASTICEMAIL_API_KEY set -> 502 `EMAIL_NOT_CONFIGURED`; stored OTP row
  dropped on failure (delete awaited before answering); OTP never in the
  response in production (KBD_DEV_OTP=1 behaviour unchanged, testing only).
- ENV (Render): `ELASTICEMAIL_API_KEY` (required), `ELASTICEMAIL_FROM`
  (default rifat1231234567809368@gmail.com — must be the verified sender),
  `ELASTICEMAIL_FROM_NAME` (default 'KBD Esports'), `ELASTICEMAIL_API_URL`
  (tests only). Old `GMAIL_*` vars are no longer read by server.js and
  should be removed from Render (or left unset — they are ignored).
- STILL NEEDED BEFORE IT WORKS LIVE: set ELASTICEMAIL_API_KEY (+ FROM /
  FROM_NAME) in Render, deploy this commit, then send one real OTP to a
  test account and confirm it arrives in the inbox before telling users
  it works. Until the key is set, live `send_otp` answers 502
  `EMAIL_NOT_CONFIGURED`.
- TESTED 2026-12-08 (test_elasticemail.js, local server on port 3100,
  stub Elastic Email API on 127.0.0.1:4003/v2/email/send, live RTDB,
  test users ee_test_user / ee_fail_user): 42/42 checks passed —
  register -> send_otp (stub received exactly one form-encoded request,
  correct to/from/fromName/Bengali subject/isTransactional=true, 6-digit
  code in bodyText + bodyHtml matching the stored OTP, no OTP leak in
  the response, no API key or OTP in the server log) -> verify_otp ->
  reset_password -> login with new password OK / old password 401; API
  failure (400 success:false and 500) -> 502 EMAIL_SEND_FAILED with
  `[elasticemail] send failed status=...` logged, no OTP leak, OTP row
  dropped; no API key -> 502 EMAIL_NOT_CONFIGURED; unknown email still
  404. All test rows wiped afterwards — verified clean. Real delivery
  to a live inbox is NOT yet verified — after the env vars + deploy,
  send one real OTP and confirm it arrives before telling users it works.

- BREVO IS THE LIVE PATH NOW (2026-12-08 ~22:30, prepared, NOT yet
  deployed): Brevo signup was retried 2026-12-08 evening (first attempt
  earlier that day failed because its verification email never arrived).
  Brevo's free plan (300 emails/day, no card) allows a Gmail address as
  a verified sender, and its HTTPS API (port 443) is not blocked by
  Render egress. Elastic Email is abandoned — its real OTP test
  2026-12-08 19:37:40 failed 502 EMAIL_SEND_FAILED because the account
  requires payment-card verification.
- FIX: `sendOtpEmail` now sends via the Brevo SMTP API v3
  (POST https://api.brevo.com/v3/smtp/email, JSON body
  {sender:{email,name}, to:[{email}], subject, htmlContent,
  textContent}, header "api-key: <key>"), zero new deps (Node built-in
  `https` only). Brevo answers 201 with {"messageId": "..."} on success;
  any non-2xx is a failure. The Elastic Email client code (form-encoded
  POST to api.elasticemail.com/v2/email/send) is removed entirely. Same
  Bengali subject 'KBD Esports — পাসওয়ার্ড রিসেট কোড', body with the
  6-digit code + 10-minute expiry. OTP generation, storage, expiry,
  verify_otp and reset_password are unchanged.
- HONEST FAILURE (unchanged): provider failure -> 502 `EMAIL_SEND_FAILED`
  with one `[brevo] send failed status=<http status> reply=<API
  response text>` log line (API key and OTP never logged); no
  BREVO_API_KEY set -> 502 `EMAIL_NOT_CONFIGURED`; stored OTP row
  dropped on failure (delete awaited before answering); OTP never in the
  response in production (KBD_DEV_OTP=1 behaviour unchanged, testing only).
- ENV (Render): `BREVO_API_KEY` (required), `BREVO_FROM`
  (default rifat1231234567809368@gmail.com — must be the verified sender),
  `BREVO_FROM_NAME` (default 'KBD Esports'), `BREVO_API_URL`
  (tests only). Old `ELASTICEMAIL_*` vars are no longer read by server.js
  and should be removed from Render (or left unset — they are ignored).
- STILL NEEDED BEFORE IT WORKS LIVE: Brevo account must finish signup +
  sender verification, then set BREVO_API_KEY (+ FROM / FROM_NAME) in
  Render, deploy this commit, then send one real OTP to a test account
  and confirm it arrives in the inbox before telling users it works.
  Until the key is set, live `send_otp` answers 502
  `EMAIL_NOT_CONFIGURED`.
- TESTED 2026-12-08 (test_brevo.js, local server on port 3102,
  stub Brevo API on 127.0.0.1:4005/v3/smtp/email, live RTDB,
  test users bv_test_user / bv_fail_user): 41/41 checks passed —
  register -> send_otp (stub received exactly one JSON request, correct
  to[0].email/sender.email/sender.name/Bengali subject/api-key header,
  6-digit code in textContent + htmlContent matching the stored OTP, no
  OTP leak in the response, no API key or OTP in the server log) ->
  verify_otp -> reset_password -> login with new password OK / old
  password 401; API failure (400 and 500) -> 502 EMAIL_SEND_FAILED with
  `[brevo] send failed status=...` logged, no OTP leak, OTP row
  dropped; no API key -> 502 EMAIL_NOT_CONFIGURED; unknown email still
  404. All test rows wiped afterwards — verified clean. Real delivery
  to a live inbox is NOT yet verified — after the env vars + deploy,
  send one real OTP and confirm it arrives before telling users it works.
  No real Brevo send was attempted in these tests (no API key exists yet).

## 2026-12-09 07:35 — Forgot-password OTP email: Brevo ABANDONED (dead), EmailUX wired in (send_otp)

- WHY THE SWITCH: Brevo is DEAD — its verification email never arrived
  a second time (2026-12-08 evening retry, incl. a resend), so no Brevo
  account or API key ever existed. The local server.js still held the
  undeployed Brevo sender rewrite; it is replaced here, not deployed.
  Elastic Email (the deployed live sender, commit b81ea82c) cannot send
  without payment-card verification and the user has no card.
- EMAILUX SETUP (done 2026-12-09 07:21–07:31, by the user in his own
  browser + the agent): EmailUX account exists (Md Rifat, Rifat Gmail,
  signed in via Google); Gmail OAuth is BLOCKED (Google: 'emailux.com
  has not completed the Google verification process', Error 403
  access_denied; personal @gmail.com cannot use the Workspace admin
  steps). Gmail SMTP account CONNECTED in EmailUX (smtp.gmail.com:465
  SSL, sender KBD Esports, Rifat Gmail) via a user-generated Gmail App
  Password; 'SMTP connection verified' + Connect & Save OK; Default
  SMTP sender = Rifat Gmail. API key 'KBD Esports OTP' created and
  saved into Render env (EMAILUX_API_KEY, EMAILUX_FROM, EMAILUX_FROM_NAME;
  Save only, no deploy yet). Template LIVE in Email Studio: experienceId
  kbd_esports_password_reset_otp (v1), subject 'KBD Esports — পাসওয়ার্ড
  রিসেট কোড', body Bengali with the {{ otp }} variable.
- FIX: `sendOtpEmail` now sends via the EmailUX deliver API
  (POST https://render.emailux.com/v1/deliver, JSON body
  {experienceId, channel:'email', channelData:{toEmail, fromEmail,
  fromEmailName}, data:{otp}}, headers 'x-api-key: <key>' and
  'x-provider: smtp'), zero new deps (Node built-in `https` only).
  EmailUX answers 200 with {"ok":true,"message":"..."} on success; any
  non-2xx is a failure. The Brevo client code (POST to
  api.brevo.com/v3/smtp/email, buildOtpContent subject/body builder) is
  removed entirely — the subject/body now live in the Email Studio
  template and the backend sends only data.otp. OTP generation, storage,
  expiry, verify_otp and reset_password are unchanged.
- KEY CAVEAT: the API key is bound to the SMTP sending account and is
  rejected for Gmail delivery — the request MUST use header
  'x-provider: smtp', never 'gmail'. The stub test asserts this
  (check A13).
- HONEST FAILURE (unchanged): provider failure -> 502 `EMAIL_SEND_FAILED`
  with one `[emailux] send failed status=<http status> reply=<API
  response text>` log line (API key and OTP never logged); no
  EMAILUX_API_KEY set -> 502 `EMAIL_NOT_CONFIGURED`; stored OTP row
  dropped on failure (delete awaited before answering); OTP never in the
  response in production (KBD_DEV_OTP=1 behaviour unchanged, testing only).
- ENV (Render): `EMAILUX_API_KEY` (required — already set 2026-12-09),
  `EMAILUX_FROM` (default rifat1231234567809368@gmail.com — must match
  the connected sender), `EMAILUX_FROM_NAME` (default 'KBD Esports'),
  `EMAILUX_EXPERIENCE_ID` (default kbd_esports_password_reset_otp),
  `EMAILUX_API_URL` (tests only). Old `BREVO_*` vars are no longer read
  by server.js and should be removed from Render (or left unset — they
  are ignored). `ELASTICEMAIL_*` / `GMAIL_*` / `MAILJET_*` likewise.
- STILL NEEDED BEFORE IT WORKS LIVE: deploy this commit on Render
  (manual deploy, Auto-Deploy OFF), then send one real OTP to a test
  account and confirm it arrives in the inbox, then prove
  send -> verify -> reset -> login (old password fails) before telling
  users it works. Until deployed, live `send_otp` still answers 502
  `EMAIL_SEND_FAILED` (Elastic Email card-verification error).
- TESTED 2026-12-09 (test_emailux.js, local server on port 3100,
  stub EmailUX deliver API on 127.0.0.1:4007/v1/deliver, live RTDB,
  test users ex_test_user / ex_fail_user): 43/43 checks passed —
  register -> send_otp (stub received exactly one JSON deliver request,
  correct channelData.toEmail/fromEmail/fromEmailName, experienceId
  kbd_esports_password_reset_otp, channel 'email', 6-digit data.otp
  matching the stored OTP, x-api-key header present, x-provider 'smtp',
  no subject/body in the request, no OTP leak in the response, no API
  key or OTP in the server log) -> verify_otp -> reset_password ->
  login with new password OK / old password 401; API failure (400 and
  500) -> 502 EMAIL_SEND_FAILED with `[emailux] send failed status=...`
  logged, no OTP leak, OTP row dropped; no API key -> 502
  EMAIL_NOT_CONFIGURED; unknown email still 404. All test rows wiped
  afterwards — verified clean (live accounts, 10 banners, 6 rules,
  settings untouched). No real EmailUX send was attempted in these
  tests (no real API key is available locally).
