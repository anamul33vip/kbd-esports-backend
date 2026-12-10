/* KBD Esports replacement backend — Node.js, zero dependencies (built-ins only).
 *
 * Storage: Firebase Realtime Database REST (as-anamul project), subtree
 * adwatch/cfg/kbd/. No secret is stored in code or in RTDB.
 * Env vars: KBD_API_KEY, KBD_API_KEY_2 (second app key), MASTER_ADMIN_USER, MASTER_ADMIN_PASS, PORT.
 * Email (password-reset OTP): EMAILUX_API_KEY, EMAILUX_FROM, EMAILUX_FROM_NAME, EMAILUX_EXPERIENCE_ID, EMAILUX_API_URL.
 * Push (FCM home-screen notifications): KBD_FCM_SERVICE_ACCOUNT (service-account JSON string), KBD_FCM_PROJECT_ID (as-anamul).
 *
 * HMAC (verified from smali LoginPage.D0 / y4/Q.h):
 *   signature = Base64(HMAC-SHA256(apiKey, endpointPath + timestampMillis + rawJsonBody))
 *   endpointPath WITH leading slash, WITHOUT query string; body is the raw
 *   JSONObject.toString() string; Base64 is NO_WRAP (no trailing newline).
 *   Headers: X-Timestamp, X-Signature. Cached reads use API-Key header.
 *   Authenticated calls use Authorization: Bearer <access_token>.
 */
'use strict';

var http = require('http');
var crypto = require('crypto');
var querystring = require('querystring');

var PORT = parseInt(process.env.PORT || '3000', 10);
var API_KEY = process.env.KBD_API_KEY || '';
// Second app key: the older KBD app (com.limited.khelobangladesh v3.0, DIP BRO
// cert) signs HMAC with a DIFFERENT static apiKey than the .managed app.
// When KBD_API_KEY_2 is set, HMAC + API-Key header accept EITHER key.
var API_KEY2 = process.env.KBD_API_KEY_2 || '';
// v3.0 app AES key (KBD_V3_AES_KEY): the older v3.0 app's decrypt() is a REAL
// AES-128-ECB decrypt (Cipher.getInstance("AES")) that returns NULL on any
// failure, so its wallet/withdraw `data` MUST be Base64(AES(JSON)) or the app
// shows "Error parsing wallet data" + a NullPointerException and can crash.
// The .managed app's decrypt() is a literal no-op (returns the input), so
// it needs plain JSON. One endpoint serves both apps, so the server picks
// the format from the session's `app` marker (see verifyHmac/issueTokens).
// The key is the v3.0 app's own embedded obfuscation key (already inside the
// distributed APK); it is read from an env var so it never sits in the repo.
var V3_AES_KEY = process.env.KBD_V3_AES_KEY || '';
function aesEncryptV3(plaintext) {
  if (!V3_AES_KEY) { return null; }
  try {
    var cipher = crypto.createCipheriv('aes-128-ecb', Buffer.from(V3_AES_KEY, 'utf8'), null);
    return Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]).toString('base64');
  } catch (e) { return null; }
}
/* Format a decrypt-sensitive `data` payload for the calling app:
 * v3.0 -> Base64(AES-128-ECB(JSON)); anything else -> plain JSON string. */
function dataForApp(obj, app) {
  var json = JSON.stringify(obj);
  if (app === 'v3') {
    var enc = aesEncryptV3(json);
    if (enc) { return enc; }
  }
  return json;
}
function walletDataFor(u, app) { return dataForApp(walletOf(u), app); }
var MASTER_USER = process.env.MASTER_ADMIN_USER || '';
var MASTER_PASS = process.env.MASTER_ADMIN_PASS || '';
var DEV_OTP = process.env.KBD_DEV_OTP === '1'; // include reset OTP in response (testing only)

/* Email (password-reset OTP) — EmailUX deliver API over HTTPS
 * (POST https://render.emailux.com/v1/deliver, zero new deps —
 * built-in https only). Env:
 *   EMAILUX_API_KEY — EmailUX API key (emailux.com > ESP Providers >
 *     API keys on the SMTP sending account). Render env only; never
 *     commit it, never log it, never put it in an error message.
 *   EMAILUX_FROM — connected sender address; default the connected
 *     sender rifat1231234567809368@gmail.com.
 *   EMAILUX_FROM_NAME — default 'KBD Esports'.
 *   EMAILUX_EXPERIENCE_ID — Email Studio template/experience ID;
 *     default 'kbd_esports_password_reset_otp'.
 *   EMAILUX_API_URL — tests only; default
 *     https://render.emailux.com/v1/deliver.
 * Why EmailUX: Gmail SMTP is DEAD on Render (2026-12-08) — the TCP
 * connect to smtp.gmail.com times out (ETIMEDOUT) on BOTH port 587
 * (STARTTLS) and port 465 (implicit TLS), in ~2s, even with a 30s
 * budget; Render egress blocks outbound SMTP. Mailjet was abandoned
 * 2026-12-08 (sending suspended, mj-0001). Elastic Email was set up
 * 2026-12-08 but its account requires payment-card verification
 * before it can send, and the user has no card. Brevo was tried twice
 * 2026-12-08 and its verification email never arrived, so no Brevo
 * account or API key ever existed. EmailUX (free, no card, no domain)
 * sends via the connected Gmail SMTP account (smtp.gmail.com:465 SSL,
 * App Password) from EmailUX's own servers, so Render egress is not
 * involved; the backend only calls the HTTPS deliver API (port 443).
 * IMPORTANT: the API key is bound to the SMTP sending account and is
 * rejected for Gmail delivery, so the request MUST use header
 * 'x-provider: smtp' — never 'gmail'.
 * The subject/body live in the Email Studio template (experienceId
 * kbd_esports_password_reset_otp, subject 'KBD Esports — পাসওয়ার্ড
 * রিসেট কোড', body uses the {{ otp }} variable); the backend sends
 * only the OTP as data.otp — it no longer builds subject/body.
 * If EMAILUX_API_KEY is unset, send_otp answers 502
 * EMAIL_NOT_CONFIGURED instead of pretending the email was sent. */
var https = require('https');
var EMAILUX_API_KEY = process.env.EMAILUX_API_KEY || '';
var EMAILUX_FROM = process.env.EMAILUX_FROM || 'rifat1231234567809368@gmail.com';
var EMAILUX_FROM_NAME = process.env.EMAILUX_FROM_NAME || 'KBD Esports';
var EMAILUX_EXPERIENCE_ID = process.env.EMAILUX_EXPERIENCE_ID || 'kbd_esports_password_reset_otp';
var EMAILUX_API_URL = process.env.EMAILUX_API_URL || 'https://render.emailux.com/v1/deliver';

/* One EmailUX send: POST /v1/deliver, JSON body
 * {experience_id, channel_data:{to_email, from_email,
 * from_email_name}, data:{otp}}, headers 'x-api-key: <key>' and
 * 'x-provider: smtp'. The raw HTTP API uses snake_case field names
 * (the SDK's camelCase experienceId/channelData are converted by the
 * SDK; the live OpenAPI spec at render.emailux.com/swagger.json
 * requires experience_id, channel_data, data). The subject/body live
 * in the Email Studio template, so no subject/body is built here.
 * Resolves on HTTP 2xx (EmailUX answers 200 with
 * {"ok":true,"message":"..."}); anything else rejects with
 * EMAIL_SEND_FAILED and logs one console.error '[emailux] send failed
 * status=<http status> reply=<API response text>' line so the real
 * API error is visible in Render logs. The API key and the OTP are
 * never logged or put in errors: the log line is built from the API's
 * response text only (truncated to 300 chars), never from the request
 * body. */
function emailuxSend(to, otp) {
  return new Promise(function (resolve, reject) {
    var settled = false;
    function fail(status, reply) {
      if (settled) { return; }
      settled = true;
      console.error('[emailux] send failed status=' + status +
        ' reply=' + String(reply).replace(/[\r\n]+/g, ' | ').slice(0, 300));
      var err = new Error('emailux send failed: HTTP ' + status);
      err.code = 'EMAIL_SEND_FAILED';
      reject(err);
    }
    var body = JSON.stringify({
      experience_id: EMAILUX_EXPERIENCE_ID,
      channel_data: { to_email: to, from_email: EMAILUX_FROM, from_email_name: EMAILUX_FROM_NAME },
      data: { otp: String(otp) }
    });
    var u;
    try { u = new URL(EMAILUX_API_URL); }
    catch (e) { fail('-', 'bad EMAILUX_API_URL'); return; }
    /* Production is always https://render.emailux.com; http: is only
     * for the local test stub (EMAILUX_API_URL override). */
    var mod = u.protocol === 'http:' ? http : https;
    var req = mod.request({
      method: 'POST',
      hostname: u.hostname,
      port: u.port ? parseInt(u.port, 10) : (u.protocol === 'http:' ? 80 : 443),
      path: u.pathname + (u.search || ''),
      headers: {
        'Content-Type': 'application/json',
        'Accept': 'application/json',
        'x-api-key': EMAILUX_API_KEY,
        'x-provider': 'smtp',
        'Content-Length': Buffer.byteLength(body)
      }
    }, function (res) {
      var chunks = [];
      res.on('data', function (d) { chunks.push(d); });
      res.on('end', function () {
        if (settled) { return; }
        var reply = Buffer.concat(chunks).toString('utf8');
        if (res.statusCode >= 200 && res.statusCode < 300) {
          settled = true;
          resolve();
          return;
        }
        fail(String(res.statusCode), reply);
      });
    });
    req.setTimeout(30000, function () {
      try { req.destroy(new Error('emailux request timeout')); } catch (e) {}
    });
    req.on('error', function (e) {
      fail('-', e && e.message ? e.message : 'request error');
    });
    req.write(body);
    req.end();
  });
}
function sendOtpEmail(to, otp) {
  if (!EMAILUX_API_KEY) {
    var e0 = new Error('email provider not configured');
    e0.code = 'EMAIL_NOT_CONFIGURED';
    return Promise.reject(e0);
  }
  return emailuxSend(to, otp);
}

var RTDB = 'https://as-anamul-default-rtdb.firebaseio.com/adwatch/cfg/kbd';
var APP_VERSION = '3.0.1';
var APP_CODE = 18;

/* Image hosting (v1.2) — the User app keeps a payment banner/guide slot
 * ONLY when its value starts with <api-base>/banner/pay/ AND the filename
 * matches ^[a-z_]+_\d+_[0-9a-f]{6}\.webp$. Images are stored as base64 in
 * RTDB /images/<filename> (Render disk is ephemeral) and served by
 * GET /banner/pay/:file. Home banners have no such filter, so the same
 * route serves them too (upload with slot "banner").
 * PUBLIC_BASE is the public origin of this backend; override with env
 * KBD_PUBLIC_BASE only if the backend moves to another host. */
var PUBLIC_BASE = process.env.KBD_PUBLIC_BASE || 'https://kbd-esports-backend.onrender.com';
var IMAGE_MAX_BYTES = 500 * 1024; /* 500KB max upload */
var IMAGE_DAILY_LIMIT = 20; /* max uploads per admin per day */
var PAYMENT_BANNER_SLOTS = ['bkash_send_money_banner', 'bkash_payment_banner', 'nagad_banner', 'rocket_banner'];
var PAYMENT_GUIDE_SLOTS = ['bkash_send_money_guide', 'bkash_payment_guide', 'nagad_guide', 'rocket_guide'];
var PAYMENT_IMAGE_SLOTS = PAYMENT_BANNER_SLOTS.concat(PAYMENT_GUIDE_SLOTS);
var IMAGE_FILE_RE = /^[a-z_]+_\d+_[0-9a-f]{6}\.webp$/;
/* NOTE: RTDB keys may not contain '.', so a filename's ".webp" is illegal
 * as a key — every /images/<filename> path goes through safeKey(), which
 * maps '.' to '_'. The record itself stores the true `filename`. */
function imageUrl(filename) { return PUBLIC_BASE + '/banner/pay/' + filename; }
function isWebp(buf) {
  return !!buf && buf.length >= 12 &&
    buf.toString('ascii', 0, 4) === 'RIFF' && buf.toString('ascii', 8, 12) === 'WEBP';
}
function genImageFilename(slot) {
  var seq = String(Date.now() % 1000000);
  while (seq.length < 6) { seq = '0' + seq; }
  return slot + '_' + seq + '_' + crypto.randomBytes(3).toString('hex') + '.webp';
}

/* ---------------- utils ---------------- */
function nowMs() { return Date.now(); }
function iso() { return new Date().toISOString(); }
/* Dhaka calendar date (YYYY-MM-DD) for an ISO timestamp or now.
 * Daily limits are a Bangladesh-user concept — grouping by UTC date
 * wrongly blocks a new Dhaka day's first request when the previous
 * request fell late in the UTC day (and vice versa). Dhaka is UTC+6,
 * no DST, so a fixed +6h shift is exact. */
function dhakaDay(s) {
  var d = s ? new Date(String(s)) : new Date();
  if (isNaN(d.getTime())) { return ''; }
  return new Date(d.getTime() + 6 * 3600 * 1000).toISOString().slice(0, 10);
}
/* Format an ISO timestamp as Dhaka "YYYY-MM-DD HH:mm" for display (the
 * My Matches screen shows join_time as plain text). Returns '' for empty
 * input and the raw string when unparseable — never throws. */
function fmtJoinTime(s) {
  if (!s) { return ''; }
  var d = new Date(String(s));
  if (isNaN(d.getTime())) { return String(s); }
  var k = new Date(d.getTime() + 6 * 3600 * 1000);
  function p2(n) { return (n < 10 ? '0' : '') + n; }
  return k.getUTCFullYear() + '-' + p2(k.getUTCMonth() + 1) + '-' + p2(k.getUTCDate()) + ' ' + p2(k.getUTCHours()) + ':' + p2(k.getUTCMinutes());
}
function uid(prefix) {
  return prefix + '_' + nowMs().toString(36) + '_' + crypto.randomBytes(6).toString('hex');
}
/* Stable numeric id for a string uid. The User app does getInt("user_id")
 * on wallet/withdraw data (hard read — a non-numeric string throws and the
 * screen shows a parse error), so user_id must be an integer in those
 * responses. Derived deterministically from the uid; the app discards the
 * value in withdraw and only displays wallet numbers. */
function numId(s) {
  var h = 0; s = String(s || '');
  for (var i = 0; i < s.length; i++) { h = ((h << 5) - h + s.charCodeAt(i)) | 0; }
  return Math.abs(h);
}
function randToken() { return crypto.randomBytes(32).toString('hex'); }
function safeKey(s) {
  return String(s == null ? '' : s).replace(/[.$#\[\]\/]/g, '_').slice(0, 200);
}
function escHtml(s) {
  return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;')
    .replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}
function isObj(v) { return v && typeof v === 'object' && !Array.isArray(v); }
function num(v, d) { var n = parseFloat(v); return isNaN(n) ? (d || 0) : n; }
function int(v, d) { var n = parseInt(v, 10); return isNaN(n) ? (d || 0) : n; }
function clone(o) { return JSON.parse(JSON.stringify(o)); }
/* UTC date helpers (v2.0 reports + dashboard daily chart): created_at ISO
 * prefixes are YYYY-MM-DD, so a string comparison on the date prefix is a
 * correct UTC-day range test. periodRange: daily = today; weekly = last 7
 * days incl today; monthly = last 30 days incl today. */
function dateStr(d) { return d.toISOString().slice(0, 10); }
function periodRange(period) {
  var now = new Date();
  var to = dateStr(now);
  var days = period === 'daily' ? 0 : (period === 'weekly' ? 6 : 29);
  var fromD = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() - days));
  return { from: dateStr(fromD), to: to };
}
function inDateRange(createdAt, from, to) {
  var d = String(createdAt || '').slice(0, 10);
  return d >= from && d <= to;
}
function lastNDays(n) {
  var now = new Date();
  var out = [];
  for (var i = n - 1; i >= 0; i--) {
    out.push(dateStr(new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() - i))));
  }
  return out;
}
function errJson(res, code, msg, extra) {
  var body = { success: false, error: msg };
  if (extra) { for (var k in extra) { body[k] = extra[k]; } }
  /* The KBD app's ForgetPassword handlers read "ok" (boolean) and "msg"
   * (string); without them the app shows "Unknown error occurred" even
   * when the call succeeded. Mirror the canonical message into msg.
   * v2.1.1: JoinActivity's error handler reads "message" the same way
   * (optString("message", "Unknown error occurred")) — mirror it too,
   * so every error shows the real reason instead of the generic toast. */
  if (body.ok === undefined) { body.ok = false; }
  if (body.msg === undefined) { body.msg = msg; }
  if (body.message === undefined) { body.message = msg; }
  sendJson(res, code, body);
}
function sendJson(res, code, obj) {
  var s;
  try { s = JSON.stringify(obj); } catch (e) { s = '{"success":false,"error":"encode_error"}'; }
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(s);
}
function ok(res, obj) {
  obj.success = true;
  /* The KBD app's ForgetPassword handlers read "ok" (boolean) and "msg"
   * (string); without them the app shows "Unknown error occurred" even
   * when the call succeeded. Mirror the canonical message into msg. */
  if (obj.ok === undefined) { obj.ok = true; }
  if (obj.msg === undefined) { obj.msg = obj.message || ''; }
  sendJson(res, 200, obj);
}

/* passwords: scrypt + per-user salt, stored as "saltHex:hashHex" */
function hashPassword(pw) {
  var salt = crypto.randomBytes(16);
  var hash = crypto.scryptSync(String(pw), salt, 64);
  return salt.toString('hex') + ':' + hash.toString('hex');
}
function checkPassword(pw, stored) {
  try {
    var parts = String(stored).split(':');
    if (parts.length !== 2) { return false; }
    var hash = crypto.scryptSync(String(pw), Buffer.from(parts[0], 'hex'), 64);
    return crypto.timingSafeEqual(hash, Buffer.from(parts[1], 'hex'));
  } catch (e) { return false; }
}

/* ---------------- RTDB REST helpers ---------------- */
function rtdb(path, method, body) {
  var u = RTDB + path + '.json';
  var opts = { method: method || 'GET', headers: { 'Content-Type': 'application/json' } };
  if (body !== undefined) { opts.body = JSON.stringify(body); }
  return fetch(u, opts).then(function (r) {
    if (!r.ok) { throw new Error('RTDB ' + method + ' ' + path + ' -> HTTP ' + r.status); }
    return r.json();
  });
}
function dbGet(path) { return rtdb(path, 'GET').then(function (v) { return v === null ? null : v; }); }
function dbPatch(path, obj) { return rtdb(path, 'PATCH', obj); }
function dbPut(path, obj) { return rtdb(path, 'PUT', obj); }
function dbDelete(path) { return rtdb(path, 'DELETE'); }
function dbList(path) {
  return dbGet(path).then(function (v) {
    if (!v) { return []; }
    var out = [];
    Object.keys(v).forEach(function (k) {
      var item = v[k];
      if (isObj(item)) { item._key = k; if (!item.id) { item.id = k; } out.push(item); }
    });
    return out;
  });
}

/* audit log */
function audit(action, actor, detail) {
  var id = uid('log');
  dbPut('/logs/' + id, { id: id, action: action, actor: actor || 'system',
    detail: detail || '', created_at: iso() }).catch(function () {});
}
/* v3.0 §11: audit2 — same as audit() but stores before/after snapshots
 * on the /logs row, so the Audit Center can show what actually changed.
 * before/after must be plain JSON (never passwords, hashes, secrets). */
function audit2(action, actor, detail, before, after) {
  var id = uid('log');
  var row = { id: id, action: action, actor: actor || 'system',
    detail: detail || '', created_at: iso() };
  if (before !== undefined) { row.before = before === null ? null : before; }
  if (after !== undefined) { row.after = after === null ? null : after; }
  dbPut('/logs/' + id, row).catch(function () {});
}

/* In-app notifications (v1.4, 2026-12-08): the User app's NotificationsActivity
 * (bell inbox) reads GET /get_notifications.php and requires:
 *   id: NUMERIC (optLong) — epoch-millis; created_at: ISO-8601 parseable by
 *   Instant.parse; category: one of all/announcements/wallet/rewards/matches.
 * Nothing ever wrote /notifications before this, so the inbox was always
 * empty. newNotificationId() is monotonic so two rows created in the same
 * millisecond never collide (and the id stays epoch-millis shaped). */
var NOTIF_CATEGORIES = ['all', 'announcements', 'wallet', 'rewards', 'matches'];
var lastNotifId = 0;
function newNotificationId() {
  var t = Date.now();
  if (t <= lastNotifId) { t = lastNotifId + 1; }
  lastNotifId = t;
  return t;
}
function writeNotification(userId, category, title, body) {
  var id = newNotificationId();
  var n = { id: id, user_id: userId, category: category, title: title,
    body: body, created_at: iso() };
  return dbPut('/notifications/' + id, n).then(function () { return n; });
}

/* idempotency: returns stored result if key seen, else null */
function idemCheck(key) {
  if (!key) { return Promise.resolve(null); }
  return dbGet('/idempotency/' + safeKey(key)).then(function (v) { return v ? v.result : null; });
}
function idemStore(key, result) {
  if (!key) { return Promise.resolve(); }
  return dbPut('/idempotency/' + safeKey(key),
    { key: key, result: result, created_at: iso() }).catch(function () {});
}

/* Withdraw dedupe lock: serializes the duplicate-check + create section
 * for identical withdraw requests (same user/amount/method/mobile, or
 * same idempotency key) so a Volley retry racing the first request
 * cannot slip between the check and the insert. Single Node process
 * (Render runs one instance of this service), so an in-process promise
 * chain is enough; a failed request never poisons the chain. */
var withdrawLocks = {};
function withWithdrawLock(key, fn) {
  var prev = withdrawLocks[key] || Promise.resolve();
  var p = prev.then(fn, fn);
  withdrawLocks[key] = p.catch(function () {});
  return p;
}

/* ---------------- HMAC / header auth ---------------- */
function hmacSign(data, key) {
  return crypto.createHmac('sha256', key).update(data, 'utf8').digest('base64');
}
function verifyHmac(req, path, rawBody) {
  // Returns {ok:true} or {ok:false, reason}. Only enforced when API_KEY is set.
  // Accepts a signature made with API_KEY or (if set) API_KEY2.
  if (!API_KEY && !API_KEY2) { return { ok: true, reason: 'no-key-configured' }; }
  var ts = req.headers['x-timestamp'];
  var sig = req.headers['x-signature'];
  if (!ts || !sig) { return { ok: false, reason: 'missing X-Timestamp/X-Signature' }; }
  var t = parseInt(ts, 10);
  if (isNaN(t) || Math.abs(nowMs() - t) > 10 * 60 * 1000) {
    return { ok: false, reason: 'timestamp out of range' };
  }
  var keys = [];
  if (API_KEY) { keys.push(API_KEY); }
  if (API_KEY2) { keys.push(API_KEY2); }
  var a = Buffer.from(sig, 'utf8');
  for (var i = 0; i < keys.length; i++) {
    var expect = hmacSign(path + ts + (rawBody || ''), keys[i]);
    var b = Buffer.from(expect, 'utf8');
    if (a.length === b.length && crypto.timingSafeEqual(a, b)) {
      // Key 0 (KBD_API_KEY) is the .managed app; key 1 (KBD_API_KEY_2) is
      // the older v3.0 app. Callers use `app` to mark new sessions so
      // decrypt-sensitive responses (wallet/withdraw `data`) are formatted
      // for the right app (see dataForApp).
      return { ok: true, app: (i === 0 ? 'managed' : 'v3') };
    }
  }
  return { ok: false, reason: 'bad signature' };
}
function checkApiKeyHeader(req) {
  // CachedAPIHelper sends API-Key. If present and wrong -> reject. If absent -> allow
  // (authenticated calls may carry only Bearer). If no key configured -> allow.
  if (!API_KEY && !API_KEY2) { return true; }
  var k = req.headers['api-key'];
  if (k === undefined) { return true; }
  return k === API_KEY || (API_KEY2 && k === API_KEY2);
}

/* ---------------- users / sessions ---------------- */
function publicUser(u) {
  return {
    user_id: u.id, id: u.id, username: u.username, email: u.email || '',
    phone: u.phone || '', mobile_number: u.phone || '',
    referral_code: u.referral_code || '', referer_id: u.referer_id || 0,
    status: u.status || 'active', banned: u.status === 'banned',
    ban_reason: u.ban_reason || '', banned_at: u.banned_at || '',
    created_at: u.created_at || '', last_login_time: u.last_login_time || ''
  };
}
function walletOf(u) {
  var w = u.wallet || {};
  return {
    user_id: numId(u.id), username: u.username,
    balance: num(w.balance, 0), bonus: num(w.bonus, 0),
    amountwon: num(w.amountwon, 0), kill: num(w.kill, 0),
    paid: num(w.paid, 0), totalplayed: num(w.totalplayed, 0),
    transaction: num(w.transaction, 0),
    withdrawableamount: num(w.withdrawableamount, num(w.balance, 0)),
    held: num(w.held, 0), referer_id: u.referer_id || 0
  };
}
function findUserByName(name) {
  return dbGet('/users_by_name/' + safeKey(String(name).toLowerCase())).then(function (idx) {
    if (!idx || !idx.uid) { return null; }
    return dbGet('/users/' + idx.uid);
  });
}
function findUserById(id) { return dbGet('/users/' + safeKey(id)); }
function findUserByEmail(email) {
  return dbGet('/users_by_email/' + safeKey(String(email).toLowerCase())).then(function (idx) {
    if (!idx || !idx.uid) { return null; }
    return dbGet('/users/' + idx.uid);
  });
}
function saveUser(u) { return dbPut('/users/' + u.id, u); }

function issueTokens(user, deviceId, app) {
  var access = randToken(), refresh = randToken();
  var at = nowMs() + 24 * 3600 * 1000, rt = nowMs() + 30 * 24 * 3600 * 1000;
  var p1 = dbPut('/sessions/' + access, { token: access, type: 'access',
    user_id: user.id, device_id: deviceId || '', app: app || '',
    expires_at: at, created_at: iso() });
  var p2 = dbPut('/sessions/' + refresh, { token: refresh, type: 'refresh',
    user_id: user.id, device_id: deviceId || '', app: app || '',
    expires_at: rt, created_at: iso() });
  return Promise.all([p1, p2]).then(function () {
    return { access_token: access, refresh_token: refresh };
  });
}
function authUser(req) {
  var h = req.headers['authorization'] || '';
  var m = /^Bearer\s+(.+)$/.exec(h);
  if (!m) { return Promise.resolve(null); }
  return dbGet('/sessions/' + safeKey(m[1])).then(function (s) {
    if (!s || s.type !== 'access' || !s.user_id) { return null; }
    if (s.expires_at && s.expires_at < nowMs()) { return null; }
    return findUserById(s.user_id).then(function (u) {
      if (!u || u.status === 'banned' || u.status === 'suspended' || u.status === 'deleted') { return null; }
      u._app = s.app || ''; /* transient: which app this session belongs to */
      return u;
    });
  });
}
/* authUserFlexible(req, body) — the v3.0 app does NOT send an Authorization:
 * Bearer header for /validate_token.php or /check_user_status.php. It sends
 * the session token in the JSON BODY ({token, api_key}) for validate_token,
 * and a numeric user_id ({user_id}) for check_user_status. authUser() only
 * reads Bearer, so both calls always 401'd. On every MainActivity.onResume
 * the app calls /validate_token.php; a 401 there hits the Volley error
 * listener T0(), which calls H0() — removes token/access_token/refresh_token
 * and sends the user back to Login. That is the "app keeps going back to
 * login whenever I tap / switch apps" bug (2026-12-08). This helper accepts
 * the token from Bearer OR from the body, and resolves a numeric user_id by
 * scanning users for a matching numId(). Banned/suspended users are rejected
 * on the token path (so validate_token still logs them out) but returned
 * as-is on the numeric-id path (so check_user_status can report banned). */
function authUserFlexible(req, body) {
  var h = req.headers['authorization'] || '';
  var m = /^Bearer\s+(.+)$/.exec(h);
  var tok = m ? m[1] : null;
  if (!tok && body) {
    tok = body.token || body.access_token || null;
    if (tok) { tok = String(tok); }
  }
  if (tok) {
    return dbGet('/sessions/' + safeKey(tok)).then(function (s) {
      if (!s || s.type !== 'access' || !s.user_id) { return null; }
      if (s.expires_at && s.expires_at < nowMs()) { return null; }
      return findUserById(s.user_id).then(function (u) {
        if (!u || u.status === 'banned' || u.status === 'suspended' || u.status === 'deleted') { return null; }
        u._app = s.app || '';
        return u;
      });
    });
  }
  if (body && body.user_id != null) {
    var nid = parseInt(body.user_id, 10);
    if (!isNaN(nid)) {
      return dbList('/users').then(function (all) {
        for (var i = 0; i < all.length; i++) {
          if (numId(all[i].id) === nid) { return all[i]; }
        }
        return null;
      });
    }
  }
  return Promise.resolve(null);
}
function requireAuth(req, res) {
  return authUser(req).then(function (u) {
    if (!u) { errJson(res, 401, 'Authentication required'); return null; }
    return u;
  });
}

/* wallet change: single read-modify-write + transaction + audit.
 * mutator(wallet) applies changes in place and returns {type, amount, note}. */
function applyWallet(userId, mutator, meta) {
  return findUserById(userId).then(function (u) {
    if (!u) { throw new Error('user_not_found'); }
    var before = walletOf(u);
    var w = u.wallet || {};
    ['balance', 'bonus', 'amountwon', 'kill', 'paid', 'totalplayed',
     'transaction', 'withdrawableamount', 'held'].forEach(function (k) {
      w[k] = num(w[k], 0);
    });
    var change = mutator(w) || {};
    w.withdrawableamount = Math.max(0, w.balance - w.held);
    u.wallet = w;
    var txId = uid('tx');
    var tx = { id: txId, user_id: userId, username: u.username,
      type: change.type || (meta && meta.type) || 'adjust',
      amount: change.amount || 0, balance_after: w.balance,
      note: change.note || (meta && meta.note) || '',
      reference: (meta && meta.reference) || '', created_at: iso() };
    return saveUser(u).then(function () {
      return dbPut('/transactions/' + txId, tx).then(function () {
        audit('wallet.' + tx.type, userId,
          tx.type + ' ' + tx.amount + ' ref=' + tx.reference + ' ' + tx.note);
        return { wallet: walletOf(u), tx: tx, before: before };
      });
    });
  });
}

/* ---------------- settings / seed ---------------- */
var DEFAULT_SETTINGS = {
  maintenance: false,
  maintenance_message: '',
  support_number: '',
  whatsapp_link: '',
  payment: { bkash: '', bkash_merchant: '', nagad: '', rocket: '' },
  addmoney: { min: 50, max: 25000, bkash_min: 50, bkash_max: 25000,
    nagad_min: 50, nagad_max: 25000, rocket_min: 50, rocket_max: 25000 },
  withdraw: { min: 100, max: 25000, daily_max_count: 3, daily_max_amount: 25000 },
  deposit_bonus: { tiers: [ { min_amount: 299, bonus: 50 },
    { min_amount: 499, bonus: 100 }, { min_amount: 999, bonus: 250 } ] },
  leaderboard: { total_prize: 2000,
    prizes: [500, 400, 300, 250, 150, 100, 90, 80, 70, 60] },
  app_update: { version: APP_VERSION, version_code: APP_CODE, latest_version: APP_VERSION,
    latest_code: APP_CODE, force_update: false, changelogs: 'Bug fixes and improvements.',
    link: '', date: '' },
  payment_images: { bkash_send_money_banner: '', bkash_payment_banner: '',
    nagad_banner: '', rocket_banner: '' },
  payment_instructions: {
    bkash_send_money_guide: 'bKash Send Money: send the amount to the bKash number shown, then submit the 10-character TrxID.',
    bkash_payment_guide: 'bKash Payment: pay to the merchant number shown, then submit the 10-character TrxID.',
    nagad_guide: 'Nagad Send Money: send the amount to the Nagad number shown, then submit the 8-character TrxID.',
    rocket_guide: 'Rocket Send Money: send the amount to the Rocket number shown, then submit the 10-digit TrxID.',
    /* v1.2: addmoney/roomid/matchjoin are ACTION_VIEW links opened by
     * WalletLandingView (see paymentinstruction.php); they MUST be present
     * ("" = no link) or the app aborts the whole payment-numbers load.
     * The guide slots above hold IMAGE URLs once an image is uploaded
     * (the seed text is never rendered by the app); do NOT delete them. */
    addmoney: '', roomid: '', matchjoin: '' },
  rules: [ { rule_text: 'Respect all players and play fair. Cheating or abusing the system leads to a ban.', rule_category: 'freefire' } ],
  developers: [ { name: 'KBD Esports', role: 'Development Team', info: '', link: '' } ],
  referral: { refermessage: 'Join KBD Esports, an eSports Platform. Join Daily Matches & Get Rewards.',
    bonus: 0, enabled: true }
};
function getSettings() {
  return dbGet('/settings').then(function (s) { return s || clone(DEFAULT_SETTINGS); });
}
function seedIfNeeded() {
  return dbGet('/settings').then(function (s) {
    if (s) { return; }
    return dbPut('/settings', clone(DEFAULT_SETTINGS)).then(function () {
      console.log('[seed] default settings written');
    });
  }).catch(function (e) { console.error('[seed] failed:', e.message); });
}
function seedMasterAdmin() {
  if (!MASTER_USER || !MASTER_PASS) {
    console.log('[admin] MASTER_ADMIN_USER/PASS not set — master admin NOT seeded');
    return Promise.resolve();
  }
  return dbGet('/admins_by_name/' + safeKey(MASTER_USER.toLowerCase())).then(function (idx) {
    if (idx && idx.uid) { return; }
    var id = uid('adm');
    var admin = { id: id, username: MASTER_USER, role: 'master',
      password_hash: hashPassword(MASTER_PASS),
      permissions: { users: true, wallet: true, deposits: true, withdrawals: true,
        matches: true, banners: true, notices: true, payments: true,
        admin_create: true, settings: true, logs: true },
      created_at: iso() };
    return dbPut('/admins/' + id, admin).then(function () {
      return dbPut('/admins_by_name/' + safeKey(MASTER_USER.toLowerCase()), { uid: id });
    }).then(function () { console.log('[admin] master admin seeded:', MASTER_USER); });
  }).catch(function (e) { console.error('[admin] seed failed:', e.message); });
}

/* ---------------- USER ENDPOINTS ---------------- */
var TRX = {
  bkash: /^[A-Za-z0-9]{10}$/,
  nagad: /^[A-Za-z0-9]{8}$/,
  rocket: /^[0-9]{10}$/
};
function normMethod(m) {
  m = String(m || '').toLowerCase().replace(/[^a-z]/g, '');
  if (m === 'bkashsendmoney' || m === 'bkashsend' || m === 'sendmoney') { return 'bkash'; }
  if (m === 'bkashpayment' || m === 'bkashmerchant' || m === 'payment') { return 'bkash'; }
  if (m === 'nagad') { return 'nagad'; }
  if (m === 'rocket') { return 'rocket'; }
  return m;
}
/* Match thumbnail code the app uses (from the app's packed-switch on the
 * gametype int -> card drawable): 0=BR Regular, 1=Lone Wolf 2v2,
 * 2=Clash Squad, 3=CS 2v2, 4=BR Solo/Survival, 5=Lone Wolf 1v1,
 * 6=Valorant. Derived from the matchtype string. */
function gametypeCode(m) {
  var mt = String(m.matchtype || m.type || '').toLowerCase();
  if (/lone\s*wolf/.test(mt) && /2v2|2\s*v\s*2/.test(mt)) { return 1; }
  if (/clash/.test(mt)) { return 2; }
  if (/cs\s*2v2|2v2/.test(mt)) { return 3; }
  if (/survival|solo/.test(mt)) { return 4; }
  if (/lone\s*wolf/.test(mt) && /1v1|1\s*v\s*1/.test(mt)) { return 5; }
  if (/valorant/.test(mt)) { return 6; }
  return 0;
}
/* v2.1.1 — match-time normalization.
 * The User app's countdown (w4/m.smali) parses `date + " " + time` with
 * SimpleDateFormat("yyyy-MM-dd hh:mm a", Locale.getDefault()) — a 12-hour
 * clock WITH an AM/PM marker. The Admin form stores free text ("9",
 * "9:00", "9.00", "18:30"), which throws ParseException and the list
 * shows "Invalid Time" (verified live + Java simulation: "2026-12-10 9"
 * and "2026-12-10 9:00" both fail; "2026-12-10 09:00 AM" parses to
 * 2026-12-10 09:00 Dhaka under en_US and bn_BD locales).
 * normTime12 accepts "9" / "9:00" / "9.00" / "18:30" / "09:00 AM" and
 * emits "hh:mm AM|PM" ("09:00 AM", "06:30 PM"). normTimeAndDate does the
 * same for "yyyy-MM-dd <time>". Unparseable input returns '' (callers
 * keep the raw value instead of blanking it). Applied on write
 * (createMatch + edit) AND on read (matchPublic), so old matches heal
 * without a data migration. */
function normTime12(t) {
  var s = String(t || '').trim();
  if (!s) { return ''; }
  var m = s.match(/^(\d{1,2}):(\d{2})\s*([AaPp])\.?[Mm]\.?$/);
  if (m) {
    var h = parseInt(m[1], 10), mi = parseInt(m[2], 10);
    if (h < 1 || h > 12 || mi > 59) { return ''; }
    return (h < 10 ? '0' + h : '' + h) + ':' + (mi < 10 ? '0' + mi : '' + mi) +
      ' ' + (m[3].toUpperCase() === 'A' ? 'AM' : 'PM');
  }
  m = s.match(/^(\d{1,2})(?:[:.](\d{2}))?$/);
  if (m) {
    var h24 = parseInt(m[1], 10), mi2 = m[2] ? parseInt(m[2], 10) : 0;
    if (h24 > 23 || mi2 > 59) { return ''; }
    var ap = h24 < 12 ? 'AM' : 'PM';
    var h12 = h24 % 12; if (h12 === 0) { h12 = 12; }
    return (h12 < 10 ? '0' + h12 : '' + h12) + ':' + (mi2 < 10 ? '0' + mi2 : '' + mi2) + ' ' + ap;
  }
  return '';
}
function normTimeAndDate(s) {
  var str = String(s || '').trim();
  if (!str) { return ''; }
  var m = str.match(/^(\d{4}-\d{2}-\d{2})[ T]+(.+)$/);
  if (m) {
    var t = normTime12(m[2]);
    if (t) { return m[1] + ' ' + t; }
  }
  return str;
}
function matchPublic(m, forAdmin, joinedByMe) {
  /* Q0 (the User app's match model, used by BOTH the match list and the
   * results list) REQUIRES these fields with these exact types — its
   * getInt/getString calls THROW if a field is missing or wrong-typed,
   * which breaks the whole list (proven by smali audit 2026-12-08):
   *   id:int, date:string, joined:int, gametype:int (thumbnail code above),
   *   isLive/isResult/isTournament/registration:int (0/1),
   *   limit_players:int, map:string, matchentryfee:int, matchtitle:string,
   *   matchtype:string, perkill:int, time:string, totalwinprize:STRING,
   *   version:string, whatsapplink:string, winprize:int, matchno:int.
   * The Admin APK reads id/gametype as STRINGS (optString) for its
   * edit/delete URLs and display, so forAdmin=true keeps those two as
   * strings. Everything else is type-tolerant (optInt/optString).
   * v2.2.3: "status" is the PER-USER join status the app reads into
   * Q0.x (optString("status", "Join in a match")) — the Room Details
   * button (w4/m.R) opens ONLY when Q0.x == "Already joined", and the
   * Join button shows "Joined" (disabled) on the same value. So when
   * the requesting user joined this match, status is "Already joined"
   * even though the match lifecycle (st) is still upcoming/live.
   * isLive/registration keep deriving from st, never from the
   * join status, or a joined match would read as "Registration Closed". */
  var matchnoInt = parseInt(String(m.matchno || ''), 10);
  if (isNaN(matchnoInt)) { matchnoInt = numId(m.id || m.matchno || ''); }
  var st = String(m.status || 'upcoming');
  return {
    id: forAdmin ? m.id : numId(m.id),
    matchno: forAdmin ? String(m.matchno || '') : matchnoInt,
    matchno_str: String(m.matchno || ''),
    matchtitle: m.matchtitle || m.title || '',
    title: m.matchtitle || m.title || '',
    gametype: forAdmin ? (m.gametype || '') : gametypeCode(m),
    game_type: m.gametype || '',
    matchtype: m.matchtype || '', type: m.matchtype || '',
    entryfee: num(m.entryfee, 0), matchentryfee: num(m.entryfee, 0),
    winprize: num(m.winprize, 0), totalwinprize: String(num(m.totalwinprize, m.winprize || 0)),
    perkill: num(m.perkill, 0), prize: num(m.winprize, 0),
    /* v2.1.1: normalize time fields on read — the app's countdown parses
     * `date + " " + time` with "yyyy-MM-dd hh:mm a", so stored "9" /
     * "9.00" must reach the app as "09:00 AM". Old rows heal here. */
    timeanddate: normTimeAndDate(m.timeanddate || '') || (m.timeanddate || ''),
    date: m.date || '', time: normTime12(m.time || '') || (m.time || ''),
    map: m.map || '', entrytype: m.entrytype || '',
    limit_players: int(m.limit_players, m.slots || 0), slots: int(m.slots, m.limit_players || 0),
    joined: int(m.joined, 0), status: joinedByMe ? 'Already joined' : st,
    isLive: st === 'live' ? 1 : 0,
    isResult: m.results_submitted ? 1 : 0,
    isTournament: 0,
    registration: (st === 'upcoming' || st === 'live') ? 1 : 0,
    version: '3.0', whatsapplink: '',
    image: m.image || '',
    prizes: m.prizes || [], roomid: m.room_id || '', room_id: m.room_id || '',
    password: m.room_password || '',
    playervisibility: 'on', matchjoin: m.matchjoin || '',
    created_at: m.created_at || ''
  };
}
function getMatchesList(query) {
  return dbList('/matches').then(function (all) {
    var list = all.filter(function (m) { return m.status !== 'deleted'; });
    if (query.gametype) {
      /* v2.1: the gametype filter must accept ALL THREE forms the callers
       * use, or matches vanish from the User app list while the home
       * count still shows them (proven live 2026-12-09: "Duo tournament
       * 1", stored gametype "Free Fire", counted as freefire:1 but
       * ?gametype=0 returned empty):
       *   (1) integer thumbnail code 0-6 (User app Play tab sends these;
       *       gametypeCode() derives the code from matchtype);
       *   (2) normalized category name (freefire/freefirecs/pubg/pubgtdm/
       *       efootball/tournament) — same normalization as the count
       *       endpoint (lowercase, spaces removed);
       *   (3) exact stored-string match ("Free Fire") — backward compat
       *       for callers that already send the stored value. */
      var q = String(query.gametype);
      var qNorm = q.toLowerCase().replace(/\s+/g, '');
      var qIsInt = /^\d+$/.test(q);
      var qInt = qIsInt ? parseInt(q, 10) : -1;
      list = list.filter(function (m) {
        if (String(m.gametype) === q) { return true; }
        if (qIsInt && gametypeCode(m) === qInt) { return true; }
        return String(m.gametype || '').toLowerCase().replace(/\s+/g, '') === qNorm;
      });
    }
    if (query.status) {
      list = list.filter(function (m) { return String(m.status) === String(query.status); });
    }
    list.sort(function (a, b) { return String(a.timeanddate || '').localeCompare(String(b.timeanddate || '')); });
    return list;
  });
}

/* v2.2.3: optional per-user auth for the match list. The Room Details
 * button (w4/m.R) opens ONLY when Q0.x == "Already joined", and Q0.x is
 * parsed from the match JSON "status" field — so the list must return
 * "Already joined" for matches THIS user joined. Reads the Bearer
 * token when the app sends one; never fails the request: no/invalid/
 * expired token, or any DB error, resolves null (plain lifecycle
 * status, exactly like before). */
function joinedMatchIdsFor(req) {
  var h = (req && req.headers && req.headers['authorization']) || '';
  var m = /^Bearer\s+(.+)$/.exec(h);
  var tok = m ? m[1] : null;
  if (!tok) { return Promise.resolve(null); }
  return dbGet('/sessions/' + safeKey(tok)).then(function (s) {
    if (!s || s.type !== 'access' || !s.user_id) { return null; }
    if (s.expires_at && s.expires_at < nowMs()) { return null; }
    return dbList('/participations').then(function (all) {
      var ids = {};
      (all || []).forEach(function (p) { if (p.user_id === s.user_id) { ids[p.match_id] = true; } });
      return ids;
    });
  }).catch(function () { return null; });
}

var userHandlers = {
  /* POST /auth_login.php — HMAC signed. Body: username, password, device_id, user_agent */
  'POST /auth_login.php': function (req, res, body, raw) {
    var v = verifyHmac(req, '/auth_login.php', raw);
    if (!v.ok) { return errJson(res, 401, 'Invalid signature', { error_code: 'INVALID_SIGNATURE' }); }
    var username = String(body.username || '').trim();
    var password = String(body.password || '');
    if (!username || !password) { return errJson(res, 400, 'Username and password are required'); }
    return findUserByName(username).then(function (u) {
      if (!u || !checkPassword(password, u.password_hash)) {
        return errJson(res, 401, 'Invalid username or password');
      }
      if (u.status === 'banned') { return errJson(res, 403, 'Your account has been banned.'); }
      if (u.status === 'suspended') { return errJson(res, 403, 'Your account is suspended.'); }
      if (u.status === 'deleted') { return errJson(res, 403, 'Your account has been deleted.'); }
      u.last_login_time = iso();
      return saveUser(u).then(function () {
        return issueTokens(u, body.device_id, v.app).then(function (t) {
          audit('auth.login', u.id, 'login device=' + (body.device_id || ''));
          ok(res, { access_token: t.access_token, refresh_token: t.refresh_token,
            device_id: body.device_id || '', token: t.access_token,
            username: u.username, user: publicUser(u), message: 'Login Successful' });
        });
      });
    });
  },

  /* POST /auth_refresh.php — HMAC signed. Body: refresh_token, device_id */
  'POST /auth_refresh.php': function (req, res, body, raw) {
    var v = verifyHmac(req, '/auth_refresh.php', raw);
    if (!v.ok) { return errJson(res, 401, 'Invalid signature', { error_code: 'INVALID_SIGNATURE' }); }
    var rt = String(body.refresh_token || '');
    if (!rt) { return errJson(res, 400, 'refresh_token is required'); }
    return dbGet('/sessions/' + safeKey(rt)).then(function (s) {
      if (!s || s.type !== 'refresh' || !s.user_id) {
        return errJson(res, 401, 'Failed to refresh session. Please login again.');
      }
      if (s.expires_at && s.expires_at < nowMs()) {
        return errJson(res, 401, 'Session Expired');
      }
      return findUserById(s.user_id).then(function (u) {
        if (!u) { return errJson(res, 401, 'Failed to refresh session. Please login again.'); }
        if (u.status === 'banned') { return errJson(res, 403, 'Your account has been banned.'); }
        if (u.status === 'deleted') { return errJson(res, 403, 'Your account has been deleted.'); }
        return dbDelete('/sessions/' + safeKey(rt)).then(function () {
          return issueTokens(u, body.device_id || s.device_id, v.app).then(function (t) {
            ok(res, { access_token: t.access_token, refresh_token: t.refresh_token,
              device_id: body.device_id || s.device_id || '', token: t.access_token,
              username: u.username, message: 'Session refreshed successfully' });
          });
        });
      });
    });
  },

  /* POST /validate_token.php — the v3.0 app sends {token, api_key} in the
   * JSON BODY (no Bearer header). authUser() alone always 401'd here, and
   * the app's error listener T0() logs the user out on any failure — the
   * "back to login" bug. Accept the token from Bearer OR body. */
  'POST /validate_token.php': function (req, res, body) {
    return authUserFlexible(req, body).then(function (u) {
      if (!u) { return errJson(res, 401, 'Invalid token', { valid: false }); }
      ok(res, { valid: true, user: publicUser(u) });
    });
  },
  'GET /validate_token.php': function (req, res, body) {
    return authUserFlexible(req, body).then(function (u) {
      if (!u) { return errJson(res, 401, 'Invalid token', { valid: false }); }
      ok(res, { valid: true, user: publicUser(u) });
    });
  },

  /* POST /register.php — Body: username, email, password, mobile_number/phone, device_id, referer_id.
   * NOTE: the real app sends this as application/x-www-form-urlencoded with
   * fields username, password, email, phone, deviceid, referedperson (optional),
   * referstatus. Accept all spellings. */
  'POST /register.php': function (req, res, body) {
    var username = String(body.username || '').trim();
    var email = String(body.email || '').trim();
    var password = String(body.password || '');
    var phone = String(body.mobile_number || body.phone || body.mobilenumber || '').trim();
    var deviceId = String(body.device_id || body.deviceid || '').trim();
    if (!username) { return errJson(res, 400, 'Username is required'); }
    if (!email) { return errJson(res, 400, 'Email is required'); }
    if (!password || password.length < 6) { return errJson(res, 400, 'Password must be at least 6 characters long'); }
    if (!phone) { return errJson(res, 400, 'Mobile Number is Required'); }
    if (!/^[A-Za-z0-9_]{3,30}$/.test(username)) { return errJson(res, 400, 'Username must be 3-30 letters, digits or underscore'); }
    return findUserByName(username).then(function (ex) {
      if (ex) { return errJson(res, 409, 'Username already taken'); }
      return findUserByEmail(email).then(function (ex2) {
        if (ex2) { return errJson(res, 409, 'Email already registered'); }
        var id = uid('u');
        var refCode = String(username).toUpperCase().replace(/[^A-Z0-9]/g, '') + '-' +
          crypto.randomBytes(3).toString('hex').toUpperCase();
        var u = { id: id, username: username, email: email, phone: phone,
          password_hash: hashPassword(password), status: 'active',
          referral_code: refCode,
          referer_id: int(body.referer_id || body.referral_code ? 0 : 0, 0),
          referred_by: String(body.referred_by || body.referral_code || body.referedperson || body.refered_person || '') || null,
          wallet: { balance: 0, bonus: 0, amountwon: 0, kill: 0, paid: 0,
            totalplayed: 0, transaction: 0, withdrawableamount: 0, held: 0 },
          created_at: iso(), last_login_time: iso() };
        return dbPut('/users/' + id, u).then(function () {
          return Promise.all([
            dbPut('/users_by_name/' + safeKey(username.toLowerCase()), { uid: id }),
            dbPut('/users_by_email/' + safeKey(email.toLowerCase()), { uid: id })
          ]);
        }).then(function () {
          return issueTokens(u, deviceId).then(function (t) {
            audit('auth.register', id, 'registered username=' + username);
            ok(res, { access_token: t.access_token, refresh_token: t.refresh_token,
              device_id: deviceId, token: t.access_token,
              username: username, user: publicUser(u),
              message: 'Registration Successful! Logging in...' });
          });
        });
      });
    });
  },

  /* POST /password_reset_secure.php — HMAC signed when the app sends it.
   * Steps (body.action): send_otp {email} -> verify_otp {email, otp} ->
   * reset_password. send_otp emails the code via EmailUX (see
   * sendOtpEmail); if the email fails, it answers 502 and never claims
   * success. The OTP is returned in the response only when KBD_DEV_OTP=1
   * (testing only).
   * APP CONTRACT (ForgetPassword.smali, verified 2026-12-09): the verify
   * handler Q0 does getInt("user_id") + getString("username") on success
   * — BOTH are required, else it throws and the screen silently stays on
   * the OTP step (the 08:06 video). The reset call X0 sends ONLY
   * {user_id:int, new_password} — no email, no otp — so reset accepts
   * that shape too and requires the OTP row to have been verified. */
  'POST /password_reset_secure.php': function (req, res, body, raw) {
    if (req.headers['x-signature']) {
      var v = verifyHmac(req, '/password_reset_secure.php', raw);
      if (!v.ok) { return errJson(res, 401, 'Invalid signature', { error_code: 'INVALID_SIGNATURE' }); }
    }
    var action = String(body.action || (body.user_id != null && body.new_password
      ? 'reset_password'
      : (body.otp ? (body.new_password ? 'reset_password' : 'verify_otp') : 'send_otp')));
    /* App reset call: {user_id:int, new_password} only. Resolve the int
     * (numId of the string uid, same scan authUserFlexible uses) and
     * require the OTP row to have been verified by verify_otp. */
    if (action === 'reset_password' && body.user_id != null && !body.email && !body.otp) {
      var nid = parseInt(body.user_id, 10);
      if (isNaN(nid)) { return errJson(res, 400, 'Invalid user'); }
      return dbList('/users').then(function (all) {
        var u = null;
        for (var i = 0; i < all.length; i++) { if (numId(all[i].id) === nid) { u = all[i]; break; } }
        if (!u) { return errJson(res, 404, 'User not found'); }
        var key = '/reset_otps/' + safeKey(u.id);
        return dbGet(key).then(function (rec) {
          if (!rec || !rec.otp || rec.expires_at < nowMs() || !rec.verified) {
            return errJson(res, 400, 'Session expired. Please verify OTP again',
              { error_code: 'SESSION_EXPIRED' });
          }
          var np = String(body.new_password || body.password || '');
          if (np.length < 6) {
            return errJson(res, 400, 'Password must be at least 6 characters long',
              { error_code: 'PASSWORD_MIN_LENGTH' });
          }
          u.password_hash = hashPassword(np);
          return saveUser(u).then(function () {
            return dbDelete(key).then(function () {
              audit('auth.password_reset', u.id, 'password reset via OTP');
              ok(res, { message: 'Password updated successfully' });
            });
          });
        });
      });
    }
    var email = String(body.email || body.username || '').trim();
    if (!email) { return errJson(res, 400, 'Email is required'); }
    var lookup = body.username && !body.email ? findUserByName(email) : findUserByEmail(email);
    return lookup.then(function (u) {
      if (!u) { return errJson(res, 404, 'Email not registered. Please sign up first.'); }
      var key = '/reset_otps/' + safeKey(u.id);
      if (action === 'send_otp') {
        var otp = String(Math.floor(100000 + Math.random() * 900000));
        return dbPut(key, { otp: otp, expires_at: nowMs() + 10 * 60 * 1000,
          created_at: iso() }).then(function () {
          return sendOtpEmail(u.email, otp).then(function () {
            var out = { message: 'OTP Sent! Check Your Email', otp_sent_time: nowMs() };
            if (DEV_OTP) { out.otp = otp; }
            ok(res, out);
          }, function (e) {
            /* Never claim success when the email did not go out, and never
             * leak the OTP in the error. Drop the stored code so a retry
             * mints a fresh one — and wait for the delete to land before
             * answering, so the drop is guaranteed, not a race (the
             * no-key path rejects synchronously, before any network
             * round-trip that would otherwise hide the delay). */
            return dbDelete(key).catch(function () {}).then(function () {
              var code = (e && e.code === 'EMAIL_NOT_CONFIGURED')
                ? 'EMAIL_NOT_CONFIGURED' : 'EMAIL_SEND_FAILED';
              errJson(res, 502, 'Could not send OTP email. Please try again later.',
                { error_code: code });
            });
          });
        });
      }
      return dbGet(key).then(function (rec) {
        if (!rec || !rec.otp || rec.expires_at < nowMs()) {
          return errJson(res, 400, 'Session expired. Please verify OTP again',
            { error_code: 'SESSION_EXPIRED' });
        }
        if (String(body.otp || '') !== String(rec.otp)) {
          return errJson(res, 400, 'Invalid OTP');
        }
        if (action === 'verify_otp') {
          /* Q0 requires user_id (int) + username (string) on success.
           * Mark the row verified so the app's user_id-only reset call
           * (X0) can proceed. */
          rec.verified = true; rec.verified_at = nowMs();
          return dbPut(key, rec).then(function () {
            ok(res, { message: 'OTP verified', user_id: numId(u.id), username: u.username });
          });
        }
        var np = String(body.new_password || body.password || '');
        if (np.length < 6) {
          return errJson(res, 400, 'Password must be at least 6 characters long',
            { error_code: 'PASSWORD_MIN_LENGTH' });
        }
        u.password_hash = hashPassword(np);
        return saveUser(u).then(function () {
          return dbDelete(key).then(function () {
            audit('auth.password_reset', u.id, 'password reset via OTP');
            ok(res, { message: 'Password updated successfully' });
          });
        });
      });
    });
  },

  /* GET/POST /me.php — Bearer */
  'GET /me.php': function (req, res) {
    return requireAuth(req, res).then(function (u) {
      if (!u) { return; }
      ok(res, { user: publicUser(u), wallet: walletOf(u) });
    });
  },
  'POST /me.php': function (req, res) {
    return requireAuth(req, res).then(function (u) {
      if (!u) { return; }
      ok(res, { user: publicUser(u), wallet: walletOf(u) });
    });
  },

  /* POST /fetch_user_update.php — Bearer. Body: username/email/phone and/or
   * current_password + new_password. Response: {success, user} */
  'POST /fetch_user_update.php': function (req, res, body) {
    return requireAuth(req, res).then(function (u) {
      if (!u) { return; }
      if (body.new_password) {
        if (!body.current_password || !checkPassword(String(body.current_password), u.password_hash)) {
          return errJson(res, 400, 'Current password is incorrect');
        }
        if (String(body.new_password).length < 6) {
          return errJson(res, 400, 'Password must be at least 6 characters long');
        }
        u.password_hash = hashPassword(String(body.new_password));
      }
      if (body.email && String(body.email) !== u.email) {
        u.email = String(body.email).trim();
      }
      if (body.phone || body.mobile_number) {
        u.phone = String(body.phone || body.mobile_number).trim();
      }
      // username change is not allowed (it is the login identity + index key)
      return saveUser(u).then(function () {
        audit('user.profile_update', u.id, 'profile updated');
        ok(res, { user: publicUser(u), message: 'Profile updated successfully' });
      });
    });
  },
  'GET /fetch_user_update.php': function (req, res) {
    return requireAuth(req, res).then(function (u) {
      if (!u) { return; }
      ok(res, { user: publicUser(u) });
    });
  },

  /* POST /check_ban.php — Body: device_id / android_id. HMAC signed by Splash. */
  'POST /check_ban.php': function (req, res, body) {
    var deviceId = String(body.device_id || body.android_id || body.deviceid || '');
    return dbGet('/banned_devices/' + safeKey(deviceId)).then(function (rec) {
      if (rec) {
        return ok(res, { banned: true, ban: true,
          message: 'Your device is banned from using this app.' });
      }
      ok(res, { banned: false, ban: false, message: 'Device verified' });
    });
  },
  'GET /check_ban.php': function (req, res, query) {
    var deviceId = String(query.device_id || query.android_id || '');
    return dbGet('/banned_devices/' + safeKey(deviceId)).then(function (rec) {
      if (rec) {
        return ok(res, { banned: true, ban: true,
          message: 'Your device is banned from using this app.' });
      }
      ok(res, { banned: false, ban: false, message: 'Device verified' });
    });
  },

  /* GET/POST /check_user_status.php — the v3.0 app sends {user_id} (numeric)
   * in the JSON BODY (no Bearer header). Accept Bearer OR body token OR
   * numeric user_id. A 401 here is ignored by the app (J0 is a no-op), but
   * returning the real status is correct. */
  'GET /check_user_status.php': function (req, res, body) {
    return authUserFlexible(req, body).then(function (u) {
      if (!u) { return errJson(res, 401, 'Unauthorized'); }
      ok(res, { status: u.status || 'active', banned: u.status === 'banned',
        suspended: u.status === 'suspended', active: u.status === 'active' });
    });
  },
  'POST /check_user_status.php': function (req, res, body) {
    return authUserFlexible(req, body).then(function (u) {
      if (!u) { return errJson(res, 401, 'Unauthorized'); }
      ok(res, { status: u.status || 'active', banned: u.status === 'banned',
        suspended: u.status === 'suspended', active: u.status === 'active' });
    });
  },

  /* GET /get_matches.php?gametype=&page=&limit= */
  'GET /get_matches.php': function (req, res, body, raw, query) {
    var page = Math.max(1, int(query.page, 1));
    var limit = Math.max(1, Math.min(100, int(query.limit, 20)));
    return joinedMatchIdsFor(req).then(function (joined) {
      return getMatchesList(query).then(function (list) {
        var slice = list.slice((page - 1) * limit, page * limit);
        ok(res, { matches: slice.map(function (m) { return matchPublic(m, false, !!(joined && joined[m.id])); }), total: list.length,
          page: page, limit: limit });
      });
    });
  },
  'POST /get_matches.php': function (req, res, body) {
    var page = Math.max(1, int(body.page, 1));
    var limit = Math.max(1, Math.min(100, int(body.limit, 20)));
    return joinedMatchIdsFor(req).then(function (joined) {
      return getMatchesList(body).then(function (list) {
        var slice = list.slice((page - 1) * limit, page * limit);
        ok(res, { matches: slice.map(function (m) { return matchPublic(m, false, !!(joined && joined[m.id])); }), total: list.length,
          page: page, limit: limit });
      });
    });
  },

  /* GET /get_live_matches.php */
  'GET /get_live_matches.php': function (req, res) {
    return joinedMatchIdsFor(req).then(function (joined) {
      return getMatchesList({ status: 'live' }).then(function (list) {
        ok(res, { matches: list.map(function (m) { return matchPublic(m, false, !!(joined && joined[m.id])); }), total: list.length });
      });
    });
  },

  /* GET /get_my_matches.php — Bearer. Paged (2026-12-09): the app's My
   * Matches fragment scroll-loads ?page=1,2,3…&limit=10 and APPENDS every
   * returned row to its list without clearing (x4/c.q). This endpoint
   * used to ignore page/limit and return ALL matches on every page, so
   * each scroll appended the same match again — one joined match showed
   * 7-9 times (proven live 2026-12-09 14:23, Solo 933269). Now it slices
   * like /get_matches.php: page 2+ returns [] once the data runs out,
   * so the app appends nothing. No APK change needed. */
  'GET /get_my_matches.php': function (req, res, body, raw, query) {
    var page = Math.max(1, int((query || {}).page, 1));
    var limit = Math.max(1, Math.min(100, int((query || {}).limit, 10)));
    return requireAuth(req, res).then(function (u) {
      if (!u) { return; }
      return dbList('/participations').then(function (all) {
        var mine = all.filter(function (p) { return p.user_id === u.id; });
        var ids = {};
        mine.forEach(function (p) { ids[p.match_id] = p; });
        return dbList('/matches').then(function (ms) {
          return dbList('/results').then(function (rs) {
            /* Prize won by this user per matchno, from published results. */
            var wonByMatch = {};
            rs.forEach(function (r) {
              (r.winners || []).forEach(function (w) {
                if ((w.username || w.player_name || '') === u.username) {
                  wonByMatch[String(r.matchno)] = num(w.prize || w.amount || 0, 0);
                }
              });
            });
            var out = ms.filter(function (m) { return ids[m.id]; }).map(function (m) {
              var p = ids[m.id];
              var mp = matchPublic(m, false, true);
              mp.joined_at = p.created_at; mp.player_names = p.player_names || [];
              /* My Matches model (y4/w.a) REQUIRES join_time (string),
               * amount_paid (int) and wonamount (int) via THROWING getters —
               * when any is missing the parser returns null, the fragment
               * adds null to the list, and the adapter NPE-crashes the app
               * on bind (proven by smali audit 2026-12-09). These three
               * fields must always be present with the exact types. */
              mp.join_time = fmtJoinTime(p.join_time || p.created_at || '');
              mp.amount_paid = num(p.entry_fee, num(m.entryfee, 0));
              mp.wonamount = num(wonByMatch[String(m.matchno)], 0);
              return mp;
            });
            var slice = out.slice((page - 1) * limit, page * limit);
            ok(res, { matches: slice, total: out.length, page: page, limit: limit });
          });
        });
      });
    });
  },

  /* GET /get_single_match.php?matchno=&gametype= */
  'GET /get_single_match.php': function (req, res, body, raw, query) {
    var matchno = String(query.matchno || query.matchnumber || '');
    return dbList('/matches').then(function (all) {
      var m = null;
      all.forEach(function (x) {
        if (String(x.matchno) === matchno || x.id === matchno) { m = x; }
      });
      if (!m) { return errJson(res, 404, 'Match not found'); }
      return joinedMatchIdsFor(req).then(function (joined) {
        var mp = matchPublic(m, false, !!(joined && joined[m.id]));
        ok(res, { match: mp, data: mp });
      });
    });
  },

  /* GET/POST /get_participants.php — Body/query: matchno */
  'GET /get_participants.php': function (req, res, body, raw, query) {
    var matchno = String(query.matchno || '');
    return participantsFor(matchno, res);
  },
  'POST /get_participants.php': function (req, res, body) {
    var matchno = String(body.matchno || '');
    return participantsFor(matchno, res);
  },

  /* POST /new_match_join.php — Bearer. Body: matchno, player_names (array or string) */
  'POST /new_match_join.php': function (req, res, body) {
    return requireAuth(req, res).then(function (u) {
      if (!u) { return; }
      var matchno = String(body.matchno || body.matchnumber || '');
      var names = body.player_names || body.player_name || [u.username];
      if (typeof names === 'string') { names = names.split(',').map(function (s) { return s.trim(); }).filter(Boolean); }
      if (!Array.isArray(names) || !names.length) { names = [u.username]; }
      return dbList('/matches').then(function (all) {
        var m = null;
        all.forEach(function (x) { if (String(x.matchno) === matchno || x.id === matchno) { m = x; } });
        if (!m) { return errJson(res, 404, 'Match not found'); }
        if (m.status === 'completed' || m.status === 'cancelled') {
          return errJson(res, 400, 'This match is no longer open for joining');
        }
        var fee = num(m.entryfee, 0);
        var slots = int(m.slots, m.limit_players || 0);
        if (slots > 0 && int(m.joined, 0) >= slots) {
          /* v2.1.1: error field MUST be the code string — JoinActivity's
           * error handler switches on it (ALREADY_JOINED / MATCH_FULL /
           * INSUFFICIENT_BALANCE / WALLET_ERROR) and shows `message`.
           * A human sentence here made the app fall through to the
           * generic "Unknown error occurred" toast. */
          return errJson(res, 400, 'MATCH_FULL',
            { error_code: 'MATCH_FULL', message: 'Match is full' });
        }
        return dbList('/participations').then(function (parts) {
          var dup = parts.some(function (p) { return p.user_id === u.id && p.match_id === m.id; });
          if (dup) {
            /* Idempotent join (2026-12-09): the app's Volley client uses the
             * DEFAULT retry (2500 ms, 1 retry) and the user double-taps
             * Confirm — with Render cold start + slow networks the first
             * response routinely arrives late, so the retry/2nd tap lands
             * AFTER the first request already joined + charged. Returning
             * 400 ALREADY_JOINED made the app show "Already Joined!" instead
             * of the success screen (proven live 12:59, match 933269: fee
             * charged once, participation once, yet the toast was the error).
             * A repeat join now returns the SAME 200 success shape, so the
             * app opens ConfirmedBookingDisplay. No 2nd charge, no 2nd row. */
            return ok(res, { message: 'Successfully Joined', matchno: m.matchno,
              match: matchPublic(m), already_joined: true });
          }
          if (fee > 0 && num((u.wallet || {}).balance, 0) < fee) {
            return errJson(res, 400, 'INSUFFICIENT_BALANCE',
              { error_code: 'INSUFFICIENT_BALANCE', message: 'Insufficient wallet balance to join this match' });
          }
          var apply = fee > 0
            ? applyWallet(u.id, function (w) { w.balance -= fee; w.totalplayed += 1; return { type: 'match_join', amount: -fee, note: 'Joined match ' + m.matchno }; }, { type: 'match_join', reference: m.matchno })
            : Promise.resolve(null);
          return apply.then(function () {
            var pid = uid('part');
            var part = { id: pid, match_id: m.id, matchno: m.matchno, user_id: u.id,
              username: u.username, player_names: names,
              entry_fee: fee, join_time: iso(), created_at: iso() };
            return dbPut('/participations/' + pid, part).then(function () {
              m.joined = int(m.joined, 0) + 1;
              return dbPatch('/matches/' + m.id, { joined: m.joined }).then(function () {
                audit('match.join', u.id, 'joined ' + m.matchno + ' fee=' + fee);
                ok(res, { message: 'Successfully Joined', matchno: m.matchno,
                  match: matchPublic(m) });
              });
            });
          });
        });
      });
    });
  },

  /* GET /get_room_details.php?matchno= — Bearer, only for joined users */
  'GET /get_room_details.php': function (req, res, body, raw, query) {
    return requireAuth(req, res).then(function (u) {
      if (!u) { return; }
      var matchno = String(query.matchno || '');
      return dbList('/matches').then(function (all) {
        var m = null;
        all.forEach(function (x) { if (String(x.matchno) === matchno || x.id === matchno) { m = x; } });
        if (!m) { return errJson(res, 404, 'Match not found'); }
        return dbList('/participations').then(function (parts) {
          var joined = parts.some(function (p) { return p.user_id === u.id && p.match_id === m.id; });
          if (!joined) { return errJson(res, 403, 'You have not joined this match'); }
          if (!m.room_id) { return errJson(res, 404, 'Room details not released yet'); }
          /* v1.3 (G2): honour the release time the admin set. The room is
           * hidden until room_released_at (ISO) is reached. An unparseable
           * value releases immediately (fail open — never breaks old rooms). */
          if (m.room_released_at) {
            var rel = Date.parse(String(m.room_released_at));
            if (!isNaN(rel) && rel > Date.now()) {
              return errJson(res, 404, 'Room details not released yet');
            }
          }
          ok(res, { roomid: m.room_id, room_id: m.room_id,
            room_password: m.room_password || '', roompassword: m.room_password || '',
            matchno: m.matchno, matchtitle: m.matchtitle || '', matchjoin: m.matchjoin || '' });
        });
      });
    });
  },

  /* GET /show_result.php?matchno= */
  'GET /show_result.php': function (req, res, body, raw, query) {
    var matchno = String(query.matchno || '');
    return resultsFor(matchno, res);
  },
  /* GET/POST /get_results.php
   * Two modes (both used by the User app):
   *  - WITH matchno: single match's result (SeeResultView) -> resultsFor.
   *  - WITHOUT matchno: the Results LIST tab (x4/s) calls
   *    /get_results.php?gametype=&page=&limit= and expects
   *    {matches:[...]} where each item is a Q0 match object (matchPublic)
   *    for matches with published results. A 400 here made the app show
   *    "Error loading results" (seen on device 2026-12-08). */
  'GET /get_results.php': function (req, res, body, raw, query) {
    var mno = String(query.matchno || '');
    if (mno) { return resultsFor(mno, res); }
    var page = Math.max(1, int(query.page, 1));
    var limit = Math.max(1, Math.min(100, int(query.limit, 20)));
    return getMatchesList(query).then(function (list) {
      var done = list.filter(function (m) { return m.results_submitted; });
      var slice = done.slice((page - 1) * limit, page * limit);
      ok(res, { matches: slice.map(function (m) { return matchPublic(m); }),
        total: done.length, page: page, limit: limit });
    });
  },
  'POST /get_results.php': function (req, res, body) {
    var mno = String(body.matchno || '');
    if (mno) { return resultsFor(mno, res); }
    var page = Math.max(1, int(body.page, 1));
    var limit = Math.max(1, Math.min(100, int(body.limit, 20)));
    return getMatchesList(body).then(function (list) {
      var done = list.filter(function (m) { return m.results_submitted; });
      var slice = done.slice((page - 1) * limit, page * limit);
      ok(res, { matches: slice.map(function (m) { return matchPublic(m); }),
        total: done.length, page: page, limit: limit });
    });
  },

  /* GET /get_total_match_count.php
   * The User app (BOTH apps — same x4/l code) reads ONLY:
   *   response.has("status") -> response.getJSONObject("matches") ->
   *   for each key in {freefire, freefirecs, pubg, pubgtdm, efootball,
   *   tournament}: matches.getInt(key) -> "<N> matches found".
   * A response WITHOUT top-level "status" falls into the fallback branch
   * and shows "Match count unavailable" (seen on device 2026-12-08). The
   * flat total fields are kept for the Admin/other readers. Gametype is
   * normalised (lowercase, spaces removed) so "Free Fire" counts as
   * freefire. */
  'GET /get_total_match_count.php': function (req, res) {
    return dbList('/matches').then(function (all) {
      /* Deleted matches (status 'deleted') must NOT be counted: the match
       * list (getMatchesList) excludes them, so counting them here made
       * the home show "N matches found" for matches that do not exist
       * (4 deleted test matches showed as "BR MATCH 4 matches found"
       * on device 2026-12-08 while the list was empty). */
      var live = all.filter(function (m) { return m.status !== 'deleted'; });
      var liveCount = live.filter(function (m) { return m.status === 'live'; }).length;
      function count(gt) {
        return live.filter(function (m) {
          return String(m.gametype || '').toLowerCase().replace(/\s+/g, '') === gt;
        }).length;
      }
      ok(res, { status: 'success',
        matches: { freefire: count('freefire'), freefirecs: count('freefirecs'),
          pubg: count('pubg'), pubgtdm: count('pubgtdm'),
          efootball: count('efootball'), tournament: count('tournament') },
        total_match_count: live.length, total: live.length, live: liveCount });
    });
  },

  /* GET /get_winners_history.php?month= (YYYY-MM)
   * Merges match-result winners (/results) AND monthly leaderboard prize
   * winners (/leaderboard_history), so the Winners History tab shows both. */
  'GET /get_winners_history.php': function (req, res, body, raw, query) {
    return Promise.all([dbList('/results'), dbList('/leaderboard_history')]).then(function (r) {
      var all = r[0];
      var list = all;
      if (query.month) {
        list = list.filter(function (x) { return String(x.month || '').indexOf(String(query.month)) === 0; });
      }
      var winners = [];
      list.forEach(function (x) {
        (x.winners || []).forEach(function (w) {
          winners.push({ matchno: x.matchno || '', matchtitle: x.matchtitle || 'Leaderboard',
            username: w.username || w.player_name || '', player_name: w.username || w.player_name || '',
            rank: w.rank || 0, prize: w.prize || w.amount || 0,
            amount_won: w.prize || w.amount || 0, month: x.month || '', date: x.created_at || '' });
        });
      });
      var hist = r[1];
      if (query.month) {
        hist = hist.filter(function (h) { return String(h.month || '').indexOf(String(query.month)) === 0; });
      }
      hist.forEach(function (h) {
        (h.winners || []).forEach(function (w) {
          winners.push({ matchno: '', matchtitle: 'Leaderboard ' + (h.month || ''),
            username: w.username || w.player_name || '', player_name: w.username || w.player_name || '',
            rank: w.rank || 0, prize: w.prize || w.amount || 0,
            amount_won: w.prize || w.amount || 0, month: h.month || '', date: h.archived_at || h.distributed_at || '' });
        });
      });
      ok(res, { winners: winners, history: winners, total: winners.length });
    });
  },

  /* GET /get_alltime_leaderboard.php — v1.2: pass req so a Bearer token
   * returns the real `me` object (see leaderboard()). */
  'GET /get_alltime_leaderboard.php': function (req, res) {
    return leaderboard('alltime', res, req);
  },
  /* GET /get_monthly_leaderboard.php */
  'GET /get_monthly_leaderboard.php': function (req, res) {
    return leaderboard('monthly', res, req);
  },

  /* GET/POST /get_wallet_balance.php — Bearer.
   * The User app does getString("data") then StringEncryptionUtil.decrypt
   * then new JSONObject: `data` MUST be a JSON STRING (not an object),
   * and user_id must be numeric (getInt). The two apps decrypt differently:
   * .managed decrypt() is a literal no-op (plain JSON works), but the v3.0
   * app's decrypt() is a real AES-128-ECB decrypt that returns NULL on any
   * failure — a plain JSON string makes it throw a NullPointerException in
   * new JSONObject(null) ("Error parsing wallet data" + crash). So the
   * format is chosen per session app via walletDataFor (v3.0 gets
   * Base64(AES(JSON)), .managed gets plain JSON). */
  'GET /get_wallet_balance.php': function (req, res) {
    return requireAuth(req, res).then(function (u) {
      if (!u) { return; }
      ok(res, { data: walletDataFor(u, u._app) });
    });
  },
  'POST /get_wallet_balance.php': function (req, res) {
    return requireAuth(req, res).then(function (u) {
      if (!u) { return; }
      ok(res, { data: walletDataFor(u, u._app) });
    });
  },

  /* GET /get_add_money_limits.php */
  'GET /get_add_money_limits.php': function (req, res) {
    return getSettings().then(function (s) {
      var l = s.addmoney || { min: 50, max: 25000 };
      ok(res, { min: num(l.min, 50), max: num(l.max, 25000), data: l });
    });
  },

  /* POST /addmoneyauto_v3.php — Bearer. Body: amount, method/input_method, txnid.
   * Manual deposit: validates TrxID + limits, stores PENDING. No auto-verify. */
  'POST /addmoneyauto_v3.php': function (req, res, body) {
    return requireAuth(req, res).then(function (u) {
      if (!u) { return; }
      return depositRequest(req, res, u, body);
    });
  },

  /* POST /notify_deposit.php — Bearer. Body: txnid, amount, method.
   * (Re)submits a deposit the user already paid; same validation, idempotent by TrxID. */
  'POST /notify_deposit.php': function (req, res, body) {
    return requireAuth(req, res).then(function (u) {
      if (!u) { return; }
      return depositRequest(req, res, u, body);
    });
  },

  /* POST /nexus/webhook — server-to-server push from Nexus Gateway
   * (v4.0.3). No user auth: authenticated by the shared webhook
   * secret when set (see nexusWebhookHandler) and always re-verified
   * against Nexus with the API key before any wallet action. */
  'POST /nexus/webhook': nexusWebhookHandler,

  /* GET /get_payment_methods.php */
  'GET /get_payment_methods.php': function (req, res) {
    return getSettings().then(function (s) {
      var p = s.payment || {};
      var methods = [
        { method: 'bkash', name: 'bKash', number: p.bkash || '', type: 'send_money', enabled: !!p.bkash },
        { method: 'bkash_payment', name: 'bKash Payment', number: p.bkash_merchant || '', type: 'payment', enabled: !!p.bkash_merchant },
        { method: 'nagad', name: 'Nagad', number: p.nagad || '', type: 'send_money', enabled: !!p.nagad },
        { method: 'rocket', name: 'Rocket', number: p.rocket || '', type: 'send_money', enabled: !!p.rocket }
      ];
      /* y4/K reads ONLY these four optBoolean flags (default true) to
       * enable/disable each method. NOTE: `nagad`/`rocket` MUST be
       * booleans here — y4/K does optBoolean("nagad")/optBoolean("rocket"),
       * which returns false for a number string. The actual payment
       * NUMBERS come from /paymentinstruction.php (bkash_number etc.) and
       * are also in the methods[]/payment objects below. */
      ok(res, { success: true, methods: methods, payment: p, bkash: p.bkash || '',
        bkash_merchant: p.bkash_merchant || '', bkashmerchant: p.bkash_merchant || '',
        addmoney: true,
        bkash_send: !!p.bkash, bkash_payment: !!p.bkash_merchant,
        nagad: !!p.nagad, rocket: !!p.rocket });
    });
  },

  /* GET /get_payment_images.php
   * y4/G reads optBoolean("success") then optJSONObject("slots") and turns
   * it into a Map keyed by slot name. Slots hold BOTH the banner image
   * URLs and the per-method guide texts. */
  'GET /get_payment_images.php': function (req, res) {
    return getSettings().then(function (s) {
      var img = s.payment_images || {};
      var ins = s.payment_instructions || {};
      var slots = {
        bkash_send_money_banner: img.bkash_send_money_banner || '',
        bkash_payment_banner: img.bkash_payment_banner || '',
        nagad_banner: img.nagad_banner || '',
        rocket_banner: img.rocket_banner || '',
        bkash_send_money_guide: ins.bkash_send_money_guide || '',
        bkash_payment_guide: ins.bkash_payment_guide || '',
        nagad_guide: ins.nagad_guide || '',
        rocket_guide: ins.rocket_guide || ''
      };
      ok(res, { success: true, slots: slots, images: img,
        bkash_send_money_banner: img.bkash_send_money_banner || '',
        bkash_payment_banner: img.bkash_payment_banner || '',
        nagad_banner: img.nagad_banner || '', rocket_banner: img.rocket_banner || '' });
    });
  },

  /* GET /paymentinstruction.php
   * y4/H reads getBoolean("success") then getJSONArray("data"); the
   * AddMoneyPage callback takes data[0] and getString()s ALL of:
   * bkash_number, nagad_number, rocket_number, addmoney, roomid,
   * matchjoin, bkash_merchant — every one is REQUIRED (a missing key
   * throws and no payment numbers are saved). This is where the User
   * app gets the payment NUMBERS shown on the Add Money screen. */
  'GET /paymentinstruction.php': function (req, res) {
    return getSettings().then(function (s) {
      var p = s.payment || {};
      var ins = s.payment_instructions || {};
      var row = {
        bkash_number: p.bkash || '',
        nagad_number: p.nagad || '',
        rocket_number: p.rocket || '',
        addmoney: ins.addmoney || '',
        roomid: ins.roomid || '',
        matchjoin: ins.matchjoin || '',
        bkash_merchant: p.bkash_merchant || ''
      };
      ok(res, { success: true, data: [row], instructions: [row],
        bkash_send_money_guide: ins.bkash_send_money_guide || '',
        bkash_payment_guide: ins.bkash_payment_guide || '',
        nagad_guide: ins.nagad_guide || '', rocket_guide: ins.rocket_guide || '' });
    });
  },

  /* POST /request_withdraw_yes.php — Bearer. Body: mobile_number, amount, method.
   * Amount is HELD (reserved) at request time; debited on approval, released on rejection. */
  'POST /request_withdraw_yes.php': function (req, res, body) {
    return requireAuth(req, res).then(function (u) {
      if (!u) { return; }
      var amount = num(body.amount, 0);
      var method = normMethod(body.method || body.payment_method);
      var mobile = String(body.mobile_number || body.phone || body.number || '').trim();
      var idemKey = req.headers['idempotency-key'] || body.idempotency_key || '';
      return getSettings().then(function (s) {
        var lim = s.withdraw || { min: 100, max: 25000 };
        if (!amount || amount <= 0) { return errJson(res, 400, 'Enter a valid amount'); }
        if (amount < num(lim.min, 100)) { return errJson(res, 400, 'Amount is below the minimum withdraw limit', { min: lim.min }); }
        if (amount > num(lim.max, 25000)) { return errJson(res, 400, 'Amount is above the maximum withdraw limit', { max: lim.max }); }
        if (['bkash', 'nagad', 'rocket'].indexOf(method) < 0) { return errJson(res, 400, 'Select a valid payment method'); }
        if (!mobile) { return errJson(res, 400, 'Mobile number is required'); }
        // Daily withdraw limits (settings.withdraw.daily_max_count / daily_max_amount).
        // "Today" is the Dhaka calendar day, not UTC (see dhakaDay).
        var dmc = int(lim.daily_max_count, 0), dma = num(lim.daily_max_amount, 0);
        var today = dhakaDay();
        var dailyCheck = Promise.resolve();
        if (dmc > 0 || dma > 0) {
          dailyCheck = dbList('/withdrawals').then(function (all) {
            var mine = all.filter(function (x) {
              return x.user_id === u.id && (x.status === 'pending' || x.status === 'approved') &&
                dhakaDay(x.created_at) === today;
            });
            var sum = 0; mine.forEach(function (x) { sum += num(x.amount, 0); });
            if (dmc > 0 && mine.length >= dmc) {
              errJson(res, 400, 'Daily withdraw limit reached: only ' + dmc +
                ' withdraw per day is allowed', { error_code: 'DAILY_WITHDRAW_COUNT' });
              return true;
            }
            if (dma > 0 && sum + amount > dma) {
              errJson(res, 400, 'Daily withdraw amount limit is ৳' + dma +
                ' (you have already requested ৳' + sum + ' today; this ৳' + amount +
                ' request would exceed it)',
                { error_code: 'DAILY_WITHDRAW_AMOUNT', daily_max_amount: dma, today_total: sum });
              return true;
            }
            return false;
          });
        }
        return dailyCheck.then(function (blocked) {
          if (blocked) { return; }
          return idemCheck(idemKey).then(function (prev) {
          if (prev) { return ok(res, prev); }
          /* Duplicate guard — the app sends NO idempotency key, so a
           * Volley retry (~2.5s, Render cold start) used to race past
           * idemCheck (empty key = no-op) and create a SECOND pending
           * withdrawal + hold (OWNER 2026-12-10: two ৳500 Nagad rows
           * 2s apart, held ৳500 -> ৳1500). If an identical PENDING
           * withdrawal (same user + amount + method + mobile) was
           * created within the last 120s, return it in the same shape
           * as a fresh success. Serialized per dedupe key
           * (withWithdrawLock) so the retry cannot slip between the
           * check and the insert. A deliberate identical request
           * >120s later still creates a new row. */
          var dedupeKey = idemKey ? ('idem:' + idemKey) : ('wd:' + u.id + '|' + amount + '|' + method + '|' + mobile);
          return withWithdrawLock(dedupeKey, function () {
          var dupCheck = idemKey ? Promise.resolve(null) : dbList('/withdrawals').then(function (all) {
            var now = Date.now(), found = null;
            all.forEach(function (x) {
              if (found) { return; }
              if (x.user_id === u.id && x.status === 'pending' &&
                  num(x.amount, 0) === amount && x.method === method &&
                  String(x.mobile_number || '') === mobile) {
                var age = now - Date.parse(x.created_at || '');
                if (!isNaN(age) && age >= 0 && age <= 120000) { found = x; }
              }
            });
            return found;
          });
          return dupCheck.then(function (dup) {
          if (dup) {
            var dupResult = { message: 'Withdraw request submitted', withdraw_id: dup.id,
              id: dup.id, amount: dup.amount, status: 'pending',
              data: dataForApp({ user_id: numId(u.id), txnid: dup.id, amount: dup.amount }, u._app) };
            return ok(res, dupResult);
          }
          var w = walletOf(u);
          if (amount > w.withdrawableamount) {
            return errJson(res, 400, 'Insufficient withdrawable balance');
          }
          var wid = uid('wd');
          var wd = { id: wid, user_id: u.id, username: u.username, amount: amount,
            method: method, mobile_number: mobile, status: 'pending',
            created_at: iso(), updated_at: iso() };
          return applyWallet(u.id, function (wal) {
            wal.held += amount; return { type: 'withdraw_hold', amount: -amount,
              note: 'Withdraw request held ' + wid };
          }, { type: 'withdraw_hold', reference: wid }).then(function () {
            return dbPut('/withdrawals/' + wid, wd).then(function () {
              audit('withdraw.request', u.id, 'withdraw ' + amount + ' via ' + method);
              /* MyWithdraw$b on success does getString("data") then
               * decrypt() then parses {user_id:int, txnid, amount:int}.
               * `data` MUST be a JSON STRING, user_id must be numeric
               * (getInt). Without `data` the app shows "Parsing Error"
               * even though the withdrawal was created. The format is
               * per session app (dataForApp): v3.0's decrypt() is a real
               * AES decrypt returning null on failure, so it needs
               * Base64(AES(JSON)); .managed decrypt is a no-op (plain JSON). */
              var result = { message: 'Withdraw request submitted', withdraw_id: wid,
                id: wid, amount: amount, status: 'pending',
                data: dataForApp({ user_id: numId(u.id), txnid: wid, amount: amount }, u._app) };
              return idemStore(idemKey, result).then(function () { ok(res, result); });
            });
          });
          });
          });
        });
        });
      });
    });
  },

  /* GET /get_myhistory.php — Bearer.
   * Statuses are mapped at READ time (stored tx rows carry no status):
   * withdraw_hold = the withdrawal is still pending, so it must NOT
   * show as Complete; every other tx type is a completed movement.
   * Pending deposits have no tx row until approval, so they are
   * merged in as synthetic pending rows from /deposits. Approved
   * deposits already have a real tx row and are never doubled. */
  'GET /get_myhistory.php': function (req, res) {
    return requireAuth(req, res).then(function (u) {
      if (!u) { return; }
      return Promise.all([dbList('/transactions'), dbList('/deposits')]).then(function (r) {
        var mine = r[0].filter(function (t) { return t.user_id === u.id; });
        var HIST_STATUS = { withdraw_hold: 'pending', deposit: 'completed',
          deposit_bonus: 'completed', match_join: 'completed', match_refund: 'completed',
          prize: 'completed', withdraw: 'completed', withdraw_release: 'completed' };
        var hist = mine.map(function (t) {
          return { id: t.id, type: t.type, amount: t.amount, balance_after: t.balance_after,
            note: t.note || '', reference: t.reference || '',
            status: HIST_STATUS[t.type] || t.status || 'completed',
            created_at: t.created_at || '', date: t.created_at || '' };
        });
        var balNow = walletOf(u).balance;
        r[1].forEach(function (d) {
          if (d.user_id === u.id && d.status === 'pending') {
            hist.push({ id: d.id, type: 'deposit', amount: d.amount, balance_after: balNow,
              note: 'Deposit pending verification', reference: d.txnid || '',
              status: 'pending', created_at: d.created_at || '', date: d.created_at || '' });
          }
        });
        hist.sort(function (a, b) { return String(b.created_at || '').localeCompare(String(a.created_at || '')); });
        ok(res, { history: hist, transactions: hist, total: hist.length });
      });
    });
  },

  /* GET /get_banners.php — active home banners, ordered by `order` then created_at */
  'GET /get_banners.php': function (req, res) {
    return dbList('/banners').then(function (list) {
      var active = list.filter(function (b) { return b.active !== false; });
      active.sort(function (a, b) {
        return num(a.order, 0) - num(b.order, 0) ||
          String(a.created_at || '').localeCompare(String(b.created_at || ''));
      });
      var out = active.map(function (b) {
        /* The User app's home banner parser (l$d) REQUIRES exactly:
         * id (int), imagelink (image URL), menuID (tap URL, opened with
         * ACTION_VIEW; empty = no tap action). Keep the extra aliases for
         * other clients/admin debugging. */
        var img = b.image || b.image_url || '';
        var tap = b.action || b.link || '';
        /* v1.2 (B3): banner ids are "ban_..." strings, so num(b.id, 0)
         * returned 0 for EVERY banner. Use numId() (stable positive int
         * hash) so each banner has a distinct int id in the app. */
        return { id: numId(b.id), title: b.title || '', imagelink: img,
          menuID: tap, image: img, image_url: img, banner_image: img,
          link: tap, url: tap, action: tap,
          order: num(b.order, 0), active: b.active !== false };
      });
      ok(res, { banners: out, data: out, total: out.length });
    });
  },

  /* GET /get_notice.php
   * MainActivity dialog checks has("notice_text") but displays
   * getString("notice_home"); the home ticker shows notice_text; the
   * diamond button (x4/v) reads getString("diamond") and opens it. All
   * three keys are returned; diamond defaults to "". */
  'GET /get_notice.php': function (req, res) {
    return getSettings().then(function (s) {
      return dbList('/notices').then(function (list) {
        var active = list.filter(function (n) { return n.active !== false; });
        var latest = active.length ? active[active.length - 1] : null;
        var text = latest ? (latest.text || latest.notice_text || '') : '';
        var diamond = latest ? (latest.diamond || '') : '';
        /* The app shows the notice dialog whenever the response HAS the
         * "notice_text" key (has() is true even for ""), so an empty
         * notice produced a blank dialog with only an Okay button (seen
         * on device 2026-12-08). Omit both text keys when there is no
         * notice; the ticker/diamond readers tolerate a missing key. */
        var out = { diamond: diamond, notices: active, data: active };
        if (text) { out.notice_text = text; out.notice_home = text; }
        ok(res, out);
      });
    });
  },

  /* GET /get_notifications.php — Bearer */
  'GET /get_notifications.php': function (req, res) {
    return requireAuth(req, res).then(function (u) {
      if (!u) { return; }
      return dbList('/notifications').then(function (all) {
        var mine = all.filter(function (n) { return !n.user_id || n.user_id === u.id || n.user_id === 'all'; });
        mine.sort(function (a, b) { return String(b.created_at || '').localeCompare(String(a.created_at || '')); });
        ok(res, { notifications: mine, total: mine.length });
      });
    });
  },

  /* GET /get_rules.php — returns the raw rules list (admin/debug).
   * POST /get_rules.php — the User app's AllRules screen POSTs
   * {"game_type": "freefire"|"freefirecs"|"pubg"|"pubgtdm"|"efootball"|"tournament"}
   * and shows ONLY the LAST rule's text in a single TextView, so the rules
   * for that game_type are combined into ONE item whose rule_text is the
   * complete HTML. rule_category is stored as the game_type value. */
  'GET /get_rules.php': function (req, res) {
    return getSettings().then(function (s) {
      var rules = s.rules || [];
      ok(res, { rules: rules, data: rules });
    });
  },
  'POST /get_rules.php': function (req, res, body) {
    return getSettings().then(function (s) {
      var gt = String(body.game_type || body.gametype || '').trim();
      var all = s.rules || [];
      var list = gt ? all.filter(function (r) { return String(r.rule_category || '') === gt; }) : all;
      if (!list.length) { ok(res, { rules: [], data: [] }); return; }
      var html = list.map(function (r) { return String(r.rule_text || ''); })
        .filter(function (t) { return t; }).join('<br/><br/>');
      var first = list[0];
      ok(res, { rules: [ { id: 1, rule_text: html, rule_category: gt || (first.rule_category || ''),
        created_at: first.created_at || '', updated_at: first.updated_at || '' } ],
        data: list });
    });
  },

  /* GET /get_support.php
   * The User app's AddMoneyPage support callback reads:
   *   optJSONArray("support") -> [0].getString("support_number"),
   * gated on optBoolean("success"). So `support` MUST be an ARRAY. */
  'GET /get_support.php': function (req, res) {
    return getSettings().then(function (s) {
      var num = s.support_number || '';
      ok(res, { success: true, support_number: num,
        support: [{ support_number: num }],
        whatsapp_link: s.whatsapp_link || '', whatsapplink: s.whatsapp_link || '' });
    });
  },

  /* GET /get_app_update.php — v1.2: honour the stored latest_version /
   * latest_code (Admin's Latest fields). Before v1.2 these were ignored
   * and the app always saw latest == version.
   * v1.2.1 FIX (2026-12-08): the older v3.0 app (com.limited.khelobangladesh)
   * reads ONLY a nested "update_info" object {applink, changes, appversion,
   * appmaintenance, message, timeanddate} and, when success==true but
   * update_info is missing, returns WITHOUT proceeding — the splash screen
   * stays stuck forever on "Checking for updates..." (60%). The flat fields
   * below are for the .managed v3.0.1 app, which ignores update_info entirely
   * (verified: no "update_info" string in its SplashScreen smali). So this
   * response carries BOTH shapes. update_info.appversion is "3.0" (the v3.0
   * app's own version) so it sees itself as up-to-date and proceeds; the
   * stored latest (3.0.1) is the .managed app's version and must NOT be put
   * here or the v3.0 app would show an update dialog with an empty link. */
  'GET /get_app_update.php': function (req, res) {
    return getSettings().then(function (s) {
      var a = s.app_update || {};
      var ver = a.version || APP_VERSION;
      var latestVer = a.latest_version || ver;
      var latestCode = int(a.latest_code, int(a.version_code, APP_CODE));
      ok(res, { version: ver, latest_version: latestVer,
        version_code: int(a.version_code, APP_CODE), latest_code: latestCode,
        changelogs: a.changelogs || '', link: a.link || '', url: a.link || '',
        date: a.date || '', force_update: !!a.force_update,
        update_available: String(latestVer) !== APP_VERSION,
        update_info: { applink: a.link || '', changes: a.changelogs || '',
          /* v1.3 (G4): force_update must reach the v3.0 app, which reads
           * ONLY update_info.appversion. When force_update is on, put the
           * stored latest version here so the app shows its update dialog
           * (with the admin's link); when off, keep '3.0' (no dialog). */
          appversion: a.force_update ? (a.latest_version || '3.0') : '3.0',
          force_update: !!a.force_update,
          appmaintenance: !!s.maintenance,
          message: '', timeanddate: a.date || '' } });
    });
  },

  /* GET /developers.php — the User app reads ONLY "data" as a STRING and
   * renders it as HTML in a single TextView. A null/array data renders the
   * literal word "null" (or raw JSON) on screen, so ALWAYS return a non-null
   * HTML string composed from the developers list. */
  'GET /developers.php': function (req, res) {
    return getSettings().then(function (s) {
      var devs = s.developers || [];
      var html;
      if (typeof devs === 'string') { html = devs; }
      else if (devs.length) {
        html = devs.map(function (d) {
          var parts = [];
          if (d.name) { parts.push('<b>' + escHtml(d.name) + '</b>'); }
          if (d.role) { parts.push(escHtml(d.role)); }
          if (d.info) { parts.push(escHtml(d.info)); }
          if (d.link) { parts.push(escHtml(d.link)); }
          return parts.join('<br/>');
        }).filter(function (p) { return p; }).join('<br/><br/>');
      } else { html = ''; }
      if (!html) { html = '<b>KBD Esports</b><br/>Development Team'; }
      ok(res, { developers: devs, data: html });
    });
  },

  /* GET /referinformation.php — Bearer */
  'GET /referinformation.php': function (req, res) {
    return requireAuth(req, res).then(function (u) {
      if (!u) { return; }
      return getSettings().then(function (s) {
        var r = s.referral || {};
        ok(res, { refermessage: r.refermessage || '', referral_code: u.referral_code || '',
          referral_bonus: num(r.bonus, 0), referrals_enabled: r.enabled !== false,
          referer_id: u.referer_id || 0,
          refer_link: 'https://khelobangladesh.live?ref=' + (u.referral_code || '') });
      });
    });
  },

  /* POST /register_push_device.php — Body: fcm_token, device_id
   * v1.4 (push-device hygiene, no FCM send yet): the app sends this WITH
   * auth headers, so derive user_id from the Bearer token when present
   * and store installation_id as device_id. Dedup by fcm_token: a row
   * with the same token is UPDATED, not duplicated. Unauthenticated
   * callers still work — user_id stays '' as before. */
  'POST /register_push_device.php': function (req, res, body) {
    var token = String(body.fcm_token || body.device_token || body.push_token || '');
    var deviceId = String(body.installation_id || body.device_id || body.android_id || '');
    if (!token && !deviceId) { return errJson(res, 400, 'fcm_token or device_id is required'); }
    return authUser(req).then(function (u) {
      var userId = u ? u.id : String(body.user_id || '');
      var now = iso();
      return dbList('/push_devices').then(function (rows) {
        var existing = null;
        if (token) {
          for (var i = 0; i < rows.length; i++) {
            if (rows[i].fcm_token === token) { existing = rows[i]; break; }
          }
        }
        if (existing) {
          return dbPatch('/push_devices/' + existing.id, { fcm_token: token,
            device_id: deviceId || existing.device_id || '',
            user_id: userId || existing.user_id || '',
            last_device_registration: now }).then(function () {
            ok(res, { message: 'Device registered' });
          });
        }
        var id = uid('push');
        return dbPut('/push_devices/' + id, { id: id, fcm_token: token, device_id: deviceId,
          user_id: userId, created_at: now,
          last_device_registration: now }).then(function () {
          ok(res, { message: 'Device registered' });
        });
      });
    });
  }
};

/* Deposit bonus: highest tier whose min_amount the deposit reaches.
 * Tiers come from settings.deposit_bonus.tiers [{min_amount, bonus}].
 * Returns 0 when no tier matches. */
function depositBonusFor(amount, cfg) {
  var tiers = (cfg && cfg.tiers) || [];
  var best = 0;
  tiers.forEach(function (t) {
    if (num(amount, 0) >= num(t.min_amount, 0) && num(t.bonus, 0) > best) {
      best = num(t.bonus, 0);
    }
  });
  return best;
}

  /* deposit shared by addmoneyauto_v3 + notify_deposit.
   * v1.2: per-method limits are REAL. When addmoney.<method>_min/_max are
   * > 0 they are enforced for that method; otherwise the global min/max
   * apply. Seed defaults equal the global ones, so behaviour is unchanged
   * until an admin changes them. */
  function depositRequest(req, res, u, body) {
  var amount = num(body.amount, 0);
  var method = normMethod(body.method || body.input_method || body.payment_method || body.am_type);
  var txnid = String(body.txnid || body.trxid || body.transaction_id || body.trx_id || '').trim();
  var idemKey = req.headers['idempotency-key'] || body.idempotency_key || '';
  return getSettings().then(function (s) {
    var lim = s.addmoney || { min: 50, max: 25000 };
    var minLim = num(lim.min, 50), maxLim = num(lim.max, 25000);
    if (['bkash', 'nagad', 'rocket'].indexOf(method) >= 0) {
      var mMin = num(lim[method + '_min'], 0), mMax = num(lim[method + '_max'], 0);
      if (mMin > 0) { minLim = mMin; }
      if (mMax > 0) { maxLim = mMax; }
    }
    if (!amount || amount <= 0) { return errJson(res, 400, 'Enter a valid amount'); }
    if (amount < minLim) {
      return errJson(res, 400, 'Amount is below the minimum limit',
        { error_code: 'AMOUNT_BELOW_MIN', min: minLim, max: maxLim });
    }
    if (amount > maxLim) {
      return errJson(res, 400, 'Amount is above the maximum limit',
        { error_code: 'AMOUNT_ABOVE_MAX', min: minLim, max: maxLim });
    }
    if (['bkash', 'nagad', 'rocket'].indexOf(method) < 0) {
      return errJson(res, 400, 'Payment method is disabled or invalid',
        { error_code: 'METHOD_DISABLED' });
    }
    if (!txnid || !TRX[method].test(txnid)) {
      var need = method === 'nagad' ? '8 characters' : (method === 'rocket' ? '10 digits' : '10 characters');
      return errJson(res, 400, 'Transaction ID must be ' + need);
    }
    return idemCheck(idemKey).then(function (prev) {
      if (prev) { return ok(res, prev); }
      return dbGet('/deposits_by_txn/' + safeKey(method + '_' + txnid.toUpperCase())).then(function (dup) {
        if (dup) { return errJson(res, 409, 'This Transaction ID has already been submitted'); }
        var did = uid('dep');
        var dep = { id: did, user_id: u.id, username: u.username, amount: amount,
          method: method, txnid: txnid, sender_number: String(body.sender_number || body.mobile_number || ''),
          status: 'pending', created_at: iso(), updated_at: iso() };
        return dbPut('/deposits/' + did, dep).then(function () {
          return dbPut('/deposits_by_txn/' + safeKey(method + '_' + txnid.toUpperCase()), { uid: did });
        }).then(function () {
          audit('deposit.request', u.id, 'deposit ' + amount + ' via ' + method + ' txn ' + txnid);
          /* Nexus instant verify (v4.0.3): link, then verify RIGHT AWAY
           * (bounded wait) instead of leaving it to the 10-minute tick.
           * The SMS usually arrived before the user submitted the TrxID,
           * so the Nexus create already matched it — the deposit can be
           * approved within seconds of submit, and the response reports
           * the real status. Never blocks past the bound and never fails
           * the deposit: on timeout/error the deposit stays pending and
           * the Nexus push / tick covers it. */
          var nexusFast = nexusLinkDeposit(dep, s).then(function () {
            return dbGet('/deposits/' + safeKey(dep.id));
          }).then(function (d2) {
            if (d2 && d2.nexus_payment_id) {
              return nexusVerifyOne(d2, { checked: 0, approved: 0, rejected: 0,
                flagged: 0, left_pending: 0, unavailable: 0, linked: 0 });
            }
          }).catch(function () {});
          var nexusBound = new Promise(function (resolve) { setTimeout(resolve, 8000); });
          return Promise.race([nexusFast, nexusBound]).then(function () {
            return dbGet('/deposits/' + safeKey(dep.id));
          }).then(function (d3) {
            var finalStatus = (d3 && d3.status) || 'pending';
            var finalMsg = 'Deposit submitted. It will be verified by an admin and added to your wallet.';
            if (finalStatus === 'approved') { finalMsg = 'Deposit verified and added to your wallet.'; }
            else if (finalStatus === 'rejected') { finalMsg = 'Deposit rejected: ' + String((d3 && d3.reject_reason) || 'TrxID could not be verified.'); }
            var result = { message: finalMsg,
              deposit_id: did, id: did, txnid: txnid, amount: amount, status: finalStatus };
            return idemStore(idemKey, result).then(function () { ok(res, result); });
          });
        });
      });
    });
  });
}
function participantsFor(matchno, res) {
  return dbList('/matches').then(function (all) {
    var m = null;
    all.forEach(function (x) { if (String(x.matchno) === matchno || x.id === matchno) { m = x; } });
    if (!m) { return errJson(res, 404, 'Match not found'); }
    return dbList('/participations').then(function (parts) {
      var list = parts.filter(function (p) { return p.match_id === m.id; }).map(function (p) {
        return { id: p.id, username: p.username, player_name: p.username,
          player_names: p.player_names || [p.username], join_time: p.join_time || p.created_at || '' };
      });
      ok(res, { participants: list, playerList: list, total: list.length,
        joined: list.length, limit_players: int(m.limit_players, m.slots || 0) });
    });
  });
}
function resultsFor(matchno, res) {
  if (!matchno) { return errJson(res, 400, 'matchno is required'); }
  return dbList('/results').then(function (all) {
    var r = null;
    all.forEach(function (x) { if (String(x.matchno) === matchno) { r = x; } });
    if (!r) { return errJson(res, 404, 'Results not published yet'); }
    var winners = (r.winners || []).map(function (w) {
      return { username: w.username || w.player_name || '', player_name: w.username || w.player_name || '',
        rank: w.rank || 0, prize: w.prize || w.amount || 0, amount_won: w.prize || w.amount || 0,
        winprize: w.prize || w.amount || 0, kills: w.kills || 0 };
    });
    ok(res, { results: winners, winners: winners, matchno: matchno,
      matchtitle: r.matchtitle || '', totalwinprize: num(r.total_prize, 0) });
  });
}
function currentMonthStr() { return new Date().toISOString().slice(0, 7); }

/* Top rows for a leaderboard kind ('monthly' by wallet.monthly_won,
 * 'alltime' by wallet.amountwon). Shared by user + admin endpoints. */
function topRows(kind, limit) {
  return dbList('/users').then(function (users) {
    var month = currentMonthStr();
    var rows = users.filter(function (u) { return u.status !== 'banned'; }).map(function (u) {
      var w = u.wallet || {};
      var score = kind === 'monthly' ? num(w.monthly_won, 0) : num(w.amountwon, 0);
      return { user_id: u.id, username: u.username, player_name: u.username,
        rank: 0, amount_won: num(w.amountwon, 0), wonamount: num(w.amountwon, 0),
        totalwinprize: num(w.amountwon, 0), totalkill: num(w.kill, 0), kill: num(w.kill, 0),
        totalplayed: num(w.totalplayed, 0), matches: num(w.totalplayed, 0),
        monthly_won: num(w.monthly_won, 0),
        score: score, month: month };
    });
    rows.sort(function (a, b) { return b.score - a.score || b.amount_won - a.amount_won; });
    rows = rows.slice(0, limit || 20);
    rows.forEach(function (r, i) { r.rank = i + 1; });
    return rows;
  });
}

/* Lazy monthly reset: when the stored leaderboard_month differs from the
 * current YYYY-MM, archive the previous month's top-10 (by monthly_won) into
 * /leaderboard_history/{month} with their configured prizes, then zero
 * monthly_won for all users and stamp the new month. No-op when current.
 * First run ever (no stored month): just stamp it, no archive. */
function maybeResetMonthly() {
  var cur = currentMonthStr();
  return dbGet('/settings/leaderboard_month').then(function (stored) {
    var prev = stored && stored.month ? stored.month : null;
    if (prev === cur) { return { reset: false, month: cur }; }
    if (!prev) {
      return dbPut('/settings/leaderboard_month', { month: cur }).then(function () {
        return { reset: false, month: cur };
      });
    }
    return getSettings().then(function (s) {
      var prizes = ((s.leaderboard || {}).prizes) || [];
      return dbList('/users').then(function (users) {
        var rows = users.filter(function (u) { return u.status !== 'banned'; })
          .map(function (u) {
            return { user_id: u.id, username: u.username,
              monthly_won: num((u.wallet || {}).monthly_won, 0) };
          })
          .sort(function (a, b) { return b.monthly_won - a.monthly_won; })
          .slice(0, 10);
        var winners = rows.map(function (r, i) {
          return { user_id: r.user_id, username: r.username, rank: i + 1,
            amount_won: r.monthly_won, prize: num(prizes[i], 0), month: prev };
        });
        var entry = { month: prev, total_prize: num((s.leaderboard || {}).total_prize, 0),
          winners: winners, archived_at: iso(), distributed: false };
        return dbPut('/leaderboard_history/' + prev, entry).then(function () {
          var saves = users.map(function (u) {
            if (!u.wallet) { return Promise.resolve(); }
            u.wallet.monthly_won = 0;
            return saveUser(u);
          });
          return Promise.all(saves).then(function () {
            return dbPut('/settings/leaderboard_month', { month: cur }).then(function () {
              audit('leaderboard.month_reset', 'system', 'monthly reset ' + prev + ' -> ' + cur);
              return { reset: true, month: cur, archived_month: prev, winners: winners };
            });
          });
        });
      });
    });
  });
}

function leaderboard(kind, res, req) {
  var run = kind === 'monthly' ? maybeResetMonthly().then(function () { return topRows(kind, 20); })
    : topRows(kind, 20);
  return run.then(function (rows) {
    return getSettings().then(function (s) {
      var lb = s.leaderboard || {};
      var prizes = (lb.prizes || []).map(function (p, i) {
        return { rank: i + 1, prize: num(p, 0) };
      });
      /* v1.2: when the caller presents a valid Bearer token, return the
       * real `me` object (the app's TopPlayers parser reads optInt
       * matches/amount_won/rank/prize/gap_to_prize from it; null/missing
       * builds a zeroed default, which the app handles fine). Without
       * auth, me stays null exactly as before. */
      var meP = Promise.resolve(null);
      if (req) {
        meP = authUser(req).then(function (u) {
          if (!u) { return null; }
          return dbList('/users').then(function (users) {
            var scored = users.filter(function (x) { return x.status !== 'banned'; })
              .map(function (x) {
                var w = x.wallet || {};
                return { id: x.id, username: x.username,
                  score: kind === 'monthly' ? num(w.monthly_won, 0) : num(w.amountwon, 0),
                  matches: num(w.totalplayed, 0) };
              })
              .sort(function (a, b) { return b.score - a.score; });
            var idx = -1;
            scored.forEach(function (r, i) { if (r.id === u.id) { idx = i; } });
            if (idx < 0) { return null; }
            var rank = idx + 1;
            var prize = num(prizes[rank - 1] && prizes[rank - 1].prize, 0);
            var gap = 0;
            if (idx > 0) { gap = Math.max(0, scored[idx - 1].score - scored[idx].score); }
            return { matches: scored[idx].matches, amount_won: scored[idx].score,
              rank: rank, prize: prize, gap_to_prize: gap };
          });
        }).catch(function () { return null; });
      }
      return meP.then(function (me) {
        /* days_left: whole days remaining in the current month (the app
         * optInt()s it; rewards_enabled defaults true in the app). */
        var now = new Date();
        var daysLeft = new Date(now.getFullYear(), now.getMonth() + 1, 0).getDate() - now.getDate();
        ok(res, { success: true, topusers: rows, leaderboard: rows, top: rows,
          prizes: prizes, total_prize: num(lb.total_prize, 0), me: me,
          month: currentMonthStr(), days_left: daysLeft, rewards_enabled: true });
      });
    });
  });
}

/* ---------------- FCM push (Firebase Cloud Messaging HTTP v1) ----------------
 * Sends Admin notifications to the phone home screen (system notification),
 * not just the in-app bell inbox. The bell-inbox write stays the fallback:
 * if FCM is unconfigured or fails, the admin call still succeeds.
 * Credential: service-account JSON in env KBD_FCM_SERVICE_ACCOUNT (full
 * JSON string) + project in KBD_FCM_PROJECT_ID. NEVER commit the JSON,
 * never log it, never put it in an error message. If either env var is
 * unset, sending is skipped silently (returns {skipped:true}).
 * The app (FIXED3+) is registered to Firebase project as-anamul; it
 * subscribes to topic `all_users` and registers its token at
 * POST /register_push_device.php. Old tokens (project
 * khelobangladesh-98538) are dead — devices re-register on next launch
 * after login on the new build. Zero new deps: built-in https + crypto. */
var FCM_TOPIC = 'all_users';
var FCM_SCOPE = 'https://www.googleapis.com/auth/firebase.messaging';
var FCM_OAUTH_URL = 'https://oauth2.googleapis.com/token';
var fcmCachedToken = null;
function fcmBase64url(buf) {
  return Buffer.from(buf).toString('base64')
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function fcmServiceAccount() {
  var raw = process.env.KBD_FCM_SERVICE_ACCOUNT || '';
  if (!raw) { return null; }
  try {
    var sa = JSON.parse(raw);
    if (!sa.client_email || !sa.private_key) { return null; }
    return sa;
  } catch (e) { return null; }
}
function fcmHttpsJson(url, method, headers, bodyStr) {
  return new Promise(function (resolve, reject) {
    var u;
    try { u = new URL(url); } catch (e) { reject(e); return; }
    var req = https.request({
      method: method, hostname: u.hostname, port: u.port || 443, path: u.pathname + u.search,
      headers: headers
    }, function (res) {
      var chunks = [];
      res.on('data', function (c) { chunks.push(c); });
      res.on('end', function () {
        var text = Buffer.concat(chunks).toString('utf8');
        var j = null;
        try { j = JSON.parse(text); } catch (e) {}
        resolve({ status: res.statusCode, json: j, text: text });
      });
    });
    req.on('error', reject);
    if (bodyStr) { req.write(bodyStr); }
    req.end();
  });
}
function fcmMintAccessToken(sa) {
  if (fcmCachedToken && fcmCachedToken.expiresAt > Date.now()) {
    return Promise.resolve(fcmCachedToken.token);
  }
  var now = Math.floor(Date.now() / 1000);
  var input = fcmBase64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' })) + '.' +
    fcmBase64url(JSON.stringify({ iss: sa.client_email, scope: FCM_SCOPE,
      aud: FCM_OAUTH_URL, iat: now, exp: now + 3600 }));
  var sig;
  try {
    sig = crypto.sign('RSA-SHA256', Buffer.from(input, 'utf8'), sa.private_key);
  } catch (e) { return Promise.reject(new Error('FCM JWT sign failed: ' + e.message)); }
  var jwt = input + '.' + fcmBase64url(sig);
  var body = 'grant_type=' + encodeURIComponent('urn:ietf:params:oauth:grant-type:jwt-bearer') +
    '&assertion=' + encodeURIComponent(jwt);
  return fcmHttpsJson(FCM_OAUTH_URL, 'POST',
    { 'Content-Type': 'application/x-www-form-urlencoded' }, body).then(function (r) {
    if (r.status < 200 || r.status >= 300 || !r.json || !r.json.access_token) {
      throw new Error('FCM OAuth2 token exchange failed: HTTP ' + r.status);
    }
    fcmCachedToken = { token: r.json.access_token,
      expiresAt: Date.now() + ((r.json.expires_in || 3600) - 60) * 1000 };
    return fcmCachedToken.token;
  });
}
function fcmSendMessage(sa, projectId, message) {
  return fcmMintAccessToken(sa).then(function (accessToken) {
    var url = 'https://fcm.googleapis.com/v1/projects/' + projectId + '/messages:send';
    return fcmHttpsJson(url, 'POST', { 'Content-Type': 'application/json',
      'Authorization': 'Bearer ' + accessToken },
      JSON.stringify({ message: message }));
  }).then(function (r) {
    if (r.status >= 200 && r.status < 300) { return { ok: true, name: (r.json && r.json.name) || '' }; }
    var err = new Error('FCM send failed: HTTP ' + r.status + ' ' +
      ((r.json && r.json.error && r.json.error.message) || 'unknown'));
    err.status = r.status;
    err.fcmError = (r.json && r.json.error) || null;
    throw err;
  });
}
function fcmBuildMessage(target, title, body, category) {
  var m = { notification: { title: title, body: body },
    data: { title: title, body: body, category: category || 'announcements' },
    android: { priority: 'high' } };
  if (target.topic) { m.topic = target.topic; }
  if (target.token) { m.token = target.token; }
  return m;
}
function fcmIsDeadTokenError(e) {
  if (!e) { return false; }
  if (e.status === 404) { return true; }
  var msg = String((e.fcmError && e.fcmError.message) || e.message || '');
  return e.status === 400 && /not registered|not a valid.*registration token|invalid.*registration token/i.test(msg);
}
function fcmSendToTokens(sa, projectId, tokens, title, body, category) {
  var seen = {}, list = [];
  (tokens || []).forEach(function (t) {
    t = String(t || '').trim();
    if (t && !seen[t]) { seen[t] = true; list.push(t); }
  });
  var results = { sent: 0, failed: 0, deadTokens: [], attempted: list.length };
  var idx = 0;
  function worker() {
    if (idx >= list.length) { return Promise.resolve(); }
    var token = list[idx++];
    return fcmSendMessage(sa, projectId, fcmBuildMessage({ token: token }, title, body, category))
      .then(function () { results.sent++; })
      .catch(function (e) {
        results.failed++;
        if (fcmIsDeadTokenError(e)) { results.deadTokens.push(token); }
        else { console.error('[fcm] token send failed:', e.message); }
      })
      .then(worker);
  }
  var workers = [], n = Math.max(1, Math.min(5, list.length || 1)), i;
  for (i = 0; i < n; i++) { workers.push(worker()); }
  return Promise.all(workers).then(function () { return results; });
}
/* Push for one /notifications row. Broadcast (user_id 'all') -> one topic
 * send to all_users. Targeted -> fan-out to that user's stored tokens,
 * pruning rows FCM reports dead. Never throws; returns a summary. */
function fcmPushForNotification(n) {
  var projectId = process.env.KBD_FCM_PROJECT_ID || '';
  var sa = fcmServiceAccount();
  if (!projectId || !sa) {
    return Promise.resolve({ skipped: true, reason: 'FCM not configured' });
  }
  var title = String(n.title || ''), body = String(n.body || '');
  /* v2.2.3: a short notification pushes the headline only — no body. */
  if (String(n.style || '') === 'short') { body = ''; }
  var category = String(n.category || 'announcements');
  if (String(n.user_id || 'all') === 'all') {
    return fcmSendMessage(sa, projectId, fcmBuildMessage({ topic: FCM_TOPIC }, title, body, category))
      .then(function (r) { return { mode: 'topic', topic: FCM_TOPIC, sent: 1, name: r.name }; })
      .catch(function (e) { return { mode: 'topic', topic: FCM_TOPIC, sent: 0, error: e.message }; });
  }
  return dbList('/push_devices').then(function (rows) {
    var mine = (rows || []).filter(function (r) { return String(r.user_id || '') === String(n.user_id); });
    var tokens = mine.map(function (r) { return r.fcm_token; });
    if (!tokens.length) {
      return { mode: 'targeted', user_id: n.user_id, sent: 0, reason: 'no push devices for user' };
    }
    return fcmSendToTokens(sa, projectId, tokens, title, body, category).then(function (res) {
      var cleanups = [];
      res.deadTokens.forEach(function (tok) {
        mine.forEach(function (r) {
          if (r.fcm_token === tok) {
            cleanups.push(dbDelete('/push_devices/' + r.id).catch(function () {}));
          }
        });
      });
      return Promise.all(cleanups).then(function () {
        res.mode = 'targeted';
        res.user_id = n.user_id;
        res.pruned = res.deadTokens.length;
        return res;
      });
    });
  }).catch(function (e) { return { mode: 'targeted', error: e.message }; });
}

/* ---------------- PERF INSTRUMENTATION (v3.0 §8) ----------------
 * In-memory request counters + ring (last 500: {method, path, ms,
 * status}) + error ring (last 100: {at, path, message}). Counters are
 * since process start. An hourly timer writes a snapshot row to
 * /perf_metrics/{YYYY-MM-DDTHH} — PIN-DOWN (Worker C): the row uses
 * EXACTLY these keys, nothing more: {hour, requests_total,
 * requests_ok, requests_err, avg_ms, slow}. The app's flexible reader
 * matches on first try. Best-effort: a failed write is swallowed. */
var perfStartedAt = iso();
var perfCounters = { total: 0, ok: 0, err: 0, slow: 0, msTotal: 0 };
var perfRing = [];
var perfErrRing = [];
function perfRecord(method, path, ms, status) {
  perfCounters.total++;
  if (status >= 200 && status < 300) { perfCounters.ok++; }
  else if (status >= 400) { perfCounters.err++; }
  if (ms > 1000) { perfCounters.slow++; }
  perfCounters.msTotal += ms;
  perfRing.push({ method: method, path: path, ms: ms, status: status });
  if (perfRing.length > 500) { perfRing.shift(); }
}
function perfHourKey(d) { return d.toISOString().slice(0, 13); }
function perfSnapshotRow() {
  var total = perfCounters.total;
  return { hour: perfHourKey(new Date()), requests_total: total,
    requests_ok: perfCounters.ok, requests_err: perfCounters.err,
    avg_ms: total > 0 ? Math.round(perfCounters.msTotal / total) : 0,
    slow: perfCounters.slow };
}
function perfWriteSnapshot() {
  var row = perfSnapshotRow();
  dbPut('/perf_metrics/' + row.hour, row).catch(function () {});
}
setInterval(perfWriteSnapshot, 3600 * 1000);
function perfErrRecord(method, path, e) {
  var msg = (e && e.message) || String(e || 'unknown error');
  perfErrRing.push({ at: iso(), path: path, message: msg });
  if (perfErrRing.length > 100) { perfErrRing.shift(); }
  /* Errors are ALSO audited so they persist in /logs (spec §8: error
   * audit rows use action `error.<route>`). */
  var route = String(path || '').replace(/^\//, '').replace(/\.php$/, '').replace(/\//g, '.');
  audit('error.' + (route || 'unknown'), 'system', method + ' ' + path + ': ' + msg);
}

/* ---------------- ADMIN API (/admin/...) ---------------- */
var ALL_PERMS = ['users', 'wallet', 'deposits', 'withdrawals', 'matches',
  'banners', 'notices', 'payments', 'admin_create', 'settings', 'logs',
  /* v3.0 (ultimate admin): the sub-admin create/edit handlers filter
   * permissions through this list, so a key missing here can never be
   * granted — and its endpoints would 403 every sub-admin (master
   * bypasses all perms server-side, so only sub-admins are affected). */
  'command', 'intel', 'tournaments', 'finance', 'security', 'automation',
  'support', 'performance', 'tasks', 'datacenter', 'audit', 'assistant',
  'assets', 'dashboard',
  /* v4.0: every new permission key must be listed here or sub-admins can
   * never be granted it (master bypasses all perms server-side). */
  'aitools', 'esportsintel', 'playerexp', 'bi', 'devtools', 'plugins',
  'palette', 'events', 'workspaces', 'security2', 'autoverify'];

function adminAuth(req) {
  var h = req.headers['authorization'] || '';
  var m = /^Bearer\s+(.+)$/.exec(h);
  if (!m) { return Promise.resolve(null); }
  return dbGet('/admin_sessions/' + safeKey(m[1])).then(function (s) {
    if (!s || !s.admin_id) { return null; }
    if (s.expires_at && s.expires_at < nowMs()) { return null; }
    return dbGet('/admins/' + s.admin_id).then(function (a) {
      if (!a || a.disabled) { return null; }
      return a;
    });
  });
}
function requireAdmin(req, res, perm) {
  return adminAuth(req).then(function (a) {
    if (!a) { errJson(res, 401, 'Admin authentication required'); return null; }
    if (perm && a.role !== 'master' && !(a.permissions && a.permissions[perm])) {
      securityEvent('unauthorized', a.username,
        'forbidden admin route (needs ' + perm + ')');
      errJson(res, 403, 'Forbidden: missing permission ' + perm);
      return null;
    }
    return a;
  });
}
function publicAdmin(a) {
  return { id: a.id, username: a.username, role: a.role,
    permissions: a.permissions || {}, disabled: !!a.disabled,
    created_at: a.created_at || '' };
}

/* Security events (v3.0 §5): rows on failed admin login, TOTP failure,
 * 403 from requireAdmin (unauthorized access attempt). Row:
 * {id, type, actor, detail, created_at}. No passwords or secrets ever. */
function securityEvent(type, actor, detail) {
  var id = uid('sec');
  dbPut('/security_events/' + id, { id: id, type: type, actor: actor || 'system',
    detail: detail || '', created_at: iso() }).catch(function () {});
}

/* requireAdminAny: allow when role is master OR ANY of the listed perms.
 * PIN-DOWN (Worker B): GET /admin/sessions.php + revoke accept EITHER
 * 'command' OR 'security' (a security-only sub-admin would otherwise
 * get 403). */
function requireAdminAny(req, res, perms) {
  return adminAuth(req).then(function (a) {
    if (!a) { errJson(res, 401, 'Admin authentication required'); return null; }
    if (a.role === 'master') { return a; }
    var okPerm = false;
    (perms || []).forEach(function (p) {
      if (a.permissions && a.permissions[p]) { okPerm = true; }
    });
    if (!okPerm) {
      securityEvent('unauthorized', a.username,
        'forbidden admin route (needs ' + (perms || []).join(' or ') + ')');
      errJson(res, 403, 'Forbidden: missing permission ' + (perms || []).join(' or '));
      return null;
    }
    return a;
  });
}

/* ---------------- TOTP (v3.0 §5, RFC 6238, SHA1, 30s step, ±1 window) ---------------- */
var B32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function base32Encode(buf) {
  var out = '';
  var bits = 0, val = 0;
  for (var i = 0; i < buf.length; i++) {
    val = (val << 8) | buf[i]; bits += 8;
    while (bits >= 5) { out += B32_ALPHABET[(val >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) { out += B32_ALPHABET[(val << (5 - bits)) & 31]; }
  return out;
}
function base32Decode(str) {
  var s = String(str || '').replace(/=+$/, '').toUpperCase().replace(/[^A-Z2-7]/g, '');
  var bits = 0, val = 0;
  var bytes = [];
  for (var i = 0; i < s.length; i++) {
    var idx = B32_ALPHABET.indexOf(s[i]);
    if (idx < 0) { return null; }
    val = (val << 5) | idx; bits += 5;
    if (bits >= 8) { bytes.push((val >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(bytes);
}
function totpVerify(secret, code) {
  var key = base32Decode(secret);
  var c = String(code || '').replace(/\D/g, '');
  if (!key || key.length === 0 || c.length !== 6) { return false; }
  var now = Math.floor(Date.now() / 1000);
  for (var w = -1; w <= 1; w++) {
    var counter = Math.floor(now / 30) + w;
    var buf = Buffer.alloc(8);
    buf.writeUInt32BE(Math.floor(counter / 4294967296), 0);
    buf.writeUInt32BE(counter >>> 0, 4);
    var hmac = crypto.createHmac('sha1', key).update(buf).digest();
    var off = hmac[hmac.length - 1] & 0x0f;
    var v = ((hmac[off] & 0x7f) << 24) | ((hmac[off + 1] & 0xff) << 16) |
      ((hmac[off + 2] & 0xff) << 8) | (hmac[off + 3] & 0xff);
    var otp = ('000000' + (v % 1000000)).slice(-6);
    var a = Buffer.from(otp, 'utf8'), b = Buffer.from(c, 'utf8');
    if (a.length === b.length && crypto.timingSafeEqual(a, b)) { return true; }
  }
  return false;
}

/* ---------------- SHARED EXECUTORS (direct handlers + approvals) ----------------
 * The approvals engine MUST run the exact same delete/refund logic as the
 * direct admin handlers — never a second copy. These helpers are the one
 * implementation; both call sites use them. */
/* Match delete: soft-delete + refund every joined player once
 * (idempotent via p.refunded). Resolves {match, refunded}. */
function deleteMatchById(matchId, admin) {
  return dbGet('/matches/' + safeKey(matchId)).then(function (m) {
    if (!m) { throw new Error('Match not found'); }
    return dbPatch('/matches/' + m.id, { status: 'deleted' }).then(function () {
      audit2('admin.match_delete', admin.id, 'match ' + m.matchno + ' deleted',
        m, { id: m.id, matchno: m.matchno, status: 'deleted' });
      return dbList('/participations').then(function (parts) {
        var mine = parts.filter(function (p) { return p.match_id === m.id && !p.refunded; });
        var chain = Promise.resolve(0);
        mine.forEach(function (p) {
          chain = chain.then(function (n) {
            var fee = num(p.entry_fee, num(m.entryfee, 0));
            var mark = function () {
              return dbPatch('/participations/' + p.id,
                { refunded: true, refunded_at: iso() }).then(function () { return n; });
            };
            if (fee <= 0) { return mark(); }
            return applyWallet(p.user_id, function (w) {
              w.balance += fee;
              return { type: 'match_refund', amount: fee,
                note: 'Refund for deleted match ' + m.matchno };
            }, { type: 'match_refund', reference: m.matchno }).then(function () {
              audit('match.refund', p.user_id,
                'refund ' + fee + ' for deleted match ' + m.matchno);
              return dbPatch('/participations/' + p.id,
                { refunded: true, refunded_at: iso() }).then(function () { return n + 1; });
            }).catch(function () { return n; });
          });
        });
        return chain.then(function (n) { return { match: m, refunded: n }; });
      });
    });
  });
}
/* User delete: refund the full withdrawable balance FIRST (recorded as a
 * refund transaction), then soft-delete (status='deleted') + kill every
 * session. The row is kept so refund + history stay visible. Resolves
 * {user, refunded}. */
function deleteUserById(userId, admin, reason) {
  return findUserById(userId).then(function (u) {
    if (!u) { throw new Error('User not found'); }
    var refundAmt = Math.max(0, num((u.wallet || {}).balance, 0) - num((u.wallet || {}).held, 0));
    var doRefund = refundAmt > 0
      ? applyWallet(u.id, function (w) {
          w.balance -= refundAmt;
          return { type: 'refund', amount: -refundAmt,
            note: 'Balance refunded on account delete by ' + admin.username + (reason ? ': ' + reason : '') };
        }, { type: 'refund', reference: 'admin:' + admin.username })
      : Promise.resolve(null);
    return doRefund.then(function (r) {
      /* applyWallet re-loaded + saved the user itself; this `u` still
       * holds the PRE-refund wallet, so copy the changed fields back
       * or saveUser below would overwrite the zeroed balance. */
      if (r && r.wallet) {
        u.wallet = u.wallet || {};
        u.wallet.balance = r.wallet.balance;
        u.wallet.withdrawableamount = r.wallet.withdrawableamount;
      }
      u.status = 'deleted';
      u.deleted_at = iso(); u.deleted_by = admin.username;
      if (reason) { u.ban_reason = reason; }
      return dbList('/sessions').then(function (all) {
        var kills = [];
        (all || []).forEach(function (s) {
          if (s && s.user_id === u.id) { kills.push(dbDelete('/sessions/' + s.id).catch(function () {})); }
        });
        return Promise.all(kills);
      }).then(function () {
        return saveUser(u);
      }).then(function () {
        audit('admin.user_delete', admin.id, 'user ' + u.username + ' deleted, refunded ' + refundAmt + (reason ? ' reason=' + reason : ''));
        return { user: u, refunded: refundAmt };
      });
    });
  });
}
/* Wallet refund: credit exactly like a credit, recorded as type refund
 * with its own audit trail. Resolves the applyWallet result. */
function refundWalletById(userId, amount, reason, admin) {
  if (!userId) { throw new Error('user_id is required'); }
  if (!amount || amount <= 0) { throw new Error('amount must be positive'); }
  if (!reason) { throw new Error('reason is required'); }
  return applyWallet(userId, function (w) {
    w.balance += amount;
    return { type: 'refund', amount: amount,
      note: 'Refund by ' + admin.username + ': ' + reason };
  }, { type: 'refund', reference: 'admin:' + admin.username }).then(function (r) {
    audit('admin.wallet_adjust', admin.id, 'refund ' + amount + ' user=' + userId + ' reason=' + reason);
    return r;
  }).catch(function (e) {
    if (e.message === 'user_not_found') { throw new Error('User not found'); }
    throw e;
  });
}
/* Approvals action table (v3.0 §5): the server EXECUTES the stored
 * action on master approval — the app never executes it directly. */
var APPROVAL_ACTIONS = ['match_delete', 'user_delete', 'wallet_refund'];
function executeApprovalAction(action, payload, admin) {
  payload = payload || {};
  if (action === 'match_delete') {
    if (!payload.match_id) { return Promise.reject(new Error('payload.match_id is required')); }
    return deleteMatchById(String(payload.match_id), admin);
  }
  if (action === 'user_delete') {
    if (!payload.user_id) { return Promise.reject(new Error('payload.user_id is required')); }
    return deleteUserById(String(payload.user_id), admin, String(payload.reason || ''));
  }
  if (action === 'wallet_refund') {
    return refundWalletById(String(payload.user_id || ''), num(payload.amount, 0),
      String(payload.reason || ''), admin);
  }
  return Promise.reject(new Error('Unknown approval action'));
}

/* Tickets (v3.0 §7). */
var TICKET_PRIORITIES = ['low', 'normal', 'high', 'urgent'];
var TICKET_STATUSES = ['open', 'in_progress', 'resolved', 'closed'];

var adminHandlers = {
  /* POST /admin/login.php */
  'POST /admin/login.php': function (req, res, body) {
    var username = String(body.username || '').trim();
    var password = String(body.password || '');
    if (!username || !password) { return errJson(res, 400, 'Username and password are required'); }
    return dbGet('/admins_by_name/' + safeKey(username.toLowerCase())).then(function (idx) {
      if (!idx || !idx.uid) { return errJson(res, 401, 'Invalid admin credentials'); }
      return dbGet('/admins/' + idx.uid).then(function (a) {
        if (!a || !checkPassword(password, a.password_hash) || a.disabled) {
          securityEvent('failed_login', username, 'failed admin login ' + username);
          return errJson(res, 401, 'Invalid admin credentials');
        }
        /* TOTP login contract — PIN-DOWN (Worker B): when this admin has
         * TOTP enabled and the password is correct but NO totp_code was
         * sent, return success:true WITH {totp_required:true} and NO
         * token. success:false would make Api.call() throw, and the flag
         * would never reach the app. With a correct totp_code, return
         * the normal token response. A wrong code is a plain 401. */
        return dbGet('/totp/' + safeKey(a.id)).then(function (t) {
          if (t && t.enabled) {
            var code = String(body.totp_code || '').trim();
            if (!code) { return ok(res, { totp_required: true }); }
            if (!totpVerify(t.secret, code)) {
              securityEvent('totp_fail', a.username, 'TOTP verification failed for ' + a.username);
              audit('security.totp_fail', a.id, 'TOTP failed for ' + a.username);
              return errJson(res, 401, 'Invalid TOTP code');
            }
          }
          var token = randToken();
          /* Admin sessions last 30 days (was 12h): the master admin was
           * silently logged out every 12h and every action then failed
           * with a bare 'Admin authentication required' toast. */
          return dbPut('/admin_sessions/' + token, { token: token, admin_id: a.id,
            user_agent: req.headers['user-agent'] || '',
            expires_at: nowMs() + 30 * 24 * 3600 * 1000, created_at: iso() }).then(function () {
            audit('admin.login', a.id, 'admin login ' + a.username);
            ok(res, { token: token, role: a.role, permissions: a.permissions || {},
              admin: publicAdmin(a) });
          });
        });
      });
    });
  },

  /* ---- TOTP (v3.0 §5) ---- */
  /* POST /admin/security/totp/setup.php {} -> {secret, otpauth_url}.
   * 160-bit base32 secret, stored under /totp/{adminId} with
   * enabled:false until verified. NEVER log the secret. */
  'POST /admin/security/totp/setup.php': function (req, res, body) {
    return requireAdmin(req, res, 'security').then(function (a) {
      if (!a) { return; }
      var secret = base32Encode(crypto.randomBytes(20));
      var otpauth = 'otpauth://totp/KBD:' + encodeURIComponent(a.username) +
        '?secret=' + secret + '&issuer=' + encodeURIComponent('KBD Admin');
      return dbPut('/totp/' + safeKey(a.id), { secret: secret, enabled: false,
        created_at: iso() }).then(function () {
        audit('admin.totp_setup', a.id, 'TOTP setup started for ' + a.username);
        ok(res, { secret: secret, otpauth_url: otpauth });
      });
    });
  },
  /* POST /admin/security/totp/verify.php {code} -> enables TOTP. */
  'POST /admin/security/totp/verify.php': function (req, res, body) {
    return requireAdmin(req, res, 'security').then(function (a) {
      if (!a) { return; }
      var code = String(body.code || '').trim();
      if (!code) { return errJson(res, 400, 'code is required'); }
      return dbGet('/totp/' + safeKey(a.id)).then(function (t) {
        if (!t || !t.secret) { return errJson(res, 400, 'TOTP is not set up — call setup first'); }
        if (!totpVerify(t.secret, code)) {
          securityEvent('totp_fail', a.username, 'TOTP verification failed for ' + a.username);
          audit('security.totp_fail', a.id, 'TOTP verify failed for ' + a.username);
          return errJson(res, 401, 'Invalid TOTP code');
        }
        return dbPatch('/totp/' + safeKey(a.id), { enabled: true }).then(function () {
          audit('admin.totp_enable', a.id, 'TOTP enabled for ' + a.username);
          ok(res, { enabled: true, message: 'TOTP enabled' });
        });
      });
    });
  },
  /* POST /admin/security/totp/disable.php -> removes the TOTP row. */
  'POST /admin/security/totp/disable.php': function (req, res, body) {
    return requireAdmin(req, res, 'security').then(function (a) {
      if (!a) { return; }
      return dbDelete('/totp/' + safeKey(a.id)).then(function () {
        audit('admin.totp_disable', a.id, 'TOTP disabled for ' + a.username);
        ok(res, { enabled: false, message: 'TOTP disabled' });
      });
    });
  },

  /* ---- Sessions (v3.0 §1) — perm 'command' OR 'security' (pin-down) ---- */
  /* GET /admin/sessions.php -> {admin_sessions, user_sessions}
   * (limit 100 each, newest first). */
  'GET /admin/sessions.php': function (req, res) {
    return requireAdminAny(req, res, ['command', 'security']).then(function (a) {
      if (!a) { return; }
      return Promise.all([dbList('/admin_sessions'), dbList('/sessions')]).then(function (r) {
        var adm = r[0] || [], usr = r[1] || [];
        var byCreated = function (x, y) { return String(y.created_at || '').localeCompare(String(x.created_at || '')); };
        adm.sort(byCreated); usr.sort(byCreated);
        adm = adm.slice(0, 100); usr = usr.slice(0, 100);
        var adminIds = [], userIds = [];
        adm.forEach(function (s) { if (s.admin_id && adminIds.indexOf(s.admin_id) < 0) { adminIds.push(s.admin_id); } });
        usr.forEach(function (s) { if (s.user_id && userIds.indexOf(s.user_id) < 0) { userIds.push(s.user_id); } });
        var lookups = [];
        adminIds.forEach(function (id) {
          lookups.push(dbGet('/admins/' + safeKey(id)).then(function (x) {
            return { kind: 'a', id: id, row: x };
          }).catch(function () { return { kind: 'a', id: id, row: null }; }));
        });
        userIds.forEach(function (id) {
          lookups.push(dbGet('/users/' + safeKey(id)).then(function (x) {
            return { kind: 'u', id: id, row: x };
          }).catch(function () { return { kind: 'u', id: id, row: null }; }));
        });
        return Promise.all(lookups).then(function (found) {
          var adminById = {}, userById = {};
          found.forEach(function (f) {
            if (f.kind === 'a') { adminById[f.id] = f.row; }
            else { userById[f.id] = f.row; }
          });
          ok(res, {
            admin_sessions: adm.map(function (s) {
              var ad = adminById[s.admin_id] || {};
              return { id: s.id, username: ad.username || '', role: ad.role || '',
                created_at: s.created_at || '', expires_at: s.expires_at || 0,
                user_agent: s.user_agent || '' };
            }),
            user_sessions: usr.map(function (s) {
              var uu = userById[s.user_id] || {};
              return { id: s.id, user_id: s.user_id, username: uu.username || '',
                device_id: s.device_id || '', app: s.app || '',
                created_at: s.created_at || '', expires_at: s.expires_at || 0 };
            })
          });
        });
      });
    });
  },
  /* POST /admin/sessions/{id}.php {action:"revoke"} — deletes that
   * session row (admin_sessions or sessions — try both, report which). */
  'POST /admin/sessions/{id}.php': function (req, res, body, raw, query, id) {
    return requireAdminAny(req, res, ['command', 'security']).then(function (a) {
      if (!a) { return; }
      if (String(body.action || '') !== 'revoke') { return errJson(res, 400, 'action must be revoke'); }
      return dbGet('/admin_sessions/' + safeKey(id)).then(function (s) {
        if (s) {
          return dbDelete('/admin_sessions/' + safeKey(id)).then(function () {
            audit('admin.session_revoke', a.id, 'admin session revoked ' + id + ' by ' + a.username);
            ok(res, { revoked: 'admin', id: id, message: 'Admin session revoked' });
          });
        }
        return dbGet('/sessions/' + safeKey(id)).then(function (u) {
          if (!u) { return errJson(res, 404, 'Session not found'); }
          return dbDelete('/sessions/' + safeKey(id)).then(function () {
            audit('admin.session_revoke', a.id, 'user session revoked ' + id + ' by ' + a.username);
            ok(res, { revoked: 'user', id: id, message: 'User session revoked' });
          });
        });
      });
    });
  },

  /* ---- Approvals (v3.0 §5) ---- */
  /* POST /admin/approvals.php {action, payload, note} (any admin):
   * creates a pending approval row. Unknown action -> 400. */
  'POST /admin/approvals.php': function (req, res, body) {
    return requireAdmin(req, res).then(function (a) {
      if (!a) { return; }
      var action = String(body.action || '');
      if (APPROVAL_ACTIONS.indexOf(action) < 0) {
        return errJson(res, 400, 'Unknown approval action (match_delete|user_delete|wallet_refund)');
      }
      if (!isObj(body.payload)) { return errJson(res, 400, 'payload is required'); }
      var id = uid('appr');
      var row = { id: id, action: action, payload: body.payload,
        requested_by: a.username, requested_at: iso(), status: 'pending',
        decided_by: '', decided_at: '', note: String(body.note || '') };
      return dbPut('/approvals/' + id, row).then(function () {
        audit('admin.approval_request', a.id, 'approval requested: ' + action + ' by ' + a.username);
        ok(res, { approval: row, message: 'Approval requested — a master must approve it' });
      });
    });
  },
  /* GET /admin/approvals.php?status=pending */
  'GET /admin/approvals.php': function (req, res, body, raw, query) {
    return requireAdmin(req, res).then(function (a) {
      if (!a) { return; }
      return dbList('/approvals').then(function (list) {
        if (query.status) { list = list.filter(function (x) { return x.status === query.status; }); }
        list.sort(function (x, y) { return String(y.requested_at || '').localeCompare(String(x.requested_at || '')); });
        ok(res, { approvals: list, total: list.length });
      });
    });
  },
  /* POST /admin/approvals/{id}.php {decision: approved|rejected, note}
   * MASTER ONLY. On approve the server EXECUTES the stored action
   * (executeApprovalAction — the same delete/refund logic as the direct
   * handlers) and only then marks the approval approved; a failed
   * execution leaves it pending with a 400. On reject just marks it. */
  'POST /admin/approvals/{id}.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res).then(function (a) {
      if (!a) { return; }
      if (a.role !== 'master') { return errJson(res, 403, 'Only master can decide approvals'); }
      var decision = String(body.decision || '');
      if (decision !== 'approved' && decision !== 'rejected') {
        return errJson(res, 400, 'decision must be approved or rejected');
      }
      return dbGet('/approvals/' + safeKey(id)).then(function (row) {
        if (!row) { return errJson(res, 404, 'Approval not found'); }
        if (row.status !== 'pending') {
          return errJson(res, 400, 'Approval already decided (' + row.status + ')');
        }
        var done = function (patch) {
          return dbPatch('/approvals/' + row.id, patch).then(function () {
            var updated = clone(row);
            for (var k in patch) { updated[k] = patch[k]; }
            return updated;
          });
        };
        if (decision === 'rejected') {
          var rej = { status: 'rejected', decided_by: a.username, decided_at: iso() };
          if (body.note !== undefined) { rej.note = String(body.note); }
          return done(rej).then(function (updated) {
            audit('admin.approval_reject', a.id, 'approval ' + row.id + ' (' + row.action + ') rejected by ' + a.username);
            ok(res, { approval: updated, message: 'Approval rejected' });
          });
        }
        return executeApprovalAction(row.action, row.payload, a).then(function (result) {
          var ap = { status: 'approved', decided_by: a.username, decided_at: iso() };
          if (body.note !== undefined) { ap.note = String(body.note); }
          return done(ap).then(function (updated) {
            audit('admin.approval_approve', a.id, 'approval ' + row.id + ' (' + row.action + ') approved + executed by ' + a.username);
            ok(res, { approval: updated, result: result, message: 'Approval executed' });
          });
        }, function (e) {
          /* Execution failed: the approval stays pending (never marked
           * approved) so master can retry after fixing the cause. */
          return errJson(res, 400, 'Approval action failed: ' + e.message);
        });
      });
    });
  },

  /* ---- Tickets (v3.0 §7, perm 'support') ---- */
  /* GET /admin/tickets.php?status=&assignee=&priority=&limit=100.
   * PIN-DOWN (Worker C): ?priority= is accepted alongside
   * status/assignee. */
  'GET /admin/tickets.php': function (req, res, body, raw, query) {
    return requireAdmin(req, res, 'support').then(function (a) {
      if (!a) { return; }
      return dbList('/tickets').then(function (list) {
        if (query.status) { list = list.filter(function (t) { return t.status === query.status; }); }
        if (query.assignee) { list = list.filter(function (t) { return t.assignee === query.assignee; }); }
        if (query.priority) { list = list.filter(function (t) { return t.priority === query.priority; }); }
        var limit = parseInt(query.limit || '100', 10);
        if (isNaN(limit) || limit <= 0) { limit = 100; }
        list.sort(function (x, y) { return String(y.created_at || '').localeCompare(String(x.created_at || '')); });
        list = list.slice(0, limit);
        ok(res, { tickets: list, total: list.length });
      });
    });
  },
  /* POST /admin/tickets.php {username, subject, message, priority} —
   * username must be a real user (400 otherwise). The row carries a
   * `history` array (status changes: {by, status, at}) alongside
   * `notes` — PIN-DOWN (Worker C); seeded with the creation entry. */
  'POST /admin/tickets.php': function (req, res, body) {
    return requireAdmin(req, res, 'support').then(function (a) {
      if (!a) { return; }
      var username = String(body.username || '').trim();
      var subject = String(body.subject || '').trim();
      var message = String(body.message || '').trim();
      var priority = String(body.priority || 'normal');
      if (!username || !subject || !message) {
        return errJson(res, 400, 'username, subject and message are required');
      }
      if (TICKET_PRIORITIES.indexOf(priority) < 0) {
        return errJson(res, 400, 'priority must be low, normal, high or urgent');
      }
      return findUserByName(username).then(function (u) {
        if (!u) { return errJson(res, 400, 'Unknown username: ' + username); }
        var id = uid('tick');
        var row = { id: id, username: u.username, user_id: u.id, subject: subject,
          message: message, status: 'open', priority: priority, assignee: '',
          notes: [], history: [{ by: a.username, status: 'open', at: iso() }],
          created_at: iso(), updated_at: iso(), first_response_at: '', resolved_at: '' };
        return dbPut('/tickets/' + id, row).then(function () {
          audit('admin.ticket_create', a.id, 'ticket ' + id + ' for ' + u.username + ' (' + priority + ')');
          ok(res, { ticket: row, message: 'Ticket created' });
        });
      });
    });
  },
  /* POST /admin/tickets/{id}.php {action: assign|note|status|priority, ...}
   * note sets first_response_at on the first note; status 'resolved'
   * sets resolved_at; every status change appends a history entry. */
  'POST /admin/tickets/{id}.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'support').then(function (a) {
      if (!a) { return; }
      var action = String(body.action || '');
      return dbGet('/tickets/' + safeKey(id)).then(function (t) {
        if (!t) { return errJson(res, 404, 'Ticket not found'); }
        var patch = { updated_at: iso() };
        if (action === 'assign') {
          patch.assignee = String(body.assignee || '');
        } else if (action === 'note') {
          var text = String(body.text || '').trim();
          if (!text) { return errJson(res, 400, 'text is required'); }
          var notes = Array.isArray(t.notes) ? t.notes.slice() : [];
          notes.push({ by: a.username, text: text, at: iso() });
          patch.notes = notes;
          if (!t.first_response_at) { patch.first_response_at = iso(); }
        } else if (action === 'status') {
          var st = String(body.status || '');
          if (TICKET_STATUSES.indexOf(st) < 0) {
            return errJson(res, 400, 'status must be open, in_progress, resolved or closed');
          }
          if (st !== t.status) {
            var hist = Array.isArray(t.history) ? t.history.slice() : [];
            hist.push({ by: a.username, status: st, at: iso() });
            patch.history = hist;
            patch.status = st;
            if (st === 'resolved') { patch.resolved_at = iso(); }
            else if (t.status === 'resolved') { patch.resolved_at = ''; }
          }
        } else if (action === 'priority') {
          var pr = String(body.priority || '');
          if (TICKET_PRIORITIES.indexOf(pr) < 0) {
            return errJson(res, 400, 'priority must be low, normal, high or urgent');
          }
          patch.priority = pr;
        } else {
          return errJson(res, 400, 'Unknown action (assign|note|status|priority)');
        }
        return dbPatch('/tickets/' + t.id, patch).then(function () {
          audit('admin.ticket_' + action, a.id, 'ticket ' + t.id + ' ' + action + ' by ' + a.username);
          return dbGet('/tickets/' + t.id).then(function (nt) {
            ok(res, { ticket: nt, message: 'Ticket updated' });
          });
        });
      });
    });
  },

  /* ---- Perf / health (v3.0 §1 + §8) ---- */
  /* GET /admin/health.php (perm 'command'): counters are in-memory
   * since process start; rtdb_ms is a measured RTDB read at request time. */
  'GET /admin/health.php': function (req, res) {
    return requireAdmin(req, res, 'command').then(function (a) {
      if (!a) { return; }
      var total = perfCounters.total;
      var base = { uptime_s: Math.floor(process.uptime()), started_at: perfStartedAt,
        requests_total: total, requests_ok: perfCounters.ok,
        requests_err: perfCounters.err, requests_slow: perfCounters.slow,
        error_rate: total > 0 ? Math.round(perfCounters.err / total * 10000) / 10000 : 0,
        avg_ms: total > 0 ? Math.round(perfCounters.msTotal / total) : 0,
        rtdb_ok: false, rtdb_ms: 0,
        fcm_configured: !!(process.env.KBD_FCM_SERVICE_ACCOUNT && process.env.KBD_FCM_PROJECT_ID),
        email_configured: !!EMAILUX_API_KEY, now: iso() };
      var t0 = Date.now();
      return dbGet('/admins/__health__').then(function () {
        base.rtdb_ok = true; base.rtdb_ms = Date.now() - t0;
        ok(res, base);
      }).catch(function () {
        base.rtdb_ok = false; base.rtdb_ms = Date.now() - t0;
        ok(res, base);
      });
    });
  },
  /* GET /admin/perf/history.php: last 24 perf_metrics rows. */
  'GET /admin/perf/history.php': function (req, res) {
    return requireAdmin(req, res, 'performance').then(function (a) {
      if (!a) { return; }
      return dbList('/perf_metrics').then(function (list) {
        list.sort(function (x, y) { return String(y.hour || '').localeCompare(String(x.hour || '')); });
        ok(res, { hours: list.slice(0, 24) });
      });
    });
  },
  /* GET /admin/perf/errors.php?limit=100: /logs rows whose action
   * starts with 'error.', newest first. */
  'GET /admin/perf/errors.php': function (req, res, body, raw, query) {
    return requireAdmin(req, res, 'performance').then(function (a) {
      if (!a) { return; }
      var limit = parseInt(query.limit || '100', 10);
      if (isNaN(limit) || limit <= 0) { limit = 100; }
      return dbList('/logs').then(function (list) {
        list = list.filter(function (x) { return String(x.action || '').indexOf('error.') === 0; });
        list.sort(function (x, y) { return String(y.created_at || '').localeCompare(String(x.created_at || '')); });
        ok(res, { errors: list.slice(0, limit) });
      });
    });
  },

  /* GET /admin/dashboard.php */
  'GET /admin/dashboard.php': function (req, res) {
    return requireAdmin(req, res).then(function (a) {
      if (!a) { return; }
      return Promise.all([dbList('/users'), dbList('/matches'), dbList('/deposits'),
        dbList('/withdrawals'), dbList('/transactions'), dbList('/logs')]).then(function (r) {
        var users = r[0], matches = r[1], deps = r[2], wds = r[3], txs = r[4], logs = r[5];
        var walletTotal = 0, heldTotal = 0;
        users.forEach(function (u) {
          walletTotal += num((u.wallet || {}).balance, 0);
          heldTotal += num((u.wallet || {}).held, 0);
        });
        var byStatus = function (list) {
          var o = {};
          list.forEach(function (x) { var s = x.status || 'unknown'; o[s] = (o[s] || 0) + 1; });
          return o;
        };
        var sum = function (list, st) {
          var t = 0;
          list.forEach(function (x) { if (!st || x.status === st) { t += num(x.amount, 0); } });
          return t;
        };
        logs.sort(function (x, y) { return String(y.created_at || '').localeCompare(String(x.created_at || '')); });
        /* v2.0: backward-compatible daily chart — last 7 UTC days incl
         * today; deposits/withdrawals are APPROVED sums (+ approved counts),
         * new_users counts users created that day. */
        var daily7 = lastNDays(7).map(function (d) {
          var depDay = deps.filter(function (x) {
            return x.status === 'approved' && String(x.created_at || '').slice(0, 10) === d; });
          var wdDay = wds.filter(function (x) {
            return x.status === 'approved' && String(x.created_at || '').slice(0, 10) === d; });
          var newDay = users.filter(function (u) {
            return String(u.created_at || '').slice(0, 10) === d; });
          return { date: d, deposits: sum(depDay), deposits_count: depDay.length,
            withdrawals: sum(wdDay), withdrawals_count: wdDay.length,
            new_users: newDay.length };
        });
        ok(res, { totals: {
          users: users.length,
          active_users: users.filter(function (u) { return u.status === 'active'; }).length,
          banned_users: users.filter(function (u) { return u.status === 'banned'; }).length,
          matches: matches.length, matches_by_status: byStatus(matches),
          deposits: deps.length, deposits_by_status: byStatus(deps),
          deposits_pending_sum: sum(deps, 'pending'), deposits_approved_sum: sum(deps, 'approved'),
          withdrawals: wds.length, withdrawals_by_status: byStatus(wds),
          withdrawals_pending_sum: sum(wds, 'pending'), withdrawals_approved_sum: sum(wds, 'approved'),
          wallet_total_balance: walletTotal, wallet_total_held: heldTotal,
          transactions: txs.length },
          daily7: daily7,
          recent_activity: logs.slice(0, 20) });
      });
    });
  },

  /* GET /admin/users.php (?search=&status=) | POST /admin/users.php (create user) */
  'GET /admin/users.php': function (req, res, body, raw, query) {
    return requireAdmin(req, res, 'users').then(function (a) {
      if (!a) { return; }
      return dbList('/users').then(function (list) {
        if (query.status) { list = list.filter(function (u) { return u.status === query.status; }); }
        if (query.search) {
          var q = String(query.search).toLowerCase();
          list = list.filter(function (u) {
            return (u.username || '').toLowerCase().indexOf(q) >= 0 ||
              (u.email || '').toLowerCase().indexOf(q) >= 0 ||
              (u.phone || '').indexOf(q) >= 0;
          });
        }
        list.sort(function (x, y) { return String(y.created_at || '').localeCompare(String(x.created_at || '')); });
        ok(res, { users: list.map(function (u) {
          var p = publicUser(u); p.wallet = walletOf(u); return p;
        }), total: list.length });
      });
    });
  },
  'POST /admin/users.php': function (req, res, body) {
    return requireAdmin(req, res, 'users').then(function (a) {
      if (!a) { return; }
      // create a user (admin-side); same validation as /register.php, no tokens issued
      var username = String(body.username || '').trim();
      var email = String(body.email || '').trim();
      var password = String(body.password || '');
      var phone = String(body.phone || body.mobile_number || '').trim();
      if (!username || !email || !password || password.length < 6 || !phone) {
        return errJson(res, 400, 'username, email, password (6+ chars) and phone are required');
      }
      return findUserByName(username).then(function (ex) {
        if (ex) { return errJson(res, 409, 'Username already taken'); }
        var id = uid('u');
        var u = { id: id, username: username, email: email, phone: phone,
          password_hash: hashPassword(password), status: 'active',
          referral_code: username.toUpperCase().replace(/[^A-Z0-9]/g, '') + '-' + crypto.randomBytes(3).toString('hex').toUpperCase(),
          wallet: { balance: 0, bonus: 0, amountwon: 0, kill: 0, paid: 0,
            totalplayed: 0, transaction: 0, withdrawableamount: 0, held: 0 },
          created_at: iso(), last_login_time: '' };
        return dbPut('/users/' + id, u).then(function () {
          return Promise.all([
            dbPut('/users_by_name/' + safeKey(username.toLowerCase()), { uid: id }),
            dbPut('/users_by_email/' + safeKey(email.toLowerCase()), { uid: id })
          ]);
        }).then(function () {
          audit('admin.user_create', a.id, 'created user ' + username);
          ok(res, { user: publicUser(u) });
        });
      });
    });
  },

  /* GET /admin/users/{id}.php | POST /admin/users/{id}.php {action: ban|unban|suspend|activate} */
  'GET /admin/users/{id}.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'users').then(function (a) {
      if (!a) { return; }
      return findUserById(id).then(function (u) {
        if (!u) { return errJson(res, 404, 'User not found'); }
        var p = publicUser(u); p.wallet = walletOf(u);
        ok(res, { user: p });
      });
    });
  },
  'POST /admin/users/{id}.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'users').then(function (a) {
      if (!a) { return; }
      return findUserById(id).then(function (u) {
        if (!u) { return errJson(res, 404, 'User not found'); }
        var action = String(body.action || body.status || '');
        var reason = String(body.reason || '').trim();
        if (action === 'ban' || action === 'banned') {
          u.status = 'banned';
          u.ban_reason = reason;
          u.banned_at = iso();
          u.banned_by = a.username;
        }
        else if (action === 'unban' || action === 'activate' || action === 'active') {
          u.status = 'active';
          u.ban_reason = ''; u.banned_at = ''; u.banned_by = '';
        }
        else if (action === 'suspend' || action === 'suspended') { u.status = 'suspended'; }
        else if (action === 'delete' || action === 'deleted') {
          /* Shared executor (also used by the approvals engine) — the
           * refund-first + soft-delete logic lives in deleteUserById,
           * not here. */
          return deleteUserById(u.id, a, reason).then(function (r) {
            ok(res, { user: publicUser(r.user), refunded: r.refunded, message: 'User deleted' + (r.refunded > 0 ? ', ৳' + r.refunded + ' refunded' : '') });
          });
        }
        else { return errJson(res, 400, 'Unknown action (ban|unban|suspend|activate|delete)'); }
        return saveUser(u).then(function () {
          audit('admin.user_' + action, a.id, 'user ' + u.username + ' -> ' + u.status +
            (reason ? ' reason=' + reason : ''));
          ok(res, { user: publicUser(u), message: 'User ' + u.status });
        });
      });
    });
  },

  /* POST /admin/wallet/adjust.php {user_id, amount, type: credit|debit, reason} */
  'POST /admin/wallet/adjust.php': function (req, res, body) {
    return requireAdmin(req, res, 'wallet').then(function (a) {
      if (!a) { return; }
      var amount = num(body.amount, 0);
      var type = String(body.type || '');
      var reason = String(body.reason || '').trim();
      var userId = String(body.user_id || '');
      if (!userId) { return errJson(res, 400, 'user_id is required'); }
      if (!amount || amount <= 0) { return errJson(res, 400, 'amount must be positive'); }
      /* v2.2.3: type 'refund' = a credit recorded as a refund (its own
       * transaction type + audit trail), so the Admin can refund any user
       * any amount for any reason. It credits the balance exactly like a
       * credit, so it is withdrawable. */
      if (type !== 'credit' && type !== 'debit' && type !== 'refund') { return errJson(res, 400, 'type must be credit, debit or refund'); }
      if (!reason) { return errJson(res, 400, 'reason is required (audit log)'); }
      var idemKey = req.headers['idempotency-key'] || body.idempotency_key || '';
      return idemCheck(idemKey).then(function (prev) {
        if (prev) { return ok(res, prev); }
        return applyWallet(userId, function (w) {
          if (type === 'credit' || type === 'refund') { w.balance += amount; }
          else {
            if (w.balance - w.held < amount) { throw new Error('insufficient'); }
            w.balance -= amount;
          }
          return { type: type === 'refund' ? 'refund' : 'admin_' + type, amount: (type === 'credit' || type === 'refund') ? amount : -amount,
            note: (type === 'refund' ? 'Refund by ' + a.username + ': ' : 'Admin adjust by ' + a.username + ': ') + reason };
        }, { type: type === 'refund' ? 'refund' : 'admin_' + type, reference: 'admin:' + a.username }).then(function (r) {
          audit2('admin.wallet_adjust', a.id, type + ' ' + amount + ' user=' + userId + ' reason=' + reason, r.before, r.wallet);
          var result = { wallet: r.wallet, transaction: r.tx, message: 'Wallet adjusted' };
          return idemStore(idemKey, result).then(function () { ok(res, result); });
        }).catch(function (e) {
          if (e.message === 'insufficient' || e.message === 'user_not_found') {
            return errJson(res, 400, e.message === 'insufficient'
              ? 'Insufficient withdrawable balance' : 'User not found');
          }
          throw e;
        });
      });
    });
  },

  /* GET /admin/deposits.php (?status=) */
  'GET /admin/deposits.php': function (req, res, body, raw, query) {
    return requireAdmin(req, res, 'deposits').then(function (a) {
      if (!a) { return; }
      return dbList('/deposits').then(function (list) {
        if (query.status) { list = list.filter(function (d) { return d.status === query.status; }); }
        list.sort(function (x, y) { return String(y.created_at || '').localeCompare(String(x.created_at || '')); });
        ok(res, { deposits: list, total: list.length });
      });
    });
  },
  /* GET /admin/deposits/{id}.php | POST {action: approve|reject, payment_reference?} */
  'GET /admin/deposits/{id}.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'deposits').then(function (a) {
      if (!a) { return; }
      return dbGet('/deposits/' + safeKey(id)).then(function (d) {
        if (!d) { return errJson(res, 404, 'Deposit not found'); }
        ok(res, { deposit: d });
      });
    });
  },
  'POST /admin/deposits/{id}.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'deposits').then(function (a) {
      if (!a) { return; }
      return dbGet('/deposits/' + safeKey(id)).then(function (d) {
        if (!d) { return errJson(res, 404, 'Deposit not found'); }
        if (d.status !== 'pending') { return errJson(res, 400, 'Deposit is already ' + d.status); }
        var action = String(body.action || '');
        if (action === 'approve') {
          var ref = String(body.payment_reference || body.reference || '');
          var beforeDep = clone(d);
          return getSettings().then(function (s) {
            var bonus = depositBonusFor(d.amount, s.deposit_bonus);
            return applyWallet(d.user_id, function (w) {
              w.balance += d.amount;
              return { type: 'deposit', amount: d.amount, note: 'Deposit approved ' + d.txnid };
            }, { type: 'deposit', reference: d.txnid }).then(function () {
              var p = Promise.resolve();
              if (bonus > 0) {
                p = applyWallet(d.user_id, function (w) {
                  w.balance += bonus; w.bonus += bonus;
                  return { type: 'deposit_bonus', amount: bonus,
                    note: 'Deposit bonus for ৳' + d.amount + ' deposit' };
                }, { type: 'deposit_bonus', reference: d.txnid });
              }
              return p.then(function () {
                d.status = 'approved'; d.payment_reference = ref; d.updated_at = iso();
                d.approved_by = a.username; d.bonus = bonus;
                return dbPut('/deposits/' + d.id, d).then(function () {
                  audit2('admin.deposit_approve', a.id, 'deposit ' + d.id + ' ' + d.amount +
                    (bonus > 0 ? ' + bonus ' + bonus : '') + ' ref=' + ref, beforeDep, d);
                  /* v4.0: webhook hook (best-effort). */
                  v4FireWebhooks('deposit.approve', { id: d.id, user_id: d.user_id,
                    amount: d.amount, txnid: d.txnid || '' });
                  ok(res, { deposit: d, bonus: bonus, message: 'Deposit approved and credited' });
                });
              });
            });
          });
        } else if (action === 'reject') {
          var beforeDepR = clone(d);
          d.status = 'rejected'; d.updated_at = iso(); d.rejected_by = a.username;
          d.reject_reason = String(body.reason || '');
          return dbPut('/deposits/' + d.id, d).then(function () {
            /* v1.4: tell the user WHY in the bell inbox — previously a
             * reject was silent and the user only saw a stuck deposit. */
            var reason = d.reject_reason.trim();
            var txn = String(d.txnid || d.transaction_id || '');
            var body = reason
              ? reason + ' — ৳' + num(d.amount, 0) + (txn ? ' (TxnID ' + txn + ')' : '')
              : 'Your deposit of ৳' + num(d.amount, 0) + ' was rejected. Contact support for details.';
            return writeNotification(d.user_id, 'wallet', 'Deposit rejected', body).then(function () {
              audit2('admin.deposit_reject', a.id, 'deposit ' + d.id + ' rejected', beforeDepR, d);
              ok(res, { deposit: d, message: 'Deposit rejected' });
            });
          });
        }
        return errJson(res, 400, 'Unknown action (approve|reject)');
      });
    });
  },

  /* GET /admin/withdrawals.php (?status=) */
  'GET /admin/withdrawals.php': function (req, res, body, raw, query) {
    return requireAdmin(req, res, 'withdrawals').then(function (a) {
      if (!a) { return; }
      return dbList('/withdrawals').then(function (list) {
        if (query.status) { list = list.filter(function (w) { return w.status === query.status; }); }
        list.sort(function (x, y) { return String(y.created_at || '').localeCompare(String(x.created_at || '')); });
        /* v1.3 (G1): withdrawals store the number as `mobile_number`
         * (request_withdraw_yes), but the Admin reads `account_number` —
         * alias it so the admin can see the number to pay to. */
        list = list.map(function (w) {
          w.account_number = w.account_number || w.mobile_number || '';
          return w;
        });
        ok(res, { withdrawals: list, total: list.length });
      });
    });
  },
  /* GET /admin/withdrawals/{id}.php | POST {action: approve|reject} */
  'GET /admin/withdrawals/{id}.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'withdrawals').then(function (a) {
      if (!a) { return; }
      return dbGet('/withdrawals/' + safeKey(id)).then(function (w) {
        if (!w) { return errJson(res, 404, 'Withdrawal not found'); }
        w.account_number = w.account_number || w.mobile_number || '';
        ok(res, { withdrawal: w });
      });
    });
  },
  'POST /admin/withdrawals/{id}.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'withdrawals').then(function (a) {
      if (!a) { return; }
      return dbGet('/withdrawals/' + safeKey(id)).then(function (w) {
        if (!w) { return errJson(res, 404, 'Withdrawal not found'); }
        if (w.status !== 'pending') { return errJson(res, 400, 'Withdrawal is already ' + w.status); }
        var action = String(body.action || '');
        if (action === 'approve') {
          var beforeWd = clone(w);
          // held amount becomes a real debit; paid total rises
          return applyWallet(w.user_id, function (wal) {
            wal.held -= w.amount; wal.balance -= w.amount; wal.paid += w.amount;
            return { type: 'withdraw', amount: -w.amount, note: 'Withdraw approved ' + w.id };
          }, { type: 'withdraw', reference: w.id }).then(function () {
            w.status = 'approved'; w.updated_at = iso(); w.approved_by = a.username;
            w.payment_reference = String(body.payment_reference || body.reference || '');
            return dbPut('/withdrawals/' + w.id, w).then(function () {
              audit2('admin.withdraw_approve', a.id, 'withdraw ' + w.id + ' ' + w.amount, beforeWd, w);
              ok(res, { withdrawal: w, message: 'Withdrawal approved' });
            });
          });
        } else if (action === 'reject') {
          var beforeWdR = clone(w);
          // release the hold
          return applyWallet(w.user_id, function (wal) {
            wal.held -= w.amount;
            return { type: 'withdraw_release', amount: 0, note: 'Withdraw rejected, hold released ' + w.id };
          }, { type: 'withdraw_release', reference: w.id }).then(function () {
            w.status = 'rejected'; w.updated_at = iso(); w.rejected_by = a.username;
            w.reject_reason = String(body.reason || '');
            return dbPut('/withdrawals/' + w.id, w).then(function () {
              /* v1.4: tell the user WHY in the bell inbox (hold is released
               * above, so the money is back — the notification says so). */
              var reason = w.reject_reason.trim();
              var body = reason
                ? reason + ' — ৳' + num(w.amount, 0) + ' (Ref ' + w.id + ')'
                : 'Your withdrawal of ৳' + num(w.amount, 0) +
                  ' was rejected and the amount was released back to your balance. Contact support for details.';
              return writeNotification(w.user_id, 'wallet', 'Withdrawal rejected', body).then(function () {
                audit2('admin.withdraw_reject', a.id, 'withdraw ' + w.id + ' rejected, hold released', beforeWdR, w);
                ok(res, { withdrawal: w, message: 'Withdrawal rejected, amount released' });
              });
            });
          });
        }
        return errJson(res, 400, 'Unknown action (approve|reject)');
      });
    });
  },

  /* GET /admin/matches.php | POST /admin/matches.php (create) */
  'GET /admin/matches.php': function (req, res) {
    return requireAdmin(req, res, 'matches').then(function (a) {
      if (!a) { return; }
      return dbList('/matches').then(function (list) {
        /* v2.2.5: deleted matches are hidden from the Admin list too —
         * the User list (getMatchesList) already excluded them, but the
         * Admin list returned everything, so a deleted match kept showing
         * with a "মোছা" badge and the user thought delete did not work
         * (proven live 2026-12-09 14:28). Delete is soft (status stays
         * 'deleted' in the DB for refund/audit history); the list just
         * no longer shows those rows. */
        list = list.filter(function (m) { return m.status !== 'deleted'; });
        list.sort(function (x, y) { return String(x.timeanddate || '').localeCompare(String(y.timeanddate || '')); });
        ok(res, { matches: list.map(function (m) { return matchPublic(m, true); }), total: list.length });
      });
    });
  },
  'POST /admin/matches.php': function (req, res, body) {
    return requireAdmin(req, res, 'matches').then(function (a) {
      if (!a) { return; }
      return createMatch(body, a).then(function (m) {
        ok(res, { match: matchPublic(m, true), message: 'Match created' });
      }).catch(function (e) { errJson(res, 400, e.message); });
    });
  },
  /* GET /admin/matches/{id}.php | POST (edit / delete / duplicate) */
  'GET /admin/matches/{id}.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'matches').then(function (a) {
      if (!a) { return; }
      return dbGet('/matches/' + safeKey(id)).then(function (m) {
        if (!m) { return errJson(res, 404, 'Match not found'); }
        ok(res, { match: matchPublic(m, true) });
      });
    });
  },
  'POST /admin/matches/{id}.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'matches').then(function (a) {
      if (!a) { return; }
      var action = String(body.action || 'edit');
      if (action === 'delete') {
        /* Shared executor (also used by the approvals engine) — the
         * delete + refund logic lives in deleteMatchById, not here. */
        return deleteMatchById(id, a).then(function (r) {
          ok(res, { message: 'Match deleted' +
            (r.refunded > 0 ? ' — ' + r.refunded + ' player(s) refunded' : ''), refunded: r.refunded });
        }).catch(function (e) {
          if (e.message === 'Match not found') { return errJson(res, 404, e.message); }
          throw e;
        });
      }
      if (action === 'duplicate') {
        return dbGet('/matches/' + safeKey(id)).then(function (m) {
          if (!m) { return errJson(res, 404, 'Match not found'); }
          var copy = clone(m);
          delete copy.id; delete copy.matchno; delete copy.room_id; delete copy.room_password;
          copy.joined = 0; copy.status = 'upcoming'; copy.results_submitted = false;
          return createMatch(copy, a).then(function (nm) {
            ok(res, { match: matchPublic(nm, true), message: 'Match duplicated' });
          });
        });
      }
      // edit
      return dbGet('/matches/' + safeKey(id)).then(function (m) {
        if (!m) { return errJson(res, 404, 'Match not found'); }
        var fields = ['matchtitle', 'title', 'gametype', 'matchtype', 'entryfee',
          'winprize', 'totalwinprize', 'perkill', 'timeanddate', 'date', 'time',
          'map', 'entrytype', 'limit_players', 'slots', 'status', 'prizes', 'matchjoin',
          /* v2.1: match image URL + room credentials editable from the
           * Admin match form (previously only via the Room screen). */
          'image', 'room_id', 'room_password'];
        var patch = {};
        fields.forEach(function (f) {
          if (body[f] !== undefined) { patch[f] = body[f]; }
        });
        if (patch.title && !patch.matchtitle) { patch.matchtitle = patch.title; }
        if (patch.matchtitle && !patch.title) { patch.title = patch.matchtitle; }
        if (patch.entryfee !== undefined) { patch.entryfee = num(patch.entryfee, 0); }
        if (patch.winprize !== undefined) { patch.winprize = num(patch.winprize, 0); }
        /* v2.1.1: normalize time fields on edit (same as createMatch).
         * If time/date change without timeanddate, rebuild timeanddate
         * from the new date + normalized time so it never goes stale. */
        if (patch.time !== undefined) {
          var nt = normTime12(patch.time);
          if (nt) { patch.time = nt; }
        }
        if (patch.timeanddate !== undefined) {
          var ntad = normTimeAndDate(patch.timeanddate);
          if (ntad) { patch.timeanddate = ntad; }
        }
        if (patch.timeanddate === undefined &&
            (patch.time !== undefined || patch.date !== undefined)) {
          var ed = patch.date !== undefined ? String(patch.date) : String(m.date || '');
          var et = patch.time !== undefined ? normTime12(patch.time) || String(patch.time)
            : normTime12(m.time || '') || String(m.time || '');
          if (ed && et) { patch.timeanddate = ed + ' ' + et; }
        }
        patch.updated_at = iso();
        return dbPatch('/matches/' + m.id, patch).then(function () {
          return dbGet('/matches/' + m.id).then(function (nm) {
            audit2('admin.match_edit', a.id, 'match ' + m.matchno + ' edited', m, nm);
            ok(res, { match: matchPublic(nm, true), message: 'Match updated' });
          });
        });
      });
    });
  },
  /* POST /admin/matches/{id}/room.php {room_id, room_password, release_at} */
  'POST /admin/matches/{id}/room.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'matches').then(function (a) {
      if (!a) { return; }
      return dbGet('/matches/' + safeKey(id)).then(function (m) {
        if (!m) { return errJson(res, 404, 'Match not found'); }
        var patch = { room_id: String(body.room_id || body.roomid || ''),
          room_password: String(body.room_password || body.roompassword || ''),
          room_released_at: body.release_at || iso(), updated_at: iso() };
        if (!patch.room_id) { return errJson(res, 400, 'room_id is required'); }
        return dbPatch('/matches/' + m.id, patch).then(function () {
          audit('admin.match_room', a.id, 'room set for match ' + m.matchno);
          ok(res, { message: 'Room details saved', room_id: patch.room_id });
        });
      });
    });
  },
  /* POST /admin/matches/{id}/results.php {winners:[{username|player_name, rank, prize, kills}], reopen?} */
  'POST /admin/matches/{id}/results.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'matches').then(function (a) {
      if (!a) { return; }
      return dbGet('/matches/' + safeKey(id)).then(function (m) {
        if (!m) { return errJson(res, 404, 'Match not found'); }
        if (m.results_submitted && !body.reopen) {
          return errJson(res, 400, 'Results already submitted for this match. Pass reopen:true to re-submit.');
        }
        var winners = body.winners || [];
        if (!Array.isArray(winners) || !winners.length) {
          return errJson(res, 400, 'winners array is required');
        }
        var month = new Date().toISOString().slice(0, 7);
        var totalPrize = 0;
        winners.forEach(function (w) { totalPrize += num(w.prize || w.amount, 0); });
        var rid = uid('res');
        var rec = { id: rid, match_id: m.id, matchno: m.matchno,
          matchtitle: m.matchtitle || '', month: month,
          winners: winners.map(function (w) {
            return { username: w.username || w.player_name || '', player_name: w.username || w.player_name || '',
              rank: int(w.rank, 0), prize: num(w.prize || w.amount, 0), kills: int(w.kills, 0) };
          }), total_prize: totalPrize, created_at: iso() };
        // pay out each winner (credit amountwon + balance), idempotent per result id
        var chain = Promise.resolve();
        rec.winners.forEach(function (w) {
          chain = chain.then(function () {
            return findUserByName(w.username).then(function (u) {
              if (!u) { return; }
              return applyWallet(u.id, function (wal) {
                wal.balance += w.prize; wal.amountwon += w.prize;
                wal.monthly_won = num(wal.monthly_won, 0) + w.prize;
                return { type: 'prize', amount: w.prize, note: 'Prize for match ' + m.matchno + ' rank ' + w.rank };
              }, { type: 'prize', reference: m.matchno });
            });
          });
        });
        return chain.then(function () {
          return dbPut('/results/' + rid, rec).then(function () {
            return dbPatch('/matches/' + m.id, { status: 'completed', results_submitted: true,
              results_id: rid, updated_at: iso() }).then(function () {
              audit('admin.match_results', a.id, 'results for ' + m.matchno + ' total=' + totalPrize);
              ok(res, { result: rec, message: 'Results submitted and prizes paid' });
            });
          });
        });
      });
    });
  },

  /* CRUD /admin/banners.php and /admin/banners/{id}.php */
  'GET /admin/banners.php': function (req, res) {
    return requireAdmin(req, res, 'banners').then(function (a) {
      if (!a) { return; }
      return dbList('/banners').then(function (list) {
        ok(res, { banners: list, total: list.length });
      });
    });
  },
  /* POST /admin/banners.php (create) — v1.2 (B1): a caller-supplied
   * action of "edit" must never be stored as the tap URL; action is
   * always the link (or "") at create time. */
  'POST /admin/banners.php': function (req, res, body) {
    return requireAdmin(req, res, 'banners').then(function (a) {
      if (!a) { return; }
      var id = uid('ban');
      var link = String(body.link || '');
      var act = String(body.action || '');
      if (act === 'edit' || !act) { act = link; }
      var b = { id: id, title: String(body.title || ''), image: String(body.image || body.image_url || ''),
        image_url: String(body.image || body.image_url || ''),
        link: link, action: act,
        order: int(body.order, 0),
        active: body.active !== false, created_at: iso() };
      return dbPut('/banners/' + id, b).then(function () {
        audit('admin.banner_create', a.id, 'banner ' + id);
        ok(res, { banner: b });
      });
    });
  },
  'GET /admin/banners/{id}.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'banners').then(function (a) {
      if (!a) { return; }
      return dbGet('/banners/' + safeKey(id)).then(function (b) {
        if (!b) { return errJson(res, 404, 'Banner not found'); }
        ok(res, { banner: b });
      });
    });
  },
  'POST /admin/banners/{id}.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'banners').then(function (a) {
      if (!a) { return; }
      var action = String(body.action || 'edit');
      if (action === 'delete') {
        return dbDelete('/banners/' + safeKey(id)).then(function () {
          audit('admin.banner_delete', a.id, 'banner ' + id);
          ok(res, { message: 'Banner deleted' });
        });
      }
      return dbGet('/banners/' + safeKey(id)).then(function (b) {
        if (!b) { return errJson(res, 404, 'Banner not found'); }
        var patch = {};
        /* v1.2 (B1): the Admin edit dialog sends action:"edit" as its edit
         * discriminator — NEVER store that as the banner's tap URL. An
         * incoming action of "edit" is dropped; a real link is stored in
         * both `link` and `action` (get_banners prefers action). */
        ['title', 'image', 'image_url', 'link', 'order', 'active'].forEach(function (f) {
          if (body[f] !== undefined) { patch[f] = body[f]; }
        });
        if (body.action !== undefined && body.action !== 'edit') {
          patch.action = body.action;
        }
        if (patch.link !== undefined && (body.action === undefined || body.action === 'edit')) {
          patch.action = patch.link;
        }
        /* v1.2 (B4): editing `image` also updates the duplicate `image_url`
         * so the record never goes stale. */
        if (patch.image !== undefined && patch.image_url === undefined) {
          patch.image_url = patch.image;
        }
        return dbPatch('/banners/' + id, patch).then(function () {
          ok(res, { message: 'Banner updated' });
        });
      });
    });
  },

  /* CRUD /admin/notices.php and /admin/notices/{id}.php */
  'GET /admin/notices.php': function (req, res) {
    return requireAdmin(req, res, 'notices').then(function (a) {
      if (!a) { return; }
      return dbList('/notices').then(function (list) {
        ok(res, { notices: list, total: list.length });
      });
    });
  },
  'POST /admin/notices.php': function (req, res, body) {
    return requireAdmin(req, res, 'notices').then(function (a) {
      if (!a) { return; }
      var id = uid('not');
      var n = { id: id, text: String(body.text || body.notice_text || ''),
        notice_text: String(body.text || body.notice_text || ''),
        title: String(body.title || ''),
        /* v1.2: diamond = URL opened by the notice dialog's diamond button
         * (get_notice.php returns it; default ''). */
        diamond: String(body.diamond || ''),
        active: body.active !== false, created_at: iso() };
      if (!n.text) { return errJson(res, 400, 'text is required'); }
      return dbPut('/notices/' + id, n).then(function () {
        audit('admin.notice_create', a.id, 'notice ' + id);
        ok(res, { notice: n });
      });
    });
  },
  'GET /admin/notices/{id}.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'notices').then(function (a) {
      if (!a) { return; }
      return dbGet('/notices/' + safeKey(id)).then(function (n) {
        if (!n) { return errJson(res, 404, 'Notice not found'); }
        ok(res, { notice: n });
      });
    });
  },
  'POST /admin/notices/{id}.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'notices').then(function (a) {
      if (!a) { return; }
      var action = String(body.action || 'edit');
      if (action === 'delete') {
        return dbDelete('/notices/' + safeKey(id)).then(function () {
          audit('admin.notice_delete', a.id, 'notice ' + id);
          ok(res, { message: 'Notice deleted' });
        });
      }
      return dbGet('/notices/' + safeKey(id)).then(function (n) {
        if (!n) { return errJson(res, 404, 'Notice not found'); }
        var patch = {};
        ['text', 'notice_text', 'title', 'diamond', 'active'].forEach(function (f) {
          if (body[f] !== undefined) { patch[f] = body[f]; }
        });
        if (patch.text && !patch.notice_text) { patch.notice_text = patch.text; }
        return dbPatch('/notices/' + id, patch).then(function () {
          ok(res, { message: 'Notice updated' });
        });
      });
    });
  },

  /* CRUD /admin/notifications.php (v1.4) — admin broadcast / targeted
   * in-app notifications. Rows land in /notifications, which the User
   * app's bell inbox reads via GET /get_notifications.php. id is numeric
   * epoch-millis and created_at is ISO-8601 (the app's hard requirements).
   * user_id 'all' (default) = broadcast to every user; a user id or
   * username targets one user only. Perm: 'notices' (same as notices). */
  'GET /admin/notifications.php': function (req, res) {
    return requireAdmin(req, res, 'notices').then(function (a) {
      if (!a) { return; }
      return dbList('/notifications').then(function (list) {
        list.sort(function (x, y) { return String(y.created_at || '').localeCompare(String(x.created_at || '')); });
        ok(res, { notifications: list, total: list.length });
      });
    });
  },
  'POST /admin/notifications.php': function (req, res, body) {
    return requireAdmin(req, res, 'notices').then(function (a) {
      if (!a) { return; }
      var title = String(body.title || '').trim();
      var nbody = String(body.body || body.text || '').trim();
      /* v2.2.3: two notification styles. "long" (default) = headline +
       * full text exactly as written; the inbox shows the first 2 lines
       * and expands to the whole text on tap. "short" = headline only —
       * body may be empty; the inbox row shows just the title and the
       * home-screen push shows just the headline. */
      var style = String(body.style || 'long').trim().toLowerCase();
      if (style !== 'short' && style !== 'long') { style = 'long'; }
      if (!title) { return errJson(res, 400, 'title is required'); }
      if (style === 'long' && !nbody) { return errJson(res, 400, 'body is required for a long notification'); }
      var category = String(body.category || 'announcements').trim();
      if (NOTIF_CATEGORIES.indexOf(category) < 0) {
        return errJson(res, 400, 'category must be one of: ' + NOTIF_CATEGORIES.join(', '));
      }
      var target = String(body.user_id || body.username || 'all').trim() || 'all';
      var resolve = Promise.resolve(target);
      if (target !== 'all') {
        /* Accept a user id directly, or a username (resolved to the id). */
        resolve = findUserById(target).then(function (u) {
          if (u) { return u.id; }
          return findUserByName(target).then(function (u2) {
            if (u2) { return u2.id; }
            return dbList('/users').then(function (all) {
              for (var i = 0; i < all.length; i++) {
                if (String(all[i].username || '').toLowerCase() === target.toLowerCase()) {
                  return all[i].id;
                }
              }
              return null;
            });
          });
        });
      }
      return resolve.then(function (userId) {
        if (userId === null) { return errJson(res, 404, 'User not found: ' + target); }
        var id = newNotificationId();
        var n = { id: id, user_id: userId, category: category, title: title,
          body: nbody, style: style, created_at: iso(), created_by: a.username };
        return dbPut('/notifications/' + id, n).then(function () {
          audit('admin.notification_create', a.id,
            'notification ' + id + ' to ' + userId + ' (' + category + ')');
          /* v4.0: webhook hook (best-effort, never blocks this call). */
          v4FireWebhooks('notification.create', { id: n.id, user_id: userId,
            title: title, body: nbody, category: category });
          /* Fire-and-forget home-screen push; the bell-inbox row above
           * is the fallback, so a push failure never fails this call. */
          fcmPushForNotification(n).then(function (r) {
            console.log('[fcm] notification ' + id + ' ' + JSON.stringify(r));
          }).catch(function (e) {
            console.error('[fcm] notification ' + id + ' failed:', e.message);
          });
          ok(res, { notification: n, message: 'Notification created' });
        });
      });
    });
  },
  'DELETE /admin/notifications/{id}.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'notices').then(function (a) {
      if (!a) { return; }
      return dbGet('/notifications/' + safeKey(id)).then(function (n) {
        if (!n) { return errJson(res, 404, 'Notification not found'); }
        return dbDelete('/notifications/' + safeKey(id)).then(function () {
          audit('admin.notification_delete', a.id, 'notification ' + id + ' deleted');
          ok(res, { message: 'Notification deleted' });
        });
      });
    });
  },

  /* CRUD /admin/subadmins.php — master + admin_create only */
  'GET /admin/subadmins.php': function (req, res) {
    return requireAdmin(req, res, 'admin_create').then(function (a) {
      if (!a) { return; }
      return dbList('/admins').then(function (list) {
        ok(res, { subadmins: list.map(publicAdmin), total: list.length });
      });
    });
  },
  'POST /admin/subadmins.php': function (req, res, body) {
    return requireAdmin(req, res, 'admin_create').then(function (a) {
      if (!a) { return; }
      var username = String(body.username || '').trim();
      var password = String(body.password || '');
      if (!username || !password || password.length < 6) {
        return errJson(res, 400, 'username and password (6+ chars) are required');
      }
      return dbGet('/admins_by_name/' + safeKey(username.toLowerCase())).then(function (idx) {
        if (idx && idx.uid) { return errJson(res, 409, 'Admin username already taken'); }
        var perms = {};
        ALL_PERMS.forEach(function (p) { perms[p] = !!(body.permissions && body.permissions[p]); });
        var id = uid('adm');
        var sub = { id: id, username: username, role: 'subadmin',
          password_hash: hashPassword(password), permissions: perms, created_at: iso() };
        return dbPut('/admins/' + id, sub).then(function () {
          return dbPut('/admins_by_name/' + safeKey(username.toLowerCase()), { uid: id });
        }).then(function () {
          audit2('admin.subadmin_create', a.id, 'subadmin ' + username, null, publicAdmin(sub));
          ok(res, { subadmin: publicAdmin(sub) });
        });
      });
    });
  },
  /* GET/POST /admin/subadmins/{id}.php — edit permissions (never your own) */
  'GET /admin/subadmins/{id}.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'admin_create').then(function (a) {
      if (!a) { return; }
      return dbGet('/admins/' + safeKey(id)).then(function (s) {
        if (!s) { return errJson(res, 404, 'Sub-admin not found'); }
        ok(res, { subadmin: publicAdmin(s) });
      });
    });
  },
  'POST /admin/subadmins/{id}.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'admin_create').then(function (a) {
      if (!a) { return; }
      if (a.id === id) {
        return errJson(res, 403, 'You cannot change your own permissions');
      }
      return dbGet('/admins/' + safeKey(id)).then(function (s) {
        if (!s) { return errJson(res, 404, 'Sub-admin not found'); }
        if (s.role === 'master') { return errJson(res, 403, 'The master admin cannot be edited here'); }
        var action = String(body.action || 'edit');
        if (action === 'delete') {
          /* v1.4: HARD delete — remove the record AND the username index
           * so the username can be re-created. (Previously delete was a
           * soft-disable and the name stayed reserved, 409 on re-create.) */
          return dbDelete('/admins/' + id).then(function () {
            return dbDelete('/admins_by_name/' + safeKey(String(s.username).toLowerCase()));
          }).then(function () {
            audit('admin.subadmin_delete', a.id, 'subadmin ' + s.username + ' hard-deleted');
            ok(res, { message: 'Sub-admin deleted' });
          });
        }
        if (action === 'disable') {
          return dbPatch('/admins/' + id, { disabled: true }).then(function () {
            audit('admin.subadmin_disable', a.id, 'subadmin ' + s.username + ' disabled');
            ok(res, { message: 'Sub-admin disabled' });
          });
        }
        if (action === 'enable') {
          return dbPatch('/admins/' + id, { disabled: false }).then(function () {
            audit('admin.subadmin_enable', a.id, 'subadmin ' + s.username + ' enabled');
            ok(res, { message: 'Sub-admin enabled' });
          });
        }
        /* v1.4: permissions AND password may be applied in ONE edit call
         * (previously the permissions branch returned early, so a request
         * carrying both silently dropped the password change). */
        var changed = [];
        var chain = Promise.resolve();
        if (body.permissions) {
          chain = chain.then(function () {
            var beforePerms = clone(s.permissions || {});
            var perms = clone(s.permissions || {});
            ALL_PERMS.forEach(function (p) {
              if (body.permissions[p] !== undefined) { perms[p] = !!body.permissions[p]; }
            });
            return dbPatch('/admins/' + id, { permissions: perms }).then(function () {
              changed.push('permissions');
              audit2('admin.subadmin_edit', a.id, 'subadmin ' + s.username + ' permissions updated', beforePerms, perms);
            });
          });
        }
        if (body.password && String(body.password).length >= 6) {
          chain = chain.then(function () {
            return dbPatch('/admins/' + id, { password_hash: hashPassword(String(body.password)) }).then(function () {
              changed.push('password');
              /* Never store a hash (or anything derived from it) in a log
               * row — the before/after here is only a changed-flag. */
              audit2('admin.subadmin_password_reset', a.id, 'subadmin ' + s.username + ' password reset',
                { password_changed: false }, { password_changed: true });
            });
          });
        } else if (body.password) {
          return errJson(res, 400, 'Password must be at least 6 characters');
        }
        if (!body.permissions && !body.password) {
          return errJson(res, 400, 'Nothing to update (permissions, password, or action)');
        }
        return chain.then(function () {
          ok(res, { message: 'Sub-admin updated (' + changed.join(' + ') + ')' });
        });
      });
    });
  },

  /* GET/POST /admin/settings.php */
  'GET /admin/settings.php': function (req, res) {
    return requireAdmin(req, res, 'settings').then(function (a) {
      if (!a) { return; }
      return getSettings().then(function (s) { ok(res, { settings: s }); });
    });
  },
  'POST /admin/settings.php': function (req, res, body) {
    return requireAdmin(req, res, 'settings').then(function (a) {
      if (!a) { return; }
      var patch = {};
      ['maintenance', 'maintenance_message', 'support_number', 'whatsapp_link', 'payment', 'addmoney',
       'withdraw', 'app_update', 'payment_images', 'payment_instructions',
       'rules', 'developers', 'referral', 'deposit_bonus', 'leaderboard'].forEach(function (f) {
        if (body[f] !== undefined) { patch[f] = body[f]; }
      });
      if (!Object.keys(patch).length) { return errJson(res, 400, 'No settings fields provided'); }
      return getSettings().then(function (cur) {
        var before = {};
        Object.keys(patch).forEach(function (k) { before[k] = cur[k]; });
        return dbPatch('/settings', patch).then(function () {
          audit2('admin.settings', a.id, 'settings updated: ' + Object.keys(patch).join(','), before, patch);
          ok(res, { message: 'Settings saved' });
        });
      });
    });
  },

  /* ---------- IMAGE HOSTING (v1.2) ---------- */
  /* POST /admin/images.php {slot, base64, content_type}
   * slot: one of the 6 working payment slots, or "banner" (home banner),
   * or "match" (v2.1: match card image — no settings wiring, same as
   * "banner"; the URL is stored on the match record's image field). */
  'POST /admin/images.php': function (req, res, body) {
    return requireAdmin(req, res, 'settings').then(function (a) {
      if (!a) { return; }
      var slot = String(body.slot || '').trim();
      if (PAYMENT_IMAGE_SLOTS.indexOf(slot) < 0 && slot !== 'banner' && slot !== 'match') {
        return errJson(res, 400, 'Invalid slot. Must be one of: ' +
          PAYMENT_IMAGE_SLOTS.join(', ') + ', "banner" or "match"');
      }
      var b64 = String(body.base64 || '');
      if (!b64) { return errJson(res, 400, 'base64 image data is required'); }
      var buf;
      try { buf = Buffer.from(b64, 'base64'); } catch (e) {
        return errJson(res, 400, 'base64 is not valid');
      }
      if (!buf.length || !isWebp(buf)) {
        return errJson(res, 400, 'Image must be a valid WebP file (RIFF/WEBP magic bytes)');
      }
      if (buf.length > IMAGE_MAX_BYTES) {
        return errJson(res, 400, 'Image is too large: ' + buf.length +
          ' bytes (max ' + IMAGE_MAX_BYTES + ' bytes / 500KB)');
      }
      var today = iso().slice(0, 10);
      var counterPath = '/image_uploads/' + safeKey(a.id) + '/' + today;
      return dbGet(counterPath).then(function (rec) {
        var count = rec && rec.count ? int(rec.count, 0) : 0;
        if (count >= IMAGE_DAILY_LIMIT) {
          return errJson(res, 429, 'Daily image upload limit reached (' +
            IMAGE_DAILY_LIMIT + ' per day). Try again tomorrow.');
        }
        var tryName = function () {
          var name = genImageFilename(slot);
          return dbGet('/images/' + safeKey(name)).then(function (ex) {
            if (ex) { return tryName(); }
            return name;
          });
        };
        return tryName().then(function (filename) {
          var url = imageUrl(filename);
          /* v3.0 §13: store the SHA-256 of the image bytes at upload time
           * so the Asset Library can spot duplicates without re-reading. */
          var hash = crypto.createHash('sha256').update(buf).digest('hex');
          var record = { filename: filename, slot: slot, content_type: 'image/webp',
            size: buf.length, hash: hash,
            created_at: iso(), created_by: a.id, data: b64 };
          return dbPut('/images/' + safeKey(filename), record).then(function () {
            return dbPut(counterPath, { count: count + 1, updated_at: iso() });
          }).then(function () {
            if (PAYMENT_BANNER_SLOTS.indexOf(slot) >= 0) {
              var o1 = {}; o1[slot] = url;
              return dbPatch('/settings/payment_images', o1);
            }
            if (PAYMENT_GUIDE_SLOTS.indexOf(slot) >= 0) {
              var o2 = {}; o2[slot] = url;
              return dbPatch('/settings/payment_instructions', o2);
            }
            return null; /* "banner" slot: no settings wiring (home
              banners are separate /banners records pointing at the URL) */
          }).then(function () {
            audit('admin.image_upload', a.id, 'image ' + filename + ' slot=' + slot);
            ok(res, { url: url, filename: filename, slot: slot, hash: hash });
          });
        });
      });
    });
  },
  /* GET /admin/images.php — list stored images, newest first (no base64 payload). */
  'GET /admin/images.php': function (req, res) {
    return requireAdmin(req, res, 'settings').then(function (a) {
      if (!a) { return; }
      return dbList('/images').then(function (list) {
        var out = list.map(function (im) {
          var fn = im.filename || im.id;
          return { filename: fn, slot: im.slot || '', size: num(im.size, 0),
            created_at: im.created_at || '', created_by: im.created_by || '',
            url: imageUrl(fn) };
        });
        out.sort(function (x, y) {
          return String(y.created_at || '').localeCompare(String(x.created_at || ''));
        });
        ok(res, { images: out, total: out.length });
      });
    });
  },
  /* DELETE /admin/images.php?file=<filename> — delete the RTDB entry and
   * clear the settings slot if it currently points at this file's URL. */
  'DELETE /admin/images.php': function (req, res, body, raw, query) {
    return requireAdmin(req, res, 'settings').then(function (a) {
      if (!a) { return; }
      var file = String((query && query.file) || body.file || '');
      if (!IMAGE_FILE_RE.test(file)) {
        return errJson(res, 400, 'Invalid filename. Expected <slot>_<digits>_<6hex>.webp');
      }
      return dbGet('/images/' + safeKey(file)).then(function (rec) {
        if (!rec) { return errJson(res, 404, 'Image not found'); }
        var url = imageUrl(file);
        return dbDelete('/images/' + safeKey(file)).then(function () {
          var slot = rec.slot || '';
          var clear = Promise.resolve();
          if (PAYMENT_BANNER_SLOTS.indexOf(slot) >= 0) {
            clear = getSettings().then(function (s) {
              if ((s.payment_images || {})[slot] === url) {
                var o = {}; o[slot] = ''; return dbPatch('/settings/payment_images', o);
              }
            });
          } else if (PAYMENT_GUIDE_SLOTS.indexOf(slot) >= 0) {
            clear = getSettings().then(function (s) {
              if ((s.payment_instructions || {})[slot] === url) {
                var o = {}; o[slot] = ''; return dbPatch('/settings/payment_instructions', o);
              }
            });
          }
          return clear.then(function () {
            audit('admin.image_delete', a.id, 'image ' + file + ' deleted');
            ok(res, { message: 'Image deleted', filename: file });
          });
        });
      });
    });
  },

  /* GET /admin/logs.php (?limit=) */
  'GET /admin/logs.php': function (req, res, body, raw, query) {
    return requireAdmin(req, res, 'logs').then(function (a) {
      if (!a) { return; }
      return dbList('/logs').then(function (list) {
        list.sort(function (x, y) { return String(y.created_at || '').localeCompare(String(x.created_at || '')); });
        var limit = Math.max(1, Math.min(200, int(query.limit, 50)));
        ok(res, { logs: list.slice(0, limit), total: list.length });
      });
    });
  },

  /* GET /admin/reports.php?period=daily|weekly|monthly (v2.0) — perm 'logs'.
   * Period windows are UTC dates from the created_at ISO prefix
   * (YYYY-MM-DD): daily = today; weekly = last 7 days incl today;
   * monthly = last 30 days incl today. net = approved deposits sum minus
   * approved withdrawals sum. daily[] rows are per UTC day in the window
   * with APPROVED deposits/withdrawals sums and new users that day. */
  'GET /admin/reports.php': function (req, res, body, raw, query) {
    return requireAdmin(req, res, 'logs').then(function (a) {
      if (!a) { return; }
      var period = String((query && query.period) || 'daily');
      if (period !== 'daily' && period !== 'weekly' && period !== 'monthly') {
        return errJson(res, 400, 'Invalid period (daily|weekly|monthly)');
      }
      var range = periodRange(period);
      return Promise.all([dbList('/deposits'), dbList('/withdrawals'),
        dbList('/users'), dbList('/matches')]).then(function (r) {
        var deps = r[0], wds = r[1], users = r[2], matches = r[3];
        var agg = function (list) {
          var o = { count: 0, approved_count: 0, approved_sum: 0,
            pending_count: 0, pending_sum: 0, rejected_count: 0 };
          list.forEach(function (x) {
            if (!inDateRange(x.created_at, range.from, range.to)) { return; }
            o.count++;
            if (x.status === 'approved') { o.approved_count++; o.approved_sum += num(x.amount, 0); }
            else if (x.status === 'pending') { o.pending_count++; o.pending_sum += num(x.amount, 0); }
            else if (x.status === 'rejected') { o.rejected_count++; }
          });
          return o;
        };
        var depAgg = agg(deps), wdAgg = agg(wds);
        var newUsers = users.filter(function (u) {
          return inDateRange(u.created_at, range.from, range.to); }).length;
        var inRange = matches.filter(function (m) {
          return inDateRange(m.created_at, range.from, range.to); });
        var played = inRange.filter(function (m) { return m.status === 'completed'; }).length;
        var days = [];
        var cur = new Date(range.from + 'T00:00:00Z');
        var end = new Date(range.to + 'T00:00:00Z');
        while (cur <= end) {
          var d = dateStr(cur);
          var ds = 0, ws = 0;
          deps.forEach(function (x) {
            if (x.status === 'approved' && String(x.created_at || '').slice(0, 10) === d) {
              ds += num(x.amount, 0); } });
          wds.forEach(function (x) {
            if (x.status === 'approved' && String(x.created_at || '').slice(0, 10) === d) {
              ws += num(x.amount, 0); } });
          var nu = users.filter(function (u) {
            return String(u.created_at || '').slice(0, 10) === d; }).length;
          days.push({ date: d, deposits_sum: ds, withdrawals_sum: ws, new_users: nu });
          cur = new Date(cur.getTime() + 24 * 3600 * 1000);
        }
        ok(res, { period: period, from: range.from, to: range.to,
          deposits: depAgg, withdrawals: wdAgg,
          net: depAgg.approved_sum - wdAgg.approved_sum,
          new_users: newUsers, matches_played: played,
          matches_created: inRange.length, daily: days });
      });
    });
  },

  /* GET /admin/backup.php (v2.0) — perm 'settings'. Export of the
   * admin-editable config only: settings + banners + notices. NEVER
   * includes users, admins, sessions, transactions, logs, or any
   * passwords/tokens/keys. */
  'GET /admin/backup.php': function (req, res) {
    return requireAdmin(req, res, 'settings').then(function (a) {
      if (!a) { return; }
      return Promise.all([getSettings(), dbList('/banners'), dbList('/notices')]).then(function (r) {
        ok(res, { backup: { version: 2, exported_at: iso(), settings: r[0],
          banners: r[1], notices: r[2] } });
      });
    });
  },
  /* POST /admin/backup.php (v2.0) — perm 'settings'. MERGE import, never
   * destructive: settings are field-patched (top-level keys only),
   * banners/notices are upserted by id; rows not in the file are left
   * alone and nothing is deleted. */
  'POST /admin/backup.php': function (req, res, body) {
    return requireAdmin(req, res, 'settings').then(function (a) {
      if (!a) { return; }
      var backup = body.backup;
      if (!isObj(backup)) { return errJson(res, 400, 'backup object is required'); }
      if (backup.settings !== undefined && !isObj(backup.settings)) {
        return errJson(res, 400, 'backup.settings must be an object');
      }
      var checkArr = function (v) {
        if (v === undefined) { return true; }
        if (!Array.isArray(v)) { return false; }
        for (var i = 0; i < v.length; i++) { if (!isObj(v[i])) { return false; } }
        return true;
      };
      if (!checkArr(backup.banners)) {
        return errJson(res, 400, 'backup.banners must be an array of objects');
      }
      if (!checkArr(backup.notices)) {
        return errJson(res, 400, 'backup.notices must be an array of objects');
      }
      var imported = { settings: false, banners: 0, notices: 0 };
      var jobs = [];
      if (backup.settings !== undefined) {
        imported.settings = true;
        jobs.push(dbPatch('/settings', backup.settings));
      }
      var upsertAll = function (coll, items, key) {
        var ps = [];
        (items || []).forEach(function (item) {
          var id = String(item.id || '');
          if (!id) { return; }
          var rec = clone(item); delete rec._key;
          ps.push(dbPut('/' + coll + '/' + safeKey(id), rec).then(function () {
            imported[key]++;
          }));
        });
        return Promise.all(ps);
      };
      jobs.push(upsertAll('banners', backup.banners, 'banners'));
      jobs.push(upsertAll('notices', backup.notices, 'notices'));
      return Promise.all(jobs).then(function () {
        audit('admin.backup_import', a.id, 'backup import settings=' + imported.settings +
          ' banners=' + imported.banners + ' notices=' + imported.notices);
        ok(res, { message: 'Backup imported', imported: imported });
      });
    });
  },

  /* GET /admin/leaderboard.php — monthly + all-time top 20, prize config,
   * current month, distributions, winners history. Admin-auth only (perm 'settings'). */
  'GET /admin/leaderboard.php': function (req, res) {
    return requireAdmin(req, res, 'settings').then(function (a) {
      if (!a) { return; }
      return getSettings().then(function (s) {
        return Promise.all([topRows('monthly', 20), topRows('alltime', 20),
          dbList('/leaderboard_history'), dbList('/leaderboard_distributions')]).then(function (r) {
          ok(res, { month: currentMonthStr(), leaderboard: s.leaderboard || {},
            total_prize: num((s.leaderboard || {}).total_prize, 0),
            prizes: ((s.leaderboard || {}).prizes) || [],
            monthly: r[0], alltime: r[1], history: r[2], distributions: r[3] });
        });
      });
    });
  },
  /* POST /admin/leaderboard.php {action: distribute|reset}
   * distribute: credit the CURRENT month's top-10 per the configured prizes.
   * Idempotent: a /leaderboard_distributions/{month} record blocks a re-run.
   * reset: force the lazy monthly reset now (archive + zero monthly_won). */
  'POST /admin/leaderboard.php': function (req, res, body) {
    return requireAdmin(req, res, 'settings').then(function (a) {
      if (!a) { return; }
      var action = String(body.action || '');
      if (action === 'reset') {
        return maybeResetMonthly().then(function (r) {
          audit('admin.leaderboard_reset', a.id, 'monthly reset -> ' + r.month);
          ok(res, { message: r.reset ? 'Monthly leaderboard reset and archived' : 'Already current month, nothing to reset', reset: r });
        });
      }
      if (action !== 'distribute') { return errJson(res, 400, 'Unknown action (distribute|reset)'); }
      var month = currentMonthStr();
      return dbGet('/leaderboard_distributions/' + month).then(function (done) {
        if (done) { return errJson(res, 400, 'Monthly prizes for ' + month + ' were already distributed'); }
        return getSettings().then(function (s) {
          var prizes = ((s.leaderboard || {}).prizes) || [];
          return topRows('monthly', 10).then(function (rows) {
            var paid = rows.filter(function (r) { return num(prizes[r.rank - 1], 0) > 0 && num(r.score, 0) > 0; });
            var credits = paid.map(function (r) {
              var prize = num(prizes[r.rank - 1], 0);
              return applyWallet(r.user_id, function (w) {
                w.balance += prize; w.amountwon += prize;
                return { type: 'leaderboard_prize', amount: prize,
                  note: 'Leaderboard prize rank ' + r.rank + ' (' + month + ')' };
              }, { type: 'leaderboard_prize', reference: 'lb-' + month + '-r' + r.rank });
            });
            return Promise.all(credits).then(function () {
              var winners = paid.map(function (r) {
                return { user_id: r.user_id, username: r.username, rank: r.rank,
                  amount_won: num(r.score, 0), prize: num(prizes[r.rank - 1], 0), month: month };
              });
              var dist = { month: month, total_prize: num((s.leaderboard || {}).total_prize, 0),
                winners: winners, distributed_by: a.username, distributed_at: iso() };
              return dbPut('/leaderboard_distributions/' + month, dist).then(function () {
                return dbPut('/leaderboard_history/' + month, {
                  month: month, total_prize: dist.total_prize, winners: winners,
                  archived_at: iso(), distributed: true }).then(function () {
                  audit('admin.leaderboard_distribute', a.id,
                    'distributed ' + month + ' prizes to ' + winners.length + ' winners');
                  ok(res, { message: 'Monthly prizes distributed to ' + winners.length + ' winners',
                    distribution: dist });
                });
              });
            });
          });
        });
      });
    });
  },

  /* ================= v3.0 §1 — COMMAND CENTER (perm 'command') ================= */
  'GET /admin/command/overview.php': function (req, res) {
    return requireAdmin(req, res, 'command').then(function (a) {
      if (!a) { return; }
      return Promise.all([dbList('/deposits'), dbList('/withdrawals'), dbList('/approvals'),
        dbList('/tickets'), dbList('/admin_tasks'), dbList('/admin_sessions'),
        dbList('/security_events'), dbList('/logs')]).then(function (r) {
        var deps = r[0], wds = r[1], apprs = r[2], ticks = r[3], tasks = r[4],
          asess = r[5], secs = r[6], logs = r[7];
        var now = Date.now();
        var pendDeps = deps.filter(function (d) { return d.status === 'pending'; });
        var pendWds = wds.filter(function (w) { return w.status === 'pending'; });
        var pendAppr = apprs.filter(function (x) { return x.status === 'pending'; });
        var openTicks = ticks.filter(function (t) { return t.status === 'open' || t.status === 'in_progress'; });
        var overdue = tasks.filter(function (t) {
          return t.status !== 'done' && t.due_at && Date.parse(String(t.due_at)) < now;
        });
        var failed24 = secs.filter(function (s) {
          return s.type === 'failed_login' && Date.parse(String(s.created_at || '')) > now - 24 * 3600 * 1000;
        }).length;
        var activeSess = asess.filter(function (s) { return !s.expires_at || s.expires_at > now; }).length;
        logs.sort(function (x, y) { return String(y.created_at || '').localeCompare(String(x.created_at || '')); });
        var alerts = [];
        if (failed24 > 5) {
          alerts.push({ level: 'high', text: 'Failed admin logins in 24h: ' + failed24, at: iso() });
        }
        pendDeps.forEach(function (d) {
          if (Date.parse(String(d.created_at || '')) < now - 2 * 3600 * 1000) {
            alerts.push({ level: 'medium', text: 'Deposit pending over 2h: ৳' + num(d.amount, 0) +
              ' from ' + (d.username || d.user_id || '') + ' (' + d.id + ')', at: d.created_at || '' });
          }
        });
        if (pendAppr.length) {
          alerts.push({ level: 'medium', text: pendAppr.length + ' approval(s) awaiting a master decision', at: iso() });
        }
        ok(res, { pending_deposits: pendDeps.length, pending_withdrawals: pendWds.length,
          pending_approvals: pendAppr.length, open_tickets: openTicks.length,
          overdue_tasks: overdue.length, active_admin_sessions: activeSess,
          failed_logins_24h: failed24, recent_logs: logs.slice(0, 20), alerts: alerts });
      });
    });
  },
  'GET /admin/command/search.php': function (req, res, body, raw, query) {
    return requireAdmin(req, res, 'command').then(function (a) {
      if (!a) { return; }
      var q = String((query && query.q) || '').trim();
      if (!q) { return errJson(res, 400, 'q is required'); }
      var ql = q.toLowerCase();
      return Promise.all([dbList('/users'), dbList('/matches'), dbList('/transactions'),
        dbList('/logs')]).then(function (r) {
        var users = r[0].filter(function (u) {
          return (u.username || '').toLowerCase().indexOf(ql) >= 0 ||
            (u.email || '').toLowerCase().indexOf(ql) >= 0 ||
            (u.phone || '').indexOf(q) >= 0;
        }).slice(0, 10).map(publicUser);
        var matches = r[1].filter(function (m) {
          return String(m.matchno || '').indexOf(q) >= 0 ||
            (m.matchtitle || m.title || '').toLowerCase().indexOf(ql) >= 0;
        }).slice(0, 10);
        var txs = r[2].filter(function (t) {
          return String(t.id || '').indexOf(q) >= 0 ||
            (t.reference || '').toLowerCase().indexOf(ql) >= 0;
        }).slice(0, 10);
        var logs = r[3].filter(function (l) {
          return (l.detail || '').toLowerCase().indexOf(ql) >= 0 ||
            (l.action || '').toLowerCase().indexOf(ql) >= 0;
        }).slice(0, 10);
        ok(res, { users: users, matches: matches, transactions: txs, logs: logs });
      });
    });
  },

  /* ================= v3.0 §2 — USER INTELLIGENCE (perm 'intel') ================= */
  'GET /admin/users/intel.php': function (req, res) {
    return requireAdmin(req, res, 'intel').then(function (a) {
      if (!a) { return; }
      return loadIntelData().then(function (D) {
        var now = Date.now();
        var dayMs = 24 * 3600 * 1000;
        var statsById = {};
        var rows = D.users.map(function (u) {
          var st = computeUserStats(u, D);
          statsById[u.id] = st;
          return { id: u.id, username: u.username, email: u.email || '',
            phone: u.phone || '', created_at: u.created_at || '',
            deposits_total: st.deposits_total, withdrawals_total: st.withdrawals_total,
            ltv: st.ltv, joins: st.joins, wins: st.wins,
            last_active_at: st.last_active_at, engagement: st.engagement,
            risk: st.risk, devices: st.devices };
        });
        var active = function (ms) {
          return rows.filter(function (r) {
            return Date.parse(String(r.last_active_at || '')) > now - ms;
          }).length;
        };
        var active7 = active(7 * dayMs), active30 = active(30 * dayMs);
        var inactive30 = rows.length - active30;
        var returning = 0, oneTime = 0;
        D.users.forEach(function (u) {
          var st = statsById[u.id];
          var acts = st.logins + st.joins;
          if (acts >= 2) { returning++; }
          else if (acts === 1) { oneTime++; }
        });
        var funnel = lastNDays(14).map(function (d) {
          return { date: d, registrations: D.users.filter(function (u) {
            return String(u.created_at || '').slice(0, 10) === d;
          }).length };
        });
        var cohortMap = {};
        D.users.forEach(function (u) {
          var wk = isoWeekOf(u.created_at);
          if (!wk) { return; }
          if (!cohortMap[wk]) { cohortMap[wk] = { week: wk, users: 0, active_7d: 0, active_30d: 0 }; }
          var c = cohortMap[wk];
          c.users++;
          var created = Date.parse(String(u.created_at || ''));
          var last = Date.parse(String(statsById[u.id].last_active_at || ''));
          if (!isNaN(created) && !isNaN(last)) {
            if (last <= created + 7 * dayMs) { c.active_7d++; }
            if (last <= created + 30 * dayMs) { c.active_30d++; }
          }
        });
        var cohorts = Object.keys(cohortMap).map(function (k) { return cohortMap[k]; });
        cohorts.sort(function (x, y) { return String(x.week).localeCompare(String(y.week)); });
        ok(res, { summary: { total_users: rows.length, active_7d: active7,
          active_30d: active30, inactive_30d: inactive30,
          returning_users: returning, one_time_users: oneTime },
          funnel: funnel, cohorts: cohorts, users: rows });
      });
    });
  },
  'GET /admin/users/intel/compare.php': function (req, res, body, raw, query) {
    return requireAdmin(req, res, 'intel').then(function (a) {
      if (!a) { return; }
      var ida = String((query && query.a) || ''), idb = String((query && query.b) || '');
      if (!ida || !idb) { return errJson(res, 400, 'a and b user ids are required'); }
      return loadIntelData().then(function (D) {
        var ua = null, ub = null;
        D.users.forEach(function (u) {
          if (u.id === ida) { ua = u; }
          if (u.id === idb) { ub = u; }
        });
        if (!ua || !ub) { return errJson(res, 404, 'One or both users not found'); }
        var pack = function (u) {
          var st = computeUserStats(u, D);
          return { user: publicUser(u), stats: st };
        };
        ok(res, { a: pack(ua), b: pack(ub) });
      });
    });
  },
  'GET /admin/users/intel/{id}.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'intel').then(function (a) {
      if (!a) { return; }
      return loadIntelData().then(function (D) {
        var u = null;
        D.users.forEach(function (x) { if (x.id === id) { u = x; } });
        if (!u) { return errJson(res, 404, 'User not found'); }
        var st = computeUserStats(u, D);
        ok(res, { user: publicUser(u), stats: st, timeline: userTimeline(u, D) });
      });
    });
  },

  /* ================= v3.0 §3 — TOURNAMENTS (perm 'tournaments') ================= */
  'GET /admin/tournaments.php': function (req, res) {
    return requireAdmin(req, res, 'tournaments').then(function (a) {
      if (!a) { return; }
      return Promise.all([dbList('/tournaments'), dbList('/tournament_teams'),
        dbList('/bracket_matches')]).then(function (r) {
        var list = r[0], teams = r[1], bms = r[2];
        list.sort(function (x, y) { return String(y.created_at || '').localeCompare(String(x.created_at || '')); });
        ok(res, { tournaments: list.map(function (t) {
          var tc = teams.filter(function (x) { return x.tournament_id === t.id; }).length;
          var done = bms.filter(function (x) { return x.tournament_id === t.id && x.status === 'done'; });
          var rounds = {};
          done.forEach(function (x) { rounds[x.round + ':' + (x.bracket || 'winners')] = true; });
          return { id: t.id, name: t.name, format: t.format, size: t.size,
            status: t.status, game_type: t.game_type || '', champion: t.champion || '',
            created_at: t.created_at || '', created_by: t.created_by || '',
            teams_count: tc, rounds_played: Object.keys(rounds).length };
        }), total: list.length });
      });
    });
  },
  'POST /admin/tournaments.php': function (req, res, body) {
    return requireAdmin(req, res, 'tournaments').then(function (a) {
      if (!a) { return; }
      var name = String(body.name || '').trim();
      var format = String(body.format || 'single');
      var size = int(body.size, 0);
      if (!name) { return errJson(res, 400, 'name is required'); }
      if (format !== 'single' && format !== 'double' && format !== 'roundrobin') {
        return errJson(res, 400, 'format must be single, double or roundrobin');
      }
      if (size !== 4 && size !== 8 && size !== 16) {
        return errJson(res, 400, 'size must be 4, 8 or 16');
      }
      var id = uid('trn');
      var t = { id: id, name: name, format: format, size: size,
        game_type: String(body.game_type || ''), status: 'registration',
        champion: '', created_at: iso(), created_by: a.username };
      return dbPut('/tournaments/' + id, t).then(function () {
        audit2('admin.tournament_create', a.id, 'tournament ' + name + ' (' + format + ' x' + size + ')', null, t);
        ok(res, { tournament: t, message: 'Tournament created' });
      });
    });
  },
  'GET /admin/tournaments/{id}.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'tournaments').then(function (a) {
      if (!a) { return; }
      return dbGet('/tournaments/' + safeKey(id)).then(function (t) {
        if (!t) { return errJson(res, 404, 'Tournament not found'); }
        return Promise.all([dbList('/tournament_teams'), dbList('/bracket_matches')]).then(function (r) {
          var teams = r[0].filter(function (x) { return x.tournament_id === t.id; });
          var bracket = r[1].filter(function (x) { return x.tournament_id === t.id; });
          bracket.sort(function (x, y) {
            return int(x.round, 0) - int(y.round, 0) ||
              String(x.bracket || '').localeCompare(String(y.bracket || '')) ||
              int(x.position, 0) - int(y.position, 0);
          });
          ok(res, { tournament: t, teams: teams, bracket: bracket });
        });
      });
    });
  },
  'POST /admin/tournaments/{id}/teams.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'tournaments').then(function (a) {
      if (!a) { return; }
      var userId = String(body.user_id || '');
      if (!userId) { return errJson(res, 400, 'user_id is required'); }
      return dbGet('/tournaments/' + safeKey(id)).then(function (t) {
        if (!t) { return errJson(res, 404, 'Tournament not found'); }
        if (t.status !== 'registration') {
          return errJson(res, 400, 'Registration is closed (tournament is ' + t.status + ')');
        }
        return findUserById(userId).then(function (u) {
          if (!u) { return errJson(res, 404, 'User not found'); }
          return dbList('/tournament_teams').then(function (teams) {
            var mine = teams.filter(function (x) { return x.tournament_id === t.id; });
            var dupe = mine.some(function (x) { return x.user_id === u.id; });
            if (dupe) { return errJson(res, 400, 'This user is already registered in the tournament'); }
            if (mine.length >= int(t.size, 0)) {
              return errJson(res, 400, 'Tournament is full (' + t.size + ' teams)');
            }
            var tid = uid('tm');
            var team = { id: tid, tournament_id: t.id, user_id: u.id,
              team_name: u.username, created_at: iso() };
            return dbPut('/tournament_teams/' + tid, team).then(function () {
              audit('admin.tournament_team_add', a.id, 'team ' + u.username + ' joined tournament ' + t.name);
              ok(res, { team: team, message: 'Team registered' });
            });
          });
        });
      });
    });
  },
  'DELETE /admin/tournaments/{id}/teams.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'tournaments').then(function (a) {
      if (!a) { return; }
      var teamId = String(body.team_id || (query && query.team_id) || '');
      if (!teamId) { return errJson(res, 400, 'team_id is required'); }
      return dbGet('/tournaments/' + safeKey(id)).then(function (t) {
        if (!t) { return errJson(res, 404, 'Tournament not found'); }
        if (t.status !== 'registration') {
          return errJson(res, 400, 'Teams can only be removed during registration');
        }
        return dbGet('/tournament_teams/' + safeKey(teamId)).then(function (team) {
          if (!team || team.tournament_id !== t.id) {
            return errJson(res, 404, 'Team not found in this tournament');
          }
          return dbDelete('/tournament_teams/' + safeKey(teamId)).then(function () {
            audit('admin.tournament_team_remove', a.id, 'team ' + (team.team_name || teamId) + ' removed from ' + t.name);
            ok(res, { message: 'Team removed' });
          });
        });
      });
    });
  },
  'POST /admin/tournaments/{id}/seed.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'tournaments').then(function (a) {
      if (!a) { return; }
      var mode = String(body.mode || 'random');
      if (mode !== 'random' && mode !== 'ltv') {
        return errJson(res, 400, 'mode must be random or ltv');
      }
      return dbGet('/tournaments/' + safeKey(id)).then(function (t) {
        if (!t) { return errJson(res, 404, 'Tournament not found'); }
        if (t.status !== 'registration') {
          return errJson(res, 400, 'Tournament is already ' + t.status);
        }
        return Promise.all([dbList('/tournament_teams'), dbList('/bracket_matches'),
          loadIntelData()]).then(function (r) {
          var teams = r[0].filter(function (x) { return x.tournament_id === t.id; });
          var existing = r[1].filter(function (x) { return x.tournament_id === t.id; });
          var D = r[2];
          if (existing.length) { return errJson(res, 400, 'Bracket already generated'); }
          if (teams.length !== int(t.size, 0)) {
            return errJson(res, 400, 'Need exactly ' + t.size + ' teams to seed (have ' + teams.length + ')');
          }
          var ordered = teams.slice();
          if (mode === 'ltv') {
            var ltvByUser = {};
            D.users.forEach(function (u) { ltvByUser[u.id] = computeUserStats(u, D).ltv; });
            ordered.sort(function (x, y) {
              return (ltvByUser[y.user_id] || 0) - (ltvByUser[x.user_id] || 0);
            });
          } else {
            ordered = shuffleArr(ordered);
          }
          /* ordered[0] is seed 1, ordered[1] is seed 2, ...; the standard
           * seeding order maps seed numbers to bracket slots. */
          var writes = [];
          var created = [];
          var mk = function (round, bracket, position, teamA, teamB) {
            var bid = uid('bm');
            var row = { id: bid, tournament_id: t.id, round: round, bracket: bracket,
              position: position, team_a: teamA || '', team_b: teamB || '',
              score_a: 0, score_b: 0, winner: '', status: 'pending', created_at: iso() };
            created.push(row);
            writes.push(dbPut('/bracket_matches/' + bid, row));
          };
          if (t.format === 'roundrobin') {
            var pos = 0;
            for (var i = 0; i < ordered.length; i++) {
              for (var j = i + 1; j < ordered.length; j++) {
                mk(1, 'winners', pos++, ordered[i].team_name, ordered[j].team_name);
              }
            }
          } else {
            var order = seedOrderFor(int(t.size, 0));
            var bySeed = {};
            ordered.forEach(function (tm, i) { bySeed[i + 1] = tm.team_name; });
            for (var k = 0; k < order.length; k += 2) {
              mk(1, 'winners', k / 2, bySeed[order[k]], bySeed[order[k + 1]]);
            }
          }
          return Promise.all(writes).then(function () {
            return dbPatch('/tournaments/' + t.id, { status: 'live' }).then(function () {
              audit('admin.tournament_seed', a.id, 'tournament ' + t.name + ' seeded (' + mode + '), ' + created.length + ' matches');
              ok(res, { bracket: created, message: 'Bracket generated — tournament is live' });
            });
          });
        });
      });
    });
  },
  'POST /admin/tournaments/{id}/result.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'tournaments').then(function (a) {
      if (!a) { return; }
      var matchId = String(body.match_id || '');
      var scoreA = int(body.score_a, -1), scoreB = int(body.score_b, -1);
      var winner = String(body.winner || '');
      if (!matchId) { return errJson(res, 400, 'match_id is required'); }
      if (scoreA < 0 || scoreB < 0) { return errJson(res, 400, 'score_a and score_b are required'); }
      if (scoreA === scoreB) { return errJson(res, 400, 'A draw has no winner — set different scores'); }
      if (!winner) { return errJson(res, 400, 'winner is required'); }
      return dbGet('/tournaments/' + safeKey(id)).then(function (t) {
        if (!t) { return errJson(res, 404, 'Tournament not found'); }
        return dbGet('/bracket_matches/' + safeKey(matchId)).then(function (m) {
          if (!m || m.tournament_id !== t.id) { return errJson(res, 404, 'Bracket match not found'); }
          if (m.status === 'done' && m.verified) {
            return errJson(res, 400, 'This match is already verified');
          }
          if (winner !== m.team_a && winner !== m.team_b) {
            return errJson(res, 400, 'winner must be one of the two teams');
          }
          var implied = scoreA > scoreB ? m.team_a : m.team_b;
          if (winner !== implied) {
            return errJson(res, 400, 'Scores imply ' + implied + ' won, but winner is ' + winner);
          }
          var patch = { score_a: scoreA, score_b: scoreB, winner: winner,
            status: 'done', verified: false, verified_by: '' };
          return dbPatch('/bracket_matches/' + m.id, patch).then(function () {
            audit('admin.tournament_result', a.id, 'tournament ' + t.name + ' match ' + m.id + ' recorded ' + scoreA + '-' + scoreB + ' winner ' + winner + ' (awaiting verification)');
            return dbGet('/bracket_matches/' + m.id).then(function (nm) {
              ok(res, { match: nm, message: 'Result recorded — verify it to advance the winner' });
            });
          });
        });
      });
    });
  },
  'POST /admin/tournaments/{id}/verify.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'tournaments').then(function (a) {
      if (!a) { return; }
      if (a.role !== 'master') { return errJson(res, 403, 'Only master can verify results'); }
      var matchId = String(body.match_id || '');
      if (!matchId) { return errJson(res, 400, 'match_id is required'); }
      if (body.verify !== true && String(body.verify) !== 'true') {
        return errJson(res, 400, 'verify must be true');
      }
      return dbGet('/tournaments/' + safeKey(id)).then(function (t) {
        if (!t) { return errJson(res, 404, 'Tournament not found'); }
        return dbGet('/bracket_matches/' + safeKey(matchId)).then(function (m) {
          if (!m || m.tournament_id !== t.id) { return errJson(res, 404, 'Bracket match not found'); }
          if (m.status !== 'done') {
            return errJson(res, 400, 'No result recorded for this match yet');
          }
          if (m.verified) { return errJson(res, 400, 'This result is already verified'); }
          return dbPatch('/bracket_matches/' + m.id, { verified: true, verified_by: a.username }).then(function () {
            return advanceTournamentWinner(t, m).then(function () {
              audit('admin.tournament_verify', a.id, 'tournament ' + t.name + ' match ' + m.id + ' verified, winner ' + m.winner + ' advanced');
              return dbGet('/bracket_matches/' + m.id).then(function (nm) {
                ok(res, { match: nm, message: 'Result verified — winner advanced' });
              });
            });
          });
        });
      });
    });
  },
  'POST /admin/tournaments/{id}/dispute.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'tournaments').then(function (a) {
      if (!a) { return; }
      var matchId = String(body.match_id || '');
      var note = String(body.note || '').trim();
      if (!matchId) { return errJson(res, 400, 'match_id is required'); }
      return dbGet('/tournaments/' + safeKey(id)).then(function (t) {
        if (!t) { return errJson(res, 404, 'Tournament not found'); }
        return dbGet('/bracket_matches/' + safeKey(matchId)).then(function (m) {
          if (!m || m.tournament_id !== t.id) { return errJson(res, 404, 'Bracket match not found'); }
          return dbPatch('/bracket_matches/' + m.id,
            { status: 'disputed', dispute_note: note, disputed_by: a.username }).then(function () {
            audit('admin.tournament_dispute', a.id, 'tournament ' + t.name + ' match ' + m.id + ' disputed: ' + note);
            return dbGet('/bracket_matches/' + m.id).then(function (nm) {
              ok(res, { match: nm, message: 'Match marked disputed' });
            });
          });
        });
      });
    });
  },
  'POST /admin/tournaments/{id}/resolve.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'tournaments').then(function (a) {
      if (!a) { return; }
      if (a.role !== 'master') { return errJson(res, 403, 'Only master can resolve disputes'); }
      var matchId = String(body.match_id || '');
      var winner = String(body.winner || '');
      var resolution = String(body.resolution || '').trim();
      if (!matchId || !winner) { return errJson(res, 400, 'match_id and winner are required'); }
      return dbGet('/tournaments/' + safeKey(id)).then(function (t) {
        if (!t) { return errJson(res, 404, 'Tournament not found'); }
        return dbGet('/bracket_matches/' + safeKey(matchId)).then(function (m) {
          if (!m || m.tournament_id !== t.id) { return errJson(res, 404, 'Bracket match not found'); }
          if (m.status !== 'disputed') {
            return errJson(res, 400, 'Only a disputed match can be resolved');
          }
          if (winner !== m.team_a && winner !== m.team_b) {
            return errJson(res, 400, 'winner must be one of the two teams');
          }
          var patch = { status: 'done', winner: winner, verified: true,
            verified_by: a.username, resolution: resolution };
          return dbPatch('/bracket_matches/' + m.id, patch).then(function () {
            var nm = clone(m);
            for (var k in patch) { nm[k] = patch[k]; }
            return advanceTournamentWinner(t, nm).then(function () {
              audit('admin.tournament_resolve', a.id, 'tournament ' + t.name + ' match ' + m.id + ' resolved, winner ' + winner + ': ' + resolution);
              return dbGet('/bracket_matches/' + m.id).then(function (fm) {
                ok(res, { match: fm, message: 'Dispute resolved — winner advanced' });
              });
            });
          });
        });
      });
    });
  },
  'POST /admin/tournaments/{id}/stage.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'tournaments').then(function (a) {
      if (!a) { return; }
      var status = String(body.status || '');
      if (status !== 'live' && status !== 'completed') {
        return errJson(res, 400, 'status must be live or completed');
      }
      return dbGet('/tournaments/' + safeKey(id)).then(function (t) {
        if (!t) { return errJson(res, 404, 'Tournament not found'); }
        if (status === 'completed') {
          return dbList('/bracket_matches').then(function (all) {
            var open = all.filter(function (x) {
              return x.tournament_id === t.id && (x.status === 'pending' || x.status === 'disputed');
            });
            if (open.length) {
              return errJson(res, 400, 'Cannot complete: ' + open.length + ' bracket match(es) still pending/disputed');
            }
            return dbPatch('/tournaments/' + t.id, { status: 'completed' }).then(function () {
              audit('admin.tournament_stage', a.id, 'tournament ' + t.name + ' completed');
              ok(res, { message: 'Tournament completed' });
            });
          });
        }
        return dbPatch('/tournaments/' + t.id, { status: 'live' }).then(function () {
          audit('admin.tournament_stage', a.id, 'tournament ' + t.name + ' set live');
          ok(res, { message: 'Tournament is live' });
        });
      });
    });
  },
  'GET /admin/tournaments/{id}/analytics.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'tournaments').then(function (a) {
      if (!a) { return; }
      return dbGet('/tournaments/' + safeKey(id)).then(function (t) {
        if (!t) { return errJson(res, 404, 'Tournament not found'); }
        return Promise.all([dbList('/bracket_matches'), dbList('/tournament_teams')]).then(function (r) {
          var done = r[0].filter(function (x) {
            return x.tournament_id === t.id && x.status === 'done';
          });
          var teams = r[1].filter(function (x) { return x.tournament_id === t.id; });
          var byTeam = {};
          teams.forEach(function (tm) {
            byTeam[tm.team_name] = { team: tm.team_name, wins: 0, losses: 0, win_rate: 0 };
          });
          done.forEach(function (m) {
            [m.team_a, m.team_b].forEach(function (tm) {
              if (tm && !byTeam[tm]) { byTeam[tm] = { team: tm, wins: 0, losses: 0, win_rate: 0 }; }
            });
            if (m.winner && byTeam[m.winner]) { byTeam[m.winner].wins++; }
            var loser = m.winner === m.team_a ? m.team_b : m.team_a;
            if (loser && byTeam[loser]) { byTeam[loser].losses++; }
          });
          var winRates = Object.keys(byTeam).map(function (k) {
            var row = byTeam[k];
            var played = row.wins + row.losses;
            row.win_rate = played > 0 ? Math.round(row.wins / played * 100) / 100 : 0;
            return row;
          });
          winRates.sort(function (x, y) { return y.wins - x.wins || y.win_rate - x.win_rate; });
          ok(res, { matches_played: done.length, win_rates: winRates,
            top_team: winRates.length && winRates[0].wins > 0 ? winRates[0].team : '' });
        });
      });
    });
  },

  /* ================= v3.0 §4 — FINANCIAL INTELLIGENCE (perm 'finance') ================= */
  'GET /admin/finance/intel.php': function (req, res) {
    return requireAdmin(req, res, 'finance').then(function (a) {
      if (!a) { return; }
      return Promise.all([dbList('/deposits'), dbList('/withdrawals'),
        dbList('/transactions')]).then(function (r) {
        var deps = r[0], wds = r[1], txs = r[2];
        var totals = financeAgg(deps, wds, txs);
        var days = lastNDays(14);
        var byDay = days.map(function (d) {
          var depDay = sumAmt(deps, function (x) {
            return x.status === 'approved' && String(x.created_at || '').slice(0, 10) === d;
          });
          var feeDay = 0, prizeDay = 0;
          txs.forEach(function (t) {
            if (String(t.created_at || '').slice(0, 10) !== d) { return; }
            if (t.type === 'match_join') { feeDay += Math.abs(num(t.amount, 0)); }
            if (t.type === 'prize' || t.type === 'leaderboard_prize') { prizeDay += num(t.amount, 0); }
          });
          var wdDay = sumAmt(wds, function (x) {
            return x.status === 'approved' && String(x.created_at || '').slice(0, 10) === d;
          });
          var revenue = depDay + feeDay;
          return { date: d, revenue: revenue, prizes: prizeDay, net: revenue - wdDay - prizeDay };
        });
        var methods = {};
        deps.forEach(function (d) {
          var m = d.method || 'unknown';
          if (!methods[m]) { methods[m] = { method: m, approved: 0, rejected: 0, pending: 0, success_rate: 0 }; }
          if (d.status === 'approved') { methods[m].approved++; }
          else if (d.status === 'rejected') { methods[m].rejected++; }
          else if (d.status === 'pending') { methods[m].pending++; }
        });
        var byMethod = Object.keys(methods).map(function (k) {
          var row = methods[k];
          var decided = row.approved + row.rejected;
          row.success_rate = decided > 0 ? Math.round(row.approved / decided * 100) / 100 : 0;
          return row;
        });
        var proc = function (list) {
          var times = [];
          list.forEach(function (x) {
            if (x.status !== 'approved') { return; }
            var c = Date.parse(String(x.created_at || ''));
            var u = Date.parse(String(x.updated_at || ''));
            if (!isNaN(c) && !isNaN(u) && u >= c) { times.push(u - c); }
          });
          if (!times.length) { return 0; }
          return Math.round(times.reduce(function (x, y) { return x + y; }, 0) / times.length);
        };
        var risks = [];
        deps.forEach(function (d) {
          if (num(d.amount, 0) >= 10000) {
            risks.push({ type: 'large_amount', text: 'Large deposit ৳' + num(d.amount, 0) + ' from ' + (d.username || d.user_id || ''),
              ref: d.id, amount: num(d.amount, 0), at: d.created_at || '' });
          }
          if (num(d.amount, 0) >= 5000 && (num(d.amount, 0) === 5000 || num(d.amount, 0) === 10000)) {
            risks.push({ type: 'round_amount', text: 'Round-number deposit ৳' + num(d.amount, 0) + ' from ' + (d.username || d.user_id || ''),
              ref: d.id, amount: num(d.amount, 0), at: d.created_at || '' });
          }
        });
        var byUserHour = {};
        deps.forEach(function (d) {
          var c = Date.parse(String(d.created_at || ''));
          if (isNaN(c)) { return; }
          var key = d.user_id + '|' + Math.floor(c / 3600000);
          if (!byUserHour[key]) { byUserHour[key] = { user: d.user_id, username: d.username || '', count: 0, at: d.created_at }; }
          byUserHour[key].count++;
        });
        Object.keys(byUserHour).forEach(function (k) {
          var row = byUserHour[k];
          if (row.count > 3) {
            risks.push({ type: 'velocity', text: row.count + ' deposits in one hour by ' + (row.username || row.user),
              ref: row.user, amount: 0, at: row.at || '' });
          }
        });
        var txnCounts = {};
        deps.forEach(function (d) {
          var key = String(d.txnid || '').toUpperCase();
          if (!key) { return; }
          if (!txnCounts[key]) { txnCounts[key] = { trxid: key, count: 0, deposit_ids: [] }; }
          txnCounts[key].count++;
          txnCounts[key].deposit_ids.push(d.id);
        });
        var duplicates = Object.keys(txnCounts).map(function (k) { return txnCounts[k]; })
          .filter(function (x) { return x.count >= 2; });
        var refunds = txs.filter(function (t) { return t.type === 'refund'; });
        refunds.sort(function (x, y) { return String(y.created_at || '').localeCompare(String(x.created_at || '')); });
        refunds = refunds.slice(0, 20);
        var weekNet = function (daysBack) {
          var from = Date.now() - daysBack * 24 * 3600 * 1000;
          var to = Date.now() - (daysBack - 7) * 24 * 3600 * 1000;
          var inWin = function (x) {
            var c = Date.parse(String(x.created_at || ''));
            return c >= from && c < to;
          };
          var d7 = deps.filter(inWin), w7 = wds.filter(inWin), t7 = txs.filter(inWin);
          return financeAgg(d7, w7, t7).net;
        };
        var thisWeek = weekNet(7), lastWeek = weekNet(14);
        var delta = lastWeek !== 0 ? Math.round((thisWeek - lastWeek) / Math.abs(lastWeek) * 10000) / 100 : 0;
        ok(res, { totals: totals, by_day: byDay, by_method: byMethod,
          processing: { avg_deposit_approve_ms: proc(deps), avg_withdraw_approve_ms: proc(wds) },
          risks: risks, duplicates: duplicates, refunds: refunds,
          trend: { this_week_net: thisWeek, last_week_net: lastWeek, delta_pct: delta } });
      });
    });
  },
  'POST /admin/finance/close.php': function (req, res, body) {
    return requireAdmin(req, res, 'finance').then(function (a) {
      if (!a) { return; }
      var date = String(body.date || dateStr(new Date()));
      if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) {
        return errJson(res, 400, 'date must be YYYY-MM-DD');
      }
      return dbGet('/daily_closings/' + date).then(function (existing) {
        if (existing) {
          return errJson(res, 400, 'A closing already exists for ' + date + ' (append-only)');
        }
        return Promise.all([dbList('/deposits'), dbList('/withdrawals'),
          dbList('/transactions')]).then(function (r) {
          var deps = r[0], wds = r[1], txs = r[2];
          var dayDeps = deps.filter(function (x) { return String(x.created_at || '').slice(0, 10) === date; });
          var dayWds = wds.filter(function (x) { return String(x.created_at || '').slice(0, 10) === date; });
          var dayTxs = txs.filter(function (x) { return String(x.created_at || '').slice(0, 10) === date; });
          var agg = financeAgg(dayDeps, dayWds, dayTxs);
          var row = { date: date, deposits_approved_sum: agg.deposits_approved_sum,
            deposits_count: dayDeps.length,
            deposits_approved_count: dayDeps.filter(function (x) { return x.status === 'approved'; }).length,
            deposits_pending_count: agg.deposits_pending_count,
            withdrawals_approved_sum: agg.withdrawals_approved_sum,
            withdrawals_count: dayWds.length,
            entry_fees_sum: agg.entry_fees_sum, prizes_paid_sum: agg.prizes_paid_sum,
            net: agg.net, created_at: iso(), created_by: a.username };
          return dbPut('/daily_closings/' + date, row).then(function () {
            audit2('admin.finance_close', a.id, 'daily closing ' + date + ' net=' + row.net, null, row);
            ok(res, { closing: row, message: 'Day closed for ' + date });
          });
        });
      });
    });
  },
  'GET /admin/finance/ledger.php': function (req, res, body, raw, query) {
    return requireAdmin(req, res, 'finance').then(function (a) {
      if (!a) { return; }
      var limit = Math.max(1, Math.min(500, int((query && query.limit) || 100, 100)));
      return dbList('/transactions').then(function (list) {
        if (query.user_id) { list = list.filter(function (t) { return String(t.user_id) === String(query.user_id); }); }
        if (query.type) { list = list.filter(function (t) { return t.type === query.type; }); }
        if (query.from) { list = list.filter(function (t) { return String(t.created_at || '').slice(0, 10) >= String(query.from); }); }
        if (query.to) { list = list.filter(function (t) { return String(t.created_at || '').slice(0, 10) <= String(query.to); }); }
        list.sort(function (x, y) { return String(y.created_at || '').localeCompare(String(x.created_at || '')); });
        ok(res, { transactions: list.slice(0, limit), total: list.length });
      });
    });
  },
  'GET /admin/finance/closings.php': function (req, res) {
    return requireAdmin(req, res, 'finance').then(function (a) {
      if (!a) { return; }
      return dbList('/daily_closings').then(function (list) {
        list.sort(function (x, y) { return String(y.date || '').localeCompare(String(x.date || '')); });
        ok(res, { closings: list.slice(0, 30) });
      });
    });
  },

  /* ================= v3.0 §5 — SECURITY CENTER (perm 'security') ================= */
  'GET /admin/security/overview.php': function (req, res) {
    return requireAdmin(req, res, 'security').then(function (a) {
      if (!a) { return; }
      return Promise.all([dbList('/security_events'), dbList('/sessions'),
        dbList('/admins'), dbList('/admin_sessions'), dbList('/logs'),
        dbList('/users')]).then(function (r) {
        var secs = r[0], sess = r[1], admins = r[2], asess = r[3], logs = r[4], users = r[5];
        var now = Date.now();
        var failed24 = secs.filter(function (s) {
          return s.type === 'failed_login' && Date.parse(String(s.created_at || '')) > now - 24 * 3600 * 1000;
        }).length;
        var failed7d = lastNDays(7).map(function (d) {
          return { date: d, count: secs.filter(function (s) {
            return s.type === 'failed_login' && String(s.created_at || '').slice(0, 10) === d;
          }).length };
        });
        var suspicious = secs.filter(function (s) {
          return ['suspicious_login', 'hmac_fail', 'unauthorized'].indexOf(s.type) >= 0;
        });
        suspicious.sort(function (x, y) { return String(y.created_at || '').localeCompare(String(x.created_at || '')); });
        var concMap = {};
        sess.forEach(function (s) {
          if (s.expires_at && s.expires_at < now) { return; }
          if (!s.user_id) { return; }
          if (!concMap[s.user_id]) { concMap[s.user_id] = { user_id: s.user_id, username: '', count: 0 }; }
          concMap[s.user_id].count++;
        });
        var userById = {};
        users.forEach(function (u) { userById[u.id] = u.username || ''; });
        var concurrent = Object.keys(concMap).map(function (k) {
          var row = concMap[k];
          row.username = userById[row.user_id] || '';
          return row;
        }).filter(function (x) { return x.count > 1; });
        var adminRows = admins.map(function (ad) {
          var lastLogin = '';
          logs.forEach(function (l) {
            if (l.action === 'admin.login' && l.actor === ad.id && String(l.created_at || '') > lastLogin) {
              lastLogin = l.created_at;
            }
          });
          if (!lastLogin) {
            asess.forEach(function (s) {
              if (s.admin_id === ad.id && String(s.created_at || '') > lastLogin) { lastLogin = s.created_at; }
            });
          }
          return { id: ad.id, username: ad.username, role: ad.role, last_login_at: lastLogin };
        });
        var incidents = secs.slice();
        incidents.sort(function (x, y) { return String(y.created_at || '').localeCompare(String(x.created_at || '')); });
        ok(res, { failed_logins_24h: failed24, failed_logins_7d: failed7d,
          suspicious: suspicious.slice(0, 50), concurrent_sessions: concurrent,
          admins: adminRows, incidents: incidents.slice(0, 100) });
      });
    });
  },
  'GET /admin/security/events.php': function (req, res, body, raw, query) {
    return requireAdmin(req, res, 'security').then(function (a) {
      if (!a) { return; }
      var limit = Math.max(1, Math.min(500, int((query && query.limit) || 100, 100)));
      return dbList('/security_events').then(function (list) {
        if (query.type) { list = list.filter(function (x) { return x.type === query.type; }); }
        list.sort(function (x, y) { return String(y.created_at || '').localeCompare(String(x.created_at || '')); });
        ok(res, { events: list.slice(0, limit), total: list.length });
      });
    });
  },

  /* ================= v3.0 §6 — WORKFLOW AUTOMATION (perm 'automation') ================= */
  'GET /admin/automations.php': function (req, res) {
    return requireAdmin(req, res, 'automation').then(function (a) {
      if (!a) { return; }
      return dbList('/automations').then(function (list) {
        list.sort(function (x, y) { return String(y.created_at || '').localeCompare(String(x.created_at || '')); });
        ok(res, { automations: list, total: list.length });
      });
    });
  },
  'POST /admin/automations.php': function (req, res, body) {
    return requireAdmin(req, res, 'automation').then(function (a) {
      if (!a) { return; }
      var name = String(body.name || '').trim();
      var trigger = String(body.trigger || '');
      var action = String(body.action || '');
      var triggers = ['deposit_pending_hours', 'withdrawal_pending', 'new_user', 'match_starting', 'daily_report'];
      var actions = ['notify', 'create_task', 'alert'];
      if (!name) { return errJson(res, 400, 'name is required'); }
      if (triggers.indexOf(trigger) < 0) {
        return errJson(res, 400, 'trigger must be one of: ' + triggers.join(', '));
      }
      if (actions.indexOf(action) < 0) {
        return errJson(res, 400, 'action must be one of: ' + actions.join(', '));
      }
      if (body.condition !== undefined && !isObj(body.condition)) {
        return errJson(res, 400, 'condition must be an object');
      }
      var id = uid('auto');
      var row = { id: id, name: name, trigger: trigger,
        condition: body.condition || {}, action: action,
        enabled: body.enabled !== false, created_at: iso(), created_by: a.username };
      return dbPut('/automations/' + id, row).then(function () {
        audit('admin.automation_create', a.id, 'automation ' + name + ' (' + trigger + ' -> ' + action + ')');
        ok(res, { automation: row, message: 'Automation created' });
      });
    });
  },
  'POST /admin/automations/{id}.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'automation').then(function (a) {
      if (!a) { return; }
      return dbGet('/automations/' + safeKey(id)).then(function (row) {
        if (!row) { return errJson(res, 404, 'Automation not found'); }
        var patch = {};
        if (body.name !== undefined) { patch.name = String(body.name); }
        if (body.trigger !== undefined) {
          var triggers = ['deposit_pending_hours', 'withdrawal_pending', 'new_user', 'match_starting', 'daily_report'];
          if (triggers.indexOf(String(body.trigger)) < 0) {
            return errJson(res, 400, 'trigger must be one of: ' + triggers.join(', '));
          }
          patch.trigger = String(body.trigger);
        }
        if (body.action !== undefined) {
          var actions = ['notify', 'create_task', 'alert'];
          if (actions.indexOf(String(body.action)) < 0) {
            return errJson(res, 400, 'action must be one of: ' + actions.join(', '));
          }
          patch.action = String(body.action);
        }
        if (body.condition !== undefined) {
          if (!isObj(body.condition)) { return errJson(res, 400, 'condition must be an object'); }
          patch.condition = body.condition;
        }
        if (body.enabled !== undefined) { patch.enabled = !!body.enabled; }
        if (!Object.keys(patch).length) { return errJson(res, 400, 'Nothing to update'); }
        return dbPatch('/automations/' + row.id, patch).then(function () {
          audit('admin.automation_edit', a.id, 'automation ' + row.id + ' updated');
          return dbGet('/automations/' + row.id).then(function (nr) {
            ok(res, { automation: nr, message: 'Automation updated' });
          });
        });
      });
    });
  },
  'DELETE /admin/automations/{id}.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'automation').then(function (a) {
      if (!a) { return; }
      return dbGet('/automations/' + safeKey(id)).then(function (row) {
        if (!row) { return errJson(res, 404, 'Automation not found'); }
        return dbDelete('/automations/' + safeKey(id)).then(function () {
          audit('admin.automation_delete', a.id, 'automation ' + row.name + ' deleted');
          ok(res, { message: 'Automation deleted' });
        });
      });
    });
  },
  /* GET /admin/automation/tick.php?key= — NOT admin-authenticated; the
   * shared key comes from env KBD_AUTOMATION_KEY. If the env var is
   * unset (or the key is wrong) the endpoint answers 503 and never
   * runs — it must never be open. Idempotent per (rule, entity) within
   * 1h via /automation_runs. */
  'GET /admin/automation/tick.php': function (req, res, body, raw, query) {
    var tickKey = process.env.KBD_AUTOMATION_KEY || '';
    if (!tickKey || String((query && query.key) || '') !== tickKey) {
      return errJson(res, 503, 'Automation tick is not available');
    }
    var now = Date.now();
    return Promise.all([dbList('/automations'), dbList('/automation_runs'),
      dbList('/deposits'), dbList('/withdrawals'), dbList('/users'),
      dbList('/matches')]).then(function (r) {
      var rules = r[0].filter(function (x) { return x.enabled !== false; });
      var runs = r[1], deps = r[2], wds = r[3], users = r[4], matches = r[5];
      var ran = [];
      var created = { notifications: 0, tasks: 0, alerts: 0 };
      /* Entities already acted on for this rule within the last hour. */
      var seenFor = function (ruleId) {
        var set = {};
        runs.forEach(function (run) {
          if (run.rule !== ruleId) { return; }
          if (Date.parse(String(run.at || '')) < now - 3600 * 1000) { return; }
          var ents = (run.details && run.details.entities) || [];
          ents.forEach(function (e) { set[e] = true; });
        });
        return set;
      };
      var doAction = function (rule, entity, userId, title, text) {
        var jobs = [];
        if (rule.action === 'notify') {
          jobs.push(writeNotification(userId || 'all', 'announcements', title, text)
            .then(function () { created.notifications++; }));
        } else if (rule.action === 'create_task') {
          var tid = uid('tsk');
          var task = { id: tid, title: title, detail: text, assignees: [],
            priority: 'normal', status: 'open', due_at: '',
            checklist: [], comments: [], progress: 0,
            created_by: 'automation', created_at: iso(), updated_at: iso() };
          jobs.push(dbPut('/admin_tasks/' + tid, task).then(function () { created.tasks++; }));
        } else if (rule.action === 'alert') {
          jobs.push((function () {
            securityEvent('automation_alert', 'automation', title + ' — ' + text);
            created.alerts++;
            return Promise.resolve();
          })());
        }
        return Promise.all(jobs);
      };
      var chain = Promise.resolve();
      rules.forEach(function (rule) {
        chain = chain.then(function () {
          var seen = seenFor(rule.id);
          var cond = rule.condition || {};
          var entities = [];
          var evalP = Promise.resolve();
          if (rule.trigger === 'deposit_pending_hours') {
            var hours = num(cond.hours, 2);
            deps.forEach(function (d) {
              if (d.status !== 'pending') { return; }
              if (Date.parse(String(d.created_at || '')) > now - hours * 3600 * 1000) { return; }
              if (seen[d.id]) { return; }
              entities.push({ entity: d.id, userId: d.user_id,
                title: 'Deposit pending over ' + hours + 'h',
                text: 'Deposit ৳' + num(d.amount, 0) + ' from ' + (d.username || d.user_id || '') + ' (TxnID ' + (d.txnid || '') + ') has been pending for over ' + hours + ' hour(s).' });
            });
          } else if (rule.trigger === 'withdrawal_pending') {
            var whours = num(cond.hours, 2);
            wds.forEach(function (w) {
              if (w.status !== 'pending') { return; }
              if (Date.parse(String(w.created_at || '')) > now - whours * 3600 * 1000) { return; }
              if (seen[w.id]) { return; }
              entities.push({ entity: w.id, userId: w.user_id,
                title: 'Withdrawal pending over ' + whours + 'h',
                text: 'Withdrawal ৳' + num(w.amount, 0) + ' by ' + (w.username || w.user_id || '') + ' via ' + (w.method || '') + ' has been pending for over ' + whours + ' hour(s).' });
            });
          } else if (rule.trigger === 'new_user') {
            var nhours = num(cond.hours, 1);
            users.forEach(function (u) {
              if (Date.parse(String(u.created_at || '')) < now - nhours * 3600 * 1000) { return; }
              if (seen[u.id]) { return; }
              entities.push({ entity: u.id, userId: 'all',
                title: 'New user: ' + u.username,
                text: 'User ' + u.username + ' registered' + (u.phone ? ' (' + u.phone + ')' : '') + '.' });
            });
          } else if (rule.trigger === 'match_starting') {
            var mins = num(cond.minutes, 60);
            matches.forEach(function (m) {
              if (m.status !== 'upcoming') { return; }
              var start = parseMatchTime(m.timeanddate || '');
              if (isNaN(start)) { return; }
              if (start < now || start > now + mins * 60 * 1000) { return; }
              if (seen[m.id]) { return; }
              entities.push({ entity: m.id, userId: 'all',
                title: 'Match starting soon: ' + (m.matchtitle || m.title || m.matchno || ''),
                text: 'Match ' + (m.matchtitle || m.title || '') + ' (' + (m.matchno || '') + ') starts at ' + (m.timeanddate || '') + '.' });
            });
          } else if (rule.trigger === 'daily_report') {
            var dayKey = dateStr(new Date());
            if (seen[dayKey]) { return Promise.resolve(); }
            evalP = dailySummaryData().then(function (ds) {
              var s = ds.summary;
              var text = 'New users 24h: ' + s.new_users_24h + ' | Deposits 24h: ৳' + s.deposits_sum_24h +
                ' | Withdrawals 24h: ৳' + s.withdrawals_sum_24h + ' | Pending deposits: ' + s.pending_deposits +
                ' | Pending withdrawals: ' + s.pending_withdrawals + ' | Active matches: ' + s.active_matches +
                ' | Revenue 7d: ৳' + s.revenue_7d + ' | Net 7d: ৳' + s.net_7d + '.' +
                (ds.anomalies.length ? ' Anomalies: ' + ds.anomalies.map(function (x) { return x.text; }).join(' ') : '');
              entities.push({ entity: dayKey, userId: 'all',
                title: 'KBD Daily Report — ' + dayKey, text: text });
            });
          }
          return evalP.then(function () {
            if (!entities.length) { return; }
            var jobs = entities.map(function (e) {
              return doAction(rule, e.entity, e.userId, e.title, e.text);
            });
            return Promise.all(jobs).then(function () {
              ran.push(rule.id);
              var rid = uid('run');
              return dbPut('/automation_runs/' + rid, { id: rid, at: iso(), rule: rule.id,
                result: 'ok', details: { trigger: rule.trigger, action: rule.action,
                  entities: entities.map(function (e) { return e.entity; }) } });
            });
          });
        });
      });
      return chain.then(function () {
        return v4RunTick().then(function (v4) {
          ok(res, { ran: ran, created: created, v4: v4 });
        });
      });
    });
  },
  'GET /admin/automation/runs.php': function (req, res, body, raw, query) {
    return requireAdmin(req, res, 'automation').then(function (a) {
      if (!a) { return; }
      var limit = Math.max(1, Math.min(500, int((query && query.limit) || 100, 100)));
      return dbList('/automation_runs').then(function (list) {
        list.sort(function (x, y) { return String(y.at || '').localeCompare(String(x.at || '')); });
        ok(res, { runs: list.slice(0, limit), total: list.length });
      });
    });
  },

  /* ================= v3.0 §7 — SUPPORT ANALYTICS + TEMPLATES (perm 'support') ================= */
  'GET /admin/tickets/analytics.php': function (req, res) {
    return requireAdmin(req, res, 'support').then(function (a) {
      if (!a) { return; }
      return dbList('/tickets').then(function (list) {
        var now = Date.now();
        var open = list.filter(function (t) { return t.status === 'open'; }).length;
        var inProg = list.filter(function (t) { return t.status === 'in_progress'; }).length;
        var resolved7d = list.filter(function (t) {
          return t.status === 'resolved' &&
            Date.parse(String(t.resolved_at || '')) > now - 7 * 24 * 3600 * 1000;
        }).length;
        var frTimes = [], resTimes = [];
        list.forEach(function (t) {
          var c = Date.parse(String(t.created_at || ''));
          if (t.first_response_at && !isNaN(c)) {
            frTimes.push(Date.parse(String(t.first_response_at)) - c);
          }
          if (t.resolved_at && !isNaN(c)) {
            resTimes.push(Date.parse(String(t.resolved_at)) - c);
          }
        });
        var avg = function (arr) {
          if (!arr.length) { return 0; }
          return Math.round(arr.reduce(function (x, y) { return x + y; }, 0) / arr.length / 60000);
        };
        /* SLA: first response 24h, resolution 72h. Overdue = open ticket
         * older than SLA without first_response_at (or unresolved past 72h). */
        var overdue = list.filter(function (t) {
          if (t.status === 'resolved' || t.status === 'closed') { return false; }
          var c = Date.parse(String(t.created_at || ''));
          if (isNaN(c)) { return false; }
          if (!t.first_response_at && now - c > 24 * 3600 * 1000) { return true; }
          if (now - c > 72 * 3600 * 1000) { return true; }
          return false;
        });
        var byAgentMap = {};
        list.forEach(function (t) {
          var ag = t.assignee || '(unassigned)';
          if (!byAgentMap[ag]) { byAgentMap[ag] = { assignee: ag, open: 0, resolved: 0 }; }
          if (t.status === 'open' || t.status === 'in_progress') { byAgentMap[ag].open++; }
          if (t.status === 'resolved' || t.status === 'closed') { byAgentMap[ag].resolved++; }
        });
        var byAgent = Object.keys(byAgentMap).map(function (k) { return byAgentMap[k]; });
        ok(res, { open: open, in_progress: inProg, resolved_7d: resolved7d,
          avg_first_response_min: avg(frTimes), avg_resolve_min: avg(resTimes),
          overdue: overdue, by_agent: byAgent });
      });
    });
  },
  'GET /admin/support/templates.php': function (req, res) {
    return requireAdmin(req, res, 'support').then(function (a) {
      if (!a) { return; }
      return dbList('/support_templates').then(function (list) {
        list.sort(function (x, y) { return String(y.created_at || '').localeCompare(String(x.created_at || '')); });
        ok(res, { templates: list, total: list.length });
      });
    });
  },
  'POST /admin/support/templates.php': function (req, res, body) {
    return requireAdmin(req, res, 'support').then(function (a) {
      if (!a) { return; }
      var title = String(body.title || '').trim();
      var text = String(body.body || '').trim();
      if (!title || !text) { return errJson(res, 400, 'title and body are required'); }
      var id = uid('tpl');
      var row = { id: id, title: title, body: text,
        created_at: iso(), created_by: a.username };
      return dbPut('/support_templates/' + id, row).then(function () {
        audit('admin.support_template_create', a.id, 'template ' + title);
        ok(res, { template: row, message: 'Template created' });
      });
    });
  },
  'DELETE /admin/support/templates/{id}.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'support').then(function (a) {
      if (!a) { return; }
      return dbGet('/support_templates/' + safeKey(id)).then(function (row) {
        if (!row) { return errJson(res, 404, 'Template not found'); }
        return dbDelete('/support_templates/' + safeKey(id)).then(function () {
          audit('admin.support_template_delete', a.id, 'template ' + (row.title || id) + ' deleted');
          ok(res, { message: 'Template deleted' });
        });
      });
    });
  },

  /* ================= v3.0 §9 — TASK MANAGER (perm 'tasks') ================= */
  'GET /admin/tasks.php': function (req, res, body, raw, query) {
    return requireAdmin(req, res, 'tasks').then(function (a) {
      if (!a) { return; }
      var limit = Math.max(1, Math.min(500, int((query && query.limit) || 100, 100)));
      return dbList('/admin_tasks').then(function (list) {
        if (query.assignee) {
          list = list.filter(function (t) { return (t.assignees || []).indexOf(query.assignee) >= 0; });
        }
        if (query.status) { list = list.filter(function (t) { return t.status === query.status; }); }
        list.sort(function (x, y) { return String(y.created_at || '').localeCompare(String(x.created_at || '')); });
        ok(res, { tasks: list.slice(0, limit), total: list.length });
      });
    });
  },
  'POST /admin/tasks.php': function (req, res, body) {
    return requireAdmin(req, res, 'tasks').then(function (a) {
      if (!a) { return; }
      var title = String(body.title || '').trim();
      if (!title) { return errJson(res, 400, 'title is required'); }
      var priority = String(body.priority || 'normal');
      if (['low', 'normal', 'high'].indexOf(priority) < 0) {
        return errJson(res, 400, 'priority must be low, normal or high');
      }
      var checklist = [];
      (Array.isArray(body.checklist) ? body.checklist : []).forEach(function (c) {
        var text = typeof c === 'string' ? c : String(c.text || '');
        if (text) { checklist.push({ text: text, done: false }); }
      });
      var id = uid('tsk');
      var task = { id: id, title: title, detail: String(body.detail || ''),
        assignees: Array.isArray(body.assignees) ? body.assignees.map(String) : [],
        priority: priority, status: 'open', due_at: String(body.due_at || ''),
        checklist: checklist, comments: [], progress: 0,
        created_by: a.username, created_at: iso(), updated_at: iso() };
      return dbPut('/admin_tasks/' + id, task).then(function () {
        audit('admin.task_create', a.id, 'task ' + title);
        ok(res, { task: task, message: 'Task created' });
      });
    });
  },
  'POST /admin/tasks/{id}.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'tasks').then(function (a) {
      if (!a) { return; }
      var action = String(body.action || '');
      return dbGet('/admin_tasks/' + safeKey(id)).then(function (t) {
        if (!t) { return errJson(res, 404, 'Task not found'); }
        var patch = { updated_at: iso() };
        var progressOf = function (list) {
          if (!list.length) { return 0; }
          var done = list.filter(function (c) { return c.done; }).length;
          return Math.round(done / list.length * 100);
        };
        if (action === 'status') {
          var st = String(body.status || '');
          if (['open', 'in_progress', 'done'].indexOf(st) < 0) {
            return errJson(res, 400, 'status must be open, in_progress or done');
          }
          patch.status = st;
        } else if (action === 'check') {
          var idx = int(body.index, -1);
          var list = Array.isArray(t.checklist) ? t.checklist.slice() : [];
          if (idx < 0 || idx >= list.length) { return errJson(res, 400, 'index out of range'); }
          list[idx].done = !!body.done;
          patch.checklist = list;
          patch.progress = progressOf(list);
        } else if (action === 'comment') {
          var text = String(body.text || '').trim();
          if (!text) { return errJson(res, 400, 'text is required'); }
          var comments = Array.isArray(t.comments) ? t.comments.slice() : [];
          comments.push({ by: a.username, text: text, at: iso() });
          patch.comments = comments;
        } else if (action === 'assign') {
          if (!Array.isArray(body.assignees)) { return errJson(res, 400, 'assignees array is required'); }
          patch.assignees = body.assignees.map(String);
        } else if (action === 'edit') {
          if (body.title !== undefined) { patch.title = String(body.title); }
          if (body.detail !== undefined) { patch.detail = String(body.detail); }
          if (body.priority !== undefined) {
            if (['low', 'normal', 'high'].indexOf(String(body.priority)) < 0) {
              return errJson(res, 400, 'priority must be low, normal or high');
            }
            patch.priority = String(body.priority);
          }
          if (body.due_at !== undefined) { patch.due_at = String(body.due_at); }
        } else {
          return errJson(res, 400, 'Unknown action (status|check|comment|assign|edit)');
        }
        return dbPatch('/admin_tasks/' + t.id, patch).then(function () {
          audit('admin.task_' + action, a.id, 'task ' + t.id + ' ' + action + ' by ' + a.username);
          return dbGet('/admin_tasks/' + t.id).then(function (nt) {
            ok(res, { task: nt, message: 'Task updated' });
          });
        });
      });
    });
  },
  'GET /admin/tasks/performance.php': function (req, res) {
    return requireAdmin(req, res, 'tasks').then(function (a) {
      if (!a) { return; }
      return Promise.all([dbList('/admin_tasks'), dbList('/admins')]).then(function (r) {
        var tasks = r[0], admins = r[1];
        var now = Date.now();
        var overdue = tasks.filter(function (t) {
          return t.status !== 'done' && t.due_at && Date.parse(String(t.due_at)) < now;
        });
        var byAdmin = admins.map(function (ad) {
          var mine = tasks.filter(function (t) { return (t.assignees || []).indexOf(ad.username) >= 0; });
          return { username: ad.username, assigned: mine.length,
            done: mine.filter(function (t) { return t.status === 'done'; }).length,
            overdue: mine.filter(function (t) {
              return t.status !== 'done' && t.due_at && Date.parse(String(t.due_at)) < now;
            }).length };
        });
        ok(res, { by_admin: byAdmin, overdue: overdue });
      });
    });
  },

  /* ================= v3.0 §10 — DATA CENTER (perm 'datacenter') ================= */
  'GET /admin/data/integrity.php': function (req, res) {
    return requireAdmin(req, res, 'datacenter').then(function (a) {
      if (!a) { return; }
      return Promise.all([dbList('/participations'), dbList('/transactions'),
        dbList('/matches'), dbList('/users'), dbGet('/users_by_name'),
        dbGet('/users_by_email'), dbList('/deposits')]).then(function (r) {
        var parts = r[0], txs = r[1], matches = r[2], users = r[3],
          byName = r[4] || {}, byEmail = r[5] || {}, deps = r[6];
        var matchIds = {}, userIds = {};
        matches.forEach(function (m) { matchIds[m.id] = true; });
        users.forEach(function (u) { userIds[u.id] = true; });
        var orphanParts = parts.filter(function (p) {
          return !matchIds[p.match_id] || !userIds[p.user_id];
        }).slice(0, 50);
        var orphanTxs = txs.filter(function (t) { return !userIds[t.user_id]; }).slice(0, 50);
        var brokenName = Object.keys(byName).filter(function (k) {
          return !(byName[k] && userIds[byName[k].uid]);
        }).slice(0, 50);
        var brokenEmail = Object.keys(byEmail).filter(function (k) {
          return !(byEmail[k] && userIds[byEmail[k].uid]);
        }).slice(0, 50);
        var seenNames = {}, dupNames = [];
        users.forEach(function (u) {
          var n = String(u.username || '').toLowerCase();
          if (!n) { return; }
          if (seenNames[n]) { dupNames.push(n); }
          seenNames[n] = true;
        });
        var seenEmails = {}, dupEmails = [];
        users.forEach(function (u) {
          var e = String(u.email || '').toLowerCase();
          if (!e) { return; }
          if (seenEmails[e]) { dupEmails.push(e); }
          seenEmails[e] = true;
        });
        var txnCounts = {};
        deps.forEach(function (d) {
          var key = String(d.txnid || '').toUpperCase();
          if (!key) { return; }
          txnCounts[key] = (txnCounts[key] || 0) + 1;
        });
        var dupTrx = Object.keys(txnCounts).map(function (k) {
          return { trxid: k, count: txnCounts[k] };
        }).filter(function (x) { return x.count >= 2; });
        ok(res, { orphans: { participations: orphanParts, transactions: orphanTxs },
          broken_indexes: { users_by_name: brokenName, users_by_email: brokenEmail },
          duplicate_usernames: dupNames, duplicate_emails: dupEmails,
          duplicate_trxids: dupTrx });
      });
    });
  },
  'POST /admin/data/fix.php': function (req, res, body) {
    return requireAdmin(req, res, 'datacenter').then(function (a) {
      if (!a) { return; }
      var kind = String(body.kind || '');
      var key = String(body.key || '');
      if (!key) { return errJson(res, 400, 'key is required'); }
      if (kind === 'orphan_participation') {
        /* Re-verify at execution time: the row must STILL be an orphan
         * (its match_id or user_id gone) or the fix is refused. */
        return dbGet('/participations/' + safeKey(key)).then(function (p) {
          if (!p) { return errJson(res, 404, 'Participation not found'); }
          return Promise.all([dbGet('/matches/' + safeKey(p.match_id || '')),
            dbGet('/users/' + safeKey(p.user_id || ''))]).then(function (r) {
            if (r[0] && r[1]) {
              return errJson(res, 400, 'Refused: participation ' + key + ' is not an orphan (match and user both exist)');
            }
            return dbDelete('/participations/' + safeKey(key)).then(function () {
              audit2('admin.data_fix', a.id, 'deleted orphan participation ' + key,
                p, { id: key, deleted: true });
              ok(res, { message: 'Orphan participation deleted', key: key });
            });
          });
        });
      }
      if (kind === 'broken_index') {
        /* key format: "users_by_name:<index-key>" or
         * "users_by_email:<index-key>". The index entry must still point
         * at a missing user or the fix is refused. */
        var m = key.match(/^(users_by_name|users_by_email):(.+)$/);
        if (!m) {
          return errJson(res, 400, 'key must be users_by_name:<key> or users_by_email:<key>');
        }
        var coll = m[1], idxKey = m[2];
        return dbGet('/' + coll + '/' + safeKey(idxKey)).then(function (entry) {
          if (!entry || !entry.uid) { return errJson(res, 404, 'Index entry not found'); }
          return dbGet('/users/' + safeKey(entry.uid)).then(function (u) {
            if (u) {
              return errJson(res, 400, 'Refused: index ' + key + ' points at an existing user');
            }
            return dbDelete('/' + coll + '/' + safeKey(idxKey)).then(function () {
              audit2('admin.data_fix', a.id, 'deleted broken index ' + key,
                entry, { key: key, deleted: true });
              ok(res, { message: 'Broken index entry deleted', key: key });
            });
          });
        });
      }
      return errJson(res, 400, 'kind must be orphan_participation or broken_index');
    });
  },
  'GET /admin/data/export.php': function (req, res, body, raw, query) {
    return requireAdmin(req, res, 'datacenter').then(function (a) {
      if (!a) { return; }
      var node = String((query && query.node) || '');
      var format = String((query && query.format) || 'json');
      var allowed = { users: '/users', matches: '/matches', deposits: '/deposits',
        withdrawals: '/withdrawals', transactions: '/transactions',
        participations: '/participations', notifications: '/notifications',
        tickets: '/tickets', tournaments: '/tournaments' };
      if (!allowed[node]) {
        return errJson(res, 400, 'node must be one of: ' + Object.keys(allowed).join(', '));
      }
      if (format !== 'json' && format !== 'csv') {
        return errJson(res, 400, 'format must be json or csv');
      }
      return dbList(allowed[node]).then(function (list) {
        var rows = list.slice(0, 5000).map(function (r) {
          var c = clone(r); delete c._key; delete c.password_hash; delete c.data;
          return c;
        });
        var expId = uid('exp');
        var rec = { id: expId, node: node, format: format, status: 'done',
          rows: rows.length, created_at: iso(), created_by: a.username };
        return dbPut('/data_exports/' + expId, rec).then(function () {
          audit('admin.data_export', a.id, 'exported ' + node + ' (' + format + ', ' + rows.length + ' rows)');
          if (format === 'csv') {
            ok(res, { node: node, format: 'csv', csv: rowsToCsv(rows), rows: rows.length });
          } else {
            ok(res, { node: node, format: 'json', rows: rows });
          }
        });
      });
    });
  },
  'GET /admin/data/storage.php': function (req, res) {
    return requireAdmin(req, res, 'datacenter').then(function (a) {
      if (!a) { return; }
      var nodes = ['users', 'matches', 'deposits', 'withdrawals', 'transactions',
        'participations', 'notifications', 'tickets', 'tournaments',
        'tournament_teams', 'bracket_matches', 'admin_tasks', 'automations',
        'automation_runs', 'security_events', 'logs', 'banners', 'notices',
        'results', 'push_devices', 'sessions', 'admin_sessions'];
      var jobs = nodes.map(function (n) {
        return dbList('/' + n).then(function (list) {
          return { node: n, rows: list.length };
        }).catch(function () { return { node: n, rows: 0 }; });
      });
      return Promise.all(jobs).then(function (out) {
        var total = 0;
        out.forEach(function (x) { total += x.rows; });
        ok(res, { nodes: out, total_rows: total });
      });
    });
  },
  'GET /admin/data/history.php': function (req, res, body, raw, query) {
    return requireAdmin(req, res, 'datacenter').then(function (a) {
      if (!a) { return; }
      var limit = Math.max(1, Math.min(500, int((query && query.limit) || 100, 100)));
      return dbList('/logs').then(function (list) {
        var prefixes = ['admin.', 'wallet.', 'match.', 'deposit.', 'withdraw.'];
        list = list.filter(function (x) {
          var act = String(x.action || '');
          return prefixes.some(function (p) { return act.indexOf(p) === 0; });
        });
        list.sort(function (x, y) { return String(y.created_at || '').localeCompare(String(x.created_at || '')); });
        ok(res, { logs: list.slice(0, limit), total: list.length });
      });
    });
  },
  'POST /admin/data/backup_record.php': function (req, res, body) {
    return requireAdmin(req, res, 'datacenter').then(function (a) {
      if (!a) { return; }
      var name = String(body.name || '').trim();
      if (!name) { return errJson(res, 400, 'name is required'); }
      if (body.counts !== undefined && !isObj(body.counts)) {
        return errJson(res, 400, 'counts must be an object');
      }
      var id = uid('bkp');
      var row = { id: id, name: name, counts: body.counts || {},
        created_at: iso(), created_by: a.username };
      return dbPut('/backup_records/' + id, row).then(function () {
        audit('admin.backup_record', a.id, 'backup recorded: ' + name);
        ok(res, { record: row, message: 'Backup recorded' });
      });
    });
  },
  'GET /admin/data/backup_records.php': function (req, res) {
    return requireAdmin(req, res, 'datacenter').then(function (a) {
      if (!a) { return; }
      return dbList('/backup_records').then(function (list) {
        list.sort(function (x, y) { return String(y.created_at || '').localeCompare(String(x.created_at || '')); });
        ok(res, { records: list, total: list.length });
      });
    });
  },
  'POST /admin/data/restore_preview.php': function (req, res, body) {
    return requireAdmin(req, res, 'datacenter').then(function (a) {
      if (!a) { return; }
      /* NEVER writes anything — parses the supplied backup JSON and
       * reports what a restore WOULD do. */
      var backup = body.backup_json;
      if (typeof backup === 'string') {
        try { backup = JSON.parse(backup); }
        catch (e) { return errJson(res, 400, 'backup_json is not valid JSON'); }
      }
      if (!isObj(backup)) { return errJson(res, 400, 'backup_json object is required'); }
      var collections = { banners: '/banners', notices: '/notices' };
      var jobs = [];
      var result = { would_add: 0, would_update: 0, would_skip: 0, sample: [] };
      Object.keys(collections).forEach(function (coll) {
        var items = backup[coll];
        if (!Array.isArray(items)) { return; }
        jobs.push(dbList(collections[coll]).then(function (live) {
          var liveIds = {};
          live.forEach(function (x) { liveIds[x.id] = true; });
          items.forEach(function (item) {
            var id = String(item.id || '');
            if (!id) { result.would_skip++; return; }
            if (liveIds[id]) { result.would_update++; }
            else { result.would_add++; }
            if (result.sample.length < 10) {
              result.sample.push({ collection: coll, id: id,
                action: liveIds[id] ? 'update' : 'add' });
            }
          });
        }));
      });
      if (isObj(backup.settings)) {
        jobs.push(getSettings().then(function (cur) {
          Object.keys(backup.settings).forEach(function (k) {
            if (JSON.stringify(cur[k]) === JSON.stringify(backup.settings[k])) {
              result.would_skip++;
            } else {
              result.would_update++;
              if (result.sample.length < 10) {
                result.sample.push({ collection: 'settings', id: k, action: 'update' });
              }
            }
          });
        }));
      }
      return Promise.all(jobs).then(function () {
        ok(res, result);
      });
    });
  },

  /* ================= v3.0 §11 — AUDIT CENTER (perm 'audit') ================= */
  'GET /admin/audit.php': function (req, res, body, raw, query) {
    return requireAdmin(req, res, 'audit').then(function (a) {
      if (!a) { return; }
      var limit = Math.max(1, Math.min(500, int((query && query.limit) || 100, 100)));
      var adminFilter = String((query && query.admin) || '');
      var resolveActor = Promise.resolve(adminFilter);
      if (adminFilter) {
        /* The app may pass an admin username; resolve it to the admin id
         * (the actor stored on /logs rows) — otherwise match literally. */
        resolveActor = dbGet('/admins_by_name/' + safeKey(adminFilter.toLowerCase())).then(function (idx) {
          return (idx && idx.uid) ? idx.uid : adminFilter;
        }).catch(function () { return adminFilter; });
      }
      return resolveActor.then(function (actorId) {
        return dbList('/logs').then(function (list) {
          if (query.action) {
            list = list.filter(function (x) { return String(x.action || '').indexOf(String(query.action)) === 0; });
          }
          if (adminFilter) {
            list = list.filter(function (x) { return x.actor === actorId || x.actor === adminFilter; });
          }
          if (query.from) { list = list.filter(function (x) { return String(x.created_at || '').slice(0, 10) >= String(query.from); }); }
          if (query.to) { list = list.filter(function (x) { return String(x.created_at || '').slice(0, 10) <= String(query.to); }); }
          list.sort(function (x, y) { return String(y.created_at || '').localeCompare(String(x.created_at || '')); });
          ok(res, { logs: list.slice(0, limit), total: list.length });
        });
      });
    });
  },
  'GET /admin/audit/financial.php': function (req, res, body, raw, query) {
    return requireAdmin(req, res, 'audit').then(function (a) {
      if (!a) { return; }
      var limit = Math.max(1, Math.min(500, int((query && query.limit) || 100, 100)));
      return dbList('/logs').then(function (list) {
        list = list.filter(function (x) {
          var act = String(x.action || '');
          return act.indexOf('wallet.') === 0 || act.indexOf('deposit.') === 0 ||
            act.indexOf('withdraw.') === 0 ||
            act.indexOf('admin.wallet_') === 0 || act.indexOf('admin.deposit_') === 0 ||
            act.indexOf('admin.withdraw_') === 0 || act === 'admin.finance_close';
        });
        list.sort(function (x, y) { return String(y.created_at || '').localeCompare(String(x.created_at || '')); });
        ok(res, { logs: list.slice(0, limit), total: list.length });
      });
    });
  },
  'GET /admin/audit/matches.php': function (req, res, body, raw, query) {
    return requireAdmin(req, res, 'audit').then(function (a) {
      if (!a) { return; }
      var limit = Math.max(1, Math.min(500, int((query && query.limit) || 100, 100)));
      return dbList('/logs').then(function (list) {
        list = list.filter(function (x) {
          var act = String(x.action || '');
          return act.indexOf('match.') === 0 || act.indexOf('admin.match') === 0 ||
            act.indexOf('admin.tournament') === 0;
        });
        list.sort(function (x, y) { return String(y.created_at || '').localeCompare(String(x.created_at || '')); });
        ok(res, { logs: list.slice(0, limit), total: list.length });
      });
    });
  },
  'GET /admin/audit/permissions.php': function (req, res, body, raw, query) {
    return requireAdmin(req, res, 'audit').then(function (a) {
      if (!a) { return; }
      var limit = Math.max(1, Math.min(500, int((query && query.limit) || 100, 100)));
      return dbList('/logs').then(function (list) {
        /* Sub-admin / permission changes only (actions carrying
         * 'subadmin' or 'permission'), NOT every admin.* action. */
        list = list.filter(function (x) {
          var act = String(x.action || '');
          return act.indexOf('subadmin') >= 0 || act.indexOf('permission') >= 0;
        });
        list.sort(function (x, y) { return String(y.created_at || '').localeCompare(String(x.created_at || '')); });
        ok(res, { logs: list.slice(0, limit), total: list.length });
      });
    });
  },
  'GET /admin/audit/devices.php': function (req, res) {
    return requireAdmin(req, res, 'audit').then(function (a) {
      if (!a) { return; }
      return Promise.all([dbList('/admins'), dbList('/admin_sessions'), dbList('/logs')]).then(function (r) {
        var admins = r[0], asess = r[1], logs = r[2];
        var adminRows = admins.map(function (ad) {
          var lastLogin = '', lastDevice = '';
          logs.forEach(function (l) {
            if (l.action === 'admin.login' && l.actor === ad.id && String(l.created_at || '') > lastLogin) {
              lastLogin = l.created_at;
            }
          });
          asess.forEach(function (s) {
            if (s.admin_id === ad.id && String(s.created_at || '') > lastLogin) {
              lastLogin = s.created_at;
              lastDevice = s.user_agent || '';
            }
          });
          return { username: ad.username, last_login_at: lastLogin, last_device: lastDevice };
        });
        asess.sort(function (x, y) { return String(y.created_at || '').localeCompare(String(x.created_at || '')); });
        ok(res, { admins: adminRows, sessions: asess.slice(0, 100) });
      });
    });
  },

  /* ================= v3.0 §12 — AI ASSISTANT / DATA INSIGHTS (perm 'assistant') ================= */
  'GET /admin/assistant/daily.php': function (req, res) {
    return requireAdmin(req, res, 'assistant').then(function (a) {
      if (!a) { return; }
      return dailySummaryData().then(function (ds) {
        ok(res, { date: dateStr(new Date()), summary: ds.summary,
          anomalies: ds.anomalies, recommendations: ds.recommendations });
      });
    });
  },
  'POST /admin/assistant/ask.php': function (req, res, body) {
    return requireAdmin(req, res, 'assistant').then(function (a) {
      if (!a) { return; }
      var query = String(body.query || '').trim();
      if (!query) { return errJson(res, 400, 'query is required'); }
      var ql = query.toLowerCase();
      /* v3.1: Bengali + English keyword matcher. */
      var has = function () {
        for (var hi = 0; hi < arguments.length; hi++) {
          if (ql.indexOf(arguments[hi]) >= 0) { return true; }
        }
        return false;
      };
      var unknown = function () {
        ok(res, { answer: 'I can answer from live data about users, matches, deposits, withdrawals, revenue, pending items, tickets, tournaments and security events. Try e.g. "revenue today", "pending deposits", "suspicious user <username>" or "why is deposit <txnid> pending".',
          suggestions: ['revenue today', 'pending deposits', 'pending withdrawals', 'new users today', 'open tickets', 'failed logins', 'forecast next 7 days', 'top users', 'pending money', 'peak hours', 'churn risk', 'best match'],
          rows: [], module: 'dashboard' });
      };
      return Promise.all([dbList('/users'), dbList('/matches'), dbList('/deposits'),
        dbList('/withdrawals'), dbList('/transactions'), dbList('/tickets'),
        dbList('/security_events'), dbList('/tournaments'),
        dbList('/participations'), dbList('/sessions')]).then(function (r) {
        var users = r[0], matches = r[1], deps = r[2], wds = r[3], txs = r[4],
          tickets = r[5], secs = r[6], trns = r[7], parts = r[8], sessions = r[9];
        var todayStr = dateStr(new Date());
        var findUser = function () {
          for (var i = 0; i < users.length; i++) {
            var un = String(users[i].username || '').toLowerCase();
            if (un && ql.indexOf(un) >= 0) { return users[i]; }
          }
          return null;
        };
        var findMatch = function () {
          for (var i = 0; i < matches.length; i++) {
            if (String(matches[i].matchno || '') && ql.indexOf(String(matches[i].matchno)) >= 0) { return matches[i]; }
          }
          return null;
        };
        /* Entity questions first: a named user or matchno. */
        var u = findUser();
        if (u && (ql.indexOf('suspicious') >= 0 || ql.indexOf('risk') >= 0 || ql.indexOf('user') >= 0 || ql.indexOf(u.username.toLowerCase()) >= 0)) {
          return loadIntelData().then(function (D) {
            var st = computeUserStats(u, D);
            var flags = st.risk.flags.length ? st.risk.flags.join(', ') : 'none';
            ok(res, { answer: u.username + ': LTV ৳' + st.ltv + ' (deposits ৳' + st.deposits_total +
              ', withdrawals ৳' + st.withdrawals_total + '), ' + st.joins + ' joins, ' + st.wins +
              ' wins, engagement ' + st.engagement + '/100, risk flags: ' + flags +
              ', devices: ' + (st.devices.length ? st.devices.join(', ') : 'none recorded') +
              ', last active ' + (st.last_active_at || 'never') + '.',
              rows: [publicUser(u)], module: 'users' });
          });
        }
        var m = findMatch();
        if (m) {
          ok(res, { answer: 'Match ' + m.matchno + ' (' + (m.matchtitle || m.title || '') + '): status ' +
            (m.status || '') + ', entry ৳' + num(m.entryfee, 0) + ', joined ' + int(m.joined, 0) +
            '/' + int(m.slots, m.limit_players || 0) + ', scheduled ' + (m.timeanddate || '') + '.',
            rows: [matchPublic(m, true)], module: 'matches' });
        }
        /* "why is deposit X pending" — match a txnid or deposit id. */
        if ((ql.indexOf('why') >= 0 || ql.indexOf('কেন') >= 0) && (ql.indexOf('deposit') >= 0 || ql.indexOf('ডিপোজিট') >= 0 || ql.indexOf('withdraw') >= 0 || ql.indexOf('উইথড্র') >= 0)) {
          var hit = null;
          deps.forEach(function (d) {
            if (String(d.txnid || '').toLowerCase() && ql.indexOf(String(d.txnid).toLowerCase()) >= 0) { hit = d; }
            if (String(d.id || '') && ql.indexOf(String(d.id).toLowerCase()) >= 0) { hit = d; }
          });
          if (hit) {
            var ageH = Math.round((Date.now() - Date.parse(String(hit.created_at || ''))) / 3600000);
            ok(res, { answer: 'Deposit ' + hit.id + ' (TxnID ' + (hit.txnid || '') + ') for ' +
              (hit.username || hit.user_id || '') + ' of ৳' + num(hit.amount, 0) + ' via ' + (hit.method || '') +
              ' is ' + hit.status + ', submitted ' + ageH + 'h ago. ' +
              (hit.status === 'pending' ? 'An admin must approve or reject it in Deposits.' :
                hit.status === 'rejected' ? 'It was rejected' + (hit.reject_reason ? ': ' + hit.reject_reason : '.') + '.' : 'It was approved.') ,
              rows: [hit], module: 'deposits' });
            return;
          }
          var pend = deps.filter(function (d) { return d.status === 'pending'; });
          ok(res, { answer: 'There are ' + pend.length + ' pending deposit(s). ' +
            (pend.length ? 'The oldest is ' + pend[0].id + ' (৳' + num(pend[0].amount, 0) + ', ' + (pend[0].username || '') + '). An admin must approve or reject each one in Deposits.' : 'Nothing is waiting right now.'),
            rows: pend.slice(0, 10), module: 'deposits' });
          return;
        }
        /* v3.1 new intents — specific before generic. */
        if (has('forecast', 'পূর্বাভাস', 'next 7 days', 'next week', 'আগামী ৭ দিন', 'আগামী সাত দিন')) {
          var fc = assistantForecastData(deps, txs, users);
          ok(res, { answer: 'Next 7 days (trend projection, not a promise): about ৳' + fc.forecast.revenue_total +
            ' revenue and about ' + fc.forecast.users_total + ' new users. Daily revenue trend: ' +
            (fc.slope_revenue_per_day >= 0 ? '+' : '') + fc.slope_revenue_per_day + ' ৳/day (' + fc.trend + ').',
            rows: fc.forecast.days.map(function (d, i) {
              return { date: d, revenue: fc.forecast.revenue[i], new_users: fc.forecast.new_users[i] };
            }), module: 'assistant' });
          return;
        }
        if (has('top user', 'top users', 'সেরা ইউজার', 'টপ ইউজার', 'best user')) {
          var ltvRows = users.map(function (u) {
            var dep = sumAmt(deps, function (d) { return d.user_id === u.id && d.status === 'approved'; });
            var wd = sumAmt(wds, function (w) { return w.user_id === u.id && w.status === 'approved'; });
            return { username: u.username, user_id: u.id, ltv: dep - wd, deposits: dep, withdrawals: wd };
          }).sort(function (a, b) { return b.ltv - a.ltv; }).slice(0, 5);
          ok(res, { answer: 'Top users by lifetime value: ' + ltvRows.map(function (x, i) {
            return (i + 1) + '. ' + x.username + ' (৳' + x.ltv + ')';
          }).join(', ') + '.',
            rows: ltvRows, module: 'users' });
          return;
        }
        if (has('pending money', 'পেন্ডিং টাকা', 'waiting money', 'pending amount')) {
          var pd2 = deps.filter(function (d) { return d.status === 'pending'; });
          var pw2 = wds.filter(function (w) { return w.status === 'pending'; });
          ok(res, { answer: 'Money waiting on you right now: ৳' + (sumAmt(pd2) + sumAmt(pw2)) +
            ' total — ৳' + sumAmt(pd2) + ' in ' + pd2.length + ' pending deposit(s) and ৳' +
            sumAmt(pw2) + ' in ' + pw2.length + ' pending withdrawal(s).',
            rows: [], module: 'deposits' });
          return;
        }
        if (has('starting soon', 'starts soon', 'শীঘ্রই ম্যাচ', 'শুরু হচ্ছে', 'upcoming match', 'next match')) {
          var soon = matches.filter(function (m) {
            if (m.status !== 'upcoming') { return false; }
            var t = parseMatchTime(m.timeanddate || '');
            return !isNaN(t) && t > Date.now() && t < Date.now() + 24 * 3600000;
          }).sort(function (a, b) { return parseMatchTime(a.timeanddate) - parseMatchTime(b.timeanddate); });
          ok(res, { answer: soon.length ? soon.length + ' match(es) start in the next 24 hours. First: ' +
            (soon[0].matchtitle || soon[0].title || '') + ' #' + soon[0].matchno + ' at ' + (soon[0].timeanddate || '') + '.' :
            'No match starts in the next 24 hours.',
            rows: soon.slice(0, 10).map(function (x) { return matchPublic(x, true); }), module: 'matches' });
          return;
        }
        if (has('best match', 'সেরা ম্যাচ', 'top match')) {
          var ranked = matches.filter(function (m) {
            return m.status !== 'deleted' && int(m.slots, m.limit_players || 0) > 0;
          }).map(function (m) {
            var s2 = int(m.slots, m.limit_players || 0);
            return { m: m, fill: int(m.joined, 0) / s2, rev: num(m.entryfee, 0) * int(m.joined, 0) };
          }).sort(function (a, b) { return b.fill - a.fill; });
          if (!ranked.length) {
            ok(res, { answer: 'No matches with slots yet.', rows: [], module: 'matches' });
            return;
          }
          var bm = ranked[0];
          ok(res, { answer: 'Best match by fill rate: ' + (bm.m.matchtitle || bm.m.title || '') + ' #' + bm.m.matchno +
            ' — ' + Math.round(bm.fill * 100) + '% full (' + int(bm.m.joined, 0) + '/' +
            int(bm.m.slots, bm.m.limit_players || 0) + '), revenue ৳' + bm.rev + '.',
            rows: [matchPublic(bm.m, true)], module: 'matches' });
          return;
        }
        if (has('churn', 'inactive', 'নিষ্ক্রিয়', 'খেলেনি', 'not played', 'silent user')) {
          return loadIntelData().then(function (D) {
            var ch = assistantChurnList(D);
            ok(res, { answer: ch.length ? ch.length + ' user(s) have been silent for 14+ days. Highest LTV among them: ' +
              ch[0].username + ' (৳' + ch[0].ltv + ', silent ' + ch[0].days_silent + ' days).' :
              'No user has been silent for 14+ days.',
              rows: ch, module: 'users' });
          });
        }
        if (has('peak hour', 'peak hours', 'busiest', 'পিক', 'ব্যস্ত')) {
          var hrs = [];
          for (var hi = 0; hi < 24; hi++) { hrs.push(0); }
          parts.forEach(function (p) { var h = dhakaHour(p.join_time || p.created_at); if (h >= 0) { hrs[h]++; } });
          deps.forEach(function (d) { var h2 = dhakaHour(d.created_at); if (h2 >= 0) { hrs[h2]++; } });
          var topH = hrs.map(function (n, i) { return { hour: i, count: n }; })
            .sort(function (a, b) { return b.count - a.count; }).slice(0, 3);
          var fmtH = function (h) { return (h < 10 ? '0' + h : '' + h) + ':00'; };
          ok(res, { answer: 'Busiest hours (Dhaka time, joins + deposits): ' +
            topH.map(function (t) { return fmtH(t.hour) + ' (' + t.count + ')'; }).join(', ') + '.',
            rows: topH, module: 'assistant' });
          return;
        }
        if (has('processing time', 'withdrawal time', 'উইথড্র সময়', 'কতক্ষণ লাগে', 'how long')) {
          var procH = function (list) {
            var hs = [];
            list.forEach(function (x) {
              if (x.status !== 'approved') { return; }
              var a = Date.parse(String(x.created_at || ''));
              var b2 = Date.parse(String(x.updated_at || ''));
              if (!isNaN(a) && !isNaN(b2) && b2 >= a) { hs.push((b2 - a) / 3600000); }
            });
            hs.sort(function (a, b) { return a - b; });
            if (!hs.length) { return null; }
            var avg = hs.reduce(function (s, v) { return s + v; }, 0) / hs.length;
            return { avg: Math.round(avg * 10) / 10, median: Math.round(hs[Math.floor(hs.length / 2)] * 10) / 10, n: hs.length };
          };
          var pw3 = procH(wds), pd3 = procH(deps);
          ok(res, { answer: 'Withdrawal processing time (request to approval): ' +
            (pw3 ? 'average ' + pw3.avg + 'h, median ' + pw3.median + 'h (' + pw3.n + ' approved).' : 'no approved withdrawals yet.') +
            ' Deposits: ' + (pd3 ? 'average ' + pd3.avg + 'h, median ' + pd3.median + 'h (' + pd3.n + ' approved).' : 'no approved deposits yet.'),
            rows: [], module: 'finance' });
          return;
        }
        if (has('revenue this week', 'revenue week', 'weekly revenue', 'এই সপ্তাহের আয়', 'সাপ্তাহিক আয়')) {
          var now2 = Date.now();
          var wkRev = function (from, to) {
            var dep = sumAmt(deps, function (d) {
              var tt = Date.parse(String(d.created_at || ''));
              return d.status === 'approved' && tt >= from && tt < to;
            });
            var fee = 0;
            txs.forEach(function (t) {
              var tt2 = Date.parse(String(t.created_at || ''));
              if (t.type === 'match_join' && tt2 >= from && tt2 < to) { fee += Math.abs(num(t.amount, 0)); }
            });
            return dep + fee;
          };
          var cur = wkRev(now2 - 7 * 86400000, now2), prev = wkRev(now2 - 14 * 86400000, now2 - 7 * 86400000);
          var chg = prev ? Math.round((cur - prev) / prev * 100) : (cur > 0 ? 100 : 0);
          ok(res, { answer: 'Revenue this week: ৳' + cur + ' (last week ৳' + prev + ', ' +
            (chg >= 0 ? '+' : '') + chg + '%).',
            rows: [], module: 'finance' });
          return;
        }
        if (ql.indexOf('revenue') >= 0 || ql.indexOf('আয়') >= 0 || ql.indexOf('ইনকাম') >= 0) {
          var depToday = sumAmt(deps, function (d) {
            return d.status === 'approved' && String(d.created_at || '').slice(0, 10) === todayStr;
          });
          var feeToday = 0, prizeToday = 0;
          txs.forEach(function (t) {
            if (String(t.created_at || '').slice(0, 10) !== todayStr) { return; }
            if (t.type === 'match_join') { feeToday += Math.abs(num(t.amount, 0)); }
            if (t.type === 'prize' || t.type === 'leaderboard_prize') { prizeToday += num(t.amount, 0); }
          });
          var wdToday = sumAmt(wds, function (w) {
            return w.status === 'approved' && String(w.created_at || '').slice(0, 10) === todayStr;
          });
          ok(res, { answer: 'Today: approved deposits ৳' + depToday + ', entry fees ৳' + feeToday +
            ', approved withdrawals ৳' + wdToday + ', prizes paid ৳' + prizeToday +
            '. Net today: ৳' + (depToday + feeToday - wdToday - prizeToday) + '.',
            rows: [], module: 'finance' });
          return;
        }
        if (has('pending deposit', 'পেন্ডিং ডিপোজিট') || (has('pending', 'পেন্ডিং') && has('deposit', 'ডিপোজিট'))) {
          var pd = deps.filter(function (d) { return d.status === 'pending'; });
          var pdSum = sumAmt(pd);
          ok(res, { answer: 'There are ' + pd.length + ' pending deposit(s) totalling ৳' + pdSum + '. ' +
            (pd.length ? 'Oldest: ' + pd[pd.length - 1].id + ' (৳' + num(pd[pd.length - 1].amount, 0) + ').' : ''),
            rows: pd.slice(0, 10), module: 'deposits' });
          return;
        }
        if (has('pending withdraw', 'পেন্ডিং উইথড্র') || (has('pending', 'পেন্ডিং') && has('withdraw', 'উইথড্র'))) {
          var pw = wds.filter(function (w) { return w.status === 'pending'; });
          ok(res, { answer: 'There are ' + pw.length + ' pending withdrawal(s) totalling ৳' + sumAmt(pw) + '.',
            rows: pw.slice(0, 10), module: 'withdrawals' });
          return;
        }
        if (has('pending', 'পেন্ডিং')) {
          var allP = deps.filter(function (d) { return d.status === 'pending'; }).length +
            wds.filter(function (w) { return w.status === 'pending'; }).length;
          ok(res, { answer: 'Pending right now: ' + deps.filter(function (d) { return d.status === 'pending'; }).length +
            ' deposit(s) and ' + wds.filter(function (w) { return w.status === 'pending'; }).length + ' withdrawal(s) — ' + allP + ' total.',
            rows: [], module: 'deposits' });
          return;
        }
        if (has('new user', 'new users', 'নতুন ইউজার')) {
          var nu = users.filter(function (x) {
            return String(x.created_at || '').slice(0, 10) === todayStr;
          });
          ok(res, { answer: nu.length + ' new user(s) registered today (' + todayStr + '). Total users: ' + users.length + '.',
            rows: nu.slice(0, 10).map(publicUser), module: 'users' });
          return;
        }
        if (has('user', 'ইউজার')) {
          ok(res, { answer: 'Total users: ' + users.length + ' (' +
            users.filter(function (x) { return x.status === 'active'; }).length + ' active, ' +
            users.filter(function (x) { return x.status === 'banned'; }).length + ' banned).',
            rows: [], module: 'users' });
          return;
        }
        if (has('match', 'ম্যাচ')) {
          var live = matches.filter(function (x) { return x.status === 'live'; }).length;
          var upc = matches.filter(function (x) { return x.status === 'upcoming'; }).length;
          ok(res, { answer: 'Matches: ' + matches.length + ' total, ' + live + ' live, ' + upc +
            ' upcoming, ' + matches.filter(function (x) { return x.status === 'completed'; }).length + ' completed.',
            rows: matches.slice(0, 10).map(function (x) { return matchPublic(x, true); }), module: 'matches' });
          return;
        }
        if (has('ticket', 'টিকিট')) {
          var open = tickets.filter(function (t) { return t.status === 'open' || t.status === 'in_progress'; }).length;
          ok(res, { answer: 'Support tickets: ' + tickets.length + ' total, ' + open + ' open/in progress.',
            rows: tickets.slice(0, 10), module: 'support' });
          return;
        }
        if (has('tournament', 'টুর্নামেন্ট')) {
          ok(res, { answer: 'Tournaments: ' + trns.length + ' total (' +
            trns.filter(function (t) { return t.status === 'live'; }).length + ' live, ' +
            trns.filter(function (t) { return t.status === 'registration'; }).length + ' in registration).',
            rows: trns.slice(0, 10), module: 'tournaments' });
          return;
        }
        if (has('failed login', 'login', 'ব্যর্থ লগইন', 'লগইন')) {
          var failed = secs.filter(function (s) {
            return s.type === 'failed_login' && Date.parse(String(s.created_at || '')) > Date.now() - 24 * 3600 * 1000;
          }).length;
          ok(res, { answer: 'Failed admin logins in the last 24h: ' + failed + '.',
            rows: secs.filter(function (s) { return s.type === 'failed_login'; }).slice(0, 10),
            module: 'security' });
          return;
        }
        if (has('deposit', 'ডিপোজিট')) {
          var depAppr = sumAmt(deps, function (d) { return d.status === 'approved'; });
          ok(res, { answer: 'Deposits: ' + deps.length + ' total, ' +
            deps.filter(function (d) { return d.status === 'pending'; }).length + ' pending, approved sum ৳' + depAppr + '.',
            rows: deps.slice(0, 10), module: 'deposits' });
          return;
        }
        if (has('withdraw', 'উইথড্র')) {
          var wdAppr = sumAmt(wds, function (w) { return w.status === 'approved'; });
          ok(res, { answer: 'Withdrawals: ' + wds.length + ' total, ' +
            wds.filter(function (w) { return w.status === 'pending'; }).length + ' pending, approved sum ৳' + wdAppr + '.',
            rows: wds.slice(0, 10), module: 'withdrawals' });
          return;
        }
        unknown();
      });
    });
  },

  /* ================= v3.1 §12.1 — ASSISTANT+ (forecast, insights, history) =================
   * Read-only analytics over the same live rows; perm 'assistant'. */
  'GET /admin/assistant/forecast.php': function (req, res) {
    return requireAdmin(req, res, 'assistant').then(function (a) {
      if (!a) { return; }
      return Promise.all([dbList('/deposits'), dbList('/transactions'),
        dbList('/users')]).then(function (r) {
        ok(res, assistantForecastData(r[0], r[1], r[2]));
      });
    });
  },
  'GET /admin/assistant/insights.php': function (req, res) {
    return requireAdmin(req, res, 'assistant').then(function (a) {
      if (!a) { return; }
      return assistantInsightsData().then(function (d) { ok(res, d); });
    });
  },
  'GET /admin/assistant/history.php': function (req, res) {
    return requireAdmin(req, res, 'assistant').then(function (a) {
      if (!a) { return; }
      return dbList('/assistant_history/' + safeKey(a.id)).then(function (rows) {
        rows.sort(function (x, y) { return String(y.created_at || '').localeCompare(String(x.created_at || '')); });
        ok(res, { history: rows.slice(0, 20) });
      });
    });
  },
  'POST /admin/assistant/history.php': function (req, res, body) {
    return requireAdmin(req, res, 'assistant').then(function (a) {
      if (!a) { return; }
      var q = String(body.question || '').trim();
      var ans = String(body.answer || '').trim();
      if (!q) { return errJson(res, 400, 'question is required'); }
      var id = uid('ah');
      var row = { id: id, question: q.slice(0, 500), answer: ans.slice(0, 1000),
        created_at: iso(), admin: a.username };
      return dbPut('/assistant_history/' + safeKey(a.id) + '/' + id, row).then(function () {
        return dbList('/assistant_history/' + safeKey(a.id)).then(function (rows) {
          rows.sort(function (x, y) { return String(x.created_at || '').localeCompare(String(y.created_at || '')); });
          var extra = rows.slice(0, Math.max(0, rows.length - 20));
          var jobs = extra.map(function (x) {
            return dbDelete('/assistant_history/' + safeKey(a.id) + '/' + safeKey(x.id));
          });
          return Promise.all(jobs).then(function () {
            ok(res, { saved: row, message: 'History saved' });
          });
        });
      });
    });
  },
  'DELETE /admin/assistant/history.php': function (req, res) {
    return requireAdmin(req, res, 'assistant').then(function (a) {
      if (!a) { return; }
      return dbList('/assistant_history/' + safeKey(a.id)).then(function (rows) {
        var jobs = rows.map(function (x) {
          return dbDelete('/assistant_history/' + safeKey(a.id) + '/' + safeKey(x.id));
        });
        return Promise.all(jobs).then(function () {
          ok(res, { deleted: rows.length, message: 'History cleared' });
        });
      });
    });
  },

  /* ================= v3.0 §13 — ASSET LIBRARY (perm 'assets') ================= */
  'GET /admin/assets.php': function (req, res) {
    return requireAdmin(req, res, 'assets').then(function (a) {
      if (!a) { return; }
      return Promise.all([dbList('/images'), dbList('/asset_videos'),
        dbList('/asset_meta'), getSettings(), dbList('/banners')]).then(function (r) {
        var images = r[0], videos = r[1], metas = r[2], settings = r[3], banners = r[4];
        var metaByKey = {};
        metas.forEach(function (m) { metaByKey[m.id] = m; });
        var usedUrls = {};
        var payImgs = settings.payment_images || {};
        Object.keys(payImgs).forEach(function (slot) {
          if (payImgs[slot]) { usedUrls[payImgs[slot]] = usedUrls[payImgs[slot]] || []; usedUrls[payImgs[slot]].push('settings:' + slot); }
        });
        banners.forEach(function (b) {
          var u = b.image || b.image_url || '';
          if (u) { usedUrls[u] = usedUrls[u] || []; usedUrls[u].push('banner:' + b.id); }
        });
        var hashGroups = {};
        var imageRows = images.map(function (im) {
          var fn = im.filename || im.id;
          var url = imageUrl(fn);
          var meta = metaByKey[safeKey(fn)] || {};
          if (im.hash) {
            if (!hashGroups[im.hash]) { hashGroups[im.hash] = []; }
            hashGroups[im.hash].push(fn);
          }
          return { file: fn, slot: im.slot || '', url: url,
            size: num(im.size, 0), hash: im.hash || '',
            category: meta.category || '', folder: meta.folder || '',
            used_in: usedUrls[url] || [], created_at: im.created_at || '' };
        });
        var duplicates = Object.keys(hashGroups).map(function (h) {
          return { hash: h, files: hashGroups[h] };
        }).filter(function (x) { return x.files.length >= 2; });
        var unused = imageRows.filter(function (x) { return !x.used_in.length; }).length;
        ok(res, { images: imageRows, videos: videos,
          stats: { total_images: imageRows.length, total_videos: videos.length,
            unused_images: unused, storage_rows: imageRows.length + videos.length },
          duplicates: duplicates });
      });
    });
  },
  'POST /admin/assets/meta.php': function (req, res, body) {
    return requireAdmin(req, res, 'assets').then(function (a) {
      if (!a) { return; }
      var file = String(body.file || '');
      if (!file) { return errJson(res, 400, 'file is required'); }
      return dbGet('/images/' + safeKey(file)).then(function (im) {
        if (!im) { return errJson(res, 400, 'Unknown image file: ' + file); }
        var row = { category: String(body.category || ''), folder: String(body.folder || ''),
          file: file, updated_at: iso(), updated_by: a.username };
        return dbPut('/asset_meta/' + safeKey(file), row).then(function () {
          audit('admin.asset_meta', a.id, 'meta for ' + file + ' category=' + row.category + ' folder=' + row.folder);
          ok(res, { meta: row, message: 'Metadata saved' });
        });
      });
    });
  },
  'POST /admin/assets/video.php': function (req, res, body) {
    return requireAdmin(req, res, 'assets').then(function (a) {
      if (!a) { return; }
      var title = String(body.title || '').trim();
      var url = String(body.url || '').trim();
      var category = String(body.category || '');
      if (!title || !url) { return errJson(res, 400, 'title and url are required'); }
      var okUrl = /^https?:\/\/.+/.test(url) &&
        (/(\.mp4|\.webm|\.mov)(\?.*)?$/.test(url) ||
         /youtube\.com|youtu\.be|vimeo\.com/.test(url));
      if (!okUrl) {
        return errJson(res, 400, 'url must be http(s) and end .mp4/.webm/.mov or be a YouTube/Vimeo link');
      }
      var id = uid('vid');
      var row = { id: id, title: title, url: url, category: category,
        created_at: iso(), created_by: a.username };
      return dbPut('/asset_videos/' + id, row).then(function () {
        audit('admin.asset_video_add', a.id, 'video ' + title);
        ok(res, { video: row, message: 'Video saved' });
      });
    });
  },
  'DELETE /admin/assets/video/{id}.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'assets').then(function (a) {
      if (!a) { return; }
      return dbGet('/asset_videos/' + safeKey(id)).then(function (row) {
        if (!row) { return errJson(res, 404, 'Video not found'); }
        return dbDelete('/asset_videos/' + safeKey(id)).then(function () {
          audit('admin.asset_video_delete', a.id, 'video ' + (row.title || id) + ' deleted');
          ok(res, { message: 'Video deleted' });
        });
      });
    });
  },
  'POST /admin/assets/hash.php': function (req, res, body) {
    return requireAdmin(req, res, 'assets').then(function (a) {
      if (!a) { return; }
      return dbList('/images').then(function (list) {
        var jobs = [];
        var updated = 0;
        list.forEach(function (im) {
          if (im.hash || !im.data) { return; }
          var hash = crypto.createHash('sha256')
            .update(Buffer.from(String(im.data), 'base64')).digest('hex');
          updated++;
          jobs.push(dbPatch('/images/' + safeKey(im.filename || im.id), { hash: hash }));
        });
        return Promise.all(jobs).then(function () {
          audit('admin.asset_hash_backfill', a.id, 'hashed ' + updated + ' image(s)');
          ok(res, { updated: updated });
        });
      });
    });
  },

  /* ================= v3.0 §14 — CUSTOM DASHBOARD (perm 'dashboard') ================= */
  'GET /admin/dashboard/prefs.php': function (req, res) {
    return requireAdmin(req, res, 'dashboard').then(function (a) {
      if (!a) { return; }
      return dbGet('/dashboard_prefs/' + safeKey(a.id)).then(function (p) {
        ok(res, { prefs: p || {} });
      });
    });
  },
  'POST /admin/dashboard/prefs.php': function (req, res, body) {
    return requireAdmin(req, res, 'dashboard').then(function (a) {
      if (!a) { return; }
      /* adminId comes from the auth token only — never from the body. */
      var prefs = {};
      if (body.widgets !== undefined) {
        if (!isObj(body.widgets)) { return errJson(res, 400, 'widgets must be an object'); }
        prefs.widgets = body.widgets;
      }
      if (body.order !== undefined) {
        if (!Array.isArray(body.order)) { return errJson(res, 400, 'order must be an array'); }
        prefs.order = body.order.map(String);
      }
      if (body.favorites !== undefined) {
        if (!Array.isArray(body.favorites)) { return errJson(res, 400, 'favorites must be an array'); }
        prefs.favorites = body.favorites.map(String);
      }
      if (body.accent !== undefined) {
        var accents = ['cyan', 'purple', 'pink', 'green'];
        if (accents.indexOf(String(body.accent)) < 0) {
          return errJson(res, 400, 'accent must be one of: ' + accents.join(', '));
        }
        prefs.accent = String(body.accent);
      }
      if (body.compact !== undefined) { prefs.compact = !!body.compact; }
      if (body.fullscreen !== undefined) { prefs.fullscreen = !!body.fullscreen; }
      if (body.filters !== undefined) {
        if (!isObj(body.filters)) { return errJson(res, 400, 'filters must be an object'); }
        prefs.filters = body.filters;
      }
      if (!Object.keys(prefs).length) { return errJson(res, 400, 'No preference fields provided'); }
      return dbPatch('/dashboard_prefs/' + safeKey(a.id), prefs).then(function () {
        return dbGet('/dashboard_prefs/' + safeKey(a.id)).then(function (saved) {
          ok(res, { prefs: saved || prefs, message: 'Preferences saved' });
        });
      });
    });
  },
  'POST /admin/dashboard/reset.php': function (req, res, body) {
    return requireAdmin(req, res, 'dashboard').then(function (a) {
      if (!a) { return; }
      return dbDelete('/dashboard_prefs/' + safeKey(a.id)).then(function () {
        audit('admin.dashboard_reset', a.id, 'dashboard prefs reset for ' + a.username);
        ok(res, { message: 'Dashboard preferences reset', prefs: {} });
      });
    });
  },
  /* ================= v4.0 S02/S03 — AI SUPER BRAIN: TOOL REGISTRY + EXECUTION (perm 'aitools') =================
   * Tools map to REAL backend capabilities only. Nothing here invents data:
   * read tools query the same live rows as the normal endpoints; write tools
   * call the same helpers (writeNotification / task rows). Financial,
   * destructive and sensitive actions are NEVER tools: delete_user,
   * change_permissions and change_security tool ids are forbidden (403).
   * Non-low-risk tools need a server-stored single-use confirmation token
   * (10-min expiry) before they execute. */
  'GET /admin/ai/tools.php': function (req, res) {
    return requireAdmin(req, res, 'aitools').then(function (a) {
      if (!a) { return; }
      return v4SeedAiTools().then(function () {
        return dbList('/ai_tools').then(function (list) {
          list.sort(function (x, y) { return String(x.name || '').localeCompare(String(y.name || '')); });
          ok(res, { tools: list, total: list.length });
        });
      });
    });
  },
  'POST /admin/ai/tools.php': function (req, res, body) {
    return requireAdmin(req, res, 'aitools').then(function (a) {
      if (!a) { return; }
      if (a.role !== 'master') { return errJson(res, 403, 'Only the master admin can change tools'); }
      var id = String(body.id || body.tool_id || '').trim();
      if (!id) { return errJson(res, 400, 'id is required'); }
      if (V4_FORBIDDEN_TOOLS.indexOf(id) >= 0) {
        return errJson(res, 403, 'tool not allowed');
      }
      return dbGet('/ai_tools/' + safeKey(id)).then(function (t) {
        if (!t) { return errJson(res, 404, 'Tool not found: ' + id + ' (new tools are added by a developer, never from this endpoint)'); }
        var patch = {};
        if (body.enabled !== undefined) { patch.enabled = !!body.enabled; }
        if (body.description !== undefined) { patch.description = String(body.description).slice(0, 500); }
        if (body.timeoutMs !== undefined) { patch.timeoutMs = Math.max(1000, Math.min(120000, int(body.timeoutMs, t.timeoutMs || 30000))); }
        if (!Object.keys(patch).length) { return errJson(res, 400, 'Nothing to update (enabled, description, timeoutMs)'); }
        patch.updated_at = iso(); patch.updated_by = a.username;
        return dbPatch('/ai_tools/' + safeKey(id), patch).then(function () {
          audit2('admin.ai_tool_update', a.id, 'tool ' + id + ' updated', t, patch);
          ok(res, { message: 'Tool updated (metadata only — no code was changed)' });
        });
      });
    });
  },
  'GET /admin/ai/tool_proposals.php': function (req, res, body, raw, query) {
    return requireAdmin(req, res, 'aitools').then(function (a) {
      if (!a) { return; }
      return dbList('/tool_proposals').then(function (list) {
        if (query.status) { list = list.filter(function (p) { return p.status === query.status; }); }
        list.sort(function (x, y) { return String(y.created_at || '').localeCompare(String(x.created_at || '')); });
        ok(res, { proposals: list, total: list.length });
      });
    });
  },
  'POST /admin/ai/tool_proposals.php': function (req, res, body) {
    return requireAdmin(req, res, 'aitools').then(function (a) {
      if (!a) { return; }
      var title = String(body.title || '').trim();
      var desc = String(body.description || '').trim();
      if (!title || !desc) { return errJson(res, 400, 'title and description are required'); }
      var id = uid('tp');
      var row = { id: id, title: title, description: desc,
        proposed_by: a.username, proposed_by_id: a.id, status: 'pending',
        created_at: iso() };
      return dbPut('/tool_proposals/' + id, row).then(function () {
        audit('admin.ai_proposal_create', a.id, 'tool proposal ' + title);
        ok(res, { proposal: row, message: 'Proposal saved as pending — a master admin must approve it, and approval never installs code' });
      });
    });
  },
  'POST /admin/ai/tool_proposals/{id}.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'aitools').then(function (a) {
      if (!a) { return; }
      if (a.role !== 'master') { return errJson(res, 403, 'Only the master admin can approve or reject proposals'); }
      return dbGet('/tool_proposals/' + safeKey(id)).then(function (p) {
        if (!p) { return errJson(res, 404, 'Proposal not found'); }
        if (p.status !== 'pending') { return errJson(res, 400, 'Proposal is already ' + p.status); }
        var action = String(body.action || '').trim().toLowerCase();
        if (action !== 'approve' && action !== 'reject') {
          return errJson(res, 400, 'action must be approve or reject');
        }
        var before = clone(p);
        p.status = action === 'approve' ? 'approved' : 'rejected';
        p.decided_by = a.username; p.decided_at = iso();
        if (body.note) { p.decision_note = String(body.note).slice(0, 500); }
        return dbPut('/tool_proposals/' + p.id, p).then(function () {
          audit2('admin.ai_proposal_' + action, a.id, 'proposal ' + p.title + ' ' + p.status, before, p);
          ok(res, { proposal: p,
            message: action === 'approve'
              ? 'Proposal approved for a developer to implement later — approval does NOT install any code'
              : 'Proposal rejected — no code was installed' });
        });
      });
    });
  },
  'POST /admin/ai/execute.php': function (req, res, body) {
    return requireAdmin(req, res, 'aitools').then(function (a) {
      if (!a) { return; }
      var toolId = String(body.tool_id || '').trim();
      var input = isObj(body.input) ? body.input : {};
      if (!toolId) { return errJson(res, 400, 'tool_id is required'); }
      if (V4_FORBIDDEN_TOOLS.indexOf(toolId) >= 0) {
        return errJson(res, 403, 'tool not allowed');
      }
      return dbGet('/ai_tools/' + safeKey(toolId)).then(function (tool) {
        if (!tool) { return errJson(res, 404, 'Tool not found: ' + toolId); }
        if (tool.enabled === false) { return errJson(res, 400, 'Tool is disabled: ' + toolId); }
        if (a.role !== 'master' && tool.requiredPermission &&
          !(a.permissions && a.permissions[tool.requiredPermission])) {
          return errJson(res, 403, 'Forbidden: tool requires permission ' + tool.requiredPermission);
        }
        var vErr = v4ValidateInput(tool, input);
        if (vErr) { return errJson(res, 400, vErr); }
        var risk = String(tool.riskLevel || 'low');
        var confirmToken = String(body.confirm_token || '');
        var doExecute = function () {
          var runId = uid('air');
          return v4AiExecute(tool, input, a).then(function (result) {
            var run = { id: runId, tool_id: toolId, admin: a.username, admin_id: a.id,
              input_summary: JSON.stringify(input).slice(0, 1000),
              result_summary: JSON.stringify(result).slice(0, 2000),
              ok: true, at: iso(), created_at: iso() };
            return dbPut('/ai_runs/' + runId, run).then(function () {
              audit('admin.ai_execute', a.id, 'tool ' + toolId + ' executed by ' + a.username);
              ok(res, { result: result, run_id: runId });
            });
          }).catch(function (e) {
            var run = { id: runId, tool_id: toolId, admin: a.username, admin_id: a.id,
              input_summary: JSON.stringify(input).slice(0, 1000),
              result_summary: 'error: ' + (e.message || String(e)),
              ok: false, at: iso(), created_at: iso() };
            return dbPut('/ai_runs/' + runId, run).then(function () {
              errJson(res, 400, e.message || 'Tool execution failed');
            });
          });
        };
        if (risk !== 'low' && !confirmToken) {
          var tok = randToken();
          var row = { token: tok, tool_id: toolId, input: input, admin_id: a.id,
            admin: a.username, expires_at: nowMs() + 10 * 60 * 1000,
            used: false, created_at: iso() };
          return dbPut('/ai_confirm_tokens/' + tok, row).then(function () {
            ok(res, { confirmation_required: true, risk: risk,
              preview: v4AiPreview(tool, input),
              confirm_token: tok,
              message: 'This tool is ' + risk + ' risk. Call again with confirm:true and this confirm_token within 10 minutes to execute.' });
          });
        }
        if (risk !== 'low') {
          if (!body.confirm) {
            return errJson(res, 400, 'confirm:true is required with a valid confirm_token for this tool');
          }
          return dbGet('/ai_confirm_tokens/' + safeKey(confirmToken)).then(function (trow) {
            if (!trow || trow.used || !trow.token) { return errJson(res, 403, 'Invalid or already-used confirmation token'); }
            if (trow.expires_at < nowMs()) { return errJson(res, 403, 'Confirmation token expired'); }
            if (trow.admin_id !== a.id) { return errJson(res, 403, 'Confirmation token belongs to another admin'); }
            if (trow.tool_id !== toolId) { return errJson(res, 403, 'Confirmation token is for a different tool'); }
            return dbDelete('/ai_confirm_tokens/' + safeKey(confirmToken)).then(function () {
              return doExecute();
            });
          });
        }
        return doExecute();
      });
    });
  },
  'GET /admin/ai/runs.php': function (req, res, body, raw, query) {
    return requireAdmin(req, res, 'aitools').then(function (a) {
      if (!a) { return; }
      return dbList('/ai_runs').then(function (list) {
        if (query.tool_id) { list = list.filter(function (r) { return r.tool_id === query.tool_id; }); }
        if (query.admin) { list = list.filter(function (r) { return r.admin === query.admin; }); }
        list.sort(function (x, y) { return String(y.at || y.created_at || '').localeCompare(String(x.at || x.created_at || '')); });
        ok(res, { runs: list.slice(0, 50), total: list.length });
      });
    });
  },

  /* ================= v4.0 S04 — ESPORTS INTELLIGENCE (perm 'esportsintel') ================= */
  'GET /admin/esports/players.php': function (req, res, body, raw, query) {
    return requireAdmin(req, res, 'esportsintel').then(function (a) {
      if (!a) { return; }
      return Promise.all([loadIntelData(), dbList('/matches')]).then(function (r) {
        var D = r[0];
        var rows = D.users.map(function (u) {
          var st = computeUserStats(u, D);
          var myParts = D.parts.filter(function (p) { return p.user_id === u.id; });
          var paid = 0, won = 0;
          myParts.forEach(function (p) { paid += num(p.entry_fee, 0); });
          D.results.forEach(function (res) {
            (res.winners || []).forEach(function (w) {
              if ((w.username || w.player_name || '') === u.username) { won += num(w.prize || w.amount, 0); }
            });
          });
          var joins = myParts.length;
          return { user_id: u.id, username: u.username, joins: joins, wins: st.wins,
            win_rate: joins ? Math.round(st.wins / joins * 100) : 0,
            total_entry_paid: paid, total_won: won, net: won - paid, ltv: st.ltv };
        });
        var sort = String((query && query.sort) || 'wins');
        var key = sort === 'earnings' ? 'total_won' : (sort === 'net' ? 'net' : (sort === 'joins' ? 'joins' : 'wins'));
        rows.sort(function (x, y) { return y[key] - x[key]; });
        ok(res, { players: rows, total: rows.length, sort: sort });
      });
    });
  },
  'GET /admin/esports/compare.php': function (req, res, body, raw, query) {
    return requireAdmin(req, res, 'esportsintel').then(function (a) {
      if (!a) { return; }
      var u1 = String((query && query.u1) || ''), u2 = String((query && query.u2) || '');
      if (!u1 || !u2) { return errJson(res, 400, 'u1 and u2 (user ids or usernames) are required'); }
      return loadIntelData().then(function (D) {
        var find = function (x) {
          for (var i = 0; i < D.users.length; i++) {
            if (D.users[i].id === x || String(D.users[i].username || '').toLowerCase() === x.toLowerCase()) { return D.users[i]; }
          }
          return null;
        };
        var A = find(u1), B = find(u2);
        if (!A || !B) { return errJson(res, 404, 'User not found: ' + (!A ? u1 : u2)); }
        var stats = function (u) {
          var st = computeUserStats(u, D);
          var myParts = D.parts.filter(function (p) { return p.user_id === u.id; });
          var paid = 0, won = 0;
          myParts.forEach(function (p) { paid += num(p.entry_fee, 0); });
          D.results.forEach(function (res) {
            (res.winners || []).forEach(function (w) {
              if ((w.username || w.player_name || '') === u.username) { won += num(w.prize || w.amount, 0); }
            });
          });
          return { user_id: u.id, username: u.username, joins: myParts.length, wins: st.wins,
            win_rate: myParts.length ? Math.round(st.wins / myParts.length * 100) : 0,
            total_entry_paid: paid, total_won: won, net: won - paid, ltv: st.ltv,
            matches: myParts.map(function (p) { return p.match_id; }) };
        };
        var sa = stats(A), sb = stats(B);
        var common = [];
        sa.matches.forEach(function (m) { if (sb.matches.indexOf(m) >= 0) { common.push(m); } });
        ok(res, { a: sa, b: sb, common_matches: common, common_count: common.length });
      });
    });
  },
  'GET /admin/esports/teams/compare.php': function (req, res, body, raw, query) {
    return requireAdmin(req, res, 'esportsintel').then(function (a) {
      if (!a) { return; }
      var t1 = String((query && query.t1) || ''), t2 = String((query && query.t2) || '');
      if (!t1 || !t2) { return errJson(res, 400, 't1 and t2 (team ids) are required'); }
      return Promise.all([dbList('/tournament_teams'), dbList('/bracket_matches'),
        dbList('/tournaments')]).then(function (r) {
        var teams = r[0], bm = r[1], trns = r[2];
        var find = function (x) {
          for (var i = 0; i < teams.length; i++) { if (teams[i].id === x) { return teams[i]; } }
          return null;
        };
        var A = find(t1), B = find(t2);
        if (!A || !B) { return errJson(res, 404, 'Team not found: ' + (!A ? t1 : t2)); }
        var stats = function (t) {
          var played = 0, won = 0;
          bm.forEach(function (m) {
            if (m.team_a !== t.id && m.team_b !== t.id) { return; }
            if (m.status !== 'done' || !m.winner) { return; }
            played++;
            if (m.winner === t.id) { won++; }
          });
          var trn = null;
          trns.forEach(function (x) { if (x.id === t.tournament_id) { trn = x; } });
          return { team_id: t.id, name: t.name || t.team_name || '', tournament_id: t.tournament_id || '',
            tournament: trn ? (trn.title || trn.name || '') : '', played: played, wins: won,
            losses: played - won, win_rate: played ? Math.round(won / played * 100) : 0 };
        };
        var sa = stats(A), sb = stats(B);
        var head = bm.filter(function (m) {
          return (m.team_a === t1 && m.team_b === t2) || (m.team_a === t2 && m.team_b === t1);
        }).map(function (m) { return { id: m.id, round: m.round, bracket: m.bracket, winner: m.winner, status: m.status }; });
        ok(res, { a: sa, b: sb, head_to_head: head });
      });
    });
  },
  'GET /admin/esports/match_quality.php': function (req, res) {
    return requireAdmin(req, res, 'esportsintel').then(function (a) {
      if (!a) { return; }
      return Promise.all([dbList('/matches'), dbList('/results')]).then(function (r) {
        var matches = r[0], results = r[1];
        var now = Date.now();
        var rows = matches.filter(function (m) { return m.status !== 'deleted'; }).map(function (m) {
          var slots = int(m.slots, m.limit_players || 0);
          var joined = int(m.joined, 0);
          var fill = slots > 0 ? joined / slots : 0;
          var start = parseMatchTime(m.timeanddate || '');
          var ended = !isNaN(start) && start < now;
          var hasResult = !!m.results_submitted ||
            results.some(function (x) { return x.match_id === m.id; });
          var roomSet = !!(m.room_id || '');
          var roomOnTime = roomSet && (!isNaN(start) ? true : true);
          var reasons = [];
          var score = 0;
          score += Math.round(fill * 40);
          reasons.push('fill ' + Math.round(fill * 100) + '% (' + joined + '/' + slots + ')');
          if (ended) {
            score += hasResult ? 30 : 0;
            reasons.push(hasResult ? 'result published' : 'result NOT published');
          } else {
            score += 30;
            reasons.push('match has not ended yet (result not due)');
          }
          score += roomSet ? 30 : 0;
          reasons.push(roomSet ? 'room released' : 'room NOT released');
          if (!roomOnTime) { reasons.push('room timing unknown'); }
          return { match_id: m.id, matchno: m.matchno, title: m.matchtitle || m.title || '',
            status: m.status || '', fill_rate: Math.round(fill * 100),
            result_published: hasResult, room_released: roomSet,
            room_released_on_time: roomOnTime, ended: ended,
            score: Math.max(0, Math.min(100, score)), reasons: reasons };
        });
        rows.sort(function (x, y) { return x.score - y.score; });
        ok(res, { matches: rows, total: rows.length });
      });
    });
  },
  'GET /admin/esports/verify_queue.php': function (req, res) {
    return requireAdmin(req, res, 'esportsintel').then(function (a) {
      if (!a) { return; }
      return Promise.all([dbList('/matches'), dbList('/results')]).then(function (r) {
        var matches = r[0], results = r[1];
        var now = Date.now();
        var rows = matches.filter(function (m) {
          if (m.status === 'deleted' || m.results_submitted) { return false; }
          if (results.some(function (x) { return x.match_id === m.id; })) { return false; }
          var start = parseMatchTime(m.timeanddate || '');
          return !isNaN(start) && start < now;
        }).map(function (m) {
          return { match_id: m.id, matchno: m.matchno, title: m.matchtitle || m.title || '',
            timeanddate: m.timeanddate || '', joined: int(m.joined, 0),
            referee_admin_id: m.referee_admin_id || '', referee_name: m.referee_name || '' };
        });
        rows.sort(function (x, y) { return String(x.timeanddate).localeCompare(String(y.timeanddate)); });
        ok(res, { queue: rows, total: rows.length });
      });
    });
  },
  'POST /admin/esports/referee.php': function (req, res, body) {
    return requireAdmin(req, res, 'esportsintel').then(function (a) {
      if (!a) { return; }
      var matchKey = String(body.match_id || '').trim();
      var adminId = String(body.admin_id || '').trim();
      if (!matchKey || !adminId) { return errJson(res, 400, 'match_id and admin_id are required'); }
      /* The Admin app sends the typed matchno as match_id, so resolve by
       * matchno FIRST, then by internal id. Never silently assign to the
       * wrong match: an unresolvable key is a clear 400. */
      return dbList('/matches').then(function (all) {
        var m = null;
        for (var i = 0; i < all.length; i++) {
          if (String(all[i].matchno || '') === matchKey) { m = all[i]; break; }
        }
        if (m) { return m; }
        return dbGet('/matches/' + safeKey(matchKey));
      }).then(function (m) {
        if (!m) {
          return errJson(res, 400, 'Match not found: ' + matchKey +
            ' (no match with this matchno or id)');
        }
        return dbGet('/admins/' + safeKey(adminId)).then(function (sub) {
          if (!sub) { return errJson(res, 404, 'Admin not found'); }
          if (sub.role === 'master') { return errJson(res, 400, 'The master admin does not need a referee assignment'); }
          var before = { referee_admin_id: m.referee_admin_id || '', referee_name: m.referee_name || '' };
          return dbPatch('/matches/' + safeKey(m.id), { referee_admin_id: sub.id,
            referee_name: sub.username }).then(function () {
            audit2('admin.esports_referee', a.id,
              'referee ' + sub.username + ' assigned to match ' + (m.matchno || m.id),
              before, { referee_admin_id: sub.id, referee_name: sub.username });
            ok(res, { message: 'Referee assigned', match_id: m.id, matchno: m.matchno || '',
              referee_admin_id: sub.id, referee_name: sub.username });
          });
        });
      });
    });
  },
  'GET /admin/esports/conflicts.php': function (req, res) {
    return requireAdmin(req, res, 'esportsintel').then(function (a) {
      if (!a) { return; }
      return dbList('/matches').then(function (list) {
        var live = list.filter(function (m) { return m.status !== 'deleted'; });
        var pairs = [];
        for (var i = 0; i < live.length; i++) {
          for (var j = i + 1; j < live.length; j++) {
            var A = live[i], B = live[j];
            var da = String(A.date || String(A.timeanddate || '').slice(0, 10));
            var db = String(B.date || String(B.timeanddate || '').slice(0, 10));
            if (!da || da !== db) { continue; }
            var sa = parseMatchTime(A.timeanddate || ''), sb = parseMatchTime(B.timeanddate || '');
            if (isNaN(sa) || isNaN(sb)) { continue; }
            /* 1-hour assumed duration: overlap when starts are <1h apart. */
            if (Math.abs(sa - sb) < 3600 * 1000) {
              pairs.push({ date: da, a: { match_id: A.id, matchno: A.matchno, title: A.matchtitle || A.title || '', timeanddate: A.timeanddate || '' },
                b: { match_id: B.id, matchno: B.matchno, title: B.matchtitle || B.title || '', timeanddate: B.timeanddate || '' },
                overlap_minutes: Math.round(60 - Math.abs(sa - sb) / 60000) });
            }
          }
        }
        ok(res, { conflicts: pairs, total: pairs.length, note: 'Time windows assume a 1-hour match duration.' });
      });
    });
  },
  'GET /admin/esports/eligibility.php': function (req, res, body, raw, query) {
    return requireAdmin(req, res, 'esportsintel').then(function (a) {
      if (!a) { return; }
      var user = String((query && query.user) || '');
      if (!user) { return errJson(res, 400, 'user (id or username) is required'); }
      return Promise.all([dbList('/users'), loadIntelData()]).then(function (r) {
        var users = r[0], D = r[1];
        var u = null;
        users.forEach(function (x) {
          if (x.id === user || String(x.username || '').toLowerCase() === user.toLowerCase()) { u = x; }
        });
        if (!u) { return errJson(res, 404, 'User not found: ' + user); }
        var checks = [];
        checks.push({ check: 'not_banned_or_deleted', pass: u.status !== 'banned' && u.status !== 'deleted',
          detail: 'status=' + (u.status || 'active') });
        var w = u.wallet || {};
        checks.push({ check: 'wallet_not_held', pass: num(w.held, 0) <= 0,
          detail: 'held=৳' + num(w.held, 0) });
        var dupPhone = users.filter(function (x) {
          return x.id !== u.id && u.phone && x.phone && String(x.phone) === String(u.phone);
        }).length;
        checks.push({ check: 'no_duplicate_phone', pass: dupPhone === 0,
          detail: dupPhone ? dupPhone + ' other account(s) share this phone' : 'phone is unique' });
        var st = computeUserStats(u, D);
        checks.push({ check: 'no_high_risk_flags', pass: st.risk.flags.length === 0,
          detail: st.risk.flags.length ? 'flags: ' + st.risk.flags.join(', ') : 'no risk flags' });
        var eligible = checks.every(function (c) { return c.pass; });
        ok(res, { user_id: u.id, username: u.username, eligible: eligible, checks: checks });
      });
    });
  },
  'GET /admin/esports/seasons.php': function (req, res) {
    return requireAdmin(req, res, 'esportsintel').then(function (a) {
      if (!a) { return; }
      return Promise.all([dbList('/matches'), dbList('/participations')]).then(function (r) {
        var matches = r[0], parts = r[1];
        var byMonth = {};
        matches.forEach(function (m) {
          var key = String(m.timeanddate || m.created_at || '').slice(0, 7);
          if (!key) { key = 'unknown'; }
          byMonth[key] = byMonth[key] || { month: key, matches: 0, joins: 0,
            entry_fees: 0, completed: 0, deleted: 0 };
          byMonth[key].matches++;
          if (m.status === 'completed') { byMonth[key].completed++; }
          if (m.status === 'deleted') { byMonth[key].deleted++; }
        });
        parts.forEach(function (p) {
          var mk = null;
          matches.forEach(function (m) { if (m.id === p.match_id) { mk = String(m.timeanddate || '').slice(0, 7) || 'unknown'; } });
          if (!mk) { return; }
          byMonth[mk] = byMonth[mk] || { month: mk, matches: 0, joins: 0, entry_fees: 0, completed: 0, deleted: 0 };
          byMonth[mk].joins++;
          byMonth[mk].entry_fees += num(p.entry_fee, 0);
        });
        var seasons = Object.keys(byMonth).map(function (k) { return byMonth[k]; });
        seasons.sort(function (x, y) { return String(y.month).localeCompare(String(x.month)); });
        ok(res, { seasons: seasons, total: seasons.length });
      });
    });
  },

  /* ================= v4.0 S05 — PLAYER EXPERIENCE (perm 'playerexp') ================= */
  'GET /admin/players/lifecycle.php': function (req, res) {
    return requireAdmin(req, res, 'playerexp').then(function (a) {
      if (!a) { return; }
      return loadIntelData().then(function (D) {
        var stages = { new: 0, active: 0, idle: 0, dormant: 0, churned: 0 };
        var now = Date.now();
        var detail = [];
        D.users.forEach(function (u) {
          var st = v4LifecycleStage(u, D, now);
          stages[st.stage]++;
          detail.push({ user_id: u.id, username: u.username, stage: st.stage,
            days_silent: st.daysSilent, joins: st.joins, created_at: u.created_at || '' });
        });
        ok(res, { counts: stages, total: D.users.length, users: detail });
      });
    });
  },
  'GET /admin/players/{id}/timeline.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'playerexp').then(function (a) {
      if (!a) { return; }
      return findUserById(id).then(function (u) {
        if (!u) { return errJson(res, 404, 'User not found'); }
        return Promise.all([loadIntelData(), dbList('/notifications')]).then(function (r) {
          var D = r[0], notifs = r[1];
          var evs = userTimeline(u, D);
          notifs.filter(function (n) { return String(n.user_id || '') === String(u.id) || String(n.user_id || '') === 'all'; })
            .forEach(function (n) {
              evs.push({ at: n.created_at || '', kind: 'notification',
                text: (n.title || '') + (n.body ? ' — ' + n.body : '') });
            });
          evs.sort(function (x, y) { return String(y.at || '').localeCompare(String(x.at || '')); });
          ok(res, { user: publicUser(u), timeline: evs.slice(0, 100), total: evs.length });
        });
      });
    });
  },
  'GET /admin/players/complaints.php': function (req, res, body, raw, query) {
    return requireAdmin(req, res, 'playerexp').then(function (a) {
      if (!a) { return; }
      return dbList('/complaints').then(function (list) {
        if (query.status) { list = list.filter(function (c) { return c.status === query.status; }); }
        if (query.user_id) { list = list.filter(function (c) { return c.user_id === query.user_id; }); }
        list.sort(function (x, y) { return String(y.created_at || '').localeCompare(String(x.created_at || '')); });
        ok(res, { complaints: list, total: list.length });
      });
    });
  },
  'POST /admin/players/complaints.php': function (req, res, body) {
    return requireAdmin(req, res, 'playerexp').then(function (a) {
      if (!a) { return; }
      var userId = String(body.user_id || '').trim();
      var type = String(body.type || 'complaint').trim();
      var text = String(body.text || '').trim();
      if (!userId || !text) { return errJson(res, 400, 'user_id and text are required'); }
      if (['complaint', 'appeal', 'dispute'].indexOf(type) < 0) {
        return errJson(res, 400, 'type must be complaint, appeal or dispute');
      }
      return findUserById(userId).then(function (u) {
        if (!u) { return errJson(res, 404, 'User not found'); }
        var id = uid('cmp');
        var row = { id: id, user_id: userId, username: u.username, type: type,
          text: text, status: 'open', history: [{ at: iso(), by: a.username, note: 'Created' }],
          created_by: a.username, created_at: iso(), updated_at: iso() };
        return dbPut('/complaints/' + id, row).then(function () {
          audit('admin.complaint_create', a.id, 'complaint ' + type + ' for ' + u.username);
          ok(res, { complaint: row, message: 'Complaint recorded (admin-only record; there is no user-app endpoint for this)' });
        });
      });
    });
  },
  'POST /admin/players/complaints/{id}.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'playerexp').then(function (a) {
      if (!a) { return; }
      return dbGet('/complaints/' + safeKey(id)).then(function (c) {
        if (!c) { return errJson(res, 404, 'Complaint not found'); }
        var status = String(body.status || '').trim();
        if (status && ['open', 'reviewing', 'resolved'].indexOf(status) < 0) {
          return errJson(res, 400, 'status must be open, reviewing or resolved');
        }
        var before = clone(c);
        if (status) { c.status = status; }
        var note = String(body.note || body.text || '').trim();
        c.history = c.history || [];
        c.history.push({ at: iso(), by: a.username,
          note: (status ? 'Status -> ' + status : 'Update') + (note ? ': ' + note : '') });
        c.updated_at = iso();
        return dbPut('/complaints/' + c.id, c).then(function () {
          audit2('admin.complaint_update', a.id, 'complaint ' + id + ' -> ' + (status || c.status), before, c);
          ok(res, { complaint: c });
        });
      });
    });
  },
  'GET /admin/players/segments.php': function (req, res) {
    return requireAdmin(req, res, 'playerexp').then(function (a) {
      if (!a) { return; }
      return dbList('/segments').then(function (list) {
        list.sort(function (x, y) { return String(x.name || '').localeCompare(String(y.name || '')); });
        ok(res, { segments: list, total: list.length });
      });
    });
  },
  'POST /admin/players/segments.php': function (req, res, body) {
    return requireAdmin(req, res, 'playerexp').then(function (a) {
      if (!a) { return; }
      var name = String(body.name || '').trim();
      if (!name) { return errJson(res, 400, 'name is required'); }
      var rules = isObj(body.rules) ? body.rules : {};
      var id = uid('seg');
      var row = { id: id, name: name,
        rules: { min_joins: int(rules.min_joins, 0), min_ltv: num(rules.min_ltv, 0),
          stage: String(rules.stage || '') },
        created_by: a.username, created_at: iso() };
      return dbPut('/segments/' + id, row).then(function () {
        audit('admin.segment_create', a.id, 'segment ' + name);
        ok(res, { segment: row });
      });
    });
  },
  'GET /admin/players/segments/{id}/members.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'playerexp').then(function (a) {
      if (!a) { return; }
      return dbGet('/segments/' + safeKey(id)).then(function (seg) {
        if (!seg) { return errJson(res, 404, 'Segment not found'); }
        return loadIntelData().then(function (D) {
          var rules = seg.rules || {};
          var now = Date.now();
          var members = [];
          D.users.forEach(function (u) {
            var st = computeUserStats(u, D);
            if (st.joins < int(rules.min_joins, 0)) { return; }
            if (st.ltv < num(rules.min_ltv, 0)) { return; }
            if (rules.stage) {
              var lc = v4LifecycleStage(u, D, now);
              if (lc.stage !== rules.stage) { return; }
            }
            members.push({ user_id: u.id, username: u.username, joins: st.joins,
              ltv: st.ltv, stage: v4LifecycleStage(u, D, now).stage });
          });
          ok(res, { segment: seg, members: members, total: members.length });
        });
      });
    });
  },
  'GET /admin/players/data_quality.php': function (req, res) {
    return requireAdmin(req, res, 'playerexp').then(function (a) {
      if (!a) { return; }
      return dbList('/users').then(function (users) {
        var missingPhone = [], missingEmail = [];
        var phoneGroups = {}, emailGroups = {};
        users.forEach(function (u) {
          if (!u.phone) { missingPhone.push({ user_id: u.id, username: u.username }); }
          if (!u.email) { missingEmail.push({ user_id: u.id, username: u.username }); }
          if (u.phone) {
            var pk = String(u.phone);
            (phoneGroups[pk] = phoneGroups[pk] || []).push({ user_id: u.id, username: u.username });
          }
          if (u.email) {
            var ek = String(u.email).toLowerCase();
            (emailGroups[ek] = emailGroups[ek] || []).push({ user_id: u.id, username: u.username });
          }
        });
        var dupPhones = Object.keys(phoneGroups).map(function (k) { return { phone: k, users: phoneGroups[k] }; })
          .filter(function (x) { return x.users.length > 1; });
        var dupEmails = Object.keys(emailGroups).map(function (k) { return { email: k, users: emailGroups[k] }; })
          .filter(function (x) { return x.users.length > 1; });
        ok(res, { total_users: users.length,
          missing_phone: missingPhone, missing_phone_count: missingPhone.length,
          missing_email: missingEmail, missing_email_count: missingEmail.length,
          duplicate_phones: dupPhones, duplicate_emails: dupEmails });
      });
    });
  },

  /* ================= v4.0 S06 — BUSINESS INTELLIGENCE (perm 'bi') ================= */
  'GET /admin/bi/growth.php': function (req, res) {
    return requireAdmin(req, res, 'bi').then(function (a) {
      if (!a) { return; }
      return Promise.all([dbList('/users'), dbList('/deposits'), dbList('/participations'),
        dbList('/transactions')]).then(function (r) {
        var users = r[0], deps = r[1], parts = r[2], txs = r[3];
        var days = lastNDays(14);
        var series = days.map(function (d) {
          var nu = 0;
          users.forEach(function (u) { if (String(u.created_at || '').slice(0, 10) === d) { nu++; } });
          var rev = sumAmt(deps, function (x) {
            return x.status === 'approved' && String(x.created_at || '').slice(0, 10) === d;
          });
          txs.forEach(function (t) {
            if (t.type === 'match_join' && String(t.created_at || '').slice(0, 10) === d) {
              rev += Math.abs(num(t.amount, 0));
            }
          });
          var joins = 0;
          parts.forEach(function (p) {
            if (String(p.join_time || p.created_at || '').slice(0, 10) === d) { joins++; }
          });
          return { date: d, new_users: nu, revenue: rev, joins: joins };
        });
        ok(res, { series: series });
      });
    });
  },
  'GET /admin/bi/funnel.php': function (req, res) {
    return requireAdmin(req, res, 'bi').then(function (a) {
      if (!a) { return; }
      return Promise.all([dbList('/deposits'), dbList('/withdrawals')]).then(function (r) {
        var deps = r[0], wds = r[1];
        var cnt = function (list, s) { return list.filter(function (x) { return x.status === s; }).length; };
        ok(res, {
          deposits: { attempts: deps.length, approved: cnt(deps, 'approved'),
            rejected: cnt(deps, 'rejected'), pending: cnt(deps, 'pending'),
            approved_sum: sumAmt(deps, function (d) { return d.status === 'approved'; }),
            approval_rate_pct: deps.length ? Math.round(cnt(deps, 'approved') / deps.length * 100) : 0 },
          withdrawals: { requested: wds.length, approved: cnt(wds, 'approved'),
            rejected: cnt(wds, 'rejected'), pending: cnt(wds, 'pending'),
            approved_sum: sumAmt(wds, function (w) { return w.status === 'approved'; }),
            approval_rate_pct: wds.length ? Math.round(cnt(wds, 'approved') / wds.length * 100) : 0 }
        });
      });
    });
  },
  'GET /admin/bi/forecasts.php': function (req, res) {
    return requireAdmin(req, res, 'bi').then(function (a) {
      if (!a) { return; }
      return Promise.all([dbList('/deposits'), dbList('/transactions'), dbList('/users'),
        dbList('/withdrawals'), dbList('/participations')]).then(function (r) {
        var deps = r[0], txs = r[1], users = r[2], wds = r[3], parts = r[4];
        var fc = assistantForecastData(deps, txs, users);
        var days = lastNDays(14);
        var wdSeries = days.map(function (d) {
          return sumAmt(wds, function (w) {
            return w.status === 'approved' && String(w.created_at || '').slice(0, 10) === d;
          });
        });
        var joinSeries = days.map(function (d) {
          var n = 0;
          parts.forEach(function (p) {
            if (String(p.join_time || p.created_at || '').slice(0, 10) === d) { n++; }
          });
          return n;
        });
        var proj = function (series) {
          var rr = linReg(series);
          var out = [];
          for (var i = 0; i < 7; i++) {
            out.push(Math.max(0, Math.round(rr.intercept + rr.slope * (14 + i))));
          }
          return { daily: out, total: out.reduce(function (x, y) { return x + y; }, 0),
            slope_per_day: Math.round(rr.slope * 10) / 10 };
        };
        ok(res, { revenue: fc.forecast, revenue_note: fc.note,
          withdrawal_demand: proj(wdSeries),
          match_demand_joins: proj(joinSeries),
          note: 'Trend projections from the last 14 days — not promises.' });
      });
    });
  },
  'GET /admin/bi/popularity.php': function (req, res) {
    return requireAdmin(req, res, 'bi').then(function (a) {
      if (!a) { return; }
      return Promise.all([dbList('/matches'), dbList('/participations')]).then(function (r) {
        var matches = r[0], parts = r[1];
        var rows = matches.filter(function (m) { return m.status !== 'deleted'; }).map(function (m) {
          var mine = parts.filter(function (p) { return p.match_id === m.id; });
          var fee = 0;
          mine.forEach(function (p) { fee += num(p.entry_fee, num(m.entryfee, 0)); });
          return { match_id: m.id, matchno: m.matchno, title: m.matchtitle || m.title || '',
            gametype: m.gametype || '', joins: mine.length, revenue: fee,
            status: m.status || '', timeanddate: m.timeanddate || '' };
        });
        rows.sort(function (x, y) { return y.joins - x.joins || y.revenue - x.revenue; });
        ok(res, { matches: rows, total: rows.length });
      });
    });
  },
  'GET /admin/bi/period.php': function (req, res, body, raw, query) {
    return requireAdmin(req, res, 'bi').then(function (a) {
      if (!a) { return; }
      var range = String((query && query.range) || 'weekly');
      if (['daily', 'weekly', 'monthly', 'yearly'].indexOf(range) < 0) {
        return errJson(res, 400, 'range must be daily, weekly, monthly or yearly');
      }
      return Promise.all([dbList('/users'), dbList('/deposits'), dbList('/withdrawals'),
        dbList('/participations'), dbList('/transactions')]).then(function (r) {
        var users = r[0], deps = r[1], wds = r[2], parts = r[3], txs = r[4];
        var now = Date.now();
        var lenMs = range === 'daily' ? 86400000 : (range === 'weekly' ? 7 * 86400000 :
          (range === 'monthly' ? 30 * 86400000 : 365 * 86400000));
        var agg = function (from, to) {
          var inW = function (x) {
            var t = Date.parse(String(x.created_at || ''));
            return t >= from && t < to;
          };
          var dep = sumAmt(deps, function (d) { return d.status === 'approved' && inW(d); });
          var fee = 0;
          txs.forEach(function (t) {
            if (t.type === 'match_join' && inW(t)) { fee += Math.abs(num(t.amount, 0)); }
          });
          return { new_users: users.filter(inW).length,
            revenue: dep + fee, deposits_approved: dep, entry_fees: fee,
            withdrawals_approved: sumAmt(wds, function (w) { return w.status === 'approved' && inW(w); }),
            joins: parts.filter(function (p) {
              var t = Date.parse(String(p.join_time || p.created_at || ''));
              return t >= from && t < to;
            }).length };
        };
        var cur = agg(now - lenMs, now), prev = agg(now - 2 * lenMs, now - lenMs);
        var pct = function (c, p) { if (!p) { return c > 0 ? 100 : 0; } return Math.round((c - p) / p * 100); };
        ok(res, { range: range, current: cur, previous: prev,
          change_pct: { new_users: pct(cur.new_users, prev.new_users),
            revenue: pct(cur.revenue, prev.revenue), joins: pct(cur.joins, prev.joins),
            withdrawals_approved: pct(cur.withdrawals_approved, prev.withdrawals_approved) } });
      });
    });
  },
  'GET /admin/bi/metrics.php': function (req, res) {
    return requireAdmin(req, res, 'bi').then(function (a) {
      if (!a) { return; }
      return dbList('/bi_metrics').then(function (list) {
        list.sort(function (x, y) { return String(x.name || '').localeCompare(String(y.name || '')); });
        ok(res, { metrics: list, total: list.length });
      });
    });
  },
  'POST /admin/bi/metrics.php': function (req, res, body) {
    return requireAdmin(req, res, 'bi').then(function (a) {
      if (!a) { return; }
      var name = String(body.name || '').trim();
      var node = String(body.node || '').trim();
      var field = String(body.field || 'amount').trim();
      var agg = String(body.aggregation || 'sum').trim();
      if (!name || !node) { return errJson(res, 400, 'name and node are required'); }
      if (V4_BI_NODES.indexOf(node) < 0) {
        return errJson(res, 400, 'node must be one of: ' + V4_BI_NODES.join(', '));
      }
      if (['sum', 'count', 'avg'].indexOf(agg) < 0) {
        return errJson(res, 400, 'aggregation must be sum, count or avg');
      }
      var id = uid('bm');
      var row = { id: id, name: name, node: node, field: field, aggregation: agg,
        filter: isObj(body.filter) ? body.filter : null,
        created_by: a.username, created_at: iso() };
      return dbPut('/bi_metrics/' + id, row).then(function () {
        audit('admin.bi_metric_create', a.id, 'metric ' + name + ' on ' + node);
        ok(res, { metric: row });
      });
    });
  },
  'GET /admin/bi/metrics/{id}/value.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'bi').then(function (a) {
      if (!a) { return; }
      return dbGet('/bi_metrics/' + safeKey(id)).then(function (m) {
        if (!m) { return errJson(res, 404, 'Metric not found'); }
        if (V4_BI_NODES.indexOf(m.node) < 0) { return errJson(res, 400, 'Metric node is not allowlisted'); }
        return dbList('/' + m.node).then(function (rows) {
          if (m.filter && m.filter.field) {
            rows = rows.filter(function (x) {
              return String(x[m.filter.field] || '') === String(m.filter.equals || '');
            });
          }
          var val = 0;
          if (m.aggregation === 'count') { val = rows.length; }
          else if (m.aggregation === 'avg') {
            var s = 0;
            rows.forEach(function (x) { s += num(x[m.field], 0); });
            val = rows.length ? Math.round(s / rows.length * 100) / 100 : 0;
          } else {
            rows.forEach(function (x) { val += num(x[m.field], 0); });
          }
          ok(res, { metric: m, value: val, rows_counted: rows.length,
            computed_at: iso() });
        });
      });
    });
  },
  'GET /admin/bi/templates.php': function (req, res) {
    return requireAdmin(req, res, 'bi').then(function (a) {
      if (!a) { return; }
      return dbList('/bi_templates').then(function (list) {
        list.sort(function (x, y) { return String(x.name || '').localeCompare(String(y.name || '')); });
        ok(res, { templates: list, total: list.length });
      });
    });
  },
  'POST /admin/bi/templates.php': function (req, res, body) {
    return requireAdmin(req, res, 'bi').then(function (a) {
      if (!a) { return; }
      var name = String(body.name || '').trim();
      if (!name) { return errJson(res, 400, 'name is required'); }
      if (!Array.isArray(body.sections) || !body.sections.length) {
        return errJson(res, 400, 'sections (non-empty array) is required');
      }
      var id = uid('bt');
      var row = { id: id, name: name, sections: body.sections.map(String),
        created_by: a.username, created_at: iso() };
      return dbPut('/bi_templates/' + id, row).then(function () {
        audit('admin.bi_template_create', a.id, 'template ' + name);
        ok(res, { template: row });
      });
    });
  },
  'POST /admin/bi/schedule.php': function (req, res, body) {
    return requireAdmin(req, res, 'bi').then(function (a) {
      if (!a) { return; }
      var templateId = String(body.template_id || '').trim();
      var freq = String(body.frequency || '').trim();
      if (!templateId || ['daily', 'weekly'].indexOf(freq) < 0) {
        return errJson(res, 400, 'template_id and frequency (daily|weekly) are required');
      }
      return dbGet('/bi_templates/' + safeKey(templateId)).then(function (t) {
        if (!t) { return errJson(res, 404, 'Template not found'); }
        var id = uid('bs');
        var row = { id: id, template_id: templateId, template_name: t.name,
          frequency: freq, created_by: a.username, created_at: iso(), last_run_at: '' };
        return dbPut('/bi_schedules/' + id, row).then(function () {
          audit('admin.bi_schedule_create', a.id,
            'scheduled report ' + t.name + ' ' + freq + ' (runs on the existing automation tick)');
          ok(res, { schedule: row,
            message: 'Scheduled — the report row is created by the existing automation tick when due' });
        });
      });
    });
  },
  'GET /admin/bi/executive.php': function (req, res) {
    return requireAdmin(req, res, 'bi').then(function (a) {
      if (!a) { return; }
      return Promise.all([dailySummaryData(), assistantInsightsData(),
        dbList('/deposits'), dbList('/withdrawals')]).then(function (r) {
        var ds = r[0], ins = r[1], deps = r[2], wds = r[3];
        var s = ds.summary;
        var risks = [], opps = [];
        ds.anomalies.forEach(function (x) { risks.push(x.text); });
        ins.alerts.forEach(function (x) { risks.push(x.text); });
        if (ins.growth.revenue.pct > 0) {
          opps.push('Revenue is up ' + ins.growth.revenue.pct + '% vs last week.');
        }
        if (ins.growth.new_users.pct > 0) {
          opps.push('New users are up ' + ins.growth.new_users.pct + '% vs last week.');
        }
        if (ins.churn.length) {
          opps.push(ins.churn.length + ' high-value silent user(s) could be won back (top LTV ৳' + ins.churn[0].ltv + ').');
        }
        if (!risks.length) { risks.push('No active risks detected in live data.'); }
        if (!opps.length) { opps.push('No growth signal above last week in live data.'); }
        ok(res, { generated_at: iso(),
          totals: { new_users_24h: s.new_users_24h, deposits_sum_24h: s.deposits_sum_24h,
            withdrawals_sum_24h: s.withdrawals_sum_24h,
            pending_deposits: s.pending_deposits, pending_withdrawals: s.pending_withdrawals,
            active_matches: s.active_matches, revenue_7d: s.revenue_7d, net_7d: s.net_7d },
          trends: ins.growth, top_risks: risks, opportunities: opps,
          recommendations: ds.recommendations });
      });
    });
  },

  /* ================= v4.0 S07 — DEVELOPER & API TOOLKIT (perm 'devtools') ================= */
  'POST /admin/dev/playground.php': function (req, res, body) {
    return requireAdmin(req, res, 'devtools').then(function (a) {
      if (!a) { return; }
      var method = String(body.method || 'GET').toUpperCase();
      var path = String(body.path || '').trim();
      if (method !== 'GET' && method !== 'POST') {
        return errJson(res, 400, 'method must be GET or POST');
      }
      if (!path || path.indexOf('/admin/') !== 0) {
        return errJson(res, 403, 'Playground only calls admin routes');
      }
      var key = method + ' ' + path;
      var allowed = Object.keys(adminHandlers).filter(function (k) {
        return (k.indexOf('GET /admin/') === 0 || k.indexOf('POST /admin/') === 0) &&
          k.indexOf('/admin/login.php') < 0 && k.indexOf('/admin/automation/tick.php') < 0 &&
          k.indexOf('/admin/dev/playground.php') < 0;
      });
      var match = null;
      allowed.forEach(function (k) { if (k === key) { match = k; } });
      if (!match) {
        /* Templated routes: /admin/<coll>/<id>.php etc. */
        var found = findHandler(method, path);
        if (found) {
          var fk = method + ' ' + path;
          var base = Object.keys(adminHandlers).filter(function (k) {
            return k.indexOf(method + ' /admin/') === 0;
          });
          var okT = false;
          base.forEach(function (k) {
            var pat = k.replace(/\{id\}/g, '[^/]+').replace(/\//g, '\\/').replace(/\./g, '\\.');
            try { if (new RegExp('^' + pat + '$').test(fk)) { okT = true; } } catch (e) {}
          });
          if (okT) { match = 'templated'; }
        }
      }
      if (!match) {
        return errJson(res, 403, 'Path is not an allowlisted admin GET/POST route: ' + method + ' ' + path);
      }
      var found2 = findHandler(method, path);
      if (!found2) { return errJson(res, 404, 'Route not found: ' + method + ' ' + path); }
      var inBody = isObj(body.body) ? body.body : {};
      var mockReq = { headers: req.headers, method: method, url: path };
      return new Promise(function (resolve) {
        var done = false;
        var finish = function (status, payload) {
          if (done) { return; }
          done = true;
          ok(res, { status: status, json: v4StripSecrets(payload),
            request_body_echo: v4StripSecrets(inBody) });
          resolve();
        };
        var mockRes = {
          statusCode: 200,
          writeHead: function (c) { this.statusCode = c; },
          end: function (s) {
            var j = null;
            try { j = JSON.parse(String(s || '')); } catch (e) { j = { raw: String(s || '') }; }
            finish(this.statusCode, j);
          }
        };
        try {
          var r = found2.fn(mockReq, mockRes, inBody, JSON.stringify(inBody), {}, found2.id);
          if (r && typeof r.catch === 'function') {
            r.catch(function (e) { finish(500, { success: false, error: e.message || 'Internal server error' }); });
          }
          setTimeout(function () {
            if (!done) { finish(504, { success: false, error: 'Playground call did not respond in time' }); }
          }, 15000);
        } catch (e) {
          finish(500, { success: false, error: e.message || 'Internal server error' });
        }
      });
    });
  },
  'GET /admin/dev/health.php': function (req, res) {
    return requireAdmin(req, res, 'devtools').then(function (a) {
      if (!a) { return; }
      var t0 = Date.now();
      return dbGet('/settings').then(function () {
        var latencyMs = Date.now() - t0;
        return dbList('/automation_runs').then(function (runs) {
          runs.sort(function (x, y) { return String(y.at || '').localeCompare(String(x.at || '')); });
          ok(res, {
            route_table_count: Object.keys(adminHandlers).length + Object.keys(userHandlers).length,
            admin_routes: Object.keys(adminHandlers).length,
            user_routes: Object.keys(userHandlers).length,
            rtdb_read_latency_ms: latencyMs,
            fcm_configured: !!(process.env.KBD_FCM_SERVICE_ACCOUNT && process.env.KBD_FCM_PROJECT_ID),
            emailux_configured: !!process.env.EMAILUX_API_KEY,
            automation_tick_last_run: runs.length ? (runs[0].at || '') : null,
            automation_runs_total: runs.length,
            time: iso() });
        });
      });
    });
  },
  'GET /admin/dev/webhooks.php': function (req, res) {
    return requireAdmin(req, res, 'devtools').then(function (a) {
      if (!a) { return; }
      return dbList('/webhooks').then(function (list) {
        list.sort(function (x, y) { return String(x.created_at || '').localeCompare(String(y.created_at || '')); });
        ok(res, { webhooks: list, total: list.length });
      });
    });
  },
  'POST /admin/dev/webhooks.php': function (req, res, body) {
    return requireAdmin(req, res, 'devtools').then(function (a) {
      if (!a) { return; }
      var url = String(body.url || '').trim();
      var events = Array.isArray(body.events) ? body.events.map(String) : [];
      if (!/^https?:\/\/.+/.test(url)) { return errJson(res, 400, 'url must be http(s)'); }
      if (!events.length) { return errJson(res, 400, 'events (non-empty array) is required'); }
      var known = ['notification.create', 'deposit.approve', 'deposit.reject',
        'withdrawal.approve', 'withdrawal.reject', 'alert.create'];
      var bad = events.filter(function (e) { return known.indexOf(e) < 0; });
      if (bad.length) { return errJson(res, 400, 'unknown event(s): ' + bad.join(', ') + ' — known: ' + known.join(', ')); }
      var id = uid('wh');
      var row = { id: id, url: url, events: events, created_by: a.username, created_at: iso() };
      return dbPut('/webhooks/' + id, row).then(function () {
        audit('admin.webhook_create', a.id, 'webhook ' + url + ' events=' + events.join(','));
        ok(res, { webhook: row });
      });
    });
  },
  'GET /admin/dev/webhook_deliveries.php': function (req, res, body, raw, query) {
    return requireAdmin(req, res, 'devtools').then(function (a) {
      if (!a) { return; }
      return dbList('/webhook_deliveries').then(function (list) {
        if (query.webhook_id) { list = list.filter(function (d) { return d.webhook_id === query.webhook_id; }); }
        list.sort(function (x, y) { return String(y.at || '').localeCompare(String(x.at || '')); });
        ok(res, { deliveries: list.slice(0, 100), total: list.length });
      });
    });
  },
  'POST /admin/dev/webhooks/{id}/retry.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'devtools').then(function (a) {
      if (!a) { return; }
      return dbGet('/webhooks/' + safeKey(id)).then(function (wh) {
        if (!wh) { return errJson(res, 404, 'Webhook not found'); }
        var payload = isObj(body.payload) ? body.payload : { event: 'manual_retry', at: iso() };
        return v4DeliverWebhook(wh, body.event || 'manual_retry', payload).then(function (d) {
          ok(res, { delivery: d, message: 'Retry attempted (best-effort delivery recorded)' });
        });
      });
    });
  },
  'GET /admin/dev/jobs.php': function (req, res) {
    return requireAdmin(req, res, 'devtools').then(function (a) {
      if (!a) { return; }
      return Promise.all([dbList('/automation_runs'), dbList('/automations')]).then(function (r) {
        var runs = r[0], rules = r[1];
        runs.sort(function (x, y) { return String(y.at || '').localeCompare(String(x.at || '')); });
        ok(res, { automation_rules: rules.length, recent_ticks: runs.slice(0, 50),
          last_tick_at: runs.length ? (runs[0].at || '') : null, total_runs: runs.length });
      });
    });
  },
  'GET /admin/dev/db.php': function (req, res, body, raw, query) {
    return requireAdmin(req, res, 'devtools').then(function (a) {
      if (!a) { return; }
      var node = String((query && query.node) || '');
      if (V4_DB_NODES.indexOf(node) < 0) {
        return errJson(res, 400, 'node must be one of: ' + V4_DB_NODES.join(', '));
      }
      var limit = Math.max(1, Math.min(50, int((query && query.limit) || 20, 20)));
      return dbList('/' + node).then(function (rows) {
        rows.sort(function (x, y) { return String(y.created_at || '').localeCompare(String(x.created_at || '')); });
        var clean = rows.slice(0, limit).map(function (r) { return v4StripSecrets(r); });
        ok(res, { node: node, rows: clean, returned: clean.length, total: rows.length,
          note: 'Read-only explorer. Password hashes, tokens and secrets are stripped.' });
      });
    });
  },
  'GET /admin/dev/config_diff.php': function (req, res) {
    return requireAdmin(req, res, 'devtools').then(function (a) {
      if (!a) { return; }
      return dbList('/logs').then(function (logs) {
        var rows = logs.filter(function (l) {
          return l && l.before !== undefined && l.after !== undefined &&
            String(l.action || '').indexOf('settings') >= 0;
        }).map(function (l) {
          return { id: l.id, action: l.action, actor: l.actor, at: l.created_at || '',
            detail: l.detail || '', before: v4StripSecrets(l.before), after: v4StripSecrets(l.after) };
        });
        rows.sort(function (x, y) { return String(y.at || '').localeCompare(String(x.at || '')); });
        ok(res, { changes: rows.slice(0, 100), total: rows.length,
          note: 'Settings changes from audit2 before/after rows in /logs.' });
      });
    });
  },
  'GET /admin/dev/flags.php': function (req, res) {
    return requireAdmin(req, res, 'devtools').then(function (a) {
      if (!a) { return; }
      return getSettings().then(function (s) {
        ok(res, { flags: (s && s.feature_flags) || {} });
      });
    });
  },
  'POST /admin/dev/flags.php': function (req, res, body) {
    return requireAdmin(req, res, 'devtools').then(function (a) {
      if (!a) { return; }
      if (a.role !== 'master') { return errJson(res, 403, 'Only the master admin can change feature flags'); }
      var key = String(body.key || '').trim();
      if (!key) { return errJson(res, 400, 'key is required'); }
      return getSettings().then(function (s) {
        var flags = clone((s && s.feature_flags) || {});
        var before = clone(flags);
        flags[key] = { enabled: !!body.enabled, note: String(body.note || ''), updated_at: iso(), updated_by: a.username };
        return dbPatch('/settings', { feature_flags: flags }).then(function () {
          audit2('admin.feature_flag', a.id, 'flag ' + key + ' -> ' + (!!body.enabled), before, flags);
          ok(res, { flags: flags });
        });
      });
    });
  },
  'GET /admin/dev/errors.php': function (req, res) {
    return requireAdmin(req, res, 'devtools').then(function (a) {
      if (!a) { return; }
      return ok(res, { errors: v4ErrorDictionary(), total: v4ErrorDictionary().length,
        note: 'Collected from the errJson call sites in server.js (real codes the backend returns).' });
    });
  },
  'GET /admin/dev/kb.php': function (req, res) {
    return requireAdmin(req, res, 'devtools').then(function (a) {
      if (!a) { return; }
      ok(res, { entries: V4_KB, total: V4_KB.length });
    });
  },

  /* ================= v4.0 S08/S23 — PLUGIN STUDIO / MODULES (perm 'plugins') ================= */
  'GET /admin/modules.php': function (req, res) {
    return requireAdmin(req, res, 'plugins').then(function (a) {
      if (!a) { return; }
      return v4SeedModules().then(function () {
        return dbList('/modules').then(function (list) {
          list.sort(function (x, y) { return String(x.name || '').localeCompare(String(y.name || '')); });
          ok(res, { modules: list, total: list.length });
        });
      });
    });
  },
  'POST /admin/modules/{id}.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'plugins').then(function (a) {
      if (!a) { return; }
      if (a.role !== 'master') { return errJson(res, 403, 'Only the master admin can enable or disable modules'); }
      return dbGet('/modules/' + safeKey(id)).then(function (m) {
        if (!m) { return errJson(res, 404, 'Module not found'); }
        if (body.enabled === undefined) { return errJson(res, 400, 'enabled (boolean) is required'); }
        var before = clone(m);
        m.enabled = !!body.enabled; m.updated_at = iso(); m.updated_by = a.username;
        return dbPut('/modules/' + m.id, m).then(function () {
          audit2('admin.module_toggle', a.id,
            'module ' + m.id + ' -> ' + (m.enabled ? 'enabled' : 'disabled') + ' (disabling hides it from the admin home)',
            before, m);
          ok(res, { module: m });
        });
      });
    });
  },
  'GET /admin/modules/{id}/health.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'plugins').then(function (a) {
      if (!a) { return; }
      return dbGet('/modules/' + safeKey(id)).then(function (m) {
        if (!m) { return errJson(res, 404, 'Module not found'); }
        return v4ModuleHealth(m).then(function (h) { ok(res, h); });
      });
    });
  },
  'GET /admin/plugins/custom_pages.php': function (req, res) {
    return requireAdmin(req, res, 'plugins').then(function (a) {
      if (!a) { return; }
      return dbList('/custom_pages').then(function (list) {
        list.sort(function (x, y) { return String(x.name || '').localeCompare(String(y.name || '')); });
        ok(res, { pages: list, total: list.length });
      });
    });
  },
  'POST /admin/plugins/custom_pages.php': function (req, res, body) {
    return requireAdmin(req, res, 'plugins').then(function (a) {
      if (!a) { return; }
      var name = String(body.name || '').trim();
      var kind = String(body.kind || '').trim();
      var node = String(body.node || '').trim();
      if (!name || ['page', 'form', 'table'].indexOf(kind) < 0) {
        return errJson(res, 400, 'name and kind (page|form|table) are required');
      }
      if (V4_BI_NODES.indexOf(node) < 0 && V4_DB_NODES.indexOf(node) < 0) {
        return errJson(res, 400, 'node is not allowlisted');
      }
      if (!Array.isArray(body.fields)) { return errJson(res, 400, 'fields (array) is required'); }
      var id = uid('cp');
      var row = { id: id, name: name, kind: kind, node: node,
        fields: body.fields.map(String),
        filter: isObj(body.filter) ? body.filter : null,
        created_by: a.username, created_at: iso() };
      return dbPut('/custom_pages/' + id, row).then(function () {
        audit('admin.custom_page_create', a.id, 'custom page ' + name + ' (' + kind + ') on ' + node);
        ok(res, { page: row });
      });
    });
  },
  'GET /admin/plugins/custom_pages/{id}/data.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'plugins').then(function (a) {
      if (!a) { return; }
      return dbGet('/custom_pages/' + safeKey(id)).then(function (p) {
        if (!p) { return errJson(res, 404, 'Custom page not found'); }
        if (V4_BI_NODES.indexOf(p.node) < 0 && V4_DB_NODES.indexOf(p.node) < 0) {
          return errJson(res, 400, 'Custom page node is not allowlisted');
        }
        return dbList('/' + p.node).then(function (rows) {
          if (p.filter && p.filter.field) {
            rows = rows.filter(function (x) {
              return String(x[p.filter.field] || '') === String(p.filter.equals || '');
            });
          }
          var out = rows.slice(0, 50).map(function (r) {
            var o = { id: r.id || r._key || '' };
            (p.fields || []).forEach(function (f) { o[f] = r[f] === undefined ? '' : r[f]; });
            return v4StripSecrets(o);
          });
          ok(res, { page: p, rows: out, total: rows.length });
        });
      });
    });
  },
  'GET /admin/plugins/duplicates.php': function (req, res) {
    return requireAdmin(req, res, 'plugins').then(function (a) {
      if (!a) { return; }
      return Promise.all([dbList('/ai_tools'), dbList('/modules')]).then(function (r) {
        var tools = r[0], mods = r[1];
        var byId = {}, byName = {};
        var dups = [];
        var seen = function (kind, id, name) {
          var ik = 'id:' + String(id || '').toLowerCase();
          var nk = 'name:' + String(name || '').toLowerCase();
          if (byId[ik]) { dups.push({ kind: 'id', value: id, first: byId[ik], second: kind }); }
          else { byId[ik] = kind; }
          if (name && byName[nk]) { dups.push({ kind: 'name', value: name, first: byName[nk], second: kind }); }
          else if (name) { byName[nk] = kind; }
        };
        tools.forEach(function (t) { seen('ai_tool', t.id, t.name); });
        mods.forEach(function (m) { seen('module', m.id, m.name); });
        ok(res, { duplicates: dups, total: dups.length,
          tools_count: tools.length, modules_count: mods.length });
      });
    });
  },

  /* ================= v4.0 S09 — COMMAND PALETTE (perm 'palette') ================= */
  'GET /admin/palette/search.php': function (req, res, body, raw, query) {
    return requireAdmin(req, res, 'palette').then(function (a) {
      if (!a) { return; }
      var q = String((query && query.q) || '').trim().toLowerCase();
      if (!q) { return errJson(res, 400, 'q is required'); }
      return Promise.all([dbList('/users'), dbList('/matches'), dbList('/transactions'),
        dbList('/logs'), dbList('/modules'), dbList('/ai_tools')]).then(function (r) {
        var users = r[0], matches = r[1], txs = r[2], logs = r[3], mods = r[4], tools = r[5];
        var has = function (perm) { return a.role === 'master' || !!(a.permissions && a.permissions[perm]); };
        var usersOut = users.filter(function (u) {
          return String(u.username || '').toLowerCase().indexOf(q) >= 0 ||
            String(u.phone || '').indexOf(q) >= 0;
        }).slice(0, 8).map(publicUser);
        var matchesOut = matches.filter(function (m) {
          return String(m.matchtitle || m.title || '').toLowerCase().indexOf(q) >= 0 ||
            String(m.matchno || '').indexOf(q) >= 0;
        }).slice(0, 8).map(function (m) { return matchPublic(m, true); });
        var txOut = txs.filter(function (t) {
          return String(t.reference || '').toLowerCase().indexOf(q) >= 0 ||
            String(t.id || '').toLowerCase().indexOf(q) >= 0 ||
            String(t.note || '').toLowerCase().indexOf(q) >= 0;
        }).slice(0, 8);
        var logOut = logs.filter(function (l) {
          return String(l.detail || '').toLowerCase().indexOf(q) >= 0 ||
            String(l.action || '').toLowerCase().indexOf(q) >= 0;
        }).slice(0, 8);
        var modsOut = mods.filter(function (m) {
          if (!has(m.permission || '')) { return false; }
          return String(m.name || '').toLowerCase().indexOf(q) >= 0 ||
            String(m.id || '').toLowerCase().indexOf(q) >= 0;
        }).slice(0, 8);
        var toolsOut = tools.filter(function (t) {
          if (!has('aitools')) { return false; }
          return String(t.name || '').toLowerCase().indexOf(q) >= 0 ||
            String(t.id || '').toLowerCase().indexOf(q) >= 0;
        }).slice(0, 8);
        ok(res, { q: q, users: usersOut, matches: matchesOut, transactions: txOut,
          logs: logOut, modules: modsOut, tools: toolsOut });
      });
    });
  },
  'GET /admin/palette/commands.php': function (req, res) {
    return requireAdmin(req, res, 'palette').then(function (a) {
      if (!a) { return; }
      return dbList('/palette_commands').then(function (list) {
        list = list.filter(function (c) { return c.admin_id === a.id; });
        list.sort(function (x, y) {
          if (!!y.favorite !== !!x.favorite) { return y.favorite ? 1 : -1; }
          return String(y.created_at || '').localeCompare(String(x.created_at || ''));
        });
        ok(res, { commands: list, total: list.length });
      });
    });
  },
  'POST /admin/palette/commands.php': function (req, res, body) {
    return requireAdmin(req, res, 'palette').then(function (a) {
      if (!a) { return; }
      var name = String(body.name || '').trim();
      var target = String(body.target || '').trim();
      if (!name || !target) { return errJson(res, 400, 'name and target (module|endpoint) are required'); }
      var id = uid('pc');
      var row = { id: id, name: name, target: target,
        params: isObj(body.params) ? body.params : {},
        favorite: false, admin_id: a.id, created_by: a.username, created_at: iso() };
      return dbPut('/palette_commands/' + id, row).then(function () {
        ok(res, { command: row });
      });
    });
  },
  'POST /admin/palette/commands/{id}/favorite.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'palette').then(function (a) {
      if (!a) { return; }
      return dbGet('/palette_commands/' + safeKey(id)).then(function (c) {
        if (!c) { return errJson(res, 404, 'Command not found'); }
        if (c.admin_id !== a.id && a.role !== 'master') {
          return errJson(res, 403, 'This command belongs to another admin');
        }
        c.favorite = body.favorite !== undefined ? !!body.favorite : !c.favorite;
        c.updated_at = iso();
        return dbPut('/palette_commands/' + c.id, c).then(function () {
          ok(res, { command: c });
        });
      });
    });
  },

  /* ================= v4.0 S10 — EVENT ENGINE / ALERTS (perm 'events') ================= */
  'GET /admin/alerts/rules.php': function (req, res) {
    return requireAdmin(req, res, 'events').then(function (a) {
      if (!a) { return; }
      return dbList('/alert_rules').then(function (list) {
        list.sort(function (x, y) { return String(x.name || '').localeCompare(String(y.name || '')); });
        ok(res, { rules: list, total: list.length,
          known_metrics: V4_ALERT_METRICS });
      });
    });
  },
  'POST /admin/alerts/rules.php': function (req, res, body) {
    return requireAdmin(req, res, 'events').then(function (a) {
      if (!a) { return; }
      var name = String(body.name || '').trim();
      var metric = String(body.metric || '').trim();
      var operator = String(body.operator || 'gt').trim();
      var threshold = num(body.threshold, NaN);
      var severity = String(body.severity || 'warning').trim();
      if (!name || V4_ALERT_METRICS.indexOf(metric) < 0) {
        return errJson(res, 400, 'name and a known metric are required (metric must be one of: ' + V4_ALERT_METRICS.join(', ') + ')');
      }
      if (['gt', 'gte', 'lt', 'eq'].indexOf(operator) < 0) {
        return errJson(res, 400, 'operator must be gt, gte, lt or eq');
      }
      if (isNaN(threshold)) { return errJson(res, 400, 'threshold (number) is required'); }
      if (['info', 'warning', 'critical'].indexOf(severity) < 0) { severity = 'warning'; }
      var id = uid('ar');
      var row = { id: id, name: name, metric: metric, operator: operator,
        threshold: threshold, severity: severity, enabled: body.enabled !== false,
        created_by: a.username, created_at: iso() };
      return dbPut('/alert_rules/' + id, row).then(function () {
        audit('admin.alert_rule_create', a.id, 'alert rule ' + name + ' ' + metric + ' ' + operator + ' ' + threshold);
        ok(res, { rule: row,
          message: 'Rule saved — the automation tick evaluates enabled rules and creates /alerts rows' });
      });
    });
  },
  'GET /admin/alerts.php': function (req, res, body, raw, query) {
    return requireAdmin(req, res, 'events').then(function (a) {
      if (!a) { return; }
      var state = String((query && query.state) || 'all');
      return dbList('/alerts').then(function (list) {
        if (state === 'open') { list = list.filter(function (x) { return x.state === 'open'; }); }
        else if (state === 'acked') { list = list.filter(function (x) { return x.state === 'acked'; }); }
        list.sort(function (x, y) { return String(y.created_at || '').localeCompare(String(x.created_at || '')); });
        ok(res, { alerts: list.slice(0, 100), total: list.length });
      });
    });
  },
  'POST /admin/alerts/{id}.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'events').then(function (a) {
      if (!a) { return; }
      return dbGet('/alerts/' + safeKey(id)).then(function (al) {
        if (!al) { return errJson(res, 404, 'Alert not found'); }
        var action = String(body.action || '').trim();
        if (['ack', 'assign', 'snooze', 'resolve'].indexOf(action) < 0) {
          return errJson(res, 400, 'action must be ack, assign, snooze or resolve');
        }
        var before = clone(al);
        if (action === 'ack') { al.state = 'acked'; al.acked_by = a.username; al.acked_at = iso(); }
        if (action === 'assign') {
          if (!body.admin_id) { return errJson(res, 400, 'admin_id is required for assign'); }
          al.assigned_to = String(body.admin_id); al.state = 'acked';
        }
        if (action === 'snooze') {
          var mins = int(body.snooze_minutes, 60);
          al.state = 'snoozed'; al.snoozed_until = new Date(Date.now() + mins * 60000).toISOString();
          al.snoozed_by = a.username;
        }
        if (action === 'resolve') { al.state = 'resolved'; al.resolved_by = a.username; al.resolved_at = iso(); }
        al.updated_at = iso();
        return dbPut('/alerts/' + al.id, al).then(function () {
          audit2('admin.alert_' + action, a.id, 'alert ' + id + ' ' + action, before, al);
          ok(res, { alert: al });
        });
      });
    });
  },
  'GET /admin/alerts/correlate.php': function (req, res) {
    return requireAdmin(req, res, 'events').then(function (a) {
      if (!a) { return; }
      var since = Date.now() - 24 * 3600 * 1000;
      return Promise.all([dbList('/alerts'), dbList('/security_events')]).then(function (r) {
        var alerts = r[0], secs = r[1];
        var groups = {};
        var add = function (key, item, kind) {
          groups[key] = groups[key] || { key: key, alerts: [], security_events: [] };
          groups[key][kind].push(item);
        };
        alerts.forEach(function (x) {
          if (Date.parse(String(x.created_at || '')) < since) { return; }
          add('metric:' + (x.metric || 'unknown'), x, 'alerts');
          if (x.user_id) { add('user:' + x.user_id, x, 'alerts'); }
        });
        secs.forEach(function (x) {
          if (Date.parse(String(x.created_at || '')) < since) { return; }
          add('type:' + (x.type || 'unknown'), x, 'security_events');
          if (x.actor) { add('user:' + x.actor, x, 'security_events'); }
        });
        var incidents = Object.keys(groups).map(function (k) {
          var g = groups[k];
          return { key: k, alert_count: g.alerts.length,
            security_event_count: g.security_events.length,
            total: g.alerts.length + g.security_events.length,
            latest: (g.alerts.concat(g.security_events).map(function (x) { return x.created_at || ''; })
              .sort().pop() || '') };
        }).filter(function (x) { return x.total > 1; })
          .sort(function (x, y) { return y.total - x.total; });
        ok(res, { incidents: incidents, total: incidents.length, window: 'last 24h' });
      });
    });
  },
  'POST /admin/alerts/broadcast.php': function (req, res, body) {
    return requireAdmin(req, res, 'events').then(function (a) {
      if (!a) { return; }
      var alertId = String(body.alert_id || '').trim();
      if (!alertId) { return errJson(res, 400, 'alert_id is required'); }
      return dbGet('/alerts/' + safeKey(alertId)).then(function (al) {
        if (!al) { return errJson(res, 404, 'Alert not found'); }
        if (al.severity !== 'critical') {
          return errJson(res, 400, 'Only critical alerts can be broadcast');
        }
        return v4SendNotificationInternal(a, 'Critical alert: ' + (al.rule_name || al.metric || ''),
          'Alert ' + (al.rule_name || '') + ': ' + (al.metric || '') + ' = ' + al.value +
          ' (threshold ' + al.threshold + ').', 'all', 'announcements').then(function (n) {
          audit('admin.alert_broadcast', a.id, 'alert ' + alertId + ' broadcast as notification ' + n.id);
          ok(res, { notification: n, message: 'Critical alert broadcast as a real notification' });
        });
      });
    });
  },
  'GET /admin/alerts/delivery.php': function (req, res) {
    return requireAdmin(req, res, 'events').then(function (a) {
      if (!a) { return; }
      var since = Date.now() - 24 * 3600 * 1000;
      return dbList('/notifications').then(function (list) {
        var sent = list.filter(function (n) {
          return Date.parse(String(n.created_at || '')) >= since;
        }).length;
        ok(res, { window: 'last 24h', notifications_sent: sent,
          fcm_accepted: null,
          note: 'FCM accept/reject outcomes are only in the Render server logs, not stored in RTDB — the bell-inbox row is the guaranteed delivery, home-screen push is best-effort.' });
      });
    });
  },

  /* ================= v4.0 S11 — ADMIN EXPERIENCE (perm 'workspaces') ================= */
  'GET /admin/workspaces.php': function (req, res) {
    return requireAdmin(req, res, 'workspaces').then(function (a) {
      if (!a) { return; }
      return dbList('/workspaces').then(function (list) {
        list = list.filter(function (w) { return w.admin_id === a.id; });
        list.sort(function (x, y) { return String(x.name || '').localeCompare(String(y.name || '')); });
        ok(res, { workspaces: list, total: list.length });
      });
    });
  },
  'POST /admin/workspaces.php': function (req, res, body) {
    return requireAdmin(req, res, 'workspaces').then(function (a) {
      if (!a) { return; }
      var name = String(body.name || '').trim();
      if (!name) { return errJson(res, 400, 'name is required'); }
      var id = uid('ws');
      var row = { id: id, name: name,
        pinned_module_ids: Array.isArray(body.pinned_module_ids) ? body.pinned_module_ids.map(String) : [],
        layout: String(body.layout || ''),
        admin_id: a.id, created_by: a.username, created_at: iso() };
      return dbPut('/workspaces/' + id, row).then(function () {
        ok(res, { workspace: row });
      });
    });
  },
  'POST /admin/workspaces/{id}.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'workspaces').then(function (a) {
      if (!a) { return; }
      return dbGet('/workspaces/' + safeKey(id)).then(function (w) {
        if (!w) { return errJson(res, 404, 'Workspace not found'); }
        if (w.admin_id !== a.id && a.role !== 'master') {
          return errJson(res, 403, 'This workspace belongs to another admin');
        }
        var action = String(body.action || 'edit');
        if (action === 'delete') {
          return dbDelete('/workspaces/' + w.id).then(function () {
            audit('admin.workspace_delete', a.id, 'workspace ' + w.name + ' deleted');
            ok(res, { message: 'Workspace deleted' });
          });
        }
        var before = clone(w);
        if (body.name !== undefined) { w.name = String(body.name); }
        if (Array.isArray(body.pinned_module_ids)) { w.pinned_module_ids = body.pinned_module_ids.map(String); }
        if (body.layout !== undefined) { w.layout = String(body.layout); }
        w.updated_at = iso();
        return dbPut('/workspaces/' + w.id, w).then(function () {
          audit2('admin.workspace_edit', a.id, 'workspace ' + w.name + ' updated', before, w);
          ok(res, { workspace: w });
        });
      });
    });
  },
  'GET /admin/recent.php': function (req, res) {
    return requireAdmin(req, res, 'workspaces').then(function (a) {
      if (!a) { return; }
      return dbList('/recent/' + safeKey(a.id)).then(function (list) {
        list.sort(function (x, y) { return String(y.at || '').localeCompare(String(x.at || '')); });
        ok(res, { recent: list.slice(0, 20), total: list.length });
      });
    });
  },
  'POST /admin/recent.php': function (req, res, body) {
    return requireAdmin(req, res, 'workspaces').then(function (a) {
      if (!a) { return; }
      var kind = String(body.kind || '').trim();
      var refId = String(body.ref_id || '').trim();
      var label = String(body.label || '').trim();
      if (!kind || !refId) { return errJson(res, 400, 'kind and ref_id are required'); }
      var id = uid('rc');
      var row = { id: id, kind: kind, ref_id: refId, label: label,
        admin_id: a.id, at: iso(), created_at: iso() };
      return dbPut('/recent/' + safeKey(a.id) + '/' + id, row).then(function () {
        return dbList('/recent/' + safeKey(a.id)).then(function (rows) {
          rows.sort(function (x, y) { return String(x.at || '').localeCompare(String(x.at || '')); });
          var extra = rows.slice(20);
          var jobs = extra.map(function (x) {
            return dbDelete('/recent/' + safeKey(a.id) + '/' + safeKey(x.id));
          });
          return Promise.all(jobs).then(function () {
            ok(res, { recent: row });
          });
        });
      });
    });
  },
  'GET /admin/filters.php': function (req, res) {
    return requireAdmin(req, res, 'workspaces').then(function (a) {
      if (!a) { return; }
      return dbList('/saved_filters').then(function (list) {
        list = list.filter(function (f) { return f.admin_id === a.id; });
        list.sort(function (x, y) { return String(x.name || '').localeCompare(String(y.name || '')); });
        ok(res, { filters: list, total: list.length });
      });
    });
  },
  'POST /admin/filters.php': function (req, res, body) {
    return requireAdmin(req, res, 'workspaces').then(function (a) {
      if (!a) { return; }
      var name = String(body.name || '').trim();
      var module = String(body.module || '').trim();
      var query = String(body.query || '').trim();
      if (!name || !module) { return errJson(res, 400, 'name and module are required'); }
      var id = uid('sf');
      var row = { id: id, name: name, module: module, query: query,
        admin_id: a.id, created_by: a.username, created_at: iso() };
      return dbPut('/saved_filters/' + id, row).then(function () {
        ok(res, { filter: row });
      });
    });
  },
  'POST /admin/bulk/deposits.php': function (req, res, body) {
    return requireAdmin(req, res, 'deposits').then(function (a) {
      if (!a) { return; }
      var ids = Array.isArray(body.ids) ? body.ids.map(String) : [];
      var action = String(body.action || '');
      if (!ids.length) { return errJson(res, 400, 'ids (non-empty array) is required'); }
      if (action !== 'approve' && action !== 'reject') {
        return errJson(res, 400, 'action must be approve or reject');
      }
      if (action === 'reject' && !String(body.reason || '').trim()) {
        return errJson(res, 400, 'reason is required to reject');
      }
      var results = [];
      var chain = Promise.resolve();
      ids.forEach(function (depId) {
        chain = chain.then(function () {
          return dbGet('/deposits/' + safeKey(depId)).then(function (d) {
            if (!d) { results.push({ id: depId, ok: false, error: 'Deposit not found' }); return; }
            if (d.status !== 'pending') {
              results.push({ id: depId, ok: false, error: 'Deposit is already ' + d.status });
              return;
            }
            var fn = action === 'approve'
              ? v4DoDepositApprove(d, a, String(body.payment_reference || body.reference || ''))
              : v4DoDepositReject(d, a, String(body.reason || ''));
            return fn.then(function () {
              results.push({ id: depId, ok: true, action: action });
            }).catch(function (e) {
              results.push({ id: depId, ok: false, error: e.message || 'failed' });
            });
          }).catch(function (e) {
            results.push({ id: depId, ok: false, error: e.message || 'failed' });
          });
        });
      });
      return chain.then(function () {
        var succeeded = results.filter(function (r) { return r.ok; }).length;
        audit('admin.bulk_deposits', a.id,
          'bulk deposits ' + action + ': ' + succeeded + '/' + ids.length + ' succeeded');
        ok(res, { results: results, succeeded: succeeded, failed: ids.length - succeeded });
      });
    });
  },
  'POST /admin/bulk/withdrawals.php': function (req, res, body) {
    return requireAdmin(req, res, 'withdrawals').then(function (a) {
      if (!a) { return; }
      var ids = Array.isArray(body.ids) ? body.ids.map(String) : [];
      var action = String(body.action || '');
      if (!ids.length) { return errJson(res, 400, 'ids (non-empty array) is required'); }
      if (action !== 'approve' && action !== 'reject') {
        return errJson(res, 400, 'action must be approve or reject');
      }
      if (action === 'reject' && !String(body.reason || '').trim()) {
        return errJson(res, 400, 'reason is required to reject');
      }
      var results = [];
      var chain = Promise.resolve();
      ids.forEach(function (wdId) {
        chain = chain.then(function () {
          return dbGet('/withdrawals/' + safeKey(wdId)).then(function (w) {
            if (!w) { results.push({ id: wdId, ok: false, error: 'Withdrawal not found' }); return; }
            if (w.status !== 'pending') {
              results.push({ id: wdId, ok: false, error: 'Withdrawal is already ' + w.status });
              return;
            }
            var fn = action === 'approve'
              ? v4DoWithdrawApprove(w, a, String(body.payment_reference || body.reference || ''))
              : v4DoWithdrawReject(w, a, String(body.reason || ''));
            return fn.then(function () {
              results.push({ id: wdId, ok: true, action: action });
            }).catch(function (e) {
              results.push({ id: wdId, ok: false, error: e.message || 'failed' });
            });
          }).catch(function (e) {
            results.push({ id: wdId, ok: false, error: e.message || 'failed' });
          });
        });
      });
      return chain.then(function () {
        var succeeded = results.filter(function (r) { return r.ok; }).length;
        audit('admin.bulk_withdrawals', a.id,
          'bulk withdrawals ' + action + ': ' + succeeded + '/' + ids.length + ' succeeded');
        ok(res, { results: results, succeeded: succeeded, failed: ids.length - succeeded });
      });
    });
  },
  'GET /admin/compare.php': function (req, res, body, raw, query) {
    return requireAdmin(req, res, 'users').then(function (a) {
      if (!a) { return; }
      var type = String((query && query.type) || '');
      var ids = String((query && query.ids) || '').split(',').map(function (s) { return s.trim(); })
        .filter(function (s) { return s; });
      if (type !== 'user' && type !== 'match') {
        return errJson(res, 400, 'type must be user or match');
      }
      if (ids.length !== 2) { return errJson(res, 400, 'ids must be exactly two comma-separated ids'); }
      if (type === 'user') {
        return Promise.all([findUserById(ids[0]), findUserById(ids[1]), loadIntelData()]).then(function (r) {
          var u1 = r[0], u2 = r[1], D = r[2];
          if (!u1 || !u2) { return errJson(res, 404, 'User not found: ' + (!u1 ? ids[0] : ids[1])); }
          var s1 = computeUserStats(u1, D), s2 = computeUserStats(u2, D);
          ok(res, { type: 'user',
            a: { user: publicUser(u1), stats: s1, wallet: walletOf(u1) },
            b: { user: publicUser(u2), stats: s2, wallet: walletOf(u2) } });
        });
      }
      return Promise.all([dbGet('/matches/' + safeKey(ids[0])), dbGet('/matches/' + safeKey(ids[1]))]).then(function (r) {
        var m1 = r[0], m2 = r[1];
        if (!m1 || !m2) { return errJson(res, 404, 'Match not found: ' + (!m1 ? ids[0] : ids[1])); }
        ok(res, { type: 'match', a: matchPublic(m1, true), b: matchPublic(m2, true) });
      });
    });
  },

  /* ================= v4.0 S21 — SECURITY (perm 'security2') ================= */
  'GET /admin/security/policies.php': function (req, res) {
    return requireAdmin(req, res, 'security2').then(function (a) {
      if (!a) { return; }
      var endpoints = [];
      Object.keys(adminHandlers).forEach(function (k) {
        var fn = adminHandlers[k];
        var src = '';
        try { src = fn.toString(); } catch (e) { src = ''; }
        var m = src.match(/requireAdmin(?:Any)?\(req,\s*res(?:,\s*['"]([^'"]+)['"])?/);
        var perms = [];
        if (m) {
          if (m[1]) { perms = [m[1]]; }
          else {
            var m2 = src.match(/requireAdminAny\(req,\s*res,\s*\[([^\]]+)\]/);
            if (m2) {
              perms = m2[1].split(',').map(function (s) { return s.replace(/['"\s]/g, ''); })
                .filter(function (s) { return s; });
            }
          }
        }
        endpoints.push({ route: k, permissions: perms,
          master_only: perms.length === 0 && src.indexOf("role !== 'master'") >= 0 });
      });
      endpoints.sort(function (x, y) { return String(x.route).localeCompare(String(y.route)); });
      var matrix = ALL_PERMS.map(function (p) {
        return { permission: p,
          master: true,
          sub_admin: true,
          endpoints: endpoints.filter(function (e) { return e.permissions.indexOf(p) >= 0; })
            .map(function (e) { return e.route; }) };
      });
      ok(res, { permissions: ALL_PERMS, matrix: matrix, endpoints: endpoints,
        total_endpoints: endpoints.length,
        note: 'Permissions are derived from the live route table (requireAdmin calls in each handler). Master bypasses every permission server-side.' });
    });
  },
  'POST /admin/security/dual_approve.php': function (req, res, body) {
    return requireAdmin(req, res, 'security2').then(function (a) {
      if (!a) { return; }
      var action = String(body.action || '').trim();
      var payload = isObj(body.payload) ? body.payload : {};
      if (['delete_user', 'wallet_refund', 'permission_change'].indexOf(action) < 0) {
        return errJson(res, 400, 'action must be delete_user, wallet_refund or permission_change');
      }
      if (action === 'delete_user' && !payload.user_id) {
        return errJson(res, 400, 'payload.user_id is required');
      }
      if (action === 'wallet_refund' && (!payload.user_id || !num(payload.amount, 0) > 0 || !payload.reason)) {
        return errJson(res, 400, 'payload.user_id, amount (>0) and reason are required');
      }
      if (action === 'permission_change' && (!payload.admin_id || !isObj(payload.permissions))) {
        return errJson(res, 400, 'payload.admin_id and permissions are required');
      }
      var id = uid('da');
      var row = { id: id, action: action, payload: payload,
        note: String(body.note || ''), requested_by: a.username, requested_by_id: a.id,
        status: 'pending', created_at: iso() };
      return dbPut('/dual_approvals/' + id, row).then(function () {
        audit('admin.dual_approve_request', a.id,
          'dual approval requested: ' + action + ' by ' + a.username);
        ok(res, { request: row,
          message: 'Stored as pending — a DIFFERENT admin must approve it before anything executes' });
      });
    });
  },
  'POST /admin/security/dual_approve/{id}.php': function (req, res, body, raw, query, id) {
    return requireAdmin(req, res, 'security2').then(function (a) {
      if (!a) { return; }
      return dbGet('/dual_approvals/' + safeKey(id)).then(function (row) {
        if (!row) { return errJson(res, 404, 'Dual-approval request not found'); }
        if (row.status !== 'pending') { return errJson(res, 400, 'Request is already ' + row.status); }
        if (row.requested_by_id === a.id) {
          return errJson(res, 403, 'You cannot approve your own request — a different admin must approve it');
        }
        if (body.approve !== true && body.approve !== 'true') {
          row.status = 'rejected'; row.decided_by = a.username; row.decided_at = iso();
          return dbPut('/dual_approvals/' + row.id, row).then(function () {
            audit('admin.dual_approve_reject', a.id, 'dual approval ' + id + ' rejected by ' + a.username);
            ok(res, { request: row, message: 'Request rejected — nothing was executed' });
          });
        }
        var exec;
        if (row.action === 'delete_user') {
          exec = deleteUserById(String(row.payload.user_id), a, String(row.payload.reason || 'dual-approved delete'));
        } else if (row.action === 'wallet_refund') {
          exec = refundWalletById(String(row.payload.user_id), num(row.payload.amount, 0),
            String(row.payload.reason || ''), a);
        } else if (row.action === 'permission_change') {
          var perms = {};
          ALL_PERMS.forEach(function (p) {
            if (row.payload.permissions[p] !== undefined) { perms[p] = !!row.payload.permissions[p]; }
          });
          exec = dbGet('/admins/' + safeKey(String(row.payload.admin_id))).then(function (sub) {
            if (!sub) { throw new Error('Admin not found'); }
            if (sub.role === 'master') { throw new Error('The master admin cannot be edited here'); }
            var merged = clone(sub.permissions || {});
            Object.keys(perms).forEach(function (p) { merged[p] = perms[p]; });
            return dbPatch('/admins/' + sub.id, { permissions: merged }).then(function () {
              return { admin: publicAdmin(sub), permissions: merged };
            });
          });
        } else {
          return errJson(res, 400, 'Unknown dual-approval action');
        }
        return exec.then(function (result) {
          row.status = 'approved'; row.decided_by = a.username; row.decided_at = iso();
          row.result_summary = JSON.stringify(result).slice(0, 1000);
          return dbPut('/dual_approvals/' + row.id, row).then(function () {
            audit('admin.dual_approve_execute', a.id,
              'dual approval ' + id + ' (' + row.action + ') executed by ' + a.username);
            ok(res, { request: row, message: 'Approved by a second admin — action executed' });
          });
        }).catch(function (e) {
          errJson(res, 400, e.message || 'Execution failed');
        });
      });
    });
  },
  'GET /admin/security/abuse.php': function (req, res) {
    return requireAdmin(req, res, 'security2').then(function (a) {
      if (!a) { return; }
      var since = Date.now() - 24 * 3600 * 1000;
      return Promise.all([dbList('/logs'), dbList('/security_events')]).then(function (r) {
        var logs = r[0], secs = r[1];
        var groups = {};
        var add = function (key, n) {
          groups[key] = groups[key] || { key: key, count: 0 };
          groups[key].count += n;
        };
        secs.forEach(function (s) {
          if (Date.parse(String(s.created_at || '')) < since) { return; }
          add('security_event:' + (s.type || 'unknown') + ' actor=' + (s.actor || '?'), 1);
        });
        logs.forEach(function (l) {
          if (Date.parse(String(l.created_at || '')) < since) { return; }
          var act = String(l.action || '');
          if (act.indexOf('error.') === 0 || act.indexOf('security.') === 0 || act.indexOf('admin.login') === 0) {
            add('log:' + act + ' actor=' + (l.actor || '?'), 1);
          }
        });
        var rows = Object.keys(groups).map(function (k) { return groups[k]; });
        rows.sort(function (x, y) { return y.count - x.count; });
        ok(res, { groups: rows.slice(0, 50), total_groups: rows.length, window: 'last 24h',
          note: 'Grouped by event type + actor. Client IPs are not recorded by this backend, so IP grouping is not available.' });
      });
    });
  },
  /* ================= v4.0 AUTO VERIFY — bKash/Nagad/Rocket SMS-match verification =================
   * HONEST MECHANISM: there is no bKash/Nagad/Rocket server API for personal
   * send-money numbers. Payments to his personal number (01817850826) arrive
   * as a received-money SMS on HIS phone. Verification = matching a deposit's
   * TrxID + amount + sender number against those real SMS reports sent by
   * his Admin app (which runs the SMS listener). A merchant PGW account is
   * the future official route (needs a trade licence) — NOT built here.
   * Perm: 'autoverify' (new); reads use 'wallet'; settings are master-only. */
  'POST /admin/payments/report.php': function (req, res, body) {
    return requireAdmin(req, res, 'autoverify').then(function (a) {
      if (!a) { return; }
      var method = String(body.method || '').toLowerCase().trim();
      var trxid = String(body.trxid || '').toUpperCase().trim();
      var amount = num(body.amount, NaN);
      var sender = String(body.sender_number || '').trim();
      if (['bkash', 'nagad', 'rocket'].indexOf(method) < 0) {
        return errJson(res, 400, 'method must be bkash, nagad or rocket');
      }
      if (!trxid) { return errJson(res, 400, 'trxid is required'); }
      if (isNaN(amount) || amount <= 0) { return errJson(res, 400, 'amount must be a positive number'); }
      var key = safeKey(method + '_' + trxid);
      var now = iso();
      return dbGet('/received_payments/' + key).then(function (existing) {
        var row = { id: key, trxid: trxid, method: method, amount: amount,
          sender_number: sender, received_at: String(body.received_at || now),
          sms_raw_hash: String(body.sms_raw_hash || ''),
          reported_by: a.username, reported_at: now, updated_at: now };
        if (existing) {
          row.first_reported_at = existing.first_reported_at || existing.reported_at || now;
          row.report_count = int(existing.report_count, 1) + 1;
        } else {
          row.first_reported_at = now; row.report_count = 1;
        }
        return dbPut('/received_payments/' + key, row).then(function () {
          if (existing) {
            audit('auto_verify.duplicate_report', a.id,
              'received payment ' + method + ' ' + trxid + ' reported again (row updated, no second row)');
            return ok(res, { matched: false, action: 'duplicate_report',
              note: 'This TrxID was already reported — the row was updated, no second row was created.' });
          }
          return v4AutoVerifyMatch(row, a).then(function (m) {
            ok(res, m);
          });
        });
      });
    });
  },
  'POST /admin/payments/heartbeat.php': function (req, res, body) {
    return requireAdmin(req, res, 'autoverify').then(function (a) {
      if (!a) { return; }
      var method = String((body && body.method) || '').toLowerCase().trim();
      var at = iso();
      var row = { at: at, method: method, reported_by: a.username };
      return dbPut('/last_sms_seen', row).then(function () {
        ok(res, { at: at, method: method,
          message: 'SMS listener heartbeat recorded' });
      });
    });
  },
  'GET /admin/payments/received.php': function (req, res) {
    return requireAdmin(req, res, 'wallet').then(function (a) {
      if (!a) { return; }
      return dbList('/received_payments').then(function (list) {
        list.sort(function (x, y) {
          return String(y.received_at || y.reported_at || '').localeCompare(String(x.received_at || x.reported_at || ''));
        });
        ok(res, { received: list.slice(0, 100), total: list.length });
      });
    });
  },
  'GET /admin/payments/status.php': function (req, res) {
    return requireAdmin(req, res, 'wallet').then(function (a) {
      if (!a) { return; }
      return Promise.all([v4AutoVerifySettings(), dbGet('/last_sms_seen'),
        dbList('/deposits'), dbList('/received_payments')]).then(function (r) {
        var settings = r[0], lastSeen = r[1], deps = r[2], received = r[3];
        var lastAt = lastSeen ? Date.parse(String(lastSeen.at || '')) : NaN;
        var healthy = !isNaN(lastAt) && (Date.now() - lastAt) <= 30 * 60 * 1000;
        var byKey = {};
        received.forEach(function (x) { byKey[x.method + '_' + x.trxid] = x; });
        var pending = deps.filter(function (d) { return d.status === 'pending'; });
        var rows = pending.map(function (d) {
          var key = (d.method || '') + '_' + String(d.txnid || '').toUpperCase();
          var match = byKey[key] || null;
          var status = 'waiting', reason = 'No matching SMS report yet';
          if (d.auto_verify_flag) {
            status = 'flagged';
            reason = d.auto_verify_flag.reason || 'Amount/sender mismatch — needs manual review';
          } else if (match) {
            if (num(match.amount, 0) === num(d.amount, 0)) {
              status = 'matched';
              reason = settings.auto_approve && settings.methods[d.method] !== false
                ? 'Matched SMS report — will auto-approve'
                : 'Matched SMS report, but auto-approve is off — needs manual approval';
            } else {
              status = 'flagged';
              reason = 'Amount mismatch: deposit ৳' + num(d.amount, 0) + ' vs received ৳' + num(match.amount, 0);
            }
          }
          return { deposit_id: d.id, username: d.username || '', method: d.method || '',
            txnid: d.txnid || '', amount: num(d.amount, 0),
            sender_number: d.sender_number || '', created_at: d.created_at || '',
            verification_status: status, reason: reason,
            matched_received: match || null };
        });
        var dayAgo = Date.now() - 24 * 3600 * 1000;
        deps.filter(function (d) {
          return d.status === 'rejected' && d.rejected_by === 'auto-verify' &&
            Date.parse(String(d.updated_at || d.created_at || '')) >= dayAgo;
        }).forEach(function (d) {
          rows.push({ deposit_id: d.id, username: d.username || '', method: d.method || '',
            txnid: d.txnid || '', amount: num(d.amount, 0),
            sender_number: d.sender_number || '', created_at: d.created_at || '',
            verification_status: 'rejected', reason: d.reject_reason || '',
            matched_received: null });
        });
        rows.sort(function (x, y) { return String(y.created_at || '').localeCompare(String(x.created_at || '')); });
        ok(res, { settings: settings,
          listener: { last_seen: lastSeen ? (lastSeen.at || '') : null,
            method: lastSeen ? (lastSeen.method || '') : '',
            healthy: healthy },
          pending: rows, total: rows.length });
      });
    });
  },
  'POST /admin/payments/settings.php': function (req, res, body) {
    return requireAdmin(req, res, 'autoverify').then(function (a) {
      if (!a) { return; }
      if (a.role !== 'master') { return errJson(res, 403, 'Only the master admin can change Auto Verify settings'); }
      return v4AutoVerifySettings().then(function (cur) {
        var next = clone(cur);
        if (body.auto_approve !== undefined) { next.auto_approve = !!body.auto_approve; }
        if (body.auto_reject !== undefined) { next.auto_reject = !!body.auto_reject; }
        if (isObj(body.methods)) {
          ['bkash', 'nagad', 'rocket'].forEach(function (m) {
            if (body.methods[m] !== undefined) { next.methods[m] = !!body.methods[m]; }
          });
        }
        return dbPatch('/settings', { auto_verify: next }).then(function () {
          audit2('admin.auto_verify_settings', a.id,
            'auto-verify settings updated', cur, next);
          ok(res, { settings: next, message: 'Auto Verify settings saved' });
        });
      });
    });
  },
};

/* ---------------- v4.0 SHARED HELPERS ----------------
 * Top-level function declarations (hoisted, so the v4 handlers above can
 * call them). All data here is real: tools map to existing capabilities,
 * metrics read live rows, the KB lists real issues from this project. */
var V4_FORBIDDEN_TOOLS = ['delete_user', 'user_delete', 'change_permissions',
  'permission_change', 'change_security', 'security_change', 'delete_match',
  'match_delete'];
var V4_BI_NODES = ['users', 'deposits', 'withdrawals', 'transactions',
  'matches', 'participations'];
var V4_DB_NODES = ['users', 'matches', 'deposits', 'withdrawals',
  'transactions', 'notifications', 'settings', 'logs', 'automations',
  'ai_tools', 'modules', 'alerts'];
var V4_ALERT_METRICS = ['pending_deposits_count', 'pending_deposits_value',
  'failed_logins_1h', 'unverified_matches', 'refund_24h'];

function v4StripSecrets(v) {
  if (Array.isArray(v)) {
    return v.map(function (x) { return v4StripSecrets(x); });
  }
  if (isObj(v)) {
    var out = {};
    Object.keys(v).forEach(function (k) {
      if (/password|secret|token|hash|api[_-]?key/i.test(k)) { return; }
      out[k] = v4StripSecrets(v[k]);
    });
    return out;
  }
  return v;
}

/* ---- AI tools ---- */
function v4AiToolDefs() {
  var t = function (id, name, desc, cat, req, props, perm, risk, confirm) {
    return { id: id, name: name, description: desc, category: cat,
      inputSchema: { type: 'object', required: req, properties: props },
      outputSchema: { type: 'object' }, requiredPermission: perm,
      riskLevel: risk, confirmationRequired: !!confirm, timeoutMs: 30000,
      version: '4.0.0', enabled: true };
  };
  return [
    t('revenue_summary', 'Revenue summary', 'Live revenue totals from dailySummaryData (deposits, entry fees, withdrawals, pending).', 'finance', [], {}, 'finance', 'low', false),
    t('user_lookup', 'User lookup', 'Look up one user (by username or id) with live stats (LTV, joins, wins, risk flags).', 'users', ['user'], { user: { type: 'string', description: 'username or user id' } }, 'users', 'low', false),
    t('match_list', 'Match list', 'List matches from live rows, optionally filtered by status.', 'matches', [], { status: { type: 'string' }, limit: { type: 'number' } }, 'matches', 'low', false),
    t('pending_money', 'Pending money', 'Pending deposits + withdrawals totals waiting on an admin.', 'finance', [], {}, 'deposits', 'low', false),
    t('send_notification', 'Send notification', 'Write a real notification row (bell inbox) + best-effort FCM push, exactly like the normal notification endpoint.', 'comms', ['title'], { user_id: { type: 'string', description: 'user id, username, or "all"' }, title: { type: 'string' }, body: { type: 'string' }, category: { type: 'string' } }, 'notices', 'medium', true),
    t('create_admin_task', 'Create admin task', 'Create a real admin task row in /admin_tasks.', 'tasks', ['title'], { title: { type: 'string' }, detail: { type: 'string' }, priority: { type: 'string' } }, 'tasks', 'medium', true),
    t('forecast_revenue', 'Forecast revenue', '7-day revenue + new-user trend projection (least-squares on the last 14 days, labelled a projection).', 'assistant', [], {}, 'assistant', 'low', false),
    t('churn_list', 'Churn list', 'Users silent 14+ days, top 10 by LTV, from live sessions/participations/transactions.', 'users', [], {}, 'intel', 'low', false),
    t('duplicate_trxid_check', 'Duplicate TrxID check', 'Deposits sharing the same TrxID (possible double-spend / fraud).', 'finance', [], {}, 'finance', 'low', false),
    t('user_risk_flags', 'User risk flags', 'Risk flags for one user (multi-account, velocity, high refunds) from live data.', 'security', ['user'], { user: { type: 'string', description: 'username or user id' } }, 'intel', 'low', false)
  ];
}
function v4SeedAiTools() {
  return dbList('/ai_tools').then(function (list) {
    var have = {};
    list.forEach(function (t) { have[t.id] = true; });
    var defs = v4AiToolDefs();
    /* Upsert missing tools only: never overwrite an admin's enabled flag. */
    var jobs = defs.filter(function (d) { return !have[d.id]; })
      .map(function (d) { return dbPut('/ai_tools/' + d.id, d); });
    return Promise.all(jobs).then(function () { return defs; });
  });
}
function v4ValidateInput(tool, input) {
  var schema = tool.inputSchema || {};
  var req = schema.required || [];
  var props = schema.properties || {};
  for (var i = 0; i < req.length; i++) {
    var f = req[i];
    if (input[f] === undefined || input[f] === null || input[f] === '') {
      return 'input.' + f + ' is required';
    }
  }
  var keys = Object.keys(props);
  for (var j = 0; j < keys.length; j++) {
    var k = keys[j];
    if (input[k] === undefined || input[k] === null) { continue; }
    var want = props[k].type;
    var got = Array.isArray(input[k]) ? 'array' : typeof input[k];
    if (want && got !== want) {
      return 'input.' + k + ' must be ' + want + ' (got ' + got + ')';
    }
  }
  return null;
}
function v4AiPreview(tool, input) {
  if (tool.id === 'send_notification') {
    return { action: 'Send notification',
      summary: 'Send "' + String(input.title || '') + '" to ' +
        String(input.user_id || 'all') + (input.body ? ' with body "' + String(input.body).slice(0, 120) + '"' : '') +
        '. This writes a bell-inbox row and attempts an FCM push.' };
  }
  if (tool.id === 'create_admin_task') {
    return { action: 'Create admin task',
      summary: 'Create task "' + String(input.title || '') + '"' +
        (input.detail ? ': ' + String(input.detail).slice(0, 120) : '') + '.' };
  }
  return { action: 'Run ' + tool.name,
    summary: 'Read-only: ' + tool.description + ' Input: ' + JSON.stringify(input) };
}
function v4AiExecute(tool, input, admin) {
  if (tool.id === 'revenue_summary') {
    return dailySummaryData().then(function (ds) { return { summary: ds.summary, anomalies: ds.anomalies }; });
  }
  if (tool.id === 'pending_money') {
    return Promise.all([dbList('/deposits'), dbList('/withdrawals')]).then(function (r) {
      var pd = r[0].filter(function (d) { return d.status === 'pending'; });
      var pw = r[1].filter(function (w) { return w.status === 'pending'; });
      return { pending_deposits: pd.length, pending_deposits_sum: sumAmt(pd),
        pending_withdrawals: pw.length, pending_withdrawals_sum: sumAmt(pw),
        total_waiting: sumAmt(pd) + sumAmt(pw) };
    });
  }
  if (tool.id === 'forecast_revenue') {
    return Promise.all([dbList('/deposits'), dbList('/transactions'), dbList('/users')])
      .then(function (r) { return assistantForecastData(r[0], r[1], r[2]); });
  }
  if (tool.id === 'churn_list') {
    return loadIntelData().then(function (D) { return { churn: assistantChurnList(D) }; });
  }
  if (tool.id === 'duplicate_trxid_check') {
    return dbList('/deposits').then(function (deps) {
      var groups = {};
      deps.forEach(function (d) {
        var k = String(d.txnid || '').toLowerCase();
        if (!k) { return; }
        (groups[k] = groups[k] || []).push(d);
      });
      var dups = Object.keys(groups).map(function (k) {
        return { txnid: k, count: groups[k].length, deposits: groups[k] };
      }).filter(function (x) { return x.count > 1; });
      return { duplicates: dups, total: dups.length };
    });
  }
  if (tool.id === 'user_lookup' || tool.id === 'user_risk_flags') {
    var q = String(input.user || '');
    return loadIntelData().then(function (D) {
      var u = null;
      D.users.forEach(function (x) {
        if (x.id === q || String(x.username || '').toLowerCase() === q.toLowerCase()) { u = x; }
      });
      if (!u) { throw new Error('User not found: ' + q); }
      var st = computeUserStats(u, D);
      if (tool.id === 'user_risk_flags') {
        return { user: publicUser(u), risk: st.risk, engagement: st.engagement,
          joins: st.joins, ltv: st.ltv };
      }
      return { user: publicUser(u), stats: st, wallet: walletOf(u) };
    });
  }
  if (tool.id === 'match_list') {
    return dbList('/matches').then(function (list) {
      if (input.status) { list = list.filter(function (m) { return m.status === input.status; }); }
      list = list.filter(function (m) { return m.status !== 'deleted'; });
      var limit = Math.max(1, Math.min(50, int(input.limit, 20)));
      return { matches: list.slice(0, limit).map(function (m) { return matchPublic(m, true); }), total: list.length };
    });
  }
  if (tool.id === 'send_notification') {
    return v4SendNotificationInternal(admin, String(input.title || ''),
      String(input.body || ''), String(input.user_id || 'all'),
      String(input.category || 'announcements')).then(function (n) {
      return { notification_id: n.id, user_id: n.user_id, title: n.title };
    });
  }
  if (tool.id === 'create_admin_task') {
    var tid = uid('tsk');
    var task = { id: tid, title: String(input.title || ''), detail: String(input.detail || ''),
      assignees: [], priority: String(input.priority || 'normal'), status: 'open',
      due_at: '', checklist: [], comments: [], progress: 0,
      created_by: admin.username, created_at: iso(), updated_at: iso() };
    return dbPut('/admin_tasks/' + tid, task).then(function () { return { task: task }; });
  }
  return Promise.reject(new Error('Tool has no implementation: ' + tool.id));
}
/* Write a notification row + best-effort FCM push, resolving a username
 * to a user id first. Shared by the notification endpoint, the AI
 * send_notification tool and alert broadcast. */
function v4SendNotificationInternal(admin, title, body, target, category) {
  if (!title) { return Promise.reject(new Error('title is required')); }
  var cat = NOTIF_CATEGORIES.indexOf(category) >= 0 ? category : 'announcements';
  var resolve = Promise.resolve(target || 'all');
  if (target && target !== 'all') {
    resolve = findUserById(target).then(function (u) {
      if (u) { return u.id; }
      return findUserByName(target).then(function (u2) {
        if (u2) { return u2.id; }
        return null;
      });
    });
  }
  return resolve.then(function (userId) {
    if (userId === null) { throw new Error('User not found: ' + target); }
    return writeNotification(userId, cat, title, body).then(function (n) {
      n.created_by = admin.username;
      return dbPatch('/notifications/' + n.id, { created_by: admin.username }).then(function () {
        audit('admin.notification_create', admin.id,
          'notification ' + n.id + ' to ' + userId + ' (' + cat + ')');
        fcmPushForNotification(n).catch(function () {});
        v4FireWebhooks('notification.create', { id: n.id, user_id: userId,
          title: title, body: body, category: cat });
        return n;
      });
    });
  });
}

/* ---- player lifecycle ---- */
function v4LifecycleStage(u, D, now) {
  var last = Date.parse(String(u.created_at || ''));
  var bump = function (t) {
    var tt = Date.parse(String(t || ''));
    if (!isNaN(tt) && tt > last) { last = tt; }
  };
  D.sessions.forEach(function (s) { if (s.user_id === u.id) { bump(s.created_at); } });
  D.parts.forEach(function (p) { if (p.user_id === u.id) { bump(p.join_time || p.created_at); } });
  D.txs.forEach(function (t) { if (t.user_id === u.id) { bump(t.created_at); } });
  var joins = D.parts.filter(function (p) { return p.user_id === u.id; }).length;
  var createdDays = Math.floor((now - Date.parse(String(u.created_at || ''))) / 86400000);
  var daysSilent = isNaN(last) ? createdDays : Math.floor((now - last) / 86400000);
  var stage;
  if (createdDays < 7 && joins === 0) { stage = 'new'; }
  else if (daysSilent < 14) { stage = 'active'; }
  else if (daysSilent < 30) { stage = 'idle'; }
  else if (daysSilent < 90) { stage = 'dormant'; }
  else { stage = 'churned'; }
  return { stage: stage, daysSilent: daysSilent, joins: joins };
}

/* ---- shared deposit / withdrawal executors (bulk + dual-approve reuse) ----
 * Same steps as the single-item handlers: wallet credit/debit + status
 * write + audit2 (+ notification on reject, + webhook on approve). */
function v4DoDepositApprove(d, a, ref) {
  var beforeDep = clone(d);
  return getSettings().then(function (s) {
    var bonus = depositBonusFor(d.amount, s.deposit_bonus);
    return applyWallet(d.user_id, function (w) {
      w.balance += d.amount;
      return { type: 'deposit', amount: d.amount, note: 'Deposit approved ' + d.txnid };
    }, { type: 'deposit', reference: d.txnid }).then(function () {
      var p = Promise.resolve();
      if (bonus > 0) {
        p = applyWallet(d.user_id, function (w) {
          w.balance += bonus; w.bonus += bonus;
          return { type: 'deposit_bonus', amount: bonus,
            note: 'Deposit bonus for ৳' + d.amount + ' deposit' };
        }, { type: 'deposit_bonus', reference: d.txnid });
      }
      return p.then(function () {
        d.status = 'approved'; d.payment_reference = ref || ''; d.updated_at = iso();
        d.approved_by = a.username; d.bonus = bonus;
        return dbPut('/deposits/' + d.id, d).then(function () {
          audit2('admin.deposit_approve', a.id, 'deposit ' + d.id + ' ' + d.amount +
            (bonus > 0 ? ' + bonus ' + bonus : '') + ' ref=' + (ref || ''), beforeDep, d);
          v4FireWebhooks('deposit.approve', { id: d.id, user_id: d.user_id,
            amount: d.amount, txnid: d.txnid || '' });
          return d;
        });
      });
    });
  });
}
function v4DoDepositReject(d, a, reason) {
  var beforeDep = clone(d);
  d.status = 'rejected'; d.updated_at = iso(); d.rejected_by = a.username;
  d.reject_reason = String(reason || '');
  return dbPut('/deposits/' + d.id, d).then(function () {
    var body = d.reject_reason.trim()
      ? d.reject_reason + ' — ৳' + num(d.amount, 0) + (d.txnid ? ' (TxnID ' + d.txnid + ')' : '')
      : 'Your deposit of ৳' + num(d.amount, 0) + ' was rejected. Contact support for details.';
    return writeNotification(d.user_id, 'wallet', 'Deposit rejected', body).then(function () {
      audit2('admin.deposit_reject', a.id, 'deposit ' + d.id + ' rejected', beforeDep, d);
      v4FireWebhooks('deposit.reject', { id: d.id, user_id: d.user_id,
        amount: d.amount, reason: d.reject_reason });
      return d;
    });
  });
}
function v4DoWithdrawApprove(w, a, ref) {
  var beforeWd = clone(w);
  return applyWallet(w.user_id, function (wal) {
    wal.held -= w.amount; wal.balance -= w.amount; wal.paid += w.amount;
    return { type: 'withdraw', amount: -w.amount, note: 'Withdraw approved ' + w.id };
  }, { type: 'withdraw', reference: w.id }).then(function () {
    w.status = 'approved'; w.updated_at = iso(); w.approved_by = a.username;
    w.payment_reference = String(ref || '');
    return dbPut('/withdrawals/' + w.id, w).then(function () {
      audit2('admin.withdraw_approve', a.id, 'withdraw ' + w.id + ' ' + w.amount, beforeWd, w);
      v4FireWebhooks('withdrawal.approve', { id: w.id, user_id: w.user_id, amount: w.amount });
      return w;
    });
  });
}
function v4DoWithdrawReject(w, a, reason) {
  var beforeWd = clone(w);
  return applyWallet(w.user_id, function (wal) {
    wal.held -= w.amount;
    return { type: 'withdraw_release', amount: 0, note: 'Withdraw rejected, hold released ' + w.id };
  }, { type: 'withdraw_release', reference: w.id }).then(function () {
    w.status = 'rejected'; w.updated_at = iso(); w.rejected_by = a.username;
    w.reject_reason = String(reason || '');
    return dbPut('/withdrawals/' + w.id, w).then(function () {
      var body = w.reject_reason.trim()
        ? w.reject_reason + ' — ৳' + num(w.amount, 0) + ' (Ref ' + w.id + ')'
        : 'Your withdrawal of ৳' + num(w.amount, 0) +
          ' was rejected and the amount was released back to your balance. Contact support for details.';
      return writeNotification(w.user_id, 'wallet', 'Withdrawal rejected', body).then(function () {
        audit2('admin.withdraw_reject', a.id, 'withdraw ' + w.id + ' rejected, hold released', beforeWd, w);
        v4FireWebhooks('withdrawal.reject', { id: w.id, user_id: w.user_id,
          amount: w.amount, reason: w.reject_reason });
        return w;
      });
    });
  });
}

/* ---- modules ---- */
function v4ModuleDefs() {
  var m = function (id, name, cat, perm, ver) {
    return { id: id, name: name, category: cat, permission: perm,
      version: ver, enabled: true, health: 'unknown' };
  };
  return [
    m('dashboard', 'Dashboard', 'core', 'dashboard', '3.1.0'),
    m('users', 'Users', 'core', 'users', '3.1.0'),
    m('wallet', 'Wallet', 'core', 'wallet', '3.1.0'),
    m('deposits', 'Deposits', 'core', 'deposits', '3.1.0'),
    m('withdrawals', 'Withdrawals', 'core', 'withdrawals', '3.1.0'),
    m('matches', 'Matches', 'core', 'matches', '3.1.0'),
    m('banners', 'Banners', 'core', 'banners', '3.1.0'),
    m('notices', 'Notices', 'core', 'notices', '3.1.0'),
    m('payments', 'Payments', 'core', 'payments', '3.1.0'),
    m('subadmins', 'Sub-admins', 'core', 'admin_create', '3.1.0'),
    m('settings', 'Settings', 'core', 'settings', '3.1.0'),
    m('logs', 'Logs', 'core', 'logs', '3.1.0'),
    m('command', 'Command Center', 'ultimate', 'command', '3.0.0'),
    m('intel', 'User Intelligence', 'ultimate', 'intel', '3.0.0'),
    m('tournaments', 'Tournaments', 'ultimate', 'tournaments', '3.0.0'),
    m('finance', 'Financial Intelligence', 'ultimate', 'finance', '3.0.0'),
    m('security', 'Security Center', 'ultimate', 'security', '3.0.0'),
    m('automation', 'Workflow Automation', 'ultimate', 'automation', '3.0.0'),
    m('support', 'Support Tickets', 'ultimate', 'support', '3.0.0'),
    m('performance', 'Performance Monitor', 'ultimate', 'performance', '3.0.0'),
    m('tasks', 'Task Manager', 'ultimate', 'tasks', '3.0.0'),
    m('datacenter', 'Data Center', 'ultimate', 'datacenter', '3.0.0'),
    m('audit', 'Audit Center', 'ultimate', 'audit', '3.0.0'),
    m('assistant', 'AI Assistant (Data Insights)', 'ultimate', 'assistant', '3.1.0'),
    m('assets', 'Asset Library', 'ultimate', 'assets', '3.0.0'),
    m('aitools', 'AI Super Brain', 'v4', 'aitools', '4.0.0'),
    m('esportsintel', 'Esports Intelligence', 'v4', 'esportsintel', '4.0.0'),
    m('playerexp', 'Player Experience', 'v4', 'playerexp', '4.0.0'),
    m('bi', 'Business Intelligence', 'v4', 'bi', '4.0.0'),
    m('devtools', 'Developer Toolkit', 'v4', 'devtools', '4.0.0'),
    m('plugins', 'Plugin Studio', 'v4', 'plugins', '4.0.0'),
    m('palette', 'Command Palette', 'v4', 'palette', '4.0.0'),
    m('events', 'Event Engine', 'v4', 'events', '4.0.0'),
    m('workspaces', 'Admin Experience', 'v4', 'workspaces', '4.0.0'),
    m('security2', 'Security Center 2', 'v4', 'security2', '4.0.0'),
    m('autoverify', 'Auto Verify', 'v4', 'autoverify', '4.0.0')
  ];
}
function v4SeedModules() {
  return dbList('/modules').then(function (list) {
    var have = {};
    list.forEach(function (m) { have[m.id] = true; });
    var defs = v4ModuleDefs();
    /* Upsert missing modules only: never overwrite an admin's enabled flag. */
    var jobs = defs.filter(function (d) { return !have[d.id]; })
      .map(function (d) { return dbPut('/modules/' + d.id, d); });
    return Promise.all(jobs).then(function () { return defs; });
  });
}
var V4_MODULE_NODES = { users: 'users', wallet: 'users', deposits: 'deposits',
  withdrawals: 'withdrawals', matches: 'matches', banners: 'banners',
  notices: 'notices', payments: 'settings', subadmins: 'admins',
  settings: 'settings', logs: 'logs', command: 'logs', intel: 'users',
  tournaments: 'tournaments', finance: 'transactions', security: 'security_events',
  automation: 'automations', support: 'tickets', performance: 'perf_metrics',
  tasks: 'admin_tasks', datacenter: 'transactions', audit: 'logs',
  assistant: 'assistant_history', assets: 'images', dashboard: 'users',
  aitools: 'ai_tools', esportsintel: 'matches', playerexp: 'users',
  bi: 'bi_metrics', devtools: 'webhooks', plugins: 'modules',
  palette: 'palette_commands', events: 'alert_rules', workspaces: 'workspaces',
  security2: 'dual_approvals', autoverify: 'received_payments' };
/* v4 modules do not live at /admin/<id>.php — map each to its real route. */
var V4_MODULE_ROUTES = {
  dashboard: 'GET /admin/dashboard.php', users: 'GET /admin/users.php',
  wallet: 'POST /admin/wallet/adjust.php', deposits: 'GET /admin/deposits.php',
  withdrawals: 'GET /admin/withdrawals.php', matches: 'GET /admin/matches.php',
  banners: 'GET /admin/banners.php', notices: 'GET /admin/notices.php',
  payments: 'GET /admin/settings.php', subadmins: 'GET /admin/subadmins.php',
  settings: 'GET /admin/settings.php', logs: 'GET /admin/logs.php',
  assistant: 'GET /admin/assistant/daily.php',
  aitools: 'GET /admin/ai/tools.php',
  esportsintel: 'GET /admin/esports/players.php',
  playerexp: 'GET /admin/players/lifecycle.php',
  bi: 'GET /admin/bi/growth.php', devtools: 'GET /admin/dev/health.php',
  plugins: 'GET /admin/modules.php',
  palette: 'GET /admin/palette/search.php', events: 'GET /admin/alerts.php',
  workspaces: 'GET /admin/workspaces.php',
  security2: 'GET /admin/security/policies.php',
  autoverify: 'GET /admin/payments/status.php' };
function v4ModuleHealth(mod) {
  /* A module's route exists when any handler requires its permission
   * (derived from the live route table), or its mapped route exists. */
  var routeExists = false;
  var perm = mod.permission || '';
  if (perm) {
    var keys = Object.keys(adminHandlers);
    for (var i = 0; i < keys.length; i++) {
      var src2 = '';
      try { src2 = adminHandlers[keys[i]].toString(); } catch (e) { src2 = ''; }
      if (src2.indexOf("requireAdmin(req, res, '" + perm + "')") >= 0) {
        routeExists = true; break;
      }
    }
  }
  if (!routeExists) {
    routeExists = !!adminHandlers['GET /admin/' + mod.id + '.php'] ||
      !!adminHandlers['GET /admin/' + mod.id + '/daily.php'] ||
      !!(V4_MODULE_ROUTES[mod.id] && adminHandlers[V4_MODULE_ROUTES[mod.id]]);
  }
  var node = V4_MODULE_NODES[mod.id] || 'logs';
  return dbList('/' + node).then(function (rows) {
    return { module: mod.id, name: mod.name, enabled: mod.enabled !== false,
      route_exists: routeExists, primary_node: node, rows: rows.length,
      status: (mod.enabled !== false && routeExists) ? 'ok' : 'degraded',
      checked_at: iso() };
  }).catch(function () {
    return { module: mod.id, name: mod.name, enabled: mod.enabled !== false,
      route_exists: routeExists, primary_node: node, rows: 0,
      status: 'unknown', checked_at: iso() };
  });
}

/* ---- webhooks (best-effort, never blocks the main call) ---- */
function v4WebhookPost(url, payload) {
  return new Promise(function (resolve) {
    var u;
    try { u = new URL(url); } catch (e) { resolve({ ok: false, error: 'bad url' }); return; }
    var body = JSON.stringify(payload);
    var mod = u.protocol === 'http:' ? http : https;
    var req = mod.request({ method: 'POST', hostname: u.hostname,
      port: u.port ? parseInt(u.port, 10) : (u.protocol === 'http:' ? 80 : 443),
      path: u.pathname + (u.search || ''),
      headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) },
      timeout: 5000 }, function (res) {
      var chunks = [];
      res.on('data', function (d) { chunks.push(d); });
      res.on('end', function () {
        resolve({ ok: res.statusCode >= 200 && res.statusCode < 300,
          http_status: res.statusCode,
          reply: Buffer.concat(chunks).toString('utf8').slice(0, 500) });
      });
    });
    req.on('timeout', function () { try { req.destroy(new Error('timeout')); } catch (e) {} });
    req.on('error', function (e) { resolve({ ok: false, error: e.message || 'request error' }); });
    req.write(body);
    req.end();
  });
}
function v4DeliverWebhook(wh, event, payload) {
  var full = { event: event, at: iso(), data: payload };
  return v4WebhookPost(wh.url, full).then(function (r) {
    var id = uid('wd');
    var row = { id: id, webhook_id: wh.id, event: event,
      http_status: r.http_status || 0, ok: !!r.ok,
      error: r.error || '', at: iso() };
    return dbPut('/webhook_deliveries/' + id, row).then(function () { return row; });
  });
}
function v4FireWebhooks(event, payload) {
  dbList('/webhooks').then(function (list) {
    list.filter(function (w) { return (w.events || []).indexOf(event) >= 0; })
      .forEach(function (w) {
        v4DeliverWebhook(w, event, payload).catch(function () {});
      });
  }).catch(function () {});
}

/* ---- alert metrics + v4 tick extension (called from the automation tick) ---- */
function v4AlertMetricValue(metric) {
  var now = Date.now();
  if (metric === 'pending_deposits_count' || metric === 'pending_deposits_value') {
    return dbList('/deposits').then(function (deps) {
      var pend = deps.filter(function (d) { return d.status === 'pending'; });
      return metric === 'pending_deposits_count' ? pend.length : sumAmt(pend);
    });
  }
  if (metric === 'failed_logins_1h') {
    return dbList('/security_events').then(function (secs) {
      return secs.filter(function (s) {
        return s.type === 'failed_login' &&
          Date.parse(String(s.created_at || '')) >= now - 3600 * 1000;
      }).length;
    });
  }
  if (metric === 'unverified_matches') {
    return Promise.all([dbList('/matches'), dbList('/results')]).then(function (r) {
      var matches = r[0], results = r[1];
      var n = 0;
      matches.forEach(function (m) {
        if (m.status === 'deleted' || m.results_submitted) { return; }
        if (results.some(function (x) { return x.match_id === m.id; })) { return; }
        var start = parseMatchTime(m.timeanddate || '');
        if (!isNaN(start) && start < now) { n++; }
      });
      return n;
    });
  }
  if (metric === 'refund_24h') {
    return dbList('/transactions').then(function (txs) {
      return txs.filter(function (t) {
        return t.type === 'refund' &&
          Date.parse(String(t.created_at || '')) >= now - 24 * 3600 * 1000;
      }).length;
    });
  }
  return Promise.resolve(null);
}
function v4RunTick() {
  var out = { alerts_created: 0, reports_created: 0 };
  return Promise.all([dbList('/alert_rules'), dbList('/alerts')]).then(function (r) {
    var rules = r[0].filter(function (x) { return x.enabled !== false; });
    var open = r[1].filter(function (x) { return x.state === 'open'; });
    var chain = Promise.resolve();
    rules.forEach(function (rule) {
      chain = chain.then(function () {
        return v4AlertMetricValue(rule.metric).then(function (value) {
          if (value === null || value === undefined) { return; }
          var hit = rule.operator === 'gt' ? value > rule.threshold :
            rule.operator === 'gte' ? value >= rule.threshold :
            rule.operator === 'lt' ? value < rule.threshold :
            value === rule.threshold;
          if (!hit) { return; }
          var dup = open.some(function (x) {
            return x.rule_id === rule.id && x.metric === rule.metric;
          });
          if (dup) { return; }
          var id = uid('al');
          var row = { id: id, rule_id: rule.id, rule_name: rule.name,
            metric: rule.metric, operator: rule.operator, threshold: rule.threshold,
            value: value, severity: rule.severity || 'warning', state: 'open',
            created_at: iso() };
          return dbPut('/alerts/' + id, row).then(function () {
            out.alerts_created++;
            open.push(row);
            v4FireWebhooks('alert.create', row);
          });
        });
      });
    });
    return chain;
  }).then(function () {
    return Promise.all([dbList('/bi_schedules'), dbList('/bi_templates')]).then(function (r) {
      var schedules = r[0], templates = r[1];
      var byId = {};
      templates.forEach(function (t) { byId[t.id] = t; });
      var now = Date.now();
      var chain = Promise.resolve();
      schedules.forEach(function (s) {
        chain = chain.then(function () {
          var t = byId[s.template_id];
          if (!t) { return; }
          var gap = s.frequency === 'weekly' ? 7 * 86400000 : 24 * 3600000;
          var last = Date.parse(String(s.last_run_at || ''));
          if (!isNaN(last) && now - last < gap) { return; }
          return dailySummaryData().then(function (ds) {
            var id = uid('br');
            var row = { id: id, template_id: t.id, template_name: t.name,
              frequency: s.frequency, sections: t.sections || [],
              summary: ds.summary, generated_at: iso(), created_at: iso() };
            return dbPut('/bi_reports/' + id, row).then(function () {
              out.reports_created++;
              return dbPatch('/bi_schedules/' + s.id, { last_run_at: iso() });
            });
          });
        });
      });
      return chain;
    });
  }).then(function () {
    return v4AutoVerifySweep().then(function (av) { out.auto_verify = av; });
  }).then(function () {
    return nexusVerifySweep().then(function (nv) { out.nexus_verify = nv; });
  }).then(function () { return out; }).catch(function () { return out; });
}

/* ---- dev: real error dictionary from this file's errJson call sites ---- */
function v4ErrorDictionary() {
  var src = '';
  try { src = require('fs').readFileSync(__filename, 'utf8'); } catch (e) { return []; }
  var lines = src.split('\n');
  var seen = {}, out = [];
  lines.forEach(function (line, i) {
    var m = line.match(/errJson\(res,\s*(\d+),\s*'((?:[^'\\]|\\.)*)'/);
    if (!m) { return; }
    var key = m[1] + '|' + m[2];
    if (seen[key]) { return; }
    seen[key] = true;
    out.push({ code: parseInt(m[1], 10), message: m[2], where: 'server.js:' + (i + 1) });
  });
  out.sort(function (x, y) { return x.code - y.code || String(x.message).localeCompare(String(y.message)); });
  return out;
}

/* ---- dev: troubleshooting knowledge base (real issues from this project) ---- */
var V4_KB = [
  { symptom: 'User app shows "Error parsing wallet data" / crashes on wallet screen',
    cause: 'The v3.0 app AES-decrypts the wallet `data` field; plain JSON returns NULL from its decrypt().',
    fix: 'The backend formats wallet/withdraw `data` per session app marker (v3 = Base64 AES-128-ECB, .managed = plain JSON). Never serve one format to both apps.',
    related_endpoint: '/get_wallet.php' },
  { symptom: 'My Matches shows a joined match 7-9 times on scroll',
    cause: 'The endpoint ignored page/limit, so every page returned the full list.',
    fix: 'Slice results by page/limit server-side; page 2+ returns [] when data runs out. Fixed in backend v2.2.4.',
    related_endpoint: '/get_my_matches.php' },
  { symptom: 'Joining the same match twice charges the entry fee twice',
    cause: 'Join was not idempotent.',
    fix: 'Repeat join returns 200 success with already_joined:true and charges nothing. Fixed in backend v2.2.2.',
    related_endpoint: '/join_match.php' },
  { symptom: 'Support screen crashes the app when tapped',
    cause: 'support_number was a bare phone number (01817850826); the app opened it with ACTION_VIEW and no try/catch.',
    fix: 'support_number must always be a full wa.me URI (https://wa.me/8801817850826). Never save a bare number again.',
    related_endpoint: 'GET /admin/settings.php' },
  { symptom: 'Match countdown never starts / shows wrong time',
    cause: 'The app parses date + " " + time as "yyyy-MM-dd hh:mm a" (12-hour + AM/PM).',
    fix: 'Always store time as e.g. "2026-12-10 09:00 AM". The backend normalizes variants on write and read.',
    related_endpoint: 'POST /admin/matches.php' },
  { symptom: 'Admin sent a Notice but users got no home-screen push',
    cause: 'A Notice is an in-app dialog only; only Notifications go to the home screen.',
    fix: 'Use Notifications (not Notices) for anything that must reach the home screen. Bell inbox is the fallback.',
    related_endpoint: 'POST /admin/notifications.php' },
  { symptom: 'Users on the new app build get no home-screen push',
    cause: 'FCM tokens from the old Firebase project died after the FCM migration to as-anamul.',
    fix: 'Users must log in on FIXED3+ (new google-services.json) so a fresh token registers; old tokens are pruned on dead-token reports.',
    related_endpoint: 'POST /admin/notifications.php' },
  { symptom: 'Password-reset OTP never works / only the newest code works',
    cause: 'Each OTP send overwrites the previous code; only the LATEST code is valid. OTP emails also land in Gmail SPAM.',
    fix: 'Tell the user to use only the latest code and to check Spam. Backend must use x-provider: smtp (never gmail) with EmailUX.',
    related_endpoint: '/send_otp.php' },
  { symptom: 'App update dialog never appears / shows stale version',
    cause: 'The app reads update_info from settings; a missing or stale app_update block means no update is offered.',
    fix: 'Set settings.app_update (latest_version, latest_code, force_update, link) and verify GET /get_app_update.php returns it.',
    related_endpoint: '/get_app_update.php' },
  { symptom: 'Admin login fails after ~12h although the app looks logged in',
    cause: 'Admin sessions expired after 12h while the app kept the token.',
    fix: 'Admin sessions now last 30 days. A 401 means re-login; do not retry the same token.',
    related_endpoint: 'POST /admin/login.php' }
];


/* ---------------- NEXUS GATEWAY AUTO-VERIFY (v4.0.3) ----------------
 * KBD is the FIRST app wired to Nexus — the wiring is generic: any app
 * connects the same way (own Nexus application + per-app API key, see
 * Nexus API.md "External API v1"). Nexus is the source of truth for
 * whether a real payment SMS matched; this backend never invents a
 * verification. Env: KBD_NEXUS_API_KEY (secret, Render env only — never
 * hardcode it, never log it), KBD_NEXUS_API_URL (default the live Nexus
 * URL; http: only for local test stubs), KBD_NEXUS_WEBHOOK_SECRET
 * (optional shared secret for the Nexus push — same value as Nexus
 * NEXUS_PUSH_SECRET; when set, push signatures are verified; when
 * unset, pushes are accepted as unverified TRIGGERS only and every
 * action is re-verified against Nexus with the API key first).
 * Speed (v4.0.3): verification is now INSTANT, three paths, in order —
 *  (1) PUSH: Nexus POSTs /nexus/webhook the moment a payment matches /
 *      mismatches / is rejected (SMS-time AND create-time), and this
 *      backend verifies + approves within seconds.
 *  (2) SYNC: deposit submit links to Nexus and verifies immediately
 *      (bounded 8s wait) — the SMS usually arrived before the user
 *      submitted the TrxID, so the create already matched it.
 *  (3) TICK: the 10-minute automation tick sweep remains as a
 *      safety-net fallback for anything the push + sync paths miss.
 * If the key is unset or Nexus is unreachable, deposits keep working
 * exactly as before (pending + manual/admin approval) — Nexus can
 * never lose or block a deposit. */
var NEXUS_DEFAULT_URL = 'https://nexus-gateway-56dk.onrender.com';
function nexusBase() {
  return String(process.env.KBD_NEXUS_API_URL || NEXUS_DEFAULT_URL).replace(/\/+$/, '');
}
function nexusKey() { return String(process.env.KBD_NEXUS_API_KEY || ''); }
/* One Nexus JSON call. Resolves {status, json} on HTTP 2xx with ok:true;
 * rejects otherwise (network error, timeout, non-2xx). The API key is
 * never logged or included in any error. */
function nexusCall(method, path, body) {
  return new Promise(function (resolve, reject) {
    var key = nexusKey();
    if (!key) { reject(new Error('nexus key not configured')); return; }
    var payload = body ? JSON.stringify(body) : '';
    var u;
    try { u = new URL(nexusBase() + path); }
    catch (e) { reject(new Error('bad nexus url')); return; }
    var mod = u.protocol === 'http:' ? http : https;
    var req = mod.request({
      method: method,
      hostname: u.hostname,
      port: u.port ? parseInt(u.port, 10) : (u.protocol === 'http:' ? 80 : 443),
      path: u.pathname + (u.search || ''),
      headers: {
        'Content-Type': 'application/json',
        'Accept': 'application/json',
        'X-API-Key': key,
        'Content-Length': Buffer.byteLength(payload)
      }
    }, function (res) {
      var chunks = [];
      res.on('data', function (d) { chunks.push(d); });
      res.on('end', function () {
        var reply = Buffer.concat(chunks).toString('utf8');
        var j = null;
        try { j = JSON.parse(reply); } catch (e) { j = null; }
        if (res.statusCode >= 200 && res.statusCode < 300 && j && j.ok) {
          resolve({ status: res.statusCode, json: j });
        } else {
          reject(new Error('nexus HTTP ' + res.statusCode));
        }
      });
    });
    req.setTimeout(30000, function () {
      try { req.destroy(new Error('nexus request timeout')); } catch (e) {}
    });
    req.on('error', function (e) { reject(new Error('nexus request failed')); });
    if (payload) { req.write(payload); }
    req.end();
  });
}
/* Create the matching Nexus payment for a KBD deposit. Resolves the
 * Nexus payment object, or null when Nexus is unavailable / the key is
 * missing. A Nexus REJECTED payment (duplicate / invalid TrxID) is a
 * real answer, not a failure — it is returned so the sweep can act. */
function nexusCreatePayment(dep, receiver) {
  if (!nexusKey()) { return Promise.resolve(null); }
  return nexusCall('POST', '/api/v1/payments', {
    provider: dep.method, trxid: dep.txnid, amount: num(dep.amount, 0),
    sender_number: dep.sender_number || '', receiver_account: receiver || ''
  }).then(function (r) { return (r.json && r.json.payment) || null; })
  .catch(function () { return null; });
}
/* Ask Nexus whether the payment behind a KBD deposit was verified.
 * Resolves {verified, status, ...} or null when Nexus is unreachable. */
function nexusVerifyPayment(dep) {
  return nexusCall('POST', '/api/v1/payments/verify',
    { trxid: dep.txnid, provider: dep.method })
    .then(function (r) { return r.json || null; })
    .catch(function () { return null; });
}
/* Full Nexus payment detail (status + mismatch flags + reject reason)
 * for a KBD deposit — scoped to THIS deposit's own Nexus payment via
 * ?payment_id=, so a later duplicate record for the same TrxID can
 * never be mistaken for this deposit's payment. Resolves the payment
 * object or null. */
function nexusPaymentDetail(dep) {
  var path = '/api/v1/payments/' + encodeURIComponent(String(dep.txnid || ''));
  if (dep.nexus_payment_id) { path += '?payment_id=' + encodeURIComponent(String(dep.nexus_payment_id)); }
  return nexusCall('GET', path)
    .then(function (r) { return (r.json && r.json.payment) || null; })
    .catch(function () { return null; });
}
/* Link a fresh KBD deposit to Nexus (fire-and-forget from
 * depositRequest). Never throws, never delays the user response.
 * Stores nexus_payment_id + nexus_status on the deposit row so the
 * sweep can verify it. On transport failure the deposit is left
 * unlinked with nexus_link_attempted_at stamped — the sweep retries
 * the create (bounded: once per hour) so a cold/slow Nexus cannot
 * silently strand a deposit. */
function nexusLinkDeposit(dep, settings) {
  if (!nexusKey()) { return Promise.resolve(); }
  var p = ((settings || {}).payment || {});
  var receiver = p[dep.method] || '';
  return nexusCreatePayment(dep, receiver).then(function (pay) {
    if (!pay) {
      return dbPatch('/deposits/' + dep.id, { nexus_link_attempted_at: iso(), nexus_link_error: 'unavailable' }).catch(function () {});
    }
    var patch = { nexus_payment_id: pay.id, nexus_status: pay.status, nexus_linked_at: iso() };
    if (pay.status === 'REJECTED') { patch.nexus_reject_reason = pay.reject_reason || pay.error_code || ''; }
    return dbPatch('/deposits/' + dep.id, patch).catch(function () {});
  }).catch(function () {
    return dbPatch('/deposits/' + dep.id, { nexus_link_attempted_at: iso(), nexus_link_error: 'unavailable' }).catch(function () {});
  });
}
var V4_NEXUS_ADMIN = { id: 'nexus-verify', username: 'nexus-verify' };
/* Nexus sweep (runs from the automation tick, after the SMS sweep).
 * For every pending KBD deposit with a Nexus linkage: ask Nexus.
 *  verified=true            -> approve via the shared executor (the
 *    sweep re-reads the deposit and requires status 'pending', so a
 *    second tick can never double-credit) + user notification + audit.
 *  Nexus REJECTED duplicate -> reject "এই TrxID আগেই ব্যবহার হয়েছে".
 *  Nexus REJECTED invalid   -> reject "TrxID সঠিক নয়".
 *  Nexus REJECTED other     -> leave pending for a human (never guess).
 *  PENDING_REVIEW + mismatch flags -> flag auto_verify_flag (same shape
 *    as the SMS sweep) + audit, leave pending. Never auto-approve or
 *    auto-reject on a mismatch.
 *  Nexus unreachable        -> leave pending, count unavailable.
 * Unlinked pending deposits (create failed at deposit time, or created
 * before the key was set) are retried for a Nexus create first —
 * bounded to deposits < 24h old and at most once per hour each. */
function nexusVerifySweep() {
  var out = { checked: 0, approved: 0, rejected: 0, flagged: 0,
    left_pending: 0, unavailable: 0, linked: 0, skipped_no_key: false };
  var now = Date.now();
  return dbList('/deposits').then(function (deps) {
    var pending = deps.filter(function (d) { return d.status === 'pending'; });
    var linked = pending.filter(function (d) { return !!d.nexus_payment_id; });
    var unlinked = pending.filter(function (d) {
      if (d.nexus_payment_id) { return false; }
      if (d.auto_verify_flag) { return false; }
      var created = Date.parse(String(d.created_at || ''));
      if (isNaN(created) || now - created > 24 * 3600 * 1000) { return false; }
      var lastTry = Date.parse(String(d.nexus_link_attempted_at || ''));
      if (!isNaN(lastTry) && now - lastTry <= 3600 * 1000) { return false; }
      return true;
    });
    if (!linked.length && !unlinked.length) { return out; }
    if (!nexusKey()) {
      out.skipped_no_key = true;
      out.left_pending = linked.length + unlinked.length;
      console.error('[nexus] KBD_NEXUS_API_KEY is not set — ' + out.left_pending + ' pending deposit(s) left for manual review');
      return out;
    }
    var chain = Promise.resolve();
    /* (0) Retry the Nexus create for unlinked deposits, then verify
     * them in the same pass when the create succeeds. */
    unlinked.forEach(function (dep) {
      chain = chain.then(function () {
        return dbGet('/deposits/' + safeKey(dep.id)).then(function (d) {
          if (!d || d.status !== 'pending' || d.nexus_payment_id) { return; }
          return getSettings().then(function (s) {
            return nexusLinkDeposit(d, s).then(function () {
              return dbGet('/deposits/' + safeKey(d.id));
            }).then(function (d2) {
              if (d2 && d2.nexus_payment_id) { out.linked++; return nexusVerifyOne(d2, out); }
              out.left_pending++;
            });
          });
        });
      });
    });
    linked.forEach(function (dep) {
      chain = chain.then(function () { return nexusVerifyOne(dep, out); });
    });
    return chain.then(function () { return out; });
  }).catch(function (e) {
    console.error('[nexus] sweep error: ' + (e && e.message || e));
    return out;
  });
}
/* Verify ONE pending deposit against Nexus. Re-reads the row first and
 * acts only while it is still pending. Returns a promise; never throws. */
function nexusVerifyOne(dep, out) {
  return dbGet('/deposits/' + safeKey(dep.id)).then(function (d) {
    if (!d || d.status !== 'pending') { return; }
    if (d.auto_verify_flag) { out.left_pending++; return; }
    if (!d.nexus_payment_id) { out.left_pending++; return; }
    out.checked++;
    return nexusVerifyPayment(d).then(function (vr) {
      if (!vr) {
        out.unavailable++; out.left_pending++;
        return;
      }
      /* Branch on THIS deposit's own Nexus payment (payment_id-scoped
       * detail), not on the verify status alone: the verify answer is
       * about the TrxID across the app, while the detail is about the
       * payment this deposit created. A REJECTED own-payment is always
       * a reject; an approval needs BOTH verified=true AND this
       * payment SMS_MATCHED + credited — a TrxID credited under a
       * different record must never auto-approve this deposit. */
      return nexusPaymentDetail(d).then(function (det) {
        if (!det) {
          audit('nexus_verify.no_detail', 'nexus-verify',
            'deposit ' + d.id + ' Nexus detail unavailable — left pending');
          out.left_pending++;
          return;
        }
        if (det.status === 'REJECTED') {
          var reason = det.reject_reason || det.error_code || '';
          if (reason === 'duplicate_trxid' || reason === 'DUPLICATE_TRXID') {
            return v4DoDepositReject(d, V4_NEXUS_ADMIN, 'এই TrxID আগেই ব্যবহার হয়েছে').then(function () {
              audit('nexus_verify.reject_duplicate', 'nexus-verify',
                'deposit ' + d.id + ' auto-rejected: duplicate TrxID ' + d.txnid);
              out.rejected++;
            });
          }
          if (reason === 'invalid_trxid_format' || reason === 'INVALID_TRXID') {
            return v4DoDepositReject(d, V4_NEXUS_ADMIN, 'TrxID সঠিক নয়').then(function () {
              audit('nexus_verify.reject_format', 'nexus-verify',
                'deposit ' + d.id + ' auto-rejected: bad TrxID format for ' + d.method);
              out.rejected++;
            });
          }
          audit('nexus_verify.rejected_other', 'nexus-verify',
            'deposit ' + d.id + ' Nexus REJECTED (' + reason + ') — left pending for manual review');
          out.left_pending++;
          return;
        }
        if (vr.verified === true && det.status === 'SMS_MATCHED' && det.credited === true) {
          return v4DoDepositApprove(d, V4_NEXUS_ADMIN, '').then(function () {
            return writeNotification(d.user_id, 'wallet', 'Deposit approved',
              'Your deposit of ৳' + num(d.amount, 0) + ' via ' + d.method +
              ' (TxnID ' + d.txnid + ') was verified via Nexus and approved.').then(function () {
              audit('nexus_verify.approve', 'nexus-verify',
                'deposit ' + d.id + ' auto-approved via Nexus: ' + d.method + ' ' + d.txnid + ' ৳' + num(d.amount, 0));
              out.approved++;
            });
          });
        }
        if (vr.verified === true) {
          /* The TrxID was credited under a DIFFERENT Nexus record than
           * this deposit's own payment. Never auto-approve on another
           * record's credit — a human decides. */
          audit('nexus_verify.verified_other', 'nexus-verify',
            'deposit ' + d.id + ' TrxID credited under another Nexus record (own payment ' + det.status + ') — left pending');
          out.left_pending++;
          return;
        }
        if (det.status === 'PENDING_REVIEW') {
          var flags = det.flags || {};
          var freason = flags.amount_mismatch ? 'amount_mismatch'
            : (flags.sender_mismatch ? 'sender_mismatch'
            : (flags.receiver_mismatch ? 'receiver_mismatch' : ''));
          if (freason) {
            var flag = { expected: num(d.amount, 0), reason: freason, at: iso(), nexus_payment_id: d.nexus_payment_id };
            /* NOTE: no 'received' amount on this flag — the Nexus v1
             * payment detail carries the payment amount (== expected),
             * not the SMS amount; the SMS amount is visible in the
             * Nexus panel under SMS Events. Do not invent one here. */
            return dbPatch('/deposits/' + d.id, { auto_verify_flag: flag }).then(function () {
              audit('nexus_verify.' + freason, 'nexus-verify',
                'deposit ' + d.id + ' (' + d.txnid + ') Nexus mismatch: ' + freason + ' — NOT credited, flagged for manual review');
              out.flagged++;
            });
          }
          out.left_pending++;
          return;
        }
        /* SMS_MATCHED but not credited (Nexus auto-approve off) or any
         * other status: a match without a credit is not an approval. */
        audit('nexus_verify.no_decision', 'nexus-verify',
          'deposit ' + d.id + ' Nexus status ' + det.status + ' — left pending');
        out.left_pending++;
      });
    });
  }).catch(function () { out.left_pending++; });
}

/* ---------------- NEXUS INSTANT PUSH RECEIVER (v4.0.3) ----------------
 * POST /nexus/webhook — Nexus calls this the moment a payment matches,
 * mismatches, or is rejected (SMS-time and create-time). The push body
 * is NEVER trusted for the credit decision: whatever arrives, this
 * handler only ever runs nexusVerifyOne(), which re-reads the deposit
 * and re-verifies the payment against Nexus with the API key before
 * approving / rejecting / flagging anything. A forged or replayed push
 * therefore cannot credit a wallet — at worst it triggers one extra
 * Nexus lookup for a deposit that is already decided.
 * Signature (when KBD_NEXUS_WEBHOOK_SECRET is set): header
 * X-Nexus-Signature: sha256=<hex>, hex = HMAC-SHA256(SHA256(secret),
 * raw_body) — the same convention as Nexus registered webhooks. A bad
 * or missing signature is a 401 and the push is ignored. When the
 * secret is unset the endpoint still accepts pushes (the API
 * re-verification above is the real authentication) and logs a warning.
 * The 200 ack is sent immediately; verification runs async so a slow
 * Nexus can never make Nexus's 5s push timeout fail the delivery.
 * Rate limit: 60 pushes/min per IP — a flood of unknown payment_ids
 * costs at most one deposits scan each, never a Nexus call. */
var NEXUS_WEBHOOK_RATE = {};
function nexusWebhookSecret() { return String(process.env.KBD_NEXUS_WEBHOOK_SECRET || ''); }
function nexusVerifyPushSignature(raw, sigHeader) {
  var secret = nexusWebhookSecret();
  if (!secret) { return true; }
  var sig = String(sigHeader || '');
  if (sig.indexOf('sha256=') !== 0) { return false; }
  var keyHex = crypto.createHash('sha256').update(secret, 'utf8').digest('hex');
  var expect = crypto.createHmac('sha256', keyHex).update(String(raw || ''), 'utf8').digest('hex');
  var got = sig.slice(7);
  if (got.length !== expect.length) { return false; }
  try { return crypto.timingSafeEqual(Buffer.from(got, 'utf8'), Buffer.from(expect, 'utf8')); }
  catch (e) { return false; }
}
function nexusWebhookHandler(req, res, body, raw) {
  var now = Date.now();
  var ip = req.headers['x-forwarded-for'] || req.socket.remoteAddress || 'unknown';
  var win = NEXUS_WEBHOOK_RATE[ip];
  if (!win || now - win.start > 60000) { win = NEXUS_WEBHOOK_RATE[ip] = { start: now, n: 0 }; }
  win.n++;
  if (win.n > 60) { return errJson(res, 429, 'Too many webhook pushes'); }
  var b = isObj(body) ? body : {};
  var event = String(b.event || '');
  if (!nexusVerifyPushSignature(raw, req.headers['x-nexus-signature'])) {
    console.error('[nexus-push] rejected push with bad signature, event=' + event);
    return errJson(res, 401, 'Invalid webhook signature');
  }
  if (!nexusWebhookSecret()) {
    console.error('[nexus-push] WARNING: KBD_NEXUS_WEBHOOK_SECRET is not set — accepting unverified push as trigger only (action still re-verified via Nexus API)');
  }
  if (event === 'test' || !event) { return ok(res, { received: true, action: 'ignored' }); }
  if (['payment_matched', 'payment_verified', 'payment_failed'].indexOf(event) < 0) {
    return ok(res, { received: true, action: 'ignored' });
  }
  var pay = isObj(b.payment) ? b.payment : {};
  var payId = String(pay.id || '');
  var trxid = String(pay.trxid || '');
  var provider = String(pay.provider || '').toLowerCase();
  if (!payId && !trxid) { return ok(res, { received: true, action: 'ignored' }); }
  /* Ack first, verify after — Nexus times out pushes at 5s. */
  ok(res, { received: true, action: 'verify' });
  var out = { checked: 0, approved: 0, rejected: 0, flagged: 0, left_pending: 0, unavailable: 0, linked: 0 };
  dbList('/deposits').then(function (all) {
    var dep = null;
    var i;
    if (payId) {
      for (i = 0; i < all.length; i++) {
        if (all[i].status === 'pending' && String(all[i].nexus_payment_id || '') === payId) { dep = all[i]; break; }
      }
    }
    if (dep) { return dep; }
    /* Race cover: the push can arrive before the deposit-submit link
     * patch lands (Nexus fires at create-time, KBD patches the id
     * after the create returns). Fall back to method+TrxID, which
     * uniquely identifies the deposit, and link it now. */
    if (provider && trxid) {
      return v4FindPendingDeposit(provider, trxid).then(function (d2) {
        if (!d2) { return null; }
        if (!d2.nexus_payment_id && payId) {
          return dbPatch('/deposits/' + d2.id, { nexus_payment_id: payId, nexus_status: pay.status || '' }).then(function () {
            d2.nexus_payment_id = payId;
            return d2;
          }).catch(function () { return d2; });
        }
        return d2;
      });
    }
    return null;
  }).then(function (dep) {
    if (!dep) {
      console.error('[nexus-push] ' + event + ' — no pending KBD deposit for Nexus payment ' + (payId || trxid));
      return;
    }
    return nexusVerifyOne(dep, out).then(function () {
      console.error('[nexus-push] ' + event + ' deposit ' + dep.id + ' -> approved=' + out.approved +
        ' rejected=' + out.rejected + ' flagged=' + out.flagged + ' left_pending=' + out.left_pending +
        ' unavailable=' + out.unavailable);
    });
  }).catch(function (e) {
    console.error('[nexus-push] handler error: ' + (e && e.message || e));
  });
}

/* ---------------- v4.0 AUTO VERIFY HELPERS ----------------
 * SMS-match verification for personal-number payments. No bKash/Nagad/
 * Rocket server API exists for personal send-money numbers, so nothing
 * here pretends to call one: the only source of truth is the received-
 * money SMS reported by the Admin app's listener. */
function v4AutoVerifyDefaults() {
  return { auto_approve: true, auto_reject: true,
    methods: { bkash: true, nagad: true, rocket: true } };
}
function v4AutoVerifySettings() {
  return dbGet('/settings/auto_verify').then(function (s) {
    var d = v4AutoVerifyDefaults();
    if (!s) { return d; }
    if (s.auto_approve !== undefined) { d.auto_approve = !!s.auto_approve; }
    if (s.auto_reject !== undefined) { d.auto_reject = !!s.auto_reject; }
    if (isObj(s.methods)) {
      ['bkash', 'nagad', 'rocket'].forEach(function (m) {
        if (s.methods[m] !== undefined) { d.methods[m] = !!s.methods[m]; }
      });
    }
    return d;
  });
}
/* Phone comparison: last 11 digits, non-digits stripped — SMS sender
 * numbers and user-typed numbers differ in format (+880 vs 01). */
function v4NormPhone(p) {
  var d = String(p || '').replace(/\D/g, '');
  if (d.length > 11) { d = d.slice(-11); }
  return d;
}
function v4TrxValid(method, txnid) {
  var re = TRX[method];
  return !!re && re.test(String(txnid || ''));
}
/* Find a pending deposit for a received payment: the /deposits_by_txn
 * index first (method + upper TrxID), then a full scan fallback. */
function v4FindPendingDeposit(method, trxid) {
  var upper = String(trxid || '').toUpperCase();
  return dbGet('/deposits_by_txn/' + safeKey(method + '_' + upper)).then(function (idx) {
    if (idx && idx.uid) {
      return dbGet('/deposits/' + safeKey(idx.uid)).then(function (d) {
        if (d && d.status === 'pending') { return d; }
        return null;
      });
    }
    return null;
  }).then(function (d) {
    if (d) { return d; }
    return dbList('/deposits').then(function (all) {
      for (var i = 0; i < all.length; i++) {
        var x = all[i];
        if (x.status === 'pending' && String(x.txnid || '').toUpperCase() === upper &&
          String(x.method || '') === method) { return x; }
      }
      return null;
    });
  });
}
var V4_AUTO_ADMIN = { id: 'auto-verify', username: 'auto-verify' };
/* Match one received-payment row against pending deposits and act on it.
 * Returns {matched, deposit_id?, action, note}. Never credits on a
 * mismatch; flags the deposit for manual review instead. */
function v4AutoVerifyMatch(rec, admin) {
  return v4AutoVerifySettings().then(function (settings) {
    return v4FindPendingDeposit(rec.method, rec.trxid).then(function (d) {
      if (!d) {
        return { matched: false, action: 'recorded_no_match',
          note: 'Received payment recorded. No pending deposit matches this TrxID yet.' };
      }
      if (num(rec.amount, 0) !== num(d.amount, 0)) {
        var flag = { expected: num(d.amount, 0), received: num(rec.amount, 0),
          reason: 'amount_mismatch', at: iso() };
        return dbPatch('/deposits/' + d.id, { auto_verify_flag: flag }).then(function () {
          audit('auto_verify.amount_mismatch', 'auto-verify',
            'deposit ' + d.id + ' (' + d.txnid + ') expected ৳' + num(d.amount, 0) +
            ' but received ৳' + num(rec.amount, 0) + ' — NOT credited, flagged for manual review');
          return { matched: true, deposit_id: d.id, action: 'amount_mismatch_flagged',
            note: 'Same TrxID but the amount does not match the deposit (expected ৳' +
              num(d.amount, 0) + ', received ৳' + num(rec.amount, 0) +
              '). Nothing was credited; the deposit is flagged for manual review.' };
        });
      }
      var depSender = v4NormPhone(d.sender_number || '');
      var recSender = v4NormPhone(rec.sender_number || '');
      if (depSender && recSender && depSender !== recSender) {
        var flag2 = { expected: num(d.amount, 0), received: num(rec.amount, 0),
          reason: 'sender_mismatch', expected_sender: d.sender_number || '',
          received_sender: rec.sender_number || '', at: iso() };
        return dbPatch('/deposits/' + d.id, { auto_verify_flag: flag2 }).then(function () {
          audit('auto_verify.sender_mismatch', 'auto-verify',
            'deposit ' + d.id + ' (' + d.txnid + ') sender mismatch: deposit sender ' +
            (d.sender_number || '?') + ' vs SMS sender ' + (rec.sender_number || '?') +
            ' — NOT credited, flagged for manual review');
          return { matched: true, deposit_id: d.id, action: 'recorded_no_match',
            note: 'TrxID and amount match, but the sender number does not match the deposit. Nothing was credited; the deposit is flagged for manual review.' };
        });
      }
      if (!settings.auto_approve || settings.methods[rec.method] === false) {
        return { matched: true, deposit_id: d.id, action: 'recorded_no_match',
          note: 'TrxID, amount and sender all match, but auto-approve is off for this method — needs manual approval.' };
      }
      return v4DoDepositApprove(d, V4_AUTO_ADMIN, '').then(function () {
        return writeNotification(d.user_id, 'wallet', 'Deposit approved',
          'Your deposit of ৳' + num(d.amount, 0) + ' via ' + rec.method +
          ' (TxnID ' + d.txnid + ') was verified and approved.').then(function () {
          audit('auto_verify.approve', 'auto-verify',
            'deposit ' + d.id + ' auto-approved: ' + rec.method + ' ' + d.txnid +
            ' ৳' + num(d.amount, 0) + ' (SMS match)');
          return { matched: true, deposit_id: d.id, action: 'approved',
            note: 'Exact SMS match (TrxID + amount + sender). Deposit approved and credited.' };
        });
      });
    });
  });
}
/* Tick sweep: pending deposits older than 60 minutes. Idempotent — every
 * deposit is re-read and must still be pending before any action.
 * (a) matching received payment + auto_approve -> approve;
 * (b) duplicate TrxID -> auto-reject "এই TrxID আগেই ব্যবহার হয়েছে";
 * (c) invalid TrxID format -> auto-reject "TrxID সঠিক নয়";
 * (d) no match + healthy listener + auto_reject -> auto-reject
 *     "এই TrxID-তে কোনো পেমেন্ট পাওয়া যায়নি";
 * (e) listener dead/never reported -> leave pending + ONE warning alert.
 * Flagged deposits (amount/sender mismatch) are always left for manual review. */
function v4AutoVerifySweep() {
  var out = { approved: 0, rejected: 0, flagged: 0, left_pending: 0,
    listener_alert: false };
  var now = Date.now();
  return Promise.all([v4AutoVerifySettings(), dbGet('/last_sms_seen'),
    dbList('/deposits'), dbList('/received_payments')]).then(function (r) {
    var settings = r[0], lastSeen = r[1], deps = r[2], received = r[3];
    var lastAt = lastSeen ? Date.parse(String(lastSeen.at || '')) : NaN;
    var healthy = !isNaN(lastAt) && (now - lastAt) <= 30 * 60 * 1000;
    var byKey = {};
    received.forEach(function (x) { byKey[x.method + '_' + x.trxid] = x; });
    var old = deps.filter(function (d) {
      return d.status === 'pending' &&
        Date.parse(String(d.created_at || '')) <= now - 60 * 60 * 1000;
    });
    var waitingOffline = 0;
    var chain = Promise.resolve();
    old.forEach(function (dep) {
      chain = chain.then(function () {
        return dbGet('/deposits/' + safeKey(dep.id)).then(function (d) {
          if (!d || d.status !== 'pending') { return; }
          if (d.auto_verify_flag) { out.left_pending++; return; }
          var key = (d.method || '') + '_' + String(d.txnid || '').toUpperCase();
          var rec = byKey[key] || null;
          if (rec) {
            /* (a) A matching SMS report exists. Re-run the shared matcher
             * (it re-checks amount/sender and the auto_approve toggle). */
            return v4AutoVerifyMatch(rec, V4_AUTO_ADMIN).then(function (m) {
              if (m.action === 'approved') { out.approved++; }
              else if (m.action === 'amount_mismatch_flagged') { out.flagged++; }
              else { out.left_pending++; }
            });
          }
          /* (b) Duplicate TrxID: another deposit (any status) already
           * used this TrxID, or the index points at a different deposit. */
          var dup = false;
          deps.forEach(function (x) {
            if (x.id !== d.id && String(x.txnid || '').toUpperCase() ===
              String(d.txnid || '').toUpperCase()) { dup = true; }
          });
          if (dup) {
            return v4DoDepositReject(d, V4_AUTO_ADMIN,
              'এই TrxID আগেই ব্যবহার হয়েছে').then(function () {
              audit('auto_verify.reject_duplicate', 'auto-verify',
                'deposit ' + d.id + ' auto-rejected: duplicate TrxID ' + d.txnid);
              out.rejected++;
            });
          }
          /* (c) Invalid TrxID format for the method. */
          if (!v4TrxValid(d.method, d.txnid)) {
            return v4DoDepositReject(d, V4_AUTO_ADMIN,
              'TrxID সঠিক নয়').then(function () {
              audit('auto_verify.reject_format', 'auto-verify',
                'deposit ' + d.id + ' auto-rejected: bad TrxID format for ' + d.method);
              out.rejected++;
            });
          }
          /* (d) No SMS report + healthy listener + auto_reject on. */
          if (healthy && settings.auto_reject) {
            return v4DoDepositReject(d, V4_AUTO_ADMIN,
              'এই TrxID-তে কোনো পেমেন্ট পাওয়া যায়নি').then(function () {
              audit('auto_verify.reject_no_payment', 'auto-verify',
                'deposit ' + d.id + ' auto-rejected: no payment found for ' + d.txnid);
              out.rejected++;
            });
          }
          /* (e) Listener dead or never reported: never reject blind. */
          out.left_pending++;
          waitingOffline++;
          return;
        });
      });
    });
    return chain.then(function () {
      if (!waitingOffline) { return out; }
      return dbList('/alerts').then(function (alerts) {
        var dup = alerts.some(function (x) {
          return x.state === 'open' && x.metric === 'auto_verify_listener_offline';
        });
        if (dup) { return out; }
        var id = uid('al');
        var row = { id: id, rule_id: '', rule_name: 'Auto Verify listener offline',
          metric: 'auto_verify_listener_offline', operator: '', threshold: 0,
          value: waitingOffline, severity: 'warning', state: 'open',
          detail: 'Auto Verify listener offline — ' + waitingOffline +
            ' deposit(s) waiting (listener last seen ' +
            (lastSeen ? (lastSeen.at || 'never') : 'never') + '). Deposits were NOT rejected.',
          created_at: iso() };
        return dbPut('/alerts/' + id, row).then(function () {
          audit('auto_verify.listener_offline', 'auto-verify',
            'listener offline — ' + waitingOffline + ' deposit(s) waiting, left pending');
          out.listener_alert = true;
          return out;
        });
      });
    });
  }).catch(function () { return out; });
}

/* ---------------- v3.1 §12.1 ASSISTANT+ HELPERS ----------------
 * Forecast / insights / churn over the same live rows. Dates are UTC
 * (same convention as the rest of the server); peak hours are Dhaka
 * local (UTC+6). Forecast is a least-squares trend projection. */
/* Dhaka hour (0-23) of an ISO timestamp (RTDB stores UTC ISO strings). */
function dhakaHour(s) {
  var t = Date.parse(String(s || ''));
  if (isNaN(t)) { return -1; }
  return new Date(t + 6 * 3600 * 1000).getUTCHours();
}
/* Least-squares linear regression on y[] (x = 0..n-1). */
function linReg(y) {
  var n = y.length, sx = 0, sy = 0, sxx = 0, sxy = 0;
  for (var i = 0; i < n; i++) {
    sx += i; sy += y[i]; sxx += i * i; sxy += i * y[i];
  }
  var den = n * sxx - sx * sx;
  if (den === 0) { return { slope: 0, intercept: n ? sy / n : 0 }; }
  var slope = (n * sxy - sx * sy) / den;
  return { slope: slope, intercept: (sy - slope * sx) / n };
}
/* Next N UTC dates (YYYY-MM-DD) after today. */
function nextNDays(n) {
  var now = new Date();
  var out = [];
  for (var i = 1; i <= n; i++) {
    out.push(dateStr(new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + i))));
  }
  return out;
}
/* Daily revenue = approved deposits + entry fees (match_join tx). */
function dailyRevenueSeries(deps, txs, days) {
  return days.map(function (d) {
    var dep = sumAmt(deps, function (x) {
      return x.status === 'approved' && String(x.created_at || '').slice(0, 10) === d;
    });
    var fee = 0;
    (txs || []).forEach(function (t) {
      if (t.type === 'match_join' && String(t.created_at || '').slice(0, 10) === d) {
        fee += Math.abs(num(t.amount, 0));
      }
    });
    return dep + fee;
  });
}
function dailyUsersSeries(users, days) {
  return days.map(function (d) {
    var n = 0;
    users.forEach(function (u) {
      if (String(u.created_at || '').slice(0, 10) === d) { n++; }
    });
    return n;
  });
}
function assistantForecastData(deps, txs, users) {
  var days = lastNDays(14);
  var rev = dailyRevenueSeries(deps, txs, days);
  var usr = dailyUsersSeries(users, days);
  var rr = linReg(rev), ru = linReg(usr);
  var fDays = nextNDays(7), fRev = [], fUsr = [];
  for (var i = 0; i < 7; i++) {
    fRev.push(Math.max(0, Math.round(rr.intercept + rr.slope * (14 + i))));
    fUsr.push(Math.max(0, Math.round(ru.intercept + ru.slope * (14 + i))));
  }
  var trend = rr.slope > 50 ? 'up' : (rr.slope < -50 ? 'down' : 'flat');
  return { days: days, revenue: rev, new_users: usr,
    forecast: { days: fDays, revenue: fRev, new_users: fUsr,
      revenue_total: fRev.reduce(function (a, b) { return a + b; }, 0),
      users_total: fUsr.reduce(function (a, b) { return a + b; }, 0) },
    slope_revenue_per_day: Math.round(rr.slope),
    slope_users_per_day: Math.round(ru.slope * 10) / 10,
    trend: trend,
    note: 'Trend projection from the last 14 days — not a promise.' };
}
/* Churn: last activity (session / participation / transaction) more than
 * 14 days ago, or never active and created more than 14 days ago.
 * Top 10 by LTV. */
function assistantChurnList(D) {
  var out = [];
  var cutoff = Date.now() - 14 * 24 * 3600 * 1000;
  D.users.forEach(function (u) {
    var st = computeUserStats(u, D);
    var last = Date.parse(String(st.last_active_at || ''));
    var silent = isNaN(last)
      ? (Date.parse(String(u.created_at || '')) < cutoff)
      : (last < cutoff);
    if (!silent) { return; }
    var daysSilent = isNaN(last)
      ? Math.floor((Date.now() - Date.parse(String(u.created_at || ''))) / 86400000)
      : Math.floor((Date.now() - last) / 86400000);
    out.push({ username: u.username, user_id: u.id, ltv: st.ltv,
      engagement: st.engagement, last_active_at: st.last_active_at || '',
      days_silent: daysSilent, joins: st.joins });
  });
  out.sort(function (x, y) { return y.ltv - x.ltv; });
  return out.slice(0, 10);
}
/* Combined insights payload for the assistant dashboard cards. */
function assistantInsightsData() {
  return Promise.all([loadIntelData(), dbList('/matches'),
    dbList('/security_events')]).then(function (r) {
    var D = r[0], matches = r[1], secs = r[2];
    var users = D.users, deps = D.deps, wds = D.wds, txs = D.txs, parts = D.parts;
    var now = Date.now();
    /* Peak hours (Dhaka): joins + deposits per hour. */
    var hours = [];
    for (var h = 0; h < 24; h++) { hours.push(0); }
    parts.forEach(function (p) { var hh = dhakaHour(p.join_time || p.created_at); if (hh >= 0) { hours[hh]++; } });
    deps.forEach(function (d) { var hh2 = dhakaHour(d.created_at); if (hh2 >= 0) { hours[hh2]++; } });
    var topHours = hours.map(function (n, i) { return { hour: i, count: n }; })
      .sort(function (a, b) { return b.count - a.count; }).slice(0, 3);
    /* Match ranking: fill rate + revenue (entryfee x joined). */
    var ranked = matches.filter(function (m) {
      return m.status !== 'deleted' && int(m.slots, m.limit_players || 0) > 0;
    }).map(function (m) {
      var slots = int(m.slots, m.limit_players || 0);
      var joined = int(m.joined, 0);
      return { matchno: m.matchno, title: m.matchtitle || m.title || '',
        fill_pct: Math.round(joined / slots * 100), joined: joined, slots: slots,
        revenue: num(m.entryfee, 0) * joined, status: m.status || '' };
    });
    var best = ranked.slice().sort(function (a, b) { return b.fill_pct - a.fill_pct; }).slice(0, 5);
    var worst = ranked.slice().sort(function (a, b) { return a.fill_pct - b.fill_pct; }).slice(0, 5);
    /* Payment method share (deposits + withdrawals). */
    var methodShare = function (list) {
      var by = {};
      list.forEach(function (x) {
        var m = String(x.method || 'other');
        by[m] = by[m] || { method: m, approved: 0, rejected: 0, pending: 0, approved_sum: 0 };
        if (x.status === 'approved') { by[m].approved++; by[m].approved_sum += num(x.amount, 0); }
        else if (x.status === 'rejected') { by[m].rejected++; }
        else if (x.status === 'pending') { by[m].pending++; }
      });
      return Object.keys(by).map(function (k) {
        var b = by[k];
        var dec = b.approved + b.rejected;
        b.success_pct = dec ? Math.round(b.approved / dec * 100) : 0;
        return b;
      }).sort(function (a, b) { return (b.approved + b.rejected + b.pending) - (a.approved + a.rejected + a.pending); });
    };
    /* Pending money. */
    var pd = deps.filter(function (d) { return d.status === 'pending'; });
    var pw = wds.filter(function (w) { return w.status === 'pending'; });
    var oldestPd = pd.length ? Math.min.apply(null, pd.map(function (d) {
      return Date.parse(String(d.created_at || ''));
    })) : 0;
    var pendingMoney = { deposits_count: pd.length, deposits_sum: sumAmt(pd),
      withdrawals_count: pw.length, withdrawals_sum: sumAmt(pw),
      total_waiting: sumAmt(pd) + sumAmt(pw),
      oldest_pending_hours: oldestPd ? Math.max(0, Math.round((now - oldestPd) / 3600000)) : 0 };
    /* Growth: last 7d vs previous 7d. */
    var inWin = function (x, from, to) {
      var t = Date.parse(String(x.created_at || ''));
      return t >= from && t < to;
    };
    var w1from = now - 7 * 86400000, w2from = now - 14 * 86400000;
    var revIn = function (from, to) {
      var dep = sumAmt(deps, function (d) { return d.status === 'approved' && inWin(d, from, to); });
      var fee = 0;
      txs.forEach(function (t) {
        if (t.type === 'match_join' && inWin(t, from, to)) { fee += Math.abs(num(t.amount, 0)); }
      });
      return dep + fee;
    };
    var pct = function (cur, prev) {
      if (!prev) { return cur > 0 ? 100 : 0; }
      return Math.round((cur - prev) / prev * 100);
    };
    var gNew1 = users.filter(function (u) { return inWin(u, w1from, now); }).length;
    var gNew2 = users.filter(function (u) { return inWin(u, w2from, w1from); }).length;
    var gRev1 = revIn(w1from, now), gRev2 = revIn(w2from, w1from);
    var gJoin1 = parts.filter(function (p) { return inWin(p, w1from, now); }).length;
    var gJoin2 = parts.filter(function (p) { return inWin(p, w2from, w1from); }).length;
    var growth = { new_users: { this_week: gNew1, last_week: gNew2, pct: pct(gNew1, gNew2) },
      revenue: { this_week: gRev1, last_week: gRev2, pct: pct(gRev1, gRev2) },
      joins: { this_week: gJoin1, last_week: gJoin2, pct: pct(gJoin1, gJoin2) } };
    /* Smart alerts with the exact rows behind each one. */
    var alerts = [];
    var txnGroups = {};
    deps.forEach(function (d) {
      var k = String(d.txnid || '').toLowerCase();
      if (!k) { return; }
      (txnGroups[k] = txnGroups[k] || []).push(d);
    });
    Object.keys(txnGroups).forEach(function (k) {
      if (txnGroups[k].length > 1) {
        alerts.push({ severity: 'critical',
          text: 'Duplicate TrxID "' + k + '" used in ' + txnGroups[k].length + ' deposits.',
          rows: txnGroups[k].slice(0, 5) });
      }
    });
    var failed24 = secs.filter(function (s) {
      return s.type === 'failed_login' && Date.parse(String(s.created_at || '')) > now - 86400000;
    });
    if (failed24.length > 5) {
      alerts.push({ severity: 'critical',
        text: 'Failed admin logins in the last 24h: ' + failed24.length + '.',
        rows: failed24.slice(0, 5) });
    }
    var oldPend = pd.filter(function (d) {
      return Date.parse(String(d.created_at || '')) < now - 2 * 3600000;
    });
    if (oldPend.length) {
      alerts.push({ severity: 'warning',
        text: oldPend.length + ' deposit(s) pending for more than 2 hours.',
        rows: oldPend.slice(0, 5) });
    }
    var bigRefund = txs.filter(function (t) {
      return t.type === 'refund' && Math.abs(num(t.amount, 0)) >= 5000 &&
        Date.parse(String(t.created_at || '')) > now - 7 * 86400000;
    });
    if (bigRefund.length) {
      alerts.push({ severity: 'warning',
        text: bigRefund.length + ' refund(s) of ৳5000+ in the last 7 days.',
        rows: bigRefund.slice(0, 5) });
    }
    var soonNoRoom = matches.filter(function (m) {
      if (m.status !== 'upcoming' || (m.room_id || '')) { return false; }
      var t = parseMatchTime(m.timeanddate || '');
      return !isNaN(t) && t > now && t < now + 3600000;
    });
    if (soonNoRoom.length) {
      alerts.push({ severity: 'warning',
        text: soonNoRoom.length + ' match(es) start within 1 hour but have no Room ID yet.',
        rows: soonNoRoom.slice(0, 5).map(function (m) { return matchPublic(m, true); }) });
    }
    return { peak_hours: { hours: hours, top: topHours },
      churn: assistantChurnList(D),
      match_ranking: { best: best, worst: worst },
      method_share: { deposits: methodShare(deps), withdrawals: methodShare(wds) },
      pending_money: pendingMoney, growth: growth, alerts: alerts };
  });
}

/* ---------------- v3.0 §2/§4/§12 SHARED HELPERS ----------------
 * All v3 intel/finance/assistant endpoints read the same live rows;
 * these helpers are the one implementation so the numbers agree. */
function sumAmt(list, pred) {
  var t = 0;
  (list || []).forEach(function (x) { if (!pred || pred(x)) { t += num(x.amount, 0); } });
  return t;
}
/* ISO week key "YYYY-Www" for a created_at ISO string. */
function isoWeekOf(createdAt) {
  var d = new Date(String(createdAt || ''));
  if (isNaN(d.getTime())) { return ''; }
  var day = (d.getUTCDay() + 6) % 7; /* Mon=0 */
  var th = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() - day + 3));
  var year = th.getUTCFullYear();
  var jan4 = new Date(Date.UTC(year, 0, 4));
  var jan4day = (jan4.getUTCDay() + 6) % 7;
  var week1 = new Date(Date.UTC(year, 0, 4 - jan4day));
  var week = 1 + Math.round((th.getTime() - week1.getTime()) / (7 * 24 * 3600 * 1000));
  return year + '-W' + (week < 10 ? '0' + week : '' + week);
}
/* Load every collection the intel endpoints need, in parallel. */
function loadIntelData() {
  return Promise.all([dbList('/users'), dbList('/sessions'), dbList('/participations'),
    dbList('/deposits'), dbList('/withdrawals'), dbList('/transactions'),
    dbList('/results')]).then(function (r) {
    return { users: r[0], sessions: r[1], parts: r[2], deps: r[3],
      wds: r[4], txs: r[5], results: r[6] };
  });
}
/* Per-user stats per spec §2 (exact definitions):
 *   ltv = approved deposits sum - approved withdrawals sum
 *   engagement = min(100, logins*2 + joins*5 + deposits*10)
 *     (logins = /sessions rows for the user; deposits = approved count)
 *   risk flags: multi_account (same device_id or phone as another user),
 *     velocity (>5 joins in 24h), high_refund (>2 refund tx)
 *   devices = device_ids from the user's sessions
 *   last_active_at = newest session / participation / transaction time */
function computeUserStats(u, D) {
  var mySess = D.sessions.filter(function (s) { return s.user_id === u.id; });
  var myParts = D.parts.filter(function (p) { return p.user_id === u.id; });
  var myDeps = D.deps.filter(function (d) { return d.user_id === u.id; });
  var myWds = D.wds.filter(function (w) { return w.user_id === u.id; });
  var myTxs = D.txs.filter(function (t) { return t.user_id === u.id; });
  var depAppr = myDeps.filter(function (d) { return d.status === 'approved'; });
  var wdAppr = myWds.filter(function (w) { return w.status === 'approved'; });
  var depSum = sumAmt(depAppr), wdSum = sumAmt(wdAppr);
  var wins = 0;
  D.results.forEach(function (r) {
    (r.winners || []).forEach(function (w) {
      if ((w.username || w.player_name || '') === u.username) { wins++; }
    });
  });
  var logins = mySess.length;
  var engagement = Math.max(0, Math.min(100, logins * 2 + myParts.length * 5 + depAppr.length * 10));
  var flags = [];
  var myDevices = {};
  mySess.forEach(function (s) { if (s.device_id) { myDevices[s.device_id] = true; } });
  var multi = false;
  D.users.forEach(function (other) {
    if (other.id === u.id) { return; }
    if (u.phone && other.phone && String(other.phone) === String(u.phone)) { multi = true; }
  });
  if (!multi) {
    D.sessions.forEach(function (s) {
      if (s.user_id !== u.id && s.device_id && myDevices[s.device_id]) { multi = true; }
    });
  }
  if (multi) { flags.push('multi_account'); }
  var now = Date.now(), recentJoins = 0;
  myParts.forEach(function (p) {
    if (Date.parse(String(p.join_time || p.created_at || '')) > now - 24 * 3600 * 1000) { recentJoins++; }
  });
  if (recentJoins > 5) { flags.push('velocity'); }
  var refunds = myTxs.filter(function (t) { return t.type === 'refund'; }).length;
  if (refunds > 2) { flags.push('high_refund'); }
  var lastActive = u.created_at || '';
  var bump = function (t) {
    if (t && String(t) > String(lastActive)) { lastActive = t; }
  };
  mySess.forEach(function (s) { bump(s.created_at); });
  myParts.forEach(function (p) { bump(p.join_time || p.created_at); });
  myTxs.forEach(function (t) { bump(t.created_at); });
  var devices = Object.keys(myDevices);
  return { ltv: depSum - wdSum, deposits_total: depSum, withdrawals_total: wdSum,
    joins: myParts.length, wins: wins, engagement: engagement,
    risk: { score: flags.length * 25, flags: flags }, devices: devices,
    last_active_at: lastActive, logins: logins, deposits_count: depAppr.length };
}
function userTimeline(u, D) {
  var evs = [];
  D.txs.filter(function (t) { return t.user_id === u.id; }).forEach(function (t) {
    evs.push({ at: t.created_at || '', kind: 'transaction',
      text: (t.type || '') + ' ' + num(t.amount, 0) + (t.note ? ' — ' + t.note : '') });
  });
  D.parts.filter(function (p) { return p.user_id === u.id; }).forEach(function (p) {
    evs.push({ at: p.join_time || p.created_at || '', kind: 'join',
      text: 'Joined match ' + (p.matchno || p.match_id || '') });
  });
  D.sessions.filter(function (s) { return s.user_id === u.id; }).forEach(function (s) {
    evs.push({ at: s.created_at || '', kind: 'login',
      text: 'Login' + (s.device_id ? ' from device ' + s.device_id : '') });
  });
  evs.sort(function (x, y) { return String(y.at || '').localeCompare(String(x.at || '')); });
  return evs.slice(0, 100);
}
/* Finance aggregates per spec §4. entry_fees_sum is the POSITIVE total of
 * match_join charges (the tx rows store them as negative amounts; the
 * absolute value is the fee collected). prizes_paid_sum covers prize +
 * leaderboard_prize payouts. */
function financeAgg(deps, wds, txs) {
  var depApprSum = sumAmt(deps, function (d) { return d.status === 'approved'; });
  var depPend = deps.filter(function (d) { return d.status === 'pending'; }).length;
  var wdApprSum = sumAmt(wds, function (w) { return w.status === 'approved'; });
  var entryFees = 0, prizes = 0;
  (txs || []).forEach(function (t) {
    if (t.type === 'match_join') { entryFees += Math.abs(num(t.amount, 0)); }
    if (t.type === 'prize' || t.type === 'leaderboard_prize') { prizes += num(t.amount, 0); }
  });
  return { deposits_approved_sum: depApprSum, deposits_pending_count: depPend,
    withdrawals_approved_sum: wdApprSum, entry_fees_sum: entryFees,
    prizes_paid_sum: prizes,
    net: depApprSum + entryFees - wdApprSum - prizes };
}
/* Daily summary shared by §12 daily.php and the §6 daily_report tick
 * action: same numbers, one implementation. */
function dailySummaryData() {
  return Promise.all([dbList('/users'), dbList('/deposits'), dbList('/withdrawals'),
    dbList('/matches'), dbList('/transactions'), dbList('/security_events')]).then(function (r) {
    var users = r[0], deps = r[1], wds = r[2], matches = r[3], txs = r[4], secs = r[5];
    var now = Date.now();
    var dayAgo = now - 24 * 3600 * 1000, weekAgo = now - 7 * 24 * 3600 * 1000;
    var since = function (x, ms) { return Date.parse(String(x.created_at || '')) > now - ms; };
    var new24 = users.filter(function (u) { return since(u, 24 * 3600 * 1000); }).length;
    var new7 = users.filter(function (u) { return since(u, 7 * 24 * 3600 * 1000); }).length;
    var dep24 = deps.filter(function (d) { return since(d, 24 * 3600 * 1000); });
    var depSum24 = sumAmt(dep24, function (d) { return d.status === 'approved'; });
    var wdSum24 = sumAmt(wds.filter(function (w) { return since(w, 24 * 3600 * 1000); }),
      function (w) { return w.status === 'approved'; });
    var pendDeps = deps.filter(function (d) { return d.status === 'pending'; }).length;
    var pendWds = wds.filter(function (w) { return w.status === 'pending'; }).length;
    var activeMatches = matches.filter(function (m) {
      return m.status !== 'deleted' && (m.status === 'upcoming' || m.status === 'live');
    }).length;
    var dep7 = deps.filter(function (d) { return since(d, 7 * 24 * 3600 * 1000); });
    var wd7 = wds.filter(function (w) { return since(w, 7 * 24 * 3600 * 1000); });
    var tx7 = txs.filter(function (t) { return since(t, 7 * 24 * 3600 * 1000); });
    var agg7 = financeAgg(dep7, wd7, tx7);
    var revenue7 = agg7.deposits_approved_sum + agg7.entry_fees_sum;
    var net7 = agg7.net;
    var summary = { new_users_24h: new24, new_users_7d: new7,
      deposits_24h: dep24.length, deposits_sum_24h: depSum24,
      withdrawals_sum_24h: wdSum24, pending_deposits: pendDeps,
      pending_withdrawals: pendWds, active_matches: activeMatches,
      revenue_7d: revenue7, net_7d: net7 };
    /* 7-day daily averages (approved deposits per day) for anomaly rules. */
    var days = lastNDays(7);
    var perDay = days.map(function (d) {
      return sumAmt(deps, function (x) {
        return x.status === 'approved' && String(x.created_at || '').slice(0, 10) === d;
      });
    });
    var avgDay = perDay.reduce(function (a, b) { return a + b; }, 0) / 7;
    var todayStr = dateStr(new Date());
    var todaySum = sumAmt(deps, function (x) {
      return x.status === 'approved' && String(x.created_at || '').slice(0, 10) === todayStr;
    });
    var failed24 = secs.filter(function (s) {
      return s.type === 'failed_login' && Date.parse(String(s.created_at || '')) > dayAgo;
    }).length;
    var failed7d = secs.filter(function (s) {
      return s.type === 'failed_login' && Date.parse(String(s.created_at || '')) > weekAgo;
    }).length;
    var anomalies = [];
    if (avgDay > 0 && todaySum < avgDay * 0.5) {
      anomalies.push({ text: 'Approved deposits today (৳' + todaySum +
        ') are under half the 7-day daily average (৳' + Math.round(avgDay) + ').',
        severity: 'medium' });
    }
    if (pendDeps > 5) {
      anomalies.push({ text: pendDeps + ' deposits are waiting for approval.',
        severity: 'high' });
    }
    if (failed24 > 5 || (failed7d > 0 && failed24 > (failed7d / 7) * 2 + 5)) {
      anomalies.push({ text: 'Failed admin logins in the last 24h: ' + failed24 + '.',
        severity: 'high' });
    }
    var recommendations = [];
    if (pendDeps > 0) {
      recommendations.push({ text: 'Review ' + pendDeps + ' pending deposit(s) — users are waiting for their money.',
        action_module: 'deposits' });
    }
    if (pendWds > 0) {
      recommendations.push({ text: 'Review ' + pendWds + ' pending withdrawal(s).',
        action_module: 'withdrawals' });
    }
    if (new24 === 0) {
      recommendations.push({ text: 'No new users in the last 24 hours — check banners and notices.',
        action_module: 'banners' });
    }
    if (activeMatches === 0) {
      recommendations.push({ text: 'No upcoming or live matches — create a match to keep players engaged.',
        action_module: 'matches' });
    }
    if (!recommendations.length) {
      recommendations.push({ text: 'Everything looks normal — no urgent action needed.',
        action_module: 'dashboard' });
    }
    return { summary: summary, anomalies: anomalies, recommendations: recommendations };
  });
}
/* Tournament seeding: standard bracket order for 4/8/16.
 * 8 -> [1,8,4,5,3,6,2,7] (spec §3); 4 -> [1,4,2,3]; 16 -> standard. */
function seedOrderFor(n) {
  if (n === 4) { return [1, 4, 2, 3]; }
  if (n === 8) { return [1, 8, 4, 5, 3, 6, 2, 7]; }
  if (n === 16) { return [1, 16, 8, 9, 5, 12, 4, 13, 3, 14, 6, 11, 7, 10, 2, 15]; }
  return [];
}
function shuffleArr(arr) {
  var a = arr.slice();
  for (var i = a.length - 1; i > 0; i--) {
    var j = Math.floor(Math.random() * (i + 1));
    var t = a[i]; a[i] = a[j]; a[j] = t;
  }
  return a;
}
/* Parse a match timeanddate ("YYYY-MM-DD hh:mm AM", Dhaka local) to epoch
 * ms. Returns NaN when unparseable. */
function parseMatchTime(s) {
  var str = String(s || '').trim();
  var m = str.match(/^(\d{4})-(\d{2})-(\d{2})[ T]+(\d{1,2}):(\d{2})\s*([AaPp])\.?[Mm]\.?$/);
  if (!m) { return NaN; }
  var h = parseInt(m[4], 10);
  if (m[6].toUpperCase() === 'P' && h !== 12) { h += 12; }
  if (m[6].toUpperCase() === 'A' && h === 12) { h = 0; }
  /* Dhaka is UTC+6: store the wall time minus 6h to get UTC epoch. */
  return Date.UTC(parseInt(m[1], 10), parseInt(m[2], 10) - 1, parseInt(m[3], 10),
    h - 6, parseInt(m[5], 10));
}
/* Fill one team slot of a bracket match: preferred slot ('team_a' /
 * 'team_b') if empty, else the other empty slot. Resolves false when
 * both slots are already filled. */
function fillBracketSlot(match, team, preferred) {
  var patch = null;
  if (preferred && !match[preferred]) { patch = {}; patch[preferred] = team; }
  else if (!match.team_a) { patch = { team_a: team }; }
  else if (!match.team_b) { patch = { team_b: team }; }
  if (!patch) { return Promise.resolve(false); }
  return dbPatch('/bracket_matches/' + match.id, patch).then(function () { return true; });
}
/* Advance a verified bracket winner (spec §3: result.php records only;
 * verify.php / resolve.php advance). Handles single-elim, double-elim
 * (winners + losers + final) and round-robin (no advance). */
function advanceTournamentWinner(t, match) {
  var winner = match.winner;
  if (!winner) { return Promise.resolve(null); }
  if (t.format === 'roundrobin') { return Promise.resolve(null); }
  var size = int(t.size, 4);
  var totalRounds = Math.round(Math.log(size) / Math.log(2));
  return dbList('/bracket_matches').then(function (all) {
    var mine = all.filter(function (x) { return x.tournament_id === t.id; });
    var findMatch = function (round, bracket, position) {
      for (var i = 0; i < mine.length; i++) {
        var x = mine[i];
        if (int(x.round, 0) === round && String(x.bracket || 'winners') === bracket &&
          int(x.position, 0) === position) { return x; }
      }
      return null;
    };
    var createMatch = function (round, bracket, position, teamA, teamB) {
      var id = uid('bm');
      var row = { id: id, tournament_id: t.id, round: round, bracket: bracket,
        position: position, team_a: teamA || '', team_b: teamB || '',
        score_a: 0, score_b: 0, winner: '', status: 'pending', created_at: iso() };
      return dbPut('/bracket_matches/' + id, row).then(function () {
        mine.push(row);
        return row;
      });
    };
    /* Place a team into (round, bracket, position): preferred slot when
     * empty, else the other empty slot; if that match is already full
     * (a bye/funnel collision), open a fresh match at the next free
     * position in the same round so no team is ever silently dropped. */
    var placeTeam = function (round, bracket, position, team, preferred) {
      var m = findMatch(round, bracket, position);
      if (m) {
        return fillBracketSlot(m, team, preferred).then(function (placed) {
          if (placed) { return m; }
          var maxPos = -1;
          mine.forEach(function (x) {
            if (int(x.round, 0) === round && String(x.bracket || '') === bracket) {
              maxPos = Math.max(maxPos, int(x.position, 0));
            }
          });
          return createMatch(round, bracket, maxPos + 1, team, '');
        });
      }
      return createMatch(round, bracket, position,
        preferred === 'team_b' ? '' : team, preferred === 'team_b' ? team : '');
    };
    var ensureFinal = function (slot, team) {
      var fin = findMatch(1, 'final', 0);
      if (!fin) {
        return createMatch(1, 'final', 0,
          slot === 'team_a' ? team : '', slot === 'team_b' ? team : '');
      }
      return fillBracketSlot(fin, team, slot).then(function () { return fin; });
    };
    var bracket = String(match.bracket || 'winners');
    var round = int(match.round, 1);
    var pos = int(match.position, 0);
    if (bracket === 'final') {
      return dbPatch('/tournaments/' + t.id, { champion: winner, winner: winner }).then(function () { return null; });
    }
    if (t.format === 'double' && bracket === 'winners') {
      /* Loser drops to the losers bracket: losers round 2r-1, position
       * floor(p/2), first empty slot. */
      var loser = match.team_a === winner ? match.team_b : match.team_a;
      var drop = Promise.resolve(null);
      if (loser) {
        drop = placeTeam(2 * round - 1, 'losers', Math.floor(pos / 2), loser, null);
      }
      if (round >= totalRounds) {
        /* Winners-bracket champion -> grand final team_a. */
        return drop.then(function () { return ensureFinal('team_a', winner); });
      }
      var adv = placeTeam(round + 1, 'winners', Math.floor(pos / 2), winner,
        pos % 2 === 0 ? 'team_a' : 'team_b');
      return Promise.all([drop, adv]).then(function () { return null; });
    }
    if (t.format === 'double' && bracket === 'losers') {
      /* Losers champion check BEFORE advancing: the winners bracket is
       * finished (grand final exists with its team_a) and no other
       * losers match is still live and no fresh loser can still arrive
       * (no pending winners match) — then this winner takes the
       * losers-champion slot (grand final team_b) instead of advancing
       * into a match that could never find an opponent. */
      var fin0 = findMatch(1, 'final', 0);
      var champKnown = !!(fin0 && fin0.team_a);
      var winnersPending = mine.some(function (x) {
        return String(x.bracket || '') === 'winners' && x.status !== 'done';
      });
      var otherLosersPending = mine.some(function (x) {
        return String(x.bracket || '') === 'losers' && x.id !== match.id &&
          x.status !== 'done';
      });
      if (champKnown && !winnersPending && !otherLosersPending) {
        return ensureFinal('team_b', winner);
      }
      return placeTeam(round + 1, 'losers', Math.floor(pos / 2), winner,
        pos % 2 === 0 ? 'team_a' : 'team_b');
    }
    /* single-elim */
    if (round >= totalRounds) {
      return dbPatch('/tournaments/' + t.id, { champion: winner, winner: winner }).then(function () { return null; });
    }
    return placeTeam(round + 1, 'winners', Math.floor(pos / 2), winner,
      pos % 2 === 0 ? 'team_a' : 'team_b');
  });
}
/* CSV helpers (§10 export). */
function csvEscape(v) {
  var s = v === null || v === undefined ? '' : (typeof v === 'object' ? JSON.stringify(v) : String(v));
  if (/[",\n\r]/.test(s)) { return '"' + s.replace(/"/g, '""') + '"'; }
  return s;
}
function rowsToCsv(rows) {
  var keys = [];
  var seen = {};
  (rows || []).forEach(function (r) {
    Object.keys(r || {}).forEach(function (k) {
      if (!seen[k] && k !== '_key' && k !== 'data' && k !== 'password_hash') { seen[k] = true; keys.push(k); }
    });
  });
  var lines = [keys.map(csvEscape).join(',')];
  (rows || []).forEach(function (r) {
    lines.push(keys.map(function (k) { return csvEscape(r[k]); }).join(','));
  });
  return lines.join('\n');
}

function createMatch(body, admin) {
  var title = String(body.matchtitle || body.title || '').trim();
  var gametype = String(body.gametype || body.game_type || '').trim();
  if (!title) { return Promise.reject(new Error('matchtitle is required')); }
  if (!gametype) { return Promise.reject(new Error('gametype is required')); }
  var id = uid('m');
  /* matchno MUST be numeric: the User app's Q0 model does getInt("matchno")
   * (a non-numeric matchno breaks the whole match list), and the join
   * flow sends it back as an int to get_single_match. The original app's
   * match numbers were 6-digit (e.g. 167034). If the admin supplies a
   * numeric matchno, keep it; otherwise generate a 6-digit one. */
  var givenNo = String(body.matchno || '').trim();
  var matchno = /^\d+$/.test(givenNo) ? givenNo : String((Date.now() % 900000) + 100000);
  /* v2.1.1: store time in the app's "hh:mm a" format (see normTime12).
   * The Admin picker sends "H:mm" and the free-text timeanddate field
   * may hold "9.00" — both normalize here. If timeanddate is empty,
   * derive it from date + time so the Admin list always shows one. */
  var normT = normTime12(body.time || '');
  var rawT = String(body.time || '');
  var normTad = normTimeAndDate(body.timeanddate || '');
  var rawDate = String(body.date || '');
  if (!normTad && rawDate && normT) { normTad = rawDate + ' ' + normT; }
  var m = { id: id, matchno: matchno, matchtitle: title, title: title,
    gametype: gametype, game_type: gametype,
    matchtype: String(body.matchtype || body.type || ''),
    entryfee: num(body.entryfee || body.matchentryfee, 0),
    winprize: num(body.winprize, 0),
    totalwinprize: num(body.totalwinprize, body.winprize || 0),
    perkill: num(body.perkill, 0),
    timeanddate: normTad || String(body.timeanddate || ''),
    date: rawDate, time: normT || rawT,
    map: String(body.map || ''), entrytype: String(body.entrytype || ''),
    limit_players: int(body.limit_players, body.slots || 0),
    slots: int(body.slots, body.limit_players || 0),
    joined: 0, status: String(body.status || 'upcoming'),
    prizes: body.prizes || [], matchjoin: String(body.matchjoin || ''),
    /* v2.1: match image (gallery upload URL) + room credentials can be
     * set at create time from the Admin match form (previously room was
     * '' here and only settable from the separate Room screen). */
    image: String(body.image || ''),
    room_id: String(body.room_id || body.roomid || ''),
    room_password: String(body.room_password || body.roompassword || ''),
    results_submitted: false,
    created_at: iso(), updated_at: iso() };
  return dbPut('/matches/' + id, m).then(function () {
    audit2('admin.match_create', admin.id, 'match ' + matchno + ' ' + title, null, m);
    return m;
  });
}

/* ---------------- ROUTER / SERVER ---------------- */
function routeKey(method, pathname) {
  return method + ' ' + pathname;
}
function findHandler(method, pathname) {
  var key = routeKey(method, pathname);
  if (userHandlers[key]) { return { fn: userHandlers[key], id: null }; }
  if (adminHandlers[key]) { return { fn: adminHandlers[key], id: null }; }
  // templated admin routes: /admin/<coll>/<id>.php and /admin/matches/<id>/room.php etc.
  var m = pathname.match(/^\/admin\/([a-z]+)\/([^\/]+)\.php$/);
  if (m) {
    var k2 = method + ' /admin/' + m[1] + '/{id}.php';
    if (adminHandlers[k2]) { return { fn: adminHandlers[k2], id: decodeURIComponent(m[2]) }; }
  }
  m = pathname.match(/^\/admin\/matches\/([^\/]+)\/(room|results)\.php$/);
  if (m) {
    var k3 = method + ' /admin/matches/{id}/' + m[2] + '.php';
    if (adminHandlers[k3]) { return { fn: adminHandlers[k3], id: decodeURIComponent(m[1]) }; }
  }
  /* v3.0: three-segment admin routes, both shapes:
   *   /admin/<coll>/<id>/<action>.php  (tournaments teams/seed/result/...)
   *   /admin/<coll>/<sub>/<id>.php    (users/intel/<id>, support/templates/<id>,
   *                                    assets/video/<id>) */
  m = pathname.match(/^\/admin\/([a-z]+)\/([^\/]+)\/([^\/]+)\.php$/);
  if (m) {
    var k4 = method + ' /admin/' + m[1] + '/{id}/' + m[3] + '.php';
    if (adminHandlers[k4]) { return { fn: adminHandlers[k4], id: decodeURIComponent(m[2]) }; }
    var k5 = method + ' /admin/' + m[1] + '/' + m[2] + '/{id}.php';
    if (adminHandlers[k5]) { return { fn: adminHandlers[k5], id: decodeURIComponent(m[3]) }; }
  }
  /* v4.0: four-segment admin routes, both shapes:
   *   /admin/<coll>/<sub>/<id>/<action>.php (bi metrics value, custom page data)
   *   /admin/<coll>/<sub>/<id>/<action>.php with id in the middle
   *     (palette commands favorite, webhook retry) */
  m = pathname.match(/^\/admin\/([a-z]+)\/([a-z_]+)\/([^\/]+)\/([^\/]+)\.php$/);
  if (m) {
    var k6 = method + ' /admin/' + m[1] + '/' + m[2] + '/{id}/' + m[4] + '.php';
    if (adminHandlers[k6]) { return { fn: adminHandlers[k6], id: decodeURIComponent(m[3]) }; }
  }
  return null;
}

function readBody(req) {
  return new Promise(function (resolve) {
    var chunks = [];
    req.on('data', function (c) { chunks.push(c); });
    req.on('end', function () {
      var raw = Buffer.concat(chunks).toString('utf8');
      var body = {};
      if (raw) {
        // The User App sends JSON for most endpoints, but registration
        // (RegistrationActivity) sends application/x-www-form-urlencoded
        // (Volley getParams). Accept both; fall back to form parsing when
        // JSON fails so a wrong/missing Content-Type never 400s a real app.
        var ct = String(req.headers['content-type'] || '');
        if (ct.indexOf('application/x-www-form-urlencoded') !== -1) {
          body = plainForm(querystring.parse(raw));
        } else {
          try { body = JSON.parse(raw); if (!isObj(body)) { body = {}; } }
          catch (e) {
            // Fallback: form data is always key=value pairs; a body with no
            // '=' is neither JSON nor a form, so it is a real parse error.
            var f = (raw.indexOf('=') !== -1) ? plainForm(querystring.parse(raw)) : {};
            if (f && Object.keys(f).length) { body = f; }
            else { body = { _parse_error: true }; }
          }
        }
      }
      resolve({ raw: raw, body: body });
    });
    req.on('error', function () { resolve({ raw: '', body: {} }); });
  });
}
// querystring.parse returns a null-prototype object; normalize to plain {}.
function plainForm(o) {
  var out = {};
  if (o && typeof o === 'object') {
    for (var k in o) { out[k] = o[k]; }
  }
  return out;
}

var server = http.createServer(function (req, res) {
  var parsed = new URL(req.url, 'http://127.0.0.1');
  var query = {};
  parsed.searchParams.forEach(function (v, k) { query[k] = v; });
  var pathname = parsed.pathname || '/';
  var method = (req.method || 'GET').toUpperCase();
  // normalize: strip trailing slash (except root)
  if (pathname.length > 1 && pathname.slice(-1) === '/') { pathname = pathname.slice(0, -1); }
  /* v3.0 perf instrumentation (§8): record every request (method, path,
   * ms, status) into the in-memory ring + counters. Wrapped on res.end
   * so sendJson / errJson / raw paths are all captured exactly once. */
  var perfT0 = Date.now();
  var perfOrigEnd = res.end;
  res.end = function () {
    try { perfRecord(method, pathname, Date.now() - perfT0, res.statusCode || 200); }
    catch (e) {}
    return perfOrigEnd.apply(res, arguments);
  };

  if (pathname === '/' && method === 'GET') {
    return ok(res, { service: 'kbd-esports-backend', version: APP_VERSION,
      status: 'ok', time: iso() });
  }
  if (pathname === '/health' && method === 'GET') {
    return ok(res, { status: 'ok', time: iso() });
  }

  /* GET /banner/pay/:file — public image serving (v1.2). No auth, no
   * API-Key, no maintenance gate: static bytes stored as base64 in RTDB
   * /images/<file>. Filename must match the app's filter pattern, else 400;
   * missing file is a 404 JSON. Serves Content-Type: image/webp with a
   * 1-day public cache header. */
  if (method === 'GET') {
    var payMatch = pathname.match(/^\/banner\/pay\/([^\/]+)$/);
    if (payMatch) {
      var payFile = '';
      try { payFile = decodeURIComponent(payMatch[1]); } catch (e) { payFile = payMatch[1]; }
      if (!IMAGE_FILE_RE.test(payFile)) {
        return errJson(res, 400, 'Invalid image filename');
      }
      return dbGet('/images/' + safeKey(payFile)).then(function (rec) {
        if (!rec || !rec.data) { return errJson(res, 404, 'Image not found'); }
        var buf = Buffer.from(String(rec.data), 'base64');
        res.writeHead(200, { 'Content-Type': 'image/webp',
          'Cache-Control': 'public, max-age=86400', 'Content-Length': buf.length });
        res.end(buf);
      }).catch(function (e) {
        console.error('[error] GET /banner/pay/' + payFile, e && e.message);
        if (!res.headersSent) { errJson(res, 500, 'Internal server error'); }
      });
    }
  }

  var found = findHandler(method, pathname);
  if (!found) {
    // same path, other method? try the other verb for GET/POST-flexible endpoints
    var alt = method === 'GET' ? findHandler('POST', pathname) : findHandler('GET', pathname);
    if (alt) { found = alt; }
  }
  if (!found) {
    return errJson(res, 404, 'Endpoint not found: ' + method + ' ' + pathname);
  }

  readBody(req).then(function (rb) {
    if (rb.body && rb.body._parse_error) {
      return errJson(res, 400, 'Invalid JSON body');
    }
    // API-Key check for user (non-admin) endpoints when the header is present but wrong
    if (pathname.indexOf('/admin/') !== 0 && !checkApiKeyHeader(req)) {
      return errJson(res, 401, 'Invalid API-Key');
    }
    // maintenance mode: block user endpoints (not admin, not update/ban checks)
    var maintExempt = pathname === '/get_app_update.php' || pathname === '/check_ban.php' ||
      pathname === '/nexus/webhook' ||
      pathname.indexOf('/admin/') === 0;
    var run = function () {
      try {
        var r = found.fn(req, res, rb.body, rb.raw, query, found.id);
        if (r && typeof r.catch === 'function') {
          r.catch(function (e) {
            console.error('[error]', method, pathname, e && e.stack || e);
            perfErrRecord(method, pathname, e);
            if (!res.headersSent) { errJson(res, 500, 'Internal server error'); }
          });
        }
      } catch (e) {
        console.error('[error]', method, pathname, e && e.stack || e);
        perfErrRecord(method, pathname, e);
        if (!res.headersSent) { errJson(res, 500, 'Internal server error'); }
      }
    };
    if (maintExempt) { return run(); }
    getSettings().then(function (s) {
      if (s && s.maintenance) {
        return errJson(res, 503,
          (s.maintenance_message || 'App is under maintenance. Please try again later.'),
          { error_code: 'MAINTENANCE' });
      }
      run();
    }).catch(function () { run(); });
  });
});

server.listen(PORT, function () {
  console.log('[kbd] listening on port ' + PORT);
  console.log('[kbd] API key ' + (API_KEY ? 'configured' : 'NOT SET (HMAC verification disabled)') + (API_KEY2 ? ' + second app key configured' : ''));
  seedIfNeeded().then(seedMasterAdmin).catch(function (e) {
    console.error('[boot] seed error:', e.message);
  });
});

