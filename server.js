/* KBD Esports replacement backend — Node.js, zero dependencies (built-ins only).
 *
 * Storage: Firebase Realtime Database REST (as-anamul project), subtree
 * adwatch/cfg/kbd/. No secret is stored in code or in RTDB.
 * Env vars: KBD_API_KEY, KBD_API_KEY_2 (second app key), MASTER_ADMIN_USER, MASTER_ADMIN_PASS, PORT.
 * Email (password-reset OTP): GMAIL_USER, GMAIL_APP_PASSWORD, GMAIL_SENDER_EMAIL, GMAIL_SENDER_NAME, GMAIL_SMTP_HOST, GMAIL_SMTP_PORT, GMAIL_SMTP_FALLBACK_PORT.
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

/* Email (password-reset OTP) — Gmail SMTP (smtp.gmail.com:587, STARTTLS),
 * zero new deps (net + tls + crypto, all built-ins). Env:
 *   GMAIL_USER — the Gmail address that sends (also the SMTP login).
 *   GMAIL_APP_PASSWORD — a Gmail App Password (Google Account > Security >
 *     2-Step Verification > App passwords). NOT the account password.
 *     Render env only; never commit it, never log it, never put it in
 *     an error message. All whitespace is stripped on read, so a value
 *     pasted with spaces still works.
 *   GMAIL_SENDER_EMAIL — From address; default GMAIL_USER. (Must be the
 *     Gmail account itself or an address it is allowed to send as.)
 *   GMAIL_SENDER_NAME — default 'KBD Esports'.
 *   GMAIL_SMTP_HOST / GMAIL_SMTP_PORT — overrides for tests only;
 *     defaults smtp.gmail.com / 587.
 *   GMAIL_SMTP_FALLBACK_PORT — tests only; the port retried with
 *     implicit TLS when the port-587 connect itself fails. Default 465.
 * Connect failure: Render logs showed the 587 connect failing as a bare
 * 'socket error' with no code — so the log now records the Node error
 * code (ECONNREFUSED / ENOTFOUND / ETIMEDOUT / ...) and host:port, and
 * a connect-stage failure retries ONCE on port 465 with implicit TLS
 * (SMTPS). Render also sets SMTP_HOST / SMTP_PORT / SMTP_SECURE, but
 * this code does not read them; the effective target is always
 * GMAIL_SMTP_HOST:GMAIL_SMTP_PORT (defaults smtp.gmail.com:587).
 *   GMAIL_SMTP_NO_TLS — tests only: '1' skips STARTTLS and talks plain
 *     SMTP to the stub. NEVER set in production.
 *   GMAIL_SMTP_TLS_INSECURE — tests only: '1' accepts the stub's
 *     self-signed cert (rejectUnauthorized: false). NEVER set in
 *     production.
 * Why Gmail SMTP: Mailjet was ABANDONED 2026-12-08 — its sending was
 * SUSPENDED on the new account (API error mj-0001, "Your account has
 * been temporarily blocked") and support had not unblocked it; the live
 * send_otp test then failed with 502 EMAIL_SEND_FAILED. Brevo was
 * abandoned earlier (its verification email never arrived). Gmail SMTP
 * needs only a Gmail App Password, no provider approval.
 * If GMAIL_USER or GMAIL_APP_PASSWORD is unset, send_otp answers 502
 * EMAIL_NOT_CONFIGURED instead of pretending the email was sent. */
var net = require('net');
var tls = require('tls');
var GMAIL_USER = process.env.GMAIL_USER || '';
var GMAIL_APP_PASSWORD = (process.env.GMAIL_APP_PASSWORD || '').replace(/\s+/g, '');
var GMAIL_SENDER_EMAIL = process.env.GMAIL_SENDER_EMAIL || GMAIL_USER;
var GMAIL_SENDER_NAME = process.env.GMAIL_SENDER_NAME || 'KBD Esports';
var GMAIL_SMTP_HOST = process.env.GMAIL_SMTP_HOST || 'smtp.gmail.com';
var GMAIL_SMTP_PORT = parseInt(process.env.GMAIL_SMTP_PORT || '587', 10);
var GMAIL_SMTP_FALLBACK_PORT = parseInt(process.env.GMAIL_SMTP_FALLBACK_PORT || '465', 10);
var GMAIL_SMTP_NO_TLS = process.env.GMAIL_SMTP_NO_TLS === '1';
var GMAIL_SMTP_TLS_INSECURE = process.env.GMAIL_SMTP_TLS_INSECURE === '1';

function b64utf8(s) { return Buffer.from(s, 'utf8').toString('base64'); }
function b64wrap(s) {
  var b = b64utf8(s);
  var out = [];
  for (var i = 0; i < b.length; i += 76) { out.push(b.slice(i, i + 76)); }
  return out.join('\r\n');
}
/* Build the OTP message (multipart/alternative, base64 bodies so the
 * Bengali subject/body survive 7-bit SMTP untouched). Same subject and
 * wording as the Mailjet version. */
function buildOtpMessage(to, otp) {
  var subject = 'KBD Esports — পাসওয়ার্ড রিসেট কোড';
  var text = 'আপনার KBD Esports পাসওয়ার্ড রিসেট কোড: ' + otp + '\n\n' +
    'এই কোডটি ১০ মিনিটের জন্য বৈধ। কোডটি কাউকে দেবেন না।\n' +
    'আপনি এই অনুরোধ না করে থাকলে এই ইমেইলটি উপেক্ষা করুন।';
  var html = '<div style="font-family:sans-serif;max-width:480px;margin:0 auto">' +
    '<h2>KBD Esports — পাসওয়ার্ড রিসেট</h2>' +
    '<p>আপনার পাসওয়ার্ড রিসেট কোড:</p>' +
    '<p style="font-size:32px;font-weight:bold;letter-spacing:6px">' + otp + '</p>' +
    '<p>এই কোডটি <b>১০ মিনিটের</b> জন্য বৈধ। কোডটি কাউকে দেবেন না।</p>' +
    '<p style="color:#666">আপনি এই অনুরোধ না করে থাকলে এই ইমেইলটি উপেক্ষা করুন।</p></div>';
  var boundary = 'KBDOTP' + Date.now().toString(36) + Math.floor(Math.random() * 1e6).toString(36);
  var head = [
    'From: ' + GMAIL_SENDER_NAME + ' <' + GMAIL_SENDER_EMAIL + '>',
    'To: ' + to,
    'Subject: =?UTF-8?B?' + b64utf8(subject) + '?=',
    'MIME-Version: 1.0',
    'Content-Type: multipart/alternative; boundary="' + boundary + '"',
    'Date: ' + new Date().toUTCString()
  ];
  var parts = [
    '--' + boundary,
    'Content-Type: text/plain; charset=UTF-8',
    'Content-Transfer-Encoding: base64',
    '',
    b64wrap(text),
    '--' + boundary,
    'Content-Type: text/html; charset=UTF-8',
    'Content-Transfer-Encoding: base64',
    '',
    b64wrap(html),
    '--' + boundary + '--'
  ];
  /* Dot-stuff any line that starts with '.' so the DATA terminator
   * (CRLF.CRLF) can never appear inside the message by accident. */
  return (head.join('\r\n') + '\r\n\r\n' + parts.join('\r\n'))
    .replace(/(^|\r\n)\./g, '$1..');
}
/* One SMTP send: EHLO -> STARTTLS -> EHLO -> AUTH LOGIN -> MAIL FROM ->
 * RCPT TO -> DATA -> QUIT. Resolves on the 250 after DATA; any failure
 * rejects with EMAIL_SEND_FAILED. Every failure also logs one
 * console.error '[smtp] send failed ...' line (stage + host + port +
 * SMTP code + server message, and the Node error code when the socket
 * itself errors) so the real Gmail error is visible in Render logs.
 * If the TCP connect to port 587 itself fails, the send is retried ONCE
 * on port 465 with implicit TLS (SMTPS, no STARTTLS step); only a
 * connect-stage failure retries. Credentials are never logged or put
 * in errors. */
function smtpSendMail(from, to, data) {
  /* One send attempt against one host:port. implicitTls = SMTPS (port
   * 465): TLS from the first byte, then EHLO -> AUTH LOGIN -> MAIL FROM
   * -> RCPT TO -> DATA -> QUIT, with no STARTTLS step. Otherwise plain
   * connect, then EHLO -> STARTTLS -> EHLO -> ... as before. Resolves
   * on the 250 after DATA; any failure rejects with EMAIL_SEND_FAILED
   * and logs one '[smtp] send failed ...' line (stage + host + port +
   * SMTP code + server message, and the Node error code when the socket
   * itself errors) so the real Gmail error is visible in Render logs.
   * Credentials are never logged or put in errors. */
  function tryOnce(attempt) {
    return new Promise(function (resolve, reject) {
      var settled = false;
      var sock = null;
      var buf = '';
      var pending = [];
      var replyLines = [];
      /* Diagnosis for the real Gmail send: the stage we were in when the
       * failure happened, and the last SMTP reply (code + server text).
       * Render logs show nothing today because nothing logs the mailer
       * error — every failure path below goes through fail(), which logs
       * one [smtp] line. NEVER log credentials or the OTP: only the
       * server's reply text is logged, never anything we sent (the AUTH
       * payloads are base64 credentials). */
      var stage = 'connect';
      var lastReply = null;
      var host = attempt.host;
      var port = attempt.port;
      function logSmtpFailure(msg) {
        var rep = lastReply ? (lastReply.code + ' ' + lastReply.text) : '-';
        console.error('[smtp] send failed stage=' + stage + ' host=' + host +
          ' port=' + port + ' reply=' +
          String(rep).replace(/[\r\n]+/g, ' | ').slice(0, 300) + ' error=' + msg);
      }
      function settle(fn, arg) {
        if (settled) { return; }
        settled = true;
        clearTimeout(timer);
        try { if (sock) { sock.destroy(); } } catch (e) {}
        fn(arg);
      }
      function fail(msg, isConnect) {
        logSmtpFailure(msg);
        var err = new Error(msg);
        err.code = 'EMAIL_SEND_FAILED';
        err.connectFailed = !!isConnect;
        settle(reject, err);
      }
      /* Whole-attempt budget: 30s (raised from 15s on 2026-12-08 — a 15s
       * budget is too tight for a slow egress path to Gmail; each tryOnce
       * (587 STARTTLS and 465 SMTPS fallback) gets its own 30s timer. On
       * fire it fails with 'smtp timeout'; a connect-stage timeout still
       * triggers the 465 fallback via err.connectFailed. Note this timer
       * is NOT the source of a socket-level ETIMEDOUT (that comes from
       * the socket 'error' handler below) — it only caps a hung send. */
      var timer = setTimeout(function () { fail('smtp timeout', stage === 'connect'); }, 30000);
      function onLine(line) {
        replyLines.push(line);
        var m = /^(\d{3})([ -])/.exec(line);
        if (!m || m[2] === '-') { return; } /* multi-line reply, keep waiting */
        var code = parseInt(m[1], 10);
        var text = replyLines.join('\n');
        replyLines = [];
        lastReply = { code: code, text: text };
        var w = pending.shift();
        if (w) { w({ code: code, text: text }); }
      }
      function onSockData(chunk) {
        buf += chunk;
        var i;
        while ((i = buf.indexOf('\r\n')) !== -1) {
          onLine(buf.slice(0, i));
          buf = buf.slice(i + 2);
        }
      }
      function attach(s) {
        s.setEncoding('utf8');
        s.on('data', onSockData);
        s.on('error', function (e) {
          /* Log the Node error code (ECONNREFUSED / ENOTFOUND / ETIMEDOUT
           * / EACCES ...) plus its message, so the Render log shows
           * WHETHER the connect failed on DNS, refusal, timeout or
           * egress — not just a bare 'socket error'. Only a failure
           * while stage is still 'connect' can trigger the 465 retry. */
          var code = e && e.code ? String(e.code) : '';
          var msg = e && e.message ? String(e.message) : 'socket error';
          fail(code ? code + ': ' + msg : msg, stage === 'connect');
        });
        s.on('close', function () {
          if (!settled) { fail('smtp connection closed', stage === 'connect'); }
        });
      }
      function readReply() {
        return new Promise(function (res) { pending.push(res); });
      }
      function writeLine(s) { sock.write(s + '\r\n'); }
      function expect(code, what) {
        return function (r) {
          stage = what;
          if (r.code !== code) {
            /* Include the server's message text in the error so the Render
             * log line shows WHY Gmail refused (e.g. 535 BadCredentials);
             * the text is the server's reply only, never a credential. */
            throw new Error('smtp ' + what + ' failed: ' + r.code + ' ' +
              String(r.text).replace(/[\r\n]+/g, ' | ').slice(0, 300));
          }
          return r;
        };
      }
      function afterConnect() {
        readReply().then(expect(220, 'greeting')).then(function () {
          writeLine('EHLO kbd-esports-backend');
          return readReply().then(expect(250, 'EHLO'));
        }).then(function () {
          if (attempt.implicitTls || GMAIL_SMTP_NO_TLS) { return; }
          writeLine('STARTTLS');
          return readReply().then(expect(220, 'STARTTLS')).then(function () {
            return new Promise(function (res, rej) {
              var t = tls.connect({ socket: sock, servername: host,
                rejectUnauthorized: !GMAIL_SMTP_TLS_INSECURE }, function () {
                sock.removeListener('data', onSockData);
                sock = t;
                attach(t);
                res();
              });
              t.on('error', function (e) {
                rej(new Error('smtp TLS error: ' + (e && e.message ? e.message : 'tls error')));
              });
            });
          });
        }).then(function () {
          writeLine('EHLO kbd-esports-backend');
          return readReply().then(expect(250, 'EHLO'));
        }).then(function () {
          writeLine('AUTH LOGIN');
          return readReply().then(expect(334, 'AUTH LOGIN'));
        }).then(function () {
          writeLine(b64utf8(GMAIL_USER));
          return readReply().then(expect(334, 'AUTH username'));
        }).then(function () {
          writeLine(b64utf8(GMAIL_APP_PASSWORD));
          return readReply().then(expect(235, 'AUTH password'));
        }).then(function () {
          writeLine('MAIL FROM:<' + from + '>');
          return readReply().then(expect(250, 'MAIL FROM'));
        }).then(function () {
          writeLine('RCPT TO:<' + to + '>');
          return readReply().then(expect(250, 'RCPT TO'));
        }).then(function () {
          writeLine('DATA');
          return readReply().then(expect(354, 'DATA'));
        }).then(function () {
          stage = 'DATA send';
          sock.write(data + '\r\n.\r\n');
          return readReply().then(expect(250, 'DATA send'));
        }).then(function () {
          try { writeLine('QUIT'); sock.end(); } catch (e) {}
          settle(resolve);
        }).catch(function (e) {
          if (e && e.code === 'EMAIL_SEND_FAILED') { settle(reject, e); return; }
          fail('email send failed: ' + (e && e.message ? e.message : 'smtp error'));
        });
      }
      if (attempt.implicitTls) {
        /* SMTPS: TLS from the first byte; the greeting arrives over the
         * encrypted socket, and there is no STARTTLS step. */
        console.log('[smtp] connect ' + host + ':' + port + ' (fallback) implicit TLS');
        sock = tls.connect({ host: host, port: port, servername: host,
          rejectUnauthorized: !GMAIL_SMTP_TLS_INSECURE }, function () {
          afterConnect();
        });
        attach(sock);
      } else {
        console.log('[smtp] connect ' + host + ':' + port + ' STARTTLS');
        sock = net.connect(port, host);
        attach(sock);
        afterConnect();
      }
    });
  }
  /* Primary: smtp.gmail.com:587 with STARTTLS. If the TCP connect itself
   * fails (DNS / refused / timeout / egress-blocked — the failure Render
   * logs today as a bare 'socket error'), retry ONCE on port 465 with
   * implicit TLS. Only a connect-stage failure retries; an auth,
   * recipient or DATA rejection fails at once, and if 465 also fails
   * its error is logged the same way and the 502 is returned as before. */
  return tryOnce({ host: GMAIL_SMTP_HOST, port: GMAIL_SMTP_PORT,
    implicitTls: false }).catch(function (e) {
    if (e && e.connectFailed) {
      return tryOnce({ host: GMAIL_SMTP_HOST, port: GMAIL_SMTP_FALLBACK_PORT,
        implicitTls: true, fallback: true });
    }
    throw e;
  });
}
function sendOtpEmail(to, otp) {
  if (!GMAIL_USER || !GMAIL_APP_PASSWORD) {
    var e0 = new Error('email provider not configured');
    e0.code = 'EMAIL_NOT_CONFIGURED';
    return Promise.reject(e0);
  }
  return smtpSendMail(GMAIL_SENDER_EMAIL, to, buildOtpMessage(to, otp));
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
var PAYMENT_BANNER_SLOTS = ['bkash_send_money_banner', 'bkash_payment_banner'];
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
function errJson(res, code, msg, extra) {
  var body = { success: false, error: msg };
  if (extra) { for (var k in extra) { body[k] = extra[k]; } }
  sendJson(res, code, body);
}
function sendJson(res, code, obj) {
  var s;
  try { s = JSON.stringify(obj); } catch (e) { s = '{"success":false,"error":"encode_error"}'; }
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(s);
}
function ok(res, obj) { obj.success = true; sendJson(res, 200, obj); }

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
      if (!u || u.status === 'banned' || u.status === 'suspended') { return null; }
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
        if (!u || u.status === 'banned' || u.status === 'suspended') { return null; }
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
  support_number: '',
  whatsapp_link: '',
  payment: { bkash: '', bkash_merchant: '', nagad: '', rocket: '' },
  addmoney: { min: 50, max: 25000, bkash_min: 50, bkash_max: 25000,
    nagad_min: 50, nagad_max: 25000, rocket_min: 50, rocket_max: 25000 },
  withdraw: { min: 100, max: 25000, daily_max_count: 1, daily_max_amount: 500 },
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
    bonus: 0 }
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
function matchPublic(m, forAdmin) {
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
   * strings. Everything else is type-tolerant (optInt/optString). */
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
    timeanddate: m.timeanddate || '', date: m.date || '', time: m.time || '',
    map: m.map || '', entrytype: m.entrytype || '',
    limit_players: int(m.limit_players, m.slots || 0), slots: int(m.slots, m.limit_players || 0),
    joined: int(m.joined, 0), status: st,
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
      list = list.filter(function (m) { return String(m.gametype) === String(query.gametype); });
    }
    if (query.status) {
      list = list.filter(function (m) { return String(m.status) === String(query.status); });
    }
    list.sort(function (a, b) { return String(a.timeanddate || '').localeCompare(String(b.timeanddate || '')); });
    return list;
  });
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
   * reset_password {email, otp, new_password}. send_otp emails the code
   * via Gmail SMTP (see sendOtpEmail); if the email fails, it answers 502 and
   * never claims success. The OTP is returned in the response only when
   * KBD_DEV_OTP=1 (testing only). */
  'POST /password_reset_secure.php': function (req, res, body, raw) {
    if (req.headers['x-signature']) {
      var v = verifyHmac(req, '/password_reset_secure.php', raw);
      if (!v.ok) { return errJson(res, 401, 'Invalid signature', { error_code: 'INVALID_SIGNATURE' }); }
    }
    var email = String(body.email || body.username || '').trim();
    var action = String(body.action || (body.otp ? (body.new_password ? 'reset_password' : 'verify_otp') : 'send_otp'));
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
        if (action === 'verify_otp') { return ok(res, { message: 'OTP verified' }); }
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
    return getMatchesList(query).then(function (list) {
      var slice = list.slice((page - 1) * limit, page * limit);
      ok(res, { matches: slice.map(function (m) { return matchPublic(m); }), total: list.length,
        page: page, limit: limit });
    });
  },
  'POST /get_matches.php': function (req, res, body) {
    var page = Math.max(1, int(body.page, 1));
    var limit = Math.max(1, Math.min(100, int(body.limit, 20)));
    return getMatchesList(body).then(function (list) {
      var slice = list.slice((page - 1) * limit, page * limit);
      ok(res, { matches: slice.map(function (m) { return matchPublic(m); }), total: list.length,
        page: page, limit: limit });
    });
  },

  /* GET /get_live_matches.php */
  'GET /get_live_matches.php': function (req, res) {
    return getMatchesList({ status: 'live' }).then(function (list) {
      ok(res, { matches: list.map(function (m) { return matchPublic(m); }), total: list.length });
    });
  },

  /* GET /get_my_matches.php — Bearer */
  'GET /get_my_matches.php': function (req, res) {
    return requireAuth(req, res).then(function (u) {
      if (!u) { return; }
      return dbList('/participations').then(function (all) {
        var mine = all.filter(function (p) { return p.user_id === u.id; });
        var ids = {};
        mine.forEach(function (p) { ids[p.match_id] = p; });
        return dbList('/matches').then(function (ms) {
          var out = ms.filter(function (m) { return ids[m.id]; }).map(function (m) {
            var p = ids[m.id];
            var mp = matchPublic(m);
            mp.joined_at = p.created_at; mp.player_names = p.player_names || [];
            return mp;
          });
          ok(res, { matches: out, total: out.length });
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
      var mp = matchPublic(m);
      ok(res, { match: mp, data: mp });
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
          return errJson(res, 400, 'Match is full');
        }
        return dbList('/participations').then(function (parts) {
          var dup = parts.some(function (p) { return p.user_id === u.id && p.match_id === m.id; });
          if (dup) { return errJson(res, 400, 'You have already joined this match'); }
          if (fee > 0 && num((u.wallet || {}).balance, 0) < fee) {
            return errJson(res, 400, 'Insufficient wallet balance to join this match',
              { error_code: 'WALLET_ERROR' });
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
        var dmc = int(lim.daily_max_count, 0), dma = num(lim.daily_max_amount, 0);
        var today = iso().slice(0, 10);
        var dailyCheck = Promise.resolve();
        if (dmc > 0 || dma > 0) {
          dailyCheck = dbList('/withdrawals').then(function (all) {
            var mine = all.filter(function (x) {
              return x.user_id === u.id && (x.status === 'pending' || x.status === 'approved') &&
                String(x.created_at || '').slice(0, 10) === today;
            });
            var sum = 0; mine.forEach(function (x) { sum += num(x.amount, 0); });
            if (dmc > 0 && mine.length >= dmc) {
              errJson(res, 400, 'Daily withdraw limit reached: only ' + dmc +
                ' withdraw per day is allowed', { error_code: 'DAILY_WITHDRAW_COUNT' });
              return true;
            }
            if (dma > 0 && sum + amount > dma) {
              errJson(res, 400, 'Daily withdraw amount limit is ৳' + dma +
                ' (you have already requested ৳' + sum + ' today)',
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
  },

  /* GET /get_myhistory.php — Bearer */
  'GET /get_myhistory.php': function (req, res) {
    return requireAuth(req, res).then(function (u) {
      if (!u) { return; }
      return dbList('/transactions').then(function (all) {
        var mine = all.filter(function (t) { return t.user_id === u.id; });
        mine.sort(function (a, b) { return String(b.created_at || '').localeCompare(String(a.created_at || '')); });
        var hist = mine.map(function (t) {
          return { id: t.id, type: t.type, amount: t.amount, balance_after: t.balance_after,
            note: t.note || '', reference: t.reference || '', status: t.status || 'completed',
            created_at: t.created_at || '', date: t.created_at || '' };
        });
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
          referral_bonus: num(r.bonus, 0), referer_id: u.referer_id || 0,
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
          var result = { message: 'Deposit submitted. It will be verified by an admin and added to your wallet.',
            deposit_id: did, id: did, txnid: txnid, amount: amount, status: 'pending' };
          return idemStore(idemKey, result).then(function () { ok(res, result); });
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

/* ---------------- ADMIN API (/admin/...) ---------------- */
var ALL_PERMS = ['users', 'wallet', 'deposits', 'withdrawals', 'matches',
  'banners', 'notices', 'payments', 'admin_create', 'settings', 'logs'];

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
          return errJson(res, 401, 'Invalid admin credentials');
        }
        var token = randToken();
        return dbPut('/admin_sessions/' + token, { token: token, admin_id: a.id,
          expires_at: nowMs() + 12 * 3600 * 1000, created_at: iso() }).then(function () {
          audit('admin.login', a.id, 'admin login ' + a.username);
          ok(res, { token: token, role: a.role, permissions: a.permissions || {},
            admin: publicAdmin(a) });
        });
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
        if (action === 'ban' || action === 'banned') { u.status = 'banned'; }
        else if (action === 'unban' || action === 'activate' || action === 'active') { u.status = 'active'; }
        else if (action === 'suspend' || action === 'suspended') { u.status = 'suspended'; }
        else { return errJson(res, 400, 'Unknown action (ban|unban|suspend|activate)'); }
        return saveUser(u).then(function () {
          audit('admin.user_' + action, a.id, 'user ' + u.username + ' -> ' + u.status);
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
      if (type !== 'credit' && type !== 'debit') { return errJson(res, 400, 'type must be credit or debit'); }
      if (!reason) { return errJson(res, 400, 'reason is required (audit log)'); }
      var idemKey = req.headers['idempotency-key'] || body.idempotency_key || '';
      return idemCheck(idemKey).then(function (prev) {
        if (prev) { return ok(res, prev); }
        return applyWallet(userId, function (w) {
          if (type === 'credit') { w.balance += amount; }
          else {
            if (w.balance - w.held < amount) { throw new Error('insufficient'); }
            w.balance -= amount;
          }
          return { type: 'admin_' + type, amount: type === 'credit' ? amount : -amount,
            note: 'Admin adjust by ' + a.username + ': ' + reason };
        }, { type: 'admin_' + type, reference: 'admin:' + a.username }).then(function (r) {
          audit('admin.wallet_adjust', a.id, type + ' ' + amount + ' user=' + userId + ' reason=' + reason);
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
                  audit('admin.deposit_approve', a.id, 'deposit ' + d.id + ' ' + d.amount +
                    (bonus > 0 ? ' + bonus ' + bonus : '') + ' ref=' + ref);
                  ok(res, { deposit: d, bonus: bonus, message: 'Deposit approved and credited' });
                });
              });
            });
          });
        } else if (action === 'reject') {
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
              audit('admin.deposit_reject', a.id, 'deposit ' + d.id + ' rejected');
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
          // held amount becomes a real debit; paid total rises
          return applyWallet(w.user_id, function (wal) {
            wal.held -= w.amount; wal.balance -= w.amount; wal.paid += w.amount;
            return { type: 'withdraw', amount: -w.amount, note: 'Withdraw approved ' + w.id };
          }, { type: 'withdraw', reference: w.id }).then(function () {
            w.status = 'approved'; w.updated_at = iso(); w.approved_by = a.username;
            w.payment_reference = String(body.payment_reference || body.reference || '');
            return dbPut('/withdrawals/' + w.id, w).then(function () {
              audit('admin.withdraw_approve', a.id, 'withdraw ' + w.id + ' ' + w.amount);
              ok(res, { withdrawal: w, message: 'Withdrawal approved' });
            });
          });
        } else if (action === 'reject') {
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
                audit('admin.withdraw_reject', a.id, 'withdraw ' + w.id + ' rejected, hold released');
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
        return dbGet('/matches/' + safeKey(id)).then(function (m) {
          if (!m) { return errJson(res, 404, 'Match not found'); }
          return dbPatch('/matches/' + m.id, { status: 'deleted' }).then(function () {
            audit('admin.match_delete', a.id, 'match ' + m.matchno + ' deleted');
            ok(res, { message: 'Match deleted' });
          });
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
          'map', 'entrytype', 'limit_players', 'slots', 'status', 'prizes', 'matchjoin'];
        var patch = {};
        fields.forEach(function (f) {
          if (body[f] !== undefined) { patch[f] = body[f]; }
        });
        if (patch.title && !patch.matchtitle) { patch.matchtitle = patch.title; }
        if (patch.matchtitle && !patch.title) { patch.title = patch.matchtitle; }
        if (patch.entryfee !== undefined) { patch.entryfee = num(patch.entryfee, 0); }
        if (patch.winprize !== undefined) { patch.winprize = num(patch.winprize, 0); }
        patch.updated_at = iso();
        return dbPatch('/matches/' + m.id, patch).then(function () {
          audit('admin.match_edit', a.id, 'match ' + m.matchno + ' edited');
          return dbGet('/matches/' + m.id).then(function (nm) {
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
      if (!title || !nbody) { return errJson(res, 400, 'title and body are required'); }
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
          body: nbody, created_at: iso(), created_by: a.username };
        return dbPut('/notifications/' + id, n).then(function () {
          audit('admin.notification_create', a.id,
            'notification ' + id + ' to ' + userId + ' (' + category + ')');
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
          audit('admin.subadmin_create', a.id, 'subadmin ' + username);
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
            var perms = clone(s.permissions || {});
            ALL_PERMS.forEach(function (p) {
              if (body.permissions[p] !== undefined) { perms[p] = !!body.permissions[p]; }
            });
            return dbPatch('/admins/' + id, { permissions: perms }).then(function () {
              changed.push('permissions');
              audit('admin.subadmin_edit', a.id, 'subadmin ' + s.username + ' permissions updated');
            });
          });
        }
        if (body.password && String(body.password).length >= 6) {
          chain = chain.then(function () {
            return dbPatch('/admins/' + id, { password_hash: hashPassword(String(body.password)) }).then(function () {
              changed.push('password');
              audit('admin.subadmin_password_reset', a.id, 'subadmin ' + s.username + ' password reset');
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
      ['maintenance', 'support_number', 'whatsapp_link', 'payment', 'addmoney',
       'withdraw', 'app_update', 'payment_images', 'payment_instructions',
       'rules', 'developers', 'referral', 'deposit_bonus', 'leaderboard'].forEach(function (f) {
        if (body[f] !== undefined) { patch[f] = body[f]; }
      });
      if (!Object.keys(patch).length) { return errJson(res, 400, 'No settings fields provided'); }
      return dbPatch('/settings', patch).then(function () {
        audit('admin.settings', a.id, 'settings updated: ' + Object.keys(patch).join(','));
        ok(res, { message: 'Settings saved' });
      });
    });
  },

  /* ---------- IMAGE HOSTING (v1.2) ---------- */
  /* POST /admin/images.php {slot, base64, content_type}
   * slot: one of the 6 working payment slots, or "banner" (home banner).
   * The filename is generated server-side so it always passes the app's
   * filter (<slot>_<6-digit-seq>_<6-hex>.webp). Only real WebP <= 500KB
   * is accepted (RIFF/WEBP magic bytes). Rate limit: 20 uploads/day/admin.
   * A payment-slot upload ALSO writes the served URL into settings
   * (payment_images for banner slots, payment_instructions for guide
   * slots — guides hold image URLs, not text, in the app's reading). */
  'POST /admin/images.php': function (req, res, body) {
    return requireAdmin(req, res, 'settings').then(function (a) {
      if (!a) { return; }
      var slot = String(body.slot || '').trim();
      if (PAYMENT_IMAGE_SLOTS.indexOf(slot) < 0 && slot !== 'banner') {
        return errJson(res, 400, 'Invalid slot. Must be one of: ' +
          PAYMENT_IMAGE_SLOTS.join(', ') + ' or "banner"');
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
          var record = { filename: filename, slot: slot, content_type: 'image/webp',
            size: buf.length, created_at: iso(), created_by: a.id, data: b64 };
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
            ok(res, { url: url, filename: filename, slot: slot });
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
  }
};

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
  var m = { id: id, matchno: matchno, matchtitle: title, title: title,
    gametype: gametype, game_type: gametype,
    matchtype: String(body.matchtype || body.type || ''),
    entryfee: num(body.entryfee || body.matchentryfee, 0),
    winprize: num(body.winprize, 0),
    totalwinprize: num(body.totalwinprize, body.winprize || 0),
    perkill: num(body.perkill, 0),
    timeanddate: String(body.timeanddate || ''),
    date: String(body.date || ''), time: String(body.time || ''),
    map: String(body.map || ''), entrytype: String(body.entrytype || ''),
    limit_players: int(body.limit_players, body.slots || 0),
    slots: int(body.slots, body.limit_players || 0),
    joined: 0, status: String(body.status || 'upcoming'),
    prizes: body.prizes || [], matchjoin: String(body.matchjoin || ''),
    room_id: '', room_password: '', results_submitted: false,
    created_at: iso(), updated_at: iso() };
  return dbPut('/matches/' + id, m).then(function () {
    audit('admin.match_create', admin.id, 'match ' + matchno + ' ' + title);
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
      pathname.indexOf('/admin/') === 0;
    var run = function () {
      try {
        var r = found.fn(req, res, rb.body, rb.raw, query, found.id);
        if (r && typeof r.catch === 'function') {
          r.catch(function (e) {
            console.error('[error]', method, pathname, e && e.stack || e);
            if (!res.headersSent) { errJson(res, 500, 'Internal server error'); }
          });
        }
      } catch (e) {
        console.error('[error]', method, pathname, e && e.stack || e);
        if (!res.headersSent) { errJson(res, 500, 'Internal server error'); }
      }
    };
    if (maintExempt) { return run(); }
    getSettings().then(function (s) {
      if (s && s.maintenance) {
        return errJson(res, 503, 'App is under maintenance. Please try again later.',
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

