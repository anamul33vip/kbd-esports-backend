/* Test helper: computes the app's HMAC exactly as the Android app does and
 * issues signed curl-style requests. Usage:
 *   node test_client.js <METHOD> <PATH> [JSON-BODY] [EXTRA-HEADER "Name: value" ...]
 * Env: KBD_API_KEY, KBD_BASE (default http://localhost:3000)
 * Prints the HTTP status line + response body. */
'use strict';
var crypto = require('crypto');
var key = process.env.KBD_API_KEY || '';
var base = process.env.KBD_BASE || 'http://localhost:3000';
var method = process.argv[2] || 'GET';
var path = process.argv[3] || '/';
var bodyStr = process.argv[4] || '';
var headers = { 'Content-Type': 'application/json' };
for (var i = 5; i < process.argv.length; i++) {
  var p = process.argv[i].split(':');
  headers[p[0].trim()] = p.slice(1).join(':').trim();
}
var ts = String(Date.now());
var signPath = path.split('?')[0];
if (method === 'POST' && bodyStr) {
  headers['X-Timestamp'] = ts;
  headers['X-Signature'] = crypto.createHmac('sha256', key)
    .update(signPath + ts + bodyStr, 'utf8').digest('base64');
}
fetch(base + path, { method: method, headers: headers,
  body: (method === 'POST' ? bodyStr : undefined) })
  .then(function (r) { return r.text().then(function (t) {
    console.log('HTTP ' + r.status + '\n' + t);
  }); })
  .catch(function (e) { console.error('ERR', e.message); process.exit(1); });
