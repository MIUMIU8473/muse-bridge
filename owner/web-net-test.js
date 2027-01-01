// Owner web network hardening (external review PR-B): CSP meta,
// plaintext ws:// loopback-only broker validation, bounded
// auto-reconnect backoff, and no innerHTML rendering. Extracts the
// MB-CRYPTO block (where the pure helpers live) like web-group-test.
const fs = require('fs'), path = require('path');
const assert = require('assert'), vm = require('vm');

const html = fs.readFileSync(path.join(__dirname, 'web', 'index.html'), 'utf8');
const protocolJs = fs.readFileSync(path.join(__dirname, 'web', 'protocol.js'), 'utf8');
const m = protocolJs.match(/\/\* MB-CRYPTO-BEGIN \*\/([\s\S]*?)\/\* MB-CRYPTO-END \*\//);
assert.ok(m, 'MB-CRYPTO block not found in owner/web/protocol.js');
const sandbox = { crypto: globalThis.crypto, TextEncoder, TextDecoder, atob, console, URL };
vm.createContext(sandbox);
vm.runInContext(m[1] + '\n;globalThis.__MB = MB;', sandbox);
const MB = sandbox.__MB;

let passed = 0;
const check = (n, fn) => { fn(); passed++; console.log('ok - ' + n); };

check('wss broker allowed anywhere, ws loopback allowed', () => {
  for (const ok of [
    'wss://broker.example.org:8084/mqtt',
    'wss://192.168.1.10/mqtt',
    'ws://127.0.0.1:8083/mqtt',
    'ws://127.5.0.9/mqtt',
    'ws://localhost:8083/mqtt',
    'ws://LOCALHOST./mqtt',
    'ws://dev.localhost/mqtt',
    'ws://127.1/mqtt', // WHATWG URL normalizes to 127.0.0.1
  ]) assert.strictEqual(MB.brokerUrlError(ok), null, ok);
});

check('plaintext ws to non-loopback rejected with wss guidance', () => {
  for (const bad of [
    'ws://broker.example.org/mqtt',
    'ws://192.168.1.10/mqtt',
    'ws://10.0.0.5/mqtt',
    'ws://0.0.0.0/mqtt',
    'ws://[::]/mqtt',
    'ws://127.0.0.1.evil.example/mqtt',
    'ws://localhost.evil.example/mqtt',
    'ws://128.0.0.1/mqtt',
  ]) assert.match(MB.brokerUrlError(bad), /明文 ws:\/\/.*loopback.*wss:\/\//, bad);
});

check('non-ws schemes and garbage rejected as before', () => {
  for (const bad of ['http://127.0.0.1/mqtt', 'mqtt://127.0.0.1', '',
                     'not a url', 'ws://', null, undefined, 42])
    assert.match(MB.brokerUrlError(bad), /ws:\/\/ 或 wss:\/\//, String(bad));
});

check('ws [::1] rejected with 127.0.0.1 guidance (CSP cannot allow it)', () => {
  assert.match(MB.brokerUrlError('ws://[::1]:8083/mqtt'), /127\.0\.0\.1/);
  assert.strictEqual(MB.brokerUrlError('wss://[::1]:8084/mqtt'), null);
});

check('isLoopbackHost boundaries', () => {
  assert.strictEqual(MB.isLoopbackHost('127.255.255.254'), true);
  assert.strictEqual(MB.isLoopbackHost('127.256.0.1'), false);
  assert.strictEqual(MB.isLoopbackHost('[::1]'), true);
  assert.strictEqual(MB.isLoopbackHost('::ffff:127.0.0.1'), false);
  assert.strictEqual(MB.isLoopbackHost(''), false);
});

check('reconnect backoff doubles and is bounded at 30s', () => {
  assert.deepStrictEqual([1, 2, 3, 4, 5, 6, 7, 20].map(MB.reconnectDelayMs),
    [1000, 2000, 4000, 8000, 16000, 30000, 30000, 30000]);
  assert.strictEqual(MB.reconnectDelayMs(0), 1000);
  assert.strictEqual(MB.reconnectDelayMs(NaN), 1000);
});

check('CSP meta locks down everything the single file allows', () => {
  const csp = html.match(/<meta http-equiv="Content-Security-Policy" content="([^"]+)">/);
  assert.ok(csp, 'CSP meta present');
  // CSP must precede the inline style/script it governs.
  assert.ok(html.indexOf('Content-Security-Policy') < html.indexOf('<link rel="stylesheet"'));
  assert.ok(!html.includes('<style>'), 'style extracted to style.css (external review 4)');
  const directives = {};
  for (const part of csp[1].split(';')) {
    const [name, ...vals] = part.trim().split(/\s+/);
    if (name) directives[name] = vals;
  }
  assert.deepStrictEqual(directives['default-src'], ["'none'"]);
  assert.deepStrictEqual(directives['object-src'], ["'none'"]);
  assert.deepStrictEqual(directives['base-uri'], ["'none'"]);
  assert.deepStrictEqual(directives['form-action'], ["'none'"]);
  // Inline script/style are the page itself; external script is not.
  assert.deepStrictEqual(directives['script-src'], ["'self'", "'unsafe-inline'"]);
  assert.deepStrictEqual(directives['style-src'], ["'self'", "'unsafe-inline'"]);
  const connect = directives['connect-src'];
  assert.ok(connect.includes("'self'"), 'config.local.json fetch');
  assert.ok(connect.includes('wss:'), 'remote broker over wss');
  assert.ok(!connect.includes('ws:'), 'no bare ws: (plaintext anywhere)');
  for (const loop of ['ws://127.0.0.1:*', 'ws://localhost:*'])
    assert.ok(connect.includes(loop), loop);
  // No IPv6 literal source syntax in CSP: Chromium ignores
  // ws://[::1]:* as invalid, so it must not be listed (fail-closed
  // but misleading); brokerUrlError redirects [::1] to 127.0.0.1.
  assert.ok(!csp[1].includes('[::1]'), 'no invalid [::1] CSP token');
  // CSS fold-arrow mask is a data:image/svg+xml; img-src must allow it.
  assert.deepStrictEqual(directives['img-src'], ["'self'", 'data:']);
  // frame-ancestors is ignored in meta CSP; it must not pretend.
  assert.ok(!('frame-ancestors' in directives));
});

check('no innerHTML / insertAdjacentHTML rendering remains', () => {
  assert.ok(!html.includes('.innerHTML'), 'innerHTML assignment');
  assert.ok(!html.includes('insertAdjacentHTML'));
  assert.ok(html.includes('function noteEl('), 'noteEl helper');
});

check('broker validation wired into connect and auto-connect gate', () => {
  assert.ok(html.includes('const brokerErr = MB.brokerUrlError(broker);'));
  assert.ok(html.includes('const complete = !MB.brokerUrlError(broker) &&'));
  assert.ok(!html.includes('/^wss?:\\/\\//.test(broker)'), 'old regex gate gone');
});

check('auto-reconnect only after a healthy session, disconnect cancels', () => {
  assert.ok(html.includes('let everSubscribed = false;'));
  assert.ok(html.includes('if (!everSubscribed || (client && client.closedByUser))'));
  assert.ok(html.includes('const delay = MB.reconnectDelayMs(reconnectAttempt);'));
  assert.ok(html.includes('client.connect();\n        }, delay);'),
    'retry reuses same client (keys/viewModel retained)');
  const disc = html.slice(html.indexOf("$('disconnectBtn').addEventListener"));
  assert.ok(disc.startsWith("$('disconnectBtn').addEventListener('click', () => {\n  cancelReconnect();"));
  // Clearing keys/plaintext happens only on explicit disconnect and
  // room removal, never in the transient-close path.
  assert.strictEqual(html.split('MB.clearGroupStates(groupStates);').length - 1, 1,
    'full clear only in disconnect handler');
  assert.ok(!/state === 'closed'[\s\S]{0,200}clearGroupStates/.test(html));
  // Explicit disconnect must not leave a stale connected status.
  assert.ok(disc.slice(0, 800).includes("setStatus('已断开');"));
});

console.log('web-net-test: ' + passed + ' passed');
