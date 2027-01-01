// Owner web explicit errors + auto room-key (2026-12-30 batch):
// every connect/subscribe/decrypt/send failure must surface with an
// actionable reason, and refresh/reconnect must auto-obtain the
// room key via the signed resync channel with bounded auto-retry.
const fs = require('fs'), path = require('path');
const assert = require('assert'), vm = require('vm');

const html = fs.readFileSync(path.join(__dirname, 'web', 'index.html'), 'utf8');
const protocolJs = fs.readFileSync(path.join(__dirname, 'web', 'protocol.js'), 'utf8');
const viewJs = fs.readFileSync(path.join(__dirname, 'web', 'view.js'), 'utf8');
let passed = 0;
const check = async (n, fn) => { await fn(); passed++; console.log('ok - ' + n); };

// MB-CRYPTO block (pure helpers, incl. resync retry policy).
const m = protocolJs.match(/\/\* MB-CRYPTO-BEGIN \*\/([\s\S]*?)\/\* MB-CRYPTO-END \*\//);
assert.ok(m, 'MB-CRYPTO block not found');
const sb = { crypto: globalThis.crypto, TextEncoder, TextDecoder, atob, console, URL };
vm.createContext(sb);
vm.runInContext(m[1] + '\n;globalThis.__MB = MB;', sb);
const MB = sb.__MB;

// MqttWsClient + mqtt helpers with a fake WebSocket.
const cls = html.match(/class MqttWsClient \{[\s\S]*?\n\}\n/);
assert.ok(cls, 'MqttWsClient class not found');
const helpers = html.match(/function mqttEncodeLength[\s\S]*?function mqttString\(s\) \{[\s\S]*?\n\}\n/);
assert.ok(helpers, 'mqtt helpers not found');
const net = { TextEncoder, TextDecoder, console, setTimeout, clearTimeout,
  setInterval: (fn) => fn, clearInterval() {} };
vm.createContext(net);
vm.runInContext(helpers[0] + cls[0] +
  '\n;globalThis.__MqttWsClient = MqttWsClient;', net);
function mkClient(opts) {
  const states = [], msgs = [];
  const c = new net.__MqttWsClient('wss://x', 't',
    (msg) => msgs.push(msg), (st, msg) => states.push([st, msg]), opts);
  net.WebSocket = class {
    constructor() { this.readyState = 1; this.sent = []; this.closed = false; }
    send(bytes) { this.sent.push([...bytes]); }
    receive(bytes) { this.onmessage({ data: Uint8Array.from(bytes).buffer }); }
    close() { this.closed = true; this.readyState = 3; }
  };
  return { c, states, msgs };
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

(async () => {
await check('resync auto-retry policy is bounded with backoff', () => {
  assert.strictEqual(MB.RESYNC_MAX_ATTEMPTS, 4);
  assert.deepStrictEqual([1, 2, 3, 4, 9].map(MB.resyncRetryDelayMs),
    [5000, 10000, 20000, 30000, 30000]);
});

await check('CONNACK refusal reason survives onclose (not generic)', () => {
  const { c, states } = mkClient();
  c.connect(); c.ws.onopen();
  c.ws.receive([0x20, 2, 0, 5]); // not authorized
  assert.ok(c.ws.closed, 'socket closed after refusal');
  c.ws.onclose();
  const last = states[states.length - 1];
  assert.strictEqual(last[0], 'closed');
  assert.match(last[1], /broker 拒绝连接，代码 5（未授权/);
  assert.match(last[1], /topic 权限/);
});

await check('malformed CONNACK is explicit terminal error', () => {
  const { c, states } = mkClient();
  c.connect(); c.ws.onopen();
  c.ws.receive([0x20, 1, 0]);
  assert.match(c.feedError, /格式异常的 CONNACK/);
  assert.ok(states.some(([st, msg]) => st === 'error' && /CONNACK/.test(msg)));
});

await check('handshake timeout: no CONNACK surfaces + closes', async () => {
  const { c, states } = mkClient({ handshakeTimeoutMs: 20 });
  c.connect(); c.ws.onopen();
  await sleep(50);
  assert.ok(c.ws.closed, 'socket closed on handshake timeout');
  assert.match(c.closeReason, /连接超时.*未收到 CONNACK/);
  assert.ok(states.some(([st, msg]) => st === 'error' && /连接超时/.test(msg)));
});

await check('handshake timeout: CONNACK but no SUBACK surfaces subscribe stage', async () => {
  const { c, states } = mkClient({ handshakeTimeoutMs: 20 });
  c.connect(); c.ws.onopen();
  c.ws.receive([0x20, 2, 0, 0]); // CONNACK ok, subscribe sent, no SUBACK
  await sleep(50);
  assert.ok(c.ws.closed);
  assert.match(c.closeReason, /订阅超时.*SUBACK/);
  assert.ok(states.some(([st, msg]) => st === 'error' && /订阅超时/.test(msg)));
});

await check('SUBACK 0x80 refusal is explicit with ACL guidance', () => {
  const { c, states } = mkClient();
  c.connect(); c.ws.onopen();
  c.ws.receive([0x20, 2, 0, 0]);
  const id = c.pendingSubId;
  c.ws.receive([0x90, 3, id >> 8, id & 0xff, 0x80]);
  assert.ok(c.ws.closed);
  assert.match(c.closeReason, /拒绝订阅.*0x80.*ACL/);
  c.ws.onclose(); // onclose surfaces closeReason explicitly
  assert.ok(states.some(([st, msg]) => st === 'closed' && /拒绝订阅/.test(msg)),
    JSON.stringify(states));
});

await check('subscribe send throw is explicit, not uncaught/silent', () => {
  const { c, states } = mkClient();
  c.connect(); c.ws.onopen();
  c.ws.receive([0x20, 2, 0, 0]);
  c.ws.send = () => { throw new Error('socket boom'); };
  c.subscribe(['t', 'presence-x']); // must not throw
  assert.match(c.closeReason, /订阅发送失败：socket boom/);
  assert.ok(states.some(([st, msg]) => st === 'error' && /订阅发送失败/.test(msg)));
});

await check('malformed PUBLISH via onmessage is explicit feed error', () => {
  const { c, states } = mkClient();
  c.connect(); c.ws.onopen();
  c.ws.receive([0x30, 4, 0, 9, 0x74, 0x61]); // topicLen 9 > body
  assert.match(c.feedError, /入站数据处理失败：PUBLISH 包格式异常/);
  assert.ok(c.ws.closed);
  assert.ok(states.some(([st]) => st === 'error'));
});

await check('oversize inbound payload dropped with explicit notice', () => {
  const { c, states, msgs } = mkClient();
  c.connect(); c.ws.onopen();
  const payloadLen = 1024 * 1024 + 1;
  const bodyLen = 3 + payloadLen; // topic 't' + payload
  const varint = [];
  let n = bodyLen;
  do { let b = n % 128; n = Math.floor(n / 128); if (n > 0) b |= 0x80; varint.push(b); } while (n > 0);
  const frame = new Uint8Array(1 + varint.length + bodyLen);
  frame[0] = 0x30; frame.set(varint, 1);
  frame.set([0, 1, 0x74], 1 + varint.length);
  c.feed(frame);
  assert.deepStrictEqual(msgs, []);
  assert.ok(states.some(([st, msg]) => st === 'error' && /超过 1MB.*已丢弃/.test(msg)),
    JSON.stringify(states));
});

// view.js: inbound onError + actionable decrypt guidance.
const vm2 = viewJs.match(/\/\* MB-VIEWMODEL-BEGIN \*\/([\s\S]*?)\/\* MB-VIEWMODEL-END \*\//);
assert.ok(vm2, 'MB-VIEWMODEL block not found');
const vsb = { console };
vm.createContext(vsb);
vm.runInContext(vm2[1] + '\n;globalThis.__MBView = MBView;', vsb);
const MBView = vsb.__MBView;

await check('inbound queue reports task failure via onError, chain survives', async () => {
  const errors = [], ran = [];
  const q = MBView.createInboundQueue({ onError: (e) => errors.push(e.message) });
  q.push(1, async () => { throw new Error('decrypt boom'); });
  q.push(1, async () => { ran.push(1); });
  await q.idle();
  assert.deepStrictEqual(errors, ['decrypt boom']);
  assert.deepStrictEqual(ran, [1]);
});

await check('decrypt/verify failed rows carry actionable guidance', () => {
  const vmModel = MBView.createViewModel({ rooms: ['muc-3'], members: ['owner', 'mua'] });
  const msg = MBView.ingest(vmModel, { from: 'mua', id: 'x1',
    ts: '2026-12-30T00:00:00Z', status: 'error',
    error: 'signature verification failed' });
  assert.match(msg.body, /解密\/验签失败/);
  assert.match(msg.body, /建议：核对该成员公钥/);
  assert.match(MBView.decryptErrorGuidance('owner-resync responder not an approved member: x'),
    /自动重试补密钥/);
  assert.match(MBView.decryptErrorGuidance('malformed payload'), /发送方格式错误/);
});

await check('page wiring: no silent paths in send/resync/startup', () => {
  // Send: publish is awaited before the ok row is ingested; the
  // failure branch ingests an explicit failed row and releases dedup.
  const sendFn = html.slice(html.indexOf('async function sendMessage()'),
    html.indexOf('// Owner per-room rotate'));
  assert.ok(sendFn.indexOf('await client.publish') <
    sendFn.indexOf("status: 'ok', inner"), 'no optimistic ok row before PUBACK');
  assert.match(sendFn, /seenIds\.delete\(id\.toLowerCase\(\)\)/);
  assert.match(sendFn, /发送失败，未送达/);
  // Resync: bounded auto-retry + visible success/rejection states.
  assert.match(html, /RESYNC_MAX_ATTEMPTS/);
  assert.match(html, /秒后自动重试补群密钥/);
  assert.match(html, /已自动补齐 epoch/);
  assert.match(html, /resync 响应被拒绝/);
  assert.match(html, /自动补群密钥失败（已重试/);
  // Malformed envelope, startup failure, missing-item guidance.
  assert.match(html, /malformed envelope: 不是合法 JSON/);
  assert.match(html, /页面初始化失败/);
  assert.match(html, /主人 X25519 私钥（私钥不落盘，刷新后需重新载入）/);
  // Room action publish-but-not-installed is explicit.
  assert.match(html, /分发已发布（epoch/);
  // Private keys still never persisted by these paths.
  assert.ok(!/localStorage\.setItem\([^)]*(priv|Priv)/.test(html),
    'no private key written to localStorage');
});

console.log('web-errors-test: ' + passed + ' passed');
})().catch((e) => { console.error(e); process.exit(1); });
