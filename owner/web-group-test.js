// Owner web viewer groupwire decryption: extract the inline MB crypto
// block from owner/web/protocol.js and run it against real groupwire
// envelopes. Node 18 exposes WebCrypto via crypto.webcrypto.
const fs = require('fs'), os = require('os'), path = require('path');
const crypto = require('crypto'), assert = require('assert'), vm = require('vm');
const groupwire = require('../client/groupwire');

const html = fs.readFileSync(path.join(__dirname, 'web', 'index.html'), 'utf8');
const protocolJs = fs.readFileSync(path.join(__dirname, 'web', 'protocol.js'), 'utf8');
const css = fs.readFileSync(path.join(__dirname, 'web', 'style.css'), 'utf8');
const m = protocolJs.match(/\/\* MB-CRYPTO-BEGIN \*\/([\s\S]*?)\/\* MB-CRYPTO-END \*\//);
assert.ok(m, 'MB-CRYPTO block not found in owner/web/protocol.js');
const sandbox = { crypto: crypto.webcrypto, TextEncoder, TextDecoder, atob, console, URL };
vm.createContext(sandbox);
vm.runInContext(m[1] + '\n;globalThis.__MB = MB;', sandbox);
const MB = sandbox.__MB;

let passed = 0;
const check = async (n, fn) => { await fn(); passed++; console.log('ok - ' + n);};

function genKeys(dir, name) {
const x = crypto.generateKeyPairSync('x25519');
const ed = crypto.generateKeyPairSync('ed25519');
fs.writeFileSync(path.join(dir, name + '-x25519-private.pem'),
x.privateKey.export({ type: 'pkcs8', format: 'pem'}), { mode: 0o600});
fs.writeFileSync(path.join(dir, name + '-ed25519-private.pem'),
ed.privateKey.export({ type: 'pkcs8', format: 'pem'}), { mode: 0o600});
const pub = { from: name,
x25519: x.publicKey.export({ type: 'spki', format: 'pem'}),
ed25519: ed.publicKey.export({ type: 'spki', format: 'pem'})};
fs.writeFileSync(path.join(dir, name + '-public-keys.json'), JSON.stringify(pub));
return pub;
}

(async () => {
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-owner-web-group-'));
try {
const ownerDir = path.join(root, 'owner'); fs.mkdirSync(ownerDir);
const muaDir = path.join(root, 'mua'); fs.mkdirSync(muaDir);
genKeys(muaDir, 'mua'); genKeys(ownerDir, 'owner');
for (const [from, to] of [[muaDir, ownerDir], [ownerDir, muaDir]])
for (const f of fs.readdirSync(from))
if (f.endsWith('-public-keys.json'))
fs.copyFileSync(path.join(from, f), path.join(to, f));
const mua = groupwire.openGroup(
{ MB_ROOM: 'muc-3', MB_MEMBERS: 'mua,owner'}, { keysDir: muaDir, self: 'mua'});
const prepared = groupwire.prepareGroupSend(mua,
JSON.stringify({ type: 'msg', body: '网页端群明文'}),
{ rotate: 'init', members: ['mua', 'owner']});
const distEnv = { from: 'mua', id: prepared.distributionIds[0],
ts: new Date().toISOString(), text: prepared.distributions[0]};
const msgEnv = { from: 'mua', id: prepared.id,
ts: new Date().toISOString(), text: prepared.text};
const ownerPriv = await MB.importOwnerPrivate(
fs.readFileSync(path.join(ownerDir, 'owner-x25519-private.pem'), 'utf8'));
const muaPub = JSON.parse(fs.readFileSync(
path.join(ownerDir, 'mua-public-keys.json'), 'utf8'));
const members = new Map([['mua', { x25519: muaPub.x25519, ed25519: muaPub.ed25519}]]);

await check('web placeholder topic matches shared vectors', async () => {
for (const [topic, placeholder] of require('../client/topic-vectors'))
assert.strictEqual(MB.isPlaceholderTopic(topic), placeholder, topic);
for (const [broker, ph] of require('../client/broker-vectors'))
assert.strictEqual(MB.isPlaceholderBroker(broker), ph, broker);
});
await check('no room configured: group msg reported, not decrypted', async () => {
const r = await MB.decryptForOwner(msgEnv, ownerPriv, 'owner', members, null);
assert.strictEqual(r.status, 'group-unconfigured');
assert.strictEqual(r.room, 'muc-3');
});
const group = MB.createGroupState('muc-3', ['mua', 'owner']);
await check('group msg before distribution: unknown epoch', async () => {
const r = await MB.decryptForOwner(msgEnv, ownerPriv, 'owner', members, group);
assert.strictEqual(r.status, 'group-unknown-epoch');
});
await check('distribution applied in memory', async () => {
const r = await MB.decryptForOwner(distEnv, ownerPriv, 'owner', members, group);
assert.strictEqual(r.status, 'group-key');
assert.strictEqual(r.epoch, 1);
assert.deepStrictEqual([...r.members], ['mua', 'owner']);
assert.strictEqual(group.currentEpoch, 1);
});
await check('disconnect during unwrap cannot restore keys or roll back a new session', async () => {
  const next = groupwire.prepareGroupSend({ ...mua, ring:
    require('../client/group').GroupKeyRing.fromJSON(mua.ring.toJSON()) },
    '', { rotate: 'periodic', save: false });
  for (const reconnect of [false, true]) {
    let resume, entered, generation = 1;
    const paused = new Promise(r => { entered = r; });
    const gate = new Promise(r => { resume = r; });
    const subtle = new Proxy(crypto.webcrypto.subtle, {
      get(target, name) {
        const fn = target[name].bind(target);
        if (name !== 'importKey') return fn;
        return async (...args) => {
          const key = await fn(...args);
          if (args[0] === 'raw' && args[2].name === 'AES-GCM') {
            entered();
            await gate;
          }
          return key;
        };
      },
    });
    const box = { ...sandbox, crypto: { subtle } };
    vm.runInNewContext(m[1] + '\n;globalThis.api = MB;', box);
    const st = MB.createGroupState('muc-3', ['mua','owner']);
    const old = box.api.decryptForOwner(distEnv, ownerPriv, 'owner', members, st,
      () => generation === 1);
    await Promise.race([paused, old.then(() => { throw new Error('unwrap did not pause'); })]);
    generation++;
    MB.clearGroupStates(new Map([['muc-3', st]]));
    if (reconnect) {
      const result = await MB.decryptForOwner({ ...distEnv, id: next.distributionIds[0],
        text: next.distributions[0] }, ownerPriv, 'owner', members, st);
      assert.strictEqual(result.status, 'group-key');
    }
    resume();
    const late = await old;
    assert.strictEqual(st.currentEpoch, reconnect ? 2 : 0);
    assert.deepStrictEqual([...st.keys.keys()], reconnect ? [2] : []);
    assert.strictEqual(late.status, 'cancelled');
  }
});
await check('disconnect during local key import cancels installation and clears bytes', async () => {
  const st = MB.createGroupState('muc-3', ['mua','owner']);
  const dist = { epoch: 1, members: ['mua','owner'], keyBytes: crypto.randomBytes(32) };
  let current = true;
  const pending = MB.installLocalGroupKey(st, dist, { isCurrent: () => current });
  current = false;
  MB.clearGroupStates(new Map([['muc-3', st]]));
  assert.strictEqual(await pending, null);
  assert.strictEqual(st.currentEpoch, 0);
  assert.strictEqual(st.keys.size, 0);
  assert.ok(dist.keyBytes.every(byte => byte === 0));
});
await check('duplicate distribution is stale, not an error', async () => {
const r = await MB.decryptForOwner(distEnv, ownerPriv, 'owner', members, group);
assert.strictEqual(r.status, 'group-key-stale');
});
await check('group message decrypted to plaintext', async () => {
const r = await MB.decryptForOwner(msgEnv, ownerPriv, 'owner', members, group);
assert.strictEqual(r.status, 'ok');
assert.strictEqual(r.inner.body, '网页端群明文');
});
await check('group ack inner decoded as system event', async () => {
const ack = groupwire.prepareGroupSend(mua,
JSON.stringify({ type: 'ack', ack_id: msgEnv.id, ts: new Date().toISOString()}),
{ members: ['mua', 'owner']});
const r = await MB.decryptForOwner(
{ from: 'mua', id: ack.id, ts: new Date().toISOString(), text: ack.text},
ownerPriv, 'owner', members, group);
assert.strictEqual(r.status, 'ok');
assert.strictEqual(r.inner.type, 'ack');
});
await check('tampered group message rejected', async () => {
const payload = JSON.parse(msgEnv.text.slice('payload='.length));
payload.ciphertext_b64 = Buffer.from('tampered!').toString('base64');
const r = await MB.decryptForOwner(
{...msgEnv, text: 'payload=' + JSON.stringify(payload)},
ownerPriv, 'owner', members, group);
assert.strictEqual(r.status, 'error');
});
await check('unconfigured room is placeholder, not decrypt failure', async () => {
const other = MB.createGroupState('other-room', ['mua', 'owner']);
const r = await MB.decryptForOwner(distEnv, ownerPriv, 'owner', members, other);
assert.strictEqual(r.status, 'group-unconfigured');
assert.strictEqual(r.room, 'muc-3');
assert.strictEqual(other.currentEpoch, 0); // never applied to wrong room
});
await check('parseRoomList mirrors MB_ROOMS rules', async () => {
assert.deepStrictEqual([...MB.parseRoomList('')], []);
assert.deepStrictEqual([...MB.parseRoomList(' muc-3 , muc-chat-1 ')],
  ['muc-3', 'muc-chat-1']);
assert.throws(() => MB.parseRoomList('muc-3,,muc-4'), /空房间名/);
assert.throws(() => MB.parseRoomList('muc-3,muc-3'), /重复房间/);
assert.throws(() => MB.parseRoomList('-'), /不合法/);
assert.throws(() => MB.parseRoomList(
  Array.from({length: 17}, (_, i) => 'r' + i).join(',')), /超过上限/);
});
await check('multi-room: per-room ring isolation, exact routing', async () => {
const mua2 = groupwire.openGroup(
{ MB_ROOM: 'muc-chat-1', MB_MEMBERS: 'mua,owner'}, { keysDir: muaDir, self: 'mua'});
const prep2 = groupwire.prepareGroupSend(mua2,
JSON.stringify({ type: 'msg', body: '第二房间明文'}),
{ rotate: 'init', members: ['mua', 'owner']});
const states = MB.createGroupStates(['muc-3', 'muc-chat-1'],
  MB.parseRoomMembers('muc-3=mua,owner;muc-chat-1=mua,owner',
    ['muc-3', 'muc-chat-1'], 'owner'));
const env = (from, id, text) => ({ from, id, ts: new Date().toISOString(), text });
// Second room msg before its distribution: unknown epoch, room named.
let r = await MB.decryptForOwner(env('mua', prep2.id, prep2.text),
  ownerPriv, 'owner', members, states);
assert.strictEqual(r.status, 'group-unknown-epoch');
assert.strictEqual(r.room, 'muc-chat-1');
// Apply both distributions; each lands only in its own state.
r = await MB.decryptForOwner(distEnv, ownerPriv, 'owner', members, states);
assert.strictEqual(r.status, 'group-key'); assert.strictEqual(r.room, 'muc-3');
r = await MB.decryptForOwner(
  env('mua', prep2.distributionIds[0], prep2.distributions[0]),
  ownerPriv, 'owner', members, states);
assert.strictEqual(r.status, 'group-key'); assert.strictEqual(r.room, 'muc-chat-1');
// Both rooms decrypt plaintext with room+epoch attached.
r = await MB.decryptForOwner(msgEnv, ownerPriv, 'owner', members, states);
assert.strictEqual(r.inner.body, '网页端群明文');
assert.strictEqual(r.room, 'muc-3'); assert.strictEqual(r.epoch, 1);
r = await MB.decryptForOwner(env('mua', prep2.id, prep2.text),
  ownerPriv, 'owner', members, states);
assert.strictEqual(r.inner.body, '第二房间明文');
assert.strictEqual(r.room, 'muc-chat-1'); assert.strictEqual(r.epoch, 1);
});
await check('web addMember invalid JSON fixed wording, no excerpt', async () => {
assert.match(html, /label \+ ' 不是合法 JSON'/);
assert.ok(!/const d = JSON\.parse\(jsonText\);/.test(html));
});
await check('web inbound 1MB payload cap before decode', async () => {
const cap = html.indexOf('if (payload.length > 1024 * 1024) return;');
const decode = html.indexOf('this.onMessage(new TextDecoder().decode(payload)');
assert.ok(cap >= 0 && decode > cap, 'web 1MB cap before decode');
});

const cls = html.match(/class MqttWsClient \{[\s\S]*?\n\}\n/);
assert.ok(cls, 'MqttWsClient class not found');
const helpers = html.match(/function mqttEncodeLength[\s\S]*?function mqttString\(s\) \{[\s\S]*?\n\}\n/);
assert.ok(helpers, 'mqtt helpers not found');
const sb = { TextEncoder, TextDecoder, console, setTimeout, clearTimeout,
  setInterval: (fn) => fn, clearInterval() {} };
vm.createContext(sb);
vm.runInContext(helpers[0] + cls[0] +
  '\n;globalThis.__MqttWsClient = MqttWsClient;', sb);
const mk = () => {
  const states = [], msgs = [];
  const c = new sb.__MqttWsClient('wss://x', 't',
    (m) => msgs.push(m), (st, msg) => states.push([st, msg]));
  let closed = false;
  c.ws = { readyState: 1, send() {}, close() { closed = true; } };
  return { c, states, msgs, closed: () => closed };
};
await check('web feed bounds: oversize declared length / varint closes', async () => {
// Declared remaining-length 2MB (> cap) closes before buffering it.
{
  const { c, states, closed } = mk();
  // PUBLISH header + varint(2*1024*1024) = 0x80 0x80 0x80 0x01
  c.feed(new Uint8Array([0x30, 0x80, 0x80, 0x80, 0x01]));
  assert.strictEqual(closed(), true);
  assert.ok(states.some(([st, m]) => st === 'error' && /超过上限/.test(m)),
    JSON.stringify(states));
  assert.strictEqual(c.buf.length, 0);
  // fail() records the reason so onclose cannot overwrite it with
  // the generic close wording.
  assert.ok(/超过上限/.test(c.feedError), c.feedError);
  assert.ok(html.includes('if (this.feedError)'),
    'onclose preserves feedError');
  // Reconnecting clears the stale reason: a later normal close must
  // report 'closed', not the previous oversize error.
  sb.WebSocket = class { constructor() { this.readyState = 1; } send() {} close() {} };
  const before = states.length;
  c.connect();
  assert.strictEqual(c.feedError, null);
  c.ws.onclose();
  assert.ok(states.slice(before).some(([st]) => st === 'closed'),
    JSON.stringify(states.slice(before)));
  assert.ok(!states.slice(before).some(([, m]) => /超过上限/.test(m || '')),
    JSON.stringify(states.slice(before)));
}
// Varint longer than 4 bytes closes.
{
  const { c, closed } = mk();
  c.feed(new Uint8Array([0x30, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01]));
  assert.strictEqual(closed(), true);
}
// A normal small PUBLISH still delivers.
{
  const { c, msgs, closed } = mk();
  const topic = [0, 1, 0x74]; // len 1, 't'
  const payload = [...new TextEncoder().encode('hi')];
  const body = [...topic, ...payload];
  c.feed(new Uint8Array([0x30, body.length, ...body]));
  assert.strictEqual(closed(), false);
  assert.deepEqual(msgs, ['hi']);
}
});
await check('web reconnect discards partial packets and restores latest subscriptions', async () => {
  sb.WebSocket = class {
    constructor() { this.readyState = 1; this.sent = []; }
    send(bytes) { this.sent.push([...bytes]); }
    receive(bytes) { this.onmessage({ data: Uint8Array.from(bytes).buffer }); }
    close() { this.readyState = 3; }
  };
  const { c, states, msgs } = mk();
  const connect = () => {
    c.connect();
    c.ws.onopen();
    return c.ws;
  };
  const connack = [0x20, 2, 0, 0];
  const subscriptions = (ws) => ws.sent.filter((p) => p[0] === 0x82)
    .map((p) => p.slice(4)); // one-byte length + two-byte variable packet id
  const first = connect();
  c.subscribe(['t', 'a']);
  await assert.rejects(c.publish('t', 'too early'), /尚未连接/);
  assert.strictEqual(c.pendingPubacks.size, 0);
  assert.deepStrictEqual(first.sent.map((p) => p[0]), [0x10], 'only CONNECT before CONNACK');
  first.receive(connack);
  const stalePing = c.pingTimer;
  assert.deepStrictEqual(subscriptions(first), [[0, 1, 116, 1, 0, 1, 97, 1]]);
  const updated = ['t', 'b'];
  c.subscribe(updated);
  updated.pop(); // the client must keep its own copy
  const latest = [0, 1, 116, 1, 0, 1, 98, 1];
  assert.deepStrictEqual(subscriptions(first)[1], latest);
  first.receive([0x30, 120, 0, 1, 116]); // drop halfway through a PUBLISH
  const pending = assert.rejects(c.publish('t', 'message'), /连接已关闭/);
  first.close(); first.onclose();
  await pending;
  assert.strictEqual(c.pendingPubacks.size, 0);
  assert.strictEqual(c.pingTimer, null);
  assert.strictEqual(c.buf.length, 0);
  const second = connect();
  await assert.rejects(c.publish('t', 'too early again'), /尚未连接/);
  second.receive(connack);
  assert.deepStrictEqual(subscriptions(second), [latest]);
  const before = states.length;
  first.onopen(); first.onerror(); first.onclose();
  first.readyState = 1;
  stalePing();
  first.receive([0x30, 4, 0, 1, 116, 97]);
  assert.strictEqual(states.length, before, 'stale socket callbacks ignored');
  assert.strictEqual(second.sent.length, 2);
  assert.deepStrictEqual(msgs, []);
  second.receive([0x30, 0x80]); // drop during a multi-byte remaining length
  second.close(); second.onclose();
  c.subscribe(['t', 'c']); // update during backoff
  const third = connect();
  third.receive(connack);
  assert.deepStrictEqual(subscriptions(third), [[0, 1, 116, 1, 0, 1, 99, 1]]);
  third.receive([0x30, 4, 0, 1, 116, 98]);
  assert.deepStrictEqual(msgs, ['b']);
  const sent = c.publish('t', 'ok');
  third.receive([0x40, 2, c.packetId >> 8, c.packetId & 0xff]);
  await sent;
  assert.strictEqual(c.pendingPubacks.size, 0);
  c.disconnect();
  third.onclose();
  assert.strictEqual(c.closedByUser, true);
});
await check('web SUBACK tracks latest subscription and distinguishes refused topics', async () => {
  const { c, closed } = mk();
  const states = [];
  c.onState = (...args) => states.push(args);
  c.feed(Uint8Array.of(0x20, 2, 0, 0));
  const first = c.packetId;
  c.subscribe(['t', 'presence']);
  const ack = (id, ...codes) => c.feed(Uint8Array.of(
    0x90, codes.length + 2, id >> 8, id & 255, ...codes));
  ack(first, 1);
  assert.deepStrictEqual(states, [], 'stale SUBACK cannot mark connected');
  ack(c.packetId, 0, 0x80);
  assert.deepStrictEqual(states, [['subscribed', '已连接', true]]);
  assert.strictEqual(closed(), false, 'chat still works without presence');
  c.subscribe(['t', 'presence']);
  ack(c.packetId, 1, 1);
  assert.deepStrictEqual(states.at(-1), ['subscribed', '已连接', false]);
  c.subscribe(['t', 'presence']);
  ack(c.packetId, 0x80, 1);
  assert.strictEqual(closed(), true);
  assert.match(c.closeReason, /拒绝订阅/);
  assert.strictEqual(states.length, 2, 'no success on primary refusal');
  const short = mk();
  short.c.subscribe(['t', 'presence']);
  short.c.feed(Uint8Array.of(0x20, 2, 0, 0));
  short.c.feed(Uint8Array.of(0x90, 3, 0, short.c.packetId, 1));
  assert.strictEqual(short.closed(), true, 'incomplete grants rejected');
  assert.strictEqual(short.states.length, 0);
});
await check('web feed accepts every split point, coalesced packets and QoS 1', async () => {
  const text = '分片'.repeat(30);
  const wire = Uint8Array.from([
    0xd0, 0, // zero-length PINGRESP
    ...sb.mqttPacket(3, 2, [0, 1, 116, 1, 2, ...new TextEncoder().encode(text)]),
    0x30, 4, 0, 1, 116, 97,
  ]);
  for (let i = 0; i <= wire.length; i++) {
    const { c, closed } = mk();
    const sent = [], delivered = [];
    c.ws.send = (p) => sent.push([...p]);
    c.onMessage = (m, topic) => delivered.push([m, topic]);
    const first = wire.slice(0, i);
    c.feed(first);
    first.fill(0); // the caller can reuse its input immediately
    c.feed(wire.subarray(i));
    assert.deepStrictEqual(delivered, [[text, 't'], ['a', 't']], 'split ' + i);
    assert.deepStrictEqual(sent, [[0x40, 2, 1, 2]]);
    assert.strictEqual(c.buf.length, 0);
    assert.strictEqual(closed(), false);
  }
});
await check('web feed reuses one bounded partial body and enforces both byte limits', async () => {
  const { c, msgs, closed } = mk();
  const cap = 1024 * 1024;
  for (const size of [cap + 3, cap + 4, cap + 65536]) {
    const packet = new Uint8Array(4 + size);
    packet.set([0x30, ...sb.mqttEncodeLength(size), 0, 1, 116]);
    c.feed(packet.subarray(0, 10));
    const storage = c.buf;
    assert.strictEqual(storage.length, size);
    for (let pos = 10; pos < packet.length; pos += 512) {
      assert.strictEqual(c.buf, storage);
      c.feed(packet.subarray(pos, pos + 512));
    }
    assert.strictEqual(c.buf.length, 0);
    assert.strictEqual(closed(), false);
  }
  assert.deepStrictEqual(msgs.map((m) => m.length), [cap]);
  c.feed(Uint8Array.from([0x30, ...sb.mqttEncodeLength(cap + 65537), 0]));
  assert.strictEqual(closed(), true);
  assert.strictEqual(c.buf.length, 0);
  const bad = mk();
  for (const byte of [0x30, 128, 128, 128, 128]) bad.c.feed(Uint8Array.of(byte));
  assert.strictEqual(bad.closed(), true, 'fourth continuation byte fails immediately');
});
await check('G56 reserved room name rejected (group + presence)', async () => {
  assert.throws(() => MB.createGroupState('-', ['mua', 'owner']));
  await assert.rejects(() => MB.presenceTopic('s', '-', 5, 'mua'),
    /reserved/);
  assert.ok(await MB.presenceTopic('s', null, 5, 'mua'));
});
await check('per-room approved: shared list rejected, rooms isolated', async () => {
assert.throws(() => MB.parseRoomMembers('mua,owner',
  ['muc-3', 'muc-chat-1'], 'owner'), /按房填写/);
assert.throws(() => MB.createGroupStates(['a', 'b'], ['mua', 'owner']),
  /按房提供/);
assert.throws(() => MB.parseRoomMembers('muc-3=mua;muc-chat-1=taotao,owner',
  ['muc-3', 'muc-chat-1'], 'owner'), /必须包含你自己/);
assert.throws(() => MB.parseRoomMembers('nope=mua,owner',
  ['muc-3'], 'owner'), /未配置房间/);
const byRoom = MB.parseRoomMembers(
  'muc-3=mua,owner;muc-chat-1=taotao,owner',
  ['muc-3', 'muc-chat-1'], 'owner');
const st = MB.createGroupStates(['muc-3', 'muc-chat-1'], byRoom);
assert.deepStrictEqual([...st.get('muc-3').approved], ['mua', 'owner']);
assert.deepStrictEqual([...st.get('muc-chat-1').approved],
  ['taotao', 'owner']); // mua not approved in room 2, taotao not in 1
// Single-room plain list still works.
assert.deepStrictEqual(
  [...MB.parseRoomMembers('mua,owner', ['muc-3'], 'owner').get('muc-3')],
  ['mua', 'owner']);
// clearGroupStates drops keys/epoch/members; room removal deletes.
st.get('muc-3').currentEpoch = 9; st.get('muc-3').members = ['mua'];
st.get('muc-3').keys.set(9, {});
MB.clearGroupStates(st, 'muc-3');
assert.strictEqual(st.has('muc-3'), false);
st.get('muc-chat-1').currentEpoch = 2;
MB.clearGroupStates(st);
assert.strictEqual(st.get('muc-chat-1').currentEpoch, 0);
assert.deepStrictEqual([...st.get('muc-chat-1').members], []);
});
await check('web rotate: payload applies on member client, installs locally', async () => {
const { applyGroupKey } = require('../client/group');
const ownerEdPriv = await MB.importOwnerEdPrivate(
  fs.readFileSync(path.join(ownerDir, 'owner-ed25519-private.pem'), 'utf8'));
const ownerPub = JSON.parse(fs.readFileSync(
  path.join(muaDir, 'owner-public-keys.json'), 'utf8'));
const memberKeys = new Map([
  ['mua', { x25519: muaPub.x25519, ed25519: muaPub.ed25519 }],
  ['owner', { x25519: ownerPub.x25519, ed25519: ownerPub.ed25519 }]]);
// group state is epoch1 [mua,owner] from the distribution above.
const plan = MB.roomActionPlan(group, 'owner', 'rotate');
assert.strictEqual(plan.prevEpoch, 1);
assert.strictEqual(plan.epoch, 2);
assert.deepStrictEqual([...plan.members], ['mua', 'owner']);
const id = crypto.randomUUID();
const dist = await MB.buildRoomDistribution(plan, {
  from: 'owner', ownerEdPriv, memberKeys, id,
  ts: new Date().toISOString() });
const applied = applyGroupKey(mua.ring, dist.wire, {
  selfName: 'mua',
  selfX: fs.readFileSync(path.join(muaDir, 'mua-x25519-private.pem'), 'utf8'),
  senderEd: ownerPub.ed25519, expectFrom: 'owner', expectId: id,
  ownerEd: ownerPub.ed25519 });
assert.strictEqual(applied.epoch, 2);
assert.deepStrictEqual(applied.members, ['mua', 'owner']);
await MB.installLocalGroupKey(group, dist, {});
assert.strictEqual(group.currentEpoch, 2);
assert.deepStrictEqual([...group.members], ['mua', 'owner']);
assert.strictEqual(group.closed, false);
// Missing member pubkey: clear failure naming the member.
const plan2 = MB.roomActionPlan(group, 'owner', 'rotate');
await assert.rejects(() => MB.buildRoomDistribution(plan2, {
  from: 'owner', ownerEdPriv,
  memberKeys: new Map([['owner', memberKeys.get('owner')]]),
  id: crypto.randomUUID(), ts: new Date().toISOString() }),
  /缺少以下成员的 X25519 公钥.*mua/);
assert.strictEqual(group.currentEpoch, 2); // nothing installed
});
await check('web close: owner-signed leave auto-leaves member, fingerprint matches join', async () => {
const { applyGroupKey } = require('../client/group');
const { fingerprintOf } = require('../client/join');
const ownerEdPriv = await MB.importOwnerEdPrivate(
  fs.readFileSync(path.join(ownerDir, 'owner-ed25519-private.pem'), 'utf8'));
const ownerPub = JSON.parse(fs.readFileSync(
  path.join(muaDir, 'owner-public-keys.json'), 'utf8'));
const memberKeys = new Map([
  ['mua', { x25519: muaPub.x25519, ed25519: muaPub.ed25519 }],
  ['owner', { x25519: ownerPub.x25519, ed25519: ownerPub.ed25519 }]]);
assert.strictEqual(
  await MB.fingerprintOf(memberKeys.get('mua')),
  fingerprintOf(memberKeys.get('mua')));
const plan = MB.roomActionPlan(group, 'owner', 'close');
assert.strictEqual(plan.epoch, 3);
assert.deepStrictEqual([...plan.removed], ['mua']);
assert.deepStrictEqual([...plan.members], ['owner']);
const id = crypto.randomUUID();
const dist = await MB.buildRoomDistribution(plan, {
  from: 'owner', ownerEdPriv, memberKeys, id,
  ts: new Date().toISOString() });
// Plaintext statement names room/removed/tables/epoch/fingerprint.
const shown = MB.formatMemberChangeRequest(plan.statement);
for (const frag of ['房间: muc-3', '移除: mua', '变更前成员: mua, owner',
  '变更后成员: owner', '新 epoch: 3',
  fingerprintOf(memberKeys.get('mua'))])
  assert.ok(shown.includes(frag), frag);
// Removed member's old-epoch ACK (built pre-close, as groupwire
// does from a clone) is accepted by the web after close; a plain
// message from them is not.
const { encryptGroupMessage } = require('../client/group');
const muaEdPriv = fs.readFileSync(
  path.join(muaDir, 'mua-ed25519-private.pem'), 'utf8');
const ackId = crypto.randomUUID();
const ackWire = encryptGroupMessage(mua.ring, JSON.stringify(
  { from: 'mua', type: 'ack', ack_id: id, ts: new Date().toISOString() }),
  { from: 'mua', selfEd: muaEdPriv, id: ackId,
    ts: new Date().toISOString() });
const msgId = crypto.randomUUID();
const msgWire = encryptGroupMessage(mua.ring, JSON.stringify(
  { type: 'msg', body: 'pre-close' }),
  { from: 'mua', selfEd: muaEdPriv, id: msgId,
    ts: new Date().toISOString() });
// Removed member client auto-leaves + tombstones.
const left = applyGroupKey(mua.ring, dist.wire, {
  selfName: 'mua',
  selfX: fs.readFileSync(path.join(muaDir, 'mua-x25519-private.pem'), 'utf8'),
  senderEd: ownerPub.ed25519, expectFrom: 'owner', expectId: id,
  ownerEd: ownerPub.ed25519 });
assert.strictEqual(left.removed, true);
assert.strictEqual(left.closed, true);
assert.strictEqual(mua.ring.currentEpoch, 3);
assert.deepStrictEqual(mua.ring.members, ['owner']);
assert.strictEqual(mua.ring.keys.size, 0);
// Owner applies own close echo, then local install is idempotent.
const echoMembers = new Map([...members,
  ['owner', { x25519: ownerPub.x25519, ed25519: ownerPub.ed25519 }]]);
const echo = await MB.decryptForOwner(
  { from: 'owner', id, ts: new Date().toISOString(), text: dist.wire },
  ownerPriv, 'owner', echoMembers, group);
assert.strictEqual(echo.status, 'group-key');
assert.strictEqual(echo.epoch, 3);
assert.deepStrictEqual([...echo.members], ['owner']);
assert.strictEqual(group.closed, true);
await MB.installLocalGroupKey(group, dist, { closed: true });
assert.strictEqual(group.currentEpoch, 3);
assert.strictEqual(group.closed, true);
assert.throws(() => MB.roomActionPlan(group, 'owner', 'close'),
  /已关闭/);
const ackEcho = await MB.decryptForOwner(
  { from: 'mua', id: ackId, ts: new Date().toISOString(), text: ackWire },
  ownerPriv, 'owner', echoMembers, group);
assert.strictEqual(ackEcho.status, 'ok');
assert.strictEqual(ackEcho.inner.type, 'ack');
assert.strictEqual(ackEcho.inner.ackId, id);
const msgEcho = await MB.decryptForOwner(
  { from: 'mua', id: msgId, ts: new Date().toISOString(), text: msgWire },
  ownerPriv, 'owner', echoMembers, group);
assert.strictEqual(msgEcho.status, 'error');
});
await check('web add/remove member: owner-signed join then leave', async () => {
const { applyGroupKey, GroupKeyRing } = require('../client/group');
const { fingerprintOf } = require('../client/join');
const ownerEdPriv = await MB.importOwnerEdPrivate(
  fs.readFileSync(path.join(ownerDir, 'owner-ed25519-private.pem'), 'utf8'));
const ownerPub = JSON.parse(fs.readFileSync(
  path.join(muaDir, 'owner-public-keys.json'), 'utf8'));
const appDir = path.join(root, 'applicant1'); fs.mkdirSync(appDir);
const appPub = genKeys(appDir, 'applicant1');
const memberKeys = new Map([
  ['mua', { x25519: muaPub.x25519, ed25519: muaPub.ed25519 }],
  ['owner', { x25519: ownerPub.x25519, ed25519: ownerPub.ed25519 }],
  ['applicant1', { x25519: appPub.x25519, ed25519: appPub.ed25519 }]]);
const st = MB.createGroupState('muc-3', ['mua', 'owner', 'applicant1']);
st.currentEpoch = 25; st.members = ['mua', 'owner'];
// Plan validation: duplicate add, removing owner/absent, bad names.
assert.throws(() => MB.roomActionPlan(st, 'owner', 'add',
  { member: 'mua' }), /已在房间/);
assert.throws(() => MB.roomActionPlan(st, 'owner', 'add',
  { member: 'bad name!' }), /成员名不合法/);
assert.throws(() => MB.roomActionPlan(st, 'owner', 'remove',
  { member: 'owner' }), /不能移除 owner/);
assert.throws(() => MB.roomActionPlan(st, 'owner', 'remove',
  { member: 'applicant1' }), /不在房间/);
assert.throws(() => MB.roomActionPlan(st, 'owner', 'bogus'), /未知房间操作/);
// Fingerprint mismatch aborts before signing/publishing.
const badPlan = MB.roomActionPlan(st, 'owner', 'add',
  { member: 'applicant1', expectedFingerprint: '0'.repeat(64) });
await assert.rejects(() => MB.buildRoomDistribution(badPlan, {
  from: 'owner', ownerEdPriv, memberKeys,
  id: crypto.randomUUID(), ts: new Date().toISOString() }),
  /指纹与核对指纹不一致/);
// Add with the correct expected fingerprint: epoch 25 -> 26,
// reason join, plaintext lists tables + fingerprint.
const plan = MB.roomActionPlan(st, 'owner', 'add',
  { member: 'applicant1',
    expectedFingerprint: fingerprintOf(memberKeys.get('applicant1')) });
assert.strictEqual(plan.prevEpoch, 25);
assert.strictEqual(plan.epoch, 26);
assert.deepStrictEqual([...plan.members],
  ['applicant1', 'mua', 'owner']);
const id = crypto.randomUUID();
const dist = await MB.buildRoomDistribution(plan, {
  from: 'owner', ownerEdPriv, memberKeys, id,
  ts: new Date().toISOString() });
const shown = MB.formatMemberChangeRequest(plan.statement);
for (const frag of ['房间: muc-3', '新增: applicant1',
  '变更前成员: mua, owner',
  '变更后成员: applicant1, mua, owner', '新 epoch: 26',
  fingerprintOf(memberKeys.get('applicant1'))])
  assert.ok(shown.includes(frag), frag);
assert.strictEqual(plan.statement.reason, 'join');
// Applicant client applies the join distribution and can decrypt
// a group message under the new epoch.
const appRing = new GroupKeyRing('muc-3');
const joined = applyGroupKey(appRing, dist.wire, {
  selfName: 'applicant1',
  selfX: fs.readFileSync(
    path.join(appDir, 'applicant1-x25519-private.pem'), 'utf8'),
  senderEd: ownerPub.ed25519, expectFrom: 'owner', expectId: id,
  ownerEd: ownerPub.ed25519 });
assert.strictEqual(joined.epoch, 26);
assert.deepStrictEqual(joined.members, ['applicant1', 'mua', 'owner']);
await MB.installLocalGroupKey(st, dist, {});
assert.strictEqual(st.currentEpoch, 26);
assert.deepStrictEqual([...st.members], ['applicant1', 'mua', 'owner']);
// Remove: epoch 26 -> 27, reason leave; applicant auto-leaves and
// its ring is tombstoned (no epoch keys left).
const rmPlan = MB.roomActionPlan(st, 'owner', 'remove',
  { member: 'applicant1' });
assert.strictEqual(rmPlan.epoch, 27);
assert.deepStrictEqual([...rmPlan.members], ['mua', 'owner']);
const rmId = crypto.randomUUID();
const rmDist = await MB.buildRoomDistribution(rmPlan, {
  from: 'owner', ownerEdPriv, memberKeys, id: rmId,
  ts: new Date().toISOString() });
assert.strictEqual(rmPlan.statement.reason, 'leave');
const rmShown = MB.formatMemberChangeRequest(rmPlan.statement);
for (const frag of ['移除: applicant1', '新 epoch: 27',
  fingerprintOf(memberKeys.get('applicant1'))])
  assert.ok(rmShown.includes(frag), frag);
const left = applyGroupKey(appRing, rmDist.wire, {
  selfName: 'applicant1',
  selfX: fs.readFileSync(
    path.join(appDir, 'applicant1-x25519-private.pem'), 'utf8'),
  senderEd: ownerPub.ed25519, expectFrom: 'owner', expectId: rmId,
  ownerEd: ownerPub.ed25519 });
assert.strictEqual(left.removed, true);
assert.strictEqual(appRing.currentEpoch, 27);
assert.strictEqual(appRing.keys.size, 0);
await MB.installLocalGroupKey(st, rmDist, {});
assert.strictEqual(st.currentEpoch, 27);
assert.deepStrictEqual([...st.members], ['mua', 'owner']);
assert.strictEqual(st.closed, false);
});
await check('web swap member ID: one signed epoch, old seat tombstones', async () => {
const { applyGroupKey, GroupKeyRing } = require('../client/group');
const { fingerprintOf } = require('../client/join');
const ownerEdPriv = await MB.importOwnerEdPrivate(
  fs.readFileSync(path.join(ownerDir, 'owner-ed25519-private.pem'), 'utf8'));
const ownerPub = JSON.parse(fs.readFileSync(
  path.join(muaDir, 'owner-public-keys.json'), 'utf8'));
const rubyDir = path.join(root, 'ruby'); fs.mkdirSync(rubyDir);
const rubyPub = genKeys(rubyDir, 'ruby');
const memberKeys = new Map([
  ['mua', { x25519: muaPub.x25519, ed25519: muaPub.ed25519 }],
  ['owner', { x25519: ownerPub.x25519, ed25519: ownerPub.ed25519 }],
  ['ruby', { x25519: rubyPub.x25519, ed25519: rubyPub.ed25519 }]]);
const st = MB.createGroupState('muc-3', ['mua', 'owner', 'ruby']);
st.currentEpoch = 25; st.members = ['mua', 'owner'];
// Plan validation: replacing owner/absent, new ID already present.
assert.throws(() => MB.roomActionPlan(st, 'owner', 'swap',
  { replace: 'owner', member: 'ruby' }), /不能移除 owner/);
assert.throws(() => MB.roomActionPlan(st, 'owner', 'swap',
  { replace: 'ruby', member: 'ruby2' }), /不在房间/);
assert.throws(() => MB.roomActionPlan(st, 'owner', 'swap',
  { replace: 'mua', member: 'owner' }), /已在房间/);
assert.throws(() => MB.roomActionPlan(st, 'owner', 'swap',
  { replace: 'mua', member: 'bad name!' }), /成员名不合法/);
// Fingerprint mismatch aborts before signing/publishing.
const badPlan = MB.roomActionPlan(st, 'owner', 'swap',
  { replace: 'mua', member: 'ruby',
    expectedFingerprint: '0'.repeat(64) });
await assert.rejects(() => MB.buildRoomDistribution(badPlan, {
  from: 'owner', ownerEdPriv, memberKeys,
  id: crypto.randomUUID(), ts: new Date().toISOString() }),
  /指纹与核对指纹不一致/);
// Old ID fingerprint missing (old public keys not imported)
// aborts too: the signed plaintext must carry both fingerprints.
const noOldKeys = new Map(memberKeys);
noOldKeys.set('mua', { x25519: muaPub.x25519 });
await assert.rejects(() => MB.buildRoomDistribution(
  MB.roomActionPlan(st, 'owner', 'swap',
    { replace: 'mua', member: 'ruby' }),
  { from: 'owner', ownerEdPriv, memberKeys: noOldKeys,
    id: crypto.randomUUID(), ts: new Date().toISOString() }),
  /被换掉的旧成员 mua 缺少完整公钥/);
// Atomic swap: epoch 25 -> 26 in ONE distribution, reason leave
// (old seat auto-leave only accepts leave), statement carries
// both added and removed with both fingerprints.
const plan = MB.roomActionPlan(st, 'owner', 'swap',
  { replace: 'mua', member: 'ruby',
    expectedFingerprint: fingerprintOf(memberKeys.get('ruby')) });
assert.strictEqual(plan.epoch, 26);
assert.deepStrictEqual([...plan.members], ['owner', 'ruby']);
assert.deepStrictEqual([...plan.added], ['ruby']);
assert.deepStrictEqual([...plan.removed], ['mua']);
const id = crypto.randomUUID();
const dist = await MB.buildRoomDistribution(plan, {
  from: 'owner', ownerEdPriv, memberKeys, id,
  ts: new Date().toISOString() });
assert.strictEqual(plan.statement.reason, 'leave');
const shown = MB.formatMemberChangeRequest(plan.statement);
for (const frag of ['新增: ruby', '移除: mua',
  '变更前成员: mua, owner', '变更后成员: owner, ruby',
  '新 epoch: 26', fingerprintOf(memberKeys.get('ruby')),
  fingerprintOf(memberKeys.get('mua'))])
  assert.ok(shown.includes(frag), frag);
// New ID applies the same distribution and lands in the room.
const rubyRing = new GroupKeyRing('muc-3');
const joined = applyGroupKey(rubyRing, dist.wire, {
  selfName: 'ruby',
  selfX: fs.readFileSync(
    path.join(rubyDir, 'ruby-x25519-private.pem'), 'utf8'),
  senderEd: ownerPub.ed25519, expectFrom: 'owner', expectId: id,
  ownerEd: ownerPub.ed25519 });
assert.strictEqual(joined.epoch, 26);
assert.deepStrictEqual(joined.members, ['owner', 'ruby']);
// Old ID applies the same distribution as auto-leave: ring
// tombstoned, no epoch keys left to decrypt the new epoch.
const muaRing = new GroupKeyRing('muc-3');
muaRing.currentEpoch = 25; muaRing.members = ['mua', 'owner'];
muaRing.keys.set(25, Buffer.alloc(32, 1));
const left = applyGroupKey(muaRing, dist.wire, {
  selfName: 'mua',
  selfX: fs.readFileSync(
    path.join(muaDir, 'mua-x25519-private.pem'), 'utf8'),
  senderEd: ownerPub.ed25519, expectFrom: 'owner', expectId: id,
  ownerEd: ownerPub.ed25519 });
assert.strictEqual(left.removed, true);
assert.strictEqual(muaRing.currentEpoch, 26);
assert.deepStrictEqual(muaRing.members, ['owner', 'ruby']);
assert.strictEqual(muaRing.keys.size, 0);
await MB.installLocalGroupKey(st, dist, {});
assert.strictEqual(st.currentEpoch, 26);
assert.deepStrictEqual([...st.members], ['owner', 'ruby']);
assert.strictEqual(st.closed, false);
});

await check('rename lights: new-ID distribution + old-ID ack/read attach', async () => {
// Bibby 2026-12-30: after add-new/remove-old rename the lights stayed
// gray. Stale approved config (old IDs) refused distributions
// carrying new IDs, and old-ID read receipts were refused outright.
const { applyGroupKey, encryptGroupMessage } = require('../client/group');
const viewSrc = fs.readFileSync(path.join(__dirname, 'web', 'view.js'), 'utf8');
const vmMatch = viewSrc.match(/\/\* MB-VIEWMODEL-BEGIN \*\/([\s\S]*?)\/\* MB-VIEWMODEL-END \*\//);
const vsb = { console }; vm.createContext(vsb);
vm.runInContext(vmMatch[1] + '\n;globalThis.__V = MBView;', vsb);
const MBView = vsb.__V;
const dirs = {};
for (const n of ['owner2', 'mua2', 'lua2']) {
  dirs[n] = path.join(root, n); fs.mkdirSync(dirs[n]);
  genKeys(dirs[n], n.replace('2', ''));
}
for (const n of ['owner2', 'mua2', 'lua2'])
  for (const o of ['owner', 'mua', 'lua'])
    fs.copyFileSync(path.join(dirs[o + '2'], o + '-public-keys.json'),
      path.join(dirs[n], o + '-public-keys.json'));
const pub = (n) => JSON.parse(fs.readFileSync(
  path.join(dirs.owner2, n + '-public-keys.json'), 'utf8'));
const memberKeys = new Map(['owner', 'mua', 'lua'].map((n) =>
  [n, { x25519: pub(n).x25519, ed25519: pub(n).ed25519 }]));
const ownerPriv2 = await MB.importOwnerPrivate(fs.readFileSync(
  path.join(dirs.owner2, 'owner-x25519-private.pem'), 'utf8'));
const ownerEd2 = await MB.importOwnerEdPrivate(fs.readFileSync(
  path.join(dirs.owner2, 'owner-ed25519-private.pem'), 'utf8'));
const muaCtx = groupwire.openGroup(
  { MB_ROOM: 'muc-3', MB_MEMBERS: 'mua,owner' },
  { keysDir: dirs.mua2, self: 'mua' });
const init = groupwire.prepareGroupSend(muaCtx,
  JSON.stringify({ type: 'msg', body: 'hi' }),
  { rotate: 'init', members: ['mua', 'owner'] });
// Page config still lists only the old IDs.
const st = MB.createGroupState('muc-3', ['mua', 'owner']);
const feed = (env) => MB.decryptForOwner(
  env, ownerPriv2, 'owner', memberKeys, st);
let r = await feed({ from: 'mua', id: init.distributionIds[0],
  ts: new Date().toISOString(), text: init.distributions[0] });
assert.strictEqual(r.status, 'group-key');
const ownerDist = async (kind, opts) => {
  const plan = MB.roomActionPlan(st, 'owner', kind, opts || {});
  const id = crypto.randomUUID();
  const dist = await MB.buildRoomDistribution(plan, {
    from: 'owner', ownerEdPriv: ownerEd2, memberKeys, id,
    ts: new Date().toISOString() });
  const echo = await feed({ from: 'owner', id,
    ts: new Date().toISOString(), text: dist.wire });
  return { plan, dist, echo };
};
// Add new ID lua: outside stale approved, owner-signed -> applies.
let step = await ownerDist('add', { member: 'lua' });
assert.strictEqual(step.echo.status, 'group-key', step.echo.error);
assert.deepStrictEqual([...st.members], ['lua', 'mua', 'owner']);
applyGroupKey(muaCtx.ring, step.dist.wire, { selfName: 'mua',
  selfX: fs.readFileSync(path.join(dirs.mua2, 'mua-x25519-private.pem'), 'utf8'),
  senderEd: pub('owner').ed25519, ownerEd: pub('owner').ed25519 });
// In-flight old-ID ack/read at epoch 2 for an owner message.
const msgId = crypto.randomUUID();
const muaEd = fs.readFileSync(
  path.join(dirs.mua2, 'mua-ed25519-private.pem'), 'utf8');
const receipt = (type, key) => {
  const envId = crypto.randomUUID();
  return { from: 'mua', id: envId, ts: new Date().toISOString(),
    text: encryptGroupMessage(muaCtx.ring, JSON.stringify(
      { from: 'mua', type, [key]: msgId, ts: new Date().toISOString() }),
      { from: 'mua', selfEd: muaEd, id: envId,
        ts: new Date().toISOString() }) };
};
const ackEnv = receipt('ack', 'ack_id');
const readEnv = receipt('read', 'read_id');
// Remove old ID, then rotate: prevMembers no longer names mua.
step = await ownerDist('remove', { member: 'mua' });
assert.strictEqual(step.echo.status, 'group-key', step.echo.error);
step = await ownerDist('rotate');
assert.strictEqual(step.echo.status, 'group-key', step.echo.error);
assert.deepStrictEqual([...st.members], ['lua', 'owner']);
assert.ok(!st.prevMembers.includes('mua'));
// Old-ID ack AND read still decrypt and attach to the lights.
const vm2 = MBView.createViewModel({});
MBView.ingest(vm2, { from: 'owner', id: msgId, room: 'muc-3',
  epoch: 4, expected: ['lua', 'owner'], status: 'ok',
  ts: new Date().toISOString(), inner: { type: 'msg', body: 'hi' } });
for (const env of [ackEnv, readEnv]) {
  const rr = await feed(env);
  assert.strictEqual(rr.status, 'ok', rr.error);
  MBView.ingest(vm2, rr);
}
const msg = vm2.messages.find((x) => x.mid === msgId);
assert.deepStrictEqual([...msg.ackBy], ['mua']);
assert.deepStrictEqual([...msg.readBy], ['mua']);
const lights = MBView.deliveryLights(msg);
assert.deepStrictEqual([...lights.map((l) => [l.name, l.state])],
  [['lua', 'pending'], ['mua', 'read']]);
// A plain message from the removed old ID stays refused.
const forged = { from: 'mua', id: crypto.randomUUID(),
  ts: new Date().toISOString(),
  text: encryptGroupMessage(muaCtx.ring,
    JSON.stringify({ type: 'msg', body: 'still here' }),
    { from: 'mua', selfEd: muaEd, id: crypto.randomUUID(),
      ts: new Date().toISOString() }) };
// envelope id must equal payload mid for the refusal to be the
// approved-sender one, not mid mismatch: rebuild with matching id.
const forgedId = crypto.randomUUID();
forged.id = forgedId;
forged.text = encryptGroupMessage(muaCtx.ring,
  JSON.stringify({ type: 'msg', body: 'still here' }),
  { from: 'mua', selfEd: muaEd, id: forgedId,
    ts: new Date().toISOString() });
const fr = await feed(forged);
assert.strictEqual(fr.status, 'error');
assert.match(fr.error, /not an approved room member/);
});
await check('resync: stale approved old IDs do not block new-ID responder', async () => {
// Bibby 2026-12-31: after the rename the owner page config still
// listed old IDs (mua) and no member table was known yet, so the
// verified resync response from the new ID (lua) was refused as
// "responder not an approved member" and muc-3 never displayed.
const { buildOwnerResyncResponse } = require('../client/owner-resync');
const dirs = {};
for (const n of ['owner3', 'lua3']) {
  dirs[n] = path.join(root, n); fs.mkdirSync(dirs[n]);
  genKeys(dirs[n], n.replace('3', ''));
}
for (const n of ['owner3', 'lua3'])
  for (const o of ['owner', 'lua'])
    fs.copyFileSync(path.join(dirs[o + '3'], o + '-public-keys.json'),
      path.join(dirs[n], o + '-public-keys.json'));
const pub = (n) => JSON.parse(fs.readFileSync(
  path.join(dirs.owner3, n + '-public-keys.json'), 'utf8'));
const memberKeys = new Map(['owner', 'lua'].map((n) =>
  [n, { x25519: pub(n).x25519, ed25519: pub(n).ed25519 }]));
const ownerPriv3 = await MB.importOwnerPrivate(fs.readFileSync(
  path.join(dirs.owner3, 'owner-x25519-private.pem'), 'utf8'));
const luaCtx = groupwire.openGroup(
  { MB_ROOM: 'muc-3', MB_MEMBERS: 'lua,owner' },
  { keysDir: dirs.lua3, self: 'lua' });
const init = groupwire.prepareGroupSend(luaCtx,
  JSON.stringify({ type: 'msg', body: '新ID群明文' }),
  { rotate: 'init', members: ['lua', 'owner'] });
const nonce = crypto.randomBytes(16).toString('base64');
const resp = buildOwnerResyncResponse({
  room: 'muc-3', epoch: luaCtx.ring.currentEpoch, nonce_b64: nonce,
  from: 'lua',
  selfEd: fs.readFileSync(
    path.join(dirs.lua3, 'lua-ed25519-private.pem'), 'utf8'),
  currentKey: luaCtx.ring.keys.get(luaCtx.ring.currentEpoch),
  ownerX: pub('owner').x25519 });
const respEnv = { from: 'lua', id: crypto.randomUUID(),
  ts: new Date().toISOString(), text: resp.wire };
const freshState = () => MB.createGroupState('muc-3', ['mua', 'owner']);
const freshSession = () => {
  const s = MB.createOwnerResyncSession();
  s.begin({ room: 'muc-3', nonce_b64: nonce, epoch: null,
    ts: Date.now() });
  return { session: s };
};
// Unsigned/forged response: signature check refuses it.
const forged = JSON.parse(resp.wire.slice('payload='.length));
forged.sig_b64 = crypto.randomBytes(64).toString('base64');
let r = await MB.decryptForOwner(
  { ...respEnv, text: 'payload=' + JSON.stringify(forged) },
  ownerPriv3, 'owner', memberKeys, freshState(), null, freshSession());
assert.strictEqual(r.status, 'error');
// Responder whose public key was never imported: unknown sender.
r = await MB.decryptForOwner(respEnv, ownerPriv3, 'owner',
  new Map([['owner', memberKeys.get('owner')]]),
  freshState(), null, freshSession());
assert.strictEqual(r.status, 'unknown-sender');
// Known member table without the responder: still refused.
const known = freshState();
known.members = ['mua', 'owner']; known.currentEpoch = 1;
r = await MB.decryptForOwner(respEnv, ownerPriv3, 'owner',
  memberKeys, known, null, freshSession());
assert.strictEqual(r.status, 'error');
assert.match(r.error, /responder not an approved member/);
// Verified new-ID response with only the stale list: applies, the
// stale list is not adopted as the member table, and new-ID group
// messages decrypt afterwards.
const st = freshState();
r = await MB.decryptForOwner(respEnv, ownerPriv3, 'owner',
  memberKeys, st, null, freshSession());
assert.strictEqual(r.status, 'owner-resync', r.error);
assert.strictEqual(st.currentEpoch, 1);
assert.deepStrictEqual([...st.members], []);
assert.strictEqual(st.approvedStale, true);
r = await MB.decryptForOwner(
  { from: 'lua', id: init.id, ts: new Date().toISOString(),
    text: init.text },
  ownerPriv3, 'owner', memberKeys, st);
assert.strictEqual(r.status, 'ok', r.error);
assert.strictEqual(r.inner.body, '新ID群明文');
// Member self-add stays refused: a periodic distribution carrying
// members outside the stale list without ownerAuth is not applied.
const rot = groupwire.prepareGroupSend(luaCtx, '',
  { rotate: 'periodic' });
r = await MB.decryptForOwner(
  { from: 'lua', id: rot.distributionIds[0],
    ts: new Date().toISOString(), text: rot.distributions[0] },
  ownerPriv3, 'owner', memberKeys, st);
assert.strictEqual(r.status, 'error');
assert.match(r.error, /group-key member not in approved list/);
assert.strictEqual(st.currentEpoch, 1);
});
await check('web display format: meta colors, lights, 12px body, no readby', async () => {
for (const frag of ['--meta-name:', '--meta-room:', '--meta-epoch:',
  '.meta-time { color: var(--muted); }',
  '.meta-name { color: var(--meta-name);',
  '.meta-room { color: var(--meta-room);',
  '.meta-epoch { color: var(--meta-epoch);',
  '.msg-body { font-size: 12px; }',
  '.light-pending { background: var(--light-pending); }',
  '.light-delivered { background: var(--light-delivered); }',
  '.light-read { background: var(--light-read); }',
  "dot.title = l.label;", "dot.setAttribute('aria-label', l.label);",
  "metaSpan('meta-name', msg.from)",
  "metaSpan('meta-room', '房间 ' + msg.room)",
  "metaSpan('meta-epoch', 'epoch ' + msg.epoch)",
  '轮换', '加成员', '移除成员', '换ID', '关闭房间'])
  assert.ok((html + css).includes(frag), frag);
assert.ok(!html.includes("rb.className = 'readby'"), 'old readby line removed');
assert.ok(!(html + css).includes('.readby'), 'readby CSS removed');
// Both themes define the meta hues.
assert.strictEqual((css.match(/--meta-name:/g) || []).length, 2);
assert.strictEqual((css.match(/--meta-room:/g) || []).length, 2);
assert.strictEqual((css.match(/--meta-epoch:/g) || []).length, 2);
});
console.log(`web-group-test: ${passed} passed`);
} finally { fs.rmSync(root, { recursive: true, force: true});}
})().catch((e) => { console.error(e); process.exit(1);});
