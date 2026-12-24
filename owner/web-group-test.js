// Owner web viewer groupwire decryption: extract the inline MB crypto
// block from owner/web/index.html and run it in Node (WebCrypto is
// global there) against real groupwire envelopes from client/groupwire.
const fs = require('fs'), os = require('os'), path = require('path');
const crypto = require('crypto'), assert = require('assert'), vm = require('vm');
const groupwire = require('../client/groupwire');

const html = fs.readFileSync(path.join(__dirname, 'web', 'index.html'), 'utf8');
const m = html.match(/\/\* MB-CRYPTO-BEGIN \*\/([\s\S]*?)\/\* MB-CRYPTO-END \*\//);
assert.ok(m, 'MB-CRYPTO block not found in owner/web/index.html');
const sandbox = { crypto: globalThis.crypto, TextEncoder, TextDecoder, atob, console, URL};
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

await check('web feed bounds: oversize declared length / varint closes', async () => {
const cls = html.match(/class MqttWsClient \{[\s\S]*?\n\}\n/);
assert.ok(cls, 'MqttWsClient class not found');
const helpers = html.match(/function mqttEncodeLength[\s\S]*?function mqttString\(s\) \{[\s\S]*?\n\}\n/);
assert.ok(helpers, 'mqtt helpers not found');
const sb = { TextEncoder, TextDecoder, console, setInterval, clearInterval };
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
  '轮换', '关闭房间'])
  assert.ok(html.includes(frag), frag);
assert.ok(!html.includes("rb.className = 'readby'"), 'old readby line removed');
assert.ok(!html.includes('.readby'), 'readby CSS removed');
// Both themes define the meta hues.
assert.strictEqual((html.match(/--meta-name:/g) || []).length, 2);
assert.strictEqual((html.match(/--meta-room:/g) || []).length, 2);
assert.strictEqual((html.match(/--meta-epoch:/g) || []).length, 2);
});
console.log(`web-group-test: ${passed} passed`);
} finally { fs.rmSync(root, { recursive: true, force: true});}
})().catch((e) => { console.error(e); process.exit(1);});
