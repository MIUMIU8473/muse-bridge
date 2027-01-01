// Owner-signed resync v1 (PROTOCOL §8.1) retest checklist:
// replay refused, tampered room/epoch/ts breaks the signature,
// non-owner signature refused, historical-epoch request only ever
// gets the current epoch, request flooding rate-limited, expired
// ts refused, multiple responses -> first valid wins, audit has
// metadata records and no key material.
const fs = require('fs'), os = require('os'), path = require('path');
const crypto = require('crypto'), assert = require('assert'), vm = require('vm');
const groupwire = require('./groupwire');
const resync = require('./owner-resync');
const { unwrapKey } = require('./crypto');
const { createAuditLog } = require('./audit');

let passed = 0;
const check = async (n, fn) => { await fn(); passed++; console.log('ok - ' + n); };

function genKeys(dir, name) {
  const x = crypto.generateKeyPairSync('x25519');
  const ed = crypto.generateKeyPairSync('ed25519');
  fs.writeFileSync(path.join(dir, name + '-x25519-private.pem'),
    x.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  fs.writeFileSync(path.join(dir, name + '-ed25519-private.pem'),
    ed.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  const pub = { from: name,
    x25519: x.publicKey.export({ type: 'spki', format: 'pem' }),
    ed25519: ed.publicKey.export({ type: 'spki', format: 'pem' }) };
  fs.writeFileSync(path.join(dir, name + '-public-keys.json'),
    JSON.stringify(pub));
  return pub;
}
const priv = (dir, name, kind) => fs.readFileSync(
  path.join(dir, name + '-' + kind + '-private.pem'), 'utf8');
const envOf = (from, text, id) => ({ from,
  id: id || crypto.randomUUID(),
  ts: new Date().toISOString(), text });
const tamper = (wire, fn) => {
  const p = JSON.parse(wire.slice('payload='.length));
  fn(p);
  return 'payload=' + JSON.stringify(p);
};

(async () => {
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-owner-resync-'));
try {
const dirs = {};
for (const name of ['owner', 'mua', 'taotao']) {
  dirs[name] = path.join(root, name); fs.mkdirSync(dirs[name]);
  genKeys(dirs[name], name);
}
for (const name of ['owner', 'mua', 'taotao'])
  for (const other of ['owner', 'mua', 'taotao'])
    if (name !== other)
      fs.copyFileSync(path.join(dirs[other], other + '-public-keys.json'),
        path.join(dirs[name], other + '-public-keys.json'));
const ownerEd = priv(dirs.owner, 'owner', 'ed25519');
const ownerX = priv(dirs.owner, 'owner', 'x25519');
const ownerPub = JSON.parse(fs.readFileSync(
  path.join(dirs.mua, 'owner-public-keys.json'), 'utf8'));
const muaPub = JSON.parse(fs.readFileSync(
  path.join(dirs.owner, 'mua-public-keys.json'), 'utf8'));
const taotaoPub = JSON.parse(fs.readFileSync(
  path.join(dirs.owner, 'taotao-public-keys.json'), 'utf8'));

const mua = groupwire.openGroup(
  { MB_ROOM: 'room1', MB_MEMBERS: 'mua,taotao,owner' },
  { keysDir: dirs.mua, self: 'mua' });
const taotao = groupwire.openGroup(
  { MB_ROOM: 'room1', MB_MEMBERS: 'mua,taotao,owner' },
  { keysDir: dirs.taotao, self: 'taotao' });
// Epoch 1 then epoch 2 (history exists; resync must never serve it).
let prep = groupwire.prepareGroupSend(mua, 'epoch1',
  { rotate: 'init', members: ['mua', 'taotao', 'owner'] });
groupwire.handleGroupEnvelope(taotao,
  envOf('mua', prep.distributions[0], prep.distributionIds[0]));
const epoch1Key = Buffer.from(mua.ring.keys.get(1));
prep = groupwire.prepareGroupSend(mua, 'epoch2 message',
  { rotate: 'periodic', members: ['mua', 'taotao', 'owner'] });
groupwire.handleGroupEnvelope(taotao,
  envOf('mua', prep.distributions[0], prep.distributionIds[0]));
const epoch2Msg = envOf('mua', prep.text, prep.id);
assert.strictEqual(mua.ring.currentEpoch, 2);
const currentKey = mua.ring.keys.get(2);

const T = Date.now();
const audits = [];
const audit = (e) => audits.push(e);
const ask = (ctx, wire, now) => groupwire.handleGroupEnvelope(
  ctx, envOf('owner', wire), { audit, now });
const reqAt = (now, epoch) => resync.buildOwnerResyncRequest(
  { room: 'room1', epoch, ownerEd, now });

let firstResp;
await check('valid owner request gets current epoch wrapped to owner', () => {
  const req = reqAt(T, null);
  assert.strictEqual(Buffer.from(req.nonce_b64, 'base64').length, 16);
  firstResp = ask(mua, req.wire, T);
  assert.strictEqual(firstResp.kind, 'owner-resync-resp');
  assert.strictEqual(firstResp.epoch, 2);
  const p = resync.parseOwnerResyncResponse(firstResp.text,
    { senderEd: muaPub.ed25519, now: T });
  assert.strictEqual(p.nonce_b64, req.nonce_b64);
  assert.ok(unwrapKey(p.wrappedKey, ownerX).equals(currentKey));
});

await check('replay of same nonce refused', () => {
  const req = reqAt(T, null); // fresh nonce each build; reuse wire below
  const wire = req.wire;
  // Answer once on taotao, then replay the identical wire.
  const r = ask(taotao, wire, T);
  assert.strictEqual(r.epoch, 2);
  assert.throws(() => ask(taotao, wire, T + 1000),
    (e) => e.resyncReason === 'replay');
});

await check('flooding rate-limited 1 per 10s per room+owner', () => {
  assert.throws(() => ask(mua, reqAt(T + 2000, null).wire, T + 2000),
    (e) => e.resyncReason === 'rate-limited');
});

await check('historical epoch request only gets current epoch', () => {
  const r = ask(mua, reqAt(T + 11000, 1).wire, T + 11000);
  assert.strictEqual(r.epoch, 2);
  const p = resync.parseOwnerResyncResponse(r.text,
    { senderEd: muaPub.ed25519, now: T + 11000 });
  const key = unwrapKey(p.wrappedKey, ownerX);
  assert.ok(key.equals(currentKey));
  assert.ok(!key.equals(epoch1Key));
});

await check('epoch ahead of responder refused', () => {
  assert.throws(() => ask(mua, reqAt(T + 22000, 99).wire, T + 22000),
    (e) => e.resyncReason === 'epoch-ahead');
});

await check('tampered room/epoch/ts breaks signature', () => {
  const req = reqAt(T + 30000, 2);
  for (const wire of [
    tamper(req.wire, (p) => { p.room = 'room2'; }),
    tamper(req.wire, (p) => { p.epoch = 1; }),
    tamper(req.wire, (p) => { p.ts = p.ts + 1000; }),
    tamper(req.wire, (p) => { p.nonce_b64 =
      crypto.randomBytes(16).toString('base64'); }),
    tamper(req.wire, (p) => { p.extra = 1; }),
  ]) {
    assert.throws(() => resync.parseOwnerResyncRequest(wire,
      { ownerEd: ownerPub.ed25519, now: T + 30000 }),
      (e) => ['invalid-signature', 'invalid-payload']
        .includes(e.resyncReason));
  }
  assert.throws(() => ask(mua,
    tamper(req.wire, (p) => { p.epoch = 1; }), T + 30000),
    (e) => e.resyncReason === 'invalid-signature');
});

await check('non-owner signature refused', () => {
  const forged = resync.buildOwnerResyncRequest({
    room: 'room1', epoch: null,
    ownerEd: priv(dirs.mua, 'mua', 'ed25519'), now: T + 31000 });
  assert.throws(() => ask(mua, forged.wire, T + 31000),
    (e) => e.resyncReason === 'invalid-signature');
});

await check('expired ts refused (±120s window)', () => {
  const req = reqAt(T, null);
  assert.throws(() => ask(mua, req.wire, T + 121000),
    (e) => e.resyncReason === 'ts-out-of-window');
  assert.throws(() => resync.parseOwnerResyncRequest(
    reqAt(T + 121000, null).wire,
    { ownerEd: ownerPub.ed25519, now: T }),
    (e) => e.resyncReason === 'ts-out-of-window');
});

await check('responder without owner in member table refuses', () => {
  const solo = groupwire.openGroup(
    { MB_ROOM: 'room2', MB_MEMBERS: 'mua,taotao' },
    { keysDir: dirs.mua, self: 'mua' });
  groupwire.prepareGroupSend(solo, 'x',
    { rotate: 'init', members: ['mua', 'taotao'] });
  const req = resync.buildOwnerResyncRequest(
    { room: 'room2', epoch: null, ownerEd, now: T + 32000 });
  assert.throws(() => groupwire.handleGroupEnvelope(solo,
    envOf('owner', req.wire), { audit, now: T + 32000 }),
    (e) => e.resyncReason === 'not-a-member');
});

await check('gate: replay cache 10min, then nonce reusable', () => {
  const gate = resync.createOwnerResyncGate();
  const nonce = crypto.randomBytes(16).toString('base64');
  assert.strictEqual(gate.check('room1', nonce, T), null);
  gate.record('room1', nonce, T);
  assert.strictEqual(gate.check('room1', nonce, T + 11000), 'replay');
  assert.strictEqual(
    gate.check('room1', crypto.randomBytes(16).toString('base64'),
      T + 5000), 'rate-limited');
  assert.strictEqual(gate.check('room1', nonce, T + 601000), null);
  // Other room unaffected by room1 rate limit.
  assert.strictEqual(gate.check('room2', nonce, T + 1000), null);
});

await check('audit entries metadata only, no key material', () => {
  const results = audits.map((a) => a.result);
  for (const want of ['requested', 'responded', 'rejected-replay',
      'rejected-rate-limited', 'rejected-epoch-ahead',
      'rejected-invalid-signature', 'rejected-ts-out-of-window',
      'rejected-not-a-member'])
    assert.ok(results.includes(want), 'missing audit ' + want);
  const blob = JSON.stringify(audits);
  assert.ok(!blob.includes(currentKey.toString('base64')));
  assert.ok(!blob.includes('wrappedKey'));
  for (const a of audits) {
    assert.strictEqual(a.type, 'owner-resync');
    assert.ok(!('wrappedKey' in a) && !('key' in a));
    if (a.noncePrefix) assert.strictEqual(a.noncePrefix.length, 8);
  }
  // Persisted audit log keeps the new fields, drops smuggled keys.
  const file = path.join(root, 'audit.jsonl');
  const log = createAuditLog({ file });
  log.record({ ...audits.find((a) => a.result === 'responded'),
    wrappedKey: { wrapped_key_b64: 'SECRET' },
    key: currentKey.toString('base64') });
  const [entry] = log.list();
  assert.strictEqual(entry.result, 'responded');
  assert.strictEqual(entry.epoch, 2);
  assert.strictEqual(entry.noncePrefix.length, 8);
  assert.ok(!JSON.stringify(entry).includes('SECRET'));
  assert.ok(!JSON.stringify(entry)
    .includes(currentKey.toString('base64')));
});

// --- owner web side: build request, first valid response wins ---
const html = fs.readFileSync(
  path.join(__dirname, '..', 'owner', 'web', 'protocol.js'), 'utf8');
const m = html.match(/\/\* MB-CRYPTO-BEGIN \*\/([\s\S]*?)\/\* MB-CRYPTO-END \*\//);
assert.ok(m, 'MB-CRYPTO block not found');
const sandbox = { crypto: crypto.webcrypto, TextEncoder, TextDecoder,
  atob, console, URL };
vm.createContext(sandbox);
vm.runInContext(m[1] + '\n;globalThis.__MB = MB;', sandbox);
const MB = sandbox.__MB;
const ownerPriv = await MB.importOwnerPrivate(ownerX);
const ownerEdPriv = await MB.importOwnerEdPrivate(ownerEd);
const members = new Map([
  ['mua', { x25519: muaPub.x25519, ed25519: muaPub.ed25519 }],
  ['taotao', { x25519: taotaoPub.x25519, ed25519: taotaoPub.ed25519 }],
]);

await check('web request verifies under owner key; multi-response first wins', async () => {
  const state = MB.createGroupState('room1', ['mua', 'taotao', 'owner']);
  const session = MB.createOwnerResyncSession();
  const req = await MB.buildOwnerResyncRequest(
    state, ownerEdPriv, 'owner', { now: T + 40000 });
  const parsed = resync.parseOwnerResyncRequest(req.wire,
    { ownerEd: ownerPub.ed25519, now: T + 40000 });
  assert.strictEqual(parsed.epoch, null);
  session.begin(req);
  // Both members answer the same nonce.
  const respMua = ask(mua, req.wire, T + 40000);
  const respTaotao = ask(taotao, req.wire, T + 40000);
  const r1 = await MB.decryptForOwner(envOf('mua', respMua.text),
    ownerPriv, 'owner', members, state, null,
    { session, now: T + 40000 });
  assert.strictEqual(r1.status, 'owner-resync');
  assert.strictEqual(r1.epoch, 2);
  assert.strictEqual(state.currentEpoch, 2);
  assert.deepStrictEqual([...state.members],
    ['mua', 'owner', 'taotao']);
  // Installed key decrypts the current-epoch room message.
  const msg = await MB.decryptForOwner(epoch2Msg,
    ownerPriv, 'owner', members, state);
  assert.strictEqual(msg.status, 'ok');
  assert.strictEqual(msg.inner.body, 'epoch2 message');
  // Second valid response ignored, state untouched.
  const r2 = await MB.decryptForOwner(envOf('taotao', respTaotao.text),
    ownerPriv, 'owner', members, state, null,
    { session, now: T + 40000 });
  assert.strictEqual(r2.status, 'owner-resync-ignored');
  assert.strictEqual(state.currentEpoch, 2);
});

await check('web response without pending request ignored; tamper rejected', async () => {
  const state = MB.createGroupState('room1', ['mua', 'taotao', 'owner']);
  const session = MB.createOwnerResyncSession();
  const req = await MB.buildOwnerResyncRequest(
    state, ownerEdPriv, 'owner', { now: T + 51000 });
  const resp = ask(mua, req.wire, T + 51000);
  // No begin(): unsolicited response never installs a key.
  const r0 = await MB.decryptForOwner(envOf('mua', resp.text),
    ownerPriv, 'owner', members, state, null,
    { session, now: T + 51000 });
  assert.strictEqual(r0.status, 'owner-resync-ignored');
  assert.strictEqual(state.currentEpoch, 0);
  session.begin(req);
  const bad = tamper(resp.text, (p) => { p.epoch = 1; });
  const rBad = await MB.decryptForOwner(envOf('mua', bad),
    ownerPriv, 'owner', members, state, null,
    { session, now: T + 51000 });
  assert.strictEqual(rBad.status, 'error');
  assert.strictEqual(state.currentEpoch, 0);
  // The genuine response still lands after the forged one.
  const r1 = await MB.decryptForOwner(envOf('mua', resp.text),
    ownerPriv, 'owner', members, state, null,
    { session, now: T + 51000 });
  assert.strictEqual(r1.status, 'owner-resync');
  assert.strictEqual(state.currentEpoch, 2);
});

await check('member ignores response addressed to owner', () => {
  const r = groupwire.handleGroupEnvelope(taotao,
    envOf('mua', firstResp.text), { audit, now: T + 52000 });
  assert.strictEqual(r.kind, 'owner-resync-resp-ignored');
});

console.log('owner-resync-test: ' + passed + ' passed');
} finally {
  fs.rmSync(root, { recursive: true, force: true });
}
})().catch((e) => { console.error(e); process.exit(1); });
