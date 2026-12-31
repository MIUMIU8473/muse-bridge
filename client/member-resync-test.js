// Member resync v1 (PROTOCOL §8.2): missed periodic epoch补齐,
// removed member refused, forged signature refused, replay/rate
// limited, epoch-ahead refused, member-table diverged refused,
// downgrade refused, equal-epoch-with-key ignored, audit metadata
// only (no key material).
const fs = require('fs'), os = require('os'), path = require('path');
const crypto = require('crypto'), assert = require('assert');
const groupwire = require('./groupwire');
const resync = require('./member-resync');
const { GroupKeyRing } = require('./group');
const { fingerprintOf } = require('./join');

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
const envOf = (from, text) => ({ from, id: crypto.randomUUID(),
  ts: new Date().toISOString(), text });
const tamper = (wire, fn) => {
  const p = JSON.parse(wire.slice('payload='.length));
  fn(p);
  return 'payload=' + JSON.stringify(p);
};

(async () => {
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-member-resync-'));
try {
const names = ['owner', 'mua', 'taotao', 'ada', 'mallory'];
const dirs = {}, pubs = {};
for (const name of names) {
  dirs[name] = path.join(root, name); fs.mkdirSync(dirs[name]);
  pubs[name] = genKeys(dirs[name], name);
}
for (const name of names)
  for (const other of names)
    if (name !== other)
      fs.copyFileSync(path.join(dirs[other], other + '-public-keys.json'),
        path.join(dirs[name], other + '-public-keys.json'));

const ROOM = 'muc-3';
const MEMBERS = ['ada', 'mua', 'owner', 'taotao'];
const K5 = crypto.randomBytes(32), K3 = crypto.randomBytes(32);
function ctxFor(self, epoch, key, members) {
  const ring = new GroupKeyRing(ROOM);
  ring.install(epoch, key, members || MEMBERS);
  const file = path.join(dirs[self], ROOM + '-group.json');
  ring.save(file);
  return { room: ROOM, self, keysDir: dirs[self], file, ring,
    selfX: priv(dirs[self], self, 'x25519'),
    selfEd: priv(dirs[self], self, 'ed25519'),
    configuredMembers: MEMBERS, _ringStamp: null };
}
const auditEntries = [];
const audit = (e) => auditEntries.push(e);
const mua = ctxFor('mua', 5, K5);
const ada = ctxFor('ada', 3, K3);
const reason = (fn) => {
  try { fn(); } catch (e) { return e.resyncReason; }
  return null;
};

let adaReq, muaResp;
await check('missed epoch: request -> response -> install current', () => {
  adaReq = groupwire.buildMemberResyncRequest(ada);
  assert.strictEqual(adaReq.epoch, 3);
  muaResp = groupwire.handleGroupEnvelope(mua,
    envOf('ada', adaReq.text), { audit });
  assert.strictEqual(muaResp.kind, 'member-resync-resp');
  assert.strictEqual(muaResp.epoch, 5);
  const r = groupwire.handleGroupEnvelope(ada,
    envOf('mua', muaResp.text), { audit });
  assert.strictEqual(r.kind, 'member-resync-installed');
  assert.strictEqual(ada.ring.currentEpoch, 5);
  assert.ok(ada.ring.keys.get(5).equals(K5));
  // persisted
  const disk = GroupKeyRing.load(ada.file);
  assert.strictEqual(disk.currentEpoch, 5);
});

await check('second response after install ignored (first wins)', () => {
  const r = groupwire.handleGroupEnvelope(ada,
    envOf('mua', muaResp.text), { audit });
  assert.strictEqual(r.kind, 'member-resync-resp-ignored');
});

await check('replay: same nonce answered once', () => {
  assert.strictEqual(reason(() => groupwire.handleGroupEnvelope(mua,
    envOf('ada', adaReq.text), { audit })), 'replay');
});

await check('rate limit: new nonce within 10s refused', () => {
  const req2 = groupwire.buildMemberResyncRequest(ada);
  assert.strictEqual(reason(() => groupwire.handleGroupEnvelope(mua,
    envOf('ada', req2.text), { audit })), 'rate-limited');
});

await check('removed / non-member requester refused', () => {
  const mal = ctxFor('mallory', 3, K3,
    ['ada', 'mallory', 'mua', 'owner', 'taotao']);
  const req = groupwire.buildMemberResyncRequest(mal);
  assert.strictEqual(reason(() => groupwire.handleGroupEnvelope(mua,
    envOf('mallory', req.text), { audit })), 'requester-not-member');
});

await check('forged signature refused', () => {
  const req = resync.buildMemberResyncRequest({ room: ROOM, epoch: 3,
    from: 'ada', selfEd: priv(dirs.mallory, 'mallory', 'ed25519') });
  assert.strictEqual(reason(() => groupwire.handleGroupEnvelope(mua,
    envOf('ada', req.wire), { audit })), 'invalid-signature');
});

await check('tampered epoch breaks signature; epoch-ahead refused', () => {
  const req = resync.buildMemberResyncRequest({ room: ROOM, epoch: 99,
    from: 'ada', selfEd: priv(dirs.ada, 'ada', 'ed25519') });
  assert.strictEqual(reason(() => groupwire.handleGroupEnvelope(mua,
    envOf('ada', req.wire), { audit })), 'epoch-ahead');
  const bad = tamper(req.wire, (p) => { p.epoch = 3; });
  assert.strictEqual(reason(() => groupwire.handleGroupEnvelope(mua,
    envOf('ada', bad), { audit })), 'invalid-signature');
});

await check('expired ts refused', () => {
  const req = resync.buildMemberResyncRequest({ room: ROOM, epoch: 3,
    from: 'ada', selfEd: priv(dirs.ada, 'ada', 'ed25519'),
    now: Date.now() - 121000 });
  assert.strictEqual(reason(() => groupwire.handleGroupEnvelope(mua,
    envOf('ada', req.wire), { audit })), 'ts-out-of-window');
});

await check('member-table diverged response refused, no install', () => {
  const ada2 = ctxFor('ada', 3, K3);
  const req = groupwire.buildMemberResyncRequest(ada2);
  const diverged = ['ada', 'mallory', 'mua', 'owner', 'taotao'];
  const fps = {};
  for (const m of diverged) fps[m] = fingerprintOf(pubs[m]);
  const resp = resync.buildMemberResyncResponse({ room: ROOM, epoch: 5,
    nonce_b64: req.nonce_b64, from: 'mua', to: 'ada',
    selfEd: priv(dirs.mua, 'mua', 'ed25519'), currentKey: K5,
    requesterX: pubs.ada.x25519, members: diverged, fingerprints: fps });
  assert.strictEqual(reason(() => groupwire.handleGroupEnvelope(ada2,
    envOf('mua', resp.wire), { audit })), 'member-table-diverged');
  assert.strictEqual(ada2.ring.currentEpoch, 3);
});

await check('fingerprint mismatch refused as diverged', () => {
  const ada2 = ctxFor('ada', 3, K3);
  const req = groupwire.buildMemberResyncRequest(ada2);
  const fps = {};
  for (const m of MEMBERS) fps[m] = fingerprintOf(pubs[m]);
  fps.taotao = fingerprintOf(pubs.mallory);
  const resp = resync.buildMemberResyncResponse({ room: ROOM, epoch: 5,
    nonce_b64: req.nonce_b64, from: 'mua', to: 'ada',
    selfEd: priv(dirs.mua, 'mua', 'ed25519'), currentKey: K5,
    requesterX: pubs.ada.x25519, members: MEMBERS, fingerprints: fps });
  assert.strictEqual(reason(() => groupwire.handleGroupEnvelope(ada2,
    envOf('mua', resp.wire), { audit })), 'member-table-diverged');
});

await check('downgrade + nonce mismatch refused', () => {
  const ada2 = ctxFor('ada', 5, K5);
  const req = groupwire.buildMemberResyncRequest(ada2);
  const fps = {};
  for (const m of MEMBERS) fps[m] = fingerprintOf(pubs[m]);
  const old = resync.buildMemberResyncResponse({ room: ROOM, epoch: 4,
    nonce_b64: req.nonce_b64, from: 'mua', to: 'ada',
    selfEd: priv(dirs.mua, 'mua', 'ed25519'), currentKey: K3,
    requesterX: pubs.ada.x25519, members: MEMBERS, fingerprints: fps });
  assert.strictEqual(reason(() => groupwire.handleGroupEnvelope(ada2,
    envOf('mua', old.wire), { audit })), 'epoch-downgrade');
  const wrongNonce = resync.buildMemberResyncResponse({ room: ROOM,
    epoch: 6, nonce_b64: crypto.randomBytes(16).toString('base64'),
    from: 'mua', to: 'ada',
    selfEd: priv(dirs.mua, 'mua', 'ed25519'), currentKey: K5,
    requesterX: pubs.ada.x25519, members: MEMBERS, fingerprints: fps });
  assert.strictEqual(reason(() => groupwire.handleGroupEnvelope(ada2,
    envOf('mua', wrongNonce.wire), { audit })), 'nonce-mismatch');
});

await check('equal epoch with key -> already current', () => {
  const ada2 = ctxFor('ada', 5, K5);
  const req = groupwire.buildMemberResyncRequest(ada2);
  const fps = {};
  for (const m of MEMBERS) fps[m] = fingerprintOf(pubs[m]);
  const resp = resync.buildMemberResyncResponse({ room: ROOM, epoch: 5,
    nonce_b64: req.nonce_b64, from: 'mua', to: 'ada',
    selfEd: priv(dirs.mua, 'mua', 'ed25519'), currentKey: K5,
    requesterX: pubs.ada.x25519, members: MEMBERS, fingerprints: fps });
  const r = groupwire.handleGroupEnvelope(ada2,
    envOf('mua', resp.wire), { audit });
  assert.strictEqual(r.kind, 'member-resync-current');
});

await check('equal epoch, different key -> group-key-fork, not current', () => {
  // Responder is on a forked branch of epoch 5 (different key):
  // must be reported as fork, never already-current, ring and
  // pending request untouched so another responder can answer.
  const ada2 = ctxFor('ada', 5, K5);
  const req = groupwire.buildMemberResyncRequest(ada2);
  const fps = {};
  for (const m of MEMBERS) fps[m] = fingerprintOf(pubs[m]);
  const resp = resync.buildMemberResyncResponse({ room: ROOM, epoch: 5,
    nonce_b64: req.nonce_b64, from: 'mua', to: 'ada',
    selfEd: priv(dirs.mua, 'mua', 'ed25519'), currentKey: K3,
    requesterX: pubs.ada.x25519, members: MEMBERS, fingerprints: fps });
  assert.strictEqual(reason(() => groupwire.handleGroupEnvelope(ada2,
    envOf('mua', resp.wire), { audit })), 'group-key-fork');
  assert.strictEqual(ada2.ring.currentEpoch, 5);
  assert.ok(ada2.ring.keys.get(5).equals(K5), 'local key unchanged');
  assert.ok(auditEntries.some((e) => e.result === 'rejected-group-key-fork'),
    'fork audited');
  // Pending survived: a same-key response still answers current.
  const good = resync.buildMemberResyncResponse({ room: ROOM, epoch: 5,
    nonce_b64: req.nonce_b64, from: 'mua', to: 'ada',
    selfEd: priv(dirs.mua, 'mua', 'ed25519'), currentKey: K5,
    requesterX: pubs.ada.x25519, members: MEMBERS, fingerprints: fps });
  assert.strictEqual(groupwire.handleGroupEnvelope(ada2,
    envOf('mua', good.wire), { audit }).kind, 'member-resync-current');
});

await check('response addressed to another member ignored', () => {
  const taotao = ctxFor('taotao', 5, K5);
  const r = groupwire.handleGroupEnvelope(taotao,
    envOf('mua', muaResp.text), { audit });
  assert.strictEqual(r.kind, 'member-resync-resp-ignored');
});

await check('audit metadata only, no key material', () => {
  assert.ok(auditEntries.length > 0);
  const blob = JSON.stringify(auditEntries);
  assert.ok(!blob.includes(K5.toString('base64')));
  assert.ok(!blob.includes('wrappedKey'));
  for (const e of auditEntries) {
    assert.strictEqual(e.type, 'member-resync');
    assert.ok(!('key' in e) && !('text' in e));
  }
});

console.log('member-resync-test: ' + passed + ' passed');
} finally {
  fs.rmSync(root, { recursive: true, force: true });
}
})().catch((e) => { console.error(e); process.exit(1); });
