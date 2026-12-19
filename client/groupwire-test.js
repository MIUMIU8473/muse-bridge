// Tests for client/groupwire.js (group mode wired into send/listen).
// Run: node client/groupwire-test.js
// No broker: envelopes are passed between in-process contexts, plus
// subprocess runs of send.js against an unreachable broker for the
// distribution+message write-ahead queue path. Throwaway keys only.
const assert = require('assert/strict');
const c = require('crypto'), fs = require('fs'), os = require('os'), path = require('path');
const { spawnSync } = require('child_process');
const {
  openGroup, prepareGroupSend, handleGroupEnvelope,
  groupAckText, groupAckId, peekGroupPayload, refresh, save,
} = require('./groupwire');
const { AckTracker } = require('./outbox');
const { OfflineQueue } = require('./queue');
const { encryptText, loadKeys } = require('./crypto');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-groupwire-'));
const NAMES = ['a', 'b', 'owner', 'd'];
const keysDirs = {};
// Each member has its own keys dir: own private keys + every approved
// member's public keys (as after the §9 approval exchange).
const pubs = {};
for (const name of NAMES) {
  const x = c.generateKeyPairSync('x25519'), ed = c.generateKeyPairSync('ed25519');
  keysDirs[name] = path.join(dir, name + '-keys');
  fs.mkdirSync(keysDirs[name], { recursive: true });
  fs.writeFileSync(path.join(keysDirs[name], name + '-x25519-private.pem'),
    x.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  fs.writeFileSync(path.join(keysDirs[name], name + '-ed25519-private.pem'),
    ed.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  pubs[name] = {
    from: name,
    x25519: x.publicKey.export({ type: 'spki', format: 'pem' }),
    ed25519: ed.publicKey.export({ type: 'spki', format: 'pem' }),
  };
}
for (const name of NAMES)
  for (const other of NAMES)
    fs.writeFileSync(path.join(keysDirs[name], other + '-public-keys.json'),
      JSON.stringify(pubs[other]));

const ctx = (name, env = {}) => openGroup(
  { MB_ROOM: 'room1', ...env }, { keysDir: keysDirs[name], self: name });
// Envelope id must equal the signed inner binding id (mid) when the
// payload carries one, exactly as send.js publishes it.
const envelope = (from, text) => {
  let id = c.randomUUID();
  try { id = JSON.parse(text.slice(text.indexOf('payload=') + 8)).mid || id; } catch (e) {}
  return { from, id, ts: new Date().toISOString(), text };
};

const tests = [];
const test = (name, fn) => tests.push([name, fn]);

test('init + room message + group ACK: distribution applied, message decrypted', () => {
  const a = ctx('a'), b = ctx('b', { MB_MEMBERS: 'a,b,owner' }),
    owner = ctx('owner', { MB_MEMBERS: 'a,b,owner' });
  const prepared = prepareGroupSend(a, 'hello room',
    { rotate: 'init', members: 'a,b,owner' });
  assert.equal(prepared.distributions.length, 1);
  assert.equal(prepared.epoch, 1);
  assert.ok(!prepared.text.includes('hello room'));
  const dist = envelope('a', prepared.distributions[0]);
  const applied = handleGroupEnvelope(b, dist);
  assert.equal(applied.kind, 'group-key');
  assert.deepEqual(applied.members, ['a', 'b', 'owner']);
  assert.equal(fs.statSync(b.file).mode & 0o777, 0o600, 'ring persisted 0600');
  handleGroupEnvelope(owner, dist);
  const msg = envelope('a', prepared.text);
  assert.deepEqual(handleGroupEnvelope(b, msg),
    { kind: 'msg', from: 'a', plain: 'hello room' });
  assert.equal(handleGroupEnvelope(owner, msg).plain, 'hello room');
  // b ACKs under the group key; a recognises it (also via AckTracker).
  const ack = envelope('b', groupAckText(b, msg));
  assert.equal(groupAckId(a, ack), msg.id);
  const tracker = new AckTracker({
    keys: { selfX: a.selfX, selfEd: a.selfEd, peer: {} },
    self: 'a', peer: 'b', extraAck: (d) => groupAckId(a, d),
  });
  assert.equal(tracker.handle(ack), true);
  // A regular room message is not mistaken for an ACK.
  assert.equal(groupAckId(a, envelope('b',
    prepareGroupSend(b, 'hi a').text)), null);
});

test('no key and no rotation: clear error; rotate-only with empty input', () => {
  const a = ctx('a');
  // Fresh room name so no ring from the previous test is loaded.
  const fresh = openGroup({ MB_ROOM: 'room2' }, { keysDir: keysDirs.a, self: 'a' });
  assert.throws(() => prepareGroupSend(fresh, 'hi'), /还没有群密钥/);
  const prepared = prepareGroupSend(fresh, '',
    { rotate: 'init', members: ['a', 'b'] });
  assert.equal(prepared.text, null);
  assert.equal(prepared.distributions.length, 1);
  const b = openGroup({ MB_ROOM: 'room2', MB_MEMBERS: 'a,b' },
    { keysDir: keysDirs.b, self: 'b' });
  assert.equal(handleGroupEnvelope(b, envelope('a', prepared.distributions[0])).epoch, 1);
  assert.equal(a.room, 'room1');
});

test('join/leave rotation through send/listen wiring', () => {
  const room = { MB_ROOM: 'room3' };
  const a = openGroup(room, { keysDir: keysDirs.a, self: 'a' });
  const b = openGroup({ ...room, MB_MEMBERS: 'a,b' }, { keysDir: keysDirs.b, self: 'b' });
  const d = openGroup({ ...room, MB_MEMBERS: 'a,b,d' }, { keysDir: keysDirs.d, self: 'd' });
  let p = prepareGroupSend(a, 'before d', { rotate: 'init', members: 'a,b' });
  handleGroupEnvelope(b, envelope('a', p.distributions[0]));
  const beforeJoin = envelope('a', p.text);
  // d joins: rotation wraps only for the new set.
  p = prepareGroupSend(a, 'welcome d', { rotate: 'join', members: 'a,b,d' });
  assert.equal(p.epoch, 2);
  handleGroupEnvelope(b, envelope('a', p.distributions[0]));
  handleGroupEnvelope(d, envelope('a', p.distributions[0]));
  assert.equal(handleGroupEnvelope(d, envelope('a', p.text)).plain, 'welcome d');
  assert.throws(() => handleGroupEnvelope(d, beforeJoin), /unknown group epoch 1/);
  // d leaves: no wrap for d, d cannot apply or read, d's sends rejected.
  p = prepareGroupSend(a, 'after d left', { rotate: 'leave', members: 'a,b' });
  assert.equal(p.epoch, 3);
  handleGroupEnvelope(b, envelope('a', p.distributions[0]));
  assert.throws(() => handleGroupEnvelope(d, envelope('a', p.distributions[0])),
    /not a member of epoch 3/);
  assert.throws(() => handleGroupEnvelope(d, envelope('a', p.text)),
    /unknown group epoch 3/);
  const fromD = prepareGroupSend(d, 'still here?');
  assert.throws(() => handleGroupEnvelope(a, envelope('d', fromD.text)),
    /不在批准成员名单/);
  assert.equal(handleGroupEnvelope(b, envelope('a', p.text)).plain, 'after d left');
});

test('stale distribution is ACKable, tampered/unapproved/wrong-room rejected', () => {
  const a = ctx('a'), b = ctx('b');
  const p = prepareGroupSend(a, 'x', { rotate: 'periodic', members: 'a,b,owner' });
  const dist = envelope('a', p.distributions[0]);
  assert.equal(handleGroupEnvelope(b, dist).kind, 'group-key');
  // Same distribution again (new envelope id): stale, caller may ACK.
  const again = handleGroupEnvelope(b, envelope('a', p.distributions[0]));
  assert.equal(again.kind, 'group-key-stale');
  assert.equal(again.epoch, p.epoch);
  // Tampered stale distribution must not be ACKed: signature checked.
  const tampered = JSON.parse(p.distributions[0].slice('payload='.length));
  tampered.members = ['a', 'b', 'owner', 'd'];
  assert.throws(() => handleGroupEnvelope(b,
    envelope('a', 'payload=' + JSON.stringify(tampered))), /signature verify failed/);
  // Unapproved sender (d is not in the ring) and wrong room.
  const d = ctx('d', { MB_MEMBERS: 'a,b,d' });
  const fromD = prepareGroupSend(d, 'intruder', { rotate: 'init', members: 'a,b,d' });
  assert.throws(() => handleGroupEnvelope(b, envelope('d', fromD.distributions[0])),
    /不在批准成员名单/);
  const other = openGroup({ MB_ROOM: 'elsewhere', MB_MEMBERS: 'a,b' },
    { keysDir: keysDirs.a, self: 'a' });
  const wrongRoom = prepareGroupSend(other, 'hi', { rotate: 'init', members: 'a,b' });
  assert.throws(() => handleGroupEnvelope(b, envelope('a', wrongRoom.text)),
    /房间不匹配/);
  // Pairwise payload in group mode is rejected, not delivered.
  const pairwise = encryptText('secret', loadKeys(keysDirs.a, 'a', 'b'), 'a', 'b');
  assert.equal(peekGroupPayload(pairwise), null);
  assert.throws(() => handleGroupEnvelope(b, envelope('a', pairwise)),
    /不是群模式 payload/);
});

test('auto periodic rotation before send; MB_GROUP_AUTO_ROTATE=0 disables', () => {
  const a = ctx('a'), b = ctx('b');
  a.ring.lastRotatedAt = Date.now() - 8 * 24 * 3600 * 1000;
  const before = a.ring.currentEpoch;
  const p = prepareGroupSend(a, 'after a week');
  assert.equal(p.distributions.length, 1, 'due rotation distributed first');
  assert.equal(p.epoch, before + 1);
  assert.equal(peekGroupPayload(p.distributions[0]).reason, 'periodic');
  handleGroupEnvelope(b, envelope('a', p.distributions[0]));
  assert.equal(handleGroupEnvelope(b, envelope('a', p.text)).plain, 'after a week');
  a.ring.lastRotatedAt = Date.now() - 8 * 24 * 3600 * 1000;
  const p2 = prepareGroupSend(a, 'no rotate', { autoRotate: false });
  assert.equal(p2.distributions.length, 0);
  // Ring state survives reopen (epoch + members from disk).
  const reopened = ctx('a');
  assert.equal(reopened.ring.currentEpoch, a.ring.currentEpoch);
  assert.deepEqual(reopened.ring.members, a.ring.members);
});

test('config validation: members must include self, bad rotate/room rejected', () => {
  assert.equal(openGroup({}, { keysDir: keysDirs.a, self: 'a' }), null,
    'no MB_ROOM = pairwise mode');
  assert.throws(() => ctx('a', { MB_MEMBERS: 'b,owner' }), /必须包含自己/);
  assert.throws(() => ctx('a', { MB_GROUP_ROTATE: 'whenever' }), /MB_GROUP_ROTATE 不合法/);
  assert.throws(() => openGroup({ MB_ROOM: '../etc' },
    { keysDir: keysDirs.a, self: 'a' }), /invalid room name/);
});

function runClient(script, args, env, input) {
  const clean = { ...process.env, ...env };
  delete clean.HTTPS_PROXY; delete clean.https_proxy;
  delete clean.MB_ROOM; delete clean.MB_MEMBERS; delete clean.MB_GROUP_ROTATE;
  Object.assign(clean, env);
  return spawnSync(process.execPath, [path.join(__dirname, script), ...args], {
    input, env: clean, encoding: 'utf8', timeout: 20000,
  });
}

test('openGroup rejects swapped self private keys at load', () => {
  const d2 = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-gw-badkeys-'));
  for (const f of fs.readdirSync(keysDirs.a))
    fs.copyFileSync(path.join(keysDirs.a, f), path.join(d2, f));
  const ed = fs.readFileSync(path.join(d2, 'a-ed25519-private.pem'), 'utf8');
  fs.writeFileSync(path.join(d2, 'a-x25519-private.pem'), ed);
  assert.throws(() => openGroup({ MB_ROOM: 'room9', MB_MEMBERS: 'a,b' },
    { keysDir: d2, self: 'a' }), /expected x25519/);
});
test('send.js group mode: distribution+message queued FIFO when broker down', () => {
  const queueFile = path.join(dir, 'group-queue.json');
  const env = {
    MB_TOPIC: 'test-topic-not-real', MB_SELF: 'a',
    MB_KEYS_DIR: keysDirs.a, MB_BROKER: 'wss://127.0.0.1:9/mqtt',
    MB_CONNECT_TIMEOUT_MS: '1200', MB_QUEUE_FILE: queueFile,
    MB_ROOM: 'subroom', MB_MEMBERS: 'a,b', MB_GROUP_ROTATE: 'init',
  };
  const r = runClient('send.js', [], env, 'group secret hello');
  assert.equal(r.status, 4, r.stderr);
  assert.equal(r.stdout.trim(), 'queued');
  const raw = fs.readFileSync(queueFile, 'utf8');
  assert.ok(!raw.includes('group secret'), 'queue stores ciphertext only');
  const q = new OfflineQueue(queueFile);
  assert.equal(q.size, 2, 'distribution first, then message');
  const [first, second] = q.list();
  assert.equal(first.payload.to, 'room:subroom');
  assert.equal(peekGroupPayload(first.payload.text).kind, 'group-key');
  assert.equal(peekGroupPayload(second.payload.text).kind, 'group-msg');
  // Ring advanced and persisted only with the distribution queued.
  const ring = JSON.parse(fs.readFileSync(
    path.join(keysDirs.a, 'subroom-group.json'), 'utf8'));
  assert.equal(ring.currentEpoch, 1);
  // b can apply the queued distribution and read the queued message.
  const b = openGroup({ MB_ROOM: 'subroom', MB_MEMBERS: 'a,b' },
    { keysDir: keysDirs.b, self: 'b' });
  handleGroupEnvelope(b, envelope('a', first.payload.text));
  assert.equal(handleGroupEnvelope(b, envelope('a', second.payload.text)).plain,
    'group secret hello');
});

test('send.js group mode without key/rotation fails before queueing', () => {
  const queueFile = path.join(dir, 'group-nokey-queue.json');
  const r = runClient('send.js', [], {
    MB_TOPIC: 'test-topic-not-real', MB_SELF: 'a',
    MB_KEYS_DIR: keysDirs.a, MB_BROKER: 'wss://127.0.0.1:9/mqtt',
    MB_QUEUE_FILE: queueFile, MB_ROOM: 'nokeyroom',
  }, 'hi');
  assert.equal(r.status, 1, r.stderr);
  assert.match(r.stderr, /还没有群密钥/);
  assert.ok(!fs.existsSync(queueFile));
});

test('corrupt ring: refresh/save log with path, no key material, throttled', () => {
  const a = openGroup({ MB_ROOM: 'room-corrupt' },
    { keysDir: keysDirs.a, self: 'a' });
  prepareGroupSend(a, '', { rotate: 'init', members: ['a', 'b'] });
  const epoch = a.ring.currentEpoch;
  assert.ok(epoch >= 1);
  // Corrupt the ring file with marker "key material" inside.
  const marker = 'SECRET-EPOCH-KEY-MARKER';
  fs.writeFileSync(a.file, '{"keys":"' + marker + '",broken');
  const lines = [], realErr = console.error;
  console.error = (m) => lines.push(String(m));
  try {
    assert.equal(refresh(a), false, 'refresh keeps in-memory state');
    assert.equal(refresh(a), false);
    assert.equal(a.ring.currentEpoch, epoch, 'memory ring untouched');
    assert.equal(lines.length, 1, 'same corrupt error throttled to one line');
    assert.ok(lines[0].includes(a.file), 'log carries path');
    assert.ok(!lines[0].includes(marker), 'log carries no key material');
    // save logs before overwriting the corrupt file, then rewrites.
    assert.equal(save(a), true);
    assert.equal(lines.length, 2, 'save overwrite is not silent');
    assert.ok(lines[1].includes(a.file));
    assert.ok(!lines[1].includes(marker));
    const disk = JSON.parse(fs.readFileSync(a.file, 'utf8'));
    assert.ok(disk && typeof disk === 'object', 'ring rewritten parseable');
    // Clean load resets throttle: corrupting again logs again.
    assert.equal(refresh(a), false, 'clean ring, nothing newer');
    assert.equal(lines.length, 2, 'clean load logs nothing');
    fs.writeFileSync(a.file, 'not json ' + marker);
    assert.equal(refresh(a), false);
    assert.equal(lines.length, 3, 'recurrence after clean load logs again');
    assert.ok(!lines[2].includes(marker));
  } finally { console.error = realErr; }
});

(async () => {
  let failed = 0;
  try {
    for (const [name, fn] of tests) {
      try { await fn(); console.log('ok - ' + name); }
      catch (e) { failed++; console.error('not ok - ' + name); console.error((e && e.stack) || e); }
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  if (failed) { console.error(`${failed} of ${tests.length} tests failed`); process.exitCode = 1; }
  else console.log(`groupwire-test: all ${tests.length} tests passed`);
})().catch((e) => { console.error(e); process.exitCode = 1; });
