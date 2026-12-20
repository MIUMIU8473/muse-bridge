// Tests for client/groupwire.js (group mode wired into send/listen).
// Run: node client/groupwire-test.js
// No broker: envelopes are passed between in-process contexts, plus
// subprocess runs of send.js against an unreachable broker for the
// distribution+message write-ahead queue path. Throwaway keys only.
const assert = require('assert/strict');
const c = require('crypto'), fs = require('fs'), os = require('os'), path = require('path');
const { spawnSync } = require('child_process');
const {
  openGroup, prepareGroupSend, handleGroupEnvelope, refresh, save,
  groupAckText, groupAckId, peekGroupPayload, groupControl,
  parseMembers, loadSelfKeys, loadPublicKeys, groupFileFromEnv,
  approvedMembers, isApproved, groupReadText, groupReadId,
  groupControlText,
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
    /not a member of this epoch/);
  assert.throws(() => handleGroupEnvelope(d, envelope('a', p.text)),
    /unknown group epoch 3/);
  const fromD = prepareGroupSend(d, 'still here?');
  assert.throws(() => handleGroupEnvelope(a, envelope('d', fromD.text)),
    /不在批准成员名单/);
  assert.equal(handleGroupEnvelope(b, envelope('a', p.text)).plain, 'after d left');
});

test('stale retry persists ring before ACKable return after save failure', () => {
  const a = openGroup({ MB_ROOM: 'room-stale-save' }, { keysDir: keysDirs.a, self: 'a' });
  const b = openGroup({ MB_ROOM: 'room-stale-save', MB_MEMBERS: 'a,b' },
    { keysDir: keysDirs.b, self: 'b' });
  const p = prepareGroupSend(a, 'x', { rotate: 'init', members: 'a,b' });
  const dist = envelope('a', p.distributions[0]);
  // First apply: ring advances in memory but save cannot land
  // (parent path is a regular file), so handling must throw, no ACK.
  const blocker = path.join(dir, 'blocker-file');
  fs.writeFileSync(blocker, 'x');
  const realFile = b.file;
  b.file = path.join(blocker, 'ring.json');
  assert.throws(() => handleGroupEnvelope(b, dist));
  assert.equal(b.ring.currentEpoch, p.epoch, 'applied in memory only');
  // Retry once the path works: stale branch must persist before
  // returning ACKable, or a restart would lose the ACKed key.
  b.file = realFile;
  const again = handleGroupEnvelope(b, envelope('a', p.distributions[0]));
  assert.equal(again.kind, 'group-key-stale');
  const disk = JSON.parse(fs.readFileSync(realFile, 'utf8'));
  assert.equal(disk.currentEpoch, p.epoch, 'ring persisted on stale retry');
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

test('corrupt ring: refresh/save log throttled, no key material, state kept', () => {
  const a = ctx('a', { MB_MEMBERS: 'a,b' });
  prepareGroupSend(a, 'seed', { rotate: 'init', members: 'a,b' });
  const epoch = a.ring.currentEpoch;
  fs.writeFileSync(a.file, '{corrupt SECRET-KEY-MATERIAL');
  const lines = [], realErr = console.error;
  console.error = (s) => lines.push(String(s));
  try {
    assert.equal(refresh(a), false);
    assert.equal(refresh(a), false, 'same damage throttled');
    assert.equal(lines.length, 1);
    assert.match(lines[0], /group ring 文件损坏/);
    assert.ok(lines[0].includes(a.file), lines[0]);
    assert.ok(!lines.join('\n').includes('SECRET-KEY-MATERIAL'));
    assert.equal(a.ring.currentEpoch, epoch, 'in-memory state kept');
    assert.equal(save(a), true, 'save rewrites after logging');
    assert.equal(lines.length, 2, 'save logs before overwriting');
    assert.ok(!lines.join('\n').includes('SECRET-KEY-MATERIAL'));
    // File is valid again; refresh is clean and silent.
    assert.equal(refresh(a), false);
    assert.equal(lines.length, 2);
  } finally { console.error = realErr; }
});

test('send.js group mode without key/rotation fails before queueing', () => {
  const queueFile = path.join(dir, 'group-nokey-queue.json');
  const r = runClient('send.js', [], {
    MB_TOPIC: 'test-topic-not-real', MB_SELF: 'a',
    MB_KEYS_DIR: keysDirs.a, MB_BROKER: 'wss://127.0.0.1:9/mqtt',
    MB_QUEUE_FILE: queueFile, MB_ROOM: 'nokeyroom',
  }, 'hi');
  assert.equal(r.status, 1, r.stderr);
  assert.match(r.stderr, /加密\/轮换失败（Error，检查群密钥/);
  assert.ok(!fs.existsSync(queueFile));
});

test('invalid group control inner.type error names field only, raw values not echoed', () => {
  const a = ctx('a'), b = ctx('b');
  const stale = prepareGroupSend(b, JSON.stringify({
    from: 'b', type: 'ack', ack_id: 'pasted-secret-ack',
    ts: new Date(Date.now() - 24 * 3600 * 1000).toISOString(),
  }));
  let err = null;
  try { handleGroupEnvelope(a, envelope('b', stale.text)); }
  catch (e) { err = e; }
  assert.ok(err && /群控制消息（type 字段）/.test(err.message), err && err.message);
  assert.ok(!err.message.includes('pasted-secret'), err.message);
});

test('ack_id UUID only: forged ack not recognised, decodeInner nulls it', () => {
  const a = ctx('a'), b = ctx('b');
  const forged = prepareGroupSend(b, JSON.stringify({
    from: 'b', type: 'ack', ack_id: 'forged-marker\n[ack]',
    ts: new Date().toISOString(),
  }));
  assert.throws(() => handleGroupEnvelope(a, envelope('b', forged.text)),
    /群控制消息（type 字段）/);
  const { decodeInner } = require('../owner/owner');
  assert.equal(decodeInner(JSON.stringify(
    { type: 'ack', ack_id: 'forged-marker' })).ackId, null);
  assert.equal(decodeInner(JSON.stringify(
    { type: 'read', read_id: 'forged-marker' })).readId, null);
  const id = c.randomUUID();
  assert.equal(decodeInner(JSON.stringify(
    { type: 'ack', ack_id: id })).ackId, id);
  // Guard: both decodeInner copies + all ack sites use UUID check.
  const web = fs.readFileSync(
    path.join(__dirname, '..', 'owner', 'web', 'index.html'), 'utf8');
  assert.ok(web.includes('ackId: uuidOrNull(d.ack_id)'));
  assert.ok(web.includes('readId: uuidOrNull(d.read_id)'));
  for (const f of ['groupwire.js', 'outbox.js']) {
    const src = fs.readFileSync(path.join(__dirname, f), 'utf8');
    assert.ok(!src.includes("inner.ack_id &&"), f);
    assert.ok(src.includes('UUID_RE.test(inner.ack_id)'), f);
  }
});

test('corrupt peer public keys error carries no JSON excerpt', () => {
  const a = ctx('a');
  const pubFile = path.join(keysDirs.a, 'b-public-keys.json');
  const orig = fs.readFileSync(pubFile, 'utf8');
  fs.writeFileSync(pubFile, '{pasted-secret');
  try {
    assert.throws(
      () => prepareGroupSend(a, 'x', { rotate: 'join', members: 'a,b' }),
      (e) => /公钥文件/.test(e.message) &&
        !e.message.includes('pasted-secret'));
  } finally { fs.writeFileSync(pubFile, orig); }
});


test('peer room/from strings are never echoed in envelope errors', () => {
  const b = ctx('b');
  const marker = 'pasted-secret';
  const evil = 'bad\n[daemon] ' + marker;
  const noEcho = (fn, re) => {
    let err = null;
    try { fn(); } catch (e) { err = e; }
    assert.ok(err && re.test(err.message), err && err.message);
    assert.ok(!err.message.includes(marker), err.message);
  };
  // Unsigned peek room mismatch (pre-verification surface).
  noEcho(() => handleGroupEnvelope(b, { from: 'a', id: 'x1',
    ts: new Date().toISOString(),
    text: 'payload=' + JSON.stringify(
      { v: 1, kind: 'group-msg', room: evil, from: 'a', epoch: 1 }) }),
    /房间不匹配/);
  // Unapproved envelope from (pre-verification surface).
  noEcho(() => handleGroupEnvelope(b, { from: evil, id: 'x2',
    ts: new Date().toISOString(),
    text: 'payload=' + JSON.stringify(
      { v: 1, kind: 'group-msg', room: 'room1', from: evil, epoch: 1 }) }),
    /不在批准成员名单/);
});

test('refresh stamp cache + approval before load (batch 4d)', () => {
  const { GroupKeyRing } = require('./group');
  const room = { MB_ROOM: 'room4d' };
  const a = openGroup(room, { keysDir: keysDirs.a, self: 'a' });
  const b = openGroup({ ...room, MB_MEMBERS: 'a,b' },
    { keysDir: keysDirs.b, self: 'b' });
  let p = prepareGroupSend(a, 'epoch one', { rotate: 'init', members: 'a,b' });
  handleGroupEnvelope(b, envelope('a', p.distributions[0]));
  assert.equal(b.ring.currentEpoch, 1);

  let loads = 0; const orig = GroupKeyRing.load;
  GroupKeyRing.load = (...args) => { loads++; return orig(...args); };
  try {
    // Unapproved sender: zero ring loads on both inbound paths.
    const d = openGroup({ ...room, MB_MEMBERS: 'a,b,d' },
      { keysDir: keysDirs.d, self: 'd' });
    const fromD = prepareGroupSend(d, 'intruder',
      { rotate: 'init', members: 'a,b,d' });
    loads = 0;
    assert.throws(() => handleGroupEnvelope(b,
      envelope('d', fromD.distributions[0])), /不在批准成员名单/);
    assert.equal(groupControl(b, envelope('d', fromD.text)), null);
    assert.equal(loads, 0, 'unapproved envelope must not load ring');
    // Approved sender, unchanged ring file: stamp hit, still no load.
    assert.equal(handleGroupEnvelope(b, envelope('a', p.text)).plain,
      'epoch one');
    assert.equal(loads, 0, 'unchanged ring stamp skips load');
    // External process writes a newer epoch ring to b's file (join d);
    // the next approved envelope reloads and adopts it.
    const a2 = openGroup(room, { keysDir: keysDirs.a, self: 'a' });
    p = prepareGroupSend(a2, 'epoch two', { rotate: 'join', members: 'a,b,d' });
    const b2 = openGroup({ ...room, MB_MEMBERS: 'a,b' },
      { keysDir: keysDirs.b, self: 'b' });
    handleGroupEnvelope(b2, envelope('a', p.distributions[0]));
    assert.equal(b2.ring.currentEpoch, 2);
    const later = new Date(Date.now() + 2000);
    fs.utimesSync(b.file, later, later);
    loads = 0;
    assert.equal(handleGroupEnvelope(b, envelope('a', p.text)).plain,
      'epoch two');
    assert.ok(loads >= 1, 'changed stamp reloads');
    assert.equal(b.ring.currentEpoch, 2);
    // Leaver recheck: external leave epoch written, d's message is
    // refused by the post-refresh check even though the in-memory
    // list still had d when it arrived.
    // Rotate from a2 (epoch2 in memory).
    p = prepareGroupSend(a2, 'epoch three', { rotate: 'leave', members: 'a,b' });
    const b3 = openGroup({ ...room, MB_MEMBERS: 'a,b' },
      { keysDir: keysDirs.b, self: 'b' });
    handleGroupEnvelope(b3, envelope('a', p.distributions[0]));
    const later2 = new Date(Date.now() + 4000);
    fs.utimesSync(b.file, later2, later2);
    // Approval recheck fires before decrypt, so d's stale text is
    // refused on membership alone.
    assert.throws(() => handleGroupEnvelope(b,
      envelope('d', fromD.text)), /不在批准成员名单/);
    assert.equal(b.ring.currentEpoch, 3);
  } finally { GroupKeyRing.load = orig; }
});

test('quiet room: new member retry converges via throttled refresh', () => {
  const { GroupKeyRing } = require('./group');
  const room = { MB_ROOM: 'room4d-quiet' };
  const a = openGroup(room, { keysDir: keysDirs.a, self: 'a' });
  const b = openGroup({ ...room, MB_MEMBERS: 'a,b' },
    { keysDir: keysDirs.b, self: 'b' });
  let p = prepareGroupSend(a, 'before join', { rotate: 'init', members: 'a,b' });
  handleGroupEnvelope(b, envelope('a', p.distributions[0]));
  // d joins via a; an external b process picks it up and writes the
  // epoch2 ring. This b process sees no approved traffic after that.
  p = prepareGroupSend(a, 'welcome d', { rotate: 'join', members: 'a,b,d' });
  const d = openGroup({ ...room, MB_MEMBERS: 'a,b,d' },
    { keysDir: keysDirs.d, self: 'd' });
  handleGroupEnvelope(d, envelope('a', p.distributions[0]));
  const bExternal = openGroup({ ...room, MB_MEMBERS: 'a,b' },
    { keysDir: keysDirs.b, self: 'b' });
  handleGroupEnvelope(bExternal, envelope('a', p.distributions[0]));
  const later = new Date(Date.now() + 2000);
  fs.utimesSync(b.file, later, later);
  const dMsg = envelope('d', prepareGroupSend(d, 'hello from d').text);

  let loads = 0; const orig = GroupKeyRing.load;
  GroupKeyRing.load = (...args) => { loads++; return orig(...args); };
  try {
    // Inside the throttle window: refused, zero loads.
    b._lastUnapprovedRefreshAt = Date.now();
    assert.throws(() => handleGroupEnvelope(b, dMsg), /不在批准成员名单/);
    assert.equal(loads, 0);
    assert.equal(b.ring.currentEpoch, 1);
    // Retry after the window: throttled stat sees the stamp change,
    // loads once, adopts epoch2, and d's message goes through --
    // with no approved traffic in between.
    b._lastUnapprovedRefreshAt = Date.now() - 60001;
    assert.equal(handleGroupEnvelope(b, dMsg).plain, 'hello from d');
    assert.equal(loads, 1);
    assert.equal(b.ring.currentEpoch, 2);
  } finally { GroupKeyRing.load = orig; }
});

test('G18 direct-call guards: judgment fail-closed, actions throw clear', () => {
  const a = ctx('a', { MB_MEMBERS: 'a,b' });
  // parseMembers: non-string/blank array entries dropped, not coerced.
  assert.deepEqual(parseMembers(['a', 42, ' ', null, 'b', 'a']), ['a', 'b']);
  assert.equal(parseMembers([42, ' ']), null);
  assert.equal(parseMembers([]), null);
  assert.equal(parseMembers(42), null);
  assert.equal(parseMembers({}), null);
  assert.deepEqual(parseMembers('a, b'), ['a', 'b']);
  // openGroup / groupFileFromEnv malformed env, opts, room, keysDir.
  for (const bad of [null, 42, 'x', []])
    assert.throws(() => openGroup(bad, { keysDir: keysDirs.a, self: 'a' }), TypeError);
  for (const bad of [null, 42, []])
    assert.throws(() => openGroup({ MB_ROOM: 'room1' }, bad), TypeError);
  assert.throws(() => openGroup({ MB_ROOM: 42 },
    { keysDir: keysDirs.a, self: 'a' }), TypeError);
  assert.throws(() => openGroup({ MB_ROOM: 'room1' },
    { keysDir: '', self: 'a' }), TypeError);
  assert.equal(openGroup({ MB_ROOM: 'room1', MB_GROUP_ROTATE: 42 },
    { keysDir: keysDirs.a, self: 'a' }).rotate, null,
    'non-string MB_GROUP_ROTATE counts as unset');
  assert.throws(() => groupFileFromEnv(null, keysDirs.a, 'room1'), TypeError);
  assert.throws(() => groupFileFromEnv({}, '', 'room1'), TypeError);
  assert.throws(() => groupFileFromEnv({}, keysDirs.a, 42), TypeError);
  assert.ok(groupFileFromEnv({ MB_GROUP_FILE: 42 }, keysDirs.a, 'room1')
    .endsWith('room1-group.json'), 'non-string MB_GROUP_FILE unset');
  // Judgment surface: malformed ctx/d fail closed, never throw.
  for (const bad of [null, 42, {}, { ring: null }]) {
    assert.equal(approvedMembers(bad), null);
    assert.equal(isApproved(bad, 'a'), false);
    assert.equal(groupControl(bad, { from: 'b' }), null);
    assert.equal(groupAckId(bad, null), null);
    assert.equal(groupReadId(a, 42), null);
  }
  // Action surface: malformed ctx/d/kind throw clear TypeError.
  for (const bad of [null, 42, {}]) {
    assert.throws(() => handleGroupEnvelope(bad, { from: 'b' }), TypeError);
    assert.throws(() => groupAckText(bad, { id: 'x' }), TypeError);
    assert.throws(() => groupReadText(bad, { id: 'x' }), TypeError);
    assert.throws(() => loadPublicKeys(bad, 'b'), TypeError);
    assert.throws(() => refresh(bad), TypeError);
    assert.throws(() => save(bad), TypeError);
    assert.throws(() => prepareGroupSend(bad, 'x'), TypeError);
  }
  assert.throws(() => groupControlText(a, 'bogus', { id: 'x' }), TypeError);
  assert.throws(() => groupAckText(a, null), TypeError);
  assert.throws(() => groupReadText(a, {}), TypeError);
  assert.throws(() => loadSelfKeys('', 'a'), TypeError);
  assert.throws(() => loadSelfKeys(42, 'a'), TypeError);
  // prepareGroupSend opts/input guards; rotate-only exception kept.
  for (const bad of [null, 42, []])
    assert.throws(() => prepareGroupSend(a, 'x', bad), TypeError);
  for (const bad of [42, {}, true])
    assert.throws(() => prepareGroupSend(a, bad), TypeError);
  assert.throws(() => prepareGroupSend(a, undefined), TypeError);
  assert.throws(() => prepareGroupSend(a, null), TypeError);
  const fresh = openGroup({ MB_ROOM: 'room-g18' },
    { keysDir: keysDirs.a, self: 'a' });
  const rot = prepareGroupSend(fresh, null,
    { rotate: 'init', members: 'a,b' });
  assert.equal(rot.text, null, 'null input + rotation = rotate-only');
  assert.equal(rot.distributions.length, 1);
  const empty = prepareGroupSend(fresh, '');
  assert.ok(empty.text, "'' without rotation still sends empty message");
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
