// Tests for client/groupwire.js (group mode wired into send/listen).
// Run: node client/groupwire-test.js
// No broker: envelopes are passed between in-process contexts, plus
// subprocess runs of send.js against an unreachable broker for the
// distribution+message write-ahead queue path. Throwaway keys only.
const assert = require('assert/strict');
const c = require('crypto'), fs = require('fs'), os = require('os'), path = require('path');
const { spawnSync } = require('child_process');
const {
  openGroup, openGroups, groupForRoom, prepareGroupSend, handleGroupEnvelope, refresh, save,
  groupAckText, groupAckId, peekGroupPayload, groupControl,
  parseMembers, loadSelfKeys, loadPublicKeys, groupFileFromEnv,
  approvedMembers, isApproved, groupReadText, groupReadId,
  groupControlText,
} = require('./groupwire');
const { AckTracker } = require('./outbox');
const { OfflineQueue } = require('./queue');
const { encryptText, loadKeys } = require('./crypto');
const { memberChangeStatement, signMemberChange } = require('./group');
// S1: owner-signed member-change auth for fixtures that change an
// owner room's table.
const ownerAuthFor = (room, epoch, reason, prev, next) =>
  signMemberChange(memberChangeStatement(
    { room, epoch, reason, prevMembers: prev, members: next }),
    fs.readFileSync(path.join(keysDirs.owner,
      'owner-ed25519-private.pem'), 'utf8'));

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

test('same-epoch rotation fork: throws group-key-fork, audited, never stale', () => {
  // a and b concurrently rotate epoch 1 -> 2 with different keys.
  // Cross-handling and a third seat on one branch must throw
  // group-key-fork (the daemon ACKs only group-key/group-key-stale
  // results, so a throw is never ACKed), audit the detection with
  // metadata only, and leave every ring untouched. The identical
  // distribution again still returns group-key-stale.
  const room = { MB_ROOM: 'room-fork' };
  const a = openGroup(room, { keysDir: keysDirs.a, self: 'a' });
  const b = openGroup({ ...room, MB_MEMBERS: 'a,b,owner' },
    { keysDir: keysDirs.b, self: 'b' });
  const owner = openGroup({ ...room, MB_MEMBERS: 'a,b,owner' },
    { keysDir: keysDirs.owner, self: 'owner' });
  const init = prepareGroupSend(a, '', { rotate: 'init', members: 'a,b,owner' });
  handleGroupEnvelope(b, envelope('a', init.distributions[0]));
  handleGroupEnvelope(owner, envelope('a', init.distributions[0]));
  const distA = prepareGroupSend(a, '',
    { rotate: 'periodic', members: 'a,b,owner' }).distributions[0];
  const distB = prepareGroupSend(b, '',
    { rotate: 'periodic', members: 'a,b,owner' }).distributions[0];
  assert.equal(a.ring.currentEpoch, 2); assert.equal(b.ring.currentEpoch, 2);
  const audits = [];
  const audit = (e) => audits.push(e);
  const snap = (ctx) => JSON.stringify(ctx.ring.toJSON());
  const isFork = (fn) => assert.throws(fn,
    (e) => e.code === 'group-key-fork' && e.epoch === 2);
  let before = snap(a);
  isFork(() => handleGroupEnvelope(a, envelope('b', distB), { audit }));
  assert.equal(snap(a), before, 'a ring untouched');
  before = snap(b);
  isFork(() => handleGroupEnvelope(b, envelope('a', distA), { audit }));
  assert.equal(snap(b), before, 'b ring untouched');
  // Owner takes a's branch: identical retry is stale (ACKable),
  // b's branch is a fork.
  assert.equal(handleGroupEnvelope(owner, envelope('a', distA)).kind,
    'group-key');
  assert.equal(handleGroupEnvelope(owner, envelope('a', distA)).kind,
    'group-key-stale', 'identical distribution stays stale');
  before = snap(owner);
  isFork(() => handleGroupEnvelope(owner, envelope('b', distB), { audit }));
  assert.equal(snap(owner), before, 'owner ring untouched');
  assert.equal(audits.length, 3);
  for (const e of audits) {
    assert.deepEqual(Object.keys(e).sort(),
      ['epoch', 'from', 'result', 'room', 'type']);
    assert.equal(e.type, 'group-key-fork');
    assert.equal(e.result, 'detected');
    assert.equal(e.room, 'room-fork');
    assert.equal(e.epoch, 2);
  }
  const blob = JSON.stringify(audits);
  assert.ok(!blob.includes(a.ring.keys.get(2).toString('base64')) &&
    !blob.includes(b.ring.keys.get(2).toString('base64')),
    'audit carries no key material');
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
for (const mode of ['full', 'disabled', 'unavailable']) {
  test('send.js refuses undurable rotation: ' + mode, () => {
    const room = 'reject-' + mode;
    const env = { MB_TOPIC: 'fixture-' + c.randomUUID(), MB_SELF: 'a', MB_KEYS_DIR: keysDirs.a,
      MB_BROKER: 'wss://127.0.0.1:9/mqtt', MB_CONNECT_TIMEOUT_MS: '200',
      MB_ROOM: room, MB_MEMBERS: 'a,b', MB_GROUP_ROTATE: 'init',
      MB_QUEUE_FILE: path.join(dir, room + '.json') };
    if (mode === 'full') env.MB_QUEUE_MAX = '1';
    if (mode === 'disabled') env.MB_QUEUE = '0';
    if (mode === 'unavailable') env.MB_QUEUE_FILE = path.join(__filename, 'invalid');
    const r = runClient('send.js', [], env, 'body');
    assert.ok(!fs.existsSync(path.join(keysDirs.a, room + '-group.json')),
      'uncommitted epoch reached disk');
    assert.equal(r.stdout.trim(), 'no-ack');
    assert.equal(r.status, 4);
  });
}
test('send.js process exit after queue commit restores the signed self-wrap before the next rotation', () => {
  const env = { MB_ROOM: 'process-exit', MB_MEMBERS: 'a,b', MB_GROUP_ROTATE: 'init',
    MB_SELF: 'a', MB_KEYS_DIR: keysDirs.a, MB_TOPIC: 'fixture-' + c.randomUUID(),
    MB_BROKER: 'wss://127.0.0.1:9/mqtt', MB_QUEUE_FILE: path.join(dir, 'exit.json') };
  const child = spawnSync(process.execPath, ['-e', `
    const proto = require('./queue').OfflineQueue.prototype;
    const append = proto.enqueueMany;
    proto.enqueueMany = function(...args) {
      append.apply(this, args);
      process.exit(73);
    };
    require('./send');
  `], { cwd: __dirname, env: { ...process.env, ...env, HTTPS_PROXY: '', MB_QUEUE: '1' },
    input: 'committed', timeout: 10000 });
  assert.equal(child.status, 73);
  const q = new OfflineQueue(env.MB_QUEUE_FILE);
  const a = ctx('a', env), b = ctx('b', env);
  assert.equal(a.ring.currentEpoch, 0);
  const next = require('./groupwire').stageGroupSend(a, q, '', { rotate: 'periodic' });
  assert.equal(next.epoch, 2);
  assert.equal(a.ring.messagesSinceRotation, 1);
  const [dist, msg] = q.list();
  handleGroupEnvelope(b, envelope('a', dist.payload.text));
  assert.equal(handleGroupEnvelope(b, envelope('a', msg.payload.text)).plain, 'committed');
  assert.deepEqual(b.ring.currentKey(), a.ring.currentKey());
});

test('failed first queue rename leaves no phantom batch to commit or flush', () => {
  const q = new OfflineQueue(path.join(dir, 'rename-failure.json'));
  const a = ctx('a', { MB_ROOM: 'rename-failure', MB_MEMBERS: 'a,b' });
  const batch = require('./groupwire').stageGroupSend(a, q, 'test', { rotate: 'init' });
  const rename = fs.renameSync;
  try {
    fs.renameSync = (src, dst) => {
      if (dst === q.file) throw new Error('injected rename failure');
      return rename(src, dst);
    };
    assert.throws(() => require('./outbox').enqueueMessages(q, batch.items, batch.checkBatch),
      /injected rename failure/);
  } finally { fs.renameSync = rename; }
  assert.equal(q.list().length, 0);
  assert.equal(a.ring.currentEpoch, 0);
});

test('crash after enqueue, publish failure, ACK loss and restart preserve the rotation barrier', async () => {
  const { stageGroupSend, ensureDistribution } = require('./groupwire');
  const { enqueueMessages, flushQueue, nextFlushDelayMs } = require('./outbox');
  const env = { MB_ROOM: 'restart', MB_MEMBERS: 'a,b' };
  const file = path.join(dir, 'restart.json');
  const open = maxRetries => new OfflineQueue(file, { maxRetries });
  let q = open(2), a = ctx('a', env);
  const b = ctx('b', env);
  const one = stageGroupSend(a, q, 'first', { rotate: 'init' });
  const race = stageGroupSend(ctx('a', env), q, 'race', { rotate: 'init' });
  enqueueMessages(q, one.items, one.checkBatch);
  assert.throws(() => enqueueMessages(q, race.items, race.checkBatch), /room changed/);
  // Discard every staged object without calling commit(), then reopen from disk.
  a = ctx('a', env);
  assert.equal(a.ring.currentEpoch, 0);
  const published = [];
  let mode = 'offline';
  const flush = () => flushQueue(q, { force: true,
    ensureDistribution: (room, snap) => ensureDistribution(a, snap),
    publish: async obj => {
      published.push(obj);
      if (mode === 'offline') throw new Error('offline');
    }, waitAck: async () => mode === 'ack' });
  q = open(2);
  await flush();
  assert.equal(a.ring.currentEpoch, 1);
  const firstKey = a.ring.currentKey();
  a = ctx('a', env);
  assert.deepEqual(a.ring.currentKey(), firstKey);
  mode = 'timeout';
  await flush();
  mode = 'ack';
  await flush();
  assert.equal(nextFlushDelayMs(q), null);
  assert.deepEqual(published.map(p => p.id), [one.items[0].id, one.items[0].id]);
  assert.equal(published[0].text, published[1].text);
  q = open(3);
  const two = stageGroupSend(a, q, 'second', { rotate: 'periodic' });
  enqueueMessages(q, two.items, two.checkBatch);
  two.commit();
  assert.notDeepEqual(a.ring.currentKey(), firstKey);
  const result = await flush();
  assert.deepEqual(result.sent, [...one.items, ...two.items].map(i => i.id));
  assert.equal(result.remaining, 0);
  assert.deepEqual(published.slice(2).map(p => {
    const r = handleGroupEnvelope(b, p);
    return r.plain || r.kind;
  }), ['group-key', 'first', 'group-key', 'second']);
  assert.equal(b.ring.currentEpoch, 2);
  assert.deepEqual(b.ring.currentKey(), a.ring.currentKey());
});

test('ring write failure blocks publish and direct bypass until the same batch recovers', async () => {
  const { stageGroupSend, ensureDistribution } = require('./groupwire');
  const { enqueueMessages, flushQueue, canSendGroupDirect } = require('./outbox');
  const env = { MB_ROOM: 'save-error', MB_MEMBERS: 'a,b', MB_QUEUE: '0',
    MB_QUEUE_FILE: path.join(dir, 'save-error.json') };
  const q = new OfflineQueue(env.MB_QUEUE_FILE);
  const a = ctx('a', env);
  const batch = stageGroupSend(a, q, 'recover', { rotate: 'init' });
  enqueueMessages(q, batch.items, batch.checkBatch);
  // A directory in place of the destination prevents atomic rename.
  fs.mkdirSync(a.file);
  const sent = [];
  const flush = () => flushQueue(q, {
    ensureDistribution: (room, item) => ensureDistribution(a, item),
    publish: async obj => sent.push(obj.id), waitAck: async () => true });
  try {
    assert.throws(batch.commit);
    await flush();
    assert.equal(a.ring.currentEpoch, 0);
    assert.deepEqual(sent, []);
    assert.equal(q.size, 2);
  } finally { fs.rmdirSync(a.file); }
  const next = stageGroupSend(a, q, 'after restart');
  assert.equal(next.epoch, 1);
  assert.equal(canSendGroupDirect(next, keysDirs.a, env), false);
  await flush();
  assert.deepEqual(sent, batch.items.map(i => i.id));
  assert.equal(canSendGroupDirect(next, keysDirs.a, env), true);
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
  const a = ctx('a', { MB_ROOM: 'room-corrupt', MB_MEMBERS: 'a,b' });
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
    path.join(__dirname, '..', 'owner', 'web', 'protocol.js'), 'utf8');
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
  const a = ctx('a', { MB_ROOM: 'room-g18a', MB_MEMBERS: 'a,b' });
  prepareGroupSend(a, 'seed', { rotate: 'init', members: 'a,b' });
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

// G41 getter/snapshot guards. counting(): each listed field
// returns vals[0], vals[1], ... (last repeats) and counts reads;
// writes land in `written` (ctx write-backs). A correct snapshot
// reads exactly once and judges/uses vals[0].
function counting(obj, seqs) {
  const counts = {}, written = {};
  const o = { ...obj };
  for (const [k, vals] of Object.entries(seqs)) {
    counts[k] = 0;
    Object.defineProperty(o, k, { enumerable: true,
      get() { return vals[Math.min(counts[k]++, vals.length - 1)]; },
      set(v) { written[k] = v; } });
  }
  return { o, counts, written };
}
function throwing(obj, field) {
  const o = { ...obj };
  Object.defineProperty(o, field, { enumerable: true,
    get() { throw new Error('pasted-secret-getter'); },
    set() {} });
  return o;
}
const noEchoType = (fn, re) => assert.throws(fn,
  (e) => e instanceof TypeError && re.test(e.message) &&
    !e.message.includes('pasted-secret') && !/revoked/.test(e.message));
const g41Room = (name, room, env = {}) => openGroup(
  { MB_ROOM: room, ...env }, { keysDir: keysDirs[name], self: name });

test('G41 approved/isApproved/groupControl judgment getters fail closed, copy isolation', () => {
  const room = 'room-g41-judge';
  const a = g41Room('a', room);
  const b = g41Room('b', room, { MB_MEMBERS: 'a,b' });
  const p = prepareGroupSend(a, 'judge seed',
    { rotate: 'init', members: 'a,b' });
  handleGroupEnvelope(b, envelope('a', p.distributions[0]));
  // Approved returns a copy: mutating it changes nothing inside.
  const approved = approvedMembers(a);
  assert.deepEqual(approved, ['a', 'b']);
  approved.push('d');
  assert.deepEqual(a.ring.members, ['a', 'b']);
  assert.equal(isApproved(a, 'd'), false);
  assert.deepEqual(approvedMembers(a), ['a', 'b']);
  // Configured-list branch (no epoch yet) also copies.
  const fresh = g41Room('b', 'room-g41-judge-fresh',
    { MB_MEMBERS: 'a,b' });
  const conf = approvedMembers(fresh);
  conf.push('d');
  assert.deepEqual(fresh.configuredMembers, ['a', 'b']);
  assert.equal(isApproved(fresh, 'd'), false);
  // Throwing getters: null/false, never the original error.
  assert.equal(approvedMembers(throwing(a, 'ring')), null);
  assert.equal(isApproved(throwing(a, 'ring'), 'b'), false);
  const badEpoch = { ...a, ring: throwing(a.ring, 'currentEpoch') };
  assert.equal(approvedMembers(badEpoch), null);
  const badMembers = { ...a, ring: throwing(a.ring, 'members') };
  assert.equal(approvedMembers(badMembers), null);
  assert.equal(isApproved(badMembers, 'b'), false);
  assert.equal(approvedMembers(
    throwing(fresh, 'configuredMembers')), null);
  const revoked = Proxy.revocable({}, {}); revoked.revoke();
  assert.equal(approvedMembers(revoked.proxy), null);
  assert.equal(isApproved(revoked.proxy, 'b'), false);
  // groupControl: d/ctx flipping getters judged on first reads.
  const msg = envelope('a', p.text);
  const ack = envelope('b', groupAckText(b, msg));
  const dC = counting({}, {
    from: ['b', 'd'], text: [ack.text, 'payload=junk'],
    id: [ack.id, 'junk-id'] });
  const ctxC = counting(a, {
    self: ['a', 'b'], room: [room, 'elsewhere'],
    file: [a.file, path.join(dir, 'bogus-ring.json')] });
  assert.deepEqual(groupControl(ctxC.o, dC.o),
    { kind: 'ack', id: msg.id, from: 'b', room });
  for (const k of Object.keys(dC.counts))
    assert.equal(dC.counts[k], 1, 'd.' + k + ' read once');
  for (const k of Object.keys(ctxC.counts))
    assert.equal(ctxC.counts[k], 1, 'ctx.' + k + ' read once');
  // Throwing ctx/d getters: null, and no refresh side effect.
  const stampBefore = a._ringStamp, lastBefore = a._lastUnapprovedRefreshAt;
  for (const field of ['ring', 'self', 'room', 'file', 'keysDir',
      'configuredMembers', '_ringStamp',
      '_unapprovedRefreshMs', '_lastUnapprovedRefreshAt'])
    assert.equal(groupControl(throwing(a, field), ack), null, field);
  // selfX is never used by groupControl: not read, ack still counts.
  assert.deepEqual(groupControl(throwing(a, 'selfX'), ack),
    { kind: 'ack', id: msg.id, from: 'b', room });
  for (const field of ['from', 'text', 'id'])
    assert.equal(groupControl(a, throwing(ack, field)), null, field);
  assert.equal(groupControl(revoked.proxy, ack), null);
  assert.equal(groupControl(a, revoked.proxy), null);
  assert.equal(a._ringStamp, stampBefore);
  assert.equal(a._lastUnapprovedRefreshAt, lastBefore);
});

test('G41 handleGroupEnvelope snapshot once, throw = fixed TypeError, no side effect', () => {
  const room = 'room-g41-handle';
  const a = g41Room('a', room);
  const b = g41Room('b', room, { MB_MEMBERS: 'a,b' });
  const p = prepareGroupSend(a, 'handle seed',
    { rotate: 'init', members: 'a,b' });
  // Distribution apply through counting ctx/d: first values used,
  // ring persisted to the first-read file, write-backs land.
  const dist = envelope('a', p.distributions[0]);
  const dC = counting({}, {
    from: ['a', 'd'], text: [dist.text, 'payload=junk'],
    id: [dist.id, 'junk-id'] });
  const bogusFile = path.join(dir, 'g41-bogus-ring.json');
  const ctxC = counting(b, {
    self: ['b', 'a'], room: [room, 'elsewhere'],
    file: [b.file, bogusFile], keysDir: [keysDirs.b, '/nonexistent'],
    selfX: [b.selfX, 'junk'] });
  const applied = handleGroupEnvelope(ctxC.o, dC.o);
  assert.equal(applied.kind, 'group-key');
  assert.equal(applied.epoch, 1);
  for (const k of Object.keys(dC.counts))
    assert.equal(dC.counts[k], 1, 'd.' + k + ' read once');
  for (const k of Object.keys(ctxC.counts))
    assert.equal(ctxC.counts[k], 1, 'ctx.' + k + ' read once');
  assert.equal(JSON.parse(fs.readFileSync(b.file, 'utf8')).currentEpoch, 1);
  assert.ok(!fs.existsSync(bogusFile), 'second-read file never used');
  assert.equal(b.ring.currentEpoch, 1, 'live ctx ring advanced');
  // Room message through flipping d.
  const msg = envelope('a', p.text);
  const dC2 = counting({}, {
    from: ['a', 'd'], text: [msg.text, 'payload=junk'],
    id: [msg.id, 'junk-id'] });
  assert.deepEqual(handleGroupEnvelope(b, dC2.o),
    { kind: 'msg', from: 'a', plain: 'handle seed' });
  for (const k of Object.keys(dC2.counts))
    assert.equal(dC2.counts[k], 1, 'd.' + k + ' read once');
  // Throwing getters: fixed TypeError, no echo, ring/file/stamps
  // untouched (throw happens before refresh/apply/persist).
  const p2 = prepareGroupSend(a, 'epoch two',
    { rotate: 'join', members: 'a,b,owner',
      ownerAuth: ownerAuthFor(a.room, 2, 'join', ['a', 'b'],
        ['a', 'b', 'owner']) });
  const dist2 = envelope('a', p2.distributions[0]);
  const fileBefore = fs.readFileSync(b.file, 'utf8');
  const stampBefore = b._ringStamp, lastBefore = b._lastUnapprovedRefreshAt;
  for (const field of ['ring', 'self', 'room', 'file', 'keysDir',
      'selfX', 'configuredMembers', '_ringStamp',
      '_unapprovedRefreshMs', '_lastUnapprovedRefreshAt']) {
    noEchoType(() => handleGroupEnvelope(throwing(b, field), dist2),
      /unreadable/);
    assert.equal(b.ring.currentEpoch, 1, field + ': epoch unchanged');
  }
  for (const field of ['from', 'text', 'id']) {
    noEchoType(() => handleGroupEnvelope(b, throwing(dist2, field)),
      /unreadable/);
    assert.equal(b.ring.currentEpoch, 1, field + ': epoch unchanged');
  }
  assert.equal(fs.readFileSync(b.file, 'utf8'), fileBefore);
  assert.equal(b._ringStamp, stampBefore);
  assert.equal(b._lastUnapprovedRefreshAt, lastBefore);
  // The same distribution still applies cleanly afterwards.
  assert.equal(handleGroupEnvelope(b, dist2).epoch, 2);
});

test('G41 prepareGroupSend opts+ctx snapshot before rotate/persist', () => {
  const room = 'room-g41-prepare';
  const a = g41Room('a', room);
  const seed = prepareGroupSend(a, 'seed',
    { rotate: 'init', members: 'a,b' });
  assert.equal(seed.epoch, 1);
  const fileEpoch = () =>
    JSON.parse(fs.readFileSync(a.file, 'utf8')).currentEpoch;
  assert.equal(fileEpoch(), 1);
  // Flipping opts: first rotate/members/save judged and used.
  // save first-read false => ring advances in memory only.
  const optsC = counting({}, {
    rotate: ['join', 'leave'],
    members: [['a', 'b', 'owner'], ['a']],
    autoRotate: [false, true],
    now: [Date.now(), 0],
    save: [false, true],
    ownerAuth: [ownerAuthFor(room, 2, 'join', ['a', 'b'],
      ['a', 'b', 'owner']), null] });
  const p = prepareGroupSend(a, 'joined owner', optsC.o);
  for (const k of Object.keys(optsC.counts))
    assert.equal(optsC.counts[k], 1, 'opts.' + k + ' read once');
  assert.equal(p.epoch, 2);
  assert.deepEqual(a.ring.members, ['a', 'b', 'owner']);
  assert.equal(fileEpoch(), 1, 'save=false first read: not persisted');
  save(a);
  assert.equal(fileEpoch(), 2);
  // Flipping ctx: first file/self/room/configured/rotate used.
  const bogusFile = path.join(dir, 'g41-prepare-bogus.json');
  const ctxC = counting(a, {
    self: ['a', 'b'], room: [room, 'elsewhere'],
    file: [a.file, bogusFile], keysDir: [keysDirs.a, '/nonexistent'],
    selfEd: [a.selfEd, 'junk'], rotate: [null, 'leave'],
    autoRotate: [false, true] });
  const p2 = prepareGroupSend(ctxC.o, 'ctx flip');
  for (const k of Object.keys(ctxC.counts))
    assert.equal(ctxC.counts[k], 1, 'ctx.' + k + ' read once');
  assert.equal(p2.epoch, 2, 'second-read rotate=leave never ran');
  assert.ok(p2.text);
  assert.ok(!fs.existsSync(bogusFile));
  assert.equal(fileEpoch(), 2);
  // Throwing opts/ctx getters: fixed TypeError before rotate or
  // persist — epoch, counter and file all unchanged. (opts.save
  // throwing used to surface only after rotate+encrypt.)
  const counterBefore = a.ring.messagesSinceRotation;
  const fileBefore = fs.readFileSync(a.file, 'utf8');
  for (const field of ['rotate', 'members', 'autoRotate', 'now', 'save']) {
    noEchoType(() => prepareGroupSend(a, 'x',
      throwing({ rotate: 'join', members: 'a,b,owner' }, field)),
      /unreadable/);
    assert.equal(a.ring.currentEpoch, 2, field + ': no rotate');
  }
  for (const field of ['ring', 'self', 'room', 'file', 'keysDir',
      'selfX', 'selfEd', 'configuredMembers', 'rotate', 'autoRotate',
      '_ringStamp']) {
    noEchoType(() => prepareGroupSend(throwing(a, field), 'x',
      { rotate: 'join', members: 'a,b,owner' }), /unreadable/);
    assert.equal(a.ring.currentEpoch, 2, field + ': no rotate');
  }
  // Throwing members-array element: also before rotate.
  const badMembers = ['a', 'b'];
  Object.defineProperty(badMembers, '1', {
    get() { throw new Error('pasted-secret-getter'); } });
  noEchoType(() => prepareGroupSend(a, 'x',
    { rotate: 'join', members: badMembers }), /unreadable/);
  assert.equal(a.ring.currentEpoch, 2);
  assert.equal(a.ring.messagesSinceRotation, counterBefore);
  assert.equal(fs.readFileSync(a.file, 'utf8'), fileBefore);
});

test('G41 refresh/save snapshot before IO, file/ring snapshot values only', () => {
  const room = 'room-g41-refresh';
  const a = g41Room('a', room);
  const b = g41Room('b', room, { MB_MEMBERS: 'a,b' });
  const p = prepareGroupSend(a, 'seed',
    { rotate: 'init', members: 'a,b' });
  handleGroupEnvelope(b, envelope('a', p.distributions[0]));
  // External process advances b's ring file to epoch 2.
  const p2 = prepareGroupSend(a, 'two',
    { rotate: 'join', members: 'a,b,owner',
      ownerAuth: ownerAuthFor(room, 2, 'join', ['a', 'b'],
        ['a', 'b', 'owner']) });
  const bExt = g41Room('b', room, { MB_MEMBERS: 'a,b' });
  handleGroupEnvelope(bExt, envelope('a', p2.distributions[0]));
  const later = new Date(Date.now() + 2000);
  fs.utimesSync(b.file, later, later);
  // Throwing refresh getters: TypeError, ring not adopted.
  for (const field of ['ring', 'file', 'room', '_ringStamp']) {
    noEchoType(() => refresh(throwing(b, field)), /unreadable/);
    assert.equal(b.ring.currentEpoch, 1, field + ': not adopted');
  }
  // Flipping ctx: first file/room/_ringStamp used, adopts epoch 2.
  const bogusFile = path.join(dir, 'g41-refresh-bogus.json');
  const ctxC = counting(b, {
    file: [b.file, bogusFile], room: [room, 'elsewhere'],
    _ringStamp: [b._ringStamp, 'bogus-stamp'] });
  assert.equal(refresh(ctxC.o), true);
  for (const k of Object.keys(ctxC.counts))
    assert.equal(ctxC.counts[k], 1, 'ctx.' + k + ' read once');
  assert.equal(ctxC.o.ring.currentEpoch, 2, 'write-back adopted ring');
  assert.ok(!fs.existsSync(bogusFile));
  // Sync the adopted ring/stamp back to the live ctx for save below
  // (the counting wrapper is a copy; write-backs land on it).
  b.ring = ctxC.o.ring;
  b._ringStamp = ctxC.written._ringStamp;
  // Save: throwing getters throw before落盘, file untouched.
  const fileBefore = fs.readFileSync(b.file, 'utf8');
  for (const field of ['ring', 'file', 'room', '_ringStamp']) {
    noEchoType(() => save(throwing(b, field)), /unreadable/);
    assert.equal(fs.readFileSync(b.file, 'utf8'), fileBefore, field);
  }
  // Flipping save ctx: persists to first-read file only.
  const ctxC2 = counting(b, {
    file: [b.file, bogusFile], room: [room, 'elsewhere'],
    _ringStamp: [b._ringStamp, 'bogus-stamp'] });
  assert.equal(save(ctxC2.o), true);
  for (const k of Object.keys(ctxC2.counts))
    assert.equal(ctxC2.counts[k], 1, 'ctx.' + k + ' read once');
  assert.ok(!fs.existsSync(bogusFile));
  assert.equal(JSON.parse(fs.readFileSync(b.file, 'utf8')).currentEpoch, 2);
  // groupControlText: d.id snapshot once; throwing id = counter
  // and file unchanged.
  const msg = envelope('a', p2.text);
  const dC = counting({}, { id: [msg.id, 'junk-id'] });
  const ackText = groupAckText(b, dC.o);
  assert.equal(dC.counts.id, 1);
  assert.equal(groupAckId(a, envelope('b', ackText)), msg.id);
  const counterBefore = b.ring.messagesSinceRotation;
  const fileBefore2 = fs.readFileSync(b.file, 'utf8');
  noEchoType(() => groupAckText(b, throwing(msg, 'id')), /unreadable/);
  noEchoType(() => groupAckText(throwing(b, 'selfEd'), msg), /unreadable/);
  assert.equal(b.ring.messagesSinceRotation, counterBefore);
  assert.equal(fs.readFileSync(b.file, 'utf8'), fileBefore2);
});


test('G52 same-epoch fork: save refuses overwrite, refresh adopts disk; peek cap', () => {
  const room = 'room-g52-fork';
  const a = openGroup({ MB_ROOM: room },
    { keysDir: keysDirs.a, self: 'a' });
  prepareGroupSend(a, 'hi', { rotate: 'init', members: 'a,b' });
  const diskBefore = fs.readFileSync(a.file, 'utf8');
  // Fork the in-memory ring at the same epoch (different key).
  const { GroupKeyRing } = require('./group');
  const fork = GroupKeyRing.load(a.file);
  fork.keys.set(fork.currentEpoch, c.randomBytes(32));
  const origRing = a.ring;
  a.ring = fork;
  assert.throws(() => save(a),
    (e) => /fork at same epoch/.test(e.message));
  assert.equal(fs.readFileSync(a.file, 'utf8'), diskBefore,
    'disk ring untouched on fork save');
  // Members-only fork also refuses.
  const fork2 = GroupKeyRing.load(a.file);
  fork2.members = ['a', 'b', 'owner'];
  a.ring = fork2;
  assert.throws(() => save(a), /fork at same epoch/);
  assert.equal(fs.readFileSync(a.file, 'utf8'), diskBefore);
  // Refresh converges to the disk ring (key + members restored).
  a.ring = fork;
  a._ringStamp = 'stale-stamp'; // disk changed since our snapshot
  assert.equal(refresh(a), true);
  assert.deepEqual(a.ring.members, ['a', 'b']);
  assert.ok(a.ring.keys.get(a.ring.currentEpoch)
    .equals(origRing.keys.get(origRing.currentEpoch)));
  // Identical same-epoch save still lands.
  assert.equal(save(a), true);
  // peek: oversize returns null before parsing, no throw.
  assert.equal(peekGroupPayload(
    'payload=' + 'x'.repeat(1024 * 1024)), null);
  assert.equal(peekGroupPayload('payload={"kind":"group-msg"}').kind,
    'group-msg');
});

test('multi-room: openGroups isolates rings, exact routing only', () => {
  // Seed two rooms for a+b via single-room init, then open both.
  const seedA = openGroup({ MB_ROOM: 'mr-work', MB_MEMBERS: 'a,b',
    MB_GROUP_ROTATE: 'init' }, { keysDir: keysDirs.a, self: 'a' });
  prepareGroupSend(seedA, 'seed work', { autoRotate: false });
  const seedB = openGroup({ MB_ROOM: 'mr-chat', MB_MEMBERS: 'a,b',
    MB_GROUP_ROTATE: 'init' }, { keysDir: keysDirs.a, self: 'a' });
  prepareGroupSend(seedB, 'seed chat', { autoRotate: false });
  const opened = openGroups({ MB_ROOMS: 'mr-work,mr-chat' },
    { keysDir: keysDirs.a, self: 'a' });
  assert.equal(opened.source, 'MB_ROOMS');
  assert.deepEqual(opened.rooms, ['mr-work', 'mr-chat']);
  assert.equal(opened.primary.room, 'mr-work');
  assert.notEqual(opened.groups.get('mr-work').file,
    opened.groups.get('mr-chat').file);
  assert.equal(groupForRoom(opened, 'mr-chat').room, 'mr-chat');
  assert.equal(groupForRoom(opened, 'mr-nope'), null,
    'unknown room never falls back');
  assert.equal(groupForRoom(opened, undefined), null);
  // Rotating work room leaves chat ring untouched.
  const chatEpoch = opened.groups.get('mr-chat').ring.currentEpoch;
  const work = opened.groups.get('mr-work');
  work.rotate = 'periodic';
  prepareGroupSend(work, 'rotate work', { autoRotate: false });
  assert.equal(opened.groups.get('mr-chat').ring.currentEpoch, chatEpoch);
  // Legacy fallback + conflict + single group-file guard.
  const legacy = openGroups({ MB_ROOM: 'mr-work', MB_MEMBERS: 'a,b' },
    { keysDir: keysDirs.a, self: 'a' });
  assert.equal(legacy.source, 'MB_ROOM');
  assert.throws(() => openGroups(
    { MB_ROOMS: 'mr-work', MB_ROOM: 'mr-chat' },
    { keysDir: keysDirs.a, self: 'a' }), /不能同时设置/);
  assert.throws(() => openGroups(
    { MB_ROOMS: 'mr-work,mr-chat', MB_GROUP_FILE: '/tmp/x.json' },
    { keysDir: keysDirs.a, self: 'a' }), /MB_GROUP_FILE/);
  assert.deepEqual(openGroups({}, { keysDir: keysDirs.a, self: 'a' }).rooms, []);
});


test('multi-room: owner receives member-change distribution (self ownerEd)', () => {
  const room = 'mr-owner-recv';
  const a = openGroup({ MB_ROOM: room }, { keysDir: keysDirs.a, self: 'a' });
  const init = prepareGroupSend(a, 'seed', { rotate: 'init',
    members: 'a,b,owner',
    ownerAuth: ownerAuthFor(room, 1, 'init', [], ['a', 'b', 'owner']) });
  const owner = openGroup({ MB_ROOM: room, MB_MEMBERS: 'a,b,owner' },
    { keysDir: keysDirs.owner, self: 'owner' });
  handleGroupEnvelope(owner, envelope('a', init.distributions[0]));
  const leave = prepareGroupSend(a, 'b out', { rotate: 'leave',
    members: 'a,owner',
    ownerAuth: ownerAuthFor(room, 2, 'leave', ['a', 'b', 'owner'],
      ['a', 'owner']) });
  const applied = handleGroupEnvelope(owner,
    envelope('a', leave.distributions[0]));
  assert.equal(applied.epoch, 2);
  assert.deepEqual(owner.ring.members, ['a', 'owner']);
  assert.equal(handleGroupEnvelope(owner,
    envelope('a', leave.text)).plain, 'b out');
});

test('multi-room: MB_ROOMS empty ring accepts only owner-signed init', () => {
  const room = 'mr-bootstrap';
  const a = openGroup({ MB_ROOM: room }, { keysDir: keysDirs.a, self: 'a' });
  const signed = prepareGroupSend(a, 'hi new room', { rotate: 'init',
    members: 'a,b,owner',
    ownerAuth: ownerAuthFor(room, 1, 'init', [], ['a', 'b', 'owner']) });
  const openedB = openGroups({ MB_ROOMS: room },
    { keysDir: keysDirs.b, self: 'b' });
  const bCtx = openedB.groups.get(room);
  const applied = handleGroupEnvelope(bCtx,
    envelope('a', signed.distributions[0]));
  assert.equal(applied.kind, 'group-key');
  assert.equal(handleGroupEnvelope(bCtx,
    envelope('a', signed.text)).plain, 'hi new room');
  // Unsigned init into another empty MB_ROOMS room is refused,
  // and a signed init for a different room does not cross over.
  const room2 = 'mr-bootstrap-unsigned';
  const a2 = openGroup({ MB_ROOM: room2 }, { keysDir: keysDirs.a, self: 'a' });
  const unsigned = prepareGroupSend(a2, 'evil', { rotate: 'init',
    members: 'a,b,owner' });
  const openedB2 = openGroups({ MB_ROOMS: room2 },
    { keysDir: keysDirs.b, self: 'b' });
  assert.throws(() => handleGroupEnvelope(openedB2.groups.get(room2),
    envelope('a', unsigned.distributions[0])), /批准成员/);
  assert.equal(openedB2.groups.get(room2).ring.currentEpoch, 0);
});

test('owner close: member auto-leaves, tombstone persisted, old-epoch ACK', () => {
  const room = 'mr-owner-close';
  const owner = openGroup({ MB_ROOM: room },
    { keysDir: keysDirs.owner, self: 'owner' });
  const a = openGroup({ MB_ROOM: room, MB_MEMBERS: 'a,b,owner' },
    { keysDir: keysDirs.a, self: 'a' });
  const init = prepareGroupSend(owner, 'seed', { rotate: 'init',
    members: 'a,b,owner',
    ownerAuth: ownerAuthFor(room, 1, 'init', [], ['a', 'b', 'owner']) });
  handleGroupEnvelope(a, envelope('owner', init.distributions[0]));
  assert.equal(a.ring.currentEpoch, 1);
  const close = prepareGroupSend(owner, '', { rotate: 'leave',
    members: 'owner',
    ownerAuth: ownerAuthFor(room, 2, 'leave', ['a', 'b', 'owner'],
      ['owner']) });
  const closeEnv = envelope('owner', close.distributions[0]);
  // Pre-close old-epoch msg/read from a, delivered after the close:
  // only a's ACK may pass the removed-member gate, never these.
  const preMsg = prepareGroupSend(a, 'pre-close');
  const preReadText = groupReadText(a, closeEnv);
  const r = handleGroupEnvelope(a, closeEnv);
  assert.equal(r.kind, 'group-closed');
  assert.equal(r.epoch, 2);
  assert.deepEqual(r.members, ['owner']);
  assert.equal(a.ring.currentEpoch, 2);
  assert.deepEqual(a.ring.members, ['owner']);
  assert.equal(a.ring.keys.size, 0);
  // Tombstone persisted: a fresh openGroup loads epoch2/[owner]/no keys.
  const reopened = openGroup({ MB_ROOM: room, MB_MEMBERS: 'a,b,owner' },
    { keysDir: keysDirs.a, self: 'a' });
  assert.equal(reopened.ring.currentEpoch, 2);
  assert.deepEqual(reopened.ring.members, ['owner']);
  assert.equal(reopened.ring.keys.size, 0);
  // ACK is group-encrypted under the OLD epoch: owner (retained
  // epoch1 key) verifies it as a group ack for the close envelope.
  assert.ok(r.ackText && r.ackId);
  const ackEnv = { from: 'a', id: r.ackId,
    ts: new Date().toISOString(), text: r.ackText };
  const ack = handleGroupEnvelope(owner, ackEnv);
  assert.equal(ack.kind, 'ack');
  assert.equal(ack.ack_id, closeEnv.id);
  assert.equal(groupControl(owner, ackEnv).kind, 'ack');
  assert.throws(() => handleGroupEnvelope(owner,
    envelope('a', preMsg.text)), /批准成员/);
  assert.throws(() => handleGroupEnvelope(owner,
    envelope('a', preReadText)), /批准|控制消息/);
  assert.equal(groupControl(owner, envelope('a', preReadText)), null);
  // Verified duplicate retry: duplicate flag, no ackText (key gone).
  const dup = handleGroupEnvelope(a, closeEnv);
  assert.equal(dup.kind, 'group-closed');
  assert.equal(dup.duplicate, true);
  assert.equal(dup.ackText, null);
  // Forged close (unsigned, from b) still throws, ring untouched.
  const room2 = 'mr-owner-close-forged';
  const b = openGroup({ MB_ROOM: room2 },
    { keysDir: keysDirs.b, self: 'b' });
  const a2 = openGroup({ MB_ROOM: room2, MB_MEMBERS: 'a,b,owner' },
    { keysDir: keysDirs.a, self: 'a' });
  const init2 = prepareGroupSend(b, 'seed', { rotate: 'init',
    members: 'a,b,owner',
    ownerAuth: ownerAuthFor(room2, 1, 'init', [], ['a', 'b', 'owner']) });
  handleGroupEnvelope(a2, envelope('b', init2.distributions[0]));
  const forged = prepareGroupSend(b, '', { rotate: 'leave',
    members: 'b,owner',
    ownerAuth: ownerAuthFor(room2, 2, 'leave', ['a', 'b', 'owner'],
      ['b', 'owner']) });
  assert.throws(() => handleGroupEnvelope(a2,
    envelope('b', forged.distributions[0])), /not a member of this epoch/);
  assert.equal(a2.ring.currentEpoch, 1);
  assert.deepEqual(a2.ring.members, ['a', 'b', 'owner']);
  assert.ok(a2.ring.keys.size > 0);
});

test('per-room dual identity: each room signs/verifies as its own identity', () => {
  // One seat, two identities: 'a' (new name) + 'd' (original name),
  // both private key sets in the seat's keys dir.
  for (const kind of ['x25519', 'ed25519'])
    fs.copyFileSync(path.join(keysDirs.d, 'd-' + kind + '-private.pem'),
      path.join(keysDirs.a, 'd-' + kind + '-private.pem'));
  const opened = openGroups(
    { MB_ROOMS: 'dual-new,dual-old',
      MB_ROOM_IDENTITIES: 'dual-new:a,dual-old:d' },
    { keysDir: keysDirs.a, self: 'a' });
  assert.deepEqual(opened.selfIdentities.sort(), ['a', 'd']);
  const newCtx = opened.groups.get('dual-new');
  const oldCtx = opened.groups.get('dual-old');
  assert.equal(newCtx.self, 'a');
  assert.equal(oldCtx.self, 'd');
  assert.notEqual(newCtx.selfEd, oldCtx.selfEd);
  // Peer b in both rooms (member sets differ per room identity).
  const bNew = openGroup({ MB_ROOM: 'dual-new', MB_MEMBERS: 'a,b' },
    { keysDir: keysDirs.b, self: 'b' });
  const bOld = openGroup({ MB_ROOM: 'dual-old', MB_MEMBERS: 'd,b' },
    { keysDir: keysDirs.b, self: 'b' });
  const pNew = prepareGroupSend(newCtx, 'new room hi',
    { rotate: 'init', members: 'a,b' });
  handleGroupEnvelope(bNew, envelope('a', pNew.distributions[0]));
  assert.equal(handleGroupEnvelope(bNew,
    envelope('a', pNew.text)).plain, 'new room hi');
  const pOld = prepareGroupSend(oldCtx, 'old room hi',
    { rotate: 'init', members: 'd,b' });
  handleGroupEnvelope(bOld, envelope('d', pOld.distributions[0]));
  const oldMsg = handleGroupEnvelope(bOld, envelope('d', pOld.text));
  assert.equal(oldMsg.plain, 'old room hi');
  assert.equal(oldMsg.from, 'd');
  // Cross-room: old-room envelope must not verify in new room,
  // and signing as the wrong identity for a room is refused.
  assert.throws(() => handleGroupEnvelope(bNew,
    envelope('d', pOld.text)));
  assert.throws(() => openGroups(
    { MB_ROOMS: 'dual-new', MB_ROOM_IDENTITIES: 'nope:d' },
    { keysDir: keysDirs.a, self: 'a' }), /未配置/);
  // Single-room caller (send.js/listen.js) resolves identity too.
  const single = openGroup(
    { MB_ROOM: 'dual-old', MB_ROOM_IDENTITIES: 'dual-old:d' },
    { keysDir: keysDirs.a, self: 'a' });
  assert.equal(single.self, 'd');
  // Backward compatible: no MB_ROOM_IDENTITIES -> MB_SELF everywhere.
  const legacy = openGroups({ MB_ROOMS: 'dual-new,dual-old' },
    { keysDir: keysDirs.a, self: 'a' });
  assert.equal(legacy.groups.get('dual-old').self, 'a');
  assert.deepEqual(legacy.selfIdentities, ['a']);
  // Self not in the room's member set (hearing dual-old as 'a'):
  // ack/read skip quietly (null), never throw into the handler.
  const alien = openGroup({ MB_ROOM: 'dual-old' },
    { keysDir: keysDirs.a, self: 'a' });
  const someMsg = { id: c.randomUUID() };
  assert.equal(groupAckText(alien, someMsg), null);
  assert.equal(groupReadText(alien, someMsg), null);
  assert.equal(groupControlText(alien, 'ack', someMsg), null);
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
