// Tests for read receipts (PROTOCOL §5.1): client/read.js wiring in
// outbox AckTracker, groupwire, owner-room. Run: node client/read-test.js
// No broker: envelopes passed in-process, throwaway keys only.
const assert = require('assert/strict');
const c = require('crypto'), fs = require('fs'), os = require('os'), path = require('path');
const { spawnSync } = require('child_process');
const {
  readReceiptsEnabled, readFor, parseReadInner, pairwiseReadText, ReadTracker,
  readLogLine,
} = require('./read');
const { AckTracker } = require('./outbox');
const {
  openGroup, prepareGroupSend, handleGroupEnvelope,
  groupAckText, groupAckId, groupReadText, groupReadId, groupControl,
} = require('./groupwire');
const { openOwnerRoom, ownerWatch, ownerSend } = require('./owner-room');
const { encryptText, loadKeys } = require('./crypto');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-read-'));
const NAMES = ['a', 'b', 'owner', 'd'];
const keysDirs = {}, pubs = {};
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
const envelope = (from, text) => {
  let id = c.randomUUID();
  try { id = JSON.parse(text.slice(text.indexOf('payload=') + 8)).mid || id; } catch (e) {}
  return { from, id, ts: new Date().toISOString(), text };
};

const tests = [];
const test = (name, fn) => tests.push([name, fn]);

test('config: enabled by default, MB_READ_RECEIPTS=0 disables', () => {
  assert.equal(readReceiptsEnabled({}), true);
  assert.equal(readReceiptsEnabled({ MB_READ_RECEIPTS: '1' }), true);
  assert.equal(readReceiptsEnabled({ MB_READ_RECEIPTS: '0' }), false);
  assert.deepEqual(
    readFor({ id: '11111111-1111-4111-8111-111111111111' }, 'b').type,
    'read');
  assert.equal(
    readFor('11111111-1111-4111-8111-111111111111', 'b').read_id,
    '11111111-1111-4111-8111-111111111111');
  assert.throws(() => readFor({}, 'b'), /original message id/);
  // send-read CLI refuses while disabled, before any broker contact.
  const r = spawnSync(process.execPath,
    [path.join(__dirname, 'send-read.js'), c.randomUUID()],
    { env: { ...process.env, MB_TOPIC: 'test-topic-123456', MB_READ_RECEIPTS: '0' }, encoding: 'utf8' });
  assert.equal(r.status, 4);
  assert.match(r.stdout, /disabled/);
});

test('pairwise: encrypted+signed receipt consumed, never resolves waiter', async () => {
  const keysA = loadKeys(keysDirs.a, 'a', 'b');
  const keysB = loadKeys(keysDirs.b, 'b', 'a');
  const msgId = c.randomUUID();
  const envId = c.randomUUID(), ts = new Date().toISOString();
  const text = pairwiseReadText({ keys: keysB, self: 'b', peer: 'a', readId: msgId, id: envId, ts });
  assert.ok(!text.includes(msgId), 'read_id is inside the ciphertext');
  const receipt = { from: 'b', id: envId, ts, text };
  const seen = [];
  const tracker = new AckTracker({
    keys: keysA, self: 'a', peer: 'b',
    onRead: (id, from) => seen.push([id, from]),
    onAck: () => { throw new Error('read receipt must not fire onAck'); },
  });
  assert.equal(tracker.handle(receipt), true);
  assert.deepEqual(seen, [[msgId, 'b']]);
  // Not an ACK: a waiter for msgId still times out, nothing early.
  assert.equal(await tracker.waitAck(msgId, 30), false);
  // Duplicate receipt: consumed again (sender-side dedup by member),
  // still no ACK semantics.
  assert.equal(tracker.handle(receipt), true);
  assert.equal(seen.length, 2);
});

test('pairwise: plaintext outer / stale / wrong-from receipts rejected', () => {
  const keysA = loadKeys(keysDirs.a, 'a', 'b');
  const keysB = loadKeys(keysDirs.b, 'b', 'a');
  const msgId = c.randomUUID();
  const seen = [];
  const tracker = new AckTracker({
    keys: keysA, self: 'a', peer: 'b', onRead: (id) => seen.push(id),
  });
  // Plaintext outer read (unauthenticated) does not count.
  assert.equal(tracker.handle({
    from: 'b', id: c.randomUUID(), ts: new Date().toISOString(),
    text: JSON.stringify({ from: 'b', type: 'read', read_id: msgId, ts: new Date().toISOString() }),
  }), false);
  // Stale inner ts: replay does not count.
  const staleTs = new Date(Date.now() - 60 * 60 * 1000).toISOString();
  const staleId = c.randomUUID();
  assert.equal(tracker.handle({
    from: 'b', id: staleId, ts: new Date().toISOString(),
    text: pairwiseReadText({ keys: keysB, self: 'b', peer: 'a', readId: msgId, id: staleId, ts: staleTs }),
  }), false);
  // Receipt signed by d but claiming to be b: signature/from mismatch.
  const keysD = loadKeys(keysDirs.d, 'd', 'a');
  const forgedId = c.randomUUID(), now = new Date().toISOString();
  assert.equal(tracker.handle({
    from: 'b', id: forgedId, ts: now,
    text: encryptText(JSON.stringify(readFor(msgId, 'b', now)),
      { ...keysD, peer: pubs.a }, 'b', 'a', { id: forgedId, ts: now }),
  }), false);
  assert.deepEqual(seen, []);
  // parseReadInner unit checks.
  assert.equal(parseReadInner({ type: 'read', from: 'b', read_id: msgId, ts: now }, { from: 'b' }), msgId);
  assert.equal(parseReadInner({ type: 'read', from: 'd', read_id: msgId, ts: now }, { from: 'b' }), null);
  assert.equal(parseReadInner({ type: 'ack', from: 'b', ack_id: 'x', ts: now }, { from: 'b' }), null);
});

test('group: read receipts + 已读人数 (distinct members, owner excluded by default)', () => {
  const a = openGroup({ MB_ROOM: 'rr1' }, { keysDir: keysDirs.a, self: 'a' });
  const b = openGroup({ MB_ROOM: 'rr1', MB_MEMBERS: 'a,b,owner' }, { keysDir: keysDirs.b, self: 'b' });
  const owner = openGroup({ MB_ROOM: 'rr1', MB_MEMBERS: 'a,b,owner' }, { keysDir: keysDirs.owner, self: 'owner' });
  const p = prepareGroupSend(a, 'hello room', { rotate: 'init', members: 'a,b,owner' });
  handleGroupEnvelope(b, envelope('a', p.distributions[0]));
  handleGroupEnvelope(owner, envelope('a', p.distributions[0]));
  const msg = envelope('a', p.text);
  assert.equal(handleGroupEnvelope(b, msg).plain, 'hello room');

  const bRead = envelope('b', groupReadText(b, msg));
  const ownerRead = envelope('owner', groupReadText(owner, msg));
  // Recognised as read, not as ACK.
  assert.equal(groupReadId(a, bRead), msg.id);
  assert.equal(groupAckId(a, bRead), null);
  assert.deepEqual(groupControl(a, bRead), { kind: 'read', id: msg.id, from: 'b', room: 'rr1' });
  assert.deepEqual(handleGroupEnvelope(a, bRead), { kind: 'read', from: 'b', read_id: msg.id });
  // ACK still recognised as ACK.
  const bAck = envelope('b', groupAckText(b, msg));
  assert.deepEqual(groupControl(a, bAck), { kind: 'ack', id: msg.id, from: 'b', room: 'rr1' });

  // Default count: owner excluded from required.
  const tracker = new ReadTracker(['a', 'b', 'owner'], { self: 'a' });
  let s = tracker.record('b', msg.id);
  assert.deepEqual([s.readCount, s.total, s.complete], [1, 1, true]);
  s = tracker.record('b', msg.id); // duplicate: no double count
  assert.equal(s.readCount, 1);
  s = tracker.record('owner', msg.id); // excluded: not counted
  assert.equal(s.readCount, 1);
  // includeOwner: owner counts toward 已读人数.
  const tracker2 = new ReadTracker(['a', 'b', 'owner'], { self: 'a', includeOwner: true });
  tracker2.record('b', msg.id);
  s = tracker2.status(msg.id);
  assert.deepEqual([s.readCount, s.total, s.pending, s.complete], [1, 2, ['owner'], false]);
  const ctl = groupControl(a, ownerRead);
  s = tracker2.record(ctl.from, ctl.id);
  assert.deepEqual([s.readCount, s.complete], [2, true]);
  // Self / unknown message ids do not leak into counts.
  assert.equal(tracker2.record('a', msg.id).readCount, 2);
  assert.equal(tracker2.count(c.randomUUID()), 0);

  // AckTracker extraControl: read consumed via onRead, waiter untouched.
  const seen = [];
  const at = new AckTracker({
    keys: { selfX: a.selfX, selfEd: a.selfEd, peer: {} }, self: 'a', peer: 'b',
    extraControl: (d) => groupControl(a, d),
    onRead: (id, from) => seen.push([id, from]),
  });
  assert.equal(at.handle(bRead), true);
  assert.deepEqual(seen, [[msg.id, 'b']]);
  assert.equal(at.handle(bAck), true);
});

test('group: stale/invalid read control dropped, not delivered as msg', () => {
  const a = openGroup({ MB_ROOM: 'rr1' }, { keysDir: keysDirs.a, self: 'a' });
  const b = openGroup({ MB_ROOM: 'rr1', MB_MEMBERS: 'a,b,owner' }, { keysDir: keysDirs.b, self: 'b' });
  // Craft a group-encrypted read with a stale inner ts via group.js.
  const { encryptGroupMessage } = require('./group');
  const envId = c.randomUUID();
  const stale = JSON.stringify({
    from: 'b', type: 'read', read_id: c.randomUUID(),
    ts: new Date(Date.now() - 60 * 60 * 1000).toISOString(),
  });
  const text = encryptGroupMessage(b.ring, stale,
    { from: 'b', selfEd: b.selfEd, id: envId, ts: new Date().toISOString() });
  const env = { from: 'b', id: envId, ts: new Date().toISOString(), text };
  assert.equal(groupControl(a, env), null);
  assert.throws(() => handleGroupEnvelope(a, env), /控制消息/);
});

test('owner: watch silent by default, MB_OWNER_READ=1 receipts, global off wins', () => {
  const a = openGroup({ MB_ROOM: 'rr2' }, { keysDir: keysDirs.a, self: 'a' });
  const p = prepareGroupSend(a, 'hi owner', { rotate: 'init', members: 'a,b,owner' });
  const dist = envelope('a', p.distributions[0]);
  const msg = envelope('a', p.text);

  const quiet = openOwnerRoom({ MB_ROOM: 'rr2', MB_MEMBERS: 'a,b,owner' },
    { keysDir: keysDirs.owner });
  assert.equal(quiet.ownerRead, false);
  let r = ownerWatch(quiet, dist);
  assert.equal(r.readText, null);
  r = ownerWatch(quiet, msg);
  assert.equal(r.plain, 'hi owner');
  assert.equal(r.ackText, null);
  assert.equal(r.readText, null, 'owner watch sends no read receipt by default');

  const loud = openOwnerRoom(
    { MB_ROOM: 'rr2', MB_MEMBERS: 'a,b,owner', MB_OWNER_READ: '1' },
    { keysDir: keysDirs.owner });
  assert.equal(loud.ownerRead, true);
  r = ownerWatch(loud, msg);
  assert.ok(r.readText);
  assert.equal(r.ackText, null, 'read receipt is not an ACK');
  assert.deepEqual(groupControl(a, envelope('owner', r.readText)),
    { kind: 'read', id: msg.id, from: 'owner', room: 'rr2' });
  // Inbound read receipt: owner never ACKs/reads it back.
  const b = openGroup({ MB_ROOM: 'rr2', MB_MEMBERS: 'a,b,owner' },
    { keysDir: keysDirs.b, self: 'b' });
  handleGroupEnvelope(b, dist);
  r = ownerWatch(loud, envelope('b', groupReadText(b, msg)));
  assert.equal(r.kind, 'read');
  assert.equal(r.ackText, null);
  assert.equal(r.readText, null);

  const off = openOwnerRoom(
    { MB_ROOM: 'rr2', MB_MEMBERS: 'a,b,owner', MB_OWNER_READ: '1', MB_READ_RECEIPTS: '0' },
    { keysDir: keysDirs.owner });
  assert.equal(off.ownerRead, false, 'MB_READ_RECEIPTS=0 overrides MB_OWNER_READ');
  assert.equal(ownerWatch(off, msg).readText, null);

  // ownerSend carries a read tracker for the room.
  const sent = ownerSend(loud, 'instruction');
  assert.ok(sent.readTracker);
  assert.deepEqual(sent.readTracker.status(sent.id).pending, ['a', 'b']);
});

test('read_id UUID only: forged id/from never reach the log', () => {
  const id = c.randomUUID(), ts = new Date().toISOString();
  assert.equal(parseReadInner(
    { from: 'b', type: 'read', read_id: id, ts }, { from: 'b' }), id);
  for (const bad of ['x\n[已读] forged-marker', 'forged-marker', '', 42])
    assert.equal(parseReadInner(
      { from: 'b', type: 'read', read_id: bad, ts }, { from: 'b' }), null);
  assert.equal(readLogLine('b', 'x\nforged-marker', { approved: ['b'] }), null);
  const line = readLogLine('evil\nforged-marker', id,
    { approved: ['b'], count: [1, 2] });
  assert.ok(!line.includes('forged-marker'), line);
  assert.ok(line.includes('unknown 已读 ' + id), line);
  assert.ok(line.includes('群已读人数 1/2'), line);
  assert.equal(readLogLine('b', id, { approved: ['b'] }),
    '[已读] b 已读 ' + id);
  // Guard: all three log sites go through readLogLine.
  for (const f of ['daemon.js', 'listen.js', 'send.js']) {
    const src = fs.readFileSync(path.join(__dirname, f), 'utf8');
    assert.ok(src.includes('readLogLine('), f);
    assert.ok(!/\[已读\][^\n]*readId/.test(src), f);
  }
});

test('ReadTracker bounded at 1024, oldest evicted back to unread', () => {
  const t = new ReadTracker(['a', 'b', 'owner'], { self: 'a' });
  const first = c.randomUUID();
  t.record('b', first);
  assert.equal(t.count(first), 1);
  for (let i = 0; i < 1024; i++) t.record('b', c.randomUUID());
  assert.equal(t.byId.size, 1024);
  assert.equal(t.count(first), 0, 'evicted status reads unread');
  const id = c.randomUUID();
  t.record('b', id); t.record('b', id);
  assert.equal(t.count(id), 1, 'normal counting unchanged');
});

test('ReadTracker setMembers: required follows roster, byId preserved', () => {
  const t = new ReadTracker(['a', 'b', 'owner'], { self: 'a' });
  const id = c.randomUUID();
  t.record('b', id);
  assert.equal(t.count(id), 1);
  // b leaves, d joins: b's old read no longer counts toward
  // required, d is now pending, byId itself is not wiped.
  t.setMembers(['a', 'd', 'owner']);
  assert.deepEqual(t.required, ['d']);
  assert.equal(t.count(id), 0);
  assert.equal(t.status(id).complete, false);
  t.record('d', id);
  assert.equal(t.status(id).complete, true);
  // b rejoins: the preserved byId read counts again.
  t.setMembers(['a', 'b', 'd', 'owner']);
  assert.equal(t.count(id), 2);
  assert.equal(t.status(id).complete, true);
});

test('G12: envelope/read/checkBinding direct-call guards', () => {
  const { validateEnvelope, ackTsFresh } = require('./envelope');
  const { checkBinding } = require('./crypto');
  const now = Date.now();
  const old = new Date(now - 3600000).toISOString();
  const env = { from: 'alice', id: c.randomUUID(), text: 'x', ts: old };
  // Old envelope/ACK still rejected under NaN params.
  assert.match(validateEnvelope(env, { peers: ['alice'], now: NaN, maxAgeMs: NaN }), /重放/);
  assert.match(validateEnvelope(env, { peers: ['alice'], maxAgeMs: Infinity }), /重放/);
  assert.equal(ackTsFresh(old, { now: NaN, maxAgeMs: NaN }), false);
  // maxAgeMs=0 still disables; fresh passes; opts null safe.
  assert.equal(validateEnvelope(env, { peers: ['alice'], maxAgeMs: 0 }), null);
  assert.equal(ackTsFresh(old, { maxAgeMs: 0 }), true);
  assert.match(validateEnvelope(env, null), /peers/);
  // Sender gate fails closed: a missing/empty approved list
  // rejects every sender (no silent unrestricted); only an
  // explicit anySender opt-out (downstream check decides) or a
  // non-empty list containing the sender passes.
  const fresh = { ...env, ts: new Date(now).toISOString() };
  assert.match(validateEnvelope(fresh, { peers: 'alice' }), /peers/);
  assert.match(validateEnvelope(fresh, { peers: [] }), /peers/);
  assert.match(validateEnvelope(fresh, { peers: null }), /peers/);
  assert.match(validateEnvelope(fresh, {}), /peers/);
  assert.equal(validateEnvelope(fresh, { peers: ['alice'] }), null);
  assert.match(validateEnvelope(fresh, { peers: ['bob'] }), /from/);
  assert.equal(validateEnvelope(fresh, { anySender: true }), null);
  // Stale window never bypasses the sender gate, and an approved
  // sender does not bypass the replay window.
  assert.match(validateEnvelope(env, { peers: [] }), /peers/);
  assert.match(validateEnvelope(env, { anySender: true }), /重放/);
  // parseReadInner: opts non-object, stale under NaN maxAgeMs.
  const rid = c.randomUUID();
  assert.equal(parseReadInner(
    { type: 'read', from: 'b', read_id: rid, ts: old },
    { from: 'b', maxAgeMs: NaN }), null);
  // G43 tightening: present non-object opts -> null, not {}.
  assert.equal(parseReadInner(
    { type: 'read', from: 'b', read_id: rid,
      ts: new Date(now).toISOString() }, 'nope'), null);
  // ReadTracker normalization (G43: present non-array throws).
  assert.throws(() => new ReadTracker('abc'), TypeError);
  assert.deepEqual(new ReadTracker(['a', 'b', 'b', 42, '', null],
    { self: 'a' }).required, ['b']);
  assert.equal(new ReadTracker(
    Array.from({ length: 300 }, (_, i) => 'm' + i)).required.length, 256);
  assert.deepEqual(new ReadTracker(['a', 'owner'],
    { self: 'a', includeOwner: 'yes' }).required, []);
  assert.deepEqual(new ReadTracker(['a', 'owner'],
    { self: 'a', ownerRead: true }).required, ['owner']);
  const t = new ReadTracker(['a', 'b'], { self: 'a' });
  assert.throws(() => t.setMembers('abc'), TypeError);
  assert.deepEqual(t.required, ['b']); // zero mutation (G43)
  t.setMembers(['a', 'b']); assert.deepEqual(t.required, ['b']);
  t.record('b', 'not-a-uuid'); assert.equal(t.byId.size, 0);
  t.record('b', rid); assert.equal(t.count(rid), 1);
  // checkBinding throwing contract.
  const payload = { mid: 'x', mts: old };
  assert.throws(() => checkBinding(payload, { maxAgeMs: NaN }), /invalid/);
  assert.throws(() => checkBinding(payload, { maxAgeMs: -1 }), /invalid/);
  assert.doesNotThrow(() => checkBinding(payload, { maxAgeMs: 0 }));
  assert.doesNotThrow(() => checkBinding(payload, {}));
  assert.throws(() => checkBinding(payload,
    { maxAgeMs: 60000, now: NaN }), /replay window/);
});

test('G31 guards: pairwiseReadText/readFor TypeError, env/tracker/envelope defaults', () => {
  for (const bad of [null, 42, 'x', []])
    assert.throws(() => pairwiseReadText(bad),
      e => e instanceof TypeError && /options object/.test(e.message));
  assert.throws(() => readFor({}, 'b'), TypeError);
  assert.throws(() => readFor(
    '11111111-1111-4111-8111-111111111111', null), TypeError);
  assert.throws(() => readFor(
    '11111111-1111-4111-8111-111111111111', ''), TypeError);
  assert.equal(readReceiptsEnabled(null), true);
  assert.equal(readReceiptsEnabled(42), true);
  assert.throws(() => new ReadTracker(null, null), TypeError);
  const t = new ReadTracker(undefined, undefined);
  assert.equal(t.status('x').total, 0);
  assert.equal(t.record('b', 'not-a-uuid').readCount, 0);
  const { ackTsFresh, validateEnvelope } = require('./envelope');
  assert.equal(ackTsFresh(null, null), false);
  assert.equal(ackTsFresh(new Date().toISOString(), null), true);
  assert.ok(validateEnvelope(null, null));
  assert.ok(validateEnvelope({ from: 'a' }, 42));
});


test('G43 parseReadInner snapshot: unreadable null, from/opts present strict', () => {
  const rid = c.randomUUID(), now = new Date().toISOString();
  const good = { type: 'read', from: 'b', read_id: rid, ts: now };
  assert.equal(parseReadInner(good, { from: 'b' }), rid);
  assert.equal(parseReadInner(good, undefined), rid);
  assert.equal(parseReadInner(good, {}), rid); // from absent: unbound
  assert.equal(parseReadInner({ ...good, from: 'd' }, {}), rid);
  // Present from must be a non-empty string.
  for (const bad of ['', null, 42, {}, []])
    assert.equal(parseReadInner(good, { from: bad }), null);
  // Present non-object/array opts never degrades to {}.
  for (const bad of [null, 'nope', 42, [], true])
    assert.equal(parseReadInner(good, bad), null);
  for (const bad of [null, 'x', 42, [], { ...good, type: 'ack' }])
    assert.equal(parseReadInner(bad, { from: 'b' }), null);
  const revokedI = Proxy.revocable({ ...good }, {}); revokedI.revoke();
  const revokedO = Proxy.revocable({ from: 'b' }, {}); revokedO.revoke();
  assert.equal(parseReadInner(revokedI.proxy, { from: 'b' }), null);
  assert.equal(parseReadInner(good, revokedO.proxy), null);
  // Throwing getters return null, original error never escapes.
  for (const f of ['type', 'from', 'read_id', 'ts']) {
    const inner = { ...good };
    Object.defineProperty(inner, f, {
      get() { throw new Error('pasted-secret'); },
    });
    assert.equal(parseReadInner(inner, { from: 'b' }), null, f);
  }
  for (const f of ['from', 'now', 'maxAgeMs']) {
    const opts = { from: 'b' };
    Object.defineProperty(opts, f, {
      get() { throw new Error('pasted-secret'); },
    });
    assert.equal(parseReadInner(good, opts), null, f);
  }
  // Single snapshot: each inner/opts field read exactly once,
  // the first (flipping) read_id is the one judged/returned.
  const reads = {};
  const counted = (obj, vals) => {
    for (const [f, v] of Object.entries(vals))
      Object.defineProperty(obj, f, {
        get() { reads[f] = (reads[f] || 0) + 1; return v; },
      });
    return obj;
  };
  const inner = counted({}, { type: 'read', from: 'b', ts: now });
  Object.defineProperty(inner, 'read_id', {
    get() {
      reads.read_id = (reads.read_id || 0) + 1;
      return reads.read_id === 1 ? rid : c.randomUUID();
    },
  });
  const opts = counted({}, { from: 'b', now: Date.now(),
    maxAgeMs: 600000 });
  assert.equal(parseReadInner(inner, opts), rid);
  assert.deepEqual(reads, { type: 1, from: 2, ts: 1, read_id: 1,
    now: 1, maxAgeMs: 1 });
});

test('G43 readLogLine approved Set copy, from string, count pair strict', () => {
  const id = c.randomUUID();
  const hijack = ['b'];
  hijack.includes = () => true;
  hijack[Symbol.iterator] = function* () { yield 'mallory'; };
  assert.equal(readLogLine('mallory', id, { approved: hijack }),
    '[已读] unknown 已读 ' + id);
  hijack.includes = () => false;
  assert.equal(readLogLine('b', id, { approved: hijack }),
    '[已读] b 已读 ' + id);
  // Unreadable approved fails closed to unknown; from must be
  // a non-empty string (non-string members never print).
  const revoked = Proxy.revocable(['b'], {}); revoked.revoke();
  const throwing = ['b'];
  Object.defineProperty(throwing, '0', {
    get() { throw new Error('pasted-secret'); },
  });
  for (const bad of [revoked.proxy, throwing, 'b', null, 42])
    assert.equal(readLogLine('b', id, { approved: bad }),
      '[已读] unknown 已读 ' + id);
  assert.equal(readLogLine(42, id, { approved: [42, 'b'] }),
    '[已读] unknown 已读 ' + id);
  assert.equal(readLogLine('', id, { approved: ['', 'b'] }),
    '[已读] unknown 已读 ' + id);
  const secret = { toString() { return 'pasted-secret'; } };
  const line = readLogLine(secret, id, { approved: ['b'] });
  assert.equal(line, '[已读] unknown 已读 ' + id);
  // Present count must be exactly [non-neg int, non-neg int]
  // or the suffix is omitted; absent count omits too.
  assert.equal(readLogLine('b', id, { approved: ['b'], count: [0, 0] }),
    '[已读] b 已读 ' + id + '，群已读人数 0/0');
  const revokedC = Proxy.revocable([1, 2], {}); revokedC.revoke();
  const throwingC = [1, 2];
  Object.defineProperty(throwingC, '0', {
    get() { throw new Error('pasted-secret'); },
  });
  for (const bad of ['1/2', [1], [1, 2, 3], [-1, 2], [1.5, 2],
      ['1', 2], [null, 2], [1, NaN], 42, null, revokedC.proxy,
      throwingC])
    assert.equal(readLogLine('b', id, { approved: ['b'], count: bad }),
      '[已读] b 已读 ' + id);
  // Present non-object opts -> null; unreadable fields fail
  // closed per-field (unknown / omitted), never bare-throw.
  for (const bad of [null, [], 'x', 42])
    assert.equal(readLogLine('b', id, bad), null);
  assert.equal(readLogLine('b', id, undefined),
    '[已读] unknown 已读 ' + id);
  const boomA = { get approved() { throw new Error('pasted-secret'); } };
  assert.equal(readLogLine('b', id, boomA),
    '[已读] unknown 已读 ' + id);
  const boomC = { approved: ['b'],
    get count() { throw new Error('pasted-secret'); } };
  assert.equal(readLogLine('b', id, boomC), '[已读] b 已读 ' + id);
});

test('G43 read id/ts present strict TypeError, absent defaults', () => {
  const ts = new Date().toISOString();
  assert.deepEqual(readFor('11111111-1111-4111-8111-111111111111', 'b', ts),
    { from: 'b', type: 'read',
    read_id: '11111111-1111-4111-8111-111111111111', ts });
  assert.ok(Number.isFinite(Date.parse(readFor('11111111-1111-4111-8111-111111111111', 'b').ts)));
  assert.ok(Number.isFinite(Date.parse(readFor('11111111-1111-4111-8111-111111111111', 'b', undefined).ts)));
  const revoked = Proxy.revocable({ id: 'x' }, {}); revoked.revoke();
  for (const bad of ['', null, 42, {}, [], { id: '' }, { id: null },
      { id: 42 }, revoked.proxy,
      { get id() { throw new Error('pasted-secret'); } }])
    assert.throws(() => readFor(bad, 'b', ts),
      e => e instanceof TypeError &&
        !e.message.includes('pasted-secret'));
  for (const bad of ['', null, 0, 42, 'junk', {}, new Date()])
    assert.throws(() => readFor('11111111-1111-4111-8111-111111111111', 'b', bad),
      e => e instanceof TypeError && /valid ts/.test(e.message));
  // pairwiseReadText: present id/ts strict, absent defaults,
  // opts snapshot unreadable is a fixed TypeError.
  const keysB = loadKeys(keysDirs.b, 'b', 'a');
  const base = { keys: keysB, self: 'b', peer: 'a',
    readId: c.randomUUID() };
  assert.equal(typeof pairwiseReadText(base), 'string');
  assert.equal(typeof pairwiseReadText(
    { ...base, id: c.randomUUID(), ts }), 'string');
  for (const bad of ['', null, 42, {}])
    assert.throws(() => pairwiseReadText({ ...base, id: bad }),
      TypeError);
  for (const bad of ['', null, 42, 'junk'])
    assert.throws(() => pairwiseReadText({ ...base, ts: bad }),
      e => e instanceof TypeError && /valid ts/.test(e.message));
  for (const bad of ['', null, 42])
    assert.throws(() => pairwiseReadText({ ...base, readId: bad }),
      TypeError);
  const revokedO = Proxy.revocable({ ...base }, {}); revokedO.revoke();
  assert.throws(() => pairwiseReadText(revokedO.proxy), TypeError);
  const boom = { ...base,
    get ts() { throw new Error('pasted-secret'); } };
  assert.throws(() => pairwiseReadText(boom),
    e => e instanceof TypeError &&
      !e.message.includes('pasted-secret'));
});

test('G43 ReadTracker self/owner/members present strict, setMembers zero-mutation', () => {
  for (const bad of [null, 'abc', 42, {}, new Set(['b']), true])
    assert.throws(() => new ReadTracker(bad, { self: 'a' }),
      e => e instanceof TypeError && /members/.test(e.message));
  const revoked = Proxy.revocable(['a', 'b'], {}); revoked.revoke();
  assert.throws(() => new ReadTracker(revoked.proxy), TypeError);
  const throwing = ['a', 'b'];
  Object.defineProperty(throwing, '1', {
    get() { throw new Error('pasted-secret'); },
  });
  assert.throws(() => new ReadTracker(throwing),
    e => e instanceof TypeError &&
      !e.message.includes('pasted-secret'));
  for (const bad of [null, [], 'x', 42])
    assert.throws(() => new ReadTracker(['a', 'b'], bad), TypeError);
  for (const bad of ['', null, 42, {}]) {
    assert.throws(() => new ReadTracker(['a', 'b'], { self: bad }),
      e => e instanceof TypeError && /self/.test(e.message));
    assert.throws(() => new ReadTracker(['a', 'b'],
      { self: 'a', owner: bad }),
      e => e instanceof TypeError && /owner/.test(e.message));
  }
  // Absent members/opts/self/owner keep documented defaults;
  // an empty required from a legit empty roster is complete.
  assert.deepEqual(new ReadTracker().required, []);
  assert.equal(new ReadTracker().status('x').complete, true);
  assert.deepEqual(new ReadTracker(['b', 'owner']).required, ['b']);
  assert.deepEqual(new ReadTracker(['a', 'b'],
    { self: undefined, owner: undefined }).required, ['a', 'b']);
  // Members snapshot copy: element read once, later alias
  // mutation cannot change required.
  let reads = 0;
  const members = ['a', null];
  Object.defineProperty(members, '1', {
    get() { reads++; return 'b'; },
  });
  const t = new ReadTracker(members, { self: 'a' });
  members[0] = 'mallory';
  assert.equal(reads, 1);
  assert.deepEqual(t.required, ['b']);
  // setMembers illegal present value: TypeError, required and
  // byId untouched; absent defaults to the empty roster.
  const rid = c.randomUUID();
  t.record('b', rid);
  for (const bad of [null, 'abc', 42, revoked.proxy, throwing]) {
    assert.throws(() => t.setMembers(bad), TypeError);
    assert.deepEqual(t.required, ['b']);
    assert.equal(t.count(rid), 1);
  }
  t.setMembers(undefined);
  assert.deepEqual(t.required, []);
  assert.equal(t.byId.size, 1);
});

test('G53④ read_id lowercase at readFor/parse/tracker, non-UUID fixed', () => {
  const upper = 'AAAAAAAA-1111-4111-8111-111111111111';
  const lower = upper.toLowerCase();
  const ts = new Date().toISOString();
  assert.equal(readFor(upper, 'b', ts).read_id, lower);
  assert.equal(readFor({ id: upper }, 'b', ts).read_id, lower);
  for (const bad of ['msg-1', 'SECRET-ID', '', 42, null, [upper],
      { id: 'msg-1' }])
    assert.throws(() => readFor(bad, 'b', ts),
      e => e instanceof TypeError &&
        e.message === 'read receipt needs the original message id' &&
        !e.message.includes('SECRET'));
  assert.equal(parseReadInner(
    { type: 'read', from: 'b', read_id: upper, ts }, { from: 'b' }),
    lower);
  const t = new ReadTracker(['a', 'b', 'owner'], { self: 'a' });
  const s = t.record('b', upper);
  assert.equal(s.read_id, lower);
  assert.equal(s.readCount, 1);
  assert.deepEqual([...t.byId.keys()], [lower]);
  assert.equal(t.count(lower), 1);
  assert.equal(t.count(upper), 1);
  assert.equal(t.status(upper).read_id, lower);
  // Same member, other case: still one distinct reader.
  assert.equal(t.record('b', lower).readCount, 1);
  assert.equal(readLogLine('b', upper, { approved: ['b'] }),
    '[已读] b 已读 ' + lower);
});

(async () => {
  let failed = 0;
  for (const [name, fn] of tests) {
    try { await fn(); console.log('ok - ' + name); }
    catch (e) { failed++; console.error('FAIL - ' + name + '\n  ' + (e.stack || e)); }
  }
  if (failed) { console.error(failed + ' read-receipt test(s) failed'); process.exit(1); }
  console.log('all read-receipt tests passed (' + tests.length + ')');
})();
