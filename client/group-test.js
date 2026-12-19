// Group-key rotation tests with throwaway keys: node client/group-test.js
const assert = require('assert/strict');
const c = require('crypto'), fs = require('fs'), os = require('os'), path = require('path');
const {
  GroupKeyRing, rotateGroupKey, applyGroupKey,
  encryptGroupMessage, decryptGroupMessage,
} = require('./group');

const members = {}; // name -> {xPub, edPub, xPriv, edPriv}
function agent(name) {
  const x = c.generateKeyPairSync('x25519'), ed = c.generateKeyPairSync('ed25519');
  members[name] = {
    xPub: x.publicKey.export({ type: 'spki', format: 'pem' }),
    edPub: ed.publicKey.export({ type: 'spki', format: 'pem' }),
    xPriv: x.privateKey.export({ type: 'pkcs8', format: 'pem' }),
    edPriv: ed.privateKey.export({ type: 'pkcs8', format: 'pem' }),
  };
}
['a', 'b', 'owner', 'd'].forEach(agent); // d joins later / leaves
const xPubs = (...names) => Object.fromEntries(names.map((n) => [n, members[n].xPub]));
const apply = (ring, wire, self, sender = 'a') => applyGroupKey(ring, wire, {
  selfName: self, selfX: members[self].xPriv,
  senderEd: members[sender].edPub, expectFrom: sender,
});
const send = (ring, text, from = 'a') =>
  encryptGroupMessage(ring, text, { from, selfEd: members[from].edPriv });
const recv = (ring, wire, sender = 'a') =>
  decryptGroupMessage(ring, wire, { senderEd: members[sender].edPub, expectFrom: sender });

const tests = [];
const test = (name, fn) => tests.push([name, fn]);

test('init + distribute: all members decrypt room messages, owner included', () => {
  const ra = new GroupKeyRing('room1'), rb = new GroupKeyRing('room1'), ro = new GroupKeyRing('room1');
  const dist = rotateGroupKey(ra, {
    from: 'a', selfEd: members.a.edPriv,
    members: xPubs('a', 'b', 'owner'), reason: 'init',
  });
  assert.equal(ra.currentEpoch, 1);
  assert.deepEqual(apply(rb, dist, 'b').members, ['a', 'b', 'owner']);
  apply(ro, dist, 'owner');
  const wire = send(ra, 'hello room');
  assert.ok(!wire.includes('hello room'));
  assert.equal(recv(rb, wire), 'hello room');
  assert.equal(recv(ro, wire), 'hello room');
  // b can post too; a verifies b's signature.
  assert.equal(recv(ra, send(rb, 'hi from b', 'b'), 'b'), 'hi from b');
});

test('join rotation: joiner reads new epoch, cannot read pre-join traffic', () => {
  const ra = new GroupKeyRing('room1'), rb = new GroupKeyRing('room1'), rd = new GroupKeyRing('room1');
  apply(rb, rotateGroupKey(ra, { from: 'a', selfEd: members.a.edPriv, members: xPubs('a', 'b'), reason: 'init' }), 'b');
  const beforeJoin = send(ra, 'before d joined');
  const dist2 = rotateGroupKey(ra, {
    from: 'a', selfEd: members.a.edPriv, members: xPubs('a', 'b', 'd'), reason: 'join',
  });
  assert.equal(ra.currentEpoch, 2);
  apply(rb, dist2, 'b'); apply(rd, dist2, 'd');
  assert.equal(recv(rd, send(ra, 'welcome d')), 'welcome d');
  assert.throws(() => recv(rd, beforeJoin), /unknown group epoch 1/);
  // Existing members still decrypt the in-flight old-epoch message (transition).
  assert.equal(recv(rb, beforeJoin), 'before d joined');
});

test('leave rotation: leaver cannot read post-leave traffic or apply distribution', () => {
  const ra = new GroupKeyRing('room1'), rb = new GroupKeyRing('room1'), rd = new GroupKeyRing('room1');
  const d1 = rotateGroupKey(ra, { from: 'a', selfEd: members.a.edPriv, members: xPubs('a', 'b', 'd'), reason: 'init' });
  apply(rb, d1, 'b'); apply(rd, d1, 'd');
  const dist2 = rotateGroupKey(ra, {
    from: 'a', selfEd: members.a.edPriv, members: xPubs('a', 'b'), reason: 'leave',
  });
  apply(rb, dist2, 'b');
  assert.throws(() => apply(rd, dist2, 'd'), /not a member of this epoch/);
  assert.throws(() => recv(rd, send(ra, 'after d left')), /unknown group epoch 2/);
  assert.equal(recv(rb, send(ra, 'still here')), 'still here');
});

test('transition window: old epochs decrypt until pruned, then fail explicitly', () => {
  const ra = new GroupKeyRing('room1', { keepEpochs: 2 });
  const rb = new GroupKeyRing('room1', { keepEpochs: 2 });
  const wires = [];
  for (let i = 0; i < 3; i++) {
    const dist = rotateGroupKey(ra, {
      from: 'a', selfEd: members.a.edPriv, members: xPubs('a', 'b'),
      reason: i === 0 ? 'init' : 'periodic',
    });
    apply(rb, dist, 'b');
    wires.push(send(ra, 'epoch ' + (i + 1)));
  }
  assert.equal(rb.currentEpoch, 3);
  assert.equal(recv(rb, wires[2]), 'epoch 3');
  assert.equal(recv(rb, wires[1]), 'epoch 2', 'previous epoch kept for transition');
  assert.throws(() => recv(rb, wires[0]), /unknown group epoch 1/, 'pruned epoch no longer decrypts');
});

test('missed rotation resync: jump straight to newest epoch; stale replay rejected', () => {
  const ra = new GroupKeyRing('room1'), rb = new GroupKeyRing('room1');
  const d1 = rotateGroupKey(ra, { from: 'a', selfEd: members.a.edPriv, members: xPubs('a', 'b'), reason: 'init' });
  apply(rb, d1, 'b');
  rotateGroupKey(ra, { from: 'a', selfEd: members.a.edPriv, members: xPubs('a', 'b'), reason: 'periodic' });
  const missedMsg = send(ra, 'epoch 2, b never got the key');
  const d3 = rotateGroupKey(ra, { from: 'a', selfEd: members.a.edPriv, members: xPubs('a', 'b'), reason: 'periodic' });
  assert.equal(apply(rb, d3, 'b').epoch, 3, 'skipping epoch 2 is fine');
  assert.equal(recv(rb, send(ra, 'epoch 3')), 'epoch 3');
  assert.throws(() => recv(rb, missedMsg), /unknown group epoch 2/);
  assert.throws(() => apply(rb, d1, 'b'), /stale group-key epoch 1/, 'replayed distribution cannot roll back');
  assert.throws(() => apply(rb, d3, 'b'), /stale group-key epoch 3/, 'duplicate distribution rejected');
});

test('periodic policy: age and message-count triggers', () => {
  const t0 = Date.parse('2026-01-01T00:00:00Z');
  const ra = new GroupKeyRing('room1');
  assert.equal(ra.needsRotation({ now: t0 }), true, 'no key yet');
  rotateGroupKey(ra, { from: 'a', selfEd: members.a.edPriv, members: xPubs('a', 'b'), reason: 'init', now: t0 });
  assert.equal(ra.needsRotation({ now: t0 + 1000 }), false);
  assert.equal(ra.needsRotation({ now: t0 + 8 * 24 * 3600 * 1000 }), true, 'older than a week');
  assert.equal(ra.needsRotation({ now: t0, maxAgeMs: 0, maxMessages: 2 }), false);
  send(ra, 'one'); send(ra, 'two');
  assert.equal(ra.needsRotation({ now: t0, maxAgeMs: 0, maxMessages: 2 }), true, 'message budget spent');
  rotateGroupKey(ra, { from: 'a', selfEd: members.a.edPriv, members: xPubs('a', 'b'), reason: 'periodic', now: t0 });
  assert.equal(ra.messagesSinceRotation, 0, 'rotation resets counters');
  assert.equal(ra.needsRotation({ now: t0 }), false);
});

test('tampering and wrong signer are rejected (distribution and message)', () => {
  const ra = new GroupKeyRing('room1'), rb = new GroupKeyRing('room1');
  const dist = rotateGroupKey(ra, { from: 'a', selfEd: members.a.edPriv, members: xPubs('a', 'b'), reason: 'init' });
  const tampered = JSON.parse(dist.slice('payload='.length));
  tampered.members = ['a', 'b', 'd']; // try to smuggle d in
  assert.throws(() => apply(rb, 'payload=' + JSON.stringify(tampered), 'b'), /signature verify failed/);
  assert.throws(() => applyGroupKey(rb, dist, {
    selfName: 'b', selfX: members.b.xPriv, senderEd: members.d.edPub,
  }), /signature verify failed/, 'distribution from unapproved signer rejected');
  apply(rb, dist, 'b');
  const wire = JSON.parse(send(ra, 'sealed').slice('payload='.length));
  wire.epoch = 99; // AAD + signature both bind the epoch
  assert.throws(() => recv(rb, 'payload=' + JSON.stringify(wire)), /signature verify failed/);
  assert.throws(() => recv(rb, 'plaintext'), /plaintext rejected/);
  assert.throws(() => recv(rb, dist), /unexpected payload kind/);
});

test('validation: rotator must be a member, bad reason/room/name rejected', () => {
  const ra = new GroupKeyRing('room1');
  assert.throws(() => rotateGroupKey(ra, {
    from: 'a', selfEd: members.a.edPriv, members: xPubs('b'), reason: 'init',
  }), /must be in the new member set/);
  assert.throws(() => rotateGroupKey(ra, {
    from: 'a', selfEd: members.a.edPriv, members: xPubs('a'), reason: 'whenever',
  }), /invalid rotation reason/);
  assert.throws(() => new GroupKeyRing('../etc'), /invalid room name/);
  assert.throws(() => send(new GroupKeyRing('room1'), 'no key'), /no group key/);
});

test('persistence: save/load roundtrip, 0600, transition keys survive restart', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-group-'));
  try {
    const file = path.join(dir, 'keys', 'room1-group.json');
    const ra = new GroupKeyRing('room1'), rb = new GroupKeyRing('room1');
    apply(rb, rotateGroupKey(ra, { from: 'a', selfEd: members.a.edPriv, members: xPubs('a', 'b'), reason: 'init' }), 'b');
    const oldWire = send(ra, 'before restart');
    apply(rb, rotateGroupKey(ra, { from: 'a', selfEd: members.a.edPriv, members: xPubs('a', 'b'), reason: 'periodic' }), 'b');
    rb.save(file);
    assert.equal(fs.statSync(file).mode & 0o777, 0o600);
    const loaded = GroupKeyRing.load(file);
    assert.equal(loaded.currentEpoch, 2);
    assert.deepEqual(loaded.members, ['a', 'b']);
    assert.equal(recv(loaded, oldWire), 'before restart', 'old epoch key persisted for transition');
    assert.equal(recv(loaded, send(ra, 'after restart')), 'after restart');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('persistence: chmod failure throws before rename, old ring untouched', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-group-chmod-'));
  try {
    const file = path.join(dir, 'room1-group.json');
    const ra = new GroupKeyRing('room1'), rb = new GroupKeyRing('room1');
    apply(rb, rotateGroupKey(ra, { from: 'a', selfEd: members.a.edPriv,
      members: xPubs('a', 'b'), reason: 'init' }), 'b');
    rb.save(file);
    const before = fs.readFileSync(file, 'utf8');
    const realChmod = fs.chmodSync, realErr = console.error, lines = [];
    fs.chmodSync = () => { throw Object.assign(
      new Error('operation not permitted'), { code: 'EPERM' }); };
    console.error = (s) => lines.push(String(s));
    try { assert.throws(() => rb.save(file), /operation not permitted/); }
    finally { fs.chmodSync = realChmod; console.error = realErr; }
    assert.equal(lines.length, 1);
    assert.match(lines[0], /含群密钥不降级落盘，旧 ring 不动/);
    assert.ok(lines[0].includes(file), lines[0]);
    assert.ok(!lines[0].includes(before), 'no key material in log');
    assert.equal(fs.readFileSync(file, 'utf8'), before,
      'old ring file unchanged');
    assert.deepEqual(fs.readdirSync(dir), ['room1-group.json'],
      'no tmp with key material left behind');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('persistence: rename failure throws, old ring untouched, tmp removed', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-group-rename-'));
  try {
    const file = path.join(dir, 'room1-group.json');
    const ra = new GroupKeyRing('room1'), rb = new GroupKeyRing('room1');
    apply(rb, rotateGroupKey(ra, { from: 'a', selfEd: members.a.edPriv,
      members: xPubs('a', 'b'), reason: 'init' }), 'b');
    rb.save(file);
    const before = fs.readFileSync(file, 'utf8');
    const realRename = fs.renameSync;
    fs.renameSync = () => { throw Object.assign(
      new Error('simulated rename failure'), { code: 'EPERM' }); };
    try { assert.throws(() => rb.save(file), /simulated rename failure/); }
    finally { fs.renameSync = realRename; }
    assert.equal(fs.readFileSync(file, 'utf8'), before,
      'old ring file unchanged');
    assert.deepEqual(fs.readdirSync(dir), ['room1-group.json'],
      'no tmp with key material left behind');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('persistence: corrupt ring fields rejected clearly', () => {
  const k = Buffer.alloc(32).toString('base64');
  const base = { v: 1, room: 'room1', keys: { 1: k }, currentEpoch: 1, members: ['a'] };
  assert.equal(GroupKeyRing.fromJSON(base).currentEpoch, 1);
  for (const bad of [
    { ...base, keys: { abc: k }, currentEpoch: 0 },
    { ...base, keys: { '1.5': k }, currentEpoch: 1 },
    { ...base, keys: { '-1': k }, currentEpoch: 0 },
    { ...base, currentEpoch: '1' }, { ...base, currentEpoch: 1.5 },
    { ...base, members: 'a' }, { ...base, lastRotatedAt: 'x' },
    { ...base, messagesSinceRotation: -1 }, { ...base, keys: [] },
  ]) assert.throws(() => GroupKeyRing.fromJSON(bad), /stored ring|invalid/);
  for (const bad of [
    { ...base, keys: { '05': k } }, { ...base, keys: { 1: k, 2: k } },
    { ...base, keys: { 1: k }, currentEpoch: 0 },
    { ...base, keys: {}, currentEpoch: 0, members: ['a'] },
  ]) assert.throws(() => GroupKeyRing.fromJSON(bad), /stored ring/);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-ring-bad-'));
  const file = path.join(dir, 'room1-group.json');
  const corrupt = JSON.stringify({ ...base, keys: { abc: k }, currentEpoch: 0 });
  fs.writeFileSync(file, corrupt);
  assert.throws(() => GroupKeyRing.load(file),
    e => e.message.includes(file) && !e.message.includes(k) &&
      /re-distribute/.test(e.message));
  assert.equal(fs.readFileSync(file, 'utf8'), corrupt);
  fs.writeFileSync(file, '{pasted-secret');
  assert.throws(() => GroupKeyRing.load(file),
    (e) => /cannot load group ring/.test(e.message) &&
      !e.message.includes('pasted-secret'));
});


test('peer enum errors name field only, raw values not echoed', () => {
  const ra = new GroupKeyRing('room1');
  let err = null;
  try {
    rotateGroupKey(ra, { from: 'a', selfEd: members.a.edPriv,
      members: xPubs('a'), reason: 'pasted-secret-reason' });
  } catch (e) { err = e; }
  assert.ok(err && /invalid rotation reason/.test(err.message),
    err && err.message);
  assert.ok(!err.message.includes('pasted-secret'), err.message);
  err = null;
  try {
    recv(ra, 'payload=' + JSON.stringify(
      { v: 1, kind: 'pasted-secret-kind', sig_b64: 'AAAA' }));
  } catch (e) { err = e; }
  assert.ok(err && /unexpected payload kind/.test(err.message),
    err && err.message);
  assert.ok(!err.message.includes('pasted-secret'), err.message);
});


test('peer room/epoch strings are never echoed in errors', () => {
  const marker = 'pasted-secret';
  const evil = 'bad\n[daemon] ' + marker;
  const signPayload = (obj) => {
    obj.sig_b64 = c.sign(null, Buffer.from(JSON.stringify(obj)),
      members.a.edPriv).toString('base64');
    return 'payload=' + JSON.stringify(obj);
  };
  const noEcho = (fn, re) => {
    let err = null;
    try { fn(); } catch (e) { err = e; }
    assert.ok(err && re.test(err.message), err && err.message);
    assert.ok(!err.message.includes(marker), err.message);
    assert.ok(!err.message.includes('\n'), err.message);
  };
  const rb = new GroupKeyRing('room1');
  // Malicious room in signed group-key / group-msg payloads.
  noEcho(() => apply(rb, signPayload({ v: 1, kind: 'group-key',
    room: evil, epoch: 1, from: 'a', members: ['a', 'b'],
    reason: 'init', wraps: { a: 'x', b: 'y' } }), 'b'),
    /group-key room mismatch/);
  noEcho(() => recv(rb, signPayload({ v: 1, kind: 'group-msg',
    room: evil, epoch: 1, from: 'a' })), /group-msg room mismatch/);
  // Malicious epoch: not-a-member fires before epoch validation, and
  // invalid-epoch after it; neither may echo the peer string.
  noEcho(() => apply(rb, signPayload({ v: 1, kind: 'group-key',
    room: 'room1', epoch: evil, from: 'a', members: ['a'],
    reason: 'init', wraps: { a: 'x' } }), 'b'), /not a member/);
  noEcho(() => apply(rb, signPayload({ v: 1, kind: 'group-key',
    room: 'room1', epoch: evil, from: 'a', members: ['a', 'b'],
    reason: 'init', wraps: { a: 'x', b: 'y' } }), 'b'), /invalid epoch/);
  noEcho(() => recv(rb, signPayload({ v: 1, kind: 'group-msg',
    room: 'room1', epoch: evil, from: 'a' })), /invalid epoch/);
  // Malicious member name (p.members / p.from via checkName).
  noEcho(() => apply(rb, signPayload({ v: 1, kind: 'group-key',
    room: 'room1', epoch: 1, from: 'a', members: ['a', evil],
    reason: 'init', wraps: {} }), 'b'), /invalid member name/);
  noEcho(() => recv(rb, signPayload({ v: 1, kind: 'group-msg',
    room: 'room1', epoch: 1, from: evil })), /invalid member name/);
  // Local consistency: install/checkRoom fixed wording too.
  noEcho(() => rb.install(evil, Buffer.alloc(32), ['a']), /invalid epoch/);
  noEcho(() => new GroupKeyRing(evil), /invalid room name/);
});

(async () => {
  let failed = 0;
  for (const [name, fn] of tests) {
    try { await fn(); console.log('ok - ' + name); }
    catch (e) { failed++; console.error('not ok - ' + name); console.error((e && e.stack) || e); }
  }
  if (failed) { console.error(`${failed} of ${tests.length} tests failed`); process.exitCode = 1; }
  else console.log(`all tests passed (${tests.length} tests)`);
})().catch((e) => { console.error(e); process.exitCode = 1; });
