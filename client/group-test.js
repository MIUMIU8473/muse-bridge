// Group-key rotation tests with throwaway keys: node client/group-test.js
const assert = require('assert/strict');
const c = require('crypto'), fs = require('fs'), os = require('os'), path = require('path');
const {
  GroupKeyRing, rotateGroupKey, applyGroupKey,
  encryptGroupMessage, decryptGroupMessage,
  memberChangeStatement, formatMemberChangeRequest, signMemberChange,
  verifyMemberChange, importAuthChain, verifyAuthChainCatchup,
  authChainStats,
  trimAuthChainForWire,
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
  // G56: '-' reserved (presence no-room sentinel) on every end.
  assert.throws(() => new GroupKeyRing('-'), /invalid room name/);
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


test('epoch/members/from bounds (batch 3b)', () => {
  const { MAX_EPOCH, MAX_MEMBERS } = require('./group');
  const signPayload = (obj) => {
    obj.sig_b64 = c.sign(null, Buffer.from(JSON.stringify(obj)),
      members.a.edPriv).toString('base64');
    return 'payload=' + JSON.stringify(obj);
  };
  const ra = new GroupKeyRing('room1'), rb = new GroupKeyRing('room1');
  apply(rb, rotateGroupKey(ra, { from: 'a', selfEd: members.a.edPriv,
    members: xPubs('a', 'b'), reason: 'init' }), 'b');
  const keyPayload = (over) => signPayload({ v: 1, kind: 'group-key',
    room: 'room1', epoch: 2, from: 'a', members: ['a', 'b'],
    reason: 'periodic', wraps: { a: 'x', b: 'y' }, ...over });
  // Epoch: above bound / non-safe-integer refused, ring untouched.
  for (const epoch of [MAX_EPOCH + 1, 1e20, 2.5, '2'])
    assert.throws(() => apply(rb, keyPayload({ epoch }), 'b'),
      /invalid epoch/, String(epoch));
  assert.equal(rb.currentEpoch, 1);
  assert.throws(() => rb.install(MAX_EPOCH + 1, Buffer.alloc(32), ['a', 'b']),
    /invalid epoch/);
  // Members: over cap / duplicates refused before wrap matching.
  const many = Array.from({ length: MAX_MEMBERS + 1 },
    (_, i) => 'm' + i);
  assert.throws(() => apply(rb, keyPayload({ members: many }), 'b'),
    /invalid member list/);
  assert.throws(() => apply(rb, keyPayload({ members: ['a', 'a', 'b'] }), 'b'),
    /invalid member list/);
  assert.throws(() => rb.install(2, Buffer.alloc(32), 'ab'),
    /invalid member list/);
  // Rotator excluded from the new member set is refused.
  assert.throws(() => apply(rb, keyPayload({ members: ['b', 'd'],
    wraps: { b: 'x', d: 'y' } }), 'b'),
    /group-key sender not in member list/);
  // Current-epoch group-msg from a non-member is refused even with
  // a valid signature from that sender's key.
  const wire = JSON.parse(send(ra, 'hello').slice('payload='.length));
  const { sig_b64, ...unsigned } = wire;
  const forged = signPayload({ ...unsigned, from: 'd' });
  assert.throws(() => decryptGroupMessage(rb, forged,
    { senderEd: members.a.edPub }), /sender not in member list/);
  // Over-long member names refused (checkName cap).
  assert.throws(() => apply(rb, keyPayload(
    { members: ['a', 'x'.repeat(65)] }), 'b'), /invalid member name/);
});

test('ciphertext strictB64: non-canonical encodings refused, no echo', () => {
  const { strictB64, parsePayload } = require('./crypto');
  assert.equal(strictB64('', 'ciphertext_b64'), '');
  assert.equal(strictB64('aGVsbG8=', 'ciphertext_b64'), 'aGVsbG8=');
  for (const bad of ['aGVsbG8', 'aGVs bG8=', 'aGVsbG8=\n', 'aGVs!bG8=',
                     'aGVsbG8===', 'aGVsbG9=', '-_8=', 'A', 42, null])
    assert.throws(() => strictB64(bad, 'ciphertext_b64'),
      (e) => e.message === 'invalid ciphertext_b64', String(bad));
  // Group: mutate ciphertext of a real message and RE-SIGN, so the
  // refusal is the strict check, not the signature.
  const ra = new GroupKeyRing('room1'), rb = new GroupKeyRing('room1');
  apply(rb, rotateGroupKey(ra, { from: 'a', selfEd: members.a.edPriv,
    members: xPubs('a', 'b'), reason: 'init' }), 'b');
  const wire = JSON.parse(send(ra, 'hell').slice('payload='.length));
  const resign = (obj) => {
    const { sig_b64, ...unsigned } = obj;
    unsigned.sig_b64 = c.sign(null, Buffer.from(JSON.stringify(unsigned)),
      members.a.edPriv).toString('base64');
    return 'payload=' + JSON.stringify(unsigned);
  };
  assert.equal(recv(rb, resign(wire)), 'hell');
  for (const mutate of [
    (o) => { o.ciphertext_b64 = o.ciphertext_b64.replace(/=+$/, ''); },
    (o) => { o.ciphertext_b64 = ' ' + o.ciphertext_b64; },
    (o) => { o.nonce_b64 = o.nonce_b64.slice(0, 4) + ' ' + o.nonce_b64.slice(4); },
    (o) => { o.tag_b64 = o.tag_b64 + '='; },
    (o) => { delete o.ciphertext_b64; },
  ]) {
    const o = { ...wire }; mutate(o);
    assert.throws(() => recv(rb, resign(o)), /invalid (ciphertext|nonce|tag)_b64/);
  }
  // Non-canonical sig_b64 refused before verify.
  const badSig = { ...wire, sig_b64: wire.sig_b64.replace(/=+$/, '') };
  assert.throws(() => recv(rb, 'payload=' + JSON.stringify(badSig)),
    /invalid sig_b64/);
  // Pairwise parsePayload applies the same rule to every _b64 field.
  const payload = { v: 1, from: 'a', nonce_b64: Buffer.alloc(12).toString('base64'),
    ciphertext_b64: 'aGVsbG8', tag_b64: Buffer.alloc(16).toString('base64'),
    sig_b64: Buffer.alloc(64).toString('base64') };
  assert.throws(() => parsePayload('payload=' + JSON.stringify(payload)),
    /invalid ciphertext_b64/);
  payload.ciphertext_b64 = 'aGVsbG8=';
  assert.equal(parsePayload('payload=' + JSON.stringify(payload)).from, 'a');
});

test('direct-call guards (G17)', () => {
  for (const bad of [null, 'x', 42, []])
    assert.throws(() => new GroupKeyRing('room1', bad), TypeError);
  assert.equal(new GroupKeyRing('room1', { keepEpochs: 999 }).keepEpochs, 16);
  assert.throws(() => new GroupKeyRing('room1', { keepEpochs: 1.5 }),
    /positive integer/);
  assert.throws(() => new GroupKeyRing('room1', { keepEpochs: NaN }),
    /positive integer/);
  const ring = new GroupKeyRing('room1');
  ring.install(1, Buffer.alloc(32, 1), ['a'], NaN);
  assert.ok(Number.isFinite(ring.lastRotatedAt), 'install now NaN -> now');
  for (const bad of [null, 'x', []])
    assert.throws(() => ring.needsRotation(bad), TypeError);
  // NaN bounds fall back to defaults (age trigger still fires);
  // 0 keeps disable meaning; non-finite now reads as now.
  ring.lastRotatedAt = Date.now() - 8 * 24 * 3600 * 1000;
  assert.equal(ring.needsRotation({ maxAgeMs: NaN, maxMessages: NaN }), true);
  assert.equal(ring.needsRotation(
    { maxAgeMs: 0, maxMessages: 0, now: NaN }), false);
  for (const fn of [rotateGroupKey, applyGroupKey,
      encryptGroupMessage, decryptGroupMessage]) {
    assert.throws(() => fn(null, 'x', {}), TypeError);
    assert.throws(() => fn({}, 'x', {}), TypeError);
    assert.throws(() => fn(ring, 'x', null), TypeError);
  }
  assert.throws(() => encryptGroupMessage(ring, 42,
    { from: 'a', selfEd: members.a.edPriv }), TypeError);
  // rotate with non-finite now: no deep RangeError, payload ts sane.
  const r2 = new GroupKeyRing('room1');
  const dist = rotateGroupKey(r2, { from: 'a',
    selfEd: members.a.edPriv, members: xPubs('a', 'b'),
    reason: 'init', now: NaN });
  assert.ok(Number.isFinite(r2.lastRotatedAt));
  const rb = new GroupKeyRing('room1');
  applyGroupKey(rb, dist, { selfName: 'b', selfX: members.b.xPriv,
    senderEd: members.a.edPub, expectFrom: 'a', now: Infinity });
  assert.ok(Number.isFinite(rb.lastRotatedAt));
});


test('G42 expectFrom present must be legal; memberless current epoch fails closed', () => {
  const ra = new GroupKeyRing('room1'), rb = new GroupKeyRing('room1');
  const dist = rotateGroupKey(ra, { from: 'a', selfEd: members.a.edPriv,
    members: xPubs('a', 'b'), reason: 'init' });
  apply(rb, dist, 'b');
  const wire = send(ra, 'hello');
  for (const bad of ['', null, 42, {}, [], 'bad name', '__proto__']) {
    assert.throws(() => decryptGroupMessage(rb, wire,
      { senderEd: members.a.edPub, expectFrom: bad }),
      (e) => e instanceof TypeError &&
        /expectFrom must be a member name/.test(e.message), String(bad));
    assert.throws(() => applyGroupKey(new GroupKeyRing('room1'), dist,
      { selfName: 'b', selfX: members.b.xPriv,
        senderEd: members.a.edPub, expectFrom: bad }),
      (e) => e instanceof TypeError &&
        /expectFrom must be a member name/.test(e.message), String(bad));
  }
  assert.equal(decryptGroupMessage(rb, wire,
    { senderEd: members.a.edPub, expectFrom: undefined }), 'hello',
    'omitted expectFrom keeps working');
  // Current-epoch members emptied by hand: decrypt fails closed
  // instead of skipping the sender check.
  const memberless = GroupKeyRing.fromJSON(rb.toJSON());
  memberless.members = [];
  assert.throws(() => recv(memberless, wire),
    /sender not in member list/);
  // fromJSON: currentEpoch > 0 requires a non-empty legal member
  // list; present-but-null never downgrades.
  const k = Buffer.alloc(32).toString('base64');
  const base = { v: 1, room: 'room1', keys: { 1: k },
    currentEpoch: 1, members: ['a'] };
  for (const badMembers of [[], undefined, null, 'a', ['a', 'a'],
      ['bad name'], [42]])
    assert.throws(
      () => GroupKeyRing.fromJSON({ ...base, members: badMembers }),
      /stored ring|invalid/, String(badMembers));
  assert.throws(() => GroupKeyRing.fromJSON(
    { v: 1, room: 'room1', keys: {}, currentEpoch: 0, members: null }),
    /stored ring members/);
  assert.equal(GroupKeyRing.fromJSON(
    { v: 1, room: 'room1', keys: {}, currentEpoch: 0 }).currentEpoch, 0,
    'epoch 0 without members still loads');
  assert.throws(() => GroupKeyRing.fromJSON(
    { ...base, keepEpochs: null }), /keepEpochs/);
  assert.throws(() => GroupKeyRing.fromJSON(
    { ...base, lastRotatedAt: null }), /stored ring lastRotatedAt/);
  assert.throws(() => new GroupKeyRing('room1', { keepEpochs: null }),
    /keepEpochs/);
});

test('G42 ring snapshot: flipping ring getters read once, epoch/key/room same source', () => {
  const ra = new GroupKeyRing('room1'), rb = new GroupKeyRing('room1');
  apply(rb, rotateGroupKey(ra, { from: 'a', selfEd: members.a.edPriv,
    members: xPubs('a', 'b'), reason: 'init' }), 'b');
  const flipRing = (ring, evilEpoch) => {
    const counts = {};
    const real = { room: ring.room, currentEpoch: ring.currentEpoch,
      keys: ring.keys, members: ring.members,
      keepEpochs: ring.keepEpochs };
    const evil = { room: 'evilroom', currentEpoch: evilEpoch,
      keys: new Map(), members: ['evil'], keepEpochs: 1 };
    for (const f of Object.keys(real)) {
      counts[f] = 0;
      Object.defineProperty(ring, f, { configurable: true,
        enumerable: true,
        get() { counts[f]++;
          return counts[f] === 1 ? real[f] : evil[f]; },
        set(v) { real[f] = v; } });
    }
    return counts;
  };
  const encCounts = flipRing(ra, 99);
  const wire = send(ra, 'snapshot hello');
  assert.deepEqual(encCounts,
    { room: 1, currentEpoch: 1, keys: 1, members: 1, keepEpochs: 1 },
    'encrypt reads each ring field exactly once');
  assert.equal(recv(rb, wire), 'snapshot hello',
    'wire carries snapshot room/epoch/key');
  const decCounts = flipRing(rb, 99);
  assert.equal(decryptGroupMessage(rb, wire,
    { senderEd: members.a.edPub, expectFrom: 'a' }), 'snapshot hello');
  assert.deepEqual(decCounts,
    { room: 1, currentEpoch: 1, keys: 1, members: 1, keepEpochs: 1 },
    'decrypt reads each ring field exactly once');
  // Unreadable params field: fixed TypeError, original error not
  // echoed, ring counter/epoch untouched.
  const rc = new GroupKeyRing('room1');
  apply(rc, rotateGroupKey(new GroupKeyRing('room1'),
    { from: 'a', selfEd: members.a.edPriv,
      members: xPubs('a', 'b'), reason: 'init' }), 'b');
  const counterBefore = rc.messagesSinceRotation;
  assert.throws(() => encryptGroupMessage(rc, 'x',
    { from: 'a', get selfEd() { throw new Error('pasted-secret'); } }),
    (e) => e instanceof TypeError &&
      /params\.selfEd unreadable/.test(e.message) &&
      !e.message.includes('pasted-secret'));
  assert.equal(rc.messagesSinceRotation, counterBefore);
  assert.throws(() => new GroupKeyRing('room1',
    { get keepEpochs() { throw new Error('pasted-secret'); } }),
    (e) => e instanceof TypeError &&
      /opts\.keepEpochs unreadable/.test(e.message) &&
      !e.message.includes('pasted-secret'));
  assert.throws(() => rc.needsRotation(
    { get now() { throw new Error('pasted-secret'); } }),
    (e) => e instanceof TypeError &&
      /opts\.now unreadable/.test(e.message) &&
      !e.message.includes('pasted-secret'));
});

test('G42 members snapshot copy: alias-proof install/fromJSON/toJSON/apply return', () => {
  const ring = new GroupKeyRing('room1');
  const input = ['a', 'b'];
  ring.install(1, Buffer.alloc(32, 1), input, 1000);
  input.push('evil'); input[0] = 'evil';
  assert.deepEqual(ring.members, ['a', 'b'],
    'install stores a copy, not the caller array');
  const json = ring.toJSON();
  json.members.push('evil');
  assert.deepEqual(ring.members, ['a', 'b'],
    'toJSON returns a copy, not the live list');
  const stored = ring.toJSON();
  const loaded = GroupKeyRing.fromJSON(stored);
  stored.members.push('evil'); stored.members[0] = 'evil';
  assert.deepEqual(loaded.members, ['a', 'b'],
    'fromJSON stores a copy, not the input array');
  // Element getters: each element read exactly once at entry.
  let reads = 0;
  const flipping = ['a', 'b'];
  Object.defineProperty(flipping, '0', { enumerable: true,
    get() { reads++; return reads === 1 ? 'a' : 'evil'; } });
  const ring2 = new GroupKeyRing('room1');
  ring2.install(1, Buffer.alloc(32, 2), flipping, 1000);
  assert.equal(reads, 1);
  assert.deepEqual(ring2.members, ['a', 'b']);
  // apply return value is a copy.
  const ra = new GroupKeyRing('room1'), rb = new GroupKeyRing('room1');
  const dist = rotateGroupKey(ra, { from: 'a', selfEd: members.a.edPriv,
    members: xPubs('a', 'b'), reason: 'init' });
  const applied = apply(rb, dist, 'b');
  applied.members.push('evil');
  assert.deepEqual(rb.members, ['a', 'b']);
});

test('G42 install zero mutation on throw; rotate members snapshot', () => {
  const ring = new GroupKeyRing('room1');
  ring.install(1, Buffer.alloc(32, 1), ['a', 'b'], 1000);
  ring.messagesSinceRotation = 7;
  const before = { epoch: ring.currentEpoch, members: [...ring.members],
    epochs: [...ring.keys.keys()], lastRotatedAt: ring.lastRotatedAt,
    counter: ring.messagesSinceRotation };
  const unchanged = () => {
    assert.equal(ring.currentEpoch, before.epoch);
    assert.deepEqual(ring.members, before.members);
    assert.deepEqual([...ring.keys.keys()], before.epochs);
    assert.equal(ring.lastRotatedAt, before.lastRotatedAt);
    assert.equal(ring.messagesSinceRotation, before.counter);
  };
  assert.throws(() => ring.install(2, Buffer.alloc(32), ['a', 'a']),
    /invalid member list/); unchanged();
  assert.throws(() => ring.install(2, Buffer.alloc(31), ['a', 'b']),
    /32 bytes/); unchanged();
  assert.throws(() => ring.install(0, Buffer.alloc(32), ['a', 'b']),
    /invalid epoch/); unchanged();
  assert.throws(() => ring.install(2, Buffer.alloc(32), null),
    /invalid member list/); unchanged();
  const throwingMembers = ['a', 'b'];
  Object.defineProperty(throwingMembers, '1', { enumerable: true,
    get() { throw new Error('pasted-secret'); } });
  assert.throws(() => ring.install(2, Buffer.alloc(32), throwingMembers),
    (e) => /invalid member list/.test(e.message) &&
      !e.message.includes('pasted-secret'));
  unchanged();
  // Rotate: members map values read once (flipping wrap key), a
  // present-but-null members map is a fixed TypeError, ring intact.
  const ra = new GroupKeyRing('room1'), rb = new GroupKeyRing('room1');
  let reads = 0;
  const memberMap = { a: members.a.xPub };
  Object.defineProperty(memberMap, 'b', { enumerable: true,
    get() { reads++;
      return reads === 1 ? members.b.xPub : 'pasted-secret'; } });
  const dist = rotateGroupKey(ra, { from: 'a',
    selfEd: members.a.edPriv, members: memberMap, reason: 'init' });
  assert.equal(reads, 1, 'wrap key read exactly once');
  apply(rb, dist, 'b');
  assert.equal(recv(rb, send(ra, 'rotated')), 'rotated');
  const epochBefore = ra.currentEpoch;
  assert.throws(() => rotateGroupKey(ra, { from: 'a',
      selfEd: members.a.edPriv, members: null, reason: 'periodic' }),
    (e) => e instanceof TypeError &&
      /params\.members must be an object/.test(e.message));
  assert.equal(ra.currentEpoch, epochBefore);
});


test('G52 group guards: id/ts/from strict, wire cap before counter', () => {
  const ra = new GroupKeyRing('room1');
  // rotate: present non-UUID id throws before install.
  for (const bad of ['', 'not-uuid', 42, null])
    assert.throws(() => rotateGroupKey(ra, { from: 'a',
      selfEd: members.a.edPriv, members: xPubs('a', 'b'),
      reason: 'init', id: bad }), TypeError);
  assert.equal(ra.currentEpoch, 0);
  rotateGroupKey(ra, { from: 'a', selfEd: members.a.edPriv,
    members: xPubs('a', 'b'), reason: 'init', id: c.randomUUID() });
  const counter = ra.messagesSinceRotation;
  // encrypt: present id must be UUID, present ts parseable,
  // from must be a ring member; counter untouched on every throw.
  for (const params of [
      { from: 'a', selfEd: members.a.edPriv, id: 'x' },
      { from: 'a', selfEd: members.a.edPriv, id: '' },
      { from: 'a', selfEd: members.a.edPriv,
        id: c.randomUUID(), ts: 'junk-secret' },
      { from: 'a', selfEd: members.a.edPriv, ts: 42 },
      { from: 'd', selfEd: members.d.edPriv }])
    assert.throws(() => encryptGroupMessage(ra, 'hi', params),
      (e) => e instanceof TypeError &&
        !e.message.includes('junk-secret'));
  assert.throws(() => encryptGroupMessage(ra,
    'x'.repeat(1024 * 1024),
    { from: 'a', selfEd: members.a.edPriv }),
    (e) => e.message === 'message too large');
  assert.throws(() => encryptGroupMessage(ra,
    'x'.repeat(800 * 1024),
    { from: 'a', selfEd: members.a.edPriv }),
    (e) => e.message === 'message too large');
  assert.equal(ra.messagesSinceRotation, counter);
  assert.equal(recv(ra, send(ra, 'still works')), 'still works');
});

test('G57 install below retained window refused zero-mutation; =floor legal', () => {
  const ring = new GroupKeyRing('room1', { keepEpochs: 2 });
  ring.install(3, Buffer.alloc(32, 3), ['a', 'b'], 3000);
  ring.messagesSinceRotation = 5;
  const before = JSON.stringify(ring.toJSON());
  // floor = 3 - 2 + 1 = 2; epoch 1 is below the window.
  assert.throws(() => ring.install(1, Buffer.alloc(32, 1), ['a'], 1000),
    /below retained window/);
  assert.equal(JSON.stringify(ring.toJSON()), before,
    'zero mutation on refused install');
  assert.equal(ring.messagesSinceRotation, 5);
  // == floor is the oldest retained epoch: legal, and the ring
  // still round-trips (the resurrected-key read-back bug).
  ring.install(2, Buffer.alloc(32, 2), ['a', 'b'], 2000);
  assert.deepEqual([...ring.keys.keys()].sort(), [2, 3]);
  assert.equal(ring.currentEpoch, 3);
  assert.equal(GroupKeyRing.fromJSON(ring.toJSON()).currentEpoch, 3);
});

test('G57 checkRoom typeof first; snapshotRing depth-checks tampered room', () => {
  for (const bad of [123, ['room1'], null, undefined,
      { toString: () => 'room1' }])
    assert.throws(() => new GroupKeyRing(bad), /invalid room name/,
      String(bad));
  const ra = new GroupKeyRing('room1');
  rotateGroupKey(ra, { from: 'a', selfEd: members.a.edPriv,
    members: xPubs('a', 'b'), reason: 'init' });
  const counter = ra.messagesSinceRotation;
  for (const bad of [123, ['room1'], '-', 'bad room']) {
    ra.room = bad;
    assert.throws(() => send(ra, 'hi'), /invalid room name/, String(bad));
    assert.throws(() => ra.toJSON(), /invalid room name/, String(bad));
    assert.throws(() => rotateGroupKey(ra, { from: 'a',
      selfEd: members.a.edPriv, members: xPubs('a', 'b'),
      reason: 'periodic' }), /invalid room name/, String(bad));
  }
  ra.room = 'room1';
  assert.equal(ra.currentEpoch, 1, 'no rotation landed');
  assert.equal(ra.messagesSinceRotation, counter, 'counter untouched');
  assert.equal(recv(ra, send(ra, 'still works')), 'still works');
});

test('G57 producer future now/ts refused zero-mutation; within 2min legal', () => {
  const ra = new GroupKeyRing('room1');
  rotateGroupKey(ra, { from: 'a', selfEd: members.a.edPriv,
    members: xPubs('a', 'b'), reason: 'init' });
  const before = JSON.stringify(ra.toJSON());
  assert.throws(() => rotateGroupKey(ra, { from: 'a',
    selfEd: members.a.edPriv, members: xPubs('a', 'b'),
    reason: 'periodic', now: Date.now() + 3 * 60 * 1000 }),
    /params\.now in future/);
  assert.equal(JSON.stringify(ra.toJSON()), before,
    'future rotate: ring untouched');
  const counter = ra.messagesSinceRotation;
  const futureTs = new Date(Date.now() + 3 * 60 * 1000).toISOString();
  assert.throws(() => encryptGroupMessage(ra, 'hi',
    { from: 'a', selfEd: members.a.edPriv, id: c.randomUUID(),
      ts: futureTs }), /params\.ts in future/);
  assert.throws(() => encryptGroupMessage(ra, 'hi',
    { from: 'a', selfEd: members.a.edPriv, ts: futureTs }),
    /params\.ts in future/, 'future ts refused even without id');
  assert.equal(ra.messagesSinceRotation, counter,
    'future encrypt: counter untouched');
  // Within the 2-minute producer bound both still work.
  const soonTs = new Date(Date.now() + 60 * 1000).toISOString();
  const wire = encryptGroupMessage(ra, 'soon',
    { from: 'a', selfEd: members.a.edPriv, id: c.randomUUID(),
      ts: soonTs });
  assert.equal(recv(ra, wire), 'soon');
  const rb = new GroupKeyRing('room1');
  rotateGroupKey(rb, { from: 'a', selfEd: members.a.edPriv,
    members: xPubs('a', 'b'), reason: 'init',
    now: Date.now() + 60 * 1000 });
  assert.equal(rb.currentEpoch, 1);
});

test('S1 owner signature: member change in owner room needs owner auth, periodic does not', () => {
  const ra = new GroupKeyRing('room1'), rb = new GroupKeyRing('room1');
  const init = rotateGroupKey(ra, { from: 'a', selfEd: members.a.edPriv,
    members: xPubs('a', 'b', 'owner'), reason: 'init' });
  apply(rb, init, 'b');
  const applyO = (ring, wire, self) => applyGroupKey(ring, wire, {
    selfName: self, selfX: members[self].xPriv,
    senderEd: members.a.edPub, expectFrom: 'a',
    ownerEd: members.owner.edPub });
  // Unsigned add-member rotation refused on rotate side, ring untouched.
  assert.throws(() => rotateGroupKey(ra, { from: 'a',
    selfEd: members.a.edPriv, members: xPubs('a', 'b', 'd', 'owner'),
    reason: 'join', ownerEd: members.owner.edPub }),
    /member change requires valid owner signature/);
  assert.equal(ra.currentEpoch, 1);
  // Kicking owner refused even before signature check.
  assert.throws(() => rotateGroupKey(ra, { from: 'a',
    selfEd: members.a.edPriv, members: xPubs('a', 'b'),
    reason: 'leave', ownerEd: members.owner.edPub }),
    /must contain owner/);
  // Plaintext request shows added/removed, tables, fingerprint, epoch.
  const stmt = memberChangeStatement({ room: 'room1', epoch: 2,
    reason: 'join', prevMembers: ['a', 'b', 'owner'],
    members: ['a', 'b', 'd', 'owner'],
    fingerprints: { d: 'ab'.repeat(32) } });
  const shown = formatMemberChangeRequest(stmt);
  for (const frag of ['新增: d', '变更前成员: a, b, owner',
    '变更后成员: a, b, d, owner', 'ab'.repeat(32), '新 epoch: 2'])
    assert.ok(shown.includes(frag), frag);
  // Wrong signer (member a) refused; owner signature accepted both sides.
  const badAuth = signMemberChange(stmt, members.a.edPriv);
  assert.throws(() => rotateGroupKey(ra, { from: 'a',
    selfEd: members.a.edPriv, members: xPubs('a', 'b', 'd', 'owner'),
    reason: 'join', ownerAuth: badAuth, ownerEd: members.owner.edPub }),
    /member change requires valid owner signature/);
  const auth = signMemberChange(stmt, members.owner.edPriv);
  const dist = rotateGroupKey(ra, { from: 'a', selfEd: members.a.edPriv,
    members: xPubs('a', 'b', 'd', 'owner'), reason: 'join',
    ownerAuth: auth, ownerEd: members.owner.edPub });
  assert.deepEqual(applyO(rb, dist, 'b').members, ['a', 'b', 'd', 'owner']);
  // Tampered statement (epoch) refused on apply side.
  const rc = new GroupKeyRing('room1'); apply(rc, init, 'b');
  const tampered = dist.replace('"epoch":2', '"epoch":3');
  assert.throws(() => applyO(rc, tampered, 'b'));
  // Periodic rotation, unchanged table: no owner signature needed.
  const per = rotateGroupKey(ra, { from: 'a', selfEd: members.a.edPriv,
    members: xPubs('a', 'b', 'd', 'owner'), reason: 'periodic',
    ownerEd: members.owner.edPub });
  assert.equal(applyO(rb, per, 'b').epoch, 3);
});

test('owner close: removed member auto-leaves, ring tombstoned + persisted shape', () => {
  const ro = new GroupKeyRing('room1'), ra = new GroupKeyRing('room1'),
    rb = new GroupKeyRing('room1');
  const init = rotateGroupKey(ro, { from: 'owner',
    selfEd: members.owner.edPriv, members: xPubs('a', 'b', 'owner'),
    reason: 'init' });
  const applyO = (ring, wire, self, sender = 'owner') =>
    applyGroupKey(ring, wire, { selfName: self,
      selfX: members[self].xPriv, senderEd: members[sender].edPub,
      expectFrom: sender, ownerEd: members.owner.edPub });
  applyO(ra, init, 'a'); applyO(rb, init, 'b');
  const auth = signMemberChange(memberChangeStatement({
    room: 'room1', epoch: 2, reason: 'leave',
    prevMembers: ['a', 'b', 'owner'], members: ['owner'] }),
    members.owner.edPriv);
  const close = rotateGroupKey(ro, { from: 'owner',
    selfEd: members.owner.edPriv, members: xPubs('owner'),
    reason: 'leave', ownerAuth: auth, ownerEd: members.owner.edPub });
  assert.equal(ro.currentEpoch, 2); // owner applies own close
  const left = applyO(ra, close, 'a');
  assert.equal(left.removed, true);
  assert.equal(left.closed, true);
  assert.equal(left.epoch, 2);
  assert.deepEqual(left.members, ['owner']);
  assert.equal(ra.currentEpoch, 2);
  assert.deepEqual(ra.members, ['owner']);
  assert.equal(ra.keys.size, 0); // every epoch key cleared
  assert.throws(() => ra.currentKey(), /no group key/);
  // Tombstone round-trips through persistence shape.
  const restored = GroupKeyRing.fromJSON(
    JSON.parse(JSON.stringify(ra.toJSON())));
  assert.equal(restored.currentEpoch, 2);
  assert.deepEqual(restored.members, ['owner']);
  assert.equal(restored.keys.size, 0);
  // Verified duplicate retry: duplicate flag, zero mutation.
  const dup = applyO(restored, close, 'a');
  assert.equal(dup.duplicate, true);
  assert.equal(restored.currentEpoch, 2);
  // Replay of the pre-close init cannot roll the tombstone back.
  assert.throws(() => applyO(restored, init, 'a'),
    /stale|not a member|member change requires/);
  assert.equal(restored.currentEpoch, 2);
  assert.equal(restored.keys.size, 0);
  // Partial removal (b stays) is group-removed, not closed.
  const rb2 = new GroupKeyRing('room1'); applyO(rb2, init, 'b');
  const auth2 = signMemberChange(memberChangeStatement({
    room: 'room1', epoch: 2, reason: 'leave',
    prevMembers: ['a', 'b', 'owner'], members: ['b', 'owner'] }),
    members.owner.edPriv);
  const ro2 = new GroupKeyRing('room1'); applyO(ro2, init, 'owner');
  const partial = rotateGroupKey(ro2, { from: 'owner',
    selfEd: members.owner.edPriv, members: xPubs('b', 'owner'),
    reason: 'leave', ownerAuth: auth2, ownerEd: members.owner.edPub });
  const ra2 = new GroupKeyRing('room1'); applyO(ra2, init, 'a');
  const removed = applyO(ra2, partial, 'a');
  assert.equal(removed.removed, true);
  assert.equal(removed.closed, false);
  assert.deepEqual(ra2.members, ['b', 'owner']);
  assert.equal(ra2.keys.size, 0);
  assert.equal(applyO(rb2, partial, 'b').epoch, 2); // stayer applies
});

test('owner close forged/non-owner/stale: rejected, zero mutation', () => {
  const setup = () => {
    const ro = new GroupKeyRing('room1'), ra = new GroupKeyRing('room1');
    const init = rotateGroupKey(ro, { from: 'owner',
      selfEd: members.owner.edPriv, members: xPubs('a', 'b', 'owner'),
      reason: 'init' });
    applyGroupKey(ra, init, { selfName: 'a', selfX: members.a.xPriv,
      senderEd: members.owner.edPub, expectFrom: 'owner',
      ownerEd: members.owner.edPub });
    return { ro, ra };
  };
  const snapshot = (ring) => JSON.stringify(ring.toJSON());
  const stmt = memberChangeStatement({ room: 'room1', epoch: 2,
    reason: 'leave', prevMembers: ['a', 'b', 'owner'],
    members: ['owner'] });
  // Forged ownerAuth (signed by member a, distribution from owner).
  {
    const { ro, ra } = setup(); const before = snapshot(ra);
    const bad = signMemberChange(stmt, members.a.edPriv);
    // Craft wire via a ring at epoch1 with an owner-only table
    // (same-set prev, so rotate side does not verify the auth).
    const evil = new GroupKeyRing('room1');
    rotateGroupKey(evil, { from: 'owner', selfEd: members.owner.edPriv,
      members: xPubs('owner'), reason: 'init' });
    const wire = rotateGroupKey(evil, { from: 'owner',
      selfEd: members.owner.edPriv, members: xPubs('owner'),
      reason: 'leave', ownerAuth: bad });
    assert.throws(() => applyGroupKey(ra, wire, { selfName: 'a',
      selfX: members.a.xPriv, senderEd: members.owner.edPub,
      expectFrom: 'owner', ownerEd: members.owner.edPub }),
      /member change requires valid owner signature/);
    assert.equal(snapshot(ra), before);
    void ro;
  }
  // Non-owner sender even with a valid ownerAuth: refused.
  {
    const { ro, ra } = setup(); const before = snapshot(ra);
    const rb = new GroupKeyRing('room1');
    applyGroupKey(rb, rotateGroupKey(new GroupKeyRing('room1'),
      { from: 'owner', selfEd: members.owner.edPriv,
        members: xPubs('a', 'b', 'owner'), reason: 'init' }),
      { selfName: 'b', selfX: members.b.xPriv,
        senderEd: members.owner.edPub, expectFrom: 'owner',
        ownerEd: members.owner.edPub });
    void ro;
    const wire = rotateGroupKey(rb, { from: 'b',
      selfEd: members.b.edPriv, members: xPubs('b', 'owner'),
      reason: 'leave', ownerAuth: signMemberChange(
        memberChangeStatement({ room: 'room1', epoch: 2, reason: 'leave',
          prevMembers: ['a', 'b', 'owner'], members: ['b', 'owner'] }),
        members.owner.edPriv), ownerEd: members.owner.edPub });
    assert.throws(() => applyGroupKey(ra, wire, { selfName: 'a',
      selfX: members.a.xPriv, senderEd: members.b.edPub,
      expectFrom: 'b', ownerEd: members.owner.edPub }),
      /not a member of this epoch/);
    assert.equal(snapshot(ra), before);
  }
  // Unsigned close from owner: refused.
  {
    const { ra } = setup(); const before = snapshot(ra);
    const evil = new GroupKeyRing('room1');
    rotateGroupKey(evil, { from: 'owner', selfEd: members.owner.edPriv,
      members: xPubs('owner'), reason: 'init' });
    const wire = rotateGroupKey(evil, { from: 'owner',
      selfEd: members.owner.edPriv, members: xPubs('owner'),
      reason: 'leave' });
    assert.throws(() => applyGroupKey(ra, wire, { selfName: 'a',
      selfX: members.a.xPriv, senderEd: members.owner.edPub,
      expectFrom: 'owner', ownerEd: members.owner.edPub }),
      /member change requires valid owner signature/);
    assert.equal(snapshot(ra), before);
  }
  // Stale epoch close (epoch == current): refused, zero mutation.
  {
    const { ra } = setup(); const before = snapshot(ra);
    const auth = signMemberChange(memberChangeStatement({
      room: 'room1', epoch: 1, reason: 'leave',
      prevMembers: ['a', 'b', 'owner'], members: ['owner'] }),
      members.owner.edPriv);
    const evil = new GroupKeyRing('room1');
    const wire = rotateGroupKey(evil, { from: 'owner',
      selfEd: members.owner.edPriv, members: xPubs('owner'),
      reason: 'leave', ownerAuth: auth });
    assert.throws(() => applyGroupKey(ra, wire, { selfName: 'a',
      selfX: members.a.xPriv, senderEd: members.owner.edPub,
      expectFrom: 'owner', ownerEd: members.owner.edPub }),
      /not a member of this epoch/);
    assert.equal(snapshot(ra), before);
  }
});

test('same-epoch rotation fork: concurrent periodic rotations detected, not stale', () => {
  // a/b/d share epoch 1; a and b both rotate periodic to epoch 2
  // with different random keys. Cross-apply and a third seat that
  // took one branch must all report group-key-fork (never stale,
  // so no stale ACK), with zero ring mutation.
  const ra = new GroupKeyRing('room1'), rb = new GroupKeyRing('room1'),
    rd = new GroupKeyRing('room1');
  const init = rotateGroupKey(ra, { from: 'a', selfEd: members.a.edPriv,
    members: xPubs('a', 'b', 'd'), reason: 'init' });
  apply(rb, init, 'b'); apply(rd, init, 'd');
  const distA = rotateGroupKey(ra, { from: 'a', selfEd: members.a.edPriv,
    members: xPubs('a', 'b', 'd'), reason: 'periodic' });
  const distB = rotateGroupKey(rb, { from: 'b', selfEd: members.b.edPriv,
    members: xPubs('a', 'b', 'd'), reason: 'periodic' });
  assert.equal(ra.currentEpoch, 2); assert.equal(rb.currentEpoch, 2);
  const snap = (ring) => JSON.stringify(ring.toJSON());
  const isFork = (fn) => {
    try { fn(); } catch (e) {
      assert.equal(e.code, 'group-key-fork');
      assert.equal(e.epoch, 2);
      assert.ok(!/stale group-key epoch/.test(e.message),
        'fork must not match the stale pattern callers ACK on');
      return e;
    }
    assert.fail('expected group-key-fork');
  };
  let before = snap(ra);
  const err = isFork(() => apply(ra, distB, 'a', 'b'));
  assert.equal(snap(ra), before, 'a ring untouched by b branch');
  assert.ok(!err.message.includes(ra.keys.get(2).toString('base64')),
    'fork error carries no key material');
  before = snap(rb);
  isFork(() => apply(rb, distA, 'b', 'a'));
  assert.equal(snap(rb), before, 'b ring untouched by a branch');
  // Third seat takes a's branch, then b's distribution is a fork;
  // a's identical distribution again is still plain stale.
  apply(rd, distA, 'd', 'a');
  before = snap(rd);
  isFork(() => apply(rd, distB, 'd', 'b'));
  assert.equal(snap(rd), before, 'd ring untouched by fork');
  assert.throws(() => apply(rd, distA, 'd', 'a'),
    /stale group-key epoch 2/, 'identical distribution stays stale');
  assert.equal(snap(rd), before);
});

test('member-table fork: owner removal vs retained member, both orders', () => {
  // Epoch 1: a,b,d,owner. Branch 1 (owner-signed leave): d removed
  // at epoch 2. Branch 2 (periodic): d retained at epoch 2. A seat
  // on either branch must report group-key-fork for the other --
  // including order 2, where the ownerAuth prevMembers names the
  // other branch's table (mapped to fork, not a generic ownerAuth
  // failure and never stale).
  const applyO = (ring, wire, self, sender) => applyGroupKey(ring, wire, {
    selfName: self, selfX: members[self].xPriv,
    senderEd: members[sender].edPub, expectFrom: sender,
    ownerEd: members.owner.edPub });
  const clone = (ring) => GroupKeyRing.fromJSON(
    JSON.parse(JSON.stringify(ring.toJSON())));
  const setup = () => {
    const ra = new GroupKeyRing('room1'), rb = new GroupKeyRing('room1');
    const init = rotateGroupKey(ra, { from: 'a',
      selfEd: members.a.edPriv, members: xPubs('a', 'b', 'd', 'owner'),
      reason: 'init' });
    applyO(rb, init, 'b', 'a');
    const auth = signMemberChange(memberChangeStatement({
      room: 'room1', epoch: 2, reason: 'leave',
      prevMembers: ['a', 'b', 'd', 'owner'],
      members: ['a', 'b', 'owner'] }), members.owner.edPriv);
    const removed = rotateGroupKey(clone(ra), { from: 'a',
      selfEd: members.a.edPriv, members: xPubs('a', 'b', 'owner'),
      reason: 'leave', ownerAuth: auth, ownerEd: members.owner.edPub });
    const retained = rotateGroupKey(clone(rb), { from: 'b',
      selfEd: members.b.edPriv, members: xPubs('a', 'b', 'd', 'owner'),
      reason: 'periodic' });
    return { rb, removed, retained };
  };
  const snap = (ring) => JSON.stringify(ring.toJSON());
  for (const order of ['removed-first', 'retained-first']) {
    const { rb, removed, retained } = setup();
    const [first, firstFrom, second, secondFrom] =
      order === 'removed-first'
        ? [removed, 'a', retained, 'b'] : [retained, 'b', removed, 'a'];
    applyO(rb, first, 'b', firstFrom);
    assert.equal(rb.currentEpoch, 2, order);
    const before = snap(rb);
    assert.throws(() => applyO(rb, second, 'b', secondFrom),
      (e) => e.code === 'group-key-fork' && e.epoch === 2, order);
    assert.equal(snap(rb), before, order + ': ring untouched');
    // Identical branch again: still stale, not fork.
    assert.throws(() => applyO(rb, first, 'b', firstFrom),
      /stale group-key epoch 2/, order + ': duplicate stays stale');
  }
});

test('auth chain slice1: verified ownerAuth stored both sides, tableEpoch anchors table', () => {
  const ra = new GroupKeyRing('room1'), rb = new GroupKeyRing('room1');
  const applyO = (ring, wire, self) => applyGroupKey(ring, wire, {
    selfName: self, selfX: members[self].xPriv,
    senderEd: members.a.edPub, expectFrom: 'a',
    ownerEd: members.owner.edPub });
  const init = rotateGroupKey(ra, { from: 'a',
    selfEd: members.a.edPriv, members: xPubs('a', 'b', 'owner'),
    reason: 'init' });
  applyO(rb, init, 'b');
  assert.equal(ra.tableEpoch, 1);
  assert.equal(rb.tableEpoch, 1);
  assert.deepEqual(ra.authChain, []); // no ownerAuth on init, nothing stored
  // Same-table periodic: tableEpoch does not move.
  const per = rotateGroupKey(ra, { from: 'a',
    selfEd: members.a.edPriv, members: xPubs('a', 'b', 'owner'),
    reason: 'periodic', ownerEd: members.owner.edPub });
  applyO(rb, per, 'b');
  assert.equal(ra.currentEpoch, 2);
  assert.equal(ra.tableEpoch, 1);
  assert.equal(rb.tableEpoch, 1);
  // Join d with owner signature: both sides store the statement,
  // tableEpoch moves to the change epoch.
  const auth = signMemberChange(memberChangeStatement({
    room: 'room1', epoch: 3, reason: 'join',
    prevMembers: ['a', 'b', 'owner'],
    members: ['a', 'b', 'd', 'owner'],
    fingerprints: { d: 'cd'.repeat(32) } }), members.owner.edPriv);
  const join = rotateGroupKey(ra, { from: 'a',
    selfEd: members.a.edPriv, members: xPubs('a', 'b', 'd', 'owner'),
    reason: 'join', ownerAuth: auth, ownerEd: members.owner.edPub });
  applyO(rb, join, 'b');
  for (const ring of [ra, rb]) {
    assert.equal(ring.tableEpoch, 3);
    assert.equal(ring.authChain.length, 1);
    assert.equal(ring.authChain[0].epoch, 3);
    assert.deepEqual(ring.authChain[0].prevMembers, ['a', 'b', 'owner']);
    assert.deepEqual(ring.authChain[0].members, ['a', 'b', 'd', 'owner']);
    assert.equal(ring.authChain[0].fingerprints.d, 'cd'.repeat(32));
    assert.equal(ring.authChain[0].sig_b64, auth.sig_b64);
  }
  // Stored copy is detached from the caller's auth object.
  auth.members.push('mallory');
  assert.deepEqual(ra.authChain[0].members, ['a', 'b', 'd', 'owner']);
  // Periodic after the change: anchor stays, chain unchanged.
  const per2 = rotateGroupKey(ra, { from: 'a',
    selfEd: members.a.edPriv, members: xPubs('a', 'b', 'd', 'owner'),
    reason: 'periodic', ownerEd: members.owner.edPub });
  applyO(rb, per2, 'b');
  assert.equal(ra.currentEpoch, 4);
  assert.equal(ra.tableEpoch, 3);
  assert.equal(rb.tableEpoch, 3);
  assert.equal(ra.authChain.length, 1);
  // Restart recovery: save/load round-trips chain + anchor.
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-ring-'));
  const file = path.join(dir, 'ring.json');
  ra.save(file);
  const restored = GroupKeyRing.load(file);
  assert.equal(restored.currentEpoch, 4);
  assert.equal(restored.tableEpoch, 3);
  assert.deepEqual(restored.authChain, ra.authChain);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('auth chain slice1: old ring migrates, malformed stored chain/anchor rejected', () => {
  const ra = new GroupKeyRing('room1');
  rotateGroupKey(ra, { from: 'a', selfEd: members.a.edPriv,
    members: xPubs('a', 'b', 'owner'), reason: 'init' });
  rotateGroupKey(ra, { from: 'a', selfEd: members.a.edPriv,
    members: xPubs('a', 'b', 'owner'), reason: 'periodic' });
  const legacy = ra.toJSON();
  delete legacy.tableEpoch;
  delete legacy.authChain;
  const migrated = GroupKeyRing.fromJSON(
    JSON.parse(JSON.stringify(legacy)));
  assert.equal(migrated.currentEpoch, 2);
  assert.equal(migrated.tableEpoch, 2); // conservative: currentEpoch
  assert.deepEqual(migrated.authChain, []);
  // Present-but-malformed is corruption, never a silent downgrade.
  const badChain = ra.toJSON();
  badChain.authChain = [{ epoch: 'x' }];
  assert.throws(() => GroupKeyRing.fromJSON(badChain), /authChain/);
  const badAnchor = ra.toJSON();
  badAnchor.tableEpoch = 99;
  assert.throws(() => GroupKeyRing.fromJSON(badAnchor), /tableEpoch/);
  const nullChain = ra.toJSON();
  nullChain.authChain = null;
  assert.throws(() => GroupKeyRing.fromJSON(nullChain), /authChain/);
});

test('auth chain slice1: chain capped at 16, deduped by epoch, unverified never stored', () => {
  const ra = new GroupKeyRing('room1');
  rotateGroupKey(ra, { from: 'a', selfEd: members.a.edPriv,
    members: xPubs('a', 'b', 'owner'), reason: 'init' });
  // 17 signed table changes (d joins/leaves alternately), epochs 2..18.
  let withD = false;
  for (let epoch = 2; epoch <= 18; epoch++) {
    withD = !withD;
    const prev = withD ? ['a', 'b', 'owner'] : ['a', 'b', 'd', 'owner'];
    const next = withD ? ['a', 'b', 'd', 'owner'] : ['a', 'b', 'owner'];
    const auth = signMemberChange(memberChangeStatement({
      room: 'room1', epoch, reason: withD ? 'join' : 'leave',
      prevMembers: prev, members: next }), members.owner.edPriv);
    rotateGroupKey(ra, { from: 'a', selfEd: members.a.edPriv,
      members: xPubs(...next), reason: withD ? 'join' : 'leave',
      ownerAuth: auth, ownerEd: members.owner.edPub });
  }
  assert.equal(ra.currentEpoch, 18);
  assert.equal(ra.tableEpoch, 18);
  assert.equal(ra.authChain.length, 16);
  assert.equal(ra.authChain[0].epoch, 3); // oldest trimmed
  assert.equal(ra.authChain[15].epoch, 18);
  // Dedupe by epoch on load: duplicate entry collapses.
  const dup = ra.toJSON();
  dup.authChain.push(dup.authChain[15]);
  const restored = GroupKeyRing.fromJSON(JSON.parse(JSON.stringify(dup)));
  assert.equal(restored.authChain.length, 16);
  // Forged auth on a table change: rotation refused, chain untouched.
  const before = JSON.stringify(ra.toJSON());
  const forged = signMemberChange(memberChangeStatement({
    room: 'room1', epoch: 19, reason: 'leave',
    prevMembers: ['a', 'b', 'd', 'owner'],
    members: ['a', 'b', 'owner'] }), members.a.edPriv);
  assert.throws(() => rotateGroupKey(ra, { from: 'a',
    selfEd: members.a.edPriv, members: xPubs('a', 'b', 'owner'),
    reason: 'leave', ownerAuth: forged,
    ownerEd: members.owner.edPub }),
    /member change requires valid owner signature/);
  assert.equal(JSON.stringify(ra.toJSON()), before);
});

// --- auth-chain slice 2: carry + same-table backfill import ---
const applyO2 = (ring, wire, self, sender = 'a') =>
  applyGroupKey(ring, wire, { selfName: self,
    selfX: members[self].xPriv, senderEd: members[sender].edPub,
    expectFrom: sender, ownerEd: members.owner.edPub });
const signedAuth = (room, epoch, reason, prev, next, fps) =>
  signMemberChange(memberChangeStatement({ room, epoch, reason,
    prevMembers: prev, members: next, fingerprints: fps }),
    members.owner.edPriv);
const payloadOf = (wire) =>
  JSON.parse(wire.slice(wire.indexOf('payload=') + 8));

test('auth chain slice2: Lua empty-chain backfill via periodic carry (epoch62)', () => {
  // Lua seat: empty authChain, conservative tableEpoch=62 anchor,
  // six-member table at epoch 62. A periodic distribution carrying
  // the epoch62 entry (five -> six) must backfill her chain.
  const room = 'lua62';
  // Table names use the real test agents; the shape (empty chain,
  // tableEpoch == entry epoch == current epoch) is Lua's.
  const prev5 = ['a', 'b', 'd', 'owner'];
  const next6 = ['a', 'b', 'd', 'owner'];
  const entry62 = signedAuth(room, 62, 'join',
    ['a', 'b', 'owner'], prev5, { d: 'ab'.repeat(32) });
  const sender = new GroupKeyRing(room);
  sender.install(62, Buffer.alloc(32, 7), prev5);
  sender.tableEpoch = 62;
  sender.authChain = [entry62];
  const lua = new GroupKeyRing(room);
  lua.install(62, Buffer.alloc(32, 7), prev5);
  lua.tableEpoch = 62; // conservative anchor, empty chain
  assert.deepEqual(lua.authChain, []);
  const per = rotateGroupKey(sender, { from: 'a',
    selfEd: members.a.edPriv, members: xPubs(...next6),
    reason: 'periodic', ownerEd: members.owner.edPub });
  assert.equal(payloadOf(per).authChain.length, 1);
  assert.equal(payloadOf(per).authChain[0].epoch, 62);
  applyO2(lua, per, 'b');
  assert.equal(lua.currentEpoch, 63);
  assert.equal(lua.tableEpoch, 62);
  assert.equal(lua.authChain.length, 1);
  assert.equal(lua.authChain[0].epoch, 62);
  assert.deepEqual(lua.authChain[0].members, prev5);
  // Direct import form of the same scenario (empty chain, anchor).
  const lua2 = new GroupKeyRing(room);
  lua2.install(62, Buffer.alloc(32, 7), prev5);
  lua2.tableEpoch = 62;
  const r = importAuthChain(lua2, [entry62],
    { room, ownerEd: members.owner.edPub, members: prev5,
      currentEpoch: 62, tableEpoch: 62 });
  assert.equal(r.imported, 1);
  assert.equal(lua2.authChain[0].epoch, 62);
});

test('auth chain slice2: historical gap fill by adjacency, bad entries reject', () => {
  const room = 'gapfill';
  const t0 = ['a', 'b', 'owner'], t1 = ['a', 'b', 'd', 'owner'];
  const e10 = signedAuth(room, 10, 'join', t0, t1);
  const e20 = signedAuth(room, 20, 'leave', t1, t0);
  const e30 = signedAuth(room, 30, 'join', t0, t1);
  const ring = new GroupKeyRing(room);
  ring.install(30, Buffer.alloc(32, 1), t1);
  ring.tableEpoch = 30;
  ring.authChain = [e10, e30]; // gap at 20
  const ctx = { room, ownerEd: members.owner.edPub, members: t1,
    currentEpoch: 30, tableEpoch: 30 };
  const r = importAuthChain(ring, [e20], ctx);
  assert.equal(r.imported, 1);
  assert.deepEqual(ring.authChain.map((e) => e.epoch), [10, 20, 30]);
  // Forged signature (shape valid): never enters the chain.
  const forged = signMemberChange(memberChangeStatement({
    room, epoch: 25, reason: 'leave', prevMembers: t1,
    members: t0 }), members.a.edPriv);
  const r2 = importAuthChain(ring, [forged], ctx);
  assert.equal(r2.imported, 0);
  assert.equal(r2.rejected[0].reason, 'signature');
  assert.deepEqual(ring.authChain.map((e) => e.epoch), [10, 20, 30]);
  // Unknown field and bad fingerprint reject with reason codes.
  const unknown = { ...e20, epoch: 26, extra: 1 };
  assert.equal(importAuthChain(ring, [unknown], ctx)
    .rejected[0].reason, 'unknown-field');
  const badFp = signedAuth(room, 27, 'join', t0, t1,
    { a: 'ab'.repeat(32) }); // a is not added/removed
  assert.equal(importAuthChain(ring, [badFp], ctx)
    .rejected[0].reason, 'fingerprint');
  const badFp2 = signedAuth(room, 28, 'join', t0, t1, { d: 'xyz' });
  assert.equal(importAuthChain(ring, [badFp2], ctx)
    .rejected[0].reason, 'fingerprint');
});

test('auth chain slice2: same-epoch fork import first-wins, future/replay reject', () => {
  const room = 'forkimport';
  const t0 = ['a', 'b', 'owner'], t1 = ['a', 'b', 'd', 'owner'];
  const held = signedAuth(room, 62, 'join', t0, t1);
  const ring = new GroupKeyRing(room);
  ring.install(62, Buffer.alloc(32, 2), t1);
  ring.tableEpoch = 62;
  ring.authChain = [held];
  const ctx = { room, ownerEd: members.owner.edPub, members: t1,
    currentEpoch: 62, tableEpoch: 62 };
  const forkBefore = authChainStats(room).fork;
  // Different signed content at the held epoch: no overwrite.
  const rival = signedAuth(room, 62, 'leave',
    ['a', 'b', 'd', 'owner', 'x9'].sort(), t1);
  const r = importAuthChain(ring, [rival], ctx);
  assert.equal(r.imported, 0);
  assert.equal(r.rejected[0].reason, 'same-epoch-fork');
  assert.deepEqual(ring.authChain, [held]);
  assert.equal(authChainStats(room).fork, forkBefore + 1);
  // Identical duplicate: ignored, no fork.
  assert.equal(importAuthChain(ring, [held], ctx).imported, 0);
  assert.equal(authChainStats(room).fork, forkBefore + 1);
  // Future epoch entry rejects.
  const future = signedAuth(room, 63, 'leave', t1, t0);
  assert.equal(importAuthChain(ring, [future], ctx)
    .rejected[0].reason, 'epoch-future');
  // Fresh/empty chain replaying an old statement rejects: single
  // entry, members == current table but epoch != tableEpoch.
  const fresh = new GroupKeyRing(room);
  fresh.install(62, Buffer.alloc(32, 2), t1);
  fresh.tableEpoch = 62;
  const old = signedAuth(room, 57, 'join', t0, t1);
  const rr = importAuthChain(fresh, [old], ctx);
  assert.equal(rr.imported, 0);
  assert.equal(rr.rejected[0].reason, 'adjacency');
  assert.deepEqual(fresh.authChain, []);
  // Old statement ending at a different table also rejects.
  const old2 = signedAuth(room, 40, 'leave', t1, t0);
  assert.equal(importAuthChain(fresh, [old2], ctx).imported, 0);
  assert.deepEqual(fresh.authChain, []);
});

test('auth chain slice2: swap fingerprints canonical, legacy order dual-verifies and captures', () => {
  const room = 'swaproom';
  // Swap added=zzz removed=aaa: canonical fingerprints key order
  // is sorted (aaa before zzz) on both signer implementations.
  const stmt = memberChangeStatement({ room, epoch: 2,
    reason: 'leave', prevMembers: ['aaa', 'b', 'owner'],
    members: ['b', 'owner', 'zzz'],
    fingerprints: { zzz: 'cd'.repeat(32), aaa: 'ab'.repeat(32) } });
  assert.deepEqual(Object.keys(stmt.fingerprints), ['aaa', 'zzz']);
  assert.deepEqual(stmt.added, ['zzz']);
  assert.deepEqual(stmt.removed, ['aaa']);
  const canonicalAuth = signMemberChange(stmt, members.owner.edPriv);
  verifyMemberChange(canonicalAuth,
    { room, epoch: 2, reason: 'leave',
      prevMembers: ['aaa', 'b', 'owner'],
      members: ['b', 'owner', 'zzz'] }, members.owner.edPub);
  // Legacy signed bytes: fingerprints inserted added-then-removed
  // ({zzz,aaa}). Dual verify accepts, capture stores canonical
  // form, and the stored copy still verifies afterwards.
  const legacyStmt = { ...stmt,
    fingerprints: { zzz: 'cd'.repeat(32), aaa: 'ab'.repeat(32) } };
  const legacyAuth = { ...legacyStmt,
    sig_b64: c.sign(null, Buffer.from(JSON.stringify(legacyStmt)),
      members.owner.edPriv).toString('base64') };
  verifyMemberChange(legacyAuth,
    { room, epoch: 2, reason: 'leave',
      prevMembers: ['aaa', 'b', 'owner'],
      members: ['b', 'owner', 'zzz'] }, members.owner.edPub);
  // Unknown field on a statement rejects verification outright.
  assert.throws(() => verifyMemberChange(
    { ...canonicalAuth, smuggled: true },
    { room, epoch: 2, reason: 'leave',
      prevMembers: ['aaa', 'b', 'owner'],
      members: ['b', 'owner', 'zzz'] }, members.owner.edPub),
    /member change requires valid owner signature/);
  // Capture through a real rotation: aaa/b/owner -> b/d/owner is
  // the same shape with real keys (added d, removed aaa needs aaa
  // key; use prev a/b/owner -> b/d/owner, added d removed a).
  const ra = new GroupKeyRing(room), rb = new GroupKeyRing(room);
  const init = rotateGroupKey(ra, { from: 'a',
    selfEd: members.a.edPriv, members: xPubs('a', 'b', 'owner'),
    reason: 'init' });
  applyO2(rb, init, 'b');
  const swapStmt = memberChangeStatement({ room, epoch: 2,
    reason: 'leave', prevMembers: ['a', 'b', 'owner'],
    members: ['b', 'd', 'owner'],
    fingerprints: { d: 'cd'.repeat(32), a: 'ab'.repeat(32) } });
  const legacySwap = { ...swapStmt,
    fingerprints: { d: 'cd'.repeat(32), a: 'ab'.repeat(32) } };
  const legacySwapAuth = { ...legacySwap,
    sig_b64: c.sign(null, Buffer.from(JSON.stringify(legacySwap)),
      members.owner.edPriv).toString('base64') };
  const dist = rotateGroupKey(ra, { from: 'b',
    selfEd: members.b.edPriv, members: xPubs('b', 'd', 'owner'),
    reason: 'leave', ownerAuth: legacySwapAuth,
    ownerEd: members.owner.edPub });
  applyO2(rb, dist, 'b', 'b');
  for (const ring of [ra, rb]) {
    assert.equal(ring.authChain.length, 1);
    assert.deepEqual(Object.keys(ring.authChain[0].fingerprints),
      ['a', 'd']); // stored canonical
  }
  // Carried on the distribution and re-importable elsewhere.
  assert.equal(payloadOf(dist).authChain.length, 1);
  const rc = new GroupKeyRing(room);
  rc.install(2, Buffer.alloc(32, 3), ['b', 'd', 'owner']);
  rc.tableEpoch = 2;
  const r = importAuthChain(rc, payloadOf(dist).authChain,
    { room, ownerEd: members.owner.edPub,
      members: ['b', 'd', 'owner'], currentEpoch: 2, tableEpoch: 2 });
  assert.equal(r.imported, 1);
});

test('auth chain slice2: compromise table change captures, fresh-ring bound', () => {
  const room = 'compromise-room';
  const ra = new GroupKeyRing(room), rb = new GroupKeyRing(room);
  const init = rotateGroupKey(ra, { from: 'a',
    selfEd: members.a.edPriv, members: xPubs('a', 'b', 'd', 'owner'),
    reason: 'init' });
  applyO2(rb, init, 'b');
  // Compromise rotation removing d, statement reason=compromise.
  const auth = signedAuth(room, 2, 'compromise',
    ['a', 'b', 'd', 'owner'], ['a', 'b', 'owner']);
  const dist = rotateGroupKey(ra, { from: 'a',
    selfEd: members.a.edPriv, members: xPubs('a', 'b', 'owner'),
    reason: 'compromise', ownerAuth: auth,
    ownerEd: members.owner.edPub });
  applyO2(rb, dist, 'b');
  for (const ring of [ra, rb]) {
    assert.equal(ring.authChain.length, 1);
    assert.equal(ring.authChain[0].reason, 'compromise');
  }
  // Fresh ring (prev empty) applying a join distribution stores
  // the statement via its own prevMembers, bounded to the
  // installed table/epoch.
  const room2 = 'fresh-room';
  const rs = new GroupKeyRing(room2);
  rs.install(5, Buffer.alloc(32, 4), ['a', 'b', 'owner']);
  rs.tableEpoch = 5;
  const joinAuth = signedAuth(room2, 6, 'join',
    ['a', 'b', 'owner'], ['a', 'b', 'd', 'owner']);
  const joinDist = rotateGroupKey(rs, { from: 'a',
    selfEd: members.a.edPriv, members: xPubs('a', 'b', 'd', 'owner'),
    reason: 'join', ownerAuth: joinAuth,
    ownerEd: members.owner.edPub });
  const fresh = new GroupKeyRing(room2); // prev table empty
  applyO2(fresh, joinDist, 'b');
  assert.equal(fresh.currentEpoch, 6);
  assert.equal(fresh.authChain.length, 1);
  assert.equal(fresh.authChain[0].epoch, 6);
  assert.deepEqual(fresh.authChain[0].prevMembers,
    ['a', 'b', 'owner']);
});

test('auth chain slice2: diverged table with chain still rejected + counted', () => {
  const room = 'diverged-room';
  const ra = new GroupKeyRing(room), rb = new GroupKeyRing(room);
  const init = rotateGroupKey(ra, { from: 'a',
    selfEd: members.a.edPriv, members: xPubs('a', 'b', 'owner'),
    reason: 'init' });
  applyO2(rb, init, 'b');
  // Sender chain has the join entry; receiver table is the old
  // table and the periodic distribution (new table, no ownerAuth
  // for the change) must still reject -- no chain catch-up yet.
  const joinAuth = signedAuth(room, 2, 'join',
    ['a', 'b', 'owner'], ['a', 'b', 'd', 'owner']);
  const sender = new GroupKeyRing(room);
  sender.install(2, Buffer.alloc(32, 5), ['a', 'b', 'd', 'owner']);
  sender.tableEpoch = 2;
  sender.authChain = [joinAuth];
  const per = rotateGroupKey(sender, { from: 'a',
    selfEd: members.a.edPriv, members: xPubs('a', 'b', 'd', 'owner'),
    reason: 'periodic', ownerEd: members.owner.edPub });
  assert.equal(payloadOf(per).authChain.length, 1);
  const before = authChainStats(room).divergedWithChain;
  assert.throws(() => applyO2(rb, per, 'b'),
    /member change requires valid owner signature/);
  assert.equal(rb.currentEpoch, 1);
  assert.deepEqual(rb.members, ['a', 'b', 'owner']);
  assert.deepEqual(rb.authChain, []);
  assert.equal(authChainStats(room).divergedWithChain, before + 1);
});

test('auth chain slice3: catch-up proof single/multi step, gaps reject', () => {
  const room = 'catchup-room';
  const t0 = ['a', 'b', 'owner'], t1 = ['a', 'b', 'd', 'owner'];
  const t2 = ['a', 'b', 'd', 'owner', 'x9'];
  const t3 = ['b', 'd', 'owner', 'x9'];
  const fpA = '11'.repeat(32), fpB = '22'.repeat(32);
  const fpO = '33'.repeat(32);
  const fpD = 'ab'.repeat(32), fpX = 'cd'.repeat(32);
  const fromFps = { a: fpA, b: fpB, owner: fpO };
  const knownT1 = { ...fromFps, d: fpD };
  const knownT2 = { ...knownT1, x9: fpX };
  const knownT3 = { b: fpB, d: fpD, owner: fpO, x9: fpX };
  const e6 = signedAuth(room, 6, 'join', t0, t1, { d: fpD });
  const e8 = signedAuth(room, 8, 'join', t1, t2, { x9: fpX });
  const e9 = signedAuth(room, 9, 'leave', t2, t3, { a: fpA });
  const base = { room, ownerEd: members.owner.edPub,
    fromMembers: t0, fromTableEpoch: 5, fromFingerprints: fromFps };
  // Single step: installed table t0 at tableEpoch 5, target t1
  // at tableEpoch 6. Returned fingerprints cover the whole
  // target table, owner and continuing members included.
  const one = verifyAuthChainCatchup({ ...base, toMembers: t1,
    toTableEpoch: 6, knownFingerprints: knownT1, entries: [e6] });
  assert.equal(one.ok, true);
  assert.deepEqual(one.entries.map((e) => e.epoch), [6]);
  assert.deepEqual(one.fingerprints, knownT1);
  // Returned entries/fingerprints are detached copies.
  one.entries[0].members.push('zzz');
  one.fingerprints.d = 'ef'.repeat(32);
  assert.deepEqual(e6.members, t1);
  assert.equal(knownT1.d, fpD);
  // Multi-step with periodic epoch-number gaps (6, 8, 9): table
  // adjacency is continuous and the last step is exactly the
  // claimed toTableEpoch, so the proof holds.
  const multi = verifyAuthChainCatchup({ ...base, toMembers: t3,
    toTableEpoch: 9, knownFingerprints: knownT3,
    entries: [e6, e8, e9] });
  assert.equal(multi.ok, true);
  assert.deepEqual(multi.entries.map((e) => e.epoch), [6, 8, 9]);
  assert.deepEqual(multi.fingerprints, knownT3);
  // Epoch inflation / replay: the same segment ending at the
  // right table but before the claimed toTableEpoch rejects --
  // a periodic epoch after the last change does not extend the
  // proof to a newer tableEpoch.
  assert.equal(verifyAuthChainCatchup({ ...base, toMembers: t3,
    toTableEpoch: 10, knownFingerprints: knownT3,
    entries: [e6, e8, e9] }).reason, 'tail');
  assert.equal(verifyAuthChainCatchup({ ...base, toMembers: t1,
    toTableEpoch: 10, knownFingerprints: knownT1,
    entries: [e6] }).reason, 'tail');
  // A claimed toTableEpoch before the last step also rejects
  // (the step lies past the claimed target tableEpoch).
  assert.equal(verifyAuthChainCatchup({ ...base, toMembers: t3,
    toTableEpoch: 7, knownFingerprints: knownT3,
    entries: [e6, e8, e9] }).reason, 'epoch-order');
  // Gap chain: the t1 -> t2 step is missing, so e9 does not
  // adjoin e6 even though anchor and tail both match. A stored
  // chain with this gap must never prove the jump.
  const gap = verifyAuthChainCatchup({ ...base, toMembers: t3,
    toTableEpoch: 9, knownFingerprints: knownT3,
    entries: [e6, e9] });
  assert.deepEqual([gap.ok, gap.reason, gap.index],
    [false, 'adjacency', 1]);
  // Tail mismatch: segment ends at t1, target claims t2 at 8.
  const tail = verifyAuthChainCatchup({ ...base, toMembers: t2,
    toTableEpoch: 8, knownFingerprints: knownT2, entries: [e6] });
  assert.deepEqual([tail.ok, tail.reason], [false, 'tail']);
  // Anchor failure: first step starts from t1, installed is t0.
  const anchor = verifyAuthChainCatchup({ ...base, toMembers: t2,
    toTableEpoch: 8, knownFingerprints: knownT2, entries: [e8] });
  assert.deepEqual([anchor.ok, anchor.reason], [false, 'anchor']);
  // Signature tamper: flip one signature character (still
  // well-formed base64 of the right length).
  const tampered = { ...e6, sig_b64:
    (e6.sig_b64[0] === 'A' ? 'B' : 'A') + e6.sig_b64.slice(1) };
  const sig = verifyAuthChainCatchup({ ...base, toMembers: t1,
    toTableEpoch: 6, knownFingerprints: knownT1,
    entries: [tampered] });
  assert.deepEqual([sig.ok, sig.reason], [false, 'signature']);
  // Signed by a member instead of the owner: same rejection.
  const forged = signMemberChange(memberChangeStatement({
    room, epoch: 6, reason: 'join', prevMembers: t0, members: t1,
    fingerprints: { d: fpD } }), members.a.edPriv);
  assert.equal(verifyAuthChainCatchup({ ...base, toMembers: t1,
    toTableEpoch: 6, knownFingerprints: knownT1,
    entries: [forged] }).reason, 'signature');
  // Epochs not strictly ascending as presented: never sorted
  // into compliance. A stale step at/below the installed
  // tableEpoch and a non-advancing target also reject.
  assert.equal(verifyAuthChainCatchup({ ...base, toMembers: t2,
    toTableEpoch: 8, knownFingerprints: knownT2,
    entries: [e8, e6] }).reason, 'epoch-order');
  const stale = signedAuth(room, 4, 'join', t0, t1, { d: fpD });
  assert.equal(verifyAuthChainCatchup({ ...base, toMembers: t1,
    toTableEpoch: 6, knownFingerprints: knownT1,
    entries: [stale] }).reason, 'epoch-order');
  assert.equal(verifyAuthChainCatchup({ ...base, toMembers: t0,
    toTableEpoch: 5, knownFingerprints: fromFps,
    entries: [e6] }).reason, 'epoch-order');
});

test('auth chain slice3: catch-up fingerprints cover whole target', () => {
  const room = 'catchup-room2';
  const t0 = ['a', 'b', 'owner'], t1 = ['a', 'b', 'd', 'owner'];
  const fpA = '11'.repeat(32), fpB = '22'.repeat(32);
  const fpO = '33'.repeat(32), fpD = 'ab'.repeat(32);
  const fpD2 = 'ef'.repeat(32);
  const fromFps = { a: fpA, b: fpB, owner: fpO };
  const knownT1 = { ...fromFps, d: fpD };
  const e6 = signedAuth(room, 6, 'join', t0, t1, { d: fpD });
  const base = { room, ownerEd: members.owner.edPub,
    fromMembers: t0, fromTableEpoch: 5, fromFingerprints: fromFps,
    toMembers: t1, toTableEpoch: 6, knownFingerprints: knownT1 };
  // Legacy statement without fingerprints: an added member
  // without a fingerprint cannot prove a jump, and neither can
  // a removal without the removed member's fingerprint.
  const noFp = signedAuth(room, 6, 'join', t0, t1);
  assert.equal(verifyAuthChainCatchup({ ...base,
    entries: [noFp] }).reason, 'fingerprint');
  const leaveNoFp = signedAuth(room, 7, 'leave', t1, t0);
  assert.equal(verifyAuthChainCatchup({ ...base,
    fromMembers: t1, fromTableEpoch: 6,
    fromFingerprints: knownT1, toMembers: t0, toTableEpoch: 7,
    knownFingerprints: fromFps, entries: [leaveNoFp] }).reason,
    'fingerprint');
  const leave = signedAuth(room, 7, 'leave', t1, t0, { d: fpD });
  assert.equal(verifyAuthChainCatchup({ ...base,
    fromMembers: t1, fromTableEpoch: 6,
    fromFingerprints: knownT1, toMembers: t0, toTableEpoch: 7,
    knownFingerprints: fromFps, entries: [leave] }).ok, true);
  // Added under-reported: the signed statement claims added=[]
  // while members gains d. Added is derived from the tables,
  // so the self-report mismatch rejects before any trust.
  const under = signMemberChange({ ...memberChangeStatement({
    room, epoch: 6, reason: 'join', prevMembers: t0, members: t1,
    fingerprints: { d: fpD } }), added: [] },
    members.owner.edPriv);
  assert.equal(verifyAuthChainCatchup({ ...base,
    entries: [under] }).reason, 'shape');
  // Fingerprint sets must cover exactly their tables: missing
  // owner, missing added, extra name, malformed value, and an
  // installed set missing a continuing member all reject.
  const { owner: _o, ...knownNoOwner } = knownT1;
  assert.equal(verifyAuthChainCatchup({ ...base,
    knownFingerprints: knownNoOwner, entries: [e6] }).reason,
    'fingerprint');
  assert.equal(verifyAuthChainCatchup({ ...base,
    knownFingerprints: fromFps, entries: [e6] }).reason,
    'fingerprint');
  assert.equal(verifyAuthChainCatchup({ ...base,
    knownFingerprints: { ...knownT1, x9: fpD },
    entries: [e6] }).reason, 'fingerprint');
  assert.equal(verifyAuthChainCatchup({ ...base,
    knownFingerprints: { ...knownT1, b: 'not-hex' },
    entries: [e6] }).reason, 'fingerprint');
  const { b: _b, ...fromNoB } = fromFps;
  assert.equal(verifyAuthChainCatchup({ ...base,
    fromFingerprints: fromNoB, entries: [e6] }).reason,
    'fingerprint');
  // Whole-target consistency, not only additions: a continuing
  // member (b) or the owner presenting a different fingerprint
  // is a rekey the chain does not prove, and an added member
  // whose presented fingerprint differs from its statement
  // rejects too.
  assert.equal(verifyAuthChainCatchup({ ...base,
    knownFingerprints: { ...knownT1, b: fpD },
    entries: [e6] }).reason, 'fingerprint');
  assert.equal(verifyAuthChainCatchup({ ...base,
    knownFingerprints: { ...knownT1, owner: fpD },
    entries: [e6] }).reason, 'fingerprint');
  assert.equal(verifyAuthChainCatchup({ ...base,
    knownFingerprints: { ...knownT1, d: fpD2 },
    entries: [e6] }).reason, 'fingerprint');
  // Removed fingerprint must match the fingerprint held in the
  // table being left.
  const leaveWrongFp = signedAuth(room, 7, 'leave', t1, t0,
    { d: fpD2 });
  assert.equal(verifyAuthChainCatchup({ ...base,
    fromMembers: t1, fromTableEpoch: 6,
    fromFingerprints: knownT1, toMembers: t0, toTableEpoch: 7,
    knownFingerprints: fromFps,
    entries: [leaveWrongFp] }).reason, 'fingerprint');
  // Removed then re-added under the same name with a different
  // fingerprint: the re-add statement binds the new fingerprint
  // (proof holds with the new one, rejects if the caller still
  // presents the old incarnation's fingerprint, and rejects
  // when the re-add carries no fingerprint).
  const rejoin = signedAuth(room, 8, 'join', t0, t1, { d: fpD2 });
  const readd = { ...base, fromMembers: t1, fromTableEpoch: 6,
    fromFingerprints: knownT1, toTableEpoch: 8,
    entries: [leave, rejoin] };
  const readded = verifyAuthChainCatchup({ ...readd,
    knownFingerprints: { ...fromFps, d: fpD2 } });
  assert.equal(readded.ok, true);
  assert.equal(readded.fingerprints.d, fpD2);
  assert.equal(verifyAuthChainCatchup({ ...readd,
    knownFingerprints: knownT1 }).reason, 'fingerprint');
  const rejoinNoFp = signedAuth(room, 8, 'join', t0, t1);
  assert.equal(verifyAuthChainCatchup({ ...readd,
    entries: [leave, rejoinNoFp],
    knownFingerprints: { ...fromFps, d: fpD2 } }).reason,
    'fingerprint');
});

test('auth chain slice3: catch-up fork vs duplicate, purity', () => {
  const room = 'catchup-room3';
  const t0 = ['a', 'b', 'owner'], t1 = ['a', 'b', 'd', 'owner'];
  const t2 = ['a', 'b', 'd', 'owner', 'x9'];
  const tx = ['a', 'b', 'owner', 'x9'];
  const fpA = '11'.repeat(32), fpB = '22'.repeat(32);
  const fpO = '33'.repeat(32);
  const fpD = 'ab'.repeat(32), fpX = 'cd'.repeat(32);
  const fromFps = { a: fpA, b: fpB, owner: fpO };
  const knownT1 = { ...fromFps, d: fpD };
  const knownT2 = { ...knownT1, x9: fpX };
  const knownTx = { ...fromFps, x9: fpX };
  const e6 = signedAuth(room, 6, 'join', t0, t1, { d: fpD });
  const base = { room, ownerEd: members.owner.edPub,
    fromMembers: t0, fromTableEpoch: 5, fromFingerprints: fromFps,
    toMembers: t1, toTableEpoch: 6, knownFingerprints: knownT1 };
  // Fork anchor: installed table is t0 at tableEpoch 6, but the
  // epoch-6 statement names t1 -- same epoch, different table.
  const forkAnchor = verifyAuthChainCatchup({ ...base,
    fromTableEpoch: 6, toTableEpoch: 7, entries: [e6] });
  assert.deepEqual([forkAnchor.ok, forkAnchor.reason,
    forkAnchor.index], [false, 'fork', 0]);
  // Anchor replay: installed table is already t1 at tableEpoch
  // 6; presenting the statement that installed it is a
  // duplicate, not a catch-up step.
  assert.equal(verifyAuthChainCatchup({ ...base,
    fromMembers: t1, fromTableEpoch: 6,
    fromFingerprints: knownT1, toMembers: t2, toTableEpoch: 8,
    knownFingerprints: knownT2, entries: [e6] }).reason,
    'duplicate');
  // Endpoint fork: target claims the installed tableEpoch with
  // a different table.
  assert.equal(verifyAuthChainCatchup({ ...base,
    toTableEpoch: 5, entries: [e6] }).reason, 'fork');
  // Target-epoch fork: the entry at toTableEpoch names a
  // different table than the claimed target.
  assert.equal(verifyAuthChainCatchup({ ...base, toMembers: tx,
    knownFingerprints: knownTx, entries: [e6] }).reason, 'fork');
  // Exact duplicate entry vs same-epoch conflict: a repeat is
  // 'duplicate'; a different statement at the same epoch (other
  // table, or same table with another fingerprint) is 'fork'.
  const dup = verifyAuthChainCatchup({ ...base,
    entries: [e6, e6] });
  assert.deepEqual([dup.ok, dup.reason, dup.index],
    [false, 'duplicate', 1]);
  const e6Fork = signedAuth(room, 6, 'join', t0, tx, { x9: fpX });
  const conflict = verifyAuthChainCatchup({ ...base,
    entries: [e6, e6Fork] });
  assert.deepEqual([conflict.ok, conflict.reason, conflict.index],
    [false, 'fork', 1]);
  const e6AltFp = signedAuth(room, 6, 'join', t0, t1,
    { d: 'ef'.repeat(32) });
  assert.equal(verifyAuthChainCatchup({ ...base,
    entries: [e6, e6AltFp] }).reason, 'fork');
  // Wrong room statement, ownerless step, empty/oversized
  // segment, and a same-table "change" all reject.
  const wrongRoom = signedAuth('other-room', 6, 'join', t0, t1,
    { d: fpD });
  assert.equal(verifyAuthChainCatchup({ ...base,
    entries: [wrongRoom] }).reason, 'room-mismatch');
  const ownerless = signedAuth(room, 6, 'leave', t0,
    ['a', 'b', 'd'], { d: fpD, owner: fpO });
  const back = signedAuth(room, 7, 'join', ['a', 'b', 'd'], t1,
    { owner: fpO });
  assert.equal(verifyAuthChainCatchup({ ...base, toTableEpoch: 7,
    entries: [ownerless, back] }).reason, 'owner-missing');
  assert.equal(verifyAuthChainCatchup({ ...base,
    entries: [] }).reason, 'empty-chain');
  assert.equal(verifyAuthChainCatchup({ ...base,
    entries: Array(17).fill(e6) }).reason, 'chain-too-long');
  const noChange = signedAuth(room, 6, 'join', t0, t0);
  assert.equal(verifyAuthChainCatchup({ ...base, toMembers: t0,
    knownFingerprints: fromFps,
    entries: [noChange] }).reason, 'no-change');
  assert.equal(verifyAuthChainCatchup({ ...base, ownerEd: null,
    entries: [e6] }).reason, 'owner-key-missing');
  assert.equal(verifyAuthChainCatchup(null).reason, 'shape');
  // The old group-key-epoch interface is gone: fromEpoch/toEpoch
  // are unknown fields, and toTableEpoch/knownFingerprints are
  // required, so binding to currentEpoch cannot sneak back in.
  assert.equal(verifyAuthChainCatchup({ ...base, fromEpoch: 5,
    entries: [e6] }).reason, 'unknown-field');
  const { toTableEpoch: _t, ...noToTableEpoch } = base;
  assert.equal(verifyAuthChainCatchup({ ...noToTableEpoch,
    entries: [e6] }).reason, 'shape');
  const { knownFingerprints: _k, ...noKnown } = base;
  assert.equal(verifyAuthChainCatchup({ ...noKnown,
    entries: [e6] }).reason, 'shape');
  // Purity: params/entries byte-identical after the call and no
  // auth-chain stats are noted (zero side effects).
  const params = { ...base, entries: [e6] };
  const beforeParams = JSON.stringify(params);
  const beforeStats = JSON.stringify(authChainStats(room));
  assert.equal(verifyAuthChainCatchup(params).ok, true);
  assert.equal(JSON.stringify(params), beforeParams);
  assert.equal(JSON.stringify(authChainStats(room)), beforeStats);
});

test('auth chain slice2: wire trim drops oldest, stats reason codes only', () => {
  const room = 'wire-room';
  const big = Array.from({ length: 16 }, (_, i) => ({
    epoch: i + 1, blob: 'x'.repeat(100 * 1024) }));
  const trimmed = trimAuthChainForWire(
    { v: 1, kind: 'group-key', room }, big, room);
  assert.ok(trimmed.length < 16);
  assert.ok(trimmed[0].epoch > 1); // oldest dropped first
  const wireLen = ('payload=' + JSON.stringify(
    { v: 1, kind: 'group-key', room, authChain: trimmed,
      sig_b64: 'A'.repeat(88) })).length;
  assert.ok(wireLen <= 1024 * 1024);
  assert.ok(authChainStats(room).truncated > 0);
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
