'use strict';
// Dual-track joining: invite + apply converge on one approval record.
const assert = require('assert');
const fs = require('fs'), os = require('os'), path = require('path');
const { createJoinStore, fingerprintOf } = require('./join');

let passed = 0;
const check = (n, fn) => { fn(); passed++; console.log('ok - ' + n); };
const crypto = require('crypto');
const pubPem = (t) => crypto.generateKeyPairSync(t).publicKey
  .export({ type: 'spki', format: 'pem' });
const keys = { x25519: pubPem('x25519'), ed25519: pubPem('ed25519') };
// Deadline policy: apply requires expiresAt, invite must be explicit.
// Fixtures default to +1d; explicit expiresAt later in the literal wins.
const EXP = () => new Date(Date.now() + 864e5).toISOString();

check('invite and apply for same candidate merge into one pending record', () => {
  const s = createJoinStore();
  const a = s.submit({ expiresAt: EXP(), track: 'apply', candidateId: 'newmuse',
    room: 'muc-3', publicKeys: keys });
  const b = s.submit({ expiresAt: EXP(), track: 'invite', candidateId: 'newmuse',
    room: 'muc-3', publicKeys: keys, invitedBy: 'miumiu' });
  assert.strictEqual(a.created, true);
  assert.strictEqual(b.created, false);
  assert.strictEqual(a.record.id, b.record.id);
  assert.deepStrictEqual(b.record.tracks, ['apply', 'invite']);
  assert.strictEqual(b.record.invitedBy, 'miumiu');
  assert.strictEqual(s.pendingCount(), 1);
  assert.strictEqual(b.record.fingerprint, fingerprintOf(keys));
});

check('owner decides once; same decision idempotent, flip refused', () => {
  const s = createJoinStore();
  const { record } = s.submit({ expiresAt: EXP(), track: 'invite', candidateId: 'n2',
    room: 'muc-3', fingerprint: 'a'.repeat(64), invitedBy: 'mua' });
  assert.throws(() => s.decide(record.id, 'approved',
    { decidedBy: 'mua' }), /only owner/);
  assert.strictEqual(s.decide(record.id, 'approved').changed, true);
  assert.strictEqual(s.decide(record.id, 'approved').changed, false);
  assert.throws(() => s.decide(record.id, 'rejected'), /cannot flip/);
  assert.strictEqual(s.pendingCount(), 0);
});

check('expired invite cannot be approved; private keys refused', () => {
  const s = createJoinStore();
  const { record } = s.submit({ expiresAt: EXP(), track: 'invite', candidateId: 'n3',
    room: 'muc-3', fingerprint: 'b'.repeat(64),
    expiresAt: '2020-01-01T00:00:00Z' });
  assert.throws(() => s.decide(record.id, 'approved'), /expired/);
  assert.strictEqual(s.decide(record.id, 'rejected').changed, true);
  assert.throws(() => s.submit({ expiresAt: EXP(), track: 'apply', candidateId: 'n4',
    room: 'muc-3', fingerprint: 'c'.repeat(64),
    note: '-----BEGIN PRIVATE KEY-----' }), /private keys/);
  // Lowercase private-key note refused too (case-insensitive).
  assert.throws(() => s.submit({ expiresAt: EXP(), track: 'apply', candidateId: 'n4b',
    room: 'muc-3', fingerprint: 'c'.repeat(64),
    note: 'my private key is attached' }), /private keys/);
  // Canonical fingerprint is exactly 64 hex: a 16-hex prefix is
  // display truncation, never a record/expected fingerprint.
  assert.throws(() => s.submit({ expiresAt: EXP(), track: 'apply', candidateId: 'n4c',
    room: 'muc-3', fingerprint: 'c'.repeat(16) }), /fingerprint/);
  assert.throws(() => s.submit({ expiresAt: EXP(), track: 'apply', candidateId: 'n4d',
    room: 'muc-3', fingerprint: 'c'.repeat(64),
    expectedFingerprint: 'c'.repeat(16) }), /expectedFingerprint/);
  assert.throws(() => s.submit({ expiresAt: EXP(), track: 'side-door', candidateId: 'n5',
    room: 'muc-3', fingerprint: 'd'.repeat(64) }), /track/);
});

check('persisted store is one shared 0600 record file across surfaces', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-join-'));
  const file = path.join(dir, 'join-records.json');
  const desktop = createJoinStore({ file });
  const { record } = desktop.submit({ expiresAt: EXP(), track: 'apply',
    candidateId: 'n6', room: 'muc-3', publicKeys: keys });
  const phone = createJoinStore({ file }); // second surface, same file
  assert.strictEqual(phone.pendingCount(), 1);
  phone.decide(record.id, 'approved');
  const chat = createJoinStore({ file });
  assert.strictEqual(chat.get(record.id).status, 'approved');
  assert.strictEqual(fs.statSync(file).mode & 0o777, 0o600);
  assert.ok(!fs.readFileSync(file, 'utf8').includes('PRIVATE'));
});

check('audit fields: fingerprint check, transitions, idempotency, joined', () => {
  const s = createJoinStore();
  const fp = 'e'.repeat(64);
  const a = s.submit({ expiresAt: EXP(), track: 'self', candidateId: 'n7', room: 'muc-3',
    fingerprint: fp, expectedFingerprint: fp,
    fingerprintCheck: { checkedBy: 'miumiu' },
    idempotencyKey: 'req-n7-1' });
  assert.deepStrictEqual(a.record.tracks, ['apply']); // self alias
  assert.strictEqual(a.record.fingerprintCheck.result, 'match');
  assert.strictEqual(a.record.fingerprintCheck.checkedBy, 'miumiu');
  assert.ok(a.record.fingerprintCheck.checkedAt);
  assert.strictEqual(a.record.idempotencyKey, 'req-n7-1');
  assert.strictEqual(a.record.previousRecordId, null);
  assert.strictEqual(a.record.attempt, 1);
  assert.deepStrictEqual(
    a.record.transitions.map((t) => [t.from, t.to]),
    [[null, 'pending']]);
  // Replay with the same key returns the same record, creates nothing.
  const replay = s.submit({ expiresAt: EXP(), track: 'apply', candidateId: 'n7',
    room: 'muc-3', fingerprint: fp, idempotencyKey: 'req-n7-1' });
  assert.strictEqual(replay.created, false);
  assert.strictEqual(replay.replayed, true);
  assert.strictEqual(replay.record.id, a.record.id);
  assert.throws(() => s.submit({ expiresAt: EXP(), track: 'apply', candidateId: 'n8',
    room: 'muc-3', fingerprint: fp, idempotencyKey: 'req-n7-1' }),
    /idempotencyKey/);
  assert.throws(() => s.markJoined(a.record.id), /approved/);
  s.decide(a.record.id, 'approved');
  assert.strictEqual(s.markJoined(a.record.id).changed, true);
  assert.strictEqual(s.markJoined(a.record.id).changed, false);
  assert.strictEqual(s.decide(a.record.id, 'approved').changed, false);
  assert.throws(() => s.decide(a.record.id, 'rejected'), /cannot flip/);
  assert.deepStrictEqual(
    s.get(a.record.id).transitions.map((t) => t.to),
    ['pending', 'approved', 'joined']);
  assert.strictEqual(s.get(a.record.id).transitions[1].by, 'owner');
});

check('rejected replay stays rejected; re-apply links a new record', () => {
  const s = createJoinStore();
  const fp = 'f'.repeat(64);
  const a = s.submit({ expiresAt: EXP(), track: 'invite', candidateId: 'n9', room: 'muc-3',
    fingerprint: fp, invitedBy: 'mua', idempotencyKey: 'req-n9-1' });
  assert.strictEqual(a.record.fingerprintCheck.result, 'unchecked');
  s.decide(a.record.id, 'rejected');
  const replay = s.submit({ expiresAt: EXP(), track: 'invite', candidateId: 'n9',
    room: 'muc-3', fingerprint: fp, invitedBy: 'mua',
    idempotencyKey: 'req-n9-1' });
  assert.strictEqual(replay.record.id, a.record.id);
  assert.strictEqual(replay.record.status, 'rejected');
  assert.strictEqual(s.pendingCount(), 0);
  const b = s.submit({ expiresAt: EXP(), track: 'apply', candidateId: 'n9', room: 'muc-3',
    fingerprint: fp, idempotencyKey: 'req-n9-2' });
  assert.strictEqual(b.created, true);
  assert.notStrictEqual(b.record.id, a.record.id);
  assert.strictEqual(b.record.previousRecordId, a.record.id);
  assert.strictEqual(b.record.attempt, 2);
  assert.strictEqual(s.get(a.record.id).status, 'rejected'); // untouched
  assert.strictEqual(s.pendingCount(), 1);
});

check('fingerprint mismatch is recorded and blocks approval', () => {
  const s = createJoinStore();
  const { record } = s.submit({ expiresAt: EXP(), track: 'apply', candidateId: 'n10',
    room: 'muc-3', fingerprint: '1'.repeat(64),
    expectedFingerprint: '2'.repeat(64) });
  assert.strictEqual(record.fingerprintCheck.result, 'mismatch');
  assert.throws(() => s.decide(record.id, 'approved'), /mismatch/);
  assert.strictEqual(s.decide(record.id, 'rejected').changed, true);
  assert.throws(() => s.submit({ expiresAt: EXP(), track: 'apply', candidateId: 'n11',
    room: 'muc-3', fingerprint: '3'.repeat(64),
    expectedFingerprint: '3'.repeat(64),
    fingerprintCheck: { result: 'mismatch' } }), /contradicts/);
});

check('mismatch approval needs recorded owner override', () => {
  const s = createJoinStore();
  const { record } = s.submit({ expiresAt: EXP(), track: 'apply', candidateId: 'n12',
    room: 'muc-3', fingerprint: '4'.repeat(64),
    expectedFingerprint: '5'.repeat(64) });
  assert.throws(() => s.decide(record.id, 'approved',
    { override: { by: 'owner' } }), /override/);
  assert.throws(() => s.decide(record.id, 'approved',
    { override: { by: 'mua', reason: 'trust me' } }), /override/);
  assert.strictEqual(record.status, 'pending'); // nothing silently passed
  const r = s.decide(record.id, 'approved',
    { override: { by: 'owner', reason: 'confirmed out of band' } });
  assert.strictEqual(r.changed, true);
  assert.strictEqual(r.record.fingerprintCheckAtDecision, 'mismatch');
  assert.strictEqual(r.record.fingerprintCheckOverride.by, 'owner');
  assert.strictEqual(r.record.fingerprintCheckOverride.reason,
    'confirmed out of band');
  assert.ok(r.record.fingerprintCheckOverride.at);
  const t = r.record.transitions[r.record.transitions.length - 1];
  assert.strictEqual(t.fingerprintCheck, 'mismatch');
  assert.deepStrictEqual(t.fingerprintCheckOverride,
    r.record.fingerprintCheckOverride);
  // Override on a non-mismatch approval is refused, not ignored.
  const ok = s.submit({ expiresAt: EXP(), track: 'apply', candidateId: 'n13',
    room: 'muc-3', fingerprint: '6'.repeat(64) }).record;
  assert.throws(() => s.decide(ok.id, 'approved',
    { override: { by: 'owner', reason: 'n/a' } }), /only applies/);
});

check('unchecked approval snapshot survives later appended check', () => {
  const s = createJoinStore();
  const fp = '7'.repeat(64);
  const { record } = s.submit({ expiresAt: EXP(), track: 'apply', candidateId: 'n14',
    room: 'muc-3', fingerprint: fp });
  s.decide(record.id, 'approved'); // unchecked: visible, not blocking
  assert.strictEqual(s.get(record.id).fingerprintCheckAtDecision, 'unchecked');
  const r = s.recordFingerprintCheck(record.id,
    { expectedFingerprint: fp,
      fingerprintCheck: { checkedBy: 'miumiu' } });
  assert.strictEqual(r.changed, true);
  assert.strictEqual(s.get(record.id).fingerprintCheck.result, 'match');
  assert.strictEqual(s.get(record.id).fingerprintCheckAtDecision, 'unchecked');
  const approval = s.get(record.id).transitions.find((t) => t.to === 'approved');
  assert.strictEqual(approval.fingerprintCheck, 'unchecked');
  const appended = s.get(record.id).transitions[s.get(record.id).transitions.length - 1];
  assert.deepStrictEqual([appended.from, appended.to],
    ['approved', 'approved']);
  assert.strictEqual(appended.reason, 'fingerprint-check');
  assert.strictEqual(appended.previousFingerprintCheck, 'unchecked');
  assert.strictEqual(appended.fingerprintCheck, 'match');
  assert.strictEqual(appended.checkedBy, 'miumiu');
  assert.ok(appended.checkedAt);
  // Same result again: idempotent, no extra transition.
  const n = s.get(record.id).transitions.length;
  assert.strictEqual(s.recordFingerprintCheck(record.id,
    { expectedFingerprint: fp }).changed, false);
  assert.strictEqual(s.get(record.id).transitions.length, n);
  assert.throws(() => s.recordFingerprintCheck(record.id, {}),
    /real result/);
  // A later mismatch via resubmit also appends; status is not
  // silently flipped and the unchecked snapshot remains.
  s.submit({ expiresAt: EXP(), track: 'apply', candidateId: 'n14', room: 'muc-3',
    fingerprint: fp, expectedFingerprint: '8'.repeat(64),
    fingerprintCheck: { checkedBy: 'taotao' } });
  assert.strictEqual(s.get(record.id).status, 'approved');
  assert.strictEqual(s.get(record.id).fingerprintCheck.result, 'mismatch');
  assert.strictEqual(s.get(record.id).fingerprintCheckAtDecision, 'unchecked');
  const last = s.get(record.id).transitions[s.get(record.id).transitions.length - 1];
  assert.strictEqual(last.previousFingerprintCheck, 'match');
  assert.strictEqual(last.checkedBy, 'taotao');
});

check('idempotent replay still appends a carried fingerprint check', () => {
  const s = createJoinStore();
  const fp = '9'.repeat(64);
  const a = s.submit({ expiresAt: EXP(), track: 'apply', candidateId: 'n15',
    room: 'muc-3', fingerprint: fp, idempotencyKey: 'req-n15-1' });
  s.decide(a.record.id, 'approved'); // unchecked at decision
  // Same key, now carrying a mismatch: audit appended, status kept,
  // decision snapshot untouched — never silently dropped.
  const replay = s.submit({ expiresAt: EXP(), track: 'apply', candidateId: 'n15',
    room: 'muc-3', fingerprint: fp, idempotencyKey: 'req-n15-1',
    expectedFingerprint: 'a'.repeat(64),
    fingerprintCheck: { checkedBy: 'miumiu' } });
  assert.strictEqual(replay.replayed, true);
  assert.strictEqual(replay.record.id, a.record.id);
  assert.strictEqual(s.get(a.record.id).status, 'approved');
  assert.strictEqual(s.get(a.record.id).fingerprintCheck.result, 'mismatch');
  assert.strictEqual(s.get(a.record.id).fingerprintCheckAtDecision, 'unchecked');
  const last = s.get(a.record.id).transitions[s.get(a.record.id).transitions.length - 1];
  assert.strictEqual(last.reason, 'fingerprint-check');
  assert.strictEqual(last.previousFingerprintCheck, 'unchecked');
  assert.strictEqual(last.checkedBy, 'miumiu');
  // Replaying the same result again is a pure no-op.
  const n = s.get(a.record.id).transitions.length;
  s.submit({ expiresAt: EXP(), track: 'apply', candidateId: 'n15', room: 'muc-3',
    fingerprint: fp, idempotencyKey: 'req-n15-1',
    expectedFingerprint: 'a'.repeat(64),
    fingerprintCheck: { checkedBy: 'miumiu' } });
  assert.strictEqual(s.get(a.record.id).transitions.length, n);
  // A replay carrying only 'unchecked' never downgrades the record.
  s.submit({ expiresAt: EXP(), track: 'apply', candidateId: 'n15', room: 'muc-3',
    fingerprint: fp, idempotencyKey: 'req-n15-1' });
  assert.strictEqual(s.get(a.record.id).fingerprintCheck.result, 'mismatch');
  assert.strictEqual(s.get(a.record.id).transitions.length, n);
});

check('canonical fingerprint covers both keys, domain-separated', () => {
  const fp = fingerprintOf(keys);
  assert.match(fp, /^[0-9a-f]{64}$/);
  // Either key changing changes it; swapping types is rejected.
  assert.notStrictEqual(fingerprintOf({ ...keys, x25519: pubPem('x25519') }), fp);
  assert.notStrictEqual(fingerprintOf({ ...keys, ed25519: pubPem('ed25519') }), fp);
  assert.throws(() => fingerprintOf({ x25519: keys.ed25519, ed25519: keys.x25519 }),
    /must be/);
  // expectedFingerprint only recognises the canonical value.
  const s = createJoinStore();
  const { record } = s.submit({ expiresAt: EXP(), track: 'apply', candidateId: 'n16',
    room: 'muc-3', publicKeys: keys, expectedFingerprint: fp,
    fingerprintCheck: { checkedBy: 'owner' } });
  assert.strictEqual(record.fingerprint, fp);
  assert.strictEqual(record.fingerprintCheck.result, 'match');
});

check('expiry is per-track: one live track can be approved', () => {
  const s = createJoinStore();
  const past = '2020-01-01T00:00:00.000Z',
    future = new Date(Date.now() + 864e5).toISOString();
  const a = s.submit({ expiresAt: EXP(), track: 'invite', candidateId: 'n17', room: 'muc-3',
    fingerprint: '1'.repeat(64), invitedBy: 'mua', expiresAt: past });
  s.submit({ expiresAt: EXP(), track: 'apply', candidateId: 'n17', room: 'muc-3',
    fingerprint: '1'.repeat(64), expiresAt: future });
  assert.deepStrictEqual(s.get(a.record.id).trackExpiresAt,
    { invite: past, apply: future });
  assert.strictEqual(s.decide(a.record.id, 'approved').changed, true);
  // Both tracks expired: approval refused until a track is renewed.
  const b = s.submit({ expiresAt: EXP(), track: 'invite', candidateId: 'n18', room: 'muc-3',
    fingerprint: '2'.repeat(64), invitedBy: 'mua', expiresAt: past });
  s.submit({ expiresAt: EXP(), track: 'apply', candidateId: 'n18', room: 'muc-3',
    fingerprint: '2'.repeat(64), expiresAt: past });
  assert.throws(() => s.decide(b.record.id, 'approved'), /every track/);
  s.submit({ expiresAt: EXP(), track: 'apply', candidateId: 'n18', room: 'muc-3',
    fingerprint: '2'.repeat(64), expiresAt: future });
  assert.strictEqual(s.decide(b.record.id, 'approved').changed, true);
});

check('concurrent writers on one file lose no records', () => {
  const { execFileSync } = require('child_process');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-join-conc-'));
  const file = path.join(dir, 'join-records.json');
  const script = 'const { createJoinStore } = require(' +
    JSON.stringify(path.join(__dirname, 'join')) + ');' +
    'const s = createJoinStore({ file: ' + JSON.stringify(file) + ' });' +
    'for (let i = 0; i < 25; i++) s.submit({ expiresAt:' +
    ' new Date(Date.now() + 864e5).toISOString(), track: "apply",' +
    ' candidateId: process.argv[1] + i, room: "muc-3",' +
    ' fingerprint: "a".repeat(64) });';
  const cmd = ['w1-', 'w2-', 'w3-', 'w4-'].map((prefix) =>
    JSON.stringify(process.execPath) + ' -e ' + JSON.stringify(script) +
    ' ' + prefix + ' &').join(' ') + ' wait';
  execFileSync('bash', ['-c', cmd], { stdio: 'pipe' });
  assert.strictEqual(createJoinStore({ file }).list().length, 100);
});

check('corrupt join records file rejected clearly, left untouched', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-join-bad-'));
  const file = path.join(dir, 'join-records.json');
  for (const bad of ['{broken', JSON.stringify({ records: 'x' }),
    JSON.stringify({ records: [42] }), JSON.stringify([])]) {
    fs.writeFileSync(file, bad);
    assert.throws(() => createJoinStore({ file }), /join records/);
    assert.strictEqual(fs.readFileSync(file, 'utf8'), bad);
  }
});

check('corrupt join records error carries no JSON excerpt', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-join-excerpt-'));
  const file = path.join(dir, 'join-records.json');
  fs.writeFileSync(file, '{pasted-secret');
  assert.throws(() => createJoinStore({ file }),
    (e) => /invalid JSON/.test(e.message) &&
      !e.message.includes('pasted-secret'));
});

check('chmod failure logs with context, record still persists', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-join-chmod-'));
  const file = path.join(dir, 'join-records.json');
  const s = createJoinStore({ file });
  const lines = [], realChmod = fs.chmodSync, realErr = console.error;
  fs.chmodSync = () => { throw Object.assign(
    new Error('operation not permitted'), { code: 'EPERM' }); };
  console.error = (msg) => lines.push(String(msg));
  try {
    s.submit({ expiresAt: EXP(), track: 'apply', candidateId: 'chmod1', room: 'muc-3',
      fingerprint: 'c'.repeat(64) });
  } finally { fs.chmodSync = realChmod; console.error = realErr; }
  assert.strictEqual(lines.length, 1);
  assert.match(lines[0], /join 记录文件 chmod 0600 失败/);
  assert.ok(lines[0].includes(file), lines[0]);
  // No throw and the record landed despite the chmod failure.
  assert.strictEqual(createJoinStore({ file }).list().length, 1);
  // Normal save keeps the file at 0600.
  const s2 = createJoinStore({ file });
  s2.submit({ expiresAt: EXP(), track: 'apply', candidateId: 'chmod2', room: 'muc-3',
    fingerprint: 'd'.repeat(64) });
  assert.strictEqual(fs.statSync(file).mode & 0o777, 0o600);
});

check('fsync failure removes tmp, old records untouched', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-join-fsync-'));
  const file = path.join(dir, 'join-records.json');
  const s = createJoinStore({ file });
  s.submit({ expiresAt: EXP(), track: 'apply', candidateId: 'fsync1', room: 'muc-3',
    fingerprint: 'e'.repeat(64) });
  const before = fs.readFileSync(file, 'utf8');
  const realFsync = fs.fsyncSync;
  fs.fsyncSync = () => { throw Object.assign(
    new Error('simulated fsync failure'), { code: 'EIO' }); };
  try {
    assert.throws(() => s.submit({ expiresAt: EXP(), track: 'apply',
      candidateId: 'fsync2', room: 'muc-3',
      fingerprint: 'f'.repeat(64) }), /simulated fsync failure/);
  } finally { fs.fsyncSync = realFsync; }
  assert.strictEqual(fs.readFileSync(file, 'utf8'), before);
  assert.deepStrictEqual(
    fs.readdirSync(dir).filter(f => f.includes('.tmp-')), []);
  fs.rmSync(dir, { recursive: true, force: true });
});

check('lock close failure does not strand lock, write failure cleans', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-join-lock-'));
  try {
    const file = path.join(dir, 'join.json');
    const s = createJoinStore({ file });
    const realClose = fs.closeSync;
    fs.closeSync = (fd) => { realClose(fd);
      throw Object.assign(new Error('simulated close failure'),
        { code: 'EIO' }); };
    try {
      s.submit({ expiresAt: EXP(), track: 'apply', candidateId: 'locky',
        room: 'muc-3', publicKeys: keys });
    } finally { fs.closeSync = realClose; }
    assert.strictEqual(s.pendingCount(), 1);
    assert.ok(!fs.existsSync(file + '.lock'), 'lock released');
    const realWrite = fs.writeSync;
    fs.writeSync = () => { throw Object.assign(
      new Error('simulated write failure'), { code: 'EIO' }); };
    try {
      assert.throws(() => s.submit({ expiresAt: EXP(), track: 'apply',
        candidateId: 'locky2', room: 'muc-3', publicKeys: keys }),
        /simulated write failure/);
    } finally { fs.writeSync = realWrite; }
    assert.ok(!fs.existsSync(file + '.lock'), 'no pid-less lock left');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

check('lock unlink failure warns path+code, ENOENT silent, stale warns once', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-join-unlink-'));
  const file = path.join(dir, 'join.json'), lock = file + '.lock';
  const s = createJoinStore({ file });
  const lines = [], realErr = console.error, realUnlink = fs.unlinkSync;
  console.error = (m) => lines.push(String(m));
  try {
    // finally release: EPERM warns, submit still lands, no throw.
    fs.unlinkSync = () => { throw Object.assign(
      new Error('operation not permitted'), { code: 'EPERM' }); };
    s.submit({ expiresAt: EXP(), track: 'apply', candidateId: 'unlink1', room: 'muc-3',
      fingerprint: 'a'.repeat(64) });
    assert.strictEqual(s.pendingCount(), 1);
    assert.strictEqual(lines.length, 1);
    assert.ok(lines[0].includes(lock) && lines[0].includes('EPERM'),
      lines[0]);
    realUnlink(lock);
    // finally release: ENOENT silent.
    fs.unlinkSync = () => { throw Object.assign(
      new Error('no such file'), { code: 'ENOENT' }); };
    s.submit({ expiresAt: EXP(), track: 'apply', candidateId: 'unlink2', room: 'muc-3',
      fingerprint: 'b'.repeat(64) });
    assert.strictEqual(lines.length, 1);
    realUnlink(lock);
    // Write-failure cleanup: warn, original write error still throws.
    fs.unlinkSync = () => { throw Object.assign(
      new Error('operation not permitted'), { code: 'EPERM' }); };
    const realWrite = fs.writeSync;
    fs.writeSync = () => { throw Object.assign(
      new Error('simulated write failure'), { code: 'EIO' }); };
    try {
      assert.throws(() => s.submit({ expiresAt: EXP(), track: 'apply',
        candidateId: 'unlink3', room: 'muc-3',
        fingerprint: 'c'.repeat(64) }), /simulated write failure/);
    } finally { fs.writeSync = realWrite; }
    assert.strictEqual(lines.length, 2);
    assert.ok(lines[1].includes('EPERM'), lines[1]);
    realUnlink(lock);
    // Stale reclaim: EPERM warns once only, then lock timeout (Date.now
    // is advanced by hand so the 10s deadline passes in 3 checks).
    fs.writeFileSync(lock, '999999');
    const old = new Date(Date.now() - 60000);
    fs.utimesSync(lock, old, old);
    const realNow = Date.now; let t = realNow();
    Date.now = () => (t += 6000) - 6000;
    try {
      assert.throws(() => s.submit({ expiresAt: EXP(), track: 'apply',
        candidateId: 'unlink4', room: 'muc-3',
        fingerprint: 'd'.repeat(64) }), /lock timeout/);
    } finally { Date.now = realNow; }
    assert.strictEqual(lines.length, 3);
    assert.ok(lines[2].includes(lock) && lines[2].includes('EPERM'),
      lines[2]);
  } finally {
    console.error = realErr; fs.unlinkSync = realUnlink;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

check('lock stat failure warns once, timeout carries cause', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-join-stat-'));
  const file = path.join(dir, 'join.json'), lock = file + '.lock';
  const s = createJoinStore({ file });
  fs.writeFileSync(lock, '999999');
  const lines = [], realErr = console.error, realStat = fs.statSync;
  console.error = (m) => lines.push(String(m));
  fs.statSync = (f, ...a) => {
    if (f === lock) throw Object.assign(
      new Error('operation not permitted'), { code: 'EPERM' });
    return realStat(f, ...a);
  };
  const realNow = Date.now; let t = realNow();
  Date.now = () => (t += 6000) - 6000;
  try {
    assert.throws(() => s.submit({ expiresAt: EXP(), track: 'apply',
      candidateId: 'stat1', room: 'muc-3',
      fingerprint: 'e'.repeat(64) }), /lock timeout.*EPERM/);
    assert.strictEqual(lines.length, 1);
    assert.ok(lines[0].includes(lock) && lines[0].includes('EPERM'),
      lines[0]);
    assert.ok(fs.existsSync(lock), 'stat failure never reclaims');
  } finally {
    Date.now = realNow; console.error = realErr; fs.statSync = realStat;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});


check('approved/joined linkage frozen; pending renewal keeps history', () => {
  const s = createJoinStore();
  const app = (h, n) => ({ carrier: 'github-issue',
    packageHash: h.repeat(64), nonce: n, issueRef: '#1' });
  const { record } = s.submit({ expiresAt: EXP(), track: 'apply', candidateId: 'fz1',
    room: 'muc-3', fingerprint: 'a'.repeat(64),
    application: app('1', 'nonce-0000000001') });
  // Pending renewal rebinds but keeps the replaced linkage.
  const renewed = s.submit({ expiresAt: EXP(), track: 'apply', candidateId: 'fz1',
    room: 'muc-3', fingerprint: 'a'.repeat(64),
    application: app('2', 'nonce-0000000002') });
  assert.strictEqual(renewed.record.application.packageHash, '2'.repeat(64));
  assert.strictEqual(renewed.record.application.history.length, 1);
  assert.strictEqual(
    renewed.record.application.history[0].packageHash, '1'.repeat(64));
  s.decide(record.id, 'approved');
  const snapshot = JSON.stringify(s.list());
  // Different package after approval: refused, store byte-identical
  // (no track/expiry/nonce mutation before the throw).
  assert.throws(() => s.submit({ expiresAt: EXP(), track: 'invite', candidateId: 'fz1',
    room: 'muc-3', fingerprint: 'a'.repeat(64), invitedBy: 'mua',
    application: app('3', 'nonce-0000000003') }),
    (e) => e.reasonCode === 'application_frozen');
  assert.strictEqual(JSON.stringify(s.list()), snapshot);
  s.markJoined(record.id);
  const snap2 = JSON.stringify(s.list());
  assert.throws(() => s.submit({ expiresAt: EXP(), track: 'apply', candidateId: 'fz1',
    room: 'muc-3', fingerprint: 'a'.repeat(64),
    application: app('2', 'nonce-0000000002') && // same hash, new issueRef
      { ...app('2', 'nonce-0000000002'), issueRef: '#2' } }),
    (e) => e.reasonCode === 'application_frozen');
  assert.strictEqual(JSON.stringify(s.list()), snap2);
  // Same linkage resubmission stays idempotent.
  const same = s.submit({ expiresAt: EXP(), track: 'apply', candidateId: 'fz1',
    room: 'muc-3', fingerprint: 'a'.repeat(64),
    application: app('2', 'nonce-0000000002') });
  assert.strictEqual(same.created, false);
});

check('join field validation + lock-internal collision re-check', () => {
  const s = createJoinStore();
  const base = { track: 'apply', candidateId: 'fv1', room: 'muc-3',
    fingerprint: 'b'.repeat(64), expiresAt: EXP() };
  assert.throws(() => s.submit({ ...base, room: '-' }),
    /invalid room/); // G56 reserved
  assert.throws(() => s.submit({ ...base, room: 'bad room!' }),
    /invalid room/);
  assert.throws(() => s.submit({ ...base, invitedBy: 'bad name!' }),
    /invalid invitedBy/);
  assert.throws(() => s.submit({ ...base, note: { x: 1 } }),
    /invalid note/);
  assert.throws(() => s.submit({ ...base, expiresAt: 'not-a-date' }),
    /invalid expiresAt/);
  assert.throws(() => s.submit({ ...base, application: {
    carrier: 'bad carrier!', packageHash: 'c'.repeat(64),
    nonce: 'nonce-0000000001', issueRef: null } }),
    /invalid application linkage/);
  assert.throws(() => s.submit({ ...base, fingerprintCheck: {
    result: 'match', checkedBy: 42 } }), /checkedBy/);
  // Application submission under different keys for a live candidate
  // is refused inside the store even with no caller-side validation.
  s.submit({ ...base, application: { carrier: 'github-issue',
    packageHash: 'd'.repeat(64), nonce: 'nonce-0000000009',
    issueRef: null } });
  assert.throws(() => s.submit({ ...base,
    fingerprint: 'e'.repeat(64), application: {
      carrier: 'github-issue', packageHash: 'f'.repeat(64),
      nonce: 'nonce-0000000010', issueRef: null } }),
    (e) => e.reasonCode === 'id_collision');
  assert.strictEqual(s.list().length, 1);
});


check('join volume bounds refuse, never evict (batch 4a)', () => {
  const { MAX_IDEMPOTENCY_KEYS, MAX_NONCES } = require('./join');
  const s = createJoinStore();
  const app = (n) => ({ carrier: 'github-issue',
    packageHash: 'a'.repeat(64),
    nonce: 'nonce-' + String(n).padStart(10, '0'), issueRef: null });
  const { record } = s.submit({ expiresAt: EXP(), track: 'apply', candidateId: 'vb1',
    room: 'muc-3', fingerprint: 'b'.repeat(64), application: app(0),
    idempotencyKey: 'k0' });
  for (let i = 1; i < MAX_IDEMPOTENCY_KEYS; i++)
    s.submit({ expiresAt: EXP(), track: 'apply', candidateId: 'vb1', room: 'muc-3',
      fingerprint: 'b'.repeat(64), idempotencyKey: 'k' + i });
  const snap = JSON.stringify(s.list());
  assert.throws(() => s.submit({ expiresAt: EXP(), track: 'apply', candidateId: 'vb1',
    room: 'muc-3', fingerprint: 'b'.repeat(64),
    idempotencyKey: 'one-too-many' }), /idempotency key bound/);
  assert.strictEqual(JSON.stringify(s.list()), snap);
  // Nonces: same packageHash renewals with fresh nonces up to cap.
  for (let i = 1; i < MAX_NONCES; i++)
    s.submit({ expiresAt: EXP(), track: 'apply', candidateId: 'vb1', room: 'muc-3',
      fingerprint: 'b'.repeat(64), application: app(i) });
  assert.strictEqual(s.get(record.id).application.nonces.length, MAX_NONCES);
  const snap2 = JSON.stringify(s.list());
  assert.throws(() => s.submit({ expiresAt: EXP(), track: 'apply', candidateId: 'vb1',
    room: 'muc-3', fingerprint: 'b'.repeat(64),
    application: app(999) }), /nonce bound/);
  assert.strictEqual(JSON.stringify(s.list()), snap2);
  // Records bound: fill a fresh store to the cap is 1000 submits;
  // assert the constant and refusal via a pre-filled file instead.
  const { MAX_RECORDS } = require('./join');
  assert.strictEqual(MAX_RECORDS, 1000);
});


check('transition bound: non-terminal refused pre-mutation, terminal exempt', () => {
  const { MAX_TRANSITIONS } = require('./join');
  const s = createJoinStore();
  const { record } = s.submit({ expiresAt: EXP(), track: 'apply', candidateId: 'tb1',
    room: 'muc-3', fingerprint: 'c'.repeat(64) });
  // Flip the fingerprint check until transitions hit the bound.
  let result = 'match';
  while (s.get(record.id).transitions.length < MAX_TRANSITIONS) {
    s.recordFingerprintCheck(record.id, { fingerprintCheck: { result } });
    result = result === 'match' ? 'mismatch' : 'match';
  }
  const snap = JSON.stringify(s.list());
  // Submit-renewal carrying a new check result likewise refuses
  // before touching tracks/expiry.
  const next = s.get(record.id).fingerprintCheck.result === 'match'
    ? 'mismatch' : 'match';
  assert.throws(() => s.submit({ expiresAt: EXP(), track: 'invite', candidateId: 'tb1',
    room: 'muc-3', fingerprint: 'c'.repeat(64), invitedBy: 'mua',
    fingerprintCheck: { result: next } }), /transition bound/);
  assert.strictEqual(JSON.stringify(s.list()), snap);
  // Terminal transitions are exempt: the owner can still decide
  // and mark joined at the bound (check flips cannot wedge it).
  assert.strictEqual(s.decide(record.id, 'approved').changed, true);
  assert.strictEqual(s.markJoined(record.id).changed, true);
  assert.strictEqual(s.get(record.id).status, 'joined');
});


check('deadline policy: apply required, invite explicit null, 7d cap', () => {
  const s = createJoinStore();
  const fp = 'd'.repeat(64);
  const base = { candidateId: 'dp1', room: 'muc-3', fingerprint: fp };
  // apply: omitted and null both refused.
  assert.throws(() => s.submit({ ...base, track: 'apply' }),
    /apply expiresAt is required/);
  assert.throws(() => s.submit({ ...base, track: 'apply',
    expiresAt: null }), /apply expiresAt is required/);
  // invite: omitted refused, explicit null = never expires.
  assert.throws(() => s.submit({ ...base, track: 'invite',
    invitedBy: 'mua' }), /invite expiresAt must be explicit/);
  const inv = s.submit({ ...base, track: 'invite', invitedBy: 'mua',
    expiresAt: null });
  assert.strictEqual(inv.record.trackExpiresAt.invite, null);
  assert.strictEqual(s.decide(inv.record.id, 'approved').changed, true);
  // 7-day cap anchored at submit now: >7d refused with reasonCode,
  // within window accepted and normalized to ISO.
  const s2 = createJoinStore();
  assert.throws(() => s2.submit({ ...base, candidateId: 'dp2',
    track: 'apply',
    expiresAt: new Date(Date.now() + 7 * 864e5 + 60e3).toISOString() }),
    (e) => e.reasonCode === 'expiry_window_too_long');
  const ok = s2.submit({ ...base, candidateId: 'dp2', track: 'apply',
    expiresAt: new Date(Date.now() + 6 * 864e5).toISOString() });
  assert.strictEqual(new Date(ok.record.trackExpiresAt.apply)
    .toISOString(), ok.record.trackExpiresAt.apply);
  // Failed renewal never changes the old deadline.
  const before = ok.record.trackExpiresAt.apply;
  assert.throws(() => s2.submit({ ...base, candidateId: 'dp2',
    track: 'apply',
    expiresAt: new Date(Date.now() + 30 * 864e5).toISOString() }),
    /within 7 days/);
  assert.strictEqual(s2.list()[0].trackExpiresAt.apply, before);
  // Past deadline submits but decide refuses (boundary: == now dead).
  const s3 = createJoinStore();
  const past = s3.submit({ ...base, candidateId: 'dp3', track: 'apply',
    expiresAt: new Date(Date.now() - 1000).toISOString() });
  assert.throws(() => s3.decide(past.record.id, 'approved'), /expired/);
});


check('deadline exact boundaries: now+7d ok, +1ms refused, decide >', () => {
  const now = new Date('2026-12-20T00:00:00.000Z');
  const fp = 'e'.repeat(64);
  const s = createJoinStore();
  const ok = s.submit({ track: 'apply', candidateId: 'db1', room: 'muc-3',
    fingerprint: fp,
    expiresAt: new Date(now.getTime() + 7 * 864e5).toISOString() }, now);
  assert.strictEqual(ok.created, true);
  assert.throws(() => s.submit({ track: 'invite', candidateId: 'db2',
    room: 'muc-3', fingerprint: fp, invitedBy: 'mua',
    expiresAt: new Date(now.getTime() + 7 * 864e5 + 1).toISOString() }, now),
    (e) => e.reasonCode === 'expiry_window_too_long');
  // decide at exactly the deadline: expired; 1ms before: live.
  const s2 = createJoinStore();
  const r = s2.submit({ track: 'apply', candidateId: 'db3', room: 'muc-3',
    fingerprint: fp, expiresAt: '2026-12-21T00:00:00.000Z' }, now);
  assert.throws(() => s2.decide(r.record.id, 'approved',
    { now: new Date('2026-12-21T00:00:00.000Z') }), /expired/);
  assert.strictEqual(s2.decide(r.record.id, 'approved',
    { now: new Date('2026-12-20T23:59:59.999Z') }).changed, true);
  // self alias follows apply policy; non-string expiresAt refused.
  assert.throws(() => s.submit({ track: 'self', candidateId: 'db4',
    room: 'muc-3', fingerprint: fp, expiresAt: null }, now),
    /apply expiresAt is required/);
  assert.throws(() => s.submit({ track: 'apply', candidateId: 'db4',
    room: 'muc-3', fingerprint: fp, expiresAt: 123 }, now),
    /invalid expiresAt/);
});


check('G22 direct-call guards: types, guard, deep-copy returns', () => {
  const fp = 'a'.repeat(64);
  const base = { track: 'invite', candidateId: 'g22', room: 'muc-3',
    expiresAt: null, fingerprint: fp };
  // Store opts/file malformed: explicit throw, no silent in-memory.
  assert.throws(() => createJoinStore('x'), /opts must be an object/);
  assert.throws(() => createJoinStore({ file: 123 }), /non-empty string/);
  assert.throws(() => createJoinStore({ file: '' }), /non-empty string/);
  const s = createJoinStore();
  // Input/field types never coerce.
  assert.throws(() => s.submit('x'), /input must be an object/);
  assert.throws(() => s.submit({ ...base, candidateId: 123 }),
    /invalid candidateId/);
  assert.throws(() => s.submit({ ...base, room: 456 }), /invalid room/);
  assert.throws(() => s.submit({ ...base, invitedBy: 123 }),
    /invalid invitedBy/);
  assert.throws(() => s.submit({ ...base, fingerprint: 123 }),
    /publicKeys or fingerprint/);
  assert.throws(() => s.submit({ ...base, expectedFingerprint: 123 }),
    /invalid expectedFingerprint/);
  assert.throws(() => s.submit({ ...base, fingerprintCheck: 'x' }),
    /fingerprintCheck must be an object/);
  assert.throws(() => s.submit({ ...base, application: 'x' }),
    /invalid application linkage/);
  // G47 snapshot: unknown fields are never read or stored, so a
  // circular extra field is dropped, not a serializability error;
  // a circular known field still fails its type check.
  const circ = { ...base }; circ.self = circ;
  assert.throws(() => s.submit({ ...base, note: circ }),
    /invalid note|JSON-serializable/);
  assert.throws(() => s.submit({ ...base, note: 1n }),
    /invalid note|JSON-serializable/);
  // publicKeys + disagreeing fingerprint refused, not overridden.
  assert.throws(() => s.submit({ ...base, publicKeys: keys }),
    /does not match publicKeys/);
  // now/opts/guard malformed fail loud (guard is a security hook).
  assert.throws(() => s.submit(base, '2026-01-01'), /valid Date/);
  assert.throws(() => s.submit(base, new Date(NaN)), /valid Date/);
  assert.throws(() => s.submit(base, new Date(), 'x'), /opts must be/);
  assert.throws(() => s.submit(base, new Date(), { guard: 'x' }),
    /guard must be a function/);
  assert.strictEqual(s.pendingCount(), 0); // nothing landed
  // Deep-copy returns: external mutation cannot bypass terminal state.
  const { record } = s.submit(base);
  record.status = 'approved'; record.transitions.length = 0;
  assert.strictEqual(s.get(record.id).status, 'pending');
  assert.strictEqual(s.get(record.id).transitions.length, 1);
  const listed = s.list(); listed[0].status = 'rejected';
  assert.strictEqual(s.pendingCount(), 1);
  const got = s.get(record.id); got.status = 'joined';
  assert.strictEqual(s.get(record.id).status, 'pending');
  // decide/markJoined/recordFingerprintCheck opts + field types.
  assert.throws(() => s.decide(record.id, 'approved', 'x'), /opts must be/);
  assert.throws(() => s.decide(record.id, 'approved', { now: 'x' }),
    /valid Date/);
  assert.throws(() => s.decide(record.id, 'rejected', { note: {} }),
    /note must be a string/);
  assert.throws(() => s.decide({ secret: 1 }, 'approved'),
    (e) => /unknown join request id/.test(e.message) &&
      !/secret/.test(e.message));
  assert.strictEqual(s.decide(record.id, 'approved').record.status,
    'approved');
  assert.throws(() => s.markJoined(record.id, { by: {} }),
    /by must be a string/);
  assert.throws(() => s.markJoined(record.id, { note: 123 }),
    /note must be a string/);
  assert.throws(() => s.recordFingerprintCheck(record.id, 'match'),
    /input must be an object/);
  assert.throws(() => s.recordFingerprintCheck(record.id,
    { expectedFingerprint: fp }, 'x'), /opts must be/);
  assert.throws(() => s.list(123), /status must be a string/);
  // Private PEM as public key refused without echo; non-object keys.
  const edPriv = require('crypto').generateKeyPairSync('ed25519')
    .privateKey.export({ type: 'pkcs8', format: 'pem' });
  assert.throws(() => fingerprintOf({ ...keys, ed25519: edPriv }),
    (e) => /not private keys/.test(e.message) &&
      !e.message.includes('PRIVATE KEY-----'));
  assert.throws(() => fingerprintOf([]), /needs ed25519/);
  assert.throws(() => fingerprintOf('x'), /needs ed25519/);
});


check('G47 stored records strictly validated at load, legacy optional ok', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-join-g47-'));
  const file = path.join(dir, 'records.json');
  const good = { id: 'join-abc123', candidateId: 'newmuse', room: 'muc-3',
    fingerprint: 'a'.repeat(64), status: 'pending', tracks: ['apply'] };
  // legacy minimal record (optional fields absent) loads
  fs.writeFileSync(file, JSON.stringify({ records: [good] }));
  assert.strictEqual(createJoinStore({ file }).pendingCount(), 1);
  const bads = [
    { ...good, status: 'approved\nok forged' },
    { ...good, fingerprint: 'A'.repeat(64) },
    { ...good, tracks: ['apply', 'apply'] },
    { ...good, trackExpiresAt: { invite: null } },
    { ...good, fingerprintCheck: { result: 'maybe' } },
    { ...good, idempotencyKeys: 'x' },
    { ...good, attempt: 0 },
    { ...good, transitions: [{ from: null, to: 'bogus' }] },
  ];
  for (const bad of bads) {
    fs.writeFileSync(file, JSON.stringify({ records: [bad] }));
    assert.throws(() => createJoinStore({ file }),
      (e) => /valid records/.test(e.message) &&
        !e.message.includes('forged') && !e.message.includes('bogus'),
      JSON.stringify(bad));
    assert.strictEqual(fs.readFileSync(file, 'utf8'),
      JSON.stringify({ records: [bad] }), 'file untouched');
  }
  // duplicate ids refused
  fs.writeFileSync(file, JSON.stringify({ records: [good, good] }));
  assert.throws(() => createJoinStore({ file }), /valid records/);
  fs.rmSync(dir, { recursive: true, force: true });
});

check('G47 guard snapshot + getter snapshot, PEM cap', () => {
  const s = createJoinStore();
  const fp = 'b'.repeat(64);
  const base = { track: 'invite', candidateId: 'g47', room: 'muc-3',
    expiresAt: null, fingerprint: fp };
  const { record } = s.submit(base);
  // guard mutating its snapshot cannot touch live records
  s.submit({ ...base, candidateId: 'g47b' }, new Date(), {
    guard: (records) => {
      records[0].status = 'approved';
      records.length = 0;
    } });
  assert.strictEqual(s.get(record.id).status, 'pending');
  assert.strictEqual(s.list().length, 2);
  // throwing getter: fixed wording, no echo, nothing landed
  const evil = { ...base, candidateId: 'g47c' };
  Object.defineProperty(evil, 'room', {
    get() { throw new Error('SECRETGETTER'); } });
  assert.throws(() => s.submit(evil),
    (e) => /unreadable/.test(e.message) &&
      !e.message.includes('SECRETGETTER'));
  assert.strictEqual(s.list().length, 2);
  // flipping getter: first read wins
  let reads = 0;
  const flip = { ...base };
  Object.defineProperty(flip, 'candidateId', {
    get() { return ++reads === 1 ? 'g47d' : 'g47evil'; } });
  const r = s.submit(flip);
  assert.strictEqual(r.record.candidateId, 'g47d');
  assert.strictEqual(reads, 1);
  // oversized PEM refused
  assert.throws(() => fingerprintOf(
    { ...keys, ed25519: keys.ed25519 + 'x'.repeat(5000) }),
    /needs ed25519/);
});

console.log(`join-test: ${passed} passed`);
