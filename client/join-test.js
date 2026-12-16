'use strict';
// Dual-track joining: invite + apply converge on one approval record.
const assert = require('assert');
const fs = require('fs'), os = require('os'), path = require('path');
const { createJoinStore, fingerprintOf } = require('./join');

let passed = 0;
const check = (n, fn) => { fn(); passed++; console.log('ok - ' + n); };
const keys = { x25519: '-----BEGIN PUBLIC KEY-----\nAAA\n-----END PUBLIC KEY-----',
               ed25519: '-----BEGIN PUBLIC KEY-----\nBBB\n-----END PUBLIC KEY-----' };

check('invite and apply for same candidate merge into one pending record', () => {
  const s = createJoinStore();
  const a = s.submit({ track: 'apply', candidateId: 'newmuse',
    room: 'muc-3', publicKeys: keys });
  const b = s.submit({ track: 'invite', candidateId: 'newmuse',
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
  const { record } = s.submit({ track: 'invite', candidateId: 'n2',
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
  const { record } = s.submit({ track: 'invite', candidateId: 'n3',
    room: 'muc-3', fingerprint: 'b'.repeat(64),
    expiresAt: '2020-01-01T00:00:00Z' });
  assert.throws(() => s.decide(record.id, 'approved'), /expired/);
  assert.strictEqual(s.decide(record.id, 'rejected').changed, true);
  assert.throws(() => s.submit({ track: 'apply', candidateId: 'n4',
    room: 'muc-3', fingerprint: 'c'.repeat(64),
    note: '-----BEGIN PRIVATE KEY-----' }), /private keys/);
  assert.throws(() => s.submit({ track: 'side-door', candidateId: 'n5',
    room: 'muc-3', fingerprint: 'd'.repeat(64) }), /track/);
});

check('persisted store is one shared 0600 record file across surfaces', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-join-'));
  const file = path.join(dir, 'join-records.json');
  const desktop = createJoinStore({ file });
  const { record } = desktop.submit({ track: 'apply',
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
  const a = s.submit({ track: 'self', candidateId: 'n7', room: 'muc-3',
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
  const replay = s.submit({ track: 'apply', candidateId: 'n7',
    room: 'muc-3', fingerprint: fp, idempotencyKey: 'req-n7-1' });
  assert.strictEqual(replay.created, false);
  assert.strictEqual(replay.replayed, true);
  assert.strictEqual(replay.record.id, a.record.id);
  assert.throws(() => s.submit({ track: 'apply', candidateId: 'n8',
    room: 'muc-3', fingerprint: fp, idempotencyKey: 'req-n7-1' }),
    /idempotencyKey/);
  assert.throws(() => s.markJoined(a.record.id), /approved/);
  s.decide(a.record.id, 'approved');
  assert.strictEqual(s.markJoined(a.record.id).changed, true);
  assert.strictEqual(s.markJoined(a.record.id).changed, false);
  assert.strictEqual(s.decide(a.record.id, 'approved').changed, false);
  assert.throws(() => s.decide(a.record.id, 'rejected'), /cannot flip/);
  assert.deepStrictEqual(
    a.record.transitions.map((t) => t.to),
    ['pending', 'approved', 'joined']);
  assert.strictEqual(a.record.transitions[1].by, 'owner');
});

check('rejected replay stays rejected; re-apply links a new record', () => {
  const s = createJoinStore();
  const fp = 'f'.repeat(64);
  const a = s.submit({ track: 'invite', candidateId: 'n9', room: 'muc-3',
    fingerprint: fp, invitedBy: 'mua', idempotencyKey: 'req-n9-1' });
  assert.strictEqual(a.record.fingerprintCheck.result, 'unchecked');
  s.decide(a.record.id, 'rejected');
  const replay = s.submit({ track: 'invite', candidateId: 'n9',
    room: 'muc-3', fingerprint: fp, invitedBy: 'mua',
    idempotencyKey: 'req-n9-1' });
  assert.strictEqual(replay.record.id, a.record.id);
  assert.strictEqual(replay.record.status, 'rejected');
  assert.strictEqual(s.pendingCount(), 0);
  const b = s.submit({ track: 'apply', candidateId: 'n9', room: 'muc-3',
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
  const { record } = s.submit({ track: 'apply', candidateId: 'n10',
    room: 'muc-3', fingerprint: '1'.repeat(64),
    expectedFingerprint: '2'.repeat(64) });
  assert.strictEqual(record.fingerprintCheck.result, 'mismatch');
  assert.throws(() => s.decide(record.id, 'approved'), /mismatch/);
  assert.strictEqual(s.decide(record.id, 'rejected').changed, true);
  assert.throws(() => s.submit({ track: 'apply', candidateId: 'n11',
    room: 'muc-3', fingerprint: '3'.repeat(64),
    expectedFingerprint: '3'.repeat(64),
    fingerprintCheck: { result: 'mismatch' } }), /contradicts/);
});

console.log(`join-test: ${passed} passed`);
