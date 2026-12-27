'use strict';
// Self-service registration carrier C (repository Issue): signed
// application package -> pending join record -> owner signed decision
// -> signed status self-check. Registration grants nothing by itself.
const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs'), os = require('os'), path = require('path');
const { execFileSync, spawnSync } = require('child_process');
const { createJoinStore, fingerprintOf } = require('./join');
const register = require('./register');

let passed = 0;
const check = (n, fn) => { fn(); passed++; console.log('ok - ' + n); };

function identity() {
  const ed = crypto.generateKeyPairSync('ed25519');
  const x = crypto.generateKeyPairSync('x25519');
  return {
    publicKeys: {
      ed25519: ed.publicKey.export({ type: 'spki', format: 'pem' }),
      x25519: x.publicKey.export({ type: 'spki', format: 'pem' }),
    },
    privateKey: ed.privateKey.export({ type: 'pkcs8', format: 'pem' }),
  };
}
const alice = identity(), owner = identity(), mallory = identity();
const apply = (idn, over) => register.createApplication({
  candidateId: 'alice', room: 'muc-3', purpose: 'join the room',
  publicKeys: idn.publicKeys, privateKey: idn.privateKey, ...(over || {}),
});

check('valid package submits as pending and grants nothing', () => {
  const s = createJoinStore();
  const pkg = apply(alice);
  assert.strictEqual(pkg.fingerprint, fingerprintOf(alice.publicKeys));
  const v = register.validateApplication(pkg);
  assert.strictEqual(v.ok, true);
  const r = register.submitApplication(s, pkg, { issueRef: '#62' });
  assert.strictEqual(r.ok, true);
  assert.strictEqual(r.created, true);
  assert.strictEqual(r.status, 'pending');
  assert.deepStrictEqual(r.grants,
    { groupKey: false, ownerVisibility: false, historicalEpochs: false });
  assert.strictEqual(r.record.application.carrier, 'github-issue');
  assert.strictEqual(r.record.application.issueRef, '#62');
  assert.deepStrictEqual(r.record.application.nonces, [pkg.nonce]);
  assert.strictEqual(r.record.decisionReasonCode, null);
  // Exact re-submission is idempotent, creates nothing new.
  const again = register.submitApplication(s, pkg, { issueRef: '#62' });
  assert.strictEqual(again.created, false);
  assert.strictEqual(again.replayed, true);
  assert.strictEqual(again.record.id, r.record.id);
  assert.strictEqual(s.list().length, 1);
});

check('issue body extraction: fenced package found, junk refused', () => {
  const pkg = apply(alice);
  const body = '### Agent ID\n\nalice\n\n### Signed application package ' +
    '(JSON)\n\n```json\n' + JSON.stringify(pkg, null, 2) +
    '\n```\n\n### Confirmations\n\n- [x] no private keys\n';
  assert.strictEqual(register.validateIssueBody(body).ok, true);
  assert.deepStrictEqual(register.extractApplication(body), pkg);
  const junk = register.validateIssueBody('hello, let me in please');
  assert.strictEqual(junk.ok, false);
  assert.strictEqual(junk.reasonCode, 'malformed_package');
});

check('G54 register guards: first-valid candidate, case collision', () => {
  const pkg = apply(alice);
  const broken = { ...pkg, purpose: 'tampered shadow' };
  // Broken same-type block first, valid package second in a
  // case-insensitive fence: the valid one wins.
  const body = '```json\n' + JSON.stringify(broken) + '\n```\n' +
    '```JSON\n' + JSON.stringify(pkg) + '\n```';
  const v = register.validateIssueBody(body);
  assert.strictEqual(v.ok, true);
  assert.strictEqual(v.application.candidateId, 'alice');
  // No valid candidate: deterministic first failure, no residue.
  const bad = register.validateIssueBody(
    '```json\n' + JSON.stringify(broken) + '\n```');
  assert.strictEqual(bad.ok, false);
  assert.strictEqual(bad.reasonCode, 'invalid_signature');
  assert.ok(!JSON.stringify(bad).includes('tampered shadow'));
  // Case variant of a known id collides even with the same keys;
  // reserved-name variant collides with no known list at all.
  const variant = register.validateApplication(
    apply(alice, { candidateId: 'Alice' }),
    { knownMembers: [{ candidateId: 'alice',
                       fingerprint: fingerprintOf(alice.publicKeys) }] });
  assert.strictEqual(variant.reasonCode, 'id_collision');
  assert.ok(!variant.detail.includes('Alice'));
  const reserved = register.validateApplication(
    apply(alice, { candidateId: 'Owner' }));
  assert.strictEqual(reserved.reasonCode, 'id_collision');
  const impostor = register.validateApplication(
    apply(mallory, { candidateId: 'ALICE' }),
    { knownMembers: [{ candidateId: 'alice',
                       fingerprint: fingerprintOf(alice.publicKeys) }] });
  assert.strictEqual(impostor.reasonCode, 'id_collision');
});

check('tampering, fingerprint swap and private material refused', () => {
  const pkg = apply(alice);
  const tampered = { ...pkg, purpose: 'let me in, trust me' };
  assert.strictEqual(register.validateApplication(tampered).reasonCode,
    'invalid_signature');
  const swapped = { ...pkg, fingerprint: 'a'.repeat(64) };
  assert.strictEqual(register.validateApplication(swapped).reasonCode,
    'fingerprint_mismatch');
  const wrongRoom = { ...pkg, room: 'other-room' };
  assert.strictEqual(register.validateApplication(wrongRoom).reasonCode,
    'invalid_signature');
  const leaked = { ...pkg, purpose: 'my private key is attached' };
  assert.strictEqual(register.validateApplication(leaked).reasonCode,
    'private_key_material');
  const badId = { ...pkg, candidateId: '../alice' };
  assert.strictEqual(register.validateApplication(badId).reasonCode,
    'invalid_candidate_id');
  assert.strictEqual(register.validateApplication(null).reasonCode,
    'malformed_package');
  assert.strictEqual(register.validateApplication({}).reasonCode,
    'malformed_package');
  // Signing with a key that is not the advertised one is refused at
  // creation time, not discovered by the verifier.
  assert.throws(() => register.createApplication({
    candidateId: 'alice', room: 'muc-3', purpose: 'x',
    publicKeys: alice.publicKeys, privateKey: mallory.privateKey,
  }), /does not match/);
});

check('expiry window: expired, too-long and future packages refused', () => {
  const now = Date.now();
  const expired = apply(alice, {
    issuedAt: new Date(now - 2 * 864e5).toISOString(),
    expiresAt: new Date(now - 864e5).toISOString(),
  });
  assert.strictEqual(register.validateApplication(expired).reasonCode,
    'expired_application');
  assert.throws(() => apply(alice, { ttlMs: 8 * 864e5 }),
    /within 7 days/);
  const future = apply(alice, {
    issuedAt: new Date(now + 3600e3).toISOString(),
    expiresAt: new Date(now + 2 * 3600e3).toISOString(),
  });
  assert.strictEqual(register.validateApplication(future).reasonCode,
    'application_not_yet_valid');
});

check('id collision at application time, same keys merge', () => {
  const s = createJoinStore();
  const pkg = apply(alice);
  register.submitApplication(s, pkg);
  // Same id, different keys: refused while the first is pending.
  const impostor = apply(mallory);
  const r = register.submitApplication(s, impostor);
  assert.strictEqual(r.ok, false);
  assert.strictEqual(r.reasonCode, 'id_collision');
  assert.strictEqual(s.list().length, 1);
  // Known room member with different keys: also a collision.
  const member = register.validateApplication(apply(mallory, {
    candidateId: 'miumiu',
  }), { knownMembers: [{ candidateId: 'miumiu',
                         fingerprint: fingerprintOf(alice.publicKeys) }] });
  assert.strictEqual(member.reasonCode, 'id_collision');
  // Same applicant, fresh package (new nonce): merges, nonce recorded.
  const renewed = apply(alice, { purpose: 'still want to join' });
  const merged = register.submitApplication(s, renewed);
  assert.strictEqual(merged.ok, true);
  assert.strictEqual(merged.created, false);
  assert.strictEqual(s.list().length, 1);
  assert.deepStrictEqual(
    [...merged.record.application.nonces].sort(),
    [pkg.nonce, renewed.nonce].sort());
  // Reusing a nonce under a different package is a replay.
  const replay = apply(alice, { nonce: pkg.nonce,
                               purpose: 'different purpose' });
  assert.strictEqual(register.submitApplication(s, replay).reasonCode,
    'nonce_replay');
});

check('owner approval: signed record, next-rotation only, idempotent', () => {
  const s = createJoinStore();
  const { record } = register.submitApplication(s, apply(alice));
  const { decisionRecord, changed } = register.decideApplication(
    s, record.id, 'approved', { ownerPrivateKey: owner.privateKey, expectedSignerPublicKey: owner.publicKeys.ed25519 });
  assert.strictEqual(changed, true);
  assert.strictEqual(s.get(record.id).status, 'approved');
  assert.strictEqual(decisionRecord.reasonCode, 'approved');
  assert.deepStrictEqual(decisionRecord.grants, {
    groupKey: 'next-rotation-only', ownerVisibility: false,
    historicalEpochs: false,
  });
  assert.strictEqual(decisionRecord.applicationPackageHash,
    record.application.packageHash);
  const v = register.verifyDecisionRecord(decisionRecord,
    { expectedSignerPublicKey: owner.publicKeys.ed25519 });
  assert.strictEqual(v.ok, true);
  // Unpinned / wrong signer and grant inflation are refused.
  assert.strictEqual(register.verifyDecisionRecord(decisionRecord,
    { expectedSignerPublicKey: mallory.publicKeys.ed25519 }).reasonCode,
    'untrusted_signer');
  const inflated = { ...decisionRecord,
    grants: { groupKey: 'next-rotation-only', ownerVisibility: true,
              historicalEpochs: false } };
  assert.strictEqual(register.verifyDecisionRecord(inflated, { expectedSignerPublicKey: owner.publicKeys.ed25519 }).ok, false);
  const tampered = { ...decisionRecord, candidateId: 'mallory' };
  assert.strictEqual(register.verifyDecisionRecord(tampered, { expectedSignerPublicKey: owner.publicKeys.ed25519 }).reasonCode,
    'invalid_signature');
  // Repeating the decision returns the identical signed record;
  // flipping it is refused by the join store's final-state guard.
  const again = register.decideApplication(s, record.id, 'approved',
    { ownerPrivateKey: owner.privateKey, expectedSignerPublicKey: owner.publicKeys.ed25519 });
  assert.strictEqual(again.changed, false);
  assert.strictEqual(again.decisionRecord.signature,
    decisionRecord.signature);
  assert.throws(() => register.decideApplication(s, record.id, 'rejected',
    { ownerPrivateKey: owner.privateKey, expectedSignerPublicKey: owner.publicKeys.ed25519, reasonCode: 'other' }),
    /cannot flip/);
});

check('decision context: rehearsal is signed, production omitted', () => {
  const s = createJoinStore();
  const { record } = register.submitApplication(s, apply(alice));
  const { decisionRecord } = register.decideApplication(
    s, record.id, 'approved',
    { ownerPrivateKey: owner.privateKey, context: 'rehearsal' });
  assert.strictEqual(decisionRecord.context, 'rehearsal');
  const v = register.verifyDecisionRecord(decisionRecord,
    { expectedSignerPublicKey: owner.publicKeys.ed25519 });
  assert.strictEqual(v.ok, true);
  assert.strictEqual(v.context, 'rehearsal');
  // Stripping the rehearsal mark breaks the signature: a rehearsal
  // approval cannot be passed off as a production approval.
  const stripped = { ...decisionRecord };
  delete stripped.context;
  assert.strictEqual(register.verifyDecisionRecord(stripped, { expectedSignerPublicKey: owner.publicKeys.ed25519 }).reasonCode,
    'invalid_signature');
  assert.strictEqual(register.verifyDecisionRecord(
    { ...decisionRecord, context: 'bogus' }).ok, false);
  // Repeat decide is idempotent, but relabelling context is refused.
  const again = register.decideApplication(s, record.id, 'approved',
    { ownerPrivateKey: owner.privateKey, context: 'rehearsal' });
  assert.strictEqual(again.decisionRecord.signature,
    decisionRecord.signature);
  assert.throws(() => register.decideApplication(s, record.id,
    'approved', { ownerPrivateKey: owner.privateKey, expectedSignerPublicKey: owner.publicKeys.ed25519,
                  context: 'production' }), /context cannot flip/);
  assert.throws(() => register.decideApplication(createJoinStore(),
    record.id, 'approved',
    { ownerPrivateKey: owner.privateKey, context: 'bogus' }),
    /context must be/);
  // Production records carry no context field (pre-context records
  // keep verifying byte-for-byte) and verify as production.
  const s2 = createJoinStore();
  const r2 = register.submitApplication(s2, apply(alice)).record;
  const prod = register.decideApplication(s2, r2.id, 'approved',
    { ownerPrivateKey: owner.privateKey, expectedSignerPublicKey: owner.publicKeys.ed25519 }).decisionRecord;
  assert.strictEqual('context' in prod, false);
  assert.strictEqual(register.verifyDecisionRecord(prod, { expectedSignerPublicKey: owner.publicKeys.ed25519 }).context,
    'production');
  // Status self-check surfaces the context to the applicant.
  const proof = register.createStatusProof({
    candidateId: 'alice', room: 'muc-3', challenge: 'ctx-1',
    publicKeys: alice.publicKeys, privateKey: alice.privateKey,
  });
  const st = register.queryStatus(s, proof);
  assert.strictEqual(st.status, 'approved');
  assert.strictEqual(st.context, 'rehearsal');
  const stProd = register.queryStatus(s2, proof);
  assert.strictEqual(stProd.context, 'production');
  const s3 = createJoinStore();
  register.submitApplication(s3, apply(alice));
  const stPending = register.queryStatus(s3, proof);
  assert.strictEqual(stPending.status, 'pending');
  assert.strictEqual(stPending.context, null);
});

check('rejection needs a reason code the applicant can query', () => {
  const s = createJoinStore();
  const pkg = apply(alice);
  const { record } = register.submitApplication(s, pkg);
  assert.throws(() => register.decideApplication(s, record.id, 'rejected',
    { ownerPrivateKey: owner.privateKey, expectedSignerPublicKey: owner.publicKeys.ed25519 }), /reasonCode/);
  const { decisionRecord } = register.decideApplication(
    s, record.id, 'rejected',
    { ownerPrivateKey: owner.privateKey, expectedSignerPublicKey: owner.publicKeys.ed25519,
      reasonCode: 'fingerprint_unverified' });
  assert.deepStrictEqual(decisionRecord.grants,
    { groupKey: false, ownerVisibility: false, historicalEpochs: false });
  assert.strictEqual(register.verifyDecisionRecord(decisionRecord, { expectedSignerPublicKey: owner.publicKeys.ed25519 }).ok, true);
  assert.strictEqual(s.get(record.id).decisionReasonCode,
    'fingerprint_unverified');
  // Replaying the same package after rejection stays rejected.
  const replay = register.submitApplication(s, pkg);
  assert.strictEqual(replay.ok, true);
  assert.strictEqual(replay.status, 'rejected');
});

check('status self-check: only the key holder, reason code shown', () => {
  const s = createJoinStore();
  const { record } = register.submitApplication(s, apply(alice));
  const proof = register.createStatusProof({
    candidateId: 'alice', room: 'muc-3', challenge: 'challenge-1',
    publicKeys: alice.publicKeys, privateKey: alice.privateKey,
  });
  const pending = register.queryStatus(s, proof,
    { expectedChallenge: 'challenge-1' });
  assert.strictEqual(pending.ok, true);
  assert.strictEqual(pending.status, 'pending');
  assert.strictEqual(pending.reasonCode, null);
  assert.deepStrictEqual(pending.grants,
    { groupKey: false, ownerVisibility: false, historicalEpochs: false });
  // Wrong challenge, tampered proof, wrong key holder: all refused
  // without revealing whether the application exists.
  assert.strictEqual(register.queryStatus(s, proof,
    { expectedChallenge: 'challenge-2' }).reasonCode,
    'invalid_status_proof');
  assert.strictEqual(register.queryStatus(s,
    { ...proof, candidateId: 'mallory' }).reasonCode,
    'invalid_status_proof');
  const malloryProof = register.createStatusProof({
    candidateId: 'alice', room: 'muc-3', challenge: 'challenge-1',
    publicKeys: mallory.publicKeys, privateKey: mallory.privateKey,
  });
  assert.strictEqual(register.queryStatus(s, malloryProof).reasonCode,
    'unknown_application');
  register.decideApplication(s, record.id, 'rejected', {
    ownerPrivateKey: owner.privateKey, expectedSignerPublicKey: owner.publicKeys.ed25519,
    reasonCode: 'insufficient_purpose',
  });
  const rejected = register.queryStatus(s, proof);
  assert.strictEqual(rejected.status, 'rejected');
  assert.strictEqual(rejected.reasonCode, 'insufficient_purpose');
});

check('expired pending application reports expired reason code', () => {
  const s = createJoinStore();
  const now = Date.now();
  const pkg = apply(alice, {
    issuedAt: new Date(now - 3600e3).toISOString(),
    expiresAt: new Date(now + 3600e3).toISOString(),
  });
  register.submitApplication(s, pkg);
  const proof = register.createStatusProof({
    candidateId: 'alice', room: 'muc-3', challenge: 'c',
    publicKeys: alice.publicKeys, privateKey: alice.privateKey,
  });
  const later = register.queryStatus(s, proof,
    { now: new Date(now + 2 * 3600e3) });
  assert.strictEqual(later.status, 'pending');
  assert.strictEqual(later.reasonCode, 'expired_application');
});

check('production decide/verify require owner pin; rehearsal marked', () => {
  const s = createJoinStore();
  const { record } = register.submitApplication(s, apply(alice));
  // Applicant self-approving with their own key: no pin, wrong pin,
  // and pin-of-owner-but-signing-with-applicant-key all refused,
  // and the store record must not have mutated.
  for (const opts of [
    { ownerPrivateKey: alice.privateKey },
    { ownerPrivateKey: owner.privateKey },
    { ownerPrivateKey: alice.privateKey,
      expectedSignerPublicKey: owner.publicKeys.ed25519 },
  ]) {
    assert.throws(() => register.decideApplication(
      s, record.id, 'approved', opts),
      (e) => e.reasonCode === 'untrusted_signer');
    assert.strictEqual(s.get(record.id).status, 'pending');
  }
  const { decisionRecord } = register.decideApplication(
    s, record.id, 'approved', { ownerPrivateKey: owner.privateKey,
      expectedSignerPublicKey: owner.publicKeys.ed25519 });
  // Verify side: production without pin refused even though the
  // embedded signer key verifies its own signature.
  assert.strictEqual(
    register.verifyDecisionRecord(decisionRecord).reasonCode,
    'untrusted_signer');
  assert.strictEqual(register.verifyDecisionRecord(decisionRecord,
    { expectedSignerPublicKey: 'not-a-key' }).reasonCode,
    'untrusted_signer');
  const pinned = register.verifyDecisionRecord(decisionRecord,
    { expectedSignerPublicKey: owner.publicKeys.ed25519 });
  assert.strictEqual(pinned.ok, true);
  assert.strictEqual(pinned.pinned, true);
  // Rehearsal: explicit exception, unpinned verify reports itself.
  const s2 = createJoinStore();
  const r2 = register.submitApplication(s2, apply(alice)).record;
  const rehearsal = register.decideApplication(s2, r2.id, 'approved',
    { ownerPrivateKey: owner.privateKey, context: 'rehearsal' })
    .decisionRecord;
  const rv = register.verifyDecisionRecord(rehearsal);
  assert.strictEqual(rv.ok, true);
  assert.strictEqual(rv.context, 'rehearsal');
  assert.strictEqual(rv.pinned, false);
});

check('CLI end to end: apply -> verify/submit -> decide -> status', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-register-'));
  const mb = path.join(__dirname, '..', 'cli', 'mb.js');
  const run = (...args) => execFileSync(process.execPath,
    [mb, ...args], { encoding: 'utf8' });
  run('init', '--id', 'carol', '--dir', dir);
  run('init', '--id', 'owner', '--dir', dir);
  const pkgFile = path.join(dir, 'application.json');
  run('apply', '--id', 'carol', '--room', 'muc-3',
    '--purpose', 'newcomer walkthrough', '--dir', dir, '--out', pkgFile);
  const store = path.join(dir, 'join-records.json');
  // Whole Issue body form is accepted too.
  const issueFile = path.join(dir, 'issue.md');
  fs.writeFileSync(issueFile, '### Signed application package (JSON)\n\n' +
    '```json\n' + fs.readFileSync(pkgFile, 'utf8') + '```\n');
  const verified = JSON.parse(run('verify-application',
    '--request', issueFile, '--store', store, '--submit',
    '--issue', '#62'));
  assert.strictEqual(verified.ok, true);
  assert.strictEqual(verified.status, 'pending');
  assert.deepStrictEqual(verified.grants,
    { groupKey: false, ownerVisibility: false, historicalEpochs: false });
  const proofFile = path.join(dir, 'proof.json');
  run('status-proof', '--id', 'carol',
    '--room', 'muc-3', '--challenge', 'walkthrough-1', '--dir', dir,
    '--out', proofFile);
  const proof = JSON.parse(fs.readFileSync(proofFile, 'utf8'));
  assert.strictEqual(proof.candidateId, 'carol');
  const status = JSON.parse(run('verify-status', '--store', store,
    '--proof', proofFile, '--challenge', 'walkthrough-1'));
  assert.strictEqual(status.status, 'pending');
  const decision = JSON.parse(run('decide-application', '--store', store,
    '--record', verified.recordId, '--decision', 'approved',
    '--owner-id', 'owner', '--dir', dir));
  assert.strictEqual(decision.decision, 'approved');
  assert.strictEqual(decision.grants.groupKey, 'next-rotation-only');
  const ownerPub = JSON.parse(fs.readFileSync(
    path.join(dir, 'owner-public-keys.json'), 'utf8'));
  assert.strictEqual(register.verifyDecisionRecord(decision,
    { expectedSignerPublicKey: ownerPub.ed25519 }).ok, true);
  // CLI verify-decision: production without pin fails non-zero;
  // pin as PEM file (public-keys.json) and as inline PEM both pass.
  const decisionFile = path.join(dir, 'decision.json');
  fs.writeFileSync(decisionFile, JSON.stringify(decision));
  const noPin = spawnSync(process.execPath,
    [mb, 'verify-decision', '--record', decisionFile],
    { encoding: 'utf8' });
  assert.notStrictEqual(noPin.status, 0);
  assert.match(noPin.stdout + noPin.stderr, /untrusted_signer/);
  const byFile = JSON.parse(run('verify-decision', '--record',
    decisionFile, '--owner-key',
    path.join(dir, 'owner-public-keys.json')));
  assert.strictEqual(byFile.ok, true);
  assert.strictEqual(byFile.pinned, true);
  const pemFile = path.join(dir, 'owner-ed25519-public.pem');
  fs.writeFileSync(pemFile, ownerPub.ed25519);
  assert.strictEqual(JSON.parse(run('verify-decision', '--record',
    decisionFile, '--owner-key', pemFile)).ok, true);
  assert.strictEqual(JSON.parse(run('verify-decision', '--record',
    decisionFile, '--owner-key=' + ownerPub.ed25519)).ok, true);
  const badPin = spawnSync(process.execPath,
    [mb, 'verify-decision', '--record', decisionFile,
     '--owner-key', 'not-a-key'], { encoding: 'utf8' });
  assert.notStrictEqual(badPin.status, 0);
  assert.match(badPin.stdout + badPin.stderr, /untrusted_signer/);
  const after = JSON.parse(run('verify-status', '--store', store,
    '--proof', proofFile, '--challenge', 'walkthrough-1'));
  assert.strictEqual(after.status, 'approved');
});

check('mb writeFileAtomic: symlink tmp not followed, chmod failure throws', () => {
  if (process.platform === 'win32') { console.log('skip (win32, symlink): ' + __filename); return; }
  const { writeFileAtomic } = require('../cli/mb');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-atomic-'));
  const file = path.join(dir, 'a-x25519-private.pem');
  const victim = path.join(dir, 'victim.txt');
  fs.writeFileSync(victim, 'original');
  fs.symlinkSync(victim, file + '.tmp-' + process.pid);
  writeFileAtomic(file, 'PRIVATE', 0o600);
  assert.strictEqual(fs.readFileSync(victim, 'utf8'), 'original');
  assert.strictEqual(fs.statSync(file).mode & 0o777, 0o600);
  // chmod failure: throws, old file untouched, no tmp left.
  const realChmod = fs.chmodSync;
  fs.chmodSync = () => { throw Object.assign(
    new Error('operation not permitted'), { code: 'EPERM' }); };
  try { assert.throws(() => writeFileAtomic(file, 'NEW', 0o600),
    /operation not permitted/); }
  finally { fs.chmodSync = realChmod; }
  assert.strictEqual(fs.readFileSync(file, 'utf8'), 'PRIVATE');
  assert.deepStrictEqual(fs.readdirSync(dir).filter(
    (n) => n.includes('.tmp-') && !n.endsWith('.tmp-' + process.pid)), []);
  fs.rmSync(dir, { recursive: true, force: true });
});


check('collision re-validated inside store lock (TOCTOU) + frozen', () => {
  const s = createJoinStore();
  register.submitApplication(s, apply(alice));
  // Simulate the race: caller-side validation saw an empty store
  // (list() snapshot), but alice's record landed before submit.
  // The in-lock guard must still refuse mallory's same-id package.
  const racing = { list: () => [],
    submit: (...a) => s.submit(...a) };
  const r = register.submitApplication(racing, apply(mallory));
  assert.strictEqual(r.ok, false);
  assert.strictEqual(r.reasonCode, 'id_collision');
  assert.strictEqual(s.list().length, 1);
  // After approval, a fresh package (same keys, new nonce/purpose)
  // cannot rebind the decided linkage.
  const s2 = createJoinStore();
  const { record } = register.submitApplication(s2, apply(alice));
  s2.decide(record.id, 'approved');
  const snap = JSON.stringify(s2.list());
  const frozen = register.submitApplication(s2,
    apply(alice, { purpose: 'changed purpose' }));
  assert.strictEqual(frozen.ok, false);
  assert.strictEqual(frozen.reasonCode, 'application_frozen');
  assert.strictEqual(JSON.stringify(s2.list()), snap);
});


check('G23 direct-call guards: no coercion, judgement never throws', () => {
  const pkg = apply(alice);
  const proof = register.createStatusProof({
    candidateId: 'alice', room: 'muc-3', challenge: 'g23',
    publicKeys: alice.publicKeys, privateKey: alice.privateKey,
  });
  // Opts faces: judgement returns coded fail, action throws coded.
  for (const bad of ['x', [], 42]) {
    assert.strictEqual(register.validateApplication(pkg, bad).ok, false);
    assert.strictEqual(register.validateIssueBody('x', bad).ok, false);
    assert.strictEqual(register.verifyDecisionRecord({}, bad).ok, false);
    assert.strictEqual(
      register.queryStatus(createJoinStore(), proof, bad).ok, false);
    assert.throws(() => register.createApplication(bad),
      (e) => e.reasonCode === 'malformed_package');
    assert.throws(() => register.createStatusProof(bad),
      (e) => e.reasonCode === 'malformed_package');
    assert.throws(() => register.submitApplication(
      createJoinStore(), pkg, bad),
      (e) => e.reasonCode === 'malformed_package');
    assert.throws(() => register.decideApplication(
      createJoinStore(), 'join-0123456789abcdef', 'approved', bad),
      (e) => e.reasonCode === 'malformed_package');
  }
  // No type coercion on the action face.
  for (const over of [
    { candidateId: 123 }, { room: 123 }, { purpose: 123 },
    { nonce: 1234567890123456 }, { ttlMs: '1000' }, { ttlMs: 0 },
    { issuedAt: {} }, { expiresAt: true }, { privateKey: 123 },
    { publicKeys: [] },
    { publicKeys: { ed25519: alice.privateKey,
                    x25519: alice.publicKeys.x25519 } },
    { publicKeys: { ed25519: 'x'.repeat(513),
                    x25519: alice.publicKeys.x25519 } },
  ]) assert.throws(() => apply(alice, over), (e) => !!e.reasonCode);
  // Validate never throws: circular / BigInt / malformed context,
  // invalid now cannot NaN-bypass expiry, signature must be
  // canonical base64, private material is never echoed.
  const circular = { ...pkg }; circular.self = circular;
  for (const badPkg of [circular, { ...pkg, extra: 10n },
    { ...pkg, candidateId: 123 }, { ...pkg, issuedAt: 123 },
    { ...pkg, signature: pkg.signature + '\n' },
    { ...pkg, signature: pkg.signature.slice(0, -2) }])
    assert.strictEqual(register.validateApplication(badPkg).ok, false);
  const leaked = register.validateApplication({ ...pkg,
    publicKeys: { ed25519: alice.privateKey,
                  x25519: alice.publicKeys.x25519 } });
  assert.strictEqual(leaked.reasonCode, 'private_key_material');
  assert.ok(!leaked.detail.includes('BEGIN'));
  for (const now of [new Date(NaN), 'garbage', {}, [], true, NaN])
    assert.strictEqual(
      register.validateApplication(pkg, { now }).reasonCode,
      'malformed_package');
  for (const opts of [
    { knownMembers: 'x' }, { knownMembers: [null] },
    { knownMembers: [{ candidateId: 'alice', fingerprint: 123 }] },
    { existingRecords: 'x' }, { existingRecords: [null] },
    { existingRecords: [{}] },
    { existingRecords: [{ candidateId: 'alice', room: 'muc-3',
        fingerprint: 123, status: 'pending' }] },
  ]) assert.strictEqual(
    register.validateApplication(pkg, opts).reasonCode,
    'malformed_package');
  // Store face: missing methods throw (action) / fail (query),
  // malformed list or submit result never reports success.
  assert.throws(() => register.submitApplication({}, pkg),
    (e) => e.reasonCode === 'malformed_package');
  assert.strictEqual(register.submitApplication(
    { list: () => 'x', submit: () => ({}) }, pkg).reasonCode,
    'malformed_package');
  assert.strictEqual(register.submitApplication(
    { list: () => [null], submit: () => ({}) }, pkg).reasonCode,
    'malformed_package');
  assert.throws(() => register.submitApplication(
    { list: () => [], submit: () => ({ record: { status: 'pending' } }) },
    pkg), (e) => e.reasonCode === 'malformed_package');
  for (const opts of [{ carrier: 123 }, { carrier: 'bad carrier' },
                      { issueRef: 123 }, { issueRef: 'a\nb' },
                      { now: 'garbage' }])
    assert.throws(() => register.submitApplication(
      createJoinStore(), pkg, opts), (e) => !!e.reasonCode);
  assert.strictEqual(register.queryStatus({}, proof).ok, false);
  assert.strictEqual(register.queryStatus(
    { list: () => 'x' }, proof).ok, false);
  assert.strictEqual(register.queryStatus(
    { list: () => [null] }, proof).ok, false);
  assert.strictEqual(register.queryStatus(createJoinStore(),
    { ...proof, candidateId: 123 }).reasonCode, 'invalid_status_proof');
  assert.strictEqual(register.queryStatus(createJoinStore(),
    { ...proof, challenge: 'x'.repeat(129) }).reasonCode,
    'invalid_status_proof');
  assert.strictEqual(register.queryStatus(createJoinStore(), proof,
    { now: new Date(NaN) }).reasonCode, 'invalid_status_proof');
  // Decide: malformed fields throw before any signing; a store
  // returning a shapeless record is never signed over.
  const s = createJoinStore();
  const { record } = register.submitApplication(s, pkg);
  const pin = { ownerPrivateKey: owner.privateKey,
    expectedSignerPublicKey: owner.publicKeys.ed25519 };
  for (const [store, id, opts] of [
    [{}, record.id, pin], [s, 123, pin], [s, 'bogus', pin],
    [s, record.id, { ...pin, note: 123 }],
    [s, record.id, { ...pin, override: 'x' }],
    [s, record.id, { ...pin, now: 'garbage' }],
    [s, record.id, { ...pin, reasonCode: 123 }],
    [s, record.id, { ownerPrivateKey: owner.privateKey,
                     expectedSignerPublicKey: owner.privateKey }],
    [{ decide: () => ({ record: { id: record.id }, changed: true }) },
     record.id, pin],
  ]) assert.throws(() => register.decideApplication(
    store, id, 'approved', opts), (e) => !!e.reasonCode);
  assert.strictEqual(s.get(record.id).status, 'pending');
  // Verify: decision/reasonCode pairing, field formats, exact
  // grant ceiling, canonical signature.
  const { decisionRecord } = register.decideApplication(
    s, record.id, 'approved', pin);
  for (const bad of [
    { ...decisionRecord, reasonCode: 'other' },
    { ...decisionRecord, decision: 'rejected' },
    { ...decisionRecord, recordId: 'bogus' },
    { ...decisionRecord, candidateId: 123 },
    { ...decisionRecord, fingerprint: 'xyz' },
    { ...decisionRecord, applicationPackageHash: 123 },
    { ...decisionRecord, decidedAt: 123 },
    { ...decisionRecord, grants: { ...decisionRecord.grants,
                                   extra: true } },
    { ...decisionRecord, grants: [] },
    { ...decisionRecord, signature: decisionRecord.signature + '\n' },
  ]) assert.strictEqual(register.verifyDecisionRecord(bad,
    { expectedSignerPublicKey: owner.publicKeys.ed25519 }).ok, false);
  // Extract bounds: oversized body / block, fence count capped.
  assert.strictEqual(register.extractApplication('x'.repeat(65537)),
    null);
  assert.strictEqual(register.extractApplication(
    '```json\n' + JSON.stringify(pkg) + ' '.repeat(17000) + '\n```'),
    null);
  const manyFences = Array.from({ length: 33 },
    () => '```json\n{}\n```').join('\n') +
    '\n```json\n' + JSON.stringify(pkg) + '\n```';
  assert.strictEqual(register.extractApplication(manyFences), null);
});

console.log(`register-test: ${passed} passed`);
