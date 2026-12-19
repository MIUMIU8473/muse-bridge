'use strict';
// Self-service registration, carrier C (repository Issue) MVP.
//
// Trust boundary (design 定版, BB 2026-12-18): registration only ever
// produces a PENDING join application. It never distributes a group
// epoch key, never grants owner visibility, and never gives access to
// historical epochs. Approval is the owner's signed decision record
// linked into the existing join store (client/join.js); an approved
// newcomer is only eligible for the NEXT group-key rotation.
//
// The application package is signed with the applicant's Ed25519 key
// and binds candidate id + room + both public keys + canonical join
// fingerprint + nonce + issue/expiry + purpose, so a package cannot
// be replayed for another room, another id, or after its expiry.
// Validation failures carry a machine-readable reasonCode the
// applicant can be shown (Issue comment / label), including ID
// collisions detected at application time, not approval time.
const crypto = require('crypto');
const { fingerprintOf, MAX_EXPIRES_WINDOW_MS } = require('./join');

const APPLICATION_TYPE = 'muse-bridge-join-application';
const DECISION_TYPE = 'muse-bridge-join-decision';
const STATUS_PROOF_TYPE = 'muse-bridge-join-status-proof';
const APPLICATION_DOMAIN = 'muse-bridge-join-application-v1';
const DECISION_DOMAIN = 'muse-bridge-join-decision-v1';
const STATUS_DOMAIN = 'muse-bridge-join-status-v1';

const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
const NONCE_RE = /^[A-Za-z0-9_-]{16,64}$/;
const FP_RE = /^[0-9a-f]{64}$/i;
const MAX_WINDOW_MS = MAX_EXPIRES_WINDOW_MS; // single source: join.js
const DEFAULT_TTL_MS = 3 * 24 * 60 * 60 * 1000;
const CLOCK_SKEW_MS = 5 * 60 * 1000;

const REASON_CODES = Object.freeze([
  'malformed_package', 'private_key_material', 'invalid_candidate_id',
  'invalid_room', 'invalid_purpose', 'invalid_nonce',
  'invalid_public_key', 'fingerprint_mismatch',
  'application_not_yet_valid', 'expired_application',
  'expiry_window_too_long', 'invalid_signature', 'id_collision',
  'nonce_replay', 'unknown_application', 'invalid_status_proof',
  'application_frozen',
  'untrusted_signer',
]);
// Why an owner rejected an application; shown to the applicant so a
// rejection is never a silent wait. 'approved' is the approval code.
const DECISION_REASON_CODES = Object.freeze([
  'approved', 'fingerprint_unverified', 'id_collision',
  'expired_application', 'insufficient_purpose', 'duplicate_application',
  'other',
]);

function codedError(reasonCode, detail) {
  const e = new Error(detail || reasonCode);
  e.reasonCode = reasonCode;
  e.detail = detail || reasonCode;
  return e;
}
function fail(reasonCode, detail) {
  return { ok: false, reasonCode, detail: detail || reasonCode };
}

// Normalise a public key to canonical SPKI PEM, or null if it is not
// a key of the expected type. Normalising before signing/verifying
// means whitespace differences from pasting into an Issue body can
// never break (or fake) a signature.
function normalizePublicKey(pem, type) {
  if (typeof pem !== 'string') return null;
  try {
    const key = crypto.createPublicKey(pem);
    if (key.asymmetricKeyType !== type) return null;
    return key.export({ type: 'spki', format: 'pem' });
  } catch { return null; }
}

function hasPrivateMaterial(value) {
  // Case-insensitive, same rule as the join store: no private key
  // material in any casing ever enters an application or a record.
  return /private[\s_-]*key/i.test(JSON.stringify(value) || '');
}

// The exact bytes an application signature covers: domain-separated,
// fixed field order, normalised keys, lowercase fingerprint.
function applicationSigningBytes(a) {
  return Buffer.from(APPLICATION_DOMAIN + '\0' + JSON.stringify({
    type: APPLICATION_TYPE, v: 1,
    candidateId: a.candidateId, room: a.room,
    publicKeys: { ed25519: a.publicKeys.ed25519,
                  x25519: a.publicKeys.x25519 },
    fingerprint: a.fingerprint, nonce: a.nonce,
    issuedAt: a.issuedAt, expiresAt: a.expiresAt, purpose: a.purpose,
  }));
}

function packageHashOf(a) {
  return crypto.createHash('sha256')
    .update(applicationSigningBytes(a)).update('\0')
    .update(a.signature || '').digest('hex');
}

// Build + sign an application package. privateKey is the applicant's
// Ed25519 private key PEM; it is used locally to sign and never
// included in the package.
function createApplication(opts) {
  const o = opts || {};
  if (!NAME_RE.test(o.candidateId || ''))
    throw codedError('invalid_candidate_id',
      'candidateId must match ' + NAME_RE);
  if (!NAME_RE.test(o.room || ''))
    throw codedError('invalid_room', 'room must match ' + NAME_RE);
  const purpose = String(o.purpose || '').trim();
  if (!purpose || purpose.length > 200)
    throw codedError('invalid_purpose', 'purpose is required (max 200 chars)');
  const ed25519 = normalizePublicKey(o.publicKeys && o.publicKeys.ed25519,
    'ed25519');
  const x25519 = normalizePublicKey(o.publicKeys && o.publicKeys.x25519,
    'x25519');
  if (!ed25519 || !x25519)
    throw codedError('invalid_public_key',
      'publicKeys must carry ed25519 + x25519 SPKI PEMs');
  let signer;
  try { signer = crypto.createPrivateKey(o.privateKey); }
  catch (e) {
    throw codedError('invalid_signature',
      'cannot load Ed25519 private key');
  }
  if (signer.asymmetricKeyType !== 'ed25519')
    throw codedError('invalid_signature',
      'application must be signed with the Ed25519 private key');
  // The signing key must be the advertised Ed25519 key, otherwise the
  // package would verify against a key the applicant does not hold.
  const signerPub = crypto.createPublicKey(signer)
    .export({ type: 'spki', format: 'pem' });
  if (signerPub !== ed25519)
    throw codedError('invalid_signature',
      'private key does not match the ed25519 public key');
  const nonce = o.nonce || crypto.randomBytes(16).toString('hex');
  if (!NONCE_RE.test(nonce))
    throw codedError('invalid_nonce', 'nonce must match ' + NONCE_RE);
  const issued = o.issuedAt ? new Date(o.issuedAt) : new Date();
  const expires = o.expiresAt ? new Date(o.expiresAt)
    : new Date(issued.getTime() + (o.ttlMs || DEFAULT_TTL_MS));
  if (isNaN(issued) || isNaN(expires) || expires <= issued ||
      expires - issued > MAX_WINDOW_MS)
    throw codedError('expiry_window_too_long',
      'expiry must be after issue and within 7 days');
  const application = {
    type: APPLICATION_TYPE, v: 1,
    candidateId: o.candidateId, room: o.room,
    publicKeys: { ed25519, x25519 },
    fingerprint: fingerprintOf({ ed25519, x25519 }),
    nonce, issuedAt: issued.toISOString(),
    expiresAt: expires.toISOString(), purpose,
  };
  application.signature = crypto
    .sign(null, applicationSigningBytes(application), signer)
    .toString('base64');
  return application;
}

// Validate an application package. Returns {ok:true, application,
// packageHash} with normalised fields, or {ok:false, reasonCode,
// detail} — never throws for applicant-supplied input, so every
// rejection can be reported back with its reason code.
// opts: {now, knownMembers: [{candidateId|id, fingerprint}],
//        existingRecords: join-store records}
function validateApplication(pkg, opts) {
  const o = opts || {};
  const now = o.now ? new Date(o.now) : new Date();
  if (!pkg || typeof pkg !== 'object' || Array.isArray(pkg))
    return fail('malformed_package', 'application must be a JSON object');
  if (hasPrivateMaterial(pkg))
    return fail('private_key_material',
      'private keys must never be submitted; generate a new keypair ' +
      'if this one was exposed');
  if (pkg.type !== APPLICATION_TYPE || pkg.v !== 1)
    return fail('malformed_package',
      'type must be ' + APPLICATION_TYPE + ' v1');
  if (!NAME_RE.test(pkg.candidateId || ''))
    return fail('invalid_candidate_id',
      'candidateId must match ' + NAME_RE);
  if (!NAME_RE.test(pkg.room || ''))
    return fail('invalid_room', 'room must match ' + NAME_RE);
  const purpose = typeof pkg.purpose === 'string' ? pkg.purpose.trim() : '';
  if (!purpose || purpose.length > 200)
    return fail('invalid_purpose', 'purpose is required (max 200 chars)');
  if (!NONCE_RE.test(pkg.nonce || ''))
    return fail('invalid_nonce', 'nonce must match ' + NONCE_RE);
  const ed25519 = normalizePublicKey(pkg.publicKeys &&
    pkg.publicKeys.ed25519, 'ed25519');
  const x25519 = normalizePublicKey(pkg.publicKeys &&
    pkg.publicKeys.x25519, 'x25519');
  if (!ed25519 || !x25519)
    return fail('invalid_public_key',
      'publicKeys must carry ed25519 + x25519 SPKI PEMs');
  const fingerprint = fingerprintOf({ ed25519, x25519 });
  if (typeof pkg.fingerprint !== 'string' ||
      !FP_RE.test(pkg.fingerprint) ||
      pkg.fingerprint.toLowerCase() !== fingerprint)
    return fail('fingerprint_mismatch',
      'fingerprint does not match the public keys in the package');
  const issued = Date.parse(pkg.issuedAt || '');
  const expires = Date.parse(pkg.expiresAt || '');
  if (!Number.isFinite(issued) || !Number.isFinite(expires) ||
      expires <= issued)
    return fail('malformed_package',
      'issuedAt/expiresAt must be ISO timestamps, expiry after issue');
  if (expires - issued > MAX_WINDOW_MS)
    return fail('expiry_window_too_long',
      'application window must be within 7 days; re-apply closer to use');
  if (issued > now.getTime() + CLOCK_SKEW_MS)
    return fail('application_not_yet_valid',
      'issuedAt is in the future; check the applicant clock');
  if (expires <= now.getTime())
    return fail('expired_application',
      'application expired at ' + pkg.expiresAt + '; submit a fresh one');
  const application = {
    type: APPLICATION_TYPE, v: 1,
    candidateId: pkg.candidateId, room: pkg.room,
    publicKeys: { ed25519, x25519 }, fingerprint,
    nonce: pkg.nonce,
    issuedAt: new Date(issued).toISOString(),
    expiresAt: new Date(expires).toISOString(),
    purpose, signature: pkg.signature,
  };
  let signatureOk = false;
  try {
    signatureOk = typeof pkg.signature === 'string' && crypto.verify(
      null, applicationSigningBytes(application), ed25519,
      Buffer.from(pkg.signature, 'base64'));
  } catch { signatureOk = false; }
  if (!signatureOk)
    return fail('invalid_signature',
      'signature does not verify against the ed25519 public key');
  const packageHash = packageHashOf(application);
  // ID collision at application time: the same id already known (room
  // member or live join record) with DIFFERENT keys is refused here,
  // not discovered at approval. Same id + same keys is the same
  // applicant re-applying and merges into the existing record.
  const known = []
    .concat((o.knownMembers || []).map((m) => ({
      candidateId: m.candidateId || m.id, fingerprint: m.fingerprint,
    })))
    .concat((o.existingRecords || [])
      .filter((r) => ['pending', 'approved', 'joined'].includes(r.status))
      .map((r) => ({ candidateId: r.candidateId,
                     fingerprint: r.fingerprint })));
  const collision = known.find((m) =>
    m.candidateId === application.candidateId &&
    m.fingerprint && m.fingerprint.toLowerCase() !== fingerprint);
  if (collision)
    return fail('id_collision',
      'candidateId "' + application.candidateId + '" is already known ' +
      'with different keys; pick another id or verify out of band');
  // Nonce replay: the same nonce under a different package (changed
  // purpose/expiry/room) is a replay, not a re-application. The exact
  // same package re-submitted is idempotent via the join store.
  const replay = (o.existingRecords || []).find((r) =>
    r.application && Array.isArray(r.application.nonces) &&
    r.application.nonces.includes(application.nonce) &&
    r.candidateId === application.candidateId &&
    r.room === application.room &&
    r.application.packageHash !== packageHash &&
    !(r.idempotencyKeys || []).includes('register:' + packageHash));
  if (replay)
    return fail('nonce_replay',
      'nonce was already used by a different application package');
  return { ok: true, application, packageHash };
}

// Extract the application package from a GitHub Issue body: the
// template renders the package field as a ```json fenced block, but
// any fenced block (or a bare JSON body) carrying the application
// type is accepted. Returns the parsed object or null.
function extractApplication(issueBody) {
  if (typeof issueBody !== 'string') return null;
  const candidates = [];
  const fence = /```(?:json)?\s*\n([\s\S]*?)```/g;
  let m;
  while ((m = fence.exec(issueBody)) !== null) candidates.push(m[1]);
  candidates.push(issueBody);
  for (const text of candidates) {
    try {
      const parsed = JSON.parse(text.trim());
      if (parsed && parsed.type === APPLICATION_TYPE) return parsed;
    } catch { /* keep looking */ }
  }
  return null;
}

function validateIssueBody(issueBody, opts) {
  const pkg = extractApplication(issueBody);
  if (!pkg)
    return fail('malformed_package',
      'no ' + APPLICATION_TYPE + ' JSON package found in the issue body');
  return validateApplication(pkg, opts);
}

const NO_GRANTS = Object.freeze({
  groupKey: false, ownerVisibility: false, historicalEpochs: false,
});

// Validate + record an application as a PENDING join-store record.
// Grants nothing: no group key, no owner visibility, no history.
function submitApplication(store, pkg, opts) {
  const o = opts || {};
  const v = validateApplication(pkg, {
    now: o.now, knownMembers: o.knownMembers,
    existingRecords: store.list(),
  });
  if (!v.ok) return v;
  const a = v.application;
  let submitted;
  try {
    submitted = store.submit({
      track: 'apply', candidateId: a.candidateId, room: a.room,
      publicKeys: a.publicKeys, expiresAt: a.expiresAt,
      note: a.purpose,
      idempotencyKey: 'register:' + v.packageHash,
      application: {
        carrier: o.carrier || 'github-issue',
        packageHash: v.packageHash, nonce: a.nonce,
        issueRef: o.issueRef || null,
      },
    }, o.now ? new Date(o.now) : undefined, {
      // Re-validate collision / nonce replay INSIDE the store lock
      // against freshly loaded records: the snapshot check above
      // cannot see a same-id different-key record landing between
      // validation and submit (TOCTOU).
      guard: (records) => {
        const again = validateApplication(pkg, {
          now: o.now, knownMembers: o.knownMembers,
          existingRecords: records,
        });
        if (!again.ok) throw codedError(again.reasonCode, again.detail);
      },
    });
  } catch (e) {
    if (e && e.reasonCode) return fail(e.reasonCode, e.detail || e.reasonCode);
    throw e;
  }
  const { record, created, replayed } = submitted;
  return {
    ok: true, record, created: !!created, replayed: !!replayed,
    status: record.status, packageHash: v.packageHash,
    grants: { ...NO_GRANTS },
  };
}

function decisionSigningBytes(d) {
  return Buffer.from(DECISION_DOMAIN + '\0' + JSON.stringify({
    type: DECISION_TYPE, v: 1, recordId: d.recordId,
    candidateId: d.candidateId, room: d.room,
    fingerprint: d.fingerprint,
    applicationPackageHash: d.applicationPackageHash,
    decision: d.decision, reasonCode: d.reasonCode,
    decidedBy: d.decidedBy, decidedAt: d.decidedAt,
    // Omitted for production so pre-context records keep verifying
    // byte-for-byte; present (and signed) for rehearsals, so a
    // rehearsal approval can never be passed off as production.
    ...(d.context ? { context: d.context } : {}),
    signerPublicKey: d.signerPublicKey, grants: d.grants,
  }));
}

// Owner decision: update the join store (owner-only, final decisions
// cannot flip) and return the signed decision record that is the
// authoritative, portable proof of the decision. Approval grants
// eligibility for the next rotation only — never historical epochs,
// never owner visibility. Rejection requires a reason code.
function decideApplication(store, recordId, decision, opts) {
  const o = opts || {};
  if (!['approved', 'rejected'].includes(decision))
    throw codedError('malformed_package',
      'decision must be approved|rejected');
  let reasonCode = o.reasonCode || null;
  if (decision === 'rejected') {
    if (!reasonCode || reasonCode === 'approved' ||
        !DECISION_REASON_CODES.includes(reasonCode))
      throw codedError('malformed_package',
        'rejection needs a reasonCode, one of: ' +
        DECISION_REASON_CODES.filter((c) => c !== 'approved').join(', '));
  } else {
    if (reasonCode && reasonCode !== 'approved')
      throw codedError('malformed_package',
        'approval reasonCode must be approved');
    reasonCode = 'approved';
  }
  let signer;
  try { signer = crypto.createPrivateKey(o.ownerPrivateKey); }
  catch (e) {
    throw codedError('invalid_signature',
      'cannot load owner Ed25519 private key');
  }
  if (signer.asymmetricKeyType !== 'ed25519')
    throw codedError('invalid_signature',
      'decision must be signed with the owner Ed25519 private key');
  const signerPublicKey = crypto.createPublicKey(signer)
    .export({ type: 'spki', format: 'pem' });
  if (o.context !== undefined && o.context !== null &&
      !['production', 'rehearsal'].includes(o.context))
    throw codedError('malformed_package',
      'context must be production|rehearsal');
  // Production decisions must be pinned to the known owner key
  // BEFORE the store mutates: any Ed25519 private key can sign, so
  // without a pin an applicant could self-approve with their own
  // key. Rehearsal is the explicit exception (marked in the signed
  // record, never passable as production).
  if (o.context !== 'rehearsal') {
    const expected = o.expectedSignerPublicKey
      ? normalizePublicKey(o.expectedSignerPublicKey, 'ed25519') : null;
    if (!expected || expected !== normalizePublicKey(signerPublicKey,
        'ed25519'))
      throw codedError('untrusted_signer',
        'production decision must pin the owner public key ' +
        '(expectedSignerPublicKey) and sign with its private key');
  }
  const { record, changed } = store.decide(recordId, decision, {
    decidedBy: 'owner', note: o.note || null,
    context: o.context || null,
    now: o.now ? new Date(o.now) : undefined,
    override: o.override,
    reasonCode: decision === 'rejected' ? reasonCode : null,
  });
  const decisionRecord = {
    type: DECISION_TYPE, v: 1, recordId: record.id,
    candidateId: record.candidateId, room: record.room,
    fingerprint: record.fingerprint,
    applicationPackageHash:
      (record.application && record.application.packageHash) || null,
    decision, reasonCode, decidedBy: 'owner',
    decidedAt: record.decidedAt,
    ...(record.decisionContext === 'rehearsal'
      ? { context: 'rehearsal' } : {}),
    signerPublicKey,
    grants: decision === 'approved'
      ? { groupKey: 'next-rotation-only', ownerVisibility: false,
          historicalEpochs: false }
      : { ...NO_GRANTS },
  };
  decisionRecord.signature = crypto
    .sign(null, decisionSigningBytes(decisionRecord), signer)
    .toString('base64');
  return { record, changed, decisionRecord };
}

// Verify a signed decision record. The signature only proves the
// record was signed by signerPublicKey; production records REQUIRE
// pinning that key to the room owner out of band
// (opts.expectedSignerPublicKey) — without a pin a self-signed
// record would verify against its own embedded key. Rehearsal
// records may verify unpinned but report context=rehearsal.
function verifyDecisionRecord(d, opts) {
  const o = opts || {};
  if (!d || typeof d !== 'object' || d.type !== DECISION_TYPE || d.v !== 1 ||
      !['approved', 'rejected'].includes(d.decision) ||
      !DECISION_REASON_CODES.includes(d.reasonCode) ||
      d.decidedBy !== 'owner' ||
      (d.context !== undefined &&
        !['production', 'rehearsal'].includes(d.context)))
    return fail('malformed_package', 'not a v1 owner decision record');
  const signerPublicKey = normalizePublicKey(d.signerPublicKey, 'ed25519');
  if (!signerPublicKey)
    return fail('invalid_public_key', 'signerPublicKey is not Ed25519');
  if (o.expectedSignerPublicKey || d.context !== 'rehearsal') {
    const expected = o.expectedSignerPublicKey
      ? normalizePublicKey(o.expectedSignerPublicKey, 'ed25519') : null;
    if (!expected || expected !== signerPublicKey)
      return fail('untrusted_signer',
        'decision signer is not the pinned owner key');
  }
  // Grant ceiling: even a validly signed record may never claim
  // owner visibility or historical epochs, and a rejection grants
  // no group key at all.
  const g = d.grants || {};
  if (g.ownerVisibility !== false || g.historicalEpochs !== false ||
      (d.decision === 'approved'
        ? g.groupKey !== 'next-rotation-only' : g.groupKey !== false))
    return fail('malformed_package',
      'decision grants exceed the registration trust boundary');
  let ok = false;
  try {
    ok = typeof d.signature === 'string' && crypto.verify(
      null, decisionSigningBytes({ ...d, signerPublicKey }),
      signerPublicKey, Buffer.from(d.signature, 'base64'));
  } catch { ok = false; }
  if (!ok)
    return fail('invalid_signature', 'decision signature does not verify');
  return { ok: true, decision: d.decision, reasonCode: d.reasonCode,
           context: d.context || 'production',
           // pinned=false only for unpinned rehearsal verification;
           // never let it read as owner-key-verified.
           pinned: !!o.expectedSignerPublicKey,
           candidateId: d.candidateId, room: d.room,
           fingerprint: d.fingerprint, decidedAt: d.decidedAt,
           grants: d.grants };
}

function statusSigningBytes(p) {
  return Buffer.from(STATUS_DOMAIN + '\0' + JSON.stringify({
    type: STATUS_PROOF_TYPE, v: 1, candidateId: p.candidateId,
    room: p.room, fingerprint: p.fingerprint, challenge: p.challenge,
  }));
}

// Applicant-side status proof: sign a verifier-issued challenge with
// the application Ed25519 key. The challenge must be single-use and
// short-lived on the verifier side; the proof itself carries no
// expiry so the verifier controls freshness.
function createStatusProof(opts) {
  const o = opts || {};
  if (!NAME_RE.test(o.candidateId || '') || !NAME_RE.test(o.room || ''))
    throw codedError('invalid_candidate_id', 'candidateId/room invalid');
  if (typeof o.challenge !== 'string' || !o.challenge ||
      o.challenge.length > 128)
    throw codedError('invalid_status_proof',
      'challenge is required (max 128 chars)');
  const ed25519 = normalizePublicKey(o.publicKeys &&
    o.publicKeys.ed25519, 'ed25519');
  const x25519 = normalizePublicKey(o.publicKeys &&
    o.publicKeys.x25519, 'x25519');
  if (!ed25519 || !x25519)
    throw codedError('invalid_public_key',
      'publicKeys must carry ed25519 + x25519 SPKI PEMs');
  let signer;
  try { signer = crypto.createPrivateKey(o.privateKey); }
  catch (e) {
    throw codedError('invalid_signature',
      'cannot load Ed25519 private key');
  }
  if (signer.asymmetricKeyType !== 'ed25519' ||
      crypto.createPublicKey(signer)
        .export({ type: 'spki', format: 'pem' }) !== ed25519)
    throw codedError('invalid_signature',
      'private key does not match the ed25519 public key');
  const proof = {
    type: STATUS_PROOF_TYPE, v: 1, candidateId: o.candidateId,
    room: o.room, publicKeys: { ed25519, x25519 },
    fingerprint: fingerprintOf({ ed25519, x25519 }),
    challenge: o.challenge,
  };
  proof.signature = crypto
    .sign(null, statusSigningBytes(proof), signer).toString('base64');
  return proof;
}

// Status self-check: only the key holder can learn the status of
// their own application (no enumeration by candidate id). Returns
// the latest record's status plus the rejection/expiry reason code.
function queryStatus(store, proof, opts) {
  const o = opts || {};
  const now = o.now ? new Date(o.now) : new Date();
  if (!proof || typeof proof !== 'object' ||
      proof.type !== STATUS_PROOF_TYPE || proof.v !== 1 ||
      typeof proof.challenge !== 'string' || !proof.challenge)
    return fail('invalid_status_proof', 'not a v1 status proof');
  if (o.expectedChallenge !== undefined &&
      proof.challenge !== o.expectedChallenge)
    return fail('invalid_status_proof', 'challenge mismatch');
  const ed25519 = normalizePublicKey(proof.publicKeys &&
    proof.publicKeys.ed25519, 'ed25519');
  const x25519 = normalizePublicKey(proof.publicKeys &&
    proof.publicKeys.x25519, 'x25519');
  if (!ed25519 || !x25519)
    return fail('invalid_status_proof', 'proof public keys invalid');
  const fingerprint = fingerprintOf({ ed25519, x25519 });
  if (proof.fingerprint !== fingerprint)
    return fail('invalid_status_proof',
      'proof fingerprint does not match its public keys');
  let ok = false;
  try {
    ok = typeof proof.signature === 'string' && crypto.verify(
      null, statusSigningBytes({ ...proof, fingerprint }), ed25519,
      Buffer.from(proof.signature, 'base64'));
  } catch { ok = false; }
  if (!ok)
    return fail('invalid_status_proof', 'status proof signature invalid');
  const record = [...store.list()].reverse().find((r) =>
    r.candidateId === proof.candidateId && r.room === proof.room &&
    r.fingerprint === fingerprint);
  if (!record)
    return fail('unknown_application',
      'no application for this id/room/fingerprint');
  let reasonCode = record.decisionReasonCode || null;
  if (record.status === 'pending') {
    const deadlines = record.trackExpiresAt
      ? Object.values(record.trackExpiresAt) : [record.expiresAt];
    const live = deadlines.some((v) => !v || Date.parse(v) > now.getTime());
    if (!live) reasonCode = 'expired_application';
  }
  return {
    ok: true, candidateId: record.candidateId, room: record.room,
    fingerprint: record.fingerprint, status: record.status,
    reasonCode, decidedAt: record.decidedAt || null,
    // Applicants see whether their decision was a rehearsal, so a
    // rehearsal approval is not mistaken for production approval.
    context: record.decidedAt
      ? (record.decisionContext || 'production') : null,
    expiresAt: record.expiresAt || null, recordId: record.id,
    grants: record.status === 'approved' || record.status === 'joined'
      ? { groupKey: 'next-rotation-only', ownerVisibility: false,
          historicalEpochs: false }
      : { ...NO_GRANTS },
  };
}

module.exports = {
  APPLICATION_TYPE, DECISION_TYPE, STATUS_PROOF_TYPE,
  REASON_CODES, DECISION_REASON_CODES, MAX_WINDOW_MS,
  createApplication, validateApplication, extractApplication,
  validateIssueBody, submitApplication, decideApplication,
  verifyDecisionRecord, createStatusProof, queryStatus,
};
