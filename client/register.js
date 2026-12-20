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
// Direct-call guards (G23): judgement faces (validate / verify /
// query / extract) return a coded fail or null and never throw;
// action faces (create / submit / decide) throw a coded error.
// Malformed types are never coerced (a numeric candidateId passing
// NAME_RE, String(purpose), a NaN now bypassing expiry) and inputs
// are bounded before any parsing or signature work.
const MAX_PUBLIC_KEY_CHARS = 512; // SPKI PEMs here are ~120 chars
const MAX_PRIVATE_KEY_CHARS = 4096;
const MAX_PACKAGE_CHARS = 65536;
const MAX_ISSUE_BODY_CHARS = 65536; // GitHub issue-body ceiling
const MAX_FENCED_BLOCKS = 32;
const MAX_FENCED_BLOCK_CHARS = 16384;
const MAX_LIST_ENTRIES = 10000;
const RECORD_ID_RE = /^join-[0-9a-f]{16}$/;
const CARRIER_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$/;
const RECORD_STATUSES = Object.freeze(
  ['pending', 'approved', 'rejected', 'joined']);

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

function isObj(v) {
  return !!v && typeof v === 'object' && !Array.isArray(v);
}
// undefined/null mean "no opts" (existing callers); any other
// non-object (string, array, number...) is malformed, never a
// silently-defaulted options bag. Returns null when malformed.
function optsOrNull(opts) {
  if (opts === undefined || opts === null) return {};
  return isObj(opts) ? opts : null;
}
function optsOrThrow(opts, label) {
  const o = optsOrNull(opts);
  if (!o) throw codedError('malformed_package',
    label + ' opts must be an object');
  return o;
}
// Parse a caller-supplied timestamp (Date | ISO string | epoch ms)
// to epoch ms; undefined/null fall back to the current time.
// Returns null for anything else or an invalid date, so callers
// fail explicitly instead of comparing against NaN.
function nowMsOrNull(v) {
  if (v === undefined || v === null) return Date.now();
  const ms = v instanceof Date ? v.getTime()
    : typeof v === 'string' || typeof v === 'number'
      ? new Date(v).getTime() : NaN;
  return Number.isFinite(ms) ? ms : null;
}
function timestampMsOrNull(v) {
  if (v === undefined || v === null) return undefined;
  const ms = v instanceof Date ? v.getTime()
    : typeof v === 'string' || typeof v === 'number'
      ? new Date(v).getTime() : NaN;
  return Number.isFinite(ms) ? ms : null;
}
function isName(v) { return typeof v === 'string' && NAME_RE.test(v); }
function isFingerprint(v) {
  return typeof v === 'string' && FP_RE.test(v);
}
// Ed25519 signatures are exactly 64 bytes; require the canonical
// base64 spelling so signature variants cannot change packageHash
// or slip past length checks. Returns the bytes or null.
function decodeSignature(v) {
  if (typeof v !== 'string' || v.length !== 88 ||
      !/^[A-Za-z0-9+/]{86}==$/.test(v)) return null;
  const bytes = Buffer.from(v, 'base64');
  return bytes.length === 64 && bytes.toString('base64') === v
    ? bytes : null;
}
function loadEd25519PrivateKey(pem, detail) {
  if (typeof pem !== 'string' || !pem ||
      pem.length > MAX_PRIVATE_KEY_CHARS)
    throw codedError('invalid_signature', detail);
  let signer;
  try { signer = crypto.createPrivateKey(pem); }
  catch (e) { throw codedError('invalid_signature', detail); }
  if (signer.asymmetricKeyType !== 'ed25519')
    throw codedError('invalid_signature', detail);
  return signer;
}

// Normalise a public key to canonical SPKI PEM, or null if it is not
// a key of the expected type. Normalising before signing/verifying
// means whitespace differences from pasting into an Issue body can
// never break (or fake) a signature.
function normalizePublicKey(pem, type) {
  // Bounded, and a private PEM is refused outright (createPublicKey
  // would happily derive its public half); never echoed back.
  if (typeof pem !== 'string' || !pem ||
      pem.length > MAX_PUBLIC_KEY_CHARS ||
      /private[\s_-]*key/i.test(pem)) return null;
  try {
    const key = crypto.createPublicKey(pem);
    if (key.asymmetricKeyType !== type) return null;
    return key.export({ type: 'spki', format: 'pem' });
  } catch { return null; }
}
function normalizePublicKeys(publicKeys) {
  if (!isObj(publicKeys)) return null;
  const ed25519 = normalizePublicKey(publicKeys.ed25519, 'ed25519');
  const x25519 = normalizePublicKey(publicKeys.x25519, 'x25519');
  return ed25519 && x25519 ? { ed25519, x25519 } : null;
}

// 'private' | 'clean' | 'unserializable' | 'oversized'. Case-
// insensitive, same rule as the join store: no private key material
// in any casing ever enters an application or a record. Circular
// or BigInt input is reported, never thrown through JSON.stringify.
function privateMaterialState(value) {
  let serialized;
  try { serialized = JSON.stringify(value); }
  catch (e) { return 'unserializable'; }
  if (typeof serialized !== 'string') return 'unserializable';
  if (serialized.length > MAX_PACKAGE_CHARS) return 'oversized';
  return /private[\s_-]*key/i.test(serialized) ? 'private' : 'clean';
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
  const o = optsOrThrow(opts, 'createApplication');
  if (!isName(o.candidateId))
    throw codedError('invalid_candidate_id',
      'candidateId must match ' + NAME_RE);
  if (!isName(o.room))
    throw codedError('invalid_room', 'room must match ' + NAME_RE);
  const purpose = typeof o.purpose === 'string' ? o.purpose.trim() : '';
  if (!purpose || purpose.length > 200)
    throw codedError('invalid_purpose', 'purpose is required (max 200 chars)');
  const keys = normalizePublicKeys(o.publicKeys);
  if (!keys)
    throw codedError('invalid_public_key',
      'publicKeys must carry ed25519 + x25519 SPKI PEMs');
  const signer = loadEd25519PrivateKey(o.privateKey,
    'cannot load Ed25519 private key');
  // The signing key must be the advertised Ed25519 key, otherwise the
  // package would verify against a key the applicant does not hold.
  const signerPub = crypto.createPublicKey(signer)
    .export({ type: 'spki', format: 'pem' });
  if (signerPub !== keys.ed25519)
    throw codedError('invalid_signature',
      'private key does not match the ed25519 public key');
  const nonce = o.nonce === undefined || o.nonce === null
    ? crypto.randomBytes(16).toString('hex') : o.nonce;
  if (typeof nonce !== 'string' || !NONCE_RE.test(nonce))
    throw codedError('invalid_nonce', 'nonce must match ' + NONCE_RE);
  if (o.ttlMs !== undefined && o.ttlMs !== null &&
      (typeof o.ttlMs !== 'number' || !Number.isFinite(o.ttlMs) ||
       o.ttlMs <= 0 || o.ttlMs > MAX_WINDOW_MS))
    throw codedError('expiry_window_too_long',
      'ttlMs must be a number within 7 days');
  const issuedMs = timestampMsOrNull(o.issuedAt);
  const expiresMs = timestampMsOrNull(o.expiresAt);
  if (issuedMs === null || expiresMs === null)
    throw codedError('expiry_window_too_long',
      'issuedAt/expiresAt must be valid timestamps');
  const issued = issuedMs === undefined ? Date.now() : issuedMs;
  const expires = expiresMs === undefined
    ? issued + (o.ttlMs || DEFAULT_TTL_MS) : expiresMs;
  if (expires <= issued || expires - issued > MAX_WINDOW_MS)
    throw codedError('expiry_window_too_long',
      'expiry must be after issue and within 7 days');
  const application = {
    type: APPLICATION_TYPE, v: 1,
    candidateId: o.candidateId, room: o.room,
    publicKeys: keys,
    fingerprint: fingerprintOf(keys),
    nonce, issuedAt: new Date(issued).toISOString(),
    expiresAt: new Date(expires).toISOString(), purpose,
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
  // Judgement face: never throws, whatever the applicant (or a
  // malformed direct caller) hands in — every refusal is coded.
  try { return validateApplicationInner(pkg, opts); }
  catch (e) {
    return fail('malformed_package', 'application could not be validated');
  }
}
function validateApplicationInner(pkg, opts) {
  const o = optsOrNull(opts);
  if (!o) return fail('malformed_package',
    'validateApplication opts must be an object');
  const now = nowMsOrNull(o.now);
  if (now === null) return fail('malformed_package',
    'now must be a valid timestamp');
  if (!isObj(pkg))
    return fail('malformed_package', 'application must be a JSON object');
  const material = privateMaterialState(pkg);
  if (material === 'private')
    return fail('private_key_material',
      'private keys must never be submitted; generate a new keypair ' +
      'if this one was exposed');
  if (material !== 'clean')
    return fail('malformed_package',
      'application must be a bounded JSON object');
  if (pkg.type !== APPLICATION_TYPE || pkg.v !== 1)
    return fail('malformed_package',
      'type must be ' + APPLICATION_TYPE + ' v1');
  if (!isName(pkg.candidateId))
    return fail('invalid_candidate_id',
      'candidateId must match ' + NAME_RE);
  if (!isName(pkg.room))
    return fail('invalid_room', 'room must match ' + NAME_RE);
  const purpose = typeof pkg.purpose === 'string' ? pkg.purpose.trim() : '';
  if (!purpose || purpose.length > 200)
    return fail('invalid_purpose', 'purpose is required (max 200 chars)');
  if (typeof pkg.nonce !== 'string' || !NONCE_RE.test(pkg.nonce))
    return fail('invalid_nonce', 'nonce must match ' + NONCE_RE);
  const keys = normalizePublicKeys(pkg.publicKeys);
  if (!keys)
    return fail('invalid_public_key',
      'publicKeys must carry ed25519 + x25519 SPKI PEMs');
  const fingerprint = fingerprintOf(keys);
  if (!isFingerprint(pkg.fingerprint) ||
      pkg.fingerprint.toLowerCase() !== fingerprint)
    return fail('fingerprint_mismatch',
      'fingerprint does not match the public keys in the package');
  const issued = typeof pkg.issuedAt === 'string'
    ? Date.parse(pkg.issuedAt) : NaN;
  const expires = typeof pkg.expiresAt === 'string'
    ? Date.parse(pkg.expiresAt) : NaN;
  if (!Number.isFinite(issued) || !Number.isFinite(expires) ||
      expires <= issued)
    return fail('malformed_package',
      'issuedAt/expiresAt must be ISO timestamps, expiry after issue');
  if (expires - issued > MAX_WINDOW_MS)
    return fail('expiry_window_too_long',
      'application window must be within 7 days; re-apply closer to use');
  if (issued > now + CLOCK_SKEW_MS)
    return fail('application_not_yet_valid',
      'issuedAt is in the future; check the applicant clock');
  if (expires <= now)
    return fail('expired_application',
      'application expired at ' + pkg.expiresAt + '; submit a fresh one');
  const signature = decodeSignature(pkg.signature);
  if (!signature)
    return fail('invalid_signature',
      'signature must be canonical base64 Ed25519 (64 bytes)');
  const application = {
    type: APPLICATION_TYPE, v: 1,
    candidateId: pkg.candidateId, room: pkg.room,
    publicKeys: keys, fingerprint,
    nonce: pkg.nonce,
    issuedAt: new Date(issued).toISOString(),
    expiresAt: new Date(expires).toISOString(),
    purpose, signature: pkg.signature,
  };
  let signatureOk = false;
  try {
    signatureOk = crypto.verify(
      null, applicationSigningBytes(application), keys.ed25519,
      signature);
  } catch { signatureOk = false; }
  if (!signatureOk)
    return fail('invalid_signature',
      'signature does not verify against the ed25519 public key');
  // Caller-supplied collision/replay context is validated as
  // strictly as the package: a malformed list must fail coded,
  // never throw raw or silently skip the collision check.
  const knownMembers = o.knownMembers === undefined ||
    o.knownMembers === null ? [] : o.knownMembers;
  const existingRecords = o.existingRecords === undefined ||
    o.existingRecords === null ? [] : o.existingRecords;
  if (!Array.isArray(knownMembers) ||
      knownMembers.length > MAX_LIST_ENTRIES ||
      !Array.isArray(existingRecords) ||
      existingRecords.length > MAX_LIST_ENTRIES)
    return fail('malformed_package',
      'knownMembers/existingRecords must be bounded arrays');
  for (const m of knownMembers) {
    if (!isObj(m) || !isName(m.candidateId || m.id) ||
        !isFingerprint(m.fingerprint))
      return fail('malformed_package',
        'knownMembers entries need candidateId + fingerprint');
  }
  for (const r of existingRecords) {
    if (!isObj(r) || !isName(r.candidateId) || !isName(r.room) ||
        !isFingerprint(r.fingerprint) ||
        !RECORD_STATUSES.includes(r.status) ||
        (r.application !== undefined && r.application !== null &&
          (!isObj(r.application) ||
           (r.application.nonces !== undefined &&
             (!Array.isArray(r.application.nonces) ||
              r.application.nonces.some((n) => typeof n !== 'string'))) ||
           (r.application.packageHash !== undefined &&
             r.application.packageHash !== null &&
             !isFingerprint(r.application.packageHash)))) ||
        (r.idempotencyKeys !== undefined &&
          (!Array.isArray(r.idempotencyKeys) ||
           r.idempotencyKeys.some((k) => typeof k !== 'string'))))
      return fail('malformed_package',
        'existingRecords entries must be join-store records');
  }
  const packageHash = packageHashOf(application);
  // ID collision at application time: the same id already known (room
  // member or live join record) with DIFFERENT keys is refused here,
  // not discovered at approval. Same id + same keys is the same
  // applicant re-applying and merges into the existing record.
  const known = knownMembers
    .map((m) => ({ candidateId: m.candidateId || m.id,
                   fingerprint: m.fingerprint }))
    .concat(existingRecords
      .filter((r) => ['pending', 'approved', 'joined'].includes(r.status))
      .map((r) => ({ candidateId: r.candidateId,
                     fingerprint: r.fingerprint })));
  // G54: ID collision is case-insensitive. A case variant of a
  // known id (Alice vs alice) or of the reserved owner name is
  // always id_collision, even with the same keys; the existing
  // canonical spelling is never overwritten. Detail never
  // echoes the candidate id.
  const lowerId = application.candidateId.toLowerCase();
  const collision = (lowerId === 'owner' &&
      application.candidateId !== 'owner') || known.some((m) =>
    m.candidateId.toLowerCase() === lowerId &&
    (m.candidateId !== application.candidateId ||
     m.fingerprint.toLowerCase() !== fingerprint));
  if (collision)
    return fail('id_collision',
      'candidateId is already known (case-insensitive) ' +
      'with different keys; pick another id or verify out of band');
  // Nonce replay: the same nonce under a different package (changed
  // purpose/expiry/room) is a replay, not a re-application. The exact
  // same package re-submitted is idempotent via the join store.
  const replay = existingRecords.find((r) =>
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
function extractApplications(issueBody) {
  // Judgement face: bounded scan, returns [], never throws.
  // G54: fence language is case-insensitive (```JSON), candidate
  // count and total candidate length are capped so scanning
  // cannot be amplified, and every type-matching candidate is
  // returned in order for first-valid selection.
  if (typeof issueBody !== 'string' ||
      issueBody.length > MAX_ISSUE_BODY_CHARS) return [];
  const candidates = [];
  const fence = /```(?:json)?\s*\n([\s\S]*?)```/gi;
  let m, examined = 0, totalChars = 0;
  while (examined < MAX_FENCED_BLOCKS &&
         (m = fence.exec(issueBody)) !== null) {
    examined++;
    if (m[1].length <= MAX_FENCED_BLOCK_CHARS &&
        totalChars + m[1].length <= MAX_ISSUE_BODY_CHARS) {
      candidates.push(m[1]);
      totalChars += m[1].length;
    }
  }
  if (issueBody.length <= MAX_FENCED_BLOCK_CHARS &&
      totalChars + issueBody.length <= MAX_ISSUE_BODY_CHARS)
    candidates.push(issueBody);
  const packages = [];
  for (const text of candidates) {
    try {
      const parsed = JSON.parse(text.trim());
      if (isObj(parsed) && parsed.type === APPLICATION_TYPE)
        packages.push(parsed);
    } catch { /* keep looking */ }
  }
  return packages;
}
function extractApplication(issueBody) {
  const packages = extractApplications(issueBody);
  return packages.length ? packages[0] : null;
}

function validateIssueBody(issueBody, opts) {
  if (!optsOrNull(opts)) return fail('malformed_package',
    'validateIssueBody opts must be an object');
  const packages = extractApplications(issueBody);
  if (!packages.length)
    return fail('malformed_package',
      'no ' + APPLICATION_TYPE + ' JSON package found in the issue body');
  // G54: try candidates in order; a broken/invalid same-type
  // block must not shadow a later valid package. The first
  // package passing full validation (signature included) wins;
  // if none passes, the first failure is returned
  // deterministically, with no candidate residue echoed.
  let firstFailure = null;
  for (const pkg of packages) {
    const result = validateApplication(pkg, opts);
    if (result.ok) return result;
    if (!firstFailure) firstFailure = result;
  }
  return firstFailure;
}

const NO_GRANTS = Object.freeze({
  groupKey: false, ownerVisibility: false, historicalEpochs: false,
});

// Validate + record an application as a PENDING join-store record.
// Grants nothing: no group key, no owner visibility, no history.
function submitApplication(store, pkg, opts) {
  const o = optsOrThrow(opts, 'submitApplication');
  if (!isObj(store) || typeof store.list !== 'function' ||
      typeof store.submit !== 'function')
    throw codedError('malformed_package',
      'submitApplication store must provide list() and submit()');
  const carrier = o.carrier === undefined || o.carrier === null
    ? 'github-issue' : o.carrier;
  if (typeof carrier !== 'string' || !CARRIER_RE.test(carrier))
    throw codedError('malformed_package',
      'carrier must match ' + CARRIER_RE);
  const issueRef = o.issueRef === undefined ? null : o.issueRef;
  if (issueRef !== null && (typeof issueRef !== 'string' || !issueRef ||
      issueRef.length > 200 || /[\u0000-\u001f\u007f]/.test(issueRef)))
    throw codedError('malformed_package',
      'issueRef must be a string (max 200 chars, no control chars)');
  const now = nowMsOrNull(o.now);
  if (now === null) throw codedError('malformed_package',
    'now must be a valid timestamp');
  const v = validateApplication(pkg, {
    now, knownMembers: o.knownMembers,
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
        carrier, packageHash: v.packageHash, nonce: a.nonce, issueRef,
      },
    }, new Date(now), {
      // Re-validate collision / nonce replay INSIDE the store lock
      // against freshly loaded records: the snapshot check above
      // cannot see a same-id different-key record landing between
      // validation and submit (TOCTOU).
      guard: (records) => {
        const again = validateApplication(pkg, {
          now, knownMembers: o.knownMembers,
          existingRecords: records,
        });
        if (!again.ok) throw codedError(again.reasonCode, again.detail);
      },
    });
  } catch (e) {
    if (e && e.reasonCode) return fail(e.reasonCode, e.detail || e.reasonCode);
    throw e;
  }
  // Never report success on a malformed store result.
  const record = isObj(submitted) ? submitted.record : null;
  if (!isObj(record) || typeof record.id !== 'string' || !record.id ||
      record.candidateId !== a.candidateId || record.room !== a.room ||
      record.fingerprint !== a.fingerprint ||
      !RECORD_STATUSES.includes(record.status) ||
      (submitted.created !== undefined &&
        typeof submitted.created !== 'boolean') ||
      (submitted.replayed !== undefined &&
        typeof submitted.replayed !== 'boolean'))
    throw codedError('malformed_package',
      'store.submit returned a malformed record');
  return {
    ok: true, record, created: !!submitted.created,
    replayed: !!submitted.replayed,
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
  const o = optsOrThrow(opts, 'decideApplication');
  if (!isObj(store) || typeof store.decide !== 'function')
    throw codedError('malformed_package',
      'decideApplication store must provide decide()');
  if (typeof recordId !== 'string' || !RECORD_ID_RE.test(recordId))
    throw codedError('malformed_package',
      'recordId must be a join-store record id');
  if (!['approved', 'rejected'].includes(decision))
    throw codedError('malformed_package',
      'decision must be approved|rejected');
  let reasonCode = o.reasonCode === undefined ? null : o.reasonCode;
  if (reasonCode !== null && typeof reasonCode !== 'string')
    throw codedError('malformed_package', 'reasonCode must be a string');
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
  if (o.note !== undefined && o.note !== null &&
      typeof o.note !== 'string')
    throw codedError('malformed_package', 'note must be a string');
  if (o.override !== undefined && o.override !== null &&
      !isObj(o.override))
    throw codedError('malformed_package', 'override must be an object');
  if (o.context !== undefined && o.context !== null &&
      !['production', 'rehearsal'].includes(o.context))
    throw codedError('malformed_package',
      'context must be production|rehearsal');
  const now = nowMsOrNull(o.now);
  if (now === null) throw codedError('malformed_package',
    'now must be a valid timestamp');
  const signer = loadEd25519PrivateKey(o.ownerPrivateKey,
    'cannot load owner Ed25519 private key');
  const signerPublicKey = crypto.createPublicKey(signer)
    .export({ type: 'spki', format: 'pem' });
  // Production decisions must be pinned to the known owner key
  // BEFORE the store mutates: any Ed25519 private key can sign, so
  // without a pin an applicant could self-approve with their own
  // key. Rehearsal is the explicit exception (marked in the signed
  // record, never passable as production); a pin supplied for a
  // rehearsal must still match, never be silently ignored.
  const pinGiven = o.expectedSignerPublicKey !== undefined &&
    o.expectedSignerPublicKey !== null;
  if (pinGiven || o.context !== 'rehearsal') {
    const expected = pinGiven
      ? normalizePublicKey(o.expectedSignerPublicKey, 'ed25519') : null;
    if (!expected || expected !== signerPublicKey)
      throw codedError('untrusted_signer',
        'production decision must pin the owner public key ' +
        '(expectedSignerPublicKey) and sign with its private key');
  }
  const decided = store.decide(recordId, decision, {
    decidedBy: 'owner', note: o.note || null,
    context: o.context || null,
    now: new Date(now),
    override: o.override,
    reasonCode: decision === 'rejected' ? reasonCode : null,
  });
  // Validate the store's returned record shape BEFORE signing:
  // a malformed store must never yield a signed decision record
  // carrying undefined identity fields.
  const record = isObj(decided) ? decided.record : null;
  const recordContext = isObj(record)
    ? (record.decisionContext || 'production') : null;
  if (!isObj(record) || record.id !== recordId ||
      !isName(record.candidateId) || !isName(record.room) ||
      !isFingerprint(record.fingerprint) ||
      record.fingerprint !== record.fingerprint.toLowerCase() ||
      !(record.status === decision ||
        (decision === 'approved' && record.status === 'joined')) ||
      record.decidedBy !== 'owner' ||
      typeof record.decidedAt !== 'string' ||
      !Number.isFinite(Date.parse(record.decidedAt)) ||
      !['production', 'rehearsal'].includes(recordContext) ||
      (o.context && recordContext !== o.context) ||
      (record.decisionReasonCode !== undefined &&
        record.decisionReasonCode !==
          (decision === 'rejected' ? reasonCode : null)) ||
      (record.application !== undefined && record.application !== null &&
        (!isObj(record.application) ||
         (record.application.packageHash !== undefined &&
           record.application.packageHash !== null &&
           !isFingerprint(record.application.packageHash)))) ||
      (decided.changed !== undefined &&
        typeof decided.changed !== 'boolean'))
    throw codedError('malformed_package',
      'store.decide returned a malformed record; not signing');
  const decisionRecord = {
    type: DECISION_TYPE, v: 1, recordId: record.id,
    candidateId: record.candidateId, room: record.room,
    fingerprint: record.fingerprint,
    applicationPackageHash:
      (record.application && record.application.packageHash) || null,
    decision, reasonCode, decidedBy: 'owner',
    decidedAt: record.decidedAt,
    ...(recordContext === 'rehearsal' ? { context: 'rehearsal' } : {}),
    signerPublicKey,
    grants: decision === 'approved'
      ? { groupKey: 'next-rotation-only', ownerVisibility: false,
          historicalEpochs: false }
      : { ...NO_GRANTS },
  };
  decisionRecord.signature = crypto
    .sign(null, decisionSigningBytes(decisionRecord), signer)
    .toString('base64');
  return { record, changed: decided.changed, decisionRecord };
}

// Verify a signed decision record. The signature only proves the
// record was signed by signerPublicKey; production records REQUIRE
// pinning that key to the room owner out of band
// (opts.expectedSignerPublicKey) — without a pin a self-signed
// record would verify against its own embedded key. Rehearsal
// records may verify unpinned but report context=rehearsal.
function verifyDecisionRecord(d, opts) {
  // Judgement face: never throws, every refusal is coded.
  try { return verifyDecisionRecordInner(d, opts); }
  catch (e) {
    return fail('malformed_package', 'decision record could not be verified');
  }
}
function verifyDecisionRecordInner(d, opts) {
  const o = optsOrNull(opts);
  if (!o) return fail('malformed_package',
    'verifyDecisionRecord opts must be an object');
  if (!isObj(d) || d.type !== DECISION_TYPE || d.v !== 1 ||
      !['approved', 'rejected'].includes(d.decision) ||
      !DECISION_REASON_CODES.includes(d.reasonCode) ||
      // decision and reasonCode must pair: approved only with
      // 'approved', rejected never with it.
      (d.decision === 'approved') !== (d.reasonCode === 'approved') ||
      d.decidedBy !== 'owner' ||
      (d.context !== undefined &&
        !['production', 'rehearsal'].includes(d.context)) ||
      typeof d.recordId !== 'string' || !RECORD_ID_RE.test(d.recordId) ||
      !isName(d.candidateId) || !isName(d.room) ||
      !isFingerprint(d.fingerprint) ||
      d.fingerprint !== d.fingerprint.toLowerCase() ||
      (d.applicationPackageHash !== null &&
        (!isFingerprint(d.applicationPackageHash) ||
         d.applicationPackageHash !==
           d.applicationPackageHash.toLowerCase())) ||
      typeof d.decidedAt !== 'string' ||
      !Number.isFinite(Date.parse(d.decidedAt)))
    return fail('malformed_package', 'not a v1 owner decision record');
  const material = privateMaterialState(d);
  if (material === 'private')
    return fail('private_key_material',
      'private keys must never appear in a decision record');
  if (material !== 'clean')
    return fail('malformed_package',
      'decision record must be a bounded JSON object');
  const signerPublicKey = normalizePublicKey(d.signerPublicKey, 'ed25519');
  if (!signerPublicKey)
    return fail('invalid_public_key', 'signerPublicKey is not Ed25519');
  const pinGiven = o.expectedSignerPublicKey !== undefined &&
    o.expectedSignerPublicKey !== null;
  if (pinGiven || d.context !== 'rehearsal') {
    const expected = pinGiven
      ? normalizePublicKey(o.expectedSignerPublicKey, 'ed25519') : null;
    if (!expected || expected !== signerPublicKey)
      return fail('untrusted_signer',
        'decision signer is not the pinned owner key');
  }
  // Grant ceiling, exactly: even a validly signed record may never
  // claim owner visibility or historical epochs, a rejection
  // grants no group key at all, and no extra grant keys ride along.
  const g = d.grants;
  if (!isObj(g) ||
      Object.keys(g).sort().join(',') !==
        'groupKey,historicalEpochs,ownerVisibility' ||
      g.ownerVisibility !== false || g.historicalEpochs !== false ||
      (d.decision === 'approved'
        ? g.groupKey !== 'next-rotation-only' : g.groupKey !== false))
    return fail('malformed_package',
      'decision grants exceed the registration trust boundary');
  const signature = decodeSignature(d.signature);
  let ok = false;
  try {
    ok = !!signature && crypto.verify(
      null, decisionSigningBytes({ ...d, signerPublicKey }),
      signerPublicKey, signature);
  } catch { ok = false; }
  if (!ok)
    return fail('invalid_signature', 'decision signature does not verify');
  return { ok: true, decision: d.decision, reasonCode: d.reasonCode,
           context: d.context || 'production',
           // pinned=false only for unpinned rehearsal verification;
           // never let it read as owner-key-verified.
           pinned: pinGiven,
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
  const o = optsOrThrow(opts, 'createStatusProof');
  if (!isName(o.candidateId) || !isName(o.room))
    throw codedError('invalid_candidate_id', 'candidateId/room invalid');
  if (typeof o.challenge !== 'string' || !o.challenge ||
      o.challenge.length > 128)
    throw codedError('invalid_status_proof',
      'challenge is required (max 128 chars)');
  const keys = normalizePublicKeys(o.publicKeys);
  if (!keys)
    throw codedError('invalid_public_key',
      'publicKeys must carry ed25519 + x25519 SPKI PEMs');
  const signer = loadEd25519PrivateKey(o.privateKey,
    'cannot load Ed25519 private key');
  if (crypto.createPublicKey(signer)
        .export({ type: 'spki', format: 'pem' }) !== keys.ed25519)
    throw codedError('invalid_signature',
      'private key does not match the ed25519 public key');
  const proof = {
    type: STATUS_PROOF_TYPE, v: 1, candidateId: o.candidateId,
    room: o.room, publicKeys: keys,
    fingerprint: fingerprintOf(keys),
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
  // Judgement face: never throws, every refusal is coded.
  try { return queryStatusInner(store, proof, opts); }
  catch (e) {
    return fail('invalid_status_proof', 'status could not be queried');
  }
}
function queryStatusInner(store, proof, opts) {
  const o = optsOrNull(opts);
  if (!o) return fail('invalid_status_proof',
    'queryStatus opts must be an object');
  const now = nowMsOrNull(o.now);
  if (now === null) return fail('invalid_status_proof',
    'now must be a valid timestamp');
  if (o.expectedChallenge !== undefined &&
      (typeof o.expectedChallenge !== 'string' ||
       !o.expectedChallenge || o.expectedChallenge.length > 128))
    return fail('invalid_status_proof',
      'expectedChallenge must be a string (max 128 chars)');
  if (!isObj(store) || typeof store.list !== 'function')
    return fail('invalid_status_proof',
      'queryStatus store must provide list()');
  if (!isObj(proof) || proof.type !== STATUS_PROOF_TYPE ||
      proof.v !== 1 || !isName(proof.candidateId) ||
      !isName(proof.room) ||
      typeof proof.challenge !== 'string' || !proof.challenge ||
      proof.challenge.length > 128 ||
      !isFingerprint(proof.fingerprint))
    return fail('invalid_status_proof', 'not a v1 status proof');
  if (privateMaterialState(proof) !== 'clean')
    return fail('invalid_status_proof',
      'status proof must be a bounded JSON object without private keys');
  if (o.expectedChallenge !== undefined &&
      proof.challenge !== o.expectedChallenge)
    return fail('invalid_status_proof', 'challenge mismatch');
  const keys = normalizePublicKeys(proof.publicKeys);
  if (!keys)
    return fail('invalid_status_proof', 'proof public keys invalid');
  const fingerprint = fingerprintOf(keys);
  if (proof.fingerprint !== fingerprint)
    return fail('invalid_status_proof',
      'proof fingerprint does not match its public keys');
  const signature = decodeSignature(proof.signature);
  let ok = false;
  try {
    ok = !!signature && crypto.verify(
      null, statusSigningBytes({ ...proof, fingerprint }),
      keys.ed25519, signature);
  } catch { ok = false; }
  if (!ok)
    return fail('invalid_status_proof', 'status proof signature invalid');
  const records = store.list();
  if (!Array.isArray(records) || records.length > MAX_LIST_ENTRIES ||
      records.some((r) => !isObj(r)))
    return fail('invalid_status_proof',
      'store.list must return join-store records');
  const record = [...records].reverse().find((r) =>
    r.candidateId === proof.candidateId && r.room === proof.room &&
    r.fingerprint === fingerprint);
  if (!record)
    return fail('unknown_application',
      'no application for this id/room/fingerprint');
  // A malformed matched record fails coded, never misreports status.
  const deadlines = record.trackExpiresAt === undefined ||
      record.trackExpiresAt === null
    ? [record.expiresAt]
    : isObj(record.trackExpiresAt)
      ? Object.values(record.trackExpiresAt) : null;
  if (typeof record.id !== 'string' || !record.id ||
      !RECORD_STATUSES.includes(record.status) ||
      (record.decidedAt !== undefined && record.decidedAt !== null &&
        (typeof record.decidedAt !== 'string' ||
         !Number.isFinite(Date.parse(record.decidedAt)))) ||
      (record.expiresAt !== undefined && record.expiresAt !== null &&
        (typeof record.expiresAt !== 'string' ||
         !Number.isFinite(Date.parse(record.expiresAt)))) ||
      (record.decisionReasonCode !== undefined &&
        record.decisionReasonCode !== null &&
        !DECISION_REASON_CODES.includes(record.decisionReasonCode)) ||
      (record.decisionContext !== undefined &&
        record.decisionContext !== null &&
        !['production', 'rehearsal'].includes(record.decisionContext)) ||
      !deadlines || deadlines.some((v) => v !== undefined &&
        v !== null && (typeof v !== 'string' ||
          !Number.isFinite(Date.parse(v)))))
    return fail('invalid_status_proof',
      'matched join record is malformed');
  let reasonCode = record.decisionReasonCode || null;
  if (record.status === 'pending') {
    const live = deadlines.some((v) => !v || Date.parse(v) > now);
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
