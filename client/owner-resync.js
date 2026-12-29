// Owner-signed group-key resync v1 (PROTOCOL §8.1).
//
// Problem: the owner web viewer keeps epoch keys in page memory only,
// so a refresh / reconnect after missing a distribution leaves it
// unable to decrypt the current epoch until someone rotates again.
// Resync lets the owner ask room members for the CURRENT epoch key
// only, wrapped to the owner X25519 public key (§4.3 wrap), without
// rotating the epoch and without ever handing out historical keys.
//
// Wire format reuses the group payload convention: `payload=<JSON>`,
// Ed25519 signature in `sig_b64` over JSON.stringify of the object
// without `sig_b64` (same serialisation rule as §4.2/§8). Field sets
// are exact: unknown fields are rejected, so a signed payload cannot
// smuggle extra semantics past a strict receiver.
//
//   request  {v:1, kind:'owner-resync-req', room, epoch|null,
//             from:'owner', nonce_b64 (16 random bytes), ts (unix ms)}
//            signed with the owner Ed25519 private key. `epoch` is
//            what the requester last knew (null = unknown).
//   response {v:1, kind:'owner-resync-resp', room, epoch (responder's
//             current), nonce_b64 (echo), wrappedKey, from, ts}
//            signed by the responding member; wrappedKey is the
//            current epoch key wrapped to the owner public key.
//
// Guards: ts within ±120s; responders cache room+nonce for 10
// minutes (replay = same nonce only ever answered once) and answer
// at most one request per room+owner per 10s; a request naming an
// epoch newer than the responder's is refused, an older/unknown one
// still only ever receives the current epoch. The requester takes
// the first valid response and ignores later ones. Audit entries
// carry metadata only (ts/room/epoch/nonce prefix/from/result),
// never key material.
const c = require('crypto');
const { wrapKey, checkName, strictB64, MAX_WIRE } = require('./crypto');

const OWNER_NAME = 'owner';
const REQ_KIND = 'owner-resync-req';
const RESP_KIND = 'owner-resync-resp';
const TS_WINDOW_MS = 120 * 1000;      // request/response ts validity
const REPLAY_CACHE_MS = 10 * 60 * 1000;
const RATE_LIMIT_MS = 10 * 1000;      // per room+owner
const RESPONSE_TIMEOUT_MS = 15 * 1000; // requester: then prompt rotate
const MAX_EPOCH = 1000000;            // mirrors client/group.js
const NONCE_BYTES = 16;
const ROOM_RE = /^[A-Za-z0-9_-]{1,64}$/;

function fail(reason, message) {
  const e = new Error(message);
  e.resyncReason = reason;
  throw e;
}
function checkRoom(room) {
  if (typeof room !== 'string' || room === '-' || !ROOM_RE.test(room))
    fail('invalid-room', 'owner-resync room invalid');
  return room;
}
function checkEpoch(epoch, { nullable = false } = {}) {
  if (epoch === null && nullable) return null;
  if (!Number.isSafeInteger(epoch) || epoch < 1 || epoch > MAX_EPOCH)
    fail('invalid-epoch', 'owner-resync epoch invalid');
  return epoch;
}
function checkTs(ts, now) {
  if (!Number.isSafeInteger(ts) || ts < 0)
    fail('invalid-ts', 'owner-resync ts invalid');
  if (Math.abs(now - ts) > TS_WINDOW_MS)
    fail('ts-out-of-window', 'owner-resync ts outside ±120s window');
  return ts;
}
function checkNonce(nonceB64) {
  try { strictB64(nonceB64, 'nonce_b64'); }
  catch { fail('invalid-nonce', 'owner-resync nonce invalid'); }
  if (Buffer.from(nonceB64, 'base64').length !== NONCE_BYTES)
    fail('invalid-nonce', 'owner-resync nonce must be 16 bytes');
  return nonceB64;
}
const nowOr = (v) => (Number.isFinite(v) ? v : Date.now());

function signPayload(obj, edPrivPem) {
  obj.sig_b64 = c.sign(null, Buffer.from(JSON.stringify(obj)),
    edPrivPem).toString('base64');
  return 'payload=' + JSON.stringify(obj);
}
// Parse + exact-field + signature check shared by req/resp. The
// signature covers every field (JSON.stringify of the unsigned
// object), so tampering with room/epoch/ts/nonce invalidates it.
function parseSignedExact(text, kind, fields, signerEdPubPem) {
  if (typeof text !== 'string' || text.length > MAX_WIRE)
    fail('invalid-payload', 'owner-resync payload too large');
  const i = text.indexOf('payload=');
  if (i < 0)
    fail('invalid-payload', 'owner-resync payload marker missing');
  let p;
  try { p = JSON.parse(text.slice(i + 8).trim()); }
  catch { fail('invalid-payload', 'owner-resync payload JSON invalid'); }
  if (!p || typeof p !== 'object' || Array.isArray(p) || p.v !== 1 ||
      p.kind !== kind)
    fail('invalid-payload', 'owner-resync payload kind/version invalid');
  const keys = Object.keys(p).sort();
  const want = [...fields, 'sig_b64'].sort();
  if (JSON.stringify(keys) !== JSON.stringify(want))
    fail('invalid-payload', 'owner-resync payload fields invalid');
  try { strictB64(p.sig_b64, 'sig_b64'); }
  catch { fail('invalid-signature', 'owner-resync signature invalid'); }
  if (Buffer.from(p.sig_b64, 'base64').length !== 64)
    fail('invalid-signature', 'owner-resync signature invalid');
  if (typeof signerEdPubPem !== 'string' || !signerEdPubPem)
    fail('missing-signer-key', 'owner-resync signer key unavailable');
  const { sig_b64, ...unsigned } = p;
  let ok = false;
  try {
    ok = c.verify(null, Buffer.from(JSON.stringify(unsigned)),
      signerEdPubPem, Buffer.from(sig_b64, 'base64'));
  } catch { ok = false; }
  if (!ok)
    fail('invalid-signature', 'owner-resync signature verify failed');
  return p;
}

const REQ_FIELDS = ['v', 'kind', 'room', 'epoch', 'from', 'nonce_b64', 'ts'];
const RESP_FIELDS = ['v', 'kind', 'room', 'epoch', 'nonce_b64',
  'wrappedKey', 'from', 'ts'];

// Build the owner-signed request. `epoch` is the requester's last
// known epoch, or null/undefined when unknown. `nonce` (Buffer 16)
// is injectable for tests; production callers omit it.
function buildOwnerResyncRequest(params = {}) {
  const room = checkRoom(params.room);
  const epoch = params.epoch === undefined || params.epoch === null
    ? null : checkEpoch(params.epoch);
  let nonceB64;
  if (params.nonce !== undefined) {
    if (!Buffer.isBuffer(params.nonce) ||
        params.nonce.length !== NONCE_BYTES)
      throw new TypeError('owner-resync nonce must be a 16-byte Buffer');
    nonceB64 = params.nonce.toString('base64');
  } else {
    nonceB64 = c.randomBytes(NONCE_BYTES).toString('base64');
  }
  const ts = Math.floor(nowOr(params.now));
  const wire = signPayload({
    v: 1, kind: REQ_KIND, room, epoch, from: OWNER_NAME,
    nonce_b64: nonceB64, ts,
  }, params.ownerEd);
  return { wire, room, epoch, nonce_b64: nonceB64, ts };
}

// Verify a request under the OWNER public key (never a member key:
// a member-signed request is refused here). Returns the payload.
function parseOwnerResyncRequest(text, params = {}) {
  const now = nowOr(params.now);
  const p = parseSignedExact(text, REQ_KIND, REQ_FIELDS, params.ownerEd);
  checkRoom(p.room);
  checkEpoch(p.epoch, { nullable: true });
  if (p.from !== OWNER_NAME)
    fail('not-owner', 'owner-resync request from must be owner');
  checkNonce(p.nonce_b64);
  checkTs(p.ts, now);
  return p;
}

// Build a member-signed response carrying the CURRENT epoch key
// wrapped to the owner X25519 public key. Callers must pass only
// the current epoch key (groupwire enforces membership/current).
function buildOwnerResyncResponse(params = {}) {
  const room = checkRoom(params.room);
  const epoch = checkEpoch(params.epoch);
  checkNonce(params.nonce_b64);
  checkName(params.from);
  if (params.from === OWNER_NAME)
    fail('not-member', 'owner-resync response from must be a member');
  const ts = Math.floor(nowOr(params.now));
  const wrappedKey = wrapKey(params.currentKey, params.ownerX);
  const wire = signPayload({
    v: 1, kind: RESP_KIND, room, epoch, nonce_b64: params.nonce_b64,
    wrappedKey, from: params.from, ts,
  }, params.selfEd);
  return { wire, room, epoch, nonce_b64: params.nonce_b64, ts };
}

function checkWrappedKey(w) {
  if (!w || typeof w !== 'object' || Array.isArray(w))
    fail('invalid-wrap', 'owner-resync wrappedKey invalid');
  const keys = Object.keys(w).sort();
  const want = ['ephemeral_public_pem', 'nonce_b64', 'tag_b64',
    'wrapped_key_b64'];
  if (JSON.stringify(keys) !== JSON.stringify(want) ||
      typeof w.ephemeral_public_pem !== 'string' ||
      !w.ephemeral_public_pem)
    fail('invalid-wrap', 'owner-resync wrappedKey invalid');
  for (const [f, len] of [['nonce_b64', 12], ['wrapped_key_b64', 32],
                          ['tag_b64', 16]]) {
    try { strictB64(w[f], f); }
    catch { fail('invalid-wrap', 'owner-resync wrappedKey invalid'); }
    if (Buffer.from(w[f], 'base64').length !== len)
      fail('invalid-wrap', 'owner-resync wrappedKey invalid');
  }
  return w;
}

// Verify a response under the responding member's public key.
function parseOwnerResyncResponse(text, params = {}) {
  const now = nowOr(params.now);
  const p = parseSignedExact(text, RESP_KIND, RESP_FIELDS,
    params.senderEd);
  checkRoom(p.room);
  checkEpoch(p.epoch);
  checkNonce(p.nonce_b64);
  try { checkName(p.from); }
  catch { fail('invalid-from', 'owner-resync response from invalid'); }
  if (p.from === OWNER_NAME)
    fail('not-member', 'owner-resync response from must be a member');
  checkWrappedKey(p.wrappedKey);
  checkTs(p.ts, now);
  return p;
}

// Responder-side replay + rate gate. check() is read-only;
// record() is called only once a response is actually being sent,
// so a refused request (bad epoch, not a member) does not burn the
// nonce/rate slot, while a replayed answered nonce stays refused
// for REPLAY_CACHE_MS. Bounded: expired entries prune on each call
// and the cache is capped (oldest evicted first).
function createOwnerResyncGate() {
  const seen = new Map(); // room\0nonce_b64 -> expiresAt ms
  const lastAt = new Map(); // room -> last answered ms (owner fixed)
  const MAX_SEEN = 1024;
  function prune(now) {
    for (const [k, exp] of seen) if (exp <= now) seen.delete(k);
    while (seen.size > MAX_SEEN)
      seen.delete(seen.keys().next().value);
  }
  return {
    // Returns null when answering is allowed, else the refusal
    // reason ('replay' | 'rate-limited').
    check(room, nonceB64, now = Date.now()) {
      now = nowOr(now);
      prune(now);
      if (seen.has(room + '\0' + nonceB64)) return 'replay';
      const last = lastAt.get(room);
      if (last !== undefined && now - last < RATE_LIMIT_MS)
        return 'rate-limited';
      return null;
    },
    record(room, nonceB64, now = Date.now()) {
      now = nowOr(now);
      prune(now);
      seen.set(room + '\0' + nonceB64, now + REPLAY_CACHE_MS);
      lastAt.set(room, now);
      prune(now);
    },
    // Test/introspection only: counts, never nonce material.
    size() { return seen.size; },
  };
}

// Metadata-only audit entry (client/audit.js whitelist): result is
// 'requested' | 'responded' | 'rejected-<reason>'; noncePrefix is
// the first 8 base64 chars — enough to correlate, not to replay
// (a replay still needs the owner's signature over the full nonce).
function ownerResyncAuditEntry(params = {}) {
  const entry = { type: 'owner-resync', result: params.result };
  if (typeof params.room === 'string' && ROOM_RE.test(params.room) &&
      params.room !== '-')
    entry.room = params.room;
  if (Number.isSafeInteger(params.epoch) && params.epoch >= 0 &&
      params.epoch <= MAX_EPOCH)
    entry.epoch = params.epoch;
  if (typeof params.nonce_b64 === 'string' && params.nonce_b64)
    entry.noncePrefix = params.nonce_b64.slice(0, 8);
  if (typeof params.from === 'string' && params.from)
    entry.from = params.from;
  return entry;
}

module.exports = {
  OWNER_NAME, REQ_KIND, RESP_KIND,
  TS_WINDOW_MS, REPLAY_CACHE_MS, RATE_LIMIT_MS, RESPONSE_TIMEOUT_MS,
  buildOwnerResyncRequest, parseOwnerResyncRequest,
  buildOwnerResyncResponse, parseOwnerResyncResponse,
  createOwnerResyncGate, ownerResyncAuditEntry,
};
