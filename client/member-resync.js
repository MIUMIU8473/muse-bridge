// Member group-key resync v1 (PROTOCOL §8.2).
//
// Problem: a member offline during a periodic rotation misses the
// distribution; epoch keys are independent, so it cannot decrypt
// the current epoch until someone rotates again. Resync lets the
// member ask the room for the CURRENT epoch key only, wrapped to
// its X25519 public key (§4.3 wrap), without rotating and without
// ever handing out historical keys. Distinct kinds from owner
// resync (§8.1): the owner-only invariant there is untouched and
// the owner web needs no change.
//
//   request  {v:1, kind:'member-resync-req', room, epoch|null,
//             from:'<member>', nonce_b64 (16 random bytes), ts}
//            signed with the requester's Ed25519 private key.
//   response {v:1, kind:'member-resync-resp', room, epoch
//             (responder's current), nonce_b64 (echo), wrappedKey,
//             members, fingerprints, from, to, ts}
//            signed by the responding member; the signature binds
//            room/epoch/nonce/to/members/fingerprints. wrappedKey
//            is the current epoch key wrapped to the requester's
//            X25519 public key (same §4.3 wrap as ring wraps).
//
// Guards: ts ±120s; responders verify env.from == from, from is in
// their ring member table (a removed member is never answered),
// signature under the locally stored public key of `from`, and
// req.epoch <= current (ahead refused); replay cache room+from+
// nonce 10min; rate 1/10s per room+from. Requester: first valid
// response wins; responder must be in the local member table,
// nonce must echo a pending request, epoch never downgrades, and
// members+fingerprints must match the local table exactly (same
// set, same public keys) before an atomic install — a diverged
// member table is refused (member-table-diverged) so resync can
// never become a membership-change channel (S1 intact); that case
// goes through owner-signed rotation. Audit: metadata only.
const c = require('crypto');
const { wrapKey, checkName, strictB64, MAX_WIRE } = require('./crypto');

const REQ_KIND = 'member-resync-req';
const RESP_KIND = 'member-resync-resp';
const TS_WINDOW_MS = 120 * 1000;
const REPLAY_CACHE_MS = 10 * 60 * 1000;
const RATE_LIMIT_MS = 10 * 1000;      // per room+from
const RESPONSE_TIMEOUT_MS = 15 * 1000;
const MAX_EPOCH = 1000000;
const MAX_MEMBERS = 64;
const NONCE_BYTES = 16;
const ROOM_RE = /^[A-Za-z0-9_-]{1,64}$/;
const FP_RE = /^[0-9a-f]{64}$/;

function fail(reason, message) {
  const e = new Error(message);
  e.resyncReason = reason;
  throw e;
}
function checkRoom(room) {
  if (typeof room !== 'string' || room === '-' || !ROOM_RE.test(room))
    fail('invalid-room', 'member-resync room invalid');
  return room;
}
function checkEpoch(epoch, { nullable = false } = {}) {
  if (epoch === null && nullable) return null;
  if (!Number.isSafeInteger(epoch) || epoch < 1 || epoch > MAX_EPOCH)
    fail('invalid-epoch', 'member-resync epoch invalid');
  return epoch;
}
function checkTs(ts, now) {
  if (!Number.isSafeInteger(ts) || ts < 0)
    fail('invalid-ts', 'member-resync ts invalid');
  if (Math.abs(now - ts) > TS_WINDOW_MS)
    fail('ts-out-of-window', 'member-resync ts outside ±120s window');
  return ts;
}
function checkNonce(nonceB64) {
  try { strictB64(nonceB64, 'nonce_b64'); }
  catch { fail('invalid-nonce', 'member-resync nonce invalid'); }
  if (Buffer.from(nonceB64, 'base64').length !== NONCE_BYTES)
    fail('invalid-nonce', 'member-resync nonce must be 16 bytes');
  return nonceB64;
}
function checkMember(name, field) {
  try { checkName(name); }
  catch { fail('invalid-' + field, 'member-resync ' + field + ' invalid'); }
  if (name === 'owner')
    fail('not-member', 'member-resync ' + field + ' must be a member');
  return name;
}
function checkMembers(members) {
  if (!Array.isArray(members) || !members.length ||
      members.length > MAX_MEMBERS)
    fail('invalid-members', 'member-resync members invalid');
  const sorted = [...members].sort();
  for (let i = 0; i < sorted.length; i++) {
    try { checkName(sorted[i]); }
    catch { fail('invalid-members', 'member-resync members invalid'); }
    if (i && sorted[i] === sorted[i - 1])
      fail('invalid-members', 'member-resync members duplicated');
  }
  return sorted;
}
function checkFingerprints(fps, members) {
  if (!fps || typeof fps !== 'object' || Array.isArray(fps))
    fail('invalid-fingerprints', 'member-resync fingerprints invalid');
  const keys = Object.keys(fps).sort();
  if (JSON.stringify(keys) !== JSON.stringify([...members].sort()))
    fail('invalid-fingerprints',
      'member-resync fingerprints must cover exactly the members');
  const out = {};
  for (const m of [...members].sort()) {
    if (typeof fps[m] !== 'string' || !FP_RE.test(fps[m]))
      fail('invalid-fingerprints', 'member-resync fingerprint invalid');
    out[m] = fps[m];
  }
  return out;
}
const nowOr = (v) => (Number.isFinite(v) ? v : Date.now());

function signPayload(obj, edPrivPem) {
  obj.sig_b64 = c.sign(null, Buffer.from(JSON.stringify(obj)),
    edPrivPem).toString('base64');
  return 'payload=' + JSON.stringify(obj);
}
function parseSignedExact(text, kind, fields, signerEdPubPem) {
  if (typeof text !== 'string' || text.length > MAX_WIRE)
    fail('invalid-payload', 'member-resync payload too large');
  const i = text.indexOf('payload=');
  if (i < 0)
    fail('invalid-payload', 'member-resync payload marker missing');
  let p;
  try { p = JSON.parse(text.slice(i + 8).trim()); }
  catch { fail('invalid-payload', 'member-resync payload JSON invalid'); }
  if (!p || typeof p !== 'object' || Array.isArray(p) || p.v !== 1 ||
      p.kind !== kind)
    fail('invalid-payload', 'member-resync payload kind/version invalid');
  const keys = Object.keys(p).sort();
  const want = [...fields, 'sig_b64'].sort();
  if (JSON.stringify(keys) !== JSON.stringify(want))
    fail('invalid-payload', 'member-resync payload fields invalid');
  try { strictB64(p.sig_b64, 'sig_b64'); }
  catch { fail('invalid-signature', 'member-resync signature invalid'); }
  if (Buffer.from(p.sig_b64, 'base64').length !== 64)
    fail('invalid-signature', 'member-resync signature invalid');
  if (typeof signerEdPubPem !== 'string' || !signerEdPubPem)
    fail('missing-signer-key', 'member-resync signer key unavailable');
  const { sig_b64, ...unsigned } = p;
  let ok = false;
  try {
    ok = c.verify(null, Buffer.from(JSON.stringify(unsigned)),
      signerEdPubPem, Buffer.from(sig_b64, 'base64'));
  } catch { ok = false; }
  if (!ok)
    fail('invalid-signature', 'member-resync signature verify failed');
  return p;
}

const REQ_FIELDS = ['v', 'kind', 'room', 'epoch', 'from', 'nonce_b64', 'ts'];
const RESP_FIELDS = ['v', 'kind', 'room', 'epoch', 'nonce_b64',
  'wrappedKey', 'members', 'fingerprints', 'from', 'to', 'ts'];

function buildMemberResyncRequest(params = {}) {
  const room = checkRoom(params.room);
  const epoch = params.epoch === undefined || params.epoch === null
    ? null : checkEpoch(params.epoch);
  const from = checkMember(params.from, 'from');
  let nonceB64;
  if (params.nonce !== undefined) {
    if (!Buffer.isBuffer(params.nonce) ||
        params.nonce.length !== NONCE_BYTES)
      throw new TypeError('member-resync nonce must be a 16-byte Buffer');
    nonceB64 = params.nonce.toString('base64');
  } else {
    nonceB64 = c.randomBytes(NONCE_BYTES).toString('base64');
  }
  const ts = Math.floor(nowOr(params.now));
  const wire = signPayload({
    v: 1, kind: REQ_KIND, room, epoch, from,
    nonce_b64: nonceB64, ts,
  }, params.selfEd);
  return { wire, room, epoch, from, nonce_b64: nonceB64, ts };
}

// Verify a request under the requester's locally stored public key.
function parseMemberResyncRequest(text, params = {}) {
  const now = nowOr(params.now);
  const p = parseSignedExact(text, REQ_KIND, REQ_FIELDS, params.senderEd);
  checkRoom(p.room);
  checkEpoch(p.epoch, { nullable: true });
  checkMember(p.from, 'from');
  checkNonce(p.nonce_b64);
  checkTs(p.ts, now);
  return p;
}

// Build a response carrying the CURRENT epoch key wrapped to the
// requester's X25519 public key, with the responder's member table
// and per-member public-key fingerprints (join fingerprintOf).
function buildMemberResyncResponse(params = {}) {
  const room = checkRoom(params.room);
  const epoch = checkEpoch(params.epoch);
  checkNonce(params.nonce_b64);
  const from = checkMember(params.from, 'from');
  const to = checkMember(params.to, 'to');
  if (from === to)
    fail('invalid-to', 'member-resync response to must differ from from');
  const members = checkMembers(params.members);
  if (!members.includes(from) || !members.includes(to))
    fail('not-a-member',
      'member-resync response parties must be in the member table');
  const fingerprints = checkFingerprints(params.fingerprints, members);
  const ts = Math.floor(nowOr(params.now));
  const wrappedKey = wrapKey(params.currentKey, params.requesterX);
  const wire = signPayload({
    v: 1, kind: RESP_KIND, room, epoch, nonce_b64: params.nonce_b64,
    wrappedKey, members, fingerprints, from, to, ts,
  }, params.selfEd);
  return { wire, room, epoch, nonce_b64: params.nonce_b64, from, to, ts };
}

function checkWrappedKey(w) {
  if (!w || typeof w !== 'object' || Array.isArray(w))
    fail('invalid-wrap', 'member-resync wrappedKey invalid');
  const keys = Object.keys(w).sort();
  const want = ['ephemeral_public_pem', 'nonce_b64', 'tag_b64',
    'wrapped_key_b64'];
  if (JSON.stringify(keys) !== JSON.stringify(want) ||
      typeof w.ephemeral_public_pem !== 'string' ||
      !w.ephemeral_public_pem)
    fail('invalid-wrap', 'member-resync wrappedKey invalid');
  for (const [f, len] of [['nonce_b64', 12], ['wrapped_key_b64', 32],
                          ['tag_b64', 16]]) {
    try { strictB64(w[f], f); }
    catch { fail('invalid-wrap', 'member-resync wrappedKey invalid'); }
    if (Buffer.from(w[f], 'base64').length !== len)
      fail('invalid-wrap', 'member-resync wrappedKey invalid');
  }
  return w;
}

function parseMemberResyncResponse(text, params = {}) {
  const now = nowOr(params.now);
  const p = parseSignedExact(text, RESP_KIND, RESP_FIELDS,
    params.senderEd);
  checkRoom(p.room);
  checkEpoch(p.epoch);
  checkNonce(p.nonce_b64);
  checkMember(p.from, 'from');
  checkMember(p.to, 'to');
  p.members = checkMembers(p.members);
  p.fingerprints = checkFingerprints(p.fingerprints, p.members);
  checkWrappedKey(p.wrappedKey);
  checkTs(p.ts, now);
  return p;
}

// Responder replay + rate gate, keyed room+from(+nonce).
function createMemberResyncGate() {
  const seen = new Map();
  const lastAt = new Map();
  const MAX_SEEN = 1024;
  function prune(now) {
    for (const [k, exp] of seen) if (exp <= now) seen.delete(k);
    while (seen.size > MAX_SEEN)
      seen.delete(seen.keys().next().value);
  }
  return {
    check(room, from, nonceB64, now = Date.now()) {
      now = nowOr(now);
      prune(now);
      if (seen.has(room + '\0' + from + '\0' + nonceB64))
        return 'replay';
      const last = lastAt.get(room + '\0' + from);
      if (last !== undefined && now - last < RATE_LIMIT_MS)
        return 'rate-limited';
      return null;
    },
    record(room, from, nonceB64, now = Date.now()) {
      now = nowOr(now);
      prune(now);
      seen.set(room + '\0' + from + '\0' + nonceB64,
        now + REPLAY_CACHE_MS);
      lastAt.set(room + '\0' + from, now);
      prune(now);
    },
    size() { return seen.size; },
  };
}

function memberResyncAuditEntry(params = {}) {
  const entry = { type: 'member-resync', result: params.result };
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
  REQ_KIND, RESP_KIND,
  TS_WINDOW_MS, REPLAY_CACHE_MS, RATE_LIMIT_MS, RESPONSE_TIMEOUT_MS,
  buildMemberResyncRequest, parseMemberResyncRequest,
  buildMemberResyncResponse, parseMemberResyncResponse,
  createMemberResyncGate, memberResyncAuditEntry,
};
