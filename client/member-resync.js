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
// Auth-chain slice 2: the response may carry the responder's
// verified ownerAuth chain (authChain, at most 16 entries) so a
// same-table requester can backfill entries it missed; entries
// are owner-signature-verified by the requester before import
// (client/group.js importAuthChain), never trusted from the wire
// shape alone. A diverged table is still refused as before.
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
// Shared validation/signing/gate/audit live in resync-core.js;
// this module keeps only member kinds, fields and table rules.
const { wrapKey, checkName, MAX_WIRE } = require('./crypto');
const core = require('./resync-core');
const {
  fail, checkRoom, checkEpoch, checkTs, checkNonce, nonceB64Of,
  checkWrappedKey, signPayload, parseSignedExact, createGate,
  auditEntry,
} = core.createResyncCore('member-resync');
const { nowOr, REQ_FIELDS } = core;

const REQ_KIND = 'member-resync-req';
const RESP_KIND = 'member-resync-resp';
const MAX_MEMBERS = 64;
const FP_RE = /^[0-9a-f]{64}$/;
const RESP_FIELDS = ['v', 'kind', 'room', 'epoch', 'nonce_b64',
  'wrappedKey', 'members', 'fingerprints', 'from', 'to', 'ts'];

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

function buildMemberResyncRequest(params = {}) {
  const room = checkRoom(params.room);
  const epoch = params.epoch === undefined || params.epoch === null
    ? null : checkEpoch(params.epoch);
  const from = checkMember(params.from, 'from');
  const nonce_b64 = nonceB64Of(params.nonce);
  const ts = Math.floor(nowOr(params.now));
  const wire = signPayload({
    v: 1, kind: REQ_KIND, room, epoch, from,
    nonce_b64, ts,
  }, params.selfEd);
  return { wire, room, epoch, from, nonce_b64, ts };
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
  let authChain = [];
  if (params.authChain !== undefined) {
    if (!Array.isArray(params.authChain))
      fail('invalid-auth-chain', 'member-resync authChain invalid');
    authChain = params.authChain.slice(-16);
  }
  const base = {
    v: 1, kind: RESP_KIND, room, epoch, nonce_b64: params.nonce_b64,
    wrappedKey, members, fingerprints, from, to, ts,
  };
  // Carried chain must never push the wire past MAX_WIRE: trim
  // oldest entries first, omit entirely if it still does not fit.
  let truncated = 0;
  const fits = (ch) => ('payload=' + JSON.stringify(
    { ...base, ...(ch.length ? { authChain: ch } : {}),
      sig_b64: 'A'.repeat(88) })).length <= MAX_WIRE;
  while (authChain.length && !fits(authChain)) {
    authChain.shift(); truncated++;
  }
  const wire = signPayload({
    ...base, ...(authChain.length ? { authChain } : {}),
  }, params.selfEd);
  return { wire, room, epoch, nonce_b64: params.nonce_b64, from, to, ts,
    authChainCarried: authChain.length, authChainTruncated: truncated };
}

function parseMemberResyncResponse(text, params = {}) {
  const now = nowOr(params.now);
  const p = parseSignedExact(text, RESP_KIND, RESP_FIELDS,
    params.senderEd, ['authChain']);
  checkRoom(p.room);
  checkEpoch(p.epoch);
  checkNonce(p.nonce_b64);
  checkMember(p.from, 'from');
  checkMember(p.to, 'to');
  p.members = checkMembers(p.members);
  p.fingerprints = checkFingerprints(p.fingerprints, p.members);
  checkWrappedKey(p.wrappedKey);
  checkTs(p.ts, now);
  if (p.authChain !== undefined &&
      (!Array.isArray(p.authChain) || p.authChain.length > 64 ||
       p.authChain.some((e) => !e || typeof e !== 'object' ||
         Array.isArray(e))))
    fail('invalid-auth-chain', 'member-resync authChain invalid');
  return p;
}

// Replay cache room+from+nonce; rate 1/10s per room+from.
function createMemberResyncGate() {
  return createGate({
    arity: 3,
    seenKey: (room, from, nonceB64) =>
      room + '\0' + from + '\0' + nonceB64,
    rateKey: (room, from) => room + '\0' + from,
  });
}

function memberResyncAuditEntry(params = {}) {
  return auditEntry('member-resync', params);
}

module.exports = {
  REQ_KIND, RESP_KIND,
  TS_WINDOW_MS: core.TS_WINDOW_MS,
  REPLAY_CACHE_MS: core.REPLAY_CACHE_MS,
  RATE_LIMIT_MS: core.RATE_LIMIT_MS,
  RESPONSE_TIMEOUT_MS: core.RESPONSE_TIMEOUT_MS,
  buildMemberResyncRequest, parseMemberResyncRequest,
  buildMemberResyncResponse, parseMemberResyncResponse,
  createMemberResyncGate, memberResyncAuditEntry,
};
