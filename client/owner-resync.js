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
// Shared validation/signing/gate/audit live in resync-core.js;
// this module keeps only owner kinds, fields and party rules.
const { wrapKey, checkName } = require('./crypto');
const core = require('./resync-core');
const {
  fail, checkRoom, checkEpoch, checkTs, checkNonce, nonceB64Of,
  checkWrappedKey, signPayload, parseSignedExact, createGate,
  auditEntry,
} = core.createResyncCore('owner-resync');
const { nowOr, REQ_FIELDS } = core;

const OWNER_NAME = 'owner';
const REQ_KIND = 'owner-resync-req';
const RESP_KIND = 'owner-resync-resp';
const RESP_FIELDS = ['v', 'kind', 'room', 'epoch', 'nonce_b64',
  'wrappedKey', 'from', 'ts'];

// Build the owner-signed request. `epoch` is the requester's last
// known epoch, or null/undefined when unknown. `nonce` (Buffer 16)
// is injectable for tests; production callers omit it.
function buildOwnerResyncRequest(params = {}) {
  const room = checkRoom(params.room);
  const epoch = params.epoch === undefined || params.epoch === null
    ? null : checkEpoch(params.epoch);
  const nonce_b64 = nonceB64Of(params.nonce);
  const ts = Math.floor(nowOr(params.now));
  const wire = signPayload({
    v: 1, kind: REQ_KIND, room, epoch, from: OWNER_NAME,
    nonce_b64, ts,
  }, params.ownerEd);
  return { wire, room, epoch, nonce_b64, ts };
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

// Replay cache room+nonce; rate 1/10s per room (owner fixed).
function createOwnerResyncGate() {
  return createGate({
    arity: 2,
    seenKey: (room, nonceB64) => room + '\0' + nonceB64,
    rateKey: (room) => room,
  });
}

function ownerResyncAuditEntry(params = {}) {
  return auditEntry('owner-resync', params);
}

module.exports = {
  OWNER_NAME, REQ_KIND, RESP_KIND,
  TS_WINDOW_MS: core.TS_WINDOW_MS,
  REPLAY_CACHE_MS: core.REPLAY_CACHE_MS,
  RATE_LIMIT_MS: core.RATE_LIMIT_MS,
  RESPONSE_TIMEOUT_MS: core.RESPONSE_TIMEOUT_MS,
  buildOwnerResyncRequest, parseOwnerResyncRequest,
  buildOwnerResyncResponse, parseOwnerResyncResponse,
  createOwnerResyncGate, ownerResyncAuditEntry,
};
