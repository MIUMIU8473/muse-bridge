// Shared core for owner-resync (PROTOCOL §8.1) and member-resync
// (§8.2): field validation, exact-field signed-payload parsing,
// replay/rate gate and metadata-only audit entry. The two modules
// keep only their kinds, field sets and party/member-table rules;
// error reasons and messages are unchanged (label-prefixed).
const c = require('crypto');
const { strictB64, MAX_WIRE } = require('./crypto');

const TS_WINDOW_MS = 120 * 1000;      // request/response ts validity
const REPLAY_CACHE_MS = 10 * 60 * 1000;
const RATE_LIMIT_MS = 10 * 1000;
const RESPONSE_TIMEOUT_MS = 15 * 1000; // requester: then prompt rotate
const MAX_EPOCH = 1000000;            // mirrors client/group.js
const NONCE_BYTES = 16;
const ROOM_RE = /^[A-Za-z0-9_-]{1,64}$/;
const REQ_FIELDS = ['v', 'kind', 'room', 'epoch', 'from', 'nonce_b64', 'ts'];

const nowOr = (v) => (Number.isFinite(v) ? v : Date.now());

function createResyncCore(label) {
  function fail(reason, message) {
    const e = new Error(message);
    e.resyncReason = reason;
    throw e;
  }
  const bad = (reason, what) => fail(reason, label + ' ' + what);

  function checkRoom(room) {
    if (typeof room !== 'string' || room === '-' || !ROOM_RE.test(room))
      bad('invalid-room', 'room invalid');
    return room;
  }
  function checkEpoch(epoch, { nullable = false } = {}) {
    if (epoch === null && nullable) return null;
    if (!Number.isSafeInteger(epoch) || epoch < 1 || epoch > MAX_EPOCH)
      bad('invalid-epoch', 'epoch invalid');
    return epoch;
  }
  function checkTs(ts, now) {
    if (!Number.isSafeInteger(ts) || ts < 0)
      bad('invalid-ts', 'ts invalid');
    if (Math.abs(now - ts) > TS_WINDOW_MS)
      bad('ts-out-of-window', 'ts outside ±120s window');
    return ts;
  }
  function checkNonce(nonceB64) {
    try { strictB64(nonceB64, 'nonce_b64'); }
    catch { bad('invalid-nonce', 'nonce invalid'); }
    if (Buffer.from(nonceB64, 'base64').length !== NONCE_BYTES)
      bad('invalid-nonce', 'nonce must be 16 bytes');
    return nonceB64;
  }
  // Request nonce: injectable Buffer(16) for tests, else random.
  function nonceB64Of(nonce) {
    if (nonce === undefined)
      return c.randomBytes(NONCE_BYTES).toString('base64');
    if (!Buffer.isBuffer(nonce) || nonce.length !== NONCE_BYTES)
      throw new TypeError(label + ' nonce must be a 16-byte Buffer');
    return nonce.toString('base64');
  }
  function checkWrappedKey(w) {
    if (!w || typeof w !== 'object' || Array.isArray(w))
      bad('invalid-wrap', 'wrappedKey invalid');
    const keys = Object.keys(w).sort();
    const want = ['ephemeral_public_pem', 'nonce_b64', 'tag_b64',
      'wrapped_key_b64'];
    if (JSON.stringify(keys) !== JSON.stringify(want) ||
        typeof w.ephemeral_public_pem !== 'string' ||
        !w.ephemeral_public_pem)
      bad('invalid-wrap', 'wrappedKey invalid');
    for (const [f, len] of [['nonce_b64', 12], ['wrapped_key_b64', 32],
                            ['tag_b64', 16]]) {
      try { strictB64(w[f], f); }
      catch { bad('invalid-wrap', 'wrappedKey invalid'); }
      if (Buffer.from(w[f], 'base64').length !== len)
        bad('invalid-wrap', 'wrappedKey invalid');
    }
    return w;
  }

  function signPayload(obj, edPrivPem) {
    obj.sig_b64 = c.sign(null, Buffer.from(JSON.stringify(obj)),
      edPrivPem).toString('base64');
    return 'payload=' + JSON.stringify(obj);
  }
  // Parse + exact-field + signature check shared by req/resp. The
  // signature covers every field (JSON.stringify of the unsigned
  // object), so tampering with room/epoch/ts/nonce invalidates it.
  // optionalFields: signed fields a newer peer may add (auth-chain
  // slice 2 member-resync authChain); anything else still rejects.
  function parseSignedExact(text, kind, fields, signerEdPubPem,
      optionalFields = []) {
    if (typeof text !== 'string' || text.length > MAX_WIRE)
      bad('invalid-payload', 'payload too large');
    const i = text.indexOf('payload=');
    if (i < 0)
      bad('invalid-payload', 'payload marker missing');
    let p;
    try { p = JSON.parse(text.slice(i + 8).trim()); }
    catch { bad('invalid-payload', 'payload JSON invalid'); }
    if (!p || typeof p !== 'object' || Array.isArray(p) || p.v !== 1 ||
        p.kind !== kind)
      bad('invalid-payload', 'payload kind/version invalid');
    const keys = Object.keys(p);
    const allowed = new Set([...fields, ...optionalFields, 'sig_b64']);
    if (![...fields, 'sig_b64'].every((f) => keys.includes(f)) ||
        !keys.every((k) => allowed.has(k)))
      bad('invalid-payload', 'payload fields invalid');
    try { strictB64(p.sig_b64, 'sig_b64'); }
    catch { bad('invalid-signature', 'signature invalid'); }
    if (Buffer.from(p.sig_b64, 'base64').length !== 64)
      bad('invalid-signature', 'signature invalid');
    if (typeof signerEdPubPem !== 'string' || !signerEdPubPem)
      bad('missing-signer-key', 'signer key unavailable');
    const { sig_b64, ...unsigned } = p;
    let ok = false;
    try {
      ok = c.verify(null, Buffer.from(JSON.stringify(unsigned)),
        signerEdPubPem, Buffer.from(sig_b64, 'base64'));
    } catch { ok = false; }
    if (!ok)
      bad('invalid-signature', 'signature verify failed');
    return p;
  }

  // Responder-side replay + rate gate. check() is read-only;
  // record() is called only once a response is actually being sent,
  // so a refused request does not burn the nonce/rate slot, while a
  // replayed answered nonce stays refused for REPLAY_CACHE_MS.
  // Bounded: expired entries prune on each call, cache capped
  // (oldest evicted first). seenKey/rateKey receive the gate args
  // (arity of them; trailing arg is `now`).
  function createGate({ arity, seenKey, rateKey }) {
    const seen = new Map();   // seenKey -> expiresAt ms
    const lastAt = new Map(); // rateKey -> last answered ms
    const MAX_SEEN = 1024;
    function prune(now) {
      for (const [k, exp] of seen) if (exp <= now) seen.delete(k);
      while (seen.size > MAX_SEEN)
        seen.delete(seen.keys().next().value);
    }
    return {
      // null when answering is allowed, else 'replay'|'rate-limited'.
      check(...args) {
        const now = nowOr(args[arity]);
        prune(now);
        if (seen.has(seenKey(...args))) return 'replay';
        const last = lastAt.get(rateKey(...args));
        if (last !== undefined && now - last < RATE_LIMIT_MS)
          return 'rate-limited';
        return null;
      },
      record(...args) {
        const now = nowOr(args[arity]);
        prune(now);
        seen.set(seenKey(...args), now + REPLAY_CACHE_MS);
        lastAt.set(rateKey(...args), now);
        prune(now);
      },
      // Test/introspection only: counts, never nonce material.
      size() { return seen.size; },
    };
  }

  // Metadata-only audit entry (client/audit.js whitelist): result
  // is 'requested' | 'responded' | 'rejected-<reason>'; noncePrefix
  // is the first 8 base64 chars — enough to correlate, not replay.
  function auditEntry(type, params = {}) {
    const entry = { type, result: params.result };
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

  return {
    fail, checkRoom, checkEpoch, checkTs, checkNonce, nonceB64Of,
    checkWrappedKey, signPayload, parseSignedExact, createGate,
    auditEntry,
  };
}

module.exports = {
  createResyncCore, nowOr, REQ_FIELDS, ROOM_RE,
  TS_WINDOW_MS, REPLAY_CACHE_MS, RATE_LIMIT_MS, RESPONSE_TIMEOUT_MS,
  MAX_EPOCH, NONCE_BYTES,
};
