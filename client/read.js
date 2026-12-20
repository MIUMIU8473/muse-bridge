// muse-bridge read receipts (PROTOCOL §5.1).
//
// A read receipt is a control message like the ACK (§5) but distinct:
// inner {from, type:'read', read_id, ts}, encrypted and signed exactly
// like a regular message (pairwise encryptText, or group-encrypted
// under the current epoch in group mode). It says the receiving
// application consumed the message, where an ACK only says the peer
// client received+decrypted it. Rules:
//   - Never ACK a read receipt, and never send a read receipt for an
//     ACK, a read receipt, or a group-key distribution.
//   - A read receipt never resolves a send waiter and never drops an
//     offline-queue item; only an ACK does that.
//   - Sending is configurable: MB_READ_RECEIPTS=0 disables it (the
//     receiver still accepts and reports receipts from peers).
//     Owner watch is stricter: no read receipt unless MB_OWNER_READ=1
//     (see owner-room.js), so watching stays silent by default.
//   - Receipts are not queued: inner ts must be fresh (same window
//     as ACKs), a stale replay does not count.
// Group read count: ReadTracker counts distinct approved members who
// read a given message id (owner excluded unless includeOwner).
const crypto = require('crypto');
const { envBool } = require('./env-int');
const { encryptText } = require('./crypto');
const { ackTsFresh, maxAgeFromEnv, UUID_RE } = require('./envelope');

function readReceiptsEnabled(env = process.env) {
  return envBool(env, 'MB_READ_RECEIPTS', true);
}

// Inner read-receipt object. msg may be an envelope or a bare id.
function readFor(msg, self, ts) {
  const read_id = typeof msg === 'string' ? msg : msg && msg.id;
  if (!read_id || typeof read_id !== 'string')
    throw new TypeError('read receipt needs the original message id');
  if (typeof self !== 'string' || !self)
    throw new TypeError('read receipt needs a self name');
  return { from: self, type: 'read', read_id, ts: ts || new Date().toISOString() };
}

// Validate a decrypted inner object as a read receipt from `from`.
// Returns read_id, or null when it is not a countable receipt
// (wrong type/from, missing read_id, stale/missing/future ts).
function parseReadInner(inner, opts = {}) {
  // opts non-object -> {} (batch G12); maxAgeMs omitted walks
  // env, an explicit value goes to ackTsFresh's window guard
  // (illegal -> default, never silently disabled).
  const { from, now, maxAgeMs } =
    opts && typeof opts === 'object' ? opts : {};
  if (!inner || inner.type !== 'read') return null;
  if (from && inner.from !== from) return null;
  if (typeof inner.read_id !== 'string' || !UUID_RE.test(inner.read_id))
    return null;
  if (!ackTsFresh(inner.ts, {
    now,
    maxAgeMs: maxAgeMs === undefined ? maxAgeFromEnv() : maxAgeMs,
  })) return null;
  return inner.read_id;
}

// Safe 已读 log line: read_id must be a UUID (else no line at all,
// the raw string never echoes) and `from` is printed only when it
// is an approved member/peer name, else 'unknown'. `count` is the
// optional [readCount, total] group suffix.
function readLogLine(from, readId, { approved, count } = {}) {
  if (typeof readId !== 'string' || !UUID_RE.test(readId)) return null;
  const who = Array.isArray(approved) && approved.includes(from)
    ? from : 'unknown';
  return '[已读] ' + who + ' 已读 ' + readId +
    (count ? '，群已读人数 ' + count[0] + '/' + count[1] : '');
}

// Pairwise read-receipt payload text for readId, bound (mid/mts) to
// the receipt envelope's own id like an ACK. Caller wraps it in an
// outer envelope {from:self, id, ts, text}.
function pairwiseReadText(opts) {
  // Direct-call guard (batch G31): non-object opts used to bare-throw
  // a destructuring message; fixed TypeError, ids never echoed.
  if (!opts || typeof opts !== 'object' || Array.isArray(opts))
    throw new TypeError('pairwiseReadText needs an options object');
  const { keys, self, peer, readId, id, ts } = opts;
  const envId = id || crypto.randomUUID();
  const when = ts || new Date().toISOString();
  const inner = JSON.stringify(readFor(readId, self, when));
  return encryptText(inner, keys, self, peer, { id: envId, ts: when });
}

// Distinct-member read count per message id (group 已读人数).
// required = members minus self, minus owner unless includeOwner
// (ownerRead is accepted as an alias, mirroring ownerAck).
// record() ignores self, non-required senders, and duplicates, so a
// re-sent receipt never double-counts.
class ReadTracker {
  constructor(members = [], opts = {}) {
    // Direct-construction guards (batch G12): members non-array
    // -> [], entries filtered to non-empty strings and deduped,
    // required clamped to 256; includeOwner/ownerRead count
    // only when strictly === true.
    const { self, owner = 'owner', includeOwner, ownerRead } =
      opts && typeof opts === 'object' ? opts : {};
    const inc = includeOwner === true || ownerRead === true;
    this.self = self; this.owner = owner; this.includeOwner = inc;
    this.required = ReadTracker._required(members, self, owner, inc);
    this.byId = new Map(); // read_id -> Set<member>
  }
  static _required(members, self, owner, inc) {
    if (!Array.isArray(members)) return [];
    return [...new Set(members)]
      .filter(m => typeof m === 'string' && m &&
        m !== self && (inc || m !== owner))
      .slice(0, 256);
  }
  // Roster change at runtime: recompute required from the new
  // member list, preserving byId — already-read receipts must not
  // flip back to unread when membership changes.
  setMembers(members = []) {
    // Same normalization as the constructor; never throws.
    this.required = ReadTracker._required(members, this.self,
      this.owner, this.includeOwner);
  }
  record(from, readId) {
    // Only UUID read ids are recorded (batch G12): a forged
    // non-UUID id must not occupy the bounded byId map.
    if (typeof readId === 'string' && UUID_RE.test(readId) &&
        this.required.includes(from)) {
      if (!this.byId.has(readId)) {
        // Bounded: forged valid-UUID receipts must not grow this
        // without limit; evict oldest past 1024 (its status then
        // reads as unread again).
        while (this.byId.size >= 1024)
          this.byId.delete(this.byId.keys().next().value);
        this.byId.set(readId, new Set());
      }
      this.byId.get(readId).add(from);
    }
    return this.status(readId);
  }
  status(readId) {
    const seen = this.byId.get(readId) || new Set();
    const read = this.required.filter(m => seen.has(m));
    const pending = this.required.filter(m => !seen.has(m));
    return {
      read_id: readId, read, readCount: read.length,
      pending, total: this.required.length,
      complete: pending.length === 0,
    };
  }
  count(readId) { return this.status(readId).readCount; }
}

module.exports = {
  readReceiptsEnabled, readFor, parseReadInner, pairwiseReadText, ReadTracker,
  readLogLine,
};
