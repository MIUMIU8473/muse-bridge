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

// G43 getter/snapshot guards: every entry below reads each
// field it uses exactly once into a plain snapshot and judges
// only that snapshot, so a flipping/throwing getter cannot
// fork a decision mid-call or echo its original error. A
// present-but-illegal value never downgrades to a default:
// only an absent (undefined) value takes the documented
// default. Wire format and epoch semantics are unchanged.
const safeRead = (o, k) => {
  try { return { ok: true, value: o[k] }; }
  catch { return { ok: false, value: undefined }; }
};
const isPlainObj = (v) => {
  try { return !!v && typeof v === 'object' && !Array.isArray(v); }
  catch { return false; } // revoked proxy: shape unreadable
};
function snapshotOrNull(obj, fields) {
  if (!isPlainObj(obj)) return null;
  const out = {};
  for (const f of fields) {
    const r = safeRead(obj, f);
    if (!r.ok) return null;
    out[f] = r.value;
  }
  return out;
}
const COPY_MAX = 100000;
// Copy an approved-member array into an internal Set holding
// strings only (index copy: never the caller's includes/
// iterator, and later alias mutation cannot reach the copy).
// Null = unreadable (revoked, throwing element, absurd
// length) or not an array: membership then fails closed.
function approvedSetCopy(approved) {
  let len;
  try {
    if (!Array.isArray(approved)) return null;
    len = approved.length;
  } catch { return null; }
  if (!Number.isSafeInteger(len) || len < 0 || len > COPY_MAX)
    return null;
  const out = new Set();
  for (let i = 0; i < len; i++) {
    const r = safeRead(approved, i);
    if (!r.ok) return null;
    if (typeof r.value === 'string') out.add(r.value);
  }
  return out;
}
// Copy a member-list array element by element (each read
// once). A present non-array and an unreadable array are
// distinct fixed TypeErrors; neither downgrades to [].
function copyMembers(members) {
  let isArr;
  try { isArr = Array.isArray(members); }
  catch { throw new TypeError('ReadTracker members unreadable'); }
  if (!isArr)
    throw new TypeError('ReadTracker members must be an array');
  let len;
  try { len = members.length; }
  catch { throw new TypeError('ReadTracker members unreadable'); }
  if (!Number.isSafeInteger(len) || len < 0 || len > COPY_MAX)
    throw new TypeError('ReadTracker members unreadable');
  const out = [];
  for (let i = 0; i < len; i++) {
    const r = safeRead(members, i);
    if (!r.ok) throw new TypeError('ReadTracker members unreadable');
    out.push(r.value);
  }
  return out;
}
const isDateString = (v) =>
  typeof v === 'string' && !!v && Number.isFinite(Date.parse(v));
// G53: read_id is a UUID, normalized to lowercase at every
// boundary (readFor / parseReadInner / ReadTracker / log line)
// so an uppercase receipt and a lowercase original are the
// same id, never two tracker entries. Null = not a UUID.
const normReadId = (v) =>
  typeof v === 'string' && UUID_RE.test(v) ? v.toLowerCase() : null;

function readReceiptsEnabled(env = process.env) {
  return envBool(env, 'MB_READ_RECEIPTS', true);
}

// Inner read-receipt object. msg may be an envelope or a bare id.
// G43: a present id must be a non-empty string and a present
// ts a parseable date string — only an absent ts defaults to
// now, an illegal present ts is a fixed TypeError, never a
// silent refresh to a fresh timestamp.
function readFor(msg, self, ts) {
  let read_id;
  if (typeof msg === 'string') read_id = msg;
  else {
    const snap = snapshotOrNull(msg, ['id']);
    read_id = snap ? snap.id : undefined;
  }
  // G53: a present id must be a UUID (fixed TypeError, value
  // never echoed); the emitted read_id is lowercase-normalized.
  const normId = normReadId(read_id);
  if (!normId)
    throw new TypeError('read receipt needs the original message id');
  if (typeof self !== 'string' || !self)
    throw new TypeError('read receipt needs a self name');
  if (ts !== undefined && !isDateString(ts))
    throw new TypeError('read receipt needs a valid ts');
  return {
    from: self, type: 'read', read_id: normId,
    ts: ts === undefined ? new Date().toISOString() : ts,
  };
}

// Validate a decrypted inner object as a read receipt from `from`.
// Returns read_id, or null when it is not a countable receipt
// (wrong type/from, missing read_id, stale/missing/future ts).
// G43: inner {type,from,read_id,ts} and opts {from,now,
// maxAgeMs} are each single-read snapshots; an unreadable or
// revoked inner/opts returns null. A present opts.from must
// be a non-empty string (only undefined leaves the sender
// unbound) and a present non-object/array opts returns null
// instead of degrading to {}. maxAgeMs omitted walks env, an
// explicit value goes to ackTsFresh's window guard (illegal
// -> default, never silently disabled).
function parseReadInner(inner, opts = {}) {
  const inn = snapshotOrNull(inner, ['type', 'from', 'read_id', 'ts']);
  const o = snapshotOrNull(opts, ['from', 'now', 'maxAgeMs']);
  if (!inn || !o) return null;
  if (o.from !== undefined &&
      (typeof o.from !== 'string' || !o.from)) return null;
  if (inn.type !== 'read') return null;
  if (o.from !== undefined && inn.from !== o.from) return null;
  const normId = normReadId(inn.read_id);
  if (!normId) return null;
  if (!ackTsFresh(inn.ts, {
    now: o.now,
    maxAgeMs: o.maxAgeMs === undefined ? maxAgeFromEnv() : o.maxAgeMs,
  })) return null;
  return normId;
}

// Safe 已读 log line: read_id must be a UUID (else no line at all,
// the raw string never echoes) and `from` is printed only when it
// is an approved member/peer name, else 'unknown'. `count` is the
// optional [readCount, total] group suffix.
// G43: membership is judged from an internal Set copy
// (strings only, unreadable approved fails closed to
// 'unknown'), `from` must be a non-empty string to print,
// and a present count must be exactly [non-negative integer,
// non-negative integer] (snapshotted once) or the suffix is
// omitted. A present non-object/array opts returns null; an
// unreadable approved/count field fails closed per-field.
function readLogLine(from, readId, opts = {}) {
  if (!isPlainObj(opts)) return null;
  const approvedR = safeRead(opts, 'approved');
  const countR = safeRead(opts, 'count');
  const normId = normReadId(readId);
  if (!normId) return null;
  const members = approvedR.ok ? approvedSetCopy(approvedR.value) : null;
  const who = typeof from === 'string' && !!from && members &&
      members.has(from) ? from : 'unknown';
  let suffix = '';
  if (countR.ok && countR.value !== undefined) {
    const count = countR.value;
    let pair = null;
    try {
      if (Array.isArray(count) && count.length === 2) {
        const a = safeRead(count, 0), b = safeRead(count, 1);
        if (a.ok && b.ok &&
            Number.isInteger(a.value) && a.value >= 0 &&
            Number.isInteger(b.value) && b.value >= 0)
          pair = [a.value, b.value];
      }
    } catch { pair = null; } // revoked count: omit suffix
    if (pair) suffix = '，群已读人数 ' + pair[0] + '/' + pair[1];
  }
  return '[已读] ' + who + ' 已读 ' + normId + suffix;
}

// Pairwise read-receipt payload text for readId, bound (mid/mts) to
// the receipt envelope's own id like an ACK. Caller wraps it in an
// outer envelope {from:self, id, ts, text}.
function pairwiseReadText(opts) {
  // Direct-call guard (batch G31): non-object opts used to bare-throw
  // a destructuring message; fixed TypeError, ids never echoed.
  // G43: fields are single-read snapshots, and a present id/ts
  // must be valid (non-empty string / parseable date string) —
  // only an absent id/ts defaults, never a silent refresh.
  if (!isPlainObj(opts))
    throw new TypeError('pairwiseReadText needs an options object');
  const o = snapshotOrNull(opts,
    ['keys', 'self', 'peer', 'readId', 'id', 'ts']);
  if (!o) throw new TypeError('pairwiseReadText options unreadable');
  if (o.id !== undefined && (typeof o.id !== 'string' || !o.id))
    throw new TypeError('pairwiseReadText needs a valid envelope id');
  if (o.ts !== undefined && !isDateString(o.ts))
    throw new TypeError('read receipt needs a valid ts');
  const envId = o.id === undefined ? crypto.randomUUID() : o.id;
  const when = o.ts === undefined ? new Date().toISOString() : o.ts;
  const inner = JSON.stringify(readFor(o.readId, o.self, when));
  return encryptText(inner, o.keys, o.self, o.peer,
    { id: envId, ts: when });
}

// Distinct-member read count per message id (group 已读人数).
// required = members minus self, minus owner unless includeOwner
// (ownerRead is accepted as an alias, mirroring ownerAck).
// record() ignores self, non-required senders, and duplicates, so a
// re-sent receipt never double-counts.
class ReadTracker {
  constructor(members = [], opts = {}) {
    // Direct-construction guards (batch G12, tightened G43):
    // a present non-array members or non-object opts is a
    // fixed TypeError (never an empty required that reads as
    // complete), entries are filtered to non-empty strings
    // and deduped from a snapshot copy, required clamped to
    // 256, and includeOwner/ownerRead count only when
    // strictly === true. A present self/owner must be a
    // non-empty string; only an absent owner defaults to
    // 'owner' and an absent self excludes nobody.
    let copy = null, membersErr = null;
    try { copy = copyMembers(members); }
    catch (e) { membersErr = e; }
    const o = snapshotOrNull(opts,
      ['self', 'owner', 'includeOwner', 'ownerRead']);
    if (membersErr) throw membersErr;
    if (!o) throw new TypeError('ReadTracker needs an options object');
    if (o.self !== undefined &&
        (typeof o.self !== 'string' || !o.self))
      throw new TypeError('ReadTracker self must be a non-empty string');
    if (o.owner !== undefined &&
        (typeof o.owner !== 'string' || !o.owner))
      throw new TypeError('ReadTracker owner must be a non-empty string');
    const owner = o.owner === undefined ? 'owner' : o.owner;
    const inc = o.includeOwner === true || o.ownerRead === true;
    this.self = o.self; this.owner = owner; this.includeOwner = inc;
    this.required = ReadTracker._required(copy, o.self, owner, inc);
    this.byId = new Map(); // read_id -> Set<member>
  }
  static _required(members, self, owner, inc) {
    let isArr = false;
    try { isArr = Array.isArray(members); } catch { isArr = false; }
    if (!isArr)
      throw new TypeError('ReadTracker members must be an array');
    return [...new Set(members)]
      .filter(m => typeof m === 'string' && m &&
        m !== self && (inc || m !== owner))
      .slice(0, 256);
  }
  // Roster change at runtime: recompute required from the new
  // member list, preserving byId — already-read receipts must not
  // flip back to unread when membership changes.
  // G43: a present non-array/unreadable members is a fixed
  // TypeError with required/byId untouched; only an absent
  // members defaults to the empty roster.
  setMembers(members = []) {
    const copy = copyMembers(members);
    this.required = ReadTracker._required(copy, this.self,
      this.owner, this.includeOwner);
  }
  record(from, readId) {
    // Only UUID read ids are recorded (batch G12): a forged
    // non-UUID id must not occupy the bounded byId map.
    // G53: stored under the lowercase-normalized id.
    const normId = normReadId(readId);
    if (normId && this.required.includes(from)) {
      if (!this.byId.has(normId)) {
        // Bounded: forged valid-UUID receipts must not grow this
        // without limit; evict oldest past 1024 (its status then
        // reads as unread again).
        while (this.byId.size >= 1024)
          this.byId.delete(this.byId.keys().next().value);
        this.byId.set(normId, new Set());
      }
      this.byId.get(normId).add(from);
    }
    return this.status(readId);
  }
  status(readId) {
    // G53: lookup + reported read_id are lowercase-normalized
    // for UUIDs; a non-UUID keeps its existing pass-through
    // status shape (never recorded, reads as unread).
    const normId = normReadId(readId);
    const id = normId || readId;
    const seen = this.byId.get(id) || new Set();
    const read = this.required.filter(m => seen.has(m));
    const pending = this.required.filter(m => !seen.has(m));
    return {
      read_id: id, read, readCount: read.length,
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
