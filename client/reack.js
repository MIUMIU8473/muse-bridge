// Duplicate re-ACK/read rate limiting + group digest gate +
// inbound failure-log throttling (batch E2).
//
// Why: a duplicate envelope (sender retry after a lost ACK) used
// to trigger an immediate signed re-ACK (and read receipt) every
// time, so replaying one delivered envelope amplified into
// unbounded signed publishes; on the group path the duplicate
// check ran before signature verification, so even a forged
// envelope reusing a delivered id could trigger them. Inbound
// failure logs had the same shape: one line per forged envelope.
//
// DuplicateGate:
// - allow(kind, id, from, approved): one re-ACK (kind 'ack') and
//   one re-read (kind 'read') per (id, from) per window (10 s);
//   ack and read have separate keys so neither swallows the
//   other. The first duplicate is never blocked; a retry after
//   the window is allowed again (sender ACK timeout is 6 s, so
//   +6 s suppressed / +12 s allowed lands inside its retry
//   round). Ids are UUID-normalized to lowercase; `from` must be
//   on the caller-supplied approved list, anything else is
//   refused (and records nothing). The rate map is bounded
//   (1024): expired entries are pruned first, then oldest-out.
// - record(id, from, text, {acked, read}) / lookup(id, from,
//   text): digest gate for the group fast path. Only an exact
//   (id, from, sha256(text)) triple recorded at delivery time
//   may fast-path a duplicate; the entry remembers whether an
//   ACK / read receipt was actually part of that delivery, so a
//   duplicate never invents a read receipt that was never sent.
//   A miss (unknown, forged, or after a restart) must go through
//   full signature verification, and a verified duplicate is
//   recorded here (backfill) before replying. Retention: no TTL,
//   LRU-bounded at 1024 delivered envelopes -- far beyond the
//   sender retry window (~24 s of retries plus queue rounds);
//   eviction or restart degrades to the verify path, never to
//   re-delivery (persisted dedup still guards the inbox).
//
// FailureLogThrottle: keyed (site + label) 60 s throttle for
// inbound failure logs. First failure logs immediately, repeats
// inside the window are counted, the next log after the window
// (or a success reset) carries the suppressed count. Callers
// pass label-only messages; raw peer values never enter here.
const crypto = require('crypto');

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const REACK_WINDOW_MS = 10000;
const REACK_MAX_ENTRIES = 1024;
const FAILURE_LOG_WINDOW_MS = 60000;

function normId(id) {
  if (typeof id !== 'string') return null;
  if (UUID_RE.test(id)) return id.toLowerCase();
  // Multi-room composite key room|uuid (same mid in two rooms is
  // two messages); room shape mirrors checkName.
  const m = /^([A-Za-z0-9_-]{1,64})\|(.+)$/.exec(id);
  return m && UUID_RE.test(m[2]) ? m[1] + '|' + m[2].toLowerCase() : null;
}
function digestText(text) {
  return typeof text === 'string'
    ? crypto.createHash('sha256').update(text).digest('hex') : null;
}
function evictOldest(map, max) {
  while (map.size > max) map.delete(map.keys().next().value);
}

// Direct-construction guards (batch G2, defense in depth: the
// daemon/listen paths use defaults, but a direct caller must not
// bypass the bounds). Fields are independent — no relation
// between window and capacity — so each falls back on its own:
// a window that is non-numeric, non-finite or <= 0 takes the
// default (a negative window silently disables rate limiting),
// and a capacity that is not a positive integer takes 1024
// (a negative capacity makes evictOldest clear the whole map).
// A finite huge capacity clamps to 1024 so the bounded-map
// invariant cannot be constructed away; a huge window is an
// explicit caller policy and is not clamped (the map stays
// bounded by the capacity clamp). Non-object opts never throw.
function guardWindowMs(value, dflt) {
  return typeof value === 'number' && Number.isFinite(value) &&
    value > 0 ? value : dflt;
}
function guardMaxEntries(value) {
  return Number.isInteger(value) && value > 0
    ? Math.min(value, REACK_MAX_ENTRIES) : REACK_MAX_ENTRIES;
}
// G43 getter/snapshot guards: record() snapshots its state
// {acked, read, kind} exactly once at entry, before any map
// mutation; a non-object/array/revoked state or a throwing
// getter returns false with the delivered map untouched (LRU
// order included). acked/read count only when strictly ===
// true, and a present kind must be a non-empty string — only
// an absent (undefined) kind defaults to 'msg', an illegal
// present kind never downgrades. allow() judges membership
// from an internal Set copy holding strings only, so a
// hijacked includes/has/iterator or later alias mutation of
// the caller's list cannot forge approval; an unreadable
// approved list (revoked, throwing element) fails closed.
const safeRead = (o, k) => {
  try { return { ok: true, value: o[k] }; }
  catch { return { ok: false, value: undefined }; }
};
const isPlainObj = (v) => {
  try { return !!v && typeof v === 'object' && !Array.isArray(v); }
  catch { return false; } // revoked proxy: shape unreadable
};
const APPROVED_COPY_MAX = 100000;
function approvedSetCopy(approved) {
  const out = new Set();
  try {
    if (Array.isArray(approved)) {
      // Index copy: never the caller's includes/iterator.
      const len = approved.length;
      if (!Number.isSafeInteger(len) || len < 0 ||
          len > APPROVED_COPY_MAX) return null;
      for (let i = 0; i < len; i++) {
        const r = safeRead(approved, i);
        if (!r.ok) return null;
        if (typeof r.value === 'string') out.add(r.value);
      }
      return out;
    }
    if (approved instanceof Set) {
      // Intrinsic iterator: never the caller's has/values.
      let n = 0;
      for (const v of Set.prototype.values.call(approved)) {
        if (++n > APPROVED_COPY_MAX) return null;
        if (typeof v === 'string') out.add(v);
      }
      return out;
    }
  } catch { return null; } // revoked / unreadable: fail closed
  return null;
}
function snapshotOpts(opts, fields) {
  // Constructor opts keep G2 per-field fallback: a non-object
  // or revoked opts, or an unreadable field, reads as absent.
  const out = {};
  if (!opts || typeof opts !== 'object') return out;
  for (const f of fields) {
    const r = safeRead(opts, f);
    out[f] = r.ok ? r.value : undefined;
  }
  return out;
}

class DuplicateGate {
  constructor(opts = {}) {
    const o = snapshotOpts(opts, ['windowMs', 'maxEntries']);
    this.windowMs = guardWindowMs(o.windowMs, REACK_WINDOW_MS);
    this.maxEntries = guardMaxEntries(o.maxEntries);
    this.rate = new Map();      // kind|id|from -> last reply ms
    this.delivered = new Map(); // id|from|digest -> {acked, read}
  }
  allow(kind, id, from, approved, now = Date.now()) {
    const nid = normId(id);
    if (!nid || (kind !== 'ack' && kind !== 'read')) return false;
    if (typeof from !== 'string' || !from) return false;
    const members = approvedSetCopy(approved);
    if (!members || !members.has(from)) return false;
    const key = kind + '|' + nid + '|' + from;
    const last = this.rate.get(key);
    if (last !== undefined && now - last < this.windowMs) return false;
    // Expired first, then oldest-out (bounded under flood).
    for (const [k, t] of this.rate)
      if (now - t >= this.windowMs) this.rate.delete(k);
    this.rate.delete(key);
    this.rate.set(key, now);
    evictOldest(this.rate, this.maxEntries);
    return true;
  }
  record(id, from, text, state = {}) {
    // G43: snapshot state once at entry; every field is read
    // before the delivered map is touched, so an unreadable
    // state is a zero-mutation false.
    if (!isPlainObj(state)) return false;
    const ackedR = safeRead(state, 'acked');
    const readR = safeRead(state, 'read');
    const kindR = safeRead(state, 'kind');
    if (!ackedR.ok || !readR.ok || !kindR.ok) return false;
    if (kindR.value !== undefined &&
        (typeof kindR.value !== 'string' || !kindR.value))
      return false;
    const nid = normId(id), digest = digestText(text);
    if (!nid || !digest || typeof from !== 'string' || !from) return false;
    const key = nid + '|' + from + '|' + digest;
    const prev = this.delivered.get(key);
    this.delivered.delete(key); // LRU refresh
    this.delivered.set(key, {
      acked: (prev && prev.acked === true) || ackedR.value === true,
      read: (prev && prev.read === true) || readR.value === true,
      kind: (prev && prev.kind) ||
        (kindR.value === undefined ? 'msg' : kindR.value),
      origId: (prev && prev.origId) || id,
    });
    evictOldest(this.delivered, this.maxEntries);
    return true;
  }
  lookup(id, from, text) {
    const nid = normId(id), digest = digestText(text);
    if (!nid || !digest || typeof from !== 'string' || !from) return null;
    const key = nid + '|' + from + '|' + digest;
    const entry = this.delivered.get(key);
    if (!entry || entry.origId !== id) return null;
    this.delivered.delete(key); // LRU refresh on hit
    this.delivered.set(key, entry);
    return { acked: entry.acked, read: entry.read, kind: entry.kind };
  }
}

class FailureLogThrottle {
  constructor(opts = {}) {
    const o = snapshotOpts(opts, ['windowMs', 'maxKeys', 'log']);
    this.windowMs = guardWindowMs(o.windowMs, FAILURE_LOG_WINDOW_MS);
    this.maxKeys = guardMaxEntries(o.maxKeys);
    // A non-function log would throw on first report/reset.
    this.log = typeof o.log === 'function' ? o.log : console.error;
    this.entries = new Map(); // key -> {last, suppressed}
  }
  report(key, message, now = Date.now()) {
    const entry = this.entries.get(key);
    if (!entry || now - entry.last >= this.windowMs) {
      const suppressed = entry ? entry.suppressed : 0;
      this.entries.delete(key);
      this.entries.set(key, { last: now, suppressed: 0 });
      evictOldest(this.entries, this.maxKeys);
      this.log(message + (suppressed
        ? '（节流窗内抑制同类失败 ' + suppressed + ' 条）' : ''));
      return true;
    }
    entry.suppressed++;
    return false;
  }
  // Success reset: drop matching keys (prefix, or all when
  // omitted); any suppressed count is summarized once so the
  // flood size is not silently lost.
  reset(prefix) {
    for (const [key, entry] of [...this.entries]) {
      if (prefix && !key.startsWith(prefix)) continue;
      this.entries.delete(key);
      if (entry.suppressed)
        this.log('入站失败节流汇总 ' + key + '：抑制同类失败 ' +
          entry.suppressed + ' 条（成功后重置）');
    }
  }
}

module.exports = {
  DuplicateGate, FailureLogThrottle, digestText,
  REACK_WINDOW_MS, REACK_MAX_ENTRIES, FAILURE_LOG_WINDOW_MS,
};
