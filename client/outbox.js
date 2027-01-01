// muse-bridge v0.2 offline outbox: wires queue.js into send.js/listen.js.
//
// Write-ahead pattern: send.js enqueues the *ciphertext* (never
// plaintext, never key material) before it tries to publish, and the
// item is removed only when the peer's encrypted ACK arrives. A crash,
// a dead broker, or an offline peer therefore leaves the message queued
// instead of lost. Both entry points flush the queue FIFO after
// connecting+subscribing; listen.js additionally re-flushes when the
// head item's backoff expires and on MQTT reconnect, so delivery resumes
// by itself once the peer/broker is back.
//
// A queued item keeps its original message id across every flush round
// (only the envelope ts/attempt are regenerated), so if the original
// publish actually landed but its ACK was lost, the peer's dedup
// suppresses the duplicate delivery and simply re-ACKs.
//
// Env: MB_QUEUE=0 disables queueing (pre-v0.2 one-shot behaviour),
// MB_QUEUE_FILE overrides the queue path, MB_QUEUE_MAX caps queued
// items, MB_QUEUE_MAX_RETRIES caps failed flush rounds before an item
// is dead-lettered (kept on disk, see queue.js deadLetters()).
const path = require('path');
const { OfflineQueue } = require('./queue');
const { envInt, envBool } = require('./env-int');
const { sendWithRetry } = require('./reliability');
const { decryptText, keysForPeer, checkName } = require('./crypto');
const { parseReadInner } = require('./read');
const { UUID_RE, validateEnvelope, maxAgeFromEnv, innerMaxAgeFromEnv,
  ackTsFresh, requireBindingFromEnv } = require('./envelope');

// A peer can be offline for a long time; at the queue's 60 s backoff
// cap, 100 failed rounds is roughly 100 minutes of outage before an
// item is dead-lettered instead of retried.

const DEFAULT_MAX_RETRIES = 100;

// G42 getter/snapshot guards: every judgment/action surface below
// reads each field it uses exactly once via safeRead into a plain
// snapshot, and validates/acts on that snapshot only, so a getter
// that flips or throws after validation can never redirect a
// publish/ack/drop or echo its original error. Judgment surfaces
// (isQueuedMessage, AckTracker.handle) fail closed without
// throwing; action surfaces (enqueueMessage, queueFileFromEnv)
// throw a fixed TypeError naming the field only, before any disk
// write. flushQueue dead-letters a poison head by its snapshot id;
// a head whose id itself is unreadable cannot be dead-lettered
// safely, so the whole round fails closed with fixed wording.
const isObj = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const safeRead = (o, k) => {
  try { return { ok: true, value: o[k] }; }
  catch { return { ok: false, value: undefined }; }
};
// true/false, null = revoked proxy (shape itself unreadable).
const shapeOf = (v) => {
  try { return isObj(v); } catch { return null; }
};
const safeIsObj = (v) => shapeOf(v) === true;
function readStrict(obj, field, label) {
  const r = safeRead(obj, field);
  if (!r.ok) throw new TypeError(label + '.' + field + ' unreadable');
  return r.value;
}
function snapshotFields(obj, fields, label) {
  const out = {};
  for (const f of fields) out[f] = readStrict(obj, f, label);
  return out;
}
// Copy an array's elements, each read once; null when the array or
// any element is unreadable (judgment surfaces fail closed).
function copyArrayOrNull(v) {
  let len;
  try {
    if (!Array.isArray(v)) return null;
    len = v.length;
  } catch { return null; }
  if (!Number.isSafeInteger(len) || len < 0 || len > 10000) return null;
  const out = [];
  for (let i = 0; i < len; i++) {
    const r = safeRead(v, i);
    if (!r.ok) return null;
    out.push(r.value);
  }
  return out;
}

function positiveInt(env, name, fallback) {
  return envInt(env, name, fallback, { min: 1 });
}
// Shared by daemon+listen: poll interval clamped [250,300000]
// (1ms busy-loop and timer overflow both impossible), literal 0
// keeps its documented meaning: polling disabled.
function queuePollMsFromEnv(env = process.env) {
  return envInt(env, 'MB_QUEUE_POLL_MS', 5000,
    { clampMin: 250, clampMax: 300000, allowZero: true });
}

function queueEnabled(env = process.env) { return envBool(env, 'MB_QUEUE', true); }

function queueFileFromEnv(env = process.env, keysDir) {
  // G42: a non-object env is a caller bug (fixed TypeError, never
  // silently the keysDir default); MB_QUEUE_FILE is read exactly
  // once, and a present value must be a non-empty string — an
  // empty/null/non-string/unreadable value never downgrades to
  // the default path, which would split the queue across files.
  if (!safeIsObj(env))
    throw new TypeError('queueFileFromEnv env must be an object');
  const file = readStrict(env, 'MB_QUEUE_FILE', 'queueFileFromEnv env');
  if (file !== undefined) {
    if (typeof file !== 'string' || !file)
      throw new TypeError(
        'queueFileFromEnv MB_QUEUE_FILE must be a non-empty string');
    return file;
  }
  // Fail loud (批G14): without MB_QUEUE_FILE or a keysDir there is no
  // safe default — guessing a path would write the queue somewhere
  // the reader never looks.
  if (typeof keysDir !== 'string' || !keysDir)
    throw new TypeError('queueFileFromEnv: keysDir required when MB_QUEUE_FILE is unset');
  // Default next to the keys dir: ~/workspace/muse-bridge-shared/
  // outbox-queue.json for the default keys dir. The queue holds
  // ciphertext only, but keep it with the other private bridge state.
  return path.join(path.dirname(keysDir), 'outbox-queue.json');
}

// Returns an OfflineQueue, or null when queueing is disabled.
function openQueue(env = process.env, keysDir) {
  // G42: same env-object contract as queueFileFromEnv, checked
  // before the MB_QUEUE switch so a malformed env cannot read as
  // "disabled" or as the default queue file. queueEnabled /
  // queuePollMsFromEnv keep their envBool/envInt fallback
  // semantics (批G14/G32) for direct callers.
  if (!safeIsObj(env))
    throw new TypeError('openQueue env must be an object');
  if (!queueEnabled(env)) return null;
  return new OfflineQueue(queueFileFromEnv(env, keysDir), {
    max: positiveInt(env, 'MB_QUEUE_MAX', 1000),
    maxBytes: positiveInt(env, 'MB_QUEUE_MAX_BYTES', 64 * 1024 * 1024),
    maxRetries: positiveInt(env, 'MB_QUEUE_MAX_RETRIES', DEFAULT_MAX_RETRIES),
  });
}

// Only ciphertext envelopes are queued: {from,to,text} where text is
// the encryptText() output. Anything else is a poison item that can
// never be delivered and is dead-lettered by flushQueue. G42:
// judgment surface — each field is read exactly once via safeRead
// and judged from that snapshot; an unreadable field is simply
// not a queued message, never a bare throw or an echoed error.
function isQueuedMessage(p) {
  if (!safeIsObj(p)) return false;
  const from = safeRead(p, 'from');
  const to = safeRead(p, 'to');
  const text = safeRead(p, 'text');
  if (!from.ok || !to.ok || !text.ok) return false;
  return typeof from.value === 'string' && !!from.value &&
    typeof to.value === 'string' && !!to.value &&
    typeof text.value === 'string' && text.value.startsWith('payload=');
}

function enqueueMessage(queue, msg) {
  // Explicit TypeError (批G14), before touching the queue: a null /
  // non-object message must never reach disk. G42: snapshot
  // {id,from,to,text} once and pre-validate the snapshot with
  // isQueuedMessage — a plaintext/malformed/unreadable message is
  // a fixed TypeError with zero disk write, never a poison item
  // discovered only at flush time; what is validated is exactly
  // what is enqueued.
  if (!safeIsObj(msg))
    throw new TypeError('enqueueMessage: message object required');
  const snap = snapshotFields(msg, ['id', 'from', 'to', 'text'],
    'enqueueMessage message');
  if (!isQueuedMessage(snap))
    throw new TypeError(
      'enqueueMessage: message must be a ciphertext envelope {from,to,text}');
  // G51: unified UUID entry contract, same as queue.enqueue.
  if (snap.id !== undefined &&
      (typeof snap.id !== 'string' || !UUID_RE.test(snap.id)))
    throw new TypeError('enqueueMessage: id must be a UUID');
  if (!queue || (typeof queue !== 'object' && typeof queue !== 'function'))
    throw new TypeError('enqueueMessage: queue required');
  const enqueue = readStrict(queue, 'enqueue', 'enqueueMessage queue');
  if (typeof enqueue !== 'function')
    throw new TypeError('enqueueMessage: queue required');
  return enqueue.call(queue,
    { from: snap.from, to: snap.to, text: snap.text }, { id: snap.id });
}

// G49: batch form of enqueueMessage — snapshot+validate ALL
// messages first, then one atomic queue.enqueueMany, so send.js
// never lands a partial batch it might re-send direct.
function enqueueMessages(queue, msgs, checkBatch) {
  if (!Array.isArray(msgs) || !msgs.length)
    throw new TypeError('enqueueMessages: messages array required');
  const entries = msgs.map((msg) => {
    if (!safeIsObj(msg))
      throw new TypeError('enqueueMessages: message object required');
    const snap = snapshotFields(msg, ['id', 'from', 'to', 'text'],
      'enqueueMessages message');
    if (!isQueuedMessage(snap))
      throw new TypeError(
        'enqueueMessages: message must be a ciphertext envelope {from,to,text}');
    if (snap.id !== undefined &&
        (typeof snap.id !== 'string' || !UUID_RE.test(snap.id)))
      throw new TypeError('enqueueMessages: id must be a UUID');
    return { payload: { from: snap.from, to: snap.to, text: snap.text },
      id: snap.id };
  });
  if (!queue || (typeof queue !== 'object' && typeof queue !== 'function'))
    throw new TypeError('enqueueMessages: queue required');
  const enqueueMany = readStrict(queue, 'enqueueMany', 'enqueueMessages queue');
  if (typeof enqueueMany !== 'function')
    throw new TypeError('enqueueMessages: queue required');
  return enqueueMany.call(queue, entries, checkBatch);
}

// Tracks encrypted inner ACKs for in-flight sends. Only an ACK that
// decrypts, verifies, and names the peer as its authenticated inner
// `from` counts; a plaintext outer ACK is unauthenticated and ignored.
class AckTracker {
  // extraAck(d) -> ack_id|null optionally recognises ACKs the pairwise
  // path cannot (group-mode ACKs from any approved member, groupwire.js).
  // extraControl(d) -> {kind:'ack'|'read',id,from}|null is the newer
  // form that also recognises read receipts (§5.1); onRead(readId,from)
  // fires for a verified receipt. A receipt is consumed (handle
  // returns true, caller must not ACK/deliver it) but never resolves
  // a waiter or drops a queue item — only an ACK does.
  // peers (optional): multi-peer allowlist; ACK/read from any listed
  // peer is verified with that peer's keys. peer stays the default.
  constructor(opts) {
    // Direct-construction guards (批G7): a malformed opts/callback/clock
    // must fail closed, never throw or silently widen what counts as
    // an ACK. keys are deliberately not validated here. G42: each
    // opts field is read exactly once via safeRead; an unreadable
    // field reads as not provided, and peers is copied element by
    // element so a flipping array cannot change the allowlist.
    const o = safeIsObj(opts) ? opts : {};
    const field = (f) => {
      const r = safeRead(o, f);
      return r.ok ? r.value : undefined;
    };
    const keys = field('keys'), self = field('self'), peer = field('peer');
    const peers = field('peers'), onAck = field('onAck');
    const onRead = field('onRead'), extraAck = field('extraAck');
    const extraControl = field('extraControl'), now = field('now');
    const fn = (v) => (typeof v === 'function' ? v : null);
    const name = (v) => (typeof v === 'string' && v ? v : null);
    this.keys = keys; this.self = name(self); this.peer = name(peer);
    this.onAck = fn(onAck);
    const peerCopy = copyArrayOrNull(peers);
    const peerList = peerCopy ? peerCopy.filter(name) : [];
    this.peers = peerList.length ? peerList : null;
    this.onRead = fn(onRead);
    const nowFn = fn(now);
    // A non-finite clock reading must not bypass ACK freshness:
    // fall back to the real clock; finite fake clocks pass through.
    this.now = nowFn
      ? () => { const v = nowFn(); return Number.isFinite(v) ? v : Date.now(); }
      : () => Date.now();
    this.extraAck = fn(extraAck);
    this.extraControl = fn(extraControl);
    // id -> Set of {resolve, expectFrom, kind} (批G7 multi-resolver;
    // ack-semantics batch adds the recipient binding per waiter).
    this.waiters = new Map();
    // id -> [{from, kind, ts}] ACKs that arrived before a matching
    // waitAck registered; entries expire after 60s (EARLY_ACK_TTL_MS).
    this.early = new Map();
    // id -> {from, kind, ts} most recent verified ACK, for ackedBy
    // metadata (sent.jsonl). Bounded like early.
    this.ackInfo = new Map();
  }
  // Does a verified ACK {from,kind} satisfy a waiter binding
  // {expectFrom,kind}? Pairwise: only the intended recipient's ACK
  // counts (from === expectFrom). Group: any approved member's
  // group ACK counts, but only for a group waiter -- a group ACK
  // never resolves a pairwise send and vice versa. An unspecified
  // binding (legacy waitAck(id, ms)) matches any verified ACK.
  static ackMatches(waiter, ack) {
    if (waiter.kind && waiter.kind !== ack.kind) return false;
    // Multi-room: a group ACK only resolves a waiter bound to the
    // same room; same mid in another room never wakes it.
    if (waiter.room && ack.room !== waiter.room) return false;
    if (ack.kind === 'pairwise' && waiter.expectFrom &&
        ack.from !== waiter.expectFrom) return false;
    // Multi-room: a group waiter bound to room:<room> is only
    // satisfied by an ACK verified in that exact room. An ACK
    // from another room (or with no room) must not clear this
    // room's queue item (anti cross-room, fail closed).
    if (ack.kind === 'group' && waiter.expectFrom &&
        waiter.expectFrom.startsWith('room:') &&
        ack.room !== waiter.expectFrom.slice(5)) return false;
    return true;
  }
  _pruneEarly(nowMs) {
    for (const [id, entries] of this.early) {
      const kept = entries.filter(
        (e) => nowMs - e.ts <= AckTracker.EARLY_ACK_TTL_MS);
      if (!kept.length) this.early.delete(id);
      else if (kept.length !== entries.length) this.early.set(id, kept);
    }
  }
  // Most recent verified ACK metadata for id: {from,kind,ts}|null.
  ackInfoFor(id) {
    const r = safeRead(this, 'ackInfo');
    if (!r.ok || !r.value || typeof r.value.get !== 'function')
      return null;
    const info = r.value.get(id);
    return info ? { from: info.from, kind: info.kind, room: info.room || null, ts: info.ts } : null;
  }
  // Feed a parsed outer envelope. Returns true when it was an ACK or
  // read receipt for us (consumed; never delivered, never re-ACKed),
  // false otherwise. G42: the envelope {from,text,id,ts,attempt},
  // the extraControl/extraAck references and every tracker field
  // used are snapshotted exactly once at entry; validateEnvelope,
  // extraControl/extraAck and the pairwise path all judge that one
  // plain snapshot, and the extraControl result is snapshotted
  // {kind,id,from} once so validation and assignment cannot
  // diverge. Any unreadable field fails closed (false / malformed
  // control), never a bare throw or an echoed original error.
  handle(d) {
    const self = {};
    for (const f of ['extraControl', 'extraAck', 'peers', 'peer',
        'keys', 'self', 'onAck', 'onRead', 'now', 'waiters', 'early',
        'ackInfo']) {
      const r = safeRead(this, f);
      if (!r.ok) return false;
      self[f] = r.value;
    }
    if (!safeIsObj(d)) return false;
    const env = {};
    for (const f of ['from', 'text', 'id', 'ts', 'attempt']) {
      const r = safeRead(d, f);
      if (!r.ok) return false;
      env[f] = r.value;
    }
    const peers = self.peers === null || self.peers === undefined
      ? null : copyArrayOrNull(self.peers);
    if (self.peers !== null && self.peers !== undefined && !peers)
      return false;
    const nowFn = typeof self.now === 'function' ? self.now : null;
    let nowMs;
    try {
      const v = nowFn ? nowFn() : Date.now();
      nowMs = Number.isFinite(v) ? v : Date.now();
    } catch { nowMs = Date.now(); }
    const extraControl = typeof self.extraControl === 'function'
      ? self.extraControl : null;
    const extraAck = typeof self.extraAck === 'function'
      ? self.extraAck : null;
    let ackId = null, readId = null, readFrom = null, readRoom = null;
    let ackFrom = null, ackKind = null, ackRoom = null;
    // anySender opt-out: extraControl (groupControl) applies the
    // approved-member check itself; the envelope gate here only
    // sanity/replay-filters before that downstream decision.
    if ((extraControl || extraAck) &&
        !validateEnvelope(env, { anySender: true, maxAgeMs: maxAgeFromEnv() })) {
      try {
        if (extraControl) {
          const ctl = extraControl(env);
          // Shape-check the control snapshot (批G7/G42): kind/id/from
          // are each read exactly once; anything malformed or
          // unreadable counts as null and falls through to the
          // pairwise path.
          if (safeIsObj(ctl)) {
            const kind = safeRead(ctl, 'kind');
            const id = safeRead(ctl, 'id');
            const from = safeRead(ctl, 'from');
            const room = safeRead(ctl, 'room');
            if (kind.ok && id.ok && from.ok &&
                typeof id.value === 'string' && UUID_RE.test(id.value) &&
                typeof from.value === 'string' && from.value) {
              if (kind.value === 'ack') {
                ackId = id.value; ackFrom = from.value;
                ackKind = 'group';
                ackRoom = room.ok && typeof room.value === 'string'
                  ? room.value : null;
              } else if (kind.value === 'read') {
                readId = id.value; readFrom = from.value;
                readRoom = room.ok && typeof room.value === 'string'
                  ? room.value : null;
              }
            }
          }
        } else {
          const id = extraAck(env);
          if (typeof id === 'string' && UUID_RE.test(id)) {
            ackId = id; ackKind = 'group'; // legacy form: no from
          }
        }
      } catch (e) {
        ackId = null; readId = null; readFrom = null; ackRoom = null;
        ackFrom = null; ackKind = null;
      }
    }
    if (!ackId && !readId) {
      const sender = peers
        ? (peers.includes(env.from) ? env.from : null)
        : (typeof self.peer === 'string' && self.peer ? self.peer : null);
      if (!sender) return false;
      if (validateEnvelope(env, { peer: sender, maxAgeMs: maxAgeFromEnv() }))
        return false;
      try {
        const inner = JSON.parse(decryptText(env.text,
          keysForPeer(self.keys, sender),
          { expectFrom: sender,
            expectTo: self.self,
            expectId: env.id,
            requireBinding: requireBindingFromEnv(),
            maxAgeMs: innerMaxAgeFromEnv(), now: nowMs }));
        // Inner ACK ts must be fresh: a replayed old ACK (even under a
        // fresh envelope) must not resolve a waiter / drop the queue.
        if (inner && inner.type === 'ack' && inner.from === sender &&
            typeof inner.ack_id === 'string' && UUID_RE.test(inner.ack_id) &&
            ackTsFresh(inner.ts, { now: nowMs, maxAgeMs: maxAgeFromEnv() })) {
          ackId = inner.ack_id; ackFrom = sender; ackKind = 'pairwise';
        }
        else {
          readId = parseReadInner(inner,
            { from: sender, now: nowMs, maxAgeMs: maxAgeFromEnv() });
          if (readId) readFrom = sender;
        }
      } catch (e) { /* not an ACK/read we can verify: caller treats as message */ }
    }
    if (readId) {
      // Callback faults are isolated (批G7): a throwing onRead must
      // not un-consume the receipt.
      if (typeof self.onRead === 'function') {
        try { self.onRead(readId, readFrom, { room: readRoom }); } catch (e) {}
      }
      return true; // consumed; never ACK a read receipt
    }
    if (!ackId) return false;
    const ack = { from: ackFrom, kind: ackKind, room: ackRoom, ts: nowMs };
    if (typeof self.onAck === 'function') {
      try { self.onAck(ackId, { from: ackFrom, kind: ackKind, room: ackRoom }); }
      catch (e) {}
    }
    const waiters = self.waiters, early = self.early;
    if (!waiters || typeof waiters.has !== 'function' ||
        typeof waiters.get !== 'function' ||
        !early || typeof early.has !== 'function' ||
        typeof early.get !== 'function' ||
        typeof early.set !== 'function')
      return true; // consumed; bookkeeping unreadable, nothing to wake
    if (self.ackInfo && typeof self.ackInfo.set === 'function') {
      if (!self.ackInfo.has(ackId)) {
        while (self.ackInfo.size >= 1024)
          self.ackInfo.delete(self.ackInfo.keys().next().value);
      }
      self.ackInfo.set(ackId, ack);
    }
    if (waiters.has(ackId)) {
      // Resolve only waiters whose recipient/kind binding this ACK
      // satisfies; a non-recipient ACK leaves the waiter (and thus
      // the queue item) untouched.
      const pending = waiters.get(ackId);
      for (const waiter of [...pending]) {
        if (AckTracker.ackMatches(waiter, ack)) {
          pending.delete(waiter);
          waiter.resolve(true);
        }
      }
      if (!pending.size) waiters.delete(ackId);
    }
    {
      // Always cache {from,kind,ts} (60s expiry), even when a
      // waiter matched: an ACK landing between retry rounds may
      // resolve only the previous round's waiter, and the next
      // round's waitAck must still observe the proof. Bounded: forged
      // valid-UUID ACKs must not grow this without limit; evict
      // oldest (insertion order) past 1024 ids. A repeat ACK from
      // the same peer/kind refreshes its entry, never duplicates.
      this._pruneEarly(nowMs);
      const entries = early.get(ackId) || [];
      const dup = entries.find(
        (e) => e.from === ackFrom && e.kind === ackKind && e.room === ackRoom);
      if (dup) dup.ts = nowMs;
      else entries.push(ack);
      if (!early.has(ackId)) {
        while (early.size >= 1024)
          early.delete(early.keys().next().value);
      }
      early.set(ackId, entries);
    }
    return true;
  }
  // waitAck(id, ms, {expectFrom, kind}) or waitAck(id,
  // {expectFrom, kind, ms}): resolves true only for a verified ACK
  // matching the binding (pairwise from === expectFrom; group ACK
  // only for kind='group'). Unspecified binding keeps the legacy
  // any-verified-ACK behaviour; a malformed binding never matches
  // (fail closed, never widened).
  waitAck(id, ms, opts) {
    if (typeof id !== 'string' || !id) return Promise.resolve(false);
    if (ms && typeof ms === 'object' && !Array.isArray(ms)) {
      opts = ms;
      const r = safeRead(opts, 'ms');
      const r2 = safeRead(opts, 'timeoutMs');
      ms = r.ok && r.value !== undefined ? r.value
        : (r2.ok ? r2.value : undefined);
    }
    const o = safeIsObj(opts) ? opts : {};
    const bindField = (f) => {
      const r = safeRead(o, f);
      return r.ok ? r.value : '\0unreadable';
    };
    const rawFrom = bindField('expectFrom');
    const rawKind = bindField('kind');
    const rawRoom = bindField('room');
    const waiter = {
      resolve: null,
      expectFrom: rawFrom === undefined || rawFrom === null ? null
        : (typeof rawFrom === 'string' && rawFrom ? rawFrom
          : '\0invalid'),
      kind: rawKind === undefined || rawKind === null ? null
        : (rawKind === 'pairwise' || rawKind === 'group' ? rawKind
          : '\0invalid'),
      room: rawRoom === undefined || rawRoom === null ? null
        : (typeof rawRoom === 'string' && rawRoom ? rawRoom
          : '\0invalid'),
    };
    const earlyR = safeRead(this, 'early');
    const waitersR = safeRead(this, 'waiters');
    if (!earlyR.ok || !waitersR.ok ||
        !earlyR.value || typeof earlyR.value.has !== 'function' ||
        typeof earlyR.value.get !== 'function' ||
        !waitersR.value || typeof waitersR.value.has !== 'function' ||
        typeof waitersR.value.get !== 'function')
      return Promise.resolve(false);
    const early = earlyR.value, waiters = waitersR.value;
    let nowMs;
    try {
      const v = typeof this.now === 'function' ? this.now() : Date.now();
      nowMs = Number.isFinite(v) ? v : Date.now();
    } catch { nowMs = Date.now(); }
    this._pruneEarly(nowMs);
    const entries = early.get(id);
    if (entries) {
      const idx = entries.findIndex(
        (e) => AckTracker.ackMatches(waiter, e));
      if (idx >= 0) {
        entries.splice(idx, 1);
        if (!entries.length) early.delete(id);
        return Promise.resolve(true);
      }
      // A non-matching early ACK (wrong peer/kind) stays cached for
      // its own waiter and does not resolve this one.
    }
    // Only a finite positive ms is honoured (clamped to the timer
    // ceiling); anything else gets the 6s default instead of a
    // 1ms false timeout or an overflowing timer (批G7).
    const waitMs = (Number.isFinite(ms) && ms > 0)
      ? Math.min(ms, 2147483647) : 6000;
    return new Promise((res) => {
      waiter.resolve = (v) => { clearTimeout(t); res(v); };
      const t = setTimeout(() => {
        // Timeout removes only this waiter; other waiters on the
        // same id keep waiting (批G7 multi-resolver).
        const pending = waiters.get(id);
        if (pending) {
          pending.delete(waiter);
          if (!pending.size) waiters.delete(id);
        }
        res(false);
      }, waitMs);
      if (!waiters.has(id)) waiters.set(id, new Set());
      waiters.get(id).add(waiter);
    });
  }
}
AckTracker.EARLY_ACK_TTL_MS = 60000;
// Milliseconds until the head item is due for another flush round:
// 0 when due now, null when the queue is empty.
function nextFlushDelayMs(queue, now = Date.now()) {
  // Direct-call guards (批G14): a malformed queue reads as empty, a
  // non-finite clock falls back to the real one, and an unparseable
  // nextRetryAt means due now — never NaN into a poll timer. G42:
  // peek/nextRetryAt are each read exactly once; an unreadable
  // nextRetryAt means due now, never a bare throw.
  if (!queue || (typeof queue !== 'object' &&
      typeof queue !== 'function')) return null;
  const peekR = safeRead(queue, 'peek');
  if (!peekR.ok || typeof peekR.value !== 'function') return null;
  // Per-peer lanes: the next due time is the earliest lane head
  // (first item per recipient), so one peer's backoff never
  // delays polling for another peer's due mail. A poison lane
  // head reads due now (flush dead-letters it). Queues without
  // list() keep the single-head reading.
  const listR = safeRead(queue, 'list');
  if (listR.ok && typeof listR.value === 'function') {
    let items;
    try { items = listR.value.call(queue); } catch { items = null; }
    if (Array.isArray(items)) {
      if (!items.length) return null;
      const at = Number.isFinite(now) ? now : Date.now();
      const lanes = new Set();
      let best = null;
      for (const item of items) {
        const { snap, unreadable } = snapshotHead(item);
        const lane = typeof snap.to === 'string' && snap.to
          ? snap.to : null;
        if (lane !== null) {
          if (lanes.has(lane)) continue;
          lanes.add(lane);
        }
        if (unreadable || !isQueuedMessage(snap)) return 0;
        if (parkedDistribution(queue, snap)) continue;
        const due = snap.nextRetryAt
          ? Date.parse(snap.nextRetryAt) : NaN;
        if (!Number.isFinite(due) || due - at > 60000) return 0;
        const delay = Math.max(0, due - at);
        if (delay === 0) return 0;
        if (best === null || delay < best) best = delay;
      }
      return best;
    }
  }
  const head = peekR.value.call(queue);
  if (!head) return null;
  const retryR = (typeof head === 'object' || typeof head === 'function')
    ? safeRead(head, 'nextRetryAt') : { ok: false, value: undefined };
  if (!retryR.ok || !retryR.value) return 0;
  const due = Date.parse(retryR.value);
  if (!Number.isFinite(due)) return 0;
  const at = Number.isFinite(now) ? now : Date.now();
  // G51: legitimate backoff caps at 60s; a nextRetryAt further
  // out is poison/clock damage and reads as due now, matching
  // flushQueue -- never an unbounded defer or poll delay.
  if (due - at > 60000) return 0;
  return Math.max(0, due - at);
}

// Snapshot one queue head {id,from,to,text,nextRetryAt}: head.id,
// head.payload, head.nextRetryAt and payload.from/to/text are each
// read exactly once. Returns {snap, unreadable}; snap fields are
// undefined where unreadable, and isQueuedMessage(snap) is the one
// validation every later step (defer/publish/ack/drop/
// recordFailure/result) shares.
function snapshotHead(head) {
  const snap = { id: undefined, from: undefined, to: undefined,
    text: undefined, nextRetryAt: undefined, attempts: undefined };
  if (!head || (typeof head !== 'object' && typeof head !== 'function'))
    return { snap, unreadable: true };
  let unreadable = false;
  snap.attempts = safeRead(head, 'attempts').value;
  const idR = safeRead(head, 'id');
  if (idR.ok) snap.id = idR.value; else unreadable = true;
  const retryR = safeRead(head, 'nextRetryAt');
  if (retryR.ok) snap.nextRetryAt = retryR.value; else unreadable = true;
  const payloadR = safeRead(head, 'payload');
  if (!payloadR.ok || !safeIsObj(payloadR.value)) {
    unreadable = true;
    return { snap, unreadable };
  }
  for (const f of ['from', 'to', 'text']) {
    const r = safeRead(payloadR.value, f);
    if (r.ok) snap[f] = r.value; else unreadable = true;
  }
  return { snap, unreadable };
}

// Disabling the queue must not let an ordinary group send bypass
// a distribution left by an earlier run. Inspect without quarantining.
function canSendGroupDirect(batch, keysDir, env = process.env) {
  if (batch.rotating || queueEnabled(env)) return false;
  const fs = require('fs');
  try {
    const file = queueFileFromEnv(env, keysDir);
    const st = fs.statSync(file, { throwIfNoEntry: false });
    if (!st) return true;
    if (!st.isFile() || st.size > 128 * 1024 * 1024) return false;
    const data = JSON.parse(fs.readFileSync(file, 'utf8'));
    return data.version === 1 && !data.items.some(i => i.payload.to === batch.items[0].to);
  } catch { return false; }
}

function distribution(snap) {
  if (typeof snap.to !== 'string' || !snap.to.startsWith('room:')) return null;
  const p = require('./groupwire').peekGroupPayload(snap.text);
  return p && p.kind === 'group-key' && snap.to === 'room:' + p.room ? p : null;
}
// Routing peek for a room-lane item: {kind, epoch} or null.
function roomPeek(snap) {
  if (typeof snap.to !== 'string' || !snap.to.startsWith('room:'))
    return null;
  const p = require('./groupwire').peekGroupPayload(snap.text);
  return p && snap.to === 'room:' + p.room &&
    Number.isSafeInteger(p.epoch) ? p : null;
}
function parkedDistribution(queue, snap) {
  return Number.isSafeInteger(snap.attempts) && distribution(snap) &&
    snap.attempts >= safeRead(queue, 'maxRetries').value;
}

// Stale-epoch group item: payload routing fields (kind/room/epoch)
// are plaintext in the signed group payload, so flush can judge
// without decrypting. A group item whose epoch is below the
// retained window (currentEpoch - keepEpochs + 1, group.js
// keepEpochs default 3) can no longer be decrypted by any member
// who applied the rotations, so it can never be ACKed: it is a
// poison-equivalent FIFO head and dead-letters instead of
// blocking its room lane until maxRetries. Within the window an
// old-epoch item still decrypts during transition and retries
// normally. Judgment fails safe: unparseable payload, room
// mismatch, or an unknown/invalid current epoch is never stale.
function staleGroupEpoch(snap, roomEpoch, keepEpochs) {
  if (typeof roomEpoch !== 'function') return false;
  if (typeof snap.to !== 'string' || !snap.to.startsWith('room:'))
    return false;
  const room = snap.to.slice(5);
  if (typeof snap.text !== 'string' ||
      Buffer.byteLength(snap.text, 'utf8') > 1024 * 1024) return false;
  const i = snap.text.indexOf('payload=');
  if (i < 0) return false;
  let p;
  try { p = JSON.parse(snap.text.slice(i + 8).trim()); }
  catch { return false; }
  if (!p || (p.kind !== 'group-msg' && p.kind !== 'group-key') ||
      p.room !== room || !Number.isSafeInteger(p.epoch) || p.epoch < 1)
    return false;
  let current;
  try { current = roomEpoch(room); } catch { return false; }
  if (!Number.isSafeInteger(current) || current < 1) return false;
  const keep = Number.isSafeInteger(keepEpochs) &&
    keepEpochs >= 1 && keepEpochs <= 16 ? keepEpochs : 3;
  return p.epoch < current - keep + 1;
}

// Flush due items in per-recipient lanes, one sendWithRetry round
// each. FIFO is strict within one recipient: a lane head that
// fails (not dead-lettered) or whose backoff has not expired
// (unless force) blocks only its own lane for this round, never
// other recipients' mail -- one offline peer must not starve the
// rest of the queue. Poison items dead-letter wherever they sit.
// Stops when every remaining lane is blocked, the time budget is
// spent, or shouldStop() says the caller is exiting. The queue
// file format is unchanged; lanes are derived from payload.to.
// publish(obj)/waitAck(id,ms) are injected so this is testable without
// a broker. retriesForItem(item) picks the wire retries for a round
// (send.js gives a brand-new message the full retry count; queued
// items get one attempt per round and rely on scheduled re-flush).
async function flushQueue(queue, opts) {
  // Direct-call guards (批G14): malformed queue/opts/callbacks fail
  // closed — nothing is published, dropped, or failure-counted for a
  // caller bug; the queue is returned untouched. G42: queue methods
  // and opts fields are snapshotted once at entry (size is re-read
  // per round, it legitimately changes), and each round's head is
  // snapshotted once (snapshotHead) — validation, defer, publish,
  // ack, drop, recordFailure and the result all use that snapshot
  // id/from/text, never a re-read. A poison/unreadable head with a
  // readable id is dead-lettered by that id; a head whose id is
  // unreadable/invalid fails the whole round closed with fixed
  // wording (dropping "the head" without an id could dead-letter
  // a different item another process just queued).
  const empty = { sent: [], dropped: [], failed: null, deferred: null, remaining: 0 };
  if (!queue || (typeof queue !== 'object' &&
      typeof queue !== 'function')) return empty;
  const sizeOf = () => {
    const r = safeRead(queue, 'size');
    return r.ok && Number.isFinite(r.value) ? r.value : null;
  };
  const initialSize = sizeOf();
  if (initialSize === null) return empty;
  const methods = {};
  for (const f of ['peek', 'drop', 'ack', 'recordFailure']) {
    const r = safeRead(queue, f);
    if (!r.ok || typeof r.value !== 'function')
      return { ...empty, remaining: initialSize };
    methods[f] = r.value;
  }
  // list() is optional: without it the flush keeps single-head
  // behaviour (one implicit lane), with it lanes are per recipient.
  const listR = safeRead(queue, 'list');
  methods.list = listR.ok && typeof listR.value === 'function'
    ? listR.value : null;
  const o = safeIsObj(opts) ? opts : {};
  const opt = {};
  for (const f of ['publish', 'waitAck', 'backoffMs', 'force',
      'retriesForItem', 'shouldStop', 'now', 'timeoutMs', 'budgetMs',
      'onSent', 'ackInfoFor', 'roomEpoch', 'keepEpochs', 'ensureDistribution']) {
    const r = safeRead(o, f);
    if (!r.ok) return { ...empty, remaining: initialSize };
    opt[f] = r.value;
  }
  const publish = opt.publish, waitAck = opt.waitAck;
  const backoffMs = opt.backoffMs, force = !!opt.force;
  const retriesForItem = opt.retriesForItem === undefined
    ? () => 0 : opt.retriesForItem;
  if (typeof publish !== 'function' || typeof waitAck !== 'function' ||
      typeof retriesForItem !== 'function')
    return { ...empty, remaining: initialSize };
  const shouldStop = typeof opt.shouldStop === 'function'
    ? opt.shouldStop : () => false;
  const nowFn = typeof opt.now === 'function' ? opt.now : null;
  const now = () => {
    let v;
    try { v = nowFn ? nowFn() : Date.now(); }
    catch { v = NaN; }
    return Number.isFinite(v) ? v : Date.now();
  };
  const ms = (v, dflt) => (Number.isFinite(v) && v > 0)
    ? Math.min(v, 2147483647) : dflt;
  const timeoutMs = ms(opt.timeoutMs, 6000);
  const budgetMs = ms(opt.budgetMs, 30000);
  const result = { sent: [], dropped: [], failed: null, deferred: null,
    remaining: initialSize, ackInfo: {} };
  const onSent = typeof opt.onSent === 'function' ? opt.onSent : null;
  const ackInfoFor = typeof opt.ackInfoFor === 'function'
    ? opt.ackInfoFor : null;
  const deadline = now() + budgetMs;
  const blockedLanes = new Map(); // lane -> blocked head epoch|null
  const attempted = new Set();
  for (;;) {
    const size = sizeOf();
    if (size === null || size <= 0) break;
    result.remaining = size;
    let stop;
    try { stop = shouldStop(); } catch { stop = true; }
    if (stop) break;
    if (attempted.size > 0 && now() >= deadline) break;
    // Pick the earliest item whose lane is not blocked this round.
    // Poison items are always pickable (dead-lettering delivers
    // nothing, so it cannot overtake a blocked lane). An item
    // whose id is unreadable fails the round closed, as before:
    // its lane cannot be known, so skipping it is not provably
    // safe. Without list(), only the head is visible (one lane).
    let items = null;
    if (methods.list) {
      try { items = methods.list.call(queue); } catch { items = null; }
      if (!Array.isArray(items)) items = null;
    }
    if (!items) {
      const head = methods.peek.call(queue);
      if (!head) break;
      items = [head];
    }
    let snap = null, unreadable = false;
    for (const item of items) {
      const cand = snapshotHead(item);
      if (typeof cand.snap.id !== 'string' || !cand.snap.id)
        throw new TypeError('flushQueue: queue head unreadable');
      let candFromOk = true;
      try { checkName(cand.snap.from); } catch { candFromOk = false; }
      const poison = cand.unreadable ||
        !isQueuedMessage(cand.snap) || !candFromOk;
      // A stale-epoch group item dead-letters wherever it sits,
      // like poison: delivering nothing, it cannot overtake.
      const stale = !poison && staleGroupEpoch(cand.snap,
        opt.roomEpoch, opt.keepEpochs);
      if (!poison && !stale && blockedLanes.has(cand.snap.to)) {
        // A group-key distribution, and a group message under a
        // newer epoch than the blocked head, overtake the lane:
        // the head is typically unACKable precisely because a
        // member missed that epoch's distribution (live
        // 2026-12-30: epoch29 head blocked the epoch30
        // distribution that would have repaired the member).
        // Same/older-epoch messages keep strict FIFO.
        const peek = roomPeek(cand.snap);
        const headEpoch = blockedLanes.get(cand.snap.to);
        const overtake = peek && (peek.kind === 'group-key' ||
          (Number.isSafeInteger(headEpoch) &&
            peek.epoch > headEpoch));
        if (!overtake) continue;
      }
      snap = cand.snap; unreadable = cand.unreadable;
      break;
    }
    if (!snap) break; // every remaining lane blocked this round
    if (attempted.has(snap.id)) break; // ack/drop did not remove it
    attempted.add(snap.id);
    let fromOk = true;
    try { checkName(snap.from); } catch { fromOk = false; }
    if (unreadable || !isQueuedMessage(snap) || !fromOk) {
      // Poison item (corrupt/foreign/unreadable queue content, or a
      // sender name that can never go on the wire): dead-letter it
      // by the snapshot id so it cannot block the FIFO forever,
      // then keep flushing.
      methods.drop.call(queue, snap.id);
      result.dropped.push(snap.id);
      continue;
    }
    if (staleGroupEpoch(snap, opt.roomEpoch, opt.keepEpochs)) {
      // Below the retained epoch window: undeliverable and never
      // ACKed, so dead-letter now (kept on disk, inspectable)
      // instead of blocking the room lane; later lane items flow.
      methods.drop.call(queue, snap.id);
      result.dropped.push(snap.id);
      continue;
    }
    const dist = distribution(snap);
    if (dist && parkedDistribution(queue, snap)) {
      if (result.deferred === null) result.deferred = snap.id;
      blockedLanes.set(snap.to,
        (roomPeek(snap) || {}).epoch ?? null);
      continue;
    }
    // G51: defer only within the legitimate 60s backoff bound;
    // a far-future nextRetryAt (poison/clock damage, queue._load
    // also clamps it) is due now, never an unbounded FIFO defer.
    const retryDue = snap.nextRetryAt
      ? Date.parse(snap.nextRetryAt) : NaN;
    const nowMs = !force && Number.isFinite(retryDue) ? now() : 0;
    if (!force && Number.isFinite(retryDue) &&
        retryDue > nowMs && retryDue <= nowMs + 60000) {
      if (result.deferred === null) result.deferred = snap.id;
      blockedLanes.set(snap.to,
        (roomPeek(snap) || {}).epoch ?? null);
      continue;
    }
    let retries;
    try {
      if (dist && opt.ensureDistribution) {
        const recover = () => opt.ensureDistribution(dist.room, snap);
        if (queue instanceof OfflineQueue) queue.withGroupLock(recover);
        else recover();
      }
      // retriesForItem sees a plain item built from the snapshot,
      // never the live head object.
      retries = retriesForItem({ id: snap.id,
        payload: { from: snap.from, to: snap.to, text: snap.text },
        nextRetryAt: snap.nextRetryAt });
    } catch {
      if (result.failed === null) result.failed = snap.id;
      blockedLanes.set(snap.to,
        (roomPeek(snap) || {}).epoch ?? null);
      continue;
    }
    const kind = snap.to.startsWith('room:') ? 'group' : 'pairwise';
    const sendT0 = now();
    const r = await sendWithRetry({
      id: snap.id, from: snap.from, text: snap.text,
      publish, waitAck, timeoutMs, backoffMs, retries,
      // ACK bound to this item's recipient: a pairwise ACK from any
      // other peer, or a group ACK, must not clear this queue item.
      expectFrom: snap.to, kind, ackInfoFor,
      room: kind === 'group' ? snap.to.slice(5) : null,
    });
    if (r.acked) {
      methods.ack.call(queue, snap.id);
      result.sent.push(snap.id);
      const info = { to: snap.to, kind,
        ackedBy: r.ackedBy || null, ms: Math.max(0, now() - sendT0) };
      result.ackInfo[snap.id] = info;
      if (onSent) {
        try { onSent({ mid: snap.id, ...info }); } catch (e) {}
      }
      continue;
    }
    const rec = methods.recordFailure.call(queue, snap.id, !!dist);
    if (!rec) continue; // another process acked/removed it meanwhile
    const droppedR = (typeof rec === 'object' || typeof rec === 'function')
      ? safeRead(rec, 'dropped') : { ok: false, value: undefined };
    if (!droppedR.ok) {
      if (result.failed === null) result.failed = snap.id;
      blockedLanes.set(snap.to,
        (roomPeek(snap) || {}).epoch ?? null);
      continue;
    }
    if (droppedR.value) { result.dropped.push(snap.id); continue; }
    if (result.failed === null) result.failed = snap.id;
    blockedLanes.set(snap.to,
        (roomPeek(snap) || {}).epoch ?? null);
  }
  const finalSize = sizeOf();
  if (finalSize !== null) result.remaining = finalSize;
  return result;
}

// MQTT QoS 1 publish with a deadline: if the broker connection drops
// mid-publish the callback may not fire until reconnect, which would
// hang a flush (and listen.js exit) indefinitely. Timing out counts as
// a publish failure; the message may still land later, which peer
// dedup + same-id resend already handle.
function makePublish(client, topic, timeoutMs = 6000) {
  // Non-finite / non-positive timeout falls back to the 6s default,
  // huge values clamp to the timer ceiling (批G14) — never a 1ms
  // false timeout or an overflowing timer.
  const waitMs = (Number.isFinite(timeoutMs) && timeoutMs > 0)
    ? Math.min(timeoutMs, 2147483647) : 6000;
  return (obj) => new Promise((res, rej) => {
    const t = setTimeout(() => rej(new Error('publish timeout')), waitMs);
    client.publish(topic, JSON.stringify(obj), { qos: 1 }, (e) => {
      clearTimeout(t);
      if (e) rej(new Error('publish failed (' +
        require('./err-label').brokerErrLabel(e) + ')')); else res();
    });
  });
}

// Logger for poll loops (daemon.js/listen.js queue poll): a persistent
// failure must not print one line per poll round. The first occurrence
// is logged, repeats of the same message are suppressed, a changed
// message is logged again, and reset() (call after a successful poll)
// re-arms it so a later recurrence of the same error is logged anew.
function makeSameErrorLogger(prefix, log = console.error) {
  if (typeof log !== 'function') log = (s) => console.error(s); // 批G14
  let last = null;
  const report = (e) => {
    // Label only: caller errors can embed paths/payload fragments;
    // the throttle key is the label (prefix distinguishes the file).
    const msg = require('./err-label').brokerErrLabel(e);
    if (msg === last) return false;
    last = msg;
    log(prefix + msg);
    return true;
  };
  report.reset = () => { last = null; };
  return report;
}

module.exports = {
  AckTracker, flushQueue, enqueueMessage, enqueueMessages, isQueuedMessage, makePublish,
  openQueue, queueEnabled, queueFileFromEnv, nextFlushDelayMs, canSendGroupDirect,
  makeSameErrorLogger, queuePollMsFromEnv, staleGroupEpoch,
  DEFAULT_MAX_RETRIES,
};
