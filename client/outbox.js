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
const { decryptText, keysForPeer } = require('./crypto');
const { parseReadInner } = require('./read');
const { UUID_RE, validateEnvelope, maxAgeFromEnv, innerMaxAgeFromEnv,
  ackTsFresh, requireBindingFromEnv } = require('./envelope');

// A peer can be offline for a long time; at the queue's 60 s backoff
// cap, 100 failed rounds is roughly 100 minutes of outage before an
// item is dead-lettered instead of retried.
const DEFAULT_MAX_RETRIES = 100;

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
  if (env && env.MB_QUEUE_FILE) return env.MB_QUEUE_FILE;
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
  if (!queueEnabled(env)) return null;
  return new OfflineQueue(queueFileFromEnv(env, keysDir), {
    max: positiveInt(env, 'MB_QUEUE_MAX', 1000),
    maxBytes: positiveInt(env, 'MB_QUEUE_MAX_BYTES', 64 * 1024 * 1024),
    maxRetries: positiveInt(env, 'MB_QUEUE_MAX_RETRIES', DEFAULT_MAX_RETRIES),
  });
}

// Only ciphertext envelopes are queued: {from,to,text} where text is
// the encryptText() output. Anything else is a poison item that can
// never be delivered and is dead-lettered by flushQueue.
function isQueuedMessage(p) {
  return !!p && typeof p === 'object' &&
    typeof p.from === 'string' && !!p.from &&
    typeof p.to === 'string' && !!p.to &&
    typeof p.text === 'string' && p.text.startsWith('payload=');
}

function enqueueMessage(queue, msg) {
  // Explicit TypeError (批G14), before touching the queue: a null /
  // non-object message must never reach disk.
  if (!msg || typeof msg !== 'object' || Array.isArray(msg))
    throw new TypeError('enqueueMessage: message object required');
  const { id, from, to, text } = msg;
  return queue.enqueue({ from, to, text }, { id });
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
    // an ACK. keys are deliberately not validated here.
    const { keys, self, peer, peers, onAck, onRead, extraAck, extraControl, now } =
      (opts && typeof opts === 'object' && !Array.isArray(opts)) ? opts : {};
    const fn = (v) => (typeof v === 'function' ? v : null);
    const name = (v) => (typeof v === 'string' && v ? v : null);
    this.keys = keys; this.self = name(self); this.peer = name(peer);
    this.onAck = fn(onAck);
    const peerList = Array.isArray(peers) ? peers.filter(name) : [];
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
    this.waiters = new Map(); // id -> Set of resolvers (批G7)
    this.early = new Set(); // ACK arrived before waitAck registered
  }
  // Feed a parsed outer envelope. Returns true when it was an ACK or
  // read receipt for us (consumed; never delivered, never re-ACKed),
  // false otherwise.
  handle(d) {
    let ackId = null, readId = null, readFrom = null;
    if ((this.extraControl || this.extraAck) &&
        !validateEnvelope(d, { maxAgeMs: maxAgeFromEnv() })) {
      try {
        if (this.extraControl) {
          const ctl = this.extraControl(d);
          // Shape-check the control result (批G7): anything malformed
          // counts as null and falls through to the pairwise path.
          if (ctl && typeof ctl === 'object' &&
              typeof ctl.id === 'string' && UUID_RE.test(ctl.id)) {
            if (ctl.kind === 'ack') ackId = ctl.id;
            else if (ctl.kind === 'read' &&
                typeof ctl.from === 'string' && ctl.from) {
              readId = ctl.id; readFrom = ctl.from;
            }
          }
        } else {
          const id = this.extraAck(d);
          if (typeof id === 'string' && UUID_RE.test(id)) ackId = id;
        }
      } catch (e) { ackId = null; readId = null; }
    }
    if (!ackId && !readId) {
      const sender = this.peers
        ? (d && this.peers.includes(d.from) ? d.from : null)
        : this.peer;
      if (!sender) return false;
      if (validateEnvelope(d, { peer: sender, maxAgeMs: maxAgeFromEnv() })) return false;
      try {
        const inner = JSON.parse(decryptText(d.text, keysForPeer(this.keys, sender),
          { expectFrom: sender, expectTo: this.self, expectId: d.id,
            requireBinding: requireBindingFromEnv(),
            maxAgeMs: innerMaxAgeFromEnv(), now: this.now() }));
        // Inner ACK ts must be fresh: a replayed old ACK (even under a
        // fresh envelope) must not resolve a waiter / drop the queue.
        if (inner && inner.type === 'ack' && inner.from === sender &&
            typeof inner.ack_id === 'string' && UUID_RE.test(inner.ack_id) &&
            ackTsFresh(inner.ts, { now: this.now(), maxAgeMs: maxAgeFromEnv() }))
          ackId = inner.ack_id;
        else {
          readId = parseReadInner(inner,
            { from: sender, now: this.now(), maxAgeMs: maxAgeFromEnv() });
          if (readId) readFrom = sender;
        }
      } catch (e) { /* not an ACK/read we can verify: caller treats as message */ }
    }
    if (readId) {
      // Callback faults are isolated (批G7): a throwing onRead must
      // not un-consume the receipt.
      if (this.onRead) { try { this.onRead(readId, readFrom); } catch (e) {} }
      return true; // consumed; never ACK a read receipt
    }
    if (!ackId) return false;
    if (this.onAck) { try { this.onAck(ackId); } catch (e) {} }
    if (this.waiters.has(ackId)) {
      const resolvers = this.waiters.get(ackId);
      this.waiters.delete(ackId);
      for (const resolve of resolvers) resolve(true);
    }
    else {
      // Bounded: forged valid-UUID ACKs must not grow this without
      // limit; evict oldest (insertion order) past 1024.
      if (!this.early.has(ackId)) {
        while (this.early.size >= 1024)
          this.early.delete(this.early.values().next().value);
        this.early.add(ackId);
      }
    }
    return true;
  }
  waitAck(id, ms) {
    if (typeof id !== 'string' || !id) return Promise.resolve(false);
    if (this.early.has(id)) { this.early.delete(id); return Promise.resolve(true); }
    // Only a finite positive ms is honoured (clamped to the timer
    // ceiling); anything else gets the 6s default instead of a
    // 1ms false timeout or an overflowing timer (批G7).
    const waitMs = (Number.isFinite(ms) && ms > 0)
      ? Math.min(ms, 2147483647) : 6000;
    return new Promise((res) => {
      const resolve = (v) => { clearTimeout(t); res(v); };
      const t = setTimeout(() => {
        // Timeout removes only this waiter; other waiters on the
        // same id keep waiting (批G7 multi-resolver).
        const resolvers = this.waiters.get(id);
        if (resolvers) {
          resolvers.delete(resolve);
          if (!resolvers.size) this.waiters.delete(id);
        }
        res(false);
      }, waitMs);
      if (!this.waiters.has(id)) this.waiters.set(id, new Set());
      this.waiters.get(id).add(resolve);
    });
  }
}

// Milliseconds until the head item is due for another flush round:
// 0 when due now, null when the queue is empty.
function nextFlushDelayMs(queue, now = Date.now()) {
  // Direct-call guards (批G14): a malformed queue reads as empty, a
  // non-finite clock falls back to the real one, and an unparseable
  // nextRetryAt means due now — never NaN into a poll timer.
  if (!queue || typeof queue.peek !== 'function') return null;
  const head = queue.peek();
  if (!head) return null;
  if (!head.nextRetryAt) return 0;
  const due = Date.parse(head.nextRetryAt);
  if (!Number.isFinite(due)) return 0;
  const at = Number.isFinite(now) ? now : Date.now();
  return Math.max(0, due - at);
}

// Flush due items FIFO, one sendWithRetry round each. Stops at the
// first non-dead-lettered failure (head-of-line: the peer/broker is
// presumably still down, and later items must not overtake), at an
// item whose backoff has not expired (unless force), when the time
// budget is spent, or when shouldStop() says the caller is exiting.
// publish(obj)/waitAck(id,ms) are injected so this is testable without
// a broker. retriesForItem(item) picks the wire retries for a round
// (send.js gives a brand-new message the full retry count; queued
// items get one attempt per round and rely on scheduled re-flush).
async function flushQueue(queue, opts) {
  // Direct-call guards (批G14): malformed queue/opts/callbacks fail
  // closed — nothing is published, dropped, or failure-counted for a
  // caller bug; the queue is returned untouched.
  const empty = { sent: [], dropped: [], failed: null, deferred: null, remaining: 0 };
  if (!queue || typeof queue.peek !== 'function' ||
      !Number.isFinite(queue.size)) return empty;
  const o = (opts && typeof opts === 'object' && !Array.isArray(opts)) ? opts : {};
  const { publish, waitAck, backoffMs, force = false } = o;
  const retriesForItem = o.retriesForItem === undefined ? () => 0 : o.retriesForItem;
  if (typeof publish !== 'function' || typeof waitAck !== 'function' ||
      typeof retriesForItem !== 'function')
    return { ...empty, remaining: queue.size };
  const shouldStop = typeof o.shouldStop === 'function' ? o.shouldStop : () => false;
  const nowFn = typeof o.now === 'function' ? o.now : null;
  const now = () => {
    const v = nowFn ? nowFn() : Date.now();
    return Number.isFinite(v) ? v : Date.now();
  };
  const ms = (v, dflt) => (Number.isFinite(v) && v > 0)
    ? Math.min(v, 2147483647) : dflt;
  const timeoutMs = ms(o.timeoutMs, 6000);
  const budgetMs = ms(o.budgetMs, 30000);
  const result = { sent: [], dropped: [], failed: null, deferred: null, remaining: queue.size };
  const deadline = now() + budgetMs;
  while (queue.size > 0) {
    if (shouldStop()) break;
    if (result.sent.length + result.dropped.length > 0 && now() >= deadline) break;
    const head = queue.peek();
    if (!head) break;
    if (!isQueuedMessage(head.payload)) {
      // Poison item (corrupt/foreign queue content): dead-letter it so
      // it cannot block the FIFO forever, then keep flushing.
      queue.drop(head.id);
      result.dropped.push(head.id);
      continue;
    }
    if (!force && head.nextRetryAt && Date.parse(head.nextRetryAt) > now()) {
      result.deferred = head.id;
      break;
    }
    const r = await sendWithRetry({
      id: head.id, from: head.payload.from, text: head.payload.text,
      publish, waitAck, timeoutMs, backoffMs,
      retries: retriesForItem(head),
    });
    if (r.acked) {
      queue.ack(head.id);
      result.sent.push(head.id);
      continue;
    }
    const rec = queue.recordFailure(head.id);
    if (!rec) continue; // another process acked/removed it meanwhile
    if (rec.dropped) { result.dropped.push(head.id); continue; }
    result.failed = head.id;
    break;
  }
  result.remaining = queue.size;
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
        require('./broker').brokerErrLabel(e) + ')')); else res();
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
    const msg = require('./broker').brokerErrLabel(e);
    if (msg === last) return false;
    last = msg;
    log(prefix + msg);
    return true;
  };
  report.reset = () => { last = null; };
  return report;
}

module.exports = {
  AckTracker, flushQueue, enqueueMessage, isQueuedMessage, makePublish,
  openQueue, queueEnabled, queueFileFromEnv, nextFlushDelayMs,
  makeSameErrorLogger, queuePollMsFromEnv,
  DEFAULT_MAX_RETRIES,
};
