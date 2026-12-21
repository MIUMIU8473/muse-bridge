// S5 inbound rate limiting: per-sender + global token buckets,
// checked after the cheap length/shape prechecks and before any
// signature verification, decryption or fsync. An over-limit
// envelope is dropped silently: no ACK, no inbox write, no dedup
// or audit record -- the sender's queue retry is the recovery
// path, and buckets refill fast enough that a legitimate burst
// (offline-queue flush, ACK/read/control fan-in) is not killed:
// defaults allow a 60-envelope burst per sender refilling at
// 2/s, and 240 globally refilling at 10/s. Presence gets its
// own small bucket per member (heartbeat is >=1 s by config
// clamp, default 45 s) so a presence flood cannot starve or
// impersonate message traffic, and presence payloads are
// length-checked by the caller before toString().
//
// The per-sender key is the unauthenticated envelope `from`
// (verification is exactly what this gate precedes), so callers
// only key approved peer names per-sender; anything else draws
// from the global bucket alone and cannot mint unbounded bucket
// entries. The sender map is bounded regardless.
const { envInt } = require('./env-int');

const MAX_PRESENCE_BYTES = 16 * 1024;
const MAX_SENDER_BUCKETS = 256;

const DEFAULTS = Object.freeze({
  perSenderBurst: 60,
  perSenderPerSec: 2,
  globalBurst: 240,
  globalPerSec: 10,
  presenceBurst: 12,
  presencePerSec: 2,
});

// Direct-construction guards: a non-positive or non-finite
// capacity/refill would silently disable or wedge the limiter,
// so each field falls back to its default on its own.
function guard(value, dflt) {
  return typeof value === 'number' && Number.isFinite(value) &&
    value > 0 ? value : dflt;
}

class Bucket {
  constructor(capacity, refillPerSec, now) {
    this.capacity = capacity;
    this.refillPerSec = refillPerSec;
    this.tokens = capacity;
    this.updatedAt = now;
  }
  take(now) {
    const elapsed = Math.max(0, now - this.updatedAt);
    this.tokens = Math.min(this.capacity,
      this.tokens + elapsed * this.refillPerSec / 1000);
    this.updatedAt = now;
    if (this.tokens < 1) return false;
    this.tokens -= 1;
    return true;
  }
  // Would take() succeed, without consuming? Refill is applied
  // so a later take() sees the same state.
  peek(now) {
    const elapsed = Math.max(0, now - this.updatedAt);
    this.tokens = Math.min(this.capacity,
      this.tokens + elapsed * this.refillPerSec / 1000);
    this.updatedAt = now;
    return this.tokens >= 1;
  }
}

class InboundLimiter {
  constructor(opts = {}) {
    const o = opts && typeof opts === 'object' ? opts : {};
    this.perSenderBurst = guard(o.perSenderBurst, DEFAULTS.perSenderBurst);
    this.perSenderPerSec = guard(o.perSenderPerSec, DEFAULTS.perSenderPerSec);
    this.globalBurst = guard(o.globalBurst, DEFAULTS.globalBurst);
    this.globalPerSec = guard(o.globalPerSec, DEFAULTS.globalPerSec);
    this.presenceBurst = guard(o.presenceBurst, DEFAULTS.presenceBurst);
    this.presencePerSec = guard(o.presencePerSec, DEFAULTS.presencePerSec);
    this.global = new Bucket(this.globalBurst, this.globalPerSec, 0);
    this.senders = new Map();
    this.presence = new Map();
  }
  bucketFor(map, key, burst, perSec, now) {
    let b = map.get(key);
    if (!b) {
      if (map.size >= MAX_SENDER_BUCKETS)
        map.delete(map.keys().next().value);
      b = new Bucket(burst, perSec, now);
      map.set(key, b);
    }
    return b;
  }
  // sender: approved peer name, or null for unapproved/unknown
  // (global bucket only). Both buckets must allow; a refusal by
  // either consumes from neither, so one flooding sender cannot
  // drain the global bucket for everyone else.
  allow(sender, now = Date.now()) {
    const at = Number.isFinite(now) ? now : Date.now();
    const sb = typeof sender === 'string' && sender
      ? this.bucketFor(this.senders, sender,
          this.perSenderBurst, this.perSenderPerSec, at)
      : null;
    if (sb && !sb.peek(at)) return false;
    if (!this.global.peek(at)) return false;
    if (sb) sb.take(at);
    this.global.take(at);
    return true;
  }
  allowPresence(member, now = Date.now()) {
    const at = Number.isFinite(now) ? now : Date.now();
    if (typeof member !== 'string' || !member) return false;
    return this.bucketFor(this.presence, member,
      this.presenceBurst, this.presencePerSec, at).take(at);
  }
}

function configFromEnv(env = process.env) {
  return {
    perSenderBurst: envInt(env, 'MB_INBOUND_BURST',
      DEFAULTS.perSenderBurst, { min: 1 }),
    perSenderPerSec: envInt(env, 'MB_INBOUND_PER_SEC',
      DEFAULTS.perSenderPerSec, { min: 1 }),
    globalBurst: envInt(env, 'MB_INBOUND_GLOBAL_BURST',
      DEFAULTS.globalBurst, { min: 1 }),
    globalPerSec: envInt(env, 'MB_INBOUND_GLOBAL_PER_SEC',
      DEFAULTS.globalPerSec, { min: 1 }),
    presenceBurst: envInt(env, 'MB_PRESENCE_BURST',
      DEFAULTS.presenceBurst, { min: 1 }),
    presencePerSec: envInt(env, 'MB_PRESENCE_PER_SEC',
      DEFAULTS.presencePerSec, { min: 1 }),
  };
}

module.exports = { InboundLimiter, configFromEnv, DEFAULTS,
  MAX_PRESENCE_BYTES, MAX_SENDER_BUCKETS };
