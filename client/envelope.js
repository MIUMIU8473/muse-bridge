// muse-bridge v1 outer-envelope validation (PROTOCOL.md §2, §10).
// The outer envelope is NOT signed, so these checks are sanity/replay
// filters only; authenticity comes from the signed inner payload
// (crypto.js decryptText with expectFrom/expectTo). A message that
// fails here is dropped without ACK and does not consume its id.
const { envInt, envBool } = require('./env-int');
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
// Default replay window: retries regenerate ts, so a live message is
// never legitimately older than this. 0 disables the age check (e.g.
// board/offline delivery). Override with MB_MAX_AGE_MS.
const DEFAULT_MAX_AGE_MS = 10 * 60 * 1000;
const DEFAULT_FUTURE_SKEW_MS = 2 * 60 * 1000;

// Direct-call window guards (batch G12): a NaN now/maxAgeMs/
// futureSkewMs would make every comparison false and let stale
// or future envelopes/ACKs through. opts non-object -> {}; now
// non-finite -> Date.now(); maxAgeMs undefined -> default, 0
// disables (kept), finite positive passes through, anything
// else (NaN/Infinity/negative/non-numeric) -> default: illegal
// is NOT disable. futureSkewMs finite >=0 passes, else default.
function normWindowOpts(opts) {
  const o = opts && typeof opts === 'object' ? opts : {};
  return { o,
    now: Number.isFinite(o.now) ? o.now : Date.now(),
    maxAgeMs: o.maxAgeMs === undefined ? DEFAULT_MAX_AGE_MS
      : o.maxAgeMs === 0 ? 0
      : Number.isFinite(o.maxAgeMs) && o.maxAgeMs > 0
        ? o.maxAgeMs : DEFAULT_MAX_AGE_MS,
    futureSkewMs: Number.isFinite(o.futureSkewMs) && o.futureSkewMs >= 0
      ? o.futureSkewMs : DEFAULT_FUTURE_SKEW_MS };
}

function validateEnvelope(d, opts = {}) {
  const { o, now, maxAgeMs, futureSkewMs } = normWindowOpts(opts);
  const { peer, peers } = o;
  if (!d || typeof d !== 'object' || Array.isArray(d)) return '信封不是 JSON 对象';
  if (typeof d.from !== 'string' || !d.from) return '信封缺少 from';
  // peers undefined/[] = unrestricted; a non-array truthy peers
  // (e.g. 'alice') fails closed instead of silently unrestricted.
  if (peers && !Array.isArray(peers)) return '信封 peers 列表不合法';
  if (Array.isArray(peers) && peers.length && !peers.includes(d.from))
    return '信封 from 不在预期对方列表';
  if (peer && d.from !== peer) return '信封 from 不是预期对方';
  if (typeof d.id !== 'string' || !UUID_RE.test(d.id)) return '信封 id 不是 UUID';
  if (typeof d.text !== 'string' || !d.text) return '信封缺少 text';
  if (d.attempt !== undefined &&
      (!Number.isInteger(d.attempt) || d.attempt < 0 || d.attempt > 10))
    return '信封 attempt 不合法';
  const ts = Date.parse(d.ts);
  if (!Number.isFinite(ts)) return '信封 ts 不是合法时间';
  if (ts - now > futureSkewMs) return '信封 ts 在未来（时钟偏差过大或重放）';
  if (maxAgeMs > 0 && now - ts > maxAgeMs) return '信封 ts 超出重放时间窗';
  return null; // valid
}

// Inner signed binding ts (crypto.js mid/mts): the offline queue may
// legitimately hold a message for days, so this window is far wider
// than the envelope replay window; dedup persistence covers replays
// inside it. MB_INNER_MAX_AGE_MS, 0 disables.
const DEFAULT_INNER_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000;
function innerMaxAgeFromEnv(env = process.env) {
  return envInt(env, 'MB_INNER_MAX_AGE_MS', DEFAULT_INNER_MAX_AGE_MS, { max: Infinity });
}
// ACK inner ts freshness: an ACK is generated on receipt and never
// queued, so it must be recent (same window as the envelope).
// Missing/invalid/stale/future ts -> not a countable ACK.
function ackTsFresh(ts, opts = {}) {
  const { now, maxAgeMs, futureSkewMs } = normWindowOpts(opts);
  const t = Date.parse(ts);
  if (!Number.isFinite(t)) return false;
  if (t - now > futureSkewMs) return false;
  if (maxAgeMs > 0 && now - t > maxAgeMs) return false;
  return true;
}
function requireBindingFromEnv(env = process.env) {
  return envBool(env, 'MB_REQUIRE_INNER_BINDING', false);
}
function maxAgeFromEnv(env = process.env) {
  return envInt(env, 'MB_MAX_AGE_MS', DEFAULT_MAX_AGE_MS, { max: Infinity });
}

module.exports = { UUID_RE, validateEnvelope, maxAgeFromEnv, innerMaxAgeFromEnv,
  ackTsFresh, requireBindingFromEnv, DEFAULT_MAX_AGE_MS, DEFAULT_INNER_MAX_AGE_MS };
