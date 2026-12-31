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
// G36: judgment surface never throws on hostile getters. Each
// field is read exactly once into a snapshot; a throwing getter
// reads as not-provided for window opts, and fail-closed
// (rejection string / false) for peer/peers/envelope fields.
const safeRead = (o, k) => {
  try { return { ok: true, value: o[k] }; }
  catch { return { ok: false, value: undefined }; }
};
function normWindowOpts(opts) {
  const o = opts && typeof opts === 'object' ? opts : {};
  const nowR = safeRead(o, 'now');
  const maxR = safeRead(o, 'maxAgeMs');
  const skewR = safeRead(o, 'futureSkewMs');
  const nowV = nowR.ok ? nowR.value : undefined;
  const maxV = maxR.ok ? maxR.value : undefined;
  const skewV = skewR.ok ? skewR.value : undefined;
  return { o,
    now: Number.isFinite(nowV) ? nowV : Date.now(),
    maxAgeMs: maxV === undefined ? DEFAULT_MAX_AGE_MS
      : maxV === 0 ? 0
      : Number.isFinite(maxV) && maxV > 0
        ? maxV : DEFAULT_MAX_AGE_MS,
    futureSkewMs: Number.isFinite(skewV) && skewV >= 0
      ? skewV : DEFAULT_FUTURE_SKEW_MS };
}

function validateEnvelope(d, opts = {}) {
  const { o, now, maxAgeMs, futureSkewMs } = normWindowOpts(opts);
  const peerR = safeRead(o, 'peer');
  const peersR = safeRead(o, 'peers');
  const anySenderR = safeRead(o, 'anySender');
  if (!peerR.ok || !peersR.ok || !anySenderR.ok)
    return '信封 peers 列表不合法';
  const peer = peerR.value, peers = peersR.value;
  if (!d || typeof d !== 'object' || Array.isArray(d)) return '信封不是 JSON 对象';
  const fromR = safeRead(d, 'from');
  if (!fromR.ok || typeof fromR.value !== 'string' || !fromR.value)
    return '信封缺少 from';
  const from = fromR.value;
  // Sender gate fails closed: the caller must supply a non-empty
  // approved list (peers), a single expected peer, or explicitly
  // opt out with anySender:true when a downstream check decides
  // (groupwire approved/bootstrap, groupControl). A missing or
  // empty approved list (peers undefined/null/[] with no peer and
  // no opt-out) rejects every sender instead of opening the gate
  // to anyone; a present-but-invalid peers/peer likewise fails
  // closed. G36: length/includes/element reads that throw (Proxy
  // array) also fail closed, never leak into unrestricted.
  if (peers !== undefined) {
    if (!Array.isArray(peers)) return '信封 peers 列表不合法';
    let len, included;
    try { len = peers.length; included = len ? peers.includes(from) : false; }
    catch { return '信封 peers 列表不合法'; }
    if (!len) return '信封 peers 列表不合法';
    if (!included) return '信封 from 不在预期对方列表';
  }
  if (peer !== undefined) {
    if (typeof peer !== 'string' || !peer)
      return '信封 peers 列表不合法';
    if (from !== peer) return '信封 from 不是预期对方';
  }
  if (peers === undefined && peer === undefined &&
      anySenderR.value !== true)
    return '信封 peers 列表不合法';
  const idR = safeRead(d, 'id');
  if (!idR.ok || typeof idR.value !== 'string' || !UUID_RE.test(idR.value))
    return '信封 id 不是 UUID';
  const textR = safeRead(d, 'text');
  if (!textR.ok || typeof textR.value !== 'string' || !textR.value)
    return '信封缺少 text';
  // G52: text past 1MiB (bytes) is rejected before any further
  // judging; fixed wording, content never echoed.
  if (Buffer.byteLength(textR.value, 'utf8') > 1024 * 1024)
    return '信封 text 超过大小上限';
  const attemptR = safeRead(d, 'attempt');
  if (!attemptR.ok) return '信封 attempt 不合法';
  if (attemptR.value !== undefined &&
      (!Number.isInteger(attemptR.value) || attemptR.value < 0 ||
       attemptR.value > 10))
    return '信封 attempt 不合法';
  const tsR = safeRead(d, 'ts');
  if (!tsR.ok || typeof tsR.value !== 'string')
    return '信封 ts 不是合法时间';
  const ts = Date.parse(tsR.value);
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
  if (typeof ts !== 'string') return false; // G36: Symbol/toString
  const t = Date.parse(ts);
  if (!Number.isFinite(t)) return false;
  if (t - now > futureSkewMs) return false;
  if (maxAgeMs > 0 && now - t > maxAgeMs) return false;
  return true;
}
// S3: inner binding required by default -- unbound legacy payloads
// can be replayed forever under a fresh envelope id. Downgrade only
// via explicit MB_REQUIRE_INNER_BINDING=0 (doctor warns).
function requireBindingFromEnv(env = process.env) {
  return envBool(env, 'MB_REQUIRE_INNER_BINDING', true);
}
function maxAgeFromEnv(env = process.env) {
  return envInt(env, 'MB_MAX_AGE_MS', DEFAULT_MAX_AGE_MS, { max: Infinity });
}

module.exports = { UUID_RE, validateEnvelope, maxAgeFromEnv, innerMaxAgeFromEnv,
  ackTsFresh, requireBindingFromEnv, DEFAULT_MAX_AGE_MS, DEFAULT_INNER_MAX_AGE_MS };
