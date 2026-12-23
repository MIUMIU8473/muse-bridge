'use strict';
// Proxy refresh after reconnect threshold (proxy recovery batch).
//
// Cold start (保活批): the daemon reads the proxy env file FIRST
// (MB_PROXY_ENV, default ~/.muse-bridge/proxy.env). If the file
// carries a proxy key (HTTPS_PROXY/https_proxy, empty value
// included) it is authoritative and wins over a static HTTPS_PROXY
// copied into the process env / unit EnvironmentFile -- proxy
// tokens rotate per session, so the static copy is exactly the
// stale one. An explicitly empty value clears the proxy (direct
// connect, no env fallback). Only a missing file or a file with
// no proxy key falls back to the env, and no proxy anywhere is
// source 'none'. Past the reconnect threshold the same authority
// rule applies to re-reads (a keyless file never clears an env
// fallback). Pure logic lives here so the decision surface is
// unit-testable with fake values only: parse the proxy env file (only the three
// proxy keys, nothing else is read into state), hash the effective
// proxy state (values themselves are never logged or returned in
// status), and decide whether a disconnect has lasted long enough
// to re-read the file and rebuild the client.
//
// Thresholds (三席定版): disconnected >= 60s OR >= 5 consecutive
// failed reconnect attempts, whichever comes first. Rebuilds are
// single-flight and capped at one per 5 minutes. A hash-identical
// re-read never rebuilds; the caller continues the normal
// reconnect ladder.
const crypto = require('crypto'), fs = require('fs');
const os = require('os'), path = require('path');

const PROXY_DISCONNECT_THRESHOLD_MS = 60000;
const PROXY_FAILED_ATTEMPTS_THRESHOLD = 5;
const PROXY_REBUILD_MIN_INTERVAL_MS = 5 * 60 * 1000;
const PROXY_STALE_THRESHOLD_MS = 30 * 60 * 1000;
const PROXY_ENV_MAX_BYTES = 1024 * 1024;
const PROXY_KEYS = ['HTTPS_PROXY', 'https_proxy', 'NODE_USE_ENV_PROXY'];

// Parse env-file text, keeping ONLY the three proxy keys. Supports
// `export KEY=value`, single/double quotes, blank lines and #/;
// comments; the last assignment wins (systemd EnvironmentFile and
// shell `source` agree on that). Any other key in the file (topic,
// keys, unrelated config) is dropped here and never reaches state,
// logs, or status.
function parseProxyEnv(text) {
  if (typeof text !== 'string')
    throw new TypeError('proxy env text must be a string');
  const out = {};
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#') || line.startsWith(';')) continue;
    const m = /^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$/.exec(line);
    if (!m || !PROXY_KEYS.includes(m[1])) continue;
    let value = m[2].trim();
    if (value.length >= 2 &&
        ((value.startsWith('"') && value.endsWith('"')) ||
         (value.startsWith("'") && value.endsWith("'")))) {
      const quote = value[0];
      value = value.slice(1, -1);
      if (quote === '"') value = value.replace(/\\(["\\])/g, '$1');
    }
    out[m[1]] = value;
  }
  return out;
}

// Normalize an env-like object (process.env or parseProxyEnv output)
// to the effective proxy state. HTTPS_PROXY wins over https_proxy
// (doctor's existing口径); empty/non-string reads as absent, so an
// explicitly cleared proxy is a real state change (direct connect),
// not a parse failure. Hostile getters read as absent.
function proxyStateFromEnv(env) {
  const read = (key) => {
    try {
      const v = env && typeof env === 'object' ? env[key] : undefined;
      return typeof v === 'string' && v.trim() ? v.trim() : null;
    } catch (e) { return null; }
  };
  return {
    proxy: read('HTTPS_PROXY') || read('https_proxy'),
    nodeUseEnvProxy: read('NODE_USE_ENV_PROXY'),
  };
}

// Change-detection hash over the normalized state. Only this hash
// (never the proxy value) is logged, put in status, or compared by
// doctor.
function proxyHash(state) {
  const s = state && typeof state === 'object' ? state : {};
  const proxy = typeof s.proxy === 'string' && s.proxy ? s.proxy : null;
  const node = typeof s.nodeUseEnvProxy === 'string' && s.nodeUseEnvProxy
    ? s.nodeUseEnvProxy : null;
  return crypto.createHash('sha256')
    .update(JSON.stringify([proxy, node])).digest('hex');
}

function proxyEnvPath(env = process.env, home = os.homedir()) {
  let override;
  try { override = env && typeof env === 'object'
    ? env.MB_PROXY_ENV : undefined; } catch (e) { override = undefined; }
  if (typeof override === 'string' && override.trim())
    return override.trim();
  const base = typeof home === 'string' && home ? home : os.homedir();
  return path.join(base, '.muse-bridge', 'proxy.env');
}

// Atomic read: open once, fstat the same inode, read the whole
// file in one call, then parse. A concurrent atomic-rename refresh
// (deployment guardian hook) therefore yields either the whole old
// file or the whole new one, never a torn mix. Throws on missing/
// unreadable/oversized file; the caller logs a label only.
function readProxyEnvFile(filePath, fsImpl = fs) {
  const fd = fsImpl.openSync(filePath, 'r');
  try {
    const st = fsImpl.fstatSync(fd);
    if (st.size > PROXY_ENV_MAX_BYTES) {
      const e = new Error('proxy env file too large');
      e.code = 'MB_PROXY_TOO_LARGE';
      throw e;
    }
    const text = fsImpl.readFileSync(fd, 'utf8');
    const parsed = parseProxyEnv(text);
    const state = proxyStateFromEnv(parsed);
    return { parsed, state, hash: proxyHash(state),
      mtimeMs: Number.isFinite(st.mtimeMs) ? Math.round(st.mtimeMs) : null };
  } finally {
    try { fsImpl.closeSync(fd); } catch (e) { /* already closed */ }
  }
}

// A proxy key present in the parsed file -- even with an empty
// value -- makes the file authoritative. NODE_USE_ENV_PROXY alone
// is not a proxy key: a file carrying only it (or unrelated keys)
// counts as "no proxy key" and the env fallback applies whole.
function hasProxyKey(parsed) {
  return !!parsed && typeof parsed === 'object' &&
    (Object.prototype.hasOwnProperty.call(parsed, 'HTTPS_PROXY') ||
     Object.prototype.hasOwnProperty.call(parsed, 'https_proxy'));
}

// Cold-start resolution: proxy.env first, env only as fallback.
// Returns { state, source: 'proxy.env'|'env'|'none', hash,
// mtimeMs, fileHasProxyKey, readErrorCode }. readErrorCode is set
// only for a non-ENOENT read failure (unreadable/oversized file):
// resolution still falls back to env so a broken proxy.env cannot
// stop the daemon booting, and the caller logs the code only.
// Values are in state for client construction; source/hash are
// the only parts that may be logged or put in health/status.
function resolveColdStartProxy(env = process.env, opts = {}) {
  const o = opts && typeof opts === 'object' ? opts : {};
  const filePath = typeof o.filePath === 'string' && o.filePath
    ? o.filePath : proxyEnvPath(env, o.home);
  let file = null, readErrorCode = null;
  try { file = readProxyEnvFile(filePath, o.fsImpl || fs); }
  catch (e) {
    if (!e || e.code !== 'ENOENT')
      readErrorCode = e && typeof e.code === 'string' ? e.code
        : 'UNKNOWN';
  }
  if (file && hasProxyKey(file.parsed)) {
    return { state: file.state, source: 'proxy.env',
      hash: file.hash, mtimeMs: file.mtimeMs,
      fileHasProxyKey: true, readErrorCode: null };
  }
  const state = proxyStateFromEnv(env);
  return { state, source: state.proxy ? 'env' : 'none',
    hash: proxyHash(state),
    mtimeMs: file ? file.mtimeMs : null,
    fileHasProxyKey: false, readErrorCode };
}

// Startup log line: source + hash prefix only, never the value.
// The full hash already rides health/status for doctor's compare;
// the log keeps a 12-hex prefix so a low-entropy proxy value is
// not offline-guessable from a copied log.
function proxySourceLogLine(resolved) {
  const r = resolved && typeof resolved === 'object' ? resolved : {};
  const source = ['proxy.env', 'env', 'none'].includes(r.source)
    ? r.source : 'none';
  const hash = typeof r.hash === 'string' && /^[0-9a-f]{64}$/.test(r.hash)
    ? r.hash.slice(0, 12) : 'unknown';
  // Direct connect is never silent: no proxy anywhere (none) and
  // an explicitly cleared proxy (proxy.env empty value) both say
  // so in the startup line. Per the aligned定版 (桃桃修正对齐)
  // 'none' is a loud log line, not a startup error: direct-connect
  // deployments are legitimate.
  const present = !!(r.state && typeof r.state === 'object' &&
    typeof r.state.proxy === 'string' && r.state.proxy);
  const note = source === 'none' ? '（无代理，直连 broker）'
    : source === 'proxy.env' && !present
      ? '（proxy.env 空值清代理，直连 broker）' : '';
  return '代理来源 proxySource=' + source + ' proxyHash=' + hash + note;
}

// Fold the effective state back into an env object (daemon process
// env after cold start / rebuild) so no stale static copy shadows
// it in-process. https_proxy folds into HTTPS_PROXY; an empty
// state deletes both proxy keys (explicit clear stays cleared).
function applyProxyStateToEnv(env, state) {
  if (!env || typeof env !== 'object') return;
  const s = state && typeof state === 'object' ? state : {};
  if (typeof s.proxy === 'string' && s.proxy)
    env.HTTPS_PROXY = s.proxy;
  else delete env.HTTPS_PROXY;
  delete env.https_proxy;
  if (typeof s.nodeUseEnvProxy === 'string' && s.nodeUseEnvProxy)
    env.NODE_USE_ENV_PROXY = s.nodeUseEnvProxy;
  else delete env.NODE_USE_ENV_PROXY;
}

// Stat-only mtime for callers that do not read content.
function statProxyEnvMtimeMs(filePath, fsImpl = fs) {
  try {
    const st = fsImpl.statSync(filePath);
    return Number.isFinite(st.mtimeMs) ? Math.round(st.mtimeMs) : null;
  } catch (e) { return null; }
}

// Single-flight + frequency-capped rebuild gate. All decisions are
// synchronous, so decide-and-acquire cannot race the reconnect
// ladder in the same event loop.
class ProxyRefreshGate {
  constructor(opts = {}) {
    const o = opts && typeof opts === 'object' ? opts : {};
    const pos = (v, d) => Number.isFinite(v) && v > 0 ? v : d;
    this.disconnectThresholdMs = pos(o.disconnectThresholdMs,
      PROXY_DISCONNECT_THRESHOLD_MS);
    this.failedAttemptsThreshold = Number.isInteger(
      o.failedAttemptsThreshold) && o.failedAttemptsThreshold >= 1
      ? o.failedAttemptsThreshold : PROXY_FAILED_ATTEMPTS_THRESHOLD;
    this.rebuildMinIntervalMs = pos(o.rebuildMinIntervalMs,
      PROXY_REBUILD_MIN_INTERVAL_MS);
    this.inFlight = false;
    this.lastRebuildAtMs = null;
  }
  thresholdReached(input = {}) {
    const { disconnectedSinceMs, nowMs, failedAttempts } = input;
    if (!Number.isFinite(disconnectedSinceMs) ||
        !Number.isFinite(nowMs)) return false;
    if (nowMs - disconnectedSinceMs >= this.disconnectThresholdMs)
      return true;
    return Number.isInteger(failedAttempts) &&
      failedAttempts >= this.failedAttemptsThreshold;
  }
  // Returns one of: 'rebuild' (lock acquired; caller must release),
  // 'unchanged', 'below-threshold', 'connected', 'in-flight',
  // 'rate-limited'. Only 'rebuild' mutates the gate.
  tryAcquire(input = {}) {
    const { disconnectedSinceMs, nowMs, failedAttempts,
      currentHash, candidateHash } = input;
    if (!Number.isFinite(disconnectedSinceMs)) return 'connected';
    if (!this.thresholdReached({ disconnectedSinceMs, nowMs,
        failedAttempts }))
      return 'below-threshold';
    if (typeof candidateHash !== 'string' || !candidateHash ||
        candidateHash === currentHash)
      return 'unchanged';
    if (this.inFlight) return 'in-flight';
    if (this.lastRebuildAtMs !== null && Number.isFinite(nowMs) &&
        nowMs - this.lastRebuildAtMs < this.rebuildMinIntervalMs)
      return 'rate-limited';
    this.inFlight = true;
    return 'rebuild';
  }
  // success=true stamps the frequency-cap clock; a failed rebuild
  // (e.g. unusable new proxy value) does not burn the 5-minute
  // budget, so a corrected file can be picked up on the next
  // ladder attempt.
  release(success, nowMs) {
    this.inFlight = false;
    if (success && Number.isFinite(nowMs)) this.lastRebuildAtMs = nowMs;
  }
}

// Doctor three-way classification for a daemon that is down or
// disconnected: unit missing / proxy stale / broker unreachable.
// A running-but-disconnected daemon with a stale proxy is
// proxy-stale even if its unit is also missing (the unit affects
// restart, not the live connection); unit-missing is still warned
// separately by doctor.
function classifyDisconnect(input = {}) {
  const { daemonRunning, brokerConnected, unitMissing, unitUnknown,
    proxyStale } = input && typeof input === 'object' ? input : {};
  // unitUnknown: systemd guardian claimed but MB_UNIT_FILE unset, so
  // doctor cannot tell whether the unit survived host replacement.
  // That is its own verdict, never silently broker-unreachable.
  if (!daemonRunning)
    return unitMissing ? 'unit-missing'
      : unitUnknown ? 'unit-unknown' : null;
  if (brokerConnected) return null;
  if (proxyStale) return 'proxy-stale';
  return 'broker-unreachable';
}

// proxy-stale observability (spec 2026-12-22, docs PR #403): a
// disconnected daemon whose reconnects keep failing while
// proxy.env has not been refreshed for >30min reports
// degradedReason=proxy-stale, so a checker can tell "wake an
// agent to refresh the proxy" from a broker outage. Pure: the
// caller stats the file fresh per snapshot (the cached meta
// mtime only moves on rebuild, so a refresh during the outage
// must clear the reason without a rebuild). A missing file
// (mtime null) is never stale; connected or not-yet-retrying
// is never stale. ageMs is null when there is no file.
function proxyStaleDegraded(input = {}) {
  const { brokerConnected, reconnectAttempts, proxyEnvMtimeMs,
    nowMs } = input && typeof input === 'object' ? input : {};
  const thresholdMs = Number.isFinite(input && input.thresholdMs) &&
    input.thresholdMs > 0 ? input.thresholdMs
    : PROXY_STALE_THRESHOLD_MS;
  if (!Number.isFinite(proxyEnvMtimeMs) || !Number.isFinite(nowMs))
    return { stale: false, ageMs: null };
  const ageMs = Math.max(0, Math.round(nowMs - proxyEnvMtimeMs));
  const stale = !brokerConnected &&
    Number.isInteger(reconnectAttempts) && reconnectAttempts >= 1 &&
    ageMs > thresholdMs;
  return { stale, ageMs };
}

// Restart readiness (doctor advisory, warn-only, never blocks a
// restart): will a daemon restart pick up a proxy that still
// works? Hash mismatch is strong: the daemon runs an older proxy
// than proxy.env now carries, so a restart switches value and may
// disconnect until the next refresh. Age alone is weak: the
// guardian should refresh proxy.env every ~3min, so age >10min
// means the refresh loop stopped, but the proxy itself may still
// be valid. Direct-connect seats (source none, no file key) have
// no such risk and get no verdict. A missing/keyless file under a
// proxy.env daemon is strong: the next cold start falls back.
const RESTART_PROXY_AGE_WARN_MS = 10 * 60 * 1000;
function restartReadiness(input = {}) {
  const i = input && typeof input === 'object' ? input : {};
  const ageMs = Number.isFinite(i.fileMtimeMs) &&
    Number.isFinite(i.nowMs)
    ? Math.max(0, Math.round(i.nowMs - i.fileMtimeMs)) : null;
  if (i.daemonSource === 'none' && !i.fileHasKey)
    return { level: 'none', ageMs };
  if (i.fileHasKey && typeof i.daemonProxyHash === 'string' &&
      typeof i.fileHash === 'string' &&
      i.fileHash !== i.daemonProxyHash)
    return { level: 'strong', reason: 'hash-mismatch', ageMs };
  if (i.daemonSource === 'proxy.env' && !i.fileHasKey)
    return { level: 'strong', reason: 'file-missing', ageMs };
  if (i.fileHasKey && ageMs !== null &&
      ageMs > RESTART_PROXY_AGE_WARN_MS) {
    // Session-bound seats have no 3min refresh loop by design:
    // age = time since last hook refresh, hash matches, so a
    // restart does not switch proxy. Info, not a warn. Strong
    // verdicts above never split by seat.
    if (i.sessionBound === true)
      return { level: 'info', reason: 'age-session-bound', ageMs };
    return { level: 'weak', reason: 'age', ageMs };
  }
  return { level: 'ok', ageMs };
}

module.exports = {
  PROXY_DISCONNECT_THRESHOLD_MS, PROXY_FAILED_ATTEMPTS_THRESHOLD,
  PROXY_REBUILD_MIN_INTERVAL_MS, PROXY_STALE_THRESHOLD_MS,
  PROXY_ENV_MAX_BYTES, PROXY_KEYS,
  parseProxyEnv, proxyStateFromEnv, proxyHash, proxyEnvPath,
  readProxyEnvFile, statProxyEnvMtimeMs, hasProxyKey,
  resolveColdStartProxy, proxySourceLogLine, applyProxyStateToEnv,
  ProxyRefreshGate, classifyDisconnect, proxyStaleDegraded,
  restartReadiness, RESTART_PROXY_AGE_WARN_MS,
};
