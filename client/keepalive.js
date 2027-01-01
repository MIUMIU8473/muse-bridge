// Keep-online guardian (定版): dual independent backoff + health.
//
// Two failure domains, never conflated:
//  - Broker disconnect: the daemon process stays alive and reconnects
//    itself with 1/2/5/10/20/30 s backoff (cap 30 s) ±20% jitter.
//    A long broker outage is NOT a crash loop and never increments
//    the supervisor restart counter.
//  - Daemon process exit: the supervisor restarts it with
//    1/2/4/8/16 s backoff (cap 60 s); after 5 consecutive restarts
//    it enters degraded slow-retry 60→120→300 s (cap 300 s) and
//    keeps retrying forever — it never permanently gives up.
//    Degraded + reason is surfaced to the owner (presence/status).
// The consecutive counter resets only after brokerConnected AND
// subscribed have held continuously for stableMs (default 120 s):
// mere process uptime (e.g. alive but broker-down) does not reset.

const { envInt } = require('./env-int');
const { brokerErrLabel } = require('./err-label');
// G30: a hostile err getter must read as 'unknown', not throw
// into the disconnect handler (broker.js itself is a later batch).
function safeErrLabel(err) {
  try { return brokerErrLabel(err); } catch (e) { return 'unknown'; }
}
const BROKER_RECONNECT_STEPS_MS = [1000, 2000, 5000, 10000, 20000, 30000];
const DEGRADED_STEPS = [1, 2, 5]; // × degradedBackoffMs → 60/120/300 s

function supervisorConfigFromEnv(env = process.env) {
  // G30: a hostile env getter must not throw into startup; the
  // whole config falls back to defaults (envInt itself is the
  // shared layer, left for its own batch).
  try { return supervisorConfigFromEnvInner(env); }
  catch (e) { return supervisorConfigFromEnvInner({}); }
}
// G55: longest legitimate gap between recovery-attempt stamps.
// The broker/subscribe ladder caps at 30 units, +20% jitter; the
// margin covers the 8 s MQTT connect timeout inside the gap (an
// attempt stamps when its timer fires, the next stamp waits for
// that connect to fail plus the next ladder delay) and poll/clock
// slack. An attempt-stale bound below this kills a daemon riding
// a legal long outage, above all on a stretched reconnect unit.
function attemptStaleBoundMs(unitMs) {
  const unit = Number.isFinite(unitMs) && unitMs > 0
    ? Math.min(unitMs, 60000) : 1000;
  return Math.ceil(30 * unit * 1.2) + 10000;
}
function supervisorConfigFromEnvInner(env) {
  const int = (name, d, opts) => envInt(env, name, d, opts);
  // G55: every supervisor env field clamps to a bound that cannot
  // substantively disable keep-alive — a legal-but-absurd integer
  // pulls to the bound, an illegal literal falls back to the
  // default (envInt's fixed log line names the field only, the
  // raw value is never echoed). Explicit-zero semantics survive:
  // watchdogMs 0 disables, stableMs 0 clears at once, counts 0
  // degrade at once; backoff fields keep min 1 (0 falls back).
  const maxRestarts = int('MB_SUPERVISOR_MAX_RESTARTS', 5,
    { clampMax: 1000 });
  const brokerReconnectUnitMs = brokerConfigFromEnv(env).unitMs;
  return {
    // Legacy name kept: consecutive restarts before degraded (was
    // "before giving up"; the guardian never gives up permanently).
    maxRestarts,
    degradedThreshold: int('MB_SUPERVISOR_DEGRADED_THRESHOLD',
      maxRestarts, { clampMax: 1000 }),
    backoffMs: int('MB_SUPERVISOR_BACKOFF_MS', 1000,
      { min: 1, clampMin: 1, clampMax: 60000 }),
    maxBackoffMs: int('MB_SUPERVISOR_MAX_BACKOFF_MS', 60000,
      { min: 1, clampMin: 1, clampMax: 600000 }),
    degradedBackoffMs: int('MB_SUPERVISOR_DEGRADED_BACKOFF_MS', 60000,
      { min: 1, clampMin: 1, clampMax: 600000 }),
    degradedMaxBackoffMs: int('MB_SUPERVISOR_DEGRADED_MAX_BACKOFF_MS',
      300000, { min: 1, clampMin: 1, clampMax: 3600000 }),
    // Sustained brokerConnected+subscribed required to clear the
    // consecutive counter (定版 120 s).
    stableMs: int('MB_SUPERVISOR_STABLE_MS', 120000,
      { allowZero: true, clampMax: 3600000 }),
    healthPollMs: envInt(env, 'MB_SUPERVISOR_HEALTH_POLL_MS', 1000,
      { min: 1, clampMin: 50, clampMax: 10000 }),
    // Periodic state-file heartbeat: updatedAt must keep moving while
    // the supervisor lives (stable run AND backoff wait), so staleness
    // can be judged from updatedAt alone. 15s write, 45s stale = 3
    // cycles of slack against a missed write / clock jitter.
    // Clamped, not rejected: a legal integer outside 1000..60000 is
    // pulled to the bound; an illegal literal still falls back to
    // 15000 via envInt. An unclamped huge heartbeat
    // would mask supervisor staleness for as long as it claims.
    heartbeatMs: int('MB_SUPERVISOR_HEARTBEAT_MS', 15000,
      { min: 1, clampMin: 1000, clampMax: 60000 }),
    // Broker watchdog: restart a daemon that has been unhealthy
    // (not brokerConnected+subscribed) for watchdogMs AND whose
    // recovery attempts have stopped advancing for
    // watchdogAttemptStaleMs — the timer-frozen / alive-but-stuck
    // case. A real broker outage keeps attempts advancing, so it
    // never triggers a restart. 0 disables. G55: the stale bound
    // is max(explicit/default, ladder-derived bound for the unit
    // the daemon actually rides) — an explicit larger bound is
    // kept, a smaller one never undercuts the ladder.
    watchdogMs: int('MB_SUPERVISOR_WATCHDOG_MS', 90000,
      { allowZero: true, clampMax: 3600000 }),
    watchdogAttemptStaleMs: Math.max(
      int('MB_SUPERVISOR_WATCHDOG_ATTEMPT_STALE_MS', 60000,
        { allowZero: true, clampMax: 3600000 }),
      attemptStaleBoundMs(brokerReconnectUnitMs)),
    brokerReconnectUnitMs,
  };
}

// Delay before restart number n (1-based). Normal phase:
// backoff, 2x, 4x, 8x, 16x (cap maxBackoffMs). Once consecutive
// restarts reach the degraded threshold, slow-retry takes over:
// degradedBackoffMs × 1, ×2, ×5, then capped (60/120/300 s default).
function restartDelayMs(n, cfg) {
  // Direct-call guard (batch G28): malformed n/cfg fall back to
  // the supervisor defaults instead of NaN/throwing into the
  // restart loop; a well-formed cfg is used unchanged.
  if (!Number.isInteger(n) || n < 1) n = 1;
  const dflt = supervisorConfigFromEnv({});
  const c = cfg && typeof cfg === 'object' && !Array.isArray(cfg)
    ? cfg : {};
  const posInt = (v, d) => (Number.isInteger(v) && v >= 0 ? v : d);
  cfg = {
    degradedThreshold: posInt(c.degradedThreshold,
      dflt.degradedThreshold),
    degradedMaxBackoffMs: posInt(c.degradedMaxBackoffMs,
      dflt.degradedMaxBackoffMs),
    degradedBackoffMs: posInt(c.degradedBackoffMs,
      dflt.degradedBackoffMs),
    backoffMs: posInt(c.backoffMs, dflt.backoffMs),
    maxBackoffMs: posInt(c.maxBackoffMs, dflt.maxBackoffMs),
  };
  // G55: the result itself clamps to setTimeout's 32-bit range —
  // a direct cfg with absurd caps must not overflow the restart
  // timer to 1 ms (busy restart loop).
  const clampTimer = (ms) => Math.min(2147483647, ms);
  if (n > cfg.degradedThreshold) {
    const k = Math.min(n - cfg.degradedThreshold - 1, DEGRADED_STEPS.length - 1);
    return clampTimer(Math.min(cfg.degradedMaxBackoffMs,
      cfg.degradedBackoffMs * DEGRADED_STEPS[k]));
  }
  if (cfg.backoffMs === 0) return 0;
  return clampTimer(Math.min(cfg.maxBackoffMs,
    cfg.backoffMs * 2 ** (n - 1)));
}

// Judgment-surface guards (batch G30): malformed count/cfg read
// as not-degraded / the default threshold instead of throwing
// into the supervisor loop or coercing ('9' >= 5). A well-formed
// cfg (incl. threshold 0, env min 0) is used unchanged.
function degradedThresholdOf(cfg) {
  let v;
  try {
    v = cfg && typeof cfg === 'object' && !Array.isArray(cfg)
      ? cfg.degradedThreshold : undefined;
  } catch (e) { v = undefined; } // hostile getter: default, no throw
  return Number.isInteger(v) && v >= 0
    ? v : supervisorConfigFromEnv({}).degradedThreshold;
}

function isDegraded(consecutiveRestarts, cfg) {
  if (!Number.isInteger(consecutiveRestarts) ||
      consecutiveRestarts < 0) return false;
  return consecutiveRestarts >= degradedThresholdOf(cfg);
}

function degradedReasonFor(consecutiveRestarts, lastExit, cfg) {
  if (!isDegraded(consecutiveRestarts, cfg)) return null;
  // lastExit is state-file shaped; only a well-formed signal name
  // or integer code is spliced in — never 'code undefined' and
  // never an arbitrary object's string form (no echo).
  let exit = '';
  try {
    if (lastExit && typeof lastExit === 'object' &&
        !Array.isArray(lastExit)) {
      if (typeof lastExit.signal === 'string' &&
          /^[A-Z][A-Z0-9]*$/.test(lastExit.signal))
        exit = ' lastExit=' + lastExit.signal;
      else if (Number.isInteger(lastExit.code))
        exit = ' lastExit=code ' + lastExit.code;
    }
  } catch (e) { exit = ''; }
  return 'crash-loop: ' + consecutiveRestarts +
    ' consecutive restarts, slow-retrying (never gives up);' + exit;
}

// Broker reconnect delay for attempt n (1-based): 1/2/5/10/20/30 s
// cap, ±20% jitter. rng injectable for tests; unitMs scales the
// whole ladder (deployment/test tuning, default 1 s unit).
function brokerReconnectDelayMs(n, opts = {}) {
  // Direct-construction guards (批G3): daemon path passes a parsed
  // config, but a null/non-object opts, non-finite attempt/unitMs or
  // a broken rng must never yield a NaN/Infinity delay (setTimeout
  // would fire immediately or never). Illegal values fall back to
  // the defaults; unitMs is capped like brokerConfigFromEnv.
  if (!opts || typeof opts !== 'object') opts = {};
  // G30: hostile getters / a throwing rng fall back like any
  // other malformed opts instead of throwing into the reconnect
  // timer.
  const field = (name) => { try { return opts[name]; }
    catch (e) { return undefined; } };
  const unitRaw = field('unitMs');
  const rngFn = typeof field('rng') === 'function' ? field('rng') : null;
  const jitterOff = field('jitter') === false;
  const unitMs = Number.isFinite(unitRaw) && unitRaw > 0
    ? Math.min(unitRaw, 60000) : 1000;
  const attempt = Number.isFinite(n) ? Math.max(1, Math.floor(n)) : 1;
  const idx = Math.min(attempt, BROKER_RECONNECT_STEPS_MS.length) - 1;
  const base = (BROKER_RECONNECT_STEPS_MS[idx] / 1000) * unitMs;
  const rng = rngFn || Math.random;
  let r;
  try { r = jitterOff ? 0.5 : rng(); } catch (e) { r = 0.5; }
  if (!Number.isFinite(r)) r = 0.5; // broken rng: no jitter, not NaN
  r = Math.min(1, Math.max(0, r));
  const jitter = jitterOff ? 0 : (r * 0.4 - 0.2);
  return Math.round(base * (1 + jitter));
}

function brokerConfigFromEnv(env = process.env) {
  try {
    return { unitMs: envInt(env, 'MB_BROKER_RECONNECT_UNIT_MS', 1000,
      { min: 1, clampMin: 50, clampMax: 60000 }) };
  } catch (e) { return { unitMs: 1000 }; } // hostile env getter (G30)
}

// Split health, wall + monotonic clocks. brokerConnected and
// subscribed are separate facts (subscribed only after the SUBACK);
// lastAckAt / lastPresenceAt prove end-to-end life, not just TCP.
class HealthTracker {
  constructor(opts = {}) {
    // Direct-construction guards (批G3): null/non-object opts and
    // non-function clocks fall back to the defaults instead of
    // throwing on first use; endpoint must be a non-empty string.
    if (!opts || typeof opts !== 'object') opts = {};
    // G30: hostile opts getters read as absent fields.
    const field = (name) => { try { return opts[name]; }
      catch (e) { return undefined; } };
    // Wrap injected clocks too: a function returning NaN/non-finite
    // would make snapshot() throw (Invalid time value), so fall
    // back to the default clock for that call. Legal fake clocks
    // (tests) pass through unchanged. G30: a throwing clock, or a
    // finite time outside Date range, falls back the same way.
    const nowFn = typeof field('now') === 'function' ? field('now') : null;
    this.now = () => {
      let t;
      try { t = nowFn ? nowFn() : Date.now(); }
      catch (e) { t = NaN; }
      return Number.isFinite(t) && Math.abs(t) <= 8.64e15
        ? t : Date.now();
    };
    const monoFn = typeof field('mono') === 'function'
      ? field('mono') : null;
    this.mono = () => {
      let t;
      try { t = monoFn ? monoFn() : Math.round(performance.now()); }
      catch (e) { t = NaN; }
      return Number.isFinite(t) ? t : Math.round(performance.now());
    };
    this.endpoint = typeof field('endpoint') === 'string' &&
        field('endpoint')
      ? field('endpoint') : 'resident';
    const t = this.now();
    this.brokerConnected = false;
    this.subscribed = false;
    this.connectedSince = null;
    this.subscribedSince = null;
    this.disconnectedSince = t;
    this.reconnectAttempts = 0;
    this.lastAckAt = null;
    this.lastPresenceAt = null;
    this.lastError = null;
    this.lastDisconnectedSince = null;
    this.lastOutageMs = null;
    this.lastReconnectAttempts = 0;
    // Recovery-attempt timestamps for the supervisor watchdog:
    // proof the daemon's own reconnect/subscribe timers are firing.
    this.lastReconnectAttemptAt = null;
    this.lastSubscribeRetryAt = null;
    // Cumulative observability (2026-12-19 audit): seeded from the
    // supervisor state file so counts survive daemon restarts.
    // Startup time before the first subscribe is not an outage.
    this.disconnectCount = Number.isInteger(field('disconnectCount')) &&
      field('disconnectCount') >= 0 ? field('disconnectCount') : 0;
    this.totalOutageMs = Number.isInteger(field('totalOutageMs')) &&
      field('totalOutageMs') >= 0 ? field('totalOutageMs') : 0;
    this._outagePending = false;
  }
  onBrokerConnected() {
    if (this.brokerConnected) return;
    this.brokerConnected = true;
    this.connectedSince = this.now();
  }
  onSubscribed() {
    this.onBrokerConnected();
    if (this.subscribed) return;
    this.subscribed = true;
    this.subscribedSince = this.now();
    if (this.disconnectedSince !== null) {
      this.lastDisconnectedSince = this.disconnectedSince;
      this.lastOutageMs = this.subscribedSince - this.disconnectedSince;
      this.lastReconnectAttempts = this.reconnectAttempts;
      if (this._outagePending) {
        this.totalOutageMs += this.lastOutageMs;
        this._outagePending = false;
      }
    }
    this.disconnectedSince = null;
    this.reconnectAttempts = 0;
    this.lastError = null;
  }
  onDisconnected(err) {
    if (!this.brokerConnected && !this.subscribed &&
        this.disconnectedSince !== null) {
      if (err) this.lastError = safeErrLabel(err);
      return;
    }
    this.brokerConnected = false;
    this.subscribed = false;
    this.connectedSince = null;
    this.subscribedSince = null;
    this.disconnectedSince = this.now();
    this.disconnectCount++;
    this._outagePending = true;
    if (err) this.lastError = safeErrLabel(err);
  }
  onReconnectAttempt() {
    this.reconnectAttempts++;
    this.lastReconnectAttemptAt = this.now();
  }
  onSubscribeRetry() { this.lastSubscribeRetryAt = this.now(); }
  onAck() { this.lastAckAt = this.now(); }
  onPresencePublished() { this.lastPresenceAt = this.now(); }
  get healthy() { return this.brokerConnected && this.subscribed; }
  degradedReason() {
    if (!this.brokerConnected) return 'broker-disconnected';
    if (!this.subscribed) return 'not-subscribed';
    return null;
  }
  snapshot() {
    const iso = (t) => t === null ? null : new Date(t).toISOString();
    return {
      brokerConnected: this.brokerConnected,
      subscribed: this.subscribed,
      endpoint: this.endpoint,
      connectedSince: iso(this.connectedSince),
      subscribedSince: iso(this.subscribedSince),
      disconnectedSince: iso(this.disconnectedSince),
      reconnectAttempts: this.reconnectAttempts,
      lastAckAt: iso(this.lastAckAt),
      lastPresenceAt: iso(this.lastPresenceAt),
      degradedReason: this.degradedReason(),
      lastDisconnectedSince: iso(this.lastDisconnectedSince),
      lastOutageMs: this.lastOutageMs,
      lastReconnectAttempts: this.lastReconnectAttempts,
      disconnectCount: this.disconnectCount,
      totalOutageMs: this.totalOutageMs,
      lastReconnectAttemptAt: iso(this.lastReconnectAttemptAt),
      lastSubscribeRetryAt: iso(this.lastSubscribeRetryAt),
      lastError: this.lastError,
      updatedAt: new Date(this.now()).toISOString(),
      monotonicMs: this.mono(),
    };
  }
}

// Supervisor-side sustained-health gate: feed it health snapshots
// (or null when the daemon is unreachable); it reports true exactly
// once per healthy stretch, when brokerConnected+subscribed have
// held for stableMs on the monotonic clock.
class StableHealthGate {
  constructor(stableMs, mono) {
    // Direct-construction guards (批G3): stableMs non-number /
    // non-finite / negative falls back to the 120000 default (0 is
    // kept — explicit operator semantics, env min 0 allows it);
    // a negative would fire immediately and Infinity never.
    // mono non-function, or returning non-finite, falls back to
    // performance.now (NaN would make the gate never fire).
    this.stableMs = Number.isFinite(stableMs) && stableMs >= 0
      ? stableMs : 120000;
    const monoFn = typeof mono === 'function' ? mono : null;
    this.mono = () => {
      let t;
      try { t = monoFn ? monoFn() : performance.now(); }
      catch (e) { t = NaN; } // throwing mono: default clock (G30)
      return Number.isFinite(t) ? t : performance.now();
    };
    this.sinceMono = null;
    this.fired = false;
  }
  observe(health) {
    let healthy = false;
    try {
      healthy = !!health && typeof health === 'object' &&
        !!health.brokerConnected && !!health.subscribed;
    } catch (e) { healthy = false; } // hostile getter (G30)
    if (!healthy) {
      this.sinceMono = null;
      this.fired = false;
      return false;
    }
    const t = this.mono();
    if (this.sinceMono === null) this.sinceMono = t;
    if (!this.fired && t - this.sinceMono >= this.stableMs) {
      this.fired = true;
      return true;
    }
    return false;
  }
}

// Supervisor watchdog decision (pure): fire only when the daemon
// has been unhealthy for watchdogMs AND no recovery attempt
// (broker reconnect or subscribe retry) has fired for
// watchdogAttemptStaleMs. Healthy, recently-unhealthy, attempts
// still advancing (real broker outage), disabled (watchdogMs 0),
// or missing health all return fire:false — a null health is the
// supervisor's separate IPC-unreachable tracking, not this check.
// Watchdog cfg normalization (batch G30): a malformed cfg reads
// as disabled (the pre-G30 shape, locked — never silently enable
// a kill switch from a broken config), a malformed stale bound
// falls back to the 60 s default, and a non-finite clock never
// fires (NaN comparisons previously fell through to fire:true
// with a 'NaNms' reason).
function watchdogCfgOf(cfg) {
  let watchdogMs, staleMs, unitMs;
  try {
    if (!cfg || typeof cfg !== 'object' || Array.isArray(cfg))
      return null;
    watchdogMs = cfg.watchdogMs;
    staleMs = cfg.watchdogAttemptStaleMs;
    unitMs = cfg.brokerReconnectUnitMs;
  } catch (e) { return null; }
  if (!Number.isFinite(watchdogMs) || watchdogMs <= 0) return null;
  // G55: even a direct cfg cannot undercut the ladder bound —
  // stale = max(explicit/default, derived from the reconnect
  // unit); an explicit larger bound is kept as-is.
  const explicit = Number.isFinite(staleMs) && staleMs >= 0
    ? staleMs
    : supervisorConfigFromEnv({}).watchdogAttemptStaleMs;
  return { watchdogMs,
    watchdogAttemptStaleMs: Math.max(explicit,
      attemptStaleBoundMs(unitMs)) };
}

function watchdogDecision(health, nowMs, cfg) {
  const no = (reason) => ({ fire: false, reason });
  cfg = watchdogCfgOf(cfg);
  if (!cfg) return no('disabled');
  if (!Number.isFinite(nowMs)) return no('no-clock');
  if (!health || typeof health !== 'object' || Array.isArray(health))
    return no('no-health');
  // G30: hostile health getters read as no-health, never throw
  // into the supervisor loop and never fire on unreadable state.
  let connected, subscribed, disconnectedSince, attemptAts;
  try {
    connected = health.brokerConnected;
    subscribed = health.subscribed;
    disconnectedSince = health.disconnectedSince;
    attemptAts = [health.lastReconnectAttemptAt,
      health.lastSubscribeRetryAt];
  } catch (e) { return no('no-health'); }
  if (connected && subscribed) return no('healthy');
  const since = Date.parse(disconnectedSince || '');
  if (!Number.isFinite(since)) return no('no-disconnected-since');
  const unhealthyMs = nowMs - since;
  if (unhealthyMs < cfg.watchdogMs) return no('within-watchdog-window');
  const attempts = attemptAts
    .map((t) => Date.parse(t || ''))
    .filter(Number.isFinite);
  const lastAttempt = attempts.length ? Math.max(...attempts) : null;
  // G55: no attempt recorded yet is not instant-frozen — on a
  // stretched unit the first attempt legitimately has not fired
  // for up to a ladder interval, so judge the unhealthy stretch
  // itself against the same bound. Past the bound with still no
  // attempt, it is truly frozen and fires.
  const attemptStaleMs = lastAttempt === null
    ? unhealthyMs : nowMs - lastAttempt;
  if (attemptStaleMs < cfg.watchdogAttemptStaleMs) {
    return no(lastAttempt === null
      ? 'recovery-attempt-pending'
      : 'recovery-attempts-advancing');
  }
  // Attempt-frozen: process may still be alive, give SIGTERM a
  // full 5 s to exit cleanly before SIGKILL (IPC-unreachable,
  // decided supervisor-side, uses 2 s — the loop is already dead).
  return { fire: true, graceMs: 5000,
    reason: 'unhealthy ' + unhealthyMs + 'ms with no recovery ' +
      'attempt for ' + (lastAttempt === null ? 'ever (none recorded)'
        : attemptStaleMs + 'ms') };
}

// IPC-unreachable watchdog decision (pure): health IPC has been
// unreachable since nullSinceMs (hung event loop). SIGKILL grace
// is 2 s here — the loop is already dead, unlike the
// attempt-frozen shape above which keeps 5 s for clean exit.
function ipcWatchdogDecision(nullSinceMs, nowMs, cfg) {
  cfg = watchdogCfgOf(cfg);
  if (!cfg || !Number.isFinite(nullSinceMs) ||
      !Number.isFinite(nowMs)) {
    return { fire: false, reason: 'ipc-reachable-or-disabled' };
  }
  const unreachableMs = nowMs - nullSinceMs;
  if (unreachableMs < cfg.watchdogMs) {
    return { fire: false, reason: 'within-watchdog-window' };
  }
  return { fire: true, graceMs: 2000,
    reason: 'IPC health unreachable for ' + unreachableMs + 'ms' };
}

module.exports = { BROKER_RECONNECT_STEPS_MS, supervisorConfigFromEnv,
  restartDelayMs, isDegraded, degradedReasonFor,
  brokerReconnectDelayMs, brokerConfigFromEnv, attemptStaleBoundMs,
  HealthTracker, StableHealthGate, watchdogDecision,
  ipcWatchdogDecision };
