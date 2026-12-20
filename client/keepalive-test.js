// Keep-online guardian 定版: dual independent backoff ladders,
// degraded slow-retry (never gives up), sustained-health reset gate,
// split health with wall+monotonic clocks.
const assert = require('assert');
const { supervisorConfigFromEnv, restartDelayMs, isDegraded,
  degradedReasonFor, brokerReconnectDelayMs, brokerConfigFromEnv,
  attemptStaleBoundMs,
  HealthTracker, StableHealthGate, watchdogDecision,
  ipcWatchdogDecision } = require('./keepalive');

let n = 0;
const check = (name, fn) => { fn(); n++; console.log('ok - ' + name); };

check('supervisor defaults are the 定版 values', () => {
  const cfg = supervisorConfigFromEnv({});
  assert.strictEqual(cfg.backoffMs, 1000);
  assert.strictEqual(cfg.maxBackoffMs, 60000);
  assert.strictEqual(cfg.degradedThreshold, 5);
  assert.strictEqual(cfg.degradedBackoffMs, 60000);
  assert.strictEqual(cfg.degradedMaxBackoffMs, 300000);
  assert.strictEqual(cfg.stableMs, 120000);
  assert.strictEqual(cfg.heartbeatMs, 15000);
  assert.strictEqual(cfg.watchdogMs, 90000);
  assert.strictEqual(cfg.watchdogAttemptStaleMs, 60000);
});

check('supervisor ladder 1/2/4/8/16 then degraded 60/120/300 cap', () => {
  const cfg = supervisorConfigFromEnv({});
  assert.deepStrictEqual([1, 2, 3, 4, 5].map(i => restartDelayMs(i, cfg)),
    [1000, 2000, 4000, 8000, 16000]);
  assert.deepStrictEqual([6, 7, 8, 9, 20].map(i => restartDelayMs(i, cfg)),
    [60000, 120000, 300000, 300000, 300000]);
  assert.strictEqual(isDegraded(4, cfg), false);
  assert.strictEqual(isDegraded(5, cfg), true);
  assert.match(degradedReasonFor(5, { signal: 'SIGKILL', code: null }, cfg),
    /crash-loop: 5 consecutive.*SIGKILL/);
  assert.strictEqual(degradedReasonFor(4, null, cfg), null);
});

check('broker ladder 1/2/5/10/20/30 cap with ±20% jitter bounds', () => {
  const noJitter = { jitter: false };
  assert.deepStrictEqual([1, 2, 3, 4, 5, 6, 7, 99].map(i =>
    brokerReconnectDelayMs(i, noJitter)),
    [1000, 2000, 5000, 10000, 20000, 30000, 30000, 30000]);
  for (const [rng, lo, hi] of [[() => 0, 800, 800], [() => 1, 1200, 1200],
                               [() => 0.5, 1000, 1000]]) {
    const d = brokerReconnectDelayMs(1, { rng });
    assert.ok(d >= lo && d <= hi, d);
  }
  assert.strictEqual(brokerReconnectDelayMs(3, { jitter: false, unitMs: 10 }), 50);
});

check('health split: connected != subscribed, degraded reasons, clocks', () => {
  let t = 1000000, mono = 5000;
  const h = new HealthTracker({ now: () => t, mono: () => mono,
    endpoint: 'mobile' });
  let s = h.snapshot();
  assert.strictEqual(s.brokerConnected, false);
  assert.strictEqual(s.subscribed, false);
  assert.strictEqual(s.degradedReason, 'broker-disconnected');
  assert.ok(s.disconnectedSince);
  assert.strictEqual(s.endpoint, 'mobile');
  assert.strictEqual(s.monotonicMs, 5000);
  h.onReconnectAttempt(); h.onReconnectAttempt();
  t += 3000; h.onBrokerConnected();
  s = h.snapshot();
  assert.strictEqual(s.brokerConnected, true);
  assert.strictEqual(s.subscribed, false); // only after SUBACK
  assert.strictEqual(s.degradedReason, 'not-subscribed');
  assert.strictEqual(s.reconnectAttempts, 2);
  t += 100; h.onSubscribed();
  s = h.snapshot();
  assert.strictEqual(s.subscribed, true);
  assert.strictEqual(s.degradedReason, null);
  assert.strictEqual(s.disconnectedSince, null);
  assert.strictEqual(s.reconnectAttempts, 0);
  assert.strictEqual(s.lastReconnectAttempts, 2);
  assert.strictEqual(s.lastOutageMs, 3100);
  h.onAck(); h.onPresencePublished();
  s = h.snapshot();
  assert.ok(s.lastAckAt && s.lastPresenceAt);
  t += 1000; h.onDisconnected(new Error('boom'));
  s = h.snapshot();
  assert.strictEqual(s.brokerConnected, false);
  assert.strictEqual(s.subscribed, false);
  assert.strictEqual(s.degradedReason, 'broker-disconnected');
  assert.strictEqual(s.lastError, 'Error'); // code/name only, message may embed broker credentials
  // Repeated down events do not move disconnectedSince.
  const since = s.disconnectedSince;
  t += 5000; h.onDisconnected();
  assert.strictEqual(h.snapshot().disconnectedSince, since);
});

check('health cumulative disconnectCount/totalOutageMs with seed', () => {
  let t = 2000000;
  // Seeded from supervisor state; startup before first subscribe is
  // not counted as an outage, repeated down events count once.
  const h = new HealthTracker({ now: () => t, mono: () => 0,
    disconnectCount: 7, totalOutageMs: 12345 });
  t += 4000; h.onSubscribed();
  let s = h.snapshot();
  assert.strictEqual(s.disconnectCount, 7);
  assert.strictEqual(s.totalOutageMs, 12345);
  t += 1000; h.onDisconnected();
  t += 500; h.onDisconnected(); // repeat: no double count
  s = h.snapshot();
  assert.strictEqual(s.disconnectCount, 8);
  assert.strictEqual(s.totalOutageMs, 12345); // until recovery
  t += 2500; h.onSubscribed();
  s = h.snapshot();
  assert.strictEqual(s.disconnectCount, 8);
  assert.strictEqual(s.totalOutageMs, 12345 + 3000);
  assert.strictEqual(s.lastOutageMs, 3000);
  // Bad seeds fall back to 0, never negative/non-integer counts.
  const bad = new HealthTracker({ disconnectCount: -1,
    totalOutageMs: 1.5 });
  assert.strictEqual(bad.snapshot().disconnectCount, 0);
  assert.strictEqual(bad.snapshot().totalOutageMs, 0);
});

check('stable gate: 120s brokerConnected+subscribed, monotonic, once', () => {
  let mono = 0;
  const gate = new StableHealthGate(120000, () => mono);
  const healthy = { brokerConnected: true, subscribed: true };
  assert.strictEqual(gate.observe(null), false);
  assert.strictEqual(gate.observe({ brokerConnected: true, subscribed: false }), false);
  assert.strictEqual(gate.observe(healthy), false); // stretch starts
  mono = 119999;
  assert.strictEqual(gate.observe(healthy), false);
  mono = 120000;
  assert.strictEqual(gate.observe(healthy), true); // sustained: clear
  mono = 240000;
  assert.strictEqual(gate.observe(healthy), false); // once per stretch
  // Broker drop resets the stretch; uptime alone never fires it.
  assert.strictEqual(gate.observe({ brokerConnected: false, subscribed: false }), false);
  mono = 300000;
  assert.strictEqual(gate.observe(healthy), false);
  mono = 419999;
  assert.strictEqual(gate.observe(healthy), false);
  mono = 420000;
  assert.strictEqual(gate.observe(healthy), true);
});

check('watchdog: stuck attempts fire, real outage does not', () => {
  const cfg = supervisorConfigFromEnv({});
  const t0 = 1000000;
  const iso = (t) => new Date(t).toISOString();
  const down = (attemptAt) => ({ brokerConnected: false,
    subscribed: false, disconnectedSince: iso(t0),
    lastReconnectAttemptAt: attemptAt === null ? null : iso(attemptAt),
    lastSubscribeRetryAt: null });
  // Healthy / disabled / no health / inside window: never fire.
  assert.strictEqual(watchdogDecision(
    { brokerConnected: true, subscribed: true }, t0 + 999999, cfg).fire,
    false);
  assert.strictEqual(watchdogDecision(down(null), t0 + 999999,
    { ...cfg, watchdogMs: 0 }).fire, false);
  assert.strictEqual(watchdogDecision(null, t0 + 999999, cfg).fire, false);
  assert.strictEqual(watchdogDecision(down(null), t0 + 89999, cfg).fire,
    false);
  // Real broker outage: attempts keep advancing (<=30s ladder).
  const advancing = watchdogDecision(down(t0 + 80000), t0 + 100000, cfg);
  assert.strictEqual(advancing.fire, false);
  assert.strictEqual(advancing.reason, 'recovery-attempts-advancing');
  // Timer frozen: last attempt long ago, or none ever recorded.
  const frozen = watchdogDecision(down(t0 + 1000), t0 + 100000, cfg);
  assert.strictEqual(frozen.fire, true);
  assert.strictEqual(frozen.graceMs, 5000);
  assert.strictEqual(watchdogDecision(down(null), t0 + 90000, cfg).fire,
    true);
  // Connected but never subscribed, subscribe retries advancing: no fire;
  // retries frozen: fire.
  const notSub = (retryAt) => ({ brokerConnected: true, subscribed: false,
    disconnectedSince: iso(t0), lastReconnectAttemptAt: null,
    lastSubscribeRetryAt: iso(retryAt) });
  assert.strictEqual(watchdogDecision(notSub(t0 + 90000), t0 + 100000, cfg)
    .fire, false);
  assert.strictEqual(watchdogDecision(notSub(t0 + 1000), t0 + 100000, cfg)
    .fire, true);
  // Tracker stamps attempt times for the watchdog to read.
  let t = t0;
  const h = new HealthTracker({ now: () => t, mono: () => 0 });
  h.onReconnectAttempt();
  t += 5000; h.onSubscribeRetry();
  const s = h.snapshot();
  assert.strictEqual(s.lastReconnectAttemptAt, iso(t0));
  assert.strictEqual(s.lastSubscribeRetryAt, iso(t0 + 5000));
  // Grace split 定版: attempt-frozen keeps 5 s (asserted above),
  // IPC-unreachable (hung loop) gets 2 s, only past watchdogMs.
  assert.strictEqual(ipcWatchdogDecision(null, t0 + 999999, cfg).fire,
    false);
  assert.strictEqual(ipcWatchdogDecision(t0, t0 + 89999, cfg).fire,
    false);
  const ipc = ipcWatchdogDecision(t0, t0 + 90000, cfg);
  assert.strictEqual(ipc.fire, true);
  assert.strictEqual(ipc.graceMs, 2000);
  assert.strictEqual(ipcWatchdogDecision(t0, t0 + 90000,
    { ...cfg, watchdogMs: 0 }).fire, false);
});

check('health lastError stores code/name only, no broker credentials', () => {
  const h = new HealthTracker({});
  h.onBrokerConnected(); h.onSubscribed();
  h.onDisconnected(Object.assign(
    new Error('wss://user:pasted-secret@host'), { code: 'ECONNRESET' }));
  assert.strictEqual(h.snapshot().lastError, 'ECONNRESET');
  assert.ok(!JSON.stringify(h.snapshot()).includes('pasted-secret'));
});

check('health lastError whitelist: off-format code/name -> unknown', () => {
  const h = new HealthTracker({});
  h.onBrokerConnected(); h.onSubscribed();
  h.onDisconnected({ code: 'pasted-secret\n[daemon] fake',
    name: 'pasted-secret', message: 'pasted-secret' });
  assert.strictEqual(h.snapshot().lastError, 'unknown');
  assert.ok(!JSON.stringify(h.snapshot()).includes('pasted-secret'));
});

check('direct construction guards: HealthTracker/brokerReconnect (G3)', () => {
  // Null/non-object opts and non-function clocks: defaults, no throw.
  for (const bad of [null, 'x', 42]) {
    const h = new HealthTracker(bad);
    const s = h.snapshot();
    assert.strictEqual(s.endpoint, 'resident');
    assert.ok(s.disconnectedSince && Number.isFinite(s.monotonicMs));
  }
  const h = new HealthTracker({ now: 'x', mono: 42, endpoint: 7 });
  assert.strictEqual(h.snapshot().endpoint, 'resident');
  assert.ok(h.snapshot().disconnectedSince);
  // Broker delay: illegal opts/attempt/unitMs/rng never NaN/Infinity.
  const dNull = brokerReconnectDelayMs(1, null);
  assert.ok(Number.isFinite(dNull) && dNull >= 800 && dNull <= 1200, dNull);
  assert.strictEqual(brokerReconnectDelayMs(NaN, { jitter: false }), 1000);
  assert.strictEqual(brokerReconnectDelayMs(Infinity, { jitter: false }), 1000);
  assert.strictEqual(brokerReconnectDelayMs(1.9, { jitter: false }), 1000);
  assert.strictEqual(brokerReconnectDelayMs(1, { jitter: false, unitMs: Infinity }), 1000);
  assert.strictEqual(brokerReconnectDelayMs(1, { jitter: false, unitMs: NaN }), 1000);
  assert.strictEqual(brokerReconnectDelayMs(1, { jitter: false, unitMs: 1e9 }), 60000);
  assert.strictEqual(brokerReconnectDelayMs(1, { rng: 'x' }) >= 800, true);
  assert.strictEqual(brokerReconnectDelayMs(1, { rng: () => NaN }), 1000);
  assert.strictEqual(brokerReconnectDelayMs(1, { rng: () => 99 }), 1200);
  assert.strictEqual(brokerReconnectDelayMs(1, { rng: () => -99 }), 800);
  // Clocks returning NaN/non-finite: fall back, snapshot must not throw.
  const hNaN = new HealthTracker({ now: () => NaN, mono: () => Infinity });
  const sNaN = hNaN.snapshot();
  assert.ok(sNaN.disconnectedSince && Number.isFinite(sNaN.monotonicMs));
  // StableHealthGate: bad stableMs -> 120000 (0 kept), bad mono -> default.
  const healthy = { brokerConnected: true, subscribed: true };
  for (const badMs of [-1, NaN, Infinity, 'x', null]) {
    const g = new StableHealthGate(badMs, () => 0);
    assert.strictEqual(g.stableMs, 120000);
    assert.strictEqual(g.observe(healthy), false); // no immediate fire
  }
  assert.strictEqual(new StableHealthGate(0, () => 0).stableMs, 0);
  const gMono = new StableHealthGate(0, 'x');
  assert.strictEqual(gMono.observe(healthy), true); // default mono, 0ms gate
  const gNaN = new StableHealthGate(0, () => NaN);
  assert.strictEqual(gNaN.observe(healthy), true); // NaN mono falls back
});

check('judgment guards: degraded/watchdog/config malformed (G30)', () => {
  const cfg = supervisorConfigFromEnv({});
  // isDegraded/degradedReasonFor: malformed count/cfg never throw,
  // never coerce; threshold 0 (env min 0) stays meaningful.
  for (const bad of [null, undefined, 42, 'x', []])
    assert.strictEqual(isDegraded(9, bad), true, String(bad)); // default 5
  assert.strictEqual(isDegraded(4, null), false);
  for (const badN of [NaN, -1, 5.5, '9', null, undefined, Infinity])
    assert.strictEqual(isDegraded(badN, cfg), false, String(badN));
  assert.strictEqual(isDegraded(9, { degradedThreshold: 'x' }), true);
  assert.strictEqual(isDegraded(0, { degradedThreshold: 0 }), true);
  assert.strictEqual(degradedReasonFor(9, null, null).includes('undefined'),
    false);
  for (const badExit of [42, 'SIGKILL', [], {}, { signal: 42 },
      { signal: { toString: () => 'pasted-secret' } },
      { code: 'x' }, { code: 1.5 }]) {
    const r = degradedReasonFor(9, badExit, cfg);
    assert.ok(r && !r.includes('undefined') &&
      !r.includes('pasted-secret'), r);
  }
  assert.match(degradedReasonFor(9, { code: 137 }, cfg), /code 137/);
  assert.strictEqual(degradedReasonFor('9', null, cfg), null);
  // watchdog/ipcWatchdog: malformed cfg/clock/health never fire.
  const down = { brokerConnected: false, subscribed: false,
    disconnectedSince: new Date(0).toISOString(),
    lastReconnectAttemptAt: null, lastSubscribeRetryAt: null };
  for (const badCfg of [null, undefined, 42, 'x', [], {},
      { watchdogMs: '90000' }, { watchdogMs: NaN },
      { watchdogMs: -1 }, { watchdogMs: 0 }]) {
    assert.strictEqual(watchdogDecision(down, 1e9, badCfg).fire, false);
    assert.strictEqual(ipcWatchdogDecision(0, 1e9, badCfg).fire, false);
  }
  for (const badNow of [NaN, Infinity, 'x', null, undefined]) {
    assert.strictEqual(watchdogDecision(down, badNow, cfg).fire, false);
    assert.strictEqual(ipcWatchdogDecision(0, badNow, cfg).fire, false);
  }
  for (const badHealth of [null, 42, 'x', []])
    assert.strictEqual(watchdogDecision(badHealth, 1e9, cfg).fire, false);
  for (const badSince of [null, undefined, NaN, 'x', {}])
    assert.strictEqual(
      ipcWatchdogDecision(badSince, 1e9, cfg).fire, false);
  // Malformed stale bound falls back to the 60 s default: attempts
  // advancing 30 s ago still suppress the fire.
  const advancing = { ...down,
    lastReconnectAttemptAt: new Date(100000 - 30000).toISOString() };
  assert.strictEqual(watchdogDecision(advancing, 100000,
    { watchdogMs: 90000, watchdogAttemptStaleMs: 'x' }).fire, false);
  // configFromEnv/brokerReconnect malformed env/opts -> defaults.
  for (const badEnv of [null, undefined, 42, 'x', []]) {
    assert.strictEqual(supervisorConfigFromEnv(badEnv).watchdogMs, 90000);
    assert.deepStrictEqual(brokerConfigFromEnv(badEnv), { unitMs: 1000 });
  }
  for (const badOpts of [null, 42, 'x', []]) {
    const d = brokerReconnectDelayMs(1, badOpts);
    assert.ok(Number.isFinite(d) && d >= 800 && d <= 1200, d);
  }
  // HealthTracker/StableHealthGate construction + onDisconnected
  // malformed err -> 'unknown', never the raw value.
  assert.strictEqual(new HealthTracker([]).snapshot().endpoint, 'resident');
  for (const badErr of [42, 'pasted-secret', {}, [],
      { code: 'pasted-secret', name: 'pasted-secret' }]) {
    const h = new HealthTracker({});
    h.onBrokerConnected(); h.onDisconnected(badErr);
    assert.strictEqual(h.snapshot().lastError, 'unknown');
  }
  const gate = new StableHealthGate(0, () => 0);
  for (const badHealth of [null, undefined, 42, 'x', {}])
    assert.strictEqual(gate.observe(badHealth), false);
  // Hostile getters / throwing clocks & rng: fall back, no throw.
  const boom = { get degradedThreshold() { throw new Error('x'); } };
  assert.strictEqual(isDegraded(9, boom), true);
  assert.ok(degradedReasonFor(9,
    { get signal() { throw new Error('x'); } }, cfg));
  const boomHealth = { get brokerConnected() { throw new Error('x'); } };
  assert.strictEqual(watchdogDecision(boomHealth, 1e9, cfg).fire, false);
  assert.strictEqual(gate.observe(boomHealth), false);
  const boomEnv = { get MB_SUPERVISOR_WATCHDOG_MS() {
    throw new Error('x'); } };
  assert.strictEqual(supervisorConfigFromEnv(boomEnv).watchdogMs, 90000);
  const boomBrokerEnv = { get MB_BROKER_RECONNECT_UNIT_MS() {
    throw new Error('x'); } };
  assert.deepStrictEqual(brokerConfigFromEnv(boomBrokerEnv),
    { unitMs: 1000 });
  assert.strictEqual(brokerReconnectDelayMs(1,
    { jitter: false, get unitMs() { throw new Error('x'); } }), 1000);
  assert.strictEqual(brokerReconnectDelayMs(1,
    { rng: () => { throw new Error('x'); } }), 1000);
  const hBoom = new HealthTracker({
    get now() { throw new Error('x'); },
    mono: () => { throw new Error('x'); },
    endpoint: 42 });
  assert.ok(hBoom.snapshot().disconnectedSince);
  const hRange = new HealthTracker({ now: () => 1e20, mono: () => 0 });
  assert.ok(hRange.snapshot().disconnectedSince);
  const hErr = new HealthTracker({});
  hErr.onBrokerConnected();
  hErr.onDisconnected({ get code() { throw new Error('x'); } });
  assert.strictEqual(hErr.snapshot().lastError, 'unknown');
  assert.strictEqual(new StableHealthGate(0,
    () => { throw new Error('x'); })
    .observe({ brokerConnected: true, subscribed: true }), true);
});

check('G55 attempt-stale bound: max(explicit/default, ladder+margin)', () => {
  // Ladder cap 30 units at +20% jitter + 10 s margin (8 s connect
  // timeout inside the attempt gap + slack).
  assert.strictEqual(attemptStaleBoundMs(1000), 46000);
  assert.strictEqual(attemptStaleBoundMs(50), 11800);
  assert.strictEqual(attemptStaleBoundMs(60000), 2170000);
  for (const bad of [NaN, Infinity, 0, -1, 'x', null, undefined])
    assert.strictEqual(attemptStaleBoundMs(bad), 46000, String(bad));
  assert.strictEqual(attemptStaleBoundMs(1e9), 2170000); // unit capped
  // Config wiring: a stretched unit raises the effective bound
  // over a small explicit stale; an explicit larger bound is
  // kept, never overwritten smaller by the ladder bound.
  const stretched = supervisorConfigFromEnv({
    MB_BROKER_RECONNECT_UNIT_MS: '60000',
    MB_SUPERVISOR_WATCHDOG_ATTEMPT_STALE_MS: '1000' });
  assert.strictEqual(stretched.brokerReconnectUnitMs, 60000);
  assert.strictEqual(stretched.watchdogAttemptStaleMs, 2170000);
  const explicitLarge = supervisorConfigFromEnv({
    MB_SUPERVISOR_WATCHDOG_ATTEMPT_STALE_MS: '3000000' });
  assert.strictEqual(explicitLarge.watchdogAttemptStaleMs, 3000000);
  assert.strictEqual(supervisorConfigFromEnv({})
    .watchdogAttemptStaleMs, 60000); // default still dominates
  assert.strictEqual(supervisorConfigFromEnv({})
    .brokerReconnectUnitMs, 1000);
  const t0 = 1000000;
  const iso = (t) => new Date(t).toISOString();
  const down = (attemptAt) => ({ brokerConnected: false,
    subscribed: false, disconnectedSince: iso(t0),
    lastReconnectAttemptAt: attemptAt === null ? null : iso(attemptAt),
    lastSubscribeRetryAt: null });
  // Legal long outage on a stretched unit: last attempt 100 s ago
  // is inside the ladder gap — no kill, even with stale=1000.
  const legalCfg = { watchdogMs: 90000,
    watchdogAttemptStaleMs: 1000, brokerReconnectUnitMs: 60000 };
  assert.strictEqual(watchdogDecision(
    down(t0 + 100000), t0 + 200000, legalCfg).fire, false);
  // Truly frozen past the derived bound: still kills.
  assert.strictEqual(watchdogDecision(
    down(t0), t0 + 2200000, legalCfg).fire, true);
  // Explicit larger bound governs both ways.
  const largeCfg = { watchdogMs: 90000,
    watchdogAttemptStaleMs: 300000, brokerReconnectUnitMs: 1000 };
  assert.strictEqual(watchdogDecision(
    down(t0 + 100000), t0 + 200000, largeCfg).fire, false);
  assert.strictEqual(watchdogDecision(
    down(t0), t0 + 400000, largeCfg).fire, true);
  // No attempt yet: pending inside the bound (first attempt on a
  // stretched unit has legitimately not fired), frozen past it.
  const pending = watchdogDecision(down(null), t0 + 100000, legalCfg);
  assert.strictEqual(pending.fire, false);
  assert.strictEqual(pending.reason, 'recovery-attempt-pending');
  assert.strictEqual(watchdogDecision(
    down(null), t0 + 2200000, legalCfg).fire, true);
  const smallUnit = { watchdogMs: 2500,
    watchdogAttemptStaleMs: 1000, brokerReconnectUnitMs: 50 };
  assert.strictEqual(watchdogDecision(
    down(null), t0 + 10000, smallUnit).fire, false);
  assert.strictEqual(watchdogDecision(
    down(null), t0 + 11800, smallUnit).fire, true);
});

check('G55 supervisor env illegal literals: default, fixed log, no echo', () => {
  const lines = [], realErr = console.error;
  console.error = (m) => lines.push(String(m));
  let cfg;
  try {
    cfg = supervisorConfigFromEnv({
      MB_SUPERVISOR_MAX_RESTARTS: 'pasted-secret',
      MB_SUPERVISOR_BACKOFF_MS: 'pasted-secret',
      MB_SUPERVISOR_WATCHDOG_MS: 'pasted-secret',
      MB_SUPERVISOR_WATCHDOG_ATTEMPT_STALE_MS: 'pasted-secret' });
  } finally { console.error = realErr; }
  assert.strictEqual(cfg.maxRestarts, 5);
  assert.strictEqual(cfg.degradedThreshold, 5); // derived fallback
  assert.strictEqual(cfg.backoffMs, 1000);
  assert.strictEqual(cfg.watchdogMs, 90000);
  assert.strictEqual(cfg.watchdogAttemptStaleMs, 60000);
  // >=3, not 4: warn-once per field per process, and the G30
  // hostile-getter check above already spent WATCHDOG_MS's line.
  assert.ok(lines.length >= 3, lines.join('\n'));
  assert.ok(lines.every(l => !l.includes('pasted-secret')), lines);
  assert.ok(lines.some(l => l.includes('MB_SUPERVISOR_BACKOFF_MS')),
    lines);
});

check('G55 supervisor env clamp bounds + zero semantics', () => {
  const lines = [], realErr = console.error;
  console.error = (m) => lines.push(String(m));
  let cfg;
  try {
    cfg = supervisorConfigFromEnv({
      MB_SUPERVISOR_MAX_RESTARTS: '999999',
      MB_SUPERVISOR_DEGRADED_THRESHOLD: '999999',
      MB_SUPERVISOR_BACKOFF_MS: '999999',
      MB_SUPERVISOR_MAX_BACKOFF_MS: '9999999',
      MB_SUPERVISOR_DEGRADED_BACKOFF_MS: '9999999',
      MB_SUPERVISOR_DEGRADED_MAX_BACKOFF_MS: '99999999',
      MB_SUPERVISOR_STABLE_MS: '99999999',
      MB_SUPERVISOR_HEARTBEAT_MS: '999999',
      MB_SUPERVISOR_WATCHDOG_MS: '99999999',
      MB_SUPERVISOR_WATCHDOG_ATTEMPT_STALE_MS: '99999999' });
  } finally { console.error = realErr; }
  assert.strictEqual(cfg.maxRestarts, 1000);
  assert.strictEqual(cfg.degradedThreshold, 1000);
  assert.strictEqual(cfg.backoffMs, 60000);
  assert.strictEqual(cfg.maxBackoffMs, 600000);
  assert.strictEqual(cfg.degradedBackoffMs, 600000);
  assert.strictEqual(cfg.degradedMaxBackoffMs, 3600000);
  assert.strictEqual(cfg.stableMs, 3600000);
  assert.strictEqual(cfg.heartbeatMs, 60000);
  assert.strictEqual(cfg.watchdogMs, 3600000);
  assert.strictEqual(cfg.watchdogAttemptStaleMs, 3600000);
  // Clamp log names field + clamped value only, never the raw.
  assert.ok(lines.length >= 1, 'clamp warns');
  assert.ok(lines.every(l => !l.includes('999999')), lines);
  // Explicit-zero semantics survive; backoff/heartbeat 0 falls back.
  const zero = supervisorConfigFromEnv({
    MB_SUPERVISOR_WATCHDOG_MS: '0',
    MB_SUPERVISOR_STABLE_MS: '0',
    MB_SUPERVISOR_MAX_RESTARTS: '0',
    MB_SUPERVISOR_BACKOFF_MS: '0',
    MB_SUPERVISOR_HEARTBEAT_MS: '0' });
  assert.strictEqual(zero.watchdogMs, 0); // watchdog disabled
  assert.strictEqual(zero.stableMs, 0);
  assert.strictEqual(zero.maxRestarts, 0);
  assert.strictEqual(zero.degradedThreshold, 0);
  assert.strictEqual(zero.backoffMs, 1000);
  assert.strictEqual(zero.heartbeatMs, 15000);
  // Small legal tuning values are preserved (daemon-test shapes).
  const small = supervisorConfigFromEnv({
    MB_SUPERVISOR_BACKOFF_MS: '10',
    MB_SUPERVISOR_DEGRADED_BACKOFF_MS: '30',
    MB_SUPERVISOR_DEGRADED_MAX_BACKOFF_MS: '50',
    MB_SUPERVISOR_WATCHDOG_MS: '2500',
    MB_SUPERVISOR_WATCHDOG_ATTEMPT_STALE_MS: '1000',
    MB_BROKER_RECONNECT_UNIT_MS: '50' });
  assert.strictEqual(small.backoffMs, 10);
  assert.strictEqual(small.degradedBackoffMs, 30);
  assert.strictEqual(small.degradedMaxBackoffMs, 50);
  assert.strictEqual(small.watchdogMs, 2500);
  assert.strictEqual(small.watchdogAttemptStaleMs, 11800); // ladder floor
  // restartDelayMs result clamps to the 32-bit timer range even
  // for a direct cfg with absurd caps.
  assert.strictEqual(restartDelayMs(1, { backoffMs: 2147483647,
    maxBackoffMs: 9999999999, degradedThreshold: 5 }), 2147483647);
  assert.strictEqual(restartDelayMs(9, { degradedThreshold: 5,
    degradedBackoffMs: 9999999999,
    degradedMaxBackoffMs: 9999999999 }), 2147483647);
  assert.strictEqual(restartDelayMs(1000000,
    supervisorConfigFromEnv({})), 300000);
});

console.log(`keepalive-test: ${n} passed`);
