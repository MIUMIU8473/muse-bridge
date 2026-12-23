// Proxy refresh pure logic: parse/hash/threshold/rate-cap with
// fault-injection style fake values only (no real proxy.env read).
const assert = require('assert');
const fs = require('fs'), os = require('os'), path = require('path');
const {
  PROXY_DISCONNECT_THRESHOLD_MS, PROXY_FAILED_ATTEMPTS_THRESHOLD,
  PROXY_REBUILD_MIN_INTERVAL_MS, parseProxyEnv, proxyStateFromEnv,
  proxyHash, proxyEnvPath, readProxyEnvFile, statProxyEnvMtimeMs,
  hasProxyKey, resolveColdStartProxy, proxySourceLogLine,
  applyProxyStateToEnv, ProxyRefreshGate, classifyDisconnect,
  proxyStaleDegraded, PROXY_STALE_THRESHOLD_MS, restartReadiness,
} = require('./proxy-refresh');

let n = 0;
const check = (name, fn) => { fn(); n++; console.log('ok -', name); };

const STALE = 'http://127.0.0.1:1111';
const FRESH = 'http://127.0.0.1:2222';
const hashOf = (proxy, node = '1') =>
  proxyHash({ proxy, nodeUseEnvProxy: node });

check('parse keeps only the three proxy keys, last wins, quotes/export', () => {
  const parsed = parseProxyEnv([
    '# comment', '; another comment', '',
    'MB_TOPIC=must-not-survive', 'SOME_SECRET=must-not-survive',
    'HTTPS_PROXY=' + STALE,
    'export https_proxy="http://127.0.0.1:3333"',
    "NODE_USE_ENV_PROXY='1'",
    'HTTPS_PROXY=' + FRESH,
    'garbage line without equals',
  ].join('\n'));
  assert.deepStrictEqual(parsed, {
    HTTPS_PROXY: FRESH, https_proxy: 'http://127.0.0.1:3333',
    NODE_USE_ENV_PROXY: '1',
  });
  assert.ok(!JSON.stringify(parsed).includes('must-not-survive'));
  assert.throws(() => parseProxyEnv(null), TypeError);
  assert.throws(() => parseProxyEnv(42), TypeError);
});

check('state normalization: HTTPS_PROXY wins, empty clears, hostile getter absent', () => {
  assert.deepStrictEqual(
    proxyStateFromEnv({ HTTPS_PROXY: ' ' + FRESH + ' ',
      https_proxy: STALE, NODE_USE_ENV_PROXY: '1' }),
    { proxy: FRESH, nodeUseEnvProxy: '1' });
  assert.deepStrictEqual(
    proxyStateFromEnv({ HTTPS_PROXY: '', https_proxy: STALE }),
    { proxy: STALE, nodeUseEnvProxy: null });
  assert.deepStrictEqual(proxyStateFromEnv({ HTTPS_PROXY: '' }),
    { proxy: null, nodeUseEnvProxy: null });
  assert.deepStrictEqual(proxyStateFromEnv(null),
    { proxy: null, nodeUseEnvProxy: null });
  const hostile = {};
  Object.defineProperty(hostile, 'HTTPS_PROXY',
    { get() { throw new Error('boom'); } });
  assert.deepStrictEqual(proxyStateFromEnv(hostile),
    { proxy: null, nodeUseEnvProxy: null });
});

check('hash changes with value, stable across key casing of same value', () => {
  assert.notStrictEqual(hashOf(STALE), hashOf(FRESH));
  assert.strictEqual(
    proxyHash(proxyStateFromEnv({ HTTPS_PROXY: FRESH,
      NODE_USE_ENV_PROXY: '1' })),
    proxyHash(proxyStateFromEnv({ https_proxy: FRESH,
      NODE_USE_ENV_PROXY: '1' })));
  assert.notStrictEqual(hashOf(FRESH, '1'), hashOf(FRESH, null));
  assert.match(hashOf(FRESH), /^[0-9a-f]{64}$/);
  assert.ok(!hashOf(FRESH).includes('127.0.0.1'));
});

check('proxyEnvPath: MB_PROXY_ENV override, else ~/.muse-bridge/proxy.env', () => {
  assert.strictEqual(proxyEnvPath({ MB_PROXY_ENV: '/tmp/fake-proxy.env' }),
    '/tmp/fake-proxy.env');
  assert.strictEqual(proxyEnvPath({}, '/home/fake'),
    path.join('/home/fake', '.muse-bridge', 'proxy.env'));
  assert.strictEqual(proxyEnvPath({ MB_PROXY_ENV: '  ' }, '/home/fake'),
    path.join('/home/fake', '.muse-bridge', 'proxy.env'));
});

check('fault injection: stale -> fresh past threshold decides rebuild', () => {
  const gate = new ProxyRefreshGate();
  const t0 = 1000000;
  // 60s disconnected, hash changed
  assert.strictEqual(gate.tryAcquire({
    disconnectedSinceMs: t0, nowMs: t0 + PROXY_DISCONNECT_THRESHOLD_MS,
    failedAttempts: 0, currentHash: hashOf(STALE),
    candidateHash: hashOf(FRESH) }), 'rebuild');
  gate.release(true, t0 + PROXY_DISCONNECT_THRESHOLD_MS);
  // 5 failed attempts, only 10s disconnected: also rebuilds
  const gate2 = new ProxyRefreshGate();
  assert.strictEqual(gate2.tryAcquire({
    disconnectedSinceMs: t0, nowMs: t0 + 10000,
    failedAttempts: PROXY_FAILED_ATTEMPTS_THRESHOLD,
    currentHash: hashOf(STALE), candidateHash: hashOf(FRESH) }),
    'rebuild');
  gate2.release(true, t0 + 10000);
  // proxy cleared entirely (fresh state has no proxy): rebuild too
  const gate3 = new ProxyRefreshGate();
  assert.strictEqual(gate3.tryAcquire({
    disconnectedSinceMs: t0, nowMs: t0 + 61000, failedAttempts: 0,
    currentHash: hashOf(STALE), candidateHash: hashOf(null, null) }),
    'rebuild');
  gate3.release(true, t0 + 61000);
});

check('hash unchanged past threshold never rebuilds', () => {
  const gate = new ProxyRefreshGate();
  const t0 = 2000000;
  assert.strictEqual(gate.tryAcquire({
    disconnectedSinceMs: t0, nowMs: t0 + 3600000, failedAttempts: 99,
    currentHash: hashOf(STALE), candidateHash: hashOf(STALE) }),
    'unchanged');
  assert.strictEqual(gate.inFlight, false);
  assert.strictEqual(gate.lastRebuildAtMs, null);
});

check('below threshold (59s and 4 attempts) never rebuilds', () => {
  const gate = new ProxyRefreshGate();
  const t0 = 3000000;
  assert.strictEqual(gate.tryAcquire({
    disconnectedSinceMs: t0,
    nowMs: t0 + PROXY_DISCONNECT_THRESHOLD_MS - 1000,
    failedAttempts: PROXY_FAILED_ATTEMPTS_THRESHOLD - 1,
    currentHash: hashOf(STALE), candidateHash: hashOf(FRESH) }),
    'below-threshold');
  assert.strictEqual(gate.thresholdReached({
    disconnectedSinceMs: t0, nowMs: t0 + 59000, failedAttempts: 4 }),
    false);
  // connected (no disconnectedSince) never rebuilds, however long
  assert.strictEqual(gate.tryAcquire({
    disconnectedSinceMs: null, nowMs: t0 + 86400000,
    failedAttempts: 99, currentHash: hashOf(STALE),
    candidateHash: hashOf(FRESH) }), 'connected');
});

check('single-flight and 5-minute frequency cap intercept', () => {
  const gate = new ProxyRefreshGate();
  const t0 = 4000000;
  const input = (nowMs, candidateHash) => ({
    disconnectedSinceMs: t0, nowMs, failedAttempts: 9,
    currentHash: hashOf(STALE), candidateHash });
  assert.strictEqual(gate.tryAcquire(input(t0 + 61000, hashOf(FRESH))),
    'rebuild');
  // second trigger while the first rebuild is in flight
  assert.strictEqual(gate.tryAcquire(input(t0 + 62000, hashOf(FRESH))),
    'in-flight');
  gate.release(true, t0 + 62000);
  // another rotation 1 minute later: capped
  assert.strictEqual(gate.tryAcquire(
    input(t0 + 62000 + 60000, hashOf('http://127.0.0.1:4444'))),
    'rate-limited');
  // at exactly the cap boundary the next rebuild is allowed
  assert.strictEqual(gate.tryAcquire(input(
    t0 + 62000 + PROXY_REBUILD_MIN_INTERVAL_MS,
    hashOf('http://127.0.0.1:4444'))), 'rebuild');
  gate.release(true, t0 + 62000 + PROXY_REBUILD_MIN_INTERVAL_MS);
  // a failed rebuild does not burn the cap budget
  const gate2 = new ProxyRefreshGate();
  assert.strictEqual(gate2.tryAcquire(input(t0 + 61000, hashOf(FRESH))),
    'rebuild');
  gate2.release(false, t0 + 61000);
  assert.strictEqual(gate2.tryAcquire(input(t0 + 62000, hashOf(FRESH))),
    'rebuild');
  gate2.release(true, t0 + 62000);
});

check('readProxyEnvFile: whole-file parse + mtime; missing throws', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-proxy-test-'));
  try {
    const file = path.join(dir, 'proxy.env');
    fs.writeFileSync(file,
      'HTTPS_PROXY=' + FRESH + '\nNODE_USE_ENV_PROXY=1\n' +
      'MB_TOPIC=must-not-survive\n', { mode: 0o600 });
    const r = readProxyEnvFile(file);
    assert.deepStrictEqual(r.state,
      { proxy: FRESH, nodeUseEnvProxy: '1' });
    assert.strictEqual(r.hash, hashOf(FRESH));
    assert.ok(Number.isFinite(r.mtimeMs));
    assert.ok(!JSON.stringify(r.parsed).includes('must-not-survive'));
    assert.strictEqual(statProxyEnvMtimeMs(file), r.mtimeMs);
    assert.throws(() => readProxyEnvFile(path.join(dir, 'nope.env')),
      (e) => e && e.code === 'ENOENT');
    assert.strictEqual(
      statProxyEnvMtimeMs(path.join(dir, 'nope.env')), null);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// Cold start (保活批 + 桃桃验收1/2/3/6对齐定版): proxy.env with a
// proxy key (empty included) is authoritative and clears on empty;
// missing/keyless falls back to env; neither = direct connect with
// proxySource=none logged explicitly (NOT a startup error --
// 桃桃修正对齐定版, supersedes her earlier 报错 wording).
const coldFixture = (content) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-cold-test-'));
  const file = path.join(dir, 'proxy.env');
  if (content !== null)
    fs.writeFileSync(file, content, { mode: 0o600 });
  return { dir, file };
};

check('cold start: proxy.env wins over stale env static proxy', () => {
  const f = coldFixture('HTTPS_PROXY=' + FRESH + '\nNODE_USE_ENV_PROXY=1\n');
  try {
    const r = resolveColdStartProxy(
      { HTTPS_PROXY: STALE, NODE_USE_ENV_PROXY: '1' },
      { filePath: f.file });
    assert.strictEqual(r.source, 'proxy.env');
    assert.deepStrictEqual(r.state,
      { proxy: FRESH, nodeUseEnvProxy: '1' });
    assert.strictEqual(r.hash, hashOf(FRESH)); // hash对上 file
    assert.strictEqual(r.hash, readProxyEnvFile(f.file).hash);
    assert.strictEqual(r.readErrorCode, null);
    // MB_PROXY_ENV is honoured when no explicit filePath is given
    const r2 = resolveColdStartProxy(
      { HTTPS_PROXY: STALE, MB_PROXY_ENV: f.file });
    assert.strictEqual(r2.source, 'proxy.env');
    assert.strictEqual(r2.state.proxy, FRESH);
  } finally { fs.rmSync(f.dir, { recursive: true, force: true }); }
});

check('cold start: missing/empty/keyless/damaged file falls back to env', () => {
  const env = { HTTPS_PROXY: STALE, NODE_USE_ENV_PROXY: '1' };
  for (const content of [null, '', 'MB_TOPIC=x\nNODE_USE_ENV_PROXY=1\n',
      'garbage without equals\n# only comments\n']) {
    const f = coldFixture(content);
    try {
      const r = resolveColdStartProxy(env, { filePath: f.file });
      assert.strictEqual(r.source, 'env', JSON.stringify(content));
      assert.strictEqual(r.state.proxy, STALE);
      assert.strictEqual(r.fileHasProxyKey, false);
      assert.strictEqual(r.readErrorCode, null);
    } finally { fs.rmSync(f.dir, { recursive: true, force: true }); }
  }
  // Damaged = unreadable (a directory): fall back, code named for
  // the startup warn, never throws (daemon must not crash on it).
  const f = coldFixture(null);
  try {
    const r = resolveColdStartProxy(env, { filePath: f.dir });
    assert.strictEqual(r.source, 'env');
    assert.strictEqual(r.state.proxy, STALE);
    assert.ok(r.readErrorCode, 'read error code for warn log');
    assert.ok(!String(r.readErrorCode).includes('127.0.0.1'));
  } finally { fs.rmSync(f.dir, { recursive: true, force: true }); }
  assert.strictEqual(hasProxyKey({ HTTPS_PROXY: '' }), true);
  assert.strictEqual(hasProxyKey({ NODE_USE_ENV_PROXY: '1' }), false);
  assert.strictEqual(hasProxyKey(null), false);
});

check('cold start: empty proxy.env value clears proxy, no env fallback', () => {
  const f = coldFixture('HTTPS_PROXY=\n');
  try {
    const r = resolveColdStartProxy(
      { HTTPS_PROXY: STALE, https_proxy: STALE,
        NODE_USE_ENV_PROXY: '1' }, { filePath: f.file });
    assert.strictEqual(r.source, 'proxy.env');
    assert.deepStrictEqual(r.state,
      { proxy: null, nodeUseEnvProxy: null });
    const env = { HTTPS_PROXY: STALE, https_proxy: STALE,
      NODE_USE_ENV_PROXY: '1' };
    applyProxyStateToEnv(env, r.state);
    assert.deepStrictEqual(env, {});
    assert.match(proxySourceLogLine(r), /空值清代理，直连/);
  } finally { fs.rmSync(f.dir, { recursive: true, force: true }); }
});

check('cold start: no proxy anywhere is source none, direct, explicit', () => {
  const f = coldFixture(null);
  try {
    const r = resolveColdStartProxy({}, { filePath: f.file });
    assert.strictEqual(r.source, 'none');
    assert.strictEqual(r.state.proxy, null);
    // Explicit in the log, not silent and not an error (定版).
    assert.match(proxySourceLogLine(r),
      /proxySource=none .*（无代理，直连 broker）/);
  } finally { fs.rmSync(f.dir, { recursive: true, force: true }); }
});

check('cold start log line: source + hash only, no value leak', () => {
  const f = coldFixture('HTTPS_PROXY=' + FRESH + '\nNODE_USE_ENV_PROXY=1\n');
  try {
    const r = resolveColdStartProxy({ HTTPS_PROXY: STALE },
      { filePath: f.file });
    const line = proxySourceLogLine(r);
    assert.match(line, /proxySource=proxy\.env/);
    assert.ok(line.includes('proxyHash=' + r.hash.slice(0, 12)), line);
    assert.ok(!line.includes(FRESH) && !line.includes(STALE) &&
      !line.includes('127.0.0.1'), line);
    const envLine = proxySourceLogLine(resolveColdStartProxy(
      { HTTPS_PROXY: STALE }, { filePath: path.join(f.dir, 'nope') }));
    assert.match(envLine, /proxySource=env/);
    assert.ok(!envLine.includes('127.0.0.1'), envLine);
  } finally { fs.rmSync(f.dir, { recursive: true, force: true }); }
});

check('doctor classification: unit / proxy-stale / broker-unreachable', () => {
  assert.strictEqual(classifyDisconnect({ daemonRunning: false,
    unitMissing: true }), 'unit-missing');
  assert.strictEqual(classifyDisconnect({ daemonRunning: false,
    unitMissing: false }), null);
  assert.strictEqual(classifyDisconnect({ daemonRunning: true,
    brokerConnected: true, proxyStale: true }), null);
  assert.strictEqual(classifyDisconnect({ daemonRunning: true,
    brokerConnected: false, proxyStale: true, unitMissing: true }),
    'proxy-stale');
  assert.strictEqual(classifyDisconnect({ daemonRunning: true,
    brokerConnected: false, proxyStale: false }),
    'broker-unreachable');
  assert.strictEqual(classifyDisconnect({ daemonRunning: false,
    unitUnknown: true }), 'unit-unknown');
  assert.strictEqual(classifyDisconnect({ daemonRunning: false,
    unitMissing: true, unitUnknown: true }), 'unit-missing');
  assert.strictEqual(classifyDisconnect(null), null);
});

check('daemon wiring: mutable client, publish wrapper, unbind before end', () => {
  const daemon = fs.readFileSync(
    path.join(__dirname, 'daemon.js'), 'utf8');
  assert.ok(!daemon.includes('const client = mqtt.connect'),
    'client must not be a const captured at boot');
  assert.ok(daemon.includes(
    'makePublish(client, topic, ackTimeoutMs)(obj)'),
    'publish must resolve the current client per call');
  assert.ok(daemon.includes('function bindClient(c)'));
  assert.ok(daemon.includes('c.removeListener'));
  const unbind = daemon.indexOf('if (unbindClient) unbindClient();');
  const end = daemon.indexOf('old.end(true)');
  assert.ok(unbind >= 0 && end > unbind,
    'old handlers removed before end(true)');
  assert.ok(daemon.includes('maybeRefreshProxy()'),
    'reconnect ladder consults proxy refresh');
});

check('proxyStaleDegraded boundaries (spec PR #403)', () => {
  const now = 1000000000000, old = now - PROXY_STALE_THRESHOLD_MS - 1;
  const base = { brokerConnected: false, reconnectAttempts: 3,
    proxyEnvMtimeMs: old, nowMs: now };
  assert.deepStrictEqual(proxyStaleDegraded(base),
    { stale: true, ageMs: PROXY_STALE_THRESHOLD_MS + 1 });
  // exactly at threshold is not stale (strictly older than 30min)
  assert.strictEqual(proxyStaleDegraded({ ...base,
    proxyEnvMtimeMs: now - PROXY_STALE_THRESHOLD_MS }).stale, false);
  // refreshed file clears it; connected clears it; no retry yet
  assert.strictEqual(proxyStaleDegraded({ ...base,
    proxyEnvMtimeMs: now - 1000 }).stale, false);
  assert.strictEqual(proxyStaleDegraded({ ...base,
    brokerConnected: true }).stale, false);
  assert.strictEqual(proxyStaleDegraded({ ...base,
    reconnectAttempts: 0 }).stale, false);
  // missing file is never stale and has no age
  assert.deepStrictEqual(proxyStaleDegraded({ ...base,
    proxyEnvMtimeMs: null }), { stale: false, ageMs: null });
  assert.deepStrictEqual(proxyStaleDegraded(null),
    { stale: false, ageMs: null });
  // future mtime clamps age to 0, never stale
  assert.deepStrictEqual(proxyStaleDegraded({ ...base,
    proxyEnvMtimeMs: now + 60000 }), { stale: false, ageMs: 0 });
});

check('daemon wiring: healthSnapshot stats proxy.env fresh', () => {
  const daemon = fs.readFileSync(
    path.join(__dirname, 'daemon.js'), 'utf8');
  assert.ok(daemon.includes('proxyStaleDegraded({'));
  assert.ok(daemon.includes('statProxyEnvMtimeMs(proxyEnvFile)'));
  assert.ok(daemon.includes("'proxy-stale'"));
  assert.ok(daemon.includes('proxyEnvAgeMs: stale.ageMs'));
  // proxy age basis unified: health and proxyStatus both read the
  // fresh stat; the rebuild stamp is exposed separately and never
  // feeds ageMs (146s vs ~76min disagreement, 2026-12-24).
  assert.ok(daemon.includes('const freshProxyMtimeMs'));
  assert.ok(daemon.includes('proxyMtimeMs: mtimeMs'));
  assert.ok(daemon.includes('rebuildMtimeMs:'));
  assert.ok(!daemon.includes('Date.now() - proxyMeta.mtimeMs'),
    'ageMs must not derive from the rebuild stamp');
  // stat failure yields null (age null, never stale), never a
  // fallback to the rebuild stamp as age basis.
  assert.ok(!daemon.includes('??\n    (Number.isFinite(proxyMeta.mtimeMs)'),
    'fresh stat failure must not fall back to proxyMeta.mtimeMs');
  assert.ok(daemon.includes(
    'const freshProxyMtimeMs = () =>\n' +
    '    proxyRefresh.statProxyEnvMtimeMs(proxyEnvFile);'),
    'freshProxyMtimeMs is the fresh stat alone (null on failure)');
});

check('restartReadiness: strong/weak/none/ok quadrants', () => {
  const now = 1000000000000;
  // hash mismatch = strong, even when the file is fresh
  assert.strictEqual(restartReadiness({ daemonSource: 'proxy.env',
    daemonProxyHash: 'a', fileHasKey: true, fileHash: 'b',
    fileMtimeMs: now, nowMs: now }).level, 'strong');
  // proxy.env gone under a proxy.env daemon = strong
  assert.strictEqual(restartReadiness({ daemonSource: 'proxy.env',
    daemonProxyHash: 'a', fileHasKey: false,
    fileMtimeMs: null, nowMs: now }).level, 'strong');
  // age >10min alone (hash matches) = weak
  const weak = restartReadiness({ daemonSource: 'proxy.env',
    daemonProxyHash: 'a', fileHasKey: true, fileHash: 'a',
    fileMtimeMs: now - 11 * 60000, nowMs: now });
  assert.strictEqual(weak.level, 'weak');
  assert.strictEqual(weak.ageMs, 11 * 60000);
  // direct-connect seat: no verdict, no warn
  assert.strictEqual(restartReadiness({ daemonSource: 'none',
    daemonProxyHash: null, fileHasKey: false,
    fileMtimeMs: null, nowMs: now }).level, 'none');
  // fresh + matching = ok; exactly 10min is not weak
  assert.strictEqual(restartReadiness({ daemonSource: 'proxy.env',
    daemonProxyHash: 'a', fileHasKey: true, fileHash: 'a',
    fileMtimeMs: now - 10 * 60000, nowMs: now }).level, 'ok');
});



check('restartReadiness: session-bound weak age is info, strong unchanged', () => {
  const now = 1000000000000;
  const info = restartReadiness({ daemonSource: 'proxy.env',
    daemonProxyHash: 'a', fileHasKey: true, fileHash: 'a',
    fileMtimeMs: now - 60 * 60000, nowMs: now, sessionBound: true });
  assert.strictEqual(info.level, 'info');
  assert.strictEqual(info.reason, 'age-session-bound');
  // strong never splits by seat
  assert.strictEqual(restartReadiness({ daemonSource: 'proxy.env',
    daemonProxyHash: 'a', fileHasKey: true, fileHash: 'b',
    fileMtimeMs: now - 60 * 60000, nowMs: now,
    sessionBound: true }).level, 'strong');
  assert.strictEqual(restartReadiness({ daemonSource: 'proxy.env',
    daemonProxyHash: 'a', fileHasKey: false,
    fileMtimeMs: null, nowMs: now, sessionBound: true }).level, 'strong');
  // non-session-bound weak unchanged
  assert.strictEqual(restartReadiness({ daemonSource: 'proxy.env',
    daemonProxyHash: 'a', fileHasKey: true, fileHash: 'a',
    fileMtimeMs: now - 60 * 60000, nowMs: now }).level, 'weak');
});
console.log(`proxy-refresh-test: ${n} passed`);
