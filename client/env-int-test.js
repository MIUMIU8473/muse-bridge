const assert = require('assert');
const { envInt, cliInt, envBool } = require('./env-int');
const { maxAgeFromEnv, innerMaxAgeFromEnv, DEFAULT_MAX_AGE_MS, DEFAULT_INNER_MAX_AGE_MS } = require('./envelope');
let pass = 0;
const t = (name, fn) => { fn(); console.log('ok - ' + name); pass++; };
t('envInt unset uses default silently', () => assert.strictEqual(envInt({}, 'X', 7), 7));
t('envInt literal zero accepted', () => assert.strictEqual(envInt({ X: '0' }, 'X', 7), 0));
t('envInt 0abc falls back (no fail-open)', () => assert.strictEqual(envInt({ X: '0abc' }, 'X', 7), 7));
t('envInt trailing unit falls back', () => assert.strictEqual(envInt({ X: '120s' }, 'X', 7), 7));
t('envInt empty silent default', () => assert.strictEqual(envInt({ X: '' }, 'X', 7), 7));
t('envInt negative falls back', () => assert.strictEqual(envInt({ X: '-5' }, 'X', 7), 7));
t('envInt float falls back', () => assert.strictEqual(envInt({ X: '1.5' }, 'X', 7), 7));
t('envInt huge unsafe falls back', () => assert.strictEqual(envInt({ X: '99999999999999999999' }, 'X', 7), 7));
t('envInt below min falls back', () => assert.strictEqual(envInt({ X: '0' }, 'X', 7, { min: 1 }), 7));
t('envInt 007 fails closed', () => assert.strictEqual(envInt({ X: '007' }, 'X', 7), 7));
t('envInt 00 is not literal zero', () => assert.strictEqual(envInt({ X: '00' }, 'X', 7), 7));
t('envInt empty is unset', () => assert.strictEqual(envInt({ X: '' }, 'X', 7), 7));
t('envInt timer overflow falls back', () => assert.strictEqual(envInt({ X: '2147483648' }, 'X', 7), 7));
t('envInt non-timer large ok', () => assert.strictEqual(envInt({ X: '9999999999' }, 'X', 7, { max: Infinity }), 9999999999));
t('maxAge 0abc keeps replay window', () =>
  assert.strictEqual(maxAgeFromEnv({ MB_MAX_AGE_MS: '0abc' }), DEFAULT_MAX_AGE_MS));
t('innerMaxAge 0abc keeps window', () =>
  assert.strictEqual(innerMaxAgeFromEnv({ MB_INNER_MAX_AGE_MS: '0abc' }), DEFAULT_INNER_MAX_AGE_MS));
t('maxAge literal 0 still disables', () =>
  assert.strictEqual(maxAgeFromEnv({ MB_MAX_AGE_MS: '0' }), 0));
t('envInt timer max itself ok', () => assert.strictEqual(envInt({ X: '2147483647' }, 'X', 7), 2147483647));
t('cliInt valid', () => assert.strictEqual(cliInt('42', { min: 1, max: 100 }), 42));
t('cliInt junk null', () => assert.strictEqual(cliInt('10abc', { min: 1, max: 100 }), null));
t('cliInt out of range null', () => assert.strictEqual(cliInt('101', { min: 1, max: 100 }), null));
t('envBool false stays default-on with warning', () => assert.strictEqual(envBool({ X: 'false' }, 'X', true), true));
t('envBool literal 0 off', () => assert.strictEqual(envBool({ X: '0' }, 'X', true), false));
t('envBool true stays default-off', () => assert.strictEqual(envBool({ X: 'true' }, 'X', false), false));

// Direct-read boolean vars (MB_TIMING/DEDUP/SUPERVISED/SUPERVISOR/
// DAEMON + doctor DEDUP/AUDIT) go through envBool: illegal values
// warn once and keep the documented default, never silently flip.
const { spawnSync } = require('child_process');
const fs2 = require('fs'), os2 = require('os'), path2 = require('path');
const spawn = (file, args, env) => {
  const r = spawnSync(process.execPath,
    [path2.join(__dirname, file), ...args],
    { env: { PATH: process.env.PATH, ...env }, encoding: 'utf8',
      input: 'hi', timeout: 30000 });
  return { code: r.status, out: r.stdout || '', err: r.stderr || '' };
};
const tmpSock = path2.join(fs2.mkdtempSync(
  path2.join(os2.tmpdir(), 'mb-envbool-')), 'daemon.sock');
t('MB_DAEMON=false warns, stays enabled (not disabled msg)', () => {
  const r = spawn('daemon.js', ['send'],
    { MB_DAEMON: 'false', MB_DAEMON_SOCKET: tmpSock });
  assert.strictEqual(r.code, 1, r.out + r.err);
  assert.match(r.err, /MB_DAEMON 不是 1\/0，按默认 1\(开\)/);
  assert.ok(!r.err.includes('false'), r.err); // raw value not logged
  assert.match(r.err, /daemon 未运行/);
  assert.ok(!r.err.includes('daemon 已禁用'), r.err);
  const off = spawn('daemon.js', ['send'],
    { MB_DAEMON: '0', MB_DAEMON_SOCKET: tmpSock });
  assert.match(off.err, /daemon 已禁用（MB_DAEMON=0）/);
  assert.ok(!off.err.includes('不是 1/0'), off.err);
});
t('MB_TIMING=yes warns in send.js, stays off', () => {
  const r = spawn('send.js', [], { MB_TIMING: 'yes' });
  assert.strictEqual(r.code, 1, r.out + r.err);
  assert.match(r.err, /MB_TIMING 不是 1\/0，按默认 0\(关\)/);
  assert.ok(!r.err.includes('yes'), r.err);
});
t('doctor MB_DEDUP=false/MB_AUDIT=off warn, stay enabled', () => {
  const dir = fs2.mkdtempSync(path2.join(os2.tmpdir(), 'mb-envbool-doc-'));
  const r = spawn('doctor.js', [], { MB_TOPIC: 'test-topic-123456',
    MB_KEYS_DIR: path2.join(dir, 'keys'),
    MB_DAEMON_SOCKET: path2.join(dir, 'daemon.sock'),
    MB_DEDUP: 'false', MB_AUDIT: 'off', HOME: dir });
  assert.match(r.err, /MB_DEDUP 不是 1\/0，按默认 1\(开\)/);
  assert.match(r.err, /MB_AUDIT 不是 1\/0，按默认 1\(开\)/);
  assert.ok(!r.err.includes('false') && !r.err.includes('"off"'), r.err);
  assert.ok(!r.out.includes('dedup persistence disabled'), r.out);
  assert.ok(!r.out.includes('audit disabled'), r.out);
});
t('MB_SUPERVISED=yes warns, supervised stays false', () => {
  const { readSupervisorStatus } = require('./daemon');
  const errs = [];
  const orig = console.error;
  console.error = (...a) => errs.push(a.join(' '));
  let st;
  try { st = readSupervisorStatus(tmpSock, { MB_SUPERVISED: 'yes' }); }
  finally { console.error = orig; }
  assert.strictEqual(st.supervised, false);
  assert.ok(errs.some(e => /MB_SUPERVISED 不是 1\/0/.test(e) &&
    !e.includes('yes')),
    errs.join('\n'));
});


t('envInt warn names variable only, raw value not logged', () => {
  const errs = [];
  const orig = console.error;
  console.error = (...a) => errs.push(a.join(' '));
  let v;
  try { v = envInt({ MB_TEST_NUM: 'pasted-secret-xyz' }, 'MB_TEST_NUM', 7); }
  finally { console.error = orig; }
  assert.strictEqual(v, 7);
  assert.ok(errs.some(e => /MB_TEST_NUM 不是合法非负整数，回退默认 7/.test(e)),
    errs.join('\n'));
  assert.ok(!errs.join('\n').includes('pasted-secret-xyz'), errs.join('\n'));
});


// Config clamps (batch: presence/queue/supervisor/broker): legal
// positive integers out of range clamp, never fall back or crash;
// negatives/illegal fall back (never clamped); 0 keeps per-field
// meaning; warn once per variable, raw value never logged.
t('envInt clamp pulls out-of-range positive to bound', () => {
  const o = { min: 1, clampMin: 50, clampMax: 10000 };
  assert.strictEqual(envInt({ MB_CLAMP_A: '1' }, 'MB_CLAMP_A', 1000, o), 50);
  assert.strictEqual(envInt({ MB_CLAMP_B: '999999' }, 'MB_CLAMP_B', 1000, o), 10000);
  assert.strictEqual(envInt({ MB_CLAMP_C: '500' }, 'MB_CLAMP_C', 1000, o), 500);
  // Absurd magnitude clamps instead of falling back.
  assert.strictEqual(envInt({ MB_CLAMP_D: '99999999999999999999' },
    'MB_CLAMP_D', 1000, o), 10000);
});
t('envInt clamp: negative/illegal fall back, not clamped', () => {
  const o = { min: 1, clampMin: 50, clampMax: 10000 };
  assert.strictEqual(envInt({ MB_CLAMP_E: '-5' }, 'MB_CLAMP_E', 1000, o), 1000);
  assert.strictEqual(envInt({ MB_CLAMP_F: 'abc' }, 'MB_CLAMP_F', 1000, o), 1000);
});
t('envInt clamp: zero keeps per-field meaning, never clamped up', () => {
  assert.strictEqual(envInt({ MB_CLAMP_G: '0' }, 'MB_CLAMP_G', 45000,
    { min: 1, clampMin: 1000, clampMax: 300000 }), 45000);
  assert.strictEqual(envInt({ MB_CLAMP_H: '0' }, 'MB_CLAMP_H', 5000,
    { clampMin: 250, clampMax: 300000, allowZero: true }), 0);
});
t('envInt clamp warn once per variable, raw not logged', () => {
  const errs = []; const orig = console.error;
  console.error = (...a) => errs.push(a.join(' '));
  try {
    const o = { min: 1, clampMin: 50, clampMax: 10000 };
    envInt({ MB_CLAMP_I: '999999' }, 'MB_CLAMP_I', 1000, o);
    envInt({ MB_CLAMP_I: '999999' }, 'MB_CLAMP_I', 1000, o);
  } finally { console.error = orig; }
  assert.strictEqual(errs.length, 1, errs.join('\n'));
  assert.ok(/MB_CLAMP_I 超出允许范围，已钳制为 10000/.test(errs[0]), errs[0]);
  assert.ok(!errs[0].includes('999999'), errs[0]);
});
t('four config clamps wired (presence/queue/supervisor/broker)', () => {
  const { configFromEnv } = require('./presence');
  const { queuePollMsFromEnv } = require('./outbox');
  const { supervisorConfigFromEnv, brokerConfigFromEnv } =
    require('./keepalive');
  assert.strictEqual(configFromEnv(
    { MB_PRESENCE_HEARTBEAT_MS: '1' }).heartbeatMs, 1000);
  // Clamp isolated with a legal suspect/offline pair; heartbeat
  // clamped high alone breaks heartbeat<suspect and the whole
  // group falls back (batch B relation guard, presence-test).
  assert.strictEqual(configFromEnv(
    { MB_PRESENCE_HEARTBEAT_MS: '9999999',
      MB_PRESENCE_SUSPECT_MS: '400000',
      MB_PRESENCE_OFFLINE_MS: '500000' }).heartbeatMs, 300000);
  assert.strictEqual(configFromEnv(
    { MB_PRESENCE_HEARTBEAT_MS: '0' }).heartbeatMs, 45000);
  assert.strictEqual(configFromEnv(
    { MB_PRESENCE_HEARTBEAT_MS: '-5' }).heartbeatMs, 45000);
  assert.strictEqual(queuePollMsFromEnv({ MB_QUEUE_POLL_MS: '1' }), 250);
  assert.strictEqual(queuePollMsFromEnv(
    { MB_QUEUE_POLL_MS: '9999999' }), 300000);
  assert.strictEqual(queuePollMsFromEnv({ MB_QUEUE_POLL_MS: '0' }), 0);
  assert.strictEqual(queuePollMsFromEnv({}), 5000);
  assert.strictEqual(supervisorConfigFromEnv(
    { MB_SUPERVISOR_HEALTH_POLL_MS: '1' }).healthPollMs, 50);
  assert.strictEqual(supervisorConfigFromEnv(
    { MB_SUPERVISOR_HEALTH_POLL_MS: '999999' }).healthPollMs, 10000);
  assert.strictEqual(brokerConfigFromEnv(
    { MB_BROKER_RECONNECT_UNIT_MS: '1' }).unitMs, 50);
  assert.strictEqual(brokerConfigFromEnv(
    { MB_BROKER_RECONNECT_UNIT_MS: '999999' }).unitMs, 60000);
});


t('envInt clamp exact bounds + zero-trap guard', () => {
  const o = { min: 1, clampMin: 50, clampMax: 10000 };
  assert.strictEqual(envInt({ MB_CLAMP_J: '49' }, 'MB_CLAMP_J', 1000, o), 50);
  assert.strictEqual(envInt({ MB_CLAMP_K: '50' }, 'MB_CLAMP_K', 1000, o), 50);
  assert.strictEqual(envInt({ MB_CLAMP_L: '10000' }, 'MB_CLAMP_L', 1000, o), 10000);
  assert.strictEqual(envInt({ MB_CLAMP_M: '10001' }, 'MB_CLAMP_M', 1000, o), 10000);
  assert.strictEqual(envInt({ MB_CLAMP_N: '0' }, 'MB_CLAMP_N', 1000,
    { clampMin: 50, clampMax: 10000 }), 1000);
  // Second different out-of-range raw for same variable: still one warn.
  const errs = []; const orig = console.error;
  console.error = (...a) => errs.push(a.join(' '));
  try {
    envInt({ MB_CLAMP_O: '1' }, 'MB_CLAMP_O', 1000, o);
    envInt({ MB_CLAMP_O: '999999' }, 'MB_CLAMP_O', 1000, o);
  } finally { console.error = orig; }
  assert.strictEqual(errs.length, 1, errs.join('\n'));
});

t('G25 guards: opts/min/max/clamp/cliInt/envBool default', () => {
  // G43 tightening: present non-object/array opts falls back
  // wholesale; only absent opts reads as defaults.
  assert.strictEqual(envInt({ X: '5' }, 'X', 7, null), 7);
  assert.strictEqual(envInt({ X: '5' }, 'X', 7, []), 7);
  assert.strictEqual(envInt({ X: '5' }, 'X', 7, 'junk'), 7);
  assert.strictEqual(envInt({ X: '5' }, 'X', 7, undefined), 5);
  // G60④: present malformed bounds fall back wholesale (the old
  // delete-to-default is gone).
  assert.strictEqual(envInt({ X: '5' }, 'X', 7, { min: NaN }), 7);
  assert.strictEqual(envInt({ X: '5' }, 'X', 7, { max: NaN }), 7);
  assert.strictEqual(envInt({ X: '999999' }, 'X', 7,
    { clampMax: NaN }), 7);
  assert.strictEqual(envInt({ X: '5' }, 'X', 7,
    { clampMin: 'x' }), 7);
  assert.strictEqual(envInt({ X: '5' }, 'X', 7, { min: 10, max: 3 }), 7);
  assert.strictEqual(envInt({ X: '5' }, 'X', 7,
    { clampMin: 100, clampMax: 10 }), 7);
  assert.strictEqual(cliInt(42), null);
  assert.strictEqual(cliInt(null), null);
  assert.strictEqual(cliInt('42', null), null); // G43 present opts
  assert.strictEqual(cliInt('42', undefined), 42);
  assert.strictEqual(cliInt('42', { min: NaN, max: NaN }), null);
  assert.strictEqual(envBool({}, 'X', 'yes'), false);
  assert.strictEqual(envBool({}, 'X', 1), false);
  assert.strictEqual(envBool({}, 'X', true), true);
});

t('G32 guards: env/name/toString/opts getter fallback', () => {
  const boom = (k) => ({ get [k]() { throw new Error('pasted-secret'); } });
  const errs = []; const orig = console.error;
  console.error = (...a) => errs.push(a.join(' '));
  try {
    assert.strictEqual(envInt(boom('MB_G32_A'), 'MB_G32_A', 7), 7);
    assert.strictEqual(envInt(
      { MB_G32_B: { toString() { throw new Error('pasted-secret'); } } },
      'MB_G32_B', 7), 7);
    assert.strictEqual(envBool(boom('MB_G32_C'), 'MB_G32_C', true), true);
    assert.strictEqual(envBool(
      { MB_G32_D: { toString() { throw new Error('pasted-secret'); } } },
      'MB_G32_D', false), false);
  } finally { console.error = orig; }
  // Warn names the field only; the raw/original error never echoes.
  for (const f of ['MB_G32_A', 'MB_G32_B', 'MB_G32_C', 'MB_G32_D'])
    assert.ok(errs.some(e => e.includes(f)), errs.join('\n'));
  assert.ok(!errs.join('\n').includes('pasted-secret'), errs.join('\n'));
  for (const badName of [42, null, undefined, '', {}, 'bad name', 'X\nY'])
    assert.strictEqual(envInt({ X: '5' }, badName, 7), 7);
  // Opts getter throwing falls back wholesale: envInt default,
  // cliInt null (not default-opts parsing).
  assert.strictEqual(envInt({ X: '5' }, 'X', 7, boom('min')), 7);
  assert.strictEqual(cliInt('42', boom('min')), null);
  for (const badName of [42, null, undefined, '', {}, 'bad name'])
    assert.strictEqual(envBool({ X: '1' }, badName, false), false);
});


t('G43 allowZero ===true only, raw must be string, no String() coercion', () => {
  const errs = []; const orig = console.error;
  console.error = (...a) => errs.push(a.join(' '));
  try {
    for (const [name, az] of [['MB_G43_AZ1', 1], ['MB_G43_AZ2', 'yes'],
        ['MB_G43_AZ3', {}], ['MB_G43_AZ4', false]])
      assert.strictEqual(envInt({ [name]: '0' }, name, 5000,
        { clampMin: 250, clampMax: 300000, allowZero: az }), 5000, name);
    assert.strictEqual(envInt({ MB_G43_AZ5: '0' }, 'MB_G43_AZ5', 5000,
      { clampMin: 250, clampMax: 300000, allowZero: true }), 0);
    // Present non-string raw warns + falls back; toString of an
    // object raw is never called (no coercion into a literal).
    let calls = 0;
    const obj = { toString() { calls++; return '5'; } };
    for (const [name, raw] of [['MB_G43_R1', 5], ['MB_G43_R2', true],
        ['MB_G43_R3', null], ['MB_G43_R4', obj], ['MB_G43_R5', 0]])
      assert.strictEqual(envInt({ [name]: raw }, name, 7), 7, name);
    assert.strictEqual(calls, 0);
    for (const f of ['MB_G43_R1', 'MB_G43_R4'])
      assert.ok(errs.some(e => e.includes(f)), errs.join('\n'));
    // envBool same口径: non-string present raw warns + default.
    let bcalls = 0;
    const bobj = { toString() { bcalls++; return '1'; } };
    assert.strictEqual(envBool({ MB_G43_B1: 1 }, 'MB_G43_B1', false), false);
    assert.strictEqual(envBool({ MB_G43_B2: true }, 'MB_G43_B2', false), false);
    assert.strictEqual(envBool({ MB_G43_B3: bobj }, 'MB_G43_B3', false), false);
    assert.strictEqual(bcalls, 0);
    assert.ok(errs.some(e => e.includes('MB_G43_B3')), errs.join('\n'));
  } finally { console.error = orig; }
});

t('G43 opts shape revoked-safe present fallback, snapshot once, fallback finite', () => {
  const revoked = Proxy.revocable({}, {}); revoked.revoke();
  for (const bad of [null, [], 'junk', 42, true, revoked.proxy,
      () => {}]) {
    assert.strictEqual(envInt({ X: '5' }, 'X', 7, bad), 7);
    assert.strictEqual(cliInt('42', bad), null);
  }
  assert.strictEqual(envInt({ X: '5' }, 'X', 7, undefined), 5);
  assert.strictEqual(cliInt('42', undefined), 42);
  // Each named opts field read exactly once; first value judged.
  const reads = {};
  const opts = {};
  for (const f of ['min', 'max', 'clampMin', 'clampMax', 'allowZero'])
    Object.defineProperty(opts, f, {
      get() { reads[f] = (reads[f] || 0) + 1; return undefined; },
    });
  assert.strictEqual(envInt({ X: '5' }, 'X', 7, opts), 5);
  assert.deepStrictEqual(reads,
    { min: 1, max: 1, clampMin: 1, clampMax: 1, allowZero: 1 });
  // G60④: fallback must be a non-negative safe integer: fixed
  // TypeError, the value never echoed, toString never called.
  let calls = 0;
  const secret = { toString() { calls++; return 'pasted-secret'; } };
  for (const bad of ['7', NaN, Infinity, -Infinity, null, undefined,
      secret, Symbol('x'), 7n, -1, 1.5, 2 ** 53])
    assert.throws(() => envInt({}, 'X', bad),
      e => e instanceof TypeError &&
        e.message ===
          'envInt fallback must be a non-negative safe integer' &&
        !e.message.includes('pasted-secret'));
  assert.strictEqual(calls, 0);
  assert.strictEqual(envInt({}, 'X', 0), 0);
});


t('G60 malformed bounds fall back wholesale, max=Infinity exception', () => {
  for (const bad of [{ min: 1.5 }, { min: -1 }, { min: 2 ** 53 },
      { max: 10.5 }, { max: -5 }, { max: 'x' }, { clampMin: -50 },
      { clampMin: 50.5 }, { clampMax: Infinity }, { clampMax: -1 },
      { min: 20, max: 10 }, { clampMin: 100, clampMax: 10 }]) {
    assert.strictEqual(envInt({ X: '5' }, 'X', 7, bad), 7,
      JSON.stringify(bad));
    assert.strictEqual(cliInt('5', bad), null, JSON.stringify(bad));
  }
  // max=Infinity stays legal for non-timer fields; legal bounds
  // keep clamping exactly as before.
  assert.strictEqual(envInt({ X: '9999999999' }, 'X', 7,
    { max: Infinity }), 9999999999);
  assert.strictEqual(cliInt('9999999999', { max: Infinity }), 9999999999);
  assert.strictEqual(envInt({ X: '1' }, 'X', 1000,
    { min: 1, clampMin: 50, clampMax: 10000 }), 50);
});

console.log(`env-int-test: ${pass} passed`);
