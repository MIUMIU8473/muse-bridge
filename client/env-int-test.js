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
  const r = spawn('doctor.js', [], { MB_TOPIC: 'test-topic',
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

console.log(`env-int-test: ${pass} passed`);
