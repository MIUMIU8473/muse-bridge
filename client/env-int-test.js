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
console.log(`env-int-test: ${pass} passed`);
