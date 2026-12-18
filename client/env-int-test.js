const assert = require('assert');
const { envInt } = require('./env-int');
const { maxAgeFromEnv, innerMaxAgeFromEnv, DEFAULT_MAX_AGE_MS, DEFAULT_INNER_MAX_AGE_MS } = require('./envelope');
let pass = 0;
const t = (name, fn) => { fn(); console.log('ok - ' + name); pass++; };
t('envInt unset uses default silently', () => assert.strictEqual(envInt({}, 'X', 7), 7));
t('envInt literal zero accepted', () => assert.strictEqual(envInt({ X: '0' }, 'X', 7), 0));
t('envInt 0abc falls back (no fail-open)', () => assert.strictEqual(envInt({ X: '0abc' }, 'X', 7), 7));
t('envInt trailing unit falls back', () => assert.strictEqual(envInt({ X: '120s' }, 'X', 7), 7));
t('envInt empty falls back', () => assert.strictEqual(envInt({ X: '' }, 'X', 7), 7));
t('envInt negative falls back', () => assert.strictEqual(envInt({ X: '-5' }, 'X', 7), 7));
t('envInt float falls back', () => assert.strictEqual(envInt({ X: '1.5' }, 'X', 7), 7));
t('envInt huge unsafe falls back', () => assert.strictEqual(envInt({ X: '99999999999999999999' }, 'X', 7), 7));
t('envInt below min falls back', () => assert.strictEqual(envInt({ X: '0' }, 'X', 7, { min: 1 }), 7));
t('envInt leading zeros ok', () => assert.strictEqual(envInt({ X: '007' }, 'X', 7), 7));
t('maxAge 0abc keeps replay window', () =>
  assert.strictEqual(maxAgeFromEnv({ MB_MAX_AGE_MS: '0abc' }), DEFAULT_MAX_AGE_MS));
t('innerMaxAge 0abc keeps window', () =>
  assert.strictEqual(innerMaxAgeFromEnv({ MB_INNER_MAX_AGE_MS: '0abc' }), DEFAULT_INNER_MAX_AGE_MS));
t('maxAge literal 0 still disables', () =>
  assert.strictEqual(maxAgeFromEnv({ MB_MAX_AGE_MS: '0' }), 0));
console.log(`env-int-test: ${pass} passed`);
