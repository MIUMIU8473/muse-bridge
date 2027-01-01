const assert = require('assert');
const { isObj, safeRead, shapeOf, safeIsObj, UNREADABLE, tryRead,
  readStrict, snapshotFields, snapshotParams } = require('./snapshot');
let pass = 0;
const t = (name, fn) => { fn(); console.log('ok - ' + name); pass++; };

t('isObj rejects null/array/primitive, accepts plain object', () => {
  assert.strictEqual(isObj({}), true);
  assert.strictEqual(isObj(null), false);
  assert.strictEqual(isObj([]), false);
  assert.strictEqual(isObj('x'), false);
});
t('safeRead reads once, throwing getter fails closed', () => {
  let n = 0;
  const o = { get a() { n++; return 1; },
              get b() { throw new Error('secret'); } };
  assert.deepStrictEqual(safeRead(o, 'a'), { ok: true, value: 1 });
  assert.strictEqual(n, 1);
  assert.deepStrictEqual(safeRead(o, 'b'),
    { ok: false, value: undefined });
});
t('shapeOf revoked proxy is null, safeIsObj false', () => {
  const { proxy, revoke } = Proxy.revocable({}, {});
  revoke();
  assert.strictEqual(shapeOf(proxy), null);
  assert.strictEqual(safeIsObj(proxy), false);
  assert.strictEqual(safeIsObj({}), true);
  assert.strictEqual(safeIsObj([]), false);
});
t('tryRead sentinel on throwing getter, value otherwise', () => {
  assert.strictEqual(tryRead({ a: 2 }, 'a'), 2);
  assert.strictEqual(
    tryRead({ get a() { throw new Error('x'); } }, 'a'), UNREADABLE);
});
t('readStrict fixed wording, original error never echoed', () => {
  assert.strictEqual(readStrict({ a: 3 }, 'a', 'fn opts'), 3);
  assert.throws(
    () => readStrict({ get a() { throw new Error('secret'); } },
      'a', 'fn opts'),
    (e) => e instanceof TypeError &&
      e.message === 'fn opts.a unreadable');
});
t('snapshotFields reads named fields exactly once', () => {
  let n = 0;
  const o = { get a() { n++; return n; }, b: 2, c: 3 };
  assert.deepStrictEqual(snapshotFields(o, ['a', 'b'], 'fn'),
    { a: 1, b: 2 });
  assert.strictEqual(n, 1);
});
t('snapshotParams group wording: kind string and default', () => {
  assert.deepStrictEqual(snapshotParams({ a: 1 }, ['a'], 'fn'),
    { a: 1 });
  assert.throws(() => snapshotParams(null, ['a'], 'fn'),
    /fn: params object required/);
  assert.throws(() => snapshotParams([], ['a'], 'fn', 'opts'),
    /fn: opts object required/);
  assert.throws(
    () => snapshotParams({ get a() { throw new Error('s'); } },
      ['a'], 'fn', 'opts'),
    (e) => e.message === 'fn opts.a unreadable');
});
t('snapshotParams explicit message keeps visibility wording', () => {
  assert.throws(
    () => snapshotParams(null, ['a'], 'fn',
      { message: 'fn 参数必须是对象' }),
    (e) => e.message === 'fn 参数必须是对象');
  assert.deepStrictEqual(
    snapshotParams({ a: 1 }, ['a'], 'fn',
      { message: 'fn 参数必须是对象' }), { a: 1 });
});
console.log(pass + ' passed');
