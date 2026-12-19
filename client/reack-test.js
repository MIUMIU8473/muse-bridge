const assert = require('assert');
const fs = require('fs'), path = require('path');
const { DuplicateGate, FailureLogThrottle } = require('./reack');
let pass = 0;
const t = (name, fn) => { fn(); console.log('ok - ' + name); pass++; };
const ID = 'AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE';
const ID2 = '11111111-2222-4333-8444-555555555555';
const APPR = ['miumiu', 'mua'];

t('reack first duplicate allowed, window suppresses, expiry recovers', () => {
  const g = new DuplicateGate();
  assert.strictEqual(g.allow('ack', ID, 'mua', APPR, 1000), true);
  assert.strictEqual(g.allow('ack', ID, 'mua', APPR, 1000 + 6000), false);
  assert.strictEqual(g.allow('ack', ID, 'mua', APPR, 1000 + 9999), false);
  assert.strictEqual(g.allow('ack', ID, 'mua', APPR, 1000 + 10000), true);
});
t('reack ack/read separate keys, id lowercase, from approved only', () => {
  const g = new DuplicateGate();
  assert.strictEqual(g.allow('ack', ID, 'mua', APPR, 0), true);
  assert.strictEqual(g.allow('read', ID.toLowerCase(), 'mua', APPR, 0), true);
  assert.strictEqual(g.allow('read', ID, 'mua', APPR, 1), false);
  assert.strictEqual(g.allow('ack', ID, 'mallory', APPR, 0), false);
  assert.strictEqual(g.allow('ack', ID, 'mallory', APPR, 20000), false);
  assert.strictEqual(g.allow('ack', 'not-a-uuid', 'mua', APPR, 0), false);
  assert.strictEqual(g.allow('bogus', ID, 'mua', APPR, 0), false);
  // Different sender / different id are independent keys.
  assert.strictEqual(g.allow('ack', ID, 'miumiu', APPR, 0), true);
  assert.strictEqual(g.allow('ack', ID2, 'mua', APPR, 0), true);
});
t('reack rate map bounded 1024, expired pruned before oldest-out', () => {
  const g = new DuplicateGate({ maxEntries: 3 });
  const id = n => '00000000-0000-4000-8000-' + String(n).padStart(12, '0');
  g.allow('ack', id(1), 'mua', APPR, 0);
  g.allow('ack', id(2), 'mua', APPR, 5000);
  g.allow('ack', id(3), 'mua', APPR, 5000);
  g.allow('ack', id(4), 'mua', APPR, 11000); // id(1) expired, pruned
  assert.strictEqual(g.rate.size, 3);
  assert.strictEqual(g.allow('ack', id(2), 'mua', APPR, 11001), false);
  g.allow('ack', id(5), 'mua', APPR, 11002); // none expired: oldest out
  assert.strictEqual(g.rate.size, 3);
  assert.strictEqual(g.allow('ack', id(2), 'mua', APPR, 11003), true);
});
t('digest gate binds (id,from,digest) triple and ack/read state', () => {
  const g = new DuplicateGate();
  g.record(ID, 'mua', 'ciphertext-A', { acked: true, read: false, kind: 'msg' });
  assert.deepStrictEqual(g.lookup(ID, 'mua', 'ciphertext-A'),
    { acked: true, read: false, kind: 'msg' });
  assert.strictEqual(g.lookup(ID, 'mua', 'ciphertext-B'), null); // forged text
  assert.strictEqual(g.lookup(ID, 'miumiu', 'ciphertext-A'), null); // wrong from
  assert.strictEqual(g.lookup(ID2, 'mua', 'ciphertext-A'), null); // wrong id
  // State only ever upgrades (read later sent), never downgrades.
  g.record(ID, 'mua', 'ciphertext-A', { read: true });
  assert.deepStrictEqual(g.lookup(ID, 'mua', 'ciphertext-A'),
    { acked: true, read: true, kind: 'msg' });
  g.record(ID, 'mua', 'ciphertext-A', {});
  assert.deepStrictEqual(g.lookup(ID, 'mua', 'ciphertext-A'),
    { acked: true, read: true, kind: 'msg' });
  // Id case variant must miss (inner binding is case-exact).
  assert.strictEqual(g.lookup(ID.toLowerCase(), 'mua', 'ciphertext-A'), null);
  // group-key entries carry their kind so callers never fast-path them.
  g.record(ID2, 'mua', 'dist-A', { acked: true, kind: 'group-key' });
  assert.strictEqual(g.lookup(ID2, 'mua', 'dist-A').kind, 'group-key');
});
t('digest map LRU bounded, hit refreshes retention', () => {
  const g = new DuplicateGate({ maxEntries: 2 });
  const id = n => '00000000-0000-4000-8000-' + String(n).padStart(12, '0');
  g.record(id(1), 'mua', 'a', { acked: true });
  g.record(id(2), 'mua', 'b', { acked: true });
  assert.ok(g.lookup(id(1), 'mua', 'a')); // refresh id(1)
  g.record(id(3), 'mua', 'c', { acked: true }); // evicts id(2)
  assert.ok(g.lookup(id(1), 'mua', 'a'));
  assert.strictEqual(g.lookup(id(2), 'mua', 'b'), null);
  assert.strictEqual(g.delivered.size, 2);
});
t('failure log throttle: first immediate, count summary, success reset', () => {
  const lines = [];
  const th = new FailureLogThrottle({ log: s => lines.push(s) });
  assert.strictEqual(th.report('daemon-group|X', 'fail X', 0), true);
  assert.strictEqual(th.report('daemon-group|X', 'fail X', 1000), false);
  assert.strictEqual(th.report('daemon-group|X', 'fail X', 2000), false);
  assert.strictEqual(th.report('daemon-pairwise|X', 'fail X', 2000), true);
  assert.strictEqual(lines.length, 2);
  // After the 60 s window the next failure carries the count.
  assert.strictEqual(th.report('daemon-group|X', 'fail X', 60000), true);
  assert.ok(lines[2].includes('抑制同类失败 2 条'), lines[2]);
  // Success reset summarizes suppressed, then first failure logs again.
  th.report('daemon-group|X', 'fail X', 61000);
  th.report('daemon-group|X', 'fail X', 62000);
  th.reset('daemon-group|');
  assert.ok(lines[lines.length - 1].includes('抑制同类失败 2 条'));
  assert.strictEqual(th.report('daemon-group|X', 'fail X', 63000), true);
  // Reset with nothing suppressed stays silent.
  const n = lines.length;
  th.reset('daemon-group|');
  assert.strictEqual(lines.length, n);
});
// Source-level wiring guard (daemon/listen mirror): the group
// duplicate fast path must consult the digest gate before any
// publish, and a digest miss must fall through to verification.
t('daemon/listen group duplicate goes through digest gate first', () => {
  for (const f of ['daemon.js', 'listen.js']) {
    const src = fs.readFileSync(path.join(__dirname, f), 'utf8');
    assert.ok(src.includes("require('./reack')"), f + ' imports reack');
    const gi = src.indexOf('function handleGroup');
    const seg = src.slice(gi, gi + 6000);
    const lookupAt = seg.indexOf('dupGate.lookup');
    const verifyAt = seg.indexOf('handleGroupEnvelope');
    assert.ok(lookupAt >= 0 && verifyAt > lookupAt,
      f + ' digest lookup precedes verify fallback');
    assert.ok(src.includes('dupGate.allow'), f + ' rate-limits replies');
    assert.ok(src.includes('FailureLogThrottle'), f + ' throttles failure logs');
    // Verified-duplicate branch replies without re-delivering:
    // no inbox write between the wasDuplicate check and its return.
    const vd = Math.max(seg.indexOf('if (wasDuplicate) {', seg.indexOf('handleGroupEnvelope')), seg.indexOf('if(wasDuplicate){', seg.indexOf('handleGroupEnvelope')));
    const vdSeg = seg.slice(vd, seg.indexOf('return;', vd));
    assert.ok(vd >= 0 && vdSeg.includes('replyGroupDuplicate') &&
      !vdSeg.includes('writeInbox') && !vdSeg.includes('deliver('),
      f + ' verified duplicate reply-only, no re-deliver');
    // group-key never fast-paths: only kind msg entries reply early.
    assert.ok(seg.includes("entry.kind === 'msg'") ||
      seg.includes('entry.kind===\'msg\''), f + ' group-key not fast-pathed');
  }
});
console.log(`reack-test: ${pass} passed`);
