// S5 inbound-limit tests: burst allowance, refill, per-sender
// isolation, global cap, presence bucket, env config, guards.
const assert = require('assert');
const { InboundLimiter, configFromEnv, DEFAULTS,
  MAX_PRESENCE_BYTES } = require('./inbound-limit');

let pass = 0;
const ok = (name, fn) => { fn(); pass++; console.log('ok - ' + name); };

ok('legit burst passes, then per-sender limit drops', () => {
  const l = new InboundLimiter({ perSenderBurst: 5, perSenderPerSec: 1,
    globalBurst: 100, globalPerSec: 100 });
  for (let i = 0; i < 5; i++) assert.strictEqual(l.allow('mua', 0), true);
  assert.strictEqual(l.allow('mua', 0), false);
});

ok('bucket refills over time (queue retry recovers)', () => {
  const l = new InboundLimiter({ perSenderBurst: 2, perSenderPerSec: 2,
    globalBurst: 100, globalPerSec: 100 });
  assert.strictEqual(l.allow('mua', 0), true);
  assert.strictEqual(l.allow('mua', 0), true);
  assert.strictEqual(l.allow('mua', 0), false);
  assert.strictEqual(l.allow('mua', 500), true); // +1 token
  assert.strictEqual(l.allow('mua', 500), false);
});

ok('one flooding sender does not drain global for others', () => {
  const l = new InboundLimiter({ perSenderBurst: 3, perSenderPerSec: 1,
    globalBurst: 10, globalPerSec: 1 });
  for (let i = 0; i < 20; i++) l.allow('flood', 0);
  // Only the 3 admitted flood envelopes consumed global tokens.
  for (let i = 0; i < 7; i++)
    assert.strictEqual(l.allow('peer' + i, 0), true);
});

ok('global bucket caps aggregate across senders', () => {
  const l = new InboundLimiter({ perSenderBurst: 100,
    perSenderPerSec: 100, globalBurst: 4, globalPerSec: 1 });
  for (let i = 0; i < 4; i++)
    assert.strictEqual(l.allow('s' + i, 0), true);
  assert.strictEqual(l.allow('s9', 0), false);
  assert.strictEqual(l.allow(null, 0), false);
});

ok('unknown sender draws global only, mints no bucket', () => {
  const l = new InboundLimiter({ globalBurst: 2, globalPerSec: 1 });
  assert.strictEqual(l.allow(null, 0), true);
  assert.strictEqual(l.allow('', 0), true);
  assert.strictEqual(l.allow(null, 0), false);
  assert.strictEqual(l.senders.size, 0);
});

ok('presence bucket is separate and per-member', () => {
  const l = new InboundLimiter({ presenceBurst: 3, presencePerSec: 1 });
  for (let i = 0; i < 3; i++)
    assert.strictEqual(l.allowPresence('mua', 0), true);
  assert.strictEqual(l.allowPresence('mua', 0), false);
  assert.strictEqual(l.allowPresence('miumiu', 0), true);
  assert.strictEqual(l.allowPresence(null, 0), false);
  // Presence flood does not consume the message buckets.
  assert.strictEqual(l.allow('mua', 0), true);
});

ok('defaults admit a queue-flush burst', () => {
  const l = new InboundLimiter();
  for (let i = 0; i < DEFAULTS.perSenderBurst; i++)
    assert.strictEqual(l.allow('mua', 0), true);
  assert.ok(MAX_PRESENCE_BYTES >= 4096 && MAX_PRESENCE_BYTES <= 65536);
});

ok('invalid constructor values fall back, never disable', () => {
  const l = new InboundLimiter({ perSenderBurst: 0,
    perSenderPerSec: -1, globalBurst: NaN, globalPerSec: Infinity });
  assert.strictEqual(l.perSenderBurst, DEFAULTS.perSenderBurst);
  assert.strictEqual(l.perSenderPerSec, DEFAULTS.perSenderPerSec);
  assert.strictEqual(l.globalBurst, DEFAULTS.globalBurst);
  assert.strictEqual(l.globalPerSec, DEFAULTS.globalPerSec);
});

ok('env config: overrides apply, junk falls back', () => {
  const c = configFromEnv({ MB_INBOUND_BURST: '9',
    MB_INBOUND_PER_SEC: 'junk', MB_INBOUND_GLOBAL_BURST: '0' });
  assert.strictEqual(c.perSenderBurst, 9);
  assert.strictEqual(c.perSenderPerSec, DEFAULTS.perSenderPerSec);
  assert.strictEqual(c.globalBurst, DEFAULTS.globalBurst);
});

ok('sender bucket map is bounded', () => {
  const l = new InboundLimiter({ globalBurst: 100000,
    globalPerSec: 100000 });
  for (let i = 0; i < 1000; i++) l.allow('s' + i, 0);
  assert.ok(l.senders.size <= 256);
});

console.log('inbound-limit-test: ' + pass + ' passed');
