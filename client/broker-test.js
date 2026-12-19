const assert = require('assert');
const { isPlaceholderBroker, brokerError, resolveBroker, DEFAULT_BROKER, brokerErrLabel } = require('./broker');
for (const [broker, placeholder] of require('./broker-vectors'))
  assert.strictEqual(isPlaceholderBroker(broker), placeholder, broker);
assert.ok(brokerError('wss://broker.example.com/mqtt'));
assert.strictEqual(brokerError('wss://broker.emqx.io:8084/mqtt'), null);
assert.strictEqual(resolveBroker({}), DEFAULT_BROKER);
assert.throws(() => resolveBroker({ MB_BROKER: 'wss://broker.example.com/mqtt' }), /占位/);
assert.strictEqual(resolveBroker({ MB_BROKER: 'wss://broker.emqx.io:8084/mqtt' }),
  'wss://broker.emqx.io:8084/mqtt');
console.log('ok - placeholder broker shared vectors + resolve');
const fake = Object.assign(
  new Error('connect wss://user:pasted-secret@host/mqtt failed'),
  { code: 'ECONNREFUSED' });
assert.strictEqual(brokerErrLabel(fake), 'ECONNREFUSED');
assert.ok(!brokerErrLabel(fake).includes('pasted-secret'));
assert.strictEqual(brokerErrLabel(new Error('wss://user:pasted-secret@host')),
  'Error');
console.log('ok - brokerErrLabel code/name only, credentials not echoed');
console.log('broker-test: 2 passed');
