const assert = require('assert');
const { topicError, isPlaceholderTopic } = require('./topic');
const vectors = require('./topic-vectors');
let n = 0; const t = (name, fn) => { fn(); console.log('ok - ' + name); n++; };
for (const [topic, placeholder] of vectors)
  t(`shared vector ${placeholder ? 'rejected' : 'accepted'}: ${topic}`,
    () => assert.strictEqual(isPlaceholderTopic(topic), placeholder));
t('missing topic rejected', () => assert.ok(topicError('')));
t('G25 guards: non-string/blank/padded/wildcard/control/length', () => {
  assert.ok(topicError(42));
  assert.ok(topicError('   '));
  assert.ok(topicError(' mb-9f27-secret'));
  assert.ok(topicError('mb-9f27-secret '));
  assert.ok(topicError('mb/+/secret'));
  assert.ok(topicError('mb/#'));
  assert.ok(topicError('mb-\u0007secret'));
  assert.ok(topicError('a'.repeat(1025)));
  assert.strictEqual(topicError('mb-9f27-secret'), null);
});

t('G44 guards: reserved $/empty level/Cf rejected, levels kept', () => {
  assert.ok(topicError('$share/group/secret'));
  assert.ok(topicError('$SYS/broker/uptime'));
  assert.ok(topicError('/mb-secret'));
  assert.ok(topicError('mb-secret/'));
  assert.ok(topicError('mb//secret'));
  assert.ok(topicError('mb\u200bsecret'));
  assert.ok(topicError('mb\ufeffsecret'));
  assert.strictEqual(topicError('mb/room/secret'), null);
  assert.strictEqual(topicError('mb-9f27-secret'), null);
});
console.log(`topic-test: ${n} passed`);
