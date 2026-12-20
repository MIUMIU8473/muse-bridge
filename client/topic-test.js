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
  assert.ok(topicError(' mb-9f27-secret-42'));
  assert.ok(topicError('mb-9f27-secret-42 '));
  assert.ok(topicError('mb/+/secret'));
  assert.ok(topicError('mb/#'));
  assert.ok(topicError('mb-\u0007secret'));
  assert.ok(topicError('a'.repeat(1025)));
  assert.strictEqual(topicError('mb-9f27-secret-42'), null);
});

t('G44 guards: reserved $/empty level/Cf rejected, levels kept', () => {
  assert.ok(topicError('$share/group/secret'));
  assert.ok(topicError('$SYS/broker/uptime'));
  assert.ok(topicError('/mb-secret'));
  assert.ok(topicError('mb-secret/'));
  assert.ok(topicError('mb//secret'));
  assert.ok(topicError('mb\u200bsecret'));
  assert.ok(topicError('mb\ufeffsecret'));
  assert.strictEqual(topicError('mb/room/secret-42'), null);
  assert.strictEqual(topicError('mb-9f27-secret-42'), null);
});
t('G57 min length 16 code points, no echo', () => {
  assert.ok(topicError('a'.repeat(15)));
  assert.strictEqual(topicError('a'.repeat(16)), null);
  const short = 'short-secret';
  const err = topicError(short);
  assert.ok(/至少 16/.test(err) && !err.includes(short), err);
  // Code points, not UTF-16 units: 8 surrogate pairs = 8.
  assert.ok(topicError('\u{1f600}'.repeat(8)));
  assert.ok(topicError('a'.repeat(14) + '\u{1f600}'));
  assert.strictEqual(topicError('a'.repeat(15) + '\u{1f600}'), null);
});

t('G57 invisible chars rejected, fixed wording no echo', () => {
  for (const cp of [0x80, 0x85, 0x9f, 0xa0, 0x1680, 0x2000, 0x2007,
      0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0x034f, 0x2800,
      0xfe0f, 0xe0100]) {
    const topic = 'mb-secret-' + String.fromCodePoint(cp) + '-longenough';
    const err = topicError(topic);
    assert.ok(err && !err.includes(topic),
      'U+' + cp.toString(16) + ': ' + err);
  }
  assert.strictEqual(topicError('mb-secret-longenough-42'), null);
});
console.log(`topic-test: ${n} passed`);
