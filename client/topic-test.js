const assert = require('assert');
const { topicError, isPlaceholderTopic } = require('./topic');
const vectors = require('./topic-vectors');
let n = 0; const t = (name, fn) => { fn(); console.log('ok - ' + name); n++; };
for (const [topic, placeholder] of vectors)
  t(`shared vector ${placeholder ? 'rejected' : 'accepted'}: ${topic}`,
    () => assert.strictEqual(isPlaceholderTopic(topic), placeholder));
t('missing topic rejected', () => assert.ok(topicError('')));
console.log(`topic-test: ${n} passed`);
