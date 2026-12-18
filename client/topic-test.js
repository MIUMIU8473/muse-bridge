const assert = require('assert');
const { topicError } = require('./topic');
let n = 0; const t = (name, fn) => { fn(); console.log('ok - ' + name); n++; };
t('placeholder replace-with rejected', () => assert.ok(topicError('replace-with-shared-secret-topic')));
t('placeholder angle brackets rejected', () => assert.ok(topicError('<your-topic>')));
t('real topic accepted', () => assert.strictEqual(topicError('mb-9f27-secret'), null));
t('missing topic rejected', () => assert.ok(topicError('')));
console.log(`topic-test: ${n} passed`);
