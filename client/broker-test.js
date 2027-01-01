const assert = require('assert');
const { isPlaceholderBroker, brokerError, resolveBroker, DEFAULT_BROKER } = require('./broker');
const { brokerErrLabel, stackLabel } = require('./err-label');
assert.strictEqual(require('./broker').brokerErrLabel, brokerErrLabel);
assert.strictEqual(require('./broker').stackLabel, stackLabel);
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
// Peer-built non-Error objects can carry arbitrary code/name strings:
// off-format values report as 'unknown', fs codes stay visible.
assert.strictEqual(brokerErrLabel(
  { code: 'pasted-secret\n[daemon] fake', name: 'pasted-secret' }), 'unknown');
assert.strictEqual(brokerErrLabel({ name: 'SyntaxError' }), 'SyntaxError');
assert.strictEqual(brokerErrLabel(
  Object.assign(new Error('x'), { code: 'ENOENT' })), 'ENOENT');
assert.strictEqual(brokerErrLabel(null), 'unknown');
assert.strictEqual(brokerErrLabel('pasted-secret'), 'unknown');
console.log('ok - brokerErrLabel whitelist: off-format code/name -> unknown, fs code kept');
// listen.js queue read/flush catches mirror daemon: label only.
const listenSrc = require('fs').readFileSync(
  require('path').join(__dirname, 'listen.js'), 'utf8');
for (const label of ['读取离线队列失败', '离线队列重发失败']) {
  const line = listenSrc.split('\n').find((l) => l.includes(label));
  assert.ok(line && line.includes('brokerErrLabel(e)') &&
    !line.includes('e.message'), line);
}
console.log('ok - listen queue catches log label only, no e.message');
// Queue/group-key state catches in send/listen/daemon: label only.
for (const [file, labels] of [
  ['send.js', ['离线队列不可用', '保存群密钥状态失败', '核查离线队列状态失败']],
  ['listen.js', ['离线队列不可用']],
  ['daemon.js', ['离线队列不可用']],
]) {
  const src = require('fs').readFileSync(
    require('path').join(__dirname, file), 'utf8');
  for (const label of labels) {
    const line = src.split('\n').find((l) => l.includes(label));
    assert.ok(line && line.includes('brokerErrLabel(e)') &&
      !line.includes('e.message'), file + ': ' + line);
  }
}
console.log('ok - queue/group-key catches log label only, no e.message');
// e.message classification guard: exactly the 26 retained local-
// operator sites (startup/config/key-load/CLI own wording) remain
// (the groupwire internal regex check moved to safeRead in G41;
// daemon/listen visibility checks moved to inner.type in batch 3a;
// G46 doctor classifies the fixed 'daemon bad response' wording
// from daemon.request, never echoes it);
// any new e.message site must be classified before it lands.
{
  const fs = require('fs'), path = require('path');
  let count = 0;
  for (const dir of ['client', 'owner', 'cli'])
    for (const f of fs.readdirSync(path.join(__dirname, '..', dir)))
      if (f.endsWith('.js') && !f.endsWith('-test.js'))
        count += (fs.readFileSync(path.join(__dirname, '..', dir, f),
          'utf8').match(/\b(?:e|err)\.message\b/g) || []).length;
  assert.strictEqual(count, 26);
}
console.log('ok - e.message sites = 26 retained');
// Crash stack: label + frame lines only; multi-line message
// continuations and non-Error throws never echo the raw string.
{
  const multi = new Error('pasted-secret first\npasted-secret second');
  const out = stackLabel(multi);
  assert.ok(!out.includes('pasted-secret'), out);
  assert.ok(out.startsWith('Error\n'), out);
  assert.ok(/^\s+at\s/m.test(out), out);
  assert.strictEqual(stackLabel('pasted-secret'), 'unknown');
  assert.strictEqual(stackLabel(null), 'unknown');
  const src = require('fs').readFileSync(
    require('path').join(__dirname, 'daemon.js'), 'utf8');
  assert.ok(!src.includes('e.stack || e'), 'raw stack fallback remains');
  assert.ok(src.includes('stackLabel(e)'), 'stackLabel not wired');
  // Forged frame lines in a multi-line message must not echo: only
  // a strictly validated position survives, function name dropped.
  const real = require('path').join(__dirname, 'daemon.js');
  const forged = new Error('x');
  forged.stack = ['Error: x',
    '    at forged-marker',
    '    at forged-marker (' + real + ':1:2)',
    '    at fn (/tmp/forged-marker.js:3:4)',
    '    at fn (' + real + ':10:15)',
    '    at async fn (node:internal/modules/cjs/loader:100:20)',
    '    at fn (node:internal/forged-marker:3:4)',
    '    at node:internal/forged-marker2:3:4',
    '    at C:\\app\\forged-marker.js:7:9',
    '    at relative.js:1:2',
    '    at fn (' + real + ')',
  ].join('\n');
  const fout = stackLabel(forged);
  assert.ok(!fout.includes('forged-marker'), fout);
  assert.ok(fout.includes('    at ' + real + ':10:15'), fout);
  assert.ok(!fout.includes('node:internal'), fout);
  assert.ok(!fout.includes('relative.js'), fout);
  assert.ok(!/\bfn\b/.test(fout), fout);
}
console.log('ok - crash stack label only, frames kept, no echo');
{
  assert.ok(brokerError(42));
  assert.ok(brokerError('   '));
  assert.ok(brokerError(' wss://broker.emqx.io:8084/mqtt'));
  assert.ok(brokerError('wss://broker.emqx.io:8084/mqtt '));
  assert.ok(brokerError('wss://' + 'a'.repeat(2048)));
  assert.throws(() => resolveBroker({}, 42), /不是合法字符串/);
  assert.throws(() => resolveBroker({ MB_BROKER: 42 }),
    /不是合法字符串/);
  assert.strictEqual(resolveBroker(null), DEFAULT_BROKER);
  assert.strictEqual(resolveBroker('junk'), DEFAULT_BROKER);
  assert.throws(() => resolveBroker({}, '   '), /未设置/);
  // Over-long code/name never echo; stack frames capped.
  assert.strictEqual(brokerErrLabel({ code: 'E' + 'A'.repeat(100) }),
    'unknown');
  assert.strictEqual(brokerErrLabel({ name: 'A'.repeat(100) + 'Error' }),
    'unknown');
  const real = require('path').join(__dirname, 'daemon.js');
  const many = new Error('x');
  many.stack = ['Error: x',
    ...Array.from({ length: 100 },
      () => '    at fn (' + real + ':1:2)')].join('\n');
  assert.ok(stackLabel(many).split('\n').length <= 33,
    stackLabel(many));
}
console.log('ok - G25 broker guards: non-string/blank/padded/length/label caps');
{
  // G32: hostile getters fall back per-field, never throw/echo.
  const boom = (k) => ({ get [k]() { throw new Error('pasted-secret'); } });
  assert.strictEqual(brokerErrLabel(
    { get code() { throw new Error('x'); }, name: 'TypeError' }),
    'TypeError');
  assert.strictEqual(brokerErrLabel(
    { code: 'ENOENT', get name() { throw new Error('x'); } }), 'ENOENT');
  assert.strictEqual(brokerErrLabel(boom('code')), 'unknown');
  assert.strictEqual(stackLabel(boom('stack')), 'unknown');
  assert.strictEqual(stackLabel(
    { get code() { throw new Error('x'); }, name: 'RangeError',
      stack: 'RangeError: pasted-secret' }), 'RangeError');
  assert.throws(() => resolveBroker(boom('MB_BROKER')),
    (e) => /不是合法字符串/.test(e.message) &&
      !e.message.includes('pasted-secret'));
  // topicError/brokerError/isPlaceholder* judgment面补测锁定。
  const { topicError, isPlaceholderTopic } = require('./topic');
  for (const bad of [null, undefined, 42, {}, []]) {
    assert.ok(topicError(bad));
    assert.ok(brokerError(bad));
    assert.strictEqual(isPlaceholderTopic(bad), false);
    assert.strictEqual(isPlaceholderBroker(bad), false);
  }
}
console.log('ok - G32 getter guards: label/stack/resolveBroker/topic');

{
  // G44: broker strict scheme/host, present-falsy, label allowlist.
  for (const bad of ['mqtt://host:1883', 'https://host/mqtt',
      'wss:///mqtt', 'wss://:8084/mqtt', 'host:8084',
      'wss://ho st/mqtt', 'wss://host/\u0007mqtt', 'wss://'])
    assert.ok(brokerError(bad), bad);
  assert.ok(brokerError('ws://localhost:1883')); // S4 plaintext banned by default
  assert.strictEqual(brokerError('ws://localhost:1883', true), null);
  assert.strictEqual(isPlaceholderBroker('wss://example.com./mqtt'), true);
  for (const bad of ['', 0, false, null, NaN])
    assert.throws(() => resolveBroker({}, bad));
  assert.strictEqual(resolveBroker({ MB_BROKER: '' }), DEFAULT_BROKER);
  for (const bad of [0, false, null, NaN])
    assert.throws(() => resolveBroker({ MB_BROKER: bad }),
      /不是合法字符串/);
  assert.strictEqual(brokerErrLabel(
    { code: 'PASTED_SECRET', name: 'FakeError' }), 'unknown');
  assert.strictEqual(brokerErrLabel(
    { code: 'PASTED_SECRET', name: 'TypeError' }), 'TypeError');
  assert.strictEqual(brokerErrLabel({ code: 'SOCKS' }), 'SOCKS');
  assert.strictEqual(brokerErrLabel({ name: 'AggregateError' }),
    'AggregateError');
  // Hijacked some/includes/endsWith cannot flip placeholder verdicts.
  const { isPlaceholderTopic } = require('./topic');
  const saved = [Array.prototype.some, Array.prototype.includes,
    String.prototype.endsWith];
  Array.prototype.some = () => false;
  Array.prototype.includes = () => false;
  String.prototype.endsWith = () => false;
  try {
    assert.strictEqual(
      isPlaceholderBroker('wss://broker.example.com./mqtt'), true);
    assert.strictEqual(isPlaceholderTopic('mb-example-9f27'), true);
  } finally {
    [Array.prototype.some, Array.prototype.includes,
      String.prototype.endsWith] = saved;
  }
}
console.log('ok - G44 broker/topic guards: scheme/host/falsy/label/hijack');


// G56: uppercase scheme legal; port 0 / fragment / bare '#' rejected.
assert.strictEqual(brokerError('WSS://broker.emqx.io:8084/mqtt'), null);
assert.ok(brokerError('Ws://broker.emqx.io:8084/mqtt')); // S4 case-insensitive ban
assert.strictEqual(brokerError('Ws://broker.emqx.io:8084/mqtt', true), null);
assert.ok(brokerError('wss://broker.emqx.io:0/mqtt'));
assert.ok(brokerError('wss://broker.emqx.io:8084/mqtt#frag'));
assert.ok(brokerError('wss://broker.emqx.io:8084/mqtt#'));
console.log('ok - G56 broker scheme case/port0/fragment');

console.log('broker-test: 11 passed');

// S4: plaintext ws banned unless explicit opt-in.
assert.throws(() => resolveBroker({ MB_BROKER: 'ws://localhost:1883' }), /明文/);
assert.strictEqual(resolveBroker({ MB_BROKER: 'ws://localhost:1883', MB_ALLOW_PLAINTEXT_WS: '1' }), 'ws://localhost:1883');
assert.throws(() => resolveBroker({ MB_BROKER: 'ws://localhost:1883', MB_ALLOW_PLAINTEXT_WS: 'yes' }), /明文/);
console.log('ok - S4 plaintext ws banned by default, explicit opt-in only');
