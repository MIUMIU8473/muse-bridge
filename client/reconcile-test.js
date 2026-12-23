// PR-C acked-vs-landed reconciliation tests.
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');
const { parseSentLog, parseLanded, reconcile } = require('./reconcile');

let passed = 0;
const check = (name, fn) => { fn(); passed++; console.log('ok - ' + name); };
const NOW = Date.parse('2026-12-23T05:40:00Z');
const iso = (msAgo) => new Date(NOW - msAgo).toISOString();
const row = (mid, status, msAgo, extra = {}) =>
  ({ mid, status, ts: iso(msAgo), to: 'taotao', ackedBy: 'taotao', ...extra });

check('parseSentLog skips torn/malformed lines, keeps valid rows', () => {
  const text = [
    JSON.stringify({ ts: iso(1000), mid: 'a-1', to: 'taotao', status: 'acked' }),
    '{"mid":"torn"',
    JSON.stringify({ status: 'acked' }), // no mid
    '',
    JSON.stringify({ ts: iso(2000), mid: 'b-2', status: 'no-ack' }),
  ].join('\n');
  const { rows, malformed } = parseSentLog(text);
  assert.strictEqual(rows.length, 2);
  assert.strictEqual(malformed, 2);
  assert.strictEqual(rows[0].mid, 'a-1');
});

check('parseLanded accepts bare, JSON and mid= log lines', () => {
  const { landed, malformed } = parseLanded([
    'a-1',
    '{"mid":"b-2"}',
    '{"id":"c-3"}',
    '[listen] 重复消息 re-ACK mid=d-4 from=mua inbox=x.txt',
    '# comment', '', 'not a mid !!',
  ].join('\n'));
  assert.deepStrictEqual([...landed].sort(), ['a-1', 'b-2', 'c-3', 'd-4']);
  assert.strictEqual(malformed, 1);
});

check('acked+landed is clean; acked young is pending, not alert', () => {
  const r = reconcile(
    [row('a-1', 'acked', 3600e3), row('b-2', 'acked', 60e3)],
    new Set(['a-1']), { now: NOW, maxAgeMs: 15 * 60e3 });
  assert.strictEqual(r.landed.length, 1);
  assert.strictEqual(r.ackedPending.length, 1);
  assert.strictEqual(r.alert, false);
});

check('acked-not-landed over threshold alerts, oldest first', () => {
  const r = reconcile(
    [row('a-1', 'acked', 20 * 60e3), row('b-2', 'acked', 90 * 60e3)],
    new Set(), { now: NOW, maxAgeMs: 15 * 60e3 });
  assert.strictEqual(r.alert, true);
  assert.deepStrictEqual(r.ackedNotLanded.map(i => i.mid), ['b-2', 'a-1']);
});

check('last row per mid wins; no-ack/unknown never alert as acked', () => {
  const r = reconcile([
    row('a-1', 'no-ack', 3600e3), row('a-1', 'acked', 3600e3),
    row('b-2', 'no-ack', 3600e3), row('c-3', 'unknown', 3600e3),
  ], new Set(['a-1']), { now: NOW, maxAgeMs: 15 * 60e3 });
  assert.strictEqual(r.total, 3);
  assert.strictEqual(r.landed.length, 1);
  assert.strictEqual(r.noAck.length, 1);
  assert.strictEqual(r.unknown.length, 1);
  assert.strictEqual(r.alert, false);
});

check('unknown after acked still reconciles as acked (2026-12-23 race)', () => {
  // Send reported unknown to the caller, sent-log recorded the ACK.
  const r = reconcile([
    row('a-1', 'acked', 3600e3), row('a-1', 'unknown', 3600e3),
    row('b-2', 'unknown', 3600e3), row('b-2', 'acked', 3600e3),
  ], new Set(['b-2']), { now: NOW, maxAgeMs: 15 * 60e3 });
  assert.strictEqual(r.landed.length, 1);
  assert.deepStrictEqual(r.ackedNotLanded.map(i => i.mid), ['a-1']);
  assert.strictEqual(r.unknown.length, 0);
});

check('acked with unparseable ts alerts (age unknown never silences)', () => {
  const r = reconcile(
    [{ mid: 'a-1', status: 'acked', ts: 'garbage', to: 'taotao' }],
    new Set(), { now: NOW, maxAgeMs: 15 * 60e3 });
  assert.strictEqual(r.alert, true);
  assert.strictEqual(r.ackedNotLanded[0].ageMs, null);
});

check('CLI exit codes: 2 on alert, 0 clean, 1 usage', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-reconcile-'));
  try {
    const sent = path.join(dir, 'sent.jsonl');
    const landed = path.join(dir, 'landed.txt');
    fs.writeFileSync(sent, JSON.stringify(
      { ts: iso(3600e3), mid: 'a-1', to: 'taotao', status: 'acked' }) + '\n');
    fs.writeFileSync(landed, '');
    const run = (args) => {
      try {
        const out = execFileSync(process.execPath,
          [path.join(__dirname, 'reconcile.js'), ...args],
          { encoding: 'utf8' });
        return { status: 0, out };
      } catch (e) { return { status: e.status, out: String(e.stdout || '') }; }
    };
    const nowArg = ['--now', new Date(NOW).toISOString()];
    let r = run(['--sent', sent, '--landed', landed, ...nowArg]);
    assert.strictEqual(r.status, 2);
    assert.match(r.out, /ALERT acked-not-landed mid=a-1/);
    fs.writeFileSync(landed, 'a-1\n');
    r = run(['--sent', sent, '--landed', landed, ...nowArg]);
    assert.strictEqual(r.status, 0);
    r = run(['--sent', sent]);
    assert.strictEqual(r.status, 1);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

console.log('reconcile-test: ' + passed + ' passed');
