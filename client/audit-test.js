'use strict';
const fs = require('fs'), os = require('os'), path = require('path');
const assert = require('assert');
const { parseRetentionDays, visibilityLabel, createAuditLog } =
  require('./audit');

let passed = 0;
const check = (n, fn) => { fn(); passed++; console.log('ok - ' + n); };
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-audit-'));
const file = path.join(tmp, 'audit.jsonl');
const NOW = Date.parse('2026-12-16T05:00:00Z');

check('retention default 30 days, configurable, invalid rejected', () => {
  assert.strictEqual(parseRetentionDays(undefined), 30);
  assert.strictEqual(parseRetentionDays('7'), 7);
  assert.strictEqual(parseRetentionDays(0), 0);
  assert.throws(() => parseRetentionDays('-1'), />= 0/);
  assert.throws(() => parseRetentionDays('x'), />= 0/);
  assert.strictEqual(parseRetentionDays(1.5), 1.5);
  assert.strictEqual(parseRetentionDays(' 7 '), 7);
  for (const bad of [true, false, [], [7], {}, ' ', '0x10', '1e2', '+7', '.5', '7.', -1, NaN])
    assert.throws(() => parseRetentionDays(bad), /auditRetentionDays/, String(bad));
});

check('three-tier visibility labels', () => {
  assert.match(visibilityLabel('group'), /owner 可读（持有群密钥时）/);
  assert.match(visibilityLabel('project-private', true), /已开启/);
  assert.match(visibilityLabel('project-private', 'false'), /已关闭/);
  assert.match(visibilityLabel('project-private', true), /只对开启后的新消息生效/);
  assert.match(visibilityLabel('project-private', true), /仍可被 owner 解密/);
  assert.match(visibilityLabel('project-private', false), /已关闭（默认关，owner 不可读新消息；若曾开启，开启期间的旧消息仍可被 owner 解密/);
  assert.match(visibilityLabel('personal-private'), /永不含 owner/);
  assert.doesNotMatch(visibilityLabel('personal-private'), /默认/);
  assert.throws(() => visibilityLabel('dm'), /unknown/);
});

check('owner-view recorded metadata-only; body stripped', () => {
  const log = createAuditLog({ file, retentionDays: 30 });
  log.record({ type: 'owner-view', actor: 'owner', room: 'muc-3',
               mid: 'm1', body: 'SECRET BODY' }, NOW);
  const raw = fs.readFileSync(file, 'utf8');
  assert.ok(!raw.includes('SECRET BODY'));
  const [e] = log.list(NOW);
  assert.strictEqual(e.type, 'owner-view');
  assert.strictEqual(e.mid, 'm1');
  assert.strictEqual(fs.statSync(file).mode & 0o777, 0o600);
});

check('expired entries pruned on append and list (30d default)', () => {
  const log = createAuditLog({ file, retentionDays: 30 });
  log.record({ type: 'visibility-change', actor: 'mua',
               scope: 'project-private', detail: 'ownerVisible on' },
             NOW - 31 * 86400000);
  // append pruned nothing yet (old entry written after? no: prune ran
  // before push with its own now) — list at NOW must delete it.
  const entries = log.list(NOW);
  assert.ok(entries.every((e) => e.type !== 'visibility-change'));
  assert.ok(!fs.readFileSync(file, 'utf8').includes('visibility-change'));
});

check('retention configurable: 0 days keeps nothing old; MB_AUDIT=0 off', () => {
  const f2 = path.join(tmp, 'a2.jsonl');
  const log = createAuditLog({ file: f2, retentionDays: 0 });
  log.record({ type: 'owner-view', actor: 'owner' }, NOW - 1000);
  assert.deepStrictEqual(log.list(NOW), []);
  const off = createAuditLog({ file: f2, env: { MB_AUDIT: '0' } });
  assert.strictEqual(off.record({ type: 'owner-view' }, NOW), null);
  assert.deepStrictEqual(off.list(NOW), []);
});


const withChmodFailure = (fn) => {
  const origChmod = fs.chmodSync, origErr = console.error, lines = [];
  fs.chmodSync = () => { throw new Error('EPERM simulated'); };
  console.error = (...a) => lines.push(a.join(' '));
  try { fn(); } finally { fs.chmodSync = origChmod; console.error = origErr; }
  return lines.join('\n');
};

check('audit chmod 0600 failure is logged, not silent', () => {
  const log = createAuditLog({ file: path.join(tmp, 'a3.jsonl') });
  const out = withChmodFailure(() =>
    log.record({ type: 'owner-view', actor: 'owner' }, NOW));
  assert.match(out, /audit chmod/);
  assert.match(out, /EPERM simulated/);
});

fs.rmSync(tmp, { recursive: true, force: true });
console.log(`audit-test: ${passed} passed`);
