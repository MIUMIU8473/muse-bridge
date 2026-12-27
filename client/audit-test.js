'use strict';
const fs = require('fs'), os = require('os'), path = require('path');
const assert = require('assert');
const { parseRetentionDays, visibilityLabel, createAuditLog, defaultAuditFile,
  MAX_ENTRIES, AUDIT_FUTURE_SKEW_MS } = require('./audit');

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
               mid: '11111111-1111-4111-8111-111111111111', body: 'SECRET BODY' }, NOW);
  const raw = fs.readFileSync(file, 'utf8');
  assert.ok(!raw.includes('SECRET BODY'));
  const [e] = log.list(NOW);
  assert.strictEqual(e.type, 'owner-view');
  assert.strictEqual(e.mid, '11111111-1111-4111-8111-111111111111');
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

check('chmod failure logs with context, record still lands; wide tmp fixed', () => {
  const f3 = path.join(tmp, 'a3.jsonl');
  const log = createAuditLog({ file: f3, retentionDays: 30 });
  // Pre-existing wide tmp: writeFileSync mode is ignored, chmod must
  // tighten it before rename so the final file is 0600.
  const wideTmp = f3 + '.tmp-' + process.pid;
  fs.writeFileSync(wideTmp, 'stale', { mode: 0o644 });
  fs.chmodSync(wideTmp, 0o644);
  log.record({ type: 'owner-view', actor: 'owner' }, NOW);
  assert.strictEqual(fs.statSync(f3).mode & 0o777, 0o600);
  // Simulated chmod failure: visible log with path, no throw, entry
  // still recorded, no body in the log line.
  const lines = [], realChmod = fs.chmodSync, realErr = console.error;
  fs.chmodSync = () => { throw Object.assign(
    new Error('operation not permitted'), { code: 'EPERM' }); };
  console.error = (s) => lines.push(String(s));
  try {
    log.record({ type: 'owner-view', actor: 'owner', body: 'SECRET' },
      NOW);
  } finally { fs.chmodSync = realChmod; console.error = realErr; }
  assert.strictEqual(lines.length, 1);
  assert.match(lines[0], /audit 文件 chmod 0600 失败/);
  assert.ok(lines[0].includes(f3), lines[0]);
  assert.ok(!lines[0].includes('SECRET'), lines[0]);
  assert.strictEqual(log.list(NOW).length, 2);
});

check('corrupt lines + invalid ts logged with count before write-back drop', () => {
  const f4 = path.join(tmp, 'audit-corrupt.jsonl');
  const lines = [];
  const log = createAuditLog({ file: f4, retentionDays: 30,
    log: (s) => lines.push(String(s)) });
  fs.writeFileSync(f4, [
    JSON.stringify({ ts: new Date(NOW).toISOString(), type: 'owner-view' }),
    '{broken SECRET-LINE',
    JSON.stringify({ ts: 'not-a-date', type: 'owner-view' }),
    '{also broken',
  ].join('\n') + '\n');
  const entries = log.list(NOW);
  assert.strictEqual(entries.length, 1);
  assert.strictEqual(lines.length, 2);
  assert.match(lines[0], /2 行损坏/);
  assert.ok(lines[0].includes(f4), lines[0]);
  assert.match(lines[1], /1 条记录时间戳无效/);
  assert.ok(!lines.join('\n').includes('SECRET-LINE'), lines.join('\n'));
  // write-back dropped the damage: next read is clean and silent
  assert.strictEqual(log.list(NOW).length, 1);
  assert.strictEqual(lines.length, 2);
  // log failure must not silently drop data: if the warning cannot
  // be emitted, list throws before writeAll and the file is untouched
  const damaged = JSON.stringify(
    { ts: new Date(NOW).toISOString(), type: 'owner-view' }) +
    '\n{broken again\n';
  fs.writeFileSync(f4, damaged);
  const badLog = createAuditLog({ file: f4, retentionDays: 30,
    log: () => { throw new Error('log sink down'); } });
  assert.throws(() => badLog.list(NOW), /log sink down/);
  assert.strictEqual(fs.readFileSync(f4, 'utf8'), damaged);
});

check('pre-planted pid-tmp symlink/wide tmp not followed (random suffix)', () => {
  if (process.platform === 'win32') { console.log('skip (win32, symlink): ' + __filename); return; }
  const f5 = path.join(tmp, 'audit-symlink.jsonl');
  const victim = path.join(tmp, 'victim.txt');
  fs.writeFileSync(victim, 'original');
  fs.symlinkSync(victim, f5 + '.tmp-' + process.pid);
  const log = createAuditLog({ file: f5, retentionDays: 30 });
  log.record({ type: 'owner-view', actor: 'owner' }, NOW);
  assert.strictEqual(fs.readFileSync(victim, 'utf8'), 'original',
    'symlink target untouched');
  assert.strictEqual(fs.statSync(f5).mode & 0o777, 0o600);
  assert.strictEqual(log.list(NOW).length, 1);
});

check('fsync failure removes tmp, old audit file untouched', () => {
  const f6 = path.join(tmp, 'audit-fsync.jsonl');
  const log = createAuditLog({ file: f6, retentionDays: 30 });
  log.record({ type: 'owner-view', actor: 'owner' }, NOW);
  const before = fs.readFileSync(f6, 'utf8');
  const realFsync = fs.fsyncSync;
  fs.fsyncSync = () => { throw Object.assign(
    new Error('simulated fsync failure'), { code: 'EIO' }); };
  try {
    assert.throws(
      () => log.record({ type: 'owner-view', actor: 'owner' }, NOW),
      /simulated fsync failure/);
  } finally { fs.fsyncSync = realFsync; }
  assert.strictEqual(fs.readFileSync(f6, 'utf8'), before);
  assert.deepStrictEqual(
    fs.readdirSync(tmp).filter((f) => f.startsWith('audit-fsync.jsonl.tmp-')),
    []);
});

fs.rmSync(tmp, { recursive: true, force: true });

check('unknown scope error names field only, raw value not echoed', () => {
  let err = null;
  try { visibilityLabel('pasted-secret-scope', false); } catch (e) { err = e; }
  assert.ok(err && /unknown visibility scope/.test(err.message),
    err && err.message);
  assert.ok(!err.message.includes('pasted-secret'), err.message);
});

check('whitelist: nested body/key/detail/ts never land, caps hold', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-audit-wl-'));
  const f = path.join(dir, 'audit.jsonl');
  const log = createAuditLog({ file: f, retentionDays: 99999,
    maxEntries: 3 });
  assert.strictEqual(log.retentionDays, 3650); // clamped
  const entry = log.record({ type: 'owner-view', actor: 'owner',
    room: 'muc-3', mid: '11111111-1111-4111-8111-111111111111', ownerVisible: true,
    ts: '2999-01-01T00:00:00.000Z', detail: 'SECRET DETAIL',
    nested: { body: 'SECRET BODY', key: 'SECRET KEY' },
    token: 'SECRET TOKEN', body: 'SECRET2' }, NOW);
  assert.strictEqual(entry.ts, new Date(NOW).toISOString());
  const raw = fs.readFileSync(f, 'utf8');
  for (const secret of ['SECRET', '2999', 'nested', 'token', 'detail'])
    assert.ok(!raw.includes(secret), secret);
  assert.deepStrictEqual(Object.keys(JSON.parse(raw)).sort(),
    ['actor', 'mid', 'ownerVisible', 'room', 'ts', 'type']);
  // Non-boolean ownerVisible / non-string fields dropped.
  log.record({ type: 'visibility-change', actor: 42,
    ownerVisible: 'true' }, NOW);
  const second = log.list(NOW)[1];
  assert.strictEqual('actor' in second, false);
  assert.strictEqual('ownerVisible' in second, false);
  // Value shapes: newline forgery in id fields, non-UUID mid and
  // non-enum scope never land.
  const forged = log.record({ type: 'owner-view',
    actor: 'owner\n{"type":"forged"}', room: 'muc-3\nx',
    from: 'a b', peer: '../etc', mid: 'not-a-uuid',
    scope: 'everything' }, NOW);
  assert.deepStrictEqual(Object.keys(forged).sort(), ['ts', 'type']);
  assert.ok(!fs.readFileSync(f, 'utf8').includes('forged'));
  // Entry cap: newest kept.
  for (let i = 0; i < 5; i++)
    log.record({ type: 'owner-view', actor: 'owner', mid: '11111111-1111-4111-8111-11111111111' + i },
      NOW + i);
  const capped = log.list(NOW + 10);
  assert.strictEqual(capped.length, 3);
  assert.strictEqual(capped[2].mid, '11111111-1111-4111-8111-111111111114');
  // Pre-whitelist history is re-sanitized on the next write.
  fs.writeFileSync(f, JSON.stringify({ ts: new Date(NOW).toISOString(),
    type: 'owner-view', actor: 'owner',
    nested: { body: 'OLD SECRET' } }) + '\n');
  log.record({ type: 'owner-view', actor: 'owner' }, NOW);
  assert.ok(!fs.readFileSync(f, 'utf8').includes('OLD SECRET'));
  fs.rmSync(dir, { recursive: true, force: true });
});

check('G13: audit direct-construction + now guards', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'audit-g13-'));
  const f = path.join(dir, 'audit.jsonl');
  // opts non-object / file illegal / log non-function: no throw.
  assert.ok(createAuditLog(null).file);
  assert.ok(createAuditLog({ file: 42 }).file.endsWith('audit.jsonl'));
  const log = createAuditLog({ file: f, log: 'x' });
  log.record({ type: 'owner-view', actor: 'owner' }, NOW);
  // list with NaN/Infinity/huge now must not delete history.
  for (const bad of [NaN, Infinity, -Infinity, 1e20, -1e20]) {
    assert.strictEqual(log.list(bad).length, 1, String(bad));
    assert.ok(fs.readFileSync(f, 'utf8').includes('owner-view'));
  }
  // record with bad now stamps a real ts, entry kept.
  const e = log.record({ type: 'owner-view', actor: 'owner' }, NaN);
  assert.ok(Number.isFinite(Date.parse(e.ts)));
  // Throwing log is NOT isolated (existing contract): warning
  // failure throws before write-back, damaged file untouched.
  fs.appendFileSync(f, 'not json\n');
  const damaged = fs.readFileSync(f, 'utf8');
  const log2 = createAuditLog({ file: f,
    log: () => { throw new Error('log boom'); } });
  assert.throws(() => log2.list(NOW), /log boom/);
  assert.strictEqual(fs.readFileSync(f, 'utf8'), damaged);
  fs.rmSync(dir, { recursive: true, force: true });
});

check('G31 audit guards: TypeError wording, env/file defaults', () => {
  assert.throws(() => parseRetentionDays('x'), TypeError);
  assert.throws(() => visibilityLabel('dm'), TypeError);
  assert.throws(() => visibilityLabel(null), TypeError);
  const dflt = defaultAuditFile({});
  assert.strictEqual(defaultAuditFile(null), dflt);
  assert.strictEqual(defaultAuditFile(42), dflt);
  assert.strictEqual(defaultAuditFile({ MB_AUDIT_FILE: 42 }), dflt);
  assert.strictEqual(defaultAuditFile({ MB_AUDIT_FILE: '/x/a.jsonl' }), '/x/a.jsonl');
  const f = path.join(tmp, 'g31.jsonl');
  assert.ok(createAuditLog(null));
  assert.ok(createAuditLog(42));
  assert.strictEqual(createAuditLog({ file: 42 }).file, dflt);
  assert.ok(createAuditLog({ file: f, retentionDays: 30 }));
  assert.throws(() => createAuditLog({ file: f, retentionDays: 'x' }), TypeError);
});

// G39 getter/snapshot guards. counting(): each listed field
// returns vals[0], vals[1], ... (last repeats) and counts reads;
// a correct snapshot reads exactly once and judges/stores vals[0].
function counting(obj, seqs) {
  const counts = {};
  const o = { ...obj };
  for (const [k, vals] of Object.entries(seqs)) {
    counts[k] = 0;
    Object.defineProperty(o, k, { enumerable: true,
      get() { return vals[Math.min(counts[k]++, vals.length - 1)]; } });
  }
  return { o, counts };
}
function throwing(obj, field) {
  const o = { ...obj };
  Object.defineProperty(o, field, { enumerable: true,
    get() { throw new Error('pasted-secret-getter'); } });
  return o;
}
const noEchoType = (fn, re) => assert.throws(fn,
  (e) => e instanceof TypeError && re.test(e.message) &&
    !e.message.includes('pasted-secret') && !/revoked/.test(e.message));
const revoked = () => {
  const r = Proxy.revocable({}, {}); r.revoke(); return r.proxy;
};

check('G39 record snapshots 8 fields once, extra fields zero-read', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'audit-g39-'));
  const f = path.join(dir, 'audit.jsonl');
  const log = createAuditLog({ file: f, retentionDays: 30 });
  const mid = '11111111-1111-4111-8111-111111111111';
  const { o, counts } = counting({}, {
    type: ['owner-view', 'SECRET-TYPE'], actor: ['owner', 'SECRET'],
    room: ['muc-3', 'SECRET'], from: ['mua', 'SECRET'],
    peer: ['taotao', 'SECRET'], scope: ['group', 'SECRET-SCOPE'],
    mid: [mid, 'SECRET'], ownerVisible: [true, { body: 'SECRET-BODY' }],
    body: ['SECRET-EXTRA'], ts: ['2999-01-01T00:00:00.000Z'] });
  const entry = log.record(o, NOW);
  for (const k of ['type', 'actor', 'room', 'from', 'peer', 'scope',
      'mid', 'ownerVisible'])
    assert.strictEqual(counts[k], 1, k + ' read once');
  assert.strictEqual(counts.body, 0, 'extra body zero-read');
  assert.strictEqual(counts.ts, 0, 'caller ts zero-read');
  assert.deepStrictEqual(entry, { ts: new Date(NOW).toISOString(),
    type: 'owner-view', actor: 'owner', room: 'muc-3', from: 'mua',
    peer: 'taotao', scope: 'group', mid, ownerVisible: true });
  assert.ok(!fs.readFileSync(f, 'utf8').includes('SECRET'));
  // Illegal first value dropped even if a second read would pass.
  const bad = counting({ type: 'owner-view' }, {
    actor: ['a b', 'owner'], scope: ['bogus', 'group'],
    mid: ['not-a-uuid', mid], ownerVisible: ['true', true] });
  assert.deepStrictEqual(Object.keys(log.record(bad.o, NOW)).sort(),
    ['ts', 'type']);
  fs.rmSync(dir, { recursive: true, force: true });
});

check('G39 record type unreadable/illegal: needs type, no write', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'audit-g39-'));
  const f = path.join(dir, 'audit.jsonl');
  const log = createAuditLog({ file: f, retentionDays: 30 });
  const needsType = (fn) => assert.throws(fn,
    (e) => e.message === 'audit event needs type' &&
      !e.message.includes('pasted-secret'));
  // Throwing type getter: optional fields not read, no file.
  const t = counting({}, { actor: ['owner'] });
  Object.defineProperty(t.o, 'type', { enumerable: true,
    get() { throw new Error('pasted-secret-getter'); } });
  needsType(() => log.record(t.o, NOW));
  assert.strictEqual(t.counts.actor, 0);
  for (const bad of ['', 'SECRET', 'Owner-View', 'owner_view', 42,
      null, undefined, true, 'a'.repeat(65)])
    needsType(() => log.record({ type: bad, actor: 'owner' }, NOW));
  for (const bad of [null, undefined, 42, 'owner-view', revoked()])
    needsType(() => log.record(bad, NOW));
  assert.strictEqual(fs.existsSync(f), false, 'nothing written');
  // Optional field unreadable: that field dropped, rest land.
  for (const field of ['actor', 'room', 'from', 'peer', 'scope',
      'mid', 'ownerVisible']) {
    const e = log.record(throwing(
      { type: 'owner-view', actor: 'owner' }, field), NOW);
    assert.strictEqual(field in e, false, field + ' dropped');
    if (field !== 'actor') assert.strictEqual(e.actor, 'owner');
  }
  assert.ok(!fs.readFileSync(f, 'utf8').includes('pasted-secret'));
  // Disabled: zero event reads (whitelist and extra alike).
  const off = createAuditLog({ file: path.join(dir, 'off.jsonl'),
    enabled: false });
  const ev = counting({}, { type: ['owner-view'], actor: ['owner'],
    body: ['SECRET'] });
  assert.strictEqual(off.record(ev.o, NOW), null);
  assert.deepStrictEqual(ev.counts, { type: 0, actor: 0, body: 0 });
  assert.strictEqual(off.record(throwing({}, 'type'), NOW), null);
  fs.rmSync(dir, { recursive: true, force: true });
});

check('G39 createAuditLog snapshots opts six + env three keys once', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'audit-g39-'));
  const fA = path.join(dir, 'a.jsonl'), fB = path.join(dir, 'b.jsonl');
  const logCalls = [];
  const envInner = counting({}, {
    MB_AUDIT: ['1', '0'], MB_AUDIT_RETENTION_DAYS: ['7', 'x'],
    MB_AUDIT_FILE: [fA, fB], MB_SECRET_EXTRA: ['SECRET'] });
  const { o, counts } = counting({}, {
    env: [envInner.o, {}], enabled: [undefined, false],
    retentionDays: [undefined, 'x'], file: [undefined, fB],
    log: [(s) => logCalls.push(String(s)), () => logCalls.push('second')],
    maxEntries: [3, NaN], extraOpts: ['SECRET'] });
  const log = createAuditLog(o);
  for (const k of ['env', 'enabled', 'retentionDays', 'file', 'log',
      'maxEntries'])
    assert.strictEqual(counts[k], 1, 'opts.' + k + ' read once');
  assert.strictEqual(counts.extraOpts, 0, 'extra opts zero-read');
  assert.deepStrictEqual(envInner.counts, { MB_AUDIT: 1,
    MB_AUDIT_RETENTION_DAYS: 1, MB_AUDIT_FILE: 1, MB_SECRET_EXTRA: 0 });
  assert.strictEqual(log.enabled, true);
  assert.strictEqual(log.retentionDays, 7);
  assert.strictEqual(log.file, fA); // first-read path, not fB
  assert.strictEqual(log.maxEntries, 3); // not NaN past the cap
  // The first-read log function is the one used.
  fs.writeFileSync(fA, '{broken\n');
  log.list(NOW);
  assert.strictEqual(logCalls.length, 1);
  assert.match(logCalls[0], /1 行损坏/);
  // Provided opts counterparts: env keys not read at all.
  const lazyEnv = counting({}, { MB_AUDIT: ['0'],
    MB_AUDIT_RETENTION_DAYS: ['x'], MB_AUDIT_FILE: [fB] });
  const lazy = createAuditLog({ env: lazyEnv.o, enabled: true,
    retentionDays: 30, file: fA });
  assert.deepStrictEqual(lazyEnv.counts, { MB_AUDIT: 0,
    MB_AUDIT_RETENTION_DAYS: 0, MB_AUDIT_FILE: 0 });
  assert.deepStrictEqual([lazy.enabled, lazy.retentionDays, lazy.file],
    [true, 30, fA]);
  // Changing enabled/retention/file judged and stored from read one.
  const ch = counting({ env: {} }, { enabled: [true, false],
    retentionDays: [9, 'x'], file: [fA, fB] });
  const chLog = createAuditLog(ch.o);
  assert.deepStrictEqual([chLog.enabled, chLog.retentionDays, chLog.file],
    [true, 9, fA]);
  fs.rmSync(dir, { recursive: true, force: true });
});

check('G39 getter fallback vs strict TypeError, no original echo', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'audit-g39-'));
  const f = path.join(dir, 'audit.jsonl');
  // enabled/log/maxEntries unreadable: read as not provided.
  assert.strictEqual(createAuditLog(throwing(
    { file: f, env: { MB_AUDIT: '0' } }, 'enabled')).enabled, false);
  assert.strictEqual(createAuditLog(throwing(
    { file: f, env: {} }, 'enabled')).enabled, true);
  assert.strictEqual(createAuditLog(throwing(
    { file: f }, 'maxEntries')).maxEntries, MAX_ENTRIES);
  fs.writeFileSync(f, '{broken\n');
  const lines = [], realErr = console.error;
  console.error = (s) => lines.push(String(s));
  try {
    createAuditLog(throwing({ file: f, retentionDays: 30 }, 'log'))
      .list(NOW);
  } finally { console.error = realErr; }
  assert.strictEqual(lines.length, 1);
  assert.match(lines[0], /1 行损坏/);
  // env/file/retentionDays unreadable: fixed TypeError, field only.
  noEchoType(() => createAuditLog(throwing({ file: f }, 'env')),
    /audit opts\.env unreadable/);
  noEchoType(() => createAuditLog(throwing({ env: {} }, 'file')),
    /audit opts\.file unreadable/);
  noEchoType(() => createAuditLog(throwing({ file: f }, 'retentionDays')),
    /audit opts\.retentionDays unreadable/);
  noEchoType(() => createAuditLog(revoked()), /audit opts\.env unreadable/);
  // MB_AUDIT_FILE / MB_AUDIT_RETENTION_DAYS unreadable: same口径,
  // in createAuditLog and in defaultAuditFile direct call.
  noEchoType(() => createAuditLog(
    { env: throwing({}, 'MB_AUDIT_FILE'), retentionDays: 30 }),
    /audit env\.MB_AUDIT_FILE unreadable/);
  noEchoType(() => createAuditLog(
    { env: throwing({}, 'MB_AUDIT_RETENTION_DAYS'), file: f }),
    /audit env\.MB_AUDIT_RETENTION_DAYS unreadable/);
  noEchoType(() => defaultAuditFile(throwing({}, 'MB_AUDIT_FILE')),
    /audit env\.MB_AUDIT_FILE unreadable/);
  noEchoType(() => defaultAuditFile(revoked()),
    /audit env\.MB_AUDIT_FILE unreadable/);
  const daf = counting({}, { MB_AUDIT_FILE: ['/x/a.jsonl', '/y/b.jsonl'] });
  assert.strictEqual(defaultAuditFile(daf.o), '/x/a.jsonl');
  assert.strictEqual(daf.counts.MB_AUDIT_FILE, 1);
  // Unneeded env keys unreadable: not read, no throw.
  const unneeded = {};
  for (const k of ['MB_AUDIT_FILE', 'MB_AUDIT_RETENTION_DAYS'])
    Object.defineProperty(unneeded, k, { enumerable: true,
      get() { throw new Error('pasted-secret-getter'); } });
  assert.ok(createAuditLog({ file: f, retentionDays: 30,
    env: unneeded }));
  // MB_AUDIT keeps envBool口径: unreadable warns + default on,
  // original error never echoed.
  const errs = [];
  console.error = (s) => errs.push(String(s));
  let mbAuditLog;
  try {
    mbAuditLog = createAuditLog({ file: f, retentionDays: 30,
      env: throwing({}, 'MB_AUDIT') });
  } finally { console.error = realErr; }
  assert.strictEqual(mbAuditLog.enabled, true);
  assert.ok(!errs.join('\n').includes('pasted-secret'), errs.join('\n'));
  fs.rmSync(dir, { recursive: true, force: true });
});

check('G39 log call throws: never swallowed, damaged file untouched', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'audit-g39-'));
  const f = path.join(dir, 'audit.jsonl');
  const damaged = JSON.stringify(
    { ts: new Date(NOW).toISOString(), type: 'owner-view' }) +
    '\n{broken\n';
  fs.writeFileSync(f, damaged);
  const log = createAuditLog({ file: f, retentionDays: 30,
    log: () => { throw new Error('log sink down'); } });
  assert.throws(() => log.list(NOW), /log sink down/);
  assert.strictEqual(fs.readFileSync(f, 'utf8'), damaged);
  assert.throws(
    () => log.record({ type: 'owner-view', actor: 'owner' }, NOW),
    /log sink down/);
  assert.strictEqual(fs.readFileSync(f, 'utf8'), damaged);
  fs.rmSync(dir, { recursive: true, force: true });
});

check('G53② audit stat byte gate: oversize/unreadable quarantined, fixed error', () => {
  const { MAX_STATE_FILE_BYTES } = require('./atomic');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'audit-g53-'));
  const f = path.join(dir, 'audit.jsonl');
  const lines = [];
  const log = createAuditLog({ file: f, retentionDays: 30,
    log: (s) => lines.push(String(s)) });
  fs.writeFileSync(f, JSON.stringify(
    { ts: new Date(NOW).toISOString(), type: 'owner-view' }) + '\n');
  fs.truncateSync(f, MAX_STATE_FILE_BYTES + 1);
  // record/list: one fixed wording, original file untouched
  // (never truncated, never write-back-overwritten). Send-path
  // callers catch exactly this and continue sending.
  for (const fn of [() => log.record({ type: 'owner-view' }, NOW),
      () => log.list(NOW)])
    assert.throws(fn, (e) => e.message === 'audit file too large');
  assert.strictEqual(fs.statSync(f).size, MAX_STATE_FILE_BYTES + 1);
  assert.ok(lines.length >= 1 &&
    lines.every((l) => /超过大小上限，已隔离不读取\/不截断/.test(l) &&
      l.includes(f)), lines.join('\n'));
  let sent = false;
  try { log.record({ type: 'owner-view' }, NOW); }
  catch (e) { assert.strictEqual(e.message, 'audit file too large'); }
  sent = true; // audit fault degraded, main path continues
  assert.strictEqual(sent, true);
  // Exactly at cap still reads (gate is >, not >=).
  const entry = JSON.stringify(
    { ts: new Date(NOW).toISOString(), type: 'owner-view' });
  fs.writeFileSync(f, entry +
    ' '.repeat(MAX_STATE_FILE_BYTES - entry.length - 1) + '\n');
  assert.strictEqual(log.list(NOW).length, 1);
  // Unreadable (directory in place of file): fixed error + log,
  // raw fs error never echoed.
  const d = path.join(dir, 'audit-dir');
  fs.mkdirSync(d);
  const lines2 = [];
  const bad = createAuditLog({ file: d, retentionDays: 30,
    log: (s) => lines2.push(String(s)) });
  for (const fn of [() => bad.record({ type: 'owner-view' }, NOW),
      () => bad.list(NOW)])
    assert.throws(fn, (e) => e.message === 'audit file unreadable');
  assert.ok(lines2.length >= 1 &&
    lines2.every((l) => /audit 文件不可读，已隔离/.test(l)),
    lines2.join('\n'));
  fs.rmSync(dir, { recursive: true, force: true });
});

check('G53③ audit prune: string ts only, future past 5min skew invalid', () => {
  assert.strictEqual(AUDIT_FUTURE_SKEW_MS, 5 * 60 * 1000);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'audit-g53p-'));
  const f = path.join(dir, 'audit.jsonl');
  const lines = [];
  const log = createAuditLog({ file: f, retentionDays: 30,
    log: (s) => lines.push(String(s)) });
  const iso = (ms) => new Date(ms).toISOString();
  fs.writeFileSync(f, [
    { ts: iso(NOW), type: 'owner-view' },
    // Boundary: exactly now+skew kept, one ms beyond invalid.
    { ts: iso(NOW + AUDIT_FUTURE_SKEW_MS), type: 'owner-view' },
    { ts: iso(NOW + AUDIT_FUTURE_SKEW_MS + 1), type: 'owner-view' },
    { ts: [iso(NOW)], type: 'owner-view' },
    { ts: NOW, type: 'owner-view' },
    { ts: 'not-a-date', type: 'owner-view' },
  ].map((e) => JSON.stringify(e)).join('\n') + '\n');
  const entries = log.list(NOW);
  assert.deepStrictEqual(entries.map((e) => e.ts),
    [iso(NOW), iso(NOW + AUDIT_FUTURE_SKEW_MS)]);
  assert.strictEqual(lines.length, 1);
  assert.match(lines[0], /4 条记录时间戳无效/);
  // Dropped on write-back: next read clean and silent.
  assert.strictEqual(log.list(NOW).length, 2);
  assert.strictEqual(lines.length, 1);
  fs.rmSync(dir, { recursive: true, force: true });
});

console.log(`audit-test: ${passed} passed`);
