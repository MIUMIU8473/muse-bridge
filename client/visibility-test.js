// Three-tier owner visibility send-path matrix (PROTOCOL §7.1):
// project-private off = peer only, on = peer+owner, personal never
// owner, visibility-change always peer+owner (metadata only).
const assert = require('assert'), c = require('crypto');
const fs = require('fs'), os = require('os'), path = require('path');
const v = require('./visibility');
const { decryptAsRecipient, parsePayload } = require('./crypto');

let n = 0;
const check = (name, fn) => { fn(); n++; console.log('ok -', name); };

function member(name) {
  const x = c.generateKeyPairSync('x25519');
  const ed = c.generateKeyPairSync('ed25519');
  return { name,
    selfX: x.privateKey.export({ type: 'pkcs8', format: 'pem' }),
    selfEd: ed.privateKey.export({ type: 'pkcs8', format: 'pem' }),
    pub: { x25519: x.publicKey.export({ type: 'spki', format: 'pem' }),
           ed25519: ed.publicKey.export({ type: 'spki', format: 'pem' }) } };
}
const mua = member('mua'), miumiu = member('miumiu'), owner = member('owner');
const keysOf = (m, others) => ({ selfX: m.selfX, selfEd: m.selfEd,
  peers: Object.fromEntries(others.map((o) => [o.name, o.pub])) });
const muaKeys = keysOf(mua, [miumiu, owner]);
const meta = { id: 'mid-1', ts: new Date().toISOString() };
const enc = (over) => v.encryptPrivateMessage({ body: '项目私聊正文',
  scope: 'project-private', peer: 'miumiu', ownerVisible: false,
  keys: muaKeys, self: 'mua', meta, ...over });

check('project-private OFF: peer only, owner cannot decrypt', () => {
  const text = enc({ ownerVisible: false });
  assert.ok(!parsePayload(text).wraps, 'pairwise payload, no wraps');
  const plain = v.decryptPrivateMessage(text,
    { keys: keysOf(miumiu, [mua]), self: 'miumiu', from: 'mua', meta });
  assert.strictEqual(plain, '项目私聊正文');
  assert.throws(() => decryptAsRecipient(text,
    { selfX: owner.selfX }, 'owner', mua.pub.ed25519), /not a recipient|missing/);
});

check('project-private ON: peer+owner both decrypt, body unwraps', () => {
  const text = enc({ ownerVisible: true });
  assert.deepStrictEqual(Object.keys(parsePayload(text).wraps).sort(),
    ['miumiu', 'owner']);
  for (const [m, self] of [[miumiu, 'miumiu'], [owner, 'owner']]) {
    const plain = v.decryptPrivateMessage(text,
      { keys: keysOf(m, [mua]), self, from: 'mua', meta });
    assert.strictEqual(v.unwrapInnerBody(plain), '项目私聊正文');
    const inner = JSON.parse(plain);
    assert.strictEqual(inner.ownerVisible, true);
    assert.strictEqual(inner.scope, 'project-private');
  }
});

check('personal-private never includes owner, switch or not', () => {
  const text = enc({ scope: 'personal-private', ownerVisible: true });
  assert.ok(!parsePayload(text).wraps);
  assert.deepStrictEqual(v.bodyRecipients({ scope: 'personal-private',
    peer: 'miumiu', ownerName: 'owner', ownerVisible: true }), ['miumiu']);
});

check('ON without owner key fails loud, never silent downgrade', () => {
  assert.throws(() => v.encryptPrivateMessage({ body: 'x',
    scope: 'project-private', peer: 'miumiu', ownerVisible: true,
    keys: keysOf(mua, [miumiu]), self: 'mua', meta }), /缺 owner 的公钥/);
});

check('visibility-change always peer+owner, metadata only', () => {
  for (const on of [true, false]) {
    const text = v.encryptVisibilityChange({ peer: 'miumiu',
      ownerVisible: on, keys: muaKeys, self: 'mua', meta });
    assert.deepStrictEqual(Object.keys(parsePayload(text).wraps).sort(),
      ['miumiu', 'owner']);
    const plain = v.decryptPrivateMessage(text,
      { keys: keysOf(owner, [mua]), self: 'owner', from: 'mua', meta });
    const ev = v.parseVisibilityChange(JSON.parse(plain));
    assert.strictEqual(ev.ownerVisible, on);
    assert.strictEqual(ev.scope, 'project-private');
    assert.ok(!('body' in ev), 'event carries no body');
  }
  assert.throws(() => v.parseVisibilityChange(
    { type: 'visibility-change', scope: 'group', ownerVisible: true }),
    /invalid visibility-change/);
});

check('state file: default off, per-peer, corrupt = off, env override', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-vis-'));
  const file = path.join(dir, 'visibility.json');
  let state = v.loadVisibilityState(file);
  assert.strictEqual(v.ownerVisibleFor(state, 'miumiu', {}), false);
  v.setOwnerVisible(state, 'miumiu', true, 'mua');
  v.saveVisibilityState(file, state);
  assert.strictEqual(fs.statSync(file).mode & 0o777, 0o600);
  state = v.loadVisibilityState(file);
  assert.strictEqual(v.ownerVisibleFor(state, 'miumiu', {}), true);
  assert.strictEqual(v.ownerVisibleFor(state, 'taotao', {}), false);
  assert.strictEqual(v.ownerVisibleFor(state, 'miumiu',
    { MB_OWNER_VISIBLE: '0' }), false);
  fs.writeFileSync(file, '{corrupt');
  assert.strictEqual(v.ownerVisibleFor(
    v.loadVisibilityState(file), 'miumiu', {}), false);
});

check('toggle affects future only: old ON message stays readable', () => {
  const onText = enc({ ownerVisible: true });
  const offText = enc({ ownerVisible: false });
  // after toggling off, the earlier envelope still decrypts for owner
  const plain = decryptAsRecipient(onText, { selfX: owner.selfX },
    'owner', mua.pub.ed25519);
  assert.strictEqual(v.unwrapInnerBody(plain), '项目私聊正文');
  assert.ok(!parsePayload(offText).wraps);
});

check('status output: empty peers is plain-language default-off, never {}', () => {
  const empty = v.formatVisibilityStatus({});
  assert.match(empty, /各 peer 默认关/);
  assert.match(empty, /personal-private: 永不含 owner/);
  assert.ok(!empty.includes('{}'));
  assert.match(v.formatVisibilityStatus({}, 'miumiu'),
    /miumiu: 已关闭（默认关/);
  assert.match(v.formatVisibilityStatus(
    { miumiu: { ownerVisible: true, updatedAt: 'T', by: 'mua' } }),
    /miumiu: 已开启（owner 可读新消息），更新于 T，由 mua 设置/);
  // mistyped peer errors instead of a plausible default-off line
  assert.throws(() => v.formatVisibilityStatus({}, 'miumiuu',
    ['miumiu', 'taotao']), /unknown peer: miumiuu/);
  assert.match(v.formatVisibilityStatus({}, 'miumiu',
    ['miumiu', 'taotao']), /miumiu: 已关闭（默认关/);
});

check('non-boolean ownerVisible never turns visibility on', () => {
  for (const bad of ['false', '0', 1, 'true', {}])
    assert.strictEqual(v.ownerVisibleFor(
      { peers: { miumiu: { ownerVisible: bad } } }, 'miumiu', {}), false);
  assert.strictEqual(v.ownerVisibleFor(
    { peers: { miumiu: { ownerVisible: true } } }, 'miumiu', {}), true);
});

check('chmod failure logs with context, save still lands; wide tmp fixed', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-vis-chmod-'));
  const file = path.join(dir, 'visibility.json');
  const state = { peers: {} };
  v.setOwnerVisible(state, 'miumiu', true, 'mua');
  // Pre-existing wide tmp must be tightened before rename.
  const wideTmp = file + '.tmp-' + process.pid;
  fs.writeFileSync(wideTmp, 'stale', { mode: 0o644 });
  fs.chmodSync(wideTmp, 0o644);
  v.saveVisibilityState(file, state);
  assert.strictEqual(fs.statSync(file).mode & 0o777, 0o600);
  // Simulated chmod failure: visible log with path, no throw, state
  // still saved.
  const lines = [], realChmod = fs.chmodSync, realErr = console.error;
  fs.chmodSync = () => { throw Object.assign(
    new Error('operation not permitted'), { code: 'EPERM' }); };
  console.error = (s) => lines.push(String(s));
  try { v.saveVisibilityState(file, state); }
  finally { fs.chmodSync = realChmod; console.error = realErr; }
  assert.strictEqual(lines.length, 1);
  assert.match(lines[0], /visibility 文件 chmod 0600 失败/);
  assert.ok(lines[0].includes(file), lines[0]);
  assert.strictEqual(v.ownerVisibleFor(
    v.loadVisibilityState(file), 'miumiu', {}), true);
});

check('corrupt state logs once with path, throttled, default off, no content', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-vis-corrupt-'));
  const file = path.join(dir, 'visibility.json');
  const lines = [];
  const log = (s) => lines.push(String(s));
  fs.writeFileSync(file, '{corrupt SECRET-CONTENT');
  let state = v.loadVisibilityState(file, { log });
  assert.strictEqual(v.ownerVisibleFor(state, 'miumiu', {}), false);
  assert.strictEqual(lines.length, 1);
  assert.ok(lines[0].includes(file), lines[0]);
  assert.ok(!lines[0].includes('SECRET-CONTENT'), lines[0]);
  // same damage again: throttled, no spam on hot paths
  v.loadVisibilityState(file, { log });
  assert.strictEqual(lines.length, 1);
  // damage changes (different size): logs again
  fs.writeFileSync(file, '{corrupt SECRET-CONTENT longer!!');
  v.loadVisibilityState(file, { log });
  assert.strictEqual(lines.length, 2);
  // parseable but wrong shape: also logged, still default off
  fs.writeFileSync(file, JSON.stringify({ nope: true }));
  state = v.loadVisibilityState(file, { log });
  assert.strictEqual(v.ownerVisibleFor(state, 'miumiu', {}), false);
  assert.strictEqual(lines.length, 3);
  assert.match(lines[2], /结构不识别/);
  // clean load resets throttle; missing file stays silent
  v.saveVisibilityState(file, { peers: {} });
  v.loadVisibilityState(file, { log });
  fs.rmSync(file);
  v.loadVisibilityState(file, { log });
  assert.strictEqual(lines.length, 3);
  fs.rmSync(dir, { recursive: true, force: true });
});

check('fsync failure removes tmp, old state untouched', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-vis-fsync-'));
  const file = path.join(dir, 'visibility.json');
  const state = { peers: {} };
  v.setOwnerVisible(state, 'miumiu', true, 'mua');
  v.saveVisibilityState(file, state);
  const before = fs.readFileSync(file, 'utf8');
  const realFsync = fs.fsyncSync;
  fs.fsyncSync = () => { throw Object.assign(
    new Error('simulated fsync failure'), { code: 'EIO' }); };
  try {
    assert.throws(() => v.saveVisibilityState(file, { peers: {} }),
      /simulated fsync failure/);
  } finally { fs.fsyncSync = realFsync; }
  assert.strictEqual(fs.readFileSync(file, 'utf8'), before);
  assert.deepStrictEqual(
    fs.readdirSync(dir).filter(f => f.includes('.tmp-')), []);
  fs.rmSync(dir, { recursive: true, force: true });
});


check('invalid scope error names field only, raw value not echoed', () => {
  let err = null;
  try { v.normalizeScope('pasted-secret-scope'); } catch (e) { err = e; }
  assert.ok(err && /invalid scope/.test(err.message), err && err.message);
  assert.ok(!err.message.includes('pasted-secret'), err.message);
});

check('replay monotonic: old ON cannot flip OFF, future ts rejected', () => {
  const T0 = Date.parse('2026-12-19T00:00:00Z');
  const iso = (ms) => new Date(ms).toISOString();
  const ev = (ownerVisible, ts) => v.parseVisibilityChange(
    { type: 'visibility-change', scope: 'project-private',
      ownerVisible, peer: 'miumiu', ts: iso(ts) }, { now: T0 + 10000 });
  const state = { peers: {} };
  assert.strictEqual(
    v.applyVisibilityChange(state, 'miumiu', ev(true, T0), T0), 'applied');
  assert.strictEqual(state.peers.miumiu.ownerVisible, true);
  assert.strictEqual(state.peers.miumiu.eventTs, iso(T0));
  // Replayed older ON after a newer OFF must not flip it back.
  assert.strictEqual(
    v.applyVisibilityChange(state, 'miumiu', ev(false, T0 + 5000), T0),
    'applied');
  assert.strictEqual(
    v.applyVisibilityChange(state, 'miumiu', ev(true, T0), T0), 'stale');
  assert.strictEqual(state.peers.miumiu.ownerVisible, false);
  // Equal-ts replay is stale too.
  assert.strictEqual(
    v.applyVisibilityChange(state, 'miumiu', ev(true, T0 + 5000), T0),
    'stale');
  // Future / invalid ts rejected at parse (injectable now).
  assert.throws(() => v.parseVisibilityChange(
    { type: 'visibility-change', scope: 'project-private',
      ownerVisible: true, ts: iso(T0 + 3600000) }, { now: T0 }),
    /visibility-change ts/);
  assert.throws(() => v.parseVisibilityChange(
    { type: 'visibility-change', scope: 'project-private',
      ownerVisible: true, ts: 'not-a-time' }, { now: T0 }),
    /visibility-change ts/);
  assert.throws(() => v.parseVisibilityChange(
    { type: 'visibility-change', scope: 'project-private',
      ownerVisible: true }, { now: T0 }), /visibility-change ts/);
  // bodyRecipients: only strict true adds the owner.
  for (const bad of ['true', 1, 'false', {}])
    assert.deepStrictEqual(v.bodyRecipients({ scope: 'project-private',
      peer: 'miumiu', ownerName: 'owner', ownerVisible: bad }),
      ['miumiu']);
  // Strict load throws on corrupt state instead of defaulting
  // (which would erase eventTs and let replays through).
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-vis-strict-'));
  const file = path.join(dir, 'visibility.json');
  fs.writeFileSync(file, '{corrupt');
  assert.throws(() => v.loadVisibilityState(file, { strict: true }));
  assert.deepStrictEqual(v.loadVisibilityState(file), { peers: {} });
  fs.rmSync(dir, { recursive: true, force: true });
});

check('G19 direct-call guards: privacy fail-closed, actions throw clear', () => {
  // ① Only strict true turns ON; 'false' string must stay OFF.
  const st = { peers: {} };
  for (const bad of ['false', 'true', 1, {}, undefined]) {
    assert.throws(() => v.setOwnerVisible(st, 'miumiu', bad, 'mua'),
      TypeError);
    assert.throws(() => v.buildVisibilityChange(
      { ownerVisible: bad, peer: 'miumiu' }), TypeError);
    assert.throws(() => enc({ ownerVisible: bad }), TypeError);
    assert.throws(() => v.encryptVisibilityChange({ peer: 'miumiu',
      ownerVisible: bad, keys: muaKeys, self: 'mua', meta }), TypeError);
  }
  assert.deepStrictEqual(st, { peers: {} }, 'rejected set writes nothing');
  // Judgment surface stays ===true, never throws on truthy junk.
  assert.deepStrictEqual(v.bodyRecipients({ scope: 'project-private',
    peer: 'miumiu', ownerName: 'owner', ownerVisible: 'false' }),
    ['miumiu']);
  v.setOwnerVisible(st, 'miumiu', true, 'mua');
  assert.strictEqual(st.peers.miumiu.ownerVisible, true);
  // ownerVisibleFor malformed state/env: false, never throws.
  for (const badState of [null, 42, [], { peers: [] }, { peers: 42 }])
    assert.strictEqual(v.ownerVisibleFor(badState, 'miumiu', {}), false);
  for (const badEnv of [null, 42, 'x', []])
    assert.strictEqual(v.ownerVisibleFor(st, 'miumiu', badEnv), false);
  // ② Action surface: clear TypeError, no deep throw / no poison.
  for (const bad of [null, 42, '', []]) {
    assert.throws(() => v.loadVisibilityState(bad), TypeError);
    assert.throws(() => v.saveVisibilityState(bad, { peers: {} }), TypeError);
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-vis-g19-'));
  const file = path.join(dir, 'visibility.json');
  for (const bad of [null, 42, [], {}, { peers: [] }, { peers: 42 }])
    assert.throws(() => v.saveVisibilityState(file, bad), TypeError);
  assert.ok(!fs.existsSync(file), 'rejected save writes nothing');
  for (const bad of [null, 42, {}, { peers: [] }]) {
    assert.throws(() => v.setOwnerVisible(bad, 'miumiu', true), TypeError);
    assert.throws(() => v.applyVisibilityChange(bad, 'miumiu',
      { scope: 'project-private', ownerVisible: true,
        ts: new Date().toISOString() }), TypeError);
  }
  const st2 = { peers: {} };
  const nowIso = new Date().toISOString();
  for (const badEv of [null, 42, [], {},
    { scope: 'project-private', ownerVisible: 'true', ts: nowIso },
    { scope: 'personal-private', ownerVisible: true, ts: nowIso },
    { ownerVisible: true, ts: nowIso },
    { scope: 'project-private', ownerVisible: true, ts: 'not-a-time' },
    { scope: 'project-private', ownerVisible: true },
    { scope: 'project-private', ownerVisible: true, ts: 42 },
    { scope: 'project-private', ownerVisible: true,
      ts: new Date(Date.now() + 3600000).toISOString() }])
    assert.throws(() => v.applyVisibilityChange(st2, 'miumiu', badEv),
      TypeError);
  assert.deepStrictEqual(st2, { peers: {} }, 'bad ev leaves state untouched');
  assert.throws(() => v.setOwnerVisible(st2, 'miumiu', true, 'mua',
    Date.now(), 'not-a-time'), TypeError);
  assert.throws(() => v.setOwnerVisible(st2, 'miumiu', true, 'mua',
    Date.now(), 42), TypeError);
  // now non-finite falls back instead of RangeError.
  v.setOwnerVisible(st2, 'miumiu', true, 'mua', NaN);
  assert.ok(Number.isFinite(Date.parse(st2.peers.miumiu.updatedAt)));
  assert.strictEqual(v.applyVisibilityChange({ peers: {} }, 'miumiu',
    { scope: 'project-private', ownerVisible: false,
      ts: new Date().toISOString() }, Infinity), 'applied');
  for (const bad of [null, 42, 'x', []]) {
    assert.throws(() => v.bodyRecipients(bad), TypeError);
    assert.throws(() => v.buildVisibilityChange(bad), TypeError);
    assert.throws(() => v.encryptPrivateMessage(bad), TypeError);
    assert.throws(() => v.encryptVisibilityChange(bad), TypeError);
    assert.throws(() => v.decryptPrivateMessage('payload=x', bad), TypeError);
  }
  assert.throws(() => v.buildVisibilityChange(
    { ownerVisible: true, peer: 42 }), TypeError);
  assert.throws(() => v.buildVisibilityChange(
    { ownerVisible: true, peer: '__proto__' }), TypeError);
  assert.throws(() => v.buildVisibilityChange(
    { ownerVisible: true, peer: 'miumiu', ts: 'junk' }), TypeError);
  assert.throws(() => v.setOwnerVisible({ peers: {} }, '__proto__', true),
    TypeError);
  assert.throws(() => v.setOwnerVisible({ peers: {} }, 'miumiu', true, 42),
    TypeError);
  assert.ok(Object.isFrozen(v.SCOPES));
  // encryptPrivate: group rejected, ON never silently downgrades.
  assert.throws(() => enc({ scope: 'group' }), TypeError);
  assert.throws(() => enc({ ownerVisible: true, ownerName: 'miumiu' }),
    TypeError);
  assert.throws(() => enc({ ownerVisible: true, ownerName: 42 }), TypeError);
  assert.throws(() => enc({ peer: '__proto__' }), TypeError);
  assert.throws(() => v.encryptVisibilityChange({ peer: 'owner',
    ownerVisible: true, keys: muaKeys, self: 'mua', meta }), TypeError);
  assert.throws(() => v.bodyRecipients({ scope: 'project-private',
    ownerName: 'owner', ownerVisible: true }), TypeError);
  assert.throws(() => v.bodyRecipients({ scope: 'project-private',
    peer: 'miumiu', ownerVisible: true }), TypeError);
  assert.throws(() => enc({ body: 42 }), TypeError);
  assert.throws(() => enc({ keys: null }), TypeError);
  assert.throws(() => enc({ keys: { peers: [] } }), TypeError);
  assert.throws(() => v.decryptPrivateMessage(42,
    { keys: muaKeys, self: 'mua', from: 'miumiu', meta }), TypeError);
  assert.throws(() => v.decryptPrivateMessage('payload=x',
    { keys: null, self: 'mua', from: 'miumiu', meta }), TypeError);
  // load opts/log/strict guards; peers-array file is corrupt shape.
  fs.writeFileSync(file, JSON.stringify({ peers: [] }));
  assert.deepStrictEqual(v.loadVisibilityState(file, 'junk'), { peers: {} });
  assert.deepStrictEqual(v.loadVisibilityState(file, { log: 'junk' }),
    { peers: {} });
  assert.deepStrictEqual(
    v.loadVisibilityState(file, { strict: 'true' }), { peers: {} },
    'strict only ===true');
  assert.throws(() => v.loadVisibilityState(file, { strict: true }));
  fs.rmSync(dir, { recursive: true, force: true });
  // ③ Judgment/parse surface.
  assert.strictEqual(v.normalizeScope(null), 'project-private');
  assert.strictEqual(v.normalizeScope(undefined), 'project-private');
  assert.strictEqual(v.normalizeScope(''), 'project-private');
  for (const bad of [42, {}, true, 0, false])
    assert.throws(() => v.normalizeScope(bad), /invalid scope/);
  for (const bad of [null, 42, 'x', []])
    assert.throws(() => v.visibilityFileFromEnv(bad), TypeError);
  assert.ok(v.visibilityFileFromEnv({ MB_VISIBILITY_FILE: 42 })
    .endsWith('visibility.json'), 'non-string file env counts as unset');
  assert.strictEqual(v.parseVisibilityChange(null), null);
  assert.strictEqual(v.parseVisibilityChange(42), null);
  const evOk = { type: 'visibility-change', scope: 'project-private',
    ownerVisible: true, ts: new Date().toISOString() };
  // G41: parse returns a snapshot copy, never the live object.
  const evCopy = v.parseVisibilityChange(evOk, 'junk');
  assert.deepStrictEqual(evCopy, evOk);
  assert.notStrictEqual(evCopy, evOk);
  assert.throws(() => v.parseVisibilityChange({ ...evOk, body: 'x' }));
  assert.throws(() => v.parseVisibilityChange(
    { ...evOk, peer: '__proto__' }), TypeError);
  const injected = v.formatVisibilityStatus(
    { 'miumiu\nfake: 已开启': { ownerVisible: false, updatedAt: 42,
      by: 'x\ny' } });
  assert.ok(!injected.includes('\nfake'), injected);
  assert.ok(!injected.includes('42'), injected);
  assert.match(v.formatVisibilityStatus(null), /各 peer 默认关/);
  assert.match(v.formatVisibilityStatus([]), /各 peer 默认关/);
  assert.throws(() => v.formatVisibilityStatus({}, 42), TypeError);
  assert.match(v.formatVisibilityStatus({}, 'miumiu', 'junk'),
    /miumiu: 已关闭/);
  assert.strictEqual(v.unwrapInnerBody(42), 42);
  assert.strictEqual(v.unwrapInnerBody(null), null);
});

check('G36 visibility judgment getters fail closed, log swallowed', () => {
  const boom = { get() { throw new Error('boom-secret'); } };
  const on = { peers: { miumiu: { ownerVisible: true } } };
  assert.strictEqual(v.ownerVisibleFor(on, 'miumiu',
    Object.defineProperty({}, 'MB_OWNER_VISIBLE', boom)), false);
  assert.strictEqual(v.ownerVisibleFor(
    Object.defineProperty({}, 'peers', boom), 'miumiu', {}), false);
  assert.strictEqual(v.ownerVisibleFor(
    { peers: Object.defineProperty({}, 'miumiu', boom) }, 'miumiu', {}), false);
  assert.strictEqual(v.ownerVisibleFor(
    { peers: { miumiu: Object.defineProperty({}, 'ownerVisible', boom) } },
    'miumiu', {}), false);
  assert.strictEqual(v.ownerVisibleFor(on, 'miumiu', {}), true,
    'legal state still on');
  // env read exactly once.
  let reads = 0;
  const env = { get MB_OWNER_VISIBLE() { reads++; return reads === 1 ? '0' : '1'; } };
  assert.strictEqual(v.ownerVisibleFor(on, 'miumiu', env), false);
  assert.strictEqual(reads, 1);
  // visibilityFileFromEnv getter = unset.
  assert.ok(v.visibilityFileFromEnv(
    Object.defineProperty({}, 'MB_VISIBILITY_FILE', boom))
    .endsWith('visibility.json'));
  // loadVisibilityState opts getters + throwing log: default-off,
  // strict still throws fixed corrupt (not masked by log error).
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-vis-g36-'));
  const file = path.join(dir, 'visibility.json');
  fs.writeFileSync(file, '{corrupt');
  assert.deepStrictEqual(v.loadVisibilityState(file,
    Object.defineProperty({}, 'log', boom)), { peers: {} });
  assert.deepStrictEqual(v.loadVisibilityState(file,
    { log() { throw new Error('boom-log'); } }), { peers: {} });
  assert.throws(() => v.loadVisibilityState(file,
    { strict: true, log() { throw new Error('boom-log'); } }),
    (e) => e.message === 'visibility state corrupt');
  fs.rmSync(dir, { recursive: true, force: true });
});

// G41 getter/snapshot guards. counting(): each listed field
// returns vals[0], vals[1], ... (last repeats) and counts reads;
// a correct snapshot reads exactly once and judges/uses vals[0].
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

check('G41 apply/parse snapshot once, copy isolation, throw = no state change', () => {
  const T0 = Date.parse('2026-12-19T00:00:00Z');
  const iso = (ms) => new Date(ms).toISOString();
  // Flipping ev: first scope/ownerVisible/ts judged and stored.
  const ev = counting({}, {
    scope: ['project-private', 'personal-private'],
    ownerVisible: [true, false],
    ts: [iso(T0), iso(T0 + 3600000)] });
  const state = { peers: {} };
  assert.strictEqual(
    v.applyVisibilityChange(state, 'miumiu', ev.o, T0), 'applied');
  for (const k of Object.keys(ev.counts))
    assert.strictEqual(ev.counts[k], 1, k + ' read once');
  assert.strictEqual(state.peers.miumiu.ownerVisible, true);
  assert.strictEqual(state.peers.miumiu.eventTs, iso(T0));
  // Throwing ev getter: fixed TypeError, no echo, state untouched.
  const before = JSON.stringify(state);
  for (const field of ['scope', 'ownerVisible', 'ts'])
    noEchoType(() => v.applyVisibilityChange(state, 'miumiu',
      throwing({ scope: 'project-private', ownerVisible: false,
        ts: iso(T0 + 1000) }, field), T0), /unreadable/);
  assert.strictEqual(JSON.stringify(state), before);
  // Throwing state.peers / prev eventTs getters: same, no change.
  noEchoType(() => v.applyVisibilityChange(
    throwing({}, 'peers'), 'miumiu',
    { scope: 'project-private', ownerVisible: false, ts: iso(T0 + 1000) },
    T0), /unreadable/);
  const prevState = { peers: { miumiu: throwing(
    { ownerVisible: true }, 'eventTs') } };
  noEchoType(() => v.applyVisibilityChange(prevState, 'miumiu',
    { scope: 'project-private', ownerVisible: false, ts: iso(T0 + 1000) },
    T0), /unreadable/);
  assert.strictEqual(prevState.peers.miumiu.ownerVisible, true);
  // Parse: fields read once, first values in the copy, copy is
  // isolated both ways, extra fields dropped.
  const inner = counting({ extra: 'drop-me' }, {
    type: ['visibility-change', 'msg'],
    scope: ['project-private', 'group'],
    ownerVisible: [true, false],
    peer: ['miumiu', 'taotao'],
    ts: [iso(T0), iso(T0 + 3600000)] });
  const parsed = v.parseVisibilityChange(inner.o, { now: T0 });
  for (const k of Object.keys(inner.counts))
    assert.strictEqual(inner.counts[k], 1, k + ' read once');
  assert.deepStrictEqual(parsed, { type: 'visibility-change',
    scope: 'project-private', ownerVisible: true, peer: 'miumiu',
    ts: iso(T0) });
  parsed.ownerVisible = false;
  assert.strictEqual(inner.o.ownerVisible, false,
    'second read flips, copy mutation does not write back');
  const plainInner = { type: 'visibility-change',
    scope: 'project-private', ownerVisible: true, peer: 'miumiu',
    ts: iso(T0) };
  const plainCopy = v.parseVisibilityChange(plainInner, { now: T0 });
  plainCopy.ownerVisible = false;
  assert.strictEqual(plainInner.ownerVisible, true,
    'mutating the copy does not touch the source');
  plainInner.ownerVisible = false;
  plainCopy.ownerVisible = true;
  assert.strictEqual(plainCopy.ownerVisible, true,
    'mutating the source does not touch the copy');
  // Non-event: null without touching remaining fields.
  const notEv = counting({}, { type: ['msg'],
    scope: ['group'], ts: ['junk'] });
  assert.strictEqual(v.parseVisibilityChange(notEv.o), null);
  assert.strictEqual(notEv.counts.scope, 0);
  assert.strictEqual(notEv.counts.ts, 0);
  // Throwing parse getters (incl. opts.now): fixed TypeError.
  const evOk2 = { type: 'visibility-change', scope: 'project-private',
    ownerVisible: true, peer: 'miumiu', ts: iso(T0) };
  for (const field of ['type', 'scope', 'ownerVisible', 'peer', 'ts'])
    noEchoType(() => v.parseVisibilityChange(
      throwing(evOk2, field), { now: T0 }), /unreadable/);
  noEchoType(() => v.parseVisibilityChange(evOk2,
    throwing({}, 'now')), /unreadable/);
  const revoked = Proxy.revocable({}, {}); revoked.revoke();
  noEchoType(() => v.parseVisibilityChange(revoked.proxy), /unreadable/);
  // Revoked prev record: monotonic guard unreadable, never bypassed.
  noEchoType(() => v.applyVisibilityChange(
    { peers: { miumiu: revoked.proxy } }, 'miumiu',
    { scope: 'project-private', ownerVisible: false, ts: iso(T0) }, T0),
    /unreadable/);
});

check('G41 encrypt* params/keys/pub snapshot once, throw = no packet', () => {
  // Params flipping: first body/scope/peer/ownerVisible/self used.
  const params = counting({ keys: muaKeys, meta }, {
    body: ['first-body', 'second-body'],
    scope: ['project-private', 'personal-private'],
    peer: ['miumiu', 'owner'],
    ownerName: ['owner', 'miumiu'],
    ownerVisible: [true, false],
    self: ['mua', 'miumiu'] });
  const text = v.encryptPrivateMessage(params.o);
  for (const k of Object.keys(params.counts))
    assert.strictEqual(params.counts[k], 1, k + ' read once');
  assert.deepStrictEqual(Object.keys(parsePayload(text).wraps).sort(),
    ['miumiu', 'owner'], 'ownerVisible first-read true wraps owner');
  const plain = v.decryptPrivateMessage(text,
    { keys: keysOf(owner, [mua]), self: 'owner', from: 'mua', meta });
  assert.strictEqual(v.unwrapInnerBody(plain), 'first-body');
  // meta id/ts read once; signed binding carries first values.
  const metaC = counting({}, {
    id: ['mid-first', 'mid-second'],
    ts: [meta.ts, 'junk'] });
  const text2 = enc({ ownerVisible: true, meta: metaC.o });
  assert.strictEqual(metaC.counts.id, 1);
  assert.strictEqual(metaC.counts.ts, 1);
  assert.strictEqual(parsePayload(text2).mid, 'mid-first');
  // pub.x25519: validated value is the wrapped value (owner pub
  // flips to miumiu's key on second read; owner must still read).
  const ownerPub = counting({ ed25519: owner.pub.ed25519 }, {
    x25519: [owner.pub.x25519, miumiu.pub.x25519] });
  const peerPub = counting({ ed25519: miumiu.pub.ed25519 }, {
    x25519: [miumiu.pub.x25519, owner.pub.x25519] });
  const keysC = counting({ selfX: mua.selfX }, {
    peers: [{ miumiu: peerPub.o, owner: ownerPub.o }, {}],
    selfEd: [mua.selfEd, 'junk'] });
  const text3 = v.encryptPrivateMessage({ body: 'wrap-check',
    scope: 'project-private', peer: 'miumiu', ownerVisible: true,
    keys: keysC.o, self: 'mua', meta });
  assert.strictEqual(keysC.counts.peers, 1);
  assert.strictEqual(keysC.counts.selfEd, 1);
  assert.strictEqual(ownerPub.counts.x25519, 1);
  assert.strictEqual(peerPub.counts.x25519, 1);
  for (const [m, self] of [[miumiu, 'miumiu'], [owner, 'owner']]) {
    const p = v.decryptPrivateMessage(text3,
      { keys: keysOf(m, [mua]), self, from: 'mua', meta });
    assert.strictEqual(v.unwrapInnerBody(p), 'wrap-check', self);
  }
  // Pairwise pub flip: peer entry first-read key receives it.
  const peerPub2 = counting({ ed25519: miumiu.pub.ed25519 }, {
    x25519: [miumiu.pub.x25519, owner.pub.x25519] });
  const text4 = v.encryptPrivateMessage({ body: 'pairwise-check',
    scope: 'project-private', peer: 'miumiu', ownerVisible: false,
    keys: { selfX: mua.selfX, selfEd: mua.selfEd,
      peers: { miumiu: peerPub2.o, owner: owner.pub } },
    self: 'mua', meta });
  assert.strictEqual(peerPub2.counts.x25519, 1);
  assert.strictEqual(v.decryptPrivateMessage(text4,
    { keys: keysOf(miumiu, [mua]), self: 'miumiu', from: 'mua', meta }),
    'pairwise-check');
  // Throwing getters: fixed TypeError, no echo, no packet returned.
  const base = { body: 'x', scope: 'project-private', peer: 'miumiu',
    ownerName: 'owner', ownerVisible: true, keys: muaKeys,
    self: 'mua', meta };
  for (const field of ['body', 'scope', 'peer', 'ownerName',
      'ownerVisible', 'keys', 'self', 'meta'])
    noEchoType(() => v.encryptPrivateMessage(throwing(base, field)),
      /unreadable/);
  noEchoType(() => v.encryptPrivateMessage({ ...base,
    keys: throwing(muaKeys, 'peers') }), /unreadable/);
  noEchoType(() => v.encryptPrivateMessage({ ...base,
    keys: throwing(muaKeys, 'selfEd') }), /unreadable/);
  noEchoType(() => v.encryptPrivateMessage({ ...base,
    keys: { selfEd: mua.selfEd,
      peers: throwing({ miumiu: miumiu.pub }, 'owner') } }), /unreadable/);
  noEchoType(() => v.encryptPrivateMessage({ ...base,
    keys: { selfEd: mua.selfEd, peers: { miumiu: miumiu.pub,
      owner: throwing(owner.pub, 'x25519') } } }), /unreadable/);
  noEchoType(() => v.encryptPrivateMessage({ ...base, meta:
    throwing(meta, 'id') }), /unreadable/);
  const revokedPub = Proxy.revocable({}, {}); revokedPub.revoke();
  noEchoType(() => v.encryptPrivateMessage({ ...base,
    keys: { selfEd: mua.selfEd, peers: { miumiu: miumiu.pub,
      owner: revokedPub.proxy } } }), /unreadable/);
  // encryptVisibilityChange: same snapshot contract.
  const vcParams = counting({ keys: muaKeys, meta }, {
    peer: ['miumiu', 'owner'],
    ownerName: ['owner', 'miumiu'],
    ownerVisible: [false, true],
    self: ['mua', 'miumiu'],
    ts: [meta.ts, 'junk'] });
  const vcText = v.encryptVisibilityChange(vcParams.o);
  for (const k of Object.keys(vcParams.counts))
    assert.strictEqual(vcParams.counts[k], 1, k + ' read once');
  const vcPlain = v.decryptPrivateMessage(vcText,
    { keys: keysOf(owner, [mua]), self: 'owner', from: 'mua', meta });
  assert.strictEqual(
    v.parseVisibilityChange(JSON.parse(vcPlain)).ownerVisible, false);
  const vcBase = { peer: 'miumiu', ownerName: 'owner',
    ownerVisible: true, keys: muaKeys, self: 'mua', meta };
  for (const field of ['peer', 'ownerName', 'ownerVisible', 'keys',
      'self', 'meta', 'ts'])
    noEchoType(() => v.encryptVisibilityChange(
      throwing(vcBase, field)), /unreadable/);
  noEchoType(() => v.encryptVisibilityChange({ ...vcBase,
    keys: { selfEd: mua.selfEd, peers: { miumiu: miumiu.pub,
      owner: throwing(owner.pub, 'x25519') } } }), /unreadable/);
  // bodyRecipients/buildVisibilityChange direct-call snapshot.
  const br = counting({}, { scope: ['project-private', 'group'],
    peer: ['miumiu', 'owner'], ownerName: ['owner', 'miumiu'],
    ownerVisible: [true, false] });
  assert.deepStrictEqual(v.bodyRecipients(br.o), ['miumiu', 'owner']);
  for (const k of Object.keys(br.counts))
    assert.strictEqual(br.counts[k], 1, k + ' read once');
  noEchoType(() => v.bodyRecipients(throwing(
    { scope: 'project-private', peer: 'miumiu', ownerName: 'owner',
      ownerVisible: true }, 'ownerVisible')), /unreadable/);
  noEchoType(() => v.buildVisibilityChange(throwing(
    { ownerVisible: true, peer: 'miumiu' }, 'ownerVisible')),
    /unreadable/);
});

check('G53① prev eventTs corrupt = fixed corrupt, zero flip; array ts invalid', () => {
  const T0 = Date.parse('2026-12-19T00:00:00Z');
  const iso = (ms) => new Date(ms).toISOString();
  const ev = { scope: 'project-private', ownerVisible: false,
    ts: iso(T0 + 5000) };
  // Present prev without a valid string eventTs: corrupt, never
  // "no guard" (writeOwnerVisible always writes eventTs).
  for (const prev of [{ ownerVisible: true },
      { ownerVisible: true, eventTs: [iso(T0)] },
      { ownerVisible: true, eventTs: 42 },
      { ownerVisible: true, eventTs: 'not-a-time' },
      { ownerVisible: true, eventTs: null },
      'junk', true, []]) {
    const state = { peers: { miumiu: prev } };
    const before = JSON.stringify(state);
    assert.throws(() => v.applyVisibilityChange(state, 'miumiu', ev, T0),
      (e) => e.message === 'visibility state corrupt',
      JSON.stringify(prev));
    assert.strictEqual(JSON.stringify(state), before, 'zero flip');
  }
  // Absent prev still applies; valid prev still guards replay.
  const fresh = { peers: {} };
  assert.strictEqual(
    v.applyVisibilityChange(fresh, 'miumiu', ev, T0), 'applied');
  assert.strictEqual(
    v.applyVisibilityChange(fresh, 'miumiu',
      { ...ev, ownerVisible: true, ts: iso(T0) }, T0), 'stale');
  // parse: array/number ts is invalid, never coerced into apply.
  for (const ts of [[iso(T0)], 42, {}, null])
    assert.throws(() => v.parseVisibilityChange(
      { type: 'visibility-change', scope: 'project-private',
        ownerVisible: true, peer: 'miumiu', ts }, { now: T0 }),
      /invalid visibility-change ts/, String(ts));
});

check('G53② visibility load stat byte gate: oversize quarantined untouched', () => {
  const { MAX_STATE_FILE_BYTES } = require('./atomic');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-vis-g53-'));
  const file = path.join(dir, 'visibility.json');
  const lines = [];
  const log = (s) => lines.push(String(s));
  fs.writeFileSync(file, JSON.stringify({ peers: {} }));
  fs.truncateSync(file, MAX_STATE_FILE_BYTES + 1);
  assert.deepStrictEqual(v.loadVisibilityState(file, { log }),
    { peers: {} }, 'non-strict defaults off');
  assert.strictEqual(lines.length, 1);
  assert.match(lines[0], /超过大小上限，已隔离不读取\/不截断/);
  assert.ok(lines[0].includes(file), lines[0]);
  assert.throws(() => v.loadVisibilityState(file, { log, strict: true }),
    (e) => e.message === 'visibility state corrupt');
  assert.strictEqual(fs.statSync(file).size, MAX_STATE_FILE_BYTES + 1,
    'original file untouched, not truncated');
  // Exactly at cap still loads (gate is >, not >=).
  const body = JSON.stringify({ peers: {} });
  fs.writeFileSync(file, body + ' '.repeat(MAX_STATE_FILE_BYTES -
    body.length));
  assert.deepStrictEqual(v.loadVisibilityState(file, { log }),
    { peers: {} });
  fs.rmSync(dir, { recursive: true, force: true });
});

check('G53⑤ decrypt/save single snapshot, whitelist-only save', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-vis-g53s-'));
  const file = path.join(dir, 'visibility.json');
  const T0 = '2026-12-19T00:00:00.000Z';
  // Extra fields (incl. throwing getters) are never read/stored;
  // flipping whitelist getters are read once, first value lands.
  const rec = counting({ updatedAt: T0, by: 'mua' }, {
    ownerVisible: [true, false], eventTs: [T0, 'junk'] });
  Object.defineProperty(rec.o, 'extra', { enumerable: true,
    get() { throw new Error('pasted-secret-extra'); } });
  const state = { peers: { miumiu: rec.o },
    get topExtra() { throw new Error('pasted-secret-top'); } };
  v.saveVisibilityState(file, state);
  assert.strictEqual(rec.counts.ownerVisible, 1);
  assert.strictEqual(rec.counts.eventTs, 1);
  const raw = fs.readFileSync(file, 'utf8');
  assert.ok(!raw.includes('pasted-secret'), raw);
  assert.deepStrictEqual(JSON.parse(raw), { peers: { miumiu: {
    ownerVisible: true, updatedAt: T0, by: 'mua', eventTs: T0 } } });
  // Throwing whitelist getter / malformed record: fixed wording,
  // no echo, old file untouched.
  const before = raw;
  noEchoType(() => v.saveVisibilityState(file, { peers: { miumiu:
    throwing({ ownerVisible: true, updatedAt: T0, by: 'mua',
      eventTs: T0 }, 'ownerVisible') } }), /unreadable/);
  for (const bad of [{ ownerVisible: true, updatedAt: T0, by: 'mua' },
      { ownerVisible: 'true', updatedAt: T0, by: 'mua', eventTs: T0 },
      { ownerVisible: true, updatedAt: T0, by: 'mua', eventTs: [T0] },
      'junk'])
    assert.throws(() => v.saveVisibilityState(file,
      { peers: { miumiu: bad } }),
      (e) => e instanceof TypeError && /record 畸形/.test(e.message));
  assert.strictEqual(fs.readFileSync(file, 'utf8'), before);
  fs.rmSync(dir, { recursive: true, force: true });
  // decrypt pairwise: params/meta/keys fields read once.
  const text = enc({ ownerVisible: false });
  const metaC = counting({}, { id: [meta.id, 'junk'],
    requireBinding: [undefined, true], maxAgeMs: [undefined, 1] });
  const keysC = counting({ selfEd: miumiu.selfEd }, {
    peers: [{ mua: mua.pub }, {}],
    selfX: [miumiu.selfX, 'junk'] });
  const params = counting({ keys: keysC.o, meta: metaC.o }, {
    self: ['miumiu', 'owner'], from: ['mua', 'owner'] });
  assert.strictEqual(v.decryptPrivateMessage(text, params.o),
    '项目私聊正文');
  for (const k of Object.keys(params.counts))
    assert.strictEqual(params.counts[k], 1, 'params.' + k);
  for (const k of Object.keys(metaC.counts))
    assert.strictEqual(metaC.counts[k], 1, 'meta.' + k);
  for (const k of Object.keys(keysC.counts))
    assert.strictEqual(keysC.counts[k], 1, 'keys.' + k);
  // decrypt wraps: sender ed25519 read once, first value verifies.
  const onText = enc({ ownerVisible: true });
  const senderPub = counting({ x25519: mua.pub.x25519 },
    { ed25519: [mua.pub.ed25519, 'junk'] });
  const plain = v.decryptPrivateMessage(onText, {
    keys: { selfX: owner.selfX, peers: { mua: senderPub.o } },
    self: 'owner', from: 'mua', meta });
  assert.strictEqual(v.unwrapInnerBody(plain), '项目私聊正文');
  assert.strictEqual(senderPub.counts.ed25519, 1);
  // Throwing getters: fixed TypeError, original never echoed.
  const base = { keys: keysOf(miumiu, [mua]), self: 'miumiu',
    from: 'mua', meta };
  for (const field of ['keys', 'self', 'from', 'meta'])
    noEchoType(() => v.decryptPrivateMessage(text,
      throwing(base, field)), /unreadable/);
  noEchoType(() => v.decryptPrivateMessage(text, { ...base,
    meta: throwing(meta, 'id') }), /unreadable/);
  noEchoType(() => v.decryptPrivateMessage(text, { ...base,
    keys: throwing(base.keys, 'peers') }), /unreadable/);
  noEchoType(() => v.decryptPrivateMessage(text, { ...base,
    keys: throwing(base.keys, 'selfX') }), /unreadable/);
  noEchoType(() => v.decryptPrivateMessage(onText, {
    keys: { selfX: owner.selfX,
      peers: { mua: throwing(mua.pub, 'ed25519') } },
    self: 'owner', from: 'mua', meta }), /unreadable/);
  assert.throws(() => v.decryptPrivateMessage(text,
    { ...base, meta: 'junk' }), TypeError);
});

console.log(`visibility-test: ${n} passed`);
