// Owner watch groupwire decryption: distribution applied+persisted,
// room message decrypted, no ACK published by watch path.
const fs = require('fs'), os = require('os'), path = require('path');
const crypto = require('crypto'), assert = require('assert');
const groupwire = require('../client/groupwire');
const owner = require('./owner');
let passed = 0;
const check = (n, fn) => { fn(); passed++; console.log('ok - ' + n); };
function genKeys(dir, name) {
  const x = crypto.generateKeyPairSync('x25519');
  const ed = crypto.generateKeyPairSync('ed25519');
  fs.writeFileSync(path.join(dir, name + '-x25519-private.pem'),
    x.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  fs.writeFileSync(path.join(dir, name + '-ed25519-private.pem'),
    ed.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  const pub = { from: name,
    x25519: x.publicKey.export({ type: 'spki', format: 'pem' }),
    ed25519: ed.publicKey.export({ type: 'spki', format: 'pem' }) };
  fs.writeFileSync(path.join(dir, name + '-public-keys.json'), JSON.stringify(pub));
  return pub;
}
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-owner-group-'));
try {
  const keysDir = path.join(root, 'owner-keys'); fs.mkdirSync(keysDir);
  const muaDir = path.join(root, 'mua-keys'); fs.mkdirSync(muaDir);
  genKeys(muaDir, 'mua'); genKeys(keysDir, 'owner');
  for (const [from, to] of [[muaDir, keysDir], [keysDir, muaDir]])
    for (const f of fs.readdirSync(from))
      if (f.endsWith('-public-keys.json'))
        fs.copyFileSync(path.join(from, f), path.join(to, f));
  const mua = groupwire.openGroup(
    { MB_ROOM: 'room1', MB_MEMBERS: 'mua,owner' }, { keysDir: muaDir, self: 'mua' });
  const prepared = groupwire.prepareGroupSend(mua, 'hello owner room',
    { rotate: 'init', members: ['mua', 'owner'] });
  const distEnv = { from: 'mua', id: prepared.distributionIds[0],
    ts: new Date().toISOString(), text: prepared.distributions[0] };
  const msgEnv = { from: 'mua', id: prepared.id,
    ts: new Date().toISOString(), text: prepared.text };
  check('classify group payloads before wraps', () => {
    assert.strictEqual(owner.classifyPayload(distEnv.text).kind, 'group-key');
    assert.strictEqual(owner.classifyPayload(msgEnv.text).kind, 'group-msg');
  });
  check('owner placeholder topic rejected without echoing it', () => {
    for (const topic of ['replace-with-your-private-group-topic', 'your-private-group-topic']) {
      assert.throws(() => owner.requireBrokerAndTopic({ broker: 'wss://x', topic }),
        e => /占位/.test(e.message) && !e.message.includes(topic));
    }
    owner.requireBrokerAndTopic({ broker: 'wss://x', topic: 'mb-9f27-secret-42' });
    assert.throws(() => owner.requireBrokerAndTopic(
      { broker: 'wss://broker.example.com:8084/mqtt', topic: 'mb-9f27-secret-42' }), /占位/);
  });
  check('owner config non-string/blank broker/topic rejected clearly', () => {
    for (const cfg of [{ broker: 123, topic: 'mb-x-secret-1234' },
      { broker: 'wss://x', topic: 123 }, { broker: 'wss://x', topic: ['a'] },
      { broker: '  ', topic: 'mb-x-secret-1234' }, { broker: 'wss://x', topic: '  ' }])
      assert.throws(() => owner.requireBrokerAndTopic(cfg), /must be a string|missing/);
    const warns = []; const origWarn = console.warn;
    console.warn = m => warns.push(m);
    try {
      const cfg = { broker: ' wss://x ', topic: ' mb-x-secret-1234 ' };
      owner.requireBrokerAndTopic(cfg);
      assert.deepStrictEqual(cfg, { broker: 'wss://x', topic: 'mb-x-secret-1234' });
    } finally { console.warn = origWarn; }
    assert.strictEqual(warns.length, 2);
    assert.ok(warns.every(w => !w.includes('mb-x-secret-1234')));
  });
  check('owner config other fields type-checked, members forms kept', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-owner-cfg-'));
    const write = obj => fs.writeFileSync(path.join(dir, 'owner.config.json'), JSON.stringify(obj));
    for (const bad of [{ members: 42 }, { members: ['mua', 42] }, { members: [' '] },
      { members: [] }, { members: ' , ' }, { room: 789 }, { keysDir: 456 }, { ownerName: 123 }, { auditFile: true }]) {
      write(bad);
      assert.throws(() => owner.loadConfig({}, dir), /must be a string/);
    }
    write({ members: ['mua', 'owner'] });
    assert.strictEqual(owner.loadConfig({}, dir).members, 'mua,owner');
    write({ members: 'mua,owner' });
    assert.strictEqual(owner.loadConfig({}, dir).members, 'mua,owner');
  });
  check('owner config unknown keys warned by name, known silent', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-owner-cfg2-'));
    fs.writeFileSync(path.join(dir, 'owner.config.json'),
      JSON.stringify({ topci: 'x', broker: 'wss://x' }));
    const warns = []; const origWarn = console.warn;
    console.warn = m => warns.push(m);
    try { owner.loadConfig({}, dir); } finally { console.warn = origWarn; }
    const unknownWarns = warns.filter(w => w.includes('unknown key'));
    assert.strictEqual(unknownWarns.length, 1);
    assert.ok(unknownWarns[0].includes('topci'));
  });
  check('owner swapped private keys and bad member file rejected at load', () => {
    const d2 = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-owner-badkeys-'));
    for (const f of fs.readdirSync(keysDir))
      fs.copyFileSync(path.join(keysDir, f), path.join(d2, f));
    const x = fs.readFileSync(path.join(d2, 'owner-x25519-private.pem'), 'utf8');
    const ed = fs.readFileSync(path.join(d2, 'owner-ed25519-private.pem'), 'utf8');
    fs.writeFileSync(path.join(d2, 'owner-x25519-private.pem'), ed);
    assert.throws(() => owner.loadOwnerKeys(d2, 'owner'), /expected x25519/);
    fs.writeFileSync(path.join(d2, 'owner-x25519-private.pem'), x);
    fs.writeFileSync(path.join(d2, 'mua-public-keys.json'),
      JSON.stringify({ from: 'mallory', x25519: 'x', ed25519: 'y' }));
    assert.throws(() => owner.loadMembers(d2), /from mismatch/);
  });
  const members = owner.loadMembers(keysDir);
  const ctx = { ownerName: 'owner',
    ownerKeys: owner.loadOwnerKeys(keysDir, 'owner'), members };
  check('unconfigured room reported, not decrypted', () => {
    const r = owner.decryptForOwner(msgEnv, ctx, require('../client/crypto'));
    assert.strictEqual(r.status, 'group-unconfigured');
  });
  ctx.group = owner.openOwnerGroup(
    { room: 'room1', members: 'mua,owner', keysDir, ownerName: 'owner' }, members);
  check('distribution applied and ring persisted', () => {
    const r = owner.decryptForOwner(distEnv, ctx, require('../client/crypto'));
    assert.strictEqual(r.status, 'group-key');
    assert.strictEqual(r.epoch, 1);
    assert.ok(owner.formatResult(r).includes('epoch 1'));
    const ring = JSON.parse(fs.readFileSync(
      path.join(keysDir, 'room1-group.json'), 'utf8'));
    assert.strictEqual(ring.currentEpoch, 1);
  });
  check('room message decrypted for owner watch', () => {
    const r = owner.decryptForOwner(msgEnv, ctx, require('../client/crypto'));
    assert.strictEqual(r.status, 'ok');
    assert.strictEqual(r.inner.body, 'hello owner room');
  });
  check('readable format: time+sender+plaintext, important marked, Chinese verbatim', () => {
    const ts = '2026-12-16T00:00:00.000Z';
    const plain = owner.formatResult({ from: 'miumiu', ts, status: 'ok',
      inner: { type: 'msg', body: '中文消息正常显示' } });
    assert.ok(/^\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\] miumiu: 中文消息正常显示$/.test(plain), plain);
    const imp = owner.formatResult({ from: 'mua', ts, status: 'ok',
      inner: { type: 'msg', body: '【重要】需要 BB 确认' } });
    assert.ok(imp.startsWith('★重要 '), imp);
    assert.ok(owner.isImportant('阻塞：等决定') && !owner.isImportant('普通进度'));
    const multi = owner.formatResult({ from: 'mua', ts, status: 'ok',
      inner: { type: 'msg', body: '第一行\n第二行' } });
    assert.ok(/\n +第二行$/.test(multi), multi);
  });
  check('readable format: ack/read/group-key are dim system lines', () => {
    const ts = '2026-12-16T00:00:00.000Z';
    for (const r of [
      { from: 'mua', ts, status: 'ok', inner: { type: 'ack', ackId: 'x' } },
      { from: 'mua', ts, status: 'ok', inner: { type: 'read', readId: 'x' } },
      { from: 'mua', ts, status: 'group-key', epoch: 3, members: ['mua', 'owner'] },
    ]) {
      assert.ok(owner.isSystemResult(r));
      assert.ok(owner.formatResult(r).startsWith('· '), owner.formatResult(r));
      assert.ok(owner.formatResult(r, { color: true }).startsWith('\x1b[2m· '));
    }
    assert.ok(!owner.isSystemResult({ status: 'ok', inner: { type: 'msg', body: 'hi' } }));
  });
  check('missing key under MB_SELF-leaked name hints at MB_OWNER_NAME', () => {
    assert.throws(() => owner.loadOwnerKeys(keysDir, 'taotao'),
      /MB_SELF[\s\S]*MB_OWNER_NAME=owner/);
    assert.throws(() => owner.loadOwnerKeys(keysDir, 'owner2'),
      /Owner name is "owner2"/);
  });
  check('parseSendArgs unknown flag fails, -- separator keeps body', () => {
    assert.throws(() => owner.parseSendArgs(['--grup', 'hi']),
      /unknown flag --grup \(did you mean --group\?\)/);
    assert.throws(() => owner.parseSendArgs(['--bogus=pasted-secret']),
      (e) => /unknown flag --bogus/.test(e.message) &&
        !e.message.includes('pasted-secret'));
    assert.throws(() => owner.parseSendArgs(['--to', '--group', 'hi']),
      /--to needs/);
    assert.deepStrictEqual(owner.parseSendArgs(['--', '--grup', 'hi']),
      { body: '--grup hi', toList: null, group: false });
    assert.deepStrictEqual(
      owner.parseSendArgs(['--to', 'mua,miumiu', 'hi']),
      { body: 'hi', toList: ['mua', 'miumiu'], group: false });
  });
  check('G54 owner guards: empty/conflicting --to, watch clean, loadMembers', () => {
    // Explicit empty/all-blank --to never becomes broadcast;
    // --group+--to conflicts in either order.
    for (const args of [['--to', '', 'hi'], ['--to', ' , ,', 'hi'],
        ['--group', '--to', 'mua', 'hi'], ['--to', 'mua', '--group', 'hi']])
      assert.throws(() => owner.parseSendArgs(args), /--to|combined/);
    const members = owner.loadMembers(keysDir);
    assert.throws(() => owner.selectRecipients(members, 'owner', []),
      /empty/);
    assert.ok(Object.keys(owner.selectRecipients(members, 'owner', null))
      .includes('mua'), 'no --to still broadcasts');
    // Unverified watch fields: controls stripped, capped, invalid
    // ts placeholder without echo; body verbatim multi-line.
    const evil = 'x\x1b[31m\n[fake] ' + 'y'.repeat(300);
    const out = owner.formatResult({ from: evil, ts: evil,
      status: 'not-for-owner', recipients: [evil] });
    assert.ok(!out.includes('\x1b') && !out.includes('\n[fake]') &&
      out.includes('invalid-ts') && out.length < 400, out);
    const grp = owner.formatResult({ from: 'mua', ts: evil,
      status: 'group-unconfigured', room: evil });
    assert.ok(!grp.includes('\x1b') && !grp.includes('\n[fake]'), grp);
    const err = owner.formatResult({ from: 'mua', status: 'error',
      error: evil });
    assert.ok(!err.includes('\x1b') && err.length < 400, err);
    const body = owner.formatResult({ from: 'mua',
      ts: new Date().toISOString(), status: 'ok',
      inner: { type: 'msg', body: 'line1\nline2' } });
    assert.ok(body.includes('line1\n') && body.includes('line2'), body);
    // loadMembers: private PEM refused fixed/no echo, oversize
    // refused by stat gate, SPKI normalized on store.
    const d = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-owner-g54-'));
    const pub = genKeys(d, 'mua');
    const priv = fs.readFileSync(
      path.join(d, 'mua-ed25519-private.pem'), 'utf8');
    fs.writeFileSync(path.join(d, 'mua-public-keys.json'),
      JSON.stringify({ from: 'mua', x25519: pub.x25519, ed25519: priv }));
    assert.throws(() => owner.loadMembers(d), (e) =>
      /private key material/.test(e.message) &&
      /rotate/.test(e.message) && !e.message.includes('PRIVATE KEY'));
    fs.writeFileSync(path.join(d, 'mua-public-keys.json'),
      JSON.stringify({ from: 'mua', x25519: pub.x25519,
        ed25519: pub.ed25519.replace(/\n/g, '\r\n') }));
    assert.strictEqual(owner.loadMembers(d).get('mua').ed25519,
      pub.ed25519, 'SPKI normalized');
    fs.writeFileSync(path.join(d, 'mua-public-keys.json'),
      ' '.repeat(64 * 1024 + 1));
    assert.throws(() => owner.loadMembers(d), /exceeds 64KB/);
  });
  check('corrupt config/members JSON errors carry no excerpt', () => {
    const d = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-owner-cfg-'));
    const cfg = path.join(d, 'owner.config.json');
    fs.writeFileSync(cfg, '{pasted-secret');
    assert.throws(() => owner.loadConfig({ MB_CONFIG: cfg }),
      (e) => /invalid JSON/.test(e.message) &&
        !e.message.includes('pasted-secret'));
    fs.writeFileSync(path.join(d, 'mua-public-keys.json'), '{pasted-secret');
    assert.throws(() => owner.loadMembers(d),
      (e) => /invalid JSON/.test(e.message) &&
        !e.message.includes('pasted-secret'));
  });
  check('owner watch inbound 1MB cap before parseEnvelope', () => {
    const src = fs.readFileSync(path.join(__dirname, 'owner.js'), 'utf8');
    const cap = src.indexOf('if (message.length > 1024 * 1024) return;');
    const parse = src.indexOf('parseEnvelope(message.toString())');
    assert.ok(cap >= 0 && parse > cap, 'owner 1MB cap before parse');
  });
  check('owner dedup records only after verified decrypt', () => {
    // watch() is not exported: source guard for the order — has()
    // pre-check, decrypt, check() record only on verified status —
    // plus behavioral checks on the exported helpers. A forged
    // same-UUID envelope must not squat the slot before verify.
    const src = fs.readFileSync(path.join(__dirname, 'owner.js'), 'utf8');
    const pre = src.indexOf('if (dedupKey && dedup.has(dedupKey)) return null;');
    const decrypt = src.indexOf('const result = decrypt(envelope);', pre);
    const record = src.indexOf(
      'shouldRecordDedup(isObj(result) ? result.status : null)', decrypt);
    assert.ok(pre >= 0 && decrypt > pre && record > decrypt,
      'has pre-check -> decrypt -> verified-only record');
    assert.ok(src.includes('dedupGate.process(envelope,'),
      'watch runs the gate, not a copy of it');
    assert.ok(!src.includes('!dedup.check(envelope.id)'),
      'no pre-verify dedup.check on raw id');
    // Key normalization: case-flipped replay hits the same slot,
    // non-UUID never enters dedup, id preserved for display.
    const u = 'AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE';
    assert.strictEqual(owner.dedupKeyFor(u), u.toLowerCase());
    assert.strictEqual(owner.dedupKeyFor(u.toLowerCase()),
      owner.dedupKeyFor(u));
    assert.strictEqual(owner.dedupKeyFor('not-a-uuid'), null);
    assert.strictEqual(owner.parseEnvelope(JSON.stringify(
      { from: 'mua', id: 'not-a-uuid', text: 'x' })).id, 'not-a-uuid');
    for (const st of ['ok', 'group-key', 'group-key-stale'])
      assert.strictEqual(owner.shouldRecordDedup(st), true, st);
    for (const st of ['unknown-sender', 'not-for-owner', 'plaintext',
        'error', 'group-unconfigured'])
      assert.strictEqual(owner.shouldRecordDedup(st), false, st);
    // Behavioral, through the real gate + Dedup: a forged envelope
    // (verify fails) squatting the UUID first must not drop the
    // real message; the real replay (even case-flipped) shows once.
    const { Dedup } = require('../client/reliability');
    const gate = owner.createDedupGate(new Dedup());
    const id = '123e4567-e89b-42d3-a456-426614174000';
    const forged = gate.process({ id }, () => ({ status: 'error' }));
    assert.strictEqual(forged.status, 'error');
    const real = gate.process({ id }, () => ({ status: 'ok' }));
    assert.strictEqual(real.status, 'ok');
    assert.strictEqual(gate.process({ id }, () => ({ status: 'ok' })),
      null);
    assert.strictEqual(
      gate.process({ id: id.toUpperCase() }, () => ({ status: 'ok' })),
      null);
    // Non-UUID ids always process (undeduped, still displayed).
    assert.strictEqual(gate.process({ id: 'x' },
      () => ({ status: 'ok' })).status, 'ok');
    assert.strictEqual(gate.process({ id: 'x' },
      () => ({ status: 'ok' })).status, 'ok');
  });
  check('G27 owner direct-call guards', () => {
    assert.deepStrictEqual(owner.classifyPayload(null), { kind: 'malformed' });
    assert.strictEqual(owner.decodeInner(null), null);
    assert.deepStrictEqual(owner.decodeInner('hi'), { type: 'msg', body: 'hi' });
    assert.strictEqual(owner.isSystemResult(null), false);
    assert.deepStrictEqual(owner.selectRecipients(null, 'owner'), {});
    assert.strictEqual(owner.decryptForOwner(null, null).status, 'error');
    assert.strictEqual(owner.decryptForOwner(
      { from: 'mua', text: 'x' }, { members: new Map(), ownerName: 'owner' }
    ).status, 'unknown-sender');
    for (const f of [() => owner.loadConfig(null), () => owner.loadConfig({}, 42),
        () => owner.requireBrokerAndTopic(null), () => owner.loadMembers(42),
        () => owner.loadOwnerKeys(keysDir, 'a/b'),
        () => owner.keygen(keysDir, ''), () => owner.createDedupGate({}),
        () => owner.formatResult(null),
        () => owner.formatResult({}),
        () => owner.formatResult({ from: 42, status: 'ok' }),
        () => owner.formatResult({ from: 'mua', status: 42 }), () => owner.openOwnerGroup(null, new Map()),
        () => owner.parseSendArgs(null), () => owner.parseSendArgs([42]),
        () => owner.parseSendArgs(['--group', '--group']),
        () => owner.parseSendArgs(Array(257).fill('x'))])
      assert.throws(f, TypeError);
    assert.throws(() => owner.parseSendArgs(['--' + 'x'.repeat(100)]),
      (e) => /unknown flag/.test(e.message) && !e.message.includes('xxxx'));
    const big = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-owner-big-'));
    fs.writeFileSync(path.join(big, 'owner.config.json'),
      JSON.stringify({ broker: 'x'.repeat(1024 * 1024) }));
    assert.throws(() => owner.loadConfig({}, big), /exceeds 1MB/);
  });

  check('loadConfig MB_ROOMS / config rooms array / conflicts', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-owner-rooms-'));
    const write = obj => fs.writeFileSync(
      path.join(dir, 'owner.config.json'), JSON.stringify(obj));
    let cfg = owner.loadConfig({ MB_ROOMS: 'muc-3, muc-chat-1' }, dir);
    assert.deepStrictEqual(cfg.rooms, ['muc-3', 'muc-chat-1']);
    assert.strictEqual(cfg.room, 'muc-3');
    assert.strictEqual(cfg.roomsSource, 'MB_ROOMS');
    assert.throws(() => owner.loadConfig(
      { MB_ROOMS: 'muc-3', MB_ROOM: 'muc-chat-1' }, dir), /不能同时设置/);
    assert.throws(() => owner.loadConfig({ MB_ROOMS: 'muc-3,muc-3' }, dir),
      /重复/);
    cfg = owner.loadConfig({ MB_ROOM: 'room1' }, dir);
    assert.deepStrictEqual(cfg.rooms, ['room1']);
    assert.strictEqual(cfg.roomsSource, 'MB_ROOM');
    write({ rooms: ['muc-3', 'muc-chat-1'] });
    cfg = owner.loadConfig({}, dir);
    assert.deepStrictEqual(cfg.rooms, ['muc-3', 'muc-chat-1']);
    assert.strictEqual(cfg.roomsSource, 'config-rooms');
    // Env wins over the file as a whole.
    cfg = owner.loadConfig({ MB_ROOM: 'room1' }, dir);
    assert.deepStrictEqual(cfg.rooms, ['room1']);
    write({ room: 'room1', rooms: ['muc-3'] });
    assert.throws(() => owner.loadConfig({}, dir), /cannot both be set/);
    for (const bad of [{ rooms: 42 }, { rooms: [] }, { rooms: [' '] },
        { rooms: ['muc-3,muc-chat-1'] }, { rooms: ['muc-3', 42] }]) {
      write(bad);
      assert.throws(() => owner.loadConfig({}, dir), /"rooms" must be/);
    }
    write({ topci: 'x', rooms: ['muc-3'] });
    const warns = []; const origWarn = console.warn;
    console.warn = m => warns.push(m);
    try { owner.loadConfig({}, dir); } finally { console.warn = origWarn; }
    assert.strictEqual(warns.length, 1);
    assert.ok(warns[0].includes('ignored: topci '), warns[0]);
  });
  // Multi-room watch: two rooms on one topic, independent rings,
  // room-labelled output; a third unconfigured room is skipped
  // silently instead of erroring as a room mismatch.
  const { memberChangeStatement, signMemberChange } =
    require('../client/group');
  const ownerEdPriv = fs.readFileSync(
    path.join(keysDir, 'owner-ed25519-private.pem'), 'utf8');
  const muaRoom = (room, body) => {
    const g = groupwire.openGroup(
      { MB_ROOM: room, MB_MEMBERS: 'mua,owner' },
      { keysDir: muaDir, self: 'mua' });
    const auth = signMemberChange(memberChangeStatement(
      { room, epoch: 1, reason: 'init', prevMembers: [],
        members: ['mua', 'owner'] }), ownerEdPriv);
    const prep = groupwire.prepareGroupSend(g, body,
      { rotate: 'init', members: ['mua', 'owner'], ownerAuth: auth });
    return {
      dist: { from: 'mua', id: prep.distributionIds[0],
        ts: new Date().toISOString(), text: prep.distributions[0] },
      msg: { from: 'mua', id: prep.id,
        ts: new Date().toISOString(), text: prep.text } };
  };
  const roomA = muaRoom('muc-3', 'work room hello');
  const roomB = muaRoom('muc-chat-1', 'chat room hello');
  const roomC = muaRoom('muc-other', 'other room hello');
  const multiCtx = { ownerName: 'owner',
    ownerKeys: owner.loadOwnerKeys(keysDir, 'owner'), members };
  const warns2 = []; const origWarn2 = console.warn;
  console.warn = m => warns2.push(m);
  try {
    multiCtx.groups = owner.openOwnerGroups(
      { rooms: ['muc-3', 'muc-chat-1'], roomsSource: 'MB_ROOMS',
        members: 'mua,owner', keysDir, ownerName: 'owner' },
      members).groups;
  } finally { console.warn = origWarn2; }
  check('multi-room: shared members list ignored with warning', () => {
    assert.strictEqual(warns2.length, 1);
    assert.ok(warns2[0].includes('ignored in multi-room'));
  });
  check('multi-room: each room decrypts with its own ring, labelled', () => {
    for (const [room, envs, body] of [
        ['muc-3', roomA, 'work room hello'],
        ['muc-chat-1', roomB, 'chat room hello']]) {
      const d = owner.decryptForOwner(envs.dist, multiCtx,
        require('../client/crypto'));
      assert.strictEqual(d.status, 'group-key', JSON.stringify(d));
      assert.strictEqual(d.room, room);
      assert.ok(owner.formatResult(d).includes('[' + room + ']'),
        owner.formatResult(d));
      const r = owner.decryptForOwner(envs.msg, multiCtx,
        require('../client/crypto'));
      assert.strictEqual(r.status, 'ok', JSON.stringify(r));
      assert.strictEqual(r.room, room);
      assert.strictEqual(r.inner.body, body);
      assert.ok(owner.formatResult(r).includes(
        'mua [' + room + ']: ' + body), owner.formatResult(r));
      const ring = JSON.parse(fs.readFileSync(
        path.join(keysDir, room + '-group.json'), 'utf8'));
      assert.strictEqual(ring.room, room);
      assert.strictEqual(ring.currentEpoch, 1);
    }
    assert.notStrictEqual(
      fs.readFileSync(path.join(keysDir, 'muc-3-group.json'), 'utf8'),
      fs.readFileSync(path.join(keysDir, 'muc-chat-1-group.json'), 'utf8'));
  });
  check('unconfigured room skipped silently, not a mismatch error', () => {
    for (const env of [roomC.dist, roomC.msg]) {
      const r = owner.decryptForOwner(env, multiCtx,
        require('../client/crypto'));
      assert.strictEqual(r.status, 'group-other-room');
      assert.strictEqual(r.room, 'muc-other');
    }
    // Legacy single-room watch: the other room is skipped too
    // (this was the terminal flood), own room still decrypts.
    const single = owner.decryptForOwner(roomB.msg, ctx,
      require('../client/crypto'));
    assert.strictEqual(single.status, 'group-other-room');
    const own = owner.decryptForOwner(msgEnv, ctx,
      require('../client/crypto'));
    assert.strictEqual(own.status, 'ok');
    assert.strictEqual(own.room, 'room1');
    // watch() prints nothing for the skip status.
    const src = fs.readFileSync(path.join(__dirname, 'owner.js'), 'utf8');
    assert.ok(src.includes(
      "if (result.status === 'group-other-room') return;"));
    assert.ok(!owner.shouldRecordDedup('group-other-room'));
  });
  console.log(`owner-group-test: ${passed} passed`);
} finally { fs.rmSync(root, { recursive: true, force: true }); }
