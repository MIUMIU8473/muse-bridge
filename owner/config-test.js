// owner/config.js: one config file for CLI, serve.js and the web page.
const fs = require('fs'), os = require('os'), path = require('path');
const assert = require('assert');
const { canonicalConfigPath, resolveOwnerConfig, buildWebConfig,
  assertNoPrivatePemInPublicFields } = require('./config');

let passed = 0;
const check = (n, fn) => { fn(); passed++; console.log('ok - ' + n); };
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'mb-owner-cfg-'));
const write = (file, obj) => {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify(obj));
};

check('canonical ~/.muse-bridge/owner.config.json wins, legacy ignored', () => {
  const home = tmp(), repo = tmp(), cwd = tmp();
  write(canonicalConfigPath(home), { topic: 'canonical-topic-1' });
  write(path.join(repo, 'owner.config.json'), { topic: 'legacy-topic-1' });
  write(path.join(cwd, 'owner.config.json'), { topic: 'cwd-topic-1' });
  const r = resolveOwnerConfig({ env: {}, cwd, repoRoot: repo, home });
  assert.strictEqual(r.source, 'canonical');
  assert.strictEqual(r.path, canonicalConfigPath(home));
  assert.strictEqual(r.ignored.length, 2);
});

check('legacy fallback is deterministic while canonical is absent', () => {
  const home = tmp(), repo = tmp(), cwd = tmp();
  write(path.join(cwd, 'owner.config.json'), { topic: 'cwd-topic-1' });
  write(path.join(repo, 'owner.config.json'), { topic: 'repo-topic-1' });
  const r = resolveOwnerConfig({ env: {}, cwd, repoRoot: repo, home });
  assert.strictEqual(r.source, 'legacy');
  assert.strictEqual(r.path, path.join(repo, 'owner.config.json'));
  assert.deepStrictEqual(r.ignored, [path.join(cwd, 'owner.config.json')]);
});

check('none -> canonical path is where to create it; MB_CONFIG overrides', () => {
  const home = tmp(), repo = tmp(), cwd = tmp();
  const r = resolveOwnerConfig({ env: {}, cwd, repoRoot: repo, home });
  assert.strictEqual(r.source, 'none');
  assert.strictEqual(r.path, canonicalConfigPath(home));
  const explicit = path.join(cwd, 'mine.json');
  write(explicit, {});
  assert.strictEqual(
    resolveOwnerConfig({ env: { MB_CONFIG: explicit }, cwd, repoRoot: repo, home }).path,
    explicit);
  assert.throws(() => resolveOwnerConfig(
    { env: { MB_CONFIG: path.join(cwd, 'nope.json') }, cwd, repoRoot: repo, home }),
    /MB_CONFIG file not found/);
});

check('buildWebConfig: whitelist, disk keys win, no private fields', () => {
  const home = tmp();
  const keys = path.join(home, '.muse-bridge', 'keys');
  write(path.join(keys, 'rust-public-keys.json'),
    { from: 'rust', x25519: 'disk-x', ed25519: 'disk-e' });
  write(path.join(keys, 'owner-public-keys.json'),
    { from: 'owner', x25519: 'own-x', ed25519: 'own-e' });
  const out = buildWebConfig({
    broker: 'wss://b.example.com/mqtt', topic: 'topic-123456',
    rooms: ['muc-3', 'muc-chat-1'],
    roomMembers: { 'muc-3': ['rust', 'owner'] },
    privPem: 'SECRET1', edPrivPem: 'SECRET2',
    memberKeys: [
      { from: 'rust', x25519: 'stale-x', ed25519: 'stale-e' },
      { from: 'lua', x25519: 'lua-x', ed25519: 'lua-e', privKey: 'SECRET3' }],
  }, { env: {}, home });
  const text = JSON.stringify(out);
  assert.ok(!text.includes('SECRET'), text);
  assert.deepStrictEqual(out.memberKeys, [
    { from: 'rust', x25519: 'disk-x', ed25519: 'disk-e' },
    { from: 'lua', x25519: 'lua-x', ed25519: 'lua-e' }]);
  assert.deepStrictEqual(out.ownerPub, { x25519: 'own-x', ed25519: 'own-e' });
  assert.deepStrictEqual(out.rooms, ['muc-3', 'muc-chat-1']);
});

check('owner CLI loadConfig reads the same file and roomMembers', () => {
  const home = tmp(), cwd = tmp();
  const cfg = canonicalConfigPath(home);
  write(cfg, { broker: 'wss://b.example.com/mqtt', topic: 'topic-123456',
    rooms: ['muc-3', 'muc-chat-1'],
    roomMembers: { 'muc-3': ['rust', 'owner'] } });
  const { loadConfig } = require('./owner');
  const loaded = loadConfig({ MB_CONFIG: cfg }, cwd);
  assert.deepStrictEqual(loaded.rooms, ['muc-3', 'muc-chat-1']);
  assert.deepStrictEqual(loaded.roomMembers, { 'muc-3': ['rust', 'owner'] });
  assert.throws(() => {
    write(cfg, { roomMembers: { 'muc-3': 'rust,owner' } });
    loadConfig({ MB_CONFIG: cfg }, cwd);
  }, /roomMembers/);
});

check('private PEM in a public-key field is refused, never echoed', () => {
  const crypto = require('crypto');
  const home = tmp();
  const x = crypto.generateKeyPairSync('x25519');
  const ed = crypto.generateKeyPairSync('ed25519');
  const privPem = x.privateKey.export({ type: 'pkcs8', format: 'pem' });
  const pub = { x25519: x.publicKey.export({ type: 'spki', format: 'pem' }),
    ed25519: ed.publicKey.export({ type: 'spki', format: 'pem' }) };
  const body = privPem.split('\n')[1];
  const refused = (fn, label) => {
    let err = null;
    try { fn(); } catch (e) { err = e; }
    assert.ok(err, label + ' must throw');
    assert.ok(!err.message.includes(body), label + ' echoes key material');
    assert.ok(!err.message.includes('BEGIN'), label + ' echoes PEM header');
    assert.match(err.message, /public-key field/);
  };
  // ownerPub, memberKeys, and the other public containers.
  refused(() => buildWebConfig({ ownerPub: { ...pub, x25519: privPem } },
    { env: {}, home }), 'ownerPub.x25519');
  refused(() => buildWebConfig({
    memberKeys: [{ from: 'lua', x25519: pub.x25519, ed25519: privPem }] },
    { env: {}, home }), 'memberKeys[0].ed25519');
  refused(() => assertNoPrivatePemInPublicFields(
    { publicKeys: { lua: { ...pub, x25519: privPem } } }), 'publicKeys');
  refused(() => assertNoPrivatePemInPublicFields(
    { members: [{ from: 'lua', ...pub, ed25519: privPem }] }), 'members');
  // Shadowed by a disk key file: still alarms, never silently dropped.
  const keys = path.join(home, '.muse-bridge', 'keys');
  write(path.join(keys, 'lua-public-keys.json'),
    { from: 'lua', x25519: pub.x25519, ed25519: pub.ed25519 });
  refused(() => buildWebConfig({
    memberKeys: [{ from: 'lua', x25519: privPem, ed25519: pub.ed25519 }] },
    { env: {}, home }), 'shadowed memberKeys');
  // A disk *-public-keys.json holding private material alarms too.
  write(path.join(keys, 'mallory-public-keys.json'),
    { from: 'mallory', x25519: privPem, ed25519: pub.ed25519 });
  refused(() => buildWebConfig({}, { env: {}, home }), 'disk public file');
  fs.rmSync(path.join(keys, 'mallory-public-keys.json'));
  // Normal public keys pass through unchanged.
  const out = buildWebConfig({ broker: 'wss://b.example.com/mqtt',
    topic: 'topic-123456', ownerPub: pub,
    memberKeys: [{ from: 'ada', ...pub }] }, { env: {}, home });
  assert.deepStrictEqual(out.ownerPub, pub);
  assert.ok(out.memberKeys.some((m) => m.from === 'ada' &&
    m.x25519 === pub.x25519 && m.ed25519 === pub.ed25519));
  // Owner CLI loadConfig alarms on the same file shape.
  const cfg = canonicalConfigPath(home);
  write(cfg, { memberKeys: [{ from: 'lua', x25519: privPem,
    ed25519: pub.ed25519 }] });
  const { loadConfig } = require('./owner');
  refused(() => loadConfig({ MB_CONFIG: cfg }, home), 'loadConfig');
  // gen-config validates before the migration copy can land.
  const gen = fs.readFileSync(path.join(__dirname, 'web', 'gen-config.js'), 'utf8');
  const guardAt = gen.indexOf('assertNoPrivatePemInPublicFields');
  const copyAt = gen.indexOf('fs.copyFileSync');
  assert.ok(guardAt !== -1 && copyAt !== -1 && guardAt < copyAt,
    'gen-config must validate before copying the legacy config');
});

console.log('config-test: ' + passed + ' passed');
