// Owner web config auto-apply: rooms/members come from the imported
// config (re-import overwrites, absent clears), the persisted copy is
// whitelist-built with no private-key field anywhere, and reconnect
// refills empty fields from it. Extracts the MB-CONFIG block.
const fs = require('fs'), path = require('path');
const assert = require('assert'), vm = require('vm');

const html = fs.readFileSync(path.join(__dirname, 'web', 'index.html'), 'utf8');
const m = html.match(/\/\* MB-CONFIG-BEGIN \*\/([\s\S]*?)\/\* MB-CONFIG-END \*\//);
assert.ok(m, 'MB-CONFIG block not found in owner/web/index.html');
const sandbox = { console };
vm.createContext(sandbox);
vm.runInContext(m[1] +
  '\n;globalThis.__f = { configRoomList, roomsMembersFromConfig,' +
  ' normalizePersistedConfig, formatRoomMembersInput };', sandbox);
const { configRoomList, roomsMembersFromConfig, normalizePersistedConfig } =
  sandbox.__f;
const plain = (v) => JSON.parse(JSON.stringify(v));

let passed = 0;
const check = (n, fn) => { fn(); passed++; console.log('ok - ' + n); };

check('rooms from array, comma string, and legacy room field', () => {
  assert.deepStrictEqual(plain(configRoomList({ rooms: [' muc-3 ', 'muc-chat-1', ''] })),
    ['muc-3', 'muc-chat-1']);
  assert.deepStrictEqual(plain(configRoomList({ rooms: 'muc-3, muc-taoxi-1' })),
    ['muc-3', 'muc-taoxi-1']);
  assert.deepStrictEqual(plain(configRoomList({ room: 'muc-3' })), ['muc-3']);
  assert.deepStrictEqual(plain(configRoomList({})), []);
  assert.deepStrictEqual(plain(configRoomList(null)), []);
});

check('per-room members object formats to per-room text', () => {
  const r = roomsMembersFromConfig({
    rooms: ['muc-3', 'muc-taoxi-1'],
    roomMembers: { 'muc-3': ['miumiu', 'mua', 'owner'],
      'muc-taoxi-1': ['taotao', 'xiaorunrun', 'owner'] } });
  assert.deepStrictEqual(plain(r.rooms), ['muc-3', 'muc-taoxi-1']);
  assert.strictEqual(r.roomMembersText,
    'muc-3=miumiu,mua,owner;muc-taoxi-1=taotao,xiaorunrun,owner');
});

check('re-import overwrites: config without rooms/members clears both', () => {
  const r = roomsMembersFromConfig({ broker: 'wss://x', topic: 't' });
  assert.deepStrictEqual(plain(r.rooms), []);
  assert.strictEqual(r.roomMembersText, '');
});

check('multi-room shared member list is refused, single-room kept', () => {
  assert.strictEqual(roomsMembersFromConfig({
    rooms: ['a', 'b'], roomMembers: ['miumiu', 'owner'] }).roomMembersText, '');
  assert.strictEqual(roomsMembersFromConfig({
    rooms: ['a'], members: ['miumiu', 'owner'] }).roomMembersText, 'miumiu,owner');
});

check('persisted copy strips every private-key field, nested too', () => {
  const out = normalizePersistedConfig({
    broker: ' wss://x ', topic: 't', ownerName: 'owner',
    rooms: ['muc-3'], roomMembers: { 'muc-3': ['miumiu', 'owner'] },
    privPem: 'SECRET1', edPrivPem: 'SECRET2', privateKey: 'SECRET3',
    ownerPub: { x25519: 'xp', ed25519: 'ep', privPem: 'SECRET4' },
    memberKeys: [{ from: 'miumiu', x25519: 'x', ed25519: 'e', privKey: 'SECRET5' }],
    autoConnect: true, extra: 'drop-me' });
  const text = JSON.stringify(out);
  assert.ok(!text.includes('SECRET'), text);
  assert.ok(!text.includes('drop-me'), text);
  assert.deepStrictEqual(plain(out.rooms), ['muc-3']);
  assert.deepStrictEqual(plain(out.roomMembers), { 'muc-3': ['miumiu', 'owner'] });
  assert.deepStrictEqual(plain(out.memberKeys),
    [{ from: 'miumiu', x25519: 'x', ed25519: 'e' }]);
  assert.deepStrictEqual(plain(out.ownerPub), { x25519: 'xp', ed25519: 'ep' });
});

check('persisted copy round-trips rooms/members for page-open apply', () => {
  const stored = normalizePersistedConfig({
    rooms: 'muc-3,muc-chat-1,muc-taoxi-1',
    roomMembers: { 'muc-3': 'miumiu,mua,owner' } });
  const r = roomsMembersFromConfig(stored);
  assert.deepStrictEqual(plain(r.rooms), ['muc-3', 'muc-chat-1', 'muc-taoxi-1']);
  assert.strictEqual(r.roomMembersText, 'muc-3=miumiu,mua,owner');
});

check('normalize rejects non-objects and defaults ownerName', () => {
  assert.strictEqual(normalizePersistedConfig(null), null);
  assert.strictEqual(normalizePersistedConfig([1]), null);
  assert.strictEqual(normalizePersistedConfig({}).ownerName, 'owner');
});

check('page wiring: import persists, reconnect refills, no switch buttons', () => {
  assert.ok(html.includes('persistImportedConfig(parsed)'), 'file import persists');
  assert.ok(html.includes('persistImportedConfig(fetched.data)'), 'reload persists');
  assert.ok(html.includes('refillRoomsFromPersistedConfig();\n    const ctx'),
    'reconnect refill before collectInputs');
  // Bibby kept the dropdown filter and cancelled room switch buttons.
  assert.ok(!/roomSwitch|switchRoom/.test(html), 'no room switch buttons added');
  assert.ok(html.includes('!normalized.broker || !normalized.topic'),
    'incomplete config does not overwrite saved config');
});

check('private PEM in a public-key field is refused before saving', () => {
  const fakePriv = '-----BEGIN PRIVATE KEY-----\nFAKE-KEY-MATERIAL-MARKER\n' +
    '-----END PRIVATE KEY-----\n';
  const pub = { x25519: '-----BEGIN PUBLIC KEY-----\nx\n-----END PUBLIC KEY-----',
    ed25519: '-----BEGIN PUBLIC KEY-----\ne\n-----END PUBLIC KEY-----' };
  const refused = (cfg, label) => {
    let err = null;
    try { normalizePersistedConfig(cfg); } catch (e) { err = e; }
    assert.ok(err, label + ' must throw (nothing is persisted)');
    assert.ok(!err.message.includes('FAKE-KEY-MATERIAL-MARKER'),
      label + ' echoes key material');
    assert.ok(!err.message.includes('BEGIN'), label + ' echoes PEM header');
  };
  refused({ broker: 'wss://x', topic: 't',
    ownerPub: { ...pub, x25519: fakePriv } }, 'ownerPub.x25519');
  refused({ broker: 'wss://x', topic: 't',
    memberKeys: [{ from: 'lua', ...pub, ed25519: fakePriv }] },
    'memberKeys[0].ed25519');
  refused({ broker: 'wss://x', topic: 't',
    publicKeys: { lua: { ...pub, x25519: fakePriv } } }, 'publicKeys');
  refused({ broker: 'wss://x', topic: 't',
    members: [{ from: 'lua', ...pub, x25519: fakePriv }] }, 'members');
  // Normal public keys still normalize/persist unchanged.
  const out = normalizePersistedConfig({ broker: 'wss://x', topic: 't',
    ownerPub: pub, memberKeys: [{ from: 'lua', ...pub }] });
  assert.deepStrictEqual(plain(out.ownerPub), pub);
  assert.deepStrictEqual(plain(out.memberKeys), [{ from: 'lua', ...pub }]);
  // Import and export paths guard before mutating / downloading.
  const applyAt = html.indexOf('function applyConfigObject');
  const guardAt = html.indexOf('assertNoPrivatePemInPublicFields(cfg);', applyAt);
  const mutateAt = html.indexOf("$('broker').value", applyAt);
  assert.ok(guardAt !== -1 && mutateAt !== -1 && guardAt < mutateAt,
    'applyConfigObject must refuse before applying any field');
  const exportBody = html.slice(html.indexOf('async function buildExportConfig()'),
    html.indexOf('async function maybePersistConfig()'));
  assert.ok(exportBody.includes('assertNoPrivatePemInPublicEntry'),
    'buildExportConfig must refuse private material before export');
});

console.log('web-config-test: ' + passed + ' passed');
