// Regression test for #448: owner-web must never persist private keys.
// Extracts the MB-PRIV-PURGE block from owner/web/index.html (same pattern
// as shell-test.js) and runs it against a fake storage; also asserts the
// export / remember / gen-config paths carry no private-key fields.
const fs = require('fs'), path = require('path');
const assert = require('assert'), vm = require('vm');

const html = fs.readFileSync(path.join(__dirname, 'web', 'index.html'), 'utf8');
const m = html.match(/\/\* MB-PRIV-PURGE-BEGIN \*\/([\s\S]*?)\/\* MB-PRIV-PURGE-END \*\//);
assert.ok(m, 'MB-PRIV-PURGE block not found in owner/web/index.html');
const sandbox = { console };
vm.createContext(sandbox);
vm.runInContext(m[1] + '\n;globalThis.__purge = purgeStoredPrivateKeys;' +
  '\n;globalThis.__fields = MB_PRIVATE_KEY_FIELDS;', sandbox);
const purge = sandbox.__purge, FIELDS = [...sandbox.__fields];

let passed = 0;
const check = (n, fn) => { fn(); passed++; console.log('ok - ' + n); };
const fakeStorage = (raw) => {
  const st = { raw, writes: 0,
    getItem: () => st.raw,
    setItem: (k, v) => { st.writes++; st.raw = v; } };
  return st;
};

check('field list is exactly the seven legacy private-key fields', () => {
  assert.deepStrictEqual(FIELDS.slice().sort(),
    ['ed25519PrivatePem', 'edPrivKey', 'edPrivPem', 'privKey', 'privPem',
     'privText', 'privateKey'].sort());
});

check('purge deletes all seven fields, keeps the rest, rewrites once', () => {
  const cfg = { broker: 'wss://example.invalid', room: 'r1', autoConnect: true };
  for (const f of FIELDS) cfg[f] = 'SECRET-' + f;
  const st = fakeStorage(JSON.stringify(cfg));
  const out = purge(st, 'k');
  for (const f of FIELDS) assert.ok(!(f in out), f + ' survived purge');
  assert.strictEqual(out.broker, 'wss://example.invalid');
  assert.strictEqual(out.room, 'r1');
  assert.strictEqual(out.autoConnect, true);
  assert.strictEqual(st.writes, 1);
  assert.ok(!st.raw.includes('SECRET-'), 'rewritten storage still holds a secret');
});

check('clean config is returned untouched with no rewrite', () => {
  const st = fakeStorage(JSON.stringify({ broker: 'wss://x', room: 'r1' }));
  const out = purge(st, 'k');
  assert.strictEqual(out.room, 'r1');
  assert.strictEqual(st.writes, 0);
});

check('absent / invalid / non-object stored config yields null, no throw', () => {
  for (const raw of [null, '', 'not json{', '123', '"str"', 'null']) {
    const st = fakeStorage(raw);
    assert.strictEqual(purge(st, 'k'), null, 'raw=' + raw);
    assert.strictEqual(st.writes, 0);
  }
});

check('storage write failure still returns purged config', () => {
  const st = { getItem: () => JSON.stringify({ privPem: 'S', room: 'r1' }),
    setItem: () => { throw new Error('quota'); } };
  const out = purge(st, 'k');
  assert.strictEqual(out.room, 'r1');
  assert.ok(!('privPem' in out));
});

check('init purge runs before tryFetchLocalConfig', () => {
  const call = html.indexOf('purgeStoredPrivateKeys(localStorage, CONFIG_STORAGE_KEY)');
  const initFetch = html.indexOf('const fetched = await tryFetchLocalConfig();',
    html.indexOf('let loaded = null;'));
  assert.ok(call !== -1 && initFetch !== -1 && call < initFetch,
    'purge must run unconditionally before local config load');
});

check('export/remember path carries no private-key fields', () => {
  const start = html.indexOf('async function buildExportConfig()');
  const end = html.indexOf('async function maybePersistConfig()');
  assert.ok(start !== -1 && end > start);
  const body = html.slice(start, end);
  for (const f of FIELDS) assert.ok(!body.includes(f), 'export mentions ' + f);
  const persist = html.slice(end, html.indexOf('function saveUiPrefs'));
  assert.ok(persist.includes('buildExportConfig()'),
    'remember-config must persist via buildExportConfig');
});

check('gen-config/config output carries no private-key fields or key reads', () => {
  for (const f of ['web/gen-config.js', 'config.js', 'web/serve.js']) {
    const src = fs.readFileSync(path.join(__dirname, f), 'utf8');
    assert.ok(!/-private\.pem/.test(src), f + ' must not read private key files');
    for (const field of FIELDS)
      assert.ok(!src.includes(field), f + ' mentions ' + field);
  }
});

check('purge drops private PEM stored inside public-key fields', () => {
  const fakePriv = '-----BEGIN PRIVATE KEY-----\nFAKE-MARKER\n' +
    '-----END PRIVATE KEY-----';
  const pub = { x25519: 'xp', ed25519: 'ep' };
  const st = fakeStorage(JSON.stringify({
    broker: 'wss://x', room: 'r1',
    ownerPub: { ...pub, x25519: fakePriv },
    memberKeys: [{ from: 'lua', ...pub },
      { from: 'mallory', ...pub, ed25519: fakePriv }],
    publicKeys: { ada: { ...pub }, eve: { ...pub, x25519: fakePriv } } }));
  const out = purge(st, 'k');
  assert.strictEqual(out.ownerPub, undefined);
  assert.deepStrictEqual(JSON.parse(JSON.stringify(out.memberKeys)),
    [{ from: 'lua', ...pub }]);
  assert.deepStrictEqual([...Object.keys(out.publicKeys)], ['ada']);
  assert.strictEqual(st.writes, 1);
  assert.ok(!st.raw.includes('FAKE-MARKER'),
    'rewritten storage still holds the private material');
});

console.log('web-priv-purge: ' + passed + ' passed');
