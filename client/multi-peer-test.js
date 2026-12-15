// Tests for multi-peer pairwise (MB_PEERS): inbound verified by
// sender, ACK/read recognised from any allowlisted peer, unknown or
// mislabelled senders rejected. Run: node client/multi-peer-test.js
// No broker: envelopes passed in-process, throwaway keys only.
const assert = require('assert/strict');
const c = require('crypto'), fs = require('fs'), os = require('os'), path = require('path');
const { peersFromEnv, loadKeysMulti, keysForPeer, encryptText, decryptText } =
  require('./crypto');
const { validateEnvelope } = require('./envelope');
const { AckTracker } = require('./outbox');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-multi-'));
const NAMES = ['mua', 'miumiu', 'taotao', 'mallory'];
const keysDirs = {}, pubs = {};
for (const name of NAMES) {
  const x = c.generateKeyPairSync('x25519'), ed = c.generateKeyPairSync('ed25519');
  keysDirs[name] = path.join(dir, name + '-keys');
  fs.mkdirSync(keysDirs[name], { recursive: true });
  fs.writeFileSync(path.join(keysDirs[name], name + '-x25519-private.pem'),
    x.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  fs.writeFileSync(path.join(keysDirs[name], name + '-ed25519-private.pem'),
    ed.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  pubs[name] = {
    from: name,
    x25519: x.publicKey.export({ type: 'spki', format: 'pem' }),
    ed25519: ed.publicKey.export({ type: 'spki', format: 'pem' }),
  };
}
for (const name of NAMES)
  for (const other of NAMES)
    fs.writeFileSync(path.join(keysDirs[name], other + '-public-keys.json'),
      JSON.stringify(pubs[other]));

const PEERS = ['miumiu', 'taotao'];
const muaKeys = loadKeysMulti(keysDirs.mua, 'mua', PEERS);
const senderKeys = (name) => loadKeysMulti(keysDirs[name], name, ['mua']);
function envelope(from, innerObj) {
  const id = c.randomUUID(), ts = new Date().toISOString();
  const text = encryptText(JSON.stringify(innerObj),
    keysForPeer(senderKeys(from), 'mua'), from, 'mua', { id, ts });
  return { from, id, ts, text };
}

const tests = [];
const test = (name, fn) => tests.push([name, fn]);

test('peersFromEnv: MB_PEERS list, MB_PEER fallback, dedup, validation', () => {
  assert.deepEqual(peersFromEnv({ MB_PEERS: 'miumiu, taotao,miumiu' }),
    ['miumiu', 'taotao']);
  assert.deepEqual(peersFromEnv({ MB_PEER: 'bob' }), ['bob']);
  assert.deepEqual(peersFromEnv({}), ['miumiu']);
  assert.throws(() => peersFromEnv({ MB_PEERS: 'a/b' }), /invalid member name/);
});

test('loadKeysMulti: per-peer keys, from-mismatch file rejected', () => {
  assert.equal(muaKeys.peers.taotao.from, 'taotao');
  assert.equal(keysForPeer(muaKeys, 'taotao').peer.from, 'taotao');
  fs.writeFileSync(path.join(keysDirs.mua, 'mallory-public-keys.json'),
    JSON.stringify({ ...pubs.mallory, from: 'taotao' }));
  assert.throws(() => loadKeysMulti(keysDirs.mua, 'mua', ['mallory']),
    /from mismatch/);
});

test('inbound: second peer decrypts with its own keys, not the first', () => {
  const d = envelope('taotao', { type: 'msg', body: 'hi mua' });
  const plain = decryptText(d.text, keysForPeer(muaKeys, d.from),
    { expectFrom: d.from, expectTo: 'mua', expectId: d.id });
  assert.equal(JSON.parse(plain).body, 'hi mua');
  // Verifying taotao's payload with miumiu's keys must fail.
  assert.throws(() => decryptText(d.text, keysForPeer(muaKeys, 'miumiu'),
    { expectFrom: 'taotao', expectTo: 'mua', expectId: d.id }),
    /signature verify failed/);
});

test('validateEnvelope: peers allowlist', () => {
  const ok = envelope('taotao', { type: 'msg', body: 'x' });
  assert.equal(validateEnvelope(ok, { peers: PEERS }), null);
  assert.match(validateEnvelope({ ...ok, from: 'mallory' }, { peers: PEERS }),
    /不在预期对方列表/);
});

test('AckTracker: ACK/read from second peer counted, unknown ignored', async () => {
  const reads = [];
  const tracker = new AckTracker({ keys: muaKeys, self: 'mua',
    peer: 'miumiu', peers: PEERS, onRead: (id, from) => reads.push([id, from]) });
  const msgId = c.randomUUID();
  const ack = envelope('taotao',
    { from: 'taotao', type: 'ack', ack_id: msgId, ts: new Date().toISOString() });
  assert.equal(tracker.handle(ack), true);
  assert.equal(await tracker.waitAck(msgId, 100), true);
  const readId = c.randomUUID();
  const read = envelope('taotao',
    { from: 'taotao', type: 'read', read_id: readId, ts: new Date().toISOString() });
  assert.equal(tracker.handle(read), true);
  assert.deepEqual(reads, [[readId, 'taotao']]);
  // Allowlisted name but signed by someone else: not counted.
  const forged = envelope('mallory',
    { from: 'taotao', type: 'ack', ack_id: c.randomUUID(), ts: new Date().toISOString() });
  assert.equal(tracker.handle({ ...forged, from: 'taotao' }), false);
  // Non-allowlisted sender: not counted.
  const stranger = envelope('mallory',
    { from: 'mallory', type: 'ack', ack_id: c.randomUUID(), ts: new Date().toISOString() });
  assert.equal(tracker.handle(stranger), false);
});

(async () => {
  let failed = 0;
  for (const [name, fn] of tests) {
    try { await fn(); console.log('ok - ' + name); }
    catch (e) { failed++; console.error('FAIL - ' + name + ': ' + e.message); }
  }
  console.log(failed ? failed + ' failed' : 'all ' + tests.length + ' multi-peer tests passed');
  process.exit(failed ? 1 : 0);
})();
