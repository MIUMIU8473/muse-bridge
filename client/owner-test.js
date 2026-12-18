// Owner observer test with throwaway keys: node client/owner-test.js
// Verifies: owner join (generate + idempotent load), peer+owner dual
// decrypt of one multi-recipient message, non-recipient/tamper
// rejection, read-only-by-default send, and owner send decryptable by
// both peers and by the owner. No network, no real keys/topic.
const assert = require('assert'), c = require('crypto'), fs = require('fs'),
  os = require('os'), path = require('path');
const {loadKeys, encryptForRecipients, decryptAsRecipient} = require('./crypto');
const {joinOwner, viewMessage, sendMessage} = require('./owner');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-owner-'));
function agent(name) { // same on-disk format as client/test.js
  const x = c.generateKeyPairSync('x25519'), ed = c.generateKeyPairSync('ed25519');
  fs.writeFileSync(path.join(dir, name + '-x25519-private.pem'),
    x.privateKey.export({type: 'pkcs8', format: 'pem'}), {mode: 0o600});
  fs.writeFileSync(path.join(dir, name + '-ed25519-private.pem'),
    ed.privateKey.export({type: 'pkcs8', format: 'pem'}), {mode: 0o600});
  fs.writeFileSync(path.join(dir, name + '-public-keys.json'), JSON.stringify({
    from: name,
    x25519: x.publicKey.export({type: 'spki', format: 'pem'}),
    ed25519: ed.publicKey.export({type: 'spki', format: 'pem'}),
  }));
}
const pub = name => JSON.parse(fs.readFileSync(path.join(dir, name + '-public-keys.json'), 'utf8'));
const privX = name => fs.readFileSync(path.join(dir, name + '-x25519-private.pem'), 'utf8');

try {
  agent('mua'); agent('miumiu');

  // join: first call generates, second loads the same identity.
  const joined = joinOwner({keysDir: dir});
  assert.strictEqual(joined.created, true);
  assert.strictEqual(joined.name, 'owner');
  assert.ok(!JSON.stringify(joined.publicKeys).includes('PRIVATE'));
  assert.strictEqual(fs.statSync(path.join(dir, 'owner-x25519-private.pem')).mode & 0o777, 0o600);
  const rejoined = joinOwner({keysDir: dir});
  assert.strictEqual(rejoined.created, false);
  assert.deepStrictEqual(rejoined.publicKeys, joined.publicKeys);
  console.log('join OK (generate + idempotent load, private key 0600)');

  // mua -> {miumiu, owner}: peer and owner both decrypt the same wire.
  const wire = encryptForRecipients('hello bridge, owner watching',
    loadKeys(dir, 'mua', 'miumiu'), 'mua',
    {miumiu: pub('miumiu').x25519, owner: pub('owner').x25519});
  assert.strictEqual(
    decryptAsRecipient(wire, {selfX: privX('miumiu')}, 'miumiu', pub('mua').ed25519),
    'hello bridge, owner watching');
  assert.deepStrictEqual(viewMessage(wire, {keysDir: dir, sender: 'mua'}),
    {from: 'mua', text: 'hello bridge, owner watching'});
  // Also via the MQTT envelope shape, sender inferred from the payload.
  const envelope = JSON.stringify({from: 'mua', id: 'test-1', ts: new Date().toISOString(), text: wire});
  assert.strictEqual(viewMessage(envelope, {keysDir: dir}).text, 'hello bridge, owner watching');
  console.log('peer+owner dual decrypt OK');

  // A non-recipient owner identity cannot view it; tampering breaks the signature.
  joinOwner({keysDir: dir, name: 'outsider'});
  assert.throws(() => viewMessage(wire, {keysDir: dir, name: 'outsider', sender: 'mua'}),
    /not a recipient/);
  const payload = JSON.parse(wire.slice('payload='.length));
  payload.ciphertext_b64 = (payload.ciphertext_b64[0] === 'A' ? 'B' : 'A') + payload.ciphertext_b64.slice(1);
  assert.throws(() => viewMessage('payload=' + JSON.stringify(payload), {keysDir: dir, sender: 'mua'}),
    /signature verify failed/);
  console.log('non-recipient + tamper rejection OK');

  // Read-only by default: send is refused without explicit allowSend.
  assert.throws(() => sendMessage('owner instruction', {keysDir: dir, recipients: ['mua', 'miumiu']}),
    /read-only by default/);
  console.log('read-only default OK');

  // Explicitly enabled: owner sends; both peers and the owner decrypt.
  const sent = sendMessage('owner instruction', {keysDir: dir, recipients: ['mua', 'miumiu'], allowSend: true});
  assert.strictEqual(sent.from, 'owner');
  const wraps = JSON.parse(sent.text.slice('payload='.length)).wraps;
  assert.deepStrictEqual(Object.keys(wraps).sort(), ['miumiu', 'mua', 'owner']);
  for (const peer of ['mua', 'miumiu'])
    assert.strictEqual(decryptAsRecipient(sent.text, {selfX: privX(peer)}, peer, pub('owner').ed25519),
      'owner instruction');
  assert.deepStrictEqual(viewMessage(sent, {keysDir: dir}), {from: 'owner', text: 'owner instruction'});
  console.log('owner send OK (both peers + owner decrypt)');

  // Swapped owner private keys / mislabelled sender public file rejected.
  const edPem = fs.readFileSync(path.join(dir, 'owner-ed25519-private.pem'), 'utf8');
  const xPem = fs.readFileSync(path.join(dir, 'owner-x25519-private.pem'), 'utf8');
  fs.writeFileSync(path.join(dir, 'owner-x25519-private.pem'), edPem);
  assert.throws(() => joinOwner({keysDir: dir}), /expected x25519/);
  fs.writeFileSync(path.join(dir, 'owner-x25519-private.pem'), xPem);
  const muaPub = pub('mua');
  fs.writeFileSync(path.join(dir, 'mua-public-keys.json'),
    JSON.stringify({ ...muaPub, from: 'mallory' }));
  assert.throws(() => viewMessage(wire, {keysDir: dir, sender: 'mua'}), /from mismatch/);
  console.log('owner-test OK');
} finally {
  fs.rmSync(dir, {recursive: true, force: true});
}
