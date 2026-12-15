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
  check('missing key under MB_SELF-leaked name hints at MB_OWNER_NAME', () => {
    assert.throws(() => owner.loadOwnerKeys(keysDir, 'taotao'),
      /MB_SELF[\s\S]*MB_OWNER_NAME=owner/);
    assert.throws(() => owner.loadOwnerKeys(keysDir, 'owner2'),
      /Owner name is "owner2"/);
  });
  console.log(`owner-group-test: ${passed} passed`);
} finally { fs.rmSync(root, { recursive: true, force: true }); }
