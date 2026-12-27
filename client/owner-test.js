// Owner observer test with throwaway keys: node client/owner-test.js
// Verifies: owner join (generate + idempotent load), peer+owner dual
// decrypt of one multi-recipient message, non-recipient/tamper
// rejection, read-only-by-default send, and owner send decryptable by
// both peers and by the owner. No network, no real keys/topic.
const assert = require('assert'), c = require('crypto'), fs = require('fs'),
  os = require('os'), path = require('path');
const {loadKeys, encryptForRecipients, decryptAsRecipient} = require('./crypto');
const {Dedup} = require('./reliability');
const {joinOwner, loadOwner, viewMessage, sendMessage, publishMessage,
  watch, createWatchGate, createSkipLogger} = require('./owner');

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
  // joinOwner mid-write failure: partial set removed, retry not wedged.
  const dir2 = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-owner-join-'));
  try {
    const realWrite = fs.writeFileSync;
    let calls = 0;
    fs.writeFileSync = function (fd, data) {
      calls++;
      if (calls === 2) {
        realWrite(fd, 'PARTIAL');
        throw Object.assign(new Error('simulated mid-write failure'), {code: 'EIO'});
      }
      return realWrite(fd, data);
    };
    try {
      assert.throws(() => joinOwner({keysDir: dir2}), /simulated mid-write failure/);
    } finally { fs.writeFileSync = realWrite; }
    assert.deepStrictEqual(fs.readdirSync(dir2), [],
      'partial second file and first file both removed');
    assert.strictEqual(joinOwner({keysDir: dir2}).created, true, 'retry joins cleanly');
    console.log('ok - joinOwner mid-write failure removes partial set, retry works');

    // Close failure after write+fsync: complete key set is kept.
    const dirClose = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-owner-close-'));
    try {
      // Node 18 also calls fs.closeSync during the verification reads.
      // Inject only after successful fsync of each newly written file.
      const realClose = fs.closeSync, realFsync = fs.fsyncSync;
      const synced = new Set();
      let failures = 0;
      fs.fsyncSync = fd => { realFsync(fd); synced.add(fd); };
      fs.closeSync = fd => {
        realClose(fd);
        if (!synced.delete(fd)) return;
        failures++;
        throw Object.assign(new Error('simulated close failure'), {code: 'EIO'});
      };
      let joinedClose;
      try { joinedClose = joinOwner({keysDir: dirClose}); }
      finally { fs.closeSync = realClose; fs.fsyncSync = realFsync; }
      assert.strictEqual(failures, 3, 'injected after all three key file writes');
      assert.strictEqual(joinedClose.created, true);
      assert.strictEqual(fs.readdirSync(dirClose).length, 3,
        'complete key set kept despite close failure');
      console.log('ok - joinOwner close failure after fsync keeps key set');
    } finally { fs.rmSync(dirClose, {recursive: true, force: true}); }

    // EEXIST race: a file appearing mid-join is never unlinked, only
    // this run's own created files are cleaned up.
    const dir3 = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-owner-race-'));
    try {
      const realOpen = fs.openSync;
      let planted = false;
      fs.openSync = function (file, flags, mode) {
        if (!planted && String(file).endsWith('-x25519-private.pem')) {
          planted = true;
          fs.writeFileSync(path.join(dir3, 'owner-ed25519-private.pem'), 'SENTINEL');
        }
        return realOpen(file, flags, mode);
      };
      try {
        assert.throws(() => joinOwner({keysDir: dir3}), e => e.code === 'EEXIST');
      } finally { fs.openSync = realOpen; }
      assert.deepStrictEqual(fs.readdirSync(dir3), ['owner-ed25519-private.pem']);
      assert.strictEqual(
        fs.readFileSync(path.join(dir3, 'owner-ed25519-private.pem'), 'utf8'), 'SENTINEL');
      console.log('ok - joinOwner EEXIST cleans only own files, pre-existing untouched');
    } finally { fs.rmSync(dir3, {recursive: true, force: true}); }

    // loadOwner recovers a lost pub atomically; a mid-write failure
    // during recovery leaves no partial pub/tmp and retry succeeds.
    const pubPath = path.join(dir2, 'owner-public-keys.json');
    const pubBefore = fs.readFileSync(pubPath, 'utf8');
    fs.unlinkSync(pubPath);
    const realWrite2 = fs.writeFileSync;
    fs.writeFileSync = function (fd, data) {
      realWrite2(fd, 'PARTIAL');
      throw Object.assign(new Error('simulated recovery failure'), {code: 'EIO'});
    };
    try {
      assert.throws(() => loadOwner({keysDir: dir2}), /simulated recovery failure/);
    } finally { fs.writeFileSync = realWrite2; }
    assert.ok(!fs.existsSync(pubPath), 'no partial pub left');
    assert.deepStrictEqual(fs.readdirSync(dir2).filter(f => f.includes('.tmp-')), [],
      'no tmp left');
    loadOwner({keysDir: dir2});
    assert.strictEqual(fs.readFileSync(pubPath, 'utf8'), pubBefore,
      'recovered pub identical');
    console.log('ok - loadOwner pub recovery atomic, failure leaves nothing partial');
  } finally { fs.rmSync(dir2, {recursive: true, force: true}); }

  { // unknown CLI flag fails by name instead of silent swallow
    const {spawnSync} = require('child_process');
    const run = (args) => spawnSync(process.execPath,
      [path.join(__dirname, 'owner.js'), ...args],
      {encoding: 'utf8', input: ''});
    let r = run(['send', '--allow-sned', '--to', 'mua']);
    assert.strictEqual(r.status, 1, r.stdout + r.stderr);
    assert.match(r.stderr, /unknown flag --allow-sned \(did you mean --allow-send\?\)/);
    r = run(['join', '--keys-dri', dir]);
    assert.strictEqual(r.status, 1, r.stdout + r.stderr);
    assert.match(r.stderr, /unknown flag --keys-dri \(did you mean --keys-dir\?\)/);
    r = run(['view', '--listen=true']);
    assert.strictEqual(r.status, 1, r.stdout + r.stderr);
    assert.match(r.stderr, /--listen is a boolean flag/);
    r = run(['join', '--name', '--force']);
    assert.strictEqual(r.status, 1, r.stdout + r.stderr);
    assert.match(r.stderr, /--name needs a value/);
    console.log('ok - owner CLI unknown flag fails by name');
  }
  { // corrupt owner pub / payload JSON: fixed wording, no excerpt
    const d3 = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-owner-excerpt-'));
    joinOwner({ keysDir: d3 });
    const pub = path.join(d3, 'owner-public-keys.json');
    const orig = fs.readFileSync(pub, 'utf8');
    fs.writeFileSync(pub, '{pasted-secret');
    assert.throws(() => loadOwner({ keysDir: d3 }),
      (e) => /invalid JSON/.test(e.message) &&
        !e.message.includes('pasted-secret'));
    fs.writeFileSync(pub, orig);
    assert.throws(
      () => viewMessage('payload={pasted-secret', { keysDir: d3 }),
      (e) => /invalid JSON/.test(e.message) &&
        !e.message.includes('pasted-secret'));
    console.log('ok - owner corrupt JSON errors carry no excerpt');
  }
  { // inbound cap guard: watch drops >1MB before JSON.parse, like daemon
    const src = fs.readFileSync(path.join(__dirname, 'owner.js'), 'utf8');
    const cap = src.indexOf('if (m.length > 1024 * 1024) return;');
    const parse = src.indexOf('JSON.parse(m.toString())');
    assert.ok(cap >= 0 && parse > cap, 'owner watch 1MB cap before parse');
    console.log('ok - owner watch inbound 1MB cap guard');
  }
  // Watch dedup gate: forged (view throws) first must not squat
  // the UUID; real message shows once, case-flipped replay
  // suppressed, non-UUID always processes, bound evicts oldest.
  {
    const { createWatchGate, createSkipLogger } = require('./owner');
    const { Dedup } = require('./reliability');
    const skips = [];
    const gate = createWatchGate(new Dedup(),
      (d) => { if (d.bad) throw new Error('verify failed');
               return { from: 'mua', text: 'hi' }; },
      createSkipLogger((l) => skips.push(l)));
    const id = '123e4567-e89b-42d3-a456-426614174000';
    assert.strictEqual(gate.process({ id, bad: true }), null);
    assert.strictEqual(gate.process({ id }).text, 'hi');
    assert.strictEqual(gate.process({ id }), null);
    assert.strictEqual(gate.process({ id: id.toUpperCase() }), null);
    assert.strictEqual(gate.process({ id: 'x' }).text, 'hi');
    assert.strictEqual(gate.process({ id: 'x' }).text, 'hi');
    // [skip] throttle: same label suppressed with count on change.
    let failKind = 0;
    const g2 = createWatchGate(new Dedup(),
      () => { throw failKind ? new TypeError('bad shape')
                              : new Error('verify failed'); },
      createSkipLogger((l) => skips.push(l)));
    const u = (n) => '123e4567-e89b-42d3-a456-' +
      String(n).padStart(12, '0');
    g2.process({ id: u(1) }); g2.process({ id: u(2) });
    g2.process({ id: u(3) });
    failKind = 1; g2.process({ id: u(4) });
    assert.ok(skips.some(l => /\(x2 suppressed\)/.test(l)),
      skips.join('\n'));
    // Bound: 1001st verified id evicts the oldest (replay shows).
    const g3 = createWatchGate(new Dedup(1000), // explicit bound; S6 default is 50000
      () => ({ from: 'mua', text: 'hi' }), () => {});
    for (let i = 0; i <= 1000; i++) g3.process({ id: u(i) });
    assert.strictEqual(g3.process({ id: u(1000) }), null);
    assert.strictEqual(g3.process({ id: u(0) }).text, 'hi');
    console.log('ok - owner watch dedup gate + skip throttle');
  }
  // G21 direct-call guards.
  {
    for (const bad of [null, 42, 'x', []]) {
      assert.throws(() => loadOwner(bad), TypeError);
      assert.throws(() => joinOwner(bad), TypeError);
      assert.throws(() => viewMessage('payload={}', bad), TypeError);
      assert.throws(() => sendMessage('x', bad), TypeError);
      assert.throws(() => publishMessage({}, bad), TypeError);
      assert.throws(() => watch(bad), TypeError);
    }
    assert.throws(() => loadOwner({name: 42, keysDir: dir}), TypeError);
    assert.throws(() => loadOwner({name: '__proto__', keysDir: dir}));
    assert.throws(() => loadOwner({keysDir: 42}), TypeError);
    // Illegal join writes nothing.
    const empty = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-owner-g21-'));
    assert.throws(() => joinOwner({keysDir: empty, name: '../evil'}));
    assert.deepStrictEqual(fs.readdirSync(empty), []);
    fs.rmSync(empty, {recursive: true, force: true});
    assert.throws(() => sendMessage(42, {keysDir: dir, allowSend: true,
      recipients: ['miumiu']}), TypeError);
    assert.throws(() => sendMessage('x', {keysDir: dir, allowSend: true,
      recipients: ['__proto__']}));
    assert.throws(() => sendMessage('x', {keysDir: dir, allowSend: 'true',
      recipients: ['miumiu']}), /read-only/);
    // Listing the owner among recipients collapses to the owner wrap.
    const selfEnv = sendMessage('note to self', {keysDir: dir,
      allowSend: true, recipients: ['owner', 'miumiu']});
    assert.strictEqual(viewMessage(selfEnv.text, {keysDir: dir}).text,
      'note to self');
    for (const bad of [42, null, []])
      assert.throws(() => viewMessage(bad, {keysDir: dir}), TypeError);
    assert.throws(() => viewMessage('payload=null', {keysDir: dir}));
    assert.throws(() => viewMessage('payload=[]', {keysDir: dir}));
    assert.throws(() => viewMessage('payload="x"', {keysDir: dir}));
    assert.throws(() => publishMessage(null, {}), TypeError);
    assert.throws(() => watch({keysDir: dir, seconds: -1}), TypeError);
    assert.throws(() => watch({keysDir: dir, seconds: NaN}), TypeError);
    assert.throws(() => createWatchGate(null, () => {}), TypeError);
    assert.throws(() => createWatchGate(new Dedup(), null), TypeError);
    assert.strictEqual(typeof createSkipLogger('junk'), 'function');
    console.log('ok - G21 owner direct-call guards');
  }
  console.log('owner-test OK');
} finally {
  fs.rmSync(dir, {recursive: true, force: true});
}
