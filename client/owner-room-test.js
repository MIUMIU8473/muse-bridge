// Owner room tests: node client/owner-room-test.js (throwaway keys)
const assert = require('assert/strict');
const c = require('crypto'), fs = require('fs'), os = require('os'), path = require('path');
const { openGroup, prepareGroupSend, handleGroupEnvelope, groupAckText } = require('./groupwire');
const { MemberAckTracker, openOwnerRoom, ownerWatch, ownerSend, isOwnerInstruction } = require('./owner-room');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-owner-room-'));
const NAMES = ['a', 'b', 'owner']; const keysDirs = {}, pubs = {};
for (const n of NAMES) {
  const x = c.generateKeyPairSync('x25519'), ed = c.generateKeyPairSync('ed25519');
  keysDirs[n] = path.join(dir, n); fs.mkdirSync(keysDirs[n], { recursive: true });
  fs.writeFileSync(path.join(keysDirs[n], n + '-x25519-private.pem'), x.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  fs.writeFileSync(path.join(keysDirs[n], n + '-ed25519-private.pem'), ed.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  pubs[n] = { from: n, x25519: x.publicKey.export({ type: 'spki', format: 'pem' }), ed25519: ed.publicKey.export({ type: 'spki', format: 'pem' }) };
}
for (const n of NAMES) for (const o of NAMES)
  fs.writeFileSync(path.join(keysDirs[n], o + '-public-keys.json'), JSON.stringify(pubs[o]));
const env = (from, text, id) => ({ from, id: id || JSON.parse(text.slice(text.indexOf('payload=') + 8)).mid || c.randomUUID(), ts: new Date().toISOString(), text });

// a inits room incl owner; owner watch read-only (no ACK by default)
const a = openGroup({ MB_ROOM: 'r1' }, { keysDir: keysDirs.a, self: 'a' });
const b = openGroup({ MB_ROOM: 'r1', MB_MEMBERS: 'a,b,owner' }, { keysDir: keysDirs.b, self: 'b' });
const owner = openOwnerRoom({ MB_ROOM: 'r1', MB_MEMBERS: 'a,b,owner' }, { keysDir: keysDirs.owner });
assert.equal(owner.ownerAck, false);
const p1 = prepareGroupSend(a, 'hello owner', { rotate: 'init', members: 'a,b,owner' });
let r = ownerWatch(owner, env('a', p1.distributions[0], p1.distributionIds[0]));
assert.equal(r.kind, 'group-key'); assert.equal(r.ackText, null);
handleGroupEnvelope(b, env('a', p1.distributions[0], p1.distributionIds[0]));
r = ownerWatch(owner, env('a', p1.text, p1.id));
assert.equal(r.plain, 'hello owner'); assert.equal(r.ackText, null);
console.log('owner formal member + watch read-only (ownerAck=false) OK');

// per-member ACK: owner not required by default
const tracker = new MemberAckTracker(['a', 'b', 'owner'], { self: 'a' });
assert.deepEqual(tracker.status().pending, ['b']);
assert.equal(tracker.record('b').complete, true);
const tracker2 = new MemberAckTracker(['a', 'b', 'owner'], { self: 'a', ownerAck: true });
assert.deepEqual(tracker2.status().pending, ['b', 'owner']);
console.log('per-member ACK (owner excluded unless ownerAck) OK');

// owner sends group-encrypted; agents verify signature = instruction
const sent = ownerSend(owner, 'do the thing');
const msgEnv = sent.envelopes[sent.envelopes.length - 1];
const ra = handleGroupEnvelope(a, msgEnv);
assert.equal(ra.plain, 'do the thing'); assert.equal(isOwnerInstruction(ra), true);
const rb = handleGroupEnvelope(b, msgEnv);
assert.equal(isOwnerInstruction(rb), true);
// forwarded quote by a does not count
const p2 = prepareGroupSend(a, 'owner said: do the thing');
assert.equal(isOwnerInstruction(handleGroupEnvelope(b, env('a', p2.text, p2.id))), false);
console.log('owner group send + verified instruction OK');

// ownerAck=true watch ACKs
const ownerAckRoom = openOwnerRoom({ MB_ROOM: 'r1', MB_MEMBERS: 'a,b,owner' }, { keysDir: keysDirs.owner, ownerAck: true });
const p3 = prepareGroupSend(b, 'ping');
r = ownerWatch(ownerAckRoom, env('b', p3.text, p3.id));
assert.ok(r.ackText);
console.log('ownerAck=true ACK OK');
// Direct-call guards (G16)
{
  assert.throws(() => new MemberAckTracker('a,b'), TypeError);
  assert.throws(() => new MemberAckTracker(null), TypeError);
  assert.throws(() => new MemberAckTracker(['a'], null), TypeError);
  assert.throws(() => new MemberAckTracker(['a'], 'x'), TypeError);
  const dirty = new MemberAckTracker(['a', 'b', 'b', '', 42, null, 'owner'],
    { self: 'a' });
  assert.deepEqual(dirty.required, ['b'], 'dirty members filtered + deduped');
  const strictAck = new MemberAckTracker(['a', 'owner'],
    { self: 'a', ownerAck: 'false' });
  assert.deepEqual(strictAck.required, [], "ownerAck 'false' string not truthy-opened");
  const defaults = new MemberAckTracker(['a', 'owner'],
    { self: 42, owner: null });
  assert.equal(defaults.self, null); assert.equal(defaults.owner, 'owner');
  assert.deepEqual(defaults.required, ['a']);
  assert.throws(() => openOwnerRoom(null), TypeError);
  assert.throws(() => openOwnerRoom('x'), TypeError);
  assert.throws(() => openOwnerRoom({}, null), TypeError);
  assert.throws(() => openOwnerRoom({}, 'x'), TypeError);
  // Non-string opts count as unset: falls through to env, then the
  // documented required-errors (not a stringified path/name).
  assert.throws(() => openOwnerRoom({}, { name: 42, keysDir: 42, room: 42 }),
    /MB_KEYS_DIR required/);
  assert.throws(() => ownerWatch(null, {}), TypeError);
  assert.throws(() => ownerWatch({}, {}), TypeError);
  assert.throws(() => ownerSend(null, 'hi'), TypeError);
  assert.throws(() => ownerSend({}, 'hi'), TypeError);
  for (const badText of ['', '   ', null, 42, {}])
    assert.throws(() => ownerSend(owner, badText), TypeError);
  assert.throws(() => ownerSend(owner, 'hi', null), TypeError);
  assert.equal(isOwnerInstruction(null), false);
  assert.equal(isOwnerInstruction('x'), false);
  assert.equal(isOwnerInstruction({ kind: 'msg', from: 'owner' }, 42), true);
  assert.equal(isOwnerInstruction({ kind: 'msg', from: 'a' }, null), false);
  console.log('ok - owner-room direct-call guards (G16)');
}

// G48 owner-room guards
{
  const fresh = path.join(dir, 'g48-keys');
  const base = { MB_ROOM: 'r1', MB_MEMBERS: 'a,b,owner' };
  // ① present-invalid members: fixed TypeError, no env fallback,
  // and no orphan owner key left behind (joinOwner runs last).
  for (const bad of [[], ['a,b', 'owner'], [' a', 'owner'], ['a ', 'owner'],
      ['a', 42, 'owner'], 'a,,owner', 'a, owner', '', 42, null])
    assert.throws(() => openOwnerRoom(base, { keysDir: fresh, members: bad }),
      TypeError, 'bad members ' + JSON.stringify(bad));
  assert.throws(() => openOwnerRoom({ MB_ROOM: 'r1', MB_MEMBERS: 'a, owner' },
    { keysDir: fresh }), TypeError);
  assert.throws(() => openOwnerRoom({ MB_ROOM: 'r1', MB_MEMBERS: 'a,b' },
    { keysDir: fresh }), TypeError, 'members must include self');
  assert.throws(() => openOwnerRoom({ MB_MEMBERS: 'a,owner' },
    { keysDir: fresh }), /MB_ROOM required/);
  assert.equal(fs.existsSync(fresh), false, 'no orphan key on bad config');
  // ② env not spread: unrelated throwing getter never fires.
  const envG = { ...base };
  Object.defineProperty(envG, 'MB_UNRELATED', { enumerable: true,
    get() { throw new Error('must not fire'); } });
  const roomG = openOwnerRoom(envG, { keysDir: keysDirs.owner });
  assert.equal(roomG.name, 'owner');
  const envBad = { ...base };
  Object.defineProperty(envBad, 'MB_ROOM', { enumerable: true,
    get() { throw new Error('secret-original'); } });
  assert.throws(() => openOwnerRoom(envBad, { keysDir: keysDirs.owner }),
    (e) => e instanceof TypeError && !/secret-original/.test(e.message));
  console.log('ok - G48 members strict + whitelist snapshot + joinOwner last');
  // ④ ownerWatch: 'false' strings never ACK/read; id snapshot frozen.
  const p4 = prepareGroupSend(a, 'g48 watch');
  const watchRoom = openOwnerRoom(base, { keysDir: keysDirs.owner });
  watchRoom.ownerAck = 'false'; watchRoom.ownerRead = 'false';
  let rw = ownerWatch(watchRoom, env('a', p4.text, p4.id));
  assert.equal(rw.kind, 'msg');
  assert.equal(rw.ackText, null); assert.equal(rw.readText, null);
  console.log('ok - G48 ownerWatch ===true only');
}
// G56: '-' reserved room rejected before any disk touch.
assert.throws(() => openOwnerRoom({ MB_ROOM: '-',
  MB_MEMBERS: 'a,b,owner' }, { keysDir: keysDirs.owner }),
  /room invalid/);
console.log('ok - G56 owner-room reserved room name');
console.log('all owner-room tests passed');
