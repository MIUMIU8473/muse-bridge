// Tests with throwaway keys: node client/test.js
// No test framework: Node built-in assert only. Exits non-zero on any failure.
const assert = require('assert/strict');
const c = require('crypto'), fs = require('fs'), os = require('os'), path = require('path');
const { loadKeys, loadOwnerPublic, encryptText, decryptText, encryptForRecipients, decryptAsRecipient, peerBindingUpdate, checkBinding, checkName, loadPrivate, loadPeerPublic, peersFromEnv, loadKeysMulti, keysForPeer, wrapKey, unwrapKey, parsePayload: parseCryptoPayload } = require('./crypto');
const { Dedup, ackFor, sendWithRetry } = require('./reliability');
const { validateEnvelope, ackTsFresh } = require('./envelope');
const { keysDirFromEnv, inboxFromEnv, isLegacyDir } = require('./paths');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-'));
const pub = {}; // name -> {x25519, ed25519} public PEMs
function agent(name) {
  const x = c.generateKeyPairSync('x25519'), ed = c.generateKeyPairSync('ed25519');
  fs.writeFileSync(path.join(dir, name + '-x25519-private.pem'), x.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  fs.writeFileSync(path.join(dir, name + '-ed25519-private.pem'), ed.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  pub[name] = {
    x25519: x.publicKey.export({ type: 'spki', format: 'pem' }),
    ed25519: ed.publicKey.export({ type: 'spki', format: 'pem' }),
  };
  fs.writeFileSync(path.join(dir, name + '-public-keys.json'), JSON.stringify({ from: name, ...pub[name] }));
}
agent('a'); agent('b'); agent('owner'); agent('c'); // c = third party / non-member

const ka = loadKeys(dir, 'a', 'b');       // a sends to b
const kb = loadKeys(dir, 'b', 'a');       // b receives from a
const kOwner = loadKeys(dir, 'owner', 'a');
const kcFromA = loadKeys(dir, 'c', 'a');  // c's private keys, a as (claimed) sender
const kbFromC = loadKeys(dir, 'b', 'c');  // b expects sender c, but message is from a

function parsePayload(wire) {
  assert.ok(wire.startsWith('payload='), 'wire format starts with payload=');
  return JSON.parse(wire.slice('payload='.length));
}
const rewire = (payload) => 'payload=' + JSON.stringify(payload);
// Flip the first base64 char to a different valid one.
const flipB64 = (s) => (s[0] === 'A' ? 'B' : 'A') + s.slice(1);
function verifySig(payload, ed25519Pem) {
  const { sig_b64, ...unsigned } = payload;
  return c.verify(null, Buffer.from(JSON.stringify(unsigned)), ed25519Pem, Buffer.from(sig_b64, 'base64'));
}

const tests = [];
const test = (name, fn) => tests.push([name, fn]);

// --- 1) pairwise encryption roundtrip ---
test('roundtrip OK: pairwise encrypt/decrypt', () => {
  const wire = encryptText('hello bridge', ka, 'a', 'b');
  assert.ok(!wire.includes('hello bridge'), 'ciphertext must not contain plaintext');
  const payload = parsePayload(wire);
  assert.equal(payload.from, 'a');
  assert.equal(payload.to, 'b');
  assert.equal(decryptText(wire, kb), 'hello bridge');
});

test('roundtrip preserves unicode and empty plaintext', () => {
  for (const text of ['你好，桥 🌉 éè', '', 'x'.repeat(5000)]) {
    assert.equal(decryptText(encryptText(text, ka, 'a', 'b'), kb), text);
  }
});

test('plaintext input is rejected (no downgrade)', () => {
  assert.throws(() => decryptText('hello bridge', kb), /plaintext rejected/);
  assert.throws(() => decryptText('', kb), /plaintext rejected/);
});

// --- 2) signature: verifies, tampering fails ---
test('signature verifies with sender Ed25519 key', () => {
  const payload = parsePayload(encryptText('signed', ka, 'a', 'b'));
  assert.equal(verifySig(payload, pub.a.ed25519), true);
  assert.equal(verifySig(payload, pub.c.ed25519), false, 'wrong signer key must not verify');
});

test('tampered ciphertext fails signature verification', () => {
  const payload = parsePayload(encryptText('do not tamper', ka, 'a', 'b'));
  payload.ciphertext_b64 = flipB64(payload.ciphertext_b64);
  assert.equal(verifySig(payload, pub.a.ed25519), false);
  assert.throws(() => decryptText(rewire(payload), kb), /signature verify failed/);
});

test('tampered sender field or signature fails verification', () => {
  const wire = encryptText('who sent this', ka, 'a', 'b');
  const forgedFrom = { ...parsePayload(wire), from: 'c' };
  assert.throws(() => decryptText(rewire(forgedFrom), kb), /signature verify failed/);
  const forgedSig = parsePayload(wire);
  forgedSig.sig_b64 = flipB64(forgedSig.sig_b64);
  assert.throws(() => decryptText(rewire(forgedSig), kb), /signature verify failed/);
});

// --- 3) multi-recipient: peer + owner can decrypt, third party cannot ---
test('multi-recipient: peer and owner both decrypt the same message', () => {
  const wire = encryptForRecipients('hello peer and owner', ka, 'a',
    { b: pub.b.x25519, owner: pub.owner.x25519 });
  assert.deepEqual(Object.keys(parsePayload(wire).wraps).sort(), ['b', 'owner']);
  assert.equal(decryptAsRecipient(wire, kb, 'b', pub.a.ed25519), 'hello peer and owner');
  assert.equal(decryptAsRecipient(wire, kOwner, 'owner', pub.a.ed25519), 'hello peer and owner');
});

test('multi-recipient: third party cannot decrypt', () => {
  const wire = encryptForRecipients('members only', ka, 'a',
    { b: pub.b.x25519, owner: pub.owner.x25519 });
  // No wrap was made for c.
  assert.throws(() => decryptAsRecipient(wire, kcFromA, 'c', pub.a.ed25519));
  // Even reusing b's wrap entry, c's private key cannot unwrap it.
  assert.throws(() => decryptAsRecipient(wire, kcFromA, 'b', pub.a.ed25519));
  assert.throws(() => decryptAsRecipient(wire, kcFromA, 'owner', pub.a.ed25519));
});

test('multi-recipient: tampered ciphertext fails signature verification', () => {
  const payload = parsePayload(encryptForRecipients('sealed', ka, 'a', { b: pub.b.x25519 }));
  payload.ciphertext_b64 = flipB64(payload.ciphertext_b64);
  assert.throws(() => decryptAsRecipient(rewire(payload), kb, 'b', pub.a.ed25519),
    /signature verify failed/);
});

// --- 5) wrong keys throw instead of silently returning garbage ---
test('wrong X25519 key: decryption throws', () => {
  const wire = encryptText('for b only', ka, 'a', 'b');
  // Signature is valid for c (sender really is a), but c's private key
  // derives the wrong shared secret, so AES-GCM authentication must fail.
  assert.throws(() => decryptText(wire, kcFromA));
});

test('wrong Ed25519 key: verification throws', () => {
  const wire = encryptText('from a, not c', ka, 'a', 'b');
  assert.throws(() => decryptText(wire, kbFromC), /signature verify failed/);
});

// --- 4) reliability: ackFor / Dedup / sendWithRetry ---
test('ackFor format matches Reliability protocol v1', () => {
  const ack = ackFor({ id: 'msg-123', from: 'a' }, 'b');
  assert.deepEqual(Object.keys(ack).sort(), ['ack_id', 'from', 'ts', 'type']);
  assert.equal(ack.from, 'b');
  assert.equal(ack.type, 'ack');
  assert.equal(ack.ack_id, 'msg-123', 'ack_id is the original message id');
  assert.match(ack.ts, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/);
  assert.ok(!Number.isNaN(Date.parse(ack.ts)));
});

test('Dedup: duplicate id is not delivered twice', () => {
  const dedup = new Dedup();
  const delivered = [];
  for (const id of ['m1', 'm2', 'm1', 'm3', 'm2', 'm1']) {
    if (dedup.check(id)) delivered.push(id);
  }
  assert.deepEqual(delivered, ['m1', 'm2', 'm3']);
});

test('Dedup: capacity eviction is FIFO and duplicates do not refresh order', () => {
  const dedup = new Dedup(3);
  assert.equal(dedup.check('1'), true);
  assert.equal(dedup.check('2'), true);
  assert.equal(dedup.check('3'), true);
  assert.equal(dedup.check('1'), false, 'still remembered');
  assert.equal(dedup.check('4'), true); // evicts oldest ('1'), not LRU-refreshed
  assert.equal(dedup.check('3'), false, 'newer ids still remembered');
  assert.equal(dedup.check('4'), false);
  assert.equal(dedup.check('1'), true, 'evicted id is accepted again'); // evicts '2'
  assert.equal(dedup.check('2'), true, 'next-oldest was evicted next');
});

test('Dedup: capacity remembers the most recent ids (S6 default 50000)', () => {
  assert.equal(new Dedup().max, 50000);
  const dedup = new Dedup(1000);
  for (let i = 0; i < 1000; i++) assert.equal(dedup.check('id-' + i), true);
  assert.equal(dedup.check('id-0'), false);
  assert.equal(dedup.check('id-1000'), true); // evicts id-0
  assert.equal(dedup.check('id-0'), true, 'oldest id evicted at capacity');
  assert.equal(dedup.check('id-999'), false, 'recent ids still remembered');
});

test('Dedup: direct construction guards, negative max must not hang (G4)', () => {
  for (const bad of [-1, 0, NaN, Infinity, 1.5, 'x', null]) {
    const d = new Dedup(bad);
    assert.equal(d.max, 50000);
    assert.equal(d.check('a'), true);
    assert.equal(d.check('a'), false);
  }
  assert.equal(new Dedup(1e9).max, 100000);
  assert.equal(new Dedup(3).max, 3);
  const d = new Dedup(10, null);
  assert.equal(d.check('x'), true);
  const d2 = new Dedup(10, { now: () => NaN, log: 'x', file: 42, maxAgeMs: NaN });
  assert.equal(d2.file, null);
  assert.equal(d2.maxAgeMs, 7 * 24 * 60 * 60 * 1000);
  assert.equal(d2.check('y'), true);
  assert.equal(new Dedup(10, { maxAgeMs: 0 }).maxAgeMs, 0);
});

// sendWithRetry waits real backoff (0.5s, 1s, 2s) between attempts; collapse
// those delays so the suite stays fast. Timing itself is not under test,
// and the publish/waitAck mocks below resolve immediately.
async function withoutBackoff(fn) {
  const orig = global.setTimeout;
  global.setTimeout = (cb, _ms, ...args) => orig(cb, 0, ...args);
  try { return await fn(); } finally { global.setTimeout = orig; }
}

test('sendWithRetry: ACK on 3rd attempt succeeds, id stable across retries', async () => {
  const published = [], ackWaits = [];
  let waits = 0;
  const result = await withoutBackoff(() => sendWithRetry({
    from: 'a', text: 'payload=...', retries: 3, timeoutMs: 1234,
    publish: async (msg) => { published.push(msg); },
    waitAck: async (id, timeoutMs) => { ackWaits.push([id, timeoutMs]); return ++waits === 3; },
  }));
  assert.equal(result.acked, true);
  assert.equal(result.attempts, 3);
  assert.equal(published.length, 3);
  assert.deepEqual(published.map((m) => m.attempt), [0, 1, 2]);
  assert.ok(published.every((m) => m.id === result.id), 'retry reuses the same id');
  assert.ok(published.every((m) => m.from === 'a' && m.text === 'payload=...'));
  assert.deepEqual(ackWaits, [[result.id, 1234], [result.id, 1234], [result.id, 1234]]);
});

test('sendWithRetry: all attempts time out -> acked:false, id stable', async () => {
  const published = [];
  const result = await withoutBackoff(() => sendWithRetry({
    from: 'a', text: 'payload=...', retries: 2, timeoutMs: 10,
    publish: async (msg) => { published.push(msg); },
    waitAck: async () => false,
  }));
  assert.equal(result.acked, false);
  assert.equal(result.attempts, 3, 'retries=2 means 3 attempts total');
  assert.equal(published.length, 3);
  assert.ok(published.every((m) => m.id === result.id), 'retry reuses the same id');
});

test('sendWithRetry: immediate ACK needs a single attempt', async () => {
  let publishes = 0;
  const result = await withoutBackoff(() => sendWithRetry({
    from: 'a', text: 'payload=...',
    publish: async () => { publishes++; },
    waitAck: async () => true,
  }));
  assert.deepEqual({ acked: result.acked, attempts: result.attempts }, { acked: true, attempts: 1 });
  assert.equal(publishes, 1);
});

test('malformed payloads are rejected with clear errors', () => {
  assert.throws(() => decryptText('payload=not-json', kb), /invalid payload JSON/);
  assert.throws(() => decryptText('payload={"v":2}', kb), /unsupported payload version/);
  const payload = parsePayload(encryptText('x', ka, 'a', 'b'));
  delete payload.sig_b64;
  assert.throws(() => decryptText(rewire(payload), kb), /missing sig_b64/);
});

test('loadKeys rejects swapped/corrupt keys and bad peer file at load', () => {
  const d2 = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-keys-bad-'));
  for (const f of fs.readdirSync(dir)) fs.copyFileSync(path.join(dir, f), path.join(d2, f));
  const x = fs.readFileSync(path.join(d2, 'a-x25519-private.pem'), 'utf8');
  const ed = fs.readFileSync(path.join(d2, 'a-ed25519-private.pem'), 'utf8');
  fs.writeFileSync(path.join(d2, 'a-x25519-private.pem'), ed);
  fs.writeFileSync(path.join(d2, 'a-ed25519-private.pem'), x);
  assert.throws(() => loadKeys(d2, 'a', 'b'), /expected x25519/);
  fs.writeFileSync(path.join(d2, 'a-x25519-private.pem'), x);
  fs.writeFileSync(path.join(d2, 'a-ed25519-private.pem'), ed);
  fs.writeFileSync(path.join(d2, 'b-public-keys.json'),
    JSON.stringify({ from: 'mallory', x25519: 'x', ed25519: 'y' }));
  assert.throws(() => loadKeys(d2, 'a', 'b'), /from mismatch/);
  fs.writeFileSync(path.join(d2, 'b-public-keys.json'),
    JSON.stringify({ from: 'b', x25519: 'not a pem', ed25519: 'y' }));
  assert.throws(() => loadKeys(d2, 'a', 'b'), /not a valid public key/);
});
test('loadOwnerPublic: missing null, swapped/invalid owner file rejected', () => {
  const d2 = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-owner-pub-'));
  assert.strictEqual(loadOwnerPublic(d2), null);
  fs.writeFileSync(path.join(d2, 'owner-public-keys.json'),
    JSON.stringify({ from: 'mallory', ...pub.c }));
  assert.throws(() => loadOwnerPublic(d2), /from mismatch/);
  fs.writeFileSync(path.join(d2, 'owner-public-keys.json'),
    JSON.stringify({ from: 'owner', ...pub.owner }));
  assert.strictEqual(loadOwnerPublic(d2).from, 'owner');
});
test('loadKeys rejects path-traversal member names', () => {
  assert.throws(() => loadKeys(dir, '../a', 'b'), /invalid member name/);
  assert.throws(() => loadKeys(dir, 'a', 'b/c'), /invalid member name/);
});

test('sendWithRetry: publish failure is retried, no backoff after final attempt', async () => {
  let calls = 0;
  const t0 = Date.now();
  const r = await sendWithRetry({
    from: 'a', text: 'payload=...', retries: 1, timeoutMs: 10,
    publish: async () => { calls++; if (calls === 1) throw new Error('broker down'); },
    waitAck: async () => true,
  });
  assert.equal(r.acked, true);
  assert.equal(r.attempts, 2);
  const t1 = Date.now();
  const r2 = await sendWithRetry({
    from: 'a', text: 'payload=...', retries: 0, timeoutMs: 10,
    publish: async () => {}, waitAck: async () => false,
  });
  assert.equal(r2.acked, false);
  assert.ok(Date.now() - t1 < 500, 'no backoff wait after final attempt');
});

test('sendWithRetry: direct construction guards (G6)', async () => {
  const never = { from: 'a', text: 'x', timeoutMs: 1, backoffMs: 0,
    publish: async () => {}, waitAck: async () => false };
  // Infinity/NaN/negative retries fall back to 3 (4 attempts), not forever.
  for (const bad of [Infinity, NaN, -1, 1.5, 'x']) {
    const r = await sendWithRetry({ ...never, retries: bad });
    assert.equal(r.attempts, 4);
    assert.equal(r.acked, false);
  }
  assert.equal((await sendWithRetry({ ...never, retries: 0 })).attempts, 1);
  assert.equal((await sendWithRetry({ ...never, retries: 999 })).attempts, 11);
  // timeoutMs/backoffMs illegal values fall back, still completes.
  let seenTimeout = null;
  const r = await sendWithRetry({ ...never, retries: 0,
    timeoutMs: NaN, backoffMs: NaN,
    waitAck: async (_id, t) => { seenTimeout = t; return true; } });
  assert.equal(r.acked, true);
  assert.equal(seenTimeout, 6000);
  await assert.rejects(() => sendWithRetry(null), TypeError);
  await assert.rejects(() => sendWithRetry({ ...never, publish: 'x' }), TypeError);
  await assert.rejects(() => sendWithRetry({ ...never, waitAck: null }), TypeError);
});

test('G35 Dedup/sendWithRetry opts getter guards', async () => {
  const boom = () => { throw new Error('SECRET'); };
  const g = (o, n) => Object.defineProperty(o, n, { get: boom, enumerable: true });
  const d = new Dedup(10, g({ maxAgeMs: 1000 }, 'file'));
  assert.equal(d.file, null); assert.equal(d.maxAgeMs, 1000);
  const r = await sendWithRetry(g({
    from: 'a', text: 'x', retries: 0, backoffMs: 0,
    publish: async () => {}, waitAck: async () => true }, 'timeoutMs'));
  assert.equal(r.acked, true); assert.equal(r.attempts, 1);
});

test('reliability direct-call guards (G24)', async () => {
  // ① illegal dedup id: never recorded, has=false, check=true, no throw.
  const d = new Dedup(10);
  for (const bad of [undefined, null, 42, '', 'x'.repeat(513), {}, []]) {
    assert.equal(d.has(bad), false);
    assert.equal(d.check(bad), true);
    assert.equal(d.check(bad), true, 'illegal id never suppresses');
  }
  assert.equal(d.seen.size, 0);
  assert.equal(d.check('x'.repeat(512)), true);
  assert.equal(d.check('x'.repeat(512)), false);
  // ② ackFor malformed msg/id/self throws, no echo.
  for (const bad of [null, undefined, 'id', 42, [], {}, { id: '' }, { id: 42 }])
    assert.throws(() => ackFor(bad, 'b'), TypeError);
  for (const badSelf of [undefined, null, 42, ''])
    assert.throws(() => ackFor({ id: 'm1' }, badSelf), TypeError);
  // ③ sendWithRetry malformed id/text/from throws; waitAck reject retries.
  const base = { from: 'a', text: 'x', retries: 1, timeoutMs: 1, backoffMs: 0,
    publish: async () => {}, waitAck: async () => true };
  for (const bad of [{ id: '' }, { id: 42 }, { id: null }, { text: 42 },
                     { text: undefined }, { from: 42 }, { from: 'a/b' },
                     { from: '' }])
    await assert.rejects(() => sendWithRetry({ ...base, ...bad }));
  await assert.rejects(() => sendWithRetry([]), TypeError); // ⑥ array opts
  let waits = 0; const ids = [];
  const r = await sendWithRetry({ ...base, id: 'keep-me',
    publish: async (m) => ids.push(m.id),
    waitAck: async () => { if (++waits === 1) throw new Error('waiter died'); return true; } });
  assert.deepEqual({ acked: r.acked, attempts: r.attempts }, { acked: true, attempts: 2 });
  assert.deepEqual(ids, ['keep-me', 'keep-me'], 'same id reused after waitAck reject');
  const r2 = await sendWithRetry({ ...base,
    waitAck: async () => { throw new Error('always'); } });
  assert.deepEqual({ acked: r2.acked, attempts: r2.attempts }, { acked: false, attempts: 2 });
  // ④ now/log throwing does not penetrate check; ⑥ array opts = defaults.
  const d2 = new Dedup(10, { now: () => { throw new Error('clock'); },
    log: () => { throw new Error('log'); } });
  assert.equal(d2.check('a'), true);
  assert.equal(d2.check('a'), false);
  const d3 = new Dedup(10, Object.assign([], { file: 42 }));
  assert.equal(d3.file, null);
  assert.equal(d3.check('a'), true);
  // ⑤ future timestamp clamps to now (age-prunable); oversized file
  // ignored+logged, delivery not blocked; illegal ids not loaded.
  const dir2 = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-dedup-g24-'));
  const f = path.join(dir2, 'dedup.json');
  const now = 1700000000000;
  fs.writeFileSync(f, JSON.stringify([['future', now + 10 ** 12],
    ['', now], ['x'.repeat(513), now], ['ok', now]]));
  const d4 = new Dedup(10, { file: f, now: () => now, log: () => {} });
  assert.equal(d4.meta('future').ts, now); // entry {ts,from,kind,inboxName}
  assert.equal(d4.seen.has(''), false);
  assert.equal(d4.seen.size, 2);
  const lines = [];
  fs.writeFileSync(f, '[' + ' '.repeat(16 * 1024 * 1024) + ']');
  const d5 = new Dedup(10, { file: f, log: (m) => lines.push(m) });
  assert.equal(d5.check('fresh'), true);
  assert.ok(lines.length >= 1, 'oversized dedup file logged');
  assert.ok(!lines.join(' ').includes('fresh'), 'log carries no ids');
});

test('decryptText cross-checks signed inner from/to', () => {
  const wire = encryptText('hi', ka, 'a', 'b');
  assert.equal(decryptText(wire, kb, { expectFrom: 'a', expectTo: 'b' }), 'hi');
  assert.throws(() => decryptText(wire, kb, { expectFrom: 'c' }), /from mismatch/);
  assert.throws(() => decryptText(wire, kb, { expectTo: 'c' }), /to mismatch/);
});

test('validateEnvelope: peer, UUID id, attempt, replay window', () => {
  const now = Date.parse('2026-01-01T00:00:00Z');
  const good = { from: 'b', id: c.randomUUID(), ts: new Date(now).toISOString(), text: 'payload={}', attempt: 0 };
  assert.equal(validateEnvelope(good, { peer: 'b', now }), null);
  assert.match(validateEnvelope({ ...good, from: 'c' }, { peer: 'b', now }), /from/);
  assert.match(validateEnvelope({ ...good, id: 'not-uuid' }, { peer: 'b', now }), /UUID/);
  assert.match(validateEnvelope({ ...good, attempt: -1 }, { peer: 'b', now }), /attempt/);
  assert.match(validateEnvelope({ ...good, ts: 'junk' }, { peer: 'b', now }), /ts/);
  const stale = { ...good, ts: new Date(now - 11 * 60 * 1000).toISOString() };
  assert.match(validateEnvelope(stale, { peer: 'b', now }), /重放/);
  assert.equal(validateEnvelope(stale, { peer: 'b', now, maxAgeMs: 0 }), null); // window disabled
  const future = { ...good, ts: new Date(now + 3 * 60 * 1000).toISOString() };
  assert.match(validateEnvelope(future, { peer: 'b', now }), /未来/);
  assert.match(validateEnvelope(null, { peer: 'b', now }), /信封/);
});

test('G36 envelope judgment getters fail closed, read once', () => {
  const now = Date.parse('2026-01-01T00:00:00Z');
  const good = { from: 'b', id: c.randomUUID(), ts: new Date(now).toISOString(), text: 'x', attempt: 0 };
  const boom = { get() { throw new Error('boom-secret'); } };
  for (const f of ['from', 'id', 'text', 'attempt', 'ts']) {
    const r = validateEnvelope(Object.defineProperty({ ...good }, f, boom), { peer: 'b', now });
    assert.ok(typeof r === 'string' && !r.includes('boom'), f);
  }
  // opts window getters read as not-provided, legal fields kept.
  const fresh = { ...good, ts: new Date().toISOString() };
  assert.equal(validateEnvelope(fresh,
    Object.defineProperty({ peer: 'b' }, 'now', boom)), null);
  assert.equal(ackTsFresh(fresh.ts,
    Object.defineProperty({}, 'maxAgeMs', boom)), true);
  // peer/peers getters and Proxy peers fail closed, not unrestricted.
  assert.match(validateEnvelope(good,
    Object.defineProperty({ now }, 'peer', boom)), /peers/);
  assert.match(validateEnvelope(good,
    Object.defineProperty({ now }, 'peers', boom)), /peers/);
  const proxyPeers = new Proxy(['b'], { get(t, k) {
    if (k === 'length' || k === 'includes') throw new Error('boom');
    return t[k]; } });
  assert.match(validateEnvelope(good, { peers: proxyPeers, now }), /peers/);
  const elemBoom = ['b'];
  Object.defineProperty(elemBoom, '0', boom);
  assert.match(validateEnvelope(good, { peers: elemBoom, now }), /peers|from/);
  // ts non-string / Symbol / throwing toString: invalid, no throw.
  assert.match(validateEnvelope({ ...good, ts: Symbol('s') }, { peer: 'b', now }), /ts/);
  assert.equal(ackTsFresh(Symbol('s')), false);
  assert.equal(ackTsFresh({ toString() { throw new Error('boom'); } }), false);
  // Window opts read exactly once (changing getter cannot flip).
  let reads = 0;
  const flip = { peer: 'b', get now() { reads++; return reads === 1 ? now : now + 99999999; } };
  assert.equal(validateEnvelope(good, flip), null);
  assert.equal(reads, 1);
});

test('approved list missing/empty fails closed (sender gate)', () => {
  const now = Date.parse('2026-01-01T00:00:00Z');
  const good = { from: 'b', id: c.randomUUID(), ts: new Date(now).toISOString(), text: 'x', attempt: 0 };
  // Missing/empty approved list: every sender rejected, never
  // silently unrestricted.
  for (const opts of [{ now }, { peers: [], now }, { peers: null, now },
      { peer: '', now }, { peer: null, now }, { anySender: false, now }])
    assert.match(validateEnvelope(good, opts), /peers/, JSON.stringify(opts));
  // Normal list: member passes, outsider rejected.
  assert.equal(validateEnvelope(good, { peers: ['b', 'c'], now }), null);
  assert.match(validateEnvelope(good, { peers: ['c'], now }), /from/);
  assert.equal(validateEnvelope(good, { peer: 'b', now }), null);
  // Explicit opt-out only for downstream-checked paths.
  assert.equal(validateEnvelope(good, { anySender: true, now }), null);
  // Stale (replay-window) envelopes do not bypass either gate:
  // approved sender still stale-rejected, empty list still
  // sender-rejected even with the window disabled.
  const stale = { ...good, ts: new Date(now - 11 * 60 * 1000).toISOString() };
  assert.match(validateEnvelope(stale, { peers: ['b'], now }), /重放/);
  assert.match(validateEnvelope(stale, { peers: [], now, maxAgeMs: 0 }), /peers/);
  assert.match(validateEnvelope(stale, { anySender: true, now }), /重放/);
});


test('inner id/ts binding: mismatch, stale, requireBinding', () => {
  const id = c.randomUUID(), ts = new Date().toISOString();
  const wire = encryptText('bound', ka, 'a', 'b', { id, ts });
  assert.equal(parsePayload(wire).mid, id);
  assert.equal(decryptText(wire, kb, { expectId: id, requireBinding: true }), 'bound');
  assert.throws(() => decryptText(wire, kb, { expectId: c.randomUUID() }), /inner id mismatch/);
  const old = encryptText('old', ka, 'a', 'b',
    { id, ts: new Date(Date.now() - 8 * 24 * 3600 * 1000).toISOString() });
  assert.throws(() => decryptText(old, kb, { expectId: id, maxAgeMs: 7 * 24 * 3600 * 1000 }),
    /replay window/);
  const unbound = encryptText('legacy', ka, 'a', 'b');
  assert.equal(decryptText(unbound, kb, { expectId: id }), 'legacy', 'legacy unbound still accepted');
  assert.throws(() => decryptText(unbound, kb, { requireBinding: true }), /missing inner/);
});

test('peerBinding tri-state: verified only, bound needs decrypt', () => {
  const id = c.randomUUID(), ts = new Date().toISOString();
  const opts = { senderEd: pub.a.ed25519, maxAgeMs: 7 * 24 * 3600 * 1000 };
  const bound = parsePayload(encryptText('bound', ka, 'a', 'b', { id, ts }));
  // null = no verified payload yet; bound-but-not-decrypted stays pending
  assert.equal(peerBindingUpdate(null, bound, id, opts), null);
  assert.equal(peerBindingUpdate(null, bound, id, { ...opts, decrypted: true }), true);
  // decrypt failure on a bound payload never moves the state
  assert.equal(peerBindingUpdate(false, bound, id, opts), false);
  // verified unbound / mid mismatch / expired mts = downgrade false
  const unbound = parsePayload(encryptText('legacy', ka, 'a', 'b'));
  assert.equal(peerBindingUpdate(null, unbound, id, opts), false);
  assert.equal(peerBindingUpdate(true, unbound, id, opts), false);
  assert.equal(peerBindingUpdate(null, bound, c.randomUUID(), opts), false,
    'mid mismatch must not read as bound');
  const expired = parsePayload(encryptText('old', ka, 'a', 'b',
    { id, ts: new Date(Date.now() - 8 * 24 * 3600 * 1000).toISOString() }));
  assert.equal(peerBindingUpdate(true, expired, id, opts), false,
    'verified but mts expired = false');
  // bad signature never moves the state, in either direction
  const forgedBound = { ...bound, sig_b64: flipB64(bound.sig_b64) };
  assert.equal(peerBindingUpdate(null, forgedBound, id,
    { ...opts, decrypted: true }), null, 'forged bound must not paint true');
  assert.equal(peerBindingUpdate(false, forgedBound, id,
    { ...opts, decrypted: true }), false);
  const forgedUnbound = { ...unbound, sig_b64: flipB64(unbound.sig_b64) };
  assert.equal(peerBindingUpdate(true, forgedUnbound, id, opts), true,
    'forged unbound must not raise downgrade');
  assert.equal(peerBindingUpdate(null, forgedUnbound, id, opts), null);
  assert.equal(peerBindingUpdate(true, null, id, opts), true);
  assert.equal(peerBindingUpdate(null, bound, id, {}), null, 'no sender key, no move');
});

test('G37 crypto binding getters fail closed / current unchanged', () => {
  const boom = () => ({ get() { throw new Error('boom-secret'); } });
  const id = c.randomUUID(), ts = new Date().toISOString();
  const bound = parsePayload(encryptText('bound', ka, 'a', 'b', { id, ts }));
  const opts = { senderEd: pub.a.ed25519, maxAgeMs: 7 * 24 * 3600 * 1000 };
  assert.throws(() => checkBinding(bound,
    Object.defineProperty({}, 'maxAgeMs', boom())), TypeError);
  assert.throws(() => checkBinding(
    Object.defineProperty({ mts: ts }, 'mid', boom()),
    { requireBinding: true }), TypeError);
  assert.throws(() => checkBinding({ mid: id, mts: Symbol('s') }, {}),
    /ts invalid/);
  assert.throws(() => checkBinding({ mid: Symbol('s'), mts: ts },
    { requireBinding: true }), /missing inner/);
  assert.throws(() => checkBinding(bound,
    Object.defineProperty({ expectId: id }, 'expectId', boom())), TypeError);
  // maxAgeMs read exactly once.
  let reads = 0;
  const flip = { get maxAgeMs() { reads++; return reads === 1 ? 60000 : -1; } };
  checkBinding(bound, flip); assert.equal(reads, 1);
  // peerBindingUpdate: any getter throw -> current, never green/alarm.
  assert.equal(peerBindingUpdate(null, bound, id,
    Object.defineProperty({ ...opts }, 'maxAgeMs', boom())), null);
  assert.equal(peerBindingUpdate(true,
    Object.defineProperty({ ...bound }, 'sig_b64', boom()), id, opts), true);
  const extraBoom = { ...bound };
  Object.defineProperty(extraBoom, 'extra',
    { enumerable: true, get() { throw new Error('boom-secret'); } });
  assert.equal(peerBindingUpdate(null, extraBoom, id,
    { ...opts, decrypted: true }), null);
  assert.equal(peerBindingUpdate(null, bound, id,
    Object.defineProperty({ ...opts, decrypted: true }, 'decrypted', boom())),
    null);
  // keysForPeer getter/spread throw -> keys unchanged.
  const k1 = Object.defineProperty({ selfEd: 'x' }, 'peers', boom());
  assert.throws(() => keysForPeer(k1, 'b'), TypeError);
  const k2 = { peers: { b: { x25519: 'k' } } };
  Object.defineProperty(k2, 'selfEd',
    { enumerable: true, get() { throw new Error('boom-secret'); } });
  assert.throws(() => keysForPeer(k2, 'b'), TypeError);
  // 定版校准: payload non-object, meta, snapshot judgment.
  assert.throws(() => checkBinding('x', {}), TypeError);
  assert.throws(() => checkBinding(42, {}), TypeError);
  assert.throws(() => encryptText('hi', ka, 'a', 'b', 'junk'), TypeError);
  assert.throws(() => encryptText('hi', ka, 'a', 'b',
    Object.defineProperty({}, 'id', boom())), TypeError);
  let idReads = 0;
  const metaFlip = { get id() { idReads++; return idReads === 1 ? id : { evil: 1 }; }, ts };
  assert.equal(parsePayload(encryptText('hi', ka, 'a', 'b', metaFlip)).mid, id);
  assert.equal(idReads, 1);
  // Non-enumerable mid/mts are not signed: unbound, never true.
  const unbound = parsePayload(encryptText('legacy', ka, 'a', 'b'));
  Object.defineProperty(unbound, 'mid', { value: id });
  Object.defineProperty(unbound, 'mts', { value: ts });
  assert.equal(peerBindingUpdate(null, unbound, id,
    { ...opts, decrypted: true }), false);
  // Revoked proxy payload/opts: current unchanged.
  const rev = Proxy.revocable({ ...bound }, {}); rev.revoke();
  assert.equal(peerBindingUpdate(true, rev.proxy, id, opts), true);
  // decrypt expect getter: fixed TypeError, fail-closed.
  const wire = encryptText('hi', ka, 'a', 'b', { id, ts });
  assert.throws(() => decryptText(wire, kb,
    Object.defineProperty({}, 'expectFrom', boom())), TypeError);
  let expReads = 0;
  const expFlip = { get expectFrom() { expReads++; return expReads === 1 ? 'a' : 'c'; } };
  assert.equal(decryptText(wire, kb, expFlip), 'hi');
  assert.equal(expReads, 1);
});

test('ackTsFresh: fresh ok, stale/missing/future rejected', () => {
  const now = Date.now();
  assert.equal(ackTsFresh(new Date(now).toISOString(), { now }), true);
  assert.equal(ackTsFresh(new Date(now - 11 * 60 * 1000).toISOString(), { now }), false);
  assert.equal(ackTsFresh(undefined, { now }), false);
  assert.equal(ackTsFresh(new Date(now + 3 * 60 * 1000).toISOString(), { now }), false);
  assert.equal(ackTsFresh(new Date(now - 99999999).toISOString(), { now, maxAgeMs: 0 }), true);
});

test('Dedup persistence: restart still suppresses, perms, prune, corrupt', () => {
  const file = path.join(dir, 'dedup.json');
  const d1 = new Dedup(1000, { file });
  assert.equal(d1.check('x1'), true);
  assert.equal(fs.statSync(file).mode & 0o777, 0o600);
  const d2 = new Dedup(1000, { file }); // simulated restart
  assert.equal(d2.check('x1'), false, 'remembered across restart');
  assert.equal(d2.has('x1'), true);
  // Concurrent instance ids merge on check.
  const d3 = new Dedup(1000, { file });
  d3.check('x2');
  assert.equal(d2.check('x2'), false, 'merged from disk');
  // Age pruning: entry older than maxAgeMs is forgotten.
  let t = Date.now();
  const file2 = path.join(dir, 'dedup2.json');
  const d4 = new Dedup(1000, { file: file2, maxAgeMs: 1000, now: () => t });
  d4.check('old'); t += 2000;
  assert.equal(d4.check('old'), true, 'pruned after maxAgeMs');
  // Corrupt file: start empty, do not throw.
  fs.writeFileSync(file2, 'not json');
  assert.equal(new Dedup(1000, { file: file2, log: () => {} }).check('y'), true);
});

test('Dedup save failure: logs once per same error, reset on success', () => {
  const file = path.join(dir, 'dedup-save-fail.json');
  // Durable tmp writes go through an fd; simulate the save failure
  // at fsync instead of pre-planting a tmp path.
  const realFsync = fs.fsyncSync;
  let failTmp = true;
  fs.fsyncSync = (fd) => {
    if (failTmp)
      throw Object.assign(new Error('simulated fsync failure'),
        { code: 'EIO' });
    return realFsync(fd);
  };
  const lines = [];
  const d = new Dedup(1000, { file, log: (s) => lines.push(s) });
  // Distinctive ids: a short id like 's1' can appear by chance inside
  // the random tmp dir name in the log's file path (measured flaky:
  // 'log carries no message ids' false-failed, and the throw skipped
  // restoring fs.writeFileSync, cascading into the next test).
  try {
    assert.equal(d.check('msg-alpha-1'), true, 'delivery not blocked by save failure');
    assert.equal(d.check('msg-alpha-2'), true);
    const saveLines = () => lines.filter((s) => s.includes('落盘失败'));
    assert.equal(saveLines().length, 1, 'same save error not spammed');
    assert.ok(saveLines()[0].includes(file), 'log carries file context');
    assert.ok(!saveLines()[0].includes('msg-alpha-1'), 'log carries no message ids');
    failTmp = false;
    assert.equal(d.check('msg-alpha-3'), true, 'save succeeds again (reset)');
    failTmp = true;
    assert.equal(d.check('msg-alpha-4'), true);
    assert.equal(saveLines().length, 2, 'same error re-logged after reset');
  } finally { fs.fsyncSync = realFsync; }
});

test('Dedup chmod failure: logs with context, no throw, ids not logged', () => {
  const file = path.join(dir, 'dedup-chmod.json');
  const lines = [];
  const d = new Dedup(1000, { file, log: (s) => lines.push(s) });
  const realChmod = fs.chmodSync;
  fs.chmodSync = () => { throw Object.assign(
    new Error('operation not permitted'), { code: 'EPERM' }); };
  try { assert.equal(d.check('chmod-id-1'), true); }
  finally { fs.chmodSync = realChmod; }
  const chmodLines = lines.filter((s) => s.includes('chmod 0600 失败'));
  assert.equal(chmodLines.length, 1);
  assert.ok(chmodLines[0].includes(file), 'log carries file context');
  assert.ok(!chmodLines[0].includes('chmod-id-1'), 'no ids in log');
  assert.equal(fs.statSync(file).mode & 0o777, 0o600,
    'tmp created 0600 still lands tight');
});

test('Dedup fsync failure: tmp removed, old file untouched, delivery unblocked', () => {
  const file = path.join(dir, 'dedup-fsync.json');
  const lines = [];
  const d = new Dedup(1000, { file, log: (s) => lines.push(s) });
  assert.equal(d.check('fsync-id-1'), true);
  const before = fs.readFileSync(file, 'utf8');
  const realFsync = fs.fsyncSync;
  fs.fsyncSync = () => { throw Object.assign(
    new Error('simulated fsync failure'), { code: 'EIO' }); };
  try { assert.equal(d.check('fsync-id-2'), true); }
  finally { fs.fsyncSync = realFsync; }
  assert.equal(fs.readFileSync(file, 'utf8'), before);
  assert.deepEqual(
    fs.readdirSync(dir).filter((f) => f.startsWith('dedup-fsync.json.tmp-')),
    []);
});

test('Dedup tmp unlink failure: throttled warn, delivery unblocked', () => {
  const file = path.join(dir, 'dedup-unlink.json');
  const lines = [];
  const d = new Dedup(1000, { file, log: (s) => lines.push(s) });
  assert.equal(d.check('unlink-id-1'), true);
  const realRename = fs.renameSync, realUnlink = fs.unlinkSync;
  fs.renameSync = () => { throw Object.assign(
    new Error('simulated rename failure'), { code: 'EIO' }); };
  fs.unlinkSync = () => { throw Object.assign(
    new Error('operation not permitted'), { code: 'EPERM' }); };
  try {
    assert.equal(d.check('unlink-id-2'), true);
    assert.equal(d.check('unlink-id-3'), true);
  } finally { fs.renameSync = realRename; fs.unlinkSync = realUnlink; }
  const ul = lines.filter((s) => s.includes('tmp 文件 unlink 失败'));
  assert.equal(ul.length, 1, 'same unlink error throttled: ' + lines);
  assert.ok(ul[0].includes(file + '.tmp-') && ul[0].includes('EPERM'), ul[0]);
  assert.ok(!ul[0].includes('unlink-id'), 'no ids in log');
  for (const f of fs.readdirSync(dir)
    .filter((f) => f.startsWith('dedup-unlink.json.tmp-')))
    fs.unlinkSync(path.join(dir, f));
});

test('Dedup corrupt file: logs with context, no spam, delivery unblocked', () => {
  const file = path.join(dir, 'dedup-corrupt.json');
  fs.writeFileSync(file, 'not json');
  const lines = [];
  const d = new Dedup(1000, { file, log: (s) => lines.push(s) });
  assert.equal(lines.length, 1, 'corrupt file is logged, not silent');
  assert.ok(lines[0].includes(file), 'log carries file context');
  d.has('c1'); d.has('c1');
  assert.equal(lines.length, 1, 'same load error throttled across checks');
  assert.equal(d.check('c1'), true, 'delivery not blocked by corrupt file');
  // Valid JSON with the wrong shape is corrupt too, not silently empty.
  fs.writeFileSync(file, '{}');
  const lines2 = [];
  new Dedup(1000, { file, log: (s) => lines2.push(s) });
  assert.equal(lines2.length, 1, 'non-array dedup file is logged');
});

test('paths: default ~/.muse-bridge, legacy fallback only if it exists', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-home-'));
  assert.equal(keysDirFromEnv({}, home), path.join(home, '.muse-bridge', 'keys'));
  assert.equal(inboxFromEnv({}, home), path.join(home, '.muse-bridge', 'inbox'));
  fs.mkdirSync(path.join(home, 'workspace', 'muse-bridge-shared', 'keys'), { recursive: true });
  const legacy = keysDirFromEnv({}, home);
  assert.equal(legacy, path.join(home, 'workspace', 'muse-bridge-shared', 'keys'));
  assert.equal(isLegacyDir(legacy, home), true);
  fs.mkdirSync(path.join(home, '.muse-bridge', 'keys'), { recursive: true });
  assert.equal(keysDirFromEnv({}, home), legacy,
    'empty new dir does not shadow legacy keys');
  fs.writeFileSync(path.join(home, '.muse-bridge', 'keys', 'a-x25519-private.pem'), 'x');
  assert.equal(keysDirFromEnv({}, home), path.join(home, '.muse-bridge', 'keys'),
    'new location wins once it holds keys');
  assert.equal(keysDirFromEnv({ MB_KEYS_DIR: '/x/y' }, home), '/x/y', 'env overrides');
  fs.rmSync(home, { recursive: true, force: true });
});

test('paths: fresh opendir non-ENOENT fails loud (G48, no legacy split)', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-home-warn-'));
  const fresh = path.join(home, '.muse-bridge', 'keys');
  const legacy = path.join(home, 'workspace', 'muse-bridge-shared', 'keys');
  fs.mkdirSync(fresh, { recursive: true });
  fs.mkdirSync(legacy, { recursive: true });
  const realOpen = fs.opendirSync;
  fs.opendirSync = (f, ...a) => {
    if (f === fresh) throw Object.assign(
      new Error('permission denied'), { code: 'EACCES' });
    return realOpen(f, ...a);
  };
  try {
    assert.throws(() => keysDirFromEnv({}, home),
      (e) => e.code === 'EACCES');
  } finally {
    fs.opendirSync = realOpen;
    fs.rmSync(home, { recursive: true, force: true });
  }
});


test('inbox quota: file/byte bounds refuse new, delete nothing', () => {
  const { inboxUsage, assertInboxQuota } = require('./paths');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-inbox-quota-'));
  try {
    fs.writeFileSync(path.join(dir, 'a.txt'), '12345');
    fs.writeFileSync(path.join(dir, 'b.txt'), '123');
    assert.deepEqual(inboxUsage(dir), { files: 2, bytes: 8 });
    const env = { MB_INBOX_MAX_FILES: '2', MB_INBOX_MAX_BYTES: '100' };
    assert.throws(() => assertInboxQuota(dir, 1, env),
      (e) => e.code === 'INBOX_QUOTA' && /nothing deleted/.test(String(e)));
    const env2 = { MB_INBOX_MAX_FILES: '10', MB_INBOX_MAX_BYTES: '10' };
    assert.throws(() => assertInboxQuota(dir, 3, env2),
      (e) => e.code === 'INBOX_QUOTA');
    assert.ok(assertInboxQuota(dir, 2, env2));
    // Refusal deleted nothing.
    assert.deepEqual(fs.readdirSync(dir).sort(), ['a.txt', 'b.txt']);
    assert.deepEqual(inboxUsage(path.join(dir, 'missing')),
      { files: 0, bytes: 0 });
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('G48 paths: resolve absolute, lstat dirs, recursive capped usage', () => {
  const { keysDirFromEnv, inboxUsage, assertInboxQuota } = require('./paths');
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-g48-'));
  try {
    assert.equal(keysDirFromEnv({ MB_KEYS_DIR: 'rel/keys' }, home),
      path.resolve('rel/keys'));
    // fresh is a file: fail loud, no silent legacy fallback
    fs.mkdirSync(path.join(home, '.muse-bridge'), { recursive: true });
    fs.writeFileSync(path.join(home, '.muse-bridge', 'keys'), 'x');
    assert.throws(() => keysDirFromEnv({}, home), /not a directory/);
    fs.rmSync(path.join(home, '.muse-bridge', 'keys'));
    // legacy symlink to a real dir: warn + compatible (migration)
    const legacyReal = path.join(home, 'legacy-keys');
    fs.mkdirSync(legacyReal);
    fs.mkdirSync(path.join(home, 'workspace', 'muse-bridge-shared'),
      { recursive: true });
    fs.symlinkSync(legacyReal,
      path.join(home, 'workspace', 'muse-bridge-shared', 'keys'));
    assert.equal(keysDirFromEnv({}, home),
      path.join(home, 'workspace', 'muse-bridge-shared', 'keys'));
    // inboxUsage recurses, lstat symlink not followed, cap overflow
    const inbox = path.join(home, 'inbox');
    fs.mkdirSync(path.join(inbox, 'sub'), { recursive: true });
    fs.writeFileSync(path.join(inbox, 'a.txt'), '12345');
    fs.writeFileSync(path.join(inbox, 'sub', 'b.txt'), '123');
    fs.symlinkSync(path.join(inbox, 'a.txt'), path.join(inbox, 'link'));
    const u = inboxUsage(inbox);
    assert.equal(u.files, 3);
    assert.ok(u.bytes < 5 + 3 + 100, 'symlink target not counted');
    const capped = inboxUsage(inbox, { maxFiles: 1, maxBytes: 1000 });
    assert.equal(capped.overflow, true);
    assert.throws(() => assertInboxQuota(inbox, 0, {},
      { files: 0, bytes: 0, overflow: true }),
      (e) => e.code === 'INBOX_QUOTA');
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('inbox quota error split by code; usage cache stamp/TTL', () => {
  const { isInboxQuotaError, makeInboxUsageCache } = require('./paths');
  assert.strictEqual(isInboxQuotaError({ code: 'INBOX_QUOTA' }), true);
  assert.strictEqual(isInboxQuotaError({ code: 'EACCES' }), false);
  assert.strictEqual(isInboxQuotaError(null), false);
  assert.strictEqual(
    isInboxQuotaError(new Error('inbox quota exceeded')), false);
  // listen splits on the helper: quota exit 0, real error exit 1.
  const listenSrc = fs.readFileSync(path.join(__dirname, 'listen.js'), 'utf8');
  assert.ok(listenSrc.includes('isInboxQuotaError(e)'));
  assert.ok(listenSrc.includes('写 inbox 失败，不回 ACK'));
  assert.ok(listenSrc.includes('exitOnce(1)'));

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-inbox-cache-'));
  try {
    fs.writeFileSync(path.join(dir, 'a.txt'), '12345');
    let scans = 0, t = 1000000;
    const { inboxUsage } = require('./paths');
    const cache = makeInboxUsageCache(dir, { ttlMs: 60000,
      now: () => t, scan: (d) => { scans++; return inboxUsage(d); } });
    assert.deepEqual(cache.usage(), { files: 1, bytes: 5 });
    assert.deepEqual(cache.usage(), { files: 1, bytes: 5 });
    assert.strictEqual(scans, 1); // TTL hit
    // Own write counted without a rescan (G60① stamp proof).
    const stampBefore = cache.stamp();
    fs.writeFileSync(path.join(dir, 'b.txt'), '123');
    cache.noteWrite(3, stampBefore);
    assert.deepEqual(cache.usage(), { files: 2, bytes: 8 });
    assert.strictEqual(scans, 1);
    // External write inside the TTL: directory stamp forces rescan.
    fs.writeFileSync(path.join(dir, 'c.txt'), '12');
    const later = new Date(Date.now() + 2000);
    fs.utimesSync(dir, later, later);
    assert.deepEqual(cache.usage(), { files: 3, bytes: 10 });
    assert.strictEqual(scans, 2);
    // External delete likewise.
    fs.unlinkSync(path.join(dir, 'c.txt'));
    const later2 = new Date(Date.now() + 4000);
    fs.utimesSync(dir, later2, later2);
    assert.deepEqual(cache.usage(), { files: 2, bytes: 8 });
    assert.strictEqual(scans, 3);
    // TTL expiry rescans even with no stamp change.
    t += 60001;
    cache.usage();
    assert.strictEqual(scans, 4);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});


test('G60 paths: noteWrite proof, fresh tmp scan, env checkDir, legacy realpath', () => {
  const { makeInboxUsageCache, inboxUsage } = require('./paths');
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-g60-'));
  try {
    // ① external writes are not absorbed: proof mismatch/missing
    // invalidates and the next usage() rescans the real count.
    const inbox = path.join(home, 'inbox'); fs.mkdirSync(inbox);
    fs.writeFileSync(path.join(inbox, 'a.txt'), '12345');
    let scans = 0; const t = 1000000;
    const cache = makeInboxUsageCache(inbox, { ttlMs: 60000,
      now: () => t, scan: (d) => { scans++; return inboxUsage(d); } });
    assert.deepEqual(cache.usage(), { files: 1, bytes: 5 });
    for (let i = 0; i < 50; i++)
      fs.writeFileSync(path.join(inbox, 'ext' + i + '.txt'), 'x');
    const later = new Date(Date.now() + 2000);
    fs.utimesSync(inbox, later, later);
    cache.noteWrite(1); // missing proof: invalidate, no increment
    assert.deepEqual(cache.usage(), { files: 51, bytes: 55 });
    assert.strictEqual(scans, 2);
    fs.writeFileSync(path.join(inbox, 'ext50.txt'), 'x');
    const later2 = new Date(Date.now() + 4000);
    fs.utimesSync(inbox, later2, later2);
    cache.noteWrite(1, 'stale-stamp'); // mismatched proof likewise
    assert.deepEqual(cache.usage(), { files: 52, bytes: 56 });
    // Matching proof increments without a rescan.
    const before = scans, stampBefore = cache.stamp();
    fs.writeFileSync(path.join(inbox, 'own.txt'), '123');
    cache.noteWrite(3, stampBefore);
    assert.deepEqual(cache.usage(), { files: 53, bytes: 59 });
    assert.strictEqual(scans, before);

    // ② fresh with only crash tmp leftovers falls back to legacy;
    // a real entry (or 64 tmp) keeps fresh; tmp never deleted.
    const freshKeys = path.join(home, '.muse-bridge', 'keys');
    const legacyKeys = path.join(home, 'workspace',
      'muse-bridge-shared', 'keys');
    fs.mkdirSync(freshKeys, { recursive: true });
    fs.mkdirSync(legacyKeys, { recursive: true });
    fs.writeFileSync(path.join(legacyKeys, 'a-x25519-private.pem'), 'K');
    const tmpName = (i) => 'a-x25519-private.pem.tmp-1234-' +
      i.toString(16).padStart(12, '0');
    fs.writeFileSync(path.join(freshKeys, tmpName(1)), 'partial');
    assert.equal(keysDirFromEnv({}, home), legacyKeys);
    assert.ok(fs.existsSync(path.join(freshKeys, tmpName(1))),
      'tmp leftover not deleted');
    // Non-strict tmp lookalike counts as a real entry.
    fs.writeFileSync(path.join(freshKeys, 'x.tmp-1234-XYZ'), 'real');
    assert.equal(keysDirFromEnv({}, home), freshKeys);
    fs.unlinkSync(path.join(freshKeys, 'x.tmp-1234-XYZ'));
    // Bound: 64 strict tmp entries reads conservatively fresh.
    for (let i = 2; i <= 64; i++)
      fs.writeFileSync(path.join(freshKeys, tmpName(i)), 'p');
    assert.equal(keysDirFromEnv({}, home), freshKeys);

    // ③ blank env is unset; non-empty untrimmed through checkDir.
    assert.equal(keysDirFromEnv({ MB_KEYS_DIR: '   ' }, home), freshKeys);
    assert.equal(inboxFromEnv({ MB_INBOX: '\t ' }, home),
      path.join(home, '.muse-bridge', 'inbox'));
    const filePath = path.join(home, 'a-file');
    fs.writeFileSync(filePath, 'x');
    assert.throws(() => keysDirFromEnv({ MB_KEYS_DIR: filePath }, home),
      /not a directory/);
    assert.throws(() => inboxFromEnv({ MB_INBOX: filePath }, home),
      /not a directory/);
    assert.equal(inboxFromEnv(
      { MB_INBOX: path.join(filePath, 'inbox') }, home),
      path.join(filePath, 'inbox'),
      'ENOTDIR ancestor reads as not-yet-existing');
    const missing = path.join(home, 'not-yet', 'keys');
    assert.equal(keysDirFromEnv({ MB_KEYS_DIR: missing }, home), missing,
      'nonexistent env dir allowed, created later');
    const spaced = path.join(home, 'spaced');
    fs.mkdirSync(spaced);
    assert.equal(keysDirFromEnv({ MB_KEYS_DIR: spaced + ' ' }, home),
      spaced + ' ', 'non-empty value is not trimmed');
    // Symlink env dir stays compatible (warn once).
    const link = path.join(home, 'keys-link');
    fs.symlinkSync(freshKeys, link);
    assert.equal(keysDirFromEnv({ MB_KEYS_DIR: link }, home), link);
    // isLegacyDir sees through a symlink spelling; missing paths
    // fall back to string comparison.
    const legacyLink = path.join(home, 'legacy-link');
    fs.symlinkSync(legacyKeys, legacyLink);
    assert.equal(isLegacyDir(legacyLink, home), true);
    assert.equal(isLegacyDir(freshKeys, home), false);
    assert.equal(isLegacyDir(path.join(home, 'nope'), home), false);
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('paths direct-call guards (G15)', () => {
  const { assertInboxQuota, makeInboxUsageCache } = require('./paths');
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-home-g15-'));
  const realHomedir = os.homedir;
  try {
    // env non-object fails loud; home empty/non-string falls back
    // to homedir; non-string env value counts as unset.
    for (const badEnv of [null, 'x', 42, []]) {
      assert.throws(() => keysDirFromEnv(badEnv, home), TypeError);
      assert.throws(() => inboxFromEnv(badEnv, home), TypeError);
    }
    os.homedir = () => home;
    try {
      for (const badHome of ['', 42, null]) {
        assert.equal(keysDirFromEnv({}, badHome),
          path.join(home, '.muse-bridge', 'keys'));
        assert.equal(isLegacyDir(path.join(home, 'workspace',
          'muse-bridge-shared', 'inbox'), badHome), true);
      }
    } finally { os.homedir = realHomedir; }
    for (const badVal of [42, true, {}, '']) {
      assert.equal(keysDirFromEnv({ MB_KEYS_DIR: badVal }, home),
        path.join(home, '.muse-bridge', 'keys'));
      assert.equal(inboxFromEnv({ MB_INBOX: badVal }, home),
        path.join(home, '.muse-bridge', 'inbox'));
    }
    // Quota fails closed on malformed incoming/usage, never NaN-open.
    const quota = (e) => e.code === 'INBOX_QUOTA';
    for (const badIn of [NaN, Infinity, -1, '1', undefined])
      assert.throws(() => assertInboxQuota(home, badIn, {},
        { files: 0, bytes: 0 }), quota);
    for (const badUsage of [null, 'x', {}, { files: NaN, bytes: 0 },
        { files: 0, bytes: -1 }, { files: Infinity, bytes: 0 }])
      assert.throws(() => assertInboxQuota(home, 1, {}, badUsage), quota);
    assert.deepEqual(assertInboxQuota(home, 0, {}, { files: 0, bytes: 0 }),
      { files: 0, bytes: 0 });
    // Cache opts/ttl/now/scan guards.
    for (const badOpts of [null, 'x', 42, []])
      assert.throws(() => makeInboxUsageCache(home, badOpts), TypeError);
    let scans = 0, t = 1000000;
    const scan = () => { scans++; return { files: scans, bytes: scans }; };
    const clamped = makeInboxUsageCache(home,
      { ttlMs: 999999999, now: () => t, scan });
    clamped.usage(); t += 3600000; clamped.usage();
    assert.strictEqual(scans, 1, 'ttl clamped to 1h, not yet expired');
    t += 1; clamped.usage();
    assert.strictEqual(scans, 2, 'clamped ttl expires after 1h');
    for (const badTtl of [NaN, -5, 'x']) {
      scans = 0; t = 1000000;
      const c2 = makeInboxUsageCache(home,
        { ttlMs: badTtl, now: () => t, scan });
      c2.usage(); t += 60000; c2.usage();
      assert.strictEqual(scans, 1, 'bad ttlMs falls back to 60s');
      t += 1; c2.usage();
      assert.strictEqual(scans, 2);
    }
    scans = 0; t = 1000000;
    const zero = makeInboxUsageCache(home, { ttlMs: 0, now: () => t, scan });
    zero.usage(); t += 1; zero.usage();
    assert.strictEqual(scans, 2, 'ttlMs=0 keeps rescan-every-time');
    // Non-function now/scan fall back to the real ones.
    fs.writeFileSync(path.join(home, 'a.txt'), '123');
    assert.deepEqual(makeInboxUsageCache(home,
      { now: 'x', scan: 42 }).usage(), { files: 1, bytes: 3 });
    // now() non-finite reads as expired: every usage() rescans.
    scans = 0;
    const nanClock = makeInboxUsageCache(home, { now: () => NaN, scan });
    nanClock.usage(); nanClock.usage();
    assert.strictEqual(scans, 2);
    // Malformed scan shape: not cached, returned as-is for the
    // quota check to refuse, next usage() rescans.
    let shape = { files: NaN, bytes: 0 }; scans = 0; t = 1000000;
    const poison = makeInboxUsageCache(home, { now: () => t,
      scan: () => { scans++; return shape; } });
    assert.deepEqual(poison.usage(), { files: NaN, bytes: 0 });
    assert.throws(() => assertInboxQuota(home, 1, {}, poison.usage()),
      quota);
    shape = { files: 1, bytes: 3 };
    assert.deepEqual(poison.usage(), { files: 1, bytes: 3 });
    assert.strictEqual(scans, 3, 'invalid shape never served from cache');
    // noteWrite malformed: no throw, count ignored, cache cleared.
    scans = 0; t = 1000000;
    const noted = makeInboxUsageCache(home, { now: () => t, scan });
    assert.deepEqual(noted.usage(), { files: 1, bytes: 1 });
    noted.noteWrite(10, noted.stamp());
    assert.deepEqual(noted.usage(), { files: 2, bytes: 11 });
    for (const badBytes of [NaN, -1, '3', Infinity]) {
      noted.noteWrite(badBytes);
      const before = scans;
      noted.usage();
      assert.strictEqual(scans, before + 1,
        'bad noteWrite clears cache for a rescan');
    }
  } finally {
    os.homedir = realHomedir;
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('G33 paths getter guards', () => {
  const { assertInboxQuota, isInboxQuotaError, makeInboxUsageCache } =
    require('./paths');
  const boom = () => { throw new Error('SECRET'); };
  const getter = (obj, name) =>
    Object.defineProperty(obj, name, { get: boom, enumerable: true });
  // env getter: fixed config error, no echo, no silent default.
  assert.throws(() => keysDirFromEnv(getter({}, 'MB_KEYS_DIR'), dir),
    (e) => e instanceof TypeError && !String(e).includes('SECRET'));
  assert.throws(() => inboxFromEnv(getter({}, 'MB_INBOX'), dir),
    (e) => e instanceof TypeError && !String(e).includes('SECRET'));
  // usage getter: fail closed INBOX_QUOTA, no re-read, no echo.
  assert.throws(() => assertInboxQuota(dir, 1, {},
    getter({ files: 0 }, 'bytes')),
    (e) => e.code === 'INBOX_QUOTA' && !String(e).includes('SECRET'));
  assert.strictEqual(isInboxQuotaError(getter({}, 'code')), false);
  assert.strictEqual(isInboxQuotaError({ code: 'INBOX_QUOTA' }), true);
  // cache opts: one throwing getter, legal siblings survive.
  let scans = 0;
  const cache = makeInboxUsageCache(dir, getter(
    { now: () => 1000, scan: () => { scans++; return { files: 1, bytes: 2 }; } },
    'ttlMs'));
  assert.deepEqual(cache.usage(), { files: 1, bytes: 2 });
  assert.strictEqual(scans, 1);
});

test('G20 crypto direct-call guards: names, keys, recipients, binding', () => {
  for (const bad of [42, null, '__proto__', 'constructor', 'prototype', '../a'])
    assert.throws(() => checkName(bad), /invalid member name/);
  assert.equal(keysForPeer(ka, '__proto__'), ka);
  assert.equal(keysForPeer(ka, 42), ka);
  assert.throws(() => loadPrivate('', 'a', 'x25519'), TypeError);
  assert.throws(() => loadPrivate(dir, '../a', 'x25519'), /invalid member name/);
  assert.throws(() => loadPrivate(dir, 'a', 'rsa'), TypeError);
  assert.throws(() => loadPeerPublic(42, 'b'), TypeError);
  assert.throws(() => loadOwnerPublic(''), TypeError);
  assert.throws(() => peersFromEnv(null), TypeError);
  assert.deepEqual(peersFromEnv({ MB_PEERS: 42, MB_PEER: 'b' }), ['b']);
  assert.throws(() => loadKeysMulti(dir, 'a', 'ab'), TypeError);
  assert.throws(() => loadKeysMulti(dir, 'a', []), TypeError);
  assert.deepEqual(Object.keys(loadKeysMulti(dir, 'a', ['b', 'b']).peers), ['b']);
  assert.throws(() => encryptText(42, ka, 'a', 'b'), TypeError);
  assert.throws(() => encryptText('x', null, 'a', 'b'), TypeError);
  assert.throws(() => encryptText('x', { peer: {}, selfEd: ka.selfEd }, 'a', 'b'), TypeError);
  assert.throws(() => encryptText('x', ka, '__proto__', 'b'), /invalid member name/);
  assert.throws(() => encryptText('x', ka, 'a', 'b', { id: 42 }), TypeError);
  assert.throws(() => encryptText('x', ka, 'a', 'b', []), TypeError,
    'G37 meta non-object rejects, no silent downgrade');
  assert.throws(() => decryptText(encryptText('x', ka, 'a', 'b'), kb, null),
    TypeError, 'G40 explicit null opts fail closed, no downgrade to {}');
  assert.throws(() => decryptText('payload={}', null), TypeError);
  assert.throws(() => encryptForRecipients('x', ka, 'a', {}), TypeError);
  assert.throws(() => encryptForRecipients('x', ka, 'a', []), TypeError);
  assert.throws(() => encryptForRecipients('x', ka, 'a', { ['__proto__']: pub.b.x25519 }),
    /invalid member name/);
  assert.throws(() => encryptForRecipients('x', ka, 'a', { b: 42 }), TypeError);
  assert.throws(() => wrapKey(Buffer.alloc(16), pub.b.x25519), TypeError);
  assert.throws(() => wrapKey(c.randomBytes(32), 42), TypeError);
  assert.throws(() => unwrapKey([], kb.selfX), /invalid key wrap/);
  assert.throws(() => unwrapKey({}, 42), TypeError);
  assert.equal(peerBindingUpdate(null, null, 'id', null), null);
  assert.equal(peerBindingUpdate(true, {}, 'id', { senderEd: pub.a.ed25519, maxAgeMs: -1 }), true,
    'illegal maxAgeMs leaves judgment state unchanged');
  const wire = encryptText('x', ka, 'a', 'b');
  const payload = parsePayload(wire);
  assert.throws(() => parseCryptoPayload(rewire({ ...payload, from: '__proto__' })),
    /invalid member name/);
  assert.throws(() => parseCryptoPayload(rewire({ ...payload, wraps: [] })),
    /wraps invalid/);
  // pub.from mismatch reports the field, never echoes the value.
  const pubFile = path.join(dir, 'b-public-keys.json');
  const orig = fs.readFileSync(pubFile, 'utf8');
  fs.writeFileSync(pubFile, JSON.stringify({ from: 'pasted-secret', ...pub.b }));
  try {
    assert.throws(() => loadPeerPublic(dir, 'b'),
      (ex) => /from mismatch/.test(String(ex)) && !String(ex).includes('pasted-secret'));
  } finally { fs.writeFileSync(pubFile, orig); }
});

test('G40 recipients/keys snapshot: one read, no redirect, fixed errors', () => {
  const boom = () => ({ get() { throw new Error('boom-secret'); } });
  const noBoom = (fn, re) => assert.throws(fn,
    (ex) => ex instanceof TypeError && re.test(ex.message) &&
      !String(ex).includes('boom-secret'));
  // Recipients: validation and wraps share one entries snapshot.
  let rReads = 0;
  const flipRecips = { get b() {
    rReads++; return rReads === 1 ? pub.b.x25519 : pub.c.x25519; } };
  const wire1 = encryptForRecipients('snap', ka, 'a', flipRecips);
  assert.equal(rReads, 1);
  assert.deepEqual(Object.keys(parsePayload(wire1).wraps), ['b']);
  assert.equal(decryptAsRecipient(wire1, kb, 'b', pub.a.ed25519), 'snap',
    'wrap must use the validated first pem, not the flipped second');
  let ownKeysCalls = 0;
  const proxyRecips = new Proxy({ b: pub.b.x25519 }, {
    ownKeys(t) { ownKeysCalls++; return ownKeysCalls === 1 ?
      Reflect.ownKeys(t) : ['b', 'c']; } });
  const wire2 = encryptForRecipients('snap', ka, 'a', proxyRecips);
  assert.equal(ownKeysCalls, 1, 'recipients enumerated exactly once');
  assert.deepEqual(Object.keys(parsePayload(wire2).wraps), ['b'],
    'second enumeration must not add an unvalidated recipient');
  noBoom(() => encryptForRecipients('x', ka, 'a',
    Object.defineProperty({}, 'b', { enumerable: true, ...boom() })),
    /recipients unreadable/);
  noBoom(() => encryptForRecipients('x', ka, 'a',
    new Proxy({ b: pub.b.x25519 },
      { ownKeys() { throw new Error('boom-secret'); } })),
    /recipients unreadable/);
  const revRecips = Proxy.revocable({ b: pub.b.x25519 }, {});
  revRecips.revoke();
  noBoom(() => encryptForRecipients('x', ka, 'a', revRecips.proxy),
    /recipients must be a non-empty object/);
  // A recipients/meta getter swapping keys after requireKeys is inert.
  const swapKeys = { selfEd: ka.selfEd };
  const wire3 = encryptForRecipients('snap', swapKeys, 'a',
    { get b() { swapKeys.selfEd = kcFromA.selfEd; return pub.b.x25519; } });
  assert.equal(verifySig(parsePayload(wire3), pub.a.ed25519), true);
  // encryptText: peer/selfEd read once, snapshot values used.
  let peerReads = 0, edReads = 0;
  const flipKeys = {
    get peer() { peerReads++; return { x25519:
      peerReads === 1 ? pub.b.x25519 : pub.c.x25519 }; },
    get selfEd() { edReads++;
      return edReads === 1 ? ka.selfEd : kcFromA.selfEd; } };
  const wire4 = encryptText('snap', flipKeys, 'a', 'b');
  assert.equal(peerReads, 1); assert.equal(edReads, 1);
  assert.equal(decryptText(wire4, kb), 'snap');
  assert.equal(verifySig(parsePayload(wire4), pub.a.ed25519), true);
  let xReads = 0;
  const flipNested = { peer: { get x25519() { xReads++;
      return xReads === 1 ? pub.b.x25519 : pub.c.x25519; } },
    selfEd: ka.selfEd };
  assert.equal(decryptText(encryptText('snap', flipNested, 'a', 'b'), kb),
    'snap');
  assert.equal(xReads, 1);
  noBoom(() => encryptText('x',
    Object.defineProperty({ selfEd: ka.selfEd }, 'peer', boom()), 'a', 'b'),
    /keys\.peer\.x25519 unreadable/);
  noBoom(() => encryptText('x',
    { peer: Object.defineProperty({}, 'x25519', boom()),
      selfEd: ka.selfEd }, 'a', 'b'), /keys\.peer\.x25519 unreadable/);
  noBoom(() => encryptText('x',
    Object.defineProperty({ peer: { x25519: pub.b.x25519 } },
      'selfEd', boom()), 'a', 'b'), /keys\.selfEd unreadable/);
  const revKeys = Proxy.revocable({ ...ka }, {}); revKeys.revoke();
  noBoom(() => encryptText('x', revKeys.proxy, 'a', 'b'),
    /keys must be an object/);
  // decryptText/decryptAsRecipient: peer.ed25519/selfX snapshot.
  const wire5 = encryptText('snap', ka, 'a', 'b');
  let dPeerReads = 0, dSelfReads = 0;
  const flipDecKeys = {
    get peer() { dPeerReads++; return { ed25519:
      dPeerReads === 1 ? pub.a.ed25519 : pub.c.ed25519 }; },
    get selfX() { dSelfReads++;
      return dSelfReads === 1 ? kb.selfX : kcFromA.selfX; } };
  assert.equal(decryptText(wire5, flipDecKeys), 'snap');
  assert.equal(dPeerReads, 1); assert.equal(dSelfReads, 1);
  noBoom(() => decryptText(wire5,
    Object.defineProperty({ selfX: kb.selfX }, 'peer', boom())),
    /keys\.peer\.ed25519 unreadable/);
  noBoom(() => decryptText(wire5,
    Object.defineProperty({ peer: { ed25519: pub.a.ed25519 } },
      'selfX', boom())), /keys\.selfX unreadable/);
  let rSelfReads = 0;
  const flipRecipKeys = { get selfX() { rSelfReads++;
    return rSelfReads === 1 ? kb.selfX : kcFromA.selfX; } };
  assert.equal(decryptAsRecipient(wire1, flipRecipKeys, 'b',
    pub.a.ed25519), 'snap');
  assert.equal(rSelfReads, 1);
  noBoom(() => decryptAsRecipient(wire1,
    Object.defineProperty({}, 'selfX', boom()), 'b', pub.a.ed25519),
    /keys\.selfX unreadable/);
});

test('G40 keysForPeer/peersFromEnv/unwrapKey fail closed', () => {
  const boom = () => ({ get() { throw new Error('boom-secret'); } });
  const noBoom = (fn, re) => assert.throws(fn,
    (ex) => ex instanceof TypeError && re.test(ex.message) &&
      !String(ex).includes('boom-secret'));
  // Own falsy/non-object entry: no fallback to the default peer.
  for (const bad of [null, undefined, 0, '', false, 'str', 42])
    noBoom(() => keysForPeer({ peers: { b: bad }, peer: pub.a }, 'b'),
      /keys\.peers entry must be an object/);
  const revEntry = Proxy.revocable({ ...pub.b }, {}); revEntry.revoke();
  noBoom(() => keysForPeer({ peers: { b: revEntry.proxy } }, 'b'),
    /keys\.peers entry must be an object/);
  // Peers present but unreadable/non-object: fixed TypeError.
  const revPeers = Proxy.revocable({ b: pub.b }, {}); revPeers.revoke();
  for (const bad of [revPeers.proxy, null, [], 'x', 42])
    noBoom(() => keysForPeer({ peers: bad, peer: pub.a }, 'b'),
      /keys\.peers must be an object/);
  noBoom(() => keysForPeer({ peers: new Proxy({ b: pub.b }, {
    getOwnPropertyDescriptor() { throw new Error('boom-secret'); } }) },
    'b'), /keys\.peers unreadable/);
  noBoom(() => keysForPeer(
    { peers: Object.defineProperty({}, 'b', boom()) }, 'b'),
    /keys\.peers entry unreadable/);
  // Preserved contracts: absent peers / malformed peer return keys.
  const single = { peer: pub.b, selfX: kb.selfX, selfEd: kb.selfEd };
  assert.equal(keysForPeer(single, 'b'), single);
  assert.equal(keysForPeer({ ...single, peers: undefined }, 'b').peer, pub.b);
  assert.equal(keysForPeer({ peers: revPeers.proxy }, '__proto__').peers,
    revPeers.proxy);
  assert.equal(keysForPeer(single, 42), single);
  // peers getter read once; view binds the first snapshot.
  let peersReads = 0;
  const flipPeers = { selfEd: ka.selfEd, get peers() { peersReads++;
    return { b: peersReads === 1 ? pub.b : pub.c }; } };
  assert.equal(keysForPeer(flipPeers, 'b').peer.x25519, pub.b.x25519);
  assert.equal(peersReads, 1);
  // G52: no own entry for a legal name throws fixed 'unknown
  // peer' (name not echoed), never the default-peer fallback.
  const noOwn = { peers: { c: pub.c }, peer: pub.a };
  assert.throws(() => keysForPeer(noOwn, 'b'),
    (e) => /^Error: unknown peer$/.test(String(e)));
  // View peer is a field snapshot, not the original entry object.
  let entryXReads = 0, entryEdReads = 0;
  const flipEntry = {
    get x25519() { entryXReads++;
      return entryXReads === 1 ? pub.b.x25519 : pub.c.x25519; },
    get ed25519() { entryEdReads++;
      return entryEdReads === 1 ? pub.b.ed25519 : pub.c.ed25519; },
    from: 'b' };
  const view = keysForPeer({ peers: { b: flipEntry },
    selfX: kb.selfX, selfEd: kb.selfEd }, 'b');
  assert.notEqual(view.peer, flipEntry);
  assert.equal(view.peer.x25519, pub.b.x25519);
  assert.equal(view.peer.ed25519, pub.b.ed25519);
  assert.equal(view.peer.from, 'b');
  assert.equal(entryXReads, 1); assert.equal(entryEdReads, 1);
  noBoom(() => keysForPeer({ peers: { b:
    Object.defineProperty({ ed25519: pub.b.ed25519 }, 'x25519', boom()) } },
    'b'), /keys\.peers entry unreadable/);
  // peersFromEnv: unreadable never downgrades; valid MB_PEERS does
  // not touch MB_PEER; each field read once.
  noBoom(() => peersFromEnv(Object.defineProperty(
    { MB_PEER: 'bob' }, 'MB_PEERS', boom())), /env unreadable/);
  noBoom(() => peersFromEnv(
    Object.defineProperty({}, 'MB_PEER', boom())), /env unreadable/);
  let peerEnvReads = 0;
  assert.deepEqual(peersFromEnv({ MB_PEERS: 'b,c',
    get MB_PEER() { peerEnvReads++; throw new Error('boom-secret'); } }),
    ['b', 'c']);
  assert.equal(peerEnvReads, 0);
  let peersEnvReads = 0;
  assert.deepEqual(peersFromEnv({ get MB_PEERS() { peersEnvReads++;
    return peersEnvReads === 1 ? 'b' : 'c'; } }), ['b']);
  assert.equal(peersEnvReads, 1);
  const revEnv = Proxy.revocable({}, {}); revEnv.revoke();
  for (const bad of [null, [], 'x', 42, revEnv.proxy])
    noBoom(() => peersFromEnv(bad), /env must be an object/);
  assert.deepEqual(peersFromEnv({ MB_PEERS: 42, MB_PEER: 'b' }), ['b'],
    'present non-string MB_PEERS keeps existing fallback');
  // unwrapKey: four fields read once, snapshot used, fixed errors.
  const msgKey = c.randomBytes(32);
  const wrap = wrapKey(msgKey, pub.b.x25519);
  const counts = {};
  const countingWrap = {};
  for (const f of ['ephemeral_public_pem', 'nonce_b64',
                   'wrapped_key_b64', 'tag_b64'])
    Object.defineProperty(countingWrap, f, { get() {
      counts[f] = (counts[f] || 0) + 1;
      return counts[f] === 1 ? wrap[f] : 'junk'; } });
  assert.deepEqual(unwrapKey(countingWrap, kb.selfX), msgKey);
  assert.deepEqual(counts, { ephemeral_public_pem: 1, nonce_b64: 1,
    wrapped_key_b64: 1, tag_b64: 1 });
  for (const f of ['ephemeral_public_pem', 'nonce_b64',
                   'wrapped_key_b64', 'tag_b64'])
    assert.throws(() => unwrapKey(
      Object.defineProperty({ ...wrap }, f, boom()), kb.selfX),
      (ex) => /invalid key wrap/.test(ex.message) &&
        !String(ex).includes('boom-secret'), f);
  const revWrap = Proxy.revocable({ ...wrap }, {}); revWrap.revoke();
  assert.throws(() => unwrapKey(revWrap.proxy, kb.selfX),
    /invalid key wrap/);
});

test('G40 expect/opts validation: present must be legal, no skipping', () => {
  const id = c.randomUUID(), ts = new Date().toISOString();
  const wire = encryptText('hi', ka, 'a', 'b', { id, ts });
  const multi = encryptForRecipients('hi', ka, 'a',
    { b: pub.b.x25519, owner: pub.owner.x25519 }, { id, ts });
  const badNames = ['', null, 42, '__proto__', 'a/b', Symbol('s')];
  for (const bad of badNames) {
    assert.throws(() => decryptText(wire, kb, { expectFrom: bad }),
      (ex) => ex instanceof TypeError &&
        /expectFrom must be a member name/.test(ex.message));
    assert.throws(() => decryptText(wire, kb, { expectTo: bad }),
      (ex) => ex instanceof TypeError &&
        /expectTo must be a member name/.test(ex.message));
    assert.throws(() => decryptAsRecipient(multi, kb, 'b',
      pub.a.ed25519, { expectFrom: bad }), TypeError);
    assert.throws(() => decryptAsRecipient(multi, kb, 'b',
      pub.a.ed25519, { expectTo: bad }), TypeError);
  }
  assert.equal(decryptText(wire, kb,
    { expectFrom: undefined, expectTo: undefined, expectId: id }), 'hi');
  assert.equal(decryptText(wire, kb, { expectFrom: 'a', expectTo: 'b' }),
    'hi', 'existing expectTo caller path unchanged');
  // decryptAsRecipient: expectTo must name this recipient exactly.
  assert.equal(decryptAsRecipient(multi, kb, 'b', pub.a.ed25519,
    { expectFrom: 'a', expectTo: 'b', expectId: id }), 'hi');
  assert.throws(() => decryptAsRecipient(multi, kb, 'b', pub.a.ed25519,
    { expectTo: 'owner' }),
    (ex) => ex instanceof TypeError && /expectTo mismatch/.test(ex.message));
  assert.throws(() => decryptAsRecipient(multi, kb, 'b', pub.a.ed25519,
    { expectFrom: 'c' }), /from mismatch/);
  // expectId present-but-falsy/non-string fails closed everywhere.
  for (const bad of ['', null, 0, false, 42, {}]) {
    assert.throws(() => decryptText(wire, kb, { expectId: bad }),
      (ex) => ex instanceof TypeError && /expectId/.test(ex.message));
    assert.throws(() => decryptAsRecipient(multi, kb, 'b',
      pub.a.ed25519, { expectId: bad }), TypeError);
    assert.throws(() => checkBinding(parsePayload(wire),
      { expectId: bad }), TypeError);
  }
  let idReads = 0;
  assert.equal(decryptText(wire, kb, { get expectId() { idReads++;
    return idReads === 1 ? id : 'other'; } }), 'hi');
  assert.equal(idReads, 1);
  // Explicit non-object opts/env-style downgrade is refused;
  // omitted/undefined opts keep defaults.
  const revOpts = Proxy.revocable({}, {}); revOpts.revoke();
  for (const bad of [null, [], 'x', 42, revOpts.proxy]) {
    assert.throws(() => decryptText(wire, kb, bad),
      (ex) => ex instanceof TypeError &&
        /decrypt opts must be an object/.test(ex.message));
    assert.throws(() => decryptAsRecipient(multi, kb, 'b',
      pub.a.ed25519, bad), TypeError);
    assert.throws(() => checkBinding(parsePayload(wire), bad), TypeError);
  }
  assert.equal(decryptText(wire, kb, undefined), 'hi');
  assert.equal(decryptAsRecipient(multi, kb, 'b', pub.a.ed25519,
    undefined), 'hi');
});


test('G52 crypto/envelope guards: unknown peer, wire cap, binding, text cap', () => {
  const ts = new Date().toISOString(), id = c.randomUUID();
  // ③ produced wire past the receiver bound: fixed throw.
  const big = 'x'.repeat(1024 * 1024);
  assert.throws(() => encryptText(big, ka, 'a', 'b'),
    (e) => /^Error: message too large$/.test(String(e)));
  assert.throws(() => encryptForRecipients(big, ka, 'a',
    { b: pub.b.x25519 }), (e) => /^Error: message too large$/.test(String(e)));
  // Just under plaintext cap but wire (base64+overhead) over: throw.
  assert.throws(() => encryptText('x'.repeat(800 * 1024), ka, 'a', 'b'),
    (e) => /^Error: message too large$/.test(String(e)));
  // Recipient count cap = MAX_MEMBERS (256), before wraps.
  const many = {};
  for (let i = 0; i < 257; i++) many['r' + i] = pub.b.x25519;
  assert.throws(() => encryptForRecipients('hi', ka, 'a', many),
    /recipient list exceeds 256/);
  // ④ present-but-invalid binding id/ts: fixed TypeError, no echo.
  for (const meta of [{ id: '' }, { id: null }, { id: 42 },
      { ts: '' }, { ts: 'junk-secret' }, { ts: 42 }, { id, ts: 'junk' }])
    assert.throws(() => encryptText('hi', ka, 'a', 'b', meta),
      (e) => e instanceof TypeError &&
        !String(e).includes('junk-secret'));
  assert.equal(parsePayload(encryptText('hi', ka, 'a', 'b',
    { id, ts })).mid, id);
  // ⑤ envelope text byte cap (multibyte counts bytes, not chars).
  const env = { from: 'b', id, ts, text: 'payload=x' };
  assert.equal(validateEnvelope(env, { peer: 'b' }), null);
  assert.match(validateEnvelope(
    { ...env, text: 'x'.repeat(1024 * 1024 + 1) }, { peer: 'b' }),
    /大小上限/);
  assert.match(validateEnvelope(
    { ...env, text: '桥'.repeat(400 * 1024) }, { peer: 'b' }),
    /大小上限/);
});

(async () => {
  let failed = 0;

test('G47 dedup lock, ackFor bounds, sendWithRetry deadline/strict ack', async () => {
  const dir2 = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-rel-g47-'));
  try {
    const file = path.join(dir2, 'dedup.json');
    const d1 = new Dedup(100, { file });
    assert.equal(d1.check('m1'), true);
    assert.equal(fs.existsSync(file + '.lock'), false, 'lock released');
    const d2 = new Dedup(100, { file });
    assert.equal(d2.check('m1'), false, 'cross-instance recorded');
    // Held lock: timeout records in memory, never blocks, lock kept.
    fs.writeFileSync(file + '.lock', 'other-token');
    const lines = [];
    const d3 = new Dedup(100, { file, lockTimeoutMs: 30,
      log: (m) => lines.push(m) });
    assert.equal(d3.check('m2'), true, 'delivery not blocked');
    assert.equal(d3.seen.has('m2'), true, 'memory recorded');
    assert.equal(fs.readFileSync(file + '.lock', 'utf8'), 'other-token',
      'foreign lock not deleted');
    assert.ok(lines.some((l) => l.includes('跨进程锁超时')), lines);
    assert.equal(d3.has('m1'), true, 'has read-only under held lock');
    fs.unlinkSync(file + '.lock');
    // ackFor bounds + getter snapshot + self name
    assert.throws(() => ackFor({ id: 'x'.repeat(513) }, 'b'), TypeError);
    assert.throws(() => ackFor({ id: 'a\nb' }, 'b'), TypeError);
    assert.throws(() => ackFor({ id: 'm1' }, 'bad/name'), TypeError);
    let idReads = 0;
    const msg = {};
    Object.defineProperty(msg, 'id', {
      get() { return ++idReads === 1 ? 'm1' : 'evil'; } });
    assert.equal(ackFor(msg, 'b').ack_id, 'm1');
    assert.equal(idReads, 1);
    // truthy non-true ack never counts; deadline enforced here
    const base = { from: 'a', text: 'x', retries: 0, timeoutMs: 20,
      backoffMs: 0, publish: async () => {} };
    assert.equal((await sendWithRetry({ ...base,
      waitAck: async () => 'yes' })).acked, false);
    const t0 = Date.now();
    const r = await sendWithRetry({ ...base,
      waitAck: () => new Promise((res) => setTimeout(() => res(true), 500)) });
    assert.equal(r.acked, false, 'late ack past deadline not counted');
    assert.ok(Date.now() - t0 < 400, 'deadline enforced, not waitAck-trusted');
    // late reject absorbed (no unhandled rejection crash)
    const r2 = await sendWithRetry({ ...base,
      waitAck: () => new Promise((_, rej) =>
        setTimeout(() => rej(new Error('late')), 30)) });
    assert.equal(r2.acked, false);
    await new Promise((res) => setTimeout(res, 60));
  } finally { fs.rmSync(dir2, { recursive: true, force: true }); }
});

  try {
    for (const [name, fn] of tests) {
      try {
        await fn();
        console.log('ok - ' + name);
      } catch (e) {
        failed++;
        console.error('not ok - ' + name);
        console.error((e && e.stack) || e);
      }
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  if (failed) {
    console.error(`${failed} of ${tests.length} tests failed`);
    process.exitCode = 1;
  } else {
    console.log(`all tests passed (${tests.length} tests)`);
  }
})().catch((ex) => { console.error(e); process.exitCode = 1; });
