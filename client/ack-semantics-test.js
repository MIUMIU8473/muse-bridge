// Tests for the ack-semantics batch: ACK bound to the intended
// recipient, queue disappearance reported unknown (never acked),
// dedup delivery metadata + re-ACK logging, and sent.jsonl / inbox
// mid reconciliation. No broker; throwaway keys only.
// Run: node client/ack-semantics-test.js
const assert = require('assert/strict');
const c = require('crypto'), fs = require('fs'), os = require('os'),
  path = require('path');
const { OfflineQueue } = require('./queue');
const { loadKeys, loadKeysMulti, encryptText } = require('./crypto');
const { AckTracker, flushQueue, enqueueMessage } = require('./outbox');
const { Dedup, sendWithRetry } = require('./reliability');
const { appendSentLog, sentLogFileFromEnv } = require('./sent-log');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-ack-'));
const tests = [];
const test = (name, fn) => tests.push([name, fn]);

const keysDir = path.join(dir, 'keys');
fs.mkdirSync(keysDir, { recursive: true });
for (const name of ['a', 'b', 'c']) {
  const x = c.generateKeyPairSync('x25519'),
    ed = c.generateKeyPairSync('ed25519');
  fs.writeFileSync(path.join(keysDir, name + '-x25519-private.pem'),
    x.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  fs.writeFileSync(path.join(keysDir, name + '-ed25519-private.pem'),
    ed.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  fs.writeFileSync(path.join(keysDir, name + '-public-keys.json'),
    JSON.stringify({ from: name,
      x25519: x.publicKey.export({ type: 'spki', format: 'pem' }),
      ed25519: ed.publicKey.export({ type: 'spki', format: 'pem' }) }));
}
const ka = loadKeysMulti(keysDir, 'a', ['b', 'c']);
const kOf = { b: loadKeys(keysDir, 'b', 'a'), c: loadKeys(keysDir, 'c', 'a') };
function ackEnv(from, ackId) {
  const id = c.randomUUID(), ts = new Date().toISOString();
  const inner = JSON.stringify({ from, type: 'ack', ack_id: ackId, ts });
  return { from, id, ts,
    text: encryptText(inner, kOf[from], from, 'a', { id, ts }) };
}

test('pairwise ACK from non-recipient does not resolve waiter', async () => {
  const tracker = new AckTracker({ keys: ka, self: 'a', peer: 'b',
    peers: ['b', 'c'] });
  const id = c.randomUUID();
  const waiting = tracker.waitAck(id, 40,
    { expectFrom: 'c', kind: 'pairwise' });
  assert.equal(tracker.handle(ackEnv('b', id)), true, 'ACK consumed');
  assert.equal(await waiting, false, 'b ACK must not resolve c send');
  // The b ACK is cached with its from/kind for its own waiter.
  assert.deepEqual(tracker.early.get(id).map(
    ({ from, kind }) => ({ from, kind })),
    [{ from: 'b', kind: 'pairwise' }]);
  assert.equal(await tracker.waitAck(id, 10,
    { expectFrom: 'b', kind: 'pairwise' }), true, 'early hit for b');
  assert.equal(tracker.ackInfoFor(id).from, 'b');
  // Object-form waitAck(id, {expectFrom, kind, ms}) also binds.
  const id2 = c.randomUUID();
  const w2 = tracker.waitAck(id2, { expectFrom: 'c', kind: 'pairwise', ms: 40 });
  tracker.handle(ackEnv('b', id2));
  assert.equal(await w2, false);
});

test('non-recipient ACK does not clear the queue item; recipient does',
  async () => {
    const tracker = new AckTracker({ keys: ka, self: 'a', peer: 'b',
      peers: ['b', 'c'] });
    const q = new OfflineQueue(path.join(dir, 'q1.json'));
    const id = c.randomUUID();
    enqueueMessage(q, { id, from: 'a', to: 'c', text: 'payload={}' });
    const sentLog = [];
    const flush = (ackFrom) => flushQueue(q, {
      publish: async () => { tracker.handle(ackEnv(ackFrom, id)); },
      waitAck: (i, ms, opts) => tracker.waitAck(i, ms, opts),
      ackInfoFor: (i) => tracker.ackInfoFor(i),
      onSent: (info) => sentLog.push(info),
      timeoutMs: 60, retriesForItem: () => 0, force: true,
    });
    const r1 = await flush('b');
    assert.deepEqual(r1.sent, [], 'b ACK: nothing sent');
    assert.equal(q.list().length, 1, 'queue item survives b ACK');
    assert.deepEqual(sentLog, [], 'no sent log for non-recipient ACK');
    const r2 = await flush('c');
    assert.deepEqual(r2.sent, [id], 'c ACK: sent');
    assert.equal(q.list().length, 0, 'queue cleared by recipient ACK');
    assert.equal(r2.ackInfo[id].ackedBy, 'c');
    assert.equal(sentLog.length, 1);
    assert.equal(sentLog[0].mid, id);
    assert.equal(sentLog[0].to, 'c');
    assert.equal(sentLog[0].ackedBy, 'c');
    assert.ok(Number.isFinite(sentLog[0].ms));
  });

test('group ACK never resolves pairwise, pairwise never resolves group',
  async () => {
    const tracker = new AckTracker({ keys: ka, self: 'a', peer: 'b',
      peers: ['b', 'c'],
      extraControl: (d) => d.text.startsWith('group-ack:')
        ? { kind: 'ack', id: d.text.slice(10), from: 'b',
            room: 'r1' } : null });
    const id = c.randomUUID();
    const pairwiseWait = tracker.waitAck(id, 40,
      { expectFrom: 'b', kind: 'pairwise' });
    assert.equal(tracker.handle({ from: 'b', id: c.randomUUID(),
      ts: new Date().toISOString(), text: 'group-ack:' + id }), true);
    assert.equal(await pairwiseWait, false, 'group ACK != pairwise');
    assert.equal(await tracker.waitAck(id, 10,
      { expectFrom: 'room:r1', kind: 'group' }), true,
      'same ACK resolves the group waiter from early cache');
    const id2 = c.randomUUID();
    const groupWait = tracker.waitAck(id2, 40,
      { expectFrom: 'room:r1', kind: 'group' });
    tracker.handle(ackEnv('b', id2));
    assert.equal(await groupWait, false, 'pairwise ACK != group');
  });

test('group ACK from another room never resolves this room waiter',
  async () => {
    const tracker = new AckTracker({ keys: ka, self: 'a', peer: 'b',
      peers: ['b', 'c'],
      extraControl: (d) => {
        const m = /^group-ack:([^:]+):(.+)$/.exec(d.text);
        return m ? { kind: 'ack', room: m[1], id: m[2], from: 'b' }
          : null;
      } });
    const id = c.randomUUID();
    const wait = tracker.waitAck(id, 40,
      { expectFrom: 'room:r1', kind: 'group' });
    tracker.handle({ from: 'b', id: c.randomUUID(),
      ts: new Date().toISOString(), text: 'group-ack:r2:' + id });
    assert.equal(await wait, false, 'r2 ACK != r1 waiter');
    assert.equal(await tracker.waitAck(id, 10,
      { expectFrom: 'room:r1', kind: 'group' }), false,
      'r2 ACK in early cache != r1 waiter');
    tracker.handle({ from: 'b', id: c.randomUUID(),
      ts: new Date().toISOString(), text: 'group-ack:r1:' + id });
    assert.equal(await tracker.waitAck(id, 10,
      { expectFrom: 'room:r1', kind: 'group' }), true,
      'r1 ACK resolves r1 waiter');
  });

test('early ACK cache expires after 60s', async () => {
  let now = 1000000;
  const tracker = new AckTracker({ keys: null, self: 'a', peer: 'b',
    now: () => now,
    extraControl: (d) => ({ kind: 'ack', id: d.text, from: 'b' }) });
  const feed = (id) => tracker.handle({ from: 'b', id: c.randomUUID(),
    ts: new Date().toISOString(), text: id });
  const fresh = c.randomUUID(), stale = c.randomUUID();
  feed(fresh); feed(stale);
  now += 59000;
  assert.equal(await tracker.waitAck(fresh, 10, { kind: 'group' }), true,
    'within 60s still resolves');
  now += 2000; // stale entry now 61s old
  assert.equal(await tracker.waitAck(stale, 10, { kind: 'group' }), false,
    'past 60s expired');
  assert.equal(tracker.early.size, 0, 'expired entries pruned');
});

test('queue item vanishing externally is not sent (caller: unknown)',
  async () => {
    const q = new OfflineQueue(path.join(dir, 'q2.json'));
    const id = c.randomUUID();
    enqueueMessage(q, { id, from: 'a', to: 'b', text: 'payload={}' });
    const r = await flushQueue(q, {
      // External removal mid-flush, no ACK ever arrives.
      publish: async () => { q.ack(id); },
      waitAck: async () => false,
      timeoutMs: 20, retriesForItem: () => 0,
    });
    assert.deepEqual(r.sent, [], 'disappearance is not delivery');
    assert.equal(r.remaining, 0);
    // daemon/send map this shape to status unknown, never acked.
    const daemon = fs.readFileSync(path.join(__dirname, 'daemon.js'), 'utf8');
    const send = fs.readFileSync(path.join(__dirname, 'send.js'), 'utf8');
    assert.ok(!daemon.includes(
      "!queue.deadLetters().some(i => i.id === mainId);\n      if (acked)"),
      'daemon disappearance inference gone');
    assert.ok(daemon.includes("status === 'unknown'") &&
      daemon.includes('mid='), 'daemon unknown + mid log');
    assert.ok(!send.includes('if(!stillQueued&&!dead)acked=true'),
      'send disappearance inference gone');
    assert.ok(send.includes("console.log('unknown')") &&
      send.includes('mid='), 'send unknown + mid print');
  });

test('dedup metadata {from,kind,inboxName,ts} persists, legacy loads',
  async () => {
    const file = path.join(dir, 'dedup.json');
    const id = c.randomUUID();
    const d1 = new Dedup(100, { file, log: () => {} });
    assert.equal(d1.check(id,
      { from: 'b', kind: 'msg', inboxName: 'b-realtime-x.txt' }), true);
    assert.equal(d1.check(id), false, 'duplicate');
    const d2 = new Dedup(100, { file, log: () => {} });
    const meta = d2.meta(id);
    assert.equal(meta.from, 'b');
    assert.equal(meta.kind, 'msg');
    assert.equal(meta.inboxName, 'b-realtime-x.txt');
    assert.ok(Number.isFinite(meta.ts));
    // Legacy [id, ts] rows still load; meta fills on next check.
    const legacyId = c.randomUUID();
    fs.writeFileSync(file, JSON.stringify([[legacyId, Date.now()]]));
    const d3 = new Dedup(100, { file, log: () => {} });
    assert.equal(d3.has(legacyId), true);
    assert.equal(d3.meta(legacyId).kind, null);
    d3.check(legacyId, { from: 'c', kind: 'msg', inboxName: 'n.txt' });
    assert.equal(new Dedup(100, { file, log: () => {} })
      .meta(legacyId).inboxName, 'n.txt', 'legacy meta backfilled');
    // Path-y inboxName / control chars never stored.
    const badId = c.randomUUID();
    d3.check(badId, { from: 'b', kind: 'msg', inboxName: '../evil.txt' });
    assert.equal(d3.meta(badId).inboxName, null);
    // Re-ACK discipline is wired in both receivers.
    for (const f of ['daemon.js', 'listen.js']) {
      const src = fs.readFileSync(path.join(__dirname, f), 'utf8');
      assert.ok(src.includes('重复消息 re-ACK mid='), f + ' re-ACK mid log');
      assert.ok(src.includes('重复非 msg 条目不 re-ACK'), f + ' kind gate');
      assert.ok(src.includes('inbox 文件缺失'), f + ' missing inbox warn');
      assert.ok(src.includes('收到消息'), f + ' receive log');
    }
  });

test('sent.jsonl metadata only + mid reconciles with receiver dedup',
  async () => {
    const file = path.join(dir, 'state', 'sent.jsonl');
    const mid = c.randomUUID();
    assert.equal(appendSentLog(file, { mid, to: 'c', ackedBy: 'c',
      kind: 'pairwise', status: 'acked', ms: 123,
      body: 'SECRET-BODY', text: 'payload=SECRET' }), true);
    const row = JSON.parse(fs.readFileSync(file, 'utf8').trim());
    assert.equal(row.mid, mid);
    assert.equal(row.to, 'c');
    assert.equal(row.ackedBy, 'c');
    assert.equal(row.ms, 123);
    assert.ok(!JSON.stringify(row).includes('SECRET'),
      'body/ciphertext never logged');
    assert.equal(fs.statSync(file).mode & 0o777, 0o600);
    // Receiver side records the same mid + inbox filename.
    const dedup = new Dedup(100, { log: () => {} });
    dedup.check(mid, { from: 'a', kind: 'msg',
      inboxName: 'a-realtime-1.txt' });
    assert.equal(dedup.meta(row.mid).inboxName, 'a-realtime-1.txt',
      'sender mid == receiver dedup mid, inbox file named');
    // Env: disable + override.
    assert.equal(sentLogFileFromEnv({ MB_SENT_LOG: '0' }, keysDir), null);
    assert.equal(sentLogFileFromEnv(
      { MB_SENT_LOG_FILE: '/x/s.jsonl' }, keysDir), '/x/s.jsonl');
    assert.equal(sentLogFileFromEnv({}, keysDir),
      path.join(dir, 'sent.jsonl'));
  });

test('sendWithRetry passes binding through and reports ackedBy', async () => {
  const seen = [];
  const r = await sendWithRetry({ id: c.randomUUID(), text: 'payload={}',
    from: 'a', expectFrom: 'c', kind: 'pairwise', retries: 0,
    publish: async () => {},
    waitAck: async (id, ms, opts) => { seen.push(opts); return true; },
    ackInfoFor: () => ({ from: 'c', kind: 'pairwise' }) });
  assert.equal(r.acked, true);
  assert.equal(r.ackedBy, 'c');
  assert.deepEqual(seen, [{ expectFrom: 'c', kind: 'pairwise' }]);
});

(async () => {
  let failed = 0;
  for (const [name, fn] of tests) {
    try { await fn(); console.log('ok - ' + name); }
    catch (e) { failed++; console.error('FAIL - ' + name + ': ' +
      (e && e.stack || e)); }
  }
  if (failed) { console.error(failed + ' ack-semantics tests failed');
    process.exit(1); }
  console.log('ack-semantics-test: all ' + tests.length + ' tests passed');
})();
