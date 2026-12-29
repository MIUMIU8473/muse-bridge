// Tests for client/outbox.js (offline-queue wiring into send/listen).
// Run: node client/outbox-test.js
// No broker: publish/waitAck are injected mocks, plus subprocess runs
// of send.js/listen.js against an unreachable broker for the
// enqueue-on-failure paths. Temp dirs and throwaway keys only.
const assert = require('assert/strict');
const c = require('crypto'), fs = require('fs'), os = require('os'), path = require('path');
const { spawnSync } = require('child_process');
const { OfflineQueue } = require('./queue');
const { loadKeys, encryptText } = require('./crypto');
const {
  AckTracker, flushQueue, enqueueMessage, enqueueMessages,
  openQueue, queueEnabled,
  queueFileFromEnv, nextFlushDelayMs, makePublish, makeSameErrorLogger,
} = require('./outbox');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-outbox-'));
const tests = [];
const test = (name, fn) => tests.push([name, fn]);
let seq = 0;
function makeQueue(opts) {
  return new OfflineQueue(path.join(dir, 'q' + (++seq) + '.json'), opts);
}
const msg = (n) => ({ from: 'a', to: 'b', text: 'payload={"n":' + n + '}' });
function recorder(ackIds) {
  const published = [];
  return {
    published,
    publish: async (obj) => { published.push(obj); },
    waitAck: async (id) => ackIds === 'all' || ackIds.includes(id),
  };
}

// Throwaway keys a<->b for AckTracker / subprocess tests.
const keysDir = path.join(dir, 'keys');
fs.mkdirSync(keysDir, { recursive: true });
for (const name of ['a', 'b']) {
  const x = c.generateKeyPairSync('x25519'), ed = c.generateKeyPairSync('ed25519');
  fs.writeFileSync(path.join(keysDir, name + '-x25519-private.pem'),
    x.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  fs.writeFileSync(path.join(keysDir, name + '-ed25519-private.pem'),
    ed.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  fs.writeFileSync(path.join(keysDir, name + '-public-keys.json'), JSON.stringify({
    from: name,
    x25519: x.publicKey.export({ type: 'spki', format: 'pem' }),
    ed25519: ed.publicKey.export({ type: 'spki', format: 'pem' }),
  }));
}
const ka = loadKeys(keysDir, 'a', 'b'); // a sends, expects ACKs from b
const kb = loadKeys(keysDir, 'b', 'a'); // b ACKs a

test('flush: acked items removed FIFO, ids preserved on the wire', async () => {
  const q = makeQueue();
  const id1 = c.randomUUID(), id2 = c.randomUUID();
  enqueueMessage(q, { id: id1, ...msg(1) });
  enqueueMessage(q, { id: id2, ...msg(2) });
  const r = recorder('all');
  const res = await flushQueue(q, r);
  assert.deepEqual(res.sent, [id1, id2]);
  assert.deepEqual(r.published.map((p) => p.id), [id1, id2]);
  assert.equal(res.remaining, 0);
  assert.equal(q.size, 0);
});

test('flush failure: item stays queued, deferred until backoff, then resends same id', async () => {
  const file = path.join(dir, 'retry.json');
  let q = new OfflineQueue(file);
  const id = c.randomUUID();
  enqueueMessage(q, { id, ...msg(1) });
  const down = recorder([]);
  let res = await flushQueue(q, down);
  assert.equal(res.failed, id);
  assert.equal(res.remaining, 1);
  assert.equal(q.peek().attempts, 1);
  assert.ok(nextFlushDelayMs(q) > 0, 'backoff scheduled');
  // Restart recovery + not yet due: no publish attempted.
  q = new OfflineQueue(file);
  const early = recorder('all');
  res = await flushQueue(q, early);
  assert.equal(res.deferred, id);
  assert.equal(early.published.length, 0);
  assert.equal(q.size, 1);
  // Backoff expires (simulate by editing nextRetryAt): resend, same id.
  const data = JSON.parse(fs.readFileSync(file, 'utf8'));
  data.items[0].nextRetryAt = new Date(Date.now() - 1000).toISOString();
  fs.writeFileSync(file, JSON.stringify(data));
  q = new OfflineQueue(file);
  const up = recorder('all');
  res = await flushQueue(q, up);
  assert.deepEqual(res.sent, [id]);
  assert.equal(up.published[0].id, id, 'same id across flush rounds (peer dedup)');
  assert.equal(q.size, 0);
});

test('flush: head failure stops the FIFO, later items not attempted or overtaken', async () => {
  const q = makeQueue();
  const ids = [c.randomUUID(), c.randomUUID(), c.randomUUID()];
  ids.forEach((id, i) => enqueueMessage(q, { id, ...msg(i) }));
  const down = recorder([]);
  let res = await flushQueue(q, down);
  assert.equal(res.failed, ids[0]);
  assert.equal(down.published.length, 1, 'only head attempted');
  assert.deepEqual(q.list().map((i) => i.id), ids, 'order preserved');
  const up = recorder('all');
  res = await flushQueue(q, { ...up, force: true });
  assert.deepEqual(res.sent, ids);
});

test('flush: dead-lettered head does not block the next item', async () => {
  const q = makeQueue({ maxRetries: 1 });
  const bad = c.randomUUID(), good = c.randomUUID();
  enqueueMessage(q, { id: bad, ...msg(1) });
  enqueueMessage(q, { id: good, ...msg(2) });
  const r = recorder([good]); // bad never ACKs, good does
  const res = await flushQueue(q, r);
  assert.deepEqual(res.dropped, [bad]);
  assert.deepEqual(res.sent, [good]);
  assert.deepEqual(q.deadLetters().map((i) => i.id), [bad]);
  assert.equal(q.size, 0);
});

test('flush: poison payload is dead-lettered without publishing', async () => {
  const q = makeQueue();
  const poisonId = c.randomUUID();
  q.enqueue({ plaintext: 'not ciphertext' }, { id: poisonId });
  const good = c.randomUUID();
  enqueueMessage(q, { id: good, ...msg(2) });
  const r = recorder('all');
  const res = await flushQueue(q, r);
  assert.deepEqual(res.dropped, [poisonId]);
  assert.deepEqual(res.sent, [good]);
  assert.equal(r.published.length, 1);
});

test('flush: time budget stops between items, remainder stays queued', async () => {
  const q = makeQueue();
  const ids = [c.randomUUID(), c.randomUUID()];
  ids.forEach((id, i) => enqueueMessage(q, { id, ...msg(i) }));
  const r = recorder('all');
  // Fake clock jumps past the budget after the first item (批G14:
  // budgetMs<=0 now means the default, not an expired budget).
  let tick = 1000;
  const res = await flushQueue(q, { ...r, budgetMs: 5000,
    now: () => (tick += 10000) });
  assert.deepEqual(res.sent, [ids[0]]);
  assert.equal(res.remaining, 1);
  assert.equal(q.peek().id, ids[1]);
});

test('flush: shouldStop attempts nothing (caller exiting)', async () => {
  const q = makeQueue();
  enqueueMessage(q, { id: c.randomUUID(), ...msg(1) });
  const r = recorder('all');
  const res = await flushQueue(q, { ...r, shouldStop: () => true });
  assert.equal(r.published.length, 0);
  assert.equal(res.remaining, 1);
});

test('flush: retriesForItem gives the new message wire retries, queued items one attempt', async () => {
  const q = makeQueue();
  const oldId = c.randomUUID(), newId = c.randomUUID();
  enqueueMessage(q, { id: oldId, ...msg(1) });
  enqueueMessage(q, { id: newId, ...msg(2) });
  let publishes = 0;
  const res = await flushQueue(q, {
    backoffMs: 1,
    retriesForItem: (item) => (item.id === newId ? 2 : 0),
    publish: async () => { publishes++; if (publishes === 2) throw new Error('broker blip'); },
    waitAck: async () => true,
  });
  assert.deepEqual(res.sent, [oldId, newId]);
  assert.equal(publishes, 3, 'old: 1 publish, new: fail + retry');
});

test('AckTracker: only encrypted signed inner ACKs resolve waiters', async () => {
  const tracker = new AckTracker({ keys: ka, self: 'a', peer: 'b' });
  const id = c.randomUUID();
  const ackInner = JSON.stringify({ from: 'b', type: 'ack', ack_id: id, ts: new Date().toISOString() });
  const ackId1 = c.randomUUID(), ackTs1 = new Date().toISOString();
  const ackEnv = { from: 'b', id: ackId1, ts: ackTs1, text: encryptText(ackInner, kb, 'b', 'a', { id: ackId1, ts: ackTs1 }) };
  const waiting = tracker.waitAck(id, 1000);
  assert.equal(tracker.handle(ackEnv), true);
  assert.equal(await waiting, true);
  // Early ACK (before waitAck registers) is buffered.
  const id2 = c.randomUUID();
  const ackId2 = c.randomUUID(), ackTs2 = new Date().toISOString();
  const ack2 = { from: 'b', id: ackId2, ts: ackTs2,
    text: encryptText(JSON.stringify({ from: 'b', type: 'ack', ack_id: id2, ts: ackTs2 }), kb, 'b', 'a', { id: ackId2, ts: ackTs2 }) };
  assert.equal(tracker.handle(ack2), true);
  assert.equal(await tracker.waitAck(id2, 10), true);
  // Plaintext outer ACK is unauthenticated: ignored.
  const id3 = c.randomUUID();
  assert.equal(tracker.handle({ from: 'b', id: c.randomUUID(), ts: new Date().toISOString(),
    type: 'ack', ack_id: id3, text: 'payload={}' }), false);
  assert.equal(await tracker.waitAck(id3, 20), false);
  // Regular peer message is not consumed as an ACK.
  const regular = { from: 'b', id: c.randomUUID(), ts: new Date().toISOString(),
    text: encryptText('hello', kb, 'b', 'a') };
  assert.equal(tracker.handle(regular), false);
  // Inner from not the peer: ignored even though b signed the payload.
  const forged = { from: 'b', id: c.randomUUID(), ts: new Date().toISOString(),
    text: encryptText(JSON.stringify({ from: 'c', type: 'ack', ack_id: id3, ts: new Date().toISOString() }), kb, 'b', 'a') };
  assert.equal(tracker.handle(forged), false);
  // Stale / missing inner ACK ts: replayed ACK must not resolve.
  const stale = { from: 'b', id: c.randomUUID(), ts: new Date().toISOString(),
    text: encryptText(JSON.stringify({ from: 'b', type: 'ack', ack_id: id3,
      ts: new Date(Date.now() - 11 * 60 * 1000).toISOString() }), kb, 'b', 'a') };
  assert.equal(tracker.handle(stale), false, 'stale ACK ts rejected');
  const noTs = { from: 'b', id: c.randomUUID(), ts: new Date().toISOString(),
    text: encryptText(JSON.stringify({ from: 'b', type: 'ack', ack_id: id3 }), kb, 'b', 'a') };
  assert.equal(tracker.handle(noTs), false, 'ACK without ts rejected');
  // Inner binding: ACK payload bound to a different envelope id rejected.
  const boundId = c.randomUUID();
  const bound = { from: 'b', id: c.randomUUID(), ts: new Date().toISOString(),
    text: encryptText(JSON.stringify({ from: 'b', type: 'ack', ack_id: id3,
      ts: new Date().toISOString() }), kb, 'b', 'a',
      { id: boundId, ts: new Date().toISOString() }) };
  assert.equal(tracker.handle(bound), false, 'inner id != envelope id rejected');
  bound.id = boundId;
  assert.equal(tracker.handle(bound), true, 'matching inner binding accepted');
});

test('queue env config: disable, file path, retry defaults/overrides', () => {
  assert.equal(queueEnabled({}), true);
  assert.equal(queueEnabled({ MB_QUEUE: '0' }), false);
  assert.equal(queueEnabled(null), true);
  assert.equal(queueEnabled(42), true);
  assert.equal(openQueue({ MB_QUEUE: '0' }, keysDir), null);
  assert.equal(queueFileFromEnv({}, '/x/keys'), path.join('/x', 'outbox-queue.json'));
  assert.equal(queueFileFromEnv({ MB_QUEUE_FILE: '/y/q.json' }, '/x/keys'), '/y/q.json');
  const q = openQueue({ MB_QUEUE_FILE: path.join(dir, 'env.json') }, keysDir);
  assert.equal(q.maxRetries, 100);
  const q2 = openQueue({ MB_QUEUE_FILE: path.join(dir, 'env2.json'), MB_QUEUE_MAX_RETRIES: '7', MB_QUEUE_MAX: '3' }, keysDir);
  assert.equal(q2.maxRetries, 7);
  assert.equal(q2.max, 3);
});

test('makePublish: resolves, rejects on error, rejects on timeout', async () => {
  const okClient = { publish: (t, m, o, cb) => cb(null) };
  await makePublish(okClient, 't', 100)({ from: 'a' });
  const errClient = { publish: (t, m, o, cb) => cb(new Error('nope')) };
  await assert.rejects(makePublish(errClient, 't', 100)({}), /publish failed/);
  const hangClient = { publish: () => {} };
  await assert.rejects(makePublish(hangClient, 't', 20)({}), /publish timeout/);
});

function runClient(script, args, env, input) {
  const clean = { ...process.env, ...env };
  delete clean.HTTPS_PROXY; delete clean.https_proxy;
  return spawnSync(process.execPath, [path.join(__dirname, script), ...args], {
    input, env: clean, encoding: 'utf8', timeout: 20000,
  });
}
const deadBrokerEnv = {
  MB_TOPIC: 'test-topic-not-real', MB_SELF: 'a', MB_PEER: 'b',
  MB_KEYS_DIR: keysDir, MB_BROKER: 'wss://127.0.0.1:9/mqtt',
  MB_CONNECT_TIMEOUT_MS: '1200',
};

test('send.js: broker unreachable -> queued (exit 4), ciphertext only on disk', () => {
  const queueFile = path.join(dir, 'send-queue.json');
  const env = { ...deadBrokerEnv, MB_QUEUE_FILE: queueFile };
  const r = runClient('send.js', [], env, 'secret plaintext hello');
  assert.equal(r.status, 4, r.stderr);
  assert.equal(r.stdout.trim(), 'queued');
  const raw = fs.readFileSync(queueFile, 'utf8');
  assert.ok(!raw.includes('secret plaintext'), 'queue must never store plaintext');
  const q = new OfflineQueue(queueFile);
  assert.equal(q.size, 1);
  assert.ok(q.peek().payload.text.startsWith('payload='));
  assert.match(q.peek().id, /^[0-9a-f-]{36}$/);
  // A second failed send queues behind the first, order preserved.
  const r2 = runClient('send.js', [], env, 'second message');
  assert.equal(r2.status, 4, r2.stderr);
  assert.equal(new OfflineQueue(queueFile).size, 2);
});

test('send.js: MB_QUEUE=0 keeps pre-v0.2 behaviour (exit 1, no queue file)', () => {
  const queueFile = path.join(dir, 'disabled-queue.json');
  const r = runClient('send.js', [], { ...deadBrokerEnv, MB_QUEUE: '0', MB_QUEUE_FILE: queueFile }, 'hi');
  assert.equal(r.status, 1, r.stderr);
  assert.ok(!fs.existsSync(queueFile));
});

test('makeSameErrorLogger: same poll error logs once, change/reset re-logs', () => {
  const lines = [];
  const report = makeSameErrorLogger('queue poll: ', (s) => lines.push(s));
  // Persistent failure across poll ticks: one line, no spam.
  // Label only: message text (paths/fragments) never logs, and the
  // throttle key is the label, so same-label errors collapse.
  assert.equal(report(new Error('queue file corrupt')), true);
  assert.equal(report(new Error('queue file corrupt')), false);
  assert.equal(report(new Error('different detail, same label')), false);
  assert.deepEqual(lines, ['queue poll: Error']);
  // Changed label logs again; repeats of it are suppressed.
  const denied = Object.assign(new Error('permission denied'),
    { code: 'EACCES' });
  assert.equal(report(denied), true);
  assert.equal(report(denied), false);
  assert.deepEqual(lines, ['queue poll: Error', 'queue poll: EACCES']);
  // After a successful poll (reset), recurrence logs anew.
  report.reset();
  assert.equal(report(denied), true);
  assert.equal(lines.length, 3);
});

test('listen.js: broker unreachable -> exit 3, queued item untouched', () => {
  const queueFile = path.join(dir, 'listen-queue.json');
  const q = new OfflineQueue(queueFile);
  const id = c.randomUUID();
  enqueueMessage(q, { id, ...msg(1) });
  const r = runClient('listen.js', ['5'], {
    ...deadBrokerEnv, MB_QUEUE_FILE: queueFile, MB_INBOX: path.join(dir, 'inbox'),
  });
  assert.equal(r.status, 3, r.stderr);
  const after = new OfflineQueue(queueFile);
  assert.equal(after.size, 1);
  assert.equal(after.peek().id, id);
  assert.equal(after.peek().attempts, 0, 'no flush round burned while broker down at startup');
});

test('makePublish rejects fixed wording, broker credentials not echoed', async () => {
  const fakeClient = { publish: (t, m, o, cb) => cb(Object.assign(
    new Error('wss://user:pasted-secret@host'), { code: 'ECONNRESET' })) };
  await assert.rejects(makePublish(fakeClient, 'topic')({}),
    (e) => /publish failed \(ECONNRESET\)/.test(e.message) &&
      !e.message.includes('pasted-secret'));
});

test('early ACK set bounded at 1024, oldest evicted, hit still works', async () => {
  const c = require('crypto');
  const tracker = new AckTracker({
    keys: null, self: 'a', peer: 'b',
    extraControl: (d) => ({ kind: 'ack', id: d.text, from: 'b' }),
  });
  const feed = (id) => tracker.handle(
    { from: 'b', id: c.randomUUID(), ts: new Date().toISOString(), text: id });
  const first = c.randomUUID(), ids = [first];
  feed(first); feed(first);
  assert.equal(tracker.early.size, 1, 'duplicate add does not grow');
  for (let i = 0; i < 1024; i++) { const id = c.randomUUID(); ids.push(id); feed(id); }
  assert.equal(tracker.early.size, 1024);
  assert.ok(!tracker.early.has(first), 'oldest evicted');
  assert.equal(await tracker.waitAck(ids[ids.length - 1], 10), true);
  assert.equal(tracker.early.size, 1023, 'hit deletes');
});

test('group ACK room isolation: same mid other room never wakes waiter', async () => {
  const c = require('crypto');
  const id = c.randomUUID();
  const tracker = new AckTracker({ keys: null, self: 'a', peer: 'b',
    extraControl: (d) => { const [mid, room] = d.text.split('|');
      return { kind: 'ack', id: mid, from: 'b', room }; } });
  const feed = (room) => tracker.handle({ from: 'b',
    id: c.randomUUID(), ts: new Date().toISOString(),
    text: id + '|' + room });
  const w = tracker.waitAck(id, 1000, { kind: 'group', room: 'room-a' });
  feed('room-b');
  assert.equal(await tracker.waitAck(id, 20,
    { kind: 'group', room: 'room-a' }), false,
    'other-room early ACK does not resolve room-a waiter');
  feed('room-a');
  assert.equal(await w, true, 'same-room ACK resolves');
});

test('AckTracker direct construction guards (G7)', async () => {
  const c = require('crypto');
  const env = (id) => ({ from: 'b', id: c.randomUUID(),
    ts: new Date().toISOString(), text: id });
  // ① Non-function / throwing callbacks are isolated.
  const ackId = c.randomUUID();
  const t1 = new AckTracker({ keys: null, self: 'a', peer: 'b',
    onAck: 'x', onRead: 1, extraAck: 'x',
    extraControl: (d) => ({ kind: 'ack', id: d.text, from: 'b' }) });
  assert.equal(t1.onAck, null); assert.equal(t1.onRead, null);
  assert.equal(t1.extraAck, null);
  const w1 = t1.waitAck(ackId, 1000);
  assert.equal(t1.handle(env(ackId)), true);
  assert.equal(await w1, true, 'waiter resolves despite bad onAck');
  const t2 = new AckTracker({ keys: null, self: 'a', peer: 'b',
    onAck: () => { throw new Error('boom'); },
    onRead: () => { throw new Error('boom'); },
    extraControl: (d) => d.text === 'read'
      ? { kind: 'read', id: c.randomUUID(), from: 'b' }
      : { kind: 'ack', id: d.text, from: 'b' } });
  const ack2 = c.randomUUID(), w2 = t2.waitAck(ack2, 1000);
  assert.equal(t2.handle(env(ack2)), true, 'throwing onAck isolated');
  assert.equal(await w2, true);
  assert.equal(t2.handle(env('read')), true, 'throwing onRead still consumed');
  const earlyId = c.randomUUID();
  assert.equal(t2.handle(env(earlyId)), true);
  assert.equal(await t2.waitAck(earlyId, 10), true, 'throwing onAck still early');
  // ② Non-finite clock falls back; finite fake clock passes through.
  assert.ok(Number.isFinite(new AckTracker({ now: () => NaN }).now()));
  assert.ok(Number.isFinite(new AckTracker({ now: 'x' }).now()));
  assert.equal(new AckTracker({ now: () => 12345 }).now(), 12345);
  // ③ Malformed ctl shape falls through (no ack/read consumed).
  for (const ctl of [{ kind: 'ack', id: 'not-uuid' },
      { kind: 'read', id: c.randomUUID(), from: '' },
      { kind: 'read', id: c.randomUUID() },
      { kind: 'other', id: c.randomUUID(), from: 'b' }, 'x', 42]) {
    const t = new AckTracker({ keys: null, self: 'a', peer: 'b',
      extraControl: () => ctl });
    assert.equal(t.handle(env('x')), false, 'bad ctl not consumed');
    assert.equal(t.early.size, 0);
  }
  // ④ waitAck ms guard, multi-resolver, bad id.
  const t4 = new AckTracker({ keys: null, self: 'a', peer: 'b',
    extraControl: (d) => ({ kind: 'ack', id: d.text, from: 'b' }) });
  assert.equal(await t4.waitAck('', 10), false);
  assert.equal(await t4.waitAck(null, 10), false);
  const id4 = c.randomUUID();
  const wa = t4.waitAck(id4, NaN), wb = t4.waitAck(id4, -1);
  t4.handle(env(id4));
  assert.equal(await wa, true, 'NaN ms does not false-timeout');
  assert.equal(await wb, true, 'second waiter on same id also resolves');
  const id5 = c.randomUUID();
  const wc = t4.waitAck(id5, 20), wd = t4.waitAck(id5, 1000);
  assert.equal(await wc, false, 'short waiter times out alone');
  t4.handle(env(id5));
  assert.equal(await wd, true, 'long waiter survives peer timeout');
  // ⑤ Malformed opts/peers/self/peer fail closed, construction never throws.
  for (const bad of [null, 'x', 42, []]) {
    const t = new AckTracker(bad);
    assert.equal(t.self, null); assert.equal(t.peer, null);
    assert.equal(t.peers, null);
  }
  const t5 = new AckTracker({ self: '', peer: 42, peers: ['b', '', 1, null] });
  assert.equal(t5.self, null); assert.equal(t5.peer, null);
  assert.deepEqual(t5.peers, ['b']);
  assert.equal(new AckTracker({ peers: ['', 1] }).peers, null);
});

test('outbox direct-call guards (G14)', async () => {
  // nextFlushDelayMs: malformed queue/clock/nextRetryAt never NaN.
  assert.equal(nextFlushDelayMs(null), null);
  assert.equal(nextFlushDelayMs({}), null);
  assert.equal(nextFlushDelayMs(makeQueue()), null);
  const q = makeQueue();
  const id = c.randomUUID();
  enqueueMessage(q, { id, ...msg(1) });
  assert.equal(nextFlushDelayMs(q, NaN), 0);
  const bad = { peek: () => ({ nextRetryAt: 'not-a-date' }) };
  assert.equal(nextFlushDelayMs(bad), 0);
  assert.equal(nextFlushDelayMs(bad, Infinity), 0);
  const future = { peek: () => ({ nextRetryAt: new Date(60000).toISOString() }) };
  assert.equal(nextFlushDelayMs(future, 1000), 59000);
  assert.ok(Number.isFinite(nextFlushDelayMs(future, NaN)));
  // flushQueue: malformed queue -> remaining 0, never throws.
  for (const badQ of [null, undefined, {}, { peek: () => null },
      { peek: () => null, size: 'x' }]) {
    const res = await flushQueue(badQ, recorder('all'));
    assert.equal(res.remaining, 0);
    assert.deepEqual(res.sent, []);
  }
  // Non-function publish/waitAck/retriesForItem fail closed: queue
  // untouched, no drop, no failure counted.
  const r = recorder('all');
  for (const opts of [null, 'x', { ...r, publish: 'x' },
      { ...r, waitAck: null }, { ...r, retriesForItem: 1 }]) {
    const res = await flushQueue(q, opts);
    assert.equal(res.remaining, 1);
    assert.deepEqual(res.sent, []); assert.deepEqual(res.dropped, []);
    assert.equal(q.size, 1); assert.equal(q.peek().attempts, 0);
  }
  assert.equal(r.published.length, 0, 'nothing published on caller bug');
  // shouldStop/now/budget/timeout guards: bad values fall back and
  // the flush still works.
  const res2 = await flushQueue(q, { ...r, shouldStop: 'x',
    now: () => NaN, budgetMs: NaN, timeoutMs: -1 });
  assert.deepEqual(res2.sent, [id]);
  const q2 = makeQueue();
  const id2 = c.randomUUID();
  enqueueMessage(q2, { id: id2, ...msg(2) });
  const res3 = await flushQueue(q2, { ...recorder('all'),
    now: 'x', budgetMs: 0, timeoutMs: Infinity });
  assert.deepEqual(res3.sent, [id2], 'budgetMs/timeoutMs invalid -> defaults');
  // enqueueMessage null/non-object: explicit TypeError, zero disk.
  const q3 = makeQueue();
  for (const badMsg of [null, undefined, 'x', 42, []])
    assert.throws(() => enqueueMessage(q3, badMsg), TypeError);
  assert.equal(q3.size, 0);
  // queueFileFromEnv: missing keysDir fails loud, MB_QUEUE_FILE wins.
  assert.throws(() => queueFileFromEnv({}, undefined), TypeError);
  assert.throws(() => queueFileFromEnv({}, ''), TypeError);
  assert.equal(queueFileFromEnv({ MB_QUEUE_FILE: '/y/q.json' }, undefined),
    '/y/q.json');
  // makePublish timeout guard: NaN/negative do not false-timeout.
  const okClient = { publish: (t, m, o, cb) => setTimeout(() => cb(null), 20) };
  await makePublish(okClient, 't', NaN)({});
  await makePublish(okClient, 't', -5)({});
  // makeSameErrorLogger non-function log falls back, never throws.
  const report = makeSameErrorLogger('poll: ', 'x');
  const origErr = console.error, logged = [];
  console.error = (s) => logged.push(s);
  try {
    assert.equal(report(new Error('boom')), true);
    assert.equal(report(new Error('boom')), false);
  } finally { console.error = origErr; }
  assert.deepEqual(logged, ['poll: Error']);
});


test('G42 flush head snapshot: flipping getters read once, snapshot id/from/text used', async () => {
  const id = c.randomUUID(), evilId = c.randomUUID();
  const counts = {};
  const flip = (obj, field, first, rest) => {
    counts[field] = 0;
    Object.defineProperty(obj, field, { enumerable: true,
      get() { counts[field]++; return counts[field] === 1 ? first : rest; } });
  };
  const payload = {};
  flip(payload, 'from', 'a', 'evil');
  flip(payload, 'to', 'b', 'evil');
  flip(payload, 'text', 'payload={"n":1}', 'payload={"n":99}');
  const head = { payload };
  flip(head, 'id', id, evilId);
  flip(head, 'nextRetryAt', null,
    new Date(Date.now() + 3600000).toISOString());
  let items = [head];
  const acked = [], droppedIds = [], failures = [];
  const queue = {
    get size() { return items.length; },
    peek: () => items[0] || null,
    ack: (x) => { acked.push(x); items = items.filter((i) => i !== head); },
    drop: (x) => { droppedIds.push(x); },
    recordFailure: (x) => { failures.push(x); return { dropped: false }; },
  };
  const published = [];
  let retriesItem = null;
  const res = await flushQueue(queue, {
    publish: async (obj) => { published.push(obj); },
    waitAck: async () => true,
    retriesForItem: (item) => { retriesItem = item; return 0; },
  });
  assert.deepEqual(counts, { from: 1, to: 1, text: 1, id: 1, nextRetryAt: 1 },
    'each head field read exactly once');
  assert.deepEqual(res.sent, [id]);
  assert.deepEqual(acked, [id], 'ack uses snapshot id');
  assert.deepEqual(droppedIds, []); assert.deepEqual(failures, []);
  assert.equal(published.length, 1);
  assert.equal(published[0].id, id);
  assert.equal(published[0].from, 'a');
  assert.equal(published[0].text, 'payload={"n":1}');
  assert.equal(retriesItem.id, id);
  assert.deepEqual(retriesItem.payload,
    { from: 'a', to: 'b', text: 'payload={"n":1}' });
});

test('G42 flush poison: unreadable payload field dead-letters by snapshot id, unreadable id fails closed', async () => {
  const poisonId = c.randomUUID(), goodId = c.randomUUID();
  const poison = { id: poisonId, nextRetryAt: null,
    payload: { from: 'a', to: 'b',
      get text() { throw new Error('pasted-secret'); } } };
  const good = { id: goodId, nextRetryAt: null, payload: msg(2) };
  let items = [poison, good];
  const droppedIds = [], acked = [];
  const queue = {
    get size() { return items.length; },
    peek: () => items[0] || null,
    ack: (x) => { acked.push(x); items = items.slice(1); },
    drop: (x) => { droppedIds.push(x); items = items.slice(1); },
    recordFailure: () => ({ dropped: false }),
  };
  const r = recorder('all');
  const res = await flushQueue(queue, r);
  assert.deepEqual(res.dropped, [poisonId],
    'unreadable text is poison, dead-lettered without publishing');
  assert.deepEqual(res.sent, [goodId]);
  assert.deepEqual(droppedIds, [poisonId]); assert.deepEqual(acked, [goodId]);
  assert.equal(r.published.length, 1);
  // Unreadable id: cannot dead-letter safely, whole round fails
  // closed with fixed wording, original error never echoed.
  const badHead = { nextRetryAt: null, payload: msg(1),
    get id() { throw new Error('pasted-secret'); } };
  const queue2 = { size: 1, peek: () => badHead,
    ack: () => { throw new Error('must not ack'); },
    drop: () => { throw new Error('must not drop'); },
    recordFailure: () => { throw new Error('must not record'); } };
  await assert.rejects(flushQueue(queue2, recorder('all')),
    (e) => e instanceof TypeError &&
      e.message === 'flushQueue: queue head unreadable' &&
      !e.message.includes('pasted-secret'));
});

test('G42 AckTracker ctl/d snapshot: flipping ctl and envelope read once', async () => {
  const ackId = c.randomUUID(), evilId = c.randomUUID();
  const ctlCounts = {}, dCounts = {};
  const ctl = {};
  for (const [field, first, rest] of [
      ['kind', 'ack', 'read'], ['id', ackId, evilId], ['from', 'b', 'evil']]) {
    ctlCounts[field] = 0;
    Object.defineProperty(ctl, field, { enumerable: true,
      get() { ctlCounts[field]++;
        return ctlCounts[field] === 1 ? first : rest; } });
  }
  let ctlEnv = null, ctlCalls = 0;
  const tracker = new AckTracker({ keys: null, self: 'a', peer: 'b',
    extraControl: (env) => { ctlCalls++; ctlEnv = env; return ctl; } });
  // extraControl reference itself flips to a throwing getter after
  // the first read; handle must use the one snapshot reference.
  let refReads = 0;
  const realControl = tracker.extraControl;
  Object.defineProperty(tracker, 'extraControl', { configurable: true,
    get() { refReads++;
      if (refReads > 1) throw new Error('pasted-secret');
      return realControl; } });
  const d = {};
  for (const [field, first, rest] of [
      ['from', 'b', 'evil'], ['text', 'payload={}', 'payload=evil'],
      ['id', c.randomUUID(), evilId],
      ['ts', new Date().toISOString(), 'not-a-date'],
      ['attempt', 0, 99]]) {
    dCounts[field] = 0;
    Object.defineProperty(d, field, { enumerable: true,
      get() { dCounts[field]++;
        return dCounts[field] === 1 ? first : rest; } });
  }
  const waiting = tracker.waitAck(ackId, 1000);
  assert.equal(tracker.handle(d), true, 'snapshot ack consumed');
  assert.equal(await waiting, true, 'waiter resolved by snapshot id');
  assert.equal(refReads, 1, 'extraControl reference read once');
  assert.equal(ctlCalls, 1);
  assert.deepEqual(ctlCounts, { kind: 1, id: 1, from: 1 });
  assert.deepEqual(dCounts, { from: 1, text: 1, id: 1, ts: 1, attempt: 1 });
  assert.equal(ctlEnv.from, 'b', 'extraControl sees the plain snapshot');
  assert.equal(ctlEnv.text, 'payload={}');
  // Unreadable ctl field: malformed control, falls through, no echo.
  const bad = new AckTracker({ keys: null, self: 'a', peer: 'b',
    extraControl: () => ({ kind: 'ack',
      get id() { throw new Error('pasted-secret'); }, from: 'b' }) });
  assert.equal(bad.handle({ from: 'b', id: c.randomUUID(),
    ts: new Date().toISOString(), text: 'payload={}' }), false);
  assert.equal(bad.early.size, 0);
});

test('G42 env/enqueue snapshot: present-but-invalid never downgrades, zero disk on reject', () => {
  for (const badEnv of [null, 42, 'x', []])
    assert.throws(() => queueFileFromEnv(badEnv, '/x/keys'),
      (e) => e instanceof TypeError && /env must be an object/.test(e.message));
  assert.throws(() => openQueue(null, keysDir), TypeError);
  for (const badFile of ['', null, 42, {}, []])
    assert.throws(
      () => queueFileFromEnv({ MB_QUEUE_FILE: badFile }, '/x/keys'),
      (e) => e instanceof TypeError &&
        /MB_QUEUE_FILE must be a non-empty string/.test(e.message),
      String(badFile));
  assert.throws(() => openQueue({ MB_QUEUE_FILE: '' }, keysDir), TypeError);
  // MB_QUEUE_FILE getter: read once, first value wins; throwing
  // getter is a fixed TypeError, original error never echoed.
  let reads = 0;
  const flipEnv = { get MB_QUEUE_FILE() {
    reads++; return reads === 1 ? '/y/first.json' : '/y/evil.json'; } };
  assert.equal(queueFileFromEnv(flipEnv, '/x/keys'), '/y/first.json');
  assert.equal(reads, 1);
  assert.throws(() => queueFileFromEnv(
    { get MB_QUEUE_FILE() { throw new Error('pasted-secret'); } },
    '/x/keys'),
    (e) => e instanceof TypeError &&
      /MB_QUEUE_FILE unreadable/.test(e.message) &&
      !e.message.includes('pasted-secret'));
  // enqueueMessage: snapshot pre-validated, flipping getters read
  // once and the snapshot is what lands on disk.
  const q = makeQueue();
  const id = c.randomUUID();
  const counts = {};
  const flipMsg = {};
  for (const [field, first, rest] of [
      ['id', id, c.randomUUID()], ['from', 'a', 'evil'],
      ['to', 'b', 'evil'], ['text', 'payload={"n":1}', 'plaintext']]) {
    counts[field] = 0;
    Object.defineProperty(flipMsg, field, { enumerable: true,
      get() { counts[field]++;
        return counts[field] === 1 ? first : rest; } });
  }
  enqueueMessage(q, flipMsg);
  assert.deepEqual(counts, { id: 1, from: 1, to: 1, text: 1 });
  assert.equal(q.peek().id, id);
  assert.deepEqual(q.peek().payload,
    { from: 'a', to: 'b', text: 'payload={"n":1}' });
  // Invalid/unreadable messages: fixed TypeError, zero disk write.
  const q2 = makeQueue();
  for (const badMsg of [
      { id: c.randomUUID(), from: 'a', to: 'b', text: 'plaintext' },
      { id: c.randomUUID(), from: '', to: 'b', text: 'payload={}' },
      { id: c.randomUUID(), from: 'a', text: 'payload={}' },
      { id: 42, from: 'a', to: 'b', text: 'payload={}' },
      { id: '', from: 'a', to: 'b', text: 'payload={}' }])
    assert.throws(() => enqueueMessage(q2, badMsg), TypeError);
  assert.throws(() => enqueueMessage(q2, { id: c.randomUUID(),
      from: 'a', to: 'b',
      get text() { throw new Error('pasted-secret'); } }),
    (e) => e instanceof TypeError && !e.message.includes('pasted-secret'));
  assert.equal(q2.size, 0);
  assert.ok(!fs.existsSync(q2.file), 'rejected enqueue writes nothing');
});


test('G51 UUID entry + conflict + nextRetryAt bound (outbox)', async () => {
  // ④ enqueueMessage/enqueueMessages share the UUID contract.
  const q = makeQueue();
  for (const bad of ['m1', 'not-a-uuid', '', 42, null])
    assert.throws(() => enqueueMessage(q, { id: bad, ...msg(1) }),
      TypeError, String(bad));
  assert.equal(q.size, 0);
  assert.ok(!fs.existsSync(q.file), 'rejected enqueue writes nothing');
  const id = c.randomUUID();
  enqueueMessage(q, { id, ...msg(1) });
  // ③ same id + same payload idempotent, different payload
  // QUEUE_ID_CONFLICT with zero change and no payload echo.
  enqueueMessage(q, { id, ...msg(1) });
  assert.equal(q.size, 1);
  const before = fs.readFileSync(q.file, 'utf8');
  assert.throws(() => enqueueMessage(q,
      { id, from: 'a', to: 'b', text: 'payload=SECRET' }),
    (e) => e.code === 'QUEUE_ID_CONFLICT' &&
      !e.message.includes('SECRET') && !e.message.includes(id));
  assert.equal(fs.readFileSync(q.file, 'utf8'), before);
  // enqueueMessages: one bad/conflicting entry lands zero.
  const fresh = c.randomUUID();
  assert.throws(() => enqueueMessages(q, [
      { id: fresh, ...msg(2) }, { id: 'not-a-uuid', ...msg(3) }]),
    TypeError);
  assert.throws(() => enqueueMessages(q, [
      { id: fresh, ...msg(2) },
      { id, from: 'a', to: 'b', text: 'payload=SECRET' }]),
    (e) => e.code === 'QUEUE_ID_CONFLICT');
  assert.equal(fs.readFileSync(q.file, 'utf8'), before);
  assert.equal(q.size, 1, 'fresh batch entry did not land');
  // Undefined id still generates a UUID at both entries.
  const gen = enqueueMessage(q, { ...msg(4) });
  assert.match(gen.id, /^[0-9a-f-]{36}$/i);
  // ② far-future nextRetryAt: delay reads due, flush sends;
  // legitimate within-60s backoff still defers.
  const far = { peek: () => ({
    nextRetryAt: new Date(Date.now() + 365 * 24 * 3600000).toISOString() }) };
  assert.equal(nextFlushDelayMs(far), 0);
  const soon = { peek: () => ({
    nextRetryAt: new Date(Date.now() + 30000).toISOString() }) };
  const d = nextFlushDelayMs(soon);
  assert.ok(d > 25000 && d <= 30000, 'legit backoff delay kept: ' + d);
  const q2 = makeQueue();
  const id2 = c.randomUUID();
  enqueueMessage(q2, { id: id2, ...msg(1) });
  const data = JSON.parse(fs.readFileSync(q2.file, 'utf8'));
  data.items[0].attempts = 1;
  data.items[0].lastAttemptAt = new Date().toISOString();
  data.items[0].nextRetryAt =
    new Date(Date.now() + 365 * 24 * 3600000).toISOString();
  fs.writeFileSync(q2.file, JSON.stringify(data));
  const r = recorder('all');
  const res = await flushQueue(new OfflineQueue(q2.file), r);
  assert.deepEqual(res.sent, [id2], 'far-future retry does not defer');
  assert.equal(res.deferred, null);
});


test('flush lanes: offline peer head blocks only its lane, other peer delivers', async () => {
  const q = makeQueue();
  const b1 = c.randomUUID(), c1 = c.randomUUID(), b2 = c.randomUUID();
  enqueueMessage(q, { id: b1, from: 'a', to: 'b', text: 'payload={"n":1}' });
  enqueueMessage(q, { id: c1, from: 'a', to: 'c', text: 'payload={"n":2}' });
  enqueueMessage(q, { id: b2, from: 'a', to: 'b', text: 'payload={"n":3}' });
  const r = recorder([c1]); // b never ACKs, c does
  const res = await flushQueue(q, r);
  assert.deepEqual(res.sent, [c1], 'c lane delivered past blocked b head');
  assert.equal(res.failed, b1);
  assert.deepEqual(r.published.map((x) => x.id), [b1, c1],
    'b2 not attempted: same-lane FIFO preserved');
  assert.deepEqual(q.list().map((i) => i.id), [b1, b2]);
  assert.equal(q.list()[0].attempts, 1);
  assert.equal(q.list()[1].attempts, 0, 'later same-lane item untouched');
});

test('flush lanes: deferred lane head does not defer other lanes; delay is earliest lane head', async () => {
  const q = makeQueue();
  const b1 = c.randomUUID(), c1 = c.randomUUID();
  enqueueMessage(q, { id: b1, from: 'a', to: 'b', text: 'payload={"n":1}' });
  enqueueMessage(q, { id: c1, from: 'a', to: 'c', text: 'payload={"n":2}' });
  const data = JSON.parse(fs.readFileSync(q.file, 'utf8'));
  data.items[0].attempts = 3;
  data.items[0].lastAttemptAt = new Date().toISOString();
  data.items[0].nextRetryAt = new Date(Date.now() + 30000).toISOString();
  fs.writeFileSync(q.file, JSON.stringify(data));
  const q2 = new OfflineQueue(q.file);
  assert.equal(nextFlushDelayMs(q2), 0, 'c lane due now despite b backoff');
  const r = recorder('all');
  const res = await flushQueue(q2, r);
  assert.deepEqual(res.sent, [c1]);
  assert.equal(res.deferred, b1);
  assert.deepEqual(q2.list().map((i) => i.id), [b1]);
  // Both lanes in backoff: delay is the earlier lane head.
  const q3 = makeQueue();
  const x1 = c.randomUUID(), y1 = c.randomUUID();
  enqueueMessage(q3, { id: x1, from: 'a', to: 'b', text: 'payload={"n":1}' });
  enqueueMessage(q3, { id: y1, from: 'a', to: 'c', text: 'payload={"n":2}' });
  const d3 = JSON.parse(fs.readFileSync(q3.file, 'utf8'));
  d3.items[0].nextRetryAt = new Date(Date.now() + 40000).toISOString();
  d3.items[1].nextRetryAt = new Date(Date.now() + 10000).toISOString();
  fs.writeFileSync(q3.file, JSON.stringify(d3));
  const delay = nextFlushDelayMs(new OfflineQueue(q3.file));
  assert.ok(delay > 5000 && delay <= 10000, 'earliest lane head: ' + delay);
});

test('flush lanes: poison behind a blocked lane still dead-letters', async () => {
  const q = makeQueue();
  const b1 = c.randomUUID(), poisonId = c.randomUUID(), c1 = c.randomUUID();
  enqueueMessage(q, { id: b1, from: 'a', to: 'b', text: 'payload={"n":1}' });
  q.enqueue({ plaintext: 'not ciphertext' }, { id: poisonId });
  enqueueMessage(q, { id: c1, from: 'a', to: 'c', text: 'payload={"n":2}' });
  const r = recorder([c1]);
  const res = await flushQueue(q, r);
  assert.deepEqual(res.dropped, [poisonId]);
  assert.deepEqual(res.sent, [c1]);
  assert.deepEqual(q.list().map((i) => i.id), [b1]);
});


test('flush stale-epoch: below retained window dead-letters, lane flows', async () => {
  const q = makeQueue();
  const staleId = c.randomUUID(), freshId = c.randomUUID();
  const gmsg = (epoch) => ({ from: 'a', to: 'room:r1',
    text: 'payload=' + JSON.stringify(
      { v: 1, kind: 'group-msg', room: 'r1', epoch }) });
  enqueueMessage(q, { id: staleId, ...gmsg(16) });
  enqueueMessage(q, { id: freshId, ...gmsg(22) });
  const r = recorder('all');
  // current 22, keep 3 -> floor 20; epoch16 undeliverable.
  const res = await flushQueue(q, { ...r, roomEpoch: () => 22 });
  assert.deepEqual(res.dropped, [staleId], 'stale head dead-lettered');
  assert.deepEqual(res.sent, [freshId], 'later lane item delivered');
  assert.deepEqual(r.published.map((x) => x.id), [freshId],
    'stale item never published');
  assert.deepEqual(q.deadLetters().map((i) => i.id), [staleId],
    'kept in dead letters, not silently lost');
  assert.equal(q.list().length, 0);
});

test('flush stale-epoch: within retained window retries normally', async () => {
  const q = makeQueue();
  const id = c.randomUUID();
  enqueueMessage(q, { id, from: 'a', to: 'room:r1',
    text: 'payload=' + JSON.stringify(
      { v: 1, kind: 'group-msg', room: 'r1', epoch: 20 }) });
  const r = recorder('all');
  const res = await flushQueue(q, { ...r, roomEpoch: () => 22 });
  assert.deepEqual(res.sent, [id], 'epoch at floor still deliverable');
  assert.deepEqual(res.dropped, []);
});

test('flush stale-epoch: unknown epoch or room mismatch never stale', async () => {
  const q = makeQueue();
  const a = c.randomUUID(), b = c.randomUUID();
  const gmsg = (room, epoch) => ({ from: 'a', to: 'room:r1',
    text: 'payload=' + JSON.stringify(
      { v: 1, kind: 'group-msg', room, epoch }) });
  enqueueMessage(q, { id: a, ...gmsg('r1', 1) });
  enqueueMessage(q, { id: b, ...gmsg('other', 1) });
  const r = recorder('all');
  const res = await flushQueue(q, { ...r, roomEpoch: () => null });
  assert.deepEqual(res.sent, [a, b], 'unknown current epoch: no judgment');
  const q2 = makeQueue();
  const d = c.randomUUID();
  enqueueMessage(q2, { id: d, ...gmsg('other', 1) });
  const res2 = await flushQueue(q2,
    { ...recorder('all'), roomEpoch: () => 22 });
  assert.deepEqual(res2.sent, [d], 'room mismatch: not judged stale');
});

test('flush lanes: distribution and newer-epoch msg overtake blocked head', async () => {
  const q = makeQueue();
  const head = c.randomUUID(), dist = c.randomUUID(),
    body = c.randomUUID(), same = c.randomUUID();
  const g = (kind, epoch) => ({ from: 'a', to: 'room:r1',
    text: 'payload=' + JSON.stringify(
      { v: 1, kind, room: 'r1', epoch }) });
  enqueueMessage(q, { id: head, ...g('group-msg', 29) });
  enqueueMessage(q, { id: dist, ...g('group-key', 30) });
  enqueueMessage(q, { id: body, ...g('group-msg', 30) });
  enqueueMessage(q, { id: same, ...g('group-msg', 29) });
  const r = recorder([dist, body]);
  const res = await flushQueue(q, { ...r, roomEpoch: () => 30 });
  assert.deepEqual(res.sent, [dist, body],
    'distribution then newer-epoch body delivered past blocked head');
  assert.deepEqual(q.list().map((i) => i.id), [head, same],
    'blocked head and same-epoch item keep FIFO');
});

(async () => {
  let failed = 0;
  try {
    for (const [name, fn] of tests) {
      try { await fn(); console.log('ok - ' + name); }
      catch (e) { failed++; console.error('not ok - ' + name); console.error((e && e.stack) || e); }
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  if (failed) { console.error(`${failed} of ${tests.length} tests failed`); process.exitCode = 1; }
  else console.log(`outbox-test: all ${tests.length} tests passed`);
})().catch((e) => { console.error(e); process.exitCode = 1; });
