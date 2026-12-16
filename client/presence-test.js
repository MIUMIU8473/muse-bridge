// Presence P1 v2: signed retained heartbeat, boot/seq anti-replay,
// LWT, suspect/offline thresholds, agent TTL fallback, epoch topics.
const assert = require('assert');
const c = require('crypto');
const { presenceTopic, signPresence, parsePresence, PresenceTracker,
  PresencePublisher, configFromEnv } = require('./presence');

let n = 0;
function check(name, fn) { fn(); n++; console.log('ok -', name); }
const ed = c.generateKeyPairSync('ed25519');
const priv = ed.privateKey.export({ type: 'pkcs8', format: 'pem' });
const pub = ed.publicKey.export({ type: 'spki', format: 'pem' });
const T0 = Date.parse('2026-12-16T00:00:00Z');
const iso = (ms) => new Date(ms).toISOString();

check('topic derives from secret+room+epoch+member, rotation invalidates', () => {
  const a = presenceTopic('secret-topic', 'muc-3', 4, 'mua');
  assert.notStrictEqual(a, presenceTopic('secret-topic', 'muc-3', 5, 'mua'));
  assert.notStrictEqual(a, presenceTopic('secret-topic', 'muc-3', 4, 'taotao'));
  assert.ok(!a.includes('secret-topic'));
});

check('signed payload verifies; tamper and blocked-without-reason rejected', () => {
  const text = signPresence({ room: 'muc-3', epoch: 4, from: 'mua',
    bootId: 'b1', seq: 1, state: 'working', ts: iso(T0), ttlMs: 60000 }, priv);
  const p = parsePresence(text, pub, { expectFrom: 'mua', room: 'muc-3' });
  assert.strictEqual(p.state, 'working');
  assert.throws(() => parsePresence(text.replace('working', 'ready'), pub,
    { expectFrom: 'mua', room: 'muc-3' }), /signature/);
  assert.throws(() => signPresence({ from: 'mua', bootId: 'b1', seq: 2,
    state: 'blocked', ts: iso(T0) }, priv), /blockedReason/);
});

check('publisher defaults transport-only; agent state explicit + TTL fallback', () => {
  const pubr = new PresencePublisher({ self: 'mua', room: 'muc-3', epoch: 4,
    selfEd: priv, queuePending: () => 2 });
  assert.strictEqual(JSON.parse(pubr.payload(T0)).state, 'transport-only');
  pubr.setAgent('working', { ttlMs: 60000 }, T0);
  const p = JSON.parse(pubr.payload(T0 + 1000));
  assert.strictEqual(p.state, 'working'); assert.strictEqual(p.queuePending, 2);
  assert.strictEqual(JSON.parse(pubr.payload(T0 + 61000)).state, 'transport-only');
  assert.throws(() => pubr.setAgent('offline'), /ready\|working\|blocked/);
});

check('tracker: seq/boot anti-replay, suspect 90s, offline 180s, lastSeen', () => {
  const tr = new PresenceTracker({});
  const mk = (bootId, seq, state, ts, extra = {}) => parsePresence(
    signPresence({ room: 'muc-3', epoch: 4, from: 'mua', bootId, seq,
      state, ts: iso(ts), ...extra }, priv), pub, { room: 'muc-3' });
  assert.ok(tr.apply(mk('b1', 1, 'ready', T0, { ttlMs: 3600000 })));
  assert.ok(!tr.apply(mk('b1', 1, 'ready', T0, { ttlMs: 3600000 }))); // replay
  assert.ok(!tr.apply(mk('b0', 9, 'ready', T0 - 1000))); // old boot retained
  assert.strictEqual(tr.evaluate('mua', T0 + 89000).suspect, false);
  const suspect = tr.evaluate('mua', T0 + 91000);
  assert.strictEqual(suspect.suspect, true);
  assert.strictEqual(suspect.presence, 'ready'); // yellow, not yet offline
  const off = tr.evaluate('mua', T0 + 181000);
  assert.strictEqual(off.presence, 'offline');
  assert.strictEqual(off.lastSeen, iso(T0));
});

check('LWT marks suspect/degraded only, never offline; old LWT ignored', () => {
  const tr = new PresenceTracker({});
  const pubr = new PresencePublisher({ self: 'mua', room: 'muc-3', epoch: 4, selfEd: priv });
  const alive = parsePresence(pubr.payload(T0), pub, { room: 'muc-3' });
  tr.apply(alive);
  const lwt = parsePresence(pubr.willPayload(T0 + 1000), pub, { room: 'muc-3' });
  assert.ok(tr.apply(lwt));
  let ev = tr.evaluate('mua', T0 + 2000);
  assert.strictEqual(ev.presence, 'transport-only'); // last state kept
  assert.strictEqual(ev.suspect, true);
  assert.strictEqual(ev.degraded, true);
  assert.strictEqual(ev.degradedReason, 'lwt-received');
  assert.ok(!tr.apply(alive)); // retained replay does not clear suspect
  assert.strictEqual(tr.evaluate('mua', T0 + 2000).suspect, true);
  // Same boot reconnects and heartbeats again: suspect clears.
  assert.ok(tr.apply(parsePresence(pubr.payload(T0 + 3000), pub, { room: 'muc-3' })));
  ev = tr.evaluate('mua', T0 + 4000);
  assert.strictEqual(ev.suspect, false);
  assert.strictEqual(ev.degraded, false);
  // Old LWT (older ts) must not overwrite the newer heartbeat.
  assert.ok(!tr.apply(lwt));
  assert.strictEqual(tr.evaluate('mua', T0 + 4000).suspect, false);
  // New boot, then old boot's LWT: ignored.
  const pub2 = new PresencePublisher({ self: 'mua', room: 'muc-3', epoch: 4, selfEd: priv });
  assert.ok(tr.apply(parsePresence(pub2.payload(T0 + 5000), pub, { room: 'muc-3' })));
  assert.ok(!tr.apply(parsePresence(pubr.willPayload(T0 + 6000), pub, { room: 'muc-3' })));
  assert.strictEqual(tr.evaluate('mua', T0 + 6000).presence, 'transport-only');
  assert.strictEqual(tr.evaluate('mua', T0 + 6000).suspect, false);
  // LWT with no prior heartbeat: unknown + suspect, not offline.
  const tr2 = new PresenceTracker({});
  const pub3 = new PresencePublisher({ self: 'taotao', room: 'muc-3', epoch: 4, selfEd: priv });
  tr2.apply(parsePresence(pub3.willPayload(T0), pub, { room: 'muc-3' }));
  ev = tr2.evaluate('taotao', T0 + 1000);
  assert.strictEqual(ev.presence, 'unknown');
  assert.strictEqual(ev.suspect, true);
  assert.strictEqual(ev.degradedReason, 'lwt-received');
});

check('mobile endpoint timeout = degraded/unknown, never offline', () => {
  const tr = new PresenceTracker({});
  tr.apply(parsePresence(signPresence({ room: 'muc-3', epoch: 5, from: 'mua',
    bootId: 'b1', seq: 1, state: 'ready', ts: iso(T0), ttlMs: 3600000,
    endpoint: 'mobile' }, priv), pub, { room: 'muc-3' }));
  assert.strictEqual(tr.evaluate('mua', T0 + 91000).suspect, true);
  const ev = tr.evaluate('mua', T0 + 3600000);
  assert.strictEqual(ev.presence, 'unknown');
  assert.strictEqual(ev.degraded, true);
  assert.strictEqual(ev.degradedReason, 'mobile-timeout');
  assert.strictEqual(ev.endpoint, 'mobile');
  // Resident still goes offline; explicit offline still offline (mobile too).
  const tr2 = new PresenceTracker({});
  tr2.apply(parsePresence(signPresence({ room: 'muc-3', epoch: 5, from: 'mua',
    bootId: 'b1', seq: 1, state: 'ready', ts: iso(T0), ttlMs: 3600000 },
    priv), pub, { room: 'muc-3' }));
  assert.strictEqual(tr2.evaluate('mua', T0 + 181000).presence, 'offline');
  assert.strictEqual(tr2.evaluate('mua', T0).endpoint, 'resident');
  assert.throws(() => signPresence({ from: 'mua', bootId: 'b1', seq: 2,
    state: 'ready', ts: iso(T0), endpoint: 'satellite' }, priv), /endpoint/);
});

check('health + supervisor degraded signed, tracked, surfaced', () => {
  const health = { brokerConnected: true, subscribed: false,
    endpoint: 'resident', disconnectedSince: iso(T0 - 60000),
    reconnectAttempts: 3, lastAckAt: iso(T0 - 1000),
    lastPresenceAt: iso(T0), degradedReason: 'not-subscribed',
    updatedAt: iso(T0), monotonicMs: 123456 };
  const sup = { supervised: true, consecutiveRestarts: 6, totalRestarts: 9,
    gaveUp: false, degraded: true,
    degradedReason: 'crash-loop: 6 consecutive restarts, slow-retrying (never gives up); lastExit=SIGKILL',
    heartbeatMs: 15000, updatedAt: iso(T0) };
  const tr = new PresenceTracker({});
  tr.apply(parsePresence(signPresence({ room: 'muc-3', epoch: 5, from: 'mua',
    bootId: 'b1', seq: 1, state: 'transport-only', ts: iso(T0),
    supervisor: sup, health }, priv), pub, { room: 'muc-3' }));
  const ev = tr.evaluate('mua', T0 + 1000);
  assert.strictEqual(ev.degraded, true);
  assert.match(ev.degradedReason, /crash-loop/); // supervisor reason wins
  assert.strictEqual(ev.health.brokerConnected, true);
  assert.strictEqual(ev.health.subscribed, false);
  assert.strictEqual(ev.health.reconnectAttempts, 3);
  assert.strictEqual(ev.health.monotonicMs, 123456);
  assert.strictEqual(ev.supervisor.gaveUp, false);
  assert.throws(() => signPresence({ from: 'mua', bootId: 'b1', seq: 2,
    state: 'ready', ts: iso(T0), health: { reconnectAttempts: -1 } }, priv),
    /health count/);
});

check('agent TTL expiry in tracker falls back to transport-only', () => {
  const tr = new PresenceTracker({});
  tr.apply(parsePresence(signPresence({ room: 'muc-3', epoch: 4, from: 'mua',
    bootId: 'b1', seq: 1, state: 'blocked', ts: iso(T0), ttlMs: 60000,
    blockedReason: '等 BB 确认' }, priv), pub, { room: 'muc-3' }));
  assert.strictEqual(tr.evaluate('mua', T0 + 1000).blockedReason, '等 BB 确认');
  // fresh heartbeat (new seq/ts) after TTL: state re-reported by publisher
  // would already be transport-only; tracker also guards stale agent state
  const tr2 = new PresenceTracker({});
  tr2.apply(parsePresence(signPresence({ room: 'muc-3', epoch: 4, from: 'mua',
    bootId: 'b1', seq: 1, state: 'working', ts: iso(T0), ttlMs: 1000 }, priv),
    pub, { room: 'muc-3' }));
  assert.strictEqual(tr2.evaluate('mua', T0 + 2000).presence, 'transport-only');
});

check('same boot older ts + higher seq rejected, lastSeen never regresses', () => {
  const tr = new PresenceTracker({});
  const mk = (seq, ts) => parsePresence(
    signPresence({ room: 'muc-3', epoch: 5, from: 'mua', bootId: 'b1', seq,
      state: 'ready', ts: iso(ts), ttlMs: 3600000 }, priv), pub, { room: 'muc-3' });
  assert.ok(tr.apply(mk(2, T0 + 60000)));
  assert.ok(!tr.apply(mk(3, T0))); // stale ts, higher seq: must not regress
  const ev = tr.evaluate('mua', T0 + 61000);
  assert.strictEqual(ev.lastSeen, iso(T0 + 60000));
  assert.strictEqual(ev.presence, 'ready');
  assert.ok(tr.apply(mk(3, T0 + 60000))); // same ts, higher seq: allowed
  assert.ok(tr.apply(mk(4, T0 + 105000))); // normal fresher heartbeat
  assert.strictEqual(tr.evaluate('mua', T0 + 106000).lastSeen, iso(T0 + 105000));
});

check('config defaults 45s heartbeat, env overrides, disable switch', () => {
  assert.deepStrictEqual(configFromEnv({}),
    { enabled: true, heartbeatMs: 45000, suspectMs: 90000, offlineMs: 180000,
      endpoint: 'resident' });
  assert.strictEqual(configFromEnv({ MB_ENDPOINT: 'mobile' }).endpoint, 'mobile');
  assert.strictEqual(configFromEnv({ MB_ENDPOINT: 'bogus' }).endpoint, 'resident');
  assert.strictEqual(configFromEnv({ MB_PRESENCE: '0' }).enabled, false);
  assert.strictEqual(configFromEnv({ MB_PRESENCE_HEARTBEAT_MS: '30000' }).heartbeatMs, 30000);
});

check('supervisor summary signed, stale by updatedAt only (45s=3x15s)', () => {
  const sup = { supervised: true, consecutiveRestarts: 2, totalRestarts: 7,
    gaveUp: false, lastExit: { at: iso(T0 - 3600000), code: null, signal: 'SIGKILL' },
    heartbeatMs: 15000, updatedAt: iso(T0) };
  const tr = new PresenceTracker({});
  tr.apply(parsePresence(signPresence({ room: 'muc-3', epoch: 5, from: 'mua',
    bootId: 'b1', seq: 1, state: 'transport-only', ts: iso(T0),
    supervisor: sup }, priv), pub, { room: 'muc-3' }));
  let ev = tr.evaluate('mua', T0 + 1000);
  assert.strictEqual(ev.supervisor.consecutiveRestarts, 2);
  assert.strictEqual(ev.supervisor.totalRestarts, 7);
  assert.strictEqual(ev.supervisorStale, false); // updatedAt fresh
  assert.strictEqual(tr.evaluate('mua', T0 + 45000).supervisorStale, false);
  ev = tr.evaluate('mua', T0 + 45001);
  assert.strictEqual(ev.supervisorStale, true); // updatedAt past 45s
  // intentional (IPC) stop: distinct, never accidental-stale
  const tr3 = new PresenceTracker({});
  tr3.apply(parsePresence(signPresence({ room: 'muc-3', epoch: 5, from: 'mua',
    bootId: 'b9', seq: 1, state: 'offline', ts: iso(T0),
    supervisor: { ...sup, intentionalStop: true, stopReason: 'ipc-stop' } },
    priv), pub, { room: 'muc-3' }));
  assert.strictEqual(tr3.evaluate('mua', T0 + 3600000).supervisorStale, false);
  assert.strictEqual(tr3.evaluate('mua', T0).supervisor.stopReason, 'ipc-stop');
  assert.throws(() => signPresence({ from: 'mua', bootId: 'b1', seq: 2,
    state: 'ready', ts: iso(T0),
    supervisor: { supervised: true, consecutiveRestarts: -1 } }, priv),
    /restart count/);
  // supervisor summary survives LWT (suspect) so owner still sees it
  const pubr = new PresencePublisher({ self: 'mua', room: 'muc-3', epoch: 5,
    selfEd: priv, supervisor: () => ({ ...sup, gaveUp: true,
      consecutiveRestarts: 5, updatedAt: iso(T0) }) });
  const tr2 = new PresenceTracker({});
  tr2.apply(parsePresence(pubr.payload(T0), pub, { room: 'muc-3' }));
  tr2.apply(parsePresence(pubr.willPayload(T0 + 500), pub, { room: 'muc-3' }));
  ev = tr2.evaluate('mua', T0 + 1000);
  assert.strictEqual(ev.presence, 'transport-only'); // LWT = suspect only
  assert.strictEqual(ev.suspect, true);
  assert.strictEqual(ev.supervisor.gaveUp, true); // legacy field preserved
});

check('peerBinding tri-state signed, tracked, LWT-preserved, invalid rejected', () => {
  for (const v of [null, true, false]) {
    const tr = new PresenceTracker({});
    assert.strictEqual(tr.evaluate('mua', T0).peerBinding, null,
      'no record yet = unknown null');
    tr.apply(parsePresence(signPresence({ room: 'muc-3', epoch: 5,
      from: 'mua', bootId: 'b1', seq: 1, state: 'transport-only',
      ts: iso(T0), peerBinding: v }, priv), pub, { room: 'muc-3' }));
    assert.strictEqual(tr.evaluate('mua', T0).peerBinding, v);
  }
  assert.throws(() => signPresence({ from: 'mua', bootId: 'b1', seq: 1,
    state: 'ready', ts: iso(T0), peerBinding: 'yes' }, priv), /peerBinding/);
  // publisher reports the daemon callback value; LWT keeps last state
  let binding = false;
  const pubr = new PresencePublisher({ self: 'mua', room: 'muc-3', epoch: 5,
    selfEd: priv, peerBinding: () => binding });
  const tr = new PresenceTracker({});
  tr.apply(parsePresence(pubr.payload(T0), pub, { room: 'muc-3' }));
  assert.strictEqual(tr.evaluate('mua', T0).peerBinding, false);
  tr.apply(parsePresence(pubr.willPayload(T0 + 500), pub, { room: 'muc-3' }));
  assert.strictEqual(tr.evaluate('mua', T0).peerBinding, false,
    'LWT must not clear the downgrade signal');
  binding = true;
  assert.strictEqual(JSON.parse(pubr.payload(T0 + 1000)).peerBinding, true);
});

console.log(`presence-test: ${n} passed`);
