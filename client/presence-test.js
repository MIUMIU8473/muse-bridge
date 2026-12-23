// Presence P1 v2: signed retained heartbeat, boot/seq anti-replay,
// LWT, suspect/offline thresholds, agent TTL fallback, epoch topics.
const assert = require('assert');
const c = require('crypto');
const { presenceTopic, signPresence, parsePresence, PresenceTracker,
  PresencePublisher, configFromEnv, normalizeHealth, normalizeSupervisor,
  normalizePeerBinding, normalizeConnId, PRESENCE_STATES, AGENT_STATES,
  ENDPOINTS, GUARDIAN_SOURCES, DEFAULTS } = require('./presence');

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
  // Same boot reconnects (new connId, as daemon does) and heartbeats
  // again: suspect clears.
  pubr.newConnection();
  assert.ok(tr.apply(parsePresence(pubr.payload(T0 + 3000), pub, { room: 'muc-3' })));
  ev = tr.evaluate('mua', T0 + 4000);
  assert.strictEqual(ev.suspect, false);
  assert.strictEqual(ev.degraded, false);
  // Old connection's LWT (previous connId) must not overwrite the
  // reconnect heartbeat.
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
  // LWT-only: will ts is connect/signing time, never lastSeen.
  assert.strictEqual(ev.lastSeen, null);
  assert.strictEqual(ev.lastSeenAgeMs, null);
  assert.strictEqual(ev.stale, true);
  assert.ok(ev.lwtReceivedAt);
});

check('LWT real order: will signed at connect (ts=T0), heartbeats later, LWT still suspect', () => {
  // Regression (桃桃 PR39 acceptance): the will is signed BEFORE any
  // heartbeat on that connection, so its ts is older than the last
  // heartbeat when the broker finally delivers it. Judging by ts
  // rejected every real LWT; connId is the freshness signal.
  const tr = new PresenceTracker({});
  const pubr = new PresencePublisher({ self: 'mua', room: 'muc-3', epoch: 5, selfEd: priv });
  const will1 = parsePresence(pubr.willPayload(T0), pub, { room: 'muc-3' });
  const hb1 = parsePresence(pubr.payload(T0 + 1000), pub, { room: 'muc-3' });
  const hb2 = parsePresence(pubr.payload(T0 + 46000), pub, { room: 'muc-3' });
  assert.ok(will1.connId);
  assert.strictEqual(hb1.connId, will1.connId);
  assert.strictEqual(hb2.connId, will1.connId);
  assert.ok(tr.apply(hb1)); assert.ok(tr.apply(hb2));
  assert.strictEqual(tr.evaluate('mua', T0 + 47000).suspect, false);
  // Ungraceful drop: broker delivers the will signed at T0.
  assert.ok(tr.apply(will1), 'same-connId LWT accepted despite ts < last heartbeat');
  let ev = tr.evaluate('mua', T0 + 48000);
  assert.strictEqual(ev.presence, 'transport-only'); // suspect only
  assert.strictEqual(ev.suspect, true);
  assert.strictEqual(ev.degradedReason, 'lwt-received');
  assert.ok(!tr.apply(will1)); // duplicate LWT replay rejected
  assert.ok(!tr.apply(hb2)); // retained heartbeat replay does not clear
  // Reconnect: daemon rotates connId, signs a fresh will, heartbeats.
  pubr.newConnection();
  const will2 = parsePresence(pubr.willPayload(T0 + 50000), pub, { room: 'muc-3' });
  assert.notStrictEqual(will2.connId, will1.connId);
  assert.ok(tr.apply(parsePresence(pubr.payload(T0 + 51000), pub, { room: 'muc-3' })));
  assert.strictEqual(tr.evaluate('mua', T0 + 52000).suspect, false);
  assert.ok(!tr.apply(will1), 'old connection LWT rejected after reconnect');
  assert.strictEqual(tr.evaluate('mua', T0 + 52000).suspect, false);
  // Second connection drops too: its will (ts before its heartbeat)
  // is accepted the same way.
  assert.ok(tr.apply(will2));
  assert.strictEqual(tr.evaluate('mua', T0 + 53000).suspect, true);
  // connId is signed: tampering breaks verification; bad type rejected.
  const raw = pubr.payload(T0 + 96000);
  assert.throws(() => parsePresence(
    raw.replace(JSON.parse(raw).connId, 'forged-conn'), pub, { room: 'muc-3' }),
    /signature/);
  assert.throws(() => signPresence({ from: 'mua', bootId: 'b1', connId: 42,
    seq: 1, state: 'ready', ts: iso(T0) }, priv), /connId/);
  // Mixed era: connId heartbeat + legacy (no connId) LWT cannot prove
  // same connection -> rejected; legacy pair keeps the old ts rule.
  const trL = new PresenceTracker({});
  trL.apply(parsePresence(signPresence({ room: 'muc-3', epoch: 5, from: 'mua',
    bootId: 'b1', connId: 'c1', seq: 1, state: 'ready', ts: iso(T0 + 1000),
    ttlMs: 3600000 }, priv), pub, { room: 'muc-3' }));
  assert.ok(!trL.apply(parsePresence(signPresence({ room: 'muc-3', epoch: 5,
    from: 'mua', bootId: 'b1', seq: Number.MAX_SAFE_INTEGER, state: 'offline',
    ts: iso(T0 + 2000), lwt: true }, priv), pub, { room: 'muc-3' })));
  const trOld = new PresenceTracker({});
  trOld.apply(parsePresence(signPresence({ room: 'muc-3', epoch: 5, from: 'mua',
    bootId: 'b1', seq: 1, state: 'ready', ts: iso(T0 + 1000),
    ttlMs: 3600000 }, priv), pub, { room: 'muc-3' }));
  assert.ok(!trOld.apply(parsePresence(signPresence({ room: 'muc-3', epoch: 5,
    from: 'mua', bootId: 'b1', seq: Number.MAX_SAFE_INTEGER, state: 'offline',
    ts: iso(T0), lwt: true }, priv), pub, { room: 'muc-3' })),
    'legacy LWT older than heartbeat still rejected');
  assert.ok(trOld.apply(parsePresence(signPresence({ room: 'muc-3', epoch: 5,
    from: 'mua', bootId: 'b1', seq: Number.MAX_SAFE_INTEGER, state: 'offline',
    ts: iso(T0 + 2000), lwt: true }, priv), pub, { room: 'muc-3' })));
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
    reconnectAttempts: 3, disconnectCount: 7, totalOutageMs: 12345,
    lastAckAt: iso(T0 - 1000),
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
  assert.strictEqual(ev.health.disconnectCount, 7);
  assert.strictEqual(ev.health.totalOutageMs, 12345);
  assert.strictEqual(ev.health.monotonicMs, 123456);
  // Old peer health without cumulative fields defaults to 0.
  const old = normalizeHealth({ brokerConnected: true });
  assert.strictEqual(old.disconnectCount, 0);
  assert.strictEqual(old.totalOutageMs, 0);
  assert.throws(() => normalizeHealth({ disconnectCount: -1 }),
    /health count/);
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

check('supervisor heartbeatMs clamped not rejected (1000..60000)', () => {
  const base = { supervised: true, updatedAt: iso(T0) };
  assert.strictEqual(normalizeSupervisor({ ...base, heartbeatMs: 200 }).heartbeatMs, 1000);
  assert.strictEqual(normalizeSupervisor({ ...base, heartbeatMs: 86400000 }).heartbeatMs, 60000);
  assert.strictEqual(normalizeSupervisor({ ...base, heartbeatMs: 15000 }).heartbeatMs, 15000);
  assert.strictEqual(normalizeSupervisor({ ...base, heartbeatMs: 0 }).heartbeatMs, null);
  assert.strictEqual(normalizeSupervisor({ ...base }).heartbeatMs, null);
  assert.throws(() => normalizeSupervisor({ ...base, heartbeatMs: -1 }),
    /supervisor heartbeatMs/);
  assert.throws(() => normalizeSupervisor({ ...base, heartbeatMs: 1.5 }),
    /supervisor heartbeatMs/);
  assert.throws(() => normalizeSupervisor({ ...base, heartbeatMs: '15000' }),
    /supervisor heartbeatMs/);
  // Absurd claim at default presence interval masks stale at most
  // 45s + 3x60s = 225s, never a day.
  const tr = new PresenceTracker({});
  tr.apply(parsePresence(signPresence({ room: 'muc-3', epoch: 5, from: 'mua',
    bootId: 'b1', seq: 1, state: 'transport-only', ts: iso(T0),
    supervisor: { ...base, heartbeatMs: 86400000 } }, priv), pub, { room: 'muc-3' }));
  assert.strictEqual(tr.evaluate('mua', T0 + 1000).supervisor.heartbeatMs, 60000);
  assert.strictEqual(tr.evaluate('mua', T0 + 225000).supervisorStale, false);
  assert.strictEqual(tr.evaluate('mua', T0 + 225001).supervisorStale, true);
});

check('tracker forget on leave: rejoin fresh heartbeat not rejected', () => {
  const tr = new PresenceTracker({});
  const mk = (bootId, seq, ts) => parsePresence(
    signPresence({ room: 'muc-3', epoch: 5, from: 'mua', bootId, seq,
      state: 'ready', ts: iso(ts), ttlMs: 3600000 }, priv), pub, { room: 'muc-3' });
  assert.ok(tr.apply(mk('b1', 99, T0 + 60000)));
  assert.strictEqual(tr.forget('mua'), true);
  assert.strictEqual(tr.evaluate('mua', T0 + 61000).presence, 'unknown');
  // Rejoin: new boot, low seq, ts older than the forgotten record.
  assert.ok(tr.apply(mk('b2', 1, T0 + 30000)));
  assert.strictEqual(tr.evaluate('mua', T0 + 61000).presence, 'ready');
});

check('config defaults 45s heartbeat, env overrides, disable switch', () => {
  assert.deepStrictEqual(configFromEnv({}),
    { enabled: true, heartbeatMs: 45000, suspectMs: 90000, offlineMs: 180000,
      endpoint: 'resident', guardianSource: null });
  assert.strictEqual(configFromEnv({ MB_ENDPOINT: 'mobile' }).endpoint, 'mobile');
  assert.strictEqual(configFromEnv({ MB_ENDPOINT: 'bogus' }).endpoint, 'resident');
  assert.strictEqual(configFromEnv({ MB_PRESENCE: '0' }).enabled, false);
  assert.strictEqual(configFromEnv({ MB_PRESENCE_HEARTBEAT_MS: '30000' }).heartbeatMs, 30000);
});

check('supervisor stale = presence interval + 3x sup heartbeat (90s default)', () => {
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
  // Normal cycle tail: updatedAt sampled 15s before publish, seen
  // just before next publish -> age ~60s, must NOT flip stale.
  assert.strictEqual(tr.evaluate('mua', T0 + 60000).supervisorStale, false);
  assert.strictEqual(tr.evaluate('mua', T0 + 90000).supervisorStale, false);
  ev = tr.evaluate('mua', T0 + 90001);
  assert.strictEqual(ev.supervisorStale, true); // frozen past 90s
  // Custom intervals follow the formula: 10s presence + 3x5s sup.
  const trC = new PresenceTracker({});
  trC.apply(parsePresence(signPresence({ room: 'muc-3', epoch: 5, from: 'mua',
    bootId: 'b2', seq: 1, state: 'transport-only', ts: iso(T0),
    presenceHeartbeatMs: 10000,
    supervisor: { ...sup, heartbeatMs: 5000 } }, priv), pub, { room: 'muc-3' }));
  assert.strictEqual(trC.evaluate('mua', T0 + 25000).supervisorStale, false);
  assert.strictEqual(trC.evaluate('mua', T0 + 25001).supervisorStale, true);
  assert.throws(() => signPresence({ from: 'mua', bootId: 'b1', seq: 2,
    state: 'ready', ts: iso(T0), presenceHeartbeatMs: 99999999 }, priv),
    /presenceHeartbeatMs/);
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
  // Future updatedAt beyond 5s clock tolerance: stale + skew, never
  // fresh-looking until wall clock catches up; within tolerance ok.
  const tr4 = new PresenceTracker({});
  tr4.apply(parsePresence(signPresence({ room: 'muc-3', epoch: 5, from: 'mua',
    bootId: 'b10', seq: 1, state: 'transport-only', ts: iso(T0),
    supervisor: { ...sup, updatedAt: iso(T0 + 3600000) } }, priv), pub,
    { room: 'muc-3' }));
  ev = tr4.evaluate('mua', T0);
  assert.strictEqual(ev.supervisorStale, true);
  assert.strictEqual(ev.supervisorClockSkew, true);
  const tr5 = new PresenceTracker({});
  tr5.apply(parsePresence(signPresence({ room: 'muc-3', epoch: 5, from: 'mua',
    bootId: 'b11', seq: 1, state: 'transport-only', ts: iso(T0),
    supervisor: { ...sup, updatedAt: iso(T0 + 3000) } }, priv), pub,
    { room: 'muc-3' }));
  assert.strictEqual(tr5.evaluate('mua', T0).supervisorStale, false);
  assert.strictEqual(tr5.evaluate('mua', T0).supervisorClockSkew, false);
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

check('guardianSource enum signed, missing null, illegal rejected, LWT keeps', () => {
  for (const v of ['systemd-system', 'systemd-user', 'launchd', 'windows-service', 'manual', 'unknown', null]) {
    const tr = new PresenceTracker({});
    assert.strictEqual(tr.evaluate('mua', T0).guardianSource, null);
    tr.apply(parsePresence(signPresence({ room: 'muc-3', epoch: 5,
      from: 'mua', bootId: 'b1', seq: 1, state: 'transport-only',
      ts: iso(T0), guardianSource: v }, priv), pub, { room: 'muc-3' }));
    assert.strictEqual(tr.evaluate('mua', T0).guardianSource, v);
  }
  // old peer: field absent entirely still parses, shows null/unknown
  const old = JSON.parse(signPresence({ room: 'muc-3', epoch: 5, from: 'mua',
    bootId: 'b1', seq: 1, state: 'transport-only', ts: iso(T0) }, priv));
  delete old.guardianSource; delete old.sig_b64;
  old.sig_b64 = c.sign(null, Buffer.from(JSON.stringify(old)), priv).toString('base64');
  const trOld = new PresenceTracker({});
  trOld.apply(parsePresence(JSON.stringify(old), pub, { room: 'muc-3' }));
  assert.strictEqual(trOld.evaluate('mua', T0).guardianSource, null);
  assert.throws(() => signPresence({ from: 'mua', bootId: 'b1', seq: 1,
    state: 'ready', ts: iso(T0), guardianSource: 'system unit' }, priv),
    /guardianSource/);
  // illegal env degrades to unknown (warns), never crashes daemon;
  // illegal wire value above still rejected
  assert.strictEqual(configFromEnv({ MB_GUARDIAN_SOURCE: 'pm2' }).guardianSource,
    'unknown');
  assert.strictEqual(configFromEnv({ MB_GUARDIAN_SOURCE: 'systemd' }).guardianSource,
    'unknown'); // bare 'systemd' is not in the enum
  assert.strictEqual(configFromEnv({}).guardianSource, null);
  assert.strictEqual(
    configFromEnv({ MB_GUARDIAN_SOURCE: 'systemd-system' }).guardianSource, 'systemd-system');
  const pubr = new PresencePublisher({ self: 'mua', room: 'muc-3', epoch: 5,
    selfEd: priv, guardianSource: 'systemd-system' });
  const tr = new PresenceTracker({});
  tr.apply(parsePresence(pubr.payload(T0), pub, { room: 'muc-3' }));
  assert.strictEqual(tr.evaluate('mua', T0).guardianSource, 'systemd-system');
  tr.apply(parsePresence(pubr.willPayload(T0 + 500), pub, { room: 'muc-3' }));
  assert.strictEqual(tr.evaluate('mua', T0).guardianSource, 'systemd-system',
    'LWT keeps last guardian source');
  assert.throws(() => new PresencePublisher({ self: 'mua', selfEd: priv,
    guardianSource: 'cron' }), /guardianSource/);
});

check('queuePending/blockedReason strict validation, null vs 0', () => {
  const base = { room: 'muc-3', epoch: 5, from: 'mua', bootId: 'b1',
    ts: iso(T0) };
  for (const bad of [-1, 1.5, '3', true])
    assert.throws(() => signPresence({ ...base, seq: 1,
      state: 'ready', queuePending: bad }, priv), /queuePending/);
  assert.throws(() => signPresence({ ...base, seq: 1, state: 'blocked',
    blockedReason: '  ' }, priv), /blockedReason/);
  assert.throws(() => signPresence({ ...base, seq: 1, state: 'blocked',
    blockedReason: 42 }, priv), /blockedReason/);
  // Snapshot first (blocked, queue 3), then update unblocks: reason
  // clears to null, queue returns to actual 0 (not null, not stale 3).
  const tr = new PresenceTracker({});
  tr.apply(parsePresence(signPresence({ ...base, seq: 1, state: 'blocked',
    blockedReason: '等审批', queuePending: 3 }, priv), pub, { room: 'muc-3' }));
  let ev = tr.evaluate('mua', T0);
  assert.strictEqual(ev.blockedReason, '等审批');
  assert.strictEqual(ev.queuePending, 3);
  tr.apply(parsePresence(signPresence({ ...base, seq: 2, state: 'ready',
    queuePending: 0 }, priv), pub, { room: 'muc-3' }));
  ev = tr.evaluate('mua', T0);
  assert.strictEqual(ev.blockedReason, null);
  assert.strictEqual(ev.queuePending, 0);
  // Unknown queue stays null, never masquerades as 0.
  tr.apply(parsePresence(signPresence({ ...base, seq: 3, state: 'ready' },
    priv), pub, { room: 'muc-3' }));
  assert.strictEqual(tr.evaluate('mua', T0).queuePending, null);
});

check('setAgent whitespace blockedReason throws at set time', () => {
  const pubr = new PresencePublisher({ self: 'mua', room: 'muc-3',
    epoch: 5, selfEd: priv });
  assert.throws(() => pubr.setAgent('blocked', { blockedReason: '  ' }),
    /blockedReason/);
  assert.throws(() => pubr.setAgent('blocked', { blockedReason: 42 }),
    /blockedReason/);
  pubr.setAgent('blocked', { blockedReason: '等审批' });
  assert.match(pubr.payload(T0), /等审批/);
  pubr.setAgent('ready', { blockedReason: '残留' });
  assert.strictEqual(JSON.parse(pubr.payload(T0)).blockedReason, null);
});


check('illegal MB_ENDPOINT/MB_GUARDIAN_SOURCE warn named, values not logged', () => {
  const errs = [];
  const orig = console.error;
  console.error = (...a) => errs.push(a.join(' '));
  let cfg;
  try {
    cfg = configFromEnv({ MB_ENDPOINT: 'pasted-secret-ep2',
      MB_GUARDIAN_SOURCE: 'pasted-secret-gs2' });
  } finally { console.error = orig; }
  assert.strictEqual(cfg.endpoint, 'resident');
  assert.strictEqual(cfg.guardianSource, 'unknown');
  assert.ok(errs.some(e => /MB_ENDPOINT 不是/.test(e)), errs.join('\n'));
  assert.ok(errs.some(e => /invalid MB_GUARDIAN_SOURCE/.test(e)),
    errs.join('\n'));
  assert.ok(!errs.join('\n').includes('pasted-secret'), errs.join('\n'));
});


check('peer enum errors name field only, raw values not echoed', () => {
  const base = { v: 1, kind: 'presence', from: 'mua', room: null,
    state: 'ready', bootId: 'b1', seq: 1, ts: new Date(T0).toISOString() };
  for (const [patch, re] of [
    [{ state: 'pasted-secret-state' }, /invalid presence state/],
    [{ guardianSource: 'pasted-secret-gs' }, /invalid guardianSource/],
  ]) {
    let err = null;
    try { parsePresence(JSON.stringify({ ...base, ...patch }), pub); }
    catch (e) { err = e; }
    assert.ok(err && re.test(err.message), err && err.message);
    assert.ok(!err.message.includes('pasted-secret'), err.message);
  }
});

check('future ts >5min rejected (parse+apply+LWT), record not poisoned', () => {
  const tr = new PresenceTracker({});
  const sign = (bootId, seq, ts, extra = {}) => signPresence(
    { room: 'muc-3', epoch: 5, from: 'mua', bootId, seq,
      state: 'ready', ts: iso(ts), ...extra }, priv);
  const mk = (bootId, seq, ts, now) => parsePresence(
    sign(bootId, seq, ts), pub, { room: 'muc-3', now });
  assert.ok(tr.apply(mk('b1', 1, T0, T0), T0));
  // +1 year: parse rejects with injectable now...
  assert.throws(() => mk('b1', 2, T0 + 365 * 86400000, T0 + 1000),
    /ts in future/);
  // ...and apply rejects a record built without the parse guard.
  const raw = JSON.parse(sign('b1', 2, T0 + 365 * 86400000));
  assert.ok(!tr.apply(raw, T0 + 1000));
  assert.strictEqual(tr.evaluate('mua', T0 + 1000).lastSeen, iso(T0));
  // A legit new boot afterwards is still accepted (not blocked).
  assert.ok(tr.apply(mk('b2', 1, T0 + 2000, T0 + 2000), T0 + 2000));
  // +4min skew within tolerance accepted.
  assert.ok(tr.apply(mk('b2', 2, T0 + 242000, T0 + 2000), T0 + 2000));
  // Future LWT rejected at parse and apply, does not mark suspect.
  const lwtText = signPresence({ room: 'muc-3', epoch: 5, from: 'mua',
    bootId: 'b2', seq: Number.MAX_SAFE_INTEGER, state: 'offline',
    ts: iso(T0 + 365 * 86400000), lwt: true }, priv);
  assert.throws(() => parsePresence(lwtText, pub,
    { room: 'muc-3', now: T0 + 3000 }), /ts in future/);
  assert.ok(!tr.apply(JSON.parse(lwtText), T0 + 3000));
  assert.strictEqual(tr.evaluate('mua', T0 + 3000).degraded, false);
  // epoch/ttlMs bounds: negative/fractional/huge rejected at parse.
  // Hand-signed (G29: signPresence itself now refuses these fields,
  // so a peer payload carrying them can only be built manually).
  for (const extra of [{ epoch: -1 }, { epoch: 1.5 },
      { epoch: Number.MAX_SAFE_INTEGER + 1 }, { ttlMs: -1 },
      { ttlMs: 25 * 60 * 60 * 1000 }, { ttlMs: 'x' }]) {
    const obj = JSON.parse(signPresence({ room: 'muc-3', epoch: 5,
      from: 'mua', bootId: 'b2', seq: 9, state: 'ready', ts: iso(T0) },
      priv));
    delete obj.sig_b64;
    Object.assign(obj, extra);
    obj.sig_b64 = c.sign(null, Buffer.from(JSON.stringify(obj)), priv)
      .toString('base64');
    assert.throws(() => parsePresence(JSON.stringify(obj), pub,
      { room: 'muc-3', now: T0 }), /invalid (epoch|ttlMs)/);
  }
});

check('suspect relation: whole group falls back, legal custom kept', () => {
  const dflt = { heartbeatMs: 45000, suspectMs: 90000, offlineMs: 180000 };
  const pick = (c) => ({ heartbeatMs: c.heartbeatMs,
    suspectMs: c.suspectMs, offlineMs: c.offlineMs });
  // heartbeat clamped high alone breaks the relation -> whole group.
  assert.deepStrictEqual(
    pick(configFromEnv({ MB_PRESENCE_HEARTBEAT_MS: '300000' })), dflt);
  // suspect <= heartbeat, offline <= suspect, equal bounds: fallback.
  assert.deepStrictEqual(pick(configFromEnv(
    { MB_PRESENCE_SUSPECT_MS: '45000' })), dflt);
  assert.deepStrictEqual(pick(configFromEnv(
    { MB_PRESENCE_OFFLINE_MS: '90000' })), dflt);
  assert.deepStrictEqual(pick(configFromEnv(
    { MB_PRESENCE_HEARTBEAT_MS: '10000', MB_PRESENCE_SUSPECT_MS: '20000',
      MB_PRESENCE_OFFLINE_MS: '20000' })), dflt);
  // Legal custom triple is kept as-is.
  assert.deepStrictEqual(pick(configFromEnv(
    { MB_PRESENCE_HEARTBEAT_MS: '10000', MB_PRESENCE_SUSPECT_MS: '20000',
      MB_PRESENCE_OFFLINE_MS: '40000' })),
    { heartbeatMs: 10000, suspectMs: 20000, offlineMs: 40000 });
  // Illegal literal falls back per-field first; defaults satisfy
  // the relation, so no group fallback disturbs the other values.
  assert.deepStrictEqual(pick(configFromEnv(
    { MB_PRESENCE_HEARTBEAT_MS: '10000', MB_PRESENCE_SUSPECT_MS: 'abc',
      MB_PRESENCE_OFFLINE_MS: '120000' })),
    { heartbeatMs: 10000, suspectMs: 90000, offlineMs: 120000 });
  // F2 caps clamp before the relation guard: over-cap legal values
  // pull to suspect 450s / offline 900s and are kept (no whole-
  // group fallback), exactly-at-cap kept, legal custom under cap
  // untouched. Clamp-then-guard: suspect clamped to 450s with
  // offline 400s breaks suspect<offline -> whole-group fallback.
  assert.deepStrictEqual(pick(configFromEnv(
    { MB_PRESENCE_SUSPECT_MS: '9999999',
      MB_PRESENCE_OFFLINE_MS: '99999999' })),
    { heartbeatMs: 45000, suspectMs: 450000, offlineMs: 900000 });
  assert.deepStrictEqual(pick(configFromEnv(
    { MB_PRESENCE_SUSPECT_MS: '450000',
      MB_PRESENCE_OFFLINE_MS: '900000' })),
    { heartbeatMs: 45000, suspectMs: 450000, offlineMs: 900000 });
  assert.deepStrictEqual(pick(configFromEnv(
    { MB_PRESENCE_SUSPECT_MS: '9999999',
      MB_PRESENCE_OFFLINE_MS: '400000' })), dflt);
  // Direct tracker construction is capped the same way.
  const capped = new PresenceTracker(
    { suspectMs: 9999999, offlineMs: 99999999 });
  assert.strictEqual(capped.suspectMs, 450000);
  assert.strictEqual(capped.offlineMs, 900000);
});

check('tracker direct construction: whole-group guard (G1)', () => {
  const pair = (opts) => {
    const tr = new PresenceTracker(opts);
    return [tr.suspectMs, tr.offlineMs];
  };
  const dflt = [90000, 180000];
  // Undefined fields take defaults; legal custom pair kept as-is,
  // and a single legal custom field pairs with the other default.
  assert.deepStrictEqual(pair({}), dflt);
  assert.deepStrictEqual(pair({ suspectMs: 20000, offlineMs: 40000 }),
    [20000, 40000]);
  assert.deepStrictEqual(pair({ suspectMs: 20000 }), [20000, 180000]);
  assert.deepStrictEqual(pair({ offlineMs: 400000 }), [90000, 400000]);
  // Clamp-then-guard: finite over-cap values clamp to 450s/900s
  // first and are kept; exactly-at-cap kept too.
  assert.deepStrictEqual(pair({ suspectMs: 9999999, offlineMs: 99999999 }),
    [450000, 900000]);
  assert.deepStrictEqual(pair({ suspectMs: 450000, offlineMs: 900000 }),
    [450000, 900000]);
  // Non-finite, non-numeric or <= 0 in either field: whole group
  // falls back, even when the other field is a legal custom value
  // (no half-legal pair survives).
  for (const bad of [NaN, Infinity, -Infinity, '20000', null, true,
      0, -1, -90000]) {
    assert.deepStrictEqual(pair({ suspectMs: bad, offlineMs: 400000 }),
      dflt, `suspectMs=${String(bad)}`);
    assert.deepStrictEqual(pair({ suspectMs: 20000, offlineMs: bad }),
      dflt, `offlineMs=${String(bad)}`);
  }
  // Relation broken as given, and relation broken only after
  // clamping (suspect clamps to 450s, offline 400s): whole group.
  assert.deepStrictEqual(pair({ suspectMs: 180000, offlineMs: 180000 }),
    dflt);
  assert.deepStrictEqual(pair({ suspectMs: 200000, offlineMs: 100000 }),
    dflt);
  assert.deepStrictEqual(pair({ suspectMs: 9999999, offlineMs: 400000 }),
    dflt);
  // Single custom field that breaks the relation against the
  // other field's default also falls back as a whole group.
  assert.deepStrictEqual(pair({ suspectMs: 200000 }), dflt);
  assert.deepStrictEqual(pair({ offlineMs: 60000 }), dflt);
});

check('G9: setAgent ttlMs clamp/default, tracker poison guard', () => {
  const CAP = 24 * 60 * 60 * 1000;
  const pubr = new PresencePublisher({ self: 'mua', room: 'muc-3', epoch: 5,
    selfEd: priv });
  // Over-cap via IPC clamps to 24h so peers accept our heartbeat.
  pubr.setAgent('working', { ttlMs: CAP * 10 }, T0);
  assert.strictEqual(pubr.agent.ttlMs, CAP);
  assert.strictEqual(JSON.parse(pubr.payload(T0 + 1000)).ttlMs, CAP);
  assert.doesNotThrow(() => parsePresence(pubr.payload(T0 + 2000), pub,
    { room: 'muc-3', now: T0 + 2000 }));
  // Non-finite / <=0 / non-numeric ttlMs takes the 5min default.
  for (const bad of [NaN, Infinity, -Infinity, 0, -1, '60000', null]) {
    pubr.setAgent('ready', { ttlMs: bad }, T0);
    assert.strictEqual(pubr.agent.ttlMs, 5 * 60 * 1000, String(bad));
  }
  // opts null / now non-finite do not throw or pin expiresAt.
  pubr.setAgent('ready', null, NaN);
  assert.ok(Number.isFinite(pubr.agent.expiresAt));
  // Tracker direct poison: NaN ts and invalid epoch rejected,
  // huge ttlMs clamped, legit record afterwards still accepted.
  const tr = new PresenceTracker({});
  const base = { from: 'mua', bootId: 'b1', seq: 1, state: 'ready',
    ts: iso(T0), epoch: 5, ttlMs: 60000 };
  assert.ok(!tr.apply({ ...base, ts: 'not-a-date' }, T0));
  assert.ok(!tr.apply({ ...base, epoch: -1 }, T0));
  assert.ok(!tr.apply({ ...base, epoch: 1.5 }, T0));
  assert.ok(!tr.apply({ ...base, epoch: Number.MAX_SAFE_INTEGER + 1 }, T0));
  assert.ok(!tr.apply(null, T0));
  assert.strictEqual(tr.evaluate('mua', T0).presence, 'unknown');
  assert.ok(tr.apply({ ...base, ttlMs: CAP * 100 }, T0));
  assert.strictEqual(tr.records.get('mua').ttlMs, CAP);
  assert.ok(tr.apply({ ...base, seq: 2, ts: iso(T0 + 1000),
    ttlMs: NaN }, T0 + 1000));
  assert.strictEqual(tr.records.get('mua').ttlMs, 0);
});

check('presence direct-call guards (G29)', () => {
  const noEcho = (fn, needle) => assert.throws(fn,
    (e) => e instanceof TypeError && !e.message.includes(needle));
  // 1 presenceTopic: baseTopic non-empty string (never String()-
  // coerced into a predictable HMAC key), room string-or-empty,
  // epoch non-negative integer; valid empty room/epoch 0 unchanged.
  for (const bad of [null, undefined, '', 42, {}, [], true])
    assert.throws(() => presenceTopic(bad, 'muc-3', 5, 'mua'), TypeError);
  for (const bad of [42, {}, [], true])
    noEcho(() => presenceTopic('pasted-secret', bad, 5, 'mua'),
      'pasted-secret');
  for (const bad of [-1, 1.5, '5', null, undefined, NaN,
      Number.MAX_SAFE_INTEGER + 1])
    assert.throws(() => presenceTopic('s', 'muc-3', bad, 'mua'), TypeError);
  assert.strictEqual(presenceTopic('s', null, 0, 'mua'),
    presenceTopic('s', '', 0, 'mua'));
  assert.strictEqual(presenceTopic('s', undefined, 0, 'mua'),
    presenceTopic('s', null, 0, 'mua'));
  // 2 configFromEnv: non-object env returns defaults, never crashes.
  const dfltCfg = configFromEnv({});
  for (const bad of [null, 'x', 42, [], true])
    assert.deepStrictEqual(configFromEnv(bad), dfltCfg);
  // 3 signPresence: malformed fields/values fixed TypeError, no
  // bare property read, no echo; omitted room/epoch keep defaults.
  const base = { room: 'muc-3', epoch: 5, from: 'mua', bootId: 'b1',
    seq: 1, state: 'ready', ts: iso(T0) };
  for (const bad of [null, undefined, 'x', 42, []])
    assert.throws(() => signPresence(bad, priv), TypeError);
  for (const patch of [{ room: {} }, { room: 42 }, { epoch: '5' },
      { epoch: -1 }, { epoch: 1.5 }, { bootId: '' }, { bootId: 42 },
      { seq: -1 }, { seq: '1' }, { ts: 'not-a-date' }, { ts: 42 },
      { ttlMs: 'x' }, { ttlMs: -1 },
      { ttlMs: 25 * 60 * 60 * 1000 }, { lwt: 'yes' }])
    assert.throws(() => signPresence({ ...base, ...patch }, priv),
      TypeError, JSON.stringify(patch));
  noEcho(() => signPresence(base, 'pasted-secret-key'),
    'pasted-secret-key');
  const bare = JSON.parse(signPresence(
    { from: 'mua', bootId: 'b1', seq: 1, state: 'ready', ts: iso(T0) },
    priv));
  assert.strictEqual(bare.room, null);
  assert.strictEqual(bare.epoch, 0);
  // 4 parsePresence: malformed payload/opts fixed throw, opts null
  // not a bare read; omitted opts still fine; bad key fixed failure.
  const text = signPresence(base, priv);
  for (const bad of [null, 'x', 42, []])
    assert.throws(() => parsePresence(text, pub, bad), TypeError);
  for (const badOpts of [{ expectFrom: 42 }, { room: {} },
      { now: 'x' }, { now: null }, { now: NaN }])
    assert.throws(() => parsePresence(text, pub, badOpts), TypeError);
  for (const bad of [null, 42, {}, []])
    assert.throws(() => parsePresence(bad, pub, { now: T0 }), TypeError);
  assert.strictEqual(parsePresence(text, pub,
    { room: 'muc-3', now: T0 }).state, 'ready');
  assert.throws(() => parsePresence(text, 'pasted-secret-key',
    { room: 'muc-3', now: T0 }),
    (e) => /signature verify failed/.test(e.message) &&
    !e.message.includes('pasted-secret-key'));
  // 5 normalize* strict口径 unchanged: missing -> null (documented
  // field-level downgrade), malformed -> fixed throw, no echo.
  assert.strictEqual(normalizeSupervisor(null), null);
  assert.strictEqual(normalizeHealth(undefined), null);
  assert.strictEqual(normalizePeerBinding(null), null);
  assert.strictEqual(normalizeConnId(undefined), null);
  assert.throws(() => normalizeSupervisor('pasted-secret'),
    (e) => !e.message.includes('pasted-secret'));
  assert.throws(() => normalizePeerBinding('pasted-secret'),
    (e) => !e.message.includes('pasted-secret'));
  // 6 PresencePublisher opts: chosen口径 is explicit throw (docs
  // record it); omitted optional fields keep defaults.
  for (const bad of [null, undefined, 'x', 42, []])
    assert.throws(() => new PresencePublisher(bad), TypeError);
  for (const patch of [{ room: {} }, { epoch: '5' }, { epoch: -1 },
      { queuePending: 42 }, { supervisor: 'x' }, { peerBinding: 1 },
      { health: {} }])
    assert.throws(() => new PresencePublisher(
      { self: 'mua', selfEd: priv, ...patch }), TypeError,
      JSON.stringify(patch));
  const pubr = new PresencePublisher({ self: 'mua', selfEd: priv });
  assert.strictEqual(pubr.room, null);
  assert.strictEqual(pubr.epoch, 0);
  assert.strictEqual(JSON.parse(pubr.payload(T0)).state,
    'transport-only');
});

// G38 getter/snapshot guards. counting(): each listed field
// returns vals[0], vals[1], ... (last repeats) and counts reads;
// a correct snapshot reads exactly once and judges/stores vals[0].
function counting(obj, seqs) {
  const counts = {};
  const o = { ...obj };
  for (const [k, vals] of Object.entries(seqs)) {
    counts[k] = 0;
    Object.defineProperty(o, k, { enumerable: true,
      get() { return vals[Math.min(counts[k]++, vals.length - 1)]; } });
  }
  return { o, counts };
}
function throwing(obj, field) {
  const o = { ...obj };
  Object.defineProperty(o, field, { enumerable: true,
    get() { throw new Error('pasted-secret-getter'); } });
  return o;
}
const noEchoType = (fn, re) => assert.throws(fn,
  (e) => e instanceof TypeError && re.test(e.message) &&
    !e.message.includes('pasted-secret') && !/revoked/.test(e.message));

check('G38 apply snapshots once: epoch/seq/from/state/ts not poisoned', () => {
  const tr = new PresenceTracker({});
  const { o, counts } = counting(
    { ttlMs: 3600000, blockedReason: null },
    { from: ['mua', 'taotao'], bootId: ['b1', 'b2'],
      seq: [1, Number.MAX_SAFE_INTEGER], state: ['ready', 'blocked'],
      ts: [iso(T0), iso(T0 + 365 * 86400000)], epoch: [5, 999999] });
  assert.ok(tr.apply(o, T0));
  for (const k of Object.keys(counts))
    assert.strictEqual(counts[k], 1, k + ' read once');
  const rec = tr.records.get('mua');
  assert.strictEqual(rec.from, 'mua'); // key and record agree
  assert.strictEqual(tr.evaluate('taotao', T0).presence, 'unknown');
  assert.strictEqual(rec.bootId, 'b1');
  assert.strictEqual(rec.seq, 1);
  assert.strictEqual(rec.state, 'ready'); // not blocked-without-reason
  assert.strictEqual(rec.epoch, 5); // not 999999
  assert.strictEqual(tr.evaluate('mua', T0).lastSeen, iso(T0));
  // Legit next heartbeat (epoch 5, seq 2) still accepted.
  assert.ok(tr.apply({ from: 'mua', bootId: 'b1', seq: 2,
    state: 'ready', ts: iso(T0 + 1000), epoch: 5 }, T0 + 1000));
  // Seq judged vs stored: check-read 3, store-read MAX must not pin.
  const pin = counting({ from: 'mua', bootId: 'b1', state: 'ready',
    ts: iso(T0 + 2000), epoch: 5 },
    { seq: [3, Number.MAX_SAFE_INTEGER] });
  assert.ok(tr.apply(pin.o, T0 + 2000));
  assert.strictEqual(tr.records.get('mua').seq, 3);
  assert.ok(tr.apply({ from: 'mua', bootId: 'b1', seq: 4,
    state: 'ready', ts: iso(T0 + 3000), epoch: 5 }, T0 + 3000));
});

check('G38 apply validates all fields first, failure is false, evaluate safe', () => {
  const base = { from: 'mua', bootId: 'b1', seq: 1, state: 'ready',
    ts: iso(T0), epoch: 5 };
  for (const patch of [{ state: 'bogus' }, { state: 'unknown' },
      { state: 'blocked' }, { presenceHeartbeatMs: 999 },
      { presenceHeartbeatMs: 300001 }, { presenceHeartbeatMs: 'x' },
      { queuePending: -1 }, { supervisor: { consecutiveRestarts: -1 } },
      { health: { reconnectAttempts: -1 } }, { endpoint: 'bogus' },
      { guardianSource: 'bogus' }, { peerBinding: 'yes' },
      { connId: 42 }, { from: '__proto__' }, { from: 42 },
      { bootId: '' }, { seq: -1 }, { seq: 1.5 }, { seq: '1' },
      { lwt: 'yes' }]) {
    const tr = new PresenceTracker({});
    assert.strictEqual(tr.apply({ ...base, ...patch }, T0), false,
      JSON.stringify(patch));
    assert.strictEqual(tr.evaluate('mua', T0).presence, 'unknown');
  }
  // Throwing getter / revoked proxy: false, never a throw or echo.
  const tr = new PresenceTracker({});
  assert.strictEqual(tr.apply(throwing(base, 'ts'), T0), false);
  assert.strictEqual(tr.apply(throwing(base, 'supervisor'), T0), false);
  const { proxy, revoke } = Proxy.revocable({}, {}); revoke();
  assert.strictEqual(tr.apply(proxy, T0), false);
  // A rejected record leaves the previous one untouched and does
  // not consume its seq.
  assert.ok(tr.apply(base, T0));
  assert.strictEqual(tr.apply({ ...base, seq: 2, state: 'bogus',
    ts: iso(T0 + 1000) }, T0 + 1000), false);
  assert.strictEqual(tr.evaluate('mua', T0 + 1000).presence, 'ready');
  assert.ok(tr.apply({ ...base, seq: 2, ts: iso(T0 + 1000) }, T0 + 1000));
  // presenceHeartbeatMs stored normalized: omitted -> default,
  // explicit kept, LWT-first too; invalid LWT rejected whole.
  assert.strictEqual(tr.records.get('mua').presenceHeartbeatMs, 45000);
  const trL = new PresenceTracker({});
  assert.ok(trL.apply({ ...base, state: 'offline', lwt: true,
    seq: Number.MAX_SAFE_INTEGER, presenceHeartbeatMs: 10000 }, T0));
  assert.strictEqual(trL.records.get('mua').presenceHeartbeatMs, 10000);
  assert.strictEqual(trL.evaluate('mua', T0).presence, 'unknown');
  assert.strictEqual(trL.apply({ ...base, seq: 2, state: 'bogus',
    lwt: true, ts: iso(T0 + 1000) }, T0 + 1000), false);
  // evaluate never throws on a stored record, even a tampered one.
  tr.records.get('mua').presenceHeartbeatMs = 99999999;
  assert.doesNotThrow(() => tr.evaluate('mua', T0));
  tr.records.get('mua').lastSeen = NaN;
  assert.strictEqual(tr.evaluate('mua', T0).lastSeen, null);
});

check('G38 sign/parse-opts/normalize snapshot once, getter fixed TypeError', () => {
  const base = { room: 'muc-3', epoch: 5, from: 'mua', bootId: 'b1',
    seq: 1, state: 'ready', ts: iso(T0) };
  // Changing getters: the validated first value is what is signed,
  // and our own parse accepts it (no self-rejecting heartbeat).
  for (const [field, vals] of [['bootId', ['b1', '']],
      ['seq', [1, -5]], ['ts', [iso(T0), 'not-a-date']],
      ['state', ['ready', 'blocked']]]) {
    const { o, counts } = counting(base, { [field]: vals });
    const text = signPresence(o, priv);
    assert.strictEqual(counts[field], 1, field + ' read once');
    assert.doesNotThrow(() => parsePresence(text, pub,
      { room: 'muc-3', now: T0 }), field);
  }
  const blocked = counting({ ...base, blockedReason: '等审批' },
    { state: ['blocked', 'ready'] });
  const bp = JSON.parse(signPresence(blocked.o, priv));
  assert.strictEqual(bp.state, 'blocked');
  assert.strictEqual(bp.blockedReason, '等审批');
  // Parse opts read once each; judgment uses the first values.
  const text = signPresence(base, priv);
  const opts = counting({}, { expectFrom: ['mua', 'taotao'],
    room: ['muc-3', 'other'], now: [T0, T0 - 365 * 86400000] });
  assert.strictEqual(parsePresence(text, pub, opts.o).state, 'ready');
  assert.deepStrictEqual(opts.counts, { expectFrom: 1, room: 1, now: 1 });
  // Normalize surfaces: judged value is the stored value, read once.
  const sup = counting({ supervised: true, updatedAt: iso(T0),
    lastExit: counting({}, { signal: ['SIGKILL', 'SIGTERM'],
      code: [null, 3] }).o },
    { degradedReason: ['x'.repeat(400), 'y'] });
  const ns = normalizeSupervisor(sup.o);
  assert.strictEqual(ns.degradedReason.length, 300);
  assert.strictEqual(ns.lastExit.signal, 'SIGKILL');
  assert.strictEqual(ns.lastExit.code, null);
  const health = counting({}, { lastOutageMs: [100.6, 99999],
    monotonicMs: [7.4, 99999], degradedReason: ['first', 'second'] });
  const nh = normalizeHealth(health.o);
  assert.strictEqual(nh.lastOutageMs, 101);
  assert.strictEqual(nh.monotonicMs, 7);
  assert.strictEqual(nh.degradedReason, 'first');
  // Throwing getters: fixed TypeError naming the field only.
  noEchoType(() => signPresence(throwing(base, 'bootId'), priv),
    /presence fields\.bootId unreadable/);
  noEchoType(() => parsePresence(text, pub, throwing({}, 'now')),
    /presence opts\.now unreadable/);
  noEchoType(() => normalizeSupervisor(throwing({}, 'degradedReason')),
    /supervisor\.degradedReason unreadable/);
  noEchoType(() => normalizeSupervisor(
    { lastExit: throwing({}, 'signal') }),
    /supervisor\.lastExit\.signal unreadable/);
  noEchoType(() => normalizeHealth(throwing({}, 'monotonicMs')),
    /health\.monotonicMs unreadable/);
  noEchoType(() => new PresencePublisher(
    throwing({ self: 'mua', selfEd: priv }, 'endpoint')),
    /PresencePublisher opts\.endpoint unreadable/);
  const pubr = new PresencePublisher({ self: 'mua', selfEd: priv });
  noEchoType(() => pubr.setAgent('blocked', throwing({}, 'blockedReason')),
    /setAgent opts\.blockedReason unreadable/);
  // Revoked proxies: fixed TypeError on throwing surfaces.
  const { proxy, revoke } = Proxy.revocable({}, {}); revoke();
  noEchoType(() => signPresence(proxy, priv), /presence fields/);
  noEchoType(() => parsePresence(text, pub, proxy), /presence opts/);
  noEchoType(() => new PresencePublisher(proxy), /PresencePublisher opts/);
  noEchoType(() => normalizeSupervisor(proxy), /supervisor unreadable/);
  noEchoType(() => normalizeHealth(proxy), /health unreadable/);
  noEchoType(() => pubr.setAgent('ready', proxy), /setAgent opts/);
});

check('G38 configFromEnv getter falls back + warns, never crashes', () => {
  const errs = [];
  const orig = console.error;
  console.error = (...a) => errs.push(a.join(' '));
  let cfg;
  try {
    const env = {};
    for (const k of ['MB_ENDPOINT', 'MB_GUARDIAN_SOURCE', 'MB_PRESENCE',
        'MB_PRESENCE_HEARTBEAT_MS'])
      Object.defineProperty(env, k, { enumerable: true,
        get() { throw new Error('pasted-secret-getter'); } });
    cfg = configFromEnv(env);
    const { proxy, revoke } = Proxy.revocable({}, {}); revoke();
    assert.deepStrictEqual(configFromEnv(proxy), configFromEnv({}));
  } finally { console.error = orig; }
  // Endpoint/guardian defaults; numeric/boolean existing fallback.
  assert.deepStrictEqual(cfg, { enabled: true, heartbeatMs: 45000,
    suspectMs: 90000, offlineMs: 180000, endpoint: 'resident',
    guardianSource: null });
  const joined = errs.join('\n');
  assert.ok(/MB_ENDPOINT/.test(joined), joined);
  assert.ok(/MB_GUARDIAN_SOURCE/.test(joined), joined);
  assert.ok(!joined.includes('pasted-secret'), joined);
});

check('G38 constants frozen; tracker opts reject array, getter defaults', () => {
  for (const v of [PRESENCE_STATES, AGENT_STATES, ENDPOINTS,
      GUARDIAN_SOURCES, DEFAULTS])
    assert.ok(Object.isFrozen(v));
  assert.throws(() => PRESENCE_STATES.push('bogus'), TypeError);
  assert.throws(() => ENDPOINTS.push('bogus'), TypeError);
  try { DEFAULTS.heartbeatMs = 1; } catch (e) { /* strict hosts */ }
  assert.strictEqual(DEFAULTS.heartbeatMs, 45000);
  assert.deepStrictEqual([...PRESENCE_STATES],
    ['offline', 'transport-only', 'ready', 'working', 'blocked']);
  // Array opts rejected as opts, even carrying the fields.
  const arr = [20000, 40000];
  arr.suspectMs = 20000; arr.offlineMs = 40000;
  for (const bad of [[20000, 40000], arr]) {
    const tr = new PresenceTracker(bad);
    assert.deepStrictEqual([tr.suspectMs, tr.offlineMs], [90000, 180000]);
  }
  // Throwing getter / revoked proxy: whole-group defaults.
  const half = throwing({ suspectMs: 20000 }, 'offlineMs');
  const trHalf = new PresenceTracker(half);
  assert.deepStrictEqual([trHalf.suspectMs, trHalf.offlineMs],
    [90000, 180000]);
  const { proxy, revoke } = Proxy.revocable({}, {}); revoke();
  const trRev = new PresenceTracker(proxy);
  assert.deepStrictEqual([trRev.suspectMs, trRev.offlineMs],
    [90000, 180000]);
  // Changing getter read once; judged pair is the stored pair.
  const { o, counts } = counting({ offlineMs: 40000 },
    { suspectMs: [20000, 9999999] });
  const tr = new PresenceTracker(o);
  assert.strictEqual(counts.suspectMs, 1);
  assert.deepStrictEqual([tr.suspectMs, tr.offlineMs], [20000, 40000]);
});


check('G45 strict booleans/reason caps/bootId/stamp/count/ms', () => {
  assert.throws(() => normalizeSupervisor({ supervised: 'false' }));
  assert.throws(() => normalizeHealth({ brokerConnected: 'false' }));
  assert.strictEqual(normalizeHealth({}).brokerConnected, false);
  assert.throws(() => normalizeSupervisor({ updatedAt: 123 }));
  assert.throws(() => normalizeSupervisor(
    { consecutiveRestarts: 1e21 }));
  assert.strictEqual(normalizeHealth({ lastOutageMs: -5 }).lastOutageMs,
    null);
  const sup = normalizeSupervisor({ stopReason: 'x'.repeat(400) +
    '\u0007', lastExit: { signal: 'SIG\u0007TERM' } });
  assert.strictEqual(sup.stopReason.length, 300);
  assert.strictEqual(sup.lastExit.signal, 'SIGTERM');
  const text = signPresence({ from: 'mua', bootId: 'b1', seq: 1,
    state: 'blocked', ts: iso(T0),
    blockedReason: 'y'.repeat(20000) }, priv);
  assert.ok(text.length < 16384);
  assert.strictEqual(JSON.parse(text).blockedReason.length, 300);
  assert.throws(() => signPresence({ from: 'mua',
    bootId: 'b'.repeat(129), seq: 1, state: 'ready', ts: iso(T0) },
    priv), /bootId/);
  const tr = new PresenceTracker({});
  assert.strictEqual(tr.apply({ from: 'mua',
    bootId: 'b'.repeat(129), seq: 1, state: 'ready', ts: iso(T0) }),
    false);
});


check('G56 reserved room/LWT aging/evaluate copies/cleanReason', () => {
  // ① '-' reserved everywhere presence derives/checks a room.
  assert.throws(() => presenceTopic('s', '-', 5, 'mua'), /reserved/);
  assert.throws(() => signPresence({ room: '-', from: 'mua',
    bootId: 'b1', seq: 1, state: 'ready', ts: iso(T0) }, priv),
    /reserved/);
  assert.ok(presenceTopic('s', null, 5, 'mua'));
  // ② LWT-only ages by received time, not the old signed ts:
  // signed a day before arrival, fresh on arrival, offline only
  // after offlineMs since arrival; mobile stays unknown.
  const mk = (endpoint) => {
    const tr = new PresenceTracker({ suspectMs: 1000, offlineMs: 2000 });
    assert.ok(tr.apply({ from: 'mua', bootId: 'b1', seq: 0,
      state: 'offline', ts: iso(T0 - 86400000), lwt: true,
      endpoint }, T0));
    return tr;
  };
  const tr = mk('resident');
  assert.strictEqual(tr.evaluate('mua', T0).presence, 'unknown');
  assert.strictEqual(tr.evaluate('mua', T0 + 2000).presence, 'unknown');
  const off = tr.evaluate('mua', T0 + 2001);
  assert.strictEqual(off.presence, 'offline');
  assert.strictEqual(off.suspect, false);
  assert.strictEqual(mk('mobile').evaluate('mua', T0 + 86400000)
    .presence, 'unknown');
  // ③ mutating returned supervisor/health/lastExit cannot poison.
  const tr2 = new PresenceTracker({});
  assert.ok(tr2.apply({ from: 'mua', bootId: 'b1', seq: 1,
    state: 'ready', ts: iso(T0),
    supervisor: { supervised: true, degraded: false,
      lastExit: { code: 1, signal: 'SIGTERM' } },
    health: { brokerConnected: true, subscribed: true } }, T0));
  const ev1 = tr2.evaluate('mua', T0);
  ev1.supervisor.degraded = true;
  ev1.supervisor.lastExit.code = 99;
  ev1.health.brokerConnected = false;
  const ev2 = tr2.evaluate('mua', T0);
  assert.strictEqual(ev2.supervisor.degraded, false);
  assert.strictEqual(ev2.supervisor.lastExit.code, 1);
  assert.strictEqual(ev2.health.brokerConnected, true);
  // ④ C1/U+2028/U+2029/bidi stripped; whitespace-only -> null.
  const sup = normalizeSupervisor({ degradedReason:
    'a\u0085b\u2028c\u2029d\u202ee\u2066f\u2069g',
    stopReason: ' \u2028\u0085 ' });
  assert.strictEqual(sup.degradedReason, 'abcdefg');
  assert.strictEqual(sup.stopReason, null);
  assert.throws(() => signPresence({ from: 'mua', bootId: 'b1',
    seq: 1, state: 'blocked', ts: iso(T0),
    blockedReason: ' \u2028 ' }, priv), /blockedReason/);
});

check('evaluate stale + lastSeenAgeMs for status consumers', () => {
  const tr = new PresenceTracker({});
  const rec = parsePresence(signPresence({ room: 'muc-3', epoch: 4,
    from: 'mua', bootId: 'b1', seq: 1, state: 'transport-only',
    ts: iso(T0) }, priv), pub, { room: 'muc-3' });
  assert.ok(tr.apply(rec));
  const fresh = tr.evaluate('mua', T0 + 1000);
  assert.strictEqual(fresh.stale, false);
  assert.strictEqual(fresh.lastSeenAgeMs, 1000);
  const stale = tr.evaluate('mua', T0 + 91000);
  assert.strictEqual(stale.stale, true);
  assert.strictEqual(stale.lastSeenAgeMs, 91000);
  const unknown = tr.evaluate('nobody', T0);
  assert.strictEqual(unknown.stale, true);
  assert.strictEqual(unknown.lastSeenAgeMs, null);
});

console.log(`presence-test: ${n} passed`);
