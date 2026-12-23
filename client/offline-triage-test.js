'use strict';
const assert = require('node:assert');
const { classifyOffline } = require('./offline-triage');
let n = 0;
function check(name, fn) { fn(); n++; console.log('ok - ' + name); }
const base = { id: 'xiaorunrun', epoch: 9, queuePending: null };

check('retained-lwt: lwt-received degradedReason', () => {
  const r = classifyOffline({ ...base, presence: 'unknown', stale: true,
    degradedReason: 'lwt-received', lastSeen: '2026-12-23T06:08:16Z',
    lastSeenAgeMs: 20 * 60000, supervisorStale: false, supervisor: null,
    guardianSource: null });
  assert.strictEqual(r.category, 'retained-lwt');
  assert.ok(r.evidence.some(e => e.includes('lwt-received')));
  assert.ok(r.next.length > 0);
});

check('heartbeat-stopped: offline+stale+frozen lastSeen, no systemd guardian', () => {
  const r = classifyOffline({ ...base, presence: 'offline', stale: true,
    degradedReason: null, lastSeen: '2026-12-23T06:08:16Z',
    lastSeenAgeMs: 40 * 60000, supervisorStale: true, supervisor: null,
    guardianSource: 'manual' });
  assert.strictEqual(r.category, 'heartbeat-stopped');
  assert.ok(r.evidence.some(e => e.includes('约 40 分钟')));
});

check('host-replacement-candidate: heartbeat+supervisor stale, systemd guardian', () => {
  const r = classifyOffline({ ...base, presence: 'offline', stale: true,
    degradedReason: null, lastSeen: '2026-12-23T06:08:16Z',
    lastSeenAgeMs: 40 * 60000, supervisorStale: true, supervisor: null,
    guardianSource: 'systemd-system' });
  assert.strictEqual(r.category, 'host-replacement-candidate');
  assert.match(r.next, /不定版/);
});

check('insufficient-evidence: missing fields never guessed', () => {
  assert.strictEqual(classifyOffline(null).category, 'insufficient-evidence');
  assert.strictEqual(classifyOffline({}).category, 'insufficient-evidence');
  assert.strictEqual(classifyOffline({ ...base, presence: 'offline',
    stale: true, lastSeen: null }).category, 'insufficient-evidence');
});

check('intentional stop and online are not misjudged as offline', () => {
  assert.strictEqual(classifyOffline({ ...base, presence: 'offline',
    stale: true, lastSeen: '2026-12-23T06:08:16Z',
    supervisor: { intentionalStop: true } }).category, 'intentional-stop');
  assert.strictEqual(classifyOffline({ ...base, presence: 'ready',
    stale: false, lastSeen: '2026-12-23T06:08:16Z',
    lastSeenAgeMs: 5000 }).category, 'online');
});

check('retained-lwt LWT-only: lastSeen unknown, lwtReceivedAt evidence', () => {
  const r = classifyOffline({ ...base, presence: 'unknown', stale: true,
    degradedReason: 'lwt-received', lastSeen: null, lastSeenAgeMs: null,
    lwtReceivedAt: '2026-12-23T21:28:00Z',
    supervisorStale: false, supervisor: null, guardianSource: 'manual' });
  assert.strictEqual(r.category, 'retained-lwt');
  assert.ok(r.evidence.some(e => e.includes('lastSeen未知')), r.evidence.join(','));
  assert.ok(r.evidence.some(e => e.includes('lwtReceivedAt=')), r.evidence.join(','));
  assert.ok(!r.evidence.some(e => /约 \d+ 分钟/.test(e)), r.evidence.join(','));
});

console.log(`offline-triage-test: ${n} passed`);
