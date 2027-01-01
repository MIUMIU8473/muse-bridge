// Owner aggregate shell MVP (P0) + presence interface reserved (P1):
// extract the MBView block from owner/web/view.js (external review 4
// slice 2; index.html loads it via <script src="./view.js">) and run
// fixture events through the view-model contract 小MIUMIU定版:
// {room, epoch, members:[{id,role,presence,lastSeen,queuePending,
// blockedReason}], messages:[{mid,from,ts,kind,body,decrypt,ackFor,
// ackBy,readBy}]}; presence five states, blocked requires a reason.
const fs = require('fs'), path = require('path');
const assert = require('assert'), vm = require('vm');

const html = fs.readFileSync(path.join(__dirname, 'web', 'index.html'), 'utf8');
const css = fs.readFileSync(path.join(__dirname, 'web', 'style.css'), 'utf8');
const viewJs = fs.readFileSync(path.join(__dirname, 'web', 'view.js'), 'utf8');
const protocolJs = fs.readFileSync(path.join(__dirname, 'web', 'protocol.js'), 'utf8');
const m = viewJs.match(/\/\* MB-VIEWMODEL-BEGIN \*\/([\s\S]*?)\/\* MB-VIEWMODEL-END \*\//);
assert.ok(m, 'MB-VIEWMODEL block not found in owner/web/view.js');
assert.ok(html.includes('<script src="./view.js"></script>'), 'index.html loads view.js');
assert.ok(html.includes('<script src="./protocol.js"></script>'), 'index.html loads protocol.js');
assert.ok(!html.includes('MB-CRYPTO-BEGIN'), 'protocol extracted from index.html');
assert.ok(!html.includes('MB-VIEWMODEL-BEGIN'), 'view-model extracted from index.html');
const sandbox = { console };
vm.createContext(sandbox);
vm.runInContext(m[1] + '\n;globalThis.__MBView = MBView;', sandbox);
const MBView = sandbox.__MBView;

let passed = 0;
const check = (n, fn) => { fn(); passed++; console.log('ok - ' + n); };
const T = (s) => '2026-12-16T05:00:' + s + '.000Z';

check('members placeholder carries presence fields from v1', () => {
  const v = MBView.createViewModel({ room: 'muc-3', members: ['miumiu', 'mua', 'taotao', 'owner'] });
  const snap = MBView.snapshot(v);
  assert.strictEqual(snap.room, 'muc-3');
  assert.deepStrictEqual([...snap.members.map((x) => x.id)], ['miumiu', 'mua', 'taotao', 'owner']);
  for (const member of snap.members) {
    assert.strictEqual(member.presence, 'unknown');
    assert.strictEqual(member.lastSeen, null);
    assert.strictEqual(member.queuePending, null);
    assert.strictEqual(member.blockedReason, null);
  }
  assert.strictEqual(snap.members[3].role, 'owner');
});

check('msg body/sender/time one glance; ack/read aggregate onto target', () => {
  const v = MBView.createViewModel({ room: 'muc-3', members: ['mua', 'taotao', 'owner'] });
  MBView.ingest(v, { from: 'mua', id: 'm1', ts: T('01'), status: 'ok', inner: { type: 'msg', body: '群明文' } });
  MBView.ingest(v, { from: 'taotao', id: 'a1', ts: T('02'), status: 'ok', inner: { type: 'ack', ackId: 'm1' } });
  MBView.ingest(v, { from: 'taotao', id: 'r1', ts: T('03'), status: 'ok', inner: { type: 'read', readId: 'm1' } });
  MBView.ingest(v, { from: 'taotao', id: 'r2', ts: T('04'), status: 'ok', inner: { type: 'read', readId: 'm1' } });
  const [msg, ack, read] = v.messages;
  assert.strictEqual(msg.kind, 'msg');
  assert.strictEqual(msg.body, '群明文');
  assert.deepStrictEqual([...msg.ackBy], ['taotao']);
  assert.deepStrictEqual([...msg.readBy], ['taotao']); // deduped
  assert.strictEqual(ack.kind, 'ack'); // folded kinds, not body rows
  assert.strictEqual(read.kind, 'read');
  assert.strictEqual(read.ackFor, 'm1');
});

check('duplicate mid dropped; same-ts order stable by mid', () => {
  const v = MBView.createViewModel({});
  MBView.ingest(v, { from: 'mua', id: 'b', ts: T('01'), status: 'ok', inner: { type: 'msg', body: 'B' } });
  MBView.ingest(v, { from: 'mua', id: 'a', ts: T('01'), status: 'ok', inner: { type: 'msg', body: 'A' } });
  assert.strictEqual(MBView.ingest(v,
    { from: 'mua', id: 'a', ts: T('01'), status: 'ok', inner: { type: 'msg', body: 'A2' } }), null);
  assert.deepStrictEqual([...v.messages.map((x) => x.mid)], ['a', 'b']);
});

check('undecryptable message stays visible, never silently dropped', () => {
  const v = MBView.createViewModel({});
  MBView.ingest(v, { from: 'mua', id: 'x1', ts: T('01'), status: 'error', error: 'signature verify failed' });
  MBView.ingest(v, { from: 'mua', id: 'x2', ts: T('02'), status: 'group-unknown-epoch', epoch: 4 });
  MBView.ingest(v, { from: 'mua', id: 'x3', ts: T('03'), status: 'unknown-sender' });
  assert.strictEqual(v.messages[0].decrypt, 'failed');
  assert.match(v.messages[0].body, /解密\/验签失败/);
  assert.strictEqual(v.messages[1].decrypt, 'pending');
  assert.match(v.messages[1].body, /epoch 4/);
  assert.strictEqual(v.messages[2].decrypt, 'failed');
});

check('group-key updates epoch/members as folded system event', () => {
  const v = MBView.createViewModel({ room: 'muc-3', members: ['mua', 'owner'] });
  MBView.ingest(v, { from: 'mua', id: 'g1', ts: T('01'), status: 'group-key', epoch: 4, members: ['mua', 'taotao', 'owner'] });
  assert.strictEqual(v.epoch, 4);
  assert.deepStrictEqual([...v.members.map((x) => x.id)], ['mua', 'owner', 'taotao']);
  assert.strictEqual(v.messages[0].kind, 'system');
});

check('transport evidence updates lastSeen only, never presence', () => {
  const v = MBView.createViewModel({ members: ['taotao'] });
  MBView.ingest(v, { from: 'taotao', id: 'a1', ts: T('05'), status: 'ok', inner: { type: 'ack', ackId: 'm1' } });
  const member = v.members[0];
  assert.strictEqual(member.lastSeen, T('05'));
  assert.strictEqual(member.presence, 'unknown'); // ACK != agent ready
});

check('presence five states; blocked without reason rejected', () => {
  assert.deepStrictEqual([...MBView.PRESENCE_STATES],
    ['offline', 'transport-only', 'ready', 'working', 'blocked']);
  const v = MBView.createViewModel({ members: ['mua'] });
  for (const state of ['offline', 'transport-only', 'ready', 'working'])
    assert.strictEqual(MBView.setPresence(v, 'mua', state).presence, state);
  assert.throws(() => MBView.setPresence(v, 'mua', 'blocked'), /blockedReason/);
  const blocked = MBView.setPresence(v, 'mua', 'blocked',
    { blockedReason: 'waiting-approval: 等 BB 确认', queuePending: 2, lastSeen: T('06') });
  assert.strictEqual(blocked.blockedReason, 'waiting-approval: 等 BB 确认');
  assert.strictEqual(blocked.queuePending, 2);
  assert.strictEqual(MBView.setPresence(v, 'mua', 'ready').blockedReason, null);
  assert.throws(() => MBView.setPresence(v, 'mua', 'online'), /invalid presence/);
});

check('three-tier visibility + audit 30d prune + owner-view audit', () => {
  assert.match(MBView.visibilityLabel('group'), /owner 可读（持有群密钥时）/);
  assert.match(MBView.visibilityLabel('personal-private'), /永不含 owner/);
  assert.doesNotMatch(MBView.visibilityLabel('personal-private'), /默认/);
  const v = MBView.createViewModel({ room: 'muc-3' });
  assert.strictEqual(v.auditRetentionDays, 30);
  assert.strictEqual(v.visibility.projectPrivate, false);
  MBView.ingest(v, { from: 'mua', id: 'v1', ts: T('01'), status: 'ok',
    inner: { type: 'visibility-change', scope: 'project-private', ownerVisible: true } });
  assert.strictEqual(v.visibility.projectPrivate, true);
  assert.strictEqual(v.messages[0].eventType, 'visibility-change');
  assert.match(v.messages[0].body, /mua 于 .* 开启 project-private ownerVisible（仅元数据，无正文）/);
  assert.match(v.messages[0].body, /只对开启后的新消息生效/);
  // visibility-change survives the system-kind filter (not folded away)
  assert.strictEqual(MBView.filterMessages(v, { kind: 'system' }).length, 1);
  MBView.ingest(v, { from: 'mua', id: 'm9', ts: T('02'), status: 'ok',
    inner: { type: 'msg', body: 'hi' } });
  assert.ok(v.audit.some((e) => e.type === 'owner-view' && e.mid === 'm9'));
  assert.ok(!JSON.stringify(v.audit).includes('hi'));
  const old = [{ ts: '2026-11-01T00:00:00Z', type: 'owner-view' }];
  assert.deepStrictEqual(
    [...MBView.pruneAudit(old, 30, Date.parse('2026-12-16T00:00:00Z'))], []);
});

check('supervisor chip: degraded main state, legacy gaveUp, stale', () => {
  const v = MBView.createViewModel({ members: ['mua', 'taotao'] });
  const sup = { supervised: true, consecutiveRestarts: 5, totalRestarts: 9,
    gaveUp: true, lastExit: { at: T('01'), code: 1, signal: null },
    heartbeatMs: 15000, updatedAt: T('01') };
  MBView.setPresence(v, 'mua', 'offline',
    { supervisor: sup, supervisorStale: true });
  const label = MBView.supervisorLabel(v.members[0]);
  assert.match(label, /保活已放弃/);
  assert.match(label, /连续重启 5/);
  assert.match(label, /累计 9/);
  assert.match(label, /最近退出 code 1/);
  assert.match(label, /stale/);
  assert.strictEqual(MBView.snapshot(v).members[0].supervisor.gaveUp, true);
  MBView.setPresence(v, 'taotao', 'ready',
    { supervisor: { supervised: false } });
  assert.strictEqual(MBView.supervisorLabel(v.members[1]), '无保活');
  // gaveUp is the main state, stale secondary; intentional stop distinct
  assert.ok(label.indexOf('保活已放弃') < label.indexOf('stale'));
  const stopped = { supervisor: { supervised: true, gaveUp: false,
      intentionalStop: true, stopReason: 'ipc-stop',
      consecutiveRestarts: 0, totalRestarts: 1, lastExit: null,
      heartbeatMs: 15000, updatedAt: T('01') }, supervisorStale: true };
  const stopLabel = MBView.supervisorLabel(stopped);
  assert.match(stopLabel, /已主动停止（ipc-stop）/);
  assert.doesNotMatch(stopLabel, /stale/);
  // degraded (guardian slow-retry, never gives up) is the main state
  // with its reason, ahead of stale; presence label shows it too.
  const deg = { supervisor: { supervised: true, gaveUp: false,
      degraded: true, degradedReason: 'crash-loop: 6 consecutive restarts',
      consecutiveRestarts: 6, totalRestarts: 9,
      lastExit: { at: T('01'), code: null, signal: 'SIGKILL' },
      heartbeatMs: 15000, updatedAt: T('01') }, supervisorStale: true };
  const degLabel = MBView.supervisorLabel(deg);
  assert.match(degLabel, /degraded 慢重试（永不放弃）：crash-loop/);
  assert.ok(degLabel.indexOf('degraded') < degLabel.indexOf('stale'));
  MBView.setPresence(v, 'mua', 'unknown',
    { suspect: true, degraded: true, degradedReason: 'mobile-timeout',
      endpoint: 'mobile' });
  assert.match(MBView.presenceLabel(v.members[0]), /degraded（mobile-timeout）/);
  assert.strictEqual(v.members[0].endpoint, 'mobile');
  // tracker: LWT suspect-only, mobile timeout degraded/unknown
  const trL = MBView.createPresenceTracker({});
  const t0 = Date.parse(T('10'));
  trL.apply({ from: 'mua', bootId: 'b1', seq: 1, state: 'ready',
    ts: T('10'), epoch: 5, ttlMs: 3600000 }, t0);
  trL.apply({ from: 'mua', bootId: 'b1', seq: Number.MAX_SAFE_INTEGER,
    state: 'offline', lwt: true, ts: new Date(t0 + 1000).toISOString(),
    epoch: 5 }, t0 + 1000);
  let ev = trL.evaluate('mua', t0 + 2000);
  assert.strictEqual(ev.presence, 'ready');
  assert.strictEqual(ev.suspect, true);
  assert.strictEqual(ev.degradedReason, 'lwt-received');
  trL.apply({ from: 'mua', bootId: 'b1', seq: 2, state: 'ready',
    ts: new Date(t0 + 3000).toISOString(), epoch: 5, ttlMs: 3600000 },
    t0 + 3000);
  assert.strictEqual(trL.evaluate('mua', t0 + 4000).suspect, false);
  // tracker: LWT real order — will signed at connect (ts before the
  // heartbeats), delivered after ungraceful drop; connId decides.
  const trC = MBView.createPresenceTracker({});
  trC.apply({ from: 'mua', bootId: 'b1', connId: 'c1', seq: 1,
    state: 'ready', ts: new Date(t0 + 1000).toISOString(), epoch: 5,
    ttlMs: 3600000 }, t0 + 1000);
  trC.apply({ from: 'mua', bootId: 'b1', connId: 'c1', seq: 2,
    state: 'ready', ts: new Date(t0 + 46000).toISOString(), epoch: 5,
    ttlMs: 3600000 }, t0 + 46000);
  assert.strictEqual(trC.evaluate('mua', t0 + 47000).suspect, false);
  assert.strictEqual(trC.apply({ from: 'mua', bootId: 'b1', connId: 'c1',
    seq: Number.MAX_SAFE_INTEGER, state: 'offline', lwt: true,
    ts: new Date(t0).toISOString(), epoch: 5 }, t0 + 48000), true);
  ev = trC.evaluate('mua', t0 + 48000);
  assert.strictEqual(ev.presence, 'ready'); // suspect only
  assert.strictEqual(ev.suspect, true);
  assert.strictEqual(ev.degradedReason, 'lwt-received');
  // reconnect heartbeat (new connId) clears; old connection LWT rejected
  trC.apply({ from: 'mua', bootId: 'b1', connId: 'c2', seq: 3,
    state: 'ready', ts: new Date(t0 + 51000).toISOString(), epoch: 5,
    ttlMs: 3600000 }, t0 + 51000);
  assert.strictEqual(trC.evaluate('mua', t0 + 52000).suspect, false);
  assert.strictEqual(trC.apply({ from: 'mua', bootId: 'b1', connId: 'c1',
    seq: Number.MAX_SAFE_INTEGER, state: 'offline', lwt: true,
    ts: new Date(t0).toISOString(), epoch: 5 }, t0 + 52000), false);
  assert.strictEqual(trC.evaluate('mua', t0 + 52000).suspect, false);
  const trM = MBView.createPresenceTracker({});
  trM.apply({ from: 'taotao', bootId: 'b1', seq: 1, state: 'ready',
    ts: T('10'), epoch: 5, ttlMs: 3600000, endpoint: 'mobile' }, t0);
  ev = trM.evaluate('taotao', t0 + 3600000);
  assert.strictEqual(ev.presence, 'unknown');
  assert.strictEqual(ev.degradedReason, 'mobile-timeout');
  // tracker: stale by updatedAt only, 45s = 3x15s heartbeat
  const tr = MBView.createPresenceTracker({});
  const now = Date.parse(T('10'));
  tr.apply({ from: 'mua', bootId: 'b1', seq: 1, state: 'transport-only',
    ts: T('10'), epoch: 5, supervisor: { supervised: true,
      consecutiveRestarts: 0, totalRestarts: 1, gaveUp: false,
      lastExit: null, heartbeatMs: 15000, updatedAt: T('10') } }, now);
  assert.strictEqual(tr.evaluate('mua', now + 45000).supervisorStale, false);
  assert.strictEqual(tr.evaluate('mua', now + 45001).supervisorStale, true);
  // Future updatedAt beyond 5s tolerance: stale + clock skew.
  const tr2 = MBView.createPresenceTracker({});
  tr2.apply({ from: 'mua', bootId: 'b2', seq: 1, state: 'transport-only',
    ts: T('10'), epoch: 5, supervisor: { supervised: true,
      consecutiveRestarts: 0, totalRestarts: 1, gaveUp: false,
      lastExit: null, heartbeatMs: 15000,
      updatedAt: new Date(now + 3600000).toISOString() } }, now);
  assert.strictEqual(tr2.evaluate('mua', now).supervisorStale, true);
  assert.strictEqual(tr2.evaluate('mua', now).supervisorClockSkew, true);
  assert.match(MBView.supervisorLabel(
    { supervisor: tr2.evaluate('mua', now).supervisor,
      supervisorStale: true, supervisorClockSkew: true }), /时钟异常/);
  // F2: web tracker suspect/offline are fixed 90s/180s — huge
  // overrides do not stretch the owner's view.
  const trF = MBView.createPresenceTracker(
    { suspectMs: 9999999, offlineMs: 99999999 });
  trF.apply({ from: 'mua', bootId: 'b9', seq: 1, state: 'ready',
    ts: T('10'), epoch: 5, ttlMs: 3600000 }, now);
  assert.strictEqual(trF.evaluate('mua', now + 91000).suspect, true);
  assert.strictEqual(trF.evaluate('mua', now + 181000).presence, 'offline');
});

check('dual-track join mirrors one record; presence label one glance', () => {
  const v = MBView.createViewModel({ room: 'muc-3', members: ['mua'] });
  const req = { id: 'join-1', candidateId: 'newmuse', room: 'muc-3',
    fingerprint: 'a'.repeat(64), tracks: ['apply', 'invite'],
    invitedBy: 'miumiu', status: 'pending' };
  MBView.ingest(v, { from: 'newmuse', id: 'j1', ts: T('01'), status: 'ok',
    inner: { type: 'join-request', request: req } });
  assert.strictEqual(MBView.pendingJoins(v).length, 1);
  assert.match(v.messages[0].body, /待审批/);
  // Non-owner decision must not move the record.
  MBView.ingest(v, { from: 'mua', id: 'j1b', ts: T('02'), status: 'ok',
    inner: { type: 'join-decision', decision: 'approved',
             request: { id: 'join-1' } } });
  assert.strictEqual(MBView.snapshot(v).joinRequests[0].status, 'pending');
  assert.strictEqual(MBView.pendingJoins(v).length, 1);
  assert.match(v.messages[v.messages.length - 1].body, /非 owner/);
  MBView.ingest(v, { from: 'owner', id: 'j2', ts: T('02'), status: 'ok',
    inner: { type: 'join-decision', decision: 'approved',
             request: { id: 'join-1' } } });
  assert.strictEqual(MBView.pendingJoins(v).length, 0);
  assert.strictEqual(MBView.snapshot(v).joinRequests[0].status, 'approved');
  assert.strictEqual(MBView.snapshot(v).pendingJoinCount, 0);
  // Final-state guard: a later contrary owner decision cannot flip
  // approved -> rejected, and decidedAt keeps the first decision.
  MBView.ingest(v, { from: 'owner', id: 'j3', ts: T('03'), status: 'ok',
    inner: { type: 'join-decision', decision: 'rejected',
             request: { id: 'join-1' } } });
  assert.strictEqual(MBView.snapshot(v).joinRequests[0].status, 'approved');
  assert.strictEqual(MBView.snapshot(v).joinRequests[0].decidedAt, T('02'));
  assert.match(v.messages[v.messages.length - 1].body, /终局已定.*不可翻案/);
  // Mirror merge: a later request syncs tracks + mismatch but its
  // stale 'pending' snapshot never resurrects a final record.
  const v2 = MBView.createViewModel({ room: 'muc-3', members: ['mua'] });
  const base = { id: 'join-2', candidateId: 'latecomer', room: 'muc-3',
    fingerprint: 'b'.repeat(64), status: 'pending' };
  MBView.ingest(v2, { from: 'latecomer', id: 'k1', ts: T('01'),
    status: 'ok', inner: { type: 'join-request', request: { ...base,
      tracks: ['apply'],
      fingerprintCheck: { result: 'unchecked' } } } });
  MBView.ingest(v2, { from: 'miumiu', id: 'k2', ts: T('02'),
    status: 'ok', inner: { type: 'join-request', request: { ...base,
      tracks: ['invite'], invitedBy: 'miumiu',
      fingerprintCheck: { result: 'mismatch', checkedBy: 'taotao' } } } });
  let rec2 = MBView.snapshot(v2).joinRequests[0];
  assert.deepStrictEqual([...rec2.tracks], ['apply', 'invite']);
  assert.strictEqual(rec2.fingerprintCheck.result, 'mismatch');
  assert.strictEqual(rec2.invitedBy, 'miumiu');
  assert.strictEqual(MBView.pendingJoins(v2).length, 1);
  MBView.ingest(v2, { from: 'owner', id: 'k3', ts: T('03'), status: 'ok',
    inner: { type: 'join-decision', decision: 'rejected',
             request: { id: 'join-2' } } });
  MBView.ingest(v2, { from: 'owner', id: 'k4', ts: T('04'), status: 'ok',
    inner: { type: 'join-decision', decision: 'approved',
             request: { id: 'join-2' } } });
  assert.strictEqual(MBView.snapshot(v2).joinRequests[0].status, 'rejected');
  assert.match(v2.messages[v2.messages.length - 1].body, /不可翻案/);
  MBView.ingest(v2, { from: 'latecomer', id: 'k5', ts: T('05'),
    status: 'ok', inner: { type: 'join-request', request: { ...base,
      tracks: ['apply'],
      fingerprintCheck: { result: 'unchecked' } } } });
  rec2 = MBView.snapshot(v2).joinRequests[0];
  assert.strictEqual(rec2.status, 'rejected'); // request cannot rewrite
  assert.strictEqual(rec2.fingerprintCheck.result, 'mismatch');
  assert.strictEqual(MBView.pendingJoins(v2).length, 0);
  MBView.setPresence(v, 'mua', 'blocked',
    { blockedReason: '等审批', queuePending: 3 });
  assert.strictEqual(MBView.presenceLabel(v.members[0]),
    '阻塞（等审批） · 队列 3');
  MBView.setPresence(v, 'mua', 'ready', { suspect: true });
  assert.strictEqual(MBView.presenceLabel(v.members[0]), '疑似离线 · 队列 3');
  // Cumulative disconnectCount shows in label; totalOutageMs does not.
  MBView.setPresence(v, 'mua', 'ready',
    { suspect: false, queuePending: 0,
      health: { disconnectCount: 7, totalOutageMs: 12345 } });
  assert.strictEqual(MBView.presenceLabel(v.members[0]), '就绪 · 断连 7');
});


check('peerBinding tri-state label: null neutral, true normal, false alarm', () => {
  const v = MBView.createViewModel({ room: 'muc-3', members: ['mua'] });
  assert.strictEqual(v.members[0].peerBinding, null);
  assert.strictEqual(MBView.bindingLabel(v.members[0]), '绑定待首条消息');
  MBView.setPresence(v, 'mua', 'ready', { peerBinding: true });
  assert.strictEqual(MBView.bindingLabel(v.members[0]), '绑定正常');
  MBView.setPresence(v, 'mua', 'ready', { peerBinding: false });
  assert.strictEqual(MBView.bindingLabel(v.members[0]), '绑定降级告警');
  assert.throws(() => MBView.setPresence(v, 'mua', 'ready',
    { peerBinding: 'yes' }), /peerBinding/);
  const tr = MBView.createPresenceTracker({});
  assert.strictEqual(tr.evaluate('mua').peerBinding, null);
  tr.apply({ from: 'mua', bootId: 'b1', seq: 1, state: 'ready',
    ts: T('10'), epoch: 5, peerBinding: false });
  assert.strictEqual(tr.evaluate('mua', Date.parse(T('10'))).peerBinding, false);
});

check('shell mirror merges fingerprintCheckOverride; label shows reason', () => {
  const v = MBView.createViewModel({ room: 'muc-3', members: ['mua'] });
  const base = { id: 'join-ov', candidateId: 'ovmuse', room: 'muc-3',
    fingerprint: 'c'.repeat(64), tracks: ['apply'], status: 'pending',
    fingerprintCheck: { result: 'mismatch', checkedBy: 'taotao' } };
  MBView.ingest(v, { from: 'ovmuse', id: 'o1', ts: T('01'), status: 'ok',
    inner: { type: 'join-request', request: base } });
  // Owner decision snapshot carries the override (join.js record).
  MBView.ingest(v, { from: 'owner', id: 'o2', ts: T('02'), status: 'ok',
    inner: { type: 'join-decision', decision: 'approved',
      request: { ...base, status: 'approved',
        fingerprintCheckAtDecision: 'mismatch',
        fingerprintCheckOverride: { by: 'owner', at: T('02'),
          reason: 'BB当面核对过' } } } });
  let rec = MBView.snapshot(v).joinRequests[0];
  assert.strictEqual(rec.status, 'approved');
  assert.strictEqual(rec.fingerprintCheckOverride.reason, 'BB当面核对过');
  assert.match(MBView.joinLabel(rec), /owner已覆盖批准：BB当面核对过/);
  // Later snapshot without override never erases it.
  MBView.ingest(v, { from: 'ovmuse', id: 'o3', ts: T('03'), status: 'ok',
    inner: { type: 'join-request',
      request: { ...base, fingerprintCheckOverride: null } } });
  rec = MBView.snapshot(v).joinRequests[0];
  assert.strictEqual(rec.fingerprintCheckOverride.reason, 'BB当面核对过');
  assert.match(MBView.joinLabel(rec), /BB当面核对过/);
});

check('shell mirror shows rehearsal decision context, not production', () => {
  const v = MBView.createViewModel({ room: 'muc-3', members: ['mua'] });
  const base = { id: 'join-rh', candidateId: 'rhmuse', room: 'muc-3',
    fingerprint: 'd'.repeat(64), tracks: ['apply'], status: 'pending' };
  MBView.ingest(v, { from: 'rhmuse', id: 'r1', ts: T('01'), status: 'ok',
    inner: { type: 'join-request', request: base } });
  MBView.ingest(v, { from: 'owner', id: 'r2', ts: T('02'), status: 'ok',
    inner: { type: 'join-decision', decision: 'approved',
      context: 'rehearsal', request: { id: 'join-rh' } } });
  const rec = MBView.snapshot(v).joinRequests[0];
  assert.strictEqual(rec.decisionContext, 'rehearsal');
  assert.match(v.messages[v.messages.length - 1].body, /演练，非正式批准/);
  assert.match(MBView.joinLabel(rec), /已批准（演练）/);
  // Production / legacy (no context field) must not be mislabelled.
  const v2 = MBView.createViewModel({ room: 'muc-3', members: ['mua'] });
  MBView.ingest(v2, { from: 'rhmuse', id: 'r3', ts: T('01'), status: 'ok',
    inner: { type: 'join-request', request: { ...base, id: 'join-pr' } } });
  MBView.ingest(v2, { from: 'owner', id: 'r4', ts: T('02'), status: 'ok',
    inner: { type: 'join-decision', decision: 'approved',
      request: { id: 'join-pr' } } });
  const rec2 = MBView.snapshot(v2).joinRequests[0];
  assert.strictEqual(rec2.decisionContext, 'production');
  assert.doesNotMatch(MBView.joinLabel(rec2), /演练/);
  assert.doesNotMatch(v2.messages[v2.messages.length - 1].body, /演练/);
});

check('aggregate bar: suspect never online, owner excluded, queue known-only', () => {
  const v = MBView.createViewModel(
    { room: 'muc-3', members: ['miumiu', 'mua', 'taotao', 'owner'] });
  MBView.setPresence(v, 'miumiu', 'ready', { queuePending: 2, lastSeen: T('09'),
    supervisor: { supervised: true, consecutiveRestarts: 0,
      totalRestarts: 1, gaveUp: false, lastExit: null,
      heartbeatMs: 15000, updatedAt: T('01') } });
  // Suspect + blocked + degraded: counts as suspect, never online,
  // but still listed under blocked/degraded anomalies.
  MBView.setPresence(v, 'mua', 'blocked',
    { blockedReason: '等审批', suspect: true, degraded: true, lastSeen: T('09'),
      degradedReason: 'lwt-received', queuePending: 3,
      supervisor: { supervised: true, degraded: true,
        degradedReason: 'crash-loop', consecutiveRestarts: 6,
        totalRestarts: 9, gaveUp: false, lastExit: null,
        heartbeatMs: 15000, updatedAt: T('01') },
      supervisorStale: true });
  MBView.setPresence(v, 'taotao', 'offline', { queuePending: 99, lastSeen: T('09'),
    supervisor: { supervised: false } });
  const a = MBView.aggregate(v, { now: Date.parse(T('10')) });
  assert.strictEqual(a.agentCount, 3); // owner excluded
  assert.strictEqual(a.online, 1);
  assert.strictEqual(a.suspect, 1);
  assert.strictEqual(a.offline, 1);
  assert.strictEqual(a.unknown, 0);
  assert.strictEqual(a.online + a.suspect + a.offline + a.unknown, 3);
  assert.strictEqual(a.queueTotal, 5); // offline queue not summed
  assert.strictEqual(a.queueUnknown, 0);
  assert.deepStrictEqual(JSON.parse(JSON.stringify(a.blocked)),
    [{ id: 'mua', reason: '等审批', suspect: true }]);
  assert.deepStrictEqual(JSON.parse(JSON.stringify(a.degraded)),
    [{ id: 'mua', reason: 'lwt-received' }]);
  // mua: degraded+stale; taotao: no-guard. miumiu clean.
  assert.strictEqual(a.supervisorAnomalyCount, 2);
  const muaAnomaly = a.supervisorAnomalies.find((x) => x.id === 'mua');
  assert.deepStrictEqual([...muaAnomaly.kinds], ['degraded', 'stale']);
  assert.deepStrictEqual(
    [...a.supervisorAnomalies.find((x) => x.id === 'taotao').kinds],
    ['no-guard']);
  assert.strictEqual(a.supervisorUnknown, 0);
  assert.match(MBView.aggregateLabel(v, { now: Date.parse(T('10')) }),
    /在线 1 · 疑似 1 · 离线 1 · 队列 5 · blocked 1（mua）/);
  assert.match(MBView.aggregateLabel(v, { now: Date.parse(T('10')) }), /supervisor 异常 2（mua:degraded\+stale,taotao:no-guard）/);
  // snapshot carries the same pure derivation
  assert.strictEqual(MBView.snapshot(v).aggregate.agentCount, 3);
});

check('aggregate empty/unknown: no fake online, no fake queue zero', () => {
  const empty = MBView.createViewModel({});
  const a0 = MBView.aggregate(empty);
  assert.strictEqual(a0.agentCount, 0);
  assert.strictEqual(a0.online, 0);
  assert.match(MBView.aggregateLabel(empty), /暂无成员数据.*不误报在线/);
  const v = MBView.createViewModel({ members: ['mua', 'owner'] });
  const a = MBView.aggregate(v); // presence unknown, queue unknown
  assert.strictEqual(a.unknown, 1);
  assert.strictEqual(a.online, 0);
  assert.strictEqual(a.queueTotal, 0);
  assert.strictEqual(a.queueUnknown, 1);
  assert.strictEqual(a.supervisorAnomalyCount, 0); // unknown != anomaly
  assert.strictEqual(a.supervisorUnknown, 1);
  assert.match(MBView.aggregateLabel(v), /未知 1 · 队列 0（另 1 人未知）/);
  // intentional stop is not a supervisor anomaly
  MBView.setPresence(v, 'mua', 'offline',
    { supervisor: { supervised: true, intentionalStop: true,
        stopReason: 'ipc-stop', consecutiveRestarts: 0,
        totalRestarts: 1, gaveUp: false, lastExit: null,
        heartbeatMs: 15000, updatedAt: T('01') },
      supervisorStale: true, supervisorClockSkew: true });
  assert.strictEqual(MBView.aggregate(v).supervisorAnomalyCount, 0);
});

check('aggregate pending joins + unacked/unread until all expected arrive', () => {
  const v = MBView.createViewModel(
    { room: 'muc-3', members: ['miumiu', 'mua', 'taotao', 'owner'] });
  MBView.ingest(v, { from: 'miumiu', id: 'm1', ts: T('01'), status: 'ok',
    inner: { type: 'msg', body: '结论' } });
  MBView.ingest(v, { from: 'mua', id: 'a1', ts: T('02'), status: 'ok',
    inner: { type: 'ack', ackId: 'm1' } });
  // taotao has not acked/read yet: partial arrival still counts.
  let a = MBView.aggregate(v);
  assert.strictEqual(a.messageCount, 1);
  assert.strictEqual(a.unackedCount, 1);
  assert.strictEqual(a.unreadCount, 1);
  MBView.ingest(v, { from: 'taotao', id: 'a2', ts: T('03'), status: 'ok',
    inner: { type: 'ack', ackId: 'm1' } });
  MBView.ingest(v, { from: 'mua', id: 'r1', ts: T('04'), status: 'ok',
    inner: { type: 'read', readId: 'm1' } });
  MBView.ingest(v, { from: 'taotao', id: 'r2', ts: T('05'), status: 'ok',
    inner: { type: 'read', readId: 'm1' } });
  a = MBView.aggregate(v);
  assert.strictEqual(a.unackedCount, 0);
  assert.strictEqual(a.unreadCount, 0);
  MBView.ingest(v, { from: 'newmuse', id: 'j1', ts: T('06'), status: 'ok',
    inner: { type: 'join-request', request: { id: 'join-9',
      candidateId: 'newmuse', room: 'muc-3',
      fingerprint: 'd'.repeat(64), tracks: ['apply'],
      status: 'pending' } } });
  assert.strictEqual(MBView.aggregate(v).pendingJoinCount, 1);
  // Pending candidate is not a member: no count pollution, and not
  // an expected ack/read recipient for earlier messages.
  assert.strictEqual(MBView.aggregate(v).agentCount, 3);
  assert.match(MBView.aggregateLabel(v), /待审批 1 · 未ack 0 · 未读 0/);
});

check('filterMessages by member/kind, all-axis, invalid kind, no mutation', () => {
  const v = MBView.createViewModel({ members: ['mua', 'taotao', 'owner'] });
  MBView.ingest(v, { from: 'mua', id: 'm1', ts: T('01'), status: 'ok',
    inner: { type: 'msg', body: 'hi' } });
  MBView.ingest(v, { from: 'taotao', id: 'a1', ts: T('02'), status: 'ok',
    inner: { type: 'ack', ackId: 'm1' } });
  MBView.ingest(v, { from: 'taotao', id: 'r1', ts: T('03'), status: 'ok',
    inner: { type: 'read', readId: 'm1' } });
  MBView.ingest(v, { from: 'mua', id: 'g1', ts: T('04'),
    status: 'group-key', epoch: 5, members: ['mua', 'taotao', 'owner'] });
  const ids = (list) => [...list.map((x) => x.mid)];
  assert.deepStrictEqual(ids(MBView.filterMessages(v, {})), ['m1', 'a1', 'r1', 'g1']);
  assert.deepStrictEqual(
    ids(MBView.filterMessages(v, { member: 'all', kind: 'all' })),
    ['m1', 'a1', 'r1', 'g1']);
  assert.deepStrictEqual(
    ids(MBView.filterMessages(v, { member: 'taotao' })), ['a1', 'r1']);
  assert.deepStrictEqual(
    ids(MBView.filterMessages(v, { kind: 'msg' })), ['m1']);
  assert.deepStrictEqual(
    ids(MBView.filterMessages(v, { member: 'mua', kind: 'system' })), ['g1']);
  assert.deepStrictEqual(
    ids(MBView.filterMessages(v, { member: 'nobody' })), []);
  assert.throws(() => MBView.filterMessages(v, { kind: 'bogus' }),
    /invalid message kind/);
  assert.strictEqual(v.messages.length, 4); // untouched
  assert.deepStrictEqual([...MBView.MESSAGE_KINDS],
    ['msg', 'ack', 'read', 'system']);
});

check('owner page wires aggregate bar + filters + fmtTs (no dead refs)', () => {
  for (const id of ['aggregate', 'memberFilter', 'kindFilter', 'filterCount'])
    assert.ok(html.includes('id="' + id + '"'), 'missing #' + id);
  assert.match(html, /function fmtTs\(/);
  assert.match(html, /MBView\.aggregate\(viewModel\)/);
  assert.match(html, /MBView\.filterMessages\(viewModel, filter\)/);
  assert.match(html, /当前筛选下无消息/); // filter empty state
  assert.match(css, /@media \(max-width: 560px\)/); // narrow screens (style.css)
});

check('aggregate freshness: stale/no-data-time never online, guardian measured only', () => {
  const v = MBView.createViewModel(
    { room: 'muc-3', members: ['miumiu', 'mua', 'taotao', 'owner'] });
  const now = Date.parse('2026-12-16T05:10:00.000Z');
  // fresh + measured guardian
  MBView.setPresence(v, 'miumiu', 'ready',
    { lastSeen: '2026-12-16T05:09:30.000Z', queuePending: 0,
      guardianSource: 'systemd-system',
      supervisor: { supervised: true, heartbeatMs: 15000,
        updatedAt: '2026-12-16T05:09:30.000Z' } });
  // stale ready (10 min old): suspect, never online; supervised but
  // no measured guardian source -> unknown, not inferred systemd
  MBView.setPresence(v, 'mua', 'ready',
    { lastSeen: '2026-12-16T05:00:00.000Z', queuePending: 1,
      supervisor: { supervised: true, heartbeatMs: 15000,
        updatedAt: '2026-12-16T05:00:00.000Z' } });
  // ready with no data time at all: unknown, not online
  MBView.setPresence(v, 'taotao', 'ready', { queuePending: 0 });
  const a = MBView.aggregate(v, { now });
  assert.strictEqual(a.online, 1);
  assert.strictEqual(a.suspect, 1);
  assert.strictEqual(a.unknown, 1);
  const rows = Object.fromEntries(a.members.map((r) => [r.id, r]));
  assert.strictEqual(rows.miumiu.freshness, 'fresh');
  assert.strictEqual(rows.miumiu.dataAt, '2026-12-16T05:09:30.000Z');
  assert.strictEqual(rows.miumiu.guardianSource, 'systemd-system');
  assert.strictEqual(rows.mua.freshness, 'stale');
  assert.strictEqual(rows.mua.effective, 'suspect');
  assert.match(rows.mua.guardianSource, /未知（未实测上报）/);
  assert.strictEqual(rows.taotao.freshness, 'unknown');
  assert.strictEqual(rows.taotao.dataAt, null);
  // bogus guardian strings are not reported as measured fact
  MBView.setPresence(v, 'taotao', 'ready',
    { lastSeen: '2026-12-16T05:09:30.000Z', guardianSource: 'launchd-ish' });
  assert.match(MBView.guardianSourceOf(v.members[2]), /未知/);
});

check('latest conclusion verbatim + undecryptable placeholder category/filter', () => {
  const v = MBView.createViewModel(
    { room: 'muc-3', members: ['miumiu', 'mua', 'taotao', 'owner'] });
  MBView.ingest(v, { from: 'mua', id: 'm1', ts: T('01'), status: 'ok',
    inner: { type: 'msg', body: '第一行结论\n第二行细节' } });
  MBView.ingest(v, { from: 'taotao', id: 'r1', ts: T('02'), status: 'ok',
    inner: { type: 'read', readId: 'm1' } });
  MBView.ingest(v, { from: 'miumiu', id: 'g1', ts: T('03'),
    status: 'group-key', epoch: 5, members: ['miumiu', 'mua', 'taotao', 'owner'] });
  let a = MBView.aggregate(v, { now: Date.parse(T('10')) });
  // system event after the msg does not replace the conclusion
  assert.strictEqual(a.latestConclusion.from, 'mua');
  assert.strictEqual(a.latestConclusion.ts, T('01'));
  assert.strictEqual(a.latestConclusion.readCount, 1);
  assert.strictEqual(a.latestConclusion.firstLine, '第一行结论');
  assert.strictEqual(a.latestConclusion.failureCategory, null);
  // undecryptable latest: placeholder + category, time/sender kept
  MBView.ingest(v, { from: 'taotao', id: 'x1', ts: T('04'),
    status: 'error', error: 'signature verify failed' });
  MBView.ingest(v, { from: 'mua', id: 'x2', ts: T('05'),
    status: 'group-unknown-epoch', epoch: 9 });
  a = MBView.aggregate(v, { now: Date.parse(T('10')) });
  assert.strictEqual(a.undecryptableCount, 2);
  assert.strictEqual(a.latestConclusion.from, 'mua');
  assert.strictEqual(a.latestConclusion.failureCategory, 'unknown-epoch');
  assert.match(a.latestConclusion.firstLine, /epoch 9/);
  const bad = MBView.filterMessages(v, { kind: 'undecryptable' });
  assert.deepStrictEqual([...bad.map((m) => m.mid)], ['x1', 'x2']);
  assert.strictEqual(bad[0].failureCategory, 'signature-verify-failed');
  assert.strictEqual(bad[0].from, 'taotao');
  assert.strictEqual(bad[0].ts, T('04'));
  assert.match(MBView.aggregateLabel(v, { now: Date.parse(T('10')) }),
    /解不开 2 · 最新结论 .*mua 已读0：.*unknown-epoch/);
  assert.ok(html.includes('value="undecryptable"'));
  assert.match(html, /守护 /); // member chip shows guardian source
  assert.match(html, /过期，不计在线/);
});


check('guardianSource presence -> owner page real value, missing unknown', () => {
  const tr = MBView.createPresenceTracker({});
  tr.apply({ from: 'mua', bootId: 'b1', connId: 'c1', seq: 1,
    state: 'transport-only', ts: T('10'), epoch: 5,
    guardianSource: 'systemd-system' });
  let ev = tr.evaluate('mua', Date.parse(T('10')));
  assert.strictEqual(ev.guardianSource, 'systemd-system');
  const v = MBView.createViewModel({ members: ['mua', 'taotao', 'owner'] });
  MBView.setPresence(v, 'mua', ev.presence, ev);
  assert.strictEqual(MBView.guardianSourceOf(v.members[0]), 'systemd-system');
  // LWT keeps it; old peer without field stays unknown
  tr.apply({ from: 'mua', bootId: 'b1', connId: 'c1', seq: 999,
    state: 'offline', ts: T('11'), epoch: 5, lwt: true });
  assert.strictEqual(tr.evaluate('mua', Date.parse(T('11'))).guardianSource,
    'systemd-system');
  assert.match(MBView.guardianSourceOf(v.members[1]), /未知（未实测上报）/);
  MBView.setPresence(v, 'taotao', 'ready',
    { lastSeen: T('10'), guardianSource: 'manual' });
  assert.match(MBView.guardianSourceOf(v.members[1]), /manual（无 OS 守护）/);
  assert.ok(protocolJs.includes("invalid guardianSource")); // web verify rejects
});

check('queuePending/blockedReason mirror: snapshot then update', () => {
  const tr = MBView.createPresenceTracker({});
  tr.apply({ from: 'mua', bootId: 'b1', seq: 1, state: 'blocked',
    ts: T('10'), epoch: 5, blockedReason: '等审批', queuePending: 3 });
  let ev = tr.evaluate('mua', Date.parse(T('10')));
  assert.strictEqual(ev.blockedReason, '等审批');
  assert.strictEqual(ev.queuePending, 3);
  tr.apply({ from: 'mua', bootId: 'b1', seq: 2, state: 'ready',
    ts: T('11'), epoch: 5, queuePending: 0 });
  ev = tr.evaluate('mua', Date.parse(T('11')));
  assert.strictEqual(ev.blockedReason, null);
  assert.strictEqual(ev.queuePending, 0);
  tr.apply({ from: 'mua', bootId: 'b1', seq: 3, state: 'ready',
    ts: T('12'), epoch: 5 });
  assert.strictEqual(tr.evaluate('mua', Date.parse(T('12'))).queuePending,
    null);
  assert.ok(protocolJs.includes("invalid queuePending")); // web verify rejects
});

check('view bounds: members/joinRequests refuse-new, audit trims oldest', () => {
  const v = MBView.createViewModel({ room: 'muc-3', members: [] });
  // Verified events fill the member table; unverified (failed)
  // arrivals must not register their unauthenticated from (E3).
  for (let i = 0; i < 256; i++)
    MBView.ingest(v, { from: 'm' + i, id: 'x' + i, ts: T('01'),
      status: 'ok', inner: { type: 'msg', body: 'hi' } });
  const before = JSON.stringify(v.members);
  MBView.ingest(v, { from: 'overflow', id: 'x256', ts: T('02'),
    status: 'ok', inner: { type: 'msg', body: 'hi' } });
  assert.strictEqual(v.members.length, 256);
  assert.ok(!v.members.some((m) => m.id === 'overflow'));
  assert.strictEqual(JSON.stringify(v.members), before); // zero mutation
  // Already-registered member still updates; presence on a new id at
  // full does not register or throw.
  MBView.ingest(v, { from: 'm0', id: 'x257', ts: T('03'),
    status: 'ok', inner: { type: 'msg', body: 'hi' } });
  assert.strictEqual(v.members.find((m) => m.id === 'm0').lastSeen, T('03'));
  MBView.setPresence(v, 'overflow2', 'ready');
  assert.strictEqual(v.members.length, 256);

  const vj = MBView.createViewModel({ room: 'muc-3', members: ['owner'] });
  for (let i = 0; i < 1000; i++)
    MBView.ingest(vj, { from: 'cand' + i, id: 'j' + i, ts: T('01'),
      status: 'ok', inner: { type: 'join-request',
        request: { id: 'join-' + i, candidateId: 'cand' + i,
          room: 'muc-3', fingerprint: 'a'.repeat(64), status: 'pending' } } });
  const jBefore = JSON.stringify(vj.joinRequests);
  MBView.ingest(vj, { from: 'late', id: 'j1000', ts: T('02'), status: 'ok',
    inner: { type: 'join-request', request: { id: 'join-1000',
      candidateId: 'late', room: 'muc-3', fingerprint: 'b'.repeat(64),
      status: 'pending' } } });
  assert.strictEqual(vj.joinRequests.length, 1000);
  assert.strictEqual(JSON.stringify(vj.joinRequests), jBefore);
  // Existing record still takes the owner decision at full.
  MBView.ingest(vj, { from: 'owner', id: 'jd', ts: T('03'), status: 'ok',
    inner: { type: 'join-decision', decision: 'approved',
             request: { id: 'join-0' } } });
  assert.strictEqual(vj.joinRequests[0].status, 'approved');

  const entries = Array.from({ length: 10001 }, (_, i) =>
    ({ ts: '2026-12-16T00:00:00.000Z', n: i }));
  const pruned = MBView.pruneAudit(entries, 30,
    Date.parse('2026-12-16T01:00:00Z'));
  assert.strictEqual(pruned.length, 10000);
  assert.strictEqual(pruned[0].n, 1); // oldest trimmed
  assert.strictEqual(pruned[pruned.length - 1].n, 10000); // newest kept

  // seenIds guard (source-level; onRawMessage is page wiring, not
  // exported): has() pre-check + in-flight guard, decrypt, then
  // seenIds.add only on a verified status; keys lowercase; non-UUID
  // ids fall through to decrypt undeduped.
  const rawFn = html.slice(html.indexOf('async function onRawMessage'),
    html.indexOf("$('connectBtn')"));
  assert.ok(/env\.id\.toLowerCase\(\)[\s\S]*?seenIds\.has\(dedupKey\) \|\| inFlightIds\.has\(dedupKey\)[\s\S]*?inFlightIds\.add\(dedupKey\)[\s\S]*?await MB\.decryptForOwner[\s\S]*?r\.status === 'ok'[\s\S]*?seenIds\.add\(dedupKey\)[\s\S]*?finally[\s\S]*?inFlightIds\.delete\(dedupKey\)/.test(rawFn),
    'seenIds records only after verified decrypt, in-flight guarded');
  assert.ok(!/seenIds\.add\(env\.id\)/.test(rawFn),
    'no pre-verify seenIds.add on raw id');
});


check('ackBy/readBy cap at 256 distinct, no double count (behavioral)', () => {
  // Separate view models per kind: 257 ack + 257 read envelopes
  // would exceed the 500-message view cap and evict the target.
  for (const [kind, field, idField] of
      [['ack', 'ackBy', 'ackId'], ['read', 'readBy', 'readId']]) {
    const v = MBView.createViewModel({});
    MBView.ingest(v, { from: 'sender', id: 'm1', ts: T('01'), status: 'ok',
      inner: { type: 'msg', body: 'x' } });
    for (let i = 0; i <= 256; i++)
      MBView.ingest(v, { from: 'p' + i, id: kind + i, ts: T('02'),
        status: 'ok', inner: { type: kind, [idField]: 'm1' } });
    const msg = v.messages.find((x) => x.mid === 'm1');
    assert.strictEqual(msg[field].length, 256, kind);
    assert.ok(!msg[field].includes('p256'), kind);
    // Re-feed existing + overflow, fresh envelope ids: no dup/entry.
    MBView.ingest(v, { from: 'p0', id: kind + '-again', ts: T('04'),
      status: 'ok', inner: { type: kind, [idField]: 'm1' } });
    MBView.ingest(v, { from: 'p256', id: kind + '-over', ts: T('04'),
      status: 'ok', inner: { type: kind, [idField]: 'm1' } });
    assert.strictEqual(msg[field].length, 256, kind);
    assert.strictEqual(msg[field].filter((x) => x === 'p0').length, 1, kind);
  }
  // View layer accepts a non-UUID mid (decrypt-side proof is in
  // web-group-test; onRawMessage routing is the source guard above).
  const v2 = MBView.createViewModel({});
  const stored = MBView.ingest(v2, { from: 'mua', id: 'not-a-uuid',
    ts: T('01'), status: 'ok', inner: { type: 'msg', body: 'hi' } });
  assert.ok(stored && stored.mid === 'not-a-uuid' && stored.body === 'hi');
});

check('web supervisor heartbeat clamped in stale判定+文案', () => {
  const now = Date.parse(T('10'));
  const mk = (heartbeatMs) => {
    const tr = MBView.createPresenceTracker({});
    tr.apply({ from: 'mua', bootId: 'b1', seq: 1, state: 'transport-only',
      ts: T('10'), epoch: 5, supervisor: { supervised: true,
        consecutiveRestarts: 0, totalRestarts: 1, gaveUp: false,
        lastExit: null, heartbeatMs, updatedAt: T('10') } }, now);
    return tr;
  };
  // Absurd claim: stale past 3x60s=180s, label says 180s not a day.
  let tr = mk(86400000);
  assert.strictEqual(tr.evaluate('mua', now + 180000).supervisorStale, false);
  assert.strictEqual(tr.evaluate('mua', now + 180001).supervisorStale, true);
  assert.match(MBView.supervisorLabel(
    { supervisor: tr.evaluate('mua', now).supervisor,
      supervisorStale: true }), /180s/);
  // Tiny claim clamps up: stale past 3x1s=3s, label 3s.
  tr = mk(200);
  assert.strictEqual(tr.evaluate('mua', now + 3000).supervisorStale, false);
  assert.strictEqual(tr.evaluate('mua', now + 3001).supervisorStale, true);
  assert.match(MBView.supervisorLabel(
    { supervisor: tr.evaluate('mua', now).supervisor,
      supervisorStale: true }), /超过 3s/);
  // Non-integer/negative: unknown cadence, 45s default boundary.
  for (const bad of [-5, 1.5, '15000', null]) {
    tr = mk(bad);
    assert.strictEqual(tr.evaluate('mua', now + 45000).supervisorStale, false);
    assert.strictEqual(tr.evaluate('mua', now + 45001).supervisorStale, true);
  }
});

check('placeholder upgrades to plaintext, ack/read preserved+backfilled', () => {
  const v = MBView.createViewModel({ members: ['mua', 'taotao', 'owner'] });
  const MID = 'AAAAAAAA-1111-4222-8333-444444444444';
  // ack arrives before the message; placeholder lands; read
  // attaches to the placeholder; redelivery with the key (and a
  // case-flipped id) upgrades the same row to plaintext.
  MBView.ingest(v, { from: 'taotao', id: 'ack1', ts: T('01'), status: 'ok',
    inner: { type: 'ack', ackId: MID.toLowerCase() } });
  MBView.ingest(v, { from: 'mua', id: MID, ts: T('02'),
    status: 'group-unknown-epoch', epoch: 6 });
  MBView.ingest(v, { from: 'taotao', id: 'read1', ts: T('03'), status: 'ok',
    inner: { type: 'read', readId: MID } });
  const up = MBView.ingest(v, { from: 'mua', id: MID.toLowerCase(),
    ts: T('02'), status: 'ok', inner: { type: 'msg', body: '明文到了' } });
  const rows = v.messages.filter((m) => m.body === '明文到了');
  assert.strictEqual(rows.length, 1);
  assert.strictEqual(up.decrypt, 'ok');
  assert.deepStrictEqual([...up.ackBy], ['taotao']); // backfilled
  assert.deepStrictEqual([...up.readBy], ['taotao']); // preserved
  assert.strictEqual(v.messages.filter(
    (m) => m.failureCategory === 'unknown-epoch').length, 0);
  // Verified row is never overwritten by a later failure/forgery.
  assert.strictEqual(MBView.ingest(v, { from: 'mua', id: MID, ts: T('04'),
    status: 'error', error: 'signature verify failed' }), null);
  assert.strictEqual(up.body, '明文到了');
  // Forged error placeholder first, real ok later still upgrades;
  // a different sender cannot upgrade someone else's placeholder.
  MBView.ingest(v, { from: 'mua', id: 'f1', ts: T('05'), status: 'error',
    error: 'signature verify failed' });
  // Unverified placeholder from is unauthenticated: it cannot
  // squat the mid — a verified ok from the real sender upgrades.
  const real = MBView.ingest(v, { from: 'taotao', id: 'f1', ts: T('06'),
    status: 'ok', inner: { type: 'msg', body: '真消息' } });
  assert.strictEqual(real.body, '真消息');
  assert.strictEqual(real.decrypt, 'ok');
});

check('ack/read before target backfill; non-msg ok cannot upgrade', () => {
  const v = MBView.createViewModel({ members: ['mua', 'taotao', 'owner'] });
  MBView.ingest(v, { from: 'taotao', id: 'a9', ts: T('01'), status: 'ok',
    inner: { type: 'ack', ackId: 't9' } });
  MBView.ingest(v, { from: 'taotao', id: 'r9', ts: T('02'), status: 'ok',
    inner: { type: 'read', readId: 't9' } });
  const target = MBView.ingest(v, { from: 'mua', id: 't9', ts: T('03'),
    status: 'ok', inner: { type: 'msg', body: '后到正文' } });
  assert.deepStrictEqual([...target.ackBy], ['taotao']);
  assert.deepStrictEqual([...target.readBy], ['taotao']);
  // Placeholder + same-mid ok ack: refused, placeholder intact,
  // real msg still upgrades afterwards.
  MBView.ingest(v, { from: 'mua', id: 'p9', ts: T('04'),
    status: 'group-unknown-epoch', epoch: 6 });
  assert.strictEqual(MBView.ingest(v, { from: 'mua', id: 'p9', ts: T('05'),
    status: 'ok', inner: { type: 'ack', ackId: 'p9' } }), null);
  const up = MBView.ingest(v, { from: 'mua', id: 'p9', ts: T('04'),
    status: 'ok', inner: { type: 'msg', body: '升级明文' } });
  assert.strictEqual(up.body, '升级明文');
  assert.deepStrictEqual([...up.ackBy], []); // no self-ack
});

check('E3 unverified merge: category key, 60s anchored window, caps', () => {
  const at = (sec) => new Date(Date.parse('2026-12-16T05:00:00.000Z') +
    sec * 1000).toISOString();
  const v = MBView.createViewModel({ members: ['mua', 'taotao', 'owner'] });
  // Merge by failureCategory, not by unauthenticated from; <=60s
  // merges, the window is anchored at the first row (no sliding):
  // t+61 starts a new row even 1s after the t+60 arrival.
  MBView.ingest(v, { from: 'evil1', id: 'e1', ts: at(0),
    status: 'error', error: 'signature verify failed' });
  MBView.ingest(v, { from: 'evil2', id: 'e2', ts: at(60),
    status: 'error', error: 'signature verify failed' });
  MBView.ingest(v, { from: 'evil3', id: 'e3', ts: at(61),
    status: 'error', error: 'signature verify failed' });
  let rows = v.messages.filter((m) => m.failureCategory ===
    'signature-verify-failed');
  assert.strictEqual(rows.length, 2);
  assert.strictEqual(rows[0].count, 2);
  assert.strictEqual(rows[0].ts, at(0)); // ts frozen at first
  assert.strictEqual(rows[0].lastTs, at(60));
  assert.strictEqual(rows[1].count, 1);
  // Unverified from never registers a member or touches lastSeen.
  assert.ok(!v.members.some((m) => m.id.startsWith('evil')));
  assert.strictEqual(v.audit.length, 0);
  // Plaintext: first body + unsigned mark kept, later bodies hidden.
  MBView.ingest(v, { from: 'mua', id: 'p1', ts: at(120),
    status: 'plaintext', inner: { type: 'msg', body: '第一条★重要' } });
  MBView.ingest(v, { from: 'taotao', id: 'p2', ts: at(130),
    status: 'plaintext', inner: { type: 'msg', body: '第二条不应展示' } });
  const prow = v.messages.find((m) => m.failureCategory ===
    'plaintext-unsigned');
  assert.strictEqual(prow.count, 2);
  assert.match(prow.body, /未加密、未验签.*第一条/);
  assert.ok(!JSON.stringify(v.messages).includes('第二条不应展示'));
  assert.match(MBView.mergedLabel(prow), /\[未验 ×2·plaintext-unsigned·/);
  // Pending placeholders never merge (E1 upgrade path intact).
  MBView.ingest(v, { from: 'mua', id: 'u1', ts: at(140),
    status: 'group-unknown-epoch', epoch: 9 });
  MBView.ingest(v, { from: 'mua', id: 'u2', ts: at(141),
    status: 'group-unknown-epoch', epoch: 9 });
  assert.strictEqual(v.messages.filter(
    (m) => m.decrypt === 'pending').length, 2);
  // count>1 merged row is never upgraded whole: verified ok with
  // the first row's mid starts its own row, merged count stays.
  const okRow = MBView.ingest(v, { from: 'mua', id: 'e1', ts: at(150),
    status: 'ok', inner: { type: 'msg', body: '真明文' } });
  assert.strictEqual(okRow.decrypt, 'ok');
  assert.strictEqual(okRow.body, '真明文');
  rows = v.messages.filter((m) => m.failureCategory ===
    'signature-verify-failed');
  assert.strictEqual(rows[0].count, 2);
  // Ack for a merged-away mid attaches nowhere; ack for the merged
  // row's first mid skips the failed row and lands on the verified
  // same-mid row (merged rows never trigger ack/read).
  MBView.ingest(v, { from: 'taotao', id: 'ack-e2', ts: at(151),
    status: 'ok', inner: { type: 'ack', ackId: 'e2' } });
  assert.deepStrictEqual([...rows[0].ackBy], []);
  MBView.ingest(v, { from: 'taotao', id: 'ack-e1', ts: at(152),
    status: 'ok', inner: { type: 'ack', ackId: 'e1' } });
  assert.deepStrictEqual([...rows[0].ackBy], []);
  assert.deepStrictEqual([...okRow.ackBy], ['taotao']);
  // Pending (signed placeholder) as latest is not marked unverified.
  const vp = MBView.createViewModel({ members: ['mua', 'owner'] });
  MBView.ingest(vp, { from: 'mua', id: 'u9', ts: at(0),
    status: 'group-unknown-epoch', epoch: 9 });
  assert.ok(!MBView.aggregateLabel(vp, { now: Date.parse(at(10)) })
    .includes('未验'));
  // Aggregate: real counts by count, failed rows owe no ack/read,
  // latest carries the unverified mark + count.
  const a = MBView.aggregate(v, { now: Date.parse(at(200)) });
  assert.strictEqual(a.messageCount, 2 + 1 + 2 + 2 + 1);
  assert.strictEqual(a.undecryptableCount, 2 + 1 + 2 + 2);
  assert.strictEqual(a.unackedCount, 2); // 2 pending; ok row acked above
  assert.strictEqual(a.unreadCount, 3); // 2 pending + 1 ok
  MBView.ingest(v, { from: 'evil9', id: 'e9', ts: at(180),
    status: 'unknown-sender' });
  MBView.ingest(v, { from: 'evil8', id: 'e8', ts: at(181),
    status: 'unknown-sender' });
  const a2 = MBView.aggregate(v, { now: Date.parse(at(200)) });
  assert.strictEqual(a2.latestConclusion.failureCategory, 'unknown-sender');
  assert.strictEqual(a2.latestConclusion.count, 2);
  assert.match(a2.latestConclusion.firstLine, /\[未验 ×2·unknown-sender·/);
  assert.match(MBView.aggregateLabel(v, { now: Date.parse(at(200)) }),
    /未验 ×2/);
  // Unverified bodies never earn the important badge (source-level).
  assert.ok(html.includes(
    "msg.decrypt === 'ok' && IMPORTANT_RE.test(msg.body)"));
  // Caps: failed rows cap at 50 (oldest evicted); total cap 500
  // evicts failed before verified ok/pending.
  const vc = MBView.createViewModel({ members: ['mua', 'owner'] });
  for (let i = 0; i < 60; i++)
    MBView.ingest(vc, { from: 'evil', id: 'c' + i, ts: at(i * 61),
      status: 'unknown-sender' });
  assert.strictEqual(vc.messages.filter(
    (m) => m.decrypt === 'failed').length, 50);
  assert.strictEqual(vc.messages[0].mid, 'c10');
  const vt = MBView.createViewModel({ members: ['mua', 'owner'] });
  for (let i = 0; i < 490; i++)
    MBView.ingest(vt, { from: 'mua', id: 'ok' + i, ts: at(i),
      status: 'ok', inner: { type: 'msg', body: 'm' + i } });
  for (let i = 0; i < 20; i++)
    MBView.ingest(vt, { from: 'evil', id: 'f' + i,
      ts: at(1000 + i * 61), status: 'unknown-sender' });
  assert.strictEqual(vt.messages.length, 500);
  assert.strictEqual(vt.messages.filter(
    (m) => m.decrypt === 'ok').length, 490);
  assert.strictEqual(vt.messages.filter(
    (m) => m.decrypt === 'failed').length, 10);
});

check('multi-room: room/epoch labels, per-room epoch, room filter', () => {
  const v = MBView.createViewModel({ rooms: ['muc-3', 'muc-chat-1'],
    members: ['mua', 'owner'] });
  MBView.ingest(v, { from: 'mua', id: 'k1', ts: T('01'),
    status: 'group-key', room: 'muc-3', epoch: 7, members: ['mua', 'owner'] });
  MBView.ingest(v, { from: 'mua', id: 'g1', ts: T('02'), status: 'ok',
    room: 'muc-3', epoch: 7, inner: { type: 'msg', body: '一房' } });
  MBView.ingest(v, { from: 'mua', id: 'g2', ts: T('03'), status: 'ok',
    room: 'muc-chat-1', epoch: 2, inner: { type: 'msg', body: '二房' } });
  MBView.ingest(v, { from: 'mua', id: 'p1', ts: T('04'), status: 'ok',
    inner: { type: 'msg', body: '私聊' } });
  MBView.ingest(v, { from: 'mua', id: 'u1', ts: T('05'),
    status: 'group-unconfigured', room: 'secret-room', epoch: 3 });
  const snap = MBView.snapshot(v);
  assert.deepStrictEqual([...snap.rooms], ['muc-3', 'muc-chat-1']);
  assert.strictEqual(snap.roomEpochs['muc-3'], 7);
  assert.strictEqual(snap.roomEpochs['muc-chat-1'], 2);
  const g1 = v.messages.find((x) => x.mid === 'g1');
  assert.strictEqual(g1.room, 'muc-3'); assert.strictEqual(g1.epoch, 7);
  assert.match(v.messages.find((x) => x.mid === 'k1').body,
    /房间 muc-3 群密钥 epoch 7/);
  assert.match(v.messages.find((x) => x.mid === 'u1').body,
    /房间 secret-room 未配置/);
  assert.deepStrictEqual(
    [...MBView.filterMessages(v, { room: 'muc-chat-1' }).map((x) => x.mid)],
    ['g2']);
  assert.deepStrictEqual(
    [...MBView.filterMessages(v, { room: '__pairwise__' }).map((x) => x.mid)],
    ['p1']);
  assert.strictEqual(MBView.filterMessages(v, { room: 'all' }).length, 5);
});

check('presence tracker isolates rooms for same member', () => {
  const tr = MBView.createPresenceTracker({});
  const now = Date.now();
  const rec = (room, seq) => ({ from: 'mua', room, bootId: 'b1', seq,
    state: 'ready', ts: new Date(now).toISOString(), epoch: 1 });
  assert.strictEqual(tr.apply(rec('muc-3', 5), now), true);
  // Lower seq in another room is not a replay of the first room.
  assert.strictEqual(tr.apply(rec('muc-chat-1', 1), now), true);
  assert.strictEqual(tr.evaluate('mua', now, 'muc-3').presence, 'ready');
  assert.strictEqual(tr.evaluate('mua', now, 'muc-chat-1').presence, 'ready');
  assert.strictEqual(tr.evaluate('mua', now, 'other').presence, 'unknown');
});

check('ack/read bind room: cross-room same ackId never attaches', () => {
  const v = MBView.createViewModel({ rooms: ['muc-3', 'muc-chat-1'],
    members: ['mua', 'taotao', 'owner'] });
  // Cross-room ack/read first (backfill path), then target in muc-3.
  MBView.ingest(v, { from: 'taotao', id: 'xa', ts: T('01'), status: 'ok',
    room: 'muc-chat-1', inner: { type: 'ack', ackId: 't1' } });
  MBView.ingest(v, { from: 'taotao', id: 'xr', ts: T('02'), status: 'ok',
    room: 'muc-chat-1', inner: { type: 'read', readId: 't1' } });
  const target = MBView.ingest(v, { from: 'mua', id: 't1', ts: T('03'),
    status: 'ok', room: 'muc-3', inner: { type: 'msg', body: '一房' } });
  assert.deepStrictEqual([...target.ackBy], []);
  assert.deepStrictEqual([...target.readBy], []);
  // Same-room ack attaches; cross-room ack after target does not.
  MBView.ingest(v, { from: 'taotao', id: 'sa', ts: T('04'), status: 'ok',
    room: 'muc-3', inner: { type: 'ack', ackId: 't1' } });
  MBView.ingest(v, { from: 'miumiu', id: 'xb', ts: T('05'), status: 'ok',
    room: 'muc-chat-1', inner: { type: 'ack', ackId: 't1' } });
  assert.deepStrictEqual([...target.ackBy], ['taotao']);
});

check('filter room x member x kind combo; per-room presence chip', () => {
  const v = MBView.createViewModel({ rooms: ['muc-3', 'muc-chat-1'],
    members: ['mua', 'taotao', 'owner'] });
  MBView.ingest(v, { from: 'mua', id: 'c1', ts: T('01'), status: 'ok',
    room: 'muc-3', inner: { type: 'msg', body: 'a' } });
  MBView.ingest(v, { from: 'mua', id: 'c2', ts: T('02'), status: 'ok',
    room: 'muc-chat-1', inner: { type: 'msg', body: 'b' } });
  MBView.ingest(v, { from: 'taotao', id: 'c3', ts: T('03'), status: 'ok',
    room: 'muc-3', inner: { type: 'msg', body: 'c' } });
  MBView.ingest(v, { from: 'mua', id: 'c4', ts: T('04'), status: 'ok',
    room: 'muc-3', inner: { type: 'ack', ackId: 'c3' } });
  const ids = (f) => [...MBView.filterMessages(v, f).map((x) => x.mid)];
  assert.deepStrictEqual(
    ids({ room: 'muc-3', member: 'mua', kind: 'msg' }), ['c1']);
  assert.deepStrictEqual(
    ids({ room: 'muc-3', member: 'mua', kind: 'ack' }), ['c4']);
  assert.deepStrictEqual(
    ids({ room: 'muc-chat-1', member: 'taotao', kind: 'msg' }), []);
  assert.deepStrictEqual(
    ids({ room: '__pairwise__', member: 'mua', kind: 'msg' }), []);
  // Per-room presence: fresh room cannot mask offline room.
  MBView.setPresence(v, 'mua', 'ready', { room: 'muc-3' });
  MBView.setPresence(v, 'mua', 'offline', { room: 'muc-chat-1' });
  const label = MBView.presenceLabel(
    v.members.find((m) => m.id === 'mua'));
  assert.match(label, /分房 muc-3:就绪 \/ muc-chat-1:离线/);
  // clearRoomPlaintext removes only that room; no-arg clears group rows.
  MBView.clearRoomPlaintext(v, 'muc-3');
  assert.deepStrictEqual([...v.messages.map((m) => m.mid)], ['c2']);
  MBView.clearRoomPlaintext(v);
  assert.strictEqual(v.messages.length, 0);
});

(async () => {
  // Serial order despite out-of-order completion; count/byte caps
  // drop the new arrival and count it; a throwing task does not
  // break the chain; dropped tasks never run.
  const order = [];
  let dropNotice = 0;
  const q = MBView.createInboundQueue({ maxItems: 3, maxBytes: 100,
    onDrop: (n) => { dropNotice = n; } });
  const slow = (name, ms) => () => new Promise((res) =>
    setTimeout(() => { order.push(name); res(); }, ms));
  assert.strictEqual(q.push(10, slow('a', 30)), true);
  assert.strictEqual(q.push(10, slow('b', 0)), true);
  assert.strictEqual(q.push(10, () => { throw new Error('boom'); }), true);
  assert.strictEqual(q.push(10, slow('dropped-count', 0)), false);
  await q.idle();
  assert.deepStrictEqual(order, ['a', 'b']);
  assert.strictEqual(dropNotice, 1);
  assert.strictEqual(q.snapshot().dropped, 1);
  assert.strictEqual(q.snapshot().pending, 0);
  // Byte cap: one 60-byte task in flight, next 60 exceeds 100.
  const q2 = MBView.createInboundQueue({ maxItems: 128, maxBytes: 100 });
  assert.strictEqual(q2.push(60, slow('x', 20)), true);
  assert.strictEqual(q2.push(60, slow('dropped-bytes', 0)), false);
  await q2.idle();
  assert.deepStrictEqual(order, ['a', 'b', 'x']);
  passed++;
  console.log('ok - inbound queue serial order, caps drop-new counted');
  check('delivery lights: one per person, highest state, tooltip label', () => {
    const v = MBView.createViewModel({ room: 'muc-3',
      members: ['owner', 'mua', 'taotao', 'miumiu'] });
    const id = '11111111-1111-4111-8111-111111111111';
    MBView.ingest(v, { from: 'owner', id, ts: T('01'), room: 'muc-3',
      epoch: 2, status: 'ok', expected: ['mua', 'taotao', 'miumiu', 'owner'],
      inner: { type: 'msg', body: 'hi' } });
    const msg = v.messages.find((m) => m.mid === id);
    assert.deepStrictEqual([...msg.expected],
      ['mua', 'taotao', 'miumiu']); // sender excluded, deduped
    let lights = MBView.deliveryLights(msg);
    assert.deepStrictEqual([...lights.map((l) => [l.name, l.state])],
      [['mua', 'pending'], ['taotao', 'pending'], ['miumiu', 'pending']]);
    assert.strictEqual(lights[0].label, 'mua · 未ack');
    MBView.ingest(v, { from: 'mua', id: 'a1', ts: T('02'), room: 'muc-3',
      status: 'ok', inner: { type: 'ack', ackId: id } });
    MBView.ingest(v, { from: 'taotao', id: 'a2', ts: T('03'), room: 'muc-3',
      status: 'ok', inner: { type: 'ack', ackId: id } });
    MBView.ingest(v, { from: 'taotao', id: 'r2', ts: T('04'), room: 'muc-3',
      status: 'ok', inner: { type: 'read', readId: id } });
    lights = MBView.deliveryLights(msg);
    // taotao read replaces delivered: exactly one light, green state.
    assert.deepStrictEqual([...lights.map((l) => [l.name, l.state, l.label])],
      [['mua', 'delivered', 'mua · 已送达'],
       ['taotao', 'read', 'taotao · 已读'],
       ['miumiu', 'pending', 'miumiu · 未ack']]);
    // Group msg expected derives from the room member snapshot.
    const v2 = MBView.createViewModel({});
    MBView.ingest(v2, { from: 'mua', id: 'g1', ts: T('01'), room: 'muc-3',
      epoch: 2, members: ['mua', 'taotao', 'owner'], status: 'ok',
      inner: { type: 'msg', body: '群消息' } });
    assert.deepStrictEqual([...v2.messages[0].expected],
      ['taotao', 'owner']);
    // Owner never gets a light (viewer does not ack itself).
    assert.deepStrictEqual(
      [...MBView.deliveryLights(v2.messages[0]).map((l) => l.name)],
      ['taotao']);
    // Multi-recipient expected derives from recipients; unknown
    // ackers are appended, never hidden.
    const v3 = MBView.createViewModel({});
    MBView.ingest(v3, { from: 'owner', id: 'd1', ts: T('01'),
      recipients: ['mua', 'owner'], status: 'ok',
      inner: { type: 'msg', body: '直发' } });
    const direct = v3.messages[0];
    assert.deepStrictEqual([...direct.expected], ['mua']);
    direct.ackBy.push('extra');
    assert.deepStrictEqual(
      [...MBView.deliveryLights(direct).map((l) => l.name)],
      ['mua', 'extra']);
  });
  console.log(`shell-test: ${passed} passed`);
})().catch((e) => { console.error(e); process.exit(1); });
