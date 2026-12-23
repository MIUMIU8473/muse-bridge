// Presence (P1, PROTOCOL §6.6): signed retained heartbeat per member.
//
// Two layers, never conflated:
//  - transport layer: the daemon itself publishes 'transport-only'
//    heartbeats and an MQTT Last Will (state 'offline', lwt:true,
//    signed bootId+seq+ts). An LWT only marks the member SUSPECT
//    (degraded, last state kept), never offline: the same boot may
//    reconnect and heartbeat again, and an old LWT must not
//    overwrite a newer heartbeat. Only an explicit signed offline
//    (IPC stop) or, for resident endpoints, silence past offlineMs
//    is offline. Mobile endpoints time out to degraded/unknown,
//    never offline. The daemon can NEVER claim ready/working/blocked.
//  - agent layer: ready/working/blocked only when the agent explicitly
//    sets them (daemon IPC `presence`), each with a TTL; on expiry the
//    published state falls back to 'transport-only'.
//
// Wire: one retained QoS1 message per member on a per-member topic
// derived as HMAC-SHA256(key=MB_TOPIC secret,
//   "muse-bridge-presence-v1|<room>|<epoch>|<member>") so rotating the
// group epoch invalidates the old presence topics. Payload is signed
// (Ed25519, canonical field order below) and carries bootId + a
// monotonic seq within that boot + ts, so a retained replay cannot
// impersonate a fresher state. LWT is the one exception: it is signed
// at connect time (seq=MAX, lwt:true), so its ts is by construction
// OLDER than every heartbeat sent on that connection — comparing LWT
// ts against the last heartbeat ts rejects every real LWT. Instead
// each connection carries a connId (rotated on every reconnect): the
// will and that connection's heartbeats share it, and a tracker
// accepts an LWT only when its connId matches the last heartbeat's
// connId (same boot). An old connection's LWT arriving after a
// reconnect heartbeat (new connId) is rejected; the LWT marks
// suspect only, and the next heartbeat clears it. Legacy payloads
// with no connId on either side keep the old ts rule.
const c = require('crypto');
const { checkName } = require('./crypto');
const { envInt, envBool } = require('./env-int');

// G38: exported constants are frozen — a caller mutating them
// (push a bogus state, rewrite DEFAULTS) must not change what
// sign/parse/apply accept or what the tracker defaults to.
const PRESENCE_STATES = Object.freeze(['offline', 'transport-only', 'ready', 'working', 'blocked']);
const ENDPOINTS = Object.freeze(['resident', 'mobile']);
const GUARDIAN_SOURCES = Object.freeze(['systemd-system', 'systemd-user', 'launchd', 'windows-service', 'manual', 'unknown']);
const AGENT_STATES = Object.freeze(['ready', 'working', 'blocked']);
const DEFAULTS = Object.freeze({ heartbeatMs: 45000, suspectMs: 90000, offlineMs: 180000 });
// Slow-heartbeat caps (batch F2): suspect <= 450s, offline <= 900s
// on the client, clamped BEFORE the relation guard so an over-cap
// legal custom value is pulled to the cap and then judged, instead
// of dragging offline detection out or tripping whole-group
// fallback. (Owner web tracker is fixed separately at 90s/180s.)
const SUSPECT_CAP_MS = 450000, OFFLINE_CAP_MS = 900000;
// Agent-state TTL cap (batch G9): parsePresence rejects ttlMs over
// 24h, so the publisher must never emit more — an over-cap ttlMs
// set via daemon IPC would make every peer reject our own
// heartbeat. Clamp at setAgent and again in Tracker.apply (direct
// records built without parse) to the same bound.
const AGENT_TTL_CAP_MS = 24 * 60 * 60 * 1000;
const AGENT_TTL_DEFAULT_MS = 5 * 60 * 1000;
function clampAgentTtlMs(v) {
  return typeof v === 'number' && Number.isFinite(v) && v > 0
    ? Math.min(v, AGENT_TTL_CAP_MS) : 0;
}

// Direct-call guards (batch G29): entry shape is validated with
// fixed wording — malformed values are never echoed (baseTopic is
// the MB_TOPIC secret) and never String()-coerced into a silently
// derived topic/payload. normalize* below keep their existing
// strict口径 unchanged (batch G29 point 5).
const isObj = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
// G38 getter/snapshot guards: every judgment surface reads each
// input field exactly once into a local (never a spread of the
// caller's object, which would invoke every enumerable getter
// and could store a different value than the one validated —
// epoch/seq/from/state TOCTOU poisoned tracker records, and
// signPresence could sign a bootId/seq/ts its own parse rejects).
// A throwing getter / revoked Proxy surfaces as a fixed TypeError
// naming the field only; the original error is never echoed (it
// may carry secret material). Surfaces whose contract is
// never-throw (Tracker.apply -> false, configFromEnv -> default
// + warning, Tracker construction -> whole-group defaults) catch
// the same unreadable read and degrade instead.
const shapeOf = (v) => { // true/false, null = revoked proxy
  try { return isObj(v); } catch (e) { return null; }
};
function readField(obj, field, label) {
  try { return obj[field]; } catch (e) {
    throw new TypeError(label + '.' + field + ' unreadable');
  }
}
function snapshotFields(obj, fields, label) {
  const out = {};
  for (const f of fields) out[f] = readField(obj, f, label);
  return out;
}
// G45: reason/signal strings are capped and stripped of C0/DEL so a
// long or control-laden reason cannot bloat the signed heartbeat
// past the parse cap or corrupt logs; booleans only accept real
// true/false (null/undefined = absent false), never !! coercion
// ("false" must not read as true and mask staleness).
const cleanReason = (v) => {
  if (typeof v !== 'string') return null;
  // G56: also strip C1 controls, U+2028/U+2029 line separators and
  // bidi controls (U+202A-202E/U+2066-2069) so a peer reason cannot
  // spoof display lines/direction; whitespace-only reads as null.
  const out = v.replace(
    /[\u0000-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g,
    '').trim().slice(0, 300);
  return out.trim() ? out : null;
};
const strictBool = (v, label) => {
  if (v === null || v === undefined) return false;
  if (v === true || v === false) return v;
  throw new Error('invalid ' + label);
};
const stampMs = (v, label) => {
  if (v === null || v === undefined) return null;
  if (typeof v !== 'string') throw new Error('invalid ' + label);
  const ms = Date.parse(v);
  if (!Number.isFinite(ms)) throw new Error('invalid ' + label);
  return new Date(ms).toISOString();
};
// room: a string, or empty (null/undefined/'') for the no-room case.
function checkRoom(room) {
  if (room === null || room === undefined || room === '') return null;
  if (typeof room !== 'string')
    throw new TypeError('room must be a string or empty');
  // G56: '-' is the no-room sentinel in presenceTopic derivation;
  // a real room named '-' would collide topics across rooms, so
  // it is a reserved room name on every end (wire/epoch unchanged).
  if (room === '-') throw new TypeError('room name is reserved');
  return room;
}
function checkEpoch(epoch) {
  if (!Number.isSafeInteger(epoch) || epoch < 0)
    throw new TypeError('epoch must be a non-negative integer');
  return epoch;
}

function presenceTopic(baseTopic, room, epoch, member) {
  // baseTopic is the HMAC key: a null/object baseTopic previously
  // String()-coerced to a predictable key ('null'/'[object Object]').
  if (typeof baseTopic !== 'string' || !baseTopic)
    throw new TypeError('baseTopic must be a non-empty string');
  const roomPart = checkRoom(room) || '-';
  checkEpoch(epoch);
  checkName(member);
  const mac = c.createHmac('sha256', baseTopic)
    .update(['muse-bridge-presence-v1', roomPart, epoch, member].join('|'))
    .digest('hex');
  return 'mb-presence/' + mac;
}

const endpointWarned = new Set();
let endpointGetterWarned = false;
function endpointFromEnv(env) {
  // G38: a throwing MB_ENDPOINT getter falls back to the default
  // with a warning naming the variable only — config must never
  // crash the daemon (numeric/boolean fields already degrade
  // this way inside envInt/envBool).
  let raw;
  try { raw = env.MB_ENDPOINT; } catch (e) {
    if (!endpointGetterWarned) {
      endpointGetterWarned = true;
      console.error('[env] MB_ENDPOINT 读取失败，按 resident 处理');
    }
    return 'resident';
  }
  if (raw === undefined || raw === '') return 'resident';
  if (ENDPOINTS.includes(raw)) return raw;
  if (!endpointWarned.has(raw)) {
    endpointWarned.add(raw);
    console.error(`[env] MB_ENDPOINT 不是 ${ENDPOINTS.join('|')}，按 resident 处理`);
  }
  return 'resident';
}
let relationWarned = false;
function configFromEnv(env = process.env) {
  // G29: a non-object env (null/string/array direct call) reads as
  // empty and returns defaults — config must never crash the daemon.
  // G38: a revoked-Proxy env is the same empty read, not a throw.
  if (shapeOf(env) !== true) env = {};
  // Clamped to the wire range [1000,300000]: an out-of-range env
  // value must not crash PresencePublisher construction. 0 and
  // illegal literals fall back to the default; wire sign/parse
  // validation stays strict.
  let heartbeatMs = envInt(env, 'MB_PRESENCE_HEARTBEAT_MS',
    DEFAULTS.heartbeatMs, { min: 1, clampMin: 1000, clampMax: 300000 });
  let suspectMs = envInt(env, 'MB_PRESENCE_SUSPECT_MS',
    DEFAULTS.suspectMs, { min: 1, clampMax: SUSPECT_CAP_MS });
  let offlineMs = envInt(env, 'MB_PRESENCE_OFFLINE_MS',
    DEFAULTS.offlineMs, { min: 1, clampMax: OFFLINE_CAP_MS });
  // Relation guard: heartbeat < suspect < offline must hold, else
  // suspect is unreachable (offline <= suspect) or fires inside a
  // normal heartbeat gap (suspect <= heartbeat). Whole group falls
  // back to defaults — raising suspect/offline instead would drag
  // offline detection to many minutes when heartbeat is clamped
  // high. Warn once per process, naming the variables only (raw
  // values never logged); single-value literal fallback above
  // already warned on its own, this adds no second warning for it
  // because defaults satisfy the relation.
  if (!(heartbeatMs < suspectMs && suspectMs < offlineMs)) {
    if (!relationWarned) {
      relationWarned = true;
      console.error('[env] MB_PRESENCE_HEARTBEAT_MS/MB_PRESENCE_SUSPECT_MS/' +
        'MB_PRESENCE_OFFLINE_MS 关系不满足 heartbeat<suspect<offline，' +
        '整组回退默认 45000/90000/180000');
    }
    heartbeatMs = DEFAULTS.heartbeatMs;
    suspectMs = DEFAULTS.suspectMs;
    offlineMs = DEFAULTS.offlineMs;
  }
  return {
    enabled: envBool(env, 'MB_PRESENCE', true),
    heartbeatMs,
    suspectMs,
    offlineMs,
    endpoint: endpointFromEnv(env),
    // Explicit deployment config only (e.g. system unit sets
    // MB_GUARDIAN_SOURCE=systemd-system); never inferred from
    // supervised/ppid/process name. Illegal env value degrades to
    // 'unknown' with a warning — a typo must not crash the daemon
    // (wire payloads with illegal values are still rejected).
    guardianSource: guardianSourceFromEnv(env),
  };
}

// Supervisor summary carried in the signed heartbeat so the owner
// shell can tell a crash loop (degraded) from a plain offline member.
// No pids: counts/exit reason only. The supervisor rewrites its
// state file every heartbeatMs (default 15s, also during backoff),
// so updatedAt alone judges freshness: stale past 3 cycles (45s
// default). Nothing reader-side may refresh it. gaveUp is the main
// state, stale secondary; intentionalStop (IPC stop) is distinct
// and never accidental-stale.
function normalizeSupervisor(sup) {
  if (sup === null || sup === undefined) return null;
  // G38: snapshot each field once; judgment and the stored value
  // use the same local (degradedReason/stopReason were read up to
  // three times). A throwing getter is a fixed TypeError naming
  // the field, never the original error.
  if (shapeOf(sup) === null)
    throw new TypeError('supervisor unreadable');
  if (!isObj(sup))
    throw new Error('invalid supervisor status');
  sup = snapshotFields(sup, ['supervised', 'consecutiveRestarts',
    'totalRestarts', 'gaveUp', 'degraded', 'degradedReason',
    'intentionalStop', 'stopReason', 'heartbeatMs', 'lastExit',
    'updatedAt'], 'supervisor');
  const count = (v) => {
    if (v === null || v === undefined) return null;
    if (!Number.isSafeInteger(v) || v < 0)
      throw new Error('invalid supervisor restart count');
    return v;
  };
  const stamp = (v) => stampMs(v, 'supervisor timestamp');
  // Clamped, not rejected: 0/null = unknown cadence (null), a
  // legal positive integer is pulled into 1000..60000 so an
  // absurd claim cannot mask staleness; negative/non-integer
  // still throws.
  const supHeartbeat = (v) => {
    if (v === null || v === undefined || v === 0) return null;
    if (!Number.isInteger(v) || v < 0)
      throw new Error('invalid supervisor heartbeatMs');
    return Math.min(60000, Math.max(1000, v));
  };
  let lastExit = null;
  if (sup.lastExit !== null && sup.lastExit !== undefined) {
    if (shapeOf(sup.lastExit) === null)
      throw new TypeError('supervisor.lastExit unreadable');
    if (!isObj(sup.lastExit))
      throw new Error('invalid supervisor lastExit');
    const e = snapshotFields(sup.lastExit, ['at', 'code', 'signal'],
      'supervisor.lastExit');
    lastExit = { at: stamp(e.at),
      code: Number.isInteger(e.code) ? e.code : null,
      signal: cleanReason(e.signal) };
  }
  return { supervised: strictBool(sup.supervised, 'supervisor supervised'),
    consecutiveRestarts: count(sup.consecutiveRestarts),
    totalRestarts: count(sup.totalRestarts),
    // gaveUp is legacy (pre-guardian supervisors gave up permanently);
    // the guardian never does — degraded + reason replaces it.
    gaveUp: strictBool(sup.gaveUp, 'supervisor gaveUp'),
    degraded: strictBool(sup.degraded, 'supervisor degraded'),
    degradedReason: cleanReason(sup.degradedReason),
    intentionalStop: strictBool(sup.intentionalStop,
      'supervisor intentionalStop'),
    stopReason: cleanReason(sup.stopReason),
    heartbeatMs: supHeartbeat(sup.heartbeatMs), lastExit,
    updatedAt: stamp(sup.updatedAt) };
}

// Peer-binding tri-state reported by the member's own daemon (see
// crypto.js peerBindingUpdate): null = no verified peer payload yet
// this boot (unknown, never shown red), true = binding normal,
// false = binding downgrade alarm. Anything else is invalid.
function normalizePeerBinding(v) {
  if (v === null || v === undefined) return null;
  if (v === true || v === false) return v;
  throw new Error('invalid peerBinding');
}

// Connection generation within a boot: the will signed at connect
// time and that connection's heartbeats share one connId; a reconnect
// rotates it. null = legacy peer that predates connId.
function normalizeConnId(v) {
  if (v === null || v === undefined) return null;
  if (typeof v === 'string' && v && v.length <= 128) return v;
  throw new Error('invalid connId');
}

// Guardian source as measured/configured on that machine. Missing
// (old peer) = null -> shown unknown; 'unknown' is an explicit
// report; anything else is rejected, never silently rewritten.
let guardianGetterWarned = false;
function guardianSourceFromEnv(env) {
  // G38: same never-crash口径 as MB_ENDPOINT — a throwing getter
  // falls back to the default (null = not configured) with a
  // warning naming the variable only. An illegal *value* still
  // degrades to 'unknown' below; unreadable is not a value.
  let raw;
  try { raw = env.MB_GUARDIAN_SOURCE; } catch (e) {
    if (!guardianGetterWarned) {
      guardianGetterWarned = true;
      console.error('warning: unreadable MB_GUARDIAN_SOURCE' +
        ', reporting guardianSource=null');
    }
    return null;
  }
  const v = raw || null;
  if (v === null) return null;
  if (GUARDIAN_SOURCES.includes(v)) return v;
  console.error('warning: invalid MB_GUARDIAN_SOURCE' +
    ', reporting guardianSource=unknown');
  return 'unknown';
}

function normalizeGuardianSource(v) {
  if (v === null || v === undefined) return null;
  if (GUARDIAN_SOURCES.includes(v)) return v;
  throw new Error('invalid guardianSource');
}

function normalizeEndpoint(v) {
  if (v === null || v === undefined) return 'resident'; // pre-guardian peers
  if (ENDPOINTS.includes(v)) return v;
  throw new Error('invalid endpoint');
}

// Split health summary (keepalive.js HealthTracker snapshot):
// brokerConnected / subscribed are separate facts, lastAckAt /
// lastPresenceAt prove end-to-end life, wall + monotonic clocks.
function normalizeHealth(h) {
  if (h === null || h === undefined) return null;
  // G38: snapshot each field once (degradedReason/lastOutageMs/
  // monotonicMs were judged on one read and stored from another);
  // a throwing getter is a fixed TypeError naming the field.
  if (shapeOf(h) === null)
    throw new TypeError('health unreadable');
  if (!isObj(h))
    throw new Error('invalid health');
  h = snapshotFields(h, ['brokerConnected', 'subscribed', 'endpoint',
    'connectedSince', 'subscribedSince', 'disconnectedSince',
    'reconnectAttempts', 'lastAckAt', 'lastPresenceAt',
    'degradedReason', 'lastDisconnectedSince', 'lastOutageMs',
    'lastReconnectAttempts', 'disconnectCount', 'totalOutageMs',
    'updatedAt', 'monotonicMs'], 'health');
  const stamp = (v) => stampMs(v, 'health timestamp');
  const count = (v) => {
    if (v === null || v === undefined) return 0;
    if (!Number.isSafeInteger(v) || v < 0)
      throw new Error('invalid health count');
    return v;
  };
  const ms = (v) => Number.isFinite(v) && v >= 0 ? Math.round(v) : null;
  return { brokerConnected: strictBool(h.brokerConnected,
      'health brokerConnected'),
    subscribed: strictBool(h.subscribed, 'health subscribed'),
    endpoint: normalizeEndpoint(h.endpoint),
    connectedSince: stamp(h.connectedSince),
    subscribedSince: stamp(h.subscribedSince),
    disconnectedSince: stamp(h.disconnectedSince),
    reconnectAttempts: count(h.reconnectAttempts),
    lastAckAt: stamp(h.lastAckAt),
    lastPresenceAt: stamp(h.lastPresenceAt),
    degradedReason: cleanReason(h.degradedReason),
    lastDisconnectedSince: stamp(h.lastDisconnectedSince),
    lastOutageMs: ms(h.lastOutageMs),
    lastReconnectAttempts: count(h.lastReconnectAttempts),
    // Cumulative observability (#99 HealthTracker): carried through
    // presence so peers/owner can see it; old peers omit -> 0.
    disconnectCount: count(h.disconnectCount),
    totalOutageMs: count(h.totalOutageMs),
    updatedAt: stamp(h.updatedAt),
    monotonicMs: ms(h.monotonicMs) };
}

// Presence publish interval carried in the payload so receivers can
// judge supervisor staleness against the real cadence. Clamped:
// an absurd value must not mask a truly stale supervisor forever.
function normalizePresenceHeartbeatMs(v) {
  if (v === undefined || v === null) return DEFAULTS.heartbeatMs;
  if (!Number.isInteger(v) || v < 1000 || v > 300000)
    throw new Error('invalid presenceHeartbeatMs');
  return v;
}

// queuePending: null = unknown, 0 = known empty; never interchangeable.
// Anything else must be a non-negative integer.
function normalizeQueuePending(v) {
  if (v === null || v === undefined) return null;
  if (!Number.isSafeInteger(v) || v < 0)
    throw new Error('invalid queuePending');
  return v;
}

// blockedReason: non-empty string iff blocked; cleared to null otherwise
// so a stale reason never survives unblocking.
function normalizeBlockedReason(state, v) {
  if (state === 'blocked') {
    const out = typeof v === 'string' ? cleanReason(v) : null;
    if (!out || !out.trim())
      throw new Error('blocked presence requires blockedReason');
    return out;
  }
  if (v !== null && v !== undefined && typeof v !== 'string')
    throw new Error('invalid blockedReason');
  return null;
}

// Canonical signed object; field order is part of the wire format.
function signPresence(fields, selfEdPem) {
  // G29: malformed fields throw fixed wording instead of a bare
  // property-read TypeError, and values parsePresence would reject
  // (room/epoch/bootId/seq/ts/ttlMs/lwt) are never signed silently.
  // Omitted room/epoch/ttlMs/lwt keep their defaults (null/0/0/false).
  // G38: snapshot every field once up front — bootId/seq/ts/state
  // were validated on one read and signed from a later one, so a
  // changing getter could sign a heartbeat parsePresence rejects
  // (or a blocked state whose reason was judged against 'ready').
  if (shapeOf(fields) !== true)
    throw new TypeError('presence fields must be an object');
  const f = snapshotFields(fields, ['room', 'epoch', 'from', 'bootId',
    'connId', 'seq', 'state', 'ts', 'ttlMs', 'blockedReason',
    'queuePending', 'supervisor', 'peerBinding', 'endpoint',
    'guardianSource', 'health', 'presenceHeartbeatMs', 'lwt'],
    'presence fields');
  const room = checkRoom(f.room);
  const epoch = f.epoch === undefined || f.epoch === null
    ? 0 : checkEpoch(f.epoch);
  if (typeof f.bootId !== 'string' || !f.bootId || f.bootId.length > 128)
    throw new TypeError('presence bootId must be a non-empty string');
  if (!Number.isSafeInteger(f.seq) || f.seq < 0)
    throw new TypeError('presence seq must be a non-negative integer');
  if (typeof f.ts !== 'string' ||
      !Number.isFinite(Date.parse(f.ts)))
    throw new TypeError('presence ts must be a date string');
  const ttlMs = f.ttlMs === undefined || f.ttlMs === null
    ? 0 : f.ttlMs;
  if (!Number.isFinite(ttlMs) || ttlMs < 0 || ttlMs > AGENT_TTL_CAP_MS)
    throw new TypeError('presence ttlMs out of range');
  if (f.lwt !== undefined && typeof f.lwt !== 'boolean')
    throw new TypeError('presence lwt must be a boolean');
  const obj = {
    v: 1, kind: 'presence',
    room, epoch,
    from: checkName(f.from), bootId: f.bootId,
    connId: normalizeConnId(f.connId),
    seq: f.seq, state: f.state,
    ts: f.ts, ttlMs,
    blockedReason: normalizeBlockedReason(f.state, f.blockedReason),
    queuePending: normalizeQueuePending(f.queuePending),
    supervisor: normalizeSupervisor(f.supervisor),
    peerBinding: normalizePeerBinding(f.peerBinding),
    endpoint: normalizeEndpoint(f.endpoint),
    guardianSource: normalizeGuardianSource(f.guardianSource),
    health: normalizeHealth(f.health),
    presenceHeartbeatMs: normalizePresenceHeartbeatMs(f.presenceHeartbeatMs),
    lwt: !!f.lwt,
  };
  if (!PRESENCE_STATES.includes(obj.state))
    throw new Error('invalid presence state');
  if (obj.state === 'blocked' && !obj.blockedReason)
    throw new Error('blocked presence requires blockedReason');
  try {
    obj.sig_b64 = c.sign(null, Buffer.from(JSON.stringify(obj)), selfEdPem)
      .toString('base64');
  } catch (e) {
    // Malformed key material: fixed wording, never the decoder's
    // bare error and never any part of the key.
    throw new TypeError('invalid presence signing key');
  }
  return JSON.stringify(obj);
}

function parsePresence(text, senderEdPem, opts = {}) {
  // G29: malformed payload/opts throw fixed wording; opts null in
  // particular must not bare-throw reading expectFrom. Omitted
  // opts/fields keep defaults; a present malformed field throws.
  // G38: snapshot opts once — expectFrom was read five times and
  // now four, so a changing getter could validate against one
  // sender/clock and judge against another. A throwing getter is
  // a fixed TypeError naming the field, never the original error.
  if (shapeOf(opts) !== true)
    throw new TypeError('presence opts must be an object');
  const o = snapshotFields(opts, ['expectFrom', 'room', 'now'],
    'presence opts');
  if (o.expectFrom !== undefined && o.expectFrom !== null) {
    try { checkName(o.expectFrom); } catch (e) {
      throw new TypeError('presence opts.expectFrom must be a member name');
    }
  }
  const expectRoom = checkRoom(o.room);
  if (o.now !== undefined && !Number.isFinite(o.now))
    throw new TypeError('presence opts.now must be a finite number');
  if (typeof text !== 'string')
    throw new TypeError('presence payload must be a string');
  if (text.length > 16384)
    throw new Error('presence payload too large');
  let p;
  try { p = JSON.parse(text); } catch (e) { throw new Error('presence not JSON'); }
  if (!isObj(p) || p.v !== 1 || p.kind !== 'presence')
    throw new Error('not a presence payload');
  // p is JSON.parse output (plain data, no getters); still judge
  // from one local per field so validation reads stay single.
  const from = p.from, room = p.room, lwt = p.lwt, state = p.state;
  const blockedReason = p.blockedReason, queuePending = p.queuePending;
  const bootId = p.bootId, connId = p.connId, seq = p.seq, ts = p.ts;
  const epoch = p.epoch, ttlMs = p.ttlMs, supervisor = p.supervisor;
  const peerBinding = p.peerBinding, endpoint = p.endpoint;
  const guardianSource = p.guardianSource, health = p.health;
  const presenceHeartbeatMs = p.presenceHeartbeatMs;
  checkName(from);
  if (o.expectFrom && from !== o.expectFrom)
    throw new Error('presence from mismatch');
  if (room !== undefined && room !== null &&
      typeof room !== 'string')
    throw new Error('presence invalid room');
  if ((room || null) !== expectRoom)
    throw new Error('presence room mismatch');
  if (lwt !== undefined && typeof lwt !== 'boolean')
    throw new Error('presence invalid lwt');
  if (!PRESENCE_STATES.includes(state))
    throw new Error('invalid presence state');
  normalizeBlockedReason(state, blockedReason);
  normalizeQueuePending(queuePending);
  if (typeof bootId !== 'string' || !bootId || bootId.length > 128)
    throw new Error('presence missing bootId');
  if (connId !== undefined) normalizeConnId(connId);
  if (!Number.isSafeInteger(seq) || seq < 0)
    throw new Error('presence invalid seq');
  const tsMs = Date.parse(ts);
  if (!Number.isFinite(tsMs))
    throw new Error('presence invalid ts');
  // Future-ts poison guard (tracker apply() repeats it for records
  // built without parse): >5min ahead of the receiver clock is
  // rejected outright, LWT included. opts.now is injectable for tests.
  const now = Number.isFinite(o.now) ? o.now : Date.now();
  if (tsMs - now > 5 * 60 * 1000)
    throw new Error('presence ts in future');
  // epoch/ttlMs feed tracker ordering and agent-state expiry: a
  // huge epoch would block every later real-epoch heartbeat, a
  // huge ttlMs would pin an agent state. Bound both.
  if (epoch !== undefined &&
      (!Number.isSafeInteger(epoch) || epoch < 0))
    throw new Error('presence invalid epoch');
  if (ttlMs !== undefined &&
      (!Number.isFinite(ttlMs) || ttlMs < 0 ||
       ttlMs > AGENT_TTL_CAP_MS))
    throw new Error('presence invalid ttlMs');
  if (supervisor !== undefined) normalizeSupervisor(supervisor);
  if (peerBinding !== undefined) normalizePeerBinding(peerBinding);
  if (endpoint !== undefined) normalizeEndpoint(endpoint);
  if (guardianSource !== undefined) normalizeGuardianSource(guardianSource);
  if (health !== undefined) normalizeHealth(health);
  if (presenceHeartbeatMs !== undefined) normalizePresenceHeartbeatMs(presenceHeartbeatMs);
  // Signed-content view: p is plain JSON data, so this rest copy
  // invokes no getters and preserves wire field order/extras.
  const { sig_b64, ...unsigned } = p;
  let verified = false;
  try {
    const sig = typeof sig_b64 === 'string'
      ? Buffer.from(sig_b64, 'base64') : null;
    verified = !!sig && sig.length === 64 &&
      c.verify(null, Buffer.from(JSON.stringify(unsigned)), senderEdPem,
        sig);
  } catch (e) { verified = false; } // malformed key: same fixed failure
  if (!verified)
    throw new Error('presence signature verify failed');
  return p;
}

// Tracks verified presence per member and evaluates display state.
// evaluate(): explicit signed offline -> offline immediately; LWT ->
// suspect/degraded only (last state kept); silence past suspectMs ->
// suspect (yellow, last state kept); past offlineMs -> offline with
// lastSeen for resident endpoints, degraded/unknown for mobile.
// Agent states past their TTL fall back to transport-only while
// heartbeats are fresh.
class PresenceTracker {
  constructor(opts = {}) {
    // Direct construction gets the same guard as configFromEnv
    // (batch G1, defense in depth: the daemon path is already
    // guarded, but a direct caller must not bypass it). Undefined
    // fields take defaults; a present value that is non-numeric,
    // non-finite or <= 0, or a pair that breaks suspect<offline
    // after clamping, falls back as a whole group to 90s/180s —
    // never a half-legal pair. Finite over-cap values clamp to
    // the F2 caps first (clamp-then-guard), so a legal over-cap
    // pair is kept at 450s/900s instead of falling back.
    // G38: array opts are rejected as opts (an array carrying
    // suspectMs/offlineMs properties no longer smuggles a custom
    // pair past the shape check), each field is read once, and a
    // throwing getter / revoked Proxy falls back as a whole
    // group — construction keeps its never-throw口径.
    let o = {};
    if (shapeOf(opts) === true) {
      try {
        o = snapshotFields(opts, ['suspectMs', 'offlineMs'],
          'PresenceTracker opts');
      } catch (e) { o = {}; }
    }
    let suspectMs = o.suspectMs === undefined
      ? DEFAULTS.suspectMs : o.suspectMs;
    let offlineMs = o.offlineMs === undefined
      ? DEFAULTS.offlineMs : o.offlineMs;
    const valid = (v) => typeof v === 'number' &&
      Number.isFinite(v) && v > 0;
    if (!valid(suspectMs) || !valid(offlineMs)) {
      suspectMs = DEFAULTS.suspectMs;
      offlineMs = DEFAULTS.offlineMs;
    } else {
      suspectMs = Math.min(suspectMs, SUSPECT_CAP_MS);
      offlineMs = Math.min(offlineMs, OFFLINE_CAP_MS);
      if (!(suspectMs < offlineMs)) {
        suspectMs = DEFAULTS.suspectMs;
        offlineMs = DEFAULTS.offlineMs;
      }
    }
    this.suspectMs = suspectMs;
    this.offlineMs = offlineMs;
    this.records = new Map(); // member -> record
  }
  // Returns true if accepted (fresher than what we had).
  apply(p, now = Date.now()) {
    // Direct-record poison guard (batch G9): apply() repeats the
    // parse bounds for records built without parsePresence. A
    // non-finite ts would store NaN lastSeen and every later
    // comparison would read false, pinning the record; an invalid
    // epoch (non-safe-integer/negative) would poison epoch
    // ordering the same way. Reject both. ttlMs is clamped to
    // [0, 24h] instead of rejected, matching setAgent, so a huge
    // ttlMs cannot pin an agent state past the parse bound.
    // G38: snapshot every field once and validate/normalize ALL
    // of them before any record is stored — judgment and the
    // stored record use the same locals. Previously a changing
    // getter stored an unvalidated epoch (999999, blocking every
    // later real heartbeat), a pinned seq, a from that disagreed
    // with the Map key, or a blocked state judged as 'ready';
    // state/presenceHeartbeatMs were not validated at all, so a
    // bogus state landed and evaluate() threw on the stored
    // presenceHeartbeatMs. Now state must be legal and
    // presenceHeartbeatMs is stored normalized (parse同界, plus
    // from/bootId/seq/connId/lwt), so evaluate() never throws on
    // a stored record. Every failure — malformed field, throwing
    // getter, revoked Proxy — returns false; apply never throws
    // and a rejected record leaves the previous one untouched.
    try {
    if (shapeOf(p) !== true) return false;
    const f = snapshotFields(p, ['from', 'bootId', 'connId', 'seq',
      'state', 'ts', 'epoch', 'ttlMs', 'blockedReason',
      'queuePending', 'supervisor', 'peerBinding', 'endpoint',
      'guardianSource', 'health', 'presenceHeartbeatMs', 'lwt'],
      'presence record');
    checkName(f.from);
    if (typeof f.bootId !== 'string' || !f.bootId ||
        f.bootId.length > 128) return false;
    if (!Number.isSafeInteger(f.seq) || f.seq < 0) return false;
    if (!PRESENCE_STATES.includes(f.state)) return false;
    if (f.lwt !== undefined && typeof f.lwt !== 'boolean')
      return false;
    const ts = Date.parse(f.ts);
    if (!Number.isFinite(ts)) return false;
    if (f.epoch !== undefined &&
        (!Number.isSafeInteger(f.epoch) || f.epoch < 0)) return false;
    const epoch = f.epoch || 0;
    const connId = normalizeConnId(f.connId);
    const blockedReason = normalizeBlockedReason(f.state,
      f.blockedReason);
    const queuePending = normalizeQueuePending(f.queuePending);
    const supervisor = normalizeSupervisor(f.supervisor);
    const peerBinding = normalizePeerBinding(f.peerBinding);
    const endpoint = normalizeEndpoint(f.endpoint);
    const guardianSource = normalizeGuardianSource(f.guardianSource);
    const health = normalizeHealth(f.health);
    const presenceHeartbeatMs =
      normalizePresenceHeartbeatMs(f.presenceHeartbeatMs);
    const ttlMs = clampAgentTtlMs(f.ttlMs);
    if (!Number.isFinite(now)) now = Date.now();
    const prev = this.records.get(f.from);
    // A ts far in the future would poison the record: lastSeen never
    // ages past suspect/offline and every real heartbeat after it is
    // rejected as older. Reject beyond 5min future skew (the doctor
    // clock-skew warn threshold; LWT included: a future lwtAt would
    // block the boot's later real LWT/heartbeat ordering the same
    // way). Skew within tolerance still lands and ages out in <=5min.
    if (ts - now > 5 * 60 * 1000) return false;
    if (f.lwt) {
      // LWT only marks SUSPECT (degraded), never offline: the same
      // boot may reconnect and heartbeat again. The will is signed at
      // connect time, so its ts predates that connection's heartbeats
      // by construction — freshness is judged by connId, not ts: only
      // the LWT of the connection last seen alive (same boot, same
      // connId) counts, however old its ts is. An old connection's
      // LWT after a reconnect heartbeat (new connId) is rejected, as
      // is a connId-era LWT/heartbeat pair where only one side has a
      // connId (cannot prove same connection). Legacy pairs with no
      // connId on either side keep the old ts rule. The LWT seq is
      // MAX_SAFE_INTEGER, so it is never stored as record seq — that
      // would block the boot's next real heartbeat.
      if (prev && prev.bootId !== f.bootId) return false;
      if (prev && (prev.connId || connId)) {
        if (!prev.connId || !connId || prev.connId !== connId)
          return false;
      } else if (prev && ts < prev.ts) return false;
      if (prev && prev.lwtAt && ts <= prev.lwtAt) return false;
      if (prev && epoch < (prev.epoch || 0)) return false;
      // Explicit record, no spread of prev: every stored field is
      // a validated local or the previous validated record's.
      this.records.set(f.from, { from: f.from, bootId: f.bootId,
        connId: prev ? prev.connId || null : connId,
        seq: prev ? prev.seq : 0,
        state: prev ? prev.state : 'unknown',
        ts: prev ? prev.ts : ts,
        // LWT-only (no prior heartbeat, e.g. retained will replay
        // after a restart): lastSeen stays null — the will ts is
        // the connect/signing time, not the last heartbeat, and
        // presenting it as lastSeen inflates the offline age.
        lastSeen: prev ? prev.lastSeen : null, epoch,
        ttlMs: prev ? prev.ttlMs || 0 : 0,
        blockedReason: prev ? prev.blockedReason : null,
        queuePending: prev ? prev.queuePending : null,
        supervisor: prev ? prev.supervisor || null : null,
        peerBinding: prev ? prev.peerBinding ?? null : null,
        endpoint: prev ? prev.endpoint : endpoint,
        guardianSource: prev ? prev.guardianSource ?? null
          : guardianSource,
        health: prev ? prev.health || null : null,
        presenceHeartbeatMs: prev ? prev.presenceHeartbeatMs
          : presenceHeartbeatMs,
        lwtAt: ts, lwtReceivedAt: now, deadBoot: null });
      return true;
    }
    if (prev && prev.bootId === f.bootId && f.seq <= prev.seq &&
        !(prev.lwtAt && ts > prev.ts)) return false;
    // Same boot, higher seq but older ts (clock step / delayed retained
    // copy): accepting it would regress lastSeen and could flip a live
    // member straight to offline. ts must not go backwards within a boot.
    if (prev && prev.bootId === f.bootId && ts < prev.ts) return false;
    if (prev && prev.bootId !== f.bootId && ts <= prev.ts) return false;
    // Epoch transition: once a current-epoch record exists, older-epoch
    // presence for that member is rejected (old topic cut over).
    if (prev && epoch < (prev.epoch || 0)) return false;
    this.records.set(f.from, { from: f.from, bootId: f.bootId,
      connId, seq: f.seq,
      state: f.state, ts, lastSeen: ts, epoch,
      ttlMs, blockedReason, queuePending, supervisor, peerBinding,
      endpoint, guardianSource, health,
      presenceHeartbeatMs, lwtAt: null, lwtReceivedAt: null,
      deadBoot: null });
    return true;
    } catch (e) { return false; }
  }
  // Roster leave: drop the presence record so a later rejoin's
  // fresh heartbeat (new boot, low seq) is not rejected against
  // the stale record. Read receipts (ReadTracker.byId) are a
  // separate record and are NOT touched here.
  forget(member) { return this.records.delete(member); }
  evaluate(member, now = Date.now()) {
    // G38: evaluate never throws on a stored record — apply()
    // stores only validated/normalized fields, and the reads
    // below stay defensive (non-finite now falls back to the
    // wall clock; an out-of-range stored presenceHeartbeatMs or
    // lastSeen degrades to the default/null instead of throwing
    // out of normalizePresenceHeartbeatMs/toISOString).
    if (!Number.isFinite(now)) now = Date.now();
    const r = this.records.get(member);
    if (!r) return { id: member, presence: 'unknown', suspect: false,
      degraded: false, degradedReason: null, endpoint: 'resident',
      health: null, lastSeen: null, lastSeenAgeMs: null, stale: true,
      queuePending: null, blockedReason: null,
      supervisor: null, supervisorStale: false, supervisorClockSkew: false,
        peerBinding: null, guardianSource: null, lwtReceivedAt: null };
    const age = Number.isFinite(r.lastSeen) ? now - r.lastSeen : Infinity;
    const endpoint = r.endpoint || 'resident';
    let presence = r.state, suspect = false;
    let degraded = false, degradedReason = null;
    if (r.state === 'unknown') {
      // G56: an LWT-only record ages by lwtReceivedAt (when the
      // will arrived), never lwtAt (signed at connect, possibly
      // long before death): resident past offlineMs -> offline,
      // mobile stays unknown, fresh LWT stays unknown/suspect.
      if (endpoint !== 'mobile' &&
          Number.isFinite(r.lwtReceivedAt) &&
          now - r.lwtReceivedAt > this.offlineMs) {
        presence = 'offline';
      } else { suspect = true; degraded = true;
        degradedReason = 'lwt-received'; }
    }
    else if (r.state !== 'offline') {
      if (age > this.offlineMs) {
        if (endpoint === 'mobile') {
          // Mobile endpoints sleep/roam: timeout is degraded/unknown,
          // never offline.
          presence = 'unknown'; suspect = true;
          degraded = true; degradedReason = 'mobile-timeout';
        } else presence = 'offline';
      } else if (age > this.suspectMs) suspect = true;
      else if (AGENT_STATES.includes(r.state) && r.ttlMs > 0 &&
               now - r.ts > r.ttlMs) presence = 'transport-only';
      if (r.lwtAt && presence !== 'offline') {
        suspect = true; degraded = true;
        degradedReason = degradedReason || 'lwt-received';
      }
    }
    const sup = r.supervisor || null;
    if (sup && sup.degraded && presence !== 'offline') {
      degraded = true;
      degradedReason = sup.degradedReason || degradedReason || 'supervisor-degraded';
    }
    if (r.health && r.health.degradedReason && presence !== 'offline' &&
        !degraded) { degraded = true; degradedReason = r.health.degradedReason; }
    // Stale = supervisor state file updatedAt older than 3 heartbeat
    // cycles (45s at the 15s default). Only updatedAt counts; no
    // reader-side timestamp may freshen it. Intentional stop is
    // distinct, never stale. Degraded (crash-loop slow-retry) is the
    // main state in the UI, stale secondary; gaveUp is legacy only.
    const updated = sup && sup.updatedAt ? Date.parse(sup.updatedAt) : NaN;
    // updatedAt is sampled at publish time (already up to one sup
    // heartbeat old) and only refreshed every presence interval, so
    // its normal age reaches presenceHeartbeatMs + sup heartbeat.
    // Stale threshold: presence interval + 3 sup heartbeats
    // (default 45s + 45s = 90s, aligned with suspectMs). Old peers
    // without the field fall back to the default interval.
    const phb = Number.isInteger(r.presenceHeartbeatMs) &&
      r.presenceHeartbeatMs >= 1000 && r.presenceHeartbeatMs <= 300000
      ? r.presenceHeartbeatMs : DEFAULTS.heartbeatMs;
    const staleMs = phb +
      3 * (sup && Number.isInteger(sup.heartbeatMs) && sup.heartbeatMs > 0
        ? Math.min(60000, Math.max(1000, sup.heartbeatMs)) : 15000);
    // A future updatedAt beyond clock tolerance (5s) must not mask
    // staleness: flag stale + clock skew instead of looking fresh
    // until wall-clock catches up.
    const clockSkew = Number.isFinite(updated) && updated - now > 5000;
    return { id: member, presence, suspect, degraded, degradedReason,
      endpoint,
      // G56: copies, not live references — a caller mutating the
      // returned supervisor/health (incl. lastExit) must not
      // poison the stored record or the next evaluate().
      health: r.health ? { ...r.health } : null,
      lastSeen: Number.isFinite(r.lastSeen)
        ? new Date(r.lastSeen).toISOString() : null,
      lastSeenAgeMs: Number.isFinite(r.lastSeen)
        ? Math.max(0, now - r.lastSeen) : null,
      // Stale = no heartbeat within suspectMs (or explicit offline):
      // status consumers flag a silent peer without re-deriving TTLs.
      stale: presence === 'offline' || !(age <= this.suspectMs),
      queuePending: presence === 'offline' ? null : r.queuePending,
      blockedReason: presence === 'blocked' ? r.blockedReason : null,
      supervisor: sup ? { ...sup,
        lastExit: sup.lastExit ? { ...sup.lastExit } : null } : null,
      supervisorClockSkew: clockSkew,
      supervisorStale: !!sup && sup.supervised && !sup.intentionalStop &&
        (clockSkew || !(now - updated <= staleMs)),
      peerBinding: r.peerBinding ?? null,
      guardianSource: r.guardianSource ?? null,
      lwtReceivedAt: Number.isFinite(r.lwtReceivedAt)
        ? new Date(r.lwtReceivedAt).toISOString() : null,
      epoch: r.epoch };
  }
  snapshot(members, now = Date.now()) {
    return members.map(m => this.evaluate(m, now));
  }
}

// Publisher side state for one daemon boot.
class PresencePublisher {
  constructor(opts) {
    // G29 point 6, chosen口径: malformed opts throw explicitly
    // (fixed wording, no echo) instead of falling back to defaults
    // — a publisher built on a malformed room/epoch/callback would
    // otherwise sign heartbeats peers reject. Omitted optional
    // fields keep their defaults; docs record this choice.
    // G38: snapshot each opts field once (destructuring read each
    // once but let a throwing getter surface its original error);
    // unreadable is a fixed TypeError naming the field.
    if (shapeOf(opts) !== true)
      throw new TypeError('PresencePublisher opts must be an object');
    const { self, room, epoch, selfEd, queuePending, supervisor,
      peerBinding, endpoint, guardianSource, health, heartbeatMs } =
      snapshotFields(opts, ['self', 'room', 'epoch', 'selfEd',
        'queuePending', 'supervisor', 'peerBinding', 'endpoint',
        'guardianSource', 'health', 'heartbeatMs'],
        'PresencePublisher opts');
    const callback = (name, v) => {
      if (v === undefined || v === null) return null;
      if (typeof v !== 'function')
        throw new TypeError(
          'PresencePublisher ' + name + ' must be a function');
      return v;
    };
    this.self = checkName(self);
    this.room = checkRoom(room);
    this.epoch = epoch === undefined || epoch === null
      ? 0 : checkEpoch(epoch);
    this.selfEd = selfEd;
    this.bootId = c.randomUUID();
    // Connection generation: starts with the first connection; the
    // daemon calls newConnection() before signing the will for each
    // reconnect, so will + that connection's heartbeats share connId.
    this.connId = c.randomUUID();
    this.seq = 0;
    this.queuePending = callback('queuePending', queuePending) ||
      (() => null);
    this.supervisor = callback('supervisor', supervisor);
    this.peerBinding = callback('peerBinding', peerBinding);
    this.endpoint = normalizeEndpoint(endpoint);
    this.guardianSource = normalizeGuardianSource(guardianSource);
    this.health = callback('health', health);
    this.heartbeatMs = normalizePresenceHeartbeatMs(heartbeatMs);
    this.agent = null; // {state, blockedReason, expiresAt}
  }
  // Rotate the connection generation. Call BEFORE willPayload() for
  // a new (re)connection; heartbeats after that carry the new connId,
  // so the previous connection's LWT no longer matches the tracker.
  newConnection() { this.connId = c.randomUUID(); return this.connId; }
  setAgent(state, opts = {}, now = Date.now()) {
    if (state === null || state === 'transport-only') { this.agent = null; return; }
    if (!AGENT_STATES.includes(state))
      throw new Error('agent presence must be ready|working|blocked|transport-only');
    // Same strictness as signPresence: a whitespace-only reason must
    // fail here at set time, not silently kill heartbeats at payload().
    // G38: snapshot opts once; a throwing getter is a fixed
    // TypeError naming the field. Non-object opts (incl. null and
    // arrays) keep the tolerant empty read; a revoked Proxy does not.
    if (shapeOf(opts) === null)
      throw new TypeError('setAgent opts unreadable');
    const o = shapeOf(opts) === true
      ? snapshotFields(opts, ['blockedReason', 'ttlMs'], 'setAgent opts')
      : {};
    const blockedReason = normalizeBlockedReason(state, o.blockedReason);
    // ttlMs arrives straight from daemon IPC: non-finite/<=0 takes
    // the 5min default, over-cap clamps to 24h (batch G9) so the
    // signed heartbeat stays inside the bound peers enforce at
    // parse. A non-finite now would pin expiresAt at NaN/Infinity.
    const ttlMs = clampAgentTtlMs(o.ttlMs) || AGENT_TTL_DEFAULT_MS;
    const at = Number.isFinite(now) ? now : Date.now();
    this.agent = { state, blockedReason,
      ttlMs, expiresAt: at + ttlMs };
  }
  currentState(now = Date.now()) {
    if (this.agent && now < this.agent.expiresAt) return this.agent;
    this.agent = null;
    return { state: 'transport-only', blockedReason: null, ttlMs: 0 };
  }
  payload(now = Date.now()) {
    const cur = this.currentState(now);
    return signPresence({ room: this.room, epoch: this.epoch,
      from: this.self, bootId: this.bootId, connId: this.connId,
      seq: ++this.seq, state: cur.state, ts: new Date(now).toISOString(),
      ttlMs: cur.ttlMs || 0, blockedReason: cur.blockedReason,
      queuePending: this.queuePending(),
      supervisor: this.supervisor ? this.supervisor(now) : null,
      peerBinding: this.peerBinding ? this.peerBinding() : null,
      endpoint: this.endpoint, guardianSource: this.guardianSource,
      health: this.health ? this.health() : null,
      presenceHeartbeatMs: this.heartbeatMs },
      this.selfEd);
  }
  willPayload(now = Date.now()) {
    return signPresence({ room: this.room, epoch: this.epoch,
      from: this.self, bootId: this.bootId, connId: this.connId,
      seq: Number.MAX_SAFE_INTEGER, state: 'offline',
      ts: new Date(now).toISOString(), endpoint: this.endpoint,
      guardianSource: this.guardianSource, lwt: true }, this.selfEd);
  }
  offlinePayload(now = Date.now(), supervisorOverride) {
    return signPresence({ room: this.room, epoch: this.epoch,
      from: this.self, bootId: this.bootId, connId: this.connId,
      seq: ++this.seq, state: 'offline', ts: new Date(now).toISOString(),
      supervisor: supervisorOverride !== undefined ? supervisorOverride
        : (this.supervisor ? this.supervisor(now) : null),
      peerBinding: this.peerBinding ? this.peerBinding() : null,
      endpoint: this.endpoint, guardianSource: this.guardianSource,
      health: this.health ? this.health() : null,
      presenceHeartbeatMs: this.heartbeatMs },
      this.selfEd);
  }
}

module.exports = { PRESENCE_STATES, AGENT_STATES, ENDPOINTS, GUARDIAN_SOURCES, DEFAULTS,
  presenceTopic, configFromEnv, signPresence, parsePresence,
  PresenceTracker, PresencePublisher, normalizeSupervisor, normalizeConnId,
  normalizePeerBinding, normalizeEndpoint, normalizeGuardianSource, normalizeHealth,
  normalizeQueuePending, normalizeBlockedReason };
