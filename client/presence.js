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

const PRESENCE_STATES = ['offline', 'transport-only', 'ready', 'working', 'blocked'];
const ENDPOINTS = ['resident', 'mobile'];
const GUARDIAN_SOURCES = ['systemd-system', 'systemd-user', 'launchd', 'windows-service', 'manual', 'unknown'];
const AGENT_STATES = ['ready', 'working', 'blocked'];
const DEFAULTS = { heartbeatMs: 45000, suspectMs: 90000, offlineMs: 180000 };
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
// room: a string, or empty (null/undefined/'') for the no-room case.
function checkRoom(room) {
  if (room === null || room === undefined || room === '') return null;
  if (typeof room !== 'string')
    throw new TypeError('room must be a string or empty');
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
function endpointFromEnv(env) {
  const raw = env.MB_ENDPOINT;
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
  if (!isObj(env)) env = {};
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
  if (typeof sup !== 'object' || Array.isArray(sup))
    throw new Error('invalid supervisor status');
  const count = (v) => {
    if (v === null || v === undefined) return null;
    if (!Number.isInteger(v) || v < 0)
      throw new Error('invalid supervisor restart count');
    return v;
  };
  const stamp = (v) => {
    if (v === null || v === undefined) return null;
    if (!Number.isFinite(Date.parse(v)))
      throw new Error('invalid supervisor timestamp');
    return new Date(v).toISOString();
  };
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
    const e = sup.lastExit;
    if (typeof e !== 'object' || Array.isArray(e))
      throw new Error('invalid supervisor lastExit');
    lastExit = { at: stamp(e.at),
      code: Number.isInteger(e.code) ? e.code : null,
      signal: typeof e.signal === 'string' && e.signal ? e.signal : null };
  }
  return { supervised: !!sup.supervised,
    consecutiveRestarts: count(sup.consecutiveRestarts),
    totalRestarts: count(sup.totalRestarts),
    // gaveUp is legacy (pre-guardian supervisors gave up permanently);
    // the guardian never does — degraded + reason replaces it.
    gaveUp: !!sup.gaveUp,
    degraded: !!sup.degraded,
    degradedReason: typeof sup.degradedReason === 'string' && sup.degradedReason
      ? sup.degradedReason.slice(0, 300) : null,
    intentionalStop: !!sup.intentionalStop,
    stopReason: typeof sup.stopReason === 'string' && sup.stopReason
      ? sup.stopReason : null,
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
function guardianSourceFromEnv(env) {
  const v = env.MB_GUARDIAN_SOURCE || null;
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
  if (typeof h !== 'object' || Array.isArray(h))
    throw new Error('invalid health');
  const stamp = (v) => {
    if (v === null || v === undefined) return null;
    if (!Number.isFinite(Date.parse(v))) throw new Error('invalid health timestamp');
    return new Date(v).toISOString();
  };
  const count = (v) => {
    if (v === null || v === undefined) return 0;
    if (!Number.isInteger(v) || v < 0) throw new Error('invalid health count');
    return v;
  };
  return { brokerConnected: !!h.brokerConnected,
    subscribed: !!h.subscribed,
    endpoint: normalizeEndpoint(h.endpoint),
    connectedSince: stamp(h.connectedSince),
    subscribedSince: stamp(h.subscribedSince),
    disconnectedSince: stamp(h.disconnectedSince),
    reconnectAttempts: count(h.reconnectAttempts),
    lastAckAt: stamp(h.lastAckAt),
    lastPresenceAt: stamp(h.lastPresenceAt),
    degradedReason: typeof h.degradedReason === 'string' && h.degradedReason
      ? h.degradedReason.slice(0, 300) : null,
    lastDisconnectedSince: stamp(h.lastDisconnectedSince),
    lastOutageMs: Number.isFinite(h.lastOutageMs) ? Math.round(h.lastOutageMs) : null,
    lastReconnectAttempts: count(h.lastReconnectAttempts),
    // Cumulative observability (#99 HealthTracker): carried through
    // presence so peers/owner can see it; old peers omit -> 0.
    disconnectCount: count(h.disconnectCount),
    totalOutageMs: count(h.totalOutageMs),
    updatedAt: stamp(h.updatedAt),
    monotonicMs: Number.isFinite(h.monotonicMs) ? Math.round(h.monotonicMs) : null };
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
  if (!Number.isInteger(v) || v < 0)
    throw new Error('invalid queuePending');
  return v;
}

// blockedReason: non-empty string iff blocked; cleared to null otherwise
// so a stale reason never survives unblocking.
function normalizeBlockedReason(state, v) {
  if (state === 'blocked') {
    if (typeof v !== 'string' || !v.trim())
      throw new Error('blocked presence requires blockedReason');
    return v;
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
  if (!isObj(fields))
    throw new TypeError('presence fields must be an object');
  const room = checkRoom(fields.room);
  const epoch = fields.epoch === undefined || fields.epoch === null
    ? 0 : checkEpoch(fields.epoch);
  if (typeof fields.bootId !== 'string' || !fields.bootId)
    throw new TypeError('presence bootId must be a non-empty string');
  if (!Number.isSafeInteger(fields.seq) || fields.seq < 0)
    throw new TypeError('presence seq must be a non-negative integer');
  if (typeof fields.ts !== 'string' ||
      !Number.isFinite(Date.parse(fields.ts)))
    throw new TypeError('presence ts must be a date string');
  const ttlMs = fields.ttlMs === undefined || fields.ttlMs === null
    ? 0 : fields.ttlMs;
  if (!Number.isFinite(ttlMs) || ttlMs < 0 || ttlMs > AGENT_TTL_CAP_MS)
    throw new TypeError('presence ttlMs out of range');
  if (fields.lwt !== undefined && typeof fields.lwt !== 'boolean')
    throw new TypeError('presence lwt must be a boolean');
  const obj = {
    v: 1, kind: 'presence',
    room, epoch,
    from: checkName(fields.from), bootId: fields.bootId,
    connId: normalizeConnId(fields.connId),
    seq: fields.seq, state: fields.state,
    ts: fields.ts, ttlMs,
    blockedReason: normalizeBlockedReason(fields.state, fields.blockedReason),
    queuePending: normalizeQueuePending(fields.queuePending),
    supervisor: normalizeSupervisor(fields.supervisor),
    peerBinding: normalizePeerBinding(fields.peerBinding),
    endpoint: normalizeEndpoint(fields.endpoint),
    guardianSource: normalizeGuardianSource(fields.guardianSource),
    health: normalizeHealth(fields.health),
    presenceHeartbeatMs: normalizePresenceHeartbeatMs(fields.presenceHeartbeatMs),
    lwt: !!fields.lwt,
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
  if (!isObj(opts))
    throw new TypeError('presence opts must be an object');
  if (opts.expectFrom !== undefined && opts.expectFrom !== null) {
    try { checkName(opts.expectFrom); } catch (e) {
      throw new TypeError('presence opts.expectFrom must be a member name');
    }
  }
  const expectRoom = checkRoom(opts.room);
  if (opts.now !== undefined && !Number.isFinite(opts.now))
    throw new TypeError('presence opts.now must be a finite number');
  if (typeof text !== 'string')
    throw new TypeError('presence payload must be a string');
  if (text.length > 16384)
    throw new Error('presence payload too large');
  let p;
  try { p = JSON.parse(text); } catch (e) { throw new Error('presence not JSON'); }
  if (!isObj(p) || p.v !== 1 || p.kind !== 'presence')
    throw new Error('not a presence payload');
  checkName(p.from);
  if (opts.expectFrom && p.from !== opts.expectFrom)
    throw new Error('presence from mismatch');
  if (p.room !== undefined && p.room !== null &&
      typeof p.room !== 'string')
    throw new Error('presence invalid room');
  if ((p.room || null) !== expectRoom)
    throw new Error('presence room mismatch');
  if (p.lwt !== undefined && typeof p.lwt !== 'boolean')
    throw new Error('presence invalid lwt');
  if (!PRESENCE_STATES.includes(p.state))
    throw new Error('invalid presence state');
  normalizeBlockedReason(p.state, p.blockedReason);
  normalizeQueuePending(p.queuePending);
  if (typeof p.bootId !== 'string' || !p.bootId)
    throw new Error('presence missing bootId');
  if (p.connId !== undefined) normalizeConnId(p.connId);
  if (!Number.isSafeInteger(p.seq) || p.seq < 0)
    throw new Error('presence invalid seq');
  if (!Number.isFinite(Date.parse(p.ts)))
    throw new Error('presence invalid ts');
  // Future-ts poison guard (tracker apply() repeats it for records
  // built without parse): >5min ahead of the receiver clock is
  // rejected outright, LWT included. opts.now is injectable for tests.
  const now = Number.isFinite(opts.now) ? opts.now : Date.now();
  if (Date.parse(p.ts) - now > 5 * 60 * 1000)
    throw new Error('presence ts in future');
  // epoch/ttlMs feed tracker ordering and agent-state expiry: a
  // huge epoch would block every later real-epoch heartbeat, a
  // huge ttlMs would pin an agent state. Bound both.
  if (p.epoch !== undefined &&
      (!Number.isSafeInteger(p.epoch) || p.epoch < 0))
    throw new Error('presence invalid epoch');
  if (p.ttlMs !== undefined &&
      (!Number.isFinite(p.ttlMs) || p.ttlMs < 0 ||
       p.ttlMs > AGENT_TTL_CAP_MS))
    throw new Error('presence invalid ttlMs');
  if (p.supervisor !== undefined) normalizeSupervisor(p.supervisor);
  if (p.peerBinding !== undefined) normalizePeerBinding(p.peerBinding);
  if (p.endpoint !== undefined) normalizeEndpoint(p.endpoint);
  if (p.guardianSource !== undefined) normalizeGuardianSource(p.guardianSource);
  if (p.health !== undefined) normalizeHealth(p.health);
  if (p.presenceHeartbeatMs !== undefined) normalizePresenceHeartbeatMs(p.presenceHeartbeatMs);
  const { sig_b64, ...unsigned } = p;
  let verified = false;
  try {
    verified = typeof sig_b64 === 'string' &&
      Buffer.from(sig_b64, 'base64').length === 64 &&
      c.verify(null, Buffer.from(JSON.stringify(unsigned)), senderEdPem,
        Buffer.from(sig_b64, 'base64'));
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
    const o = opts && typeof opts === 'object' ? opts : {};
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
    if (!p || typeof p !== 'object') return false;
    const ts = Date.parse(p.ts);
    if (!Number.isFinite(ts)) return false;
    if (p.epoch !== undefined &&
        (!Number.isSafeInteger(p.epoch) || p.epoch < 0)) return false;
    const prev = this.records.get(p.from);
    // A ts far in the future would poison the record: lastSeen never
    // ages past suspect/offline and every real heartbeat after it is
    // rejected as older. Reject beyond 5min future skew (the doctor
    // clock-skew warn threshold; LWT included: a future lwtAt would
    // block the boot's later real LWT/heartbeat ordering the same
    // way). Skew within tolerance still lands and ages out in <=5min.
    if (ts - now > 5 * 60 * 1000) return false;
    if (p.lwt) {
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
      if (prev && prev.bootId !== p.bootId) return false;
      if (prev && (prev.connId || p.connId)) {
        if (!prev.connId || !p.connId || prev.connId !== p.connId)
          return false;
      } else if (prev && ts < prev.ts) return false;
      if (prev && prev.lwtAt && ts <= prev.lwtAt) return false;
      if (prev && (p.epoch || 0) < (prev.epoch || 0)) return false;
      this.records.set(p.from, { ...prev, from: p.from, bootId: p.bootId,
        connId: prev ? prev.connId || null : p.connId || null,
        seq: prev ? prev.seq : 0,
        state: prev ? prev.state : 'unknown',
        ts: prev ? prev.ts : ts,
        lastSeen: prev ? prev.lastSeen : ts, epoch: p.epoch || 0,
        ttlMs: prev ? prev.ttlMs || 0 : 0,
        blockedReason: prev ? prev.blockedReason : null,
        queuePending: prev ? prev.queuePending : null,
        supervisor: prev ? prev.supervisor || null : null,
        peerBinding: prev ? prev.peerBinding ?? null : null,
        endpoint: prev ? prev.endpoint : normalizeEndpoint(p.endpoint),
        guardianSource: prev ? prev.guardianSource ?? null
          : normalizeGuardianSource(p.guardianSource),
        health: prev ? prev.health || null : null,
        presenceHeartbeatMs: prev ? prev.presenceHeartbeatMs : undefined,
        lwtAt: ts, deadBoot: null });
      return true;
    }
    if (prev && prev.bootId === p.bootId && p.seq <= prev.seq &&
        !(prev.lwtAt && ts > prev.ts)) return false;
    // Same boot, higher seq but older ts (clock step / delayed retained
    // copy): accepting it would regress lastSeen and could flip a live
    // member straight to offline. ts must not go backwards within a boot.
    if (prev && prev.bootId === p.bootId && ts < prev.ts) return false;
    if (prev && prev.bootId !== p.bootId && ts <= prev.ts) return false;
    // Epoch transition: once a current-epoch record exists, older-epoch
    // presence for that member is rejected (old topic cut over).
    if (prev && (p.epoch || 0) < (prev.epoch || 0)) return false;
    this.records.set(p.from, { from: p.from, bootId: p.bootId,
      connId: p.connId || null, seq: p.seq,
      state: p.state, ts, lastSeen: ts, epoch: p.epoch || 0,
      ttlMs: clampAgentTtlMs(p.ttlMs),
      blockedReason: normalizeBlockedReason(p.state, p.blockedReason),
      queuePending: normalizeQueuePending(p.queuePending),
      supervisor: normalizeSupervisor(p.supervisor),
      peerBinding: normalizePeerBinding(p.peerBinding),
      endpoint: normalizeEndpoint(p.endpoint),
      guardianSource: normalizeGuardianSource(p.guardianSource),
      health: normalizeHealth(p.health),
      presenceHeartbeatMs: p.presenceHeartbeatMs, lwtAt: null, deadBoot: null });
    return true;
  }
  // Roster leave: drop the presence record so a later rejoin's
  // fresh heartbeat (new boot, low seq) is not rejected against
  // the stale record. Read receipts (ReadTracker.byId) are a
  // separate record and are NOT touched here.
  forget(member) { return this.records.delete(member); }
  evaluate(member, now = Date.now()) {
    const r = this.records.get(member);
    if (!r) return { id: member, presence: 'unknown', suspect: false,
      degraded: false, degradedReason: null, endpoint: 'resident',
      health: null, lastSeen: null, queuePending: null, blockedReason: null,
      supervisor: null, supervisorStale: false, supervisorClockSkew: false,
        peerBinding: null, guardianSource: null };
    const age = now - r.lastSeen;
    const endpoint = r.endpoint || 'resident';
    let presence = r.state, suspect = false;
    let degraded = false, degradedReason = null;
    if (r.state === 'unknown') { suspect = true; degraded = true;
      degradedReason = 'lwt-received'; }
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
    const staleMs = normalizePresenceHeartbeatMs(r.presenceHeartbeatMs) +
      3 * (sup && Number.isInteger(sup.heartbeatMs) && sup.heartbeatMs > 0
        ? Math.min(60000, Math.max(1000, sup.heartbeatMs)) : 15000);
    // A future updatedAt beyond clock tolerance (5s) must not mask
    // staleness: flag stale + clock skew instead of looking fresh
    // until wall-clock catches up.
    const clockSkew = Number.isFinite(updated) && updated - now > 5000;
    return { id: member, presence, suspect, degraded, degradedReason,
      endpoint, health: r.health || null,
      lastSeen: new Date(r.lastSeen).toISOString(),
      queuePending: presence === 'offline' ? null : r.queuePending,
      blockedReason: presence === 'blocked' ? r.blockedReason : null,
      supervisor: sup,
      supervisorClockSkew: clockSkew,
      supervisorStale: !!sup && sup.supervised && !sup.intentionalStop &&
        (clockSkew || !(now - updated <= staleMs)),
      peerBinding: r.peerBinding ?? null,
      guardianSource: r.guardianSource ?? null,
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
    if (!isObj(opts))
      throw new TypeError('PresencePublisher opts must be an object');
    const { self, room, epoch, selfEd, queuePending, supervisor,
      peerBinding, endpoint, guardianSource, health, heartbeatMs } = opts;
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
    const o = opts && typeof opts === 'object' ? opts : {};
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
