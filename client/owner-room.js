// Owner as a formal group-room member (PROTOCOL §7/§8).
// BB decisions: ownerAck defaults false (watch never ACKs, never blocks
// agents), a verified owner-signed message is an instruction without
// second confirmation, owner generates keys on owner's own computer
// (joinOwner). Role affects semantics only, not encryption: owner is
// in MB_MEMBERS and receives group-key wraps like any member; join/
// leave rotates, so owner cannot read before joining / after leaving.
// Per-member ACK: sender tracks which members acked each message;
// owner excluded from required set unless ownerAck:true.
// Read receipts (§5.1): owner watch sends none by default (watching
// stays silent); MB_OWNER_READ=1 / opts.ownerRead enables, and the
// global MB_READ_RECEIPTS=0 still overrides. Group read count via
// ReadTracker (read.js), owner excluded unless includeOwner.
const c = require('crypto');
const { envBool } = require('./env-int');
const { openGroup, prepareGroupSend, handleGroupEnvelope, groupAckText, groupReadText } = require('./groupwire');
const { joinOwner } = require('./owner');
const { ReadTracker, readReceiptsEnabled } = require('./read');
const { checkName } = require('./crypto');

const isOpts = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const strOr = (v, dflt) => (typeof v === 'string' && v ? v : dflt);

class MemberAckTracker {
  constructor(members, opts = {}) {
    // Direct-construction guards (批G16): malformed members/opts are
    // a caller bug (TypeError), dirty member entries are filtered +
    // deduped so they cannot crash or widen the required set.
    if (!Array.isArray(members))
      throw new TypeError('MemberAckTracker: members array required');
    if (!isOpts(opts))
      throw new TypeError('MemberAckTracker: opts object required');
    const self = strOr(opts.self, null);
    const owner = strOr(opts.owner, 'owner');
    // Strict === true: a truthy string like 'false' must not make
    // the owner a required ACKer.
    const ownerAck = opts.ownerAck === true;
    this.self = self; this.owner = owner; this.ownerAck = ownerAck;
    const clean = [...new Set(members.filter(m => typeof m === 'string' && m))];
    this.required = clean.filter(m => m !== self && (ownerAck || m !== owner));
    this.acked = new Set();
  }
  record(from) { if (this.required.includes(from)) this.acked.add(from); return this.status(); }
  status() {
    const pending = this.required.filter(m => !this.acked.has(m));
    return { acked: [...this.acked], pending, complete: pending.length === 0 };
  }
}

// G48: snapshot each whitelisted field exactly once (throwing
// getter = fixed TypeError, original never echoed); never spread
// env, so unrelated getters cannot fire or widen the config.
function snapFields(obj, fields, label) {
  const out = {};
  for (const f of fields) {
    try { out[f] = obj[f]; }
    catch { throw new TypeError(label + ': ' + f + ' 配置读取失败'); }
  }
  return out;
}
const ENV_FIELDS = ['MB_ROOM', 'MB_MEMBERS', 'MB_GROUP_FILE',
  'MB_GROUP_ROTATE', 'MB_OWNER', 'MB_OWNER_KEYS_DIR', 'MB_KEYS_DIR',
  'MB_OWNER_ACK', 'MB_OWNER_READ', 'MB_READ_RECEIPTS'];
const OPT_FIELDS = ['name', 'keysDir', 'room', 'members',
  'ownerAck', 'ownerRead'];
const MAX_MEMBERS = 256;
// G48①: members present (opts or env) is strictly validated from a
// one-time snapshot: array elements / string tokens must be exact
// member names (no comma injection, no whitespace difference);
// present-but-invalid or empty is a fixed TypeError, never a
// silent fallback to env that widens the approved set.
function strictMembers(raw) {
  let names;
  if (Array.isArray(raw)) {
    let len;
    try { len = raw.length; } catch { len = -1; }
    if (!Number.isSafeInteger(len) || len < 1 || len > MAX_MEMBERS)
      throw new TypeError('openOwnerRoom: members invalid');
    names = [];
    for (let i = 0; i < len; i++) {
      let v;
      try { v = raw[i]; } catch { v = null; }
      names.push(v);
    }
  } else if (typeof raw === 'string' && raw) {
    names = raw.split(',');
    if (names.length > MAX_MEMBERS)
      throw new TypeError('openOwnerRoom: members invalid');
  } else {
    throw new TypeError('openOwnerRoom: members invalid');
  }
  const out = [];
  for (const n of names) {
    if (typeof n !== 'string' || !n || n.includes(',') ||
        n.trim() !== n)
      throw new TypeError('openOwnerRoom: members invalid');
    try { checkName(n); }
    catch { throw new TypeError('openOwnerRoom: members invalid'); }
    if (!out.includes(n)) out.push(n);
  }
  if (!out.length) throw new TypeError('openOwnerRoom: members invalid');
  return out;
}

function openOwnerRoom(env = process.env, opts = {}) {
  // Fail loud on malformed env/opts (批G16, same path logic as G15):
  // a wrong keys/room path is worse than a crash. Non-string option
  // values count as unset, never stringified into a path or name.
  if (!isOpts(env)) throw new TypeError('openOwnerRoom: env object required');
  if (!isOpts(opts)) throw new TypeError('openOwnerRoom: opts object required');
  // G48②: whitelist-snapshot env/opts and validate everything
  // (room/members/name/keysDir) BEFORE joinOwner touches disk, so
  // a bad config never leaves an orphan owner private key behind.
  const e = snapFields(env, ENV_FIELDS, 'openOwnerRoom env');
  const o = snapFields(opts, OPT_FIELDS, 'openOwnerRoom opts');
  const name = strOr(o.name, null) || strOr(e.MB_OWNER, null) || 'owner';
  try { checkName(name); }
  catch { throw new TypeError('openOwnerRoom: name invalid'); }
  const keysDir = strOr(o.keysDir, null) ||
    strOr(e.MB_OWNER_KEYS_DIR, null) || strOr(e.MB_KEYS_DIR, null);
  if (!keysDir) throw new Error('MB_KEYS_DIR required');
  const room = strOr(o.room, null) || strOr(e.MB_ROOM, null);
  if (!room) throw new Error('MB_ROOM required for owner room');
  // G56: '-' reserved (presence no-room sentinel); reject here,
  // before joinOwner touches disk, not downstream in openGroup.
  if (room === '-' || !/^[A-Za-z0-9_-]{1,64}$/.test(room))
    throw new TypeError('openOwnerRoom: room invalid');
  let members = null;
  if (o.members !== undefined) members = strictMembers(o.members);
  else if (e.MB_MEMBERS !== undefined && e.MB_MEMBERS !== '')
    members = strictMembers(e.MB_MEMBERS);
  if (members && !members.includes(name))
    throw new TypeError('openOwnerRoom: members must include self');
  const rotate = typeof e.MB_GROUP_ROTATE === 'string'
    ? (e.MB_GROUP_ROTATE || null) : null;
  if (rotate && !['init', 'join', 'leave', 'periodic', 'compromise']
      .includes(rotate))
    throw new TypeError('openOwnerRoom: MB_GROUP_ROTATE invalid');
  const roomEnv = { MB_ROOM: room };
  if (members) roomEnv.MB_MEMBERS = members.join(',');
  if (typeof e.MB_GROUP_FILE === 'string' && e.MB_GROUP_FILE)
    roomEnv.MB_GROUP_FILE = e.MB_GROUP_FILE;
  if (rotate) roomEnv.MB_GROUP_ROTATE = rotate;
  const boolEnv = { MB_OWNER_ACK: e.MB_OWNER_ACK,
    MB_OWNER_READ: e.MB_OWNER_READ,
    MB_READ_RECEIPTS: e.MB_READ_RECEIPTS };
  const readReceipts = readReceiptsEnabled(boolEnv);
  const ownerAck = o.ownerAck === true ||
    envBool(boolEnv, 'MB_OWNER_ACK', false);
  const ownerRead = readReceipts && (o.ownerRead === true ||
    envBool(boolEnv, 'MB_OWNER_READ', false));
  // joinOwner last: every validation above passed.
  const identity = joinOwner({ keysDir, name }); // generates only on owner machine if absent
  const ctx = openGroup(roomEnv, { keysDir, self: name });
  return { name, keysDir, identity, ctx, ownerAck, readReceipts, ownerRead };
}

// Watch: handle inbound, return decrypted msg/distribution; ACK only
// if ownerAck enabled, read receipt only if ownerRead enabled (room
// messages only). Default read-only: ackText and readText null. An
// inbound ACK/read receipt never gets either in return.
function requireRoom(room, fn) {
  if (!room || typeof room !== 'object' || !room.ctx ||
      typeof room.ctx !== 'object')
    throw new TypeError(fn + ': room with ctx required');
}
function ownerWatch(room, envelope) {
  // G48④: snapshot ctx/ownerAck/ownerRead/envelope id once, before
  // handling; ack/read only on === true (a 'false' string must not
  // send), and control text is built from the frozen {id} snapshot,
  // never a re-read of the live envelope.
  if (!room || typeof room !== 'object')
    throw new TypeError('ownerWatch: room with ctx required');
  const snap = snapFields(room, ['ctx', 'ownerAck', 'ownerRead'],
    'ownerWatch room');
  if (!snap.ctx || typeof snap.ctx !== 'object')
    throw new TypeError('ownerWatch: room with ctx required');
  let envId;
  try { envId = envelope && typeof envelope === 'object'
    ? envelope.id : undefined; }
  catch { throw new TypeError('ownerWatch: envelope id unreadable'); }
  const frozenEnv = Object.freeze({ id: envId });
  const r = handleGroupEnvelope(snap.ctx, envelope);
  let ackText = null, readText = null;
  if (snap.ownerAck === true && (r.kind === 'msg' || r.kind === 'group-key' || r.kind === 'group-key-stale'))
    ackText = groupAckText(snap.ctx, frozenEnv);
  if (snap.ownerRead === true && r.kind === 'msg')
    readText = groupReadText(snap.ctx, frozenEnv);
  return { ...r, ackText, readText, isOwnerInstruction: false };
}

// Send group-encrypted instruction. Explicit call = owner's choice;
// receivers accept on signature alone (no second confirmation).
function ownerSend(room, text, opts = {}) {
  requireRoom(room, 'ownerSend');
  if (!isOpts(opts)) throw new TypeError('ownerSend: opts object required');
  // Owner instructions are never empty (批G16): trim only judges
  // emptiness, the body itself is sent verbatim.
  if (typeof text !== 'string' || !text.trim())
    throw new TypeError('ownerSend: non-empty text required');
  const prepared = prepareGroupSend(room.ctx, text, opts);
  const members = room.ctx.ring.members.length ? room.ctx.ring.members
    : (room.ctx.configuredMembers || []);
  const tracker = new MemberAckTracker(members,
    { self: room.name, owner: room.name, ownerAck: true });
  const readTracker = new ReadTracker(members, { self: room.name });
  const envelopes = prepared.distributions.map((t, i) =>
    ({ from: room.name, id: prepared.distributionIds[i], ts: new Date().toISOString(), text: t }));
  if (prepared.text) envelopes.push(
    { from: room.name, id: prepared.id, ts: new Date().toISOString(), text: prepared.text });
  return { ...prepared, envelopes, tracker, readTracker };
}

// Agent side: is this a verified owner instruction? handleGroupEnvelope
// already verified signature + approved membership; forwarded/quoted
// text inside another member's message does not count.
function isOwnerInstruction(result, owner = 'owner') {
  // Predicate fails closed (批G16): malformed result/owner -> false.
  const name = strOr(owner, 'owner');
  return !!result && typeof result === 'object' &&
    result.kind === 'msg' && result.from === name;
}

module.exports = { MemberAckTracker, ReadTracker, openOwnerRoom, ownerWatch, ownerSend, isOwnerInstruction };
