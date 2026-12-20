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

function openOwnerRoom(env = process.env, opts = {}) {
  // Fail loud on malformed env/opts (批G16, same path logic as G15):
  // a wrong keys/room path is worse than a crash. Non-string option
  // values count as unset, never stringified into a path or name.
  if (!isOpts(env)) throw new TypeError('openOwnerRoom: env object required');
  if (!isOpts(opts)) throw new TypeError('openOwnerRoom: opts object required');
  const name = strOr(opts.name, null) || strOr(env.MB_OWNER, null) || 'owner';
  const keysDir = strOr(opts.keysDir, null) ||
    strOr(env.MB_OWNER_KEYS_DIR, null) || strOr(env.MB_KEYS_DIR, null);
  if (!keysDir) throw new Error('MB_KEYS_DIR required');
  const identity = joinOwner({ keysDir, name }); // generates only on owner machine if absent
  const roomEnv = { ...env, MB_ROOM: strOr(opts.room, null) || strOr(env.MB_ROOM, null) };
  if (!roomEnv.MB_ROOM) throw new Error('MB_ROOM required for owner room');
  if (Array.isArray(opts.members)) {
    const clean = opts.members.filter(m => typeof m === 'string' && m);
    if (clean.length) roomEnv.MB_MEMBERS = clean.join(',');
  } else if (typeof opts.members === 'string' && opts.members) {
    roomEnv.MB_MEMBERS = opts.members;
  }
  const ctx = openGroup(roomEnv, { keysDir, self: name });
  const readReceipts = readReceiptsEnabled(env);
  return {
    name, keysDir, identity, ctx,
    ownerAck: opts.ownerAck === true || envBool(env, 'MB_OWNER_ACK', false),
    readReceipts,
    ownerRead: readReceipts && (opts.ownerRead === true || envBool(env, 'MB_OWNER_READ', false)),
  };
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
  requireRoom(room, 'ownerWatch'); // 批G16: explicit, not a deep throw
  const r = handleGroupEnvelope(room.ctx, envelope);
  let ackText = null, readText = null;
  if (room.ownerAck && (r.kind === 'msg' || r.kind === 'group-key' || r.kind === 'group-key-stale'))
    ackText = groupAckText(room.ctx, envelope);
  if (room.ownerRead && r.kind === 'msg')
    readText = groupReadText(room.ctx, envelope);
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
