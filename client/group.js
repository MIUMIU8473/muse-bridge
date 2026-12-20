// muse-bridge group rooms + group-key rotation (PROTOCOL §8).
//
// A room has a random 32-byte group key per epoch. Room messages are
// AES-256-GCM under the current epoch key (fresh nonce, room/epoch/from
// bound as AAD) and Ed25519-signed by the sender. The group key itself is
// wrapped separately for each member with the §4.3 X25519 wrap and sent as
// a signed distribution payload over the existing encrypted channel or the
// trusted key-exchange channel.
//
// Rotation triggers: a member joins, leaves / is removed, or the periodic
// policy (age / message count) says so. Each rotation bumps the epoch and
// wraps the new key only for the new member set, so a joining member
// cannot read earlier epochs and a leaving member cannot read later ones.
// Receivers keep the most recent `keepEpochs` keys (default 3, current
// included) so messages sent just before a rotation still decrypt during
// the transition; older epochs are pruned and can no longer be decrypted.
// Encryption always uses the current epoch — never an old one.
//
// A member who missed a rotation resynchronises by applying the latest
// distribution payload: epochs are independent random keys, so jumping
// straight to the newest epoch is safe. Messages under a missed epoch
// cannot be decrypted (ask the sender to resend under the current epoch,
// e.g. via the offline queue); decryptGroupMessage says so explicitly.
const c = require('crypto'), fs = require('fs'), path = require('path');
const { wrapKey, unwrapKey, checkName, checkBinding, strictB64 } = require('./crypto');
const { writeTmpExclusiveDurable, warnUnlink } = require('./atomic');

const DEFAULT_KEEP_EPOCHS = 3;
const DEFAULT_MAX_AGE_MS = 7 * 24 * 3600 * 1000; // periodic rotation: weekly
const DEFAULT_MAX_MESSAGES = 10000;              // ...or every 10k messages
const REASONS = ['init', 'join', 'leave', 'periodic', 'compromise'];
// Bounds (batch 3b): an approved member must not be able to sign a
// distribution that wedges every ring (epoch beyond safe integer /
// past any real rotation count) or amplifies member lists into
// sort/subscribe/read-tracking work. Weekly rotation reaches
// MAX_EPOCH in ~19000 years; jumping straight to the newest epoch
// stays legal (no +1 requirement).
const MAX_EPOCH = 1000000;
const MAX_MEMBERS = 256;
// Direct-call guards (batch G17): malformed opts/ring/params are a
// caller bug (explicit TypeError, never a deep destructure/crypto
// throw); a non-finite clock reads as now, and a non-finite policy
// bound falls back to its default instead of comparing NaN and
// silently disabling rotation. Epoch/key semantics unchanged.
const isOpts = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const nowOr = (v) => (Number.isFinite(v) ? v : Date.now());
function requireRing(ring, fn) {
  if (!ring || typeof ring !== 'object' ||
      !(ring.keys instanceof Map) ||
      !Number.isSafeInteger(ring.currentEpoch) || ring.currentEpoch < 0)
    throw new TypeError(fn + ': GroupKeyRing required');
}
function requireParams(params, fn) {
  if (!isOpts(params)) throw new TypeError(fn + ': params object required');
  return params;
}
function checkEpoch(epoch) {
  if (!Number.isSafeInteger(epoch) || epoch < 1 || epoch > MAX_EPOCH)
    throw new Error('invalid epoch');
  return epoch;
}
function checkMembers(members) {
  if (!Array.isArray(members) || !members.length ||
      members.length > MAX_MEMBERS)
    throw new Error('invalid member list');
  members.forEach(checkName);
  if (new Set(members).size !== members.length)
    throw new Error('invalid member list');
  return members;
}

function checkRoom(room) {
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(room || '')) throw new Error('invalid room name');
  return room;
}
function aad(room, epoch, from) {
  return Buffer.from(JSON.stringify(['muse-bridge-group-v1', room, epoch, from]));
}
function sign(obj, selfEdPem) {
  obj.sig_b64 = c.sign(null, Buffer.from(JSON.stringify(obj)), selfEdPem).toString('base64');
  return 'payload=' + JSON.stringify(obj);
}
function parseSigned(text, senderEd25519Pem, kind) {
  if (typeof text !== 'string' || text.length > 1024 * 1024) throw new Error('payload too large');
  const i = text.indexOf('payload=');
  if (i < 0) throw new Error('plaintext rejected: encrypted payload required');
  let p; try { p = JSON.parse(text.slice(i + 8).trim()); } catch (e) { throw new Error('invalid payload JSON'); }
  if (!p || p.v !== 1) throw new Error('unsupported payload version');
  if (p.kind !== kind) throw new Error('unexpected payload kind');
  strictB64(p.sig_b64, 'sig_b64');
  if (Buffer.from(p.sig_b64, 'base64').length !== 64)
    throw new Error('invalid signature length');
  const { sig_b64, ...unsigned } = p;
  if (!c.verify(null, Buffer.from(JSON.stringify(unsigned)), senderEd25519Pem, Buffer.from(sig_b64, 'base64')))
    throw new Error('signature verify failed');
  return p;
}

// A member's local view of one room: keys by epoch + membership + policy state.
class GroupKeyRing {
  constructor(room, opts = {}) {
    if (!isOpts(opts))
      throw new TypeError('GroupKeyRing: opts object required');
    this.room = checkRoom(room);
    const keep = opts.keepEpochs ?? DEFAULT_KEEP_EPOCHS;
    if (!Number.isInteger(keep) || keep < 1)
      throw new Error('keepEpochs must be a positive integer');
    // Clamp retention (batch G17): an unbounded keepEpochs would
    // retain every old epoch key forever, defeating pruning.
    this.keepEpochs = Math.min(keep, 16);
    this.keys = new Map();       // epoch (int) -> Buffer(32)
    this.currentEpoch = 0;       // 0 = no key yet
    this.members = [];           // member names of the current epoch
    this.lastRotatedAt = 0;      // ms epoch of last rotation applied/created
    this.messagesSinceRotation = 0;
  }
  has(epoch) { return this.keys.has(epoch); }
  currentKey() {
    const k = this.keys.get(this.currentEpoch);
    if (!k) throw new Error('no group key for room ' + this.room + ' (not joined / no distribution applied)');
    return k;
  }
  // Install a key for `epoch`, make it current, prune beyond the transition window.
  install(epoch, key, members, now = Date.now()) {
    now = nowOr(now);
    checkEpoch(epoch);
    checkMembers(members);
    if (!Buffer.isBuffer(key) || key.length !== 32) throw new Error('group key must be 32 bytes');
    this.keys.set(epoch, Buffer.from(key));
    if (epoch >= this.currentEpoch) {
      this.currentEpoch = epoch;
      this.members = [...members];
      this.lastRotatedAt = now;
      this.messagesSinceRotation = 0;
    }
    const floor = this.currentEpoch - this.keepEpochs + 1;
    for (const e of [...this.keys.keys()]) if (e < floor) this.keys.delete(e);
  }
  // Periodic-rotation policy check (membership changes rotate immediately,
  // see rotateGroupKey; this covers age / volume only).
  needsRotation(opts = {}) {
    if (!isOpts(opts))
      throw new TypeError('needsRotation: opts object required');
    if (!this.currentEpoch) return true;
    const now = nowOr(opts.now);
    // 0 keeps its disable-this-trigger meaning; non-finite/negative
    // falls back to the default (NaN would never rotate).
    const bound = (v, dflt) =>
      (Number.isFinite(v) && v >= 0 ? v : dflt);
    const maxAgeMs = bound(opts.maxAgeMs ?? DEFAULT_MAX_AGE_MS,
      DEFAULT_MAX_AGE_MS);
    const maxMessages = bound(opts.maxMessages ?? DEFAULT_MAX_MESSAGES,
      DEFAULT_MAX_MESSAGES);
    if (maxAgeMs > 0 && now - this.lastRotatedAt >= maxAgeMs) return true;
    if (maxMessages > 0 && this.messagesSinceRotation >= maxMessages) return true;
    return false;
  }
  toJSON() {
    const keys = {};
    for (const [e, k] of this.keys) keys[e] = k.toString('base64');
    return {
      v: 1, room: this.room, keepEpochs: this.keepEpochs,
      currentEpoch: this.currentEpoch, members: this.members,
      lastRotatedAt: this.lastRotatedAt,
      messagesSinceRotation: this.messagesSinceRotation, keys,
    };
  }
  static fromJSON(obj) {
    if (!obj || obj.v !== 1) throw new Error('unsupported group ring version');
    const ring = new GroupKeyRing(obj.room, { keepEpochs: obj.keepEpochs });
    if (!obj.keys || typeof obj.keys !== 'object' || Array.isArray(obj.keys))
      throw new Error('stored ring keys must be an object');
    for (const [e, b64] of Object.entries(obj.keys)) {
      // Canonical positive-integer epoch only: 'abc'->NaN, '1.5', '-1'
      // used to load as unusable keys instead of naming corruption.
      if (!/^[1-9][0-9]*$/.test(e) || !Number.isSafeInteger(Number(e)) ||
          Number(e) > MAX_EPOCH)
        throw new Error('stored ring has invalid epoch key');
      if (typeof b64 !== 'string')
        throw new Error('stored group key for epoch ' + e + ' is not 32 bytes');
      try { strictB64(b64, 'stored group key'); }
      catch (err) {
        throw new Error('stored group key for epoch ' + e + ' is not 32 bytes');
      }
      const key = Buffer.from(b64, 'base64');
      if (key.length !== 32) throw new Error('stored group key for epoch ' + e + ' is not 32 bytes');
      ring.keys.set(Number(e), key);
    }
    if (!Number.isSafeInteger(obj.currentEpoch) || obj.currentEpoch < 0 ||
        obj.currentEpoch > MAX_EPOCH)
      throw new Error('stored ring currentEpoch must be a non-negative integer');
    ring.currentEpoch = obj.currentEpoch;
    if (obj.members !== undefined && !Array.isArray(obj.members))
      throw new Error('stored ring members must be an array');
    ring.members = Array.isArray(obj.members) && obj.members.length
      ? checkMembers(obj.members) : [];
    for (const f of ['lastRotatedAt', 'messagesSinceRotation']) {
      const v = obj[f] ?? 0;
      if (typeof v !== 'number' || !Number.isFinite(v) || v < 0)
        throw new Error('stored ring ' + f + ' must be a non-negative number');
      ring[f] = v;
    }
    if (ring.currentEpoch && !ring.keys.has(ring.currentEpoch))
      throw new Error('stored ring is missing its current epoch key');
    // Internal consistency: future epochs, keys below the keep window,
    // or keys/members with no current epoch mean a corrupt/hand-edited
    // ring; loading them would bypass install-time pruning.
    const floor = ring.currentEpoch - ring.keepEpochs + 1;
    for (const e of ring.keys.keys())
      if (e > ring.currentEpoch || e < floor)
        throw new Error('stored ring has epoch outside current window');
    if (!ring.currentEpoch && ring.members.length)
      throw new Error('stored ring has members but no current epoch');
    return ring;
  }
  // Persist with private-key hygiene: dir 0700, file 0600, atomic rename.
  save(file) {
    const dir = path.dirname(file);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    // Durable tmp (wx + fsync before rename); a write/fsync failure
    // already removed the tmp inside the helper.
    const tmp = writeTmpExclusiveDurable(file,
      JSON.stringify(this.toJSON()), 0o600);
    // chmod BEFORE rename and keep throwing: the ring holds group
    // keys, so a wide landing is worse than a failed save. On ANY
    // failure (chmod or rename) the old ring file is untouched and
    // the tmp (key material) is removed, never left behind.
    try {
      try { fs.chmodSync(tmp, 0o600); }
      catch (e) {
        console.error('警告：group ring 文件 chmod 0600 失败 (' + file +
          ')，含群密钥不降级落盘，旧 ring 不动：' + require('./broker').brokerErrLabel(e));
        throw e;
      }
      fs.renameSync(tmp, file);
    } catch (e) {
      try { fs.unlinkSync(tmp); }
      catch (err) { warnUnlink(tmp, err, 'group ring tmp 文件'); }
      throw e;
    }
  }
  static load(file) {
    try {
      return GroupKeyRing.fromJSON(JSON.parse(fs.readFileSync(file, 'utf8')));
    } catch (e) {
      // Name the file and recovery path; never echo key material, and
      // never delete/overwrite/reset a corrupt ring automatically.
      throw new Error('cannot load group ring ' + file + ' (' +
        require('./broker').brokerErrLabel(e) + ')' +
        ' (restore from backup or ask a peer to re-distribute; file left untouched)');
    }
  }
}

// Create the next epoch key, install it locally, and return the signed
// distribution payload to send to the room. `members` is {name: x25519Pem}
// for the NEW member set (join: includes the joiner; leave: excludes the
// leaver). The rotator must itself be in the set. Any current member may
// rotate; receivers accept a distribution only from an approved member's
// signing key (the caller supplies that key, as elsewhere in §4).
function rotateGroupKey(ring, params) {
  requireRing(ring, 'rotateGroupKey');
  const { from, selfEd, members, reason = 'periodic', id } =
    requireParams(params, 'rotateGroupKey');
  const now = nowOr(params.now);
  checkName(from);
  if (!REASONS.includes(reason)) throw new Error('invalid rotation reason');
  const names = Object.keys(members || {});
  if (!names.length) throw new Error('rotation needs at least one member');
  if (names.length > MAX_MEMBERS)
    throw new Error('rotation member list exceeds ' + MAX_MEMBERS);
  if (ring.currentEpoch >= MAX_EPOCH)
    throw new Error('epoch bound reached; start a new room');
  names.forEach(checkName);
  if (!names.includes(from)) throw new Error('rotator must be in the new member set');
  const epoch = ring.currentEpoch + 1;
  const key = c.randomBytes(32);
  const wraps = {};
  for (const name of names) wraps[name] = wrapKey(key, members[name]);
  const payload = sign({
    v: 1, kind: 'group-key', room: ring.room, epoch, from, ...(id ? { mid: id } : {}),
    members: [...names].sort(), reason, ts: new Date(now).toISOString(), wraps,
  }, selfEd);
  ring.install(epoch, key, [...names].sort(), now);
  return payload;
}

// Apply a distribution payload received from an approved member. Returns
// {epoch, reason, members}. Stale/duplicate epochs are rejected so a
// replayed old distribution cannot roll the ring back.
function applyGroupKey(ring, text, params) {
  requireRing(ring, 'applyGroupKey');
  const { selfName, selfX, senderEd, expectFrom, expectId,
    requireBinding, maxAgeMs } = requireParams(params, 'applyGroupKey');
  const now = nowOr(params.now);
  checkName(selfName);
  const p = parseSigned(text, senderEd, 'group-key');
  if (p.room !== ring.room) throw new Error('group-key room mismatch');
  if (expectFrom && p.from !== expectFrom) throw new Error('group-key from mismatch');
  checkBinding(
    { mid: p.mid, mts: p.ts }, { expectId, requireBinding, maxAgeMs, now });
  if (!REASONS.includes(p.reason)) throw new Error('invalid rotation reason');
  if (!Array.isArray(p.members) || !p.members.length) throw new Error('group-key missing members');
  checkMembers(p.members);
  // Rotator must be in the NEW member set (sender side already
  // requires it); a distribution excluding its own sender is not
  // a rotation this ring accepts.
  checkName(p.from);
  if (!p.members.includes(p.from))
    throw new Error('group-key sender not in member list');
  if (!p.wraps || typeof p.wraps !== 'object') throw new Error('group-key missing wraps');
  const wrapNames = Object.keys(p.wraps).sort();
  if (JSON.stringify(wrapNames) !== JSON.stringify([...p.members].sort()))
    throw new Error('group-key wraps do not match member list');
  if (!p.members.includes(selfName))
    throw new Error('not a member of this epoch (removed, or distribution not for this member)');
  checkEpoch(p.epoch);
  if (p.epoch <= ring.currentEpoch)
    throw new Error('stale group-key epoch ' + p.epoch + ' (current ' + ring.currentEpoch + ')');
  const key = unwrapKey(p.wraps[selfName], selfX);
  if (key.length !== 32) throw new Error('unwrapped group key is not 32 bytes');
  ring.install(p.epoch, key, [...p.members].sort(), now);
  return { epoch: p.epoch, reason: p.reason, members: ring.members };
}

function encryptGroupMessage(ring, text, params) {
  requireRing(ring, 'encryptGroupMessage');
  const { from, selfEd, id, ts } =
    requireParams(params, 'encryptGroupMessage');
  if (typeof text !== 'string')
    throw new TypeError('encryptGroupMessage: text string required');
  checkName(from);
  const epoch = ring.currentEpoch;
  const key = ring.currentKey();
  const nonce = c.randomBytes(12);
  const enc = c.createCipheriv('aes-256-gcm', key, nonce);
  enc.setAAD(aad(ring.room, epoch, from));
  const ct = Buffer.concat([enc.update(text), enc.final()]);
  const payload = sign({
    v: 1, kind: 'group-msg', room: ring.room, epoch, from,
    ...(id ? { mid: id, mts: ts || new Date().toISOString() } : {}),
    nonce_b64: nonce.toString('base64'), ciphertext_b64: ct.toString('base64'),
    tag_b64: enc.getAuthTag().toString('base64'),
  }, selfEd);
  ring.messagesSinceRotation++;
  return payload;
}

// Decrypts current-epoch and retained old-epoch (transition) messages.
// Throws a distinct error for an epoch we do not hold so the caller can
// resynchronise (apply the latest distribution / ask for a resend).
function decryptGroupMessage(ring, text, params = {}) {
  requireRing(ring, 'decryptGroupMessage');
  const { senderEd, expectFrom, expectId, requireBinding,
    maxAgeMs, now } = requireParams(params, 'decryptGroupMessage');
  const p = parseSigned(text, senderEd, 'group-msg');
  if (p.room !== ring.room) throw new Error('group-msg room mismatch');
  checkName(p.from);
  if (expectFrom && p.from !== expectFrom) throw new Error('group-msg from mismatch');
  checkBinding(p, { expectId, requireBinding, maxAgeMs, now });
  checkEpoch(p.epoch);
  // Current-epoch sender must be a current member; retained
  // old-epoch messages keep transition semantics (a just-removed
  // member's in-flight message still decrypts, daemon approval
  // gates delivery separately).
  if (p.epoch === ring.currentEpoch && ring.members.length &&
      !ring.members.includes(p.from))
    throw new Error('group-msg sender not in member list');
  const key = ring.keys.get(p.epoch);
  if (!key) throw new Error('unknown group epoch ' + p.epoch +
    ' (missed rotation or pruned; resync before decrypting)');
  for (const f of ['nonce_b64', 'ciphertext_b64', 'tag_b64'])
    strictB64(p[f], f);
  if (Buffer.from(p.nonce_b64, 'base64').length !== 12)
    throw new Error('invalid nonce length');
  if (Buffer.from(p.tag_b64, 'base64').length !== 16)
    throw new Error('invalid tag length');
  const dec = c.createDecipheriv('aes-256-gcm', key, Buffer.from(p.nonce_b64, 'base64'));
  dec.setAAD(aad(p.room, p.epoch, p.from));
  dec.setAuthTag(Buffer.from(p.tag_b64, 'base64'));
  return Buffer.concat([dec.update(Buffer.from(p.ciphertext_b64, 'base64')), dec.final()]).toString();
}

module.exports = {
  GroupKeyRing, rotateGroupKey, applyGroupKey,
  encryptGroupMessage, decryptGroupMessage,
  DEFAULT_KEEP_EPOCHS, DEFAULT_MAX_AGE_MS, DEFAULT_MAX_MESSAGES,
  MAX_EPOCH, MAX_MEMBERS,
};
