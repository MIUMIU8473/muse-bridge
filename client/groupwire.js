// muse-bridge group-mode wiring for send.js / listen.js (PROTOCOL §8).
//
// group.js is the crypto library; this module is the glue the entry
// points share: env config, member public-key loading, ring
// persistence, preparing an outbound room message (rotating first
// when asked / when the periodic policy says so), and handling an
// inbound envelope (group-key distribution, room message, group ACK).
// Keeping it here makes the wiring testable without a broker
// (client/groupwire-test.js); send.js/listen.js only do transport.
//
// Env (group mode is opt-in; without MB_ROOM send/listen stay pairwise):
//   MB_ROOM            room name; setting it enables group mode
//   MB_MEMBERS         comma-separated approved member IDs, including
//                      self. Required before the first distribution
//                      (who may rotate/init) and for any explicit
//                      rotation (the NEW member set). Once a ring
//                      exists its member set is authoritative for
//                      accepting senders, so a leaver is rejected
//                      even if MB_MEMBERS is stale.
//   MB_GROUP_FILE      ring state file (default
//                      <MB_KEYS_DIR>/<room>-group.json, mode 0600;
//                      contains epoch keys: protect like a private key)
//   MB_GROUP_ROTATE    init|join|leave|periodic|compromise: rotate
//                      before sending and publish the distribution
//                      first. With empty stdin this is rotate-only.
//   MB_GROUP_AUTO_ROTATE  '0' disables automatic periodic rotation
//                      before sending (default: rotate when due).
//
// ACKs (§5 format, group-encrypted): the listener ACKs a room message
// or an applied distribution with an inner {type:'ack',ack_id}
// encrypted under the current epoch key. The sender accepts the first
// verified ACK from any approved member (per-member ACK tracking is
// in owner-room.js); the offline queue therefore drops an item
// on first ACK, exactly as in pairwise mode.
// Read receipts (§5.1): inner {type:'read',read_id}, same group
// encryption, sent for room messages only (never for a distribution,
// an ACK, or another read receipt) and never ACKed themselves.
// MB_READ_RECEIPTS=0 disables sending; ReadTracker (read.js) counts
// distinct members who read a message (群已读人数).
const c = require('crypto'), fs = require('fs'), path = require('path');
const { envBool } = require('./env-int');
const { parseRooms, parseRoomIdentities } = require('./rooms');
const { UUID_RE, innerMaxAgeFromEnv, ackTsFresh, maxAgeFromEnv,
  requireBindingFromEnv } = require('./envelope');
const { checkName } = require('./crypto');
const { parseReadInner } = require('./read');
const {
  GroupKeyRing, rotateGroupKey, applyGroupKey, verifyMemberChange,
  importAuthChain, carryAuthChain, authChainStats,
  noteAuthChainDiverged, noteAuthChainTruncated,
  encryptGroupMessage, decryptGroupMessage, MAX_MEMBERS,
} = require('./group');
const ownerResync = require('./owner-resync');
const memberResync = require('./member-resync');
const { fingerprintOf } = require('./join');
const { unwrapKey } = require('./crypto');
const { isObj, safeRead, safeIsObj, readStrict,
  snapshotFields } = require('./snapshot');

const REASONS = ['init', 'join', 'leave', 'periodic', 'compromise'];

// Direct-call guards (G18): judgment surfaces fail closed without
// throwing; action surfaces throw a clear TypeError instead of a
// deep property error. A ctx is only usable with its ring object.
// G41 getter/snapshot guards: every entry snapshots the ctx/d/opts
// fields it actually uses exactly once, before any rotate /
// persist / apply side effect. Judgment surfaces
// (approvedMembers/isApproved/groupControl) read via safeRead and
// fail closed (null/false) on a throwing getter, never echoing
// the original error; action surfaces throw a fixed TypeError
// naming the field only, before the side effect. The snapshot is
// what is judged and used — file/ring/self/room never re-read
// from the caller's ctx — while ring/_ringStamp write-backs still
// land on the caller's ctx so daemon state stays live.
function copyArrayStrict(v, label) {
  if (!Array.isArray(v)) return v;
  try { return [...v]; }
  catch { throw new TypeError(label + ' unreadable'); }
}
// Action-surface ctx snapshot. configuredMembers is copied so a
// flipping/throwing array cannot change the judged member set.
function snapshotCtx(ctx, fields, fn) {
  if (!safeIsObj(ctx))
    throw new TypeError(fn + ' ctx 必须是带 ring 的群上下文对象');
  const snap = snapshotFields(ctx, fields, fn + ' ctx');
  if (fields.includes('ring') && !safeIsObj(snap.ring))
    throw new TypeError(fn + ' ctx 必须是带 ring 的群上下文对象');
  if (fields.includes('configuredMembers'))
    snap.configuredMembers = copyArrayStrict(snap.configuredMembers,
      fn + ' ctx.configuredMembers');
  return snap;
}
// Judgment-surface ctx/d snapshot: any unreadable field = null.
function snapshotOrNull(obj, fields, copyConfigured) {
  if (!safeIsObj(obj)) return null;
  const snap = {};
  for (const f of fields) {
    const r = safeRead(obj, f);
    if (!r.ok) return null;
    snap[f] = r.value;
  }
  if (fields.includes('ring') && !safeIsObj(snap.ring)) return null;
  if (copyConfigured && Array.isArray(snap.configuredMembers)) {
    try { snap.configuredMembers = [...snap.configuredMembers]; }
    catch { return null; }
  }
  return snap;
}
// Write a state field to both the snapshot (what this call keeps
// using) and the caller's ctx (what the daemon keeps using).
const UNWRITABLE = Symbol('ctx-unwritable');
function setSnap(ctx, snap, field, value) {
  snap[field] = value;
  if (ctx && ctx !== snap) {
    try { ctx[field] = value; }
    catch {
      const err = new TypeError('ctx.' + field + ' unwritable');
      err[UNWRITABLE] = true;
      throw err;
    }
  }
}
const isUnwritable = (e) => {
  try { return !!(e && e[UNWRITABLE]); } catch { return false; }
};
// One ring field, read once; a throwing ring getter is a fixed
// TypeError on action surfaces (judgment callers use safeRead).
function ringField(ring, field, fn) {
  return readStrict(ring, field, fn + ' ctx.ring');
}
function ringEpoch(snap, fn) {
  return ringField(snap.ring, 'currentEpoch', fn);
}
// ring.save read before any persist/rotate side effect, so a
// throwing getter cannot surface after the ring already advanced.
function ringSaveFn(snap, fn) {
  const saveFn = ringField(snap.ring, 'save', fn);
  if (typeof saveFn !== 'function')
    throw new TypeError(fn + ' ctx.ring.save 必须是函数');
  return saveFn;
}
function requireKeysDir(keysDir, fn) {
  if (typeof keysDir !== 'string' || !keysDir)
    throw new TypeError(fn + ' keysDir 必须是非空字符串');
}

function parseMembers(v) {
  let out;
  if (Array.isArray(v)) {
    // Non-string / blank entries are dropped, never String()-coerced
    // (42 must not become a member named '42'); empty after filtering
    // is null, same as an empty string.
    const names = v.filter((n) => typeof n === 'string')
      .map((n) => n.trim()).filter(Boolean);
    out = names.length ? [...new Set(names.map(checkName))] : null;
  } else if (typeof v !== 'string' || !v) return null;
  else {
    const names = v.split(',').map((s) => s.trim()).filter(Boolean);
    out = names.length ? [...new Set(names.map(checkName))] : null;
  }
  if (out && out.length > MAX_MEMBERS)
    throw new Error('member list exceeds ' + MAX_MEMBERS);
  return out;
}

function loadSelfKeys(keysDir, self) {
  requireKeysDir(keysDir, 'loadSelfKeys');
  checkName(self);
  const { loadPrivate } = require('./crypto');
  return {
    selfX: loadPrivate(keysDir, self, 'x25519'),
    selfEd: loadPrivate(keysDir, self, 'ed25519'),
  };
}

// Member public keys from <name>-public-keys.json. Self may omit the
// file: derive from the private keys instead (and cross-check the
// file when present, so a swapped self file cannot redirect wraps).
function loadPublicKeysSnap(snap, name) {
  requireKeysDir(snap.keysDir, 'loadPublicKeys');
  checkName(name);
  const file = path.join(snap.keysDir, name + '-public-keys.json');
  let pub = null;
  try { pub = JSON.parse(fs.readFileSync(file, 'utf8')); } catch (e) {
    if (name !== snap.self) throw new Error('无法读取成员 ' + name + ' 的公钥文件 ' + file + '（' + require('./err-label').brokerErrLabel(e) + '）');
  }
  // Parsed JSON is plain, but judge/use one snapshot of its fields.
  const pubSnap = safeIsObj(pub)
    ? { from: pub.from, x25519: pub.x25519, ed25519: pub.ed25519 }
    : null;
  if (name === snap.self) {
    const derived = {
      from: name,
      x25519: c.createPublicKey(c.createPrivateKey(snap.selfX)).export({ type: 'spki', format: 'pem' }),
      ed25519: c.createPublicKey(c.createPrivateKey(snap.selfEd)).export({ type: 'spki', format: 'pem' }),
    };
    if (pubSnap && (pubSnap.x25519 !== derived.x25519 || pubSnap.ed25519 !== derived.ed25519))
      throw new Error(file + ' 与自己的私钥不匹配，拒绝使用');
    return derived;
  }
  if (!pubSnap || typeof pubSnap.x25519 !== 'string' || typeof pubSnap.ed25519 !== 'string')
    throw new Error(file + ' 缺少 x25519/ed25519 公钥');
  if (pubSnap.from !== undefined && pubSnap.from !== name)
    throw new Error(file + ' 属于 ' + pubSnap.from + '，不是 ' + name);
  for (const kind of ['x25519', 'ed25519']) {
    let key;
    try { key = c.createPublicKey(pubSnap[kind]); } catch (e) {
      throw new Error(file + ' ' + kind + ' 不是合法公钥 PEM');
    }
    if (key.asymmetricKeyType !== kind)
      throw new Error(file + ' ' + kind + ' 装的是 ' + key.asymmetricKeyType + ' 钥匙');
  }
  return pubSnap;
}
function loadPublicKeys(ctx, name) {
  const snap = snapshotCtx(ctx, ['ring', 'keysDir', 'self'],
    'loadPublicKeys');
  // selfX/selfEd are only used for self; read them only then,
  // still before any file/key use.
  if (name === snap.self) {
    snap.selfX = readStrict(ctx, 'selfX', 'loadPublicKeys ctx');
    snap.selfEd = readStrict(ctx, 'selfEd', 'loadPublicKeys ctx');
  }
  return loadPublicKeysSnap(snap, name);
}

function groupFileFromEnv(env, keysDir, room) {
  if (!isObj(env)) throw new TypeError('groupFileFromEnv env 必须是对象');
  requireKeysDir(keysDir, 'groupFileFromEnv');
  if (typeof room !== 'string' || !room)
    throw new TypeError('groupFileFromEnv room 必须是非空字符串');
  // A non-string truthy MB_GROUP_FILE counts as unset, not a path.
  const file = typeof env.MB_GROUP_FILE === 'string' ? env.MB_GROUP_FILE : '';
  return file || path.join(keysDir, room + '-group.json');
}

// Returns a group context, or null when group mode is off (no MB_ROOM).
function openGroup(env, opts) {
  if (!isObj(env)) throw new TypeError('openGroup env 必须是对象');
  if (!isObj(opts)) throw new TypeError('openGroup 第二参必须是对象');
  const { keysDir } = opts;
  let { self } = opts;
  const room = env.MB_ROOM;
  // A non-string truthy room is a config error, not group mode off:
  // silently disabling the room is more dangerous than failing loud.
  if (room && typeof room !== 'string')
    throw new TypeError('MB_ROOM 必须是字符串');
  if (!room) return null;
  requireKeysDir(keysDir, 'openGroup');
  // Per-room identity also applies to single-room callers
  // (send.js/listen.js): MB_ROOM_IDENTITIES naming this room
  // overrides opts.self for this ctx only.
  self = parseRoomIdentities(env, [room]).get(room) || self;
  checkName(self);
  const { selfX, selfEd } = loadSelfKeys(keysDir, self);
  const file = groupFileFromEnv(env, keysDir, room);
  let ring;
  if (fs.existsSync(file)) {
    ring = GroupKeyRing.load(file);
    if (ring.room !== room)
      throw new Error('群密钥文件 ' + file + ' 属于房间 ' + ring.room + '，不是 ' + room);
  } else {
    ring = new GroupKeyRing(room); // validates the room name
  }
  const configuredMembers = parseMembers(env.MB_MEMBERS);
  if (configuredMembers && !configuredMembers.includes(self))
    throw new Error('MB_MEMBERS 必须包含自己（' + self + '）');
  const rotate = typeof env.MB_GROUP_ROTATE === 'string'
    ? (env.MB_GROUP_ROTATE || null) : null;
  if (rotate && !REASONS.includes(rotate))
    throw new Error('MB_GROUP_ROTATE 不合法：' + rotate + '（应为 ' + REASONS.join('|') + '）');
  return {
    room, self, keysDir, file, ring, selfX, selfEd,
    configuredMembers, rotate,
    autoRotate: envBool(env, 'MB_GROUP_AUTO_ROTATE', true),
    _ringStamp: ringStamp(file),
  };
}

// Who may send to us right now: the ring's member set once we hold a
// key (a leaver drops out immediately), else the configured list
// (who may init/rotate us into the room). Null = nobody approved yet.
function approvedMembers(ctx) {
  // G41 judgment surface: each field read once via safeRead, a
  // throwing getter fails closed (null), and the result is a
  // copy — mutating it cannot rewrite the ring/configured set.
  // Only the branch actually judged is read.
  if (!safeIsObj(ctx)) return null;
  const ringR = safeRead(ctx, 'ring');
  if (!ringR.ok || !safeIsObj(ringR.value)) return null;
  const epochR = safeRead(ringR.value, 'currentEpoch');
  if (!epochR.ok) return null;
  const listR = epochR.value
    ? safeRead(ringR.value, 'members')
    : safeRead(ctx, 'configuredMembers');
  if (!listR.ok || !Array.isArray(listR.value)) return null;
  try { return [...listR.value]; } catch { return null; }
}

function isApproved(ctx, name) {
  const approved = approvedMembers(ctx);
  return Array.isArray(approved) && approved.includes(name);
}

// Corrupt-ring logging, throttled per file+damage signature: refresh
// runs on hot paths, so the same damage logs once; changed damage
// (mtime/size) logs again. Path + error class only, never ring
// content/key material (parse errors can echo input fragments).
const _ringCorruptLogged = new Map();
function logRingCorrupt(file, where, e) {
  let stamp = '';
  try { const s = fs.statSync(file); stamp = s.mtimeMs + ':' + s.size; }
  catch {}
  const codeR = e && typeof e === 'object' ? safeRead(e, 'code')
    : { ok: false };
  const nameR = e && typeof e === 'object' ? safeRead(e, 'name')
    : { ok: false };
  const tag = (codeR.ok && codeR.value) || (nameR.ok && nameR.value) ||
    'corrupt';
  const sig = where + '|' +
    (typeof tag === 'string' ? tag : 'corrupt') + '|' + stamp;
  if (_ringCorruptLogged.get(file) === sig) return;
  _ringCorruptLogged.set(file, sig);
  console.error('警告：group ring 文件损坏/不可读（' + where + '，' +
    require('./err-label').brokerErrLabel(e) + '）(' + file +
    ')，请人工检查；日志不含密钥材料');
}

// Ring file stamp for the refresh cache (batch 4d): refresh runs on
// inbound hot paths, so an unchanged file (same mtimeMs+size) skips
// the full read+parse+validate. Null = no file; undefined = stat
// failed otherwise (caller treats as changed and lets load report).
function ringStamp(file) {
  try { const s = fs.statSync(file); return s.mtimeMs + ':' + s.size; }
  catch (e) {
    const codeR = e && typeof e === 'object' ? safeRead(e, 'code')
      : { ok: false };
    return codeR.ok && codeR.value === 'ENOENT' ? null : undefined;
  }
}

// G52: same room + same epoch but a different current key or
// member set is a fork (two writers rotated/applied divergently).
// Compare key bytes and member sets only; nothing is echoed.
function sameEpochFork(snap, disk, epoch, fn) {
  if (!epoch || disk.room !== snap.room ||
      disk.currentEpoch !== epoch) return false;
  // Unreadable members/keys count as a fork: refresh converges
  // to disk, save refuses to overwrite. Original error not echoed.
  const memR = safeRead(snap.ring, 'members');
  const keysR = safeRead(snap.ring, 'keys');
  if (!memR.ok || !keysR.ok) return true;
  const mem = memR.value, keys = keysR.value;
  const setOf = (v) => {
    try { return Array.isArray(v) ? [...v].sort().join('\n') : null; }
    catch { return null; }
  };
  if (setOf(mem) === null || setOf(disk.members) === null ||
      setOf(mem) !== setOf(disk.members)) return true;
  let mine = null, theirs = null;
  try { mine = keys instanceof Map ? keys.get(epoch) : null; }
  catch { mine = null; }
  try { theirs = disk.keys instanceof Map ? disk.keys.get(epoch) : null; }
  catch { theirs = null; }
  // Owner-close tombstone: both sides keyless at this epoch with
  // the same member table is the same state, not a fork. One side
  // keyless and the other holding the epoch key is a fork.
  if (!Buffer.isBuffer(mine) && !Buffer.isBuffer(theirs)) return false;
  if (!Buffer.isBuffer(mine) || !Buffer.isBuffer(theirs) ||
      mine.length !== theirs.length) return true;
  return !c.timingSafeEqual(mine, theirs);
}

// Pick up a newer ring written by a concurrent process (listen.js
// applying a distribution while send.js runs, or vice versa).
// G41: snap carries the entry snapshot; file/room/_ringStamp are
// only ever the snapshot values, ring/_ringStamp write back.
function refreshSnap(ctx, snap) {
  if (typeof snap.file !== 'string' || !snap.file)
    throw new TypeError('refresh ctx.file 必须是非空字符串');
  const stamp = ringStamp(snap.file);
  if (stamp === null) return false;
  if (stamp !== undefined && stamp === snap._ringStamp) return false;
  const epoch = ringEpoch(snap, 'refresh');
  try {
    const disk = GroupKeyRing.load(snap.file);
    // Cache only a successfully loaded stamp (taken before the load,
    // so a write during it differs next time and reloads). A corrupt
    // ring must not cache its stamp: the throttled log and the retry
    // on the next envelope are the operator's signal.
    setSnap(ctx, snap, '_ringStamp', stamp);
    _ringCorruptLogged.delete(snap.file);
    if (disk.room === snap.room && disk.currentEpoch > epoch) {
      setSnap(ctx, snap, 'ring', disk);
      return true;
    }
    // G52: same-epoch fork on disk: adopt the disk ring so this
    // process converges instead of silently keeping a forked key.
    if (sameEpochFork(snap, disk, epoch, 'refresh')) {
      setSnap(ctx, snap, 'ring', disk);
      return true;
    }
  } catch (e) {
    // A fixed write-back TypeError is not ring corruption.
    if (isUnwritable(e)) throw e;
    // Keep in-memory state, but never silently: a corrupt ring on
    // disk means rotations/distributions may not persist.
    logRingCorrupt(snap.file, 'refresh 保留内存态', e);
  }
  return false;
}
function refresh(ctx) {
  const snap = snapshotCtx(ctx, ['ring', 'file', 'room', '_ringStamp'],
    'refresh');
  return refreshSnap(ctx, snap);
}

// Persist the ring, unless a concurrent process already advanced it
// past us (then adopt theirs instead of rolling the file back).
// saveFn may be pre-read by the caller before a rotate/encrypt
// side effect; otherwise it is read here, before any disk IO.
function saveSnap(ctx, snap, saveFn) {
  if (typeof snap.file !== 'string' || !snap.file)
    throw new TypeError('save ctx.file 必须是非空字符串');
  const fn = saveFn || ringSaveFn(snap, 'save');
  const epoch = ringEpoch(snap, 'save');
  let disk = null;
  try {
    if (fs.existsSync(snap.file)) {
      const stamp = ringStamp(snap.file);
      disk = GroupKeyRing.load(snap.file);
      if (disk.room === snap.room && disk.currentEpoch > epoch) {
        setSnap(ctx, snap, 'ring', disk);
        setSnap(ctx, snap, '_ringStamp', stamp);
        return false;
      }
    }
  } catch (e) {
    if (isUnwritable(e)) throw e;
    // Rewriting over a corrupt ring destroys the evidence (and any
    // recoverable keys) — log first, throttled, then rewrite.
    logRingCorrupt(snap.file, 'save 覆盖损坏文件前', e);
    disk = null; // corrupt disk keeps the log-then-rewrite path
  }
  // G52: same epoch, different key/members: refuse to overwrite
  // the disk ring with a fork. Fixed wording, no key/member echo;
  // refresh() is the convergence path (adopts disk).
  if (disk && sameEpochFork(snap, disk, epoch, 'save'))
    throw new Error('group ring fork at same epoch: refusing to ' +
      'overwrite disk ring (refresh to converge)');
  fn.call(snap.ring, snap.file);
  setSnap(ctx, snap, '_ringStamp', ringStamp(snap.file));
  return true;
}
function save(ctx) {
  const snap = snapshotCtx(ctx, ['ring', 'file', 'room', '_ringStamp'],
    'save');
  return saveSnap(ctx, snap);
}

function memberXKeysSnap(snap, names) {
  const out = {};
  for (const name of names) out[name] = loadPublicKeysSnap(snap, name).x25519;
  return out;
}

// Rotate to a new epoch for `names` and return the distribution
// payload to publish. Caller persists (save) once the distribution is
// safely queued/published, so a crash cannot advance the local ring
// while losing the only copy of the distribution.
// S1: owner Ed25519 public key for member-change verification;
// absent owner keys -> undefined (group.js fails closed when the
// table contains owner).
function ownerEdSnap(snap, tables) {
  // Only owner rooms enforce S1; a stray owner key file in an
  // ownerless room must not switch enforcement on.
  const inTable = (tables || []).some(
    (t) => Array.isArray(t) && t.includes('owner'));
  if (!inTable) return undefined;
  try { return loadPublicKeysSnap(snap, 'owner').ed25519; }
  catch { return undefined; }
}
function rotateSnap(snap, reason, names, id, ownerAuth) {
  const members = parseMembers(names);
  if (!members || !members.length)
    throw new Error('轮换需要成员名单：设置 MB_MEMBERS=自己,成员1,成员2（新成员集）');
  if (!members.includes(snap.self))
    throw new Error('轮换成员名单必须包含自己（' + snap.self + '）');
  return rotateGroupKey(snap.ring, {
    from: snap.self, selfEd: snap.selfEd,
    members: memberXKeysSnap(snap, members), reason, id,
    ownerAuth, ownerEd: ownerEdSnap(snap, [members, snap.ring.members]),
  });
}

// Prepare one outbound room message. Returns
// {text, distributions:[payload...], epoch} where distributions must
// be published (FIFO) before text. With empty input and an explicit
// rotation this is rotate-only: text is null.
// opts: {rotate, members, autoRotate, now, save} — save defaults true;
// send.js passes save:false and saves after write-ahead enqueue.
function prepareGroupSend(ctx, input, opts = {}) {
  // G41: opts + ctx all fields snapshotted before refresh/rotate/
  // persist; a throwing getter is a fixed TypeError with the ring
  // and file untouched. file/ring below are snapshot values only
  // (ring may be replaced by refreshSnap, via the snapshot).
  const snap = snapshotCtx(ctx,
    ['ring', 'self', 'room', 'file', 'keysDir', 'selfX', 'selfEd',
     'configuredMembers', 'rotate', 'autoRotate', '_ringStamp'],
    'prepareGroupSend');
  if (!safeIsObj(opts))
    throw new TypeError('prepareGroupSend opts 必须是对象');
  const optsSnap = snapshotFields(opts,
    ['rotate', 'members', 'autoRotate', 'now', 'save', 'ownerAuth'],
    'prepareGroupSend opts');
  optsSnap.members = copyArrayStrict(optsSnap.members,
    'prepareGroupSend opts.members');
  refreshSnap(ctx, snap);
  // ring.save pre-read before rotate/encrypt when persisting, so
  // its getter cannot throw after the ring already advanced.
  const saveFn = optsSnap.save !== false
    ? ringSaveFn(snap, 'prepareGroupSend') : null;
  const distributions = [], distributionIds = [];
  const reason = optsSnap.rotate !== undefined ? optsSnap.rotate
    : snap.rotate;
  if (reason && !REASONS.includes(reason))
    throw new Error('轮换原因不合法：' + reason);
  const epoch = ringEpoch(snap, 'prepareGroupSend');
  // Input must be a string, except rotate-only: undefined/null/''
  // with a rotation (explicit, or periodic due) sends no message.
  // Without a rotation '' still sends an empty message, while
  // undefined/null and any other non-string throw before rotating.
  let autoDue = false;
  if (!reason && epoch &&
      (optsSnap.autoRotate !== undefined ? optsSnap.autoRotate
        : snap.autoRotate)) {
    const needs = ringField(snap.ring, 'needsRotation',
      'prepareGroupSend');
    autoDue = typeof needs === 'function' &&
      needs.call(snap.ring, { now: optsSnap.now });
  }
  if (typeof input !== 'string' &&
      !((input === undefined || input === null) && (reason || autoDue)))
    throw new TypeError('prepareGroupSend input 必须是字符串');
  const ringMembers = () => copyArrayStrict(
    ringField(snap.ring, 'members', 'prepareGroupSend'),
    'prepareGroupSend ctx.ring.members');
  const members = optsSnap.members !== undefined
    ? parseMembers(optsSnap.members)
    : (snap.configuredMembers || (epoch ? ringMembers() : null));
  if (reason) {
    const did = c.randomUUID(); distributionIds.push(did);
    distributions.push(rotateSnap(snap, reason, members, did, optsSnap.ownerAuth));
  } else if (!epoch) {
    throw new Error('房间 ' + snap.room + ' 还没有群密钥：先 listen 接收分发，' +
      '或用 MB_GROUP_ROTATE=init MB_MEMBERS=自己,成员... 创建房间');
  } else if (autoDue) {
    // Periodic policy due: rotate for the ring's current member set.
    // Membership changes go through an explicit MB_GROUP_ROTATE with
    // MB_MEMBERS, so a stale configured list cannot revert them here.
    const did = c.randomUUID(); distributionIds.push(did);
    distributions.push(rotateSnap(snap, 'periodic', ringMembers(), did));
  }
  let text = null, id = null;
  if (input || !distributions.length) {
    // Empty message, no rotation: send it like pairwise mode does.
    id = c.randomUUID();
    text = encryptGroupMessage(snap.ring, input,
      { from: snap.self, selfEd: snap.selfEd, id,
        ts: new Date().toISOString() });
  }
  if (optsSnap.save !== false) saveSnap(ctx, snap, saveFn);
  return { text, id, distributions, distributionIds,
    epoch: ringEpoch(snap, 'prepareGroupSend') };
}

// A durable distribution already contains the sender's signed self-wrap.
// Recover it after a crash between queue rename and ring rename, without
// generating another key or changing the queued message IDs.
function ensureDistribution(ctx, item, queue) {
  if (!ctx) throw new Error('room unavailable for distribution recovery');
  refresh(ctx);
  const p = peekGroupPayload(item.text);
  if (!p || p.kind !== 'group-key' || p.room !== ctx.room ||
      item.from !== ctx.self || p.from !== ctx.self || p.mid !== item.id ||
      !Number.isSafeInteger(p.epoch) || p.epoch < 1)
    throw new Error('invalid queued distribution');
  if (p.epoch <= ctx.ring.currentEpoch) {
    const key = ctx.ring.keys.get(p.epoch);
    if (!key || !key.equals(require('./crypto').unwrapKey(p.wraps[ctx.self], ctx.selfX)))
      throw new Error('queued distribution conflicts with local key');
    return;
  }
  if (p.epoch !== ctx.ring.currentEpoch + 1)
    throw new Error('missing predecessor for queued distribution');
  const staged = { ...ctx, ring: GroupKeyRing.fromJSON(ctx.ring.toJSON()) };
  applyGroupKey(staged.ring, item.text, {
    selfName: ctx.self, selfX: ctx.selfX,
    senderEd: loadPublicKeysSnap(ctx, ctx.self).ed25519,
    expectFrom: ctx.self, expectId: item.id, requireBinding: true,
    maxAgeMs: innerMaxAgeFromEnv(),
    ownerEd: ownerEdSnap(ctx, [ctx.ring.members, p.members]),
  });
  // Restore the rotation clock and count the body of the atomic
  // batch, if present. A rotate-only batch has no such item.
  staged.ring.lastRotatedAt = Date.parse(p.ts);
  if (queue && queue.list().some(i => {
    if (i.payload.to !== item.to || i.payload.from !== ctx.self) return false;
    const msg = peekGroupPayload(i.payload.text);
    return msg?.kind === 'group-msg' && msg.epoch === p.epoch;
  })) staged.ring.messagesSinceRotation = 1;
  if (!save(staged)) throw new Error('room advanced during recovery');
  ctx.ring = staged.ring;
  ctx._ringStamp = staged._ringStamp;
}

// Shared by one-shot and daemon sends. The queue rename commits the
// distribution. The live context changes only after the ring save.
function stageGroupSend(ctx, queue, body, opts) {
  refresh(ctx);
  const lane = 'room:' + ctx.room;
  const pending = item => item.payload.to === lane &&
    peekGroupPayload(item.payload.text)?.kind === 'group-key';
  if (queue) {
    for (const item of queue.list()) {
      if (pending(item) && peekGroupPayload(item.payload.text).epoch >= ctx.ring.currentEpoch)
        queue.withGroupLock(() => ensureDistribution(ctx, { ...item.payload, id: item.id }, queue));
    }
  }
  const staged = { ...ctx, ring: GroupKeyRing.fromJSON(ctx.ring.toJSON()) };
  const prepared = prepareGroupSend(staged, body, { ...opts, save: false });
  const rotating = prepared.distributions.length > 0;
  const base = prepared.epoch - (rotating ? 1 : 0);
  const items = prepared.distributions.map((text, i) => ({
    id: prepared.distributionIds[i], from: ctx.self, to: lane, text }));
  if (prepared.text !== null)
    items.push({ id: prepared.id, from: ctx.self, to: lane, text: prepared.text });
  // Another process can prepare against the same base. Test both
  // durable records while holding OfflineQueue's mutation lock.
  function checkBatch(existing) {
    const disk = fs.existsSync(ctx.file) ? GroupKeyRing.load(ctx.file) : null;
    if ((disk?.currentEpoch || 0) !== base ||
        (disk && (disk.room !== ctx.room || sameEpochFork(ctx, disk, base))) ||
        existing.some(i => pending(i) && peekGroupPayload(i.payload.text).epoch > base))
      throw new Error('room changed during enqueue');
    if (rotating && existing.some(i => pending(i) &&
        prepared.epoch - peekGroupPayload(i.payload.text).epoch >= staged.ring.keepEpochs))
      throw new Error('pending distribution would lose its ACK key');
  }
  function install() {
    if (!save(staged)) throw new Error('room advanced during send');
    ctx.ring = staged.ring;
    ctx._ringStamp = staged._ringStamp;
  }
  const commit = () => queue ? queue.withGroupLock(install) : install();
  return { items, rotating, checkBatch, commit, epoch: prepared.epoch,
    members: [...staged.ring.members] };
}

// Peek at the signed payload kind/from without decrypting. The fields
// are unauthenticated until group.js verifies the signature; this is
// only routing. Returns null for non-group payloads.
function peekGroupPayload(text) {
  if (typeof text !== 'string') return null;
  // G52: oversize input returns null before any parsing.
  if (Buffer.byteLength(text, 'utf8') > 1024 * 1024) return null;
  const i = text.indexOf('payload=');
  if (i < 0) return null;
  let p;
  try { p = JSON.parse(text.slice(i + 8).trim()); } catch (e) { return null; }
  if (!p || (p.kind !== 'group-msg' && p.kind !== 'group-key' &&
      p.kind !== ownerResync.REQ_KIND &&
      p.kind !== ownerResync.RESP_KIND &&
      p.kind !== memberResync.REQ_KIND &&
      p.kind !== memberResync.RESP_KIND)) return null;
  return p;
}

// Group control payload (ACK §5 / read receipt §5.1) for envelope d,
// encrypted under the current epoch. kind: 'ack' | 'read'.
function groupControlText(ctx, kind, d, envId) {
  if (kind !== 'ack' && kind !== 'read')
    throw new TypeError('groupControlText kind 必须是 ack 或 read');
  // G41: ctx/d snapshot + ring.save pre-read before encrypting, so
  // a throwing getter cannot surface after the counter advanced.
  const snap = snapshotCtx(ctx,
    ['ring', 'self', 'selfEd', 'file', 'room', '_ringStamp'],
    'groupControlText');
  if (!safeIsObj(d))
    throw new TypeError('groupControlText d 必须是带 id 的信封对象');
  const id = readStrict(d, 'id', 'groupControlText d');
  if (typeof id !== 'string' || !id)
    throw new TypeError('groupControlText d 必须是带 id 的信封对象');
  // Self not in this room's current member set (e.g. dual-identity
  // seat hearing a room under its other name, or rotated out):
  // skip ack/read quietly -- never throw into the daemon's message
  // handler (that crash-looped a seat on 2026-12-30). Callers treat
  // null as "publish nothing".
  const ringMembers = snap.ring && Array.isArray(snap.ring.members)
    ? snap.ring.members : null;
  if (ringMembers && ringMembers.length &&
      !ringMembers.includes(snap.self)) return null;
  const saveFn = ringSaveFn(snap, 'groupControlText');
  const ts = new Date().toISOString();
  const inner = JSON.stringify(kind === 'read'
    ? { from: snap.self, type: 'read', read_id: id, ts }
    : { from: snap.self, type: 'ack', ack_id: id, ts });
  const text = encryptGroupMessage(snap.ring, inner,
    { from: snap.self, selfEd: snap.selfEd,
      id: envId || c.randomUUID(), ts });
  saveSnap(ctx, snap, saveFn); // persist the rotation message counter
  return text;
}
function groupAckText(ctx, d, ackEnvId) {
  return groupControlText(ctx, 'ack', d, ackEnvId);
}
function groupReadText(ctx, d, readEnvId) {
  return groupControlText(ctx, 'read', d, readEnvId);
}

// If envelope d is a verified group ACK or read receipt for us,
// return {kind:'ack'|'read', id, from, room}, else null. Used by the
// offline-queue AckTracker (outbox.js extraControl).
// Unapproved-path fallback (batch 4d): a brand-new member's first
// message to a process whose in-memory list predates the join is
// refused, and its queue retry is itself unapproved traffic -- in a
// quiet room nothing else would ever refresh the list and the new
// member would be stuck forever. So an unapproved envelope may
// trigger refresh at most once per 60s: stamp stat only when the
// ring is unchanged, a load only when it actually changed. The
// amplification bound stays (<=1 stat/min from unapproved traffic).
function throttledUnapprovedRefresh(ctx, snap) {
  const now = Date.now();
  const windowMs = snap._unapprovedRefreshMs === undefined
    ? 60000 : snap._unapprovedRefreshMs;
  if (now - (snap._lastUnapprovedRefreshAt || 0) < windowMs) return;
  setSnap(ctx, snap, '_lastUnapprovedRefreshAt', now);
  refreshSnap(ctx, snap);
}

// Inbound ctx fields actually used by groupControl/handle:
// ring/self/room/file + keysDir (public-key load) +
// configuredMembers/_ringStamp/throttle stamps (refresh).
// handle additionally uses selfX (group-key apply); groupControl
// never does, so it is not read there.
const INBOUND_CTX_FIELDS = ['ring', 'self', 'room', 'file', 'keysDir',
  'configuredMembers', '_ringStamp', '_unapprovedRefreshMs',
  '_lastUnapprovedRefreshAt'];

// Removed-member ACK candidate (owner close): a member removed by
// an owner-signed leave ACKs under the OLD epoch key, but is no
// longer in the approved table. Accepting that ACK (and only an
// ACK) lets sender queue retries stop. Peek fields are
// unauthenticated routing only; the caller must still verify the
// signature + decrypt under the retained old-epoch key and check
// the inner type is exactly 'ack' before honouring it. Messages
// and read receipts from a removed member stay refused.
function removedAckCandidate(snap, env, peek) {
  if (!peek || peek.kind !== 'group-msg' || peek.room !== snap.room ||
      peek.from !== env.from ||
      !/^[A-Za-z0-9_-]{1,64}$/.test(env.from || '')) return false;
  let epoch, has;
  try {
    epoch = snap.ring.currentEpoch;
    has = typeof snap.ring.has === 'function' &&
      snap.ring.has(peek.epoch);
  } catch { return false; }
  return Number.isInteger(peek.epoch) && peek.epoch >= 1 &&
    Number.isInteger(epoch) && peek.epoch < epoch && has;
}

function groupControl(ctx, d) {
  // G41 judgment surface: ctx/d snapshot first; any unreadable
  // field fails closed (null) before refresh or decrypt, and the
  // original getter error never escapes.
  const snap = snapshotOrNull(ctx, INBOUND_CTX_FIELDS, true);
  const env = snapshotOrNull(d, ['from', 'text', 'id'], false);
  if (!snap || !env) return null;
  try {
    // Approved check before refresh (batch 4d): peek fields are
    // unauthenticated, so unapproved traffic must not amplify into
    // ring disk IO. Recheck after refresh so a leaver adopted from
    // disk drops out immediately.
    if (env.from === snap.self) return null;
    const peek = peekGroupPayload(env.text);
    if (!peek || peek.kind !== 'group-msg' || peek.room !== snap.room || peek.from !== env.from)
      return null;
    if (!isApproved(snap, env.from)) {
      throttledUnapprovedRefresh(ctx, snap);
      if (!isApproved(snap, env.from) &&
          !removedAckCandidate(snap, env, peek)) return null;
    }
    refreshSnap(ctx, snap);
    const approved = isApproved(snap, env.from);
    if (!approved && !removedAckCandidate(snap, env, peek))
      return null;
    const plain = decryptGroupMessage(snap.ring, env.text, {
      senderEd: loadPublicKeysSnap(snap, env.from).ed25519,
      expectFrom: env.from, expectId: env.id,
      requireBinding: requireBindingFromEnv(),
      maxAgeMs: innerMaxAgeFromEnv(),
    });
    const inner = JSON.parse(plain);
    if (inner && inner.type === 'ack' && inner.from === env.from &&
        typeof inner.ack_id === 'string' && UUID_RE.test(inner.ack_id) &&
        ackTsFresh(inner.ts, { maxAgeMs: maxAgeFromEnv() }))
      return { kind: 'ack', id: inner.ack_id, from: env.from,
        room: snap.room };
    if (!approved) return null; // removed member: ACK only, no read
    const readId = parseReadInner(inner,
      { from: env.from, maxAgeMs: maxAgeFromEnv() });
    if (readId) return { kind: 'read', id: readId, from: env.from,
      room: snap.room };
  } catch (e) { /* not a verifiable group ACK/read */ }
  return null;
}

// If envelope d is a verified group ACK for us, return its ack_id,
// else null. (A read receipt is not an ACK and returns null here.)
function groupAckId(ctx, d) {
  const ctl = groupControl(ctx, d);
  return ctl && ctl.kind === 'ack' ? ctl.id : null;
}
function groupReadId(ctx, d) {
  const ctl = groupControl(ctx, d);
  return ctl && ctl.kind === 'read' ? ctl.id : null;
}

// Owner resync responder (PROTOCOL §8.1): answer an owner-signed
// request with the CURRENT epoch key wrapped to the owner public
// key. Never a historical epoch, never a rotation. Every other
// group validation stays as-is: this branch is reachable only for
// kind owner-resync-req in this room, and it re-checks owner
// signature, ts window, membership (self + owner in the ring table,
// current key held), requested epoch not ahead of ours, replay
// (room+nonce, 10 min) and rate (1/10s per room+owner) before any
// key material is wrapped. Audit entries are metadata only and go
// through opts.audit (daemon passes audit.record; tests collect).
// Returns {kind:'owner-resync-resp', text, room, epoch, nonce_b64}
// for the caller to publish, or throws with .resyncReason set.
function handleOwnerResyncRequest(ctx, snap, env, peek, opts) {
  const now = Number.isFinite(opts && opts.now) ? opts.now : Date.now();
  const audit = opts && typeof opts.audit === 'function'
    ? opts.audit : null;
  const logAudit = (result, fields) => {
    if (!audit) return;
    try {
      audit(ownerResync.ownerResyncAuditEntry(
        { result, from: env.from, ...fields }));
    } catch { /* audit failure must not leak key material or
                 change the answer; daemon logs its own failures */ }
  };
  const reject = (reason, fields) => {
    logAudit('rejected-' + reason, fields || {
      room: peek.room, epoch: peek.epoch, nonce_b64: peek.nonce_b64 });
    const e = new Error('owner-resync 请求被拒绝（' + reason + '）');
    e.resyncReason = reason;
    throw e;
  };
  refreshSnap(ctx, snap);
  let ownerPub;
  try { ownerPub = loadPublicKeysSnap(snap, 'owner'); }
  catch { reject('missing-owner-key'); }
  let req;
  try {
    req = ownerResync.parseOwnerResyncRequest(env.text,
      { ownerEd: ownerPub.ed25519, now });
  } catch (e) {
    reject((e && e.resyncReason) || 'invalid-payload');
  }
  const fields = { room: req.room, epoch: req.epoch,
    nonce_b64: req.nonce_b64 };
  logAudit('requested', fields);
  if (req.room !== snap.room) reject('room-mismatch', fields);
  const epoch = ringEpoch(snap, 'handleOwnerResyncRequest');
  const members = Array.isArray(snap.ring.members)
    ? snap.ring.members : [];
  let currentKey = null;
  try {
    const k = snap.ring.keys instanceof Map
      ? snap.ring.keys.get(epoch) : null;
    if (Buffer.isBuffer(k) && k.length === 32) currentKey = k;
  } catch { currentKey = null; }
  if (!epoch || !currentKey || !members.includes(snap.self) ||
      !members.includes('owner'))
    reject('not-a-member', { ...fields, epoch });
  // Older/unknown requested epoch still only ever gets the current
  // epoch; a request ahead of us is refused (we cannot invent it).
  if (req.epoch !== null && req.epoch > epoch)
    reject('epoch-ahead', { ...fields, epoch });
  if (!snap._ownerResyncGate) {
    const gate = ownerResync.createOwnerResyncGate();
    setSnap(ctx, snap, '_ownerResyncGate', gate);
  }
  const gateReason = snap._ownerResyncGate.check(
    snap.room, req.nonce_b64, now);
  if (gateReason) reject(gateReason, { ...fields, epoch });
  let resp;
  try {
    resp = ownerResync.buildOwnerResyncResponse({
      room: snap.room, epoch, nonce_b64: req.nonce_b64,
      from: snap.self, selfEd: snap.selfEd,
      currentKey, ownerX: ownerPub.x25519, now });
  } catch (e) {
    reject((e && e.resyncReason) || 'wrap-failed',
      { ...fields, epoch });
  }
  // Record only once a response exists: same nonce is never
  // answered twice, and the rate slot starts at the answer.
  snap._ownerResyncGate.record(snap.room, req.nonce_b64, now);
  logAudit('responded', { ...fields, epoch, from: snap.self });
  return { kind: ownerResync.RESP_KIND, from: snap.self,
    room: snap.room, epoch, nonce_b64: req.nonce_b64,
    text: resp.wire };
}

// Member resync (PROTOCOL §8.2): a member that missed a periodic
// distribution asks the room for the CURRENT epoch key. Responder
// checks mirror owner resync plus: env.from == req.from, requester
// in the responder's ring table (removed members never answered),
// signature under the locally stored requester public key, replay
// room+from+nonce 10min, rate 1/10s per room+from. The response
// binds room/epoch/nonce/to/members/fingerprints by signature and
// wraps only the current key to the requester's X25519 key.
function memberFingerprintsSnap(snap, members) {
  const out = {};
  for (const m of members)
    out[m] = fingerprintOf(loadPublicKeysSnap(snap, m));
  return out;
}
function resyncAudit(opts, entryFn, result, fields, from) {
  const audit = opts && typeof opts.audit === 'function'
    ? opts.audit : null;
  if (!audit) return;
  try { audit(entryFn({ result, from, ...fields })); }
  catch { /* audit failure must not change the answer */ }
}
// Same-epoch rotation fork (group.js groupKeyForkError): audit the
// detection (metadata only -- room/epoch/from, never key material)
// and let the error propagate, so no caller can mistake it for a
// stale distribution and ACK it. Detection only, no recovery.
const isGroupKeyFork = (e) => !!e && typeof e === 'object' &&
  safeRead(e, 'code').value === 'group-key-fork';
function auditGroupKeyFork(opts, room, epoch, from) {
  const audit = opts && typeof opts.audit === 'function'
    ? opts.audit : null;
  if (!audit) return;
  try {
    audit({ type: 'group-key-fork', result: 'detected', room, epoch, from });
  } catch { /* audit failure must not change the answer */ }
}
function handleMemberResyncRequest(ctx, snap, env, peek, opts) {
  const now = Number.isFinite(opts && opts.now) ? opts.now : Date.now();
  const logAudit = (result, fields, from) => resyncAudit(opts,
    memberResync.memberResyncAuditEntry, result, fields,
    from === undefined ? env.from : from);
  const reject = (reason, fields) => {
    logAudit('rejected-' + reason, fields || {
      room: peek.room, epoch: peek.epoch, nonce_b64: peek.nonce_b64 });
    const e = new Error('member-resync 请求被拒绝（' + reason + '）');
    e.resyncReason = reason;
    throw e;
  };
  refreshSnap(ctx, snap);
  if (peek.from !== env.from) reject('from-mismatch');
  let requesterPub;
  try { requesterPub = loadPublicKeysSnap(snap, env.from); }
  catch { reject('missing-requester-key'); }
  let req;
  try {
    req = memberResync.parseMemberResyncRequest(env.text,
      { senderEd: requesterPub.ed25519, now });
  } catch (e) {
    reject((e && e.resyncReason) || 'invalid-payload');
  }
  const fields = { room: req.room, epoch: req.epoch,
    nonce_b64: req.nonce_b64 };
  logAudit('requested', fields);
  if (req.room !== snap.room) reject('room-mismatch', fields);
  if (req.from === snap.self) reject('self-request', fields);
  const epoch = ringEpoch(snap, 'handleMemberResyncRequest');
  const members = Array.isArray(snap.ring.members)
    ? [...snap.ring.members].sort() : [];
  let currentKey = null;
  try {
    const k = snap.ring.keys instanceof Map
      ? snap.ring.keys.get(epoch) : null;
    if (Buffer.isBuffer(k) && k.length === 32) currentKey = k;
  } catch { currentKey = null; }
  if (!epoch || !currentKey || !members.includes(snap.self))
    reject('not-a-member', { ...fields, epoch });
  if (!members.includes(req.from))
    reject('requester-not-member', { ...fields, epoch });
  if (req.epoch !== null && req.epoch > epoch)
    reject('epoch-ahead', { ...fields, epoch });
  if (!snap._memberResyncGate) {
    setSnap(ctx, snap, '_memberResyncGate',
      memberResync.createMemberResyncGate());
  }
  const gateReason = snap._memberResyncGate.check(
    snap.room, req.from, req.nonce_b64, now);
  if (gateReason) reject(gateReason, { ...fields, epoch });
  let resp;
  try {
    resp = memberResync.buildMemberResyncResponse({
      room: snap.room, epoch, nonce_b64: req.nonce_b64,
      from: snap.self, to: req.from, selfEd: snap.selfEd,
      currentKey, requesterX: requesterPub.x25519,
      members, fingerprints: memberFingerprintsSnap(snap, members),
      // Slice 2: carry verified chain entries for same-table
      // backfill; unverifiable entries are never forwarded.
      authChain: carryAuthChain(snap.ring,
        { room: snap.room,
          ownerEd: ownerEdSnap(snap, [members]),
          currentEpoch: epoch }),
      now });
    noteAuthChainTruncated(snap.room, resp.authChainTruncated || 0);
  } catch (e) {
    reject((e && e.resyncReason) || 'wrap-failed',
      { ...fields, epoch });
  }
  snap._memberResyncGate.record(snap.room, req.from, req.nonce_b64, now);
  logAudit('responded', { ...fields, epoch }, snap.self);
  return { kind: memberResync.RESP_KIND, from: snap.self,
    room: snap.room, epoch, nonce_b64: req.nonce_b64, text: resp.wire };
}

// Requester side: build + remember a pending request (one per room
// ctx; a new request replaces the old nonce). Caller publishes.
function buildMemberResyncRequest(ctx, opts = {}) {
  const snap = snapshotCtx(ctx,
    ['ring', 'self', 'room', 'file', '_ringStamp', 'selfEd',
     '_memberResyncPending'], 'buildMemberResyncRequest');
  refreshSnap(ctx, snap);
  const now = Number.isFinite(opts && opts.now) ? opts.now : Date.now();
  const epoch = ringEpoch(snap, 'buildMemberResyncRequest');
  const req = memberResync.buildMemberResyncRequest({
    room: snap.room, epoch: epoch || null, from: snap.self,
    selfEd: snap.selfEd, now,
    nonce: opts && opts.nonce });
  setSnap(ctx, snap, '_memberResyncPending', {
    nonce_b64: req.nonce_b64, epoch,
    expiresAt: now + memberResync.RESPONSE_TIMEOUT_MS });
  return { kind: memberResync.REQ_KIND, from: snap.self,
    room: snap.room, epoch, nonce_b64: req.nonce_b64, text: req.wire };
}

// Requester install: first valid response wins. Responder must be
// in the local table, nonce must echo the pending request, epoch
// never downgrades (equal epoch installs only when the key is
// missing), members+fingerprints must match the local table
// exactly or the response is refused member-table-diverged.
function handleMemberResyncResponse(ctx, snap, env, peek, opts) {
  const now = Number.isFinite(opts && opts.now) ? opts.now : Date.now();
  const logAudit = (result, fields, from) => resyncAudit(opts,
    memberResync.memberResyncAuditEntry, result, fields,
    from === undefined ? env.from : from);
  const reject = (reason, fields) => {
    logAudit('rejected-' + reason, fields || {
      room: peek.room, epoch: peek.epoch, nonce_b64: peek.nonce_b64 });
    const e = new Error('member-resync 响应被拒绝（' + reason + '）');
    e.resyncReason = reason;
    throw e;
  };
  refreshSnap(ctx, snap);
  if (peek.to !== snap.self)
    return { kind: 'member-resync-resp-ignored', from: env.from,
      room: snap.room, epoch: peek.epoch };
  const pending = snap._memberResyncPending;
  if (!pending || pending.expiresAt < now)
    return { kind: 'member-resync-resp-ignored', from: env.from,
      room: snap.room, epoch: peek.epoch };
  let responderPub;
  try { responderPub = loadPublicKeysSnap(snap, env.from); }
  catch { reject('missing-responder-key'); }
  let resp;
  try {
    resp = memberResync.parseMemberResyncResponse(env.text,
      { senderEd: responderPub.ed25519, now });
  } catch (e) {
    reject((e && e.resyncReason) || 'invalid-payload');
  }
  const fields = { room: resp.room, epoch: resp.epoch,
    nonce_b64: resp.nonce_b64 };
  if (resp.room !== snap.room) reject('room-mismatch', fields);
  if (resp.from !== env.from) reject('from-mismatch', fields);
  if (resp.nonce_b64 !== pending.nonce_b64)
    reject('nonce-mismatch', fields);
  const epoch = ringEpoch(snap, 'handleMemberResyncResponse');
  const members = Array.isArray(snap.ring.members)
    ? [...snap.ring.members].sort() : [];
  if (!members.includes(resp.from) || !members.includes(snap.self))
    reject('responder-not-member', fields);
  if (resp.epoch < epoch) reject('epoch-downgrade', fields);
  let localKey = null;
  try {
    const k = snap.ring.keys instanceof Map
      ? snap.ring.keys.get(resp.epoch) : null;
    if (Buffer.isBuffer(k) && k.length === 32) localKey = k;
  } catch { localKey = null; }
  if (resp.epoch === epoch && localKey) {
    // Same epoch is already-current only when the responder's key
    // is OUR key: unwrap and compare (constant-time) before
    // answering, or a forked branch would be confirmed as current
    // and the rotation fork would stay invisible. A divergent
    // member table keeps its member-table-diverged answer; a
    // divergent key is group-key-fork. Pending stays open on
    // reject so another responder can still answer.
    let fps;
    try { fps = memberFingerprintsSnap(snap, members); }
    catch { reject('missing-member-key', fields); }
    if (JSON.stringify(resp.members) !== JSON.stringify(members) ||
        JSON.stringify(resp.fingerprints) !== JSON.stringify(fps)) {
      if (Array.isArray(resp.authChain) && resp.authChain.length)
        noteAuthChainDiverged(snap.room);
      reject('member-table-diverged', fields);
    }
    let key;
    try { key = unwrapKey(resp.wrappedKey, snap.selfX); }
    catch { reject('unwrap-failed', fields); }
    if (!Buffer.isBuffer(key) || key.length !== 32)
      reject('unwrap-failed', fields);
    if (!c.timingSafeEqual(key, localKey))
      reject('group-key-fork', fields);
    if (resp.authChain !== undefined) {
      const r = importAuthChain(snap.ring, resp.authChain,
        { room: snap.room,
          ownerEd: ownerEdSnap(snap, [members]),
          members, currentEpoch: epoch,
          tableEpoch: snap.ring.tableEpoch });
      if (r.imported) saveSnap(ctx, snap, ringSaveFn(snap,
        'handleMemberResyncResponse'));
    }
    setSnap(ctx, snap, '_memberResyncPending', null);
    logAudit('already-current', fields);
    return { kind: 'member-resync-current', from: env.from,
      room: snap.room, epoch };
  }
  let localFps;
  try { localFps = memberFingerprintsSnap(snap, members); }
  catch { reject('missing-member-key', fields); }
  if (JSON.stringify(resp.members) !== JSON.stringify(members) ||
      JSON.stringify(resp.fingerprints) !== JSON.stringify(localFps)) {
    // Diverged table with a carried chain: still refused (chain
    // catch-up is slice 3), only counted/logged.
    if (Array.isArray(resp.authChain) && resp.authChain.length)
      noteAuthChainDiverged(snap.room);
    reject('member-table-diverged', fields);
  }
  let key;
  try { key = unwrapKey(resp.wrappedKey, snap.selfX); }
  catch { reject('unwrap-failed', fields); }
  if (!Buffer.isBuffer(key) || key.length !== 32)
    reject('unwrap-failed', fields);
  const saveFn = ringSaveFn(snap, 'handleMemberResyncResponse');
  snap.ring.install(resp.epoch, key, members, now);
  if (resp.authChain !== undefined)
    importAuthChain(snap.ring, resp.authChain,
      { room: snap.room, ownerEd: ownerEdSnap(snap, [members]),
        members, currentEpoch: resp.epoch,
        tableEpoch: snap.ring.tableEpoch });
  saveSnap(ctx, snap, saveFn);
  setSnap(ctx, snap, '_memberResyncPending', null);
  logAudit('installed', fields, snap.self);
  return { kind: 'member-resync-installed', from: env.from,
    room: snap.room, epoch: resp.epoch, members };
}

// Handle one inbound envelope in group mode. Envelope sanity/replay
// (envelope.js) and dedup stay with the caller, as in pairwise mode.
// Returns one of:
//   {kind:'ack', from, ack_id}        verified group ACK (never re-ACK)
//   {kind:'read', from, read_id}      verified read receipt (never ACK)
//   {kind:'group-key', from, epoch, reason, members, applied:true}
//   {kind:'group-key-stale', from, epoch}  already hold this/older epoch
//                                     with the SAME key/member table:
//                                     caller may ACK so retries stop.
//                                     A same-epoch distribution whose
//                                     key or member table diverges
//                                     throws group-key-fork instead
//                                     (audited, zero mutation): the
//                                     caller must NOT ACK it.
//   {kind:'group-closed'|'group-removed', from, epoch, members,
//     ackText, ackId}  verified owner-signed leave removing self:
//     ring tombstoned+persisted; ackText is a group ACK under the
//     OLD epoch key (built from a clone after verification, so a
//     forged close earns zero publish) for the caller to send once.
//     duplicate:true on a verified retry after tombstoning (no
//     ackText: the old key is cleared, caller just logs).
//   {kind:'msg', from, plain}         decrypted room message
// Throws on anything unverifiable / unapproved / wrong room, and on a
// distribution we are not a member of that is not a verified
// owner-signed leave (leaver: do not ACK).
// An applied distribution is persisted before returning, so the
// caller can ACK only after the new key is safely on disk.
function handleGroupEnvelope(ctx, d, opts = {}) {
  // G41 action surface: ctx/d snapshot at entry, before refresh /
  // apply / persist; a throwing getter is a fixed TypeError with
  // zero side effects, never the original error.
  const snap = snapshotCtx(ctx,
    [...INBOUND_CTX_FIELDS, 'selfX', 'selfEd', '_ownerResyncGate',
     '_memberResyncGate', '_memberResyncPending'],
    'handleGroupEnvelope');
  if (!safeIsObj(d)) throw new Error('信封缺少 from');
  const env = snapshotFields(d, ['from', 'text', 'id'],
    'handleGroupEnvelope d');
  if (typeof env.from !== 'string' || !env.from) throw new Error('信封缺少 from');
  if (env.from === snap.self) throw new Error('自己的消息回声');
  const peek = peekGroupPayload(env.text);
  if (!peek) throw new Error('不是群模式 payload（MB_ROOM 已设置，只接受 group-msg/group-key/owner-resync-req/owner-resync-resp/member-resync-req/member-resync-resp）');
  if (peek.room !== snap.room) throw new Error('房间不匹配');
  if (peek.from !== env.from) throw new Error('信封 from 与签名内层 from 不一致');
  // Owner resync (§8.1): a response addressed to the owner is not
  // for members — ignore it whole (no ACK, no inbox, no state).
  // A request goes through its own owner-signature/membership/
  // replay/rate checks; it never widens group-msg/group-key rules.
  if (peek.kind === ownerResync.RESP_KIND)
    return { kind: 'owner-resync-resp-ignored', from: env.from,
      room: snap.room, epoch: peek.epoch };
  if (peek.kind === ownerResync.REQ_KIND)
    return handleOwnerResyncRequest(ctx, snap, env, peek, opts);
  if (peek.kind === memberResync.REQ_KIND)
    return handleMemberResyncRequest(ctx, snap, env, peek, opts);
  if (peek.kind === memberResync.RESP_KIND)
    return handleMemberResyncResponse(ctx, snap, env, peek, opts);
  // Two-stage approval (batch 4d): in-memory list first so
  // unapproved envelopes trigger zero ring loads, refresh, then
  // recheck so a leaver in the adopted ring is refused at once.
  // A brand-new member whose join this process has not picked up
  // yet gets the throttled-refresh fallback (see
  // throttledUnapprovedRefresh) so quiet-room retries converge.
  // Multi-room bootstrap: an empty ring (new MB_ROOMS room) has
  // no approved list yet, so the first distribution can only be
  // an owner-signed init naming self+owner+sender. Anything else
  // from an unapproved sender stays refused; the signature is
  // verified below before apply (prev table empty).
  const bootstrapInit = () => peek.kind === 'group-key' &&
    peek.reason === 'init' && peek.epoch === 1 &&
    Array.isArray(peek.members) && peek.members.includes(snap.self) &&
    peek.members.includes('owner') && peek.members.includes(env.from) &&
    !!peek.ownerAuth && !ringEpoch(snap, 'handleGroupEnvelope');
  let bootstrap = false;
  if (!isApproved(snap, env.from)) {
    throttledUnapprovedRefresh(ctx, snap);
    if (!isApproved(snap, env.from)) {
      if (!bootstrapInit() && !removedAckCandidate(snap, env, peek))
        throw new Error('发送者不在批准成员名单内');
      bootstrap = bootstrapInit();
    }
  }
  refreshSnap(ctx, snap);
  const ackOnly = !isApproved(snap, env.from) &&
    !(bootstrap && bootstrapInit());
  if (ackOnly && !removedAckCandidate(snap, env, peek))
    throw new Error('发送者不在批准成员名单内');
  const senderEd = loadPublicKeysSnap(snap, env.from).ed25519;
  if (peek.kind === 'group-key') {
    // ring.save / ring.has pre-read before apply, so their getters
    // cannot throw after the ring already advanced.
    const saveFn = ringSaveFn(snap, 'handleGroupEnvelope');
    const epoch = ringEpoch(snap, 'handleGroupEnvelope');
    const has = ringField(snap.ring, 'has', 'handleGroupEnvelope');
    if (typeof has !== 'function')
      throw new TypeError('handleGroupEnvelope ctx.ring.has 必须是函数');
    if (Number.isInteger(peek.epoch) && peek.epoch <= epoch &&
        has.call(snap.ring, peek.epoch)) {
      // Duplicate/replayed distribution for an epoch we already hold:
      // verify the signature before letting the caller ACK it, by
      // attempting the apply — parseSigned verifies first, then a
      // same-epoch distribution must match our key/member table
      // exactly (group-key-fork otherwise) before it may read as
      // stale. Reuse that ordering.
      try {
        applyGroupKey(snap.ring, env.text, {
          selfName: snap.self, selfX: snap.selfX, senderEd,
          expectFrom: env.from, expectId: env.id,
          requireBinding: requireBindingFromEnv(),
          maxAgeMs: innerMaxAgeFromEnv(),
          ownerEd: ownerEdSnap(snap, [snap.ring.members, peek.members]),
        });
      } catch (e) {
        // Fork first: a divergent same-epoch distribution is not
        // stale, however the message reads. Audit + propagate so
        // the caller never ACKs it and retries stay visible.
        if (isGroupKeyFork(e)) {
          auditGroupKeyFork(opts, snap.room, peek.epoch, env.from);
          throw e;
        }
        const msgR = e && typeof e === 'object'
          ? safeRead(e, 'message') : { ok: false };
        if (msgR.ok && typeof msgR.value === 'string' &&
            /stale group-key epoch/.test(msgR.value)) {
          // Persist before the caller ACKs: if the first apply's save
          // failed, the key may exist only in memory; a stale retry
          // must land it on disk or throw (no ACK) instead of
          // confirming a key a restart would lose.
          saveSnap(ctx, snap, saveFn);
          return { kind: 'group-key-stale', from: env.from,
            epoch: peek.epoch };
        }
        throw e;
      }
      throw new Error('stale group-key epoch ' + peek.epoch); // unreachable
    }
    if (bootstrap) verifyMemberChange(peek.ownerAuth,
      { room: snap.room, epoch: peek.epoch, reason: peek.reason,
        prevMembers: [], members: peek.members },
      ownerEdSnap(snap, [peek.members]));
    // Snapshot the old epoch key/members before apply: a verified
    // owner close tombstones the ring (keys cleared), and the ACK
    // for it can only be group-encrypted under the old epoch.
    const oldEpoch = ringEpoch(snap, 'handleGroupEnvelope');
    const oldMembers = Array.isArray(snap.ring.members)
      ? [...snap.ring.members] : [];
    let oldKey = null;
    try {
      const k = snap.ring.keys instanceof Map
        ? snap.ring.keys.get(oldEpoch) : null;
      if (Buffer.isBuffer(k) && k.length === 32) oldKey = Buffer.from(k);
    } catch { oldKey = null; }
    let applied;
    try {
      applied = applyGroupKey(snap.ring, env.text, {
        selfName: snap.self, selfX: snap.selfX, senderEd,
        expectFrom: env.from, expectId: env.id,
        requireBinding: requireBindingFromEnv(),
        maxAgeMs: innerMaxAgeFromEnv(),
        ownerEd: ownerEdSnap(snap, [snap.ring.members, peek.members]),
      });
    } catch (e) {
      // Same-epoch fork reaching the main apply path (local key
      // missing, member table divergent): audit, never ACK.
      if (isGroupKeyFork(e))
        auditGroupKeyFork(opts, snap.room, peek.epoch, env.from);
      throw e;
    }
    saveSnap(ctx, snap, saveFn);
    if (applied.removed) {
      let ackText = null, ackId = null;
      if (!applied.duplicate && oldKey && oldEpoch &&
          oldMembers.includes(snap.self)) {
        try {
          const clone = new GroupKeyRing(snap.room);
          clone.install(oldEpoch, oldKey, oldMembers);
          ackId = c.randomUUID();
          const ts = new Date().toISOString();
          ackText = encryptGroupMessage(clone,
            JSON.stringify({ from: snap.self, type: 'ack',
              ack_id: env.id, ts }),
            { from: snap.self, selfEd: snap.selfEd, id: ackId, ts });
        } catch { ackText = null; ackId = null; }
      }
      return { kind: applied.closed ? 'group-closed' : 'group-removed',
        from: env.from, applied: true, ...applied, ackText, ackId };
    }
    return { kind: 'group-key', from: env.from, applied: true, ...applied };
  }
  let plain;
  try {
    plain = decryptGroupMessage(snap.ring, env.text,
      { senderEd, expectFrom: env.from, expectId: env.id,
        requireBinding: requireBindingFromEnv(),
        maxAgeMs: innerMaxAgeFromEnv() });
  } catch (e) {
    // Removed-member path: anything that does not verify as an
    // old-epoch ACK is simply not approved; do not leak which
    // check failed to an unapproved sender.
    if (ackOnly) throw new Error('发送者不在批准成员名单内');
    throw e;
  }
  let inner = null;
  try { inner = JSON.parse(plain); } catch (e) { /* legacy/plain room message body */ }
  if (inner && (inner.type === 'ack' || inner.type === 'read')) {
    // Control plaintext: valid ones are consumed, invalid/stale ones
    // are dropped (throw -> caller does not ACK or deliver them as
    // a room message).
    if (inner.type === 'ack' && inner.from === env.from &&
        typeof inner.ack_id === 'string' && UUID_RE.test(inner.ack_id) &&
        ackTsFresh(inner.ts, { maxAgeMs: maxAgeFromEnv() }))
      return { kind: 'ack', from: env.from, ack_id: inner.ack_id };
    const readId = parseReadInner(inner,
      { from: env.from, maxAgeMs: maxAgeFromEnv() });
    if (readId && !ackOnly)
      return { kind: 'read', from: env.from, read_id: readId };
    throw new Error('不合法或已过期的群控制消息（type 字段），不回 ACK');
  }
  if (ackOnly) throw new Error('发送者不在批准成员名单内');
  return { kind: 'msg', from: env.from, plain };
}

// Multi-room (spec v1 batch 2): one independent group context per
// configured room — own ring file/epoch/members, so rotating or
// changing membership in one room cannot touch another. Legacy
// MB_ROOM fallback keeps MB_MEMBERS/MB_GROUP_FILE semantics;
// MB_ROOMS mode takes membership from each ring only and rejects
// a single MB_GROUP_FILE (it would alias every room to one ring).
// Returns { source, rooms: [ids], groups: Map(id->ctx),
// primary: first ctx or null } for legacy single-room callers.
function openGroups(env, opts) {
  if (!isObj(env)) throw new TypeError('openGroups env 必须是对象');
  if (!isObj(opts)) throw new TypeError('openGroups 第二参必须是对象');
  const { source, rooms } = parseRooms(env);
  // Per-room identity (dual sign/verify): each room ctx carries
  // its own self/selfX/selfEd, so group send, distribution wraps,
  // ACK/read and resync in that room sign/verify with that
  // identity's keys. Unlisted rooms keep opts.self (MB_SELF).
  const identities = parseRoomIdentities(env, rooms);
  if (source === 'MB_ROOMS' && typeof env.MB_GROUP_FILE === 'string' &&
      env.MB_GROUP_FILE)
    throw new Error('MB_ROOMS 多房间不能用单个 MB_GROUP_FILE（每房独立 ring 文件）');
  const groups = new Map();
  for (const room of rooms) {
    const roomEnv = { ...env, MB_ROOM: room };
    delete roomEnv.MB_ROOMS;
    delete roomEnv.MB_ROOM_IDENTITIES; // resolved above per room
    if (source === 'MB_ROOMS') {
      delete roomEnv.MB_MEMBERS;
      delete roomEnv.MB_GROUP_FILE;
      delete roomEnv.MB_GROUP_ROTATE;
    }
    groups.set(room, openGroup(roomEnv,
      { ...opts, self: identities.get(room) || opts.self }));
  }
  return { source, rooms, groups, identities,
    selfIdentities: [...new Set([opts.self,
      ...identities.values()])],
    primary: rooms.length ? groups.get(rooms[0]) : null };
}

// Exact room routing: unknown room -> null (caller placeholders /
// errors, never falls back to another room — anti cross-room).
function groupForRoom(opened, room) {
  if (!opened || !(opened.groups instanceof Map) ||
      typeof room !== 'string') return null;
  return opened.groups.get(room) || null;
}

module.exports = {
  stageGroupSend, ensureDistribution,
  parseMembers, loadSelfKeys, loadPublicKeys, groupFileFromEnv,
  openGroup, openGroups, groupForRoom, approvedMembers, isApproved, refresh, save,
  prepareGroupSend, peekGroupPayload, groupAckText, groupAckId,
  groupReadText, groupReadId, groupControl, groupControlText,
  handleGroupEnvelope, handleOwnerResyncRequest,
  handleMemberResyncRequest, handleMemberResyncResponse,
  buildMemberResyncRequest, authChainStats,
};
