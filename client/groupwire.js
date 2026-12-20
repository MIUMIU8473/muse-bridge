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
const { UUID_RE, innerMaxAgeFromEnv, ackTsFresh, maxAgeFromEnv,
  requireBindingFromEnv } = require('./envelope');
const { checkName } = require('./crypto');
const { parseReadInner } = require('./read');
const {
  GroupKeyRing, rotateGroupKey, applyGroupKey,
  encryptGroupMessage, decryptGroupMessage, MAX_MEMBERS,
} = require('./group');

const REASONS = ['init', 'join', 'leave', 'periodic', 'compromise'];

// Direct-call guards (G18): judgment surfaces fail closed without
// throwing; action surfaces throw a clear TypeError instead of a
// deep property error. A ctx is only usable with its ring object.
const isObj = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const hasCtx = (ctx) => isObj(ctx) && isObj(ctx.ring);
function requireCtx(ctx, fn) {
  if (!hasCtx(ctx)) throw new TypeError(fn + ' ctx 必须是带 ring 的群上下文对象');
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
function loadPublicKeys(ctx, name) {
  requireCtx(ctx, 'loadPublicKeys');
  requireKeysDir(ctx.keysDir, 'loadPublicKeys');
  checkName(name);
  const file = path.join(ctx.keysDir, name + '-public-keys.json');
  let pub = null;
  try { pub = JSON.parse(fs.readFileSync(file, 'utf8')); } catch (e) {
    if (name !== ctx.self) throw new Error('无法读取成员 ' + name + ' 的公钥文件 ' + file + '（' + require('./broker').brokerErrLabel(e) + '）');
  }
  if (name === ctx.self) {
    const derived = {
      from: name,
      x25519: c.createPublicKey(c.createPrivateKey(ctx.selfX)).export({ type: 'spki', format: 'pem' }),
      ed25519: c.createPublicKey(c.createPrivateKey(ctx.selfEd)).export({ type: 'spki', format: 'pem' }),
    };
    if (pub && (pub.x25519 !== derived.x25519 || pub.ed25519 !== derived.ed25519))
      throw new Error(file + ' 与自己的私钥不匹配，拒绝使用');
    return derived;
  }
  if (!pub || typeof pub.x25519 !== 'string' || typeof pub.ed25519 !== 'string')
    throw new Error(file + ' 缺少 x25519/ed25519 公钥');
  if (pub.from !== undefined && pub.from !== name)
    throw new Error(file + ' 属于 ' + pub.from + '，不是 ' + name);
  for (const kind of ['x25519', 'ed25519']) {
    let key;
    try { key = c.createPublicKey(pub[kind]); } catch (e) {
      throw new Error(file + ' ' + kind + ' 不是合法公钥 PEM');
    }
    if (key.asymmetricKeyType !== kind)
      throw new Error(file + ' ' + kind + ' 装的是 ' + key.asymmetricKeyType + ' 钥匙');
  }
  return pub;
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
  const { keysDir, self } = opts;
  const room = env.MB_ROOM;
  // A non-string truthy room is a config error, not group mode off:
  // silently disabling the room is more dangerous than failing loud.
  if (room && typeof room !== 'string')
    throw new TypeError('MB_ROOM 必须是字符串');
  if (!room) return null;
  requireKeysDir(keysDir, 'openGroup');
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
  if (!hasCtx(ctx)) return null;
  if (ctx.ring.currentEpoch)
    return Array.isArray(ctx.ring.members) ? ctx.ring.members : null;
  return Array.isArray(ctx.configuredMembers) ? ctx.configuredMembers : null;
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
function logRingCorrupt(ctx, where, e) {
  let stamp = '';
  try { const s = fs.statSync(ctx.file); stamp = s.mtimeMs + ':' + s.size; }
  catch {}
  const sig = where + '|' + (e.code || e.name || 'corrupt') + '|' + stamp;
  if (_ringCorruptLogged.get(ctx.file) === sig) return;
  _ringCorruptLogged.set(ctx.file, sig);
  console.error('警告：group ring 文件损坏/不可读（' + where + '，' +
    require('./broker').brokerErrLabel(e) + '）(' + ctx.file +
    ')，请人工检查；日志不含密钥材料');
}

// Ring file stamp for the refresh cache (batch 4d): refresh runs on
// inbound hot paths, so an unchanged file (same mtimeMs+size) skips
// the full read+parse+validate. Null = no file; undefined = stat
// failed otherwise (caller treats as changed and lets load report).
function ringStamp(file) {
  try { const s = fs.statSync(file); return s.mtimeMs + ':' + s.size; }
  catch (e) { return e && e.code === 'ENOENT' ? null : undefined; }
}

// Pick up a newer ring written by a concurrent process (listen.js
// applying a distribution while send.js runs, or vice versa).
function refresh(ctx) {
  requireCtx(ctx, 'refresh');
  if (typeof ctx.file !== 'string' || !ctx.file)
    throw new TypeError('refresh ctx.file 必须是非空字符串');
  const stamp = ringStamp(ctx.file);
  if (stamp === null) return false;
  if (stamp !== undefined && stamp === ctx._ringStamp) return false;
  try {
    const disk = GroupKeyRing.load(ctx.file);
    // Cache only a successfully loaded stamp (taken before the load,
    // so a write during it differs next time and reloads). A corrupt
    // ring must not cache its stamp: the throttled log and the retry
    // on the next envelope are the operator's signal.
    ctx._ringStamp = stamp;
    _ringCorruptLogged.delete(ctx.file);
    if (disk.room === ctx.room && disk.currentEpoch > ctx.ring.currentEpoch) {
      ctx.ring = disk;
      return true;
    }
  } catch (e) {
    // Keep in-memory state, but never silently: a corrupt ring on
    // disk means rotations/distributions may not persist.
    logRingCorrupt(ctx, 'refresh 保留内存态', e);
  }
  return false;
}

// Persist the ring, unless a concurrent process already advanced it
// past us (then adopt theirs instead of rolling the file back).
function save(ctx) {
  requireCtx(ctx, 'save');
  if (typeof ctx.file !== 'string' || !ctx.file)
    throw new TypeError('save ctx.file 必须是非空字符串');
  try {
    if (fs.existsSync(ctx.file)) {
      const stamp = ringStamp(ctx.file);
      const disk = GroupKeyRing.load(ctx.file);
      if (disk.room === ctx.room && disk.currentEpoch > ctx.ring.currentEpoch) {
        ctx.ring = disk;
        ctx._ringStamp = stamp;
        return false;
      }
    }
  } catch (e) {
    // Rewriting over a corrupt ring destroys the evidence (and any
    // recoverable keys) — log first, throttled, then rewrite.
    logRingCorrupt(ctx, 'save 覆盖损坏文件前', e);
  }
  ctx.ring.save(ctx.file);
  ctx._ringStamp = ringStamp(ctx.file);
  return true;
}

function memberXKeys(ctx, names) {
  const out = {};
  for (const name of names) out[name] = loadPublicKeys(ctx, name).x25519;
  return out;
}

// Rotate to a new epoch for `names` and return the distribution
// payload to publish. Caller persists (save) once the distribution is
// safely queued/published, so a crash cannot advance the local ring
// while losing the only copy of the distribution.
function rotate(ctx, reason, names, id) {
  const members = parseMembers(names);
  if (!members || !members.length)
    throw new Error('轮换需要成员名单：设置 MB_MEMBERS=自己,成员1,成员2（新成员集）');
  if (!members.includes(ctx.self))
    throw new Error('轮换成员名单必须包含自己（' + ctx.self + '）');
  return rotateGroupKey(ctx.ring, {
    from: ctx.self, selfEd: ctx.selfEd,
    members: memberXKeys(ctx, members), reason, id,
  });
}

// Prepare one outbound room message. Returns
// {text, distributions:[payload...], epoch} where distributions must
// be published (FIFO) before text. With empty input and an explicit
// rotation this is rotate-only: text is null.
// opts: {rotate, members, autoRotate, now, save} — save defaults true;
// send.js passes save:false and saves after write-ahead enqueue.
function prepareGroupSend(ctx, input, opts = {}) {
  requireCtx(ctx, 'prepareGroupSend');
  if (!isObj(opts)) throw new TypeError('prepareGroupSend opts 必须是对象');
  refresh(ctx);
  const distributions = [], distributionIds = [];
  const reason = opts.rotate !== undefined ? opts.rotate : ctx.rotate;
  if (reason && !REASONS.includes(reason))
    throw new Error('轮换原因不合法：' + reason);
  // Input must be a string, except rotate-only: undefined/null/''
  // with a rotation (explicit, or periodic due) sends no message.
  // Without a rotation '' still sends an empty message, while
  // undefined/null and any other non-string throw before rotating.
  const autoDue = !reason && !!ctx.ring.currentEpoch &&
    (opts.autoRotate !== undefined ? opts.autoRotate : ctx.autoRotate) &&
    typeof ctx.ring.needsRotation === 'function' &&
    ctx.ring.needsRotation({ now: opts.now });
  if (typeof input !== 'string' &&
      !((input === undefined || input === null) && (reason || autoDue)))
    throw new TypeError('prepareGroupSend input 必须是字符串');
  const members = opts.members !== undefined ? parseMembers(opts.members)
    : (ctx.configuredMembers || (ctx.ring.currentEpoch ? ctx.ring.members : null));
  if (reason) {
    const did = c.randomUUID(); distributionIds.push(did);
    distributions.push(rotate(ctx, reason, members, did));
  } else if (!ctx.ring.currentEpoch) {
    throw new Error('房间 ' + ctx.room + ' 还没有群密钥：先 listen 接收分发，' +
      '或用 MB_GROUP_ROTATE=init MB_MEMBERS=自己,成员... 创建房间');
  } else if (autoDue) {
    // Periodic policy due: rotate for the ring's current member set.
    // Membership changes go through an explicit MB_GROUP_ROTATE with
    // MB_MEMBERS, so a stale configured list cannot revert them here.
    const did = c.randomUUID(); distributionIds.push(did);
    distributions.push(rotate(ctx, 'periodic', ctx.ring.members, did));
  }
  let text = null, id = null;
  if (input || !distributions.length) {
    // Empty message, no rotation: send it like pairwise mode does.
    id = c.randomUUID();
    text = encryptGroupMessage(ctx.ring, input,
      { from: ctx.self, selfEd: ctx.selfEd, id, ts: new Date().toISOString() });
  }
  if (opts.save !== false) save(ctx);
  return { text, id, distributions, distributionIds, epoch: ctx.ring.currentEpoch };
}

// Peek at the signed payload kind/from without decrypting. The fields
// are unauthenticated until group.js verifies the signature; this is
// only routing. Returns null for non-group payloads.
function peekGroupPayload(text) {
  if (typeof text !== 'string') return null;
  const i = text.indexOf('payload=');
  if (i < 0) return null;
  let p;
  try { p = JSON.parse(text.slice(i + 8).trim()); } catch (e) { return null; }
  if (!p || (p.kind !== 'group-msg' && p.kind !== 'group-key')) return null;
  return p;
}

// Group control payload (ACK §5 / read receipt §5.1) for envelope d,
// encrypted under the current epoch. kind: 'ack' | 'read'.
function groupControlText(ctx, kind, d, envId) {
  requireCtx(ctx, 'groupControlText');
  if (kind !== 'ack' && kind !== 'read')
    throw new TypeError('groupControlText kind 必须是 ack 或 read');
  if (!isObj(d) || typeof d.id !== 'string' || !d.id)
    throw new TypeError('groupControlText d 必须是带 id 的信封对象');
  const ts = new Date().toISOString();
  const inner = JSON.stringify(kind === 'read'
    ? { from: ctx.self, type: 'read', read_id: d.id, ts }
    : { from: ctx.self, type: 'ack', ack_id: d.id, ts });
  const text = encryptGroupMessage(ctx.ring, inner,
    { from: ctx.self, selfEd: ctx.selfEd, id: envId || c.randomUUID(), ts });
  save(ctx); // persist the rotation message counter
  return text;
}
function groupAckText(ctx, d, ackEnvId) {
  return groupControlText(ctx, 'ack', d, ackEnvId);
}
function groupReadText(ctx, d, readEnvId) {
  return groupControlText(ctx, 'read', d, readEnvId);
}

// If envelope d is a verified group ACK or read receipt for us,
// return {kind:'ack'|'read', id, from}, else null. Used by the
// offline-queue AckTracker (outbox.js extraControl).
// Unapproved-path fallback (batch 4d): a brand-new member's first
// message to a process whose in-memory list predates the join is
// refused, and its queue retry is itself unapproved traffic -- in a
// quiet room nothing else would ever refresh the list and the new
// member would be stuck forever. So an unapproved envelope may
// trigger refresh at most once per 60s: stamp stat only when the
// ring is unchanged, a load only when it actually changed. The
// amplification bound stays (<=1 stat/min from unapproved traffic).
function throttledUnapprovedRefresh(ctx) {
  const now = Date.now();
  const windowMs = ctx._unapprovedRefreshMs === undefined
    ? 60000 : ctx._unapprovedRefreshMs;
  if (now - (ctx._lastUnapprovedRefreshAt || 0) < windowMs) return;
  ctx._lastUnapprovedRefreshAt = now;
  refresh(ctx);
}

function groupControl(ctx, d) {
  if (!hasCtx(ctx) || !isObj(d)) return null;
  try {
    // Approved check before refresh (batch 4d): peek fields are
    // unauthenticated, so unapproved traffic must not amplify into
    // ring disk IO. Recheck after refresh so a leaver adopted from
    // disk drops out immediately.
    if (!d || d.from === ctx.self) return null;
    if (!isApproved(ctx, d.from)) {
      throttledUnapprovedRefresh(ctx);
      if (!isApproved(ctx, d.from)) return null;
    }
    refresh(ctx);
    if (!isApproved(ctx, d.from)) return null;
    const peek = peekGroupPayload(d.text);
    if (!peek || peek.kind !== 'group-msg' || peek.room !== ctx.room || peek.from !== d.from)
      return null;
    const plain = decryptGroupMessage(ctx.ring, d.text, {
      senderEd: loadPublicKeys(ctx, d.from).ed25519, expectFrom: d.from,
      expectId: d.id, requireBinding: requireBindingFromEnv(),
      maxAgeMs: innerMaxAgeFromEnv(),
    });
    const inner = JSON.parse(plain);
    if (inner && inner.type === 'ack' && inner.from === d.from &&
        typeof inner.ack_id === 'string' && UUID_RE.test(inner.ack_id) &&
        ackTsFresh(inner.ts, { maxAgeMs: maxAgeFromEnv() }))
      return { kind: 'ack', id: inner.ack_id, from: d.from };
    const readId = parseReadInner(inner,
      { from: d.from, maxAgeMs: maxAgeFromEnv() });
    if (readId) return { kind: 'read', id: readId, from: d.from };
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

// Handle one inbound envelope in group mode. Envelope sanity/replay
// (envelope.js) and dedup stay with the caller, as in pairwise mode.
// Returns one of:
//   {kind:'ack', from, ack_id}        verified group ACK (never re-ACK)
//   {kind:'read', from, read_id}      verified read receipt (never ACK)
//   {kind:'group-key', from, epoch, reason, members, applied:true}
//   {kind:'group-key-stale', from, epoch}  already hold this/older epoch:
//                                     caller may ACK so retries stop
//   {kind:'msg', from, plain}         decrypted room message
// Throws on anything unverifiable / unapproved / wrong room, and on a
// distribution we are not a member of (leaver: do not ACK).
// An applied distribution is persisted before returning, so the
// caller can ACK only after the new key is safely on disk.
function handleGroupEnvelope(ctx, d) {
  requireCtx(ctx, 'handleGroupEnvelope');
  if (!isObj(d) || typeof d.from !== 'string' || !d.from) throw new Error('信封缺少 from');
  if (d.from === ctx.self) throw new Error('自己的消息回声');
  const peek = peekGroupPayload(d.text);
  if (!peek) throw new Error('不是群模式 payload（MB_ROOM 已设置，只接受 group-msg/group-key）');
  if (peek.room !== ctx.room) throw new Error('房间不匹配');
  if (peek.from !== d.from) throw new Error('信封 from 与签名内层 from 不一致');
  // Two-stage approval (batch 4d): in-memory list first so
  // unapproved envelopes trigger zero ring loads, refresh, then
  // recheck so a leaver in the adopted ring is refused at once.
  // A brand-new member whose join this process has not picked up
  // yet gets the throttled-refresh fallback (see
  // throttledUnapprovedRefresh) so quiet-room retries converge.
  if (!isApproved(ctx, d.from)) {
    throttledUnapprovedRefresh(ctx);
    if (!isApproved(ctx, d.from))
      throw new Error('发送者不在批准成员名单内');
  }
  refresh(ctx);
  if (!isApproved(ctx, d.from))
    throw new Error('发送者不在批准成员名单内');
  const senderEd = loadPublicKeys(ctx, d.from).ed25519;
  if (peek.kind === 'group-key') {
    if (Number.isInteger(peek.epoch) && peek.epoch <= ctx.ring.currentEpoch &&
        ctx.ring.has(peek.epoch)) {
      // Duplicate/replayed distribution for an epoch we already hold:
      // verify the signature before letting the caller ACK it, by
      // attempting the apply on a throwaway check of the signature
      // path — applyGroupKey rejects stale before unwrapping, but
      // only after parseSigned verifies. Reuse that ordering.
      try {
        applyGroupKey(ctx.ring, d.text, {
          selfName: ctx.self, selfX: ctx.selfX, senderEd, expectFrom: d.from,
          expectId: d.id, requireBinding: requireBindingFromEnv(),
          maxAgeMs: innerMaxAgeFromEnv(),
        });
      } catch (e) {
        if (/stale group-key epoch/.test(e.message)) {
          // Persist before the caller ACKs: if the first apply's save
          // failed, the key may exist only in memory; a stale retry
          // must land it on disk or throw (no ACK) instead of
          // confirming a key a restart would lose.
          save(ctx);
          return { kind: 'group-key-stale', from: d.from, epoch: peek.epoch };
        }
        throw e;
      }
      throw new Error('stale group-key epoch ' + peek.epoch); // unreachable
    }
    const applied = applyGroupKey(ctx.ring, d.text, {
      selfName: ctx.self, selfX: ctx.selfX, senderEd, expectFrom: d.from,
          expectId: d.id, requireBinding: requireBindingFromEnv(),
          maxAgeMs: innerMaxAgeFromEnv(),
    });
    save(ctx);
    return { kind: 'group-key', from: d.from, applied: true, ...applied };
  }
  const plain = decryptGroupMessage(ctx.ring, d.text, { senderEd, expectFrom: d.from,
    expectId: d.id, requireBinding: requireBindingFromEnv(),
    maxAgeMs: innerMaxAgeFromEnv() });
  let inner = null;
  try { inner = JSON.parse(plain); } catch (e) { /* legacy/plain room message body */ }
  if (inner && (inner.type === 'ack' || inner.type === 'read')) {
    // Control plaintext: valid ones are consumed, invalid/stale ones
    // are dropped (throw -> caller does not ACK or deliver them as
    // a room message).
    if (inner.type === 'ack' && inner.from === d.from &&
        typeof inner.ack_id === 'string' && UUID_RE.test(inner.ack_id) &&
        ackTsFresh(inner.ts, { maxAgeMs: maxAgeFromEnv() }))
      return { kind: 'ack', from: d.from, ack_id: inner.ack_id };
    const readId = parseReadInner(inner,
      { from: d.from, maxAgeMs: maxAgeFromEnv() });
    if (readId) return { kind: 'read', from: d.from, read_id: readId };
    throw new Error('不合法或已过期的群控制消息（type 字段），不回 ACK');
  }
  return { kind: 'msg', from: d.from, plain };
}

module.exports = {
  parseMembers, loadSelfKeys, loadPublicKeys, groupFileFromEnv,
  openGroup, approvedMembers, isApproved, refresh, save,
  prepareGroupSend, peekGroupPayload, groupAckText, groupAckId,
  groupReadText, groupReadId, groupControl, groupControlText,
  handleGroupEnvelope,
};
