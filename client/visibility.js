'use strict';
// Three-tier owner visibility, send-path enforcement (PROTOCOL §7.1).
//
//   group            owner-readable via group key (groupwire, not here)
//   project-private  ownerVisible switch, default OFF. ON: message is
//                    multi-recipient encrypted to peer + owner.
//                    OFF: pairwise to the peer only — stopping the
//                    owner wrap is the whole mechanism; pairwise /
//                    multi payloads use per-message ephemeral keys,
//                    so there is no shared key to rekey. Messages
//                    sent while ON stay owner-readable forever;
//                    toggling only affects future messages.
//   personal-private never includes the owner, switch or not.
//
// visibility-change events are ALWAYS wrapped for peer + owner (they
// carry only scope/switch/time metadata, no body) so the owner sees
// both the opening and the closing; body traffic follows the switch.
const fs = require('fs'), os = require('os'), path = require('path');
const { writeTmpExclusiveDurable, warnUnlink,
  MAX_STATE_FILE_BYTES } = require('./atomic');
const { envBool } = require('./env-int');
const { encryptText, decryptText, encryptForRecipients,
  decryptAsRecipient, parsePayload, checkName } = require('./crypto');

const SCOPES = Object.freeze(['group', 'project-private', 'personal-private']);
const RESERVED_PEERS = new Set(['__proto__', 'constructor', 'prototype']);

// Direct-call guards (G19): privacy judgment fails closed without
// throwing; action surfaces throw a clear TypeError instead of a
// deep property error. Arrays are not plain objects here — a peers
// array would otherwise pass typeof checks and corrupt the switch.
const isObj = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
// G36: judgment surface reads each field once via safeRead; a
// throwing getter reads as not-provided / fail-closed, original
// error never echoed.
// G41: action surfaces (apply/parse/encrypt*) snapshot every field
// they use exactly once at entry, before any state change or
// packet is produced. A throwing getter is a fixed TypeError
// naming the field only — never the original error, and never
// after a side effect. The validated snapshot is the value used,
// so a flipping getter cannot redirect scope/peer/pub keys.
const safeRead = (o, k) => {
  try { return { ok: true, value: o[k] }; }
  catch { return { ok: false, value: undefined }; }
};
// true/false, null = revoked proxy (shape itself unreadable).
const shapeOf = (v) => {
  try { return isObj(v); } catch { return null; }
};
const safeIsObj = (v) => shapeOf(v) === true;
function readStrict(obj, field, label) {
  const r = safeRead(obj, field);
  if (!r.ok) throw new TypeError(label + '.' + field + ' unreadable');
  return r.value;
}
function snapshotFields(obj, fields, label) {
  const out = {};
  for (const f of fields) out[f] = readStrict(obj, f, label);
  return out;
}
function requireState(state, fn) {
  // Returns the peers object read exactly once; callers write into
  // that snapshot reference, never re-read state.peers.
  if (!safeIsObj(state))
    throw new TypeError(fn + ' state 必须是带 peers 对象的状态');
  const peers = readStrict(state, 'peers', fn + ' state');
  if (!safeIsObj(peers))
    throw new TypeError(fn + ' state 必须是带 peers 对象的状态');
  return peers;
}
function requireFile(file, fn) {
  if (typeof file !== 'string' || !file)
    throw new TypeError(fn + ' file 必须是非空字符串');
}
function snapshotParams(params, fields, fn) {
  if (!safeIsObj(params)) throw new TypeError(fn + ' 参数必须是对象');
  return snapshotFields(params, fields, fn + ' params');
}
// Snapshot the keys fields encrypt* actually use: peers (recipient
// entries are read from this one reference) and selfEd (signing).
// selfX / keys.peer are only read on the pairwise fallback path,
// at that point and still before any packet exists.
function snapshotKeys(keys, fn) {
  if (!safeIsObj(keys)) throw new TypeError(fn + ' keys 畸形');
  const peers = readStrict(keys, 'peers', fn + ' keys');
  const selfEd = readStrict(keys, 'selfEd', fn + ' keys');
  if (peers !== undefined && !safeIsObj(peers))
    throw new TypeError(fn + ' keys 畸形');
  return { peers, selfEd };
}
// meta {id,ts} snapshot at entry (crypto binding validates types);
// non-object meta passes through so binding keeps its fixed error.
function snapshotMeta(meta, fn) {
  if (meta === undefined || meta === null || !safeIsObj(meta))
    return meta;
  return snapshotFields(meta, ['id', 'ts'], fn + ' meta');
}
// Pairwise keys view from snapshots: keysForPeer (G40) snapshots
// the peers entry itself; the keys.peer fallback (single-peer
// shape only, G52: peers present + legal name + no own entry is
// keysForPeer's fixed 'unknown peer', never the default peer) is
// snapshotted here, once, before any packet exists. selfEd comes
// from the entry snapshot.
function pairwiseKeys(keys, keysSnap, peer, fn) {
  const { keysForPeer } = require('./crypto');
  const needFallback = keysSnap.peers === undefined;
  let peerSnap;
  if (needFallback) {
    const peerEntry = readStrict(keys, 'peer', fn + ' keys');
    peerSnap = safeIsObj(peerEntry)
      ? snapshotFields(peerEntry, ['x25519', 'ed25519', 'from'],
          fn + ' keys.peer')
      : peerEntry;
  }
  return keysForPeer(
    { selfEd: keysSnap.selfEd, peer: peerSnap, peers: keysSnap.peers },
    peer);
}
// Recipient wraps from one peers snapshot: each entry and its
// x25519 are read exactly once, and that same value is both
// validated (present) and wrapped to. All reads finish before
// encryptForRecipients runs, so a throwing getter produces no
// packet. missing(name) builds the existing fail-loud error.
function snapshotWraps(peers, names, fn, missing) {
  const wraps = {};
  for (const name of names) {
    if (peers === undefined) throw missing(name);
    const pub = readStrict(peers, name, fn + ' keys.peers');
    if (shapeOf(pub) === null)
      throw new TypeError(fn + ' keys.peers.' + name + ' unreadable');
    if (!safeIsObj(pub)) throw missing(name);
    const x25519 = readStrict(pub, 'x25519',
      fn + ' keys.peers.' + name);
    if (!x25519) throw missing(name);
    wraps[name] = x25519;
  }
  return wraps;
}
const finiteNow = (now) => Number.isFinite(now) ? now : Date.now();
function requireOwnerVisible(v, fn) {
  if (typeof v !== 'boolean')
    throw new TypeError(fn + ' ownerVisible 必须是 boolean');
}
function requirePeerName(peer, fn) {
  if (typeof peer !== 'string' || RESERVED_PEERS.has(peer))
    throw new TypeError(fn + ' peer 畸形或为保留名');
  checkName(peer);
}

function normalizeScope(v) {
  // Only undefined/null/'' default; 0/false are caller bugs, throw.
  if (v === undefined || v === null || v === '') return 'project-private';
  if (typeof v !== 'string') throw new Error('invalid scope');
  const scope = v;
  if (!SCOPES.includes(scope)) throw new Error('invalid scope');
  return scope;
}

function visibilityFileFromEnv(env = process.env) {
  if (!isObj(env))
    throw new TypeError('visibilityFileFromEnv env 必须是对象');
  // Non-string truthy counts as unset, never coerced to a path.
  // G36: throwing env getter counts as unset.
  const rawR = safeRead(env, 'MB_VISIBILITY_FILE');
  const file = rawR.ok && typeof rawR.value === 'string' && rawR.value;
  return file ||
    path.join(os.homedir(), '.muse-bridge', 'visibility.json');
}

// State: {peers:{<peer>:{ownerVisible,updatedAt,by}}} — per-peer
// project-private switch. Missing/corrupt file = all off (default),
// never silently on. Corrupt (non-ENOENT) must not be silent either:
// the switch state is lost and nobody would know, so log with the
// file path (never file content) and throttle repeats of the same
// damage — loadVisibilityState runs on hot paths (daemon/send), so
// one line per distinct damaged file state, reset on a clean load.
const _visCorruptLogged = new Map(); // file -> damage signature
function _visDamageSignature(file, e) {
  let stamp = '';
  try { const s = fs.statSync(file); stamp = s.mtimeMs + ':' + s.size; }
  catch { /* stat failed too; error code alone still throttles */ }
  const codeR = e && typeof e === 'object' ? safeRead(e, 'code')
    : { ok: false };
  const nameR = e && typeof e === 'object' ? safeRead(e, 'name')
    : { ok: false };
  const tag = (codeR.ok && codeR.value) || (nameR.ok && nameR.value) ||
    'corrupt';
  return (typeof tag === 'string' ? tag : 'corrupt') + '|' + stamp;
}
function loadVisibilityState(file, opts = {}) {
  requireFile(file, 'loadVisibilityState');
  if (!isObj(opts)) opts = {};
  const logR = safeRead(opts, 'log');
  const strictR = safeRead(opts, 'strict');
  const rawLog = logR.ok && typeof logR.value === 'function'
    ? logR.value : console.error;
  // G36: a throwing log call is swallowed; non-strict always
  // returns default-off, strict still throws fixed corrupt.
  const log = (msg) => { try { rawLog(msg); } catch {} };
  const strict = strictR.ok && strictR.value === true;
  try {
    // G53: stat byte gate before any read/parse (shared
    // MAX_STATE_FILE_BYTES with audit). Over-cap is quarantined:
    // original file untouched, never truncated or partially
    // parsed; fixed throttled log, strict throws fixed corrupt,
    // non-strict defaults OFF (never silently ON).
    if (fs.statSync(file).size > MAX_STATE_FILE_BYTES) {
      const e = new Error('visibility state file too large');
      e.code = 'MB_STATE_TOO_LARGE';
      const sig = _visDamageSignature(file, e);
      if (_visCorruptLogged.get(file) !== sig) {
        _visCorruptLogged.set(file, sig);
        log('警告：visibility 状态文件超过大小上限，已隔离不读取/不截断，' +
          'ownerVisible 开关按默认关处理 (' + file +
          ')，请人工检查后修复或删除');
      }
      if (strict) throw new Error('visibility state corrupt');
      return { peers: {} };
    }
    const d = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (isObj(d) && isObj(d.peers)) {
      _visCorruptLogged.delete(file);
      return { peers: { ...d.peers } };
    }
    // Strict mode (visibility-change apply path): a corrupt state
    // must throw instead of defaulting to all-off — defaulting would
    // erase the stored eventTs monotonic guard and let a replayed
    // old event flip the switch, then ACK it as applied.
    if (strict) throw new Error('visibility state corrupt');
    const e = new Error('unrecognized visibility state shape');
    const sig = _visDamageSignature(file, e);
    if (_visCorruptLogged.get(file) !== sig) {
      _visCorruptLogged.set(file, sig);
      log('警告：visibility 状态文件损坏（结构不识别），ownerVisible ' +
        '开关按默认关处理 (' + file + ')，请人工检查后修复或删除');
    }
  } catch (e) {
    const codeR = e && typeof e === 'object' ? safeRead(e, 'code')
      : { ok: false, value: undefined };
    const code = codeR.ok ? codeR.value : undefined;
    // G36: strict throws fixed corrupt text, never raw parse error.
    if (strict && code !== 'ENOENT')
      throw new Error('visibility state corrupt');
    if (code === 'ENOENT') _visCorruptLogged.delete(file);
    else {
      const sig = _visDamageSignature(file, e);
      if (_visCorruptLogged.get(file) !== sig) {
        _visCorruptLogged.set(file, sig);
        log('警告：visibility 状态文件损坏/不可读（' +
          require('./err-label').brokerErrLabel(e) + '），ownerVisible 开关按默认关处理 (' +
          file + ')，请人工检查后修复或删除');
      }
    }
  }
  return { peers: {} };
}
// G53: whitelist snapshot for save — only
// {peers:{<peer>:{ownerVisible,updatedAt,by,eventTs}}} may land
// on disk. Each record/field is read exactly once into plain
// locals before any write; extra fields are never read (a
// throwing/secret extra getter cannot leak or block), a
// throwing whitelist getter is a fixed TypeError naming the
// field only, and a malformed record fails closed instead of
// persisting a switch apply would later read as corrupt.
// JSON.stringify only ever sees this snapshot, never the live
// state object.
function snapshotVisibilityState(state) {
  const peers = requireState(state, 'saveVisibilityState');
  let names;
  try { names = Object.keys(peers); }
  catch {
    throw new TypeError('saveVisibilityState state.peers unreadable');
  }
  const outPeers = Object.create(null);
  for (const name of names) {
    // Manual safeRead: the peer name itself must not echo into
    // the fixed error wording.
    const recR = safeRead(peers, name);
    if (!recR.ok)
      throw new TypeError(
        'saveVisibilityState state.peers record unreadable');
    const rec = recR.value;
    if (shapeOf(rec) === null)
      throw new TypeError(
        'saveVisibilityState state.peers record unreadable');
    if (!safeIsObj(rec))
      throw new TypeError('saveVisibilityState state.peers record 畸形');
    const snap = snapshotFields(rec,
      ['ownerVisible', 'updatedAt', 'by', 'eventTs'],
      'saveVisibilityState state.peers record');
    if (typeof snap.ownerVisible !== 'boolean' ||
        typeof snap.updatedAt !== 'string' ||
        !Number.isFinite(Date.parse(snap.updatedAt)) ||
        (snap.by !== null && snap.by !== undefined &&
         typeof snap.by !== 'string') ||
        typeof snap.eventTs !== 'string' ||
        !Number.isFinite(Date.parse(snap.eventTs)))
      throw new TypeError('saveVisibilityState state.peers record 畸形');
    const clean = { ownerVisible: snap.ownerVisible,
      updatedAt: snap.updatedAt };
    if (snap.by !== undefined) clean.by = snap.by;
    clean.eventTs = snap.eventTs;
    outPeers[name] = clean;
  }
  return { peers: outPeers };
}
function saveVisibilityState(file, state) {
  requireFile(file, 'saveVisibilityState');
  const snapshot = snapshotVisibilityState(state);
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  // Durable tmp (wx+fsync): crash cannot land a torn state file;
  // any failure removes the tmp and leaves the old file untouched.
  const tmp = writeTmpExclusiveDurable(file,
    JSON.stringify(snapshot, null, 2) + '\n', 0o600);
  // chmod before rename (see audit.js): a pre-existing wide tmp must
  // not land at the final path wide; failure logs with context
  // instead of throwing — this is the ownerVisible switch path and
  // must not break the caller.
  try { fs.chmodSync(tmp, 0o600); }
  catch (e) {
    console.error('警告：visibility 文件 chmod 0600 失败 (' + file +
      ')：' + require('./err-label').brokerErrLabel(e));
  }
  try { fs.renameSync(tmp, file); }
  catch (e) {
    try { fs.unlinkSync(tmp); }
    catch (err) { warnUnlink(tmp, err, 'visibility tmp 文件'); }
    throw e;
  }
}
function ownerVisibleFor(state, peer, env = process.env) {
  // Judgment surface: malformed state/env fails closed, never throws.
  // G36: env/state fields read once via safeRead; unreadable = false.
  if (!isObj(env)) return false;
  const rawR = safeRead(env, 'MB_OWNER_VISIBLE');
  if (!rawR.ok) return false;
  const raw = rawR.value;
  if (raw === '1') return true;
  if (raw === '0') return false;
  // Warn via envBool on a plain snapshot: original env read once.
  if (raw !== undefined && raw !== '')
    envBool({ MB_OWNER_VISIBLE: raw }, 'MB_OWNER_VISIBLE', false);
  if (!isObj(state)) return false;
  const peersR = safeRead(state, 'peers');
  if (!peersR.ok || !isObj(peersR.value)) return false;
  const recR = safeRead(peersR.value, peer);
  if (!recR.ok || !isObj(recR.value)) return false;
  const ovR = safeRead(recR.value, 'ownerVisible');
  // Strict boolean only: a hand-edited "false"/"0"/1 must never turn
  // owner visibility ON by truthiness (privacy fail-open).
  return ovR.ok && ovR.value === true;
}
// Plain-language status for `daemon.js visibility status`: an empty
// peers object means every peer is at the default (off), never {}.
function formatVisibilityStatus(peers, onlyPeer, knownPeers) {
  if (onlyPeer && typeof onlyPeer !== 'string')
    throw new TypeError('formatVisibilityStatus onlyPeer 必须是字符串');
  // A mistyped peer must error, not print a plausible "已关闭" for a
  // peer that does not exist (same unknown-peer rule as on/off).
  // Non-array knownPeers counts as not provided.
  if (onlyPeer && Array.isArray(knownPeers) &&
      !knownPeers.includes(onlyPeer))
    throw new Error('unknown peer: ' + onlyPeer +
      '（已知 peer: ' + knownPeers.join(', ') + '）');
  const all = isObj(peers) ? peers : {};
  const names = onlyPeer ? [onlyPeer] : Object.keys(all).sort();
  const lines = ['project-private ownerVisible（默认关，只对开启后的新消息生效）:'];
  if (!names.length)
    lines.push('  各 peer 默认关（无已记录的开启）');
  const clean = (x) => String(x).replace(/[\r\n]+/g, ' ');
  for (const name of names) {
    const rec = all[name];
    lines.push('  ' + clean(name) + ': ' + (rec && rec.ownerVisible === true
      ? '已开启（owner 可读新消息）' : '已关闭（默认关，owner 不可读新消息）') +
      (rec && typeof rec.updatedAt === 'string' && rec.updatedAt
        ? '，更新于 ' + clean(rec.updatedAt) : '') +
      (rec && typeof rec.by === 'string' && rec.by
        ? '，由 ' + clean(rec.by) + ' 设置' : ''));
  }
  lines.push('personal-private: 永不含 owner（owner 不可读）');
  return lines.join('\n');
}
function writeOwnerVisible(peers, peer, ownerVisible, by, now, eventTs,
    fn) {
  // Only strict true turns visibility ON: !!'false' is fail-open.
  const rec = { ownerVisible,
    updatedAt: new Date(now).toISOString(), by: by || null,
    // eventTs is the monotonic replay guard for remote events; a
    // local set stamps its own time so an older remote replay
    // cannot undo it either.
    eventTs: eventTs || new Date(now).toISOString() };
  try { peers[peer] = rec; }
  catch { throw new TypeError(fn + ' state.peers unwritable'); }
  return rec;
}
function setOwnerVisible(state, peer, ownerVisible, by, now = Date.now(),
    eventTs) {
  const peers = requireState(state, 'setOwnerVisible');
  requirePeerName(peer, 'setOwnerVisible');
  requireOwnerVisible(ownerVisible, 'setOwnerVisible');
  if (by !== undefined && by !== null && typeof by !== 'string')
    throw new TypeError('setOwnerVisible by 必须是字符串');
  now = finiteNow(now);
  if (eventTs !== undefined && eventTs !== null &&
      (typeof eventTs !== 'string' ||
       !Number.isFinite(Date.parse(eventTs))))
    throw new TypeError('setOwnerVisible eventTs 必须是合法时间字符串');
  return writeOwnerVisible(peers, peer, ownerVisible, by, now, eventTs,
    'setOwnerVisible');
}

// Apply a remote visibility-change event monotonically: an event at
// or before the stored eventTs is a replay/stale copy — caller ACKs
// it without touching state (never flips ON back to OFF). Returns
// 'applied' or 'stale'; persistence is the caller's job, before ACK.
function applyVisibilityChange(state, peer, ev, now = Date.now()) {
  const peers = requireState(state, 'applyVisibilityChange');
  requirePeerName(peer, 'applyVisibilityChange');
  if (!safeIsObj(ev))
    throw new TypeError('applyVisibilityChange ev 畸形');
  // G41: snapshot ev + prev record before touching state; a
  // throwing getter is a fixed TypeError with zero side effects.
  const snap = snapshotFields(ev, ['scope', 'ownerVisible', 'ts'],
    'applyVisibilityChange ev');
  // Invalid ev.ts must throw: Date.parse NaN comparisons are always
  // false, so it would "apply" and poison the stored eventTs guard.
  if (snap.scope !== 'project-private' ||
      typeof snap.ownerVisible !== 'boolean' ||
      typeof snap.ts !== 'string' || !Number.isFinite(Date.parse(snap.ts)))
    throw new TypeError('applyVisibilityChange ev 畸形');
  now = finiteNow(now);
  if (Date.parse(snap.ts) - now > 5 * 60 * 1000)
    throw new TypeError('applyVisibilityChange ev.ts 超未来');
  const prev = readStrict(peers, peer, 'applyVisibilityChange state.peers');
  if (shapeOf(prev) === null)
    throw new TypeError(
      'applyVisibilityChange state.peers.' + peer + ' unreadable');
  // G53: a present prev record must carry a valid eventTs —
  // writeOwnerVisible always writes one, so missing / non-string
  // / unparseable is corrupt state, never a migration case.
  // Fail closed with the fixed corrupt wording and zero flip:
  // treating it as "no guard" would let a replayed old event
  // flip the switch. Only an absent prev (undefined) applies
  // without a monotonic comparison.
  let prevTs = NaN;
  if (prev !== undefined) {
    if (!safeIsObj(prev)) throw new Error('visibility state corrupt');
    const prevEventTs = readStrict(prev, 'eventTs',
      'applyVisibilityChange state.peers.' + peer);
    if (typeof prevEventTs !== 'string' ||
        !Number.isFinite(Date.parse(prevEventTs)))
      throw new Error('visibility state corrupt');
    prevTs = Date.parse(prevEventTs);
  }
  if (Number.isFinite(prevTs) && Date.parse(snap.ts) <= prevTs)
    return 'stale';
  writeOwnerVisible(peers, peer, snap.ownerVisible, peer, now, snap.ts,
    'applyVisibilityChange');
  return 'applied';
}

// Who gets a wrap for body traffic. Personal-private never includes
// the owner; project-private only when the switch is on.
function bodyRecipients(params) {
  const { scope, peer, ownerName, ownerVisible } = snapshotParams(params,
    ['scope', 'peer', 'ownerName', 'ownerVisible'], 'bodyRecipients');
  requirePeerName(peer, 'bodyRecipients');
  if (typeof ownerName !== 'string')
    throw new TypeError('bodyRecipients ownerName 必须是字符串');
  checkName(ownerName);
  const s = normalizeScope(scope);
  // Strict true only, same rule as ownerVisibleFor: a truthy
  // "false"/1 from a hand-edited state or caller bug must never
  // add the owner (privacy fail-open).
  if (s === 'project-private' && ownerVisible === true && ownerName &&
      ownerName !== peer) return [peer, ownerName];
  return [peer];
}

function buildVisibilityChange(params) {
  const { scope, ownerVisible, peer, ts } = snapshotParams(params,
    ['scope', 'ownerVisible', 'peer', 'ts'], 'buildVisibilityChange');
  requireOwnerVisible(ownerVisible, 'buildVisibilityChange');
  if (peer !== undefined && peer !== null)
    requirePeerName(peer, 'buildVisibilityChange');
  if (ts !== undefined && ts !== null &&
      (typeof ts !== 'string' || !Number.isFinite(Date.parse(ts))))
    throw new TypeError('buildVisibilityChange ts 必须是合法时间字符串');
  const s = normalizeScope(scope);
  if (s !== 'project-private')
    throw new Error('visibility-change only applies to project-private');
  return { type: 'visibility-change', scope: s,
    ownerVisible, peer: peer || null,
    ts: ts || new Date().toISOString() };
}
function parseVisibilityChange(inner, opts = {}) {
  const shape = shapeOf(inner);
  if (shape === null)
    throw new TypeError('parseVisibilityChange inner unreadable');
  if (!shape) return null;
  // G41: type is read once; a non-event returns null without
  // touching the remaining fields. An event's fields + opts.now
  // are snapshotted once, a throwing getter is a fixed TypeError,
  // and the return is a snapshot copy of the known fields — never
  // the live object, so later mutation either way cannot leak.
  const type = readStrict(inner, 'type', 'parseVisibilityChange inner');
  if (type !== 'visibility-change') return null;
  const snap = snapshotFields(inner,
    ['scope', 'ownerVisible', 'peer', 'ts'],
    'parseVisibilityChange inner');
  let hasBody;
  try { hasBody = 'body' in inner; }
  catch {
    throw new TypeError('parseVisibilityChange inner.body unreadable');
  }
  if (snap.scope !== 'project-private' ||
      typeof snap.ownerVisible !== 'boolean' || hasBody)
    throw new Error('invalid visibility-change event');
  if (snap.peer !== undefined && snap.peer !== null)
    requirePeerName(snap.peer, 'parseVisibilityChange');
  // ts drives the monotonic replay guard, so it must be a real
  // timestamp and not future-poisoned (>5min ahead would block
  // every later legit event as "stale"). opts.now injectable.
  const optsNow = safeIsObj(opts)
    ? readStrict(opts, 'now', 'parseVisibilityChange opts') : undefined;
  // G53: typeof first — Date.parse coerces arrays (['<iso>']
  // parses), so an array ts must be invalid here and never
  // reach apply as a stored eventTs.
  const ts = typeof snap.ts === 'string' ? Date.parse(snap.ts) : NaN;
  const now = Number.isFinite(optsNow) ? optsNow : Date.now();
  if (!Number.isFinite(ts) || ts - now > 5 * 60 * 1000)
    throw new Error('invalid visibility-change ts');
  const out = { type, scope: snap.scope, ownerVisible: snap.ownerVisible };
  if (snap.peer !== undefined) out.peer = snap.peer;
  out.ts = snap.ts;
  return out;
}

// Encrypt one private (non-group) message honouring the switch.
// keys: {selfX,selfEd,peers:{name:{x25519,ed25519}}} (loadKeysMulti
// shape) plus owner public keys in keys.peers[ownerName] when on.
// Fails loud when ON but the owner key is missing — never silently
// downgrades to peer-only while claiming owner-visible, and never
// silently adds the owner when off.
function encryptPrivateMessage(params) {
  const snap = snapshotParams(params,
    ['body', 'scope', 'peer', 'ownerName', 'ownerVisible', 'keys',
     'self', 'meta'], 'encryptPrivateMessage');
  const { body, scope, peer, ownerVisible, keys, self } = snap;
  const ownerName = snap.ownerName === undefined ? 'owner' : snap.ownerName;
  const meta = snapshotMeta(snap.meta, 'encryptPrivateMessage');
  if (typeof body !== 'string')
    throw new TypeError('encryptPrivateMessage body 必须是字符串');
  const keysSnap = snapshotKeys(keys, 'encryptPrivateMessage');
  requireOwnerVisible(ownerVisible, 'encryptPrivateMessage');
  requirePeerName(peer, 'encryptPrivateMessage');
  if (typeof ownerName !== 'string')
    throw new TypeError('encryptPrivateMessage ownerName 必须是字符串');
  checkName(ownerName);
  const s = normalizeScope(scope);
  if (s === 'group')
    throw new TypeError('encryptPrivateMessage 不接受 scope=group（群消息走群通道）');
  // ON must never silently downgrade to peer-only.
  if (s === 'project-private' && ownerVisible && ownerName === peer)
    throw new TypeError('encryptPrivateMessage ownerName 不能等于 peer');
  const recipients = bodyRecipients(
    { scope: s, peer, ownerName, ownerVisible });
  if (recipients.length === 1) {
    // Off / personal: plain pairwise, byte-compatible with before.
    return encryptText(body,
      pairwiseKeys(keys, keysSnap, peer, 'encryptPrivateMessage'),
      self, peer, meta);
  }
  const wraps = snapshotWraps(keysSnap.peers, recipients,
    'encryptPrivateMessage', (name) => new Error(
      'ownerVisible 已开启但缺 ' + name +
      ' 的公钥（' + name + '-public-keys.json），拒绝静默降级发送'));
  const inner = JSON.stringify({ type: 'msg', body, scope: s,
    ownerVisible: true });
  return encryptForRecipients(inner, { selfEd: keysSnap.selfEd },
    self, wraps, meta);
}

// Visibility-change event: always peer + owner wraps (metadata only).
function encryptVisibilityChange(params) {
  const snap = snapshotParams(params,
    ['peer', 'ownerName', 'ownerVisible', 'keys', 'self', 'meta', 'ts'],
    'encryptVisibilityChange');
  const { peer, ownerVisible, keys, self, ts } = snap;
  const ownerName = snap.ownerName === undefined ? 'owner' : snap.ownerName;
  const meta = snapshotMeta(snap.meta, 'encryptVisibilityChange');
  const keysSnap = snapshotKeys(keys, 'encryptVisibilityChange');
  requireOwnerVisible(ownerVisible, 'encryptVisibilityChange');
  requirePeerName(peer, 'encryptVisibilityChange');
  if (typeof ownerName !== 'string')
    throw new TypeError('encryptVisibilityChange ownerName 必须是字符串');
  checkName(ownerName);
  // Always exactly two wraps: peer === owner would collapse to one.
  if (peer === ownerName)
    throw new TypeError('encryptVisibilityChange peer 不能等于 ownerName');
  const inner = JSON.stringify(buildVisibilityChange(
    { scope: 'project-private', ownerVisible, peer, ts }));
  const wraps = snapshotWraps(keysSnap.peers, [peer, ownerName],
    'encryptVisibilityChange', (name) => new Error(
      'visibility-change 缺 ' + name + ' 的公钥，无法发出'));
  return encryptForRecipients(inner, { selfEd: keysSnap.selfEd },
    self, wraps, meta);
}

// Decrypt a private message addressed to self: pairwise or
// multi-recipient (owner-visible). Returns the plaintext string.
function decryptPrivateMessage(text, params) {
  if (typeof text !== 'string')
    throw new TypeError('decryptPrivateMessage text 必须是字符串');
  // G53: single snapshot of params / meta / keys fields actually
  // used, before any decrypt work. A throwing getter is a fixed
  // TypeError naming the field only (original never echoed); a
  // flipping getter cannot redirect sender/self/binding between
  // validation and use, and only plain snapshot values are
  // handed to crypto (never the live keys/meta objects).
  const snap = snapshotParams(params, ['keys', 'self', 'from', 'meta'],
    'decryptPrivateMessage');
  const { keys, self, from } = snap;
  let metaSnap = {};
  if (snap.meta !== undefined && snap.meta !== null) {
    if (!safeIsObj(snap.meta))
      throw new TypeError('decryptPrivateMessage meta 畸形');
    metaSnap = snapshotFields(snap.meta,
      ['id', 'requireBinding', 'maxAgeMs'],
      'decryptPrivateMessage meta');
  }
  if (!safeIsObj(keys))
    throw new TypeError('decryptPrivateMessage keys 畸形');
  const peers = readStrict(keys, 'peers', 'decryptPrivateMessage keys');
  if (peers !== undefined && !safeIsObj(peers))
    throw new TypeError('decryptPrivateMessage keys 畸形');
  const selfX = readStrict(keys, 'selfX', 'decryptPrivateMessage keys');
  const payload = parsePayload(text);
  const opts = { expectFrom: from, expectId: metaSnap.id,
    requireBinding: metaSnap.requireBinding,
    maxAgeMs: metaSnap.maxAgeMs };
  if (payload.wraps) {
    // Own entry only: a reserved/prototype `from` must not yield
    // Object.prototype as a "sender".
    let own = false;
    if (peers !== undefined && typeof from === 'string') {
      try { own = Object.prototype.hasOwnProperty.call(peers, from); }
      catch {
        throw new TypeError('decryptPrivateMessage keys.peers unreadable');
      }
    }
    if (!own) throw new Error('unknown sender: ' + from);
    const senderR = safeRead(peers, from);
    if (!senderR.ok)
      throw new TypeError(
        'decryptPrivateMessage keys.peers sender unreadable');
    const sender = senderR.value;
    if (shapeOf(sender) === null)
      throw new TypeError(
        'decryptPrivateMessage keys.peers sender unreadable');
    if (!safeIsObj(sender)) throw new Error('unknown sender: ' + from);
    const senderEd = readStrict(sender, 'ed25519',
      'decryptPrivateMessage keys.peers sender');
    return decryptAsRecipient(text, { selfX }, self, senderEd, opts);
  }
  const { keysForPeer } = require('./crypto');
  // Pairwise: keysForPeer snapshots the peers entry itself; hand
  // it a plain view of the values read once above. The
  // single-peer keys.peer fallback is snapshotted here, once,
  // and only when peers is absent.
  let peerSnap;
  if (peers === undefined) {
    const peerEntry = readStrict(keys, 'peer',
      'decryptPrivateMessage keys');
    peerSnap = safeIsObj(peerEntry)
      ? snapshotFields(peerEntry, ['x25519', 'ed25519', 'from'],
          'decryptPrivateMessage keys.peer')
      : peerEntry;
  }
  return decryptText(text,
    keysForPeer({ selfX, peer: peerSnap, peers }, from),
    { ...opts, expectTo: self });
}

// Unwrap an inner JSON msg envelope to its body; plain text passes
// through (backward compatibility with pre-visibility senders).
function unwrapInnerBody(plain) {
  if (typeof plain !== 'string') return plain;
  try {
    const d = JSON.parse(plain);
    if (d && d.type === 'msg' && typeof d.body === 'string') return d.body;
  } catch {}
  return plain;
}

module.exports = { SCOPES, normalizeScope, visibilityFileFromEnv,
  loadVisibilityState, saveVisibilityState, ownerVisibleFor,
  formatVisibilityStatus,
  setOwnerVisible, applyVisibilityChange, bodyRecipients,
  buildVisibilityChange,
  parseVisibilityChange, encryptPrivateMessage,
  encryptVisibilityChange, decryptPrivateMessage, unwrapInnerBody };
