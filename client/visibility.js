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
const { writeTmpExclusiveDurable, warnUnlink } = require('./atomic');
const { envBool } = require('./env-int');
const { encryptText, decryptText, encryptForRecipients,
  decryptAsRecipient, parsePayload, checkName } = require('./crypto');

const SCOPES = ['group', 'project-private', 'personal-private'];

function normalizeScope(v) {
  const scope = v || 'project-private';
  if (!SCOPES.includes(scope)) throw new Error('invalid scope');
  return scope;
}

function visibilityFileFromEnv(env = process.env) {
  return env.MB_VISIBILITY_FILE ||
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
  return (e.code || e.name || 'corrupt') + '|' + stamp;
}
function loadVisibilityState(file, opts = {}) {
  const log = opts.log || console.error;
  try {
    const d = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (d && typeof d === 'object' && d.peers &&
        typeof d.peers === 'object') {
      _visCorruptLogged.delete(file);
      return { peers: { ...d.peers } };
    }
    // Strict mode (visibility-change apply path): a corrupt state
    // must throw instead of defaulting to all-off — defaulting would
    // erase the stored eventTs monotonic guard and let a replayed
    // old event flip the switch, then ACK it as applied.
    if (opts.strict) throw new Error('visibility state corrupt');
    const e = new Error('unrecognized visibility state shape');
    const sig = _visDamageSignature(file, e);
    if (_visCorruptLogged.get(file) !== sig) {
      _visCorruptLogged.set(file, sig);
      log('警告：visibility 状态文件损坏（结构不识别），ownerVisible ' +
        '开关按默认关处理 (' + file + ')，请人工检查后修复或删除');
    }
  } catch (e) {
    if (opts.strict && e.code !== 'ENOENT') throw e;
    if (e.code === 'ENOENT') _visCorruptLogged.delete(file);
    else {
      const sig = _visDamageSignature(file, e);
      if (_visCorruptLogged.get(file) !== sig) {
        _visCorruptLogged.set(file, sig);
        log('警告：visibility 状态文件损坏/不可读（' +
          require('./broker').brokerErrLabel(e) + '），ownerVisible 开关按默认关处理 (' +
          file + ')，请人工检查后修复或删除');
      }
    }
  }
  return { peers: {} };
}
function saveVisibilityState(file, state) {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  // Durable tmp (wx+fsync): crash cannot land a torn state file;
  // any failure removes the tmp and leaves the old file untouched.
  const tmp = writeTmpExclusiveDurable(file,
    JSON.stringify(state, null, 2) + '\n', 0o600);
  // chmod before rename (see audit.js): a pre-existing wide tmp must
  // not land at the final path wide; failure logs with context
  // instead of throwing — this is the ownerVisible switch path and
  // must not break the caller.
  try { fs.chmodSync(tmp, 0o600); }
  catch (e) {
    console.error('警告：visibility 文件 chmod 0600 失败 (' + file +
      ')：' + require('./broker').brokerErrLabel(e));
  }
  try { fs.renameSync(tmp, file); }
  catch (e) {
    try { fs.unlinkSync(tmp); }
    catch (err) { warnUnlink(tmp, err, 'visibility tmp 文件'); }
    throw e;
  }
}
function ownerVisibleFor(state, peer, env = process.env) {
  const raw = env.MB_OWNER_VISIBLE;
  if (raw === '1') return true;
  if (raw === '0') return false;
  if (raw !== undefined && raw !== '') envBool(env, 'MB_OWNER_VISIBLE', false); // warns, falls back to state
  const rec = state && state.peers && state.peers[peer];
  // Strict boolean only: a hand-edited "false"/"0"/1 must never turn
  // owner visibility ON by truthiness (privacy fail-open).
  return !!(rec && rec.ownerVisible === true);
}
// Plain-language status for `daemon.js visibility status`: an empty
// peers object means every peer is at the default (off), never {}.
function formatVisibilityStatus(peers, onlyPeer, knownPeers) {
  // A mistyped peer must error, not print a plausible "已关闭" for a
  // peer that does not exist (same unknown-peer rule as on/off).
  if (onlyPeer && Array.isArray(knownPeers) &&
      !knownPeers.includes(onlyPeer))
    throw new Error('unknown peer: ' + onlyPeer +
      '（已知 peer: ' + knownPeers.join(', ') + '）');
  const all = peers && typeof peers === 'object' ? peers : {};
  const names = onlyPeer ? [onlyPeer] : Object.keys(all).sort();
  const lines = ['project-private ownerVisible（默认关，只对开启后的新消息生效）:'];
  if (!names.length)
    lines.push('  各 peer 默认关（无已记录的开启）');
  for (const name of names) {
    const rec = all[name];
    lines.push('  ' + name + ': ' + (rec && rec.ownerVisible === true
      ? '已开启（owner 可读新消息）' : '已关闭（默认关，owner 不可读新消息）') +
      (rec && rec.updatedAt ? '，更新于 ' + rec.updatedAt : '') +
      (rec && rec.by ? '，由 ' + rec.by + ' 设置' : ''));
  }
  lines.push('personal-private: 永不含 owner（owner 不可读）');
  return lines.join('\n');
}
function setOwnerVisible(state, peer, ownerVisible, by, now = Date.now(),
    eventTs) {
  checkName(peer);
  state.peers[peer] = { ownerVisible: !!ownerVisible,
    updatedAt: new Date(now).toISOString(), by: by || null,
    // eventTs is the monotonic replay guard for remote events; a
    // local set stamps its own time so an older remote replay
    // cannot undo it either.
    eventTs: eventTs || new Date(now).toISOString() };
  return state.peers[peer];
}

// Apply a remote visibility-change event monotonically: an event at
// or before the stored eventTs is a replay/stale copy — caller ACKs
// it without touching state (never flips ON back to OFF). Returns
// 'applied' or 'stale'; persistence is the caller's job, before ACK.
function applyVisibilityChange(state, peer, ev, now = Date.now()) {
  checkName(peer);
  const prev = state.peers[peer];
  const prevTs = prev && prev.eventTs ? Date.parse(prev.eventTs) : NaN;
  if (Number.isFinite(prevTs) && Date.parse(ev.ts) <= prevTs)
    return 'stale';
  setOwnerVisible(state, peer, ev.ownerVisible, peer, now, ev.ts);
  return 'applied';
}

// Who gets a wrap for body traffic. Personal-private never includes
// the owner; project-private only when the switch is on.
function bodyRecipients({ scope, peer, ownerName, ownerVisible }) {
  const s = normalizeScope(scope);
  // Strict true only, same rule as ownerVisibleFor: a truthy
  // "false"/1 from a hand-edited state or caller bug must never
  // add the owner (privacy fail-open).
  if (s === 'project-private' && ownerVisible === true && ownerName &&
      ownerName !== peer) return [peer, ownerName];
  return [peer];
}

function buildVisibilityChange({ scope, ownerVisible, peer, ts }) {
  const s = normalizeScope(scope);
  if (s !== 'project-private')
    throw new Error('visibility-change only applies to project-private');
  return { type: 'visibility-change', scope: s,
    ownerVisible: !!ownerVisible, peer: peer || null,
    ts: ts || new Date().toISOString() };
}
function parseVisibilityChange(inner, opts = {}) {
  if (!inner || inner.type !== 'visibility-change') return null;
  if (inner.scope !== 'project-private' ||
      typeof inner.ownerVisible !== 'boolean')
    throw new Error('invalid visibility-change event');
  // ts drives the monotonic replay guard, so it must be a real
  // timestamp and not future-poisoned (>5min ahead would block
  // every later legit event as "stale"). opts.now injectable.
  const ts = Date.parse(inner.ts);
  const now = Number.isFinite(opts.now) ? opts.now : Date.now();
  if (!Number.isFinite(ts) || ts - now > 5 * 60 * 1000)
    throw new Error('invalid visibility-change ts');
  return inner;
}

// Encrypt one private (non-group) message honouring the switch.
// keys: {selfX,selfEd,peers:{name:{x25519,ed25519}}} (loadKeysMulti
// shape) plus owner public keys in keys.peers[ownerName] when on.
// Fails loud when ON but the owner key is missing — never silently
// downgrades to peer-only while claiming owner-visible, and never
// silently adds the owner when off.
function encryptPrivateMessage({ body, scope, peer, ownerName = 'owner',
    ownerVisible, keys, self, meta }) {
  const s = normalizeScope(scope);
  const recipients = bodyRecipients(
    { scope: s, peer, ownerName, ownerVisible });
  if (recipients.length === 1) {
    // Off / personal: plain pairwise, byte-compatible with before.
    const { keysForPeer } = require('./crypto');
    return encryptText(body, keysForPeer(keys, peer), self, peer, meta);
  }
  const wraps = {};
  for (const name of recipients) {
    const pub = keys.peers && keys.peers[name];
    if (!pub || !pub.x25519)
      throw new Error('ownerVisible 已开启但缺 ' + name +
        ' 的公钥（' + name + '-public-keys.json），拒绝静默降级发送');
    wraps[name] = pub.x25519;
  }
  const inner = JSON.stringify({ type: 'msg', body, scope: s,
    ownerVisible: true });
  return encryptForRecipients(inner, keys, self, wraps, meta);
}

// Visibility-change event: always peer + owner wraps (metadata only).
function encryptVisibilityChange({ peer, ownerName = 'owner',
    ownerVisible, keys, self, meta, ts }) {
  const inner = JSON.stringify(buildVisibilityChange(
    { scope: 'project-private', ownerVisible, peer, ts }));
  const wraps = {};
  for (const name of [peer, ownerName]) {
    const pub = keys.peers && keys.peers[name];
    if (!pub || !pub.x25519)
      throw new Error('visibility-change 缺 ' + name + ' 的公钥，无法发出');
    wraps[name] = pub.x25519;
  }
  return encryptForRecipients(inner, keys, self, wraps, meta);
}

// Decrypt a private message addressed to self: pairwise or
// multi-recipient (owner-visible). Returns the plaintext string.
function decryptPrivateMessage(text, { keys, self, from, meta }) {
  const payload = parsePayload(text);
  const opts = { expectFrom: from, expectId: meta && meta.id,
    requireBinding: meta && meta.requireBinding,
    maxAgeMs: meta && meta.maxAgeMs };
  if (payload.wraps) {
    const sender = keys.peers && keys.peers[from];
    if (!sender) throw new Error('unknown sender: ' + from);
    return decryptAsRecipient(text, keys, self, sender.ed25519, opts);
  }
  const { keysForPeer } = require('./crypto');
  return decryptText(text, keysForPeer(keys, from),
    { ...opts, expectTo: self });
}

// Unwrap an inner JSON msg envelope to its body; plain text passes
// through (backward compatibility with pre-visibility senders).
function unwrapInnerBody(plain) {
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
