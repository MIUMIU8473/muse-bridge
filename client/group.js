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
const { wrapKey, unwrapKey, checkName, checkBinding, strictB64,
  MAX_WIRE, MAX_MEMBERS, UUID_RE, checkWireSize } = require('./crypto');
const { writeTmpExclusiveDurable, warnUnlink } = require('./atomic');
const { safeRead, safeIsObj, readStrict, snapshotFields,
  snapshotParams } = require('./snapshot');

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
// Owner-auth chain (auth-chain slice 1, Bibby 2027-01-02): each
// ring persists the most recent verified member-change statements
// so a later slice can carry them in periodic/resync distributions
// and a seat that missed a join/leave can prove the table jump
// without Bibby re-signing. Member changes are rare; 16 entries
// (~0.5KB each) bound storage and future wire size. Slice 1 only
// stores: no distribution or acceptance behaviour changes.
const MAX_AUTH_CHAIN = 16;
// Auth-chain observability (slice 2): capture/import failures are
// counted per room with a reason code only (signature / adjacency /
// epoch-future / fork / shape / fingerprint / unknown-field /
// owner-key-missing / room-mismatch / unsupported-reason), never
// topic/key/signature material. Logs are rate-limited per
// room+event+reason; daemon status exposes authChainStats().
const authChainStatsByRoom = new Map();
const authChainLogAt = new Map();
function authChainStats(room) {
  const one = (r) => JSON.parse(JSON.stringify(
    authChainStatsByRoom.get(r) || {
      captureOk: 0, captureFailed: {}, importOk: 0,
      importRejected: {}, fork: 0, truncated: 0,
      divergedWithChain: 0, carryOmitted: {},
      lastReason: null, lastAt: 0 }));
  if (room !== undefined) return one(room);
  const out = {};
  for (const r of authChainStatsByRoom.keys()) out[r] = one(r);
  return out;
}
function noteAuthChain(room, event, reason, n = 1) {
  if (typeof room !== 'string' || !room) return;
  let st = authChainStatsByRoom.get(room);
  if (!st) { st = authChainStats(room); authChainStatsByRoom.set(room, st); }
  let count;
  if (typeof st[event] === 'number') { st[event] += n; count = st[event]; }
  else {
    st[event][reason] = (st[event][reason] || 0) + n;
    count = st[event][reason];
  }
  if (reason) { st.lastReason = reason; st.lastAt = Date.now(); }
  if (!reason || event === 'captureOk' || event === 'importOk') return;
  const key = room + '\0' + event + '\0' + reason;
  const now = Date.now();
  if (now - (authChainLogAt.get(key) || 0) < 60000) return;
  authChainLogAt.set(key, now);
  console.error('[auth-chain] room=' + room + ' event=' + event +
    ' reason=' + reason + ' count=' + count);
}
function noteAuthChainDiverged(room) {
  noteAuthChain(room, 'divergedWithChain', 'table-diverged');
}
function noteAuthChainTruncated(room, n) {
  if (n > 0) noteAuthChain(room, 'truncated', 'wire-size', n);
}
// G57 producer clock guard: rotate/encrypt refuse a now/ts more
// than 2 minutes in the future, before wrap/sign/install or
// encrypt/counter, so a skewed producer never lands a local
// epoch/message the binding check would reject everywhere else
// (epoch fork). Stricter than the 5-minute receiver skew used
// elsewhere, deliberately: producers must not mint future work.
const PRODUCER_FUTURE_MS = 2 * 60 * 1000;
function checkProducerTime(ms, label) {
  if (ms > Date.now() + PRODUCER_FUTURE_MS)
    throw new Error(label + ' in future');
}
// MAX_MEMBERS / MAX_WIRE: single source in crypto.js (G52).
// Direct-call guards (batch G17): malformed opts/ring/params are a
// caller bug (explicit TypeError, never a deep destructure/crypto
// throw); a non-finite clock reads as now, and a non-finite policy
// bound falls back to its default instead of comparing NaN and
// silently disabling rotation. Epoch/key semantics unchanged.
//
// G42 getter/snapshot guards: every entry snapshots the ring
// {room,currentEpoch,keys,members,keepEpochs} and its opts/params
// fields exactly once via safeRead before any validation or side
// effect, and the whole call judges/acts on that one snapshot, so
// epoch, key, room and member set can never fork mid-call and a
// flipping/throwing getter can never redirect a rotation or echo
// its original error. Unreadable opts/params/ring fields are a
// fixed TypeError naming the field only. Member lists are copied
// element by element (each read once) at entry and stored/returned
// as copies, never aliases of the caller's array; a present-but-
// null members/keepEpochs/counter never downgrades to a default.
// Wire format and epoch semantics are unchanged.
const nowOr = (v) => (Number.isFinite(v) ? v : Date.now());
// Copy a member-list array, each element read exactly once.
// Returns null when the value is not an array or any element /
// the length is unreadable; validation is checkMembers' job.
function copyMembersOrNull(members) {
  let len;
  try {
    if (!Array.isArray(members)) return null;
    len = members.length;
  } catch { return null; }
  if (!Number.isSafeInteger(len) || len < 0 || len > MAX_MEMBERS)
    return null;
  const out = [];
  for (let i = 0; i < len; i++) {
    const r = safeRead(members, i);
    if (!r.ok) return null;
    out.push(r.value);
  }
  return out;
}
// Snapshot the ring fields a call uses, exactly once. members is
// stored in the snapshot as a copy when it is an array (elements
// read once, unreadable element = fixed TypeError); a non-array
// members value is carried raw so each caller can fail closed in
// its own terms (decrypt: empty/non-array current-epoch member
// set never decrypts; install/rotate/apply overwrite it).
function snapshotRing(ring, fn, extraFields = []) {
  if (!safeIsObj(ring))
    throw new TypeError(fn + ': GroupKeyRing required');
  const snap = snapshotFields(ring,
    ['room', 'currentEpoch', 'keys', 'members', 'keepEpochs',
      ...extraFields], fn + ' ring');
  let keysOk = false;
  try { keysOk = snap.keys instanceof Map; } catch { keysOk = false; }
  if (!keysOk || !Number.isSafeInteger(snap.currentEpoch) ||
      snap.currentEpoch < 0)
    throw new TypeError(fn + ': GroupKeyRing required');
  // G57 depth check: a hand-tampered ring.room (number/array/'-'
  // reserved/invalid) fails here, before any wire is produced
  // carrying a room the receiver side would reject.
  checkRoom(snap.room);
  let membersIsArray = false;
  try { membersIsArray = Array.isArray(snap.members); }
  catch { membersIsArray = false; }
  if (membersIsArray) {
    const copy = copyMembersOrNull(snap.members);
    if (!copy)
      throw new TypeError(fn + ' ring.members unreadable');
    snap.members = copy;
  }
  return snap;
}
// A present expectFrom (!== undefined) must be a legal member
// name: ''/null/non-string/illegal is a fixed TypeError, never a
// silently skipped sender check (G42, same口径 as crypto G40).
function checkExpectFrom(expectFrom, fn) {
  if (expectFrom === undefined) return;
  try { checkName(expectFrom); }
  catch {
    throw new TypeError(fn + ' params.expectFrom must be a member name');
  }
}
function checkEpoch(epoch) {
  if (!Number.isSafeInteger(epoch) || epoch < 1 || epoch > MAX_EPOCH)
    throw new Error('invalid epoch');
  return epoch;
}
// Validate a member list from its entry snapshot copy and return
// that copy (never the caller's array): non-empty, capped, every
// name legal, no duplicates. Present-but-null/non-array and
// unreadable elements are invalid, never downgraded.
function checkMembers(members) {
  const copy = copyMembersOrNull(members);
  if (!copy || !copy.length)
    throw new Error('invalid member list');
  copy.forEach(checkName);
  if (new Set(copy).size !== copy.length)
    throw new Error('invalid member list');
  return copy;
}

function checkRoom(room) {
  // G57: typeof first -- the regex alone coerces 123 / ['room']
  // to a passing string and stores the non-string verbatim.
  // G56: '-' is reserved (presence no-room sentinel) on every end.
  if (typeof room !== 'string' || room === '-' ||
      !/^[A-Za-z0-9_-]{1,64}$/.test(room))
    throw new Error('invalid room name');
  return room;
}
function aad(room, epoch, from) {
  return Buffer.from(JSON.stringify(['muse-bridge-group-v1', room, epoch, from]));
}

// S1 owner-signed member change (Bibby 2026-12-21): adding/removing
// members requires the owner's Ed25519 signature over a plaintext
// statement naming who is added/removed, the member table before and
// after, fingerprints and the new epoch -- never a blind hash. The
// new table must contain owner (wraps then contain owner too, since
// wraps match the member list exactly). Periodic rotation with an
// unchanged table needs no owner signature. Enforcement triggers
// when the current or new table contains 'owner' or the caller
// supplies ownerEd; ownerless legacy/test rooms keep old semantics.
const OWNER_NAME = 'owner';
const sameSet = (a, b) => a.length === b.length &&
  [...a].sort().join(',') === [...b].sort().join(',');
const AUTH_FIELDS = ['v', 'kind', 'room', 'epoch', 'reason',
  'prevMembers', 'members', 'added', 'removed', 'fingerprints'];
const AUTH_REASONS = ['init', 'join', 'leave', 'compromise'];
const FINGERPRINT_RE = /^[0-9a-f]{64}$/;
// Canonical statement form (slice 2): fixed field order and
// fingerprints keys sorted, so signer and verifier serialise the
// same bytes regardless of insertion order (swap added=zzz /
// removed=aaa used to sign fingerprints as {zzz,aaa}).
function canonicalFingerprints(fps, order) {
  const out = {};
  if (!fps || typeof fps !== 'object' || Array.isArray(fps)) return out;
  const keys = order || Object.keys(fps).sort();
  for (const k of keys)
    if (Object.prototype.hasOwnProperty.call(fps, k)) out[k] = fps[k];
  return out;
}
function memberChangeStatement(o) {
  const prev = [...o.prevMembers].sort(), next = [...o.members].sort();
  return {
    v: 1, kind: 'member-change', room: o.room, epoch: o.epoch,
    reason: o.reason, prevMembers: prev, members: next,
    added: next.filter((n) => !prev.includes(n)),
    removed: prev.filter((n) => !next.includes(n)),
    fingerprints: canonicalFingerprints(o.fingerprints),
  };
}
// Human-readable plaintext the owner reads before signing.
function formatMemberChangeRequest(stmt) {
  const fp = (n) => (stmt.fingerprints && stmt.fingerprints[n]) || '未提供';
  const lines = [
    '成员变更签名请求（请看清明文再签，不盲签哈希）',
    '房间: ' + stmt.room + '  新 epoch: ' + stmt.epoch +
      '  原因: ' + stmt.reason,
    '变更前成员: ' + stmt.prevMembers.join(', '),
    '变更后成员: ' + stmt.members.join(', '),
    '新增: ' + (stmt.added.join(', ') || '无'),
    '移除: ' + (stmt.removed.join(', ') || '无'),
  ];
  for (const n of stmt.added) lines.push('新增成员指纹 ' + n + ': ' + fp(n));
  for (const n of stmt.removed) lines.push('移除成员指纹 ' + n + ': ' + fp(n));
  return lines.join('\n');
}
function signMemberChange(stmt, ownerEdPrivPem) {
  const auth = { ...stmt };
  auth.sig_b64 = c.sign(null,
    Buffer.from(JSON.stringify(stmt)), ownerEdPrivPem).toString('base64');
  return auth;
}
function verifyMemberChange(auth, expected, ownerEdPubPem) {
  const fail = () => { throw new Error(
    'member change requires valid owner signature'); };
  if (!auth || typeof auth !== 'object' || Array.isArray(auth)) fail();
  if (!ownerEdPubPem) fail();
  // Unknown/missing fields reject: a signed statement is exactly
  // the canonical field set plus sig_b64, nothing smuggled along.
  let keys;
  try { keys = Object.keys(auth); } catch { fail(); }
  if (keys.length !== AUTH_FIELDS.length + 1 ||
      !AUTH_FIELDS.every((f) => keys.includes(f)) ||
      !keys.includes('sig_b64')) fail();
  const stmt = memberChangeStatement(expected);
  const { sig_b64, ...unsigned } = auth;
  // Exact statement match: room/epoch/reason/tables/added/removed.
  for (const k of ['v', 'kind', 'room', 'epoch', 'reason'])
    if (unsigned[k] !== stmt[k]) fail();
  for (const k of ['prevMembers', 'members', 'added', 'removed'])
    if (JSON.stringify(unsigned[k]) !== JSON.stringify(stmt[k])) fail();
  // Fingerprints may only name added/removed members, values are
  // join fingerprints (64 lowercase hex). When the caller pins the
  // expected fingerprints they must match exactly (order aside).
  const fps = unsigned.fingerprints;
  if (!fps || typeof fps !== 'object' || Array.isArray(fps)) fail();
  const fpKeys = Object.keys(fps);
  const allowed = new Set([...stmt.added, ...stmt.removed]);
  for (const k of fpKeys)
    if (!allowed.has(k) || typeof fps[k] !== 'string' ||
        !FINGERPRINT_RE.test(fps[k])) fail();
  if (expected.fingerprints !== undefined &&
      JSON.stringify(canonicalFingerprints(fps)) !==
        JSON.stringify(canonicalFingerprints(expected.fingerprints)))
    fail();
  try { strictB64(sig_b64, 'ownerAuth.sig_b64'); } catch { fail(); }
  if (Buffer.from(sig_b64, 'base64').length !== 64) fail();
  // Dual verify: canonical bytes first, then the statement exactly
  // as received (legacy non-canonical fingerprints key order, e.g.
  // owner-web added-then-removed), then the two legacy insertion
  // orders -- the last two let a canonicalised stored copy of a
  // legacy-signed statement still verify after capture/import.
  // Every candidate carries fields already proven equal to the
  // expected statement above; only key order differs.
  const candidates = [];
  const addCandidate = (obj) => {
    const text = JSON.stringify(obj);
    if (!candidates.includes(text)) candidates.push(text);
  };
  addCandidate({ ...stmt, fingerprints: canonicalFingerprints(fps) });
  addCandidate(unsigned);
  for (const order of [[...stmt.added, ...stmt.removed],
                       [...stmt.removed, ...stmt.added],
                       [...fpKeys].sort().reverse()])
    addCandidate({ ...stmt,
      fingerprints: canonicalFingerprints(fps, order) });
  const sig = Buffer.from(sig_b64, 'base64');
  for (const text of candidates) {
    let ok = false;
    try {
      ok = c.verify(null, Buffer.from(text), ownerEdPubPem, sig);
    } catch { ok = false; }
    if (ok) return;
  }
  fail();
}
// Returns true when this rotation changes the member table of an
// owner room and therefore needs owner authorization.
function needsOwnerAuth(prev, next, ownerEd) {
  if (!prev.length || sameSet(prev, next)) return false;
  return !!ownerEd || prev.includes(OWNER_NAME) ||
    next.includes(OWNER_NAME);
}
function checkOwnerAuth(prev, next, ctx) {
  if (!needsOwnerAuth(prev, next, ctx.ownerEd)) return;
  if (!next.includes(OWNER_NAME))
    throw new Error('member change rejected: new member table must contain owner');
  verifyMemberChange(ctx.ownerAuth,
    { room: ctx.room, epoch: ctx.epoch, reason: ctx.reason,
      prevMembers: prev, members: next }, ctx.ownerEd);
}
// Snapshot-copy one ownerAuth statement field by field (each read
// once, G42) into canonical form (fixed field order, sorted
// member lists, sorted fingerprints keys): returns {copy} or
// {reason} with a reason code only. Shape rules mirror
// verifyMemberChange: exact field set (unknown fields reject),
// added/removed derived from prev->members, fingerprints keys a
// subset of added+removed with 64-hex values. Reasons join/leave/
// init and compromise: a compromise rotation that also changes
// the table is owner-signed with reason 'compromise' and its
// statement belongs in the chain like any other table change
// (slice 2 decision); a same-table compromise needs no statement
// and captures nothing. Signature validity is verifyMemberChange's
// job, not this copy's -- callers must verify before trusting.
function copyOwnerAuthDetailed(auth) {
  if (!safeIsObj(auth)) return { reason: 'shape' };
  let keys;
  try { keys = Object.keys(auth); } catch { return { reason: 'shape' }; }
  for (const k of keys)
    if (k !== 'sig_b64' && !AUTH_FIELDS.includes(k))
      return { reason: 'unknown-field' };
  const o = {};
  for (const f of [...AUTH_FIELDS, 'sig_b64']) {
    const r = safeRead(auth, f);
    if (!r.ok || r.value === undefined) return { reason: 'shape' };
    o[f] = r.value;
  }
  if (o.v !== 1 || o.kind !== 'member-change') return { reason: 'shape' };
  try { checkRoom(o.room); } catch { return { reason: 'shape' }; }
  if (!Number.isSafeInteger(o.epoch) || o.epoch < 1 ||
      o.epoch > MAX_EPOCH) return { reason: 'epoch' };
  if (!AUTH_REASONS.includes(o.reason))
    return { reason: 'unsupported-reason' };
  for (const f of ['prevMembers', 'members', 'added', 'removed']) {
    const copy = copyMembersOrNull(o[f]);
    if (!copy) return { reason: 'shape' };
    try { copy.forEach(checkName); } catch { return { reason: 'shape' }; }
    if (new Set(copy).size !== copy.length) return { reason: 'shape' };
    if (JSON.stringify(copy) !== JSON.stringify([...copy].sort()))
      return { reason: 'shape' };
    o[f] = copy;
  }
  if (!o.members.length) return { reason: 'shape' };
  const derived = memberChangeStatement({ room: o.room,
    epoch: o.epoch, reason: o.reason, prevMembers: o.prevMembers,
    members: o.members });
  if (JSON.stringify(o.added) !== JSON.stringify(derived.added) ||
      JSON.stringify(o.removed) !== JSON.stringify(derived.removed))
    return { reason: 'shape' };
  if (!safeIsObj(o.fingerprints)) return { reason: 'fingerprint' };
  let fpNames;
  try { fpNames = Object.keys(o.fingerprints); }
  catch { return { reason: 'fingerprint' }; }
  const allowed = new Set([...o.added, ...o.removed]);
  const fingerprints = {};
  for (const n of [...fpNames].sort()) {
    if (!allowed.has(n)) return { reason: 'fingerprint' };
    const r = safeRead(o.fingerprints, n);
    if (!r.ok || typeof r.value !== 'string' ||
        !FINGERPRINT_RE.test(r.value))
      return { reason: 'fingerprint' };
    fingerprints[n] = r.value;
  }
  o.fingerprints = fingerprints;
  try { strictB64(o.sig_b64, 'ownerAuth.sig_b64'); }
  catch { return { reason: 'signature' }; }
  if (Buffer.from(o.sig_b64, 'base64').length !== 64)
    return { reason: 'signature' };
  return { copy: o };
}
function copyOwnerAuth(auth) {
  const r = copyOwnerAuthDetailed(auth);
  return r.copy || null;
}
// Sanitise a stored/in-memory auth chain into detached copies:
// malformed entries are dropped by the caller-chosen policy --
// `strict` (persistence load/save) throws on any malformed entry,
// best-effort (capture during rotate/apply) keeps the valid rest
// so storing can never break a rotation that used to succeed.
// Dedupes by epoch (first wins: a later same-epoch entry never
// overwrites an earlier one), sorts ascending, keeps the newest
// MAX_AUTH_CHAIN. Entries are shape-checked only; signature trust
// is established at capture time and re-verified when a later
// slice actually uses the chain.
function sanitizeAuthChain(value, room, strict) {
  if (value === undefined) return [];
  if (!Array.isArray(value)) {
    if (strict) throw new Error('stored ring authChain must be an array');
    return [];
  }
  let len;
  try { len = value.length; } catch { len = -1; }
  if (!Number.isSafeInteger(len) || len < 0 || len > 1024) {
    if (strict) throw new Error('stored ring authChain must be an array');
    return [];
  }
  const byEpoch = new Map();
  for (let i = 0; i < len; i++) {
    const r = safeRead(value, i);
    const copy = r.ok ? copyOwnerAuth(r.value) : null;
    if (!copy || copy.room !== room) {
      if (strict) throw new Error('stored ring authChain entry invalid');
      continue;
    }
    if (!byEpoch.has(copy.epoch)) byEpoch.set(copy.epoch, copy);
  }
  return [...byEpoch.values()].sort((a, b) => a.epoch - b.epoch)
    .slice(-MAX_AUTH_CHAIN);
}
// Verify one chain entry against its own statement fields (the
// statement is self-describing: prevMembers->members at its
// epoch/reason). Returns true only on a real owner signature --
// shape-valid but unverifiable entries never enter or leave a
// chain (Ada slice-2 observation).
function verifyChainEntry(copy, ownerEd) {
  try {
    verifyMemberChange(copy,
      { room: copy.room, epoch: copy.epoch, reason: copy.reason,
        prevMembers: copy.prevMembers, members: copy.members,
        fingerprints: copy.fingerprints }, ownerEd);
    return true;
  } catch { return false; }
}
// Capture a member-change ownerAuth into ring.authChain after a
// successful rotate/apply. Only a statement that verifies against
// the owner key AND connects this ring's previous table to the new
// table at this epoch/reason is stored; anything else stores
// nothing, counts a capture failure with a reason code, and never
// throws -- storing must not change rotation acceptance. Fresh
// ring (previous table empty, e.g. a seat installed straight onto
// the current table): the statement's own prevMembers is the
// verification anchor, bounded to members == installed table and
// epoch == installed epoch, so an old statement cannot be
// replayed into a fresh ring. Same-epoch capture is first-wins.
function captureOwnerAuth(ring, snap, ctx) {
  try {
    if (!ctx.ownerAuth) return;
    if (sameSet(ctx.prevMembers, ctx.members)) return;
    if (!ctx.ownerEd) {
      noteAuthChain(ctx.room, 'captureFailed', 'owner-key-missing');
      return;
    }
    const detailed = copyOwnerAuthDetailed(ctx.ownerAuth);
    if (!detailed.copy) {
      noteAuthChain(ctx.room, 'captureFailed', detailed.reason);
      return;
    }
    const copy = detailed.copy;
    let prevForVerify = ctx.prevMembers;
    if (!ctx.prevMembers.length) {
      if (copy.epoch !== ctx.epoch) {
        noteAuthChain(ctx.room, 'captureFailed', 'epoch');
        return;
      }
      if (!sameSet(copy.members, ctx.members)) {
        noteAuthChain(ctx.room, 'captureFailed', 'adjacency');
        return;
      }
      prevForVerify = copy.prevMembers;
    }
    try {
      verifyMemberChange(copy,
        { room: ctx.room, epoch: ctx.epoch, reason: ctx.reason,
          prevMembers: prevForVerify, members: ctx.members },
        ctx.ownerEd);
    } catch {
      noteAuthChain(ctx.room, 'captureFailed', 'signature');
      return;
    }
    const chain = sanitizeAuthChain(snap.authChain, ctx.room, false);
    const existing = chain.find((a) => a.epoch === copy.epoch);
    if (existing) {
      if (JSON.stringify(existing) !== JSON.stringify(copy))
        noteAuthChain(ctx.room, 'fork', 'same-epoch-fork');
      return;
    }
    chain.push(copy);
    chain.sort((a, b) => a.epoch - b.epoch);
    ring.authChain = chain.slice(-MAX_AUTH_CHAIN);
    noteAuthChain(ctx.room, 'captureOk');
  } catch {
    noteAuthChain(ctx.room, 'captureFailed', 'shape');
  }
}
// Import carried chain entries into ring.authChain (slice 2
// same-table backfill; table-diverged catch-up is slice 3 and is
// NOT enabled here). WARNING (go slice-3 prerequisite): the
// stored chain may contain gaps -- captures only happen for
// changes a seat actually applied, import only backfills what a
// carrier happened to hold, and trimming drops the oldest
// entries -- so a stored/carried chain must never be assumed
// continuous, and its entries (even individually verified and
// pairwise adjacent where present) are not by themselves proof
// that a member table may jump from one table to another. A
// table jump needs the separate continuous-adjacency proof in
// verifyAuthChainCatchup below, anchored at the local table and
// ending exactly at the target table. ctx: {room, ownerEd,
// members (installed table), currentEpoch, tableEpoch}. Rules,
// all fail-closed per
// entry with reason-code counting, never throws:
// - every entry is shape-checked and really signature-verified
//   against the owner key before it can enter the chain;
// - only epoch <= currentEpoch (future entries reject);
// - same-epoch is first-wins: identical duplicates are ignored,
//   different content at a held epoch rejects as fork and never
//   overwrites (local entries included -- a local entry that no
//   longer verifies is dropped, freeing its epoch);
// - adjacency anchoring: an entry is accepted only if it connects
//   by table adjacency (prevMembers == neighbour.members or
//   members == neighbour.prevMembers) to the local chain, to an
//   anchored entry (members == installed table and
//   epoch == tableEpoch -- the empty-chain backfill case), or to
//   a self-consistent carried segment ending at the installed
//   table; an isolated entry with no neighbour is accepted only
//   under that same anchored bound, so replaying an old statement
//   into a fresh/empty chain rejects;
// - an entry that would break existing adjacency between its
//   nearest accepted neighbours, or a table-change tail past the
//   installed table, rejects as adjacency.
// Returns {imported, rejected:[{epoch,reason}]} (epoch 0 when the
// entry had no readable epoch). Mutates only ring.authChain.
function importAuthChain(ring, incoming, ctx) {
  const rejected = [];
  const reject = (epoch, reason) => {
    rejected.push({ epoch: epoch || 0, reason });
    noteAuthChain(ctx.room, 'importRejected', reason);
  };
  try {
    if (incoming === undefined) return { imported: 0, rejected };
    if (!Array.isArray(incoming)) { reject(0, 'shape'); return { imported: 0, rejected }; }
    if (!incoming.length) return { imported: 0, rejected };
    if (!ctx.ownerEd) {
      for (let i = 0; i < incoming.length; i++)
        reject(0, 'owner-key-missing');
      return { imported: 0, rejected };
    }
    let entries = incoming;
    if (entries.length > MAX_AUTH_CHAIN) {
      noteAuthChainTruncated(ctx.room, entries.length - MAX_AUTH_CHAIN);
      entries = entries.slice(-MAX_AUTH_CHAIN);
    }
    // Local entries are re-verified before they can anchor an
    // import; unverifiable local entries are dropped.
    const accepted = new Map(); // epoch -> {copy, local}
    const localRaw = sanitizeAuthChain(ring.authChain, ctx.room, false);
    for (const copy of localRaw) {
      if (copy.epoch > ctx.currentEpoch) {
        reject(copy.epoch, 'epoch-future'); continue;
      }
      if (!verifyChainEntry(copy, ctx.ownerEd)) {
        reject(copy.epoch, 'signature'); continue;
      }
      accepted.set(copy.epoch, { copy, local: true });
    }
    const tentative = new Map();
    for (const raw of entries) {
      const detailed = copyOwnerAuthDetailed(raw);
      if (!detailed.copy) { reject(0, detailed.reason); continue; }
      const copy = detailed.copy;
      if (copy.room !== ctx.room) {
        reject(copy.epoch, 'room-mismatch'); continue;
      }
      if (copy.epoch > ctx.currentEpoch) {
        reject(copy.epoch, 'epoch-future'); continue;
      }
      if (!verifyChainEntry(copy, ctx.ownerEd)) {
        reject(copy.epoch, 'signature'); continue;
      }
      const held = accepted.get(copy.epoch) || tentative.get(copy.epoch);
      if (held) {
        if (JSON.stringify(held.copy) !== JSON.stringify(copy)) {
          rejected.push({ epoch: copy.epoch, reason: 'same-epoch-fork' });
          noteAuthChain(ctx.room, 'fork', 'same-epoch-fork');
        }
        continue;
      }
      tentative.set(copy.epoch, { copy, local: false });
    }
    const adjacent = (a, b) => sameSet(a.members, b.prevMembers);
    const acceptOne = (entry) => {
      accepted.set(entry.copy.epoch, entry);
      tentative.delete(entry.copy.epoch);
    };
    // Seeds: anchored single entry (empty-chain backfill), and the
    // tail of a self-consistent carried segment ending at the
    // installed table (segment = consecutive adjacency in epoch
    // order among tentative entries).
    for (const entry of [...tentative.values()])
      if (entry.copy.epoch === ctx.tableEpoch &&
          sameSet(entry.copy.members, ctx.members))
        acceptOne(entry);
    {
      const sorted = [...tentative.values()]
        .sort((a, b) => a.copy.epoch - b.copy.epoch);
      let segment = [];
      const flush = () => {
        if (segment.length > 1 &&
            sameSet(segment[segment.length - 1].copy.members,
              ctx.members))
          acceptOne(segment[segment.length - 1]);
        segment = [];
      };
      for (const entry of sorted) {
        if (segment.length &&
            !adjacent(segment[segment.length - 1].copy, entry.copy))
          flush();
        segment.push(entry);
      }
      flush();
    }
    // Grow from accepted entries by adjacency until no progress.
    let progress = true;
    while (progress && tentative.size) {
      progress = false;
      const acceptedSorted = [...accepted.values()]
        .sort((a, b) => a.copy.epoch - b.copy.epoch);
      for (const entry of [...tentative.values()]
          .sort((a, b) => a.copy.epoch - b.copy.epoch)) {
        const copy = entry.copy;
        let pred = null, succ = null;
        for (const a of acceptedSorted) {
          if (a.copy.epoch < copy.epoch) pred = a;
          else if (a.copy.epoch > copy.epoch && !succ) succ = a;
        }
        const fitsPred = pred && adjacent(pred.copy, copy);
        const fitsSucc = succ && adjacent(copy, succ.copy);
        if (!fitsPred && !fitsSucc) continue;
        // Would break existing adjacency between nearest neighbours.
        if (pred && succ && adjacent(pred.copy, succ.copy) &&
            !(fitsPred && fitsSucc)) continue;
        // Table-change tail past the installed table: a later
        // change away from the current table is not backfill.
        if (copy.epoch > ctx.tableEpoch &&
            !sameSet(copy.members, ctx.members) &&
            acceptedSorted.some((a) => a.copy.epoch < copy.epoch &&
              sameSet(a.copy.members, ctx.members))) continue;
        acceptOne(entry);
        progress = true;
        break;
      }
    }
    for (const entry of tentative.values())
      reject(entry.copy.epoch, 'adjacency');
    const merged = [...accepted.values()]
      .sort((a, b) => a.copy.epoch - b.copy.epoch);
    const kept = merged.slice(-MAX_AUTH_CHAIN);
    if (merged.length > kept.length)
      noteAuthChainTruncated(ctx.room, merged.length - kept.length);
    ring.authChain = kept.map((e) => e.copy);
    const imported = kept.filter((e) => !e.local).length;
    if (imported) noteAuthChain(ctx.room, 'importOk', null, imported);
    return { imported, rejected };
  } catch {
    reject(0, 'shape');
    return { imported: 0, rejected };
  }
}
// Continuous-adjacency catch-up proof (auth-chain slice 3, first
// cut: pure function only, NOT wired into distribution/resync
// acceptance -- that wiring is the next cut and must not be
// inferred from this function existing). Proves that a presented
// sequence of owner-signed member-change statements connects the
// installed table to a target table with no missing step, so a
// later slice can let a seat that missed join/leave rotations
// jump tables on owner authority alone. The stored/carried chain
// may have gaps (see importAuthChain), so this proof re-checks
// the exact presented segment end to end; it never trusts that
// the segment came from a stored chain.
//
// params: {room, fromMembers, fromTableEpoch, fromFingerprints,
//   toMembers, toTableEpoch, knownFingerprints, entries, ownerEd}
// All fields are required and unknown fields reject: there is no
// group-key epoch input on purpose, so a caller cannot bind this
// proof to currentEpoch by mistake.
// - fromMembers/fromTableEpoch: the installed authorisation
//   table and the tableEpoch at which it took effect (the pair
//   must come from the same installed table). The first entry's
//   prevMembers must equal fromMembers exactly and its epoch
//   must be > fromTableEpoch; an entry at fromTableEpoch naming
//   a different table is a fork, and one naming the installed
//   table is a replay of the anchor, not a catch-up step.
// - toMembers/toTableEpoch: the target table and the tableEpoch
//   at which it took effect. Binding is exact: the last entry's
//   epoch must equal toTableEpoch and its members must equal
//   toMembers. A segment ending before toTableEpoch rejects
//   even when its tail table matches (epoch inflation / replay
//   of an older segment under a newer claimed tableEpoch), and
//   an entry at toTableEpoch naming a different table is a fork.
//   Epoch-number gaps between entries are fine (periodic
//   rotations); table-adjacency gaps are not. Freshness of
//   toTableEpoch itself (that the caller obtained it from the
//   presenting distribution/resync, not from the segment) is
//   the wiring cut's job, as is checking the distribution's
//   group-key epoch against toTableEpoch.
// - fromFingerprints: {name: joinFingerprint} for exactly the
//   installed table (keys == fromMembers, owner included).
// - knownFingerprints: {name: joinFingerprint} for exactly the
//   target table (keys == toMembers, owner included) -- the
//   fingerprint set the caller intends to install/keep for the
//   target, assembled from presented keys. Consistency is
//   checked for the whole target table, not only additions:
//   a member added by the segment (including a name removed
//   and later re-added, whose fingerprint may legitimately
//   differ from its earlier incarnation) must match the latest
//   adding statement's fingerprint, while a continuing member
//   (owner included) must match fromFingerprints exactly. A
//   continuing member with a different fingerprint is a rekey,
//   which a member-change chain does not prove: it rejects
//   here and needs separate owner authorisation in the wiring
//   cut, never silent acceptance under name continuity.
// - entries: the presented statements, in order. Order is part
//   of the proof: epochs must be strictly ascending as
//   presented (never sorted into compliance here). An exact
//   repeat of an earlier entry rejects as 'duplicate'; a
//   different statement at an already-seen epoch rejects as
//   'fork' (same epoch, different table/statement). Added and
//   removed are derived from prevMembers -> members and must
//   match the statement's self-reported lists exactly (an
//   under-reported added list rejects); fingerprints are
//   mandatory for every derived added and removed name, so a
//   legacy statement signed without fingerprints cannot prove
//   a table jump, and a removed name's fingerprint must match
//   the fingerprint it held in the table it leaves.
// - ownerEd: owner Ed25519 public key (PEM), as elsewhere.
//
// Checks, first failure wins, all fail-closed: params shape and
// exact field set, owner present in both endpoint tables,
// tableEpoch binding (including same-epoch fork at either
// endpoint), exact fingerprint sets, non-empty segment of at
// most MAX_AUTH_CHAIN entries, then per entry: exact statement
// shape with derived added/removed, room match, duplicate/fork
// and strictly ascending epoch within (fromTableEpoch,
// toTableEpoch], owner in prevMembers and members, an actual
// table change, real owner signature over the statement,
// mandatory changed-name fingerprints; then the chain
// relations: first prevMembers == fromMembers (anchor), each
// prevMembers == previous members (adjacency -- a missing
// intermediate step rejects here), last entry exactly at
// toTableEpoch with members == toMembers (tail); finally the
// whole-target fingerprint walk described above. Statement
// reason vs added/removed direction is not cross-checked (the
// owner signature is the authority; same as verifyMemberChange).
//
// Pure: no mutation of params/entries, no stats, no logging, no
// I/O; malformed input returns a reason instead of throwing.
// Returns {ok: true, entries: [canonical detached copies],
// fingerprints: {name: fp}} where fingerprints is the full
// validated target-table fingerprint set (every toMembers name,
// owner included) for the caller to bind installed keys
// against, or {ok: false, reason, index?, epoch?} with reason
// one of: shape / unknown-field / unsupported-reason / epoch
// (from statement shape checks), owner-key-missing,
// room-mismatch, empty-chain, chain-too-long, epoch-order,
// duplicate, fork, owner-missing, no-change, signature,
// fingerprint, anchor, adjacency, tail. A same-table target
// needs no proof and is not proved here: an empty segment
// always rejects, even if the tables match.
function verifyAuthChainCatchup(params) {
  const fail = (reason, index, epoch) => ({ ok: false, reason,
    ...(index !== undefined ? { index } : {}),
    ...(epoch !== undefined ? { epoch } : {}) });
  // Snapshot a fingerprint set that must cover exactly `members`:
  // missing, extra or malformed entries return null rather than
  // silently weakening the whole-table consistency check.
  const exactFingerprints = (value, members) => {
    if (!safeIsObj(value)) return null;
    let names;
    try { names = Object.keys(value); } catch { return null; }
    if (!sameSet(names, members)) return null;
    const out = {};
    for (const n of names) {
      const r = safeRead(value, n);
      if (!r.ok || typeof r.value !== 'string' ||
          !FINGERPRINT_RE.test(r.value))
        return null;
      out[n] = r.value;
    }
    return out;
  };
  try {
    if (!safeIsObj(params)) return fail('shape');
    const FIELDS = ['room', 'fromMembers', 'fromTableEpoch',
      'fromFingerprints', 'toMembers', 'toTableEpoch',
      'knownFingerprints', 'entries', 'ownerEd'];
    let keys;
    try { keys = Object.keys(params); } catch { return fail('shape'); }
    for (const k of keys)
      if (!FIELDS.includes(k)) return fail('unknown-field');
    const p = {};
    for (const f of FIELDS) {
      const r = safeRead(params, f);
      if (!r.ok) return fail('shape');
      p[f] = r.value;
    }
    try { checkRoom(p.room); } catch { return fail('shape'); }
    if (!p.ownerEd) return fail('owner-key-missing');
    let fromMembers, toMembers;
    try {
      fromMembers = checkMembers(p.fromMembers);
      toMembers = checkMembers(p.toMembers);
    } catch { return fail('shape'); }
    if (!fromMembers.includes(OWNER_NAME) ||
        !toMembers.includes(OWNER_NAME))
      return fail('owner-missing');
    if (p.fromTableEpoch === undefined ||
        p.toTableEpoch === undefined)
      return fail('shape');
    if (!Number.isSafeInteger(p.fromTableEpoch) ||
        p.fromTableEpoch < 1 || p.fromTableEpoch > MAX_EPOCH ||
        !Number.isSafeInteger(p.toTableEpoch) ||
        p.toTableEpoch < 1 || p.toTableEpoch > MAX_EPOCH)
      return fail('epoch-order');
    // Same tableEpoch, different table: a fork at the endpoints,
    // never a catch-up. Equal epoch and table is no jump at all.
    if (p.toTableEpoch === p.fromTableEpoch &&
        !sameSet(fromMembers, toMembers))
      return fail('fork', undefined, p.toTableEpoch);
    if (p.toTableEpoch <= p.fromTableEpoch)
      return fail('epoch-order');
    if (p.fromFingerprints === undefined ||
        p.knownFingerprints === undefined)
      return fail('shape');
    const fromFps = exactFingerprints(p.fromFingerprints,
      fromMembers);
    if (!fromFps) return fail('fingerprint');
    const knownFps = exactFingerprints(p.knownFingerprints,
      toMembers);
    if (!knownFps) return fail('fingerprint');
    if (!Array.isArray(p.entries)) return fail('shape');
    let len;
    try { len = p.entries.length; } catch { return fail('shape'); }
    if (!Number.isSafeInteger(len) || len < 0) return fail('shape');
    if (len === 0) return fail('empty-chain');
    if (len > MAX_AUTH_CHAIN) return fail('chain-too-long');
    const copies = [];
    const byEpoch = new Map(); // epoch -> canonical copy JSON
    let prevEpoch = p.fromTableEpoch;
    for (let i = 0; i < len; i++) {
      const r = safeRead(p.entries, i);
      if (!r.ok) return fail('shape', i);
      const detailed = copyOwnerAuthDetailed(r.value);
      if (!detailed.copy) return fail(detailed.reason, i);
      const copy = detailed.copy;
      if (copy.room !== p.room)
        return fail('room-mismatch', i, copy.epoch);
      // Duplicate vs fork: an exact repeat is a duplicate; any
      // other statement at an already-seen epoch conflicts with
      // the first statement at that epoch.
      const seen = byEpoch.get(copy.epoch);
      if (seen !== undefined)
        return fail(seen === JSON.stringify(copy) ?
          'duplicate' : 'fork', i, copy.epoch);
      // Anchor-epoch binding: a statement at the installed
      // tableEpoch either names a different table (fork) or
      // replays the statement that installed the local table
      // (duplicate); a catch-up step must postdate it.
      if (copy.epoch === p.fromTableEpoch)
        return fail(sameSet(copy.members, fromMembers) ?
          'duplicate' : 'fork', i, copy.epoch);
      // Target-epoch binding: a statement at toTableEpoch naming
      // a different table than the claimed target is a fork.
      if (copy.epoch === p.toTableEpoch &&
          !sameSet(copy.members, toMembers))
        return fail('fork', i, copy.epoch);
      if (copy.epoch <= prevEpoch || copy.epoch > p.toTableEpoch)
        return fail('epoch-order', i, copy.epoch);
      prevEpoch = copy.epoch;
      byEpoch.set(copy.epoch, JSON.stringify(copy));
      if (!copy.prevMembers.includes(OWNER_NAME) ||
          !copy.members.includes(OWNER_NAME))
        return fail('owner-missing', i, copy.epoch);
      if (sameSet(copy.prevMembers, copy.members))
        return fail('no-change', i, copy.epoch);
      // Added/removed are derived, never trusted as self-reported
      // (copyOwnerAuthDetailed already enforces this; re-derive
      // here so the fingerprint coverage below keys off the
      // tables themselves).
      const derivedAdded = copy.members.filter(
        (n) => !copy.prevMembers.includes(n));
      const derivedRemoved = copy.prevMembers.filter(
        (n) => !copy.members.includes(n));
      if (JSON.stringify(derivedAdded) !==
            JSON.stringify(copy.added) ||
          JSON.stringify(derivedRemoved) !==
            JSON.stringify(copy.removed))
        return fail('shape', i, copy.epoch);
      if (!verifyChainEntry(copy, p.ownerEd))
        return fail('signature', i, copy.epoch);
      for (const n of [...derivedAdded, ...derivedRemoved])
        if (!copy.fingerprints[n])
          return fail('fingerprint', i, copy.epoch);
      copies.push(copy);
    }
    if (!sameSet(copies[0].prevMembers, fromMembers))
      return fail('anchor', 0, copies[0].epoch);
    for (let i = 1; i < copies.length; i++)
      if (!sameSet(copies[i].prevMembers, copies[i - 1].members))
        return fail('adjacency', i, copies[i].epoch);
    const last = copies[copies.length - 1];
    // Exact tail binding: ending at the right table before
    // toTableEpoch is not proof for toTableEpoch (inflation /
    // replay), and ending at a different table is not the target.
    if (last.epoch !== p.toTableEpoch ||
        !sameSet(last.members, toMembers))
      return fail('tail', copies.length - 1, last.epoch);
    // Whole-target fingerprint walk: start from the installed
    // table's fingerprints, apply each step's removals (the
    // removed fingerprint must match the one held) and
    // additions (latest addition wins, so a removed-then-
    // re-added name binds to its re-add fingerprint), leaving
    // continuing members -- owner included -- bound to their
    // installed fingerprints. The result must equal
    // knownFingerprints for every target member.
    const currentFps = new Map(Object.entries(fromFps));
    for (let i = 0; i < copies.length; i++) {
      const copy = copies[i];
      for (const n of copy.removed) {
        if (currentFps.get(n) !== copy.fingerprints[n])
          return fail('fingerprint', i, copy.epoch);
        currentFps.delete(n);
      }
      for (const n of copy.added)
        currentFps.set(n, copy.fingerprints[n]);
    }
    const fingerprints = {};
    for (const n of [...toMembers].sort()) {
      if (currentFps.get(n) !== knownFps[n])
        return fail('fingerprint', copies.length - 1, last.epoch);
      fingerprints[n] = knownFps[n];
    }
    return { ok: true, entries: copies, fingerprints };
  } catch {
    return fail('shape');
  }
}
// Entries safe to carry on the wire: local chain copies that
// really verify against the owner key at epoch <= currentEpoch,
// capped at MAX_AUTH_CHAIN. Without an owner key nothing is
// carried (unverifiable entries are never forwarded).
function carryAuthChain(ring, ctx) {
  try {
    const raw = sanitizeAuthChain(ring && ring.authChain, ctx.room,
      false);
    if (!raw.length) return [];
    if (!ctx.ownerEd) {
      noteAuthChain(ctx.room, 'carryOmitted', 'owner-key-missing');
      return [];
    }
    const out = [];
    for (const copy of raw) {
      if (copy.epoch > ctx.currentEpoch) {
        noteAuthChain(ctx.room, 'carryOmitted', 'epoch-future');
        continue;
      }
      if (!verifyChainEntry(copy, ctx.ownerEd)) {
        noteAuthChain(ctx.room, 'carryOmitted', 'signature');
        continue;
      }
      out.push(copy);
    }
    return out.slice(-MAX_AUTH_CHAIN);
  } catch {
    noteAuthChain(ctx.room, 'carryOmitted', 'shape');
    return [];
  }
}
// Trim a carried chain (oldest first) so the signed payload stays
// within MAX_WIRE; returns the chain to attach (possibly empty).
// baseObj is the payload without authChain/sig_b64.
function trimAuthChainForWire(baseObj, chain, room) {
  let out = [...chain];
  const size = (ch) => Buffer.byteLength('payload=' + JSON.stringify(
    { ...baseObj, ...(ch.length ? { authChain: ch } : {}),
      sig_b64: 'A'.repeat(88) }), 'utf8');
  let dropped = 0;
  while (out.length && size(out) > MAX_WIRE) { out.shift(); dropped++; }
  if (dropped) noteAuthChainTruncated(room, dropped);
  return out;
}
// Same-epoch rotation fork: two seats rotated from the same base
// epoch and both minted epoch N with different random keys (and/or
// member tables). Detection only -- the divergent distribution is
// never applied and never stale-ACKed, so the sender's queue keeps
// retrying and the fork stays visible until the room converges on
// one branch and rotates to a higher epoch. The error carries the
// epoch only, never key material.
function groupKeyForkError(epoch) {
  const e = new Error('group-key-fork epoch ' + epoch +
    ': same-epoch distribution diverges from local key/member table' +
    ' (concurrent rotation?); not applied, must not be ACKed');
  e.code = 'group-key-fork';
  e.epoch = epoch;
  return e;
}

function sign(obj, selfEdPem) {
  obj.sig_b64 = c.sign(null, Buffer.from(JSON.stringify(obj)), selfEdPem).toString('base64');
  return 'payload=' + JSON.stringify(obj);
}
function parseSigned(text, senderEd25519Pem, kind) {
  if (typeof text !== 'string' || text.length > MAX_WIRE) throw new Error('payload too large');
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

// Install a validated epoch key into `ring` from its entry
// snapshot: every input (epoch, key bytes, member snapshot copy,
// keepEpochs, clock) is validated and every stored value prepared
// BEFORE the ring is touched, then applied in one block, so a
// validation throw leaves the ring with zero mutation (G42).
// Returns the stored member copy.
function installInto(ring, snap, epoch, key, members, now) {
  now = nowOr(now);
  checkEpoch(epoch);
  const names = checkMembers(members);
  let keyCopy = null;
  try {
    if (Buffer.isBuffer(key)) keyCopy = Buffer.from(key);
  } catch { keyCopy = null; }
  if (!keyCopy || keyCopy.length !== 32)
    throw new Error('group key must be 32 bytes');
  if (!Number.isInteger(snap.keepEpochs) || snap.keepEpochs < 1)
    throw new Error('keepEpochs must be a positive integer');
  const keep = Math.min(snap.keepEpochs, 16);
  // G57: an epoch below the retained window
  // (floor = currentEpoch - keepEpochs + 1; == floor is the
  // oldest retained epoch and stays legal) is refused before
  // any mutation -- installing it used to resurrect a pruned
  // key in memory that toJSON/fromJSON then refused to read
  // back. A newer epoch is always >= floor, jumps stay legal.
  if (epoch < snap.currentEpoch - keep + 1)
    throw new Error('epoch below retained window');
  const isCurrent = epoch >= snap.currentEpoch;
  const currentEpoch = isCurrent ? epoch : snap.currentEpoch;
  const floor = currentEpoch - keep + 1;
  // Prune list from one keys snapshot iteration, before mutating.
  let prune;
  try {
    prune = [...snap.keys.keys()].filter((e) => e < floor);
  } catch {
    throw new TypeError('install ring.keys unreadable');
  }
  const storedMembers = [...names];
  // tableEpoch: the epoch at which the current member table took
  // effect. A table change moves it to this epoch; a same-table
  // (periodic) install leaves it untouched, so it stays an anchor
  // older than currentEpoch. A ring without one (pre-slice-1, in
  // memory or migrated) anchors conservatively at its current
  // epoch -- never lower, so replay protection cannot weaken.
  const prevMembers = Array.isArray(snap.members) ? snap.members : [];
  const prevTableEpoch = Number.isSafeInteger(snap.tableEpoch) &&
    snap.tableEpoch > 0 && snap.tableEpoch <= snap.currentEpoch
    ? snap.tableEpoch : snap.currentEpoch;
  // One-shot apply: nothing below validates or reads caller input.
  snap.keys.set(epoch, keyCopy);
  for (const e of prune) snap.keys.delete(e);
  if (isCurrent) {
    ring.currentEpoch = epoch;
    ring.members = storedMembers;
    ring.tableEpoch = sameSet(prevMembers, storedMembers)
      ? prevTableEpoch : epoch;
    ring.lastRotatedAt = now;
    ring.messagesSinceRotation = 0;
  }
  return storedMembers;
}

// A member's local view of one room: keys by epoch + membership + policy state.
class GroupKeyRing {
  constructor(room, opts = {}) {
    // G42: opts.keepEpochs read exactly once; unreadable is a fixed
    // TypeError, present-but-null/non-integer never downgrades to
    // the default retention window.
    const o = snapshotParams(opts, ['keepEpochs'], 'GroupKeyRing', 'opts');
    this.room = checkRoom(room);
    const keep = o.keepEpochs === undefined
      ? DEFAULT_KEEP_EPOCHS : o.keepEpochs;
    if (!Number.isInteger(keep) || keep < 1)
      throw new Error('keepEpochs must be a positive integer');
    // Clamp retention (batch G17): an unbounded keepEpochs would
    // retain every old epoch key forever, defeating pruning.
    this.keepEpochs = Math.min(keep, 16);
    this.keys = new Map();       // epoch (int) -> Buffer(32)
    this.currentEpoch = 0;       // 0 = no key yet
    this.members = [];           // member names of the current epoch
    this.tableEpoch = 0;         // epoch the current member table took effect
    this.authChain = [];         // verified ownerAuth statements, by epoch
    this.lastRotatedAt = 0;      // ms epoch of last rotation applied/created
    this.messagesSinceRotation = 0;
  }
  has(epoch) {
    const r = safeRead(this, 'keys');
    if (!r.ok) return false;
    try { return r.value instanceof Map && r.value.has(epoch); }
    catch { return false; }
  }
  currentKey() {
    const snap = snapshotRing(this, 'currentKey');
    const k = snap.keys.get(snap.currentEpoch);
    if (!k) throw new Error('no group key for room ' +
      (typeof snap.room === 'string' ? snap.room : '') +
      ' (not joined / no distribution applied)');
    return k;
  }
  // Install a key for `epoch`, make it current, prune beyond the transition window.
  install(epoch, key, members, now = Date.now()) {
    const snap = snapshotRing(this, 'install', ['tableEpoch']);
    installInto(this, snap, epoch, key, members, now);
  }
  // Periodic-rotation policy check (membership changes rotate immediately,
  // see rotateGroupKey; this covers age / volume only).
  needsRotation(opts = {}) {
    const o = snapshotParams(opts, ['now', 'maxAgeMs', 'maxMessages'],
      'needsRotation', 'opts');
    const snap = snapshotRing(this, 'needsRotation',
      ['lastRotatedAt', 'messagesSinceRotation']);
    if (!snap.currentEpoch) return true;
    const now = nowOr(o.now);
    // 0 keeps its disable-this-trigger meaning; non-finite/negative
    // falls back to the default (NaN would never rotate).
    const bound = (v, dflt) =>
      (Number.isFinite(v) && v >= 0 ? v : dflt);
    const maxAgeMs = bound(o.maxAgeMs ?? DEFAULT_MAX_AGE_MS,
      DEFAULT_MAX_AGE_MS);
    const maxMessages = bound(o.maxMessages ?? DEFAULT_MAX_MESSAGES,
      DEFAULT_MAX_MESSAGES);
    if (maxAgeMs > 0 && now - snap.lastRotatedAt >= maxAgeMs) return true;
    if (maxMessages > 0 && snap.messagesSinceRotation >= maxMessages)
      return true;
    return false;
  }
  toJSON() {
    const snap = snapshotRing(this, 'toJSON',
      ['lastRotatedAt', 'messagesSinceRotation',
        'tableEpoch', 'authChain']);
    const keys = {};
    let entries;
    try { entries = [...snap.keys.entries()]; }
    catch { throw new TypeError('toJSON ring.keys unreadable'); }
    for (const [e, k] of entries) {
      let b64;
      try { b64 = Buffer.from(k).toString('base64'); }
      catch { throw new TypeError('toJSON ring.keys unreadable'); }
      keys[e] = b64;
    }
    // tableEpoch/authChain: absent (pre-slice-1 in-memory ring)
    // migrates conservatively -- anchor at currentEpoch, empty
    // chain. A present-but-malformed value is corruption and
    // throws, never silently downgrades the anchor.
    let tableEpoch = snap.tableEpoch;
    if (tableEpoch === undefined || tableEpoch === 0)
      tableEpoch = snap.currentEpoch;
    if (!Number.isSafeInteger(tableEpoch) || tableEpoch < 0 ||
        tableEpoch > snap.currentEpoch)
      throw new Error('toJSON ring.tableEpoch invalid');
    const authChain = sanitizeAuthChain(snap.authChain, snap.room, true);
    return {
      v: 1, room: snap.room, keepEpochs: snap.keepEpochs,
      currentEpoch: snap.currentEpoch,
      // Copy, never an alias of the live member list (G42).
      members: Array.isArray(snap.members) ? [...snap.members]
        : snap.members,
      tableEpoch, authChain,
      lastRotatedAt: snap.lastRotatedAt,
      messagesSinceRotation: snap.messagesSinceRotation, keys,
    };
  }
  static fromJSON(obj) {
    // G42: every stored field is read exactly once into a snapshot;
    // unreadable fields are a fixed TypeError (original error
    // never echoed, no key material in any message), members is
    // snapshotted as a copy and stored as a copy, and a
    // present-but-null field never downgrades to a default.
    if (!safeIsObj(obj)) throw new Error('unsupported group ring version');
    const o = snapshotFields(obj,
      ['v', 'room', 'keepEpochs', 'keys', 'currentEpoch', 'members',
        'lastRotatedAt', 'messagesSinceRotation',
        'tableEpoch', 'authChain'], 'fromJSON');
    if (o.v !== 1) throw new Error('unsupported group ring version');
    const ring = new GroupKeyRing(o.room, { keepEpochs: o.keepEpochs });
    if (!safeIsObj(o.keys))
      throw new Error('stored ring keys must be an object');
    let epochKeys;
    try { epochKeys = Object.keys(o.keys); }
    catch { throw new TypeError('fromJSON keys unreadable'); }
    const parsedKeys = new Map();
    for (const e of epochKeys) {
      // Canonical positive-integer epoch only: 'abc'->NaN, '1.5', '-1'
      // used to load as unusable keys instead of naming corruption.
      if (!/^[1-9][0-9]*$/.test(e) || !Number.isSafeInteger(Number(e)) ||
          Number(e) > MAX_EPOCH)
        throw new Error('stored ring has invalid epoch key');
      const b64 = readStrict(o.keys, e, 'fromJSON keys');
      if (typeof b64 !== 'string')
        throw new Error('stored group key for epoch ' + e + ' is not 32 bytes');
      try { strictB64(b64, 'stored group key'); }
      catch (err) {
        throw new Error('stored group key for epoch ' + e + ' is not 32 bytes');
      }
      const key = Buffer.from(b64, 'base64');
      if (key.length !== 32) throw new Error('stored group key for epoch ' + e + ' is not 32 bytes');
      parsedKeys.set(Number(e), key);
    }
    if (!Number.isSafeInteger(o.currentEpoch) || o.currentEpoch < 0 ||
        o.currentEpoch > MAX_EPOCH)
      throw new Error('stored ring currentEpoch must be a non-negative integer');
    // G42: a ring with a current epoch must carry that epoch's
    // non-empty legal member list; members absent/empty/null with
    // currentEpoch > 0 is corruption, never a memberless ring
    // whose decrypt would skip the sender check. With no current
    // epoch, members must be absent or empty (null still throws).
    let storedMembers;
    if (o.members === undefined) {
      if (o.currentEpoch > 0)
        throw new Error('stored ring members must be a non-empty array');
      storedMembers = [];
    } else {
      const copy = copyMembersOrNull(o.members);
      if (!copy)
        throw new Error('stored ring members must be an array');
      if (!copy.length) {
        if (o.currentEpoch > 0)
          throw new Error('stored ring members must be a non-empty array');
        storedMembers = [];
      } else {
        storedMembers = [...checkMembers(copy)];
      }
    }
    const counters = {};
    for (const f of ['lastRotatedAt', 'messagesSinceRotation']) {
      const v = o[f] === undefined ? 0 : o[f];
      if (typeof v !== 'number' || !Number.isFinite(v) || v < 0)
        throw new Error('stored ring ' + f + ' must be a non-negative number');
      counters[f] = v;
    }
    // Owner-close tombstone: a verified owner-signed leave that
    // removed this member clears every epoch key but keeps the new
    // epoch + post-removal member table (which must contain owner),
    // so replays/rollbacks stay stale and no old key can be used.
    // Any other keyless/missing-current shape is still corruption.
    const tombstone = o.currentEpoch > 0 && parsedKeys.size === 0 &&
      storedMembers.includes(OWNER_NAME);
    if (o.currentEpoch && !parsedKeys.has(o.currentEpoch) && !tombstone)
      throw new Error('stored ring is missing its current epoch key');
    // Internal consistency: future epochs, keys below the keep window,
    // or keys/members with no current epoch mean a corrupt/hand-edited
    // ring; loading them would bypass install-time pruning.
    const floor = o.currentEpoch - ring.keepEpochs + 1;
    for (const e of parsedKeys.keys())
      if (e > o.currentEpoch || e < floor)
        throw new Error('stored ring has epoch outside current window');
    if (!o.currentEpoch && storedMembers.length)
      throw new Error('stored ring has members but no current epoch');
    // tableEpoch/authChain (slice 1): absent in pre-slice-1 rings
    // migrates conservatively -- anchor at currentEpoch (never
    // lower, replay protection cannot weaken), empty chain.
    // Present-but-malformed is corruption, not a downgrade.
    let tableEpoch = o.tableEpoch;
    if (tableEpoch === undefined || tableEpoch === 0)
      tableEpoch = o.currentEpoch;
    if (!Number.isSafeInteger(tableEpoch) || tableEpoch < 0 ||
        tableEpoch > o.currentEpoch)
      throw new Error('stored ring tableEpoch invalid');
    const authChain = sanitizeAuthChain(o.authChain, ring.room, true);
    if (authChain.some((a) => a.epoch > o.currentEpoch))
      throw new Error('stored ring authChain epoch beyond current epoch');
    // All validation done; land the snapshot on the fresh ring.
    ring.keys = parsedKeys;
    ring.currentEpoch = o.currentEpoch;
    ring.members = storedMembers;
    ring.tableEpoch = tableEpoch;
    ring.authChain = authChain;
    ring.lastRotatedAt = counters.lastRotatedAt;
    ring.messagesSinceRotation = counters.messagesSinceRotation;
    return ring;
  }
  // Persist with private-key hygiene: dir 0700, file 0600, atomic rename.
  save(file) {
    if (typeof file !== 'string' || !file)
      throw new TypeError('save: file path required');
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
          ')，含群密钥不降级落盘，旧 ring 不动：' + require('./err-label').brokerErrLabel(e));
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
        require('./err-label').brokerErrLabel(e) + ')' +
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
  // G42: ring + params snapshotted once at entry; the members map
  // is snapshotted name-by-name (each wrap key read once) and all
  // validation completes before wrap/sign/install, so a throw
  // leaves the ring untouched and epoch/room/members/wraps all
  // come from the one snapshot.
  const snap = snapshotRing(ring, 'rotateGroupKey',
    ['tableEpoch', 'authChain']);
  const o = snapshotParams(params,
    ['from', 'selfEd', 'members', 'reason', 'id', 'now',
      'ownerAuth', 'ownerEd'],
    'rotateGroupKey');
  const from = o.from, selfEd = o.selfEd, id = o.id;
  const reason = o.reason === undefined ? 'periodic' : o.reason;
  const now = nowOr(o.now);
  // G57: future now refused before wrap/sign/install, zero
  // mutation (non-finite now already fell back to real now).
  checkProducerTime(now, 'rotateGroupKey params.now');
  checkName(from);
  // G52: a present distribution id binds to the envelope id, so
  // it must be a UUID; checked before any wrap/sign/install.
  if (id !== undefined &&
      (typeof id !== 'string' || !UUID_RE.test(id)))
    throw new TypeError('rotateGroupKey params.id must be a UUID');
  if (!REASONS.includes(reason)) throw new Error('invalid rotation reason');
  if (!safeIsObj(o.members))
    throw new TypeError('rotateGroupKey params.members must be an object');
  let names;
  try { names = Object.keys(o.members); }
  catch { throw new TypeError('rotateGroupKey params.members unreadable'); }
  if (!names.length) throw new Error('rotation needs at least one member');
  if (names.length > MAX_MEMBERS)
    throw new Error('rotation member list exceeds ' + MAX_MEMBERS);
  if (snap.currentEpoch >= MAX_EPOCH)
    throw new Error('epoch bound reached; start a new room');
  names.forEach(checkName);
  if (!names.includes(from)) throw new Error('rotator must be in the new member set');
  const memberKeys = new Map();
  for (const name of names)
    memberKeys.set(name,
      readStrict(o.members, name, 'rotateGroupKey params.members'));
  const sorted = [...names].sort();
  const epoch = snap.currentEpoch + 1;
  // S1: member-table change in an owner room needs owner signature
  // over the plaintext statement; checked before wrap/sign/install.
  const prevMembers = Array.isArray(snap.members) ? snap.members : [];
  checkOwnerAuth(prevMembers, sorted,
    { room: snap.room, epoch, reason,
      ownerAuth: o.ownerAuth, ownerEd: o.ownerEd });
  checkEpoch(epoch);
  const key = c.randomBytes(32);
  const wraps = {};
  for (const name of names) wraps[name] = wrapKey(key, memberKeys.get(name));
  // Slice 2: carry the verified auth chain on every distribution
  // (periodic included) so a same-table seat can backfill entries
  // it missed; a table change also carries its own statement.
  // Old seats ignore the unknown field. Entries are verified
  // before carrying and trimmed oldest-first to fit MAX_WIRE.
  let carry = carryAuthChain({ authChain: snap.authChain },
    { room: snap.room, ownerEd: o.ownerEd, currentEpoch: epoch });
  if (o.ownerAuth && o.ownerEd && !sameSet(prevMembers, sorted)) {
    const detailed = copyOwnerAuthDetailed(o.ownerAuth);
    const prevForVerify = prevMembers.length
      ? prevMembers : (detailed.copy && detailed.copy.prevMembers);
    let candidateOk = false;
    if (detailed.copy && prevForVerify &&
        (prevMembers.length ||
         (detailed.copy.epoch === epoch &&
          sameSet(detailed.copy.members, sorted)))) {
      try {
        verifyMemberChange(detailed.copy,
          { room: snap.room, epoch, reason,
            prevMembers: prevForVerify, members: sorted }, o.ownerEd);
        candidateOk = true;
      } catch { candidateOk = false; }
    }
    if (candidateOk) {
      const held = carry.find((a) => a.epoch === detailed.copy.epoch);
      if (!held) {
        carry.push(detailed.copy);
        carry.sort((a, b) => a.epoch - b.epoch);
        carry = carry.slice(-MAX_AUTH_CHAIN);
      } else if (JSON.stringify(held) !==
          JSON.stringify(detailed.copy))
        noteAuthChain(snap.room, 'fork', 'same-epoch-fork');
    }
  }
  const basePayload = {
    v: 1, kind: 'group-key', room: snap.room, epoch, from, ...(id ? { mid: id } : {}),
    members: [...sorted], reason, ts: new Date(now).toISOString(), wraps,
    ...(o.ownerAuth ? { ownerAuth: o.ownerAuth } : {}),
  };
  carry = trimAuthChainForWire(basePayload, carry, snap.room);
  const payload = sign({
    ...basePayload,
    ...(carry.length ? { authChain: carry } : {}),
  }, selfEd);
  installInto(ring, snap, epoch, key, sorted, now);
  captureOwnerAuth(ring, snap,
    { room: snap.room, epoch, reason, prevMembers,
      members: sorted, ownerAuth: o.ownerAuth, ownerEd: o.ownerEd });
  return payload;
}

// Apply a distribution payload received from an approved member. Returns
// {epoch, reason, members}. Stale/duplicate epochs are rejected so a
// replayed old distribution cannot roll the ring back.
function applyGroupKey(ring, text, params) {
  // G42: ring + params snapshotted once; a present expectFrom must
  // be a legal member name (fixed TypeError, never skipped), the
  // signed member list is validated from its snapshot copy, the
  // install lands from the ring snapshot, and the returned member
  // list is a copy, never an alias of ring.members.
  const snap = snapshotRing(ring, 'applyGroupKey',
    ['tableEpoch', 'authChain']);
  const o = snapshotParams(params,
    ['selfName', 'selfX', 'senderEd', 'expectFrom', 'expectId',
      'requireBinding', 'maxAgeMs', 'now', 'ownerEd'], 'applyGroupKey');
  checkExpectFrom(o.expectFrom, 'applyGroupKey');
  const now = nowOr(o.now);
  checkName(o.selfName);
  const p = parseSigned(text, o.senderEd, 'group-key');
  if (p.room !== snap.room) throw new Error('group-key room mismatch');
  if (o.expectFrom !== undefined && p.from !== o.expectFrom)
    throw new Error('group-key from mismatch');
  checkBinding(
    { mid: p.mid, mts: p.ts },
    { expectId: o.expectId, requireBinding: o.requireBinding,
      maxAgeMs: o.maxAgeMs, now });
  if (!REASONS.includes(p.reason)) throw new Error('invalid rotation reason');
  if (!Array.isArray(p.members) || !p.members.length) throw new Error('group-key missing members');
  const memberList = checkMembers(p.members);
  // Rotator must be in the NEW member set (sender side already
  // requires it); a distribution excluding its own sender is not
  // a rotation this ring accepts.
  checkName(p.from);
  if (!memberList.includes(p.from))
    throw new Error('group-key sender not in member list');
  if (!p.wraps || typeof p.wraps !== 'object') throw new Error('group-key missing wraps');
  const wrapNames = Object.keys(p.wraps).sort();
  const sorted = [...memberList].sort();
  if (JSON.stringify(wrapNames) !== JSON.stringify(sorted))
    throw new Error('group-key wraps do not match member list');
  if (!memberList.includes(o.selfName)) {
    // Invalid epoch keeps the historical not-a-member error (and
    // never echoes the peer epoch value).
    if (!Number.isSafeInteger(p.epoch) || p.epoch < 1 ||
        p.epoch > MAX_EPOCH)
      throw new Error('not a member of this epoch (removed, or distribution not for this member)');
    // Owner one-click close / removal (Bibby batch 2026-12-24): a
    // distribution excluding self is accepted ONLY as an auto-leave
    // when every check holds — sender is owner (signature already
    // verified above under the caller-supplied owner key), reason
    // 'leave', epoch newer than ours, our current table contains
    // self+owner, the new table contains owner, wraps match (above)
    // and ownerAuth verifies prev->next. Anything else (forged,
    // unsigned, non-owner sender, stale) throws with zero mutation,
    // exactly as before. On success the ring is tombstoned: all
    // epoch keys cleared, epoch advanced, members = new table, so
    // old keys cannot be used and replays stay stale.
    const prev = Array.isArray(snap.members) ? snap.members : [];
    const alreadyTombstoned = snap.currentEpoch === p.epoch &&
      snap.keys.size === 0 && prev.includes(OWNER_NAME) &&
      !prev.includes(o.selfName);
    if (alreadyTombstoned && p.from === OWNER_NAME &&
        p.reason === 'leave' && sameSet(prev, sorted)) {
      // Duplicate close retry (first ACK lost): re-verify ownerAuth
      // against its own statement, which must show self removed
      // from a table containing owner. No mutation; caller may ACK
      // only if it still can (old key is gone, so usually just log).
      const auth = p.ownerAuth;
      if (!auth || !Array.isArray(auth.prevMembers) ||
          !auth.prevMembers.includes(o.selfName) ||
          !auth.prevMembers.includes(OWNER_NAME))
        throw new Error('not a member of this epoch (removed, or distribution not for this member)');
      verifyMemberChange(auth,
        { room: snap.room, epoch: p.epoch, reason: p.reason,
          prevMembers: auth.prevMembers, members: sorted }, o.ownerEd);
      if (p.authChain !== undefined)
        importAuthChain(ring, p.authChain,
          { room: snap.room, ownerEd: o.ownerEd, members: sorted,
            currentEpoch: p.epoch, tableEpoch: ring.tableEpoch });
      return { epoch: p.epoch, reason: p.reason, members: [...sorted],
        removed: true, closed: sameSet(sorted, [OWNER_NAME]),
        duplicate: true };
    }
    if (p.from !== OWNER_NAME || p.reason !== 'leave' ||
        p.epoch <= snap.currentEpoch ||
        !prev.includes(o.selfName) || !prev.includes(OWNER_NAME) ||
        !sorted.includes(OWNER_NAME)) {
      // Table-diverged with a carried chain: still rejected as
      // before (chain catch-up is slice 3), only counted/logged.
      if (Array.isArray(p.authChain) && p.authChain.length &&
          !sameSet(prev, sorted))
        noteAuthChainDiverged(snap.room);
      throw new Error('not a member of this epoch (removed, or distribution not for this member)');
    }
    verifyMemberChange(p.ownerAuth,
      { room: snap.room, epoch: p.epoch, reason: p.reason,
        prevMembers: prev, members: sorted }, o.ownerEd);
    // All verification done; tombstone in one block.
    snap.keys.clear();
    ring.currentEpoch = p.epoch;
    ring.members = [...sorted];
    ring.tableEpoch = p.epoch;
    captureOwnerAuth(ring, snap,
      { room: snap.room, epoch: p.epoch, reason: p.reason,
        prevMembers: prev, members: sorted,
        ownerAuth: p.ownerAuth, ownerEd: o.ownerEd });
    if (p.authChain !== undefined)
      importAuthChain(ring, p.authChain,
        { room: snap.room, ownerEd: o.ownerEd, members: sorted,
          currentEpoch: p.epoch, tableEpoch: ring.tableEpoch });
    ring.lastRotatedAt = now;
    ring.messagesSinceRotation = 0;
    return { epoch: p.epoch, reason: p.reason, members: [...sorted],
      removed: true, closed: sameSet(sorted, [OWNER_NAME]) };
  }
  checkEpoch(p.epoch);
  // Same-epoch fork detection, BEFORE the ownerAuth/stale checks:
  // a distribution for the epoch we already hold is a duplicate
  // (stale) only when its member table AND its wrapped key match
  // ours exactly. A divergent table is a fork even when the
  // distribution is owner-signed -- its ownerAuth prevMembers
  // names the other branch's table, which is exactly the fork
  // signature, so it must not surface as a generic ownerAuth
  // failure (and must not be stale-ACKed). Higher epochs keep the
  // full ownerAuth check below, unchanged. Zero mutation either
  // way; the key comparison is constant-time and nothing about
  // either key is echoed. If we hold no local key for the current
  // epoch (member-resync recovery state) there is nothing to
  // compare: a divergent table is still a fork, an identical table
  // keeps the historical stale answer.
  if (p.epoch === snap.currentEpoch && snap.currentEpoch > 0) {
    const prev = Array.isArray(snap.members) ? snap.members : [];
    if (!sameSet(prev, sorted)) {
      if (Array.isArray(p.authChain) && p.authChain.length)
        noteAuthChainDiverged(snap.room);
      throw groupKeyForkError(p.epoch);
    }
    let localKey = null;
    try {
      const k = snap.keys.get(p.epoch);
      if (Buffer.isBuffer(k) && k.length === 32) localKey = k;
    } catch { localKey = null; }
    if (localKey) {
      const key = unwrapKey(p.wraps[o.selfName], o.selfX);
      if (!Buffer.isBuffer(key) || key.length !== 32 ||
          !c.timingSafeEqual(key, localKey))
        throw groupKeyForkError(p.epoch);
    }
  }
  // S1: reject member-table changes without a valid owner
  // signature (fixed wording, no secret echo), before unwrap/install.
  // A carried chain does not change this in slice 2: a diverged
  // table is still rejected, only counted/logged.
  try {
    checkOwnerAuth(Array.isArray(snap.members) ? snap.members : [],
      sorted, { room: snap.room, epoch: p.epoch, reason: p.reason,
        ownerAuth: p.ownerAuth, ownerEd: o.ownerEd });
  } catch (e) {
    if (Array.isArray(p.authChain) && p.authChain.length &&
        !sameSet(Array.isArray(snap.members) ? snap.members : [],
          sorted))
      noteAuthChainDiverged(snap.room);
    throw e;
  }
  if (p.epoch <= snap.currentEpoch) {
    // Duplicate/stale same-table distribution: the epoch key is
    // already held, but its carried chain can still backfill
    // entries this seat missed (chain-only mutation, verified
    // entry by entry; the stale rejection itself is unchanged).
    if (p.authChain !== undefined &&
        sameSet(Array.isArray(snap.members) ? snap.members : [],
          sorted))
      importAuthChain(ring, p.authChain,
        { room: snap.room, ownerEd: o.ownerEd, members: sorted,
          currentEpoch: snap.currentEpoch,
          tableEpoch: ring.tableEpoch });
    throw new Error('stale group-key epoch ' + p.epoch + ' (current ' + snap.currentEpoch + ')');
  }
  const key = unwrapKey(p.wraps[o.selfName], o.selfX);
  if (key.length !== 32) throw new Error('unwrapped group key is not 32 bytes');
  installInto(ring, snap, p.epoch, key, sorted, now);
  captureOwnerAuth(ring, snap,
    { room: snap.room, epoch: p.epoch, reason: p.reason,
      prevMembers: Array.isArray(snap.members) ? snap.members : [],
      members: sorted, ownerAuth: p.ownerAuth, ownerEd: o.ownerEd });
  // Same-table (or just-authorized) install: merge carried chain
  // entries this seat missed. Import failures count/log only and
  // never undo the install.
  if (p.authChain !== undefined)
    importAuthChain(ring, p.authChain,
      { room: snap.room, ownerEd: o.ownerEd, members: sorted,
        currentEpoch: p.epoch, tableEpoch: ring.tableEpoch });
  return { epoch: p.epoch, reason: p.reason, members: [...sorted] };
}

function encryptGroupMessage(ring, text, params) {
  // G42: ring + params snapshotted once; epoch, key, room (AAD and
  // payload) and the message counter all come from that snapshot,
  // so they cannot fork, and the counter write-back lands only
  // after the payload is signed.
  const snap = snapshotRing(ring, 'encryptGroupMessage',
    ['messagesSinceRotation']);
  const o = snapshotParams(params, ['from', 'selfEd', 'id', 'ts'],
    'encryptGroupMessage');
  if (typeof text !== 'string')
    throw new TypeError('encryptGroupMessage: text string required');
  // G52: present id must be the envelope UUID, present ts a
  // parseable date string; both rejected before encrypt/sign and
  // before the counter moves. Oversize plaintext likewise.
  if (o.id !== undefined &&
      (typeof o.id !== 'string' || !UUID_RE.test(o.id)))
    throw new TypeError('encryptGroupMessage params.id must be a UUID');
  if (o.ts !== undefined &&
      (typeof o.ts !== 'string' ||
       !Number.isFinite(Date.parse(o.ts))))
    throw new TypeError(
      'encryptGroupMessage params.ts must be a parseable date string');
  // G57: future ts refused before encrypt/sign and before the
  // counter moves, with or without a binding id.
  if (o.ts !== undefined)
    checkProducerTime(Date.parse(o.ts),
      'encryptGroupMessage params.ts');
  if (text.length > MAX_WIRE) throw new Error('message too large');
  checkName(o.from);
  if (typeof snap.messagesSinceRotation !== 'number' ||
      !Number.isFinite(snap.messagesSinceRotation) ||
      snap.messagesSinceRotation < 0)
    throw new TypeError(
      'encryptGroupMessage ring.messagesSinceRotation must be a non-negative number');
  const epoch = snap.currentEpoch;
  const key = snap.keys.get(epoch);
  if (!key) throw new Error('no group key for room ' +
    (typeof snap.room === 'string' ? snap.room : '') +
    ' (not joined / no distribution applied)');
  // G52: sender must be in the current member set (decrypt side
  // already refuses non-members; producing such a wire is a bug).
  if (!Array.isArray(snap.members) || !snap.members.includes(o.from))
    throw new TypeError(
      'encryptGroupMessage from must be a ring member');
  const nonce = c.randomBytes(12);
  const enc = c.createCipheriv('aes-256-gcm', key, nonce);
  enc.setAAD(aad(snap.room, epoch, o.from));
  const ct = Buffer.concat([enc.update(text), enc.final()]);
  const payload = sign({
    v: 1, kind: 'group-msg', room: snap.room, epoch, from: o.from,
    ...(o.id ? { mid: o.id, mts: o.ts || new Date().toISOString() } : {}),
    nonce_b64: nonce.toString('base64'), ciphertext_b64: ct.toString('base64'),
    tag_b64: enc.getAuthTag().toString('base64'),
  }, o.selfEd);
  // G52: wire past the receiver bound throws before the counter
  // moves, so a rejected message consumes no rotation budget.
  checkWireSize(payload);
  ring.messagesSinceRotation = snap.messagesSinceRotation + 1;
  return payload;
}

// Decrypts current-epoch and retained old-epoch (transition) messages.
// Throws a distinct error for an epoch we do not hold so the caller can
// resynchronise (apply the latest distribution / ask for a resend).
function decryptGroupMessage(ring, text, params = {}) {
  // G42: ring + params snapshotted once; a present expectFrom must
  // be a legal member name (fixed TypeError, never skipped), and a
  // current-epoch message decrypts only when the snapshot member
  // set is a non-empty list containing the sender — an empty/
  // missing member set fails closed instead of skipping the check.
  // Retained old-epoch messages keep transition semantics.
  const snap = snapshotRing(ring, 'decryptGroupMessage');
  const o = snapshotParams(params,
    ['senderEd', 'expectFrom', 'expectId', 'requireBinding',
      'maxAgeMs', 'now'], 'decryptGroupMessage');
  checkExpectFrom(o.expectFrom, 'decryptGroupMessage');
  const p = parseSigned(text, o.senderEd, 'group-msg');
  if (p.room !== snap.room) throw new Error('group-msg room mismatch');
  checkName(p.from);
  if (o.expectFrom !== undefined && p.from !== o.expectFrom)
    throw new Error('group-msg from mismatch');
  checkBinding(p, { expectId: o.expectId,
    requireBinding: o.requireBinding, maxAgeMs: o.maxAgeMs, now: o.now });
  checkEpoch(p.epoch);
  if (p.epoch === snap.currentEpoch &&
      (!Array.isArray(snap.members) || !snap.members.length ||
        !snap.members.includes(p.from)))
    throw new Error('group-msg sender not in member list');
  const key = snap.keys.get(p.epoch);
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
  memberChangeStatement, formatMemberChangeRequest, signMemberChange,
  verifyMemberChange,
  importAuthChain, verifyAuthChainCatchup,
  carryAuthChain, trimAuthChainForWire,
  authChainStats, noteAuthChainDiverged, noteAuthChainTruncated,
  encryptGroupMessage, decryptGroupMessage,
  DEFAULT_KEEP_EPOCHS, DEFAULT_MAX_AGE_MS, DEFAULT_MAX_MESSAGES,
  MAX_EPOCH, MAX_MEMBERS, MAX_AUTH_CHAIN,
};
