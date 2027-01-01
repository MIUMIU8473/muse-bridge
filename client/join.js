'use strict';
// Newcomer dual-track joining: invitation and self-service application
// are two entrances into ONE approval record. The track only records
// how the candidate arrived; the decision rule is identical (owner
// decides), so computer UI, phone web and Muse chat reading the same
// record can never disagree. Records hold public-key fingerprints
// only — never private keys, never message bodies.
//
// Audit shape (16:15 定版): candidate identity, fingerprint +
// fingerprint-check result, entrance track(s), inviter, owner
// decision/time, full status-transition history
// (pending/approved/rejected/joined) and idempotency keys, so a
// replayed submission can never turn a rejection into an approval.
// Mismatch blocks approval unless the owner records an explicit
// override (by/at/reason); the check result at decision time is
// snapshotted and later checks append to transitions, never
// rewrite that snapshot.
// Re-applying after a rejection creates a NEW record linked to the
// previous one; history is never overwritten.
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { writeTmpExclusiveDurable, warnUnlink } = require('./atomic');

const TRACKS = ['invite', 'apply']; // 'self' accepted as alias of apply
const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
// Canonical fingerprint is a SHA-256 hex digest: exactly 64 hex
// chars. Shorter prefixes (e.g. 16 hex) are display truncation,
// never a fingerprint a record or expectedFingerprint may carry.
const FP_RE = /^[0-9a-f]{64}$/i;
const CHECK_RESULTS = ['unchecked', 'match', 'mismatch'];
// Volume bounds (batch 4a): full means REFUSE, never evict —
// evicting idempotency keys / nonces would reopen replay, and
// evicting records would rewrite decision history.
const MAX_RECORDS = 1000;
const MAX_IDEMPOTENCY_KEYS = 50;
const MAX_NONCES = 50;
const MAX_TRANSITIONS = 100;
// Invite/apply deadline window cap, aligned with register's
// application window (single source; register imports this).
const MAX_EXPIRES_WINDOW_MS = 7 * 24 * 60 * 60 * 1000;
// G47: persisted-record file cap + status enum for load validation.
const MAX_JOIN_FILE_BYTES = 16 * 1024 * 1024;
const STATUSES = ['pending', 'approved', 'rejected', 'joined'];
const MAX_PEM_LEN = 4096; // SPKI PEMs are ~120 chars; generous cap

// A lock that cannot be unlinked wedges the store; ENOENT means it is
// already gone, anything else warns with path + error code only.
function warnLockUnlink(lock, err) {
  if (err && err.code !== 'ENOENT')
    console.error('警告：join 锁文件 unlink 失败 (' + lock + ')：' +
      require('./err-label').brokerErrLabel(err));
}

const FINGERPRINT_DOMAIN = 'muse-bridge-join-fingerprint-v1';
// Direct-call guards (G22): malformed types fail loud, never coerce
// or silently fall back (a string opts becoming an in-memory store,
// a non-function guard being ignored, numeric ids passing NAME_RE).
function isObj(v) {
  try { return !!v && typeof v === 'object' && !Array.isArray(v); }
  catch { return false; } // revoked proxy
}
// G47: every input field is safe-read exactly once into a plain
// snapshot; a throwing getter is a fixed error naming the surface
// only, and the validated snapshot is the value used (a flipping
// getter cannot redirect candidate/room/fingerprint/guard).
function snapshot(obj, fields, label) {
  if (!isObj(obj)) throw new Error(label + ' must be an object');
  const out = {};
  for (const f of fields) {
    try { out[f] = obj[f]; }
    catch { throw new Error(label + ' unreadable'); }
  }
  return out;
}
function checkOpts(v, label, fields) {
  if (v === undefined || v === null) return {};
  return snapshot(v, fields || [], label + ' opts');
}
function checkNow(v, label) {
  if (v !== undefined && v !== null &&
      (!(v instanceof Date) || !Number.isFinite(v.getTime())))
    throw new Error(label + ' now must be a valid Date');
  return v || new Date();
}
function cloneRecord(r) { return r ? JSON.parse(JSON.stringify(r)) : r; }
function cloneResult(r) { return { ...r, record: cloneRecord(r.record) }; }
// Canonical join fingerprint: domain-separated SHA-256 over BOTH
// public keys' SPKI DER, Ed25519 first then X25519, each
// length-prefixed so no boundary ambiguity. This is the ONLY
// fingerprint join records / expectedFingerprint recognise; the CLI
// (cli/mb.js) derives it through this same function so the value an
// owner compares out of band can never differ from the record's.
function fingerprintOf(publicKeys) {
  if (!isObj(publicKeys))
    throw new Error('join fingerprint needs ed25519 + x25519 public keys');
  const pk = snapshot(publicKeys, ['ed25519', 'x25519'],
    'join fingerprint publicKeys');
  if (typeof pk.ed25519 !== 'string' || typeof pk.x25519 !== 'string' ||
      pk.ed25519.length > MAX_PEM_LEN || pk.x25519.length > MAX_PEM_LEN)
    throw new Error('join fingerprint needs ed25519 + x25519 public keys');
  // A private PEM would derive its public half via createPublicKey;
  // refuse private material outright, never echo it.
  if (/PRIVATE KEY/.test(pk.ed25519) || /PRIVATE KEY/.test(pk.x25519))
    throw new Error('join fingerprint needs public keys, not private keys');
  const hash = crypto.createHash('sha256');
  hash.update(FINGERPRINT_DOMAIN + '\0');
  for (const [type, pem] of [['ed25519', pk.ed25519],
                             ['x25519', pk.x25519]]) {
    let key;
    try { key = crypto.createPublicKey(pem); }
    catch (e) { throw new Error('invalid ' + type + ' public key'); }
    if (key.asymmetricKeyType !== type)
      throw new Error(type + ' public key must be ' + type +
        ', got ' + key.asymmetricKeyType);
    const der = key.export({ type: 'spki', format: 'der' });
    const len = Buffer.alloc(4); len.writeUInt32BE(der.length);
    hash.update(type + '\0'); hash.update(len); hash.update(der);
  }
  return hash.digest('hex');
}

function normalizeFingerprintCheck(input, fingerprint, nowIso) {
  const inp = snapshot(input, ['fingerprintCheck', 'expectedFingerprint'],
    'fingerprint check input');
  if (inp.fingerprintCheck !== undefined &&
      inp.fingerprintCheck !== null && !isObj(inp.fingerprintCheck))
    throw new Error('fingerprintCheck must be an object');
  const c = inp.fingerprintCheck
    ? snapshot(inp.fingerprintCheck,
        ['expectedFingerprint', 'result', 'checkedBy', 'checkedAt'],
        'fingerprintCheck')
    : {};
  let expected = c.expectedFingerprint || inp.expectedFingerprint || null;
  if (expected !== null && typeof expected !== 'string')
    throw new Error('invalid expectedFingerprint');
  if (expected) {
    if (!FP_RE.test(expected))
      throw new Error('invalid expectedFingerprint');
    expected = expected.toLowerCase();
  }
  let result = c.result || null;
  if (result !== null && typeof result !== 'string')
    throw new Error('fingerprintCheck.result must be unchecked|match|mismatch');
  if (result && !CHECK_RESULTS.includes(result))
    throw new Error('fingerprintCheck.result must be unchecked|match|mismatch');
  if (expected) {
    const derived = expected === fingerprint ? 'match' : 'mismatch';
    if (result && result !== derived)
      throw new Error('fingerprintCheck.result contradicts expectedFingerprint');
    result = derived;
  }
  if (!result) result = 'unchecked';
  if (c.checkedBy !== undefined && c.checkedBy !== null &&
      (typeof c.checkedBy !== 'string' || !c.checkedBy ||
       c.checkedBy.length > 64))
    throw new Error('invalid fingerprintCheck.checkedBy');
  if (c.checkedAt !== undefined && c.checkedAt !== null &&
      (typeof c.checkedAt !== 'string' ||
       !Number.isFinite(Date.parse(c.checkedAt))))
    throw new Error('invalid fingerprintCheck.checkedAt');
  return {
    result,
    expectedFingerprint: expected,
    checkedBy: result === 'unchecked' ? null : (c.checkedBy || null),
    checkedAt: result === 'unchecked' ? null : (c.checkedAt || nowIso),
  };
}

function validateSubmit(input, nowIso) {
  const o = snapshot(input,
    ['track', 'candidateId', 'room', 'invitedBy', 'note', 'expiresAt',
     'fingerprint', 'publicKeys', 'fingerprintCheck',
     'expectedFingerprint', 'idempotencyKey', 'application'],
    'join submit input');
  if (o.publicKeys !== undefined && o.publicKeys !== null)
    o.publicKeys = snapshot(o.publicKeys, ['ed25519', 'x25519'],
      'join submit publicKeys');
  if (o.fingerprintCheck !== undefined && o.fingerprintCheck !== null &&
      isObj(o.fingerprintCheck))
    o.fingerprintCheck = snapshot(o.fingerprintCheck,
      ['expectedFingerprint', 'result', 'checkedBy', 'checkedAt'],
      'fingerprintCheck');
  if (o.application !== undefined && o.application !== null &&
      isObj(o.application))
    o.application = snapshot(o.application,
      ['carrier', 'packageHash', 'nonce', 'issueRef'],
      'join submit application');
  const track = o.track === 'self' ? 'apply' : o.track;
  if (!TRACKS.includes(track))
    throw new Error('join track must be invite|apply');
  if (typeof o.candidateId !== 'string' || !NAME_RE.test(o.candidateId))
    throw new Error('invalid candidateId');
  // G56: '-' reserved room name (NAME_RE already excludes it;
  // explicit so the reservation reads at the validation site).
  if (typeof o.room !== 'string' || o.room === '-' ||
      !NAME_RE.test(o.room))
    throw new Error('invalid room');
  if (o.invitedBy !== undefined && o.invitedBy !== null &&
      (typeof o.invitedBy !== 'string' || !NAME_RE.test(o.invitedBy)))
    throw new Error('invalid invitedBy');
  if (o.note !== undefined && o.note !== null &&
      typeof o.note !== 'string')
    throw new Error('invalid note');
  // Deadline policy: apply must carry a deadline (null/omitted
  // refused); invite null = never expires but must be explicit.
  // String deadlines normalize to ISO and may not exceed
  // now + 7 days (exactly +7d allowed, aligned with register);
  // past deadlines still submit — decide() refuses approval.
  // Validation runs before any store mutation, so a failed
  // renewal never changes the old deadline.
  let expiresAt;
  if (o.expiresAt === undefined)
    throw new Error(track === 'apply'
      ? 'apply expiresAt is required (null not allowed)'
      : 'invite expiresAt must be explicit (null = never expires)');
  else if (o.expiresAt === null) {
    if (track === 'apply')
      throw new Error('apply expiresAt is required (null not allowed)');
    expiresAt = null;
  } else {
    const ms = typeof o.expiresAt === 'string'
      ? Date.parse(o.expiresAt) : NaN;
    if (!Number.isFinite(ms)) throw new Error('invalid expiresAt');
    const nowMs = Date.parse(nowIso);
    if (ms - (Number.isFinite(nowMs) ? nowMs : Date.now()) >
        MAX_EXPIRES_WINDOW_MS) {
      const e = new Error('expiresAt must be within 7 days');
      e.reasonCode = 'expiry_window_too_long';
      e.detail = 'expiresAt must be within 7 days';
      throw e;
    }
    expiresAt = new Date(ms).toISOString();
  }
  let fingerprint = o.fingerprint || null;
  if (fingerprint !== null && typeof fingerprint !== 'string')
    throw new Error('join request needs publicKeys or fingerprint');
  if (o.publicKeys !== undefined && o.publicKeys !== null) {
    const derived = fingerprintOf(o.publicKeys);
    // Both given and disagreeing must not silently override: the
    // owner compares one fingerprint, the record must carry it.
    if (fingerprint && fingerprint.toLowerCase() !== derived)
      throw new Error('fingerprint does not match publicKeys');
    fingerprint = derived;
  }
  if (!fingerprint || !FP_RE.test(fingerprint))
    throw new Error('join request needs publicKeys or fingerprint');
  fingerprint = fingerprint.toLowerCase();
  // Case-insensitive: a lowercase 'private key' note is refused
  // exactly like a PEM header — no private material in any casing.
  let serialized;
  try { serialized = JSON.stringify(o); }
  catch (e) { throw new Error('join submit input must be JSON-serializable'); }
  if (/private[\s_-]*key/i.test(serialized))
    throw new Error('private keys must never enter a join record');
  let idempotencyKey = o.idempotencyKey || null;
  if (idempotencyKey !== null &&
      (typeof idempotencyKey !== 'string' || !idempotencyKey ||
       idempotencyKey.length > 128))
    throw new Error('invalid idempotencyKey');
  // Self-service application linkage (client/register.js, carrier C):
  // carrier + signed-package hash + nonce + issue reference only.
  // The package itself (public keys, purpose) is not copied into the
  // record beyond fingerprint/note; grants stay empty until the
  // owner decision, and approval never implies a group key here.
  let application = null;
  if (o.application !== undefined && o.application !== null) {
    if (!isObj(o.application)) throw new Error('invalid application linkage');
    const a = o.application;
    if (typeof a.carrier !== 'string' ||
        !/^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$/.test(a.carrier) ||
        typeof a.packageHash !== 'string' ||
        !/^[0-9a-f]{64}$/.test(a.packageHash) ||
        typeof a.nonce !== 'string' ||
        !/^[A-Za-z0-9_-]{16,64}$/.test(a.nonce) ||
        (a.issueRef !== null && a.issueRef !== undefined &&
         (typeof a.issueRef !== 'string' || a.issueRef.length > 200 ||
          /[\u0000-\u001f\u007f]/.test(a.issueRef))))
      throw new Error('invalid application linkage');
    application = { carrier: a.carrier, packageHash: a.packageHash,
                    nonce: a.nonce, issueRef: a.issueRef || null };
  }
  return { track, candidateId: o.candidateId, room: o.room,
           application,
           fingerprint,
           fingerprintCheck: normalizeFingerprintCheck(o, fingerprint, nowIso),
           idempotencyKey,
           invitedBy: track === 'invite' ? (o.invitedBy || null) : null,
           note: o.note ? String(o.note).slice(0, 200) : null,
           expiresAt };
}

// G47 persisted-record validation: a hand-edited/corrupt record
// file must fail loud at load with fixed wording (status and other
// field values never echoed, file left untouched), not fake-green
// into decide()/submit() where a forged status or duplicate id
// could flip an owner decision. Legacy records may omit optional
// fields; present-but-wrong-typed optional fields are refused.
function validStoredRecord(r) {
  if (!isObj(r)) return false;
  const name = (v) => typeof v === 'string' && NAME_RE.test(v);
  const iso = (v) => typeof v === 'string' &&
    Number.isFinite(Date.parse(v));
  const optIso = (v) => v === undefined || v === null || iso(v);
  const optStr = (v, max) => v === undefined || v === null ||
    (typeof v === 'string' && v.length <= max);
  if (!(typeof r.id === 'string' &&
        /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/.test(r.id))) return false;
  if (!name(r.candidateId) || !name(r.room)) return false;
  if (!(typeof r.fingerprint === 'string' &&
        /^[0-9a-f]{64}$/.test(r.fingerprint))) return false;
  if (!STATUSES.includes(r.status)) return false;
  if (!Array.isArray(r.tracks) || r.tracks.length < 1 ||
      r.tracks.length > TRACKS.length ||
      new Set(r.tracks).size !== r.tracks.length ||
      !r.tracks.every((t) => TRACKS.includes(t))) return false;
  if (!(r.invitedBy === undefined || r.invitedBy === null ||
        name(r.invitedBy))) return false;
  if (!optStr(r.note, 1000) || !optStr(r.decidedBy, 64) ||
      !optStr(r.decisionNote, 1000)) return false;
  if (!optIso(r.createdAt) || !optIso(r.updatedAt) ||
      !optIso(r.expiresAt) || !optIso(r.decidedAt)) return false;
  if (r.trackExpiresAt !== undefined && r.trackExpiresAt !== null) {
    if (!isObj(r.trackExpiresAt)) return false;
    for (const [k, v] of Object.entries(r.trackExpiresAt))
      if (!r.tracks.includes(k) || !(v === null || iso(v))) return false;
  }
  if (r.fingerprintCheck !== undefined && r.fingerprintCheck !== null) {
    const c = r.fingerprintCheck;
    if (!isObj(c) || !CHECK_RESULTS.includes(c.result)) return false;
    if (!(c.expectedFingerprint === undefined ||
          c.expectedFingerprint === null ||
          (typeof c.expectedFingerprint === 'string' &&
           /^[0-9a-f]{64}$/.test(c.expectedFingerprint)))) return false;
    if (!optStr(c.checkedBy, 64) || !optIso(c.checkedAt)) return false;
  }
  if (!(r.fingerprintCheckAtDecision === undefined ||
        r.fingerprintCheckAtDecision === null ||
        CHECK_RESULTS.includes(r.fingerprintCheckAtDecision)))
    return false;
  if (r.fingerprintCheckOverride !== undefined &&
      r.fingerprintCheckOverride !== null) {
    const ov = r.fingerprintCheckOverride;
    if (!isObj(ov) || !optStr(ov.by, 64) || !optIso(ov.at) ||
        !optStr(ov.reason, 1000)) return false;
  }
  const keyArr = (v, max, itemOk) => v === undefined ||
    (Array.isArray(v) && v.length <= max && v.every(itemOk));
  if (!keyArr(r.idempotencyKeys, MAX_IDEMPOTENCY_KEYS,
        (k) => typeof k === 'string' && !!k && k.length <= 128))
    return false;
  if (!optStr(r.idempotencyKey, 128)) return false;
  if (!keyArr(r.transitions, MAX_TRANSITIONS + 100, (t) => isObj(t) &&
        (t.from === null || t.from === undefined ||
         STATUSES.includes(t.from)) &&
        STATUSES.includes(t.to) && optIso(t.at) &&
        optStr(t.by, 64) && optStr(t.reason, 1000))) return false;
  if (!(r.attempt === undefined ||
        (Number.isSafeInteger(r.attempt) && r.attempt >= 1)))
    return false;
  if (!(r.previousRecordId === undefined ||
        r.previousRecordId === null ||
        (typeof r.previousRecordId === 'string' &&
         /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/.test(r.previousRecordId))))
    return false;
  if (!(r.decisionReasonCode === undefined ||
        r.decisionReasonCode === null ||
        (typeof r.decisionReasonCode === 'string' &&
         /^[a-z][a-z0-9_]{0,63}$/.test(r.decisionReasonCode))))
    return false;
  if (!(r.decisionContext === undefined ||
        ['production', 'rehearsal'].includes(r.decisionContext)))
    return false;
  if (r.application !== undefined && r.application !== null) {
    const a = r.application;
    if (!isObj(a) ||
        !(typeof a.carrier === 'string' &&
          /^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$/.test(a.carrier)) ||
        !(typeof a.packageHash === 'string' &&
          /^[0-9a-f]{64}$/.test(a.packageHash)) ||
        !(a.issueRef === undefined || a.issueRef === null ||
          (typeof a.issueRef === 'string' && a.issueRef.length <= 200 &&
           !/[\u0000-\u001f\u007f]/.test(a.issueRef)))) return false;
    if (!keyArr(a.nonces, MAX_NONCES,
          (n) => typeof n === 'string' &&
            /^[A-Za-z0-9_-]{16,64}$/.test(n))) return false;
    if (!keyArr(a.history, 50, (h) => isObj(h) &&
          optStr(h.carrier, 32) &&
          (h.packageHash === undefined ||
           (typeof h.packageHash === 'string' &&
            /^[0-9a-f]{64}$/.test(h.packageHash))) &&
          optStr(h.issueRef, 200) && optIso(h.replacedAt))) return false;
  }
  return true;
}

// In-memory core; pass {file} to persist (0600, atomic rename) so the
// desktop owner client, phone web shell export and chat-side tooling
// all read/write the same single record file.
function createJoinStore(opts) {
  const o = opts === undefined || opts === null ? {}
    : snapshot(opts, ['file'], 'createJoinStore opts');
  if (o.file !== undefined && o.file !== null &&
      (typeof o.file !== 'string' || !o.file))
    throw new Error('join store file must be a non-empty string');
  const file = o.file || null;
  let records = [];
  function load() {
    if (!file) return; // in-memory store: records are the state
    if (!fs.existsSync(file)) { records = []; return; }
    if (fs.statSync(file).size > MAX_JOIN_FILE_BYTES)
      throw new Error('join records ' + file +
        ' too large (file left untouched)');
    let parsed;
    try { parsed = JSON.parse(fs.readFileSync(file, 'utf8')); }
    catch (e) {
      throw new Error('cannot parse join records ' + file + ' (invalid JSON)');
    }
    if (!isObj(parsed) || !Array.isArray(parsed.records) ||
        parsed.records.length > MAX_RECORDS ||
        !parsed.records.every(validStoredRecord) ||
        new Set(parsed.records.map((r) => r.id)).size !==
          parsed.records.length)
      throw new Error('join records ' + file +
        ' must be {records:[...]} with valid records (file left untouched)');
    records = parsed.records;
  }
  load();
  function persist() {
    if (!file) return;
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    // Durable tmp (wx+fsync): crash cannot land a torn record file;
    // any failure removes the tmp and leaves the old file untouched.
    const tmp = writeTmpExclusiveDurable(file,
      JSON.stringify({ records }, null, 2), 0o600);
    // chmod before rename (see audit.js): a pre-existing wide tmp must
    // not land at the final path wide; failure logs with context
    // instead of throwing, never record contents.
    try { fs.chmodSync(tmp, 0o600); }
    catch (e) {
      console.error('警告：join 记录文件 chmod 0600 失败 (' + file +
        ')：' + require('./err-label').brokerErrLabel(e));
    }
    try { fs.renameSync(tmp, file); }
    catch (e) {
      try { fs.unlinkSync(tmp); }
      catch (err) { warnUnlink(tmp, err, 'join tmp 文件'); }
      throw e;
    }
  }
  // Cross-process lock: several surfaces (desktop / phone export /
  // chat tooling) share one record file, so every mutation re-reads
  // inside an exclusive lockfile and writes atomically; without it
  // two writers each persist their stale snapshot and records vanish.
  function withLock(fn) {
    if (!file) return fn();
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    const lock = file + '.lock';
    const deadline = Date.now() + 10000;
    let staleWarned = false, statWarned = false, statCause = null;
    for (;;) {
      try {
        const fd = fs.openSync(lock, 'wx', 0o600);
        try { fs.writeSync(fd, String(process.pid)); }
        catch (e) { // no pid-less lock left to wedge the store
          try { fs.closeSync(fd); } catch {}
          try { fs.unlinkSync(lock); }
          catch (err) { warnLockUnlink(lock, err); }
          throw e;
        }
        // pid is in: close failure must not throw and strand the lock.
        try { fs.closeSync(fd); } catch {}
        break;
      } catch (e) {
        if (e.code !== 'EEXIST') throw e;
        let stale = false;
        try { stale = Date.now() - fs.statSync(lock).mtimeMs > 30000;
          statCause = null; }
        catch (err) { // ENOENT = lock just released, retry open;
          // anything else warn once and carry the cause to timeout.
          if (err && err.code !== 'ENOENT') {
            statCause = require('./err-label').brokerErrLabel(err);
            if (!statWarned) { statWarned = true;
              console.error('警告：join 锁 stat 失败 (' + lock + ')：' +
                statCause); }
          }
        }
        if (stale) { // break a lock abandoned by a crashed holder
          try { fs.unlinkSync(lock); }
          catch (err) { // warn once, keep waiting to the deadline
            if (!staleWarned) { staleWarned = true;
              warnLockUnlink(lock, err); }
          }
        }
        if (Date.now() > deadline)
          throw new Error('join store lock timeout: ' + lock +
            (statCause ? ' (stat 失败：' + statCause + ')' : ''));
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5);
      }
    }
    try { load(); return fn(); }
    finally { try { fs.unlinkSync(lock); }
      catch (err) { warnLockUnlink(lock, err); } }
  }
  function checkTransitionBound(record) {
    if (Array.isArray(record.transitions) &&
        record.transitions.length >= MAX_TRANSITIONS)
      throw new Error('join record transition bound reached');
  }
  function transition(record, to, at, by, reason, extra) {
    // Terminal transitions (owner decision / joined) are EXEMPT
    // from the bound: fingerprint-check flips must never be able
    // to fill the log and permanently block the owner's decision.
    // The bound only refuses non-terminal appends.
    if (!['approved', 'rejected', 'joined'].includes(to))
      checkTransitionBound(record);
    const from = record.status;
    record.status = to;
    record.updatedAt = at;
    if (!Array.isArray(record.transitions)) record.transitions = [];
    record.transitions.push({ from, to, at, by: by || null,
                              reason: reason || null, ...(extra || {}) });
  }
  // Expiry is per entrance track: invite and apply carry separate
  // deadlines; approval needs at least one track unexpired (a null
  // deadline never expires). Legacy records only have expiresAt,
  // which applied to every track they arrived on.
  function trackExpiresAt(record) {
    if (record.trackExpiresAt) return record.trackExpiresAt;
    const out = {};
    for (const t of record.tracks || []) out[t] = record.expiresAt || null;
    return out;
  }
  function syncExpiry(record) {
    const vals = Object.values(trackExpiresAt(record));
    record.expiresAt = vals.some((v) => !v) ? null
      : vals.sort((a, b) => Date.parse(a) - Date.parse(b)).slice(-1)[0] || null;
  }
  // A later fingerprint check never rewrites history: the current
  // result updates, but the change is appended to transitions with
  // checkedBy/checkedAt, so e.g. an approval granted while
  // 'unchecked' stays visible as unchecked-at-decision forever.
  // Repeating the same result is an idempotent no-op.
  function applyFingerprintCheck(record, check, ts) {
    if (!check || check.result === 'unchecked') return false;
    const previous = (record.fingerprintCheck &&
      record.fingerprintCheck.result) || 'unchecked';
    if (previous === check.result) return false;
    checkTransitionBound(record);
    record.fingerprintCheck = check;
    transition(record, record.status, check.checkedAt || ts,
      check.checkedBy || null, 'fingerprint-check',
      { fingerprintCheck: check.result,
        previousFingerprintCheck: previous,
        checkedBy: check.checkedBy || null,
        checkedAt: check.checkedAt || ts });
    return true;
  }
  // Linkage freeze: once approved/joined, the application package
  // the owner decided on can never be swapped under the same
  // fingerprint. Always checked before ANY mutation (including the
  // idempotent-replay path) so a refused rebind leaves the store
  // byte-identical.
  function checkFrozen(record, v) {
    if (!v.application || !record || record.status === 'pending' ||
        record.status === 'rejected') return;
    const cur = record.application;
    if (!cur || cur.carrier !== v.application.carrier ||
        cur.packageHash !== v.application.packageHash ||
        (cur.issueRef || null) !== (v.application.issueRef || null)) {
      const detail = 'application linkage is frozen after ' +
        record.status + '; a different package needs a new ' +
        'application and a new owner decision';
      const e = new Error(detail);
      e.reasonCode = 'application_frozen'; e.detail = detail;
      throw e;
    }
  }
  function submit(input, now, opts) {
    const so = checkOpts(opts, 'submit', ['guard']);
    if (so.guard !== undefined && so.guard !== null &&
        typeof so.guard !== 'function')
      throw new Error('submit guard must be a function');
    now = checkNow(now, 'submit');
    // Optional caller guard runs INSIDE the store lock against the
    // freshly loaded records (register.js re-validates collision /
    // nonce replay there), closing the validate-then-submit TOCTOU
    // window where a same-id different-key record could land between
    // the caller's snapshot check and this submit.
    // G47: guard sees a deep-copy snapshot, never live records --
    // a guard must not mutate store state or bypass decide().
    if (typeof so.guard === 'function')
      so.guard(records.map(cloneRecord));
    const ts = now.toISOString();
    const v = validateSubmit(input, ts);
    // Idempotent replay: the same key returns the original record in
    // whatever state it reached — a replay after rejection stays
    // rejected and creates nothing. Reusing a key for a different
    // candidate/room/fingerprint is a conflict, not a merge.
    // One exception to replay purity: a real fingerprint-check result
    // carried by the replay is still appended to the audit history
    // (same-result/unchecked stays a no-op, status never flips), so a
    // mismatch can never be silently dropped just because it arrived
    // under an already-seen key. recordFingerprintCheck remains the
    // explicit entry for a standalone later check.
    if (v.idempotencyKey) {
      const replay = records.find((r) =>
        (r.idempotencyKeys || []).includes(v.idempotencyKey));
      if (replay) {
        if (replay.candidateId !== v.candidateId ||
            replay.room !== v.room ||
            replay.fingerprint !== v.fingerprint)
          throw new Error('idempotencyKey already used for a different join request');
        checkFrozen(replay, v);
        if (applyFingerprintCheck(replay, v.fingerprintCheck, ts)) {
          replay.updatedAt = ts; persist();
        }
        return { record: replay, created: false, replayed: true };
      }
    }
    // Same candidate+room+fingerprint while pending = same record,
    // whichever track arrived second; both tracks are remembered.
    // Already approved/joined with the same fingerprint likewise
    // returns the existing record instead of demanding re-approval.
    // Lock-internal collision re-check for application submissions:
    // a live record for this candidate+room under DIFFERENT keys is
    // an id collision, whoever validated (or raced) before us.
    if (v.application) {
      const clash = records.find((r) =>
        ['pending', 'approved', 'joined'].includes(r.status) &&
        r.candidateId === v.candidateId && r.room === v.room &&
        r.fingerprint !== v.fingerprint);
      if (clash) {
        const detail = 'candidateId "' + v.candidateId +
          '" is already known with different keys';
        const e = new Error(detail);
        e.reasonCode = 'id_collision'; e.detail = detail;
        throw e;
      }
    }
    const existing = records.find((r) =>
      ['pending', 'approved', 'joined'].includes(r.status) &&
      r.candidateId === v.candidateId && r.room === v.room &&
      r.fingerprint === v.fingerprint);
    if (existing) {
      checkFrozen(existing, v);
      // Volume bounds are checked before ANY mutation, like the
      // freeze: a refused renewal leaves the store unchanged.
      if (v.idempotencyKey &&
          !(existing.idempotencyKeys || []).includes(v.idempotencyKey) &&
          (existing.idempotencyKeys || []).length >=
            MAX_IDEMPOTENCY_KEYS)
        throw new Error('join idempotency key bound reached');
      if (v.application && existing.application &&
          !(existing.application.nonces || [])
            .includes(v.application.nonce) &&
          (existing.application.nonces || []).length >= MAX_NONCES)
        throw new Error('join application nonce bound reached');
      if (v.fingerprintCheck.result !== 'unchecked' &&
          v.fingerprintCheck.result !==
            ((existing.fingerprintCheck &&
              existing.fingerprintCheck.result) || 'unchecked'))
        checkTransitionBound(existing);
      let changed = false;
      if (!existing.tracks.includes(v.track)) {
        existing.tracks.push(v.track); changed = true;
      }
      // This entrance renews only its own track's deadline; the
      // other track keeps whatever expiry it already had.
      existing.trackExpiresAt = trackExpiresAt(existing);
      if (existing.trackExpiresAt[v.track] !== v.expiresAt) {
        existing.trackExpiresAt[v.track] = v.expiresAt; changed = true;
      }
      syncExpiry(existing);
      if (v.invitedBy && !existing.invitedBy) {
        existing.invitedBy = v.invitedBy; changed = true;
      }
      // A real check result is appended to the audit history (see
      // applyFingerprintCheck); 'unchecked' never downgrades a
      // recorded match/mismatch.
      if (applyFingerprintCheck(existing, v.fingerprintCheck, ts))
        changed = true;
      if (v.idempotencyKey &&
          !(existing.idempotencyKeys || []).includes(v.idempotencyKey)) {
        if (!Array.isArray(existing.idempotencyKeys))
          existing.idempotencyKeys = [];
        if (existing.idempotencyKeys.length >= MAX_IDEMPOTENCY_KEYS)
          throw new Error('join idempotency key bound reached');
        existing.idempotencyKeys.push(v.idempotencyKey); changed = true;
      }
      // A renewed application package updates the linkage and adds
      // its nonce to the replay set; earlier nonces stay recorded.
      if (v.application) {
        if (!existing.application) {
          existing.application = { carrier: v.application.carrier,
            packageHash: v.application.packageHash,
            issueRef: v.application.issueRef,
            nonces: [v.application.nonce] };
          changed = true;
        } else {
          if (!Array.isArray(existing.application.nonces))
            existing.application.nonces = [];
          if (!existing.application.nonces.includes(v.application.nonce)) {
            if (existing.application.nonces.length >= MAX_NONCES)
              throw new Error('join application nonce bound reached');
            existing.application.nonces.push(v.application.nonce);
            changed = true;
          }
          const linkageChanged = ['carrier', 'packageHash', 'issueRef']
            .some((k) => existing.application[k] !== v.application[k]);
          if (linkageChanged) {
            // Pending renewal may rebind, but the replaced linkage
            // stays in history (bounded) so the owner never decides
            // on a package whose predecessors vanished.
            if (!Array.isArray(existing.application.history))
              existing.application.history = [];
            existing.application.history.push({
              carrier: existing.application.carrier,
              packageHash: existing.application.packageHash,
              issueRef: existing.application.issueRef || null,
              replacedAt: ts,
            });
            if (existing.application.history.length > 50)
              existing.application.history =
                existing.application.history.slice(-50);
            for (const k of ['carrier', 'packageHash', 'issueRef'])
              existing.application[k] = v.application[k];
            changed = true;
          }
        }
      }
      if (changed) { existing.updatedAt = ts; persist(); }
      return { record: existing, created: false };
    }
    // New attempt (first time, or re-apply after rejection / with a
    // changed fingerprint): new record linked to the previous one
    // for this candidate+room; the old record is left untouched.
    const prior = [...records].reverse().find((r) =>
      r.candidateId === v.candidateId && r.room === v.room) || null;
    const idempotencyKey = v.idempotencyKey || 'auto-' +
      crypto.createHash('sha256')
        .update([v.room, v.candidateId, v.fingerprint, ts,
                 crypto.randomBytes(8).toString('hex')].join('|'))
        .digest('hex').slice(0, 32);
    const record = {
      // idempotencyKey in the hash: a same-second re-apply after
      // rejection must not collide with the previous record's id.
      id: 'join-' + crypto.createHash('sha256')
        .update([v.room, v.candidateId, v.fingerprint, ts,
                 idempotencyKey].join('|'))
        .digest('hex').slice(0, 16),
      room: v.room, candidateId: v.candidateId,
      fingerprint: v.fingerprint,
      fingerprintCheck: v.fingerprintCheck,
      tracks: [v.track],
      invitedBy: v.invitedBy, note: v.note,
      status: 'pending', createdAt: ts, updatedAt: ts,
      expiresAt: v.expiresAt,
      trackExpiresAt: { [v.track]: v.expiresAt },
      decidedBy: null, decidedAt: null,
      decisionNote: null, decisionReasonCode: null,
      application: v.application
        ? { carrier: v.application.carrier,
            packageHash: v.application.packageHash,
            issueRef: v.application.issueRef,
            nonces: [v.application.nonce] }
        : null,
      fingerprintCheckAtDecision: null,
      fingerprintCheckOverride: null,
      idempotencyKey, idempotencyKeys: [idempotencyKey],
      previousRecordId: prior ? prior.id : null,
      attempt: prior ? (prior.attempt || 1) + 1 : 1,
      transitions: [{ from: null, to: 'pending', at: ts,
                      by: v.invitedBy || v.candidateId,
                      reason: v.track }],
    };
    if (records.length >= MAX_RECORDS)
      throw new Error('join record bound reached (' + MAX_RECORDS +
        '); archive decided records before accepting new ones');
    records.push(record);
    persist();
    return { record, created: true };
  }
  // Owner is the only decider, for both tracks. Repeating the same
  // decision is idempotent; flipping a final decision is refused so
  // two surfaces can never silently overwrite each other.
  function decide(id, decision, opts2) {
    const d = checkOpts(opts2, 'decide',
      ['note', 'override', 'decidedBy', 'context', 'now', 'reasonCode']);
    if (d.note !== undefined && d.note !== null && typeof d.note !== 'string')
      throw new Error('decision note must be a string');
    if (d.override !== undefined && d.override !== null && !isObj(d.override))
      throw new Error('fingerprint override must be an object');
    if (d.override) d.override = snapshot(d.override, ['by', 'reason'],
      'fingerprint override');
    if (!['approved', 'rejected'].includes(decision))
      throw new Error('decision must be approved|rejected');
    if ((d.decidedBy || 'owner') !== 'owner')
      throw new Error('only owner may decide a join request');
    if (d.context !== undefined && d.context !== null &&
        !['production', 'rehearsal'].includes(d.context))
      throw new Error('context must be production|rehearsal');
    const record = records.find((r) => r.id === id);
    if (!record) throw new Error('unknown join request id');
    if (record.status !== 'pending') {
      // 'joined' already passed approval; repeating approve is a
      // no-op, trying to reject afterwards is a flip.
      if (record.status === decision ||
          (record.status === 'joined' && decision === 'approved')) {
        // Decision context (production vs rehearsal) is part of the
        // final decision: a repeat call may not relabel it.
        if (d.context && (record.decisionContext || 'production') !==
            d.context)
          throw new Error('join request already decided as ' +
            (record.decisionContext || 'production') +
            '; context cannot flip');
        return { record, changed: false };
      }
      throw new Error('join request already ' + record.status +
        '; final decision cannot flip');
    }
    const ts = checkNow(d.now, 'decide').toISOString();
    if (decision === 'approved') {
      const deadlines = Object.values(trackExpiresAt(record));
      const live = deadlines.some((v) => !v || Date.parse(v) > Date.parse(ts));
      if (!live)
        throw new Error('join request expired on every track; ' +
          'candidate must re-apply');
    }
    const checkAtDecision = (record.fingerprintCheck &&
      record.fingerprintCheck.result) || 'unchecked';
    // A recorded fingerprint mismatch blocks approval by default.
    // The owner may explicitly override, but only with a recorded
    // override (by/at/reason) — never a silent pass. 'unchecked'
    // stays visible and does not block; the snapshot below keeps
    // the at-decision result even if a check lands later.
    let override = null;
    if (decision === 'approved' && checkAtDecision === 'mismatch') {
      const ov = d.override || {};
      if (ov.by !== 'owner' || typeof ov.reason !== 'string' ||
          !ov.reason.trim())
        throw new Error('fingerprint check mismatch; cannot approve ' +
          'without owner override {by:"owner", reason}');
      override = { by: 'owner', at: ts,
                   reason: ov.reason.trim().slice(0, 200) };
    } else if (d.override) {
      throw new Error('fingerprint override only applies to approving ' +
        'a mismatch');
    }
    // Machine-readable rejection reason the applicant can query
    // (register.js DECISION_REASON_CODES); approval carries none.
    let reasonCode = null;
    if (d.reasonCode !== undefined && d.reasonCode !== null) {
      if (decision !== 'rejected' || typeof d.reasonCode !== 'string' ||
          !/^[a-z][a-z0-9_]{0,63}$/.test(d.reasonCode))
        throw new Error('reasonCode only applies to a rejection');
      reasonCode = d.reasonCode;
    }
    record.decidedBy = 'owner';
    record.decidedAt = ts;
    record.decisionContext = d.context || 'production';
    record.decisionNote = d.note ? d.note.slice(0, 200) : null;
    record.decisionReasonCode = reasonCode;
    record.fingerprintCheckAtDecision = checkAtDecision;
    record.fingerprintCheckOverride = override;
    transition(record, decision, ts, 'owner', record.decisionNote,
      { fingerprintCheck: checkAtDecision,
        ...(reasonCode ? { reasonCode } : {}),
        ...(override ? { fingerprintCheckOverride: override } : {}) });
    persist();
    return { record, changed: true };
  }
  // approved -> joined once the newcomer is actually in (member list
  // updated / rotation done by the caller). Idempotent; pending or
  // rejected records can never jump straight to joined.
  function markJoined(id, opts2) {
    const d = checkOpts(opts2, 'markJoined', ['by', 'note', 'now']);
    if (d.by !== undefined && d.by !== null && typeof d.by !== 'string')
      throw new Error('markJoined by must be a string');
    if (d.note !== undefined && d.note !== null && typeof d.note !== 'string')
      throw new Error('markJoined note must be a string');
    const record = records.find((r) => r.id === id);
    if (!record) throw new Error('unknown join request id');
    if (record.status === 'joined') return { record, changed: false };
    if (record.status !== 'approved')
      throw new Error('only an approved join request can become joined (now ' +
        record.status + ')');
    transition(record, 'joined', checkNow(d.now, 'markJoined').toISOString(),
               d.by || 'owner', d.note || null);
    persist();
    return { record, changed: true };
  }
  // Post-hoc fingerprint check (e.g. after an unchecked approval):
  // appends to transitions, never rewrites the at-decision snapshot.
  function recordFingerprintCheck(id, input, opts2) {
    const d = checkOpts(opts2, 'recordFingerprintCheck', ['now']);
    const record = records.find((r) => r.id === id);
    if (!record) throw new Error('unknown join request id');
    const ts = checkNow(d.now, 'recordFingerprintCheck').toISOString();
    const check = normalizeFingerprintCheck(input,
      record.fingerprint, ts);
    if (check.result === 'unchecked')
      throw new Error('fingerprint check needs a real result ' +
        '(expectedFingerprint or result match|mismatch)');
    const changed = applyFingerprintCheck(record, check, ts);
    if (changed) persist();
    return { record, changed };
  }
  return {
    // Returned records are deep copies: mutating one must never
    // rewrite store state or bypass terminal-decision irreversibility.
    submit: (input, now, opts) => {
      const so = checkOpts(opts, 'submit', ['guard']);
      if (so.guard !== undefined && so.guard !== null &&
          typeof so.guard !== 'function')
        throw new Error('submit guard must be a function');
      checkNow(now, 'submit');
      return cloneResult(withLock(() => submit(input, now, so)));
    },
    decide: (id, decision, o2) =>
      cloneResult(withLock(() => decide(id, decision, o2))),
    markJoined: (id, o2) =>
      cloneResult(withLock(() => markJoined(id, o2))),
    recordFingerprintCheck: (id, input, o2) =>
      cloneResult(withLock(() => recordFingerprintCheck(id, input, o2))),
    get: (id) => { load();
      return cloneRecord(records.find((r) => r.id === id) || null); },
    list: (status) => { load();
      if (status !== undefined && status !== null &&
          typeof status !== 'string')
        throw new Error('list status must be a string');
      return records.filter((r) => !status || r.status === status)
        .map(cloneRecord); },
    pendingCount: () => { load();
      return records.filter((r) => r.status === 'pending').length; },
  };
}

module.exports = { TRACKS, FINGERPRINT_DOMAIN, fingerprintOf,
  createJoinStore, MAX_RECORDS, MAX_IDEMPOTENCY_KEYS, MAX_NONCES,
  MAX_TRANSITIONS, MAX_EXPIRES_WINDOW_MS };
