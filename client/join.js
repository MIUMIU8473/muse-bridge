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

const TRACKS = ['invite', 'apply']; // 'self' accepted as alias of apply
const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
const FP_RE = /^[0-9a-f]{16,128}$/i;
const CHECK_RESULTS = ['unchecked', 'match', 'mismatch'];

function fingerprintOf(publicKeys) {
  // Stable fingerprint over the public-key JSON, same idea as the
  // owner trust-anchor fingerprint BB confirms out of band.
  const canonical = JSON.stringify({
    x25519: publicKeys.x25519, ed25519: publicKeys.ed25519 });
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

function normalizeFingerprintCheck(input, fingerprint, nowIso) {
  const c = (input && input.fingerprintCheck) || {};
  let expected = c.expectedFingerprint || input.expectedFingerprint || null;
  if (expected) {
    if (!FP_RE.test(expected))
      throw new Error('invalid expectedFingerprint');
    expected = expected.toLowerCase();
  }
  let result = c.result || null;
  if (result && !CHECK_RESULTS.includes(result))
    throw new Error('fingerprintCheck.result must be unchecked|match|mismatch');
  if (expected) {
    const derived = expected === fingerprint ? 'match' : 'mismatch';
    if (result && result !== derived)
      throw new Error('fingerprintCheck.result contradicts expectedFingerprint');
    result = derived;
  }
  if (!result) result = 'unchecked';
  return {
    result,
    expectedFingerprint: expected,
    checkedBy: result === 'unchecked' ? null : (c.checkedBy || null),
    checkedAt: result === 'unchecked' ? null : (c.checkedAt || nowIso),
  };
}

function validateSubmit(input, nowIso) {
  const o = input || {};
  const track = o.track === 'self' ? 'apply' : o.track;
  if (!TRACKS.includes(track))
    throw new Error('join track must be invite|apply');
  if (!NAME_RE.test(o.candidateId || ''))
    throw new Error('invalid candidateId');
  if (!o.room || typeof o.room !== 'string')
    throw new Error('join request needs room');
  let fingerprint = o.fingerprint || null;
  if (o.publicKeys) fingerprint = fingerprintOf(o.publicKeys);
  if (!fingerprint || !FP_RE.test(fingerprint))
    throw new Error('join request needs publicKeys or fingerprint');
  fingerprint = fingerprint.toLowerCase();
  if (JSON.stringify(o).includes('PRIVATE KEY'))
    throw new Error('private keys must never enter a join record');
  let idempotencyKey = o.idempotencyKey || null;
  if (idempotencyKey !== null &&
      (typeof idempotencyKey !== 'string' || !idempotencyKey ||
       idempotencyKey.length > 128))
    throw new Error('invalid idempotencyKey');
  return { track, candidateId: o.candidateId, room: o.room,
           fingerprint,
           fingerprintCheck: normalizeFingerprintCheck(o, fingerprint, nowIso),
           idempotencyKey,
           invitedBy: track === 'invite' ? (o.invitedBy || null) : null,
           note: o.note ? String(o.note).slice(0, 200) : null,
           expiresAt: o.expiresAt || null };
}

// In-memory core; pass {file} to persist (0600, atomic rename) so the
// desktop owner client, phone web shell export and chat-side tooling
// all read/write the same single record file.
function createJoinStore(opts) {
  const o = opts || {};
  const file = o.file || null;
  let records = [];
  if (file && fs.existsSync(file))
    records = JSON.parse(fs.readFileSync(file, 'utf8')).records || [];
  function persist() {
    if (!file) return;
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    const tmp = file + '.tmp-' + process.pid;
    fs.writeFileSync(tmp, JSON.stringify({ records }, null, 2),
      { mode: 0o600 });
    fs.renameSync(tmp, file);
    try { fs.chmodSync(file, 0o600); } catch {}
  }
  function transition(record, to, at, by, reason, extra) {
    const from = record.status;
    record.status = to;
    record.updatedAt = at;
    if (!Array.isArray(record.transitions)) record.transitions = [];
    record.transitions.push({ from, to, at, by: by || null,
                              reason: reason || null, ...(extra || {}) });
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
    record.fingerprintCheck = check;
    transition(record, record.status, check.checkedAt || ts,
      check.checkedBy || null, 'fingerprint-check',
      { fingerprintCheck: check.result,
        previousFingerprintCheck: previous,
        checkedBy: check.checkedBy || null,
        checkedAt: check.checkedAt || ts });
    return true;
  }
  function submit(input, now) {
    const ts = (now || new Date()).toISOString();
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
    const existing = records.find((r) =>
      ['pending', 'approved', 'joined'].includes(r.status) &&
      r.candidateId === v.candidateId && r.room === v.room &&
      r.fingerprint === v.fingerprint);
    if (existing) {
      let changed = false;
      if (!existing.tracks.includes(v.track)) {
        existing.tracks.push(v.track); changed = true;
      }
      if (v.invitedBy && !existing.invitedBy) {
        existing.invitedBy = v.invitedBy; changed = true;
      }
      // A real check result is appended to the audit history (see
      // applyFingerprintCheck); 'unchecked' never downgrades a
      // recorded match/mismatch.
      if (applyFingerprintCheck(existing, v.fingerprintCheck, ts))
        changed = true;
      if (v.idempotencyKey) {
        if (!Array.isArray(existing.idempotencyKeys))
          existing.idempotencyKeys = [];
        existing.idempotencyKeys.push(v.idempotencyKey); changed = true;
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
      expiresAt: v.expiresAt, decidedBy: null, decidedAt: null,
      decisionNote: null, fingerprintCheckAtDecision: null,
      fingerprintCheckOverride: null,
      idempotencyKey, idempotencyKeys: [idempotencyKey],
      previousRecordId: prior ? prior.id : null,
      attempt: prior ? (prior.attempt || 1) + 1 : 1,
      transitions: [{ from: null, to: 'pending', at: ts,
                      by: v.invitedBy || v.candidateId,
                      reason: v.track }],
    };
    records.push(record);
    persist();
    return { record, created: true };
  }
  // Owner is the only decider, for both tracks. Repeating the same
  // decision is idempotent; flipping a final decision is refused so
  // two surfaces can never silently overwrite each other.
  function decide(id, decision, opts2) {
    const d = opts2 || {};
    if (!['approved', 'rejected'].includes(decision))
      throw new Error('decision must be approved|rejected');
    if ((d.decidedBy || 'owner') !== 'owner')
      throw new Error('only owner may decide a join request');
    const record = records.find((r) => r.id === id);
    if (!record) throw new Error('unknown join request: ' + id);
    if (record.status !== 'pending') {
      // 'joined' already passed approval; repeating approve is a
      // no-op, trying to reject afterwards is a flip.
      if (record.status === decision ||
          (record.status === 'joined' && decision === 'approved'))
        return { record, changed: false };
      throw new Error('join request already ' + record.status +
        '; final decision cannot flip');
    }
    if (record.expiresAt &&
        Date.parse(record.expiresAt) < Date.now() &&
        decision === 'approved')
      throw new Error('join request expired; candidate must re-apply');
    const ts = (d.now || new Date()).toISOString();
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
      if (ov.by !== 'owner' || !String(ov.reason || '').trim())
        throw new Error('fingerprint check mismatch; cannot approve ' +
          'without owner override {by:"owner", reason}');
      override = { by: 'owner', at: ts,
                   reason: String(ov.reason).trim().slice(0, 200) };
    } else if (d.override) {
      throw new Error('fingerprint override only applies to approving ' +
        'a mismatch');
    }
    record.decidedBy = 'owner';
    record.decidedAt = ts;
    record.decisionNote = d.note ? String(d.note).slice(0, 200) : null;
    record.fingerprintCheckAtDecision = checkAtDecision;
    record.fingerprintCheckOverride = override;
    transition(record, decision, ts, 'owner', record.decisionNote,
      { fingerprintCheck: checkAtDecision,
        ...(override ? { fingerprintCheckOverride: override } : {}) });
    persist();
    return { record, changed: true };
  }
  // approved -> joined once the newcomer is actually in (member list
  // updated / rotation done by the caller). Idempotent; pending or
  // rejected records can never jump straight to joined.
  function markJoined(id, opts2) {
    const d = opts2 || {};
    const record = records.find((r) => r.id === id);
    if (!record) throw new Error('unknown join request: ' + id);
    if (record.status === 'joined') return { record, changed: false };
    if (record.status !== 'approved')
      throw new Error('only an approved join request can become joined (now ' +
        record.status + ')');
    transition(record, 'joined', (d.now || new Date()).toISOString(),
               d.by || 'owner', d.note || null);
    persist();
    return { record, changed: true };
  }
  // Post-hoc fingerprint check (e.g. after an unchecked approval):
  // appends to transitions, never rewrites the at-decision snapshot.
  function recordFingerprintCheck(id, input, opts2) {
    const d = opts2 || {};
    const record = records.find((r) => r.id === id);
    if (!record) throw new Error('unknown join request: ' + id);
    const ts = (d.now || new Date()).toISOString();
    const check = normalizeFingerprintCheck(input || {},
      record.fingerprint, ts);
    if (check.result === 'unchecked')
      throw new Error('fingerprint check needs a real result ' +
        '(expectedFingerprint or result match|mismatch)');
    const changed = applyFingerprintCheck(record, check, ts);
    if (changed) persist();
    return { record, changed };
  }
  return {
    submit, decide, markJoined, recordFingerprintCheck,
    get: (id) => records.find((r) => r.id === id) || null,
    list: (status) => records.filter((r) => !status || r.status === status),
    pendingCount: () => records.filter((r) => r.status === 'pending').length,
  };
}

module.exports = { TRACKS, fingerprintOf, createJoinStore };
