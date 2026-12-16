'use strict';
// Newcomer dual-track joining: invitation and self-service application
// are two entrances into ONE approval record. The track only records
// how the candidate arrived; the decision rule is identical (owner
// decides), so computer UI, phone web and Muse chat reading the same
// record can never disagree. Records hold public-key fingerprints
// only — never private keys, never message bodies.
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const TRACKS = ['invite', 'apply'];
const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
const FP_RE = /^[0-9a-f]{16,128}$/i;

function fingerprintOf(publicKeys) {
  // Stable fingerprint over the public-key JSON, same idea as the
  // owner trust-anchor fingerprint BB confirms out of band.
  const canonical = JSON.stringify({
    x25519: publicKeys.x25519, ed25519: publicKeys.ed25519 });
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

function validateSubmit(input) {
  const o = input || {};
  if (!TRACKS.includes(o.track))
    throw new Error('join track must be invite|apply');
  if (!NAME_RE.test(o.candidateId || ''))
    throw new Error('invalid candidateId');
  if (!o.room || typeof o.room !== 'string')
    throw new Error('join request needs room');
  let fingerprint = o.fingerprint || null;
  if (o.publicKeys) fingerprint = fingerprintOf(o.publicKeys);
  if (!fingerprint || !FP_RE.test(fingerprint))
    throw new Error('join request needs publicKeys or fingerprint');
  if (JSON.stringify(o).includes('PRIVATE KEY'))
    throw new Error('private keys must never enter a join record');
  return { track: o.track, candidateId: o.candidateId, room: o.room,
           fingerprint: fingerprint.toLowerCase(),
           invitedBy: o.track === 'invite' ? (o.invitedBy || null) : null,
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
  function submit(input, now) {
    const v = validateSubmit(input);
    const ts = (now || new Date()).toISOString();
    // Same candidate+room+fingerprint while pending = same record,
    // whichever track arrived second; both tracks are remembered.
    const pending = records.find((r) => r.status === 'pending' &&
      r.candidateId === v.candidateId && r.room === v.room &&
      r.fingerprint === v.fingerprint);
    if (pending) {
      if (!pending.tracks.includes(v.track)) pending.tracks.push(v.track);
      if (v.invitedBy && !pending.invitedBy) pending.invitedBy = v.invitedBy;
      pending.updatedAt = ts;
      persist();
      return { record: pending, created: false };
    }
    const record = {
      id: 'join-' + crypto.createHash('sha256')
        .update([v.room, v.candidateId, v.fingerprint, ts].join('|'))
        .digest('hex').slice(0, 16),
      room: v.room, candidateId: v.candidateId,
      fingerprint: v.fingerprint, tracks: [v.track],
      invitedBy: v.invitedBy, note: v.note,
      status: 'pending', createdAt: ts, updatedAt: ts,
      expiresAt: v.expiresAt, decidedBy: null, decidedAt: null,
      decisionNote: null,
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
      if (record.status === decision) return { record, changed: false };
      throw new Error('join request already ' + record.status +
        '; final decision cannot flip');
    }
    if (record.expiresAt &&
        Date.parse(record.expiresAt) < Date.now() &&
        decision === 'approved')
      throw new Error('join request expired; candidate must re-apply');
    record.status = decision;
    record.decidedBy = 'owner';
    record.decidedAt = (d.now || new Date()).toISOString();
    record.updatedAt = record.decidedAt;
    record.decisionNote = d.note ? String(d.note).slice(0, 200) : null;
    persist();
    return { record, changed: true };
  }
  return {
    submit, decide,
    get: (id) => records.find((r) => r.id === id) || null,
    list: (status) => records.filter((r) => !status || r.status === status),
    pendingCount: () => records.filter((r) => r.status === 'pending').length,
  };
}

module.exports = { TRACKS, fingerprintOf, createJoinStore };
