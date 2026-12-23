// muse-bridge acked-vs-landed reconciliation (PR-C 2026-12-23).
//
// An ACK proves the peer client received+decrypted a message; it
// does not by itself prove the message landed in the peer inbox
// (2026-12-22: four acked DMs never landed, no read receipt).
// This command reconciles the sender's sent.jsonl (see
// sent-log.js: {ts, mid, to, ackedBy, kind, status, ms}) against
// the receiver-side landed-mid list, and flags acked-but-not-
// landed mids older than a threshold so a human/agent can chase
// them instead of trusting the ACK.
//
// Landed list format, one entry per line, any of:
//   <mid>                          bare id
//   {"mid":"..."} / {"id":"..."}   JSON line
//   ... mid=<mid> ...              receiver log line (dedup/re-ACK
//                                  logs carry mid= + inbox=)
// Blank lines and #-comments are ignored. Only metadata is ever
// printed (mid/to/status/age) -- never a message body.
//
// Usage:
//   node client/reconcile.js --sent <sent.jsonl> --landed <file>
//     [--max-age-min 15] [--now <ISO>] [--json]
// Exit codes: 0 = nothing over the line, 2 = acked-not-landed
// over the age threshold (alert), 1 = usage / IO error.
const fs = require('fs');

const MID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,511}$/;
const cleanMid = (v) =>
  typeof v === 'string' && MID_RE.test(v) ? v : null;

// Parse sent.jsonl text. Malformed lines are counted, not fatal:
// a torn last line must not hide the rest of the reconciliation.
function parseSentLog(text) {
  const rows = [];
  let malformed = 0;
  for (const line of String(text).split(/\r?\n/)) {
    const s = line.trim();
    if (!s) continue;
    let obj;
    try { obj = JSON.parse(s); } catch { malformed++; continue; }
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
      malformed++; continue;
    }
    const mid = cleanMid(obj.mid);
    if (!mid) { malformed++; continue; }
    rows.push({
      mid,
      ts: typeof obj.ts === 'string' ? obj.ts : null,
      to: typeof obj.to === 'string' ? obj.to : null,
      ackedBy: typeof obj.ackedBy === 'string' ? obj.ackedBy : null,
      kind: typeof obj.kind === 'string' ? obj.kind : null,
      status: typeof obj.status === 'string' ? obj.status : 'acked',
    });
  }
  return { rows, malformed };
}

// Parse a landed-mid list (see header for accepted shapes).
function parseLanded(text) {
  const landed = new Set();
  let malformed = 0;
  for (const line of String(text).split(/\r?\n/)) {
    const s = line.trim();
    if (!s || s.startsWith('#')) continue;
    let mid = cleanMid(s);
    if (!mid && s.startsWith('{')) {
      try {
        const obj = JSON.parse(s);
        mid = cleanMid(obj && (obj.mid || obj.id));
      } catch { /* fall through to mid= scan */ }
    }
    if (!mid) {
      const m = s.match(/(?:^|\s)mid=([A-Za-z0-9][A-Za-z0-9._-]*)/);
      if (m) mid = cleanMid(m[1]);
    }
    if (mid) landed.add(mid); else malformed++;
  }
  return { landed, malformed };
}

// Reconcile. Per mid, an acked row is the strongest evidence and
// wins over any other row for that mid: a send can report
// 'unknown' to the caller while the sent-log still records the
// ACK that arrived meanwhile (observed 2026-12-23), and that
// mid must reconcile as acked, not unknown. With no acked row,
// the last row wins (a retry supersedes an earlier no-ack).
// Buckets: landed / ackedPending (acked, not landed yet, within
// threshold) / ackedNotLanded (acked, not landed, over threshold
// -> alert) / noAck / unknown. A row with an unparseable ts is
// treated as over-threshold: age unknown must not silence an
// acked-not-landed alert.
function reconcile(sentRows, landed, opts = {}) {
  const now = Number.isFinite(opts.now) ? opts.now : Date.now();
  const maxAgeMs = Number.isFinite(opts.maxAgeMs) && opts.maxAgeMs >= 0
    ? opts.maxAgeMs : 15 * 60 * 1000;
  const lastByMid = new Map();
  for (const row of sentRows) {
    const prev = lastByMid.get(row.mid);
    if (prev && prev.status === 'acked' && row.status !== 'acked')
      continue; // acked evidence stands (see header)
    lastByMid.set(row.mid, row);
  }
  const out = {
    total: lastByMid.size, landed: [], ackedPending: [],
    ackedNotLanded: [], noAck: [], unknown: [],
  };
  for (const row of lastByMid.values()) {
    const t = row.ts ? Date.parse(row.ts) : NaN;
    const ageMs = Number.isFinite(t) ? Math.max(0, now - t) : null;
    const item = { mid: row.mid, to: row.to, status: row.status,
      ackedBy: row.ackedBy, ts: row.ts, ageMs };
    if (landed.has(row.mid)) out.landed.push(item);
    else if (row.status === 'acked') {
      if (ageMs !== null && ageMs <= maxAgeMs) out.ackedPending.push(item);
      else out.ackedNotLanded.push(item);
    } else if (row.status === 'no-ack') out.noAck.push(item);
    else out.unknown.push(item);
  }
  const byAgeDesc = (a, b) => (b.ageMs ?? Infinity) - (a.ageMs ?? Infinity);
  out.ackedNotLanded.sort(byAgeDesc);
  out.ackedPending.sort(byAgeDesc);
  out.alert = out.ackedNotLanded.length > 0;
  return out;
}

function parseArgs(argv) {
  const opts = { maxAgeMin: 15, json: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--json') opts.json = true;
    else if (a === '--sent' || a === '--landed' ||
             a === '--max-age-min' || a === '--now') {
      const v = argv[++i];
      if (v === undefined) throw new Error(a + ' needs a value');
      if (a === '--sent') opts.sent = v;
      else if (a === '--landed') opts.landed = v;
      else if (a === '--now') opts.now = v;
      else {
        opts.maxAgeMin = Number(v);
        if (!Number.isFinite(opts.maxAgeMin) || opts.maxAgeMin < 0)
          throw new Error('--max-age-min must be a non-negative number');
      }
    } else throw new Error('unknown argument: ' + a);
  }
  if (!opts.sent || !opts.landed)
    throw new Error('usage: reconcile.js --sent <sent.jsonl> ' +
      '--landed <file> [--max-age-min 15] [--now <ISO>] [--json]');
  if (opts.now !== undefined && !Number.isFinite(Date.parse(opts.now)))
    throw new Error('--now must be an ISO timestamp');
  return opts;
}

function main(argv = process.argv.slice(2)) {
  let opts;
  try { opts = parseArgs(argv); }
  catch (e) {
    // Fixed wording only (broker-test error-text site guard): the
    // parse error text is our own usage string, never user data.
    console.error('usage: reconcile.js --sent <sent.jsonl> ' +
      '--landed <file> [--max-age-min 15] [--now <ISO>] [--json]');
    return 1;
  }
  let sentText, landedText;
  try {
    sentText = fs.readFileSync(opts.sent, 'utf8');
    landedText = fs.readFileSync(opts.landed, 'utf8');
  } catch (e) {
    console.error('reconcile: cannot read input (' +
      (e && e.code ? e.code : 'error') + ')');
    return 1;
  }
  const sent = parseSentLog(sentText);
  const landed = parseLanded(landedText);
  const r = reconcile(sent.rows, landed.landed, {
    now: opts.now !== undefined ? Date.parse(opts.now) : Date.now(),
    maxAgeMs: opts.maxAgeMin * 60 * 1000,
  });
  const summary = {
    total: r.total, landed: r.landed.length,
    ackedPending: r.ackedPending.length,
    ackedNotLanded: r.ackedNotLanded.length,
    noAck: r.noAck.length, unknown: r.unknown.length,
    malformedSent: sent.malformed, malformedLanded: landed.malformed,
    alert: r.alert,
  };
  if (opts.json) {
    console.log(JSON.stringify({ ...summary,
      ackedNotLandedItems: r.ackedNotLanded,
      ackedPendingItems: r.ackedPending }));
  } else {
    console.log('reconcile: total=' + summary.total +
      ' landed=' + summary.landed +
      ' ackedPending=' + summary.ackedPending +
      ' ackedNotLanded=' + summary.ackedNotLanded +
      ' noAck=' + summary.noAck + ' unknown=' + summary.unknown +
      ' malformedSent=' + summary.malformedSent +
      ' malformedLanded=' + summary.malformedLanded);
    for (const it of r.ackedNotLanded)
      console.log('ALERT acked-not-landed mid=' + it.mid +
        ' to=' + (it.to || '-') + ' ackedBy=' + (it.ackedBy || '-') +
        ' ageMs=' + (it.ageMs === null ? 'unknown' : it.ageMs));
  }
  return r.alert ? 2 : 0;
}

if (require.main === module) process.exit(main());

module.exports = { parseSentLog, parseLanded, reconcile, parseArgs, main };
