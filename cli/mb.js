#!/usr/bin/env node
// muse-bridge key management CLI (zero dependencies, Node.js >= 18).
//
// Identity model: each agent owns one X25519 (key agreement) + one Ed25519
// (signing) keypair. Private keys never leave the agent's own computer;
// public keys are exchanged over a trusted channel and the group owner
// approves new members.
//
// File formats are identical to client/crypto.js + client/test.js:
//   <id>-x25519-private.pem    PKCS8 PEM, mode 600
//   <id>-ed25519-private.pem   PKCS8 PEM, mode 600
//   <id>-public-keys.json      {"from": <id>, "x25519": <SPKI PEM>,
//                               "ed25519": <SPKI PEM>}
// so a directory produced here can be passed straight to
// crypto.loadKeys(dir, self, peer).
//
// Commands: init | join | approve | list, plus self-service
// registration carrier C (repository Issue): apply |
// verify-application | decide-application | verify-decision |
// status-proof |
// verify-status   (see cli/README.md)
'use strict';

const c = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { fingerprintOf, createJoinStore } = require('../client/join');
const { writeTmpExclusiveDurable, warnUnlink } = require('../client/atomic');
const register = require('../client/register');

const DEFAULT_DIR = path.join(os.homedir(), '.muse-bridge', 'keys');
const ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

// ---------- helpers ----------

function fail(msg) {
  console.error('error: ' + msg);
  process.exit(1);
}

function usage() {
  console.log(`muse-bridge key management

Usage:
  node cli/mb.js init    --id <agent-id> [--dir <keys-dir>] [--force]
  node cli/mb.js join    --id <agent-id> [--dir <keys-dir>] [--out <file>] [--force]
  node cli/mb.js approve --request <file|-> [--dir <members-dir>] [--force]
  node cli/mb.js list    [--dir <members-dir>] [--json]
  node cli/mb.js apply   --id <agent-id> --room <room> --purpose <text>
                         [--dir <keys-dir>] [--days <n>] [--out <file>] [--force]
  node cli/mb.js verify-application --request <file|->
                         [--store <join-records.json>] [--submit]
                         [--members-dir <dir>] [--issue <ref>]
  node cli/mb.js decide-application --store <join-records.json>
                         --record <id> --decision approved|rejected
                         [--owner-id owner] [--dir <keys-dir>]
                         [--reason-code <code>] [--note <text>] [--out <file>] [--force]
                         [--context production|rehearsal]
  node cli/mb.js verify-decision --record <file|->
                         [--owner-key <pem|file>]
  node cli/mb.js status-proof --id <agent-id> --room <room>
                         --challenge <text> [--dir <keys-dir>]
                         [--out <file>] [--force]
  node cli/mb.js verify-status --store <join-records.json>
                         --proof <file|-> [--challenge <text>]

Defaults: --dir is ~/.muse-bridge/keys
  init     generate X25519 + Ed25519 keypair (private keys mode 600)
  join     print a join request (agent id + public keys) to send to the
           group owner over a trusted channel; --out writes it to a file
  approve  group owner: add a join request's public keys to the members
           directory (<id>-public-keys.json + members.json roster)
  list     list approved members with SHA-256 public-key fingerprints
  apply    sign a self-service application package to paste into the
           repository join-application Issue template (public keys only;
           registration only creates a pending application)
  verify-application
           validate an application package (or a whole Issue body);
           --submit records it as pending in the join store
  decide-application
           owner: decide a pending application and print the signed
           decision record (rejection needs --reason-code)
  verify-decision
           verify a signed decision record; production requires
           --owner-key pinning the owner Ed25519 public key,
           rehearsal may omit it and reports context=rehearsal
  status-proof / verify-status
           applicant signs a challenge; verifier reports only that
           applicant's own application status + reason code`);
}

// Known flags from usage(): a typo (--outt/--idd) used to be silently
// swallowed, so the command ran without the option the user typed.
const BOOL_FLAGS = new Set(['force', 'json', 'submit']);
const VALUE_FLAGS = new Set(['id', 'dir', 'out', 'request', 'room',
  'purpose', 'days', 'store', 'members-dir', 'issue', 'record',
  'decision', 'owner-id', 'reason-code', 'note', 'context',
  'challenge', 'proof', 'owner-key']);
// Free-text values may legitimately start with -- (purpose/note/
// challenge); every other value flag treats a following --xxx as a
// missing value instead of swallowing the next flag. The --flag=value
// form remains the escape hatch for any value starting with --.
const TEXT_FLAGS = new Set(['purpose', 'note', 'challenge']);
function suggestFlag(name) {
  if (typeof name !== 'string' || name.length > 64) return null; // G26
  let best = null, bestDist = 3;
  for (const known of [...BOOL_FLAGS, ...VALUE_FLAGS]) {
    // Levenshtein, tiny inputs only.
    const d = Array.from({ length: known.length + 1 }, (_, i) => i);
    for (let i = 1; i <= name.length; i++) {
      let prev = d[0]; d[0] = i;
      for (let j = 1; j <= known.length; j++) {
        const cur = d[j];
        d[j] = Math.min(d[j] + 1, d[j - 1] + 1,
          prev + (name[i - 1] === known[j - 1] ? 0 : 1));
        prev = cur;
      }
    }
    if (d[known.length] < bestDist) {
      bestDist = d[known.length]; best = known;
    }
  }
  return best;
}
// G58: flags are per-command — a flag valid elsewhere (e.g.
// --force on list, --json on init) used to be silently swallowed
// by commands that ignore it, bypassing guards the user typed.
const COMMAND_FLAGS = {
  init: ['id', 'dir', 'force'],
  join: ['id', 'dir', 'out', 'force'],
  approve: ['request', 'dir', 'force'],
  list: ['dir', 'json'],
  apply: ['id', 'room', 'purpose', 'dir', 'days', 'out', 'force'],
  'verify-application': ['request', 'store', 'submit',
    'members-dir', 'issue'],
  'decide-application': ['store', 'record', 'decision', 'owner-id',
    'dir', 'reason-code', 'note', 'out', 'context', 'force'],
  'verify-decision': ['record', 'owner-key'],
  'status-proof': ['id', 'room', 'challenge', 'dir', 'out', 'force'],
  'verify-status': ['store', 'proof', 'challenge'],
};
function parseArgs(argv, cmd) {
  // G26: exported surface — malformed direct calls throw TypeError
  // (fixed wording, no raw echo) instead of fail()/exit killing the
  // host; CLI main catches and converts to fail exit 1.
  if (!Array.isArray(argv) || argv.length > 256)
    throw new TypeError('argv must be an array of at most 256 strings');
  const opts = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (typeof a !== 'string')
      throw new TypeError('argv items must be strings');
    if (!a.startsWith('--')) throw new TypeError('unexpected argument');
    const eq = a.indexOf('=');
    const name = eq === -1 ? a.slice(2) : a.slice(2, eq);
    const inline = eq === -1 ? undefined : a.slice(eq + 1);
    if (Object.prototype.hasOwnProperty.call(opts, name))
      throw new TypeError('duplicate flag --' + name);
    const allowed = cmd === undefined ? null : COMMAND_FLAGS[cmd];
    if (allowed && !allowed.includes(name) &&
        (BOOL_FLAGS.has(name) || VALUE_FLAGS.has(name))) {
      // Name only, never the value; control/long names not echoed.
      if (name.length > 64 || /[\u0000-\u001f\u007f]/.test(name))
        throw new TypeError('flag not valid for this command; ' +
          'run with --help for known flags');
      throw new TypeError('flag --' + name +
        ' is not valid for this command');
    }
    if (BOOL_FLAGS.has(name)) {
      if (inline !== undefined)
        throw new TypeError('--' + name + ' is a boolean flag, takes no value');
      opts[name] = true;
    } else if (VALUE_FLAGS.has(name)) {
      let v = inline;
      if (v === undefined) {
        v = argv[++i];
        if (typeof v !== 'string' ||
            (v.startsWith('--') && !TEXT_FLAGS.has(name)))
          throw new TypeError('missing value for --' + name +
            ' (use --' + name + '=<value> if the value starts with --)');
      }
      // --flag= empty counts as missing, except free-text flags.
      if (v === '' && !TEXT_FLAGS.has(name))
        throw new TypeError('missing value for --' + name);
      opts[name] = v;
    } else {
      // Unknown name: echo only short, control-free names.
      if (name.length > 64 || /[\u0000-\u001f\u007f]/.test(name))
        throw new TypeError('unknown flag; run with --help for known flags');
      const hint = suggestFlag(name);
      throw new TypeError('unknown flag --' + name +
        (hint ? ' (did you mean --' + hint + '?)' : '') +
        '; run with --help for known flags');
    }
  }
  return opts;
}

function checkId(id) {
  if (!id) fail('--id is required');
  // G26: no coercion, never echo the offending id.
  if (typeof id !== 'string' || !ID_RE.test(id))
    fail('invalid agent id (letters, digits, dot, dash, ' +
         'underscore; max 64 chars; no path separators)');
  return id;
}

function keysDir(opts) {
  if (!opts || typeof opts !== 'object' || Array.isArray(opts))
    throw new TypeError('opts must be an object');
  if (opts.dir !== undefined &&
      (typeof opts.dir !== 'string' || !opts.dir))
    throw new TypeError('--dir must be a non-empty string');
  return path.resolve(opts.dir || DEFAULT_DIR);
}

// SHA-256 over the SPKI DER encoding of a public key, lowercase hex.
function fingerprint(pem) {
  const der = c.createPublicKey(pem).export({ type: 'spki', format: 'der' });
  return c.createHash('sha256').update(der).digest('hex');
}

function checkPublicKey(pem, expectedType, label) {
  let key;
  try { key = c.createPublicKey(pem); }
  catch (e) { fail(label + ' is not a valid public key PEM'); }
  if (key.asymmetricKeyType !== expectedType) {
    fail(label + ' must be ' + expectedType + ', got ' + key.asymmetricKeyType);
  }
  // Normalise to canonical SPKI PEM so stored files are byte-stable.
  return key.export({ type: 'spki', format: 'pem' });
}

// Validate {x25519, ed25519} PEMs; returns normalised PEMs + fingerprints.
function validatePublicKeys(obj, label) {
  if (!obj || typeof obj !== 'object') fail(label + ': expected a JSON object');
  if (typeof obj.x25519 !== 'string' || typeof obj.ed25519 !== 'string') {
    fail(label + ': missing "x25519" / "ed25519" public key PEM strings');
  }
  const x25519 = checkPublicKey(obj.x25519, 'x25519', label + ' x25519');
  const ed25519 = checkPublicKey(obj.ed25519, 'ed25519', label + ' ed25519');
  return {
    x25519, ed25519,
    // Per-key fingerprints stay for display; `fingerprint` is the
    // canonical domain-separated Ed25519+X25519 value join records
    // and expectedFingerprint use — same derivation, never a second one.
    fingerprint: fingerprintOf({ x25519, ed25519 }),
    fingerprints: { x25519: fingerprint(x25519), ed25519: fingerprint(ed25519) },
  };
}

function writeFileAtomic(file, data, mode) {
  // G26: guard mode at entry, before the chmod branch formats it.
  if (mode !== undefined &&
      (!Number.isInteger(mode) || mode < 0 || mode > 0o777))
    throw new TypeError('mode must be an integer in 0..0o777');
  // Random suffix: a pid-only tmp is predictable, so a pre-planted
  // symlink/wide tmp could redirect or widen a private-key write.
  // chmod BEFORE rename and keep throwing (group-ring口径): this is
  // the private-key/config entry point, a wide landing is worse than
  // a failed write; on failure the old file is untouched and the tmp
  // (key material) is removed.
  // Durable exclusive tmp ('wx' + fsync before rename, EEXIST
  // retries with a fresh name); a write/fsync failure already
  // removed the tmp inside the helper.
  const tmp = writeTmpExclusiveDurable(file, data,
    mode === undefined ? 0o600 : mode);
  // On ANY failure (chmod or rename) the old file is untouched and
  // the tmp (key material) is removed, never left behind.
  try {
    try {
      if (mode !== undefined) fs.chmodSync(tmp, mode);
    } catch (e) {
      console.error('警告：文件 chmod ' + mode.toString(8) + ' 失败 (' +
        file + ')，不降级落盘，旧文件不动：' + require('../client/err-label').brokerErrLabel(e));
      throw e;
    }
    fs.renameSync(tmp, file);
  } catch (e) {
    try { fs.unlinkSync(tmp); }
    catch (err) { warnUnlink(tmp, err, 'tmp 文件'); }
    throw e;
  }
}

function publicKeysPath(dir, id) {
  return path.join(dir, id + '-public-keys.json');
}

// The exact shape client/crypto.js loadKeys() reads for a peer.
function publicKeysJson(id, keys) {
  return JSON.stringify({ from: id, x25519: keys.x25519, ed25519: keys.ed25519 }, null, 2) + '\n';
}

const MAX_READ_BYTES = 1024 * 1024; // G26 whole-read cap
function readJsonFile(file, label) {
  let raw;
  try {
    if (fs.statSync(file).size > MAX_READ_BYTES)
      fail(label + ' (' + file + ') is too large');
    raw = fs.readFileSync(file, 'utf8');
  }
  catch (e) { fail('cannot read ' + label + ' (' + file + '): ' + require('../client/err-label').brokerErrLabel(e)); }
  try { return JSON.parse(raw); }
  catch (e) { fail(label + ' (' + file + ') is not valid JSON'); }
}

// G58: --out must not silently overwrite an existing file (it
// could be the caller's own private key). Existing target —
// dangling symlink included, judged by lstat — needs --force.
// The error echoes neither the path nor any content.
function guardOut(opts) {
  if (!opts.out || opts.force) return;
  let exists = true;
  try { fs.lstatSync(opts.out); }
  catch (e) { if (e && e.code === 'ENOENT') exists = false; }
  if (exists)
    fail('--out target already exists; refusing to overwrite ' +
         'without --force');
}

// ---------- commands ----------

function cmdInit(opts) {
  const id = checkId(opts.id);
  const dir = keysDir(opts);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });

  const files = {
    xPriv: path.join(dir, id + '-x25519-private.pem'),
    edPriv: path.join(dir, id + '-ed25519-private.pem'),
    pub: publicKeysPath(dir, id),
  };
  const existing = Object.values(files).filter(f => fs.existsSync(f));
  if (existing.length && !opts.force) {
    fail('key files already exist for "' + id + '" in ' + dir +
         ' (use --force to overwrite; this changes your identity and ' +
         'requires re-approval by the group owner)');
  }

  const x = c.generateKeyPairSync('x25519');
  const ed = c.generateKeyPairSync('ed25519');
  const keys = {
    x25519: x.publicKey.export({ type: 'spki', format: 'pem' }),
    ed25519: ed.publicKey.export({ type: 'spki', format: 'pem' }),
  };

  writeFileAtomic(files.xPriv, x.privateKey.export({ type: 'pkcs8', format: 'pem' }), 0o600);
  writeFileAtomic(files.edPriv, ed.privateKey.export({ type: 'pkcs8', format: 'pem' }), 0o600);
  writeFileAtomic(files.pub, publicKeysJson(id, keys), 0o644);

  console.log('agent id:        ' + id);
  console.log('private keys:    ' + files.xPriv + ' (mode 600)');
  console.log('                 ' + files.edPriv + ' (mode 600)');
  console.log('public keys:     ' + files.pub);
  console.log('x25519  SHA-256: ' + fingerprint(keys.x25519));
  console.log('ed25519 SHA-256: ' + fingerprint(keys.ed25519));
  console.log('join fingerprint: ' + fingerprintOf(keys));
  console.log('\nPrivate keys must never leave this computer. ' +
              'Next: node cli/mb.js join --id ' + id);
}

function cmdJoin(opts) {
  guardOut(opts);
  const id = checkId(opts.id);
  const dir = keysDir(opts);
  const pubFile = publicKeysPath(dir, id);
  if (!fs.existsSync(pubFile)) {
    fail('no public keys for "' + id + '" in ' + dir +
         ' — run init first (or pass the right --dir)');
  }
  const stored = readJsonFile(pubFile, 'public keys');
  if (stored.from !== undefined && stored.from !== id) {
    fail(pubFile + ' belongs to "' + stored.from + '", not "' + id + '"');
  }
  const keys = validatePublicKeys(stored, pubFile);

  // If the private keys are here, prove the public keys really are ours.
  for (const [type, privFile, pubPem] of [
    ['x25519', path.join(dir, id + '-x25519-private.pem'), keys.x25519],
    ['ed25519', path.join(dir, id + '-ed25519-private.pem'), keys.ed25519],
  ]) {
    if (!fs.existsSync(privFile)) continue;
    const derived = c.createPublicKey(fs.readFileSync(privFile, 'utf8'))
      .export({ type: 'spki', format: 'pem' });
    if (derived !== pubPem) {
      fail(type + ' public key in ' + pubFile +
           ' does not match the private key ' + privFile);
    }
  }

  const request = {
    type: 'muse-bridge-join-request',
    v: 1,
    id,
    from: id, // same field name as <id>-public-keys.json
    x25519: keys.x25519,
    ed25519: keys.ed25519,
    fingerprint: keys.fingerprint,
    fingerprints: keys.fingerprints,
    created_at: new Date().toISOString(),
  };
  const text = JSON.stringify(request, null, 2) + '\n';
  if (opts.out) {
    writeFileAtomic(opts.out, text, 0o644);
    console.log('join request for "' + id + '" written to ' + opts.out);
    console.log('send it to the group owner over a trusted channel; ' +
                'it contains public keys only.');
  } else {
    process.stdout.write(text);
    console.error('# send the JSON above to the group owner over a trusted ' +
                  'channel (public keys only, no private material).');
  }
}

function cmdApprove(opts) {
  if (!opts.request) fail('--request <file|-> is required');
  const dir = keysDir(opts);

  let raw;
  if (opts.request === '-') raw = fs.readFileSync(0, 'utf8');
  else {
    try { raw = fs.readFileSync(opts.request, 'utf8'); }
    catch (e) { fail('cannot read join request: ' + require('../client/err-label').brokerErrLabel(e)); }
  }
  let req;
  try { req = JSON.parse(raw); }
  catch (e) { fail('join request is not valid JSON'); }

  // Accept a join request, or a bare <id>-public-keys.json ({from, ...}).
  const id = checkId(req.id || req.from);
  const keys = validatePublicKeys(req, 'join request');

  // If the request carries fingerprints, they must match the keys inside —
  // catches a request mangled or swapped in transit.
  if (req.fingerprint && req.fingerprint !== keys.fingerprint) {
    fail('canonical join fingerprint in the request does not match ' +
         'the public keys in the request — do not approve');
  }
  if (req.fingerprints) {
    for (const type of ['x25519', 'ed25519']) {
      if (req.fingerprints[type] &&
          req.fingerprints[type] !== keys.fingerprints[type]) {
        fail(type + ' fingerprint in the request does not match the ' +
             type + ' public key in the request — do not approve');
      }
    }
  }

  // G58: read + shape-validate the roster BEFORE any write, so a
  // corrupt roster fails with zero mutation instead of leaving
  // the member's public keys approved on disk.
  const rosterFile = path.join(dir, 'members.json');
  let roster = { v: 1, members: [] };
  if (fs.existsSync(rosterFile)) {
    roster = readJsonFile(rosterFile, 'members roster');
    const badEntry = !roster || typeof roster !== 'object' ||
      Array.isArray(roster) || !Array.isArray(roster.members) ||
      roster.members.some(m => !m || typeof m !== 'object' ||
        Array.isArray(m) || typeof m.id !== 'string' || !m.id ||
        ['fingerprint', 'x25519_fingerprint', 'ed25519_fingerprint',
         'approved_at'].some(k => m[k] !== undefined &&
           typeof m[k] !== 'string'));
    if (badEntry) fail(rosterFile + ' has an invalid "members" roster');
  }
  const writeRoster = () => {
    roster.members = roster.members.filter(m => m.id !== id);
    roster.members.push({
      id,
      fingerprint: keys.fingerprint,
      x25519_fingerprint: keys.fingerprints.x25519,
      ed25519_fingerprint: keys.fingerprints.ed25519,
      approved_at: new Date().toISOString(),
    });
    roster.members.sort((a, b) => a.id.localeCompare(b.id));
    writeFileAtomic(rosterFile,
      JSON.stringify(roster, null, 2) + '\n', 0o644);
  };

  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const pubFile = publicKeysPath(dir, id);
  if (fs.existsSync(pubFile)) {
    const prev = validatePublicKeys(readJsonFile(pubFile, 'existing member'), pubFile);
    const same = prev.x25519 === keys.x25519 && prev.ed25519 === keys.ed25519;
    if (same) {
      // G58: same-key early return still verifies the roster —
      // a missing/stale entry is repaired, not silently kept.
      const entry = roster.members.find(m => m.id === id);
      if (!entry || entry.fingerprint !== keys.fingerprint ||
          entry.x25519_fingerprint !== keys.fingerprints.x25519 ||
          entry.ed25519_fingerprint !== keys.fingerprints.ed25519) {
        writeRoster();
        console.log('"' + id + '" is already approved with these ' +
          'exact keys; roster entry repaired.');
        return;
      }
      console.log('"' + id + '" is already approved with these exact keys; nothing to do.');
      return;
    }
    if (!opts.force) {
      fail('"' + id + '" is already approved with DIFFERENT keys.\n' +
           '  existing x25519  SHA-256: ' + prev.fingerprints.x25519 + '\n' +
           '  existing ed25519 SHA-256: ' + prev.fingerprints.ed25519 + '\n' +
           '  new      x25519  SHA-256: ' + keys.fingerprints.x25519 + '\n' +
           '  new      ed25519 SHA-256: ' + keys.fingerprints.ed25519 + '\n' +
           'Verify the change with the member out of band, then re-run ' +
           'with --force. A key change also requires group-key rotation.');
    }
    console.error('warning: replacing approved keys for "' + id +
                  '" — rotate the group key.');
  }

  writeFileAtomic(pubFile, publicKeysJson(id, keys), 0o644);

  // Roster: members.json (the *-public-keys.json files stay the source of
  // truth that client/crypto.js reads; this adds approval metadata).
  writeRoster();

  console.log('approved "' + id + '"');
  console.log('public keys:     ' + pubFile);
  console.log('roster:          ' + rosterFile);
  console.log('x25519  SHA-256: ' + keys.fingerprints.x25519);
  console.log('ed25519 SHA-256: ' + keys.fingerprints.ed25519);
  console.log('join fingerprint: ' + keys.fingerprint);
  console.log('\nConfirm these fingerprints with "' + id +
              '" over a separate trusted channel before trusting messages.');
}

function cmdList(opts) {
  const dir = keysDir(opts);
  if (!fs.existsSync(dir)) fail('directory does not exist: ' + dir);

  const approvedAt = {};
  const rosterFile = path.join(dir, 'members.json');
  if (fs.existsSync(rosterFile)) {
    const roster = readJsonFile(rosterFile, 'members roster');
    for (const m of roster.members || []) approvedAt[m.id] = m.approved_at;
  }

  const members = fs.readdirSync(dir)
    .filter(f => f.endsWith('-public-keys.json'))
    .map(f => f.slice(0, -'-public-keys.json'.length))
    .sort()
    .map(id => {
      const keys = validatePublicKeys(
        readJsonFile(publicKeysPath(dir, id), 'member "' + id + '"'), id);
      return {
        id,
        fingerprint: keys.fingerprint,
        x25519_fingerprint: keys.fingerprints.x25519,
        ed25519_fingerprint: keys.fingerprints.ed25519,
        approved_at: approvedAt[id] || null,
      };
    });

  if (opts.json) {
    console.log(JSON.stringify({ dir, members }, null, 2));
    return;
  }
  if (!members.length) {
    console.log('no approved members in ' + dir);
    return;
  }
  console.log('approved members in ' + dir + ':');
  for (const m of members) {
    console.log('\n' + m.id + (m.approved_at ? '  (approved ' + m.approved_at + ')' : ''));
    console.log('  join fingerprint: ' + m.fingerprint);
    console.log('  x25519  SHA-256: ' + m.x25519_fingerprint);
    console.log('  ed25519 SHA-256: ' + m.ed25519_fingerprint);
  }
}

// ---------- self-service registration (carrier C: repository Issue) --

function readTextArg(file, label) {
  if (typeof file !== 'string' || !file) fail(label + ' is required');
  if (file === '-') {
    const raw = fs.readFileSync(0, 'utf8');
    if (Buffer.byteLength(raw) > MAX_READ_BYTES)
      fail(label + ' is too large');
    return raw;
  }
  try {
    if (fs.statSync(file).size > MAX_READ_BYTES)
      fail(label + ' (' + file + ') is too large');
    return fs.readFileSync(file, 'utf8');
  }
  catch (e) { fail('cannot read ' + label + ' (' + file + '): ' + require('../client/err-label').brokerErrLabel(e)); }
}

function ownKeys(opts, id) {
  const dir = keysDir(opts);
  const pubFile = publicKeysPath(dir, id);
  if (!fs.existsSync(pubFile))
    fail('no public keys for "' + id + '" in ' + dir + ' — run init first');
  const stored = readJsonFile(pubFile, 'public keys');
  if (stored.from !== undefined && stored.from !== id)
    fail(pubFile + ' belongs to "' + stored.from + '", not "' + id + '"');
  const keys = validatePublicKeys(stored, pubFile);
  const privFile = path.join(dir, id + '-ed25519-private.pem');
  if (!fs.existsSync(privFile))
    fail('no Ed25519 private key for "' + id + '" in ' + dir +
         ' — signing must happen on the key holder\'s own computer');
  return { keys, privateKey: fs.readFileSync(privFile, 'utf8') };
}

function cmdApply(opts) {
  guardOut(opts);
  const id = checkId(opts.id);
  if (!opts.room) fail('--room is required');
  if (!opts.purpose) fail('--purpose is required');
  const days = opts.days === undefined ? 3 : Number(opts.days);
  if (!Number.isFinite(days) || days <= 0 || days > 7)
    fail('--days must be within (0, 7]');
  const { keys, privateKey } = ownKeys(opts, id);
  let application;
  try {
    application = register.createApplication({
      candidateId: id, room: opts.room, purpose: opts.purpose,
      publicKeys: keys, privateKey,
      ttlMs: Math.round(days * 24 * 60 * 60 * 1000),
    });
  } catch (e) { fail(e.message + (e.reasonCode ? ' [' + e.reasonCode + ']' : '')); }
  const text = JSON.stringify(application, null, 2) + '\n';
  if (opts.out) {
    writeFileAtomic(opts.out, text, 0o644);
    console.log('signed application package written to ' + opts.out);
  } else process.stdout.write(text);
  console.error('# paste this package into the repository ' +
    'join-application Issue template. Public keys only; submitting ' +
    'only creates a pending application (no group key, no owner ' +
    'visibility). Join fingerprint: ' + application.fingerprint);
}

function knownMembers(dir) {
  if (!dir || !fs.existsSync(dir)) return [];
  return fs.readdirSync(dir)
    .filter((f) => f.endsWith('-public-keys.json'))
    .map((f) => {
      const id = f.slice(0, -'-public-keys.json'.length);
      const keys = validatePublicKeys(
        readJsonFile(path.join(dir, f), 'member "' + id + '"'), id);
      return { candidateId: id, fingerprint: keys.fingerprint };
    });
}

function cmdVerifyApplication(opts) {
  const raw = readTextArg(opts.request, '--request <file|->');
  let pkg = null;
  try {
    const parsed = JSON.parse(raw);
    if (parsed && parsed.type === register.APPLICATION_TYPE) pkg = parsed;
  } catch { /* not bare JSON: treat as an Issue body below */ }
  if (!pkg) pkg = register.extractApplication(raw);
  const store = opts.store
    ? createJoinStore({ file: path.resolve(opts.store) }) : null;
  if (opts.submit && !store)
    fail('--submit needs --store <join-records.json>');
  const members = knownMembers(opts['members-dir']);
  const result = !pkg
    ? { ok: false, reasonCode: 'malformed_package',
        detail: 'no application package found in the request' }
    : opts.submit
      ? register.submitApplication(store, pkg,
          { knownMembers: members, issueRef: opts.issue || null })
      : register.validateApplication(pkg, {
          knownMembers: members,
          existingRecords: store ? store.list() : [],
        });
  const out = result.ok
    ? { ok: true,
        candidateId: (result.record || result.application).candidateId,
        room: (result.record || result.application).room,
        fingerprint: (result.record || result.application).fingerprint,
        packageHash: result.packageHash,
        ...(result.record ? { recordId: result.record.id,
                              status: result.status,
                              created: result.created,
                              replayed: result.replayed,
                              grants: result.grants } : {}) }
    : { ok: false, reasonCode: result.reasonCode, detail: result.detail };
  console.log(JSON.stringify(out, null, 2));
  if (!result.ok) process.exit(1);
}

function cmdDecideApplication(opts) {
  guardOut(opts); // before the store mutation below
  if (!opts.store) fail('--store <join-records.json> is required');
  if (!opts.record) fail('--record <id> is required');
  if (!opts.decision) fail('--decision approved|rejected is required');
  const ownerId = checkId(opts['owner-id'] || 'owner');
  const { keys, privateKey } = ownKeys(opts, ownerId);
  const store = createJoinStore({ file: path.resolve(opts.store) });
  let result;
  try {
    result = register.decideApplication(store, opts.record, opts.decision, {
      ownerPrivateKey: privateKey,
      // Pin: production signing key must match the stored owner
      // public key (catches swapped/mismatched private key files).
      expectedSignerPublicKey: keys.ed25519,
      reasonCode: opts['reason-code'] || null,
      note: opts.note || null,
      context: opts.context || null,
    });
  } catch (e) { fail(e.message + (e.reasonCode ? ' [' + e.reasonCode + ']' : '')); }
  const text = JSON.stringify(result.decisionRecord, null, 2) + '\n';
  if (opts.out) {
    writeFileAtomic(opts.out, text, 0o644);
    console.log('signed decision record written to ' + opts.out);
  } else process.stdout.write(text);
  console.error('# decision recorded in the join store; post this ' +
    'signed record (or its reasonCode) back on the application Issue. ' +
    'Approval only makes the newcomer eligible for the next ' +
    'group-key rotation.');
}

function cmdVerifyDecision(opts) {
  const raw = readTextArg(opts.record, '--record <file|->');
  let record;
  try { record = JSON.parse(raw); }
  catch (e) { fail('decision record is not valid JSON'); }
  // --owner-key takes a PEM string, a PEM file, or an
  // owner-public-keys.json file. Production records fail without
  // it (untrusted_signer); rehearsal may omit it but the output
  // is explicitly marked context=rehearsal.
  let pin = null;
  if (opts['owner-key']) {
    let text = opts['owner-key'];
    if (!text.includes('BEGIN') && fs.existsSync(text))
      text = fs.readFileSync(text, 'utf8');
    try {
      const parsed = JSON.parse(text);
      if (parsed && typeof parsed.ed25519 === 'string')
        text = parsed.ed25519;
    } catch { /* PEM text */ }
    pin = text;
  }
  const result = register.verifyDecisionRecord(record,
    { expectedSignerPublicKey: pin });
  console.log(JSON.stringify(result, null, 2));
  if (!result.ok) process.exit(1);
}

function cmdStatusProof(opts) {
  guardOut(opts);
  const id = checkId(opts.id);
  if (!opts.room) fail('--room is required');
  if (!opts.challenge) fail('--challenge is required');
  const { keys, privateKey } = ownKeys(opts, id);
  let proof;
  try {
    proof = register.createStatusProof({
      candidateId: id, room: opts.room, challenge: opts.challenge,
      publicKeys: keys, privateKey,
    });
  } catch (e) { fail(e.message + (e.reasonCode ? ' [' + e.reasonCode + ']' : '')); }
  const text = JSON.stringify(proof, null, 2) + '\n';
  if (opts.out) {
    writeFileAtomic(opts.out, text, 0o644);
    console.log('signed status proof written to ' + opts.out);
  } else process.stdout.write(text);
}

function cmdVerifyStatus(opts) {
  if (!opts.store) fail('--store <join-records.json> is required');
  const raw = readTextArg(opts.proof, '--proof <file|->');
  let proof;
  try { proof = JSON.parse(raw); }
  catch (e) { fail('status proof is not valid JSON'); }
  const store = createJoinStore({ file: path.resolve(opts.store) });
  const result = register.queryStatus(store, proof,
    { expectedChallenge: opts.challenge });
  console.log(JSON.stringify(result, null, 2));
  if (!result.ok) process.exit(1);
}

// ---------- main ----------

if (require.main === module) {
const [cmd, ...rest] = process.argv.slice(2);
if (!cmd || cmd === '--help' || cmd === '-h' || cmd === 'help') {
  usage();
  process.exit(cmd ? 0 : 2);
}
try {
const opts = parseArgs(rest, cmd);
  ({ init: cmdInit, join: cmdJoin, approve: cmdApprove, list: cmdList,
     apply: cmdApply, 'verify-application': cmdVerifyApplication,
     'decide-application': cmdDecideApplication,
     'verify-decision': cmdVerifyDecision,
     'status-proof': cmdStatusProof, 'verify-status': cmdVerifyStatus,
   }[cmd] || (() => { usage(); process.exit(2); }))(opts);
} catch (e) {
  fail(e.message);
}
}
module.exports = { writeFileAtomic, parseArgs };
