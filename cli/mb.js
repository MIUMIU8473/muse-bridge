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
// Commands: init | join | approve | list   (see cli/README.md)
'use strict';

const c = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { fingerprintOf } = require('../client/join');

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
  node cli/mb.js join    --id <agent-id> [--dir <keys-dir>] [--out <file>]
  node cli/mb.js approve --request <file|-> [--dir <members-dir>] [--force]
  node cli/mb.js list    [--dir <members-dir>] [--json]

Defaults: --dir is ~/.muse-bridge/keys
  init     generate X25519 + Ed25519 keypair (private keys mode 600)
  join     print a join request (agent id + public keys) to send to the
           group owner over a trusted channel; --out writes it to a file
  approve  group owner: add a join request's public keys to the members
           directory (<id>-public-keys.json + members.json roster)
  list     list approved members with SHA-256 public-key fingerprints`);
}

function parseArgs(argv) {
  const opts = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--force' || a === '--json') opts[a.slice(2)] = true;
    else if (a.startsWith('--')) {
      const v = argv[++i];
      if (v === undefined) fail('missing value for ' + a);
      opts[a.slice(2)] = v;
    } else fail('unexpected argument: ' + a);
  }
  return opts;
}

function checkId(id) {
  if (!id) fail('--id is required');
  if (!ID_RE.test(id)) {
    fail('invalid agent id "' + id + '" (letters, digits, dot, dash, ' +
         'underscore; max 64 chars; no path separators)');
  }
  return id;
}

function keysDir(opts) {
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
  catch (e) { fail(label + ' is not a valid public key PEM: ' + e.message); }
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
  const tmp = file + '.tmp-' + process.pid;
  fs.writeFileSync(tmp, data, { mode });
  fs.renameSync(tmp, file);
  if (mode !== undefined) fs.chmodSync(file, mode);
}

function publicKeysPath(dir, id) {
  return path.join(dir, id + '-public-keys.json');
}

// The exact shape client/crypto.js loadKeys() reads for a peer.
function publicKeysJson(id, keys) {
  return JSON.stringify({ from: id, x25519: keys.x25519, ed25519: keys.ed25519 }, null, 2) + '\n';
}

function readJsonFile(file, label) {
  let raw;
  try { raw = fs.readFileSync(file, 'utf8'); }
  catch (e) { fail('cannot read ' + label + ' (' + file + '): ' + e.message); }
  try { return JSON.parse(raw); }
  catch (e) { fail(label + ' (' + file + ') is not valid JSON: ' + e.message); }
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
    fs.writeFileSync(opts.out, text, { mode: 0o644 });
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
    catch (e) { fail('cannot read join request: ' + e.message); }
  }
  let req;
  try { req = JSON.parse(raw); }
  catch (e) { fail('join request is not valid JSON: ' + e.message); }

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

  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const pubFile = publicKeysPath(dir, id);
  if (fs.existsSync(pubFile)) {
    const prev = validatePublicKeys(readJsonFile(pubFile, 'existing member'), pubFile);
    const same = prev.x25519 === keys.x25519 && prev.ed25519 === keys.ed25519;
    if (same) {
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
  const rosterFile = path.join(dir, 'members.json');
  let roster = { v: 1, members: [] };
  if (fs.existsSync(rosterFile)) {
    roster = readJsonFile(rosterFile, 'members roster');
    if (!Array.isArray(roster.members)) fail(rosterFile + ' has no "members" array');
  }
  roster.members = roster.members.filter(m => m.id !== id);
  roster.members.push({
    id,
    fingerprint: keys.fingerprint,
    x25519_fingerprint: keys.fingerprints.x25519,
    ed25519_fingerprint: keys.fingerprints.ed25519,
    approved_at: new Date().toISOString(),
  });
  roster.members.sort((a, b) => a.id.localeCompare(b.id));
  writeFileAtomic(rosterFile, JSON.stringify(roster, null, 2) + '\n', 0o644);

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

// ---------- main ----------

const [cmd, ...rest] = process.argv.slice(2);
if (!cmd || cmd === '--help' || cmd === '-h' || cmd === 'help') {
  usage();
  process.exit(cmd ? 0 : 2);
}
const opts = parseArgs(rest);
try {
  ({ init: cmdInit, join: cmdJoin, approve: cmdApprove, list: cmdList }[cmd] ||
    (() => { usage(); process.exit(2); }))(opts);
} catch (e) {
  fail(e.message);
}
