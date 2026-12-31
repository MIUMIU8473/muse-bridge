'use strict';
// Single source of truth for owner configuration.
//
// THE one file: ~/.muse-bridge/owner.config.json (next to the keys,
// outside the repo so a git pull/stash can never eat it), overridable
// only by MB_CONFIG. The owner CLI, owner/web/serve.js and
// owner/web/gen-config.js all resolve through here, so every program
// reads the same file. The web page never reads a generated copy:
// serve.js reads this file live per request and injects the public
// keys from keysDir. There is no config.local.json/.js anymore.
//
// Legacy locations (repo root / owner/ / cwd owner.config.json) are a
// read-only migration fallback, used only while the canonical file is
// absent; gen-config.js migrates them into the canonical file. If
// several exist, the first in the fixed order below wins everywhere
// and the rest are reported as ignored, never silently merged.
//
// Secrets: broker/topic live only in this file (git-ignored, mode
// 0600 when we write it). Private keys are never read here; only
// *-public-keys.json files are scanned for the web view.
const fs = require('fs');
const os = require('os');
const path = require('path');

const CONFIG_MAX_BYTES = 1024 * 1024;
const REPO_ROOT = path.resolve(__dirname, '..');

function canonicalConfigPath(home = os.homedir()) {
  return path.join(home, '.muse-bridge', 'owner.config.json');
}

function legacyConfigCandidates({ cwd = process.cwd(), repoRoot = REPO_ROOT } = {}) {
  return [
    path.join(repoRoot, 'owner.config.json'),
    path.join(repoRoot, 'owner', 'owner.config.json'),
    path.join(cwd, 'owner.config.json'),
  ];
}

// Resolve the one config file. Returns { path, source, ignored }:
// source is 'MB_CONFIG' | 'canonical' | 'legacy' | 'none' (path is
// then the canonical path, where the file should be created).
function resolveOwnerConfig({ env = process.env, cwd = process.cwd(),
    repoRoot = REPO_ROOT, home = os.homedir() } = {}) {
  if (env.MB_CONFIG != null && typeof env.MB_CONFIG !== 'string')
    throw new TypeError('MB_CONFIG is invalid');
  if (env.MB_CONFIG) {
    if (!fs.existsSync(env.MB_CONFIG))
      throw new Error(`MB_CONFIG file not found: ${env.MB_CONFIG}`);
    return { path: env.MB_CONFIG, source: 'MB_CONFIG', ignored: [] };
  }
  const canonical = canonicalConfigPath(home);
  const legacy = [...new Set(legacyConfigCandidates({ cwd, repoRoot }))]
    .filter((p) => p !== canonical && fs.existsSync(p));
  if (fs.existsSync(canonical))
    return { path: canonical, source: 'canonical', ignored: legacy };
  if (legacy.length)
    return { path: legacy[0], source: 'legacy', ignored: legacy.slice(1) };
  return { path: canonical, source: 'none', ignored: [] };
}

function readOwnerConfigFile(file) {
  if (!fs.existsSync(file)) return null;
  if (fs.statSync(file).size > CONFIG_MAX_BYTES)
    throw new Error(`config file ${file} exceeds 1MB limit`);
  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    throw new Error(`cannot parse config file ${file} (invalid JSON)`);
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed))
    throw new Error(`config file ${file} must contain a JSON object`);
  return parsed;
}

// A private PEM pasted into a public-key field (ownerPub /
// memberKeys / publicKeys / members entries, or a *-public-keys.json
// file) must never pass through to the web page, a saved/exported
// config, or a migrated config file: fail closed before any of
// those, with fixed wording that names only the field, never the
// material. The owner should remove it and rotate that keypair --
// it has been copied somewhere it never belonged.
function assertNoPrivatePemInPublicEntry(label, item) {
  if (!item || typeof item !== 'object') return;
  for (const kind of ['x25519', 'ed25519']) {
    if (typeof item[kind] === 'string' && /PRIVATE KEY/i.test(item[kind]))
      throw new Error(`${label}.${kind} contains private key material ` +
        'in a public-key field; refusing to use or save it -- ' +
        'remove it and rotate that keypair');
  }
}

function assertNoPrivatePemInPublicFields(cfg) {
  if (!cfg || typeof cfg !== 'object' || Array.isArray(cfg)) return;
  assertNoPrivatePemInPublicEntry('ownerPub', cfg.ownerPub);
  for (const field of ['memberKeys', 'publicKeys', 'members']) {
    const raw = cfg[field];
    const entries = Array.isArray(raw) ? raw
      : (raw && typeof raw === 'object' ? Object.values(raw) : []);
    entries.forEach((item, i) =>
      assertNoPrivatePemInPublicEntry(`${field}[${i}]`, item));
  }
}

// Public keys only, from <keysDir>/<name>-public-keys.json.
function scanPublicKeys(keysDir, ownerName) {
  let ownerPub = null;
  const memberKeys = [];
  if (!keysDir || !fs.existsSync(keysDir)) return { ownerPub, memberKeys };
  for (const name of fs.readdirSync(keysDir).sort()) {
    if (!name.endsWith('-public-keys.json')) continue;
    let d;
    try {
      d = JSON.parse(fs.readFileSync(path.join(keysDir, name), 'utf8'));
    } catch { continue; /* skip malformed public key file */ }
    if (!d || typeof d.x25519 !== 'string' || typeof d.ed25519 !== 'string')
      continue;
    // Not malformed-but-skippable: private material in a public file
    // is an alarm, not a silent skip (same rule as owner loadMembers).
    assertNoPrivatePemInPublicEntry(name, d);
    const from = (typeof d.from === 'string' && d.from.trim())
      ? d.from.trim() : name.replace(/-public-keys\.json$/, '');
    if (from === ownerName) ownerPub = { x25519: d.x25519, ed25519: d.ed25519 };
    else memberKeys.push({ from, x25519: d.x25519, ed25519: d.ed25519 });
  }
  return { ownerPub, memberKeys };
}

const str = (v) => (typeof v === 'string' ? v.trim() : '');

// Build the config object the web page consumes, from the one file
// plus live public keys. Whitelist-built: no private-key field can
// pass through even if someone pasted one into the config file.
function buildWebConfig(fileCfg = {}, { env = process.env, home = os.homedir() } = {}) {
  // Even entries that disk keys would shadow: alarm, never pass on.
  assertNoPrivatePemInPublicFields(fileCfg);
  const ownerName = str(env.MB_OWNER_NAME || env.MB_SELF) ||
    str(fileCfg.ownerName) || 'owner';
  const keysDir = str(env.MB_KEYS_DIR) || str(fileCfg.keysDir) ||
    path.join(home, '.muse-bridge', 'keys');
  const broker = str(env.MB_BROKER) || str(fileCfg.broker);
  const topic = str(env.MB_TOPIC) || str(fileCfg.topic);
  const rawRooms = env.MB_ROOMS !== undefined ? env.MB_ROOMS
    : (fileCfg.rooms !== undefined ? fileCfg.rooms
      : (env.MB_ROOM !== undefined ? env.MB_ROOM : (fileCfg.room || '')));
  const rooms = Array.isArray(rawRooms)
    ? rawRooms.map((x) => String(x).trim()).filter(Boolean)
    : typeof rawRooms === 'string'
      ? rawRooms.split(',').map((x) => x.trim()).filter(Boolean) : [];
  const rawMembers = env.MB_MEMBERS !== undefined ? env.MB_MEMBERS
    : (fileCfg.roomMembers !== undefined ? fileCfg.roomMembers : fileCfg.members);
  let roomMembers;
  if (rawMembers && typeof rawMembers === 'object' && !Array.isArray(rawMembers)) {
    roomMembers = rawMembers;
  } else {
    const list = Array.isArray(rawMembers)
      ? rawMembers.map((x) => String(x).trim()).filter(Boolean)
      : typeof rawMembers === 'string'
        ? rawMembers.split(',').map((x) => x.trim()).filter(Boolean) : [];
    roomMembers = rooms.length > 1 ? '' : list;
  }
  const scanned = scanPublicKeys(keysDir, ownerName);
  // Keys on disk win; memberKeys/ownerPub stored in the file only fill
  // names that have no key file (e.g. imported on a phone).
  const memberKeys = [...scanned.memberKeys];
  if (Array.isArray(fileCfg.memberKeys)) {
    for (const m of fileCfg.memberKeys) {
      if (m && typeof m.from === 'string' && typeof m.x25519 === 'string' &&
          typeof m.ed25519 === 'string' && m.from !== ownerName &&
          !memberKeys.some((k) => k.from === m.from))
        memberKeys.push({ from: m.from, x25519: m.x25519, ed25519: m.ed25519 });
    }
  }
  const ownerPub = scanned.ownerPub ||
    (fileCfg.ownerPub && typeof fileCfg.ownerPub.x25519 === 'string' &&
     typeof fileCfg.ownerPub.ed25519 === 'string'
      ? { x25519: fileCfg.ownerPub.x25519, ed25519: fileCfg.ownerPub.ed25519 }
      : null);
  return {
    broker, topic, ownerName,
    ...(rooms.length > 1 ? { rooms } : { room: rooms[0] || '' }),
    roomMembers: (Array.isArray(roomMembers) && !roomMembers.length &&
        rooms.length <= 1)
      ? [...memberKeys.map((m) => m.from), ownerName] : roomMembers,
    ...(ownerPub ? { ownerPub } : {}),
    memberKeys,
    autoConnect: fileCfg.autoConnect === true,
  };
}

module.exports = {
  canonicalConfigPath, legacyConfigCandidates, resolveOwnerConfig,
  readOwnerConfigFile, scanPublicKeys, buildWebConfig, CONFIG_MAX_BYTES,
  assertNoPrivatePemInPublicFields, assertNoPrivatePemInPublicEntry,
};
