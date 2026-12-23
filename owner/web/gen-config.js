#!/usr/bin/env node
// Generate git-ignored owner/web/config.local.json and owner/web/config.local.js
// from existing owner.config.json / MB_* env vars and ~/.muse-bridge/keys.
// Never prints secrets to stdout.
'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');

const webDir = __dirname;
const repoRoot = path.resolve(webDir, '..', '..');

function readJsonIfExists(file) {
  if (!file || !fs.existsSync(file)) return null;
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

const configCandidates = [
  process.env.MB_CONFIG,
  path.join(process.cwd(), 'owner.config.json'),
  path.join(repoRoot, 'owner.config.json'),
  path.join(repoRoot, 'owner', 'owner.config.json'),
  path.join(os.homedir(), '.muse-bridge', 'owner.config.json'),
].filter(Boolean);

let fileCfg = {};
let usedConfigPath = null;
for (const p of configCandidates) {
  if (fs.existsSync(p)) {
    fileCfg = readJsonIfExists(p) || {};
    usedConfigPath = p;
    break;
  }
}

const ownerName = (process.env.MB_OWNER_NAME || process.env.MB_SELF || fileCfg.ownerName || 'owner').trim();
const keysDir = process.env.MB_KEYS_DIR || fileCfg.keysDir || path.join(os.homedir(), '.muse-bridge', 'keys');
const broker = (process.env.MB_BROKER || fileCfg.broker || '').trim();
const topic = (process.env.MB_TOPIC || fileCfg.topic || '').trim();
const rawRooms = process.env.MB_ROOMS !== undefined ? process.env.MB_ROOMS
  : (fileCfg.rooms !== undefined ? fileCfg.rooms
    : (process.env.MB_ROOM !== undefined ? process.env.MB_ROOM : (fileCfg.room || '')));
const rooms = Array.isArray(rawRooms)
  ? rawRooms.map((x) => String(x).trim()).filter(Boolean)
  : typeof rawRooms === 'string'
    ? rawRooms.split(',').map((x) => x.trim()).filter(Boolean)
    : [];

const rawMembers = process.env.MB_MEMBERS !== undefined ? process.env.MB_MEMBERS
  : (fileCfg.roomMembers !== undefined ? fileCfg.roomMembers : fileCfg.members);
let roomMembers;
if (rawMembers && typeof rawMembers === 'object' && !Array.isArray(rawMembers)) {
  roomMembers = rawMembers;
} else {
  const list = Array.isArray(rawMembers)
    ? rawMembers.map((x) => String(x).trim()).filter(Boolean)
    : typeof rawMembers === 'string'
      ? rawMembers.split(',').map((x) => x.trim()).filter(Boolean)
      : [];
  roomMembers = rooms.length > 1 ? '' : list;
}

const privPath = path.join(keysDir, ownerName + '-x25519-private.pem');
const privPem = fs.existsSync(privPath) ? fs.readFileSync(privPath, 'utf8').trim() : '';
const edPrivPath = path.join(keysDir, ownerName + '-ed25519-private.pem');
const edPrivPem = fs.existsSync(edPrivPath) ? fs.readFileSync(edPrivPath, 'utf8').trim() : '';
const ownerPubPath = path.join(keysDir, ownerName + '-public-keys.json');
let ownerPub = null;
if (fs.existsSync(ownerPubPath)) {
  try {
    const p = JSON.parse(fs.readFileSync(ownerPubPath, 'utf8'));
    if (p && typeof p.x25519 === 'string' && typeof p.ed25519 === 'string') {
      ownerPub = { from: ownerName, x25519: p.x25519, ed25519: p.ed25519 };
    }
  } catch { /* ignore */ }
}

const memberKeys = [];
if (fs.existsSync(keysDir)) {
  for (const name of fs.readdirSync(keysDir).sort()) {
    if (!name.endsWith('-public-keys.json')) continue;
    try {
      const d = JSON.parse(fs.readFileSync(path.join(keysDir, name), 'utf8'));
      if (d && typeof d.x25519 === 'string' && typeof d.ed25519 === 'string') {
        const from = (typeof d.from === 'string' && d.from.trim())
          ? d.from.trim()
          : name.replace(/-public-keys\.json$/, '');
        if (from === ownerName) continue;
        memberKeys.push({ from, x25519: d.x25519, ed25519: d.ed25519 });
      }
    } catch { /* skip malformed public key file */ }
  }
}

const out = {
  broker,
  topic,
  ownerName,
  ...(rooms.length > 1 ? { rooms } : { room: rooms[0] || '' }),
  roomMembers: (Array.isArray(roomMembers) && !roomMembers.length && rooms.length <= 1)
    ? [...memberKeys.map((m) => m.from), ownerName]
    : roomMembers,
  privPem,
  edPrivPem,
  ...(ownerPub ? { ownerPub } : {}),
  memberKeys,
  autoConnect: true,
};

const jsonPath = path.join(webDir, 'config.local.json');
const jsPath = path.join(webDir, 'config.local.js');
fs.writeFileSync(jsonPath, JSON.stringify(out, null, 2) + '\n', { mode: 0o600 });
fs.writeFileSync(jsPath, 'window.MB_OWNER_CONFIG = ' + JSON.stringify(out) + ';\n', { mode: 0o600 });

console.log('Generated:');
console.log('  - ' + jsonPath);
console.log('  - ' + jsPath);
console.log('Summary: config=' + (usedConfigPath || '(env/default)') +
  ', keysDir=' + keysDir +
  ', broker=' + (broker ? 'set' : 'MISSING') +
  ', topic=' + (topic ? 'set' : 'MISSING') +
  ', privPem=' + (privPem ? 'loaded' : 'MISSING') +
  ', edPrivPem=' + (edPrivPem ? 'loaded' : 'MISSING') +
  ', memberKeys=' + memberKeys.length + ' (' + memberKeys.map((m) => m.from).join(', ') + ')');
